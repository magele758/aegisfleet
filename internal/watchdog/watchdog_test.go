package watchdog

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
)

func TestSnitchClientPingOnce(t *testing.T) {
	var redirected atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.UserAgent() != "aegisfleet-hub" {
			t.Errorf("method = %q, user agent = %q", r.Method, r.UserAgent())
		}
		switch r.URL.Path {
		case "/snitch/secret-token":
			w.WriteHeader(http.StatusNoContent)
		case "/error/secret-token":
			http.Error(w, "secret-token", http.StatusServiceUnavailable)
		case "/redirect/secret-token":
			http.Redirect(w, r, "/destination", http.StatusFound)
		case "/destination":
			redirected.Store(true)
		default:
			t.Errorf("unexpected heartbeat path %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	for _, tc := range []struct {
		name    string
		url     string
		wantErr string
	}{
		{name: "acknowledged", url: server.URL + "/snitch/secret-token"},
		{name: "rejected", url: server.URL + "/error/secret-token", wantErr: "HTTP 503"},
		{name: "redirect rejected", url: server.URL + "/redirect/secret-token", wantErr: "HTTP 302"},
		{name: "invalid URL", url: "://secret-token", wantErr: "invalid Snitch URL"},
		{name: "disabled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := NewSnitchClient(domain.WatchdogCfg{SnitchURL: tc.url}, server.Client())
			err := client.PingOnce(t.Context())
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) || strings.Contains(err.Error(), "secret-token") {
				t.Fatalf("error = %v, want %q without URL or response body", err, tc.wantErr)
			}
		})
	}
	if redirected.Load() {
		t.Fatal("heartbeat followed a redirect")
	}
}

func TestSnitchClientPingOnceTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer server.Close()
	client := NewSnitchClient(domain.WatchdogCfg{SnitchURL: server.URL + "/secret-token"}, &http.Client{
		Timeout: 50 * time.Millisecond,
	})

	if err := client.PingOnce(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("PingOnce error = %v, want deadline exceeded", err)
	}
}

func TestSnitchClientPingOnceChecksReadiness(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	ctx := t.Context()
	notReady := errors.New("hub unready")
	var ready bool
	client := NewSnitchClient(domain.WatchdogCfg{SnitchURL: server.URL}, server.Client()).WithReadyCheck(func(checkCtx context.Context) error {
		if checkCtx != ctx {
			return errors.New("readiness check did not receive the ping context")
		}
		if !ready {
			return notReady
		}
		return nil
	})
	for _, tc := range []struct {
		name         string
		ready        bool
		wantErr      error
		wantRequests int32
	}{
		{name: "unready", wantErr: notReady},
		{name: "ready", ready: true, wantRequests: 1},
		{name: "readiness lost", wantErr: notReady, wantRequests: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ready = tc.ready
			if err := client.PingOnce(ctx); !errors.Is(err, tc.wantErr) {
				t.Fatalf("PingOnce error = %v, want %v", err, tc.wantErr)
			}
			if got := requests.Load(); got != tc.wantRequests {
				t.Fatalf("received %d heartbeat requests, want %d", got, tc.wantRequests)
			}
		})
	}
}

func TestSnitchClientJitter(t *testing.T) {
	for _, tc := range []struct {
		seconds int
		period  time.Duration
	}{
		{seconds: 0, period: 60 * time.Second},
		{seconds: 10, period: 10 * time.Second},
	} {
		cfg := domain.WatchdogCfg{SnitchURL: "https://example.test/one", IntervalSec: tc.seconds}
		interval := NewSnitchClient(cfg, nil).interval
		if interval < tc.period-tc.period/20 || interval > tc.period {
			t.Fatalf("interval = %s, outside the last 5%% of %s", interval, tc.period)
		}
		if got := NewSnitchClient(cfg, nil).interval; got != interval {
			t.Fatalf("jitter changed for the same URL from %s to %s", interval, got)
		}
		cfg.SnitchURL = "https://example.test/two"
		if got := NewSnitchClient(cfg, nil).interval; got == interval {
			t.Fatalf("different URLs unexpectedly have the same interval %s", interval)
		}
	}
}

func TestSnitchClientRunRetriesAndCancelsInFlight(t *testing.T) {
	var calls atomic.Int32
	inFlight := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		case 2:
			close(inFlight)
		default:
			t.Error("received an extra heartbeat request")
			return
		}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer server.Close()
	defer close(release)
	client := NewSnitchClient(domain.WatchdogCfg{SnitchURL: server.URL}, nil)
	client.interval = 10 * time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		client.Run(ctx)
	}()

	select {
	case <-inFlight:
	case <-ctx.Done():
		t.Fatal("Run did not retry after the first failure")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run did not interrupt the in-flight request")
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("received %d heartbeat requests, want 2", got)
	}
	if err := client.PingOnce(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled PingOnce error = %v, want context canceled", err)
	}
}

func TestHealthzHandler(t *testing.T) {
	var ready atomic.Bool
	var checks atomic.Int32
	server := httptest.NewServer(HealthzHandler("hub-test", func() error {
		checks.Add(1)
		if ready.Load() {
			return nil
		}
		return errors.New("SQLite read/write check failed")
	}))
	defer server.Close()

	for _, tc := range []struct {
		path       string
		ready      bool
		wantCode   int
		wantStatus string
		wantChecks int32
	}{
		{path: "/healthz", wantCode: http.StatusOK, wantStatus: "ok"},
		{path: "/readyz", wantCode: http.StatusServiceUnavailable, wantStatus: "not_ready", wantChecks: 1},
		{path: "/readyz", ready: true, wantCode: http.StatusOK, wantStatus: "ok", wantChecks: 2},
	} {
		t.Run(tc.path+"/"+tc.wantStatus, func(t *testing.T) {
			ready.Store(tc.ready)
			resp, err := server.Client().Get(server.URL + tc.path)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.wantCode || resp.Header.Get("Content-Type") != "application/json" {
				t.Fatalf("status code = %d, content type = %q, want %d and JSON", resp.StatusCode, resp.Header.Get("Content-Type"), tc.wantCode)
			}
			if got := resp.Header.Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", got)
			}
			var report HealthReport
			if err := json.NewDecoder(resp.Body).Decode(&report); err != nil {
				t.Fatal(err)
			}
			if report.HubID != "hub-test" || report.Status != tc.wantStatus || report.UptimeSeconds < 0 {
				t.Fatalf("report = %+v, want hub-test, status %q, and a non-negative uptime", report, tc.wantStatus)
			}
			if got := checks.Load(); got != tc.wantChecks {
				t.Fatalf("called readyFn %d times, want %d", got, tc.wantChecks)
			}
		})
	}
}

func TestHealthzHandlerMissingCheckAndRoutes(t *testing.T) {
	handler := HealthzHandler("hub-test", nil)
	for _, tc := range []struct {
		method string
		path   string
		status int
	}{
		{method: http.MethodGet, path: "/healthz", status: http.StatusOK},
		{method: http.MethodGet, path: "/readyz", status: http.StatusServiceUnavailable},
		{method: http.MethodGet, path: "/unknown", status: http.StatusNotFound},
		{method: http.MethodPost, path: "/readyz", status: http.StatusMethodNotAllowed},
	} {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(tc.method, tc.path, nil))
		if recorder.Code != tc.status {
			t.Errorf("%s %s returned %d, want %d", tc.method, tc.path, recorder.Code, tc.status)
		}
	}
}
