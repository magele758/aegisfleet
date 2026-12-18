package watchdog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"net/http"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
)

const (
	defaultSnitchInterval = 60 * time.Second
	defaultRequestTimeout = 10 * time.Second
	maxIntervalSeconds    = (1<<63 - 1) / int64(time.Second)
)

// SnitchClient sends out-of-process heartbeats to the configured Snitch.
type SnitchClient struct {
	endpoint string
	interval time.Duration
	client   http.Client
	readyFn  func(context.Context) error
}

// NewSnitchClient uses the configured endpoint and interval. An empty URL disables heartbeats.
func NewSnitchClient(cfg domain.WatchdogCfg, httpClient *http.Client) *SnitchClient {
	var client http.Client
	if httpClient != nil {
		client = *httpClient
	}
	if client.Timeout <= 0 {
		client.Timeout = defaultRequestTimeout
	}
	// The configured URL may contain the Snitch credential. Send only to that URL.
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	interval := defaultSnitchInterval
	if seconds := int64(cfg.IntervalSec); seconds > 0 && seconds <= maxIntervalSeconds {
		interval = time.Duration(seconds) * time.Second
	}
	hash := fnv.New32a()
	_, _ = hash.Write([]byte(cfg.SnitchURL))
	// Distribute endpoints across the last 5% of the interval. The same endpoint
	// keeps its cadence across restarts, and the configured interval is never exceeded.
	const jitterSlots = 1000
	jitterWindow := interval / 20
	interval -= jitterWindow / jitterSlots * time.Duration(hash.Sum32()%jitterSlots)

	return &SnitchClient{endpoint: cfg.SnitchURL, interval: interval, client: client}
}

// WithReadyCheck configures an optional check to run before each heartbeat.
// Call it before running the client.
func (s *SnitchClient) WithReadyCheck(fn func(context.Context) error) *SnitchClient {
	s.readyFn = fn
	return s
}

// PingOnce sends a single GET heartbeat. Any 2xx response acknowledges the ping.
// An empty Snitch URL returns nil immediately.
func (s *SnitchClient) PingOnce(ctx context.Context) error {
	if s.endpoint == "" {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.readyFn != nil {
		if err := s.readyFn(ctx); err != nil {
			return fmt.Errorf("Snitch readiness check failed: %w", err)
		}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, s.endpoint, nil)
	if err != nil || request.URL.Hostname() == "" || (request.URL.Scheme != "http" && request.URL.Scheme != "https") {
		return errors.New("invalid Snitch URL")
	}
	request.Header.Set("User-Agent", "aegisfleet-hub")
	response, err := s.client.Do(request)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		// net/http errors can contain the full credential-bearing URL.
		switch {
		case errors.Is(err, context.Canceled):
			return context.Canceled
		case errors.Is(err, context.DeadlineExceeded):
			return context.DeadlineExceeded
		default:
			return errors.New("Snitch heartbeat request failed")
		}
	}
	// The response status is the acknowledgement. Close promptly even if the server is streaming.
	_ = response.Body.Close()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("Snitch heartbeat returned HTTP %d", response.StatusCode)
	}
	return nil
}

// Run sends a heartbeat immediately and at each subsequent interval until ctx is canceled.
// A failed heartbeat leaves the loop running so the next interval can recover.
func (s *SnitchClient) Run(ctx context.Context) {
	if s.endpoint == "" || ctx.Err() != nil {
		return
	}
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		_ = s.PingOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

var startedAt = time.Now()

// HealthReport is the JSON response for Hub liveness and readiness checks.
type HealthReport struct {
	Status        string `json:"status"`
	HubID         string `json:"hub_id"`
	UptimeSeconds int64  `json:"uptime_seconds"`
}

// HealthzHandler serves liveness at /healthz and readiness at /readyz. The caller's
// readyFn checks SQLite read/write access and whether the Cedar policy is loaded.
// A nil readyFn leaves the Hub unready. Concurrent requests may call readyFn concurrently.
func HealthzHandler(hubID string, readyFn func() error) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeHealthReport(w, http.StatusOK, "ok", hubID)
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if readyFn == nil || readyFn() != nil {
			writeHealthReport(w, http.StatusServiceUnavailable, "not_ready", hubID)
			return
		}
		writeHealthReport(w, http.StatusOK, "ok", hubID)
	})
	return mux
}

func writeHealthReport(w http.ResponseWriter, code int, status, hubID string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(HealthReport{
		Status:        status,
		HubID:         hubID,
		UptimeSeconds: int64(time.Since(startedAt) / time.Second),
	})
}
