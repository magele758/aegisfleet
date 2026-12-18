package ingest

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
)

func TestParseBeszelWebhookNormalizesAlert(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 123456789, time.FixedZone("local", 3600))
	body := []byte(`{"alert":"disk usage high","host":"gpu-01","status":"firing","severity":"critical","timestamp":"2026-12-18T09:59:30+01:00","metrics":{"usage":96.5},"labels":{"device":"/"}}`)
	s, err := ParseBeszelWebhook(body, now)
	if err != nil {
		t.Fatal(err)
	}
	if s.Source != "beszel" || s.Plane != domain.PlaneHost || s.TargetRef != "gpu-01" {
		t.Fatalf("unexpected identity: %#v", s)
	}
	if s.Severity != "page" || !s.Firing || !s.UserVisible {
		t.Fatalf("unexpected alert state: %#v", s)
	}
	if s.SourceTrust != domain.TrustUntrustedText {
		t.Fatalf("webhook must be untrusted: %q", s.SourceTrust)
	}
	want := time.Date(2026, 12, 18, 8, 59, 30, 0, time.UTC)
	if !s.ObservedAt.Equal(want) || s.ObservedAt.Location() != time.UTC {
		t.Fatalf("timestamp not UTC: %v", s.ObservedAt)
	}
	if string(s.RawPayload) != string(body) || s.Metrics["usage"] != json.Number("96.5") {
		t.Fatalf("payload/metrics lost: %#v", s)
	}
}

func TestParseUptimeKumaWebhookDownAndUp(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	body := []byte(`{"monitor":"inference-api","hostname":"win-gpu","status":"DOWN","msg":"connection refused","monitorID":7}`)
	s, err := ParseUptimeKumaWebhook(body, now)
	if err != nil {
		t.Fatal(err)
	}
	if s.Source != "uptime_kuma" || s.TargetRef != "win-gpu" || s.SymptomClass != "inference-api" {
		t.Fatalf("unexpected Kuma signal: %#v", s)
	}
	if s.Severity != "warn" || !s.Firing || s.RawSummary != "connection refused" {
		t.Fatalf("unexpected Kuma alert: %#v", s)
	}
	up, err := ParseUptimeKumaWebhook([]byte(`{"monitor":"inference-api","hostname":"win-gpu","status":"UP"}`), now)
	if err != nil {
		t.Fatal(err)
	}
	if up.Firing || up.UserVisible || up.Severity != "info" {
		t.Fatalf("unexpected recovery signal: %#v", up)
	}
}

func TestParseUptimeKumaWebhookOfficialNestedPayload(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	body := []byte(`{"heartbeat":{"monitorID":1,"status":0,"time":"2026-12-18 03:00:00","msg":"connect ECONNREFUSED","important":true},"monitor":{"id":1,"name":"comfyui-win4090","url":"http://comfyui:8188","type":"http"},"msg":"[comfyui-win4090] [🔴 Down] service unavailable"}`)
	down, err := ParseUptimeKumaWebhook(body, now)
	if err != nil {
		t.Fatal(err)
	}
	wantTime := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	if down.TargetRef != "comfyui-win4090" || down.HostName != "http://comfyui:8188" {
		t.Fatalf("identity lost: %#v", down)
	}
	if !down.Firing || down.RawSummary != "connect ECONNREFUSED" || !down.ObservedAt.Equal(wantTime) || down.ObservedAt.Location() != time.UTC {
		t.Fatalf("nested DOWN: %#v", down)
	}
	if down.SourceTrust != domain.TrustUntrustedText {
		t.Fatalf("trust: %q", down.SourceTrust)
	}
	for _, tc := range []struct {
		status int
		firing bool
	}{{1, false}, {2, false}} {
		body := []byte(`{"heartbeat":{"status":` + strconv.Itoa(tc.status) + `,"time":"2026-12-18 03:00:00"},"monitor":{"name":"comfyui-win4090","url":"http://comfyui:8188"}}`)
		got, err := ParseUptimeKumaWebhook(body, now)
		if err != nil {
			t.Fatal(err)
		}
		if got.Firing != tc.firing {
			t.Fatalf("status %d firing=%v", tc.status, got.Firing)
		}
	}
}

func TestParseBeszelWebhookShoutrrrTitleMessage(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		title, message string
		firing         bool
	}{
		{"[nas-01] CPU usage above 90%", "CPU usage exceeded threshold", true},
		{"[nas-01] Disk alert", "Disk is back up", false},
	} {
		body, _ := json.Marshal(map[string]string{"title": tc.title, "message": tc.message})
		got, err := ParseBeszelWebhook(body, now)
		if err != nil {
			t.Fatal(err)
		}
		if got.TargetRef != "nas-01" || got.HostName != "nas-01" || got.SymptomClass != "cpu" && got.SymptomClass != "disk" || got.Firing != tc.firing {
			t.Fatalf("unexpected signal: %#v", got)
		}
		if got.SourceTrust != domain.TrustUntrustedText {
			t.Fatalf("trust: %q", got.SourceTrust)
		}
	}
}

func TestParseBeszelStructuredStateOverridesTitle(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	got, err := ParseBeszelWebhook([]byte(`{"status":"resolved","title":"[nas-01] Disk alert","message":"disk usage exceeded threshold"}`), now)
	if err != nil {
		t.Fatal(err)
	}
	if got.Firing || got.TargetRef != "nas-01" || got.HostName != "nas-01" {
		t.Fatalf("explicit resolved state was overridden: %#v", got)
	}
}

func TestParseBeszelSystemdStatusIgnoresHostWords(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		title    string
		workload string
		firing   bool
	}{
		{"nginx.service is failed on recovered-node", "nginx.service", true},
		{"disk-worker.service is active on recovered-node", "disk-worker.service", false},
		{"backup.timer is inactive on active-host", "backup.timer", true},
		{"network.target is active on up-node", "network.target", false},
	} {
		body, _ := json.Marshal(map[string]string{"title": tc.title})
		got, err := ParseBeszelWebhook(body, now)
		if err != nil {
			t.Fatal(err)
		}
		if got.Firing != tc.firing || got.Workload != tc.workload || got.SymptomClass != "service" {
			t.Errorf("title %q parsed firing=%v workload=%q symptom=%q", tc.title, got.Firing, got.Workload, got.SymptomClass)
		}
	}
}

func TestParseBeszelWebhookSystemdNotifications(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		title, message, host string
		firing               bool
	}{
		{"systemd service failed on host-node", "nginx.service: Failed with result 'exit-code'.", "host-node", true},
		{"systemd service active on host-node", "nginx.service: Started successfully.", "host-node", false},
		{"systemd notification", "host-node: nginx.service is running", "host-node", false},
	} {
		body, _ := json.Marshal(map[string]string{"title": tc.title, "message": tc.message})
		got, err := ParseBeszelWebhook(body, now)
		if err != nil {
			t.Fatal(err)
		}
		if got.TargetRef != tc.host || got.HostName != tc.host || got.Firing != tc.firing || got.SymptomClass != "service" {
			t.Errorf("unexpected systemd notification for %q: %#v", tc.host, got)
		}
	}
}

func TestParseBeszelNonSystemdRecoveredHostAndUnitPunctuation(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name    string
		title   string
		message string
		firing  bool
		symptom string
	}{
		{
			name:    "unbracketed_threshold_recovered_host",
			title:   "recovered-node CPU above threshold",
			message: "CPU usage exceeded threshold",
			firing:  true,
			symptom: "cpu",
		},
		{
			name:    "connection_down_recovered_host",
			title:   "Connection to recovered-node is down 🔴",
			message: "Connection lost",
			firing:  true,
		},
		{
			name:    "connection_up_recovered_host",
			title:   "Connection to recovered-node is up 🟢",
			message: "Connection restored",
			firing:  false,
		},
		{
			name:    "bare_dot_service_not_systemd",
			title:   "Alert mentioning .service",
			message: "CPU usage exceeded threshold",
			firing:  true,
			symptom: "cpu",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, _ := json.Marshal(map[string]string{"title": tc.title, "message": tc.message})
			got, err := ParseBeszelWebhook(body, now)
			if err != nil {
				t.Fatal(err)
			}
			if got.Firing != tc.firing {
				t.Fatalf("firing=%v want %v (signal=%#v)", got.Firing, tc.firing, got)
			}
			if tc.symptom != "" && got.SymptomClass != tc.symptom {
				t.Fatalf("symptom=%q want %q", got.SymptomClass, tc.symptom)
			}
			if tc.name == "bare_dot_service_not_systemd" && got.Workload != "" {
				t.Fatalf("bare .service should not become workload: %q", got.Workload)
			}
		})
	}

	// Trailing sentence period on a systemd unit name must still be extracted cleanly.
	body, _ := json.Marshal(map[string]string{
		"title":   "Failed service on recovered-node",
		"message": "Unit disk-worker.service. failed with exit-code.",
	})
	got, err := ParseBeszelWebhook(body, now)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Firing || got.Workload != "disk-worker.service" || got.SymptomClass != "service" {
		t.Fatalf("sentence-ending systemd unit not extracted: %#v", got)
	}
}

func TestParseBeszelPreservesLeadingStatusWordsAndUTF8CaseExpansion(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name     string
		title    string
		message  string
		firing   bool
		host     string
		workload string
		symptom  string
	}{
		{
			name:    "bracketed_resolved_cpu",
			title:   "[nas-01] Resolved CPU alert",
			message: "CPU returned to normal",
			firing:  false,
			host:    "nas-01",
			symptom: "cpu",
		},
		{
			name:    "on_host_resolved_cpu",
			title:   "Resolved CPU usage on nas-01",
			message: "normal",
			firing:  false,
			host:    "nas-01",
			symptom: "cpu",
		},
		{
			name:    "colon_host_resolved_cpu",
			title:   "nas-01: Resolved CPU alert",
			message: "normal",
			firing:  false,
			host:    "nas-01",
			symptom: "cpu",
		},
		{
			name:    "message_recovered_disk",
			title:   "[nas-01] Disk alert",
			message: "Recovered disk usage",
			firing:  false,
			host:    "nas-01",
			symptom: "disk",
		},
		{
			name:    "failed_status_check_not_stripped",
			title:   "Failed status check",
			message: "active connections: 0",
			firing:  true,
			symptom: "status",
		},
		{
			name:     "utf8_case_expanding_systemd_colon_prefix",
			title:    "ȺȺȺ: disk-worker.service",
			message:  "ȺȺȺ: disk-worker.service is failed on Ⱥ-node",
			firing:   true,
			host:     "Ⱥ-node",
			workload: "disk-worker.service",
			symptom:  "service",
		},
		{
			name:     "utf8_case_shrinking_systemd_single_title",
			title:    "KKK-node: disk-worker.service is failed on K-node",
			message:  "",
			firing:   true,
			host:     "K-node",
			workload: "disk-worker.service",
			symptom:  "service",
		},
		{
			name:    "utf8_case_expanding_threshold_title",
			title:   "Ⱥ-recovered-node CPU above threshold",
			message: "CPU usage exceeded threshold",
			firing:  true,
			symptom: "cpu",
		},
		{
			name:     "utf8_dotted_I_systemd_title",
			title:    "İ-node: disk-worker.service is active on İ-node",
			message:  "",
			firing:   false,
			host:     "İ-node",
			workload: "disk-worker.service",
			symptom:  "service",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, _ := json.Marshal(map[string]string{"title": tc.title, "message": tc.message})
			got, err := ParseBeszelWebhook(body, now)
			if err != nil {
				t.Fatal(err)
			}
			if got.Firing != tc.firing {
				t.Fatalf("firing=%v want %v (signal=%#v)", got.Firing, tc.firing, got)
			}
			if tc.host != "" && got.HostName != tc.host {
				t.Fatalf("host=%q want %q", got.HostName, tc.host)
			}
			if tc.workload != "" && got.Workload != tc.workload {
				t.Fatalf("workload=%q want %q", got.Workload, tc.workload)
			}
			if tc.symptom != "" && got.SymptomClass != tc.symptom {
				t.Fatalf("symptom=%q want %q", got.SymptomClass, tc.symptom)
			}
		})
	}
}

func TestParseGenericAlertmanagerBatch(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	body := []byte(`{"receiver":"aegis","status":"firing","commonLabels":{"cluster":"prod","severity":"warning"},"alerts":[{"status":"firing","labels":{"alertname":"PodOOM","namespace":"ml","pod":"infer-7","instance":"node-2"},"annotations":{"summary":"container OOM killed"},"startsAt":"2026-12-18T11:55:00Z"}]}`)
	s, err := ParseGenericAlertWebhook(body, now)
	if err != nil {
		t.Fatal(err)
	}
	if s.Source != "alertmanager" || s.Plane != domain.PlaneK8s || s.TargetRef != "node-2" {
		t.Fatalf("unexpected generic signal: %#v", s)
	}
	if s.Namespace != "ml" || s.Workload != "infer-7" || s.SymptomClass != "PodOOM" {
		t.Fatalf("target fields not normalized: %#v", s)
	}
	if s.Severity != "warn" || !s.Firing || s.UserVisible {
		t.Fatalf("warning should not page by default: %#v", s)
	}
	if s.Labels["severity"] != "warning" || s.RawSummary != "container OOM killed" {
		t.Fatalf("labels/summary lost: %#v", s)
	}
}

func TestWebhookMalformedAndEmpty(t *testing.T) {
	for _, fn := range []func([]byte, time.Time) (domain.SignalEnvelope, error){ParseBeszelWebhook, ParseUptimeKumaWebhook, ParseGenericAlertWebhook} {
		if _, err := fn([]byte(`not-json`), time.Now()); err == nil {
			t.Fatal("malformed JSON accepted")
		}
		if _, err := fn(nil, time.Now()); err == nil {
			t.Fatal("empty body accepted")
		}
	}
}

func TestFromProbeSignalUsesAuthenticatedTrust(t *testing.T) {
	observed := time.Date(2026, 12, 18, 8, 0, 0, 0, time.FixedZone("west", -3600))
	s := FromProbeSignal(domain.SignalEnvelope{
		SignalID: "caller-id", Source: "gpu-probe", Plane: domain.PlaneHost,
		TargetRef: "gpu-01", SymptomClass: "gpu_memory", Severity: "page",
		UserVisible: true, Firing: true, ObservedAt: observed,
		SourceTrust: domain.TrustUntrustedText, Labels: map[string]string{"kind": "gpu"},
		Metrics: map[string]any{"free_mb": 512.0},
	})
	if s.SourceTrust != domain.TrustAuthenticatedProbe {
		t.Fatalf("probe trust: %q", s.SourceTrust)
	}
	if s.Source != "gpu-probe" || s.TargetRef != "gpu-01" || s.SymptomClass != "gpu_memory" || s.Severity != "page" {
		t.Fatalf("unexpected probe signal: %#v", s)
	}
	if !s.UserVisible || !s.Firing || s.ObservedAt.Location() != time.UTC || s.Labels["kind"] != "gpu" {
		t.Fatalf("probe fields: %#v", s)
	}
	if len(s.RawPayload) != 0 {
		t.Fatal("probe must not pretend raw webhook payload")
	}
}

func TestAuthMiddlewareBearerAndHeader(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	h := AuthMiddleware("s3cr3t", next)
	cases := []struct {
		name, auth, token string
		status            int
	}{
		{"bearer", "Bearer s3cr3t", "", http.StatusNoContent},
		{"case-insensitive scheme", "bEaReR s3cr3t", "", http.StatusNoContent},
		{"custom header", "", "s3cr3t", http.StatusNoContent},
		{"wrong bearer", "Bearer nope", "", http.StatusUnauthorized},
		{"wrong custom", "", "nope", http.StatusUnauthorized},
		{"missing", "", "", http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/webhook", nil)
			if tc.auth != "" {
				r.Header.Set("Authorization", tc.auth)
			}
			if tc.token != "" {
				r.Header.Set("X-Aegis-Token", tc.token)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("status=%d want %d", w.Code, tc.status)
			}
		})
	}
}
