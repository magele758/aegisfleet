package app_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/magele758/aegisfleet/internal/app"
	"github.com/magele758/aegisfleet/internal/diagnose"
	"github.com/magele758/aegisfleet/internal/dispatch"
	"github.com/magele758/aegisfleet/internal/domain"
	"github.com/magele758/aegisfleet/internal/execute"
	"github.com/magele758/aegisfleet/internal/fsm"
)

func TestConsoleStaticRoutes(t *testing.T) {
	cp := openControlPlane(t, testConfig(t), app.WithDispatchers())
	handler := cp.Handler()
	tests := []struct {
		method, path, contentType, cache string
		status                           int
	}{
		{http.MethodGet, "/", "text/html; charset=utf-8", "no-store", http.StatusOK},
		{http.MethodHead, "/", "text/html; charset=utf-8", "no-store", http.StatusOK},
		{http.MethodGet, "/assets/styles.css", "text/css; charset=utf-8", "no-cache", http.StatusOK},
		{http.MethodGet, "/assets/app.js", "application/javascript; charset=utf-8", "no-cache", http.StatusOK},
		{http.MethodGet, "/assets/missing.js", "text/plain; charset=utf-8", "no-store", http.StatusNotFound},
		{http.MethodGet, "/unrecognized", "text/plain; charset=utf-8", "no-store", http.StatusNotFound},
		{http.MethodPost, "/", "text/plain; charset=utf-8", "no-store", http.StatusMethodNotAllowed},
	}
	for _, tc := range tests {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			rec := consoleRequest(handler, tc.method, tc.path, "", "", nil)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d", rec.Code, tc.status)
			}
			if rec.Header().Get("Content-Type") != tc.contentType || rec.Header().Get("Cache-Control") != tc.cache {
				t.Errorf("wrong content headers: %v", rec.Header())
			}
			for header, want := range map[string]string{
				"Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'",
				"X-Content-Type-Options":  "nosniff",
				"X-Frame-Options":         "DENY",
				"Referrer-Policy":         "no-referrer",
			} {
				if got := rec.Header().Get(header); got != want {
					t.Errorf("%s = %q, want %q", header, got, want)
				}
			}
			if tc.method == http.MethodHead && rec.Body.Len() != 0 {
				t.Errorf("HEAD response contains %d bytes", rec.Body.Len())
			}
			if tc.method == http.MethodGet && tc.path == "/" && !strings.Contains(rec.Body.String(), "AegisFleet") {
				t.Errorf("root response did not contain the console")
			}
		})
	}
}

func TestConsoleOverview(t *testing.T) {
	cfg := testConfig(t)
	cfg.Hosts[0] = domain.HostTargetCfg{
		Name: "console-host", SSHHost: "private-ssh.example.invalid",
		Role: "tailscale-linux-nodes", OS: "linux", HasGPU: true,
		SystemdUnits: []string{"sample.service"}, DockerNames: []string{"sample"},
		DiskWarnPercent: 91,
	}
	cfg.Clusters = []domain.K8sTargetCfg{{
		Name: "console-cluster", Kubeconfig: "/private/fixture-kube-config",
		Context: "read-only", Namespaces: []string{"apps"},
	}}
	cfg.Advisor = domain.AdvisorCfg{
		Enabled: true, Endpoint: "https://example.invalid/private-advisor",
		APIKeyEnv: "CONSOLE_FIXTURE_ADVISOR_KEY", Model: "example-model",
	}
	t.Setenv(cfg.Advisor.APIKeyEnv, "console-fixture-advisor-secret")
	cfg.Dispatch = domain.DispatchCfg{
		FeishuWebhookURL: "https://example.invalid/open-apis/bot/v2/hook/console-fixture-feishu-secret",
		PlannotatorDir:   t.TempDir(), PlannotatorEndpoint: "https://example.invalid/private-inbox",
	}
	cfg.Watchdog = domain.WatchdogCfg{SnitchURL: "https://example.invalid/private-snitch", IntervalSec: 79}
	cfg.PollIntervalSec = 65
	cp := openControlPlane(t, cfg, app.WithStartupOutboxDisabled())

	open := seedConsoleIncident(t, cp, "open", domain.RiskR1, domain.IncidentEvent{})
	closed := seedConsoleIncident(t, cp, "closed", domain.RiskR2, domain.IncidentEvent{})
	if _, err := cp.TakeoverIncident(t.Context(), closed.IncidentID, "operator"); err != nil {
		t.Fatal(err)
	}
	seedConsoleOutbox(t, cp, open.IncidentID, "overview-delivered")
	if err := cp.Store().MarkOutboxDelivered(t.Context(), "overview-delivered"); err != nil {
		t.Fatal(err)
	}
	seedConsoleOutbox(t, cp, closed.IncidentID, "overview-ambiguous")
	if err := cp.Store().MarkOutboxAmbiguous(t.Context(), "overview-ambiguous", "interrupted"); err != nil {
		t.Fatal(err)
	}

	rec := consoleRequest(cp.Handler(), http.MethodGet, "/api/v1/overview", "", "", nil)
	requireConsoleJSON(t, rec, http.StatusOK)
	requireNoRawText(t, rec.Body.String(), cfg.WebhookToken, cfg.Hosts[0].SSHHost, cfg.Clusters[0].Kubeconfig,
		cfg.Advisor.Endpoint, cfg.Advisor.APIKeyEnv, "console-fixture-advisor-secret",
		cfg.Dispatch.FeishuWebhookURL, cfg.Dispatch.PlannotatorDir, cfg.Dispatch.PlannotatorEndpoint,
		cfg.Watchdog.SnitchURL, cfg.DBPath, cfg.PolicyPath,
		`"webhook_token"`, `"snitch_url"`, `"api_key"`, `"api_key_env"`, `"feishu_webhook_url"`, `"ssh_host"`, `"kubeconfig"`)

	if strings.HasPrefix(app.DefaultVersion, "phase0") {
		t.Fatalf("app.DefaultVersion = %q, want non-phase0 default version", app.DefaultVersion)
	}
	overview := consoleJSON[map[string]json.RawMessage](t, rec)
	expect := map[string]string{
		"hub_id": `"e2e-hub"`, "version": fmt.Sprintf("%q", app.DefaultVersion), "ready": "true",
		"autonomy_ceiling": `"L1"`, "remediation_enabled": "false", "kill_switch_active": "false",
		"poll_interval_sec": "65", "auth_required": "true",
		"dispatch_channels": `["feishu","plannotator"]`,
	}
	for key, want := range expect {
		if got := string(overview[key]); got != want {
			t.Errorf("%s = %s, want %s", key, got, want)
		}
	}
	if len(overview["last_poll_at"]) == 0 || len(overview["uptime_seconds"]) == 0 {
		t.Errorf("overview missing runtime fields: %s", rec.Body)
	}
	assertConsoleObject(t, overview["advisor"], `{"enabled":true,"model":"example-model"}`)
	assertConsoleObject(t, overview["watchdog"], `{"snitch_configured":true,"interval_sec":79}`)
	assertConsoleObject(t, overview["outbox_counts"], `{"total":2,"pending":0,"sending":0,"delivered":1,"failed":0,"ambiguous_sent":1}`)
	assertConsoleObject(t, overview["hosts"], `[{"name":"console-host","role":"tailscale-linux-nodes","os":"linux","has_gpu":true,"systemd_units":["sample.service"],"docker_names":["sample"],"launchd_labels":[],"disk_warn_percent":91}]`)
	assertConsoleObject(t, overview["clusters"], `[{"name":"console-cluster","context":"read-only","namespaces":["apps"]}]`)
	counts := consoleJSONValue[struct {
		Total   int            `json:"total"`
		Open    int            `json:"open"`
		ByState map[string]int `json:"by_state"`
		ByRisk  map[string]int `json:"by_risk"`
	}](t, overview["incident_counts"])
	if counts.Total != 2 || counts.Open != 1 || counts.ByState["DETECTED"] != 1 ||
		counts.ByState["ESCALATED"] != 1 || counts.ByRisk["R1"] != 1 || counts.ByRisk["R2"] != 1 {
		t.Errorf("incident counts = %+v", counts)
	}
}

func TestConsoleIncidentQueries(t *testing.T) {
	cfg := testConfig(t)
	probe := &targetProbe{plane: domain.PlaneHost, target: hostTarget, facts: []domain.EvidenceFact{
		{FactID: "unit", Field: "evidence.systemd.unitState", Value: "failed", SourceTrust: domain.TrustAuthenticatedProbe},
	}}
	cp := openControlPlane(t, cfg, app.WithHostAdapter(probe), app.WithDispatchers())
	handler := cp.Handler()
	get := func(path string, status int) *httptest.ResponseRecorder {
		t.Helper()
		rec := consoleRequest(handler, http.MethodGet, path, "", "", nil)
		requireConsoleJSON(t, rec, status)
		return rec
	}
	if rec := get("/api/v1/incidents", http.StatusOK); strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("empty incident list = %s", rec.Body)
	}
	get("/api/v1/incidents?open-only=maybe", http.StatusBadRequest)

	alert := postAlert(t, handler, cfg.WebhookToken, "beszel", hostAlert)
	path := "/api/v1/incidents/" + alert.IncidentID
	if got := consoleJSON[domain.Incident](t, get(path, http.StatusOK)); got.IncidentID != alert.IncidentID || got.State != domain.StateProposed {
		t.Errorf("incident detail = %+v", got)
	}
	card := get(path+"/card", http.StatusOK)
	requireNoRawText(t, card.Body.String(), "BESZEL_RAW_SUMMARY")
	if got := consoleJSON[domain.IncidentCard](t, card); got.IncidentID != alert.IncidentID || got.Summary == "" || len(got.Hypotheses) == 0 {
		t.Errorf("incident card = %+v", got)
	}
	closed := seedConsoleIncident(t, cp, "closed", domain.RiskR1, domain.IncidentEvent{})
	if _, err := cp.TakeoverIncident(t.Context(), closed.IncidentID, "operator"); err != nil {
		t.Fatal(err)
	}
	if got := consoleJSON[[]domain.Incident](t, get("/api/v1/incidents?open-only=true", http.StatusOK)); len(got) != 1 || got[0].IncidentID != alert.IncidentID {
		t.Errorf("open-only = %+v", got)
	}
	if got := consoleJSON[[]domain.Incident](t, get("/api/v1/incidents?open-only=false", http.StatusOK)); len(got) != 2 {
		t.Errorf("all incidents = %+v", got)
	}
	for _, suffix := range []string{"", "/card", "/events"} {
		get("/api/v1/incidents/missing"+suffix, http.StatusNotFound)
	}
}

func TestConsoleEventTimeline(t *testing.T) {
	cp := openControlPlane(t, testConfig(t), app.WithDispatchers())
	ts := time.Date(2026, time.December, 18, 8, 0, 0, 0, time.UTC)
	snapshot := "snap://sha256/" + strings.Repeat("a", 64)
	metadataURL := "https://example.invalid/hook/timeline-credential"
	inc := seedConsoleIncident(t, cp, "timeline", domain.RiskR1, domain.IncidentEvent{
		Actor: "correlator", Timestamp: ts, EventType: "opened", PayloadJSON: `{"raw":"TIMELINE_RAW_PAYLOAD"}`,
	})
	if _, err := cp.Store().Transition(t.Context(), inc.IncidentID, domain.StateCorrelated, "operator "+metadataURL,
		"correlated", domain.DispatchHumanTicket, []domain.ReasonCode{domain.ReasonAutonomyTooLow}, snapshot,
		map[string]string{"raw": "TIMELINE_TRANSITION_PAYLOAD"}); err != nil {
		t.Fatal(err)
	}

	rec := consoleRequest(cp.Handler(), http.MethodGet, "/api/v1/incidents/"+inc.IncidentID+"/events", "", "", nil)
	requireConsoleJSON(t, rec, http.StatusOK)
	requireNoRawText(t, rec.Body.String(), "TIMELINE_RAW_PAYLOAD", "TIMELINE_TRANSITION_PAYLOAD", `"payload_json"`, "timeline-credential", metadataURL)
	events := consoleJSON[[]json.RawMessage](t, rec)
	if len(events) != 2 {
		t.Fatalf("events = %s", rec.Body)
	}
	assertConsoleObject(t, events[0],
		`{"seq":1,"ts":"2026-12-18T08:00:00Z","from_state":"","to_state":"DETECTED","actor":"correlator","event_type":"opened","dispatch_target":"","reason_codes":[],"snapshot_ref":""}`)
	second := consoleJSONValue[map[string]json.RawMessage](t, events[1])
	if string(second["seq"]) != "2" || string(second["from_state"]) != `"DETECTED"` ||
		string(second["to_state"]) != `"CORRELATED"` || string(second["dispatch_target"]) != `"HUMAN_TICKET"` ||
		!strings.Contains(string(second["actor"]), "operator") ||
		string(second["snapshot_ref"]) != `"`+snapshot+`"` || string(second["reason_codes"]) != `["AUTONOMY_TOO_LOW"]` {
		t.Errorf("second event = %s", events[1])
	}
}

func TestConsoleOutbox(t *testing.T) {
	for _, storage := range []string{"file", "memory"} {
		t.Run(storage, func(t *testing.T) {
			cfg := testConfig(t)
			if storage == "memory" {
				cfg.DBPath = ":memory:"
			}
			testConsoleOutbox(t, cfg)
		})
	}
}

func testConsoleOutbox(t *testing.T, cfg domain.AegisConfig) {
	t.Helper()
	cp := openControlPlane(t, cfg, app.WithDispatchers())
	handler := cp.Handler()
	rec := consoleRequest(handler, http.MethodGet, "/api/v1/outbox", "", "", nil)
	requireConsoleJSON(t, rec, http.StatusOK)
	if strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("empty outbox = %s", rec.Body)
	}

	openedAt := time.Date(2026, time.December, 18, 8, 0, 0, 0, time.UTC)
	inc := seedConsoleIncident(t, cp, "outbox", domain.RiskR1, domain.IncidentEvent{Timestamp: openedAt})
	key := inc.IncidentID + ":000000000001:feishu"
	seedConsoleOutbox(t, cp, inc.IncidentID, "obx-pending")
	seedConsoleOutbox(t, cp, inc.IncidentID, key)
	firstURL := "https://example.invalid/open-apis/bot/v2/hook/outbox-secret?token=also-secret"
	secondURL := "http://second.invalid/hook/second-secret"
	if err := cp.Store().MarkOutboxFailed(t.Context(), key,
		"delivery failed for \""+firstURL+"\" (retry through "+secondURL+"): deadline exceeded"); err != nil {
		t.Fatal(err)
	}

	rec = consoleRequest(handler, http.MethodGet, "/api/v1/outbox?limit=100", "", "", nil)
	requireConsoleJSON(t, rec, http.StatusOK)
	requireNoRawText(t, rec.Body.String(), `"payload_json"`, "OUTBOX_RAW_PAYLOAD",
		"outbox-secret", "also-secret", "second-secret", firstURL, secondURL)
	results := consoleJSON[[]struct {
		Key        string     `json:"outbox_key"`
		IncidentID string     `json:"incident_id"`
		Channel    string     `json:"channel"`
		State      string     `json:"delivery_state"`
		Attempts   int        `json:"attempts"`
		LastError  string     `json:"last_error"`
		CreatedAt  *time.Time `json:"created_at"`
		UpdatedAt  time.Time  `json:"updated_at"`
	}](t, rec)
	if len(results) != 2 {
		t.Fatalf("outbox = %s", rec.Body)
	}
	failed := results[0]
	if failed.Key != key || failed.IncidentID != inc.IncidentID || failed.Channel != "feishu" ||
		failed.Attempts != 1 || failed.State != "failed" || failed.UpdatedAt.IsZero() ||
		failed.CreatedAt == nil || !failed.CreatedAt.Equal(openedAt) ||
		!strings.Contains(failed.LastError, "deadline exceeded") {
		t.Errorf("failed outbox entry = %+v", failed)
	}
	if legacy := results[1]; legacy.Key != "obx-pending" || legacy.CreatedAt != nil || legacy.LastError != "" {
		t.Errorf("legacy outbox entry = %+v", legacy)
	}
	rec = consoleRequest(handler, http.MethodGet, "/api/v1/outbox?limit=1", "", "", nil)
	requireConsoleJSON(t, rec, http.StatusOK)
	if got := consoleJSON[[]json.RawMessage](t, rec); len(got) != 1 {
		t.Errorf("limited outbox length = %d", len(got))
	}
	for _, query := range []string{"/api/v1/outbox?limit=0", "/api/v1/outbox?limit=-5", "/api/v1/outbox?limit=999"} {
		rec = consoleRequest(handler, http.MethodGet, query, "", "", nil)
		requireConsoleJSON(t, rec, http.StatusOK)
		if got := consoleJSON[[]json.RawMessage](t, rec); len(got) != 2 {
			t.Errorf("%s length = %d, want 2", query, len(got))
		}
	}
	rec = consoleRequest(handler, http.MethodGet, "/api/v1/outbox?limit=ten", "", "", nil)
	requireConsoleJSON(t, rec, http.StatusBadRequest)
}

func TestConsoleMutationGuard(t *testing.T) {
	tests := []struct {
		name, remote, header, value, contentType string
		token                                    bool
		status                                   int
	}{
		{name: "missing CSRF header", remote: "127.0.0.1:5000", status: http.StatusForbidden},
		{name: "incorrect CSRF marker", remote: "127.0.0.1:5000", header: "X-Aegis-Console", value: "0", status: http.StatusForbidden},
		{name: "form URL encoded", remote: "127.0.0.1:5000", header: "X-Aegis-Console", value: "1", contentType: "application/x-www-form-urlencoded", status: http.StatusForbidden},
		{name: "form multipart", remote: "127.0.0.1:5000", header: "X-Aegis-Console", value: "1", contentType: "multipart/form-data; boundary=sample", status: http.StatusForbidden},
		{name: "form plain text with valid token", remote: "127.0.0.1:5000", header: "X-Aegis-Token", value: "e2e-webhook-token", contentType: "text/plain; charset=UTF-8", token: true, status: http.StatusForbidden},
		{name: "non-loopback", remote: "192.0.2.20:5000", header: "X-Aegis-Console", value: "1", status: http.StatusForbidden},
		{name: "malformed remote address", remote: "invalid:5000", header: "X-Aegis-Console", value: "1", status: http.StatusForbidden},
		{name: "configured token cannot be bypassed on loopback", remote: "127.0.0.1:5000", header: "X-Aegis-Console", value: "1", token: true, status: http.StatusUnauthorized},
		{name: "invalid token", remote: "192.0.2.20:5000", header: "X-Aegis-Token", value: "incorrect", token: true, status: http.StatusUnauthorized},
		{name: "malformed Bearer credentials", remote: "192.0.2.20:5000", header: "Authorization", value: "Basic e2e-webhook-token", token: true, status: http.StatusUnauthorized},
	}
	cfg := testConfig(t)
	withToken := openControlPlane(t, cfg, app.WithDispatchers()).Handler()
	cfg.DBPath, cfg.WebhookToken = ":memory:", ""
	withoutToken := openControlPlane(t, cfg, app.WithDispatchers()).Handler()

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			handler := withoutToken
			host := "127.0.0.1:8787"
			if tc.token {
				handler = withToken
				host = ""
			}
			headers := map[string]string{
				"X-Forwarded-For": "127.0.0.1",
				"Content-Type":    "application/json",
			}
			if tc.header != "" {
				headers[tc.header] = tc.value
			}
			if tc.contentType != "" {
				headers["Content-Type"] = tc.contentType
			}
			for _, path := range []string{
				"/api/v1/incidents/missing/ack",
				"/api/v1/incidents/missing/takeover",
				"/api/v1/incidents/missing/dismiss",
				"/api/v1/incidents/missing/approve",
				"/api/v1/incidents/missing/reject",
				"/api/v1/kill-switch",
				"/api/v1/runbooks/missing/unlock",
				"/api/v1/probe",
			} {
				t.Run(path, func(t *testing.T) {
					rec := consoleRequestWithHost(handler, http.MethodPost, path, host, tc.remote, `{"actor":"operator"}`, headers)
					requireConsoleJSON(t, rec, tc.status)
				})
			}
		})
	}
}

func TestConsoleHumanActions(t *testing.T) {
	cfg := testConfig(t)
	probe := &targetProbe{plane: domain.PlaneHost, target: hostTarget, facts: []domain.EvidenceFact{
		{FactID: "unit", Field: "evidence.systemd.unitState", Value: "failed", SourceTrust: domain.TrustAuthenticatedProbe},
	}}
	cp := openControlPlane(t, cfg, app.WithHostAdapter(probe), app.WithDispatchers())
	handler := cp.Handler()
	alert := postAlert(t, handler, cfg.WebhookToken, "beszel", hostAlert)
	path := "/api/v1/incidents/" + alert.IncidentID
	post := func(path, body, header, value string, status int) *httptest.ResponseRecorder {
		t.Helper()
		rec := consoleRequest(handler, http.MethodPost, path, "192.0.2.20:5000", body,
			map[string]string{header: value, "Content-Type": "application/json"})
		requireConsoleJSON(t, rec, status)
		return rec
	}
	before := len(incidentEvents(t, cp, alert.IncidentID))
	for _, body := range []string{`{}`, `{"actor":" "}`, `{"actor":"operator","extra":true}`, `{"actor":"operator"}{}`} {
		post(path+"/ack", body, "Authorization", "Bearer "+cfg.WebhookToken, http.StatusBadRequest)
	}
	if got := len(incidentEvents(t, cp, alert.IncidentID)); got != before {
		t.Fatalf("malformed commands changed the timeline from %d to %d events", before, got)
	}
	ack := post(path+"/ack", `{"actor":" operator "}`, "Authorization", "Bearer "+cfg.WebhookToken, http.StatusOK)
	if got := consoleJSON[domain.Incident](t, ack); got.IncidentID != alert.IncidentID || got.State != alert.State {
		t.Errorf("ack response = %+v", got)
	}
	events := incidentEvents(t, cp, alert.IncidentID)
	if !slices.ContainsFunc(events, func(e domain.IncidentEvent) bool {
		return e.Actor == "operator" && strings.Contains(e.PayloadJSON, `"operation":"ack"`)
	}) {
		t.Errorf("ack event not persisted: %+v", events)
	}

	takeover := post(path+"/takeover", `{"actor":"operator"}`, "X-Aegis-Token", cfg.WebhookToken, http.StatusOK)
	if got := consoleJSON[domain.Incident](t, takeover); got.State != domain.StateEscalated || got.IncidentID != alert.IncidentID {
		t.Errorf("takeover response = %+v", got)
	}
	post(path+"/ack", `{"actor":"operator"}`, "X-Aegis-Token", cfg.WebhookToken, http.StatusConflict)
	post("/api/v1/incidents/missing/ack", `{"actor":"operator"}`, "X-Aegis-Token", cfg.WebhookToken, http.StatusNotFound)

	unverified := post(path+"/dismiss", `{"actor":"operator"}`, "X-Aegis-Token", cfg.WebhookToken, http.StatusConflict)
	if got := consoleJSON[domain.Incident](t, unverified); got.State != domain.StateEscalated || got.IncidentID == "" {
		t.Errorf("unverified dismiss response = %+v", got)
	}
	probe.facts = []domain.EvidenceFact{{FactID: "health", Field: "probe.healthz", Value: "ok", SourceTrust: domain.TrustAuthenticatedProbe}}
	if got := consoleJSON[domain.Incident](t, post(path+"/dismiss", `{"actor":"operator"}`,
		"X-Aegis-Token", cfg.WebhookToken, http.StatusOK)); got.State != domain.StateResolved {
		t.Errorf("verified dismiss response = %+v", got)
	}
}

func TestConsoleProbe(t *testing.T) {
	cfg := testConfig(t)
	cfg.WebhookToken = ""
	cfg.Clusters = []domain.K8sTargetCfg{{Name: "example-cluster", Namespaces: []string{"app"}}}
	host := &targetProbe{plane: domain.PlaneHost, target: hostTarget, raw: []byte("RAW_HOST_SNAPSHOT"),
		facts: []domain.EvidenceFact{{FactID: "unit", Field: "evidence.systemd.unitState", Value: "failed", SourceTrust: domain.TrustAuthenticatedProbe}}}
	cluster := &consoleFailedProbe{targetProbe: targetProbe{plane: domain.PlaneK8s, target: "example-cluster"}}
	cp := openControlPlane(t, cfg, app.WithHostAdapter(host), app.WithK8sAdapter(cluster), app.WithDispatchers())
	handler := cp.Handler()
	headers := map[string]string{"X-Aegis-Console": "1"}
	for _, body := range []string{`{"target_ref":"unconfigured"}`, `null`, `{`, `{} {}`} {
		rec := consoleRequestWithHost(handler, http.MethodPost, "/api/v1/probe", "127.0.0.1:8787", "127.0.0.1:5000", body, headers)
		requireConsoleJSON(t, rec, http.StatusBadRequest)
	}

	for _, tc := range []struct{ host, remote, body string }{
		{"127.0.0.1:8787", "127.0.0.1:5000", ""},
		{"[::1]:8787", "[::1]:5000", `{}`},
	} {
		rec := consoleRequestWithHost(handler, http.MethodPost, "/api/v1/probe", tc.host, tc.remote, tc.body, headers)
		requireConsoleJSON(t, rec, http.StatusOK)
		requireNoRawText(t, rec.Body.String(), "RAW_HOST_SNAPSHOT", "RAW_KUBECONFIG_ERROR", "/private/fixture-kube-config")
		result := consoleJSON[struct {
			CheckedAt time.Time `json:"checked_at"`
			Targets   []struct {
				Plane      domain.Plane `json:"plane"`
				Ref        string       `json:"target_ref"`
				Health     string       `json:"health"`
				FactsCount int          `json:"facts_count"`
				Error      string       `json:"error"`
			} `json:"targets"`
		}](t, rec)
		if result.CheckedAt.IsZero() || len(result.Targets) != 2 {
			t.Fatalf("probe response = %s", rec.Body)
		}
		h, k := result.Targets[0], result.Targets[1]
		if h.Plane != domain.PlaneHost || !strings.HasSuffix(h.Ref, hostTarget) || h.Health != "degraded" || h.FactsCount != 1 || h.Error != "" {
			t.Errorf("host probe = %+v", h)
		}
		if k.Plane != domain.PlaneK8s || !strings.HasSuffix(k.Ref, "example-cluster") || k.Health != "unknown" || k.FactsCount != 0 || k.Error == "" {
			t.Errorf("cluster probe = %+v", k)
		}
	}
	if host.reads.Load() != 2 || cluster.reads.Load() != 4 || host.writes.Load() != 0 || cluster.writes.Load() != 0 {
		t.Errorf("unexpected probe calls: host %d read/%d invalid, cluster %d read/%d invalid",
			host.reads.Load(), host.writes.Load(), cluster.reads.Load(), cluster.writes.Load())
	}
	for _, path := range []string{"/api/v1/incidents", "/api/v1/outbox"} {
		rec := consoleRequestWithHost(handler, http.MethodGet, path, "127.0.0.1:8787", "127.0.0.1:5000", "", nil)
		requireConsoleJSON(t, rec, http.StatusOK)
		if strings.TrimSpace(rec.Body.String()) != "[]" {
			t.Errorf("read-only probe created data at %s: %s", path, rec.Body)
		}
	}
}

func TestConsoleGuardrailsAndRunbooksAPI(t *testing.T) {
	now := time.Date(2026, time.December, 20, 10, 0, 0, 0, time.UTC)
	cfg := testConfig(t)
	cfg.Remediation = domain.RemediationCfg{
		Enabled:     true,
		RunbooksDir: filepath.Join("..", "..", "runbooks"),
	}

	seedStore, err := fsm.Open(cfg.DBPath, cfg.HubID)
	if err != nil {
		t.Fatal(err)
	}
	if err := seedStore.SaveGuardrailState(t.Context(), domain.GuardrailSnapshot{
		FleetKill: domain.KillSwitchClear,
		RunbookLocks: map[string]domain.RunbookLockRec{
			"stateless-systemd-restart": {
				Consecutive: 2,
				Rollbacks:   []time.Time{now.Add(-2 * time.Hour), now.Add(-1 * time.Hour)},
				Locked:      true,
			},
		},
		UpdatedAt: now,
	}); err != nil {
		_ = seedStore.Close()
		t.Fatal(err)
	}
	if err := seedStore.Close(); err != nil {
		t.Fatal(err)
	}

	cp := openControlPlane(t, cfg, app.WithDispatchers(), app.WithNow(func() time.Time { return now }))
	handler := cp.Handler()
	authHeaders := map[string]string{
		"X-Aegis-Token": cfg.WebhookToken,
		"Content-Type":  "application/json",
	}
	get := func(path string, status int) *httptest.ResponseRecorder {
		t.Helper()
		rec := consoleRequest(handler, http.MethodGet, path, "", "", nil)
		requireConsoleJSON(t, rec, status)
		return rec
	}
	post := func(path, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		rec := consoleRequest(handler, http.MethodPost, path, "192.0.2.20:5000", body, authHeaders)
		requireConsoleJSON(t, rec, status)
		return rec
	}
	assertOverviewKillSwitch := func(want string) {
		t.Helper()
		overview := consoleJSON[map[string]json.RawMessage](t, get("/api/v1/overview", http.StatusOK))
		if got := string(overview["remediation_enabled"]); got != "true" {
			t.Errorf("overview.remediation_enabled = %s, want true", got)
		}
		if got := string(overview["kill_switch_active"]); got != want {
			t.Errorf("overview.kill_switch_active = %s, want %s", got, want)
		}
	}

	guardrails := consoleJSON[app.GuardrailsStatus](t, get("/api/v1/guardrails", http.StatusOK))
	if !guardrails.RemediationEnabled || guardrails.KillSwitch.Active || guardrails.KillSwitch.Fleet != domain.KillSwitchClear ||
		len(guardrails.KillSwitch.Planes) != 0 || len(guardrails.KillSwitch.Targets) != 0 ||
		guardrails.Breakers == nil || guardrails.Cooldowns == nil {
		t.Fatalf("initial guardrails = %+v", guardrails)
	}
	if lock := guardrails.RunbookLocks["stateless-systemd-restart"]; !lock.Locked || lock.Consecutive != 2 || len(lock.Rollbacks) != 2 {
		t.Fatalf("initial runbook lock = %+v", lock)
	}
	assertOverviewKillSwitch("false")

	runbooks := consoleJSON[[]app.RunbookStatus](t, get("/api/v1/runbooks", http.StatusOK))
	idx := slices.IndexFunc(runbooks, func(rb app.RunbookStatus) bool {
		return rb.RunbookID == "stateless-systemd-restart"
	})
	if idx < 0 {
		t.Fatalf("runbooks missing stateless-systemd-restart: %+v", runbooks)
	}
	if rb := runbooks[idx]; rb.Version != "1.0.0" || rb.Plane != domain.PlaneHost || rb.Risk != domain.RiskR1 ||
		!rb.Enabled || !rb.L3Locked || rb.ConsecutiveFail != 2 || rb.Rollbacks24h != 2 || rb.Lock == nil || !rb.Lock.Locked {
		t.Errorf("locked runbook status = %+v", rb)
	}

	for _, body := range []string{
		`{}`,
		`{"scope":"fleet","state":"fleet","actor":" "}`,
		`{"scope":"fleet","state":"fleet","actor":"operator","extra":true}`,
		`{"scope":"fleet","state":"fleet","actor":"operator"}{}`,
		`{"scope":"invalid","state":"fleet","actor":"operator"}`,
		`{"scope":"fleet","target":"linux-edge","state":"fleet","actor":"operator"}`,
		`{"scope":"plane","target":"invalid","state":"plane","actor":"operator"}`,
		`{"scope":"target","target":"","state":"target","actor":"operator"}`,
		`{"scope":"fleet","state":"bogus","actor":"operator"}`,
	} {
		post("/api/v1/kill-switch", body, http.StatusBadRequest)
	}
	assertOverviewKillSwitch("false")

	// Fleet kill switch set & clear.
	ks := consoleJSON[app.GuardrailsStatus](t, post("/api/v1/kill-switch", `{"scope":"fleet","state":"fleet","actor":"operator"}`, http.StatusOK))
	if !ks.KillSwitch.Active || ks.KillSwitch.Fleet != domain.KillSwitchFleet {
		t.Fatalf("fleet kill-switch set = %+v", ks.KillSwitch)
	}
	assertOverviewKillSwitch("true")

	ks = consoleJSON[app.GuardrailsStatus](t, post("/api/v1/kill-switch", `{"scope":"fleet","state":"clear","actor":"operator"}`, http.StatusOK))
	if ks.KillSwitch.Active || ks.KillSwitch.Fleet != domain.KillSwitchClear {
		t.Fatalf("fleet kill-switch clear = %+v", ks.KillSwitch)
	}
	assertOverviewKillSwitch("false")

	// Plane kill switch set & clear.
	ks = consoleJSON[app.GuardrailsStatus](t, post("/api/v1/kill-switch", `{"scope":"plane","target":"host","state":"plane","actor":"operator"}`, http.StatusOK))
	if !ks.KillSwitch.Active || ks.KillSwitch.Planes["host"] != domain.KillSwitchPlane {
		t.Fatalf("plane kill-switch set = %+v", ks.KillSwitch)
	}
	assertOverviewKillSwitch("true")

	ks = consoleJSON[app.GuardrailsStatus](t, post("/api/v1/kill-switch", `{"scope":"plane","target":"host","state":"clear","actor":"operator"}`, http.StatusOK))
	if ks.KillSwitch.Active || len(ks.KillSwitch.Planes) != 0 {
		t.Fatalf("plane kill-switch clear = %+v", ks.KillSwitch)
	}
	assertOverviewKillSwitch("false")

	// Target kill switch set & clear.
	ks = consoleJSON[app.GuardrailsStatus](t, post("/api/v1/kill-switch", `{"scope":"target","target":"linux-edge","state":"target","actor":"operator"}`, http.StatusOK))
	if !ks.KillSwitch.Active || ks.KillSwitch.Targets["linux-edge"] != domain.KillSwitchTarget {
		t.Fatalf("target kill-switch set = %+v", ks.KillSwitch)
	}
	assertOverviewKillSwitch("true")

	ks = consoleJSON[app.GuardrailsStatus](t, post("/api/v1/kill-switch", `{"scope":"target","target":"linux-edge","state":"clear","actor":"operator"}`, http.StatusOK))
	if ks.KillSwitch.Active || len(ks.KillSwitch.Targets) != 0 {
		t.Fatalf("target kill-switch clear = %+v", ks.KillSwitch)
	}
	assertOverviewKillSwitch("false")

	// Runbook L3 unlock validation, 404, and unlock transition.
	for _, body := range []string{
		`{}`,
		`{"actor":" "}`,
		`{"actor":"operator","extra":true}`,
		`{"actor":"operator"}{}`,
	} {
		post("/api/v1/runbooks/stateless-systemd-restart/unlock", body, http.StatusBadRequest)
	}
	post("/api/v1/runbooks/unknown-runbook/unlock", `{"actor":"operator"}`, http.StatusNotFound)

	unlocked := consoleJSON[app.GuardrailsStatus](t, post("/api/v1/runbooks/stateless-systemd-restart/unlock", `{"actor":"operator"}`, http.StatusOK))
	if lock := unlocked.RunbookLocks["stateless-systemd-restart"]; lock.Locked || lock.Consecutive != 0 || len(lock.Rollbacks) != 0 {
		t.Fatalf("unlocked runbook lock = %+v", lock)
	}
	if i := slices.IndexFunc(unlocked.Runbooks, func(rb app.RunbookStatus) bool {
		return rb.RunbookID == "stateless-systemd-restart"
	}); i < 0 || unlocked.Runbooks[i].L3Locked || unlocked.Runbooks[i].ConsecutiveFail != 0 || unlocked.Runbooks[i].Rollbacks24h != 0 {
		t.Fatalf("guardrails.runbooks after unlock = %+v", unlocked.Runbooks)
	}
	afterRunbooks := consoleJSON[[]app.RunbookStatus](t, get("/api/v1/runbooks", http.StatusOK))
	idx = slices.IndexFunc(afterRunbooks, func(rb app.RunbookStatus) bool {
		return rb.RunbookID == "stateless-systemd-restart"
	})
	if idx < 0 || afterRunbooks[idx].L3Locked || afterRunbooks[idx].ConsecutiveFail != 0 || afterRunbooks[idx].Rollbacks24h != 0 {
		t.Fatalf("runbooks after unlock = %+v", afterRunbooks)
	}
}

func TestConsoleApprovalAndDeepLinkCard(t *testing.T) {
	const secondHost = "linux-edge-2"
	const secondAlert = `{"status":"firing","severity":"critical","target_ref":"linux-edge-2","symptom_class":"systemd-worker-failed","summary":"BESZEL_RAW_SUMMARY systemd worker stuck"}`

	cfg := testConfig(t)
	cfg.ConsoleBaseURL = "https://console.example.invalid"
	cfg.Hosts = []domain.HostTargetCfg{
		{
			Name: hostTarget, SSHHost: hostTarget, Role: "tailscale-linux-nodes", OS: "linux",
			SystemdUnits: []string{"aegis-sample.service"},
		},
		{
			Name: secondHost, SSHHost: secondHost, Role: "tailscale-linux-nodes", OS: "linux",
			SystemdUnits: []string{"aegis-sample.service"},
		},
	}
	cfg.Remediation = domain.RemediationCfg{
		Enabled:     true,
		RunbooksDir: filepath.Join("..", "..", "runbooks"),
		Allowlists: []domain.TargetRunbookAllowlist{
			{
				TargetRef:      hostTarget,
				RunbookID:      "stateless-systemd-restart",
				RunbookVersion: "1.0.0",
				MaxAutonomy:    domain.AutonomyL2,
			},
			{
				TargetRef:      secondHost,
				RunbookID:      "stateless-systemd-restart",
				RunbookVersion: "1.0.0",
				MaxAutonomy:    domain.AutonomyL2,
			},
		},
	}

	probe := newConsoleApprovalProbe()
	mutator := &consoleStubMutator{
		digest: "sha256:" + strings.Repeat("b", 64),
		probe:  probe,
	}
	cp := openControlPlane(t, cfg,
		app.WithHostAdapter(probe),
		app.WithHostMutator(mutator),
		app.WithExecutorConfig(execute.Config{
			VerifyWindowR1:     time.Millisecond,
			VerifyPollInterval: time.Millisecond,
			Sleep:              func(context.Context, time.Duration) error { return nil },
		}),
		app.WithDispatchers(),
	)
	handler := cp.Handler()
	authHeaders := map[string]string{
		"X-Aegis-Token": cfg.WebhookToken,
		"Content-Type":  "application/json",
	}
	post := func(path, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		rec := consoleRequest(handler, http.MethodPost, path, "192.0.2.20:5000", body, authHeaders)
		requireConsoleJSON(t, rec, status)
		return rec
	}

	inc := postAlert(t, handler, cfg.WebhookToken, "beszel", hostAlert)
	if inc.State != domain.StateAwaitingApproval {
		t.Fatalf("incident state = %s, want %s", inc.State, domain.StateAwaitingApproval)
	}

	cardRec := consoleRequest(handler, http.MethodGet, "/api/v1/incidents/"+inc.IncidentID+"/card", "", "", nil)
	requireConsoleJSON(t, cardRec, http.StatusOK)
	requireNoRawText(t, cardRec.Body.String(), "BESZEL_RAW_SUMMARY")
	card := consoleJSON[domain.IncidentCard](t, cardRec)
	wantURL := "https://console.example.invalid/?incident=" + inc.IncidentID
	if card.ConsoleURL != wantURL || !strings.Contains(card.ConsoleURL, "?incident="+inc.IncidentID) {
		t.Errorf("card.ConsoleURL = %q, want %q", card.ConsoleURL, wantURL)
	}
	if card.RunbookID != "stateless-systemd-restart" || card.RunbookVersion != "1.0.0" {
		t.Errorf("card runbook = %s@%s, want stateless-systemd-restart@1.0.0", card.RunbookID, card.RunbookVersion)
	}
	if card.Approval == nil || card.Approval.TicketID == "" ||
		card.Approval.RunbookID != "stateless-systemd-restart" ||
		card.Approval.RunbookVersion != "1.0.0" ||
		card.Approval.DryRunDigest != mutator.digest ||
		card.Approval.ActionKind != domain.ActionRestartAllowlistedUnit ||
		card.Approval.ExpiresAt.IsZero() ||
		card.Approval.Decision != "" {
		t.Fatalf("card.Approval = %+v", card.Approval)
	}

	// Strict JSON validation on /approve and /reject.
	path := "/api/v1/incidents/" + inc.IncidentID
	for _, action := range []string{"/approve", "/reject"} {
		for _, body := range []string{
			`{}`,
			`{"actor":"   "}`,
			`{"actor":"operator","unknown":true}`,
			`{"actor":"operator"}{}`,
		} {
			post(path+action, body, http.StatusBadRequest)
		}
	}
	if current, err := cp.GetIncident(t.Context(), inc.IncidentID); err != nil || current.State != domain.StateAwaitingApproval {
		t.Fatalf("malformed approve/reject mutated incident: %+v, %v", current, err)
	}

	// Missing incident -> 404.
	post("/api/v1/incidents/missing/approve", `{"actor":"operator"}`, http.StatusNotFound)
	post("/api/v1/incidents/missing/reject", `{"actor":"operator","reason":"not found"}`, http.StatusNotFound)

	// Wrong state (DETECTED) -> 409.
	wrongState := seedConsoleIncident(t, cp, "wrong-state", domain.RiskR1, domain.IncidentEvent{})
	post("/api/v1/incidents/"+wrongState.IncidentID+"/approve", `{"actor":"operator"}`, http.StatusConflict)
	post("/api/v1/incidents/"+wrongState.IncidentID+"/reject", `{"actor":"operator","reason":"wrong state"}`, http.StatusConflict)

	// Valid approval executes and resolves; subsequent approve/reject return 409.
	approved := consoleJSON[domain.Incident](t, post(path+"/approve",
		`{"actor":" operator ","ticket_id":"`+card.Approval.TicketID+`"}`, http.StatusOK))
	if approved.IncidentID != inc.IncidentID || approved.State != domain.StateResolved {
		t.Fatalf("approved incident = %+v, want RESOLVED", approved)
	}
	post(path+"/approve", `{"actor":"operator"}`, http.StatusConflict)
	post(path+"/reject", `{"actor":"operator","reason":"already resolved"}`, http.StatusConflict)

	// Valid rejection escalates and marks approval summary rejected; subsequent approve/reject return 409.
	inc2 := postAlert(t, handler, cfg.WebhookToken, "beszel", secondAlert)
	if inc2.State != domain.StateAwaitingApproval {
		t.Fatalf("second incident state = %s, want %s", inc2.State, domain.StateAwaitingApproval)
	}
	card2Rec := consoleRequest(handler, http.MethodGet, "/api/v1/incidents/"+inc2.IncidentID+"/card", "", "", nil)
	requireConsoleJSON(t, card2Rec, http.StatusOK)
	card2 := consoleJSON[domain.IncidentCard](t, card2Rec)
	if !strings.Contains(card2.ConsoleURL, "?incident="+inc2.IncidentID) || card2.Approval == nil || card2.RunbookVersion != "1.0.0" {
		t.Fatalf("second incident card = %+v", card2)
	}
	path2 := "/api/v1/incidents/" + inc2.IncidentID
	rejected := consoleJSON[domain.Incident](t, post(path2+"/reject",
		`{"actor":"operator","ticket_id":"`+card2.Approval.TicketID+`","reason":"maintenance window"}`, http.StatusOK))
	if rejected.IncidentID != inc2.IncidentID || rejected.State != domain.StateEscalated {
		t.Fatalf("rejected incident = %+v, want ESCALATED", rejected)
	}
	card2AfterRec := consoleRequest(handler, http.MethodGet, path2+"/card", "", "", nil)
	requireConsoleJSON(t, card2AfterRec, http.StatusOK)
	card2After := consoleJSON[domain.IncidentCard](t, card2AfterRec)
	if card2After.Approval == nil || card2After.Approval.Decision != "rejected" {
		t.Errorf("card after rejection = %+v", card2After.Approval)
	}
	post(path2+"/approve", `{"actor":"operator"}`, http.StatusConflict)
	post(path2+"/reject", `{"actor":"operator","reason":"already rejected"}`, http.StatusConflict)
}

func TestConsoleLoopbackHostAndOriginGuard(t *testing.T) {
	noTokenCfg := testConfig(t)
	noTokenCfg.DBPath = ":memory:"
	noTokenCfg.WebhookToken = ""
	noTokenProbe := &targetProbe{
		plane: domain.PlaneHost, target: hostTarget,
		facts: []domain.EvidenceFact{
			{FactID: "unit", Field: "evidence.systemd.unitState", Value: "active", SourceTrust: domain.TrustAuthenticatedProbe},
		},
	}
	noTokenHandler := openControlPlane(t, noTokenCfg, app.WithHostAdapter(noTokenProbe), app.WithDispatchers()).Handler()

	tokenCfg := testConfig(t)
	tokenCfg.DBPath = ":memory:"
	tokenProbe := &targetProbe{
		plane: domain.PlaneHost, target: hostTarget,
		facts: []domain.EvidenceFact{
			{FactID: "unit", Field: "evidence.systemd.unitState", Value: "active", SourceTrust: domain.TrustAuthenticatedProbe},
		},
	}
	tokenHandler := openControlPlane(t, tokenCfg, app.WithHostAdapter(tokenProbe), app.WithDispatchers()).Handler()

	t.Run("no-token DNS rebinding blocked", func(t *testing.T) {
		rec := consoleRequestWithHost(noTokenHandler, http.MethodPost, "/api/v1/probe",
			"evil.example:8787", "127.0.0.1:5000", `{}`, map[string]string{
				"Origin":          "http://evil.example:8787",
				"X-Aegis-Console": "1",
			})
		requireConsoleJSON(t, rec, http.StatusForbidden)

		for _, path := range []string{"/api/v1/overview", "/api/v1/incidents"} {
			rec := consoleRequestWithHost(noTokenHandler, http.MethodGet, path, "evil.example:8787", "127.0.0.1:5000", "", nil)
			requireConsoleJSON(t, rec, http.StatusForbidden)
		}
		rootRec := consoleRequestWithHost(noTokenHandler, http.MethodGet, "/", "evil.example:8787", "127.0.0.1:5000", "", nil)
		if rootRec.Code != http.StatusForbidden {
			t.Fatalf("GET / status = %d, want %d, body = %s", rootRec.Code, http.StatusForbidden, rootRec.Body)
		}
		if got := rootRec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("GET / Cache-Control = %q, want no-store", got)
		}
	})

	t.Run("no-token malformed and non-loopback hosts blocked", func(t *testing.T) {
		badHosts := []string{
			"::1",
			"[::1%lo0]:8787",
			"0.0.0.0:8787",
			"[::]:8787",
			"evil.localhost:8787",
			"localhost.evil.com:8787",
			"127.1:8787",
			"0177.0.0.1:8787",
			"127.0.0.1:0",
			"127.0.0.1:08787",
			"127.0.0.1:99999",
			"user@127.0.0.1:8787",
		}
		for _, host := range badHosts {
			t.Run(host, func(t *testing.T) {
				getRec := consoleRequestWithHost(noTokenHandler, http.MethodGet, "/api/v1/overview", host, "127.0.0.1:5000", "", nil)
				requireConsoleJSON(t, getRec, http.StatusForbidden)

				postRec := consoleRequestWithHost(noTokenHandler, http.MethodPost, "/api/v1/probe", host, "127.0.0.1:5000", `{}`, map[string]string{
					"X-Aegis-Console": "1",
				})
				requireConsoleJSON(t, postRec, http.StatusForbidden)
			})
		}

		t.Run("duplicate Host headers", func(t *testing.T) {
			hdr := http.Header{
				"Host":            []string{"127.0.0.1:8787", "evil.example:8787"},
				"X-Aegis-Console": []string{"1"},
			}
			getRec := consoleRequestWithHeaders(noTokenHandler, http.MethodGet, "/api/v1/overview", "127.0.0.1:8787", "127.0.0.1:5000", "", hdr)
			requireConsoleJSON(t, getRec, http.StatusForbidden)
			postRec := consoleRequestWithHeaders(noTokenHandler, http.MethodPost, "/api/v1/probe", "127.0.0.1:8787", "127.0.0.1:5000", `{}`, hdr)
			requireConsoleJSON(t, postRec, http.StatusForbidden)
		})
	})

	t.Run("no-token valid loopback hosts accepted", func(t *testing.T) {
		goodHosts := []string{
			"127.0.0.1:8787",
			"127.0.0.1",
			"localhost:8787",
			"LOCALHOST:8787",
			"[::1]:8787",
			"[::1]",
			"[0:0:0:0:0:0:0:1]:8787",
			"[::ffff:127.0.0.1]:8787",
		}
		for _, host := range goodHosts {
			t.Run(host, func(t *testing.T) {
				getRec := consoleRequestWithHost(noTokenHandler, http.MethodGet, "/api/v1/overview", host, "127.0.0.1:5000", "", nil)
				requireConsoleJSON(t, getRec, http.StatusOK)

				postRec := consoleRequestWithHost(noTokenHandler, http.MethodPost, "/api/v1/probe", host, "127.0.0.1:5000", `{}`, map[string]string{
					"X-Aegis-Console": "1",
				})
				requireConsoleJSON(t, postRec, http.StatusOK)
			})
		}
		rootRec := consoleRequestWithHost(noTokenHandler, http.MethodGet, "/", "127.0.0.1:8787", "127.0.0.1:5000", "", nil)
		if rootRec.Code != http.StatusOK {
			t.Fatalf("GET / on loopback host = %d, want 200", rootRec.Code)
		}
	})

	t.Run("no-token Origin Referer Sec-Fetch-Site validation", func(t *testing.T) {
		rejectCases := []struct {
			name    string
			host    string
			headers http.Header
		}{
			{
				name:    "Origin null",
				host:    "127.0.0.1:8787",
				headers: http.Header{"Origin": []string{"null"}},
			},
			{
				name:    "Origin cross-host",
				host:    "127.0.0.1:8787",
				headers: http.Header{"Origin": []string{"http://evil.example:8787"}},
			},
			{
				name:    "Origin port mismatch",
				host:    "127.0.0.1:8787",
				headers: http.Header{"Origin": []string{"http://127.0.0.1:9999"}},
			},
			{
				name:    "Origin localhost vs IP mismatch",
				host:    "127.0.0.1:8787",
				headers: http.Header{"Origin": []string{"http://localhost:8787"}},
			},
			{
				name:    "Origin with path",
				host:    "127.0.0.1:8787",
				headers: http.Header{"Origin": []string{"http://127.0.0.1:8787/path"}},
			},
			{
				name:    "Origin with userinfo",
				host:    "127.0.0.1:8787",
				headers: http.Header{"Origin": []string{"http://user:pass@127.0.0.1:8787"}},
			},
			{
				name:    "duplicate Origin headers",
				host:    "127.0.0.1:8787",
				headers: http.Header{"Origin": []string{"http://127.0.0.1:8787", "http://127.0.0.1:8787"}},
			},
			{
				name:    "Sec-Fetch-Site cross-site",
				host:    "127.0.0.1:8787",
				headers: http.Header{"Sec-Fetch-Site": []string{"cross-site"}},
			},
			{
				name:    "Sec-Fetch-Site same-site",
				host:    "127.0.0.1:8787",
				headers: http.Header{"Sec-Fetch-Site": []string{"same-site"}},
			},
			{
				name:    "Sec-Fetch-Site none",
				host:    "127.0.0.1:8787",
				headers: http.Header{"Sec-Fetch-Site": []string{"none"}},
			},
			{
				name:    "Referer cross-origin",
				host:    "127.0.0.1:8787",
				headers: http.Header{"Referer": []string{"http://evil.example/console"}},
			},
		}
		for _, tc := range rejectCases {
			t.Run("reject "+tc.name, func(t *testing.T) {
				hdr := tc.headers.Clone()
				hdr.Set("X-Aegis-Console", "1")
				rec := consoleRequestWithHeaders(noTokenHandler, http.MethodPost, "/api/v1/probe", tc.host, "127.0.0.1:5000", `{}`, hdr)
				requireConsoleJSON(t, rec, http.StatusForbidden)
			})
		}

		acceptCases := []struct {
			name    string
			host    string
			remote  string
			headers http.Header
		}{
			{
				name:   "Origin and Sec-Fetch-Site same-origin without Referer",
				host:   "127.0.0.1:8787",
				remote: "127.0.0.1:5000",
				headers: http.Header{
					"Origin":         []string{"http://127.0.0.1:8787"},
					"Sec-Fetch-Site": []string{"same-origin"},
				},
			},
			{
				name:   "IPv6 same-origin",
				host:   "[::1]:8787",
				remote: "[::1]:5000",
				headers: http.Header{
					"Origin": []string{"http://[::1]:8787"},
				},
			},
			{
				name:   "same-origin Referer",
				host:   "127.0.0.1:8787",
				remote: "127.0.0.1:5000",
				headers: http.Header{
					"Referer": []string{"http://127.0.0.1:8787/"},
				},
			},
		}
		for _, tc := range acceptCases {
			t.Run("accept "+tc.name, func(t *testing.T) {
				hdr := tc.headers.Clone()
				hdr.Set("X-Aegis-Console", "1")
				rec := consoleRequestWithHeaders(noTokenHandler, http.MethodPost, "/api/v1/probe", tc.host, tc.remote, `{}`, hdr)
				requireConsoleJSON(t, rec, http.StatusOK)
			})
		}
	})

	t.Run("no-token bogus Authorization or X-Aegis-Token cannot bypass X-Aegis-Console", func(t *testing.T) {
		cases := []struct {
			name    string
			headers map[string]string
		}{
			{
				name:    "Bearer without X-Aegis-Console",
				headers: map[string]string{"Authorization": "Bearer fake"},
			},
			{
				name:    "Bearer with X-Aegis-Console 0",
				headers: map[string]string{"Authorization": "Bearer fake", "X-Aegis-Console": "0"},
			},
			{
				name:    "X-Aegis-Token without X-Aegis-Console",
				headers: map[string]string{"X-Aegis-Token": "fake"},
			},
			{
				name:    "X-Aegis-Token with X-Aegis-Console 0",
				headers: map[string]string{"X-Aegis-Token": "fake", "X-Aegis-Console": "0"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				rec := consoleRequestWithHost(noTokenHandler, http.MethodPost, "/api/v1/probe", "127.0.0.1:8787", "127.0.0.1:5000", `{}`, tc.headers)
				requireConsoleJSON(t, rec, http.StatusForbidden)
			})
		}
	})

	t.Run("token mode Origin Referer Sec-Fetch-Site validation", func(t *testing.T) {
		bearer := "Bearer " + tokenCfg.WebhookToken
		rejectCases := []struct {
			name    string
			headers map[string]string
		}{
			{
				name: "cross-origin Origin with valid Bearer",
				headers: map[string]string{
					"Authorization": bearer,
					"Origin":        "https://evil.example",
				},
			},
			{
				name: "cross-site Sec-Fetch-Site with valid Bearer",
				headers: map[string]string{
					"Authorization":  bearer,
					"Sec-Fetch-Site": "cross-site",
				},
			},
			{
				name: "cross-origin Referer with valid Bearer",
				headers: map[string]string{
					"Authorization": bearer,
					"Referer":       "https://evil.example/page",
				},
			},
		}
		for _, tc := range rejectCases {
			t.Run("reject "+tc.name, func(t *testing.T) {
				rec := consoleRequestWithHost(tokenHandler, http.MethodPost, "/api/v1/probe",
					"console.example.com", "192.0.2.20:5000", `{}`, tc.headers)
				requireConsoleJSON(t, rec, http.StatusForbidden)
			})
		}

		t.Run("accept TLS reverse proxy same-origin with valid Bearer", func(t *testing.T) {
			rec := consoleRequestWithHost(tokenHandler, http.MethodPost, "/api/v1/probe",
				"console.example.com", "192.0.2.20:5000", `{}`, map[string]string{
					"Authorization":  bearer,
					"Origin":         "https://console.example.com",
					"Sec-Fetch-Site": "same-origin",
				})
			requireConsoleJSON(t, rec, http.StatusOK)
		})
	})
}

func TestConsoleComprehensiveURLRedaction(t *testing.T) {
	canonicalSnap := "snap://sha256/" + strings.Repeat("a", 64)
	badSnapUser := "snap://user:snapsecret@host/x"
	badSnapQuery := canonicalSnap + "?token=querysecret"
	multiSchemeURLs := []string{
		"postgres://admin:pgsecret@db.internal:5432/prod",
		"redis://:redissecret@cache:6379/0",
		"wss://rt.internal/ws?token=wssecret",
		"ssh://ops:sshsecret@node",
		"ftp://u:ftpsecret@files",
		"mongodb+srv://u:mongosecret@cluster/db",
		`https:\/\/hook.example\/secret-json`,
		"db_postgres://admin:underscorepg@db.internal/prod",
		"err_https://user:underscorehttp@hook.example/tok",
		`url_https:\/\/hook.example\/underscore-json`,
		badSnapUser,
		badSnapQuery,
	}
	multiSchemeSecrets := []string{
		"pgsecret", "redissecret", "wssecret", "sshsecret", "ftpsecret",
		"mongosecret", "secret-json", "underscorepg", "underscorehttp", "underscore-json",
		"snapsecret", "querysecret",
	}

	t.Run("multi-scheme events and outbox redaction preserves canonical snapshot", func(t *testing.T) {
		cfg := testConfig(t)
		cp := openControlPlane(t, cfg, app.WithDispatchers())
		handler := cp.Handler()
		inc := seedConsoleIncident(t, cp, "multi-scheme", domain.RiskR1, domain.IncidentEvent{
			Actor: "correlator", Timestamp: time.Date(2026, time.December, 20, 9, 0, 0, 0, time.UTC), EventType: "opened",
		})
		joined := strings.Join(multiSchemeURLs, " ") + " keep " + canonicalSnap
		if _, err := cp.Store().Transition(t.Context(), inc.IncidentID, domain.StateCorrelated,
			"actor "+joined, "event "+badSnapUser, domain.DispatchHumanTicket,
			[]domain.ReasonCode{domain.ReasonCode("reason " + badSnapQuery)}, canonicalSnap,
			map[string]string{"note": "ok"}); err != nil {
			t.Fatal(err)
		}
		if _, err := cp.Store().Transition(t.Context(), inc.IncidentID, domain.StateInvestigating,
			"investigator", "snapshot_checked", domain.DispatchHumanTicket, nil, badSnapQuery, nil); err != nil {
			t.Fatal(err)
		}

		eventsRec := consoleRequest(handler, http.MethodGet, "/api/v1/incidents/"+inc.IncidentID+"/events", "", "", nil)
		requireConsoleJSON(t, eventsRec, http.StatusOK)
		if got := eventsRec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("events X-Content-Type-Options = %q, want nosniff", got)
		}
		requireNoRawText(t, eventsRec.Body.String(), append(slices.Clone(multiSchemeSecrets), multiSchemeURLs...)...)
		if !strings.Contains(eventsRec.Body.String(), canonicalSnap) {
			t.Fatalf("events response did not preserve canonical snapshot %q: %s", canonicalSnap, eventsRec.Body)
		}
		events := consoleJSON[[]struct {
			Seq         int    `json:"seq"`
			Actor       string `json:"actor"`
			SnapshotRef string `json:"snapshot_ref"`
		}](t, eventsRec)
		if len(events) != 3 || events[1].SnapshotRef != canonicalSnap || !strings.Contains(events[1].Actor, "[redacted URL]") ||
			events[2].SnapshotRef != "[redacted URL]" {
			t.Errorf("unexpected redacted events = %+v", events)
		}

		outboxKey := inc.IncidentID + ":000000000001:feishu"
		seedConsoleOutbox(t, cp, inc.IncidentID, outboxKey)
		if err := cp.Store().MarkOutboxFailed(t.Context(), outboxKey, "failed "+joined); err != nil {
			t.Fatal(err)
		}
		outboxRec := consoleRequest(handler, http.MethodGet, "/api/v1/outbox", "", "", nil)
		requireConsoleJSON(t, outboxRec, http.StatusOK)
		if got := outboxRec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("outbox X-Content-Type-Options = %q, want nosniff", got)
		}
		requireNoRawText(t, outboxRec.Body.String(), append(slices.Clone(multiSchemeSecrets), multiSchemeURLs...)...)
		if !strings.Contains(outboxRec.Body.String(), canonicalSnap) {
			t.Fatalf("outbox response did not preserve canonical snapshot %q: %s", canonicalSnap, outboxRec.Body)
		}
	})

	t.Run("uptime kuma strips credential monitor URL and generic alert rejects URL target_ref", func(t *testing.T) {
		cfg := testConfig(t)
		cfg.Hosts = append(cfg.Hosts, domain.HostTargetCfg{
			Name: "internal.example", SSHHost: "internal.example", Role: "tailscale-linux-nodes", OS: "linux",
		})
		probe := &targetProbe{
			plane: domain.PlaneHost, target: "internal.example",
			facts: []domain.EvidenceFact{
				{FactID: "unit", Field: "evidence.systemd.unitState", Value: "failed", SourceTrust: domain.TrustAuthenticatedProbe},
			},
		}
		cp := openControlPlane(t, cfg, app.WithHostAdapter(probe), app.WithDispatchers())
		handler := cp.Handler()

		kumaBody := `{"heartbeat":{"status":0,"msg":"service down"},"monitor":{"id":42,"name":"","url":"https://user:kuma-secret@internal.example/hook/path"}}`
		kumaRec := consoleRequest(handler, http.MethodPost, "/webhooks/kuma", "", kumaBody, map[string]string{
			"X-Aegis-Token": cfg.WebhookToken,
			"Content-Type":  "application/json",
		})
		requireConsoleJSON(t, kumaRec, http.StatusOK)
		requireNoRawText(t, kumaRec.Body.String(), "kuma-secret", "https://user:", "/hook/path")
		inc := consoleJSON[domain.Incident](t, kumaRec)
		if inc.PrimaryTargetRef != "internal.example" {
			t.Fatalf("kuma incident PrimaryTargetRef = %q, want internal.example", inc.PrimaryTargetRef)
		}

		for _, path := range []string{
			"/api/v1/incidents",
			"/api/v1/incidents/" + inc.IncidentID,
			"/api/v1/incidents/" + inc.IncidentID + "/card",
		} {
			rec := consoleRequest(handler, http.MethodGet, path, "", "", nil)
			requireConsoleJSON(t, rec, http.StatusOK)
			requireNoRawText(t, rec.Body.String(), "kuma-secret", "https://user:", "/hook/path")
		}
		cardRec := consoleRequest(handler, http.MethodGet, "/api/v1/incidents/"+inc.IncidentID+"/card", "", "", nil)
		requireConsoleJSON(t, cardRec, http.StatusOK)
		card := consoleJSON[domain.IncidentCard](t, cardRec)
		if card.TargetRef != "internal.example" {
			t.Errorf("kuma card TargetRef = %q, want internal.example", card.TargetRef)
		}

		genericBody := `{"status":"firing","severity":"critical","target_ref":"https://user:alert-secret@internal.example/hook","symptom_class":"service-down"}`
		genericRec := consoleRequest(handler, http.MethodPost, "/webhooks/alert", "", genericBody, map[string]string{
			"X-Aegis-Token": cfg.WebhookToken,
			"Content-Type":  "application/json",
		})
		requireConsoleJSON(t, genericRec, http.StatusBadRequest)
		requireNoRawText(t, genericRec.Body.String(), "alert-secret", "https://user:")

		symptomURLBody := `{"status":"firing","severity":"critical","target_ref":"internal.example","symptom_class":"https://user:symptom-secret@internal.example/hook"}`
		symptomRec := consoleRequest(handler, http.MethodPost, "/webhooks/alert", "", symptomURLBody, map[string]string{
			"X-Aegis-Token": cfg.WebhookToken,
			"Content-Type":  "application/json",
		})
		requireConsoleJSON(t, symptomRec, http.StatusOK)
		requireNoRawText(t, symptomRec.Body.String(), "symptom-secret", "https://user:")
	})

	t.Run("incident card redacts summary trigger and dry-run summary while preserving console_url", func(t *testing.T) {
		cfg := testConfig(t)
		cfg.ConsoleBaseURL = "https://console.example.invalid"
		cp := openControlPlane(t, cfg, app.WithDispatchers())
		handler := cp.Handler()

		openedPayload, err := json.Marshal(map[string]any{
			"trigger":         "alert from https://user:trigger-secret@hooks.example/in",
			"dry_run_summary": "restart via postgres://admin:dryrun-secret@db.internal:5432/prod",
			"proposal": domain.Proposal{
				ProposalID:        "prop-redaction",
				DiagnoserMode:     diagnose.ModeDeterministicRule,
				RecommendedAction: domain.ActionQueryReadonly,
				RecommendedRisk:   domain.RiskR1,
				RecommendedLevel:  domain.AutonomyL1,
				DispatchTarget:    domain.DispatchHumanTicket,
				Summary:           "probe failed on https://user:summary-secret@api.example/v1 and redis://:summary-redis@cache:6379/0",
				DryRunSummary:     "restart via postgres://admin:dryrun-secret@db.internal:5432/prod",
				PostCheckPlan:     "check wss://ops:post-secret@rt.internal/ws",
				Hypotheses: []domain.Hypothesis{
					{ID: "h1", Statement: "upstream ssh://ops:hyp-secret@node unreachable", Confidence: 0.9},
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		inc := seedConsoleIncident(t, cp, "card-redaction", domain.RiskR1, domain.IncidentEvent{
			Actor: "correlator", Timestamp: time.Date(2026, time.December, 20, 10, 0, 0, 0, time.UTC),
			EventType: "opened", PayloadJSON: string(openedPayload),
		})

		cardRec := consoleRequest(handler, http.MethodGet, "/api/v1/incidents/"+inc.IncidentID+"/card", "", "", nil)
		requireConsoleJSON(t, cardRec, http.StatusOK)
		requireNoRawText(t, cardRec.Body.String(),
			"trigger-secret", "summary-secret", "summary-redis", "dryrun-secret", "post-secret", "hyp-secret",
			"hooks.example", "api.example", "db.internal", "rt.internal")
		card := consoleJSON[domain.IncidentCard](t, cardRec)
		wantConsoleURL := "https://console.example.invalid/?incident=" + inc.IncidentID
		if card.ConsoleURL != wantConsoleURL {
			t.Errorf("card.ConsoleURL = %q, want %q", card.ConsoleURL, wantConsoleURL)
		}
		if !strings.Contains(card.Summary, "[redacted URL]") ||
			!strings.Contains(card.Trigger, "[redacted URL]") ||
			!strings.Contains(card.DryRunSummary, "[redacted URL]") {
			t.Errorf("expected redacted URL markers in card: summary=%q trigger=%q dry_run=%q",
				card.Summary, card.Trigger, card.DryRunSummary)
		}
	})

	t.Run("outboxStore redacts ambiguous delivery error before SQLite persistence", func(t *testing.T) {
		cfg := testConfig(t)
		ambDispatcher := &ambiguousSecretDispatcher{
			err: fmt.Errorf("post https://example.invalid/open-apis/bot/v2/hook/ambiguous-feishu-secret?token=amb-query: %w",
				dispatch.ErrDeliveryAmbiguous),
		}
		cp := openControlPlane(t, cfg, app.WithDispatchers(ambDispatcher), app.WithStartupOutboxDisabled())

		inc := seedConsoleIncident(t, cp, "ambiguous-outbox", domain.RiskR1, domain.IncidentEvent{
			Actor: "correlator", Timestamp: time.Date(2026, time.December, 20, 11, 0, 0, 0, time.UTC), EventType: "opened",
		})
		cardJSON, err := json.Marshal(domain.IncidentCard{IncidentID: inc.IncidentID})
		if err != nil {
			t.Fatal(err)
		}
		key := inc.IncidentID + ":000000000001:feishu"
		inserted, err := cp.Store().EnqueueOutbox(t.Context(), domain.OutboxEntry{
			OutboxKey: key, IncidentID: inc.IncidentID, Channel: dispatch.ChannelFeishu, PayloadJSON: string(cardJSON),
		})
		if err != nil || !inserted {
			t.Fatalf("enqueue outbox: inserted=%v err=%v", inserted, err)
		}
		if _, _, err := cp.FlushOutbox(t.Context()); err != nil {
			t.Fatalf("FlushOutbox: %v", err)
		}

		db, err := sql.Open("sqlite", cfg.DBPath)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()

		var state, storedLastError string
		if err := db.QueryRowContext(t.Context(),
			`SELECT delivery_state, last_error FROM dispatch_outbox WHERE outbox_key = ?`, key,
		).Scan(&state, &storedLastError); err != nil {
			t.Fatal(err)
		}
		if state != "ambiguous_sent" {
			t.Fatalf("dispatch_outbox.delivery_state = %q, want ambiguous_sent", state)
		}
		if !strings.Contains(storedLastError, "[redacted URL]") {
			t.Errorf("dispatch_outbox.last_error = %q, want [redacted URL]", storedLastError)
		}
		requireNoRawText(t, storedLastError, "ambiguous-feishu-secret", "amb-query", "https://example.invalid")

		outboxRec := consoleRequest(cp.Handler(), http.MethodGet, "/api/v1/outbox", "", "", nil)
		requireConsoleJSON(t, outboxRec, http.StatusOK)
		requireNoRawText(t, outboxRec.Body.String(), "ambiguous-feishu-secret", "amb-query", "https://example.invalid")
	})
}

type ambiguousSecretDispatcher struct {
	err error
}

func (*ambiguousSecretDispatcher) Channel() string { return dispatch.ChannelFeishu }

func (d *ambiguousSecretDispatcher) Send(context.Context, domain.IncidentCard) error {
	return d.err
}

type consoleApprovalProbe struct {
	mu        sync.Mutex
	recovered map[string]bool
}

func newConsoleApprovalProbe() *consoleApprovalProbe {
	return &consoleApprovalProbe{recovered: make(map[string]bool)}
}

func (p *consoleApprovalProbe) Plane() domain.Plane { return domain.PlaneHost }

func (*consoleApprovalProbe) Discover(context.Context) (domain.ResourceGraph, error) {
	return domain.ResourceGraph{}, nil
}

func (p *consoleApprovalProbe) markRecovered(target string) {
	p.mu.Lock()
	p.recovered[strings.TrimPrefix(target, "host:")] = true
	p.mu.Unlock()
}

func (p *consoleApprovalProbe) Probe(_ context.Context, req domain.ProbeRequest) (domain.ProbeResult, error) {
	p.mu.Lock()
	isRecovered := p.recovered[strings.TrimPrefix(req.TargetRef, "host:")]
	p.mu.Unlock()

	now := time.Now().UTC()
	state := "failed"
	failedCount := 1
	if isRecovered {
		state = "active"
		failedCount = 0
	}
	return domain.ProbeResult{
		Facts: []domain.EvidenceFact{
			{
				FactID:      "unit",
				Field:       "evidence.systemd.unitState",
				Value:       state,
				SourceTrust: domain.TrustAuthenticatedProbe,
				Collector:   "host",
				TargetRef:   req.TargetRef,
				ObservedAt:  now,
			},
			{
				FactID:      "restarts",
				Field:       "evidence.unit.restartsIn600s",
				Value:       0,
				SourceTrust: domain.TrustAuthenticatedProbe,
				Collector:   "host",
				TargetRef:   req.TargetRef,
				ObservedAt:  now,
			},
			{
				FactID:      "failed-count",
				Field:       "evidence.systemd.failedCount",
				Value:       failedCount,
				SourceTrust: domain.TrustAuthenticatedProbe,
				Collector:   "host",
				TargetRef:   req.TargetRef,
				ObservedAt:  now,
			},
			{
				FactID:      "ssh",
				Field:       "evidence.ssh.reachable",
				Value:       true,
				SourceTrust: domain.TrustAuthenticatedProbe,
				Collector:   "host",
				TargetRef:   req.TargetRef,
				ObservedAt:  now,
			},
		},
		ObservedAt: now,
	}, nil
}

type consoleStubMutator struct {
	digest string
	probe  *consoleApprovalProbe
}

func (*consoleStubMutator) Plane() domain.Plane { return domain.PlaneHost }

func (m *consoleStubMutator) DryRun(_ context.Context, req domain.ActionRequest) (domain.DryRunResult, error) {
	return domain.DryRunResult{
		ActionKind: req.ActionKind,
		TargetRef:  req.TargetRef,
		Summary:    "restart " + req.Params["unit"],
		Digest:     m.digest,
		WouldWrite: true,
		CheckedAt:  time.Now().UTC(),
	}, nil
}

func (*consoleStubMutator) Snapshot(_ context.Context, req domain.ActionRequest) (domain.StateSnapshot, error) {
	return domain.StateSnapshot{
		TargetRef:  req.TargetRef,
		CapturedAt: time.Now().UTC(),
	}, nil
}

func (m *consoleStubMutator) Execute(_ context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
	if m.probe != nil {
		m.probe.markRecovered(req.TargetRef)
	}
	return domain.StepReceipt{
		StepKey:     req.StepKey,
		Succeeded:   true,
		Summary:     "restarted " + req.Params["unit"],
		CompletedAt: time.Now().UTC(),
	}, nil
}

func (*consoleStubMutator) Rollback(_ context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
	return domain.StepReceipt{
		StepKey:     req.StepKey,
		Succeeded:   true,
		Summary:     "rolled back " + req.Params["unit"],
		CompletedAt: time.Now().UTC(),
	}, nil
}

func (*consoleStubMutator) Reconcile(_ context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
	return domain.StepReceipt{
		StepKey:     req.StepKey,
		Succeeded:   true,
		Summary:     "reconciled " + req.Params["unit"],
		CompletedAt: time.Now().UTC(),
	}, nil
}

type consoleFailedProbe struct{ targetProbe }

func (p *consoleFailedProbe) Probe(ctx context.Context, req domain.ProbeRequest) (domain.ProbeResult, error) {
	result, err := p.targetProbe.Probe(ctx, req)
	if err != nil {
		return result, err
	}
	return result, errors.New("RAW_KUBECONFIG_ERROR: cannot read /private/fixture-kube-config")
}

func seedConsoleIncident(t *testing.T, cp *app.ControlPlane, key string, risk domain.RiskTier, event domain.IncidentEvent) domain.Incident {
	t.Helper()
	inc, created, err := cp.Store().CreateOrGetActiveByDedup(t.Context(), domain.Incident{
		DedupKey: "console-" + key, Plane: domain.PlaneHost, PrimaryTargetRef: hostTarget, Risk: risk,
	}, event)
	if err != nil || !created {
		t.Fatalf("seed %s: created = %v, error = %v", key, created, err)
	}
	return inc
}

func seedConsoleOutbox(t *testing.T, cp *app.ControlPlane, incidentID, key string) {
	t.Helper()
	inserted, err := cp.Store().EnqueueOutbox(t.Context(), domain.OutboxEntry{
		OutboxKey: key, IncidentID: incidentID, Channel: "feishu", PayloadJSON: `{"raw":"OUTBOX_RAW_PAYLOAD"}`,
	})
	if err != nil || !inserted {
		t.Fatalf("seed outbox %s: inserted = %v, error = %v", key, inserted, err)
	}
}

func consoleRequest(handler http.Handler, method, path, remote, body string, headers map[string]string) *httptest.ResponseRecorder {
	return consoleRequestWithHost(handler, method, path, "", remote, body, headers)
}

func consoleRequestWithHost(handler http.Handler, method, path, host, remote, body string, headers map[string]string) *httptest.ResponseRecorder {
	hdr := make(http.Header, len(headers))
	for name, value := range headers {
		hdr.Set(name, value)
	}
	return consoleRequestWithHeaders(handler, method, path, host, remote, body, hdr)
}

func consoleRequestWithHeaders(handler http.Handler, method, path, host, remote, body string, headers http.Header) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if host != "" {
		req.Host = host
	}
	if remote != "" {
		req.RemoteAddr = remote
	}
	for name, values := range headers {
		for _, value := range values {
			req.Header.Add(name, value)
		}
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func requireConsoleJSON(t *testing.T, rec *httptest.ResponseRecorder, status int) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d, body = %s", rec.Code, status, rec.Body)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}
}

func consoleJSON[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	return consoleJSONValue[T](t, rec.Body.Bytes())
}

func consoleJSONValue[T any](t *testing.T, raw []byte) T {
	t.Helper()
	var result T
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return result
}

func assertConsoleObject(t *testing.T, got json.RawMessage, want string) {
	t.Helper()
	actual := consoleJSONValue[any](t, got)
	expected := consoleJSONValue[any](t, []byte(want))
	if !reflect.DeepEqual(actual, expected) {
		t.Errorf("response = %s, want %s", got, want)
	}
}
