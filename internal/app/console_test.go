package app_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/magele758/aegisfleet/internal/app"
	"github.com/magele758/aegisfleet/internal/domain"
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

	overview := consoleJSON[map[string]json.RawMessage](t, rec)
	expect := map[string]string{
		"hub_id": `"e2e-hub"`, "version": `"phase0-stage-b"`, "ready": "true",
		"autonomy_ceiling": `"L1"`, "poll_interval_sec": "65", "auth_required": "true",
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
			if tc.token {
				handler = withToken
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
			for _, path := range []string{"/api/v1/incidents/missing/ack", "/api/v1/incidents/missing/takeover", "/api/v1/incidents/missing/dismiss", "/api/v1/probe"} {
				t.Run(path, func(t *testing.T) {
					rec := consoleRequest(handler, http.MethodPost, path, tc.remote, `{"actor":"operator"}`, headers)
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
		rec := consoleRequest(handler, http.MethodPost, "/api/v1/probe", "127.0.0.1:5000", body, headers)
		requireConsoleJSON(t, rec, http.StatusBadRequest)
	}

	for _, tc := range []struct{ remote, body string }{
		{"127.0.0.1:5000", ""},
		{"[::1]:5000", `{}`},
	} {
		rec := consoleRequest(handler, http.MethodPost, "/api/v1/probe", tc.remote, tc.body, headers)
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
		rec := consoleRequest(handler, http.MethodGet, path, "", "", nil)
		requireConsoleJSON(t, rec, http.StatusOK)
		if strings.TrimSpace(rec.Body.String()) != "[]" {
			t.Errorf("read-only probe created data at %s: %s", path, rec.Body)
		}
	}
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
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if remote != "" {
		req.RemoteAddr = remote
	}
	for name, value := range headers {
		req.Header.Set(name, value)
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
