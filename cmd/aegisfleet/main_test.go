package main

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/magele758/aegisfleet/internal/app"
	"github.com/magele758/aegisfleet/internal/dispatch"
	"github.com/magele758/aegisfleet/internal/domain"
	"github.com/magele758/aegisfleet/internal/fsm"
	"github.com/magele758/aegisfleet/internal/runbook"
)

func TestCLIVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := run(t.Context(), []string{"version"}, &stdout, &stderr); err != nil {
		t.Fatalf("version returned %v (stderr=%q)", err, stderr.String())
	}
	want := fmt.Sprintf("aegisfleet %s (default ceiling=L1)\n", app.DefaultVersion)
	if stdout.String() != want {
		t.Fatalf("version stdout = %q, want %q", stdout.String(), want)
	}
	if strings.Contains(stdout.String(), "phase0") {
		t.Fatalf("version stdout contains stale phase0 label: %q", stdout.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("version wrote unexpected stderr: %q", stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if err := run(t.Context(), []string{"version", "extra"}, &stdout, &stderr); err == nil {
		t.Fatalf("version unexpectedly accepted extra arguments (stdout=%q)", stdout.String())
	}
}

func TestDemoServesSyntheticConsole(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Chdir(t.TempDir())
	t.Setenv(dispatch.DefaultFeishuWebhookEnv, "http://127.0.0.1:1/unused-hook")

	consoleURL := ""
	output, sink := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := run(ctx, []string{"demo", "--listen", "127.0.0.1:0"}, sink, io.Discard)
		_ = sink.CloseWithError(err)
		done <- err
	}()
	t.Cleanup(func() {
		cancel()
		_ = output.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("demo returned %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("demo did not exit after cancellation")
		}
		if consoleURL != "" {
			parsed, err := url.Parse(consoleURL)
			if err != nil {
				t.Error(err)
				return
			}
			if conn, err := net.DialTimeout("tcp", parsed.Host, time.Second); err == nil {
				_ = conn.Close()
				t.Error("demo listener stayed open after cancellation")
			}
		}
		requireEmptyDemoTemp(t, tmp)
	})
	line, err := bufio.NewReader(output).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	value, ok := strings.CutPrefix(strings.TrimSpace(line), "AegisFleet demo console: ")
	if !ok {
		t.Fatalf("expected console URL, got %q", line)
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "http" || parsed.Hostname() != "127.0.0.1" || parsed.Port() == "0" || parsed.Port() == "" || parsed.Path != "/" {
		t.Fatalf("invalid bound URL %q (%v)", value, err)
	}
	consoleURL = strings.TrimSuffix(value, "/")

	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	if body := demoResponse(t, ctx, client, http.MethodGet, consoleURL+"/", ""); !bytes.Contains(body, []byte("AegisFleet")) {
		t.Fatalf("console root did not serve the embedded HTML: %s", body)
	}
	var overview struct {
		HubID              string `json:"hub_id"`
		Version            string `json:"version"`
		Ready              bool   `json:"ready"`
		AuthRequired       bool   `json:"auth_required"`
		RemediationEnabled bool   `json:"remediation_enabled"`
		KillSwitchActive   bool   `json:"kill_switch_active"`
		Hosts              []struct{ Name string }
		Clusters           []struct{ Name string }
	}
	readDemoJSON(t, ctx, client, http.MethodGet, consoleURL+"/api/v1/overview", "", &overview)
	if overview.Version != app.DefaultVersion || strings.HasPrefix(overview.Version, "phase0") {
		t.Fatalf("unexpected demo overview version %q, want %q", overview.Version, app.DefaultVersion)
	}
	if overview.HubID != "hub-demo" || !overview.Ready || overview.AuthRequired ||
		!overview.RemediationEnabled || overview.KillSwitchActive ||
		len(overview.Hosts) != 2 || overview.Hosts[0].Name != demoServiceHost || overview.Hosts[1].Name != demoStorageHost ||
		len(overview.Clusters) != 1 || overview.Clusters[0].Name != demoCluster {
		t.Fatalf("unexpected demo overview: %+v", overview)
	}
	var incidents []domain.Incident
	readDemoJSON(t, ctx, client, http.MethodGet, consoleURL+"/api/v1/incidents", "", &incidents)
	expectedStates := map[string]domain.IncidentState{
		"inc-demo-service": domain.StateProposed, "inc-demo-pod": domain.StateEscalated, "inc-demo-storage": domain.StateResolved,
		demoApprovalID: domain.StateAwaitingApproval,
	}
	if len(incidents) != len(expectedStates) {
		t.Fatalf("expected 4 demo incidents, got %+v", incidents)
	}
	for _, inc := range incidents {
		if inc.State != expectedStates[inc.IncidentID] {
			t.Fatalf("unexpected seeded incident: %+v", inc)
		}
		item := consoleURL + "/api/v1/incidents/" + inc.IncidentID
		var card domain.IncidentCard
		readDemoJSON(t, ctx, client, http.MethodGet, item+"/card", "", &card)
		if card.IncidentID != inc.IncidentID || card.State != inc.State || card.Summary == "" || card.Trigger == "" || len(card.EvidenceRefs) == 0 {
			t.Fatalf("unexpected demo card: %+v", card)
		}
		if inc.IncidentID == demoApprovalID {
			if card.Approval == nil || card.Approval.TicketID == "" || card.Approval.Decision != "" ||
				!strings.HasPrefix(card.Approval.DryRunDigest, "sha256:") || !card.Approval.ExpiresAt.After(time.Now().UTC()) ||
				card.RunbookID != "stateless-systemd-restart" {
				t.Fatalf("unexpected demo approval card: %+v", card)
			}
		} else if len(card.Hypotheses) != 2 {
			t.Fatalf("unexpected demo card: %+v", card)
		}
		var events []domain.IncidentEvent
		readDemoJSON(t, ctx, client, http.MethodGet, item+"/events", "", &events)
		if len(events) < 4 || events[0].ToState != domain.StateDetected || events[len(events)-1].ToState != inc.State {
			t.Fatalf("unexpected demo timeline for %s: %+v", inc.IncidentID, events)
		}
		for i := 1; i < len(events); i++ {
			previous, current := events[i-1], events[i]
			if current.Seq != previous.Seq+1 || current.FromState != previous.ToState || !domain.ValidTransition(current.FromState, current.ToState) {
				t.Fatalf("invalid demo event chain: %+v after %+v", current, previous)
			}
		}
		if inc.IncidentID == demoApprovalID && events[len(events)-1].ToState != domain.StateAwaitingApproval {
			t.Fatalf("approval incident last state = %s", events[len(events)-1].ToState)
		}
	}
	var outbox []domain.OutboxEntry
	readDemoJSON(t, ctx, client, http.MethodGet, consoleURL+"/api/v1/outbox", "", &outbox)
	for _, state := range []string{"delivered", "ambiguous_sent"} {
		if !slices.ContainsFunc(outbox, func(entry domain.OutboxEntry) bool { return entry.DeliveryState == state }) {
			t.Fatalf("demo missing outbox sample for %s: %+v", state, outbox)
		}
	}
	var probe struct {
		CheckedAt time.Time `json:"checked_at"`
		Targets   []struct {
			TargetRef  string `json:"target_ref"`
			Health     string `json:"health"`
			FactsCount int    `json:"facts_count"`
		} `json:"targets"`
	}
	readDemoJSON(t, ctx, client, http.MethodPost, consoleURL+"/api/v1/probe", "{}", &probe)
	if probe.CheckedAt.IsZero() || len(probe.Targets) != 3 || probe.Targets[0].TargetRef != "host:"+demoServiceHost ||
		probe.Targets[0].Health != "healthy" || probe.Targets[0].FactsCount == 0 || probe.Targets[2].Health != "degraded" {
		t.Fatalf("unexpected demo probe: %+v", probe)
	}
	var updated domain.Incident
	readDemoJSON(t, ctx, client, http.MethodPost, consoleURL+"/api/v1/incidents/inc-demo-service/dismiss", `{"actor":"demo-test"}`, &updated)
	if updated.State != domain.StateResolved {
		t.Fatalf("demo dismiss returned %+v", updated)
	}

	var guardrails app.GuardrailsStatus
	readDemoJSON(t, ctx, client, http.MethodGet, consoleURL+"/api/v1/guardrails", "", &guardrails)
	if !guardrails.RemediationEnabled || guardrails.KillSwitch.Active {
		t.Fatalf("unexpected demo guardrails: %+v", guardrails)
	}
	var runbooks []app.RunbookStatus
	readDemoJSON(t, ctx, client, http.MethodGet, consoleURL+"/api/v1/runbooks", "", &runbooks)
	if !slices.ContainsFunc(runbooks, func(rb app.RunbookStatus) bool {
		return rb.RunbookID == demoRunbookID && rb.Version == demoRunbookVersion
	}) {
		t.Fatalf("demo runbooks missing %s: %+v", demoRunbookID, runbooks)
	}
	readDemoJSON(t, ctx, client, http.MethodPost, consoleURL+"/api/v1/kill-switch",
		`{"scope":"fleet","state":"fleet","actor":"demo-test"}`, &guardrails)
	if !guardrails.KillSwitch.Active || guardrails.KillSwitch.Fleet != domain.KillSwitchFleet {
		t.Fatalf("demo kill-switch arm returned %+v", guardrails.KillSwitch)
	}
	readDemoJSON(t, ctx, client, http.MethodPost, consoleURL+"/api/v1/kill-switch",
		`{"scope":"fleet","state":"clear","actor":"demo-test"}`, &guardrails)
	if guardrails.KillSwitch.Active || guardrails.KillSwitch.Fleet != domain.KillSwitchClear {
		t.Fatalf("demo kill-switch clear returned %+v", guardrails.KillSwitch)
	}
	readDemoJSON(t, ctx, client, http.MethodPost, consoleURL+"/api/v1/incidents/"+demoApprovalID+"/reject",
		fmt.Sprintf(`{"actor":"demo-test","ticket_id":%q,"reason":"demo reject"}`, demoApprovalTicket), &updated)
	if updated.State != domain.StateEscalated {
		t.Fatalf("demo reject returned %+v", updated)
	}
	var rejectedCard domain.IncidentCard
	readDemoJSON(t, ctx, client, http.MethodGet, consoleURL+"/api/v1/incidents/"+demoApprovalID+"/card", "", &rejectedCard)
	if rejectedCard.Approval == nil || rejectedCard.Approval.Decision != "rejected" {
		t.Fatalf("demo reject left ticket %+v", rejectedCard.Approval)
	}
}

func TestDemoApprovesSyntheticIncident(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Chdir(t.TempDir())
	t.Setenv(dispatch.DefaultFeishuWebhookEnv, "http://127.0.0.1:1/unused-hook")

	output, sink := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := run(ctx, []string{"demo", "--listen", "127.0.0.1:0"}, sink, io.Discard)
		_ = sink.CloseWithError(err)
		done <- err
	}()
	t.Cleanup(func() {
		cancel()
		_ = output.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("demo returned %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("demo did not exit after cancellation")
		}
		requireEmptyDemoTemp(t, tmp)
	})
	line, err := bufio.NewReader(output).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	consoleURL, ok := strings.CutPrefix(strings.TrimSpace(line), "AegisFleet demo console: ")
	if !ok {
		t.Fatalf("expected console URL, got %q", line)
	}
	consoleURL = strings.TrimSuffix(consoleURL, "/")

	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	var card domain.IncidentCard
	readDemoJSON(t, ctx, client, http.MethodGet, consoleURL+"/api/v1/incidents/"+demoApprovalID+"/card", "", &card)
	if card.State != domain.StateAwaitingApproval || card.Approval == nil || card.Approval.TicketID != demoApprovalTicket {
		t.Fatalf("demo approval card = %+v", card)
	}
	var approved domain.Incident
	readDemoJSON(t, ctx, client, http.MethodPost, consoleURL+"/api/v1/incidents/"+demoApprovalID+"/approve",
		fmt.Sprintf(`{"actor":"demo-test","ticket_id":%q}`, demoApprovalTicket), &approved)
	if approved.State != domain.StateResolved {
		t.Fatalf("demo approve returned %+v", approved)
	}
}

func TestDemoRejectsInvalidArguments(t *testing.T) {
	for _, args := range [][]string{
		{"--listen", "0.0.0.0:8787"}, {"--listen", "[::]:8787"}, {"--listen", ":8787"},
		{"--listen", "example.invalid:8787"}, {"--listen", "127.0.0.1"}, {"unexpected"},
	} {
		if err := run(t.Context(), append([]string{"demo"}, args...), io.Discard, io.Discard); err == nil {
			t.Errorf("demo unexpectedly accepted %q", args)
		}
	}
}

func TestDemoCleansUpAfterStartupError(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	_, sink := io.Pipe()
	_ = sink.Close()
	if err := run(ctx, []string{"demo", "--listen", "127.0.0.1:0"}, sink, io.Discard); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("expected console output failure, got %v", err)
	}
	requireEmptyDemoTemp(t, tmp)
}

func requireEmptyDemoTemp(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Errorf("demo temporary files remained after exit: %v (%v)", entries, err)
	}
}

func readDemoJSON(t *testing.T, ctx context.Context, client *http.Client, method, endpoint, input string, out any) {
	t.Helper()
	body := demoResponse(t, ctx, client, method, endpoint, input)
	if err := json.Unmarshal(body, out); err != nil {
		t.Fatalf("decode %s: %v\n%s", endpoint, err, body)
	}
}

func demoResponse(t *testing.T, ctx context.Context, client *http.Client, method, endpoint, input string) []byte {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, method, endpoint, strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Aegis-Console", "1")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("%s %s: %s, %v\n%s", method, endpoint, resp.Status, err, body)
	}
	return body
}

func TestCLIWithRunningHub(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "live.db")
	configPath := filepath.Join(dir, "config.yaml")
	policyPath, err := filepath.Abs("../../policies/baseline.cedar")
	if err != nil {
		t.Fatal(err)
	}
	cfg := fmt.Sprintf("listen_addr: '127.0.0.1:0'\ndb_path: %q\npolicy_path: %q\n", dbPath, policyPath)
	if err := os.WriteFile(configPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	incidentID := seedProposedIncident(t, ctx, dbPath)

	var serveErr error
	serveDone := make(chan struct{})
	go func() {
		serveErr = run(ctx, []string{"serve", "--config", configPath}, io.Discard, io.Discard)
		close(serveDone)
	}()
	defer func() {
		cancel()
		<-serveDone
		if serveErr != nil {
			t.Errorf("serve returned %v", serveErr)
		}
	}()
	socket, err := app.ControlSocketPath(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	waitForHub(t, ctx, socket, serveDone)

	if store, err := fsm.Open(dbPath, "test"); !errors.Is(err, fsm.ErrLockHeld) {
		if store != nil {
			_ = store.Close()
		}
		t.Fatalf("live hub should own the SQLite writer lock, got %v", err)
	}

	var health app.ProbeSummary
	runCLIJSON(t, ctx, &health, "probe", "--config", configPath, "--json")
	if health.CheckedAt.IsZero() || len(health.Targets) != 0 {
		t.Fatalf("probe returned unexpected empty-fleet summary: %+v", health)
	}

	var card domain.IncidentCard
	runCLIJSON(t, ctx, &card, "incident", "show", incidentID, "--config", configPath, "--json")
	if card.IncidentID != incidentID || card.State != domain.StateProposed {
		t.Fatalf("show returned %+v", card)
	}

	var updated domain.Incident
	runCLIJSON(t, ctx, &updated, "incident", "ack", "--config", configPath, "--id", incidentID, "--json")
	if updated.State != domain.StateProposed {
		t.Fatalf("ack changed state to %s", updated.State)
	}
	runCLIJSON(t, ctx, &updated, "incident", "takeover", "--config", configPath, "--id", incidentID, "--json")
	if updated.State != domain.StateEscalated {
		t.Fatalf("takeover finished in %s", updated.State)
	}

	var incidents []domain.Incident
	runCLIJSON(t, ctx, &incidents, "incident", "list", "--config", configPath, "--json")
	if len(incidents) != 1 || incidents[0].IncidentID != incidentID {
		t.Fatalf("list returned %+v", incidents)
	}
	runCLIJSON(t, ctx, &incidents, "incident", "list", "--config", configPath, "--open-only", "--json")
	if len(incidents) != 0 {
		t.Fatalf("open-only list included terminal incidents: %+v", incidents)
	}

	backup := filepath.Join(dir, "backups", "copy.db")
	if err := run(ctx, []string{"backup", "--config", configPath, "--out", backup}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(backup); err != nil {
		t.Fatalf("online backup missing: %v", err)
	}
	restored, err := fsm.Open(backup, "restored")
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	inc, err := restored.GetIncident(ctx, incidentID)
	if err != nil || inc.State != domain.StateEscalated {
		t.Fatalf("live backup has incident %+v, err %v", inc, err)
	}
}

func seedProposedIncident(t *testing.T, ctx context.Context, dbPath string) string {
	t.Helper()
	store, err := fsm.Open(dbPath, "seed")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	inc, _, err := store.CreateOrGetActiveByDedup(ctx, domain.Incident{
		DedupKey:         "fixture",
		Plane:            domain.PlaneHost,
		PrimaryTargetRef: "host/fixture",
		AutonomyCeiling:  domain.AutonomyL1,
	}, domain.IncidentEvent{})
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []domain.IncidentState{domain.StateCorrelated, domain.StateInvestigating, domain.StateProposed} {
		if _, err := store.Transition(ctx, inc.IncidentID, state, "fixture", "", "", nil, "", nil); err != nil {
			t.Fatal(err)
		}
	}
	return inc.IncidentID
}

func waitForHub(t *testing.T, ctx context.Context, socket string, serveDone <-chan struct{}) {
	t.Helper()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	dialer := net.Dialer{Timeout: 100 * time.Millisecond}
	for {
		conn, err := dialer.DialContext(ctx, "unix", socket)
		if err == nil {
			conn.Close()
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("hub socket %s did not become ready: %v", socket, err)
		case <-serveDone:
			t.Fatal("hub stopped before its control socket became ready")
		case <-tick.C:
		}
	}
}

func runCLIJSON(t *testing.T, ctx context.Context, out any, args ...string) {
	t.Helper()
	var stdout bytes.Buffer
	if err := run(ctx, args, &stdout, io.Discard); err != nil {
		t.Fatalf("%v returned %v", args, err)
	}
	if err := json.Unmarshal(stdout.Bytes(), out); err != nil {
		t.Fatalf("decode CLI JSON: %v\n%s", err, stdout.String())
	}
}

func TestCLIRejectsInvalidRemediationFlags(t *testing.T) {
	configPath := writeCLIConfig(t, t.TempDir())
	for _, args := range [][]string{
		{"incident", "approve"},
		{"incident", "reject", "--config", configPath},
		{"kill-switch"},
		{"kill-switch", "set"},
		{"kill-switch", "set", "--config", configPath, "--scope", "plane"},
		{"runbook"},
		{"runbook", "unlock", "--config", configPath},
		{"incident", "frobnicate", "--config", configPath},
	} {
		if err := run(t.Context(), args, io.Discard, io.Discard); err == nil {
			t.Errorf("CLI unexpectedly accepted %q", args)
		}
	}
}

func TestCLIKillSwitchAndRunbookOffline(t *testing.T) {
	ctx := t.Context()
	configPath := writeCLIConfig(t, t.TempDir())

	var status app.GuardrailsStatus
	runCLIJSON(t, ctx, &status, "kill-switch", "status", "--config", configPath, "--json")
	if status.KillSwitch.Active || status.KillSwitch.Fleet != domain.KillSwitchClear {
		t.Fatalf("initial kill-switch = %+v", status.KillSwitch)
	}

	runCLIJSON(t, ctx, &status, "kill-switch", "set", "--config", configPath, "--scope", "fleet", "--json")
	if !status.KillSwitch.Active || status.KillSwitch.Fleet != domain.KillSwitchFleet {
		t.Fatalf("armed kill-switch = %+v", status.KillSwitch)
	}
	runCLIJSON(t, ctx, &status, "kill-switch", "status", "--config", configPath, "--json")
	if !status.KillSwitch.Active || status.KillSwitch.Fleet != domain.KillSwitchFleet {
		t.Fatalf("persisted kill-switch = %+v", status.KillSwitch)
	}

	runCLIJSON(t, ctx, &status, "kill-switch", "clear", "--config", configPath, "--scope", "fleet", "--json")
	if status.KillSwitch.Active || status.KillSwitch.Fleet != domain.KillSwitchClear {
		t.Fatalf("cleared kill-switch = %+v", status.KillSwitch)
	}

	var runbooks []app.RunbookStatus
	runCLIJSON(t, ctx, &runbooks, "runbook", "list", "--config", configPath, "--json")
	if runbooks == nil {
		t.Fatal("runbook list returned null JSON")
	}
}

func TestCLIReadOnlyRemediationDoesNotCreateDatabase(t *testing.T) {
	dir := t.TempDir()
	dbDir := filepath.Join(dir, "state")
	configPath := writeCLIReadOnlyConfig(t, dir, filepath.Join(dbDir, "live.db"))
	assertNoDBDir := func() {
		t.Helper()
		if _, err := os.Lstat(dbDir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("query should leave the database directory absent, stat returned %v", err)
		}
	}

	var status app.GuardrailsStatus
	runCLIJSON(t, t.Context(), &status, "kill-switch", "status", "--config", configPath, "--json")
	if status.KillSwitch.Active || status.KillSwitch.Fleet != domain.KillSwitchClear || !status.RemediationEnabled {
		t.Errorf("initial guardrails = %+v", status)
	}
	assertNoDBDir()

	var runbooks []app.RunbookStatus
	runCLIJSON(t, t.Context(), &runbooks, "runbook", "list", "--config", configPath, "--json")
	if len(runbooks) != 1 || runbooks[0].RunbookID != demoRunbookID || !runbooks[0].Enabled {
		t.Errorf("configured runbooks = %+v", runbooks)
	}
	assertNoDBDir()
}

func TestCLIReadOnlyRemediationPreservesDatabase(t *testing.T) {
	ctx := t.Context()
	var deliveries atomic.Int32
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deliveries.Add(1)
		_, _ = io.WriteString(w, `{"code":0}`)
	}))
	t.Cleanup(webhook.Close)
	t.Setenv(dispatch.DefaultFeishuWebhookEnv, webhook.URL)

	dir := t.TempDir()
	dbDir := filepath.Join(dir, "state")
	dbPath := filepath.Join(dbDir, "live.db")
	configPath := writeCLIReadOnlyConfig(t, dir, dbPath)
	incidentID := seedProposedIncident(t, ctx, dbPath)
	updatedAt := time.Now().UTC().Truncate(time.Second)
	store, err := fsm.Open(dbPath, "seed")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.Transition(ctx, incidentID, domain.StateVerifying, "fixture", "", "", nil, "", nil); err != nil {
		t.Fatal(err)
	}
	const outboxKey = "fixture-pending"
	if inserted, err := store.EnqueueOutbox(ctx, domain.OutboxEntry{
		OutboxKey: outboxKey, IncidentID: incidentID, Channel: dispatch.ChannelFeishu,
		PayloadJSON: fmt.Sprintf(`{"incident_id":%q,"state":%q}`, incidentID, domain.StateVerifying),
	}); err != nil || !inserted {
		t.Fatalf("seed pending outbox: inserted=%t, error=%v", inserted, err)
	}
	if err := store.SaveGuardrailState(ctx, domain.GuardrailSnapshot{
		PlaneKills: map[string]domain.KillSwitchState{"host": domain.KillSwitchPlane},
		RunbookLocks: map[string]domain.RunbookLockRec{
			demoRunbookID: {Locked: true, Consecutive: 2, Rollbacks: []time.Time{updatedAt}},
		},
		UpdatedAt: updatedAt,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertRunbook(ctx, domain.RunbookRecord{
		RunbookID: demoRunbookID, RunbookVersion: demoRunbookVersion, Enabled: false,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	// Seed a known directory mtime so even transient SQLite sidecars are detectable.
	dirTimestamp := time.Unix(946684800, 0)
	if err := os.Chtimes(dbDir, dirTimestamp, dirTimestamp); err != nil {
		t.Fatal(err)
	}
	before := make(map[string][]byte)
	for _, path := range []string{dbPath, dbPath + ".lock"} {
		before[path], err = os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
	}
	assertNoWrites := func() {
		t.Helper()
		if received := deliveries.Load(); received != 0 {
			t.Errorf("query sent %d webhook notifications", received)
		}
		dsn := url.URL{Scheme: "file", Path: dbPath, RawQuery: "mode=ro&immutable=1"}
		db, err := sql.Open("sqlite", dsn.String())
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		var incidentState domain.IncidentState
		var deliveryState string
		var attempts int
		if err := db.QueryRowContext(ctx, `SELECT i.state, o.delivery_state, o.attempts
			FROM incidents i JOIN dispatch_outbox o ON o.incident_id = i.incident_id
			WHERE i.incident_id = ? AND o.outbox_key = ?`, incidentID, outboxKey).
			Scan(&incidentState, &deliveryState, &attempts); err != nil {
			t.Fatal(err)
		}
		if incidentState != domain.StateVerifying || deliveryState != "pending" || attempts != 0 {
			t.Errorf("query changed incident or outbox: incident=%s, delivery=%s, attempts=%d", incidentState, deliveryState, attempts)
		}
		info, err := os.Stat(dbDir)
		if err != nil {
			t.Fatal(err)
		}
		if !info.ModTime().Equal(dirTimestamp) {
			t.Errorf("database directory was modified at %v", info.ModTime())
		}
		for path, want := range before {
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("query modified %s", path)
			}
		}
	}

	var status app.GuardrailsStatus
	runCLIJSON(t, ctx, &status, "kill-switch", "status", "--config", configPath, "--json")
	if !status.KillSwitch.Active || status.KillSwitch.Fleet != domain.KillSwitchClear ||
		status.KillSwitch.Planes["host"] != domain.KillSwitchPlane || !status.UpdatedAt.Equal(updatedAt) {
		t.Errorf("persisted guardrails = %+v", status)
	}
	assertNoWrites()

	var runbooks []app.RunbookStatus
	runCLIJSON(t, ctx, &runbooks, "runbook", "list", "--config", configPath, "--json")
	if len(runbooks) != 1 || runbooks[0].RunbookID != demoRunbookID || runbooks[0].Enabled ||
		!runbooks[0].L3Locked || runbooks[0].ConsecutiveFail != 2 || runbooks[0].Rollbacks24h != 1 {
		t.Errorf("persisted runbooks = %+v", runbooks)
	}
	assertNoWrites()
}

func TestCLIReadOnlyRemediationUncheckpointedWAL(t *testing.T) {
	ctx := t.Context()
	srcDir := filepath.Join(t.TempDir(), "writer")
	srcDB := filepath.Join(srcDir, "live.db")

	store, err := fsm.Open(srcDB, "seed")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveGuardrailState(ctx, domain.GuardrailSnapshot{
		UpdatedAt: time.Now().UTC().Add(-time.Hour).Truncate(time.Second),
	}); err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	if err := store.UpsertRunbook(ctx, domain.RunbookRecord{
		RunbookID: demoRunbookID, RunbookVersion: demoRunbookVersion, Enabled: true,
	}); err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	writerDB, err := sql.Open("sqlite", srcDB)
	if err != nil {
		t.Fatal(err)
	}
	writerDB.SetMaxOpenConns(1)
	if _, err := writerDB.ExecContext(ctx, `PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA wal_autocheckpoint=0;`); err != nil {
		_ = writerDB.Close()
		t.Fatal(err)
	}

	updatedAt := time.Now().UTC().Truncate(time.Second)
	snapJSON, err := json.Marshal(domain.GuardrailSnapshot{
		TargetKills: map[string]domain.KillSwitchState{
			demoServiceHost: domain.KillSwitchTarget,
		},
		RunbookLocks: map[string]domain.RunbookLockRec{
			demoRunbookID: {Locked: true, Consecutive: 3, Rollbacks: []time.Time{updatedAt}},
		},
		UpdatedAt: updatedAt,
	})
	if err != nil {
		_ = writerDB.Close()
		t.Fatal(err)
	}
	tsStr := updatedAt.Format(time.RFC3339Nano)
	if _, err := writerDB.ExecContext(ctx,
		`INSERT OR REPLACE INTO guardrail_state (id, snapshot_json, updated_at) VALUES (1, ?, ?)`,
		string(snapJSON), tsStr,
	); err != nil {
		_ = writerDB.Close()
		t.Fatal(err)
	}
	if _, err := writerDB.ExecContext(ctx,
		`UPDATE runbook_registry SET enabled = 0, updated_at = ? WHERE runbook_id = ?`,
		tsStr, demoRunbookID,
	); err != nil {
		_ = writerDB.Close()
		t.Fatal(err)
	}

	// Copy live.db and uncheckpointed live.db-wal while writerDB is still open (no checkpoint),
	// leaving out -shm and .lock completely.
	dbBytes, err := os.ReadFile(srcDB)
	if err != nil {
		_ = writerDB.Close()
		t.Fatal(err)
	}
	walBytes, err := os.ReadFile(srcDB + "-wal")
	if err != nil {
		_ = writerDB.Close()
		t.Fatal(err)
	}
	if len(walBytes) == 0 {
		_ = writerDB.Close()
		t.Fatal("expected non-empty uncheckpointed WAL file")
	}
	if err := writerDB.Close(); err != nil {
		t.Fatal(err)
	}

	dstDir := filepath.Join(t.TempDir(), "copied")
	if err := os.Mkdir(dstDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dstDB := filepath.Join(dstDir, "live.db")
	dstWAL := dstDB + "-wal"
	if err := os.WriteFile(dstDB, dbBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dstWAL, walBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// Prove the updates live strictly in live.db-wal and were not checkpointed into live.db.
	immDSN := url.URL{Scheme: "file", Path: dstDB, RawQuery: "mode=ro&immutable=1"}
	immDB, err := sql.Open("sqlite", immDSN.String())
	if err != nil {
		t.Fatal(err)
	}
	var baseEnabled int
	var baseSnapRaw []byte
	if err := immDB.QueryRowContext(ctx, `SELECT enabled FROM runbook_registry WHERE runbook_id = ?`, demoRunbookID).Scan(&baseEnabled); err != nil {
		_ = immDB.Close()
		t.Fatal(err)
	}
	if err := immDB.QueryRowContext(ctx, `SELECT snapshot_json FROM guardrail_state WHERE id = 1`).Scan(&baseSnapRaw); err != nil {
		_ = immDB.Close()
		t.Fatal(err)
	}
	if err := immDB.Close(); err != nil {
		t.Fatal(err)
	}
	var baseSnap domain.GuardrailSnapshot
	if err := json.Unmarshal(baseSnapRaw, &baseSnap); err != nil {
		t.Fatal(err)
	}
	if baseEnabled != 1 || len(baseSnap.TargetKills) != 0 || len(baseSnap.RunbookLocks) != 0 {
		t.Fatalf("expected base live.db without WAL to keep old state, got enabled=%d snap=%+v", baseEnabled, baseSnap)
	}

	fixedTime := time.Unix(946684800, 0)
	for _, p := range []string{dstDB, dstWAL, dstDir} {
		if err := os.Chtimes(p, fixedTime, fixedTime); err != nil {
			t.Fatal(err)
		}
	}

	configPath := writeCLIReadOnlyConfig(t, t.TempDir(), dstDB)

	assertUnchanged := func() {
		t.Helper()
		for _, absent := range []string{dstDB + "-shm", dstDB + ".lock"} {
			if _, err := os.Lstat(absent); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("expected %s to remain absent, stat returned %v", absent, err)
			}
		}
		entries, err := os.ReadDir(dstDir)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		if !slices.Equal(names, []string{"live.db", "live.db-wal"}) {
			t.Errorf("unexpected files in copied DB dir: %v", names)
		}
		for _, check := range []struct {
			path string
			want []byte
		}{
			{path: dstDB, want: dbBytes},
			{path: dstWAL, want: walBytes},
		} {
			got, err := os.ReadFile(check.path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, check.want) {
				t.Errorf("query modified bytes of %s", check.path)
			}
			info, err := os.Stat(check.path)
			if err != nil {
				t.Fatal(err)
			}
			if !info.ModTime().Equal(fixedTime) {
				t.Errorf("%s mtime changed to %v, want %v", check.path, info.ModTime(), fixedTime)
			}
		}
		dirInfo, err := os.Stat(dstDir)
		if err != nil {
			t.Fatal(err)
		}
		if !dirInfo.ModTime().Equal(fixedTime) {
			t.Errorf("copied DB dir mtime changed to %v, want %v", dirInfo.ModTime(), fixedTime)
		}
	}

	var status app.GuardrailsStatus
	runCLIJSON(t, ctx, &status, "kill-switch", "status", "--config", configPath, "--json")
	if !status.KillSwitch.Active || status.KillSwitch.Fleet != domain.KillSwitchClear ||
		status.KillSwitch.Targets[demoServiceHost] != domain.KillSwitchTarget ||
		!status.RunbookLocks[demoRunbookID].Locked || status.RunbookLocks[demoRunbookID].Consecutive != 3 ||
		!status.UpdatedAt.Equal(updatedAt) {
		t.Fatalf("uncheckpointed WAL guardrails = %+v", status)
	}
	assertUnchanged()

	var runbooks []app.RunbookStatus
	runCLIJSON(t, ctx, &runbooks, "runbook", "list", "--config", configPath, "--json")
	if len(runbooks) != 1 || runbooks[0].RunbookID != demoRunbookID || runbooks[0].Enabled ||
		!runbooks[0].L3Locked || runbooks[0].ConsecutiveFail != 3 || runbooks[0].Rollbacks24h != 1 {
		t.Fatalf("uncheckpointed WAL runbooks = %+v", runbooks)
	}
	assertUnchanged()
}

func TestCLIReadOnlyRemediationRejectsRollbackJournal(t *testing.T) {
	ctx := t.Context()
	dbDir := filepath.Join(t.TempDir(), "state")
	dbPath := filepath.Join(dbDir, "live.db")
	store, err := fsm.Open(dbPath, "seed")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	journalPath := dbPath + "-journal"
	if err := os.WriteFile(journalPath, []byte("rollback-journal-fixture"), 0o600); err != nil {
		t.Fatal(err)
	}

	fixedTime := time.Unix(946684800, 0)
	tracked := []string{dbPath, journalPath, dbPath + ".lock"}
	before := make(map[string][]byte, len(tracked))
	for _, p := range tracked {
		before[p], err = os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, fixedTime, fixedTime); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chtimes(dbDir, fixedTime, fixedTime); err != nil {
		t.Fatal(err)
	}

	configPath := writeCLIReadOnlyConfig(t, t.TempDir(), dbPath)
	for _, args := range [][]string{
		{"kill-switch", "status", "--config", configPath, "--json"},
		{"runbook", "list", "--config", configPath, "--json"},
	} {
		var stdout, stderr bytes.Buffer
		err := run(ctx, args, &stdout, &stderr)
		if err == nil || !strings.Contains(err.Error(), "rollback journal") {
			t.Fatalf("%v returned err=%v (stdout=%q), want rollback journal error", args, err, stdout.String())
		}
	}

	for p, want := range before {
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("rollback journal check modified %s", p)
		}
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if !info.ModTime().Equal(fixedTime) {
			t.Errorf("%s mtime changed to %v, want %v", p, info.ModTime(), fixedTime)
		}
	}
	dirInfo, err := os.Stat(dbDir)
	if err != nil {
		t.Fatal(err)
	}
	if !dirInfo.ModTime().Equal(fixedTime) {
		t.Errorf("db dir mtime changed to %v, want %v", dirInfo.ModTime(), fixedTime)
	}
}

func TestCLIReadOnlyRemediationPhase0V1Schema(t *testing.T) {
	ctx := t.Context()
	dbDir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dbDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dbDir, "phase0.db")

	const (
		legacyID      = "legacy-phase0-restart"
		legacyVersion = "0.9.0"
		legacyDigest  = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	)
	legacyDoc, err := json.Marshal(runbook.Policy{
		APIVersion: "aegisfleet.io/v1",
		Kind:       "RunbookPolicy",
		Metadata: runbook.Metadata{
			Name:    legacyID,
			Version: legacyVersion,
			Plane:   domain.PlaneHost,
		},
		Spec: runbook.PolicySpec{
			AutonomyCeiling: domain.AutonomyL2,
			Risk:            domain.RiskR1,
			DispatchTarget:  domain.DispatchHumanTicket,
			Actions:         []runbook.ActionSpec{{Kind: domain.ActionRestartAllowlistedUnit}},
			Rollback:        runbook.RollbackSpec{Kind: domain.RollbackStopUnit},
		},
		Digest: legacyDigest,
	})
	if err != nil {
		t.Fatal(err)
	}

	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.ExecContext(ctx, `
		CREATE TABLE schema_meta (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			schema_version INTEGER NOT NULL,
			writer_generation INTEGER NOT NULL,
			last_fencing_token INTEGER NOT NULL DEFAULT 0,
			hub_id TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);
		INSERT INTO schema_meta (id, schema_version, writer_generation, last_fencing_token, hub_id, updated_at)
		VALUES (1, 1, 1, 0, 'hub-phase0', '2026-01-01T00:00:00Z');
		CREATE TABLE runbook_registry (
			runbook_id TEXT PRIMARY KEY,
			doc_json TEXT NOT NULL,
			enabled INTEGER NOT NULL
		);
	`); err != nil {
		_ = rawDB.Close()
		t.Fatal(err)
	}
	if _, err := rawDB.ExecContext(ctx,
		`INSERT INTO runbook_registry (runbook_id, doc_json, enabled) VALUES (?, ?, 0)`,
		legacyID, string(legacyDoc),
	); err != nil {
		_ = rawDB.Close()
		t.Fatal(err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatal(err)
	}

	fixedTime := time.Unix(946684800, 0)
	beforeBytes, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{dbPath, dbDir} {
		if err := os.Chtimes(p, fixedTime, fixedTime); err != nil {
			t.Fatal(err)
		}
	}

	cfgDir := t.TempDir()
	policyPath, err := filepath.Abs("../../policies/baseline.cedar")
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(cfgDir, "config.yaml")
	cfgContent := fmt.Sprintf("hub_id: hub-phase0\ndb_path: %q\npolicy_path: %q\n", dbPath, policyPath)
	if err := os.WriteFile(configPath, []byte(cfgContent), 0o600); err != nil {
		t.Fatal(err)
	}

	var status app.GuardrailsStatus
	runCLIJSON(t, ctx, &status, "kill-switch", "status", "--config", configPath, "--json")
	if status.KillSwitch.Active || status.KillSwitch.Fleet != domain.KillSwitchClear ||
		len(status.KillSwitch.Planes) != 0 || len(status.KillSwitch.Targets) != 0 {
		t.Fatalf("v1 kill-switch status = %+v, want clear", status.KillSwitch)
	}

	var runbooks []app.RunbookStatus
	runCLIJSON(t, ctx, &runbooks, "runbook", "list", "--config", configPath, "--json")
	if len(runbooks) != 1 || runbooks[0].RunbookID != legacyID || runbooks[0].Version != legacyVersion ||
		runbooks[0].Plane != domain.PlaneHost || runbooks[0].Risk != domain.RiskR1 ||
		runbooks[0].AutonomyCeiling != domain.AutonomyL2 || runbooks[0].ActionKind != domain.ActionRestartAllowlistedUnit ||
		runbooks[0].RollbackKind != domain.RollbackStopUnit || runbooks[0].Digest != legacyDigest ||
		runbooks[0].Enabled {
		t.Fatalf("v1 runbook list = %+v", runbooks)
	}

	afterBytes, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterBytes, beforeBytes) {
		t.Fatalf("read-only CLI modified Phase 0 v1 database bytes")
	}
	for _, p := range []string{dbPath, dbDir} {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if !info.ModTime().Equal(fixedTime) {
			t.Errorf("%s mtime changed to %v, want %v", p, info.ModTime(), fixedTime)
		}
	}
	entries, err := os.ReadDir(dbDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "phase0.db" {
		t.Fatalf("unexpected sidecar files in Phase 0 DB dir: %v", entries)
	}

	dsn := url.URL{Scheme: "file", Path: dbPath, RawQuery: "mode=ro&immutable=1"}
	checkDB, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		t.Fatal(err)
	}
	defer checkDB.Close()
	var schemaVer int
	if err := checkDB.QueryRowContext(ctx, `SELECT schema_version FROM schema_meta WHERE id = 1`).Scan(&schemaVer); err != nil {
		t.Fatal(err)
	}
	if schemaVer != 1 {
		t.Fatalf("schema_version = %d, want 1 (must not migrate)", schemaVer)
	}
	var hasGuardrail bool
	if err := checkDB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'guardrail_state')`).Scan(&hasGuardrail); err != nil {
		t.Fatal(err)
	}
	if hasGuardrail {
		t.Fatal("guardrail_state table was unexpectedly created on v1 database")
	}
	var registryCols int
	if err := checkDB.QueryRowContext(ctx, `SELECT count(*) FROM pragma_table_info('runbook_registry')`).Scan(&registryCols); err != nil {
		t.Fatal(err)
	}
	if registryCols != 3 {
		t.Fatalf("runbook_registry column count = %d, want 3", registryCols)
	}
}

func TestCLIReadOnlyRemediationRejectsCorruptAndEmptySchemas(t *testing.T) {
	ctx := t.Context()

	writeDBConfig := func(t *testing.T, dbPath string) string {
		t.Helper()
		policyPath, err := filepath.Abs("../../policies/baseline.cedar")
		if err != nil {
			t.Fatal(err)
		}
		configPath := filepath.Join(t.TempDir(), "config.yaml")
		cfg := fmt.Sprintf("hub_id: hub-corrupt-test\ndb_path: %q\npolicy_path: %q\n", dbPath, policyPath)
		if err := os.WriteFile(configPath, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		return configPath
	}

	t.Run("v2 missing guardrail_state", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "missing-guardrail.db")
		db, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `
			CREATE TABLE schema_meta (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				schema_version INTEGER NOT NULL,
				writer_generation INTEGER NOT NULL,
				last_fencing_token INTEGER NOT NULL DEFAULT 0,
				hub_id TEXT NOT NULL,
				updated_at TEXT NOT NULL
			);
			INSERT INTO schema_meta (id, schema_version, writer_generation, last_fencing_token, hub_id, updated_at)
			VALUES (1, 2, 1, 0, 'hub-v2', '2026-01-01T00:00:00Z');
			CREATE TABLE runbook_registry (
				runbook_id TEXT PRIMARY KEY,
				runbook_version TEXT NOT NULL DEFAULT '',
				digest TEXT NOT NULL DEFAULT '',
				doc_json TEXT NOT NULL,
				enabled INTEGER NOT NULL,
				updated_at TEXT NOT NULL DEFAULT ''
			);
		`); err != nil {
			_ = db.Close()
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}

		configPath := writeDBConfig(t, dbPath)
		for _, args := range [][]string{
			{"kill-switch", "status", "--config", configPath, "--json"},
			{"runbook", "list", "--config", configPath, "--json"},
		} {
			err := run(ctx, args, io.Discard, io.Discard)
			if err == nil || !strings.Contains(err.Error(), "remediation tables missing from database schema v2") {
				t.Fatalf("%v returned err=%v, want missing remediation tables error", args, err)
			}
		}
	})

	t.Run("v2 incomplete runbook_registry schema", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "incomplete-registry.db")
		db, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `
			CREATE TABLE schema_meta (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				schema_version INTEGER NOT NULL,
				writer_generation INTEGER NOT NULL,
				last_fencing_token INTEGER NOT NULL DEFAULT 0,
				hub_id TEXT NOT NULL,
				updated_at TEXT NOT NULL
			);
			INSERT INTO schema_meta (id, schema_version, writer_generation, last_fencing_token, hub_id, updated_at)
			VALUES (1, 2, 1, 0, 'hub-v2', '2026-01-01T00:00:00Z');
			CREATE TABLE guardrail_state (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				snapshot_json TEXT NOT NULL,
				updated_at TEXT NOT NULL
			);
			CREATE TABLE runbook_registry (
				runbook_id TEXT PRIMARY KEY,
				runbook_version TEXT NOT NULL DEFAULT '',
				doc_json TEXT NOT NULL,
				enabled INTEGER NOT NULL
			);
		`); err != nil {
			_ = db.Close()
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}

		configPath := writeDBConfig(t, dbPath)
		for _, args := range [][]string{
			{"kill-switch", "status", "--config", configPath, "--json"},
			{"runbook", "list", "--config", configPath, "--json"},
		} {
			err := run(ctx, args, io.Discard, io.Discard)
			if err == nil || !strings.Contains(err.Error(), "incomplete runbook registry schema") {
				t.Fatalf("%v returned err=%v, want incomplete runbook registry schema error", args, err)
			}
		}
	})

	t.Run("empty 0-byte db file", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "empty.db")
		if err := os.WriteFile(dbPath, nil, 0o600); err != nil {
			t.Fatal(err)
		}

		configPath := writeDBConfig(t, dbPath)
		for _, args := range [][]string{
			{"kill-switch", "status", "--config", configPath, "--json"},
			{"runbook", "list", "--config", configPath, "--json"},
		} {
			err := run(ctx, args, io.Discard, io.Discard)
			if err == nil || !strings.Contains(err.Error(), "database is empty") {
				t.Fatalf("%v returned err=%v, want database is empty error", args, err)
			}
		}
	})
}

func writeCLIReadOnlyConfig(t *testing.T, dir, dbPath string) string {
	t.Helper()
	runbooksDir := filepath.Join(dir, "runbooks")
	if err := os.Mkdir(runbooksDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runbooksDir, demoRunbookID+".yaml"), []byte(demoSystemdRunbookYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.yaml")
	policyPath, err := filepath.Abs("../../policies/baseline.cedar")
	if err != nil {
		t.Fatal(err)
	}
	config := fmt.Sprintf("db_path: %q\npolicy_path: %q\nremediation:\n  enabled: true\n  runbooks_dir: %q\n", dbPath, policyPath, runbooksDir)
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	return configPath
}

func TestCLIConfigValidatesConsoleBaseURL(t *testing.T) {
	const marker = "sensitive-fixture"
	for _, tc := range []struct {
		name string
		url  string
		ok   bool
	}{
		{name: "http origin", url: "http://127.0.0.1:8787", ok: true},
		{name: "https path", url: "https://console.example.invalid/ops%3F%23", ok: true},
		{name: "credentials", url: "https://user:" + marker + "@console.example.invalid/ops"},
		{name: "query", url: "https://console.example.invalid/ops?token=" + marker},
		{name: "fragment", url: "https://console.example.invalid/ops#" + marker},
		{name: "empty query", url: "https://console.example.invalid/" + marker + "?"},
		{name: "empty fragment", url: "https://console.example.invalid/" + marker + "#"},
		{name: "invalid scheme", url: "ftp://console.example.invalid/" + marker},
		{name: "missing host", url: "https:///" + marker},
		{name: "malformed URL with credentials", url: "https://user:" + marker + "@console.example.invalid/%zz"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configPath := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(configPath, []byte(fmt.Sprintf("console_base_url: %q\n", tc.url)), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := readConfig(configPath)
			if tc.ok {
				if err != nil || cfg.ConsoleBaseURL != tc.url {
					t.Fatalf("loaded console_base_url = %q, error = %v", cfg.ConsoleBaseURL, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "console_base_url") || strings.Contains(err.Error(), marker) {
				t.Fatalf("expected console_base_url validation error without the input value, got %v", err)
			}
		})
	}
}

func TestCLIWithRunningHubRemediation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "live.db")
	configPath := writeCLIConfig(t, dir)
	rejectID := seedAwaitingApproval(t, ctx, dbPath, "inc-cli-reject", "tkt-cli-reject")
	secondID := seedAwaitingApproval(t, ctx, dbPath, "inc-cli-reject-pos", "tkt-cli-reject-pos")

	var serveErr error
	serveDone := make(chan struct{})
	go func() {
		serveErr = run(ctx, []string{"serve", "--config", configPath}, io.Discard, io.Discard)
		close(serveDone)
	}()
	defer func() {
		cancel()
		<-serveDone
		if serveErr != nil {
			t.Errorf("serve returned %v", serveErr)
		}
	}()
	socket, err := app.ControlSocketPath(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	waitForHub(t, ctx, socket, serveDone)

	if store, err := fsm.Open(dbPath, "test"); !errors.Is(err, fsm.ErrLockHeld) {
		if store != nil {
			_ = store.Close()
		}
		t.Fatalf("live hub should own the SQLite writer lock, got %v", err)
	}

	var status app.GuardrailsStatus
	runCLIJSON(t, ctx, &status, "kill-switch", "status", "--config", configPath, "--json")
	if status.KillSwitch.Fleet != domain.KillSwitchClear {
		t.Fatalf("online kill-switch status = %+v", status.KillSwitch)
	}
	runCLIJSON(t, ctx, &status, "kill-switch", "set", "--config", configPath, "--json")
	if !status.KillSwitch.Active {
		t.Fatalf("online kill-switch set = %+v", status.KillSwitch)
	}
	runCLIJSON(t, ctx, &status, "kill-switch", "clear", "--config", configPath, "--json")
	if status.KillSwitch.Active {
		t.Fatalf("online kill-switch clear = %+v", status.KillSwitch)
	}

	var runbooks []app.RunbookStatus
	runCLIJSON(t, ctx, &runbooks, "runbook", "list", "--config", configPath, "--json")

	var rejected domain.Incident
	runCLIJSON(t, ctx, &rejected, "incident", "reject", "--config", configPath, "--id", rejectID, "--ticket", "tkt-cli-reject", "--reason", "cli reject", "--json")
	if rejected.State != domain.StateEscalated {
		t.Fatalf("online reject finished in %s", rejected.State)
	}
	runCLIJSON(t, ctx, &rejected, "incident", "reject", secondID, "--config", configPath, "--json")
	if rejected.IncidentID != secondID || rejected.State != domain.StateEscalated {
		t.Fatalf("positional reject returned %+v", rejected)
	}
}

func writeCLIConfig(t *testing.T, dir string) string {
	t.Helper()
	dbPath := filepath.Join(dir, "live.db")
	configPath := filepath.Join(dir, "config.yaml")
	policyPath, err := filepath.Abs("../../policies/baseline.cedar")
	if err != nil {
		t.Fatal(err)
	}
	cfg := fmt.Sprintf("hub_id: hub-cli-test\nlisten_addr: '127.0.0.1:0'\ndb_path: %q\npolicy_path: %q\n", dbPath, policyPath)
	if err := os.WriteFile(configPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return configPath
}

func seedAwaitingApproval(t *testing.T, ctx context.Context, dbPath, incidentID, ticketID string) string {
	t.Helper()
	store, err := fsm.Open(dbPath, "hub-cli-test")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	inc, _, err := store.CreateOrGetActiveByDedup(ctx, domain.Incident{
		IncidentID: incidentID, DedupKey: incidentID, Plane: domain.PlaneHost, PrimaryTargetRef: "linux-node-a",
		AutonomyCeiling: domain.AutonomyL2, Risk: domain.RiskR1,
	}, domain.IncidentEvent{})
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []domain.IncidentState{
		domain.StateCorrelated, domain.StateInvestigating, domain.StateProposed, domain.StateAwaitingApproval,
	} {
		if _, err := store.Transition(ctx, inc.IncidentID, state, "fixture", "", "", nil, "", nil); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	if _, err := store.CreateApprovalTicket(ctx, domain.ApprovalTicket{
		TicketID: ticketID, IncidentID: inc.IncidentID, ProposalID: incidentID + "-proposal",
		RunbookID: demoRunbookID, RunbookVersion: demoRunbookVersion,
		RunbookDigest: "sha256:" + strings.Repeat("b", 64),
		DryRunDigest:  "sha256:" + strings.Repeat("a", 64), ActionKind: domain.ActionRestartAllowlistedUnit,
		TargetRef: "linux-node-a", ParamsJSON: `{"unit":"aegis-sample.service"}`,
		CreatedAt: now, ExpiresAt: now.Add(30 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	return inc.IncidentID
}
