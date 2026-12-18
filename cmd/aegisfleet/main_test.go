package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/magele758/aegisfleet/internal/app"
	"github.com/magele758/aegisfleet/internal/dispatch"
	"github.com/magele758/aegisfleet/internal/domain"
	"github.com/magele758/aegisfleet/internal/fsm"
)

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
		HubID        string `json:"hub_id"`
		Version      string `json:"version"`
		Ready        bool   `json:"ready"`
		AuthRequired bool   `json:"auth_required"`
		Hosts        []struct{ Name string }
		Clusters     []struct{ Name string }
	}
	readDemoJSON(t, ctx, client, http.MethodGet, consoleURL+"/api/v1/overview", "", &overview)
	if overview.HubID != "hub-demo" || overview.Version != version || !overview.Ready || overview.AuthRequired ||
		len(overview.Hosts) != 2 || overview.Hosts[0].Name != demoServiceHost || overview.Hosts[1].Name != demoStorageHost ||
		len(overview.Clusters) != 1 || overview.Clusters[0].Name != demoCluster {
		t.Fatalf("unexpected demo overview: %+v", overview)
	}
	var incidents []domain.Incident
	readDemoJSON(t, ctx, client, http.MethodGet, consoleURL+"/api/v1/incidents", "", &incidents)
	expectedStates := map[string]domain.IncidentState{
		"inc-demo-service": domain.StateProposed, "inc-demo-pod": domain.StateEscalated, "inc-demo-storage": domain.StateResolved,
	}
	if len(incidents) != len(expectedStates) {
		t.Fatalf("expected 3 demo incidents, got %+v", incidents)
	}
	for _, inc := range incidents {
		if inc.State != expectedStates[inc.IncidentID] {
			t.Fatalf("unexpected seeded incident: %+v", inc)
		}
		item := consoleURL + "/api/v1/incidents/" + inc.IncidentID
		var card domain.IncidentCard
		readDemoJSON(t, ctx, client, http.MethodGet, item+"/card", "", &card)
		if card.IncidentID != inc.IncidentID || card.State != inc.State || card.Summary == "" || card.Trigger == "" || len(card.Hypotheses) != 2 || len(card.EvidenceRefs) == 0 {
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
