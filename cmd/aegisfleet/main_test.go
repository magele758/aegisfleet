package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/magele758/aegisfleet/internal/app"
	"github.com/magele758/aegisfleet/internal/domain"
	"github.com/magele758/aegisfleet/internal/fsm"
)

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
