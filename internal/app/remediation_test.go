package app_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/magele758/aegisfleet/internal/adapter/host"
	"github.com/magele758/aegisfleet/internal/app"
	"github.com/magele758/aegisfleet/internal/domain"
	"github.com/magele758/aegisfleet/internal/execute"
	"github.com/magele758/aegisfleet/internal/fsm"
	"github.com/magele758/aegisfleet/internal/runbook"
)

const (
	remHostTarget      = "linux-sample"
	remUnitName        = "aegis-sample.service"
	remSystemdRunbook  = "stateless-systemd-restart"
	remDiskRunbook     = "linux-disk-safe-reclaim"
	remRunbookVersion  = "1.0.0"
	remConsoleBaseURL  = "https://console.aegis-sample.invalid/console"
	remWebhookToken    = "aegis-sample-webhook-token"
	remRawAlertMarker  = "AEGIS_SAMPLE_RAW_ALERT_SENTINEL"
	remRawProbeMarker  = "AEGIS_SAMPLE_RAW_PROBE_SENTINEL"
	remSystemdAlertFmt = `{"status":"firing","severity":"critical","target_ref":%q,"workload":"aegis-sample.service","symptom_class":"systemd-unit-failed","summary":"` + remRawAlertMarker + ` aegis-sample.service exited"}`
	remDiskAlertFmt    = `{"status":"firing","severity":"critical","target_ref":%q,"symptom_class":"disk-capacity","summary":"` + remRawAlertMarker + ` root disk above threshold"}`
)

func remShippedRunbooksDir() string {
	return filepath.Join("..", "..", "runbooks")
}

// remClock is a race-safe controllable clock that always starts at wall-clock UTC now
// so fsm.Store.DecideApprovalTicket's wall-clock expiry guard agrees with tests.
type remClock struct {
	mu  sync.Mutex
	now time.Time
}

func newRemClock() *remClock {
	return &remClock{now: time.Now().UTC()}
}

func (c *remClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *remClock) Advance(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	return c.now
}

func remExecConfig(clock *remClock) execute.Config {
	return execute.Config{
		LeaseDuration:      5 * time.Second,
		LeaseRenewInterval: 1 * time.Second,
		VerifyWindowR1:     20 * time.Millisecond,
		VerifyWindowR2:     30 * time.Millisecond,
		VerifyPollInterval: 10 * time.Millisecond,
		Now:                clock.Now,
		Sleep: func(ctx context.Context, _ time.Duration) error {
			return ctx.Err()
		},
	}
}

func remConfig(t *testing.T, hosts ...domain.HostTargetCfg) domain.AegisConfig {
	t.Helper()
	cfg := testConfig(t)
	cfg.HubID = "aegis-sample-hub"
	cfg.WebhookToken = remWebhookToken
	cfg.ConsoleBaseURL = remConsoleBaseURL
	if len(hosts) == 0 {
		hosts = []domain.HostTargetCfg{remHostCfg(remHostTarget, "tailscale-linux-nodes")}
	}
	cfg.Hosts = hosts
	cfg.Remediation = domain.RemediationCfg{
		Enabled:     true,
		RunbooksDir: remShippedRunbooksDir(),
	}
	return cfg
}

func remHostCfg(name, role string) domain.HostTargetCfg {
	return domain.HostTargetCfg{
		Name:            name,
		SSHHost:         "192.0.2.10",
		Role:            role,
		OS:              "linux",
		SystemdUnits:    []string{remUnitName},
		DiskWarnPercent: 90,
	}
}

func remSystemdFacts(target, unit, state string) []domain.EvidenceFact {
	now := time.Now().UTC()
	failedCount := 1
	if state == "active" {
		failedCount = 0
	}
	return []domain.EvidenceFact{
		{
			FactID:      "unit-state",
			Field:       "evidence.systemd.unitState",
			Value:       state,
			SourceTrust: domain.TrustAuthenticatedProbe,
			Collector:   "host",
			TargetRef:   target,
			ObservedAt:  now,
		},
		{
			FactID:      "unit-name",
			Field:       "evidence.unit.name",
			Value:       unit,
			SourceTrust: domain.TrustAuthenticatedProbe,
			Collector:   "host",
			TargetRef:   target,
			ObservedAt:  now,
		},
		{
			FactID:      "unit-restarts",
			Field:       "evidence.unit.restartsIn600s",
			Value:       0,
			SourceTrust: domain.TrustAuthenticatedProbe,
			Collector:   "host",
			TargetRef:   target,
			ObservedAt:  now,
		},
		{
			FactID:      "systemd-failed-count",
			Field:       "evidence.systemd.failedCount",
			Value:       failedCount,
			SourceTrust: domain.TrustAuthenticatedProbe,
			Collector:   "host",
			TargetRef:   target,
			ObservedAt:  now,
		},
		{
			FactID:      "ssh-up",
			Field:       "evidence.ssh.reachable",
			Value:       true,
			SourceTrust: domain.TrustAuthenticatedProbe,
			Collector:   "host",
			TargetRef:   target,
			ObservedAt:  now,
		},
	}
}

func remDiskFacts(target string, usedPct, inodePct float64, sshReachable bool) []domain.EvidenceFact {
	now := time.Now().UTC()
	return []domain.EvidenceFact{
		{
			FactID:      "disk-used",
			Field:       "evidence.disk.usedPercent",
			Value:       usedPct,
			SourceTrust: domain.TrustAuthenticatedProbe,
			Collector:   "host",
			TargetRef:   target,
			ObservedAt:  now,
		},
		{
			FactID:      "disk-inode",
			Field:       "evidence.disk.inodeUsedPercent",
			Value:       inodePct,
			SourceTrust: domain.TrustAuthenticatedProbe,
			Collector:   "host",
			TargetRef:   target,
			ObservedAt:  now,
		},
		{
			FactID:      "ssh-up",
			Field:       "evidence.ssh.reachable",
			Value:       sshReachable,
			SourceTrust: domain.TrustAuthenticatedProbe,
			Collector:   "host",
			TargetRef:   target,
			ObservedAt:  now,
		},
	}
}

type remHostProbe struct {
	mu          sync.Mutex
	facts       []domain.EvidenceFact
	targetFacts map[string][]domain.EvidenceFact
	raw         []byte
	onProbe     func(call int, req domain.ProbeRequest) ([]domain.EvidenceFact, error)
	reads       atomic.Int32
	invalid     atomic.Int32
}

func newRemHostProbe(facts []domain.EvidenceFact) *remHostProbe {
	return &remHostProbe{
		facts: slices.Clone(facts),
		raw:   []byte(remRawProbeMarker),
	}
}

func (p *remHostProbe) Plane() domain.Plane { return domain.PlaneHost }

func (p *remHostProbe) Discover(context.Context) (domain.ResourceGraph, error) {
	return domain.ResourceGraph{}, nil
}

func (p *remHostProbe) SetFacts(facts []domain.EvidenceFact) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.facts = slices.Clone(facts)
}

func (p *remHostProbe) SetTargetFacts(target string, facts []domain.EvidenceFact) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.targetFacts == nil {
		p.targetFacts = make(map[string][]domain.EvidenceFact)
	}
	p.targetFacts[target] = slices.Clone(facts)
}

func (p *remHostProbe) Probe(_ context.Context, req domain.ProbeRequest) (domain.ProbeResult, error) {
	if req.Risk != domain.RiskR0 || req.Plane != domain.PlaneHost {
		p.invalid.Add(1)
		return domain.ProbeResult{}, fmt.Errorf("invalid host probe request: %+v", req)
	}
	call := int(p.reads.Add(1))
	p.mu.Lock()
	onProbe := p.onProbe
	raw := bytes.Clone(p.raw)
	var facts []domain.EvidenceFact
	if p.targetFacts != nil {
		if tf, ok := p.targetFacts[req.TargetRef]; ok {
			facts = slices.Clone(tf)
		}
	}
	if facts == nil {
		facts = slices.Clone(p.facts)
	}
	p.mu.Unlock()

	if onProbe != nil {
		var err error
		facts, err = onProbe(call, req)
		if err != nil {
			return domain.ProbeResult{}, err
		}
		facts = slices.Clone(facts)
	}
	for i := range facts {
		if facts[i].TargetRef == "" {
			facts[i].TargetRef = req.TargetRef
		}
		if facts[i].ObservedAt.IsZero() {
			facts[i].ObservedAt = time.Now().UTC()
		}
	}
	return domain.ProbeResult{
		Facts:       facts,
		RawSnapshot: raw,
		ObservedAt:  time.Now().UTC(),
	}, nil
}

type remHostMutator struct {
	mu             sync.Mutex
	dryRunDigest   string
	dryRunSummary  string
	lastExecReq    domain.ActionRequest
	lastRollback   domain.ActionRequest
	lastReconcile  domain.ActionRequest
	onDryRun       func(ctx context.Context, req domain.ActionRequest) (domain.DryRunResult, error)
	onSnapshot     func(ctx context.Context, req domain.ActionRequest) (domain.StateSnapshot, error)
	onExecute      func(ctx context.Context, req domain.ActionRequest) (domain.StepReceipt, error)
	onRollback     func(ctx context.Context, req domain.ActionRequest) (domain.StepReceipt, error)
	onReconcile    func(ctx context.Context, req domain.ActionRequest) (domain.StepReceipt, error)
	dryRunCalls    atomic.Int32
	snapCalls      atomic.Int32
	execCalls      atomic.Int32
	rollbackCalls  atomic.Int32
	reconcileCalls atomic.Int32
}

func newRemHostMutator() *remHostMutator {
	return &remHostMutator{
		dryRunSummary: "Dry-run restart aegis-sample.service on target",
	}
}

func (m *remHostMutator) Plane() domain.Plane { return domain.PlaneHost }

func (m *remHostMutator) totalWrites() int32 {
	return m.execCalls.Load() + m.rollbackCalls.Load()
}

func (m *remHostMutator) LastExecuteRequest() domain.ActionRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastExecReq
}

func (m *remHostMutator) LastRollbackRequest() domain.ActionRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastRollback
}

func (m *remHostMutator) SetOnDryRun(fn func(ctx context.Context, req domain.ActionRequest) (domain.DryRunResult, error)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onDryRun = fn
}

func (m *remHostMutator) SetOnSnapshot(fn func(ctx context.Context, req domain.ActionRequest) (domain.StateSnapshot, error)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onSnapshot = fn
}

func (m *remHostMutator) SetOnExecute(fn func(ctx context.Context, req domain.ActionRequest) (domain.StepReceipt, error)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onExecute = fn
}

func (m *remHostMutator) DryRun(ctx context.Context, req domain.ActionRequest) (domain.DryRunResult, error) {
	m.dryRunCalls.Add(1)
	m.mu.Lock()
	fn := m.onDryRun
	digest := m.dryRunDigest
	summary := m.dryRunSummary
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	if digest == "" {
		rawParams, _ := json.Marshal(req.Params)
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s|%s",
			req.RunbookID, req.RunbookVersion, req.ActionKind, req.TargetRef, rawParams)))
		digest = "sha256:" + hex.EncodeToString(sum[:])
	}
	if summary == "" {
		summary = fmt.Sprintf("Dry-run %s on %s", req.ActionKind, req.TargetRef)
	}
	return domain.DryRunResult{
		ActionKind: req.ActionKind,
		TargetRef:  req.TargetRef,
		Summary:    summary,
		Digest:     digest,
		WouldWrite: true,
		CheckedAt:  time.Now().UTC(),
	}, nil
}

func (m *remHostMutator) Snapshot(ctx context.Context, req domain.ActionRequest) (domain.StateSnapshot, error) {
	m.snapCalls.Add(1)
	m.mu.Lock()
	fn := m.onSnapshot
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return domain.StateSnapshot{
		TargetRef:  req.TargetRef,
		Fields:     map[string]string{"unit": req.Params["unit"], "state": "captured"},
		CapturedAt: time.Now().UTC(),
	}, nil
}

func (m *remHostMutator) Execute(ctx context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
	m.execCalls.Add(1)
	m.mu.Lock()
	m.lastExecReq = req
	fn := m.onExecute
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return domain.StepReceipt{
		StepKey:     req.StepKey,
		Succeeded:   true,
		Summary:     "executed " + string(req.ActionKind),
		CompletedAt: time.Now().UTC(),
	}, nil
}

func (m *remHostMutator) Rollback(ctx context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
	m.rollbackCalls.Add(1)
	m.mu.Lock()
	m.lastRollback = req
	fn := m.onRollback
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return domain.StepReceipt{
		StepKey:     req.StepKey,
		Succeeded:   true,
		Summary:     "rolled back " + string(req.RollbackKind),
		CompletedAt: time.Now().UTC(),
	}, nil
}

func (m *remHostMutator) Reconcile(ctx context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
	m.reconcileCalls.Add(1)
	m.mu.Lock()
	m.lastReconcile = req
	fn := m.onReconcile
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return domain.StepReceipt{
		StepKey:     req.StepKey,
		Succeeded:   true,
		Summary:     "reconciled converged target",
		CompletedAt: time.Now().UTC(),
	}, nil
}

func remHTTPJSON[T any](t *testing.T, client *http.Client, method, url, token, body string, wantStatus int) T {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, url, reader)
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s read body: %v", method, url, err)
	}
	if resp.StatusCode != wantStatus {
		t.Fatalf("%s %s status = %d, want %d; body = %s", method, url, resp.StatusCode, wantStatus, raw)
	}
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("%s %s decode %s: %v", method, url, raw, err)
	}
	return out
}

func remFindRunbook(t *testing.T, list []app.RunbookStatus, id string) app.RunbookStatus {
	t.Helper()
	for _, rb := range list {
		if rb.RunbookID == id {
			return rb
		}
	}
	t.Fatalf("runbook %q not found in %+v", id, list)
	return app.RunbookStatus{}
}

// 1. Phase 0 default safety: Remediation.Enabled=false ignores matching host facts and keeps L1 / PROPOSED / zero writes
// even when RunbooksDir points to a nonexistent directory.
func TestRemediationPhase0DefaultSafety(t *testing.T) {
	clock := newRemClock()
	cfg := remConfig(t)
	cfg.Remediation = domain.RemediationCfg{
		Enabled:     false,
		RunbooksDir: filepath.Join(t.TempDir(), "nonexistent-runbooks-dir"),
		Allowlists: []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL3,
		}},
	}
	probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
	mutator := newRemHostMutator()

	cp := openControlPlane(t, cfg,
		app.WithHostAdapter(probe),
		app.WithHostMutator(mutator),
		app.WithNow(clock.Now),
		app.WithExecutorConfig(remExecConfig(clock)),
		app.WithDispatchers(),
	)
	inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
	if inc.State != domain.StateProposed || inc.AutonomyCeiling != domain.AutonomyL1 || inc.DispatchTarget != domain.DispatchHumanTicket {
		t.Fatalf("Phase 0 disabled remediation incident = %+v; want PROPOSED / L1 / HUMAN_TICKET", inc)
	}
	if mutator.dryRunCalls.Load() != 0 || mutator.totalWrites() != 0 {
		t.Fatalf("Phase 0 disabled remediation called mutator: dryRun=%d exec=%d rollback=%d",
			mutator.dryRunCalls.Load(), mutator.execCalls.Load(), mutator.rollbackCalls.Load())
	}
	rec := consoleRequest(cp.Handler(), http.MethodGet, "/api/v1/overview", "", "", nil)
	requireConsoleJSON(t, rec, http.StatusOK)
	overview := consoleJSON[struct {
		AutonomyCeiling    domain.AutonomyLevel `json:"autonomy_ceiling"`
		RemediationEnabled bool                 `json:"remediation_enabled"`
	}](t, rec)
	if overview.RemediationEnabled || overview.AutonomyCeiling != domain.AutonomyL1 {
		t.Fatalf("overview = %+v; want remediation_enabled=false autonomy_ceiling=L1", overview)
	}
	if gs := cp.GetGuardrailsStatus(t.Context()); gs.RemediationEnabled {
		t.Fatalf("guardrails reported remediation_enabled=true when disabled")
	}
}

// 2. Fail-closed startup when Remediation.Enabled=true and RunbooksDir is invalid/missing;
// loading shipped ../../runbooks populates runbook_registry and preserves operator-disabled runbooks across restart.
func TestRemediationStartupRunbooksAndDisabledPreserved(t *testing.T) {
	t.Run("missing_runbooks_dir_fails_closed", func(t *testing.T) {
		cfg := remConfig(t)
		cfg.Remediation.RunbooksDir = filepath.Join(t.TempDir(), "missing-runbooks")
		cp, err := app.New(cfg, app.WithDispatchers())
		if err == nil {
			_ = cp.Close()
			t.Fatal("expected fail-closed startup error for missing runbooks_dir")
		}
	})

	t.Run("invalid_yaml_runbook_fails_closed", func(t *testing.T) {
		badDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(badDir, "broken.yaml"), []byte("apiVersion: [not valid yaml"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := remConfig(t)
		cfg.Remediation.RunbooksDir = badDir
		cp, err := app.New(cfg, app.WithDispatchers())
		if err == nil {
			_ = cp.Close()
			t.Fatal("expected fail-closed startup error for malformed runbook YAML")
		}
	})

	t.Run("shipped_runbooks_load_and_preserve_operator_disabled_across_restart", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		cfg := remConfig(t)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL3,
		}}
		probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
		mutator := newRemHostMutator()
		opts := []app.Option{
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		}

		first := openControlPlane(t, cfg, opts...)
		wantIDs := []string{
			"linux-disk-safe-reclaim",
			"registered-tunnel-reconcile",
			"stateless-docker-restart",
			"stateless-systemd-restart",
			"wsl-gpu-inference-recover",
		}
		stored, err := first.Store().ListRunbooks(ctx)
		if err != nil {
			t.Fatal(err)
		}
		gotIDs := make([]string, 0, len(stored))
		for _, rec := range stored {
			gotIDs = append(gotIDs, rec.RunbookID)
			if !rec.Enabled || rec.RunbookVersion != remRunbookVersion || rec.Digest == "" {
				t.Fatalf("unexpected runbook registry row: %+v", rec)
			}
		}
		if !slices.Equal(gotIDs, wantIDs) {
			t.Fatalf("runbook_registry IDs = %v, want %v", gotIDs, wantIDs)
		}

		if err := first.Store().SetRunbookEnabled(ctx, remSystemdRunbook, false); err != nil {
			t.Fatal(err)
		}
		if err := first.Close(); err != nil {
			t.Fatal(err)
		}

		reopened := openControlPlane(t, cfg, opts...)
		rec, err := reopened.Store().GetRunbook(ctx, remSystemdRunbook)
		if err != nil || rec.Enabled {
			t.Fatalf("after restart runbook %s = %+v, err=%v; want enabled=false", remSystemdRunbook, rec, err)
		}
		listed, err := reopened.ListRunbooks(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if st := remFindRunbook(t, listed, remSystemdRunbook); st.Enabled {
			t.Fatalf("ListRunbooks reported disabled runbook as enabled: %+v", st)
		}
		if st := remFindRunbook(t, listed, remDiskRunbook); !st.Enabled {
			t.Fatalf("unrelated runbook %s unexpectedly disabled: %+v", remDiskRunbook, st)
		}

		inc := postAlert(t, reopened.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
		if inc.State != domain.StateProposed || mutator.totalWrites() != 0 || mutator.dryRunCalls.Load() != 0 {
			t.Fatalf("disabled runbook triggered remediation: inc=%+v dryRun=%d writes=%d",
				inc, mutator.dryRunCalls.Load(), mutator.totalWrites())
		}
	})
}

// 3. Unallowlisted target, mismatched runbook_version, control-plane-hub role, and K8s plane stay strictly L1 read-only
// with zero mutator writes; ApproveIncident on K8s or disabled remediation returns 409.
func TestRemediationScopeBoundariesStayReadOnly(t *testing.T) {
	cases := []struct {
		name            string
		setup           func(t *testing.T) (domain.AegisConfig, *remHostProbe, *targetProbe, string)
		plane           domain.Plane
		alertBody       string
		wantCeilingIsL1 bool
	}{
		{
			name: "unallowlisted_target",
			setup: func(t *testing.T) (domain.AegisConfig, *remHostProbe, *targetProbe, string) {
				cfg := remConfig(t)
				cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
					TargetRef:      "linux-other-sample",
					RunbookID:      remSystemdRunbook,
					RunbookVersion: remRunbookVersion,
					MaxAutonomy:    domain.AutonomyL3,
				}}
				return cfg, newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed")), nil, "beszel"
			},
			plane:           domain.PlaneHost,
			alertBody:       fmt.Sprintf(remSystemdAlertFmt, remHostTarget),
			wantCeilingIsL1: true,
		},
		{
			name: "mismatched_runbook_version",
			setup: func(t *testing.T) (domain.AegisConfig, *remHostProbe, *targetProbe, string) {
				cfg := remConfig(t)
				cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
					TargetRef:      remHostTarget,
					RunbookID:      remSystemdRunbook,
					RunbookVersion: "9.9.9",
					MaxAutonomy:    domain.AutonomyL3,
				}}
				return cfg, newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed")), nil, "beszel"
			},
			plane:           domain.PlaneHost,
			alertBody:       fmt.Sprintf(remSystemdAlertFmt, remHostTarget),
			wantCeilingIsL1: false,
		},
		{
			name: "control_plane_hub_role",
			setup: func(t *testing.T) (domain.AegisConfig, *remHostProbe, *targetProbe, string) {
				cfg := remConfig(t, remHostCfg("linux-hub-sample", "control-plane-hub"))
				cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
					TargetRef:      "linux-hub-sample",
					RunbookID:      remSystemdRunbook,
					RunbookVersion: remRunbookVersion,
					MaxAutonomy:    domain.AutonomyL3,
				}}
				return cfg, newRemHostProbe(remSystemdFacts("linux-hub-sample", remUnitName, "failed")), nil, "beszel"
			},
			plane:           domain.PlaneHost,
			alertBody:       fmt.Sprintf(remSystemdAlertFmt, "linux-hub-sample"),
			wantCeilingIsL1: true,
		},
		{
			name: "k8s_plane_read_only",
			setup: func(t *testing.T) (domain.AegisConfig, *remHostProbe, *targetProbe, string) {
				cfg := remConfig(t)
				cfg.Clusters = []domain.K8sTargetCfg{{Name: "aegis-sample-cluster", Namespaces: []string{"apps"}}}
				cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
					TargetRef:      "k8s:pod/aegis-sample-cluster/apps/worker",
					RunbookID:      remSystemdRunbook,
					RunbookVersion: remRunbookVersion,
					MaxAutonomy:    domain.AutonomyL3,
				}}
				k8sProbe := &targetProbe{
					plane:  domain.PlaneK8s,
					target: "k8s:pod/aegis-sample-cluster/apps/worker",
					facts: []domain.EvidenceFact{{
						FactID:      "pod-crash",
						Field:       "evidence.k8s.pod.crashLoop",
						Value:       true,
						SourceTrust: domain.TrustAuthenticatedProbe,
					}},
				}
				return cfg, newRemHostProbe(nil), k8sProbe, "alert"
			},
			plane:           domain.PlaneK8s,
			alertBody:       `{"status":"firing","severity":"critical","plane":"k8s","target_ref":"k8s:pod/aegis-sample-cluster/apps/worker","namespace":"apps","workload":"worker","symptom_class":"pod-crashloop"}`,
			wantCeilingIsL1: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := newRemClock()
			cfg, hostProbe, k8sProbe, source := tc.setup(t)
			mutator := newRemHostMutator()
			opts := []app.Option{
				app.WithHostAdapter(hostProbe),
				app.WithHostMutator(mutator),
				app.WithNow(clock.Now),
				app.WithExecutorConfig(remExecConfig(clock)),
				app.WithDispatchers(),
			}
			if k8sProbe != nil {
				opts = append(opts, app.WithK8sAdapter(k8sProbe))
			}
			cp := openControlPlane(t, cfg, opts...)
			inc := postAlert(t, cp.Handler(), cfg.WebhookToken, source, tc.alertBody)
			if inc.State != domain.StateProposed || inc.DispatchTarget != domain.DispatchHumanTicket {
				t.Fatalf("%s incident = %+v; want PROPOSED / HUMAN_TICKET", tc.name, inc)
			}
			if tc.wantCeilingIsL1 && inc.AutonomyCeiling != domain.AutonomyL1 {
				t.Fatalf("%s incident autonomy_ceiling = %s, want L1", tc.name, inc.AutonomyCeiling)
			}
			_, decision := diagnosisRecord(t, incidentEvents(t, cp, inc.IncidentID))
			if decision.AllowExecute || decision.NextState != domain.StateProposed || decision.DispatchTarget != domain.DispatchHumanTicket {
				t.Fatalf("%s decision allowed execution or left PROPOSED: %+v", tc.name, decision)
			}
			if !tc.wantCeilingIsL1 && !slices.Contains(decision.ReasonCodes, domain.ReasonAutonomyTooLow) {
				t.Fatalf("%s expected AUTONOMY_TOO_LOW fallback decision, got %+v", tc.name, decision)
			}
			if _, err := cp.Store().GetLatestApprovalTicket(t.Context(), inc.IncidentID); !errors.Is(err, fsm.ErrNotFound) {
				t.Fatalf("%s unexpectedly created approval ticket: err=%v", tc.name, err)
			}
			if mutator.dryRunCalls.Load() != 0 || mutator.totalWrites() != 0 {
				t.Fatalf("%s invoked mutator: dryRun=%d writes=%d", tc.name, mutator.dryRunCalls.Load(), mutator.totalWrites())
			}

			if tc.plane == domain.PlaneK8s {
				rec := consoleRequest(cp.Handler(), http.MethodPost,
					"/api/v1/incidents/"+inc.IncidentID+"/approve",
					"192.0.2.20:5000",
					`{"actor":"operator-alice"}`,
					map[string]string{
						"Authorization": "Bearer " + cfg.WebhookToken,
						"Content-Type":  "application/json",
					})
				requireConsoleJSON(t, rec, http.StatusConflict)
				if _, err := cp.ApproveIncident(t.Context(), inc.IncidentID, "", "operator-alice"); !errors.Is(err, fsm.ErrInvalidTransition) {
					t.Fatalf("ApproveIncident on K8s err = %v, want ErrInvalidTransition", err)
				}
				if mutator.totalWrites() != 0 {
					t.Fatalf("K8s approve caused %d mutator writes", mutator.totalWrites())
				}
			}
		})
	}

	t.Run("approve_returns_409_when_remediation_disabled_after_ticket_creation", func(t *testing.T) {
		clock := newRemClock()
		cfg := remConfig(t)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL2,
		}}
		probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
		mutator := newRemHostMutator()

		first := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		inc := postAlert(t, first.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
		if inc.State != domain.StateAwaitingApproval {
			t.Fatalf("initial incident state = %s, want AWAITING_APPROVAL", inc.State)
		}
		ticket, err := first.Store().GetLatestApprovalTicket(t.Context(), inc.IncidentID)
		if err != nil {
			t.Fatal(err)
		}
		if err := first.Close(); err != nil {
			t.Fatal(err)
		}

		disabledCfg := cfg
		disabledCfg.Remediation.Enabled = false
		second := openControlPlane(t, disabledCfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		rec := consoleRequest(second.Handler(), http.MethodPost,
			"/api/v1/incidents/"+inc.IncidentID+"/approve",
			"192.0.2.20:5000",
			fmt.Sprintf(`{"actor":"operator-alice","ticket_id":%q}`, ticket.TicketID),
			map[string]string{
				"Authorization": "Bearer " + cfg.WebhookToken,
				"Content-Type":  "application/json",
			})
		requireConsoleJSON(t, rec, http.StatusConflict)
		if _, err := second.ApproveIncident(t.Context(), inc.IncidentID, ticket.TicketID, "operator-alice"); !errors.Is(err, app.ErrRemediationDisabled) {
			t.Fatalf("ApproveIncident with disabled remediation err = %v, want ErrRemediationDisabled", err)
		}
		if mutator.totalWrites() != 0 {
			t.Fatalf("disabled remediation approve caused %d writes", mutator.totalWrites())
		}
	})
}

// 4. L2 full lifecycle over TCP HTTP Console API, Feishu/Plannotator card deep-link & approval metadata,
// and client HTTP context cancellation resilience during execution.
func TestRemediationL2LifecycleOverTCP(t *testing.T) {
	t.Run("full_tcp_approve_lifecycle_and_cards", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		feishu := newFeishuReceiver(t)
		plannotatorDir := filepath.Join(t.TempDir(), "inbox")

		cfg := remConfig(t)
		cfg.Dispatch.FeishuWebhookURL = feishu.URL
		cfg.Dispatch.PlannotatorDir = plannotatorDir
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL2,
		}}

		probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
		mutator := newRemHostMutator()
		mutator.onExecute = func(_ context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
			if req.FencingToken <= 0 {
				return domain.StepReceipt{}, fmt.Errorf("missing fencing token: %d", req.FencingToken)
			}
			if req.ActionKind != domain.ActionRestartAllowlistedUnit || req.Params["unit"] != remUnitName {
				return domain.StepReceipt{}, fmt.Errorf("unexpected action request: %+v", req)
			}
			probe.SetFacts(remSystemdFacts(remHostTarget, remUnitName, "active"))
			return domain.StepReceipt{
				StepKey:     req.StepKey,
				Succeeded:   true,
				Summary:     "restarted aegis-sample.service",
				CompletedAt: clock.Now(),
			}, nil
		}

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
		)
		srv := httptest.NewServer(cp.Handler())
		t.Cleanup(srv.Close)

		inc := remHTTPJSON[domain.Incident](t, srv.Client(), http.MethodPost,
			srv.URL+"/webhooks/beszel", cfg.WebhookToken,
			fmt.Sprintf(remSystemdAlertFmt, remHostTarget), http.StatusOK)
		if inc.State != domain.StateAwaitingApproval || inc.DispatchTarget != domain.DispatchHumanTicket {
			t.Fatalf("L2 alert incident = %+v; want AWAITING_APPROVAL / HUMAN_TICKET", inc)
		}
		if mutator.dryRunCalls.Load() != 1 || mutator.totalWrites() != 0 {
			t.Fatalf("pre-approval mutator calls: dryRun=%d writes=%d", mutator.dryRunCalls.Load(), mutator.totalWrites())
		}

		card := remHTTPJSON[domain.IncidentCard](t, srv.Client(), http.MethodGet,
			srv.URL+"/api/v1/incidents/"+inc.IncidentID+"/card", "", "", http.StatusOK)
		wantConsoleURL := remConsoleBaseURL + "?incident=" + inc.IncidentID
		if card.Approval == nil || card.Approval.TicketID == "" || card.Approval.DryRunDigest == "" || card.Approval.Decision != "" {
			t.Fatalf("card approval missing or unexpected: %+v", card.Approval)
		}
		if card.RunbookID != remSystemdRunbook || card.RunbookVersion != remRunbookVersion {
			t.Fatalf("card runbook = %s@%s, want %s@%s", card.RunbookID, card.RunbookVersion, remSystemdRunbook, remRunbookVersion)
		}
		if card.DryRunSummary == "" || card.ConsoleURL != wantConsoleURL {
			t.Fatalf("card dryRunSummary=%q consoleURL=%q want %q", card.DryRunSummary, card.ConsoleURL, wantConsoleURL)
		}

		if feishu.count() != 1 {
			t.Fatalf("Feishu deliveries = %d, want 1", feishu.count())
		}
		feishuBody := feishu.lastBody()
		for _, want := range []string{
			inc.IncidentID,
			remSystemdRunbook + "@" + remRunbookVersion,
			card.Approval.TicketID,
			card.DryRunSummary,
			wantConsoleURL,
		} {
			if !strings.Contains(feishuBody, want) {
				t.Errorf("Feishu card missing %q: %s", want, feishuBody)
			}
		}
		requireNoRawText(t, feishuBody, remRawAlertMarker, remRawProbeMarker)

		mdBytes, err := os.ReadFile(filepath.Join(plannotatorDir, "incident-"+inc.IncidentID+".md"))
		if err != nil {
			t.Fatalf("read Plannotator card: %v", err)
		}
		md := string(mdBytes)
		for _, want := range []string{
			remSystemdRunbook + "@" + remRunbookVersion,
			card.Approval.TicketID,
			card.Approval.DryRunDigest,
			card.DryRunSummary,
			wantConsoleURL,
		} {
			if !strings.Contains(md, want) {
				t.Errorf("Plannotator card missing %q: %s", want, md)
			}
		}
		requireNoRawText(t, md, remRawAlertMarker, remRawProbeMarker)

		approved := remHTTPJSON[domain.Incident](t, srv.Client(), http.MethodPost,
			srv.URL+"/api/v1/incidents/"+inc.IncidentID+"/approve", cfg.WebhookToken,
			fmt.Sprintf(`{"actor":"operator-alice","ticket_id":%q}`, card.Approval.TicketID), http.StatusOK)
		if approved.State != domain.StateResolved {
			t.Fatalf("approved incident state = %s, want RESOLVED", approved.State)
		}
		requireStateSequence(t, incidentEvents(t, cp, inc.IncidentID),
			domain.StateDetected, domain.StateCorrelated, domain.StateInvestigating,
			domain.StateProposed, domain.StateAwaitingApproval,
			domain.StateExecuting, domain.StateVerifying, domain.StateResolved)

		if mutator.execCalls.Load() != 1 || mutator.rollbackCalls.Load() != 0 {
			t.Fatalf("post-approve mutator calls: exec=%d rollback=%d", mutator.execCalls.Load(), mutator.rollbackCalls.Load())
		}
		execReq := mutator.LastExecuteRequest()
		if execReq.FencingToken <= 0 {
			t.Fatalf("expected positive fencing token, got %d", execReq.FencingToken)
		}
		steps, err := cp.Store().ListStepsByIncident(ctx, inc.IncidentID)
		if err != nil || len(steps) != 1 || steps[0].LedgerState != "succeeded" || steps[0].FencingToken != execReq.FencingToken {
			t.Fatalf("step ledger = %+v, err=%v", steps, err)
		}
		tkt, err := cp.Store().GetApprovalTicket(ctx, card.Approval.TicketID)
		if err != nil || tkt.Decision != "approved" || tkt.DecidedBy != "operator-alice" {
			t.Fatalf("decided ticket = %+v, err=%v", tkt, err)
		}
	})

	t.Run("client_context_cancel_does_not_abort_execution", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		cfg := remConfig(t)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL2,
		}}

		probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
		mutator := newRemHostMutator()

		execStarted := make(chan struct{})
		releaseExec := make(chan struct{})
		mutator.onExecute = func(execCtx context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
			close(execStarted)
			<-releaseExec
			if execCtx.Err() != nil {
				return domain.StepReceipt{}, fmt.Errorf("execute context unexpectedly cancelled: %w", execCtx.Err())
			}
			probe.SetFacts(remSystemdFacts(remHostTarget, remUnitName, "active"))
			return domain.StepReceipt{
				StepKey:     req.StepKey,
				Succeeded:   true,
				Summary:     "completed after client disconnect",
				CompletedAt: clock.Now(),
			}, nil
		}

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)

		approveDone := make(chan struct{})
		var doneOnce sync.Once
		wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/approve") {
				defer doneOnce.Do(func() { close(approveDone) })
			}
			cp.Handler().ServeHTTP(w, r)
		})
		srv := httptest.NewServer(wrapped)
		t.Cleanup(srv.Close)

		inc := remHTTPJSON[domain.Incident](t, srv.Client(), http.MethodPost,
			srv.URL+"/webhooks/beszel", cfg.WebhookToken,
			fmt.Sprintf(remSystemdAlertFmt, remHostTarget), http.StatusOK)
		ticket, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID)
		if err != nil {
			t.Fatal(err)
		}

		reqCtx, cancelReq := context.WithCancel(ctx)
		defer cancelReq()
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost,
			srv.URL+"/api/v1/incidents/"+inc.IncidentID+"/approve",
			strings.NewReader(fmt.Sprintf(`{"actor":"operator-alice","ticket_id":%q}`, ticket.TicketID)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+cfg.WebhookToken)

		clientErrCh := make(chan error, 1)
		go func() {
			resp, err := srv.Client().Do(req)
			if resp != nil {
				_ = resp.Body.Close()
			}
			clientErrCh <- err
		}()

		select {
		case <-execStarted:
		case <-time.After(5 * time.Second):
			close(releaseExec)
			t.Fatal("timed out waiting for Execute to start")
		}

		// Cancel the HTTP client context mid-flight, wait for client cancellation, then let Execute complete.
		cancelReq()
		select {
		case err := <-clientErrCh:
			if !errors.Is(err, context.Canceled) {
				close(releaseExec)
				t.Fatalf("client error = %v, want context.Canceled", err)
			}
		case <-time.After(5 * time.Second):
			close(releaseExec)
			t.Fatal("timed out waiting for client cancellation")
		}
		close(releaseExec)

		select {
		case <-approveDone:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for server approve handler to finish")
		}

		finalInc, err := cp.GetIncident(ctx, inc.IncidentID)
		if err != nil || finalInc.State != domain.StateResolved {
			t.Fatalf("incident after client disconnect = %+v, err=%v; want RESOLVED", finalInc, err)
		}
		if mutator.execCalls.Load() != 1 || mutator.rollbackCalls.Load() != 0 {
			t.Fatalf("mutator calls = exec:%d rollback:%d", mutator.execCalls.Load(), mutator.rollbackCalls.Load())
		}
	})
}

// 5. L2 reject over TCP HTTP API: AWAITING_APPROVAL -> ESCALATED, ticket rejected with reason,
// subsequent approve returns 409 (and ErrTicketAlreadyDecided on ticket reuse) with zero mutator writes.
func TestRemediationL2RejectOverTCP(t *testing.T) {
	ctx := t.Context()
	clock := newRemClock()
	cfg := remConfig(t)
	cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
		TargetRef:      remHostTarget,
		RunbookID:      remSystemdRunbook,
		RunbookVersion: remRunbookVersion,
		MaxAutonomy:    domain.AutonomyL2,
	}}
	probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
	mutator := newRemHostMutator()

	cp := openControlPlane(t, cfg,
		app.WithHostAdapter(probe),
		app.WithHostMutator(mutator),
		app.WithNow(clock.Now),
		app.WithExecutorConfig(remExecConfig(clock)),
		app.WithDispatchers(),
	)
	srv := httptest.NewServer(cp.Handler())
	t.Cleanup(srv.Close)

	inc := remHTTPJSON[domain.Incident](t, srv.Client(), http.MethodPost,
		srv.URL+"/webhooks/beszel", cfg.WebhookToken,
		fmt.Sprintf(remSystemdAlertFmt, remHostTarget), http.StatusOK)
	if inc.State != domain.StateAwaitingApproval {
		t.Fatalf("state = %s, want AWAITING_APPROVAL", inc.State)
	}
	ticket, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID)
	if err != nil {
		t.Fatal(err)
	}

	rejected := remHTTPJSON[domain.Incident](t, srv.Client(), http.MethodPost,
		srv.URL+"/api/v1/incidents/"+inc.IncidentID+"/reject", cfg.WebhookToken,
		fmt.Sprintf(`{"actor":"operator-bob","ticket_id":%q,"reason":"planned maintenance window"}`, ticket.TicketID),
		http.StatusOK)
	if rejected.State != domain.StateEscalated {
		t.Fatalf("rejected incident state = %s, want ESCALATED", rejected.State)
	}
	requireStateSequence(t, incidentEvents(t, cp, inc.IncidentID),
		domain.StateDetected, domain.StateCorrelated, domain.StateInvestigating,
		domain.StateProposed, domain.StateAwaitingApproval, domain.StateEscalated)

	gotTicket, err := cp.Store().GetApprovalTicket(ctx, ticket.TicketID)
	if err != nil || gotTicket.Decision != "rejected" || gotTicket.DecidedBy != "operator-bob" || gotTicket.DecisionReason != "planned maintenance window" {
		t.Fatalf("rejected ticket = %+v, err=%v", gotTicket, err)
	}

	// Subsequent approve over TCP HTTP returns 409 Conflict with zero mutator writes.
	_ = remHTTPJSON[map[string]string](t, srv.Client(), http.MethodPost,
		srv.URL+"/api/v1/incidents/"+inc.IncidentID+"/approve", cfg.WebhookToken,
		fmt.Sprintf(`{"actor":"operator-alice","ticket_id":%q}`, ticket.TicketID),
		http.StatusConflict)
	if _, err := cp.Store().DecideApprovalTicket(ctx, ticket.TicketID, "approved", "operator-alice", ""); !errors.Is(err, fsm.ErrTicketAlreadyDecided) {
		t.Fatalf("DecideApprovalTicket after reject err = %v, want ErrTicketAlreadyDecided", err)
	}
	if mutator.totalWrites() != 0 {
		t.Fatalf("rejected incident caused %d mutator writes", mutator.totalWrites())
	}

	// Also verify direct ApproveIncident returns ErrTicketAlreadyDecided (409) when a ticket
	// was already marked rejected while an incident is still in AWAITING_APPROVAL.
	secondCfg := remConfig(t)
	secondCfg.Remediation.Allowlists = cfg.Remediation.Allowlists
	secondCP := openControlPlane(t, secondCfg,
		app.WithHostAdapter(probe),
		app.WithHostMutator(mutator),
		app.WithNow(clock.Now),
		app.WithExecutorConfig(remExecConfig(clock)),
		app.WithDispatchers(),
	)
	inc2 := postAlert(t, secondCP.Handler(), secondCfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
	tkt2, err := secondCP.Store().GetLatestApprovalTicket(ctx, inc2.IncidentID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := secondCP.Store().DecideApprovalTicket(ctx, tkt2.TicketID, "rejected", "operator-bob", "manual reject"); err != nil {
		t.Fatal(err)
	}
	if _, err := secondCP.ApproveIncident(ctx, inc2.IncidentID, tkt2.TicketID, "operator-alice"); !errors.Is(err, fsm.ErrTicketAlreadyDecided) {
		t.Fatalf("ApproveIncident on rejected ticket err = %v, want ErrTicketAlreadyDecided", err)
	}
	rec := consoleRequest(secondCP.Handler(), http.MethodPost,
		"/api/v1/incidents/"+inc2.IncidentID+"/approve", "192.0.2.20:5000",
		fmt.Sprintf(`{"actor":"operator-alice","ticket_id":%q}`, tkt2.TicketID),
		map[string]string{"Authorization": "Bearer " + secondCfg.WebhookToken, "Content-Type": "application/json"})
	requireConsoleJSON(t, rec, http.StatusConflict)
	if mutator.totalWrites() != 0 {
		t.Fatalf("already-rejected ticket caused %d mutator writes", mutator.totalWrites())
	}
}

// 6. Ticket reminder at 900s WITHOUT revocation (still approvable before 1800s) & expiry at 1800s
// via SweepApprovalTickets and direct ApproveIncident past ExpiresAt.
func TestRemediationTicketReminderAndExpiry(t *testing.T) {
	t.Run("reminder_at_901s_preserves_expiry_and_remains_approvable", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		feishu := newFeishuReceiver(t)
		cfg := remConfig(t)
		cfg.Dispatch.FeishuWebhookURL = feishu.URL
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL2,
		}}
		probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
		mutator := newRemHostMutator()
		mutator.onExecute = func(_ context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
			probe.SetFacts(remSystemdFacts(remHostTarget, remUnitName, "active"))
			return domain.StepReceipt{StepKey: req.StepKey, Succeeded: true, Summary: "restarted", CompletedAt: clock.Now()}, nil
		}

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
		if inc.State != domain.StateAwaitingApproval || feishu.count() != 1 {
			t.Fatalf("initial inc=%+v feishu=%d", inc, feishu.count())
		}
		initialTicket, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID)
		if err != nil || initialTicket.RemindedAt != nil || initialTicket.Decision != "" {
			t.Fatalf("initial ticket = %+v, err=%v", initialTicket, err)
		}

		clock.Advance(901 * time.Second)
		if err := cp.SweepApprovalTickets(ctx); err != nil {
			t.Fatalf("SweepApprovalTickets at +901s: %v", err)
		}
		remindedTicket, err := cp.Store().GetApprovalTicket(ctx, initialTicket.TicketID)
		if err != nil {
			t.Fatal(err)
		}
		if remindedTicket.RemindedAt == nil {
			t.Fatal("expected reminded_at to be set at +901s")
		}
		if !remindedTicket.ExpiresAt.Equal(initialTicket.ExpiresAt) {
			t.Fatalf("expires_at mutated by reminder: got %v, want %v", remindedTicket.ExpiresAt, initialTicket.ExpiresAt)
		}
		if remindedTicket.Decision != "" {
			t.Fatalf("reminder unexpectedly decided ticket: %q", remindedTicket.Decision)
		}
		if feishu.count() != 2 {
			t.Fatalf("expected reminder card delivery (count=2), got %d", feishu.count())
		}

		// A repeated sweep before 1800s must not duplicate the reminder.
		clock.Advance(10 * time.Second)
		if err := cp.SweepApprovalTickets(ctx); err != nil {
			t.Fatalf("second SweepApprovalTickets: %v", err)
		}
		if feishu.count() != 2 {
			t.Fatalf("duplicate reminder emitted: feishu count = %d, want 2", feishu.count())
		}

		// Ticket must still be approvable before 1800s.
		resolved, err := cp.ApproveIncident(ctx, inc.IncidentID, initialTicket.TicketID, "operator-alice")
		if err != nil || resolved.State != domain.StateResolved {
			t.Fatalf("approve after reminder = %+v, err=%v; want RESOLVED", resolved, err)
		}
		if mutator.execCalls.Load() != 1 || mutator.rollbackCalls.Load() != 0 {
			t.Fatalf("mutator calls = exec:%d rollback:%d", mutator.execCalls.Load(), mutator.rollbackCalls.Load())
		}
	})

	t.Run("sweep_expires_ticket_at_1801s_without_auto_approval", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		feishu := newFeishuReceiver(t)
		cfg := remConfig(t)
		cfg.Dispatch.FeishuWebhookURL = feishu.URL
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL2,
		}}
		probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
		mutator := newRemHostMutator()

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
		tkt, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID)
		if err != nil {
			t.Fatal(err)
		}

		clock.Advance(1801 * time.Second)
		if err := cp.SweepApprovalTickets(ctx); err != nil {
			t.Fatalf("SweepApprovalTickets at +1801s: %v", err)
		}

		expiredTicket, err := cp.Store().GetApprovalTicket(ctx, tkt.TicketID)
		if err != nil || expiredTicket.Decision != "expired" {
			t.Fatalf("expired ticket = %+v, err=%v; want decision=expired", expiredTicket, err)
		}
		gotInc, err := cp.GetIncident(ctx, inc.IncidentID)
		if err != nil || gotInc.State != domain.StateEscalated {
			t.Fatalf("incident after expiry sweep = %+v, err=%v; want ESCALATED", gotInc, err)
		}
		events := incidentEvents(t, cp, inc.IncidentID)
		last := events[len(events)-1]
		if last.ToState != domain.StateEscalated || !slices.Contains(last.ReasonCodes, domain.ReasonApprovalExpired) {
			t.Fatalf("expiry event = %+v; want ESCALATED with APPROVAL_EXPIRED", last)
		}
		if mutator.totalWrites() != 0 {
			t.Fatalf("expired ticket triggered %d mutator writes", mutator.totalWrites())
		}
	})

	t.Run("direct_approve_past_expiry_without_sweep_returns_409_and_escalates", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		cfg := remConfig(t,
			remHostCfg("linux-sample-exp-a", "tailscale-linux-nodes"),
			remHostCfg("linux-sample-exp-b", "tailscale-linux-nodes"),
		)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{
			{TargetRef: "linux-sample-exp-a", RunbookID: remSystemdRunbook, RunbookVersion: remRunbookVersion, MaxAutonomy: domain.AutonomyL2},
			{TargetRef: "linux-sample-exp-b", RunbookID: remSystemdRunbook, RunbookVersion: remRunbookVersion, MaxAutonomy: domain.AutonomyL2},
		}
		probe := newRemHostProbe(nil)
		probe.SetTargetFacts("linux-sample-exp-a", remSystemdFacts("linux-sample-exp-a", remUnitName, "failed"))
		probe.SetTargetFacts("linux-sample-exp-b", remSystemdFacts("linux-sample-exp-b", remUnitName, "failed"))
		mutator := newRemHostMutator()

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)

		incA := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, "linux-sample-exp-a"))
		tktA, err := cp.Store().GetLatestApprovalTicket(ctx, incA.IncidentID)
		if err != nil {
			t.Fatal(err)
		}
		incB := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, "linux-sample-exp-b"))
		tktB, err := cp.Store().GetLatestApprovalTicket(ctx, incB.IncidentID)
		if err != nil {
			t.Fatal(err)
		}

		// Advance past 1800s without running SweepApprovalTickets.
		clock.Advance(1801 * time.Second)

		// Direct Go API check.
		expA, err := cp.ApproveIncident(ctx, incA.IncidentID, tktA.TicketID, "operator-alice")
		if !errors.Is(err, fsm.ErrTicketExpired) || expA.State != domain.StateEscalated {
			t.Fatalf("direct ApproveIncident past expiry = %+v, err=%v; want ESCALATED + ErrTicketExpired", expA, err)
		}
		gotTktA, err := cp.Store().GetApprovalTicket(ctx, tktA.TicketID)
		if err != nil || gotTktA.Decision != "expired" {
			t.Fatalf("ticket A after expired approve = %+v, err=%v", gotTktA, err)
		}

		// HTTP API check -> 409 Conflict + ESCALATED.
		rec := consoleRequest(cp.Handler(), http.MethodPost,
			"/api/v1/incidents/"+incB.IncidentID+"/approve", "192.0.2.20:5000",
			fmt.Sprintf(`{"actor":"operator-alice","ticket_id":%q}`, tktB.TicketID),
			map[string]string{"Authorization": "Bearer " + cfg.WebhookToken, "Content-Type": "application/json"})
		requireConsoleJSON(t, rec, http.StatusConflict)
		expB, err := cp.GetIncident(ctx, incB.IncidentID)
		if err != nil || expB.State != domain.StateEscalated {
			t.Fatalf("incident B after HTTP expired approve = %+v, err=%v; want ESCALATED", expB, err)
		}
		if mutator.totalWrites() != 0 {
			t.Fatalf("expired direct approve caused %d mutator writes", mutator.totalWrites())
		}
	})
}

// 7. Ticket tamper (dry_run_digest modified in SQLite), wrong ticket_id (ErrTicketMismatch),
// and double-approve replay (ErrTicketAlreadyDecided) -> all rejected with 409 and zero unwanted writes.
func TestRemediationTicketTamperMismatchAndReplay(t *testing.T) {
	t.Run("tampered_dry_run_digest_rejected_with_409", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		cfg := remConfig(t)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL2,
		}}
		probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
		mutator := newRemHostMutator()

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
		tkt, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID)
		if err != nil {
			t.Fatal(err)
		}

		// Tamper dry_run_digest directly in SQLite.
		db, err := sql.Open("sqlite", cfg.DBPath)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		res, err := db.ExecContext(ctx, `UPDATE approval_tickets SET dry_run_digest = 'sha256:tampered-digest' WHERE ticket_id = ?`, tkt.TicketID)
		if err != nil {
			t.Fatal(err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			t.Fatalf("tampered %d rows, want 1", n)
		}

		rec := consoleRequest(cp.Handler(), http.MethodPost,
			"/api/v1/incidents/"+inc.IncidentID+"/approve", "192.0.2.20:5000",
			fmt.Sprintf(`{"actor":"operator-alice","ticket_id":%q}`, tkt.TicketID),
			map[string]string{"Authorization": "Bearer " + cfg.WebhookToken, "Content-Type": "application/json"})
		requireConsoleJSON(t, rec, http.StatusConflict)
		if mutator.totalWrites() != 0 {
			t.Fatalf("tampered ticket caused %d mutator writes", mutator.totalWrites())
		}
		got, err := cp.GetIncident(ctx, inc.IncidentID)
		if err != nil || got.State != domain.StateEscalated {
			t.Fatalf("incident after tampered digest = %+v, err=%v; want ESCALATED", got, err)
		}
	})

	t.Run("wrong_ticket_id_mismatch_and_double_approve_replay", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		cfg := remConfig(t,
			remHostCfg("linux-sample-a", "tailscale-linux-nodes"),
			remHostCfg("linux-sample-b", "tailscale-linux-nodes"),
		)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{
			{TargetRef: "linux-sample-a", RunbookID: remSystemdRunbook, RunbookVersion: remRunbookVersion, MaxAutonomy: domain.AutonomyL2},
			{TargetRef: "linux-sample-b", RunbookID: remSystemdRunbook, RunbookVersion: remRunbookVersion, MaxAutonomy: domain.AutonomyL2},
		}
		probe := newRemHostProbe(nil)
		probe.SetTargetFacts("linux-sample-a", remSystemdFacts("linux-sample-a", remUnitName, "failed"))
		probe.SetTargetFacts("linux-sample-b", remSystemdFacts("linux-sample-b", remUnitName, "failed"))
		mutator := newRemHostMutator()
		mutator.onExecute = func(_ context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
			probe.SetTargetFacts(req.TargetRef, remSystemdFacts(req.TargetRef, remUnitName, "active"))
			return domain.StepReceipt{StepKey: req.StepKey, Succeeded: true, Summary: "restarted", CompletedAt: clock.Now()}, nil
		}

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)

		incA := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, "linux-sample-a"))
		tktA, err := cp.Store().GetLatestApprovalTicket(ctx, incA.IncidentID)
		if err != nil {
			t.Fatal(err)
		}
		incB := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, "linux-sample-b"))
		tktB, err := cp.Store().GetLatestApprovalTicket(ctx, incB.IncidentID)
		if err != nil {
			t.Fatal(err)
		}

		// Wrong ticket_id (ticket B supplied to incident A) -> ErrTicketMismatch & HTTP 409, zero writes.
		if _, err := cp.ApproveIncident(ctx, incA.IncidentID, tktB.TicketID, "operator-alice"); !errors.Is(err, app.ErrTicketMismatch) {
			t.Fatalf("wrong ticket_id err = %v, want ErrTicketMismatch", err)
		}
		rec := consoleRequest(cp.Handler(), http.MethodPost,
			"/api/v1/incidents/"+incA.IncidentID+"/approve", "192.0.2.20:5000",
			fmt.Sprintf(`{"actor":"operator-alice","ticket_id":%q}`, tktB.TicketID),
			map[string]string{"Authorization": "Bearer " + cfg.WebhookToken, "Content-Type": "application/json"})
		requireConsoleJSON(t, rec, http.StatusConflict)
		if mutator.totalWrites() != 0 {
			t.Fatalf("mismatched ticket caused %d mutator writes", mutator.totalWrites())
		}

		// Pre-decided ticket replay while incident B is still AWAITING_APPROVAL -> ErrTicketAlreadyDecided & HTTP 409, zero writes.
		if _, err := cp.Store().DecideApprovalTicket(ctx, tktB.TicketID, "approved", "operator-alice", ""); err != nil {
			t.Fatal(err)
		}
		if _, err := cp.ApproveIncident(ctx, incB.IncidentID, tktB.TicketID, "operator-alice"); !errors.Is(err, fsm.ErrTicketAlreadyDecided) {
			t.Fatalf("replayed decided ticket err = %v, want ErrTicketAlreadyDecided", err)
		}
		rec = consoleRequest(cp.Handler(), http.MethodPost,
			"/api/v1/incidents/"+incB.IncidentID+"/approve", "192.0.2.20:5000",
			fmt.Sprintf(`{"actor":"operator-alice","ticket_id":%q}`, tktB.TicketID),
			map[string]string{"Authorization": "Bearer " + cfg.WebhookToken, "Content-Type": "application/json"})
		requireConsoleJSON(t, rec, http.StatusConflict)
		if mutator.totalWrites() != 0 {
			t.Fatalf("replayed ticket B caused %d mutator writes", mutator.totalWrites())
		}

		// Legitimate approve on incident A succeeds once, then a double-approve replay returns HTTP 409 with no second write.
		okRec := consoleRequest(cp.Handler(), http.MethodPost,
			"/api/v1/incidents/"+incA.IncidentID+"/approve", "192.0.2.20:5000",
			fmt.Sprintf(`{"actor":"operator-alice","ticket_id":%q}`, tktA.TicketID),
			map[string]string{"Authorization": "Bearer " + cfg.WebhookToken, "Content-Type": "application/json"})
		requireConsoleJSON(t, okRec, http.StatusOK)
		if got := consoleJSON[domain.Incident](t, okRec); got.State != domain.StateResolved {
			t.Fatalf("first approve state = %s, want RESOLVED", got.State)
		}
		if mutator.execCalls.Load() != 1 {
			t.Fatalf("first approve execCalls = %d, want 1", mutator.execCalls.Load())
		}

		replayRec := consoleRequest(cp.Handler(), http.MethodPost,
			"/api/v1/incidents/"+incA.IncidentID+"/approve", "192.0.2.20:5000",
			fmt.Sprintf(`{"actor":"operator-alice","ticket_id":%q}`, tktA.TicketID),
			map[string]string{"Authorization": "Bearer " + cfg.WebhookToken, "Content-Type": "application/json"})
		requireConsoleJSON(t, replayRec, http.StatusConflict)
		if mutator.execCalls.Load() != 1 || mutator.rollbackCalls.Load() != 0 {
			t.Fatalf("double-approve replay caused extra writes: exec=%d rollback=%d",
				mutator.execCalls.Load(), mutator.rollbackCalls.Load())
		}
	})
}

// 8. L3 allowlisted auto-execution: happy path, N01 already-recovered resample,
// and irreversible linux-disk-safe-reclaim hard-clamped from L3 to L2.
func TestRemediationL3AutoExecution(t *testing.T) {
	t.Run("happy_path_stateless_systemd_restart", func(t *testing.T) {
		clock := newRemClock()
		cfg := remConfig(t)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL3,
		}}
		probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
		mutator := newRemHostMutator()
		mutator.onExecute = func(_ context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
			probe.SetFacts(remSystemdFacts(remHostTarget, remUnitName, "active"))
			return domain.StepReceipt{StepKey: req.StepKey, Succeeded: true, Summary: "auto restarted", CompletedAt: clock.Now()}, nil
		}

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
		if inc.State != domain.StateResolved {
			t.Fatalf("L3 happy path incident state = %s, want RESOLVED", inc.State)
		}
		requireStateSequence(t, incidentEvents(t, cp, inc.IncidentID),
			domain.StateDetected, domain.StateCorrelated, domain.StateInvestigating,
			domain.StateProposed, domain.StateExecuting, domain.StateVerifying, domain.StateResolved)
		if mutator.execCalls.Load() != 1 || mutator.rollbackCalls.Load() != 0 || mutator.LastExecuteRequest().FencingToken <= 0 {
			t.Fatalf("L3 mutator exec=%d rollback=%d token=%d",
				mutator.execCalls.Load(), mutator.rollbackCalls.Load(), mutator.LastExecuteRequest().FencingToken)
		}
	})

	t.Run("n01_already_recovered_resample_resolves_with_zero_writes", func(t *testing.T) {
		clock := newRemClock()
		cfg := remConfig(t)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL3,
		}}
		probe := newRemHostProbe(nil)
		probe.onProbe = func(call int, req domain.ProbeRequest) ([]domain.EvidenceFact, error) {
			if call == 1 {
				// Investigation probe sees failed service so runbook matches.
				return remSystemdFacts(req.TargetRef, remUnitName, "failed"), nil
			}
			// In-lease resample sees service already recovered -> N01 no-op resolution!
			return remSystemdFacts(req.TargetRef, remUnitName, "active"), nil
		}
		mutator := newRemHostMutator()

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
		if inc.State != domain.StateResolved {
			t.Fatalf("N01 already-recovered state = %s, want RESOLVED", inc.State)
		}
		events := incidentEvents(t, cp, inc.IncidentID)
		requireStateSequence(t, events,
			domain.StateDetected, domain.StateCorrelated, domain.StateInvestigating,
			domain.StateProposed, domain.StateVerifying, domain.StateResolved)
		last := events[len(events)-1]
		if !slices.Contains(last.ReasonCodes, domain.ReasonFaultAlreadyCleared) {
			t.Fatalf("N01 resolve event missing FAULT_ALREADY_CLEARED: %+v", last)
		}
		if mutator.dryRunCalls.Load() != 0 || mutator.totalWrites() != 0 {
			t.Fatalf("N01 already-recovered invoked mutator: dryRun=%d writes=%d",
				mutator.dryRunCalls.Load(), mutator.totalWrites())
		}
	})

	t.Run("irreversible_disk_reclaim_requested_at_l3_hard_clamped_to_l2", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		cfg := remConfig(t)
		// Explicitly request L3 on irreversible linux-disk-safe-reclaim (RollbackNone).
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remDiskRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL3,
		}}
		probe := newRemHostProbe(remDiskFacts(remHostTarget, 95.0, 42.0, true))
		mutator := newRemHostMutator()
		mutator.dryRunSummary = "Dry-run reclaim allowlisted caches under /var/cache/aegisfleet"

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remDiskAlertFmt, remHostTarget))
		if inc.State != domain.StateAwaitingApproval || inc.DispatchTarget != domain.DispatchHumanTicket {
			t.Fatalf("irreversible disk reclaim incident = %+v; want AWAITING_APPROVAL / HUMAN_TICKET", inc)
		}
		tkt, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID)
		if err != nil || tkt.RunbookID != remDiskRunbook || tkt.ActionKind != domain.ActionReclaimAllowlistedFiles || tkt.Decision != "" {
			t.Fatalf("clamped disk reclaim ticket = %+v, err=%v", tkt, err)
		}
		if mutator.dryRunCalls.Load() != 1 || mutator.totalWrites() != 0 {
			t.Fatalf("irreversible disk reclaim must not auto-execute: dryRun=%d writes=%d",
				mutator.dryRunCalls.Load(), mutator.totalWrites())
		}
	})
}

// 9. Kill-Switch (fleet, plane, target) blocks forward execution, mid-flight fleet kill-switch STILL permits
// bound in-lease Rollback -> ROLLED_BACK, and kill-switch state persists across restart.
func TestRemediationKillSwitchAndMidFlightRollback(t *testing.T) {
	t.Run("scopes_block_l3_auto_and_l2_approve", func(t *testing.T) {
		scopes := []struct {
			name   string
			scope  string
			target string
			state  domain.KillSwitchState
		}{
			{name: "fleet", scope: "fleet", target: "", state: domain.KillSwitchFleet},
			{name: "plane", scope: "plane", target: string(domain.PlaneHost), state: domain.KillSwitchPlane},
			{name: "target", scope: "target", target: remHostTarget, state: domain.KillSwitchTarget},
		}
		for _, sc := range scopes {
			t.Run(sc.name, func(t *testing.T) {
				ctx := t.Context()
				clock := newRemClock()

				// 1) Block L3 auto-execution.
				cfgL3 := remConfig(t)
				cfgL3.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
					TargetRef: remHostTarget, RunbookID: remSystemdRunbook, RunbookVersion: remRunbookVersion, MaxAutonomy: domain.AutonomyL3,
				}}
				probeL3 := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
				mutL3 := newRemHostMutator()
				cpL3 := openControlPlane(t, cfgL3,
					app.WithHostAdapter(probeL3), app.WithHostMutator(mutL3),
					app.WithNow(clock.Now), app.WithExecutorConfig(remExecConfig(clock)), app.WithDispatchers(),
				)
				if err := cpL3.SetKillSwitch(ctx, sc.scope, sc.target, sc.state, "operator-sec"); err != nil {
					t.Fatal(err)
				}
				incL3 := postAlert(t, cpL3.Handler(), cfgL3.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
				if incL3.State != domain.StateEscalated || mutL3.totalWrites() != 0 {
					t.Fatalf("L3 with %s kill-switch: inc=%+v writes=%d", sc.name, incL3, mutL3.totalWrites())
				}
				eventsL3 := incidentEvents(t, cpL3, incL3.IncidentID)
				if !slices.Contains(eventsL3[len(eventsL3)-1].ReasonCodes, domain.ReasonKillSwitchActive) {
					t.Fatalf("L3 kill-switch event lacks KILL_SWITCH_ACTIVE: %+v", eventsL3[len(eventsL3)-1])
				}

				// 2) Block L2 approval forward execution (409 / ESCALATED, zero forward writes).
				cfgL2 := remConfig(t)
				cfgL2.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
					TargetRef: remHostTarget, RunbookID: remSystemdRunbook, RunbookVersion: remRunbookVersion, MaxAutonomy: domain.AutonomyL2,
				}}
				probeL2 := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
				mutL2 := newRemHostMutator()
				cpL2 := openControlPlane(t, cfgL2,
					app.WithHostAdapter(probeL2), app.WithHostMutator(mutL2),
					app.WithNow(clock.Now), app.WithExecutorConfig(remExecConfig(clock)), app.WithDispatchers(),
				)
				incL2 := postAlert(t, cpL2.Handler(), cfgL2.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
				if incL2.State != domain.StateAwaitingApproval {
					t.Fatalf("L2 pre-kill state = %s, want AWAITING_APPROVAL", incL2.State)
				}
				tktL2, err := cpL2.Store().GetLatestApprovalTicket(ctx, incL2.IncidentID)
				if err != nil {
					t.Fatal(err)
				}
				if err := cpL2.SetKillSwitch(ctx, sc.scope, sc.target, sc.state, "operator-sec"); err != nil {
					t.Fatal(err)
				}
				dryRunsBefore := mutL2.dryRunCalls.Load()
				rec := consoleRequest(cpL2.Handler(), http.MethodPost,
					"/api/v1/incidents/"+incL2.IncidentID+"/approve", "192.0.2.20:5000",
					fmt.Sprintf(`{"actor":"operator-alice","ticket_id":%q}`, tktL2.TicketID),
					map[string]string{"Authorization": "Bearer " + cfgL2.WebhookToken, "Content-Type": "application/json"})
				requireConsoleJSON(t, rec, http.StatusConflict)
				if mutL2.dryRunCalls.Load() != dryRunsBefore {
					t.Fatalf("L2 approve with %s kill-switch unexpectedly invoked DryRun: before=%d after=%d",
						sc.name, dryRunsBefore, mutL2.dryRunCalls.Load())
				}
				gotTktL2, err := cpL2.Store().GetApprovalTicket(ctx, tktL2.TicketID)
				if err != nil || gotTktL2.Decision != "rejected" {
					t.Fatalf("L2 ticket with %s kill-switch = %+v, err=%v; want decision=rejected (never approved)",
						sc.name, gotTktL2, err)
				}
				gotL2, err := cpL2.GetIncident(ctx, incL2.IncidentID)
				if err != nil || gotL2.State != domain.StateEscalated || mutL2.totalWrites() != 0 {
					t.Fatalf("L2 approve with %s kill-switch: inc=%+v err=%v writes=%d", sc.name, gotL2, err, mutL2.totalWrites())
				}
				eventsL2 := incidentEvents(t, cpL2, incL2.IncidentID)
				if !slices.Contains(eventsL2[len(eventsL2)-1].ReasonCodes, domain.ReasonKillSwitchActive) {
					t.Fatalf("L2 kill-switch event lacks KILL_SWITCH_ACTIVE: %+v", eventsL2[len(eventsL2)-1])
				}
			})
		}
	})

	t.Run("mid_flight_fleet_kill_switch_still_permits_bound_in_lease_rollback", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		cfg := remConfig(t)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef: remHostTarget, RunbookID: remSystemdRunbook, RunbookVersion: remRunbookVersion, MaxAutonomy: domain.AutonomyL3,
		}}
		// Probe stays failed so post-execution verification fails and invokes bound Rollback.
		probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
		mutator := newRemHostMutator()

		var cp *app.ControlPlane
		mutator.onExecute = func(_ context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
			// Arm fleet kill-switch mid-flight before verification fails!
			if err := cp.SetKillSwitch(context.Background(), "fleet", "", domain.KillSwitchFleet, "emergency-operator"); err != nil {
				return domain.StepReceipt{}, err
			}
			return domain.StepReceipt{StepKey: req.StepKey, Succeeded: true, Summary: "forward done", CompletedAt: clock.Now()}, nil
		}

		cp = openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
		if inc.State != domain.StateRolledBack {
			t.Fatalf("mid-flight kill-switch rollback state = %s, want ROLLED_BACK (never ESCALATED)", inc.State)
		}
		if mutator.execCalls.Load() != 1 || mutator.rollbackCalls.Load() != 1 {
			t.Fatalf("mutator calls = exec:%d rollback:%d; want 1 and 1", mutator.execCalls.Load(), mutator.rollbackCalls.Load())
		}
		if rbReq := mutator.LastRollbackRequest(); rbReq.FencingToken <= 0 || rbReq.RollbackKind != domain.RollbackStopUnit {
			t.Fatalf("rollback request = %+v; want valid fencing token and StopAllowlistedUnit", rbReq)
		}
		if gs := cp.GetGuardrailsStatus(ctx); !gs.KillSwitch.Active || gs.KillSwitch.Fleet != domain.KillSwitchFleet {
			t.Fatalf("guardrails kill-switch not armed: %+v", gs.KillSwitch)
		}
	})

	t.Run("kill_switch_persists_across_control_plane_restart", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		cfg := remConfig(t)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef: remHostTarget, RunbookID: remSystemdRunbook, RunbookVersion: remRunbookVersion, MaxAutonomy: domain.AutonomyL3,
		}}
		probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
		mutator := newRemHostMutator()
		opts := []app.Option{
			app.WithHostAdapter(probe), app.WithHostMutator(mutator),
			app.WithNow(clock.Now), app.WithExecutorConfig(remExecConfig(clock)), app.WithDispatchers(),
		}

		first := openControlPlane(t, cfg, opts...)
		if err := first.SetKillSwitch(ctx, "fleet", "", domain.KillSwitchFleet, "operator-sec"); err != nil {
			t.Fatal(err)
		}
		if err := first.SetKillSwitch(ctx, "plane", string(domain.PlaneHost), domain.KillSwitchPlane, "operator-sec"); err != nil {
			t.Fatal(err)
		}
		if err := first.SetKillSwitch(ctx, "target", remHostTarget, domain.KillSwitchTarget, "operator-sec"); err != nil {
			t.Fatal(err)
		}
		if err := first.Close(); err != nil {
			t.Fatal(err)
		}

		reopened := openControlPlane(t, cfg, opts...)
		gs := reopened.GetGuardrailsStatus(ctx)
		if !gs.KillSwitch.Active ||
			gs.KillSwitch.Fleet != domain.KillSwitchFleet ||
			gs.KillSwitch.Planes[string(domain.PlaneHost)] != domain.KillSwitchPlane ||
			gs.KillSwitch.Targets[remHostTarget] != domain.KillSwitchTarget {
			t.Fatalf("kill-switch state lost across restart: %+v", gs.KillSwitch)
		}
		inc := postAlert(t, reopened.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
		if inc.State != domain.StateEscalated || mutator.totalWrites() != 0 {
			t.Fatalf("persisted kill-switch failed to block after restart: inc=%+v writes=%d", inc, mutator.totalWrites())
		}
	})
}

// 10. Runbook L3 lock & UnlockRunbookL3: consecutive rollbacks lock runbook L3, subsequent L3 incident downgrades
// to L2 AWAITING_APPROVAL with a live ticket, POST /api/v1/runbooks/{id}/unlock unlocks it and persists across restart.
func TestRemediationRunbookL3LockAndUnlock(t *testing.T) {
	ctx := t.Context()
	clock := newRemClock()
	hosts := []domain.HostTargetCfg{
		remHostCfg("linux-sample-lock-a", "tailscale-linux-nodes"),
		remHostCfg("linux-sample-lock-b", "tailscale-linux-nodes"),
		remHostCfg("linux-sample-lock-c", "tailscale-linux-nodes"),
		remHostCfg("linux-sample-lock-d", "tailscale-linux-nodes"),
	}
	cfg := remConfig(t, hosts...)
	for _, h := range hosts {
		cfg.Remediation.Allowlists = append(cfg.Remediation.Allowlists, domain.TargetRunbookAllowlist{
			TargetRef:      h.Name,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL3,
		})
	}

	probe := newRemHostProbe(nil)
	for _, h := range hosts {
		probe.SetTargetFacts(h.Name, remSystemdFacts(h.Name, remUnitName, "failed"))
	}
	mutator := newRemHostMutator()
	opts := []app.Option{
		app.WithHostAdapter(probe),
		app.WithHostMutator(mutator),
		app.WithNow(clock.Now),
		app.WithExecutorConfig(remExecConfig(clock)),
		app.WithDispatchers(),
	}

	cp := openControlPlane(t, cfg, opts...)

	// Two consecutive rollbacks across distinct clean hosts trip RunbookConsecutiveFailLock (2)
	// without tripping per-target cooldown/breaker on host C or host D.
	incA := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, "linux-sample-lock-a"))
	incB := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, "linux-sample-lock-b"))
	if incA.State != domain.StateRolledBack || incB.State != domain.StateRolledBack {
		t.Fatalf("lock-triggering incidents = %s, %s; want ROLLED_BACK, ROLLED_BACK", incA.State, incB.State)
	}
	if mutator.execCalls.Load() != 2 || mutator.rollbackCalls.Load() != 2 {
		t.Fatalf("after 2 rollbacks mutator calls = exec:%d rollback:%d", mutator.execCalls.Load(), mutator.rollbackCalls.Load())
	}

	rbs, err := cp.ListRunbooks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	locked := remFindRunbook(t, rbs, remSystemdRunbook)
	if !locked.L3Locked || locked.ConsecutiveFail < 2 || locked.Rollbacks24h < 2 {
		t.Fatalf("expected %s to be L3Locked: %+v", remSystemdRunbook, locked)
	}

	// Subsequent matching L3 incident on clean host C downgrades to L2 AWAITING_APPROVAL with a live ticket.
	incC := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, "linux-sample-lock-c"))
	if incC.State != domain.StateAwaitingApproval || incC.DispatchTarget != domain.DispatchHumanTicket {
		t.Fatalf("locked runbook incident C = %+v; want AWAITING_APPROVAL / HUMAN_TICKET", incC)
	}
	tktC, err := cp.Store().GetLatestApprovalTicket(ctx, incC.IncidentID)
	if err != nil || tktC.Decision != "" || tktC.RunbookID != remSystemdRunbook {
		t.Fatalf("downgraded incident C ticket = %+v, err=%v", tktC, err)
	}
	if mutator.execCalls.Load() != 2 {
		t.Fatalf("locked runbook unexpectedly auto-executed: execCalls=%d", mutator.execCalls.Load())
	}

	// Unlock via HTTP Console API.
	unlockRec := consoleRequest(cp.Handler(), http.MethodPost,
		"/api/v1/runbooks/"+remSystemdRunbook+"/unlock", "192.0.2.20:5000",
		`{"actor":"operator-lead"}`,
		map[string]string{"Authorization": "Bearer " + cfg.WebhookToken, "Content-Type": "application/json"})
	requireConsoleJSON(t, unlockRec, http.StatusOK)
	gs := consoleJSON[app.GuardrailsStatus](t, unlockRec)
	unlocked := remFindRunbook(t, gs.Runbooks, remSystemdRunbook)
	if unlocked.L3Locked || unlocked.ConsecutiveFail != 0 || unlocked.Rollbacks24h != 0 {
		t.Fatalf("runbook still locked after unlock: %+v", unlocked)
	}

	if err := cp.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen Hub and verify unlock persisted across restart and L3 auto-execution works again on host D.
	mutator.onExecute = func(_ context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
		probe.SetTargetFacts(req.TargetRef, remSystemdFacts(req.TargetRef, remUnitName, "active"))
		return domain.StepReceipt{StepKey: req.StepKey, Succeeded: true, Summary: "recovered after unlock", CompletedAt: clock.Now()}, nil
	}
	reopened := openControlPlane(t, cfg, opts...)
	rbsAfter, err := reopened.ListRunbooks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st := remFindRunbook(t, rbsAfter, remSystemdRunbook); st.L3Locked {
		t.Fatalf("unlock did not persist across restart: %+v", st)
	}
	incD := postAlert(t, reopened.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, "linux-sample-lock-d"))
	if incD.State != domain.StateResolved || mutator.execCalls.Load() != 3 {
		t.Fatalf("post-unlock L3 incident D = %+v, execCalls=%d; want RESOLVED and 3", incD, mutator.execCalls.Load())
	}
}

// 11. Unix Control Socket E2E: start cp.Serve(ctx) on 127.0.0.1:0 with file SQLite DB, connect via
// app.ControlSocketPath(cfg.DBPath), and exercise all 6 remediation/guardrail control endpoints.
func TestRemediationUnixControlSocketE2E(t *testing.T) {
	ctx := t.Context()
	clock := newRemClock()
	hosts := []domain.HostTargetCfg{
		remHostCfg("linux-sock-lock-a", "tailscale-linux-nodes"),
		remHostCfg("linux-sock-lock-b", "tailscale-linux-nodes"),
		remHostCfg("linux-sock-approve", "tailscale-linux-nodes"),
		remHostCfg("linux-sock-reject", "tailscale-linux-nodes"),
	}
	cfg := remConfig(t, hosts...)
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.PollIntervalSec = 300
	cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{
		{TargetRef: "linux-sock-lock-a", RunbookID: remSystemdRunbook, RunbookVersion: remRunbookVersion, MaxAutonomy: domain.AutonomyL3},
		{TargetRef: "linux-sock-lock-b", RunbookID: remSystemdRunbook, RunbookVersion: remRunbookVersion, MaxAutonomy: domain.AutonomyL3},
		{TargetRef: "linux-sock-approve", RunbookID: remSystemdRunbook, RunbookVersion: remRunbookVersion, MaxAutonomy: domain.AutonomyL2},
		{TargetRef: "linux-sock-reject", RunbookID: remSystemdRunbook, RunbookVersion: remRunbookVersion, MaxAutonomy: domain.AutonomyL2},
	}

	// Start all hosts healthy so Serve's initial fleet poll does not open unsolicited incidents.
	probe := newRemHostProbe(nil)
	for _, h := range hosts {
		probe.SetTargetFacts(h.Name, remSystemdFacts(h.Name, remUnitName, "active"))
	}
	mutator := newRemHostMutator()
	mutator.onExecute = func(_ context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
		if req.TargetRef == "linux-sock-approve" {
			probe.SetTargetFacts(req.TargetRef, remSystemdFacts(req.TargetRef, remUnitName, "active"))
		}
		return domain.StepReceipt{StepKey: req.StepKey, Succeeded: true, Summary: "executed via socket", CompletedAt: clock.Now()}, nil
	}

	cp := openControlPlane(t, cfg,
		app.WithHostAdapter(probe),
		app.WithHostMutator(mutator),
		app.WithNow(clock.Now),
		app.WithExecutorConfig(remExecConfig(clock)),
		app.WithDispatchers(),
	)

	sockPath, err := app.ControlSocketPath(cfg.DBPath)
	if err != nil || sockPath == "" {
		t.Fatalf("ControlSocketPath(%q) = %q, %v", cfg.DBPath, sockPath, err)
	}

	serveCtx, stopServe := context.WithCancel(ctx)
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- cp.Serve(serveCtx)
	}()
	t.Cleanup(func() {
		stopServe()
		select {
		case err := <-serveDone:
			if err != nil {
				t.Errorf("Serve returned error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("timed out waiting for Serve shutdown")
		}
	})

	// Wait until the Unix control socket is listening.
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, dialErr := net.DialTimeout("unix", sockPath, 50*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Unix control socket %s not listening: %v", sockPath, dialErr)
		}
		time.Sleep(10 * time.Millisecond)
	}

	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		},
	}
	unixClient := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	t.Cleanup(transport.CloseIdleConnections)
	base := "http://unix"

	// 1. GET /api/v1/guardrails
	gs := remHTTPJSON[app.GuardrailsStatus](t, unixClient, http.MethodGet, base+"/api/v1/guardrails", "", "", http.StatusOK)
	if !gs.RemediationEnabled || gs.KillSwitch.Active {
		t.Fatalf("initial Unix guardrails = %+v", gs)
	}

	// 2. GET /api/v1/runbooks
	rbs := remHTTPJSON[[]app.RunbookStatus](t, unixClient, http.MethodGet, base+"/api/v1/runbooks", "", "", http.StatusOK)
	if st := remFindRunbook(t, rbs, remSystemdRunbook); !st.Enabled || st.L3Locked {
		t.Fatalf("initial Unix runbook status = %+v", st)
	}

	// 3. POST /api/v1/kill-switch (arm then clear)
	armed := remHTTPJSON[app.GuardrailsStatus](t, unixClient, http.MethodPost, base+"/api/v1/kill-switch", "",
		`{"scope":"fleet","state":"fleet","actor":"cli-operator"}`, http.StatusOK)
	if !armed.KillSwitch.Active || armed.KillSwitch.Fleet != domain.KillSwitchFleet {
		t.Fatalf("Unix kill-switch arm = %+v", armed.KillSwitch)
	}
	cleared := remHTTPJSON[app.GuardrailsStatus](t, unixClient, http.MethodPost, base+"/api/v1/kill-switch", "",
		`{"scope":"fleet","state":"clear","actor":"cli-operator"}`, http.StatusOK)
	if cleared.KillSwitch.Active || cleared.KillSwitch.Fleet != domain.KillSwitchClear {
		t.Fatalf("Unix kill-switch clear = %+v", cleared.KillSwitch)
	}

	// 4. Lock runbook L3 via 2 rollbacks, then unlock via POST /api/v1/runbooks/{id}/unlock
	probe.SetTargetFacts("linux-sock-lock-a", remSystemdFacts("linux-sock-lock-a", remUnitName, "failed"))
	probe.SetTargetFacts("linux-sock-lock-b", remSystemdFacts("linux-sock-lock-b", remUnitName, "failed"))
	incLockA := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, "linux-sock-lock-a"))
	incLockB := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, "linux-sock-lock-b"))
	if incLockA.State != domain.StateRolledBack || incLockB.State != domain.StateRolledBack {
		t.Fatalf("socket lock seed states = %s, %s; want ROLLED_BACK", incLockA.State, incLockB.State)
	}
	rbsLocked := remHTTPJSON[[]app.RunbookStatus](t, unixClient, http.MethodGet, base+"/api/v1/runbooks", "", "", http.StatusOK)
	if st := remFindRunbook(t, rbsLocked, remSystemdRunbook); !st.L3Locked {
		t.Fatalf("expected %s to be L3Locked before Unix unlock: %+v", remSystemdRunbook, st)
	}
	unlockedGS := remHTTPJSON[app.GuardrailsStatus](t, unixClient, http.MethodPost,
		base+"/api/v1/runbooks/"+remSystemdRunbook+"/unlock", "",
		`{"actor":"cli-operator"}`, http.StatusOK)
	if st := remFindRunbook(t, unlockedGS.Runbooks, remSystemdRunbook); st.L3Locked {
		t.Fatalf("Unix unlock failed: %+v", st)
	}

	// 5. POST /api/v1/incidents/{id}/approve
	probe.SetTargetFacts("linux-sock-approve", remSystemdFacts("linux-sock-approve", remUnitName, "failed"))
	incApprove := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, "linux-sock-approve"))
	if incApprove.State != domain.StateAwaitingApproval {
		t.Fatalf("approve candidate state = %s, want AWAITING_APPROVAL", incApprove.State)
	}
	tktApprove, err := cp.Store().GetLatestApprovalTicket(ctx, incApprove.IncidentID)
	if err != nil {
		t.Fatal(err)
	}
	beforeApproveExec := mutator.execCalls.Load()
	approved := remHTTPJSON[domain.Incident](t, unixClient, http.MethodPost,
		base+"/api/v1/incidents/"+incApprove.IncidentID+"/approve", "",
		fmt.Sprintf(`{"actor":"cli-operator","ticket_id":%q}`, tktApprove.TicketID), http.StatusOK)
	if approved.State != domain.StateResolved || mutator.execCalls.Load() != beforeApproveExec+1 {
		t.Fatalf("Unix approve = %+v, execCalls=%d (before=%d)", approved, mutator.execCalls.Load(), beforeApproveExec)
	}

	// 6. POST /api/v1/incidents/{id}/reject
	probe.SetTargetFacts("linux-sock-reject", remSystemdFacts("linux-sock-reject", remUnitName, "failed"))
	incReject := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, "linux-sock-reject"))
	if incReject.State != domain.StateAwaitingApproval {
		t.Fatalf("reject candidate state = %s, want AWAITING_APPROVAL", incReject.State)
	}
	tktReject, err := cp.Store().GetLatestApprovalTicket(ctx, incReject.IncidentID)
	if err != nil {
		t.Fatal(err)
	}
	rejected := remHTTPJSON[domain.Incident](t, unixClient, http.MethodPost,
		base+"/api/v1/incidents/"+incReject.IncidentID+"/reject", "",
		fmt.Sprintf(`{"actor":"cli-operator","ticket_id":%q,"reason":"rejected via unix socket"}`, tktReject.TicketID), http.StatusOK)
	if rejected.State != domain.StateEscalated {
		t.Fatalf("Unix reject state = %s, want ESCALATED", rejected.State)
	}
	gotRejectTicket, err := cp.Store().GetApprovalTicket(ctx, tktReject.TicketID)
	if err != nil || gotRejectTicket.Decision != "rejected" || gotRejectTicket.DecisionReason != "rejected via unix socket" {
		t.Fatalf("Unix rejected ticket = %+v, err=%v", gotRejectTicket, err)
	}
}

// 12. Startup ReconcileInterrupted runs BEFORE recoverVerifying: a seeded incident left in EXECUTING or VERIFYING
// with a running step in step_ledger has its step settled and incident ESCALATED (never falsely RESOLVED by recoverVerifying).
func TestRemediationStartupReconcileInterruptedBeforeRecoverVerifying(t *testing.T) {
	cases := []struct {
		name           string
		seedState      domain.IncidentState
		reconcileOK    bool
		wantStepLedger string
	}{
		{name: "executing_converged_escalates", seedState: domain.StateExecuting, reconcileOK: true, wantStepLedger: "succeeded"},
		{name: "verifying_converged_escalates_not_resolved", seedState: domain.StateVerifying, reconcileOK: true, wantStepLedger: "succeeded"},
		{name: "verifying_ambiguous_escalates", seedState: domain.StateVerifying, reconcileOK: false, wantStepLedger: "ambiguous"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			clock := newRemClock()
			cfg := remConfig(t)
			cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
				TargetRef: remHostTarget, RunbookID: remSystemdRunbook, RunbookVersion: remRunbookVersion, MaxAutonomy: domain.AutonomyL3,
			}}

			// Seed the interrupted state in first ControlPlane instance.
			first := openControlPlane(t, cfg,
				app.WithHostAdapter(newRemHostProbe(nil)),
				app.WithHostMutator(newRemHostMutator()),
				app.WithNow(clock.Now),
				app.WithExecutorConfig(remExecConfig(clock)),
				app.WithDispatchers(),
				app.WithStartupOutboxDisabled(),
			)

			inc, created, err := first.Store().CreateOrGetActiveByDedup(ctx, domain.Incident{
				DedupKey:         "reconcile-seed-" + tc.name,
				Plane:            domain.PlaneHost,
				PrimaryTargetRef: remHostTarget,
				AutonomyCeiling:  domain.AutonomyL3,
				Risk:             domain.RiskR1,
				UserVisible:      true,
			}, domain.IncidentEvent{
				Actor:       "ingest",
				EventType:   "opened",
				Timestamp:   clock.Now(),
				PayloadJSON: `{"trigger":"Beszel webhook","symptom":"systemd-unit-failed","workload":"aegis-sample.service","user_visible":true}`,
			})
			if err != nil || !created {
				t.Fatalf("seed incident: created=%v err=%v", created, err)
			}
			for _, next := range []domain.IncidentState{
				domain.StateCorrelated,
				domain.StateInvestigating,
				domain.StateProposed,
			} {
				if inc, err = first.Store().Transition(ctx, inc.IncidentID, next, "seed", "seed", domain.DispatchRunbookAuto, nil, "", nil); err != nil {
					t.Fatal(err)
				}
			}

			stepKey := "step-interrupted-" + tc.name
			actionReq := domain.ActionRequest{
				StepKey:        stepKey,
				IncidentID:     inc.IncidentID,
				RunbookID:      remSystemdRunbook,
				RunbookVersion: remRunbookVersion,
				Plane:          domain.PlaneHost,
				TargetRef:      remHostTarget,
				ActionKind:     domain.ActionRestartAllowlistedUnit,
				RollbackKind:   domain.RollbackStopUnit,
				Risk:           domain.RiskR1,
				HubID:          cfg.HubID,
				FencingToken:   7,
				Params:         map[string]string{"unit": remUnitName},
				Idempotent:     true,
			}
			if inc, err = first.Store().Transition(ctx, inc.IncidentID, domain.StateExecuting, "tnr-engine", "executing",
				domain.DispatchRunbookAuto, nil, "", map[string]any{"step_key": stepKey, "request": actionReq}); err != nil {
				t.Fatal(err)
			}
			if tc.seedState == domain.StateVerifying {
				if inc, err = first.Store().Transition(ctx, inc.IncidentID, domain.StateVerifying, "tnr-engine", "verifying",
					domain.DispatchRunbookAuto, nil, "", map[string]any{"step_key": stepKey}); err != nil {
					t.Fatal(err)
				}
			}
			inserted, err := first.Store().CreateRunningStep(ctx, domain.StepLedgerRecord{
				StepKey:      stepKey,
				IncidentID:   inc.IncidentID,
				RunbookID:    remSystemdRunbook,
				StepID:       string(domain.ActionRestartAllowlistedUnit),
				TargetRef:    remHostTarget,
				LedgerState:  "running",
				FencingToken: 7,
				RequestHash:  "sha256:interrupted-step-seed",
			})
			if err != nil || !inserted {
				t.Fatalf("seed running step: inserted=%v err=%v", inserted, err)
			}
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}

			// Reopen with a HEALTHY probe: if recoverVerifying ran before ReconcileInterrupted,
			// the VERIFYING incident would be falsely RESOLVED instead of ESCALATED.
			healthyProbe := newRemHostProbe([]domain.EvidenceFact{
				{FactID: "unit", Field: "evidence.systemd.unitState", Value: "active", SourceTrust: domain.TrustAuthenticatedProbe, TargetRef: remHostTarget},
				{FactID: "health", Field: "probe.healthz", Value: "ok", SourceTrust: domain.TrustAuthenticatedProbe, TargetRef: remHostTarget},
			})
			reconcileMutator := newRemHostMutator()
			reconcileMutator.onReconcile = func(_ context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
				if req.ActionKind != domain.ActionRestartAllowlistedUnit || req.Params["unit"] != remUnitName {
					return domain.StepReceipt{}, fmt.Errorf("unexpected reconcile request: %+v", req)
				}
				if tc.reconcileOK {
					return domain.StepReceipt{StepKey: req.StepKey, Succeeded: true, Summary: "unit active on reconcile", CompletedAt: clock.Now()}, nil
				}
				return domain.StepReceipt{StepKey: req.StepKey, Succeeded: false, Ambiguous: true, Summary: "target unreachable during reconcile", CompletedAt: clock.Now()}, nil
			}

			reopened := openControlPlane(t, cfg,
				app.WithHostAdapter(healthyProbe),
				app.WithHostMutator(reconcileMutator),
				app.WithNow(clock.Now),
				app.WithExecutorConfig(remExecConfig(clock)),
				app.WithDispatchers(),
			)

			if reconcileMutator.reconcileCalls.Load() != 1 || reconcileMutator.totalWrites() != 0 {
				t.Fatalf("startup reconcile calls=%d writes=%d; want 1 and 0",
					reconcileMutator.reconcileCalls.Load(), reconcileMutator.totalWrites())
			}
			if healthyProbe.reads.Load() != 0 {
				t.Fatalf("recoverVerifying probed target %d times; ReconcileInterrupted should have escalated first", healthyProbe.reads.Load())
			}

			gotStep, err := reopened.Store().GetStep(ctx, stepKey)
			if err != nil || gotStep.LedgerState != tc.wantStepLedger {
				t.Fatalf("reconciled step = %+v, err=%v; want ledger_state=%q", gotStep, err, tc.wantStepLedger)
			}
			gotInc, err := reopened.GetIncident(ctx, inc.IncidentID)
			if err != nil || gotInc.State != domain.StateEscalated {
				t.Fatalf("incident after startup reconcile = %+v, err=%v; want ESCALATED (never RESOLVED)", gotInc, err)
			}
		})
	}
}

// 13. Targeted P0/P1 security & concurrency regressions:
//   - tampered digest rejected even when target is already healthy
//   - tampered target_ref rejected without approving ticket
//   - mid-flight human takeover during VERIFYING does not deadlock and suppresses rollback
//   - unallowlisted fault on an allowlisted host stays L1/PROPOSED and omits approve card action
//   - GPU hardware Xid TOCTOU between ticket creation and approval blocks forward write
func TestRemediationSecurityAndConcurrencyRegressions(t *testing.T) {
	t.Run("tampered_digest_rejected_even_when_target_healthy", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		cfg := remConfig(t)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL2,
		}}
		probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
		mutator := newRemHostMutator()

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
		if inc.State != domain.StateAwaitingApproval {
			t.Fatalf("initial incident state = %s, want AWAITING_APPROVAL", inc.State)
		}
		tkt, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID)
		if err != nil {
			t.Fatal(err)
		}

		// Tamper dry_run_digest directly in SQLite.
		db, err := sql.Open("sqlite", cfg.DBPath)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		res, err := db.ExecContext(ctx, `UPDATE approval_tickets SET dry_run_digest = 'sha256:tampered-healthy-digest' WHERE ticket_id = ?`, tkt.TicketID)
		if err != nil {
			t.Fatal(err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			t.Fatalf("tampered %d rows, want 1", n)
		}

		// Make probe report healthy BEFORE calling approve: DryRun digest verification
		// must still reject tamper instead of skipping ahead to a healthy no-op resolve.
		probe.SetFacts(remSystemdFacts(remHostTarget, remUnitName, "active"))

		rec := consoleRequest(cp.Handler(), http.MethodPost,
			"/api/v1/incidents/"+inc.IncidentID+"/approve", "192.0.2.20:5000",
			fmt.Sprintf(`{"actor":"operator-alice","ticket_id":%q}`, tkt.TicketID),
			map[string]string{"Authorization": "Bearer " + cfg.WebhookToken, "Content-Type": "application/json"})
		requireConsoleJSON(t, rec, http.StatusConflict)

		if mutator.totalWrites() != 0 {
			t.Fatalf("tampered digest on healthy target caused %d mutator writes", mutator.totalWrites())
		}
		gotTicket, err := cp.Store().GetApprovalTicket(ctx, tkt.TicketID)
		if err != nil {
			t.Fatal(err)
		}
		if gotTicket.Decision != "rejected" {
			t.Fatalf("tampered ticket decision = %q, want %q (never approved)", gotTicket.Decision, "rejected")
		}
		gotInc, err := cp.GetIncident(ctx, inc.IncidentID)
		if err != nil || gotInc.State != domain.StateEscalated {
			t.Fatalf("incident after tampered digest on healthy target = %+v, err=%v; want ESCALATED", gotInc, err)
		}
	})

	t.Run("tampered_target_ref_rejected_without_approving", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		cfg := remConfig(t,
			remHostCfg("linux-sample-a", "tailscale-linux-nodes"),
			remHostCfg("linux-sample-b", "tailscale-linux-nodes"),
		)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{
			{TargetRef: "linux-sample-a", RunbookID: remSystemdRunbook, RunbookVersion: remRunbookVersion, MaxAutonomy: domain.AutonomyL2},
			{TargetRef: "linux-sample-b", RunbookID: remSystemdRunbook, RunbookVersion: remRunbookVersion, MaxAutonomy: domain.AutonomyL2},
		}
		probe := newRemHostProbe(nil)
		probe.SetTargetFacts("linux-sample-a", remSystemdFacts("linux-sample-a", remUnitName, "failed"))
		probe.SetTargetFacts("linux-sample-b", remSystemdFacts("linux-sample-b", remUnitName, "failed"))
		mutator := newRemHostMutator()

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, "linux-sample-a"))
		if inc.State != domain.StateAwaitingApproval {
			t.Fatalf("initial incident state = %s, want AWAITING_APPROVAL", inc.State)
		}
		tkt, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID)
		if err != nil {
			t.Fatal(err)
		}

		// Tamper approval_tickets.target_ref directly in SQLite.
		db, err := sql.Open("sqlite", cfg.DBPath)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		res, err := db.ExecContext(ctx, `UPDATE approval_tickets SET target_ref = 'linux-sample-b' WHERE ticket_id = ?`, tkt.TicketID)
		if err != nil {
			t.Fatal(err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			t.Fatalf("tampered %d rows, want 1", n)
		}

		if _, err := cp.ApproveIncident(ctx, inc.IncidentID, tkt.TicketID, "operator-alice"); !errors.Is(err, app.ErrTicketMismatch) {
			t.Fatalf("ApproveIncident with tampered target_ref err = %v, want ErrTicketMismatch", err)
		}
		rec := consoleRequest(cp.Handler(), http.MethodPost,
			"/api/v1/incidents/"+inc.IncidentID+"/approve", "192.0.2.20:5000",
			fmt.Sprintf(`{"actor":"operator-alice","ticket_id":%q}`, tkt.TicketID),
			map[string]string{"Authorization": "Bearer " + cfg.WebhookToken, "Content-Type": "application/json"})
		requireConsoleJSON(t, rec, http.StatusConflict)

		if mutator.totalWrites() != 0 {
			t.Fatalf("tampered target_ref caused %d mutator writes", mutator.totalWrites())
		}
		gotTicket, err := cp.Store().GetApprovalTicket(ctx, tkt.TicketID)
		if err != nil {
			t.Fatal(err)
		}
		if gotTicket.Decision != "" {
			t.Fatalf("tampered target_ref ticket decision = %q, want empty (undecided)", gotTicket.Decision)
		}
		gotInc, err := cp.GetIncident(ctx, inc.IncidentID)
		if err != nil || gotInc.State != domain.StateAwaitingApproval {
			t.Fatalf("incident after tampered target_ref = %+v, err=%v; want AWAITING_APPROVAL", gotInc, err)
		}
	})

	t.Run("mid_flight_takeover_during_verifying_no_deadlock", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		cfg := remConfig(t)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL2,
		}}
		// Keep target unhealthy so verification fails after takeover.
		probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
		mutator := newRemHostMutator()

		verifyingStarted := make(chan struct{})
		takeoverDone := make(chan struct{})
		var verifyOnce sync.Once
		var releaseOnce sync.Once
		releaseSleep := func() { releaseOnce.Do(func() { close(takeoverDone) }) }
		defer releaseSleep()

		execCfg := remExecConfig(clock)
		execCfg.Sleep = func(sleepCtx context.Context, _ time.Duration) error {
			verifyOnce.Do(func() { close(verifyingStarted) })
			select {
			case <-takeoverDone:
				return sleepCtx.Err()
			case <-sleepCtx.Done():
				return sleepCtx.Err()
			case <-time.After(3 * time.Second):
				return errors.New("timed out waiting for mid-flight takeover")
			}
		}

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(execCfg),
			app.WithDispatchers(),
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
		if inc.State != domain.StateAwaitingApproval {
			t.Fatalf("initial incident state = %s, want AWAITING_APPROVAL", inc.State)
		}
		tkt, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID)
		if err != nil {
			t.Fatal(err)
		}

		type callResult struct {
			inc domain.Incident
			err error
		}
		approveDone := make(chan callResult, 1)
		takeoverResCh := make(chan callResult, 1)

		go func() {
			updated, approveErr := cp.ApproveIncident(ctx, inc.IncidentID, tkt.TicketID, "operator-alice")
			approveDone <- callResult{inc: updated, err: approveErr}
		}()

		select {
		case <-verifyingStarted:
		case res := <-approveDone:
			t.Fatalf("ApproveIncident exited before entering verification: inc=%+v err=%v", res.inc, res.err)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for ApproveIncident to enter verification")
		}

		go func() {
			taken, takeErr := cp.TakeoverIncident(ctx, inc.IncidentID, "operator-lead")
			takeoverResCh <- callResult{inc: taken, err: takeErr}
		}()

		var takeoverRes callResult
		select {
		case takeoverRes = <-takeoverResCh:
		case <-time.After(3 * time.Second):
			releaseSleep()
			select {
			case <-approveDone:
			case <-time.After(2 * time.Second):
			}
			select {
			case <-takeoverResCh:
			case <-time.After(2 * time.Second):
			}
			t.Fatal("TakeoverIncident deadlocked on targetLocks while ApproveIncident was verifying")
		}
		if takeoverRes.err != nil || takeoverRes.inc.State != domain.StateEscalated {
			releaseSleep()
			<-approveDone
			t.Fatalf("TakeoverIncident = %+v, err=%v; want ESCALATED and nil err", takeoverRes.inc, takeoverRes.err)
		}

		releaseSleep()

		var approveRes callResult
		select {
		case approveRes = <-approveDone:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for ApproveIncident to finish after takeover")
		}

		gotInc, err := cp.GetIncident(ctx, inc.IncidentID)
		if err != nil || gotInc.State != domain.StateEscalated || approveRes.inc.State != domain.StateEscalated {
			t.Fatalf("incident after mid-flight takeover = %+v (approveRes=%+v, err=%v); want ESCALATED", gotInc, approveRes.inc, err)
		}
		if mutator.execCalls.Load() != 1 {
			t.Fatalf("execCalls = %d, want 1", mutator.execCalls.Load())
		}
		if mutator.rollbackCalls.Load() != 0 {
			t.Fatalf("rollbackCalls = %d, want 0 (rollback suppressed after human takeover)", mutator.rollbackCalls.Load())
		}
	})

	t.Run("unallowlisted_fault_on_allowlisted_host_omits_approve_action", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		cfg := remConfig(t)
		// Allowlist ONLY stateless-systemd-restart@1.0.0 at L2, NOT linux-disk-safe-reclaim.
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL2,
		}}
		probe := newRemHostProbe(remDiskFacts(remHostTarget, 95, 40, true))
		mutator := newRemHostMutator()

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remDiskAlertFmt, remHostTarget))
		if inc.State != domain.StateProposed {
			t.Fatalf("unallowlisted disk fault state = %s, want PROPOSED", inc.State)
		}
		if mutator.dryRunCalls.Load() != 0 || mutator.totalWrites() != 0 {
			t.Fatalf("unallowlisted disk fault called mutator: dryRun=%d writes=%d", mutator.dryRunCalls.Load(), mutator.totalWrites())
		}
		if _, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID); !errors.Is(err, fsm.ErrNotFound) {
			t.Fatalf("unallowlisted disk fault unexpectedly created ticket: err=%v", err)
		}

		rec := consoleRequest(cp.Handler(), http.MethodGet,
			"/api/v1/incidents/"+inc.IncidentID+"/card", "", "", nil)
		requireConsoleJSON(t, rec, http.StatusOK)
		card := consoleJSON[domain.IncidentCard](t, rec)
		if card.Autonomy != domain.AutonomyL1 {
			t.Fatalf("card.Autonomy = %s, want L1", card.Autonomy)
		}
		if card.Approval != nil {
			t.Fatalf("card.Approval = %+v, want nil", card.Approval)
		}
		if slices.Contains(card.Actions, "approve") {
			t.Fatalf("card.Actions unexpectedly contains approve: %v", card.Actions)
		}
	})

	t.Run("gpu_hardware_xid_toctou_blocks_approval_write", func(t *testing.T) {
		const (
			gpuTarget  = "linux-gpu"
			gpuRunbook = "wsl-gpu-inference-recover"
			gpuRole    = "tailscale-win-gpu-nodes"
		)
		gpuAlert := fmt.Sprintf(
			`{"status":"firing","severity":"critical","target_ref":%q,"workload":"vllm","symptom_class":"gpu-inference-down","summary":"`+remRawAlertMarker+` vllm port unreachable"}`,
			gpuTarget,
		)
		makeGPUHost := func() domain.HostTargetCfg {
			h := remHostCfg(gpuTarget, gpuRole)
			h.HasGPU = true
			h.SystemdUnits = []string{"vllm-worker.service"}
			return h
		}
		makeGPUFacts := func(clock *remClock, hardwareXid, portOpen, includeRole bool) []domain.EvidenceFact {
			now := clock.Now()
			facts := []domain.EvidenceFact{
				{
					FactID:      "gpu-xid",
					Field:       "evidence.gpu.hardwareXid",
					Value:       hardwareXid,
					SourceTrust: domain.TrustAuthenticatedProbe,
					Collector:   "host",
					TargetRef:   gpuTarget,
					ObservedAt:  now,
				},
				{
					FactID:      "gpu-port",
					Field:       "evidence.gpu.portOpen",
					Value:       portOpen,
					SourceTrust: domain.TrustAuthenticatedProbe,
					Collector:   "host",
					TargetRef:   gpuTarget,
					ObservedAt:  now,
				},
			}
			if includeRole {
				facts = append(facts, domain.EvidenceFact{
					FactID:      "target-role",
					Field:       "target.role",
					Value:       gpuRole,
					SourceTrust: domain.TrustAuthenticatedProbe,
					Collector:   "host",
					TargetRef:   gpuTarget,
					ObservedAt:  now,
				})
			}
			return facts
		}

		setupGPU := func(t *testing.T) (*app.ControlPlane, domain.AegisConfig, *remClock, *remHostProbe, *remHostMutator, domain.Incident, domain.ApprovalTicket) {
			t.Helper()
			ctx := t.Context()
			clock := newRemClock()
			cfg := remConfig(t, makeGPUHost())
			cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
				TargetRef:      gpuTarget,
				RunbookID:      gpuRunbook,
				RunbookVersion: remRunbookVersion,
				MaxAutonomy:    domain.AutonomyL2,
			}}
			probe := newRemHostProbe(makeGPUFacts(clock, false, false, true))
			mutator := newRemHostMutator()

			cp := openControlPlane(t, cfg,
				app.WithHostAdapter(probe),
				app.WithHostMutator(mutator),
				app.WithNow(clock.Now),
				app.WithExecutorConfig(remExecConfig(clock)),
				app.WithDispatchers(),
			)
			inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", gpuAlert)
			if inc.State != domain.StateAwaitingApproval {
				t.Fatalf("initial GPU incident state = %s, want AWAITING_APPROVAL", inc.State)
			}
			tkt, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID)
			if err != nil || tkt.RunbookID != gpuRunbook || tkt.ActionKind != domain.ActionRecycleProcess {
				t.Fatalf("initial GPU ticket = %+v, err=%v", tkt, err)
			}
			// Flip probe to report hardware Xid BEFORE operator approves.
			probe.SetFacts(makeGPUFacts(clock, true, false, false))
			return cp, cfg, clock, probe, mutator, inc, tkt
		}

		// 1) Direct Go API check.
		cpDirect, _, _, _, mutDirect, incDirect, tktDirect := setupGPU(t)
		gotDirect, err := cpDirect.ApproveIncident(t.Context(), incDirect.IncidentID, tktDirect.TicketID, "operator-alice")
		if err == nil {
			t.Fatalf("ApproveIncident succeeded despite hardware Xid TOCTOU: inc=%+v", gotDirect)
		}
		if !errors.Is(err, execute.ErrPolicyDenied) {
			t.Fatalf("ApproveIncident err = %v, want ErrPolicyDenied", err)
		}
		if mutDirect.execCalls.Load() != 0 || mutDirect.totalWrites() != 0 {
			t.Fatalf("hardware Xid TOCTOU executed writes: exec=%d total=%d", mutDirect.execCalls.Load(), mutDirect.totalWrites())
		}
		if gotDirect.State != domain.StateEscalated || gotDirect.DispatchTarget != domain.DispatchHumanTicket {
			t.Fatalf("incident after direct approve Xid TOCTOU = %+v; want ESCALATED / HUMAN_TICKET", gotDirect)
		}

		// 2) HTTP API check -> 409 Conflict, zero writes, ESCALATED / HUMAN_TICKET.
		cpHTTP, cfgHTTP, _, _, mutHTTP, incHTTP, tktHTTP := setupGPU(t)
		rec := consoleRequest(cpHTTP.Handler(), http.MethodPost,
			"/api/v1/incidents/"+incHTTP.IncidentID+"/approve", "192.0.2.20:5000",
			fmt.Sprintf(`{"actor":"operator-alice","ticket_id":%q}`, tktHTTP.TicketID),
			map[string]string{"Authorization": "Bearer " + cfgHTTP.WebhookToken, "Content-Type": "application/json"})
		requireConsoleJSON(t, rec, http.StatusConflict)
		if mutHTTP.execCalls.Load() != 0 || mutHTTP.totalWrites() != 0 {
			t.Fatalf("HTTP hardware Xid TOCTOU executed writes: exec=%d total=%d", mutHTTP.execCalls.Load(), mutHTTP.totalWrites())
		}
		gotHTTP, err := cpHTTP.GetIncident(t.Context(), incHTTP.IncidentID)
		if err != nil || gotHTTP.State != domain.StateEscalated || gotHTTP.DispatchTarget != domain.DispatchHumanTicket {
			t.Fatalf("incident after HTTP approve Xid TOCTOU = %+v, err=%v; want ESCALATED / HUMAN_TICKET", gotHTTP, err)
		}
	})
}

func remVerifyRecord(t *testing.T, events []domain.IncidentEvent) domain.VerifyResult {
	t.Helper()
	for i := len(events) - 1; i >= 0; i-- {
		var payload struct {
			Verification *domain.VerifyResult `json:"verification"`
		}
		if json.Unmarshal([]byte(events[i].PayloadJSON), &payload) == nil && payload.Verification != nil {
			return *payload.Verification
		}
	}
	t.Fatalf("no verification payload found in incident events: %+v", events)
	return domain.VerifyResult{}
}

func remCountReminderEvents(events []domain.IncidentEvent, ticketID string) int {
	n := 0
	for _, ev := range events {
		var payload struct {
			Operation string                        `json:"operation"`
			Approval  *domain.ApprovalTicketSummary `json:"approval"`
		}
		if json.Unmarshal([]byte(ev.PayloadJSON), &payload) != nil {
			continue
		}
		if payload.Operation == "approval_reminder" &&
			(ticketID == "" || payload.Approval == nil || payload.Approval.TicketID == ticketID) {
			n++
		}
	}
	return n
}

func remCopyShippedRunbook(t *testing.T, fileName, dstDir string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(remShippedRunbooksDir(), fileName))
	if err != nil {
		t.Fatalf("read shipped runbook %s: %v", fileName, err)
	}
	dst := filepath.Join(dstDir, fileName)
	if err := os.WriteFile(dst, raw, 0o600); err != nil {
		t.Fatalf("write temp runbook %s: %v", dst, err)
	}
	return dst
}

// 14. Approval binding hardening regressions:
//   - empty ticket_id rejected on AWAITING_APPROVAL (400 / ErrInvalidCommand)
//   - tampered approval_tickets.proposal_id rejected (409 / ErrTicketMismatch)
//   - modified runbook digest for same name+version rejected on restart (409 / ErrPolicyDenied)
//   - kill-switch (fleet & target) blocks before DryRun and before ticket approval
//   - transient DryRun error is not misclassified as tamper and stays approvable on recovery
//   - runbook cannot relax approvalReminderSeconds above 900s
func TestRemediationApprovalBindingHardening(t *testing.T) {
	t.Run("empty_ticket_id_rejected_on_awaiting_approval", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		cfg := remConfig(t)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL2,
		}}
		probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
		mutator := newRemHostMutator()

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
		if inc.State != domain.StateAwaitingApproval {
			t.Fatalf("initial incident state = %s, want AWAITING_APPROVAL", inc.State)
		}
		tkt, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID)
		if err != nil {
			t.Fatal(err)
		}
		dryRunsBefore := mutator.dryRunCalls.Load()

		if _, err := cp.ApproveIncident(ctx, inc.IncidentID, "", "operator-alice"); !errors.Is(err, app.ErrInvalidCommand) {
			t.Fatalf("ApproveIncident with empty ticket_id err = %v, want ErrInvalidCommand", err)
		}
		rec := consoleRequest(cp.Handler(), http.MethodPost,
			"/api/v1/incidents/"+inc.IncidentID+"/approve", "192.0.2.20:5000",
			`{"actor":"operator-alice"}`,
			map[string]string{"Authorization": "Bearer " + cfg.WebhookToken, "Content-Type": "application/json"})
		requireConsoleJSON(t, rec, http.StatusBadRequest)

		if mutator.totalWrites() != 0 || mutator.dryRunCalls.Load() != dryRunsBefore {
			t.Fatalf("empty ticket_id invoked mutator: dryRun=%d (before=%d) writes=%d",
				mutator.dryRunCalls.Load(), dryRunsBefore, mutator.totalWrites())
		}
		gotTkt, err := cp.Store().GetApprovalTicket(ctx, tkt.TicketID)
		if err != nil || gotTkt.Decision != "" {
			t.Fatalf("ticket after empty ticket_id = %+v, err=%v; want undecided open ticket", gotTkt, err)
		}
		gotInc, err := cp.GetIncident(ctx, inc.IncidentID)
		if err != nil || gotInc.State != domain.StateAwaitingApproval {
			t.Fatalf("incident after empty ticket_id = %+v, err=%v; want AWAITING_APPROVAL", gotInc, err)
		}
	})

	t.Run("tampered_proposal_id_rejected", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		cfg := remConfig(t)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL2,
		}}
		probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
		mutator := newRemHostMutator()

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
		if inc.State != domain.StateAwaitingApproval {
			t.Fatalf("initial incident state = %s, want AWAITING_APPROVAL", inc.State)
		}
		tkt, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID)
		if err != nil {
			t.Fatal(err)
		}

		db, err := sql.Open("sqlite", cfg.DBPath)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		res, err := db.ExecContext(ctx, `UPDATE approval_tickets SET proposal_id = 'prop-tampered' WHERE ticket_id = ?`, tkt.TicketID)
		if err != nil {
			t.Fatal(err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			t.Fatalf("tampered %d rows, want 1", n)
		}

		dryRunsBefore := mutator.dryRunCalls.Load()
		if _, err := cp.ApproveIncident(ctx, inc.IncidentID, tkt.TicketID, "operator-alice"); !errors.Is(err, app.ErrTicketMismatch) {
			t.Fatalf("ApproveIncident with tampered proposal_id err = %v, want ErrTicketMismatch", err)
		}
		rec := consoleRequest(cp.Handler(), http.MethodPost,
			"/api/v1/incidents/"+inc.IncidentID+"/approve", "192.0.2.20:5000",
			fmt.Sprintf(`{"actor":"operator-alice","ticket_id":%q}`, tkt.TicketID),
			map[string]string{"Authorization": "Bearer " + cfg.WebhookToken, "Content-Type": "application/json"})
		requireConsoleJSON(t, rec, http.StatusConflict)

		if mutator.totalWrites() != 0 || mutator.dryRunCalls.Load() != dryRunsBefore {
			t.Fatalf("tampered proposal_id invoked mutator: dryRun=%d (before=%d) writes=%d",
				mutator.dryRunCalls.Load(), dryRunsBefore, mutator.totalWrites())
		}
		gotTkt, err := cp.Store().GetApprovalTicket(ctx, tkt.TicketID)
		if err != nil || gotTkt.Decision != "" {
			t.Fatalf("tampered proposal_id ticket = %+v, err=%v; want undecided (not approved)", gotTkt, err)
		}
	})

	t.Run("modified_runbook_digest_rejected", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		rbDir := t.TempDir()
		rbPath := remCopyShippedRunbook(t, "stateless-systemd-restart.yaml", rbDir)

		cfg := remConfig(t)
		cfg.Remediation.RunbooksDir = rbDir
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL2,
		}}
		probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
		mutator := newRemHostMutator()
		opts := []app.Option{
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		}

		first := openControlPlane(t, cfg, opts...)
		inc := postAlert(t, first.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
		if inc.State != domain.StateAwaitingApproval {
			t.Fatalf("initial incident state = %s, want AWAITING_APPROVAL", inc.State)
		}
		tkt, err := first.Store().GetLatestApprovalTicket(ctx, inc.IncidentID)
		if err != nil {
			t.Fatal(err)
		}
		if err := first.Close(); err != nil {
			t.Fatal(err)
		}

		// Modify YAML content while keeping the exact same name and version (1.0.0) so its digest changes.
		raw, err := os.ReadFile(rbPath)
		if err != nil {
			t.Fatal(err)
		}
		modified := strings.Replace(string(raw), "windowSeconds: 180", "windowSeconds: 240", 1)
		if modified == string(raw) {
			t.Fatal("failed to mutate runbook YAML content")
		}
		if err := os.WriteFile(rbPath, []byte(modified), 0o600); err != nil {
			t.Fatal(err)
		}

		reopened := openControlPlane(t, cfg, opts...)
		dryRunsBefore := mutator.dryRunCalls.Load()
		if _, err := reopened.ApproveIncident(ctx, inc.IncidentID, tkt.TicketID, "operator-alice"); !errors.Is(err, execute.ErrPolicyDenied) {
			t.Fatalf("ApproveIncident with modified runbook digest err = %v, want execute.ErrPolicyDenied", err)
		}
		rec := consoleRequest(reopened.Handler(), http.MethodPost,
			"/api/v1/incidents/"+inc.IncidentID+"/approve", "192.0.2.20:5000",
			fmt.Sprintf(`{"actor":"operator-alice","ticket_id":%q}`, tkt.TicketID),
			map[string]string{"Authorization": "Bearer " + cfg.WebhookToken, "Content-Type": "application/json"})
		requireConsoleJSON(t, rec, http.StatusConflict)

		if mutator.totalWrites() != 0 || mutator.dryRunCalls.Load() != dryRunsBefore {
			t.Fatalf("modified runbook digest invoked mutator: dryRun=%d (before=%d) writes=%d",
				mutator.dryRunCalls.Load(), dryRunsBefore, mutator.totalWrites())
		}
		gotTkt, err := reopened.Store().GetApprovalTicket(ctx, tkt.TicketID)
		if err != nil || gotTkt.Decision != "" {
			t.Fatalf("modified runbook digest ticket = %+v, err=%v; want undecided (not approved)", gotTkt, err)
		}
	})

	t.Run("kill_switch_blocks_before_dryrun_and_ticket_approval", func(t *testing.T) {
		scopes := []struct {
			name   string
			scope  string
			target string
			state  domain.KillSwitchState
		}{
			{name: "fleet", scope: "fleet", target: "", state: domain.KillSwitchFleet},
			{name: "target", scope: "target", target: remHostTarget, state: domain.KillSwitchTarget},
		}
		for _, sc := range scopes {
			t.Run(sc.name, func(t *testing.T) {
				ctx := t.Context()
				clock := newRemClock()
				cfg := remConfig(t)
				cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
					TargetRef:      remHostTarget,
					RunbookID:      remSystemdRunbook,
					RunbookVersion: remRunbookVersion,
					MaxAutonomy:    domain.AutonomyL2,
				}}
				probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
				mutator := newRemHostMutator()

				cp := openControlPlane(t, cfg,
					app.WithHostAdapter(probe),
					app.WithHostMutator(mutator),
					app.WithNow(clock.Now),
					app.WithExecutorConfig(remExecConfig(clock)),
					app.WithDispatchers(),
				)
				inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
				if inc.State != domain.StateAwaitingApproval {
					t.Fatalf("initial incident state = %s, want AWAITING_APPROVAL", inc.State)
				}
				tkt, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID)
				if err != nil {
					t.Fatal(err)
				}

				if err := cp.SetKillSwitch(ctx, sc.scope, sc.target, sc.state, "operator-sec"); err != nil {
					t.Fatal(err)
				}
				dryRunsBefore := mutator.dryRunCalls.Load()

				gotInc, err := cp.ApproveIncident(ctx, inc.IncidentID, tkt.TicketID, "operator-alice")
				if !errors.Is(err, execute.ErrPolicyDenied) {
					t.Fatalf("ApproveIncident under %s kill-switch err = %v, want execute.ErrPolicyDenied", sc.name, err)
				}
				if mutator.dryRunCalls.Load() != dryRunsBefore {
					t.Fatalf("ApproveIncident under %s kill-switch called DryRun: before=%d after=%d",
						sc.name, dryRunsBefore, mutator.dryRunCalls.Load())
				}
				if mutator.totalWrites() != 0 {
					t.Fatalf("ApproveIncident under %s kill-switch caused %d writes", sc.name, mutator.totalWrites())
				}
				gotTkt, err := cp.Store().GetApprovalTicket(ctx, tkt.TicketID)
				if err != nil || gotTkt.Decision != "rejected" {
					t.Fatalf("ticket under %s kill-switch = %+v, err=%v; want decision=rejected (never approved)",
						sc.name, gotTkt, err)
				}
				if gotInc.State != domain.StateEscalated {
					t.Fatalf("incident under %s kill-switch state = %s, want ESCALATED", sc.name, gotInc.State)
				}
				events := incidentEvents(t, cp, inc.IncidentID)
				last := events[len(events)-1]
				if last.ToState != domain.StateEscalated || !slices.Contains(last.ReasonCodes, domain.ReasonKillSwitchActive) {
					t.Fatalf("last event under %s kill-switch = %+v; want ESCALATED with KILL_SWITCH_ACTIVE", sc.name, last)
				}
			})
		}
	})

	t.Run("transient_dryrun_error_not_misclassified_as_tamper", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		cfg := remConfig(t)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL2,
		}}
		probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
		mutator := newRemHostMutator()

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
		if inc.State != domain.StateAwaitingApproval {
			t.Fatalf("initial incident state = %s, want AWAITING_APPROVAL", inc.State)
		}
		tkt, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID)
		if err != nil {
			t.Fatal(err)
		}

		// Inject a transient DryRun error during ApproveIncident.
		mutator.SetOnDryRun(func(context.Context, domain.ActionRequest) (domain.DryRunResult, error) {
			return domain.DryRunResult{}, errors.New("ssh: transient connection reset")
		})

		if _, err := cp.ApproveIncident(ctx, inc.IncidentID, tkt.TicketID, "operator-alice"); !errors.Is(err, execute.ErrPolicyDenied) {
			t.Fatalf("ApproveIncident during transient DryRun error = %v, want execute.ErrPolicyDenied", err)
		}
		rec := consoleRequest(cp.Handler(), http.MethodPost,
			"/api/v1/incidents/"+inc.IncidentID+"/approve", "192.0.2.20:5000",
			fmt.Sprintf(`{"actor":"operator-alice","ticket_id":%q}`, tkt.TicketID),
			map[string]string{"Authorization": "Bearer " + cfg.WebhookToken, "Content-Type": "application/json"})
		requireConsoleJSON(t, rec, http.StatusConflict)

		if mutator.totalWrites() != 0 {
			t.Fatalf("transient DryRun error caused %d writes", mutator.totalWrites())
		}
		gotTkt, err := cp.Store().GetApprovalTicket(ctx, tkt.TicketID)
		if err != nil || gotTkt.Decision != "" {
			t.Fatalf("ticket after transient DryRun error = %+v, err=%v; want open/undecided (not rejected as tampered)", gotTkt, err)
		}
		gotInc, err := cp.GetIncident(ctx, inc.IncidentID)
		if err != nil || gotInc.State != domain.StateAwaitingApproval {
			t.Fatalf("incident after transient DryRun error = %+v, err=%v; want AWAITING_APPROVAL", gotInc, err)
		}

		// Once DryRun recovers, the same ticket can be approved cleanly.
		mutator.SetOnDryRun(nil)
		mutator.SetOnExecute(func(_ context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
			probe.SetFacts(remSystemdFacts(remHostTarget, remUnitName, "active"))
			return domain.StepReceipt{StepKey: req.StepKey, Succeeded: true, Summary: "restarted after recovery", CompletedAt: clock.Now()}, nil
		})
		resolved, err := cp.ApproveIncident(ctx, inc.IncidentID, tkt.TicketID, "operator-alice")
		if err != nil || resolved.State != domain.StateResolved {
			t.Fatalf("ApproveIncident after DryRun recovery = %+v, err=%v; want RESOLVED", resolved, err)
		}
		if mutator.execCalls.Load() != 1 || mutator.rollbackCalls.Load() != 0 {
			t.Fatalf("mutator calls after recovery = exec:%d rollback:%d", mutator.execCalls.Load(), mutator.rollbackCalls.Load())
		}
		decidedTkt, err := cp.Store().GetApprovalTicket(ctx, tkt.TicketID)
		if err != nil || decidedTkt.Decision != "approved" || decidedTkt.DecidedBy != "operator-alice" {
			t.Fatalf("decided ticket after recovery = %+v, err=%v", decidedTkt, err)
		}
	})

	t.Run("runbook_cannot_relax_reminder_interval_above_900s", func(t *testing.T) {
		t.Run("rejects_reminder_above_900s_at_load", func(t *testing.T) {
			clock := newRemClock()
			rbDir := t.TempDir()
			rbPath := remCopyShippedRunbook(t, "stateless-systemd-restart.yaml", rbDir)
			raw, err := os.ReadFile(rbPath)
			if err != nil {
				t.Fatal(err)
			}
			updatedYAML := strings.Replace(string(raw),
				"    approvalTimeoutSeconds: 1800",
				"    approvalTimeoutSeconds: 1800\n    approvalReminderSeconds: 1500",
				1)
			if updatedYAML == string(raw) {
				t.Fatal("failed to insert approvalReminderSeconds: 1500 into runbook YAML")
			}
			if err := os.WriteFile(rbPath, []byte(updatedYAML), 0o600); err != nil {
				t.Fatal(err)
			}

			cfg := remConfig(t)
			cfg.Remediation.RunbooksDir = rbDir
			cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
				TargetRef:      remHostTarget,
				RunbookID:      remSystemdRunbook,
				RunbookVersion: remRunbookVersion,
				MaxAutonomy:    domain.AutonomyL2,
			}}

			cp, err := app.New(cfg,
				app.WithHostAdapter(newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))),
				app.WithHostMutator(newRemHostMutator()),
				app.WithNow(clock.Now),
				app.WithExecutorConfig(remExecConfig(clock)),
				app.WithDispatchers(),
			)
			if cp != nil {
				_ = cp.Close()
			}
			if !errors.Is(err, runbook.ErrValidation) {
				t.Fatalf("app.New with approvalReminderSeconds=1500 err = %v, want runbook.ErrValidation", err)
			}
		})

		t.Run("tighter_600s_override_triggers_at_601s", func(t *testing.T) {
			ctx := t.Context()
			clock := newRemClock()
			feishu := newFeishuReceiver(t)
			rbDir := t.TempDir()
			rbPath := remCopyShippedRunbook(t, "stateless-systemd-restart.yaml", rbDir)
			raw, err := os.ReadFile(rbPath)
			if err != nil {
				t.Fatal(err)
			}
			updatedYAML := strings.Replace(string(raw),
				"    approvalTimeoutSeconds: 1800",
				"    approvalTimeoutSeconds: 1800\n    approvalReminderSeconds: 600",
				1)
			if updatedYAML == string(raw) {
				t.Fatal("failed to insert approvalReminderSeconds: 600 into runbook YAML")
			}
			if err := os.WriteFile(rbPath, []byte(updatedYAML), 0o600); err != nil {
				t.Fatal(err)
			}

			cfg := remConfig(t)
			cfg.Dispatch.FeishuWebhookURL = feishu.URL
			cfg.Remediation.RunbooksDir = rbDir
			cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
				TargetRef:      remHostTarget,
				RunbookID:      remSystemdRunbook,
				RunbookVersion: remRunbookVersion,
				MaxAutonomy:    domain.AutonomyL2,
			}}
			probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
			mutator := newRemHostMutator()

			cp := openControlPlane(t, cfg,
				app.WithHostAdapter(probe),
				app.WithHostMutator(mutator),
				app.WithNow(clock.Now),
				app.WithExecutorConfig(remExecConfig(clock)),
			)
			inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
			if inc.State != domain.StateAwaitingApproval || feishu.count() != 1 {
				t.Fatalf("initial inc=%+v feishu=%d; want AWAITING_APPROVAL and 1", inc, feishu.count())
			}
			tkt, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID)
			if err != nil {
				t.Fatal(err)
			}

			// Before 600s: no reminder yet.
			clock.Advance(599 * time.Second)
			if err := cp.SweepApprovalTickets(ctx); err != nil {
				t.Fatalf("SweepApprovalTickets at +599s: %v", err)
			}
			if got, err := cp.Store().GetApprovalTicket(ctx, tkt.TicketID); err != nil || got.RemindedAt != nil || feishu.count() != 1 {
				t.Fatalf("at +599s ticket=%+v err=%v feishu=%d; want no reminder yet", got, err, feishu.count())
			}

			// At +601s: tighter reminder MUST fire.
			clock.Advance(2 * time.Second)
			if err := cp.SweepApprovalTickets(ctx); err != nil {
				t.Fatalf("SweepApprovalTickets at +601s: %v", err)
			}
			got, err := cp.Store().GetApprovalTicket(ctx, tkt.TicketID)
			if err != nil {
				t.Fatal(err)
			}
			if got.RemindedAt == nil || got.Decision != "" {
				t.Fatalf("at +601s ticket=%+v; want reminded_at set and ticket still open", got)
			}
			if feishu.count() != 2 {
				t.Fatalf("at +601s feishu count = %d, want 2", feishu.count())
			}
		})

		t.Run("default_900s_cap_triggers_at_901s", func(t *testing.T) {
			ctx := t.Context()
			clock := newRemClock()
			feishu := newFeishuReceiver(t)
			rbDir := t.TempDir()
			remCopyShippedRunbook(t, "stateless-systemd-restart.yaml", rbDir)

			cfg := remConfig(t)
			cfg.Dispatch.FeishuWebhookURL = feishu.URL
			cfg.Remediation.RunbooksDir = rbDir
			cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
				TargetRef:      remHostTarget,
				RunbookID:      remSystemdRunbook,
				RunbookVersion: remRunbookVersion,
				MaxAutonomy:    domain.AutonomyL2,
			}}
			probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
			mutator := newRemHostMutator()

			cp := openControlPlane(t, cfg,
				app.WithHostAdapter(probe),
				app.WithHostMutator(mutator),
				app.WithNow(clock.Now),
				app.WithExecutorConfig(remExecConfig(clock)),
			)
			inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
			if inc.State != domain.StateAwaitingApproval || feishu.count() != 1 {
				t.Fatalf("initial inc=%+v feishu=%d; want AWAITING_APPROVAL and 1", inc, feishu.count())
			}
			tkt, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID)
			if err != nil {
				t.Fatal(err)
			}

			// Before 900s: no reminder yet.
			clock.Advance(899 * time.Second)
			if err := cp.SweepApprovalTickets(ctx); err != nil {
				t.Fatalf("SweepApprovalTickets at +899s: %v", err)
			}
			if got, err := cp.Store().GetApprovalTicket(ctx, tkt.TicketID); err != nil || got.RemindedAt != nil || feishu.count() != 1 {
				t.Fatalf("at +899s ticket=%+v err=%v feishu=%d; want no reminder yet", got, err, feishu.count())
			}

			// At +901s: default 900s reminder MUST fire.
			clock.Advance(2 * time.Second)
			if err := cp.SweepApprovalTickets(ctx); err != nil {
				t.Fatalf("SweepApprovalTickets at +901s: %v", err)
			}
			got, err := cp.Store().GetApprovalTicket(ctx, tkt.TicketID)
			if err != nil {
				t.Fatal(err)
			}
			if got.RemindedAt == nil || got.Decision != "" {
				t.Fatalf("at +901s ticket=%+v; want reminded_at set and ticket still open", got)
			}
			if feishu.count() != 2 {
				t.Fatalf("at +901s feishu count = %d, want 2 (canonical 900s cap)", feishu.count())
			}
		})
	})
}

// 15. Approval ticket & reminder crash-safety and startup notification recovery regressions.
func TestRemediationTicketAndReminderCrashSafety(t *testing.T) {
	t.Run("crash_between_ticket_create_and_awaiting_transition", func(t *testing.T) {
		t.Run("open_valid_ticket_completes_awaiting_transition_and_notifies", func(t *testing.T) {
			ctx := t.Context()
			clock := newRemClock()
			cfg := remConfig(t)
			cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
				TargetRef:      remHostTarget,
				RunbookID:      remSystemdRunbook,
				RunbookVersion: remRunbookVersion,
				MaxAutonomy:    domain.AutonomyL2,
			}}

			first := openControlPlane(t, cfg,
				app.WithHostAdapter(newRemHostProbe(nil)),
				app.WithHostMutator(newRemHostMutator()),
				app.WithNow(clock.Now),
				app.WithExecutorConfig(remExecConfig(clock)),
				app.WithDispatchers(),
				app.WithStartupOutboxDisabled(),
			)
			inc, created, err := first.Store().CreateOrGetActiveByDedup(ctx, domain.Incident{
				DedupKey:         "crash-proposed-valid-ticket",
				Plane:            domain.PlaneHost,
				PrimaryTargetRef: remHostTarget,
				AutonomyCeiling:  domain.AutonomyL2,
				Risk:             domain.RiskR1,
				UserVisible:      true,
			}, domain.IncidentEvent{
				Actor:       "ingest",
				EventType:   "opened",
				Timestamp:   clock.Now(),
				PayloadJSON: `{"trigger":"Beszel webhook","symptom":"systemd-unit-failed","workload":"aegis-sample.service","user_visible":true}`,
			})
			if err != nil || !created {
				t.Fatalf("seed incident: created=%v err=%v", created, err)
			}
			for _, next := range []domain.IncidentState{domain.StateCorrelated, domain.StateInvestigating} {
				if inc, err = first.Store().Transition(ctx, inc.IncidentID, next, "seed", "seed", domain.DispatchHumanTicket, nil, "", nil); err != nil {
					t.Fatal(err)
				}
			}
			propID := fsm.NewID("prop")
			if inc, err = first.Store().Transition(ctx, inc.IncidentID, domain.StateProposed, "policy", "policy_evaluated",
				domain.DispatchHumanTicket, []domain.ReasonCode{domain.ReasonApprovalRequired}, "", map[string]any{
					"runbook_id":      remSystemdRunbook,
					"runbook_version": remRunbookVersion,
					"user_visible":    true,
					"proposal": domain.Proposal{
						ProposalID:        propID,
						IncidentID:        inc.IncidentID,
						Summary:           "Runbook stateless-systemd-restart@1.0.0 matched linux-sample",
						RecommendedAction: domain.ActionRestartAllowlistedUnit,
						RecommendedRisk:   domain.RiskR1,
						RecommendedLevel:  domain.AutonomyL2,
						DispatchTarget:    domain.DispatchHumanTicket,
						RunbookID:         remSystemdRunbook,
						RollbackKind:      domain.RollbackStopUnit,
						DryRunSummary:     "Dry-run restart aegis-sample.service",
						DiagnoserMode:     "deterministic_rule",
						CreatedAt:         clock.Now(),
					},
				}); err != nil {
				t.Fatal(err)
			}
			tkt, err := first.Store().CreateApprovalTicket(ctx, domain.ApprovalTicket{
				TicketID:       fsm.NewID("tkt"),
				IncidentID:     inc.IncidentID,
				ProposalID:     propID,
				RunbookID:      remSystemdRunbook,
				RunbookVersion: remRunbookVersion,
				DryRunDigest:   "sha256:seed-valid-digest",
				ActionKind:     domain.ActionRestartAllowlistedUnit,
				TargetRef:      remHostTarget,
				ParamsJSON:     fmt.Sprintf(`{"unit":%q}`, remUnitName),
				CreatedAt:      clock.Now(),
				ExpiresAt:      clock.Now().Add(1800 * time.Second),
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}

			feishu := newFeishuReceiver(t)
			cfg.Dispatch.FeishuWebhookURL = feishu.URL
			reopened := openControlPlane(t, cfg,
				app.WithHostAdapter(newRemHostProbe(nil)),
				app.WithHostMutator(newRemHostMutator()),
				app.WithNow(clock.Now),
				app.WithExecutorConfig(remExecConfig(clock)),
			)

			gotInc, err := reopened.GetIncident(ctx, inc.IncidentID)
			if err != nil || gotInc.State != domain.StateAwaitingApproval {
				t.Fatalf("reopened incident = %+v, err=%v; want AWAITING_APPROVAL", gotInc, err)
			}
			gotTkt, err := reopened.Store().GetApprovalTicket(ctx, tkt.TicketID)
			if err != nil || gotTkt.Decision != "" {
				t.Fatalf("reopened ticket = %+v, err=%v; want open ticket", gotTkt, err)
			}
			if feishu.count() != 1 {
				t.Fatalf("Feishu deliveries = %d, want 1", feishu.count())
			}
			body := feishu.lastBody()
			for _, want := range []string{inc.IncidentID, tkt.TicketID, string(domain.StateAwaitingApproval)} {
				if !strings.Contains(body, want) {
					t.Errorf("Feishu approval card missing %q: %s", want, body)
				}
			}
		})

		t.Run("overdue_open_ticket_in_proposed_expires_and_escalates", func(t *testing.T) {
			ctx := t.Context()
			clock := newRemClock()
			cfg := remConfig(t)
			cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
				TargetRef:      remHostTarget,
				RunbookID:      remSystemdRunbook,
				RunbookVersion: remRunbookVersion,
				MaxAutonomy:    domain.AutonomyL2,
			}}

			first := openControlPlane(t, cfg,
				app.WithHostAdapter(newRemHostProbe(nil)),
				app.WithHostMutator(newRemHostMutator()),
				app.WithNow(clock.Now),
				app.WithExecutorConfig(remExecConfig(clock)),
				app.WithDispatchers(),
				app.WithStartupOutboxDisabled(),
			)
			inc, created, err := first.Store().CreateOrGetActiveByDedup(ctx, domain.Incident{
				DedupKey:         "crash-proposed-overdue-ticket",
				Plane:            domain.PlaneHost,
				PrimaryTargetRef: remHostTarget,
				AutonomyCeiling:  domain.AutonomyL2,
				Risk:             domain.RiskR1,
				UserVisible:      true,
			}, domain.IncidentEvent{
				Actor:       "ingest",
				EventType:   "opened",
				Timestamp:   clock.Now(),
				PayloadJSON: `{"trigger":"Beszel webhook","symptom":"systemd-unit-failed","workload":"aegis-sample.service","user_visible":true}`,
			})
			if err != nil || !created {
				t.Fatalf("seed incident: created=%v err=%v", created, err)
			}
			for _, next := range []domain.IncidentState{domain.StateCorrelated, domain.StateInvestigating, domain.StateProposed} {
				if inc, err = first.Store().Transition(ctx, inc.IncidentID, next, "seed", "seed", domain.DispatchHumanTicket, nil, "", nil); err != nil {
					t.Fatal(err)
				}
			}
			tkt, err := first.Store().CreateApprovalTicket(ctx, domain.ApprovalTicket{
				TicketID:       fsm.NewID("tkt"),
				IncidentID:     inc.IncidentID,
				ProposalID:     fsm.NewID("prop"),
				RunbookID:      remSystemdRunbook,
				RunbookVersion: remRunbookVersion,
				DryRunDigest:   "sha256:seed-overdue-digest",
				ActionKind:     domain.ActionRestartAllowlistedUnit,
				TargetRef:      remHostTarget,
				ParamsJSON:     fmt.Sprintf(`{"unit":%q}`, remUnitName),
				CreatedAt:      clock.Now().Add(-1900 * time.Second),
				ExpiresAt:      clock.Now().Add(-100 * time.Second),
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}

			feishu := newFeishuReceiver(t)
			cfg.Dispatch.FeishuWebhookURL = feishu.URL
			reopened := openControlPlane(t, cfg,
				app.WithHostAdapter(newRemHostProbe(nil)),
				app.WithHostMutator(newRemHostMutator()),
				app.WithNow(clock.Now),
				app.WithExecutorConfig(remExecConfig(clock)),
			)

			gotTkt, err := reopened.Store().GetApprovalTicket(ctx, tkt.TicketID)
			if err != nil || gotTkt.Decision != "expired" {
				t.Fatalf("overdue ticket = %+v, err=%v; want decision=expired", gotTkt, err)
			}
			gotInc, err := reopened.GetIncident(ctx, inc.IncidentID)
			if err != nil || gotInc.State != domain.StateEscalated {
				t.Fatalf("overdue PROPOSED incident = %+v, err=%v; want ESCALATED", gotInc, err)
			}
			events := incidentEvents(t, reopened, inc.IncidentID)
			last := events[len(events)-1]
			if last.ToState != domain.StateEscalated || !slices.Contains(last.ReasonCodes, domain.ReasonApprovalExpired) {
				t.Fatalf("overdue recovery event = %+v; want ESCALATED with APPROVAL_EXPIRED", last)
			}
			if feishu.count() != 1 {
				t.Fatalf("Feishu escalation deliveries = %d, want 1", feishu.count())
			}
			body := feishu.lastBody()
			for _, want := range []string{inc.IncidentID, string(domain.StateEscalated)} {
				if !strings.Contains(body, want) {
					t.Errorf("Feishu escalation card missing %q: %s", want, body)
				}
			}
		})
	})

	t.Run("crash_ticketless_awaiting_approval", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		cfg := remConfig(t)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL2,
		}}

		first := openControlPlane(t, cfg,
			app.WithHostAdapter(newRemHostProbe(nil)),
			app.WithHostMutator(newRemHostMutator()),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
			app.WithStartupOutboxDisabled(),
		)
		inc, created, err := first.Store().CreateOrGetActiveByDedup(ctx, domain.Incident{
			DedupKey:         "crash-ticketless-awaiting",
			Plane:            domain.PlaneHost,
			PrimaryTargetRef: remHostTarget,
			AutonomyCeiling:  domain.AutonomyL2,
			Risk:             domain.RiskR1,
			UserVisible:      true,
		}, domain.IncidentEvent{
			Actor:       "ingest",
			EventType:   "opened",
			Timestamp:   clock.Now(),
			PayloadJSON: `{"trigger":"Beszel webhook","symptom":"systemd-unit-failed","workload":"aegis-sample.service","user_visible":true}`,
		})
		if err != nil || !created {
			t.Fatalf("seed incident: created=%v err=%v", created, err)
		}
		for _, next := range []domain.IncidentState{
			domain.StateCorrelated,
			domain.StateInvestigating,
			domain.StateProposed,
			domain.StateAwaitingApproval,
		} {
			if inc, err = first.Store().Transition(ctx, inc.IncidentID, next, "seed", "seed", domain.DispatchHumanTicket, nil, "", nil); err != nil {
				t.Fatal(err)
			}
		}
		if err := first.Close(); err != nil {
			t.Fatal(err)
		}

		feishu := newFeishuReceiver(t)
		cfg.Dispatch.FeishuWebhookURL = feishu.URL
		reopened := openControlPlane(t, cfg,
			app.WithHostAdapter(newRemHostProbe(nil)),
			app.WithHostMutator(newRemHostMutator()),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
		)

		gotInc, err := reopened.GetIncident(ctx, inc.IncidentID)
		if err != nil || gotInc.State != domain.StateEscalated {
			t.Fatalf("ticketless AWAITING_APPROVAL incident = %+v, err=%v; want ESCALATED", gotInc, err)
		}
		if feishu.count() != 1 {
			t.Fatalf("Feishu deliveries = %d, want 1", feishu.count())
		}
		body := feishu.lastBody()
		for _, want := range []string{inc.IncidentID, string(domain.StateEscalated)} {
			if !strings.Contains(body, want) {
				t.Errorf("Feishu card missing %q: %s", want, body)
			}
		}
	})

	t.Run("crash_decided_ticket_still_awaiting_approval", func(t *testing.T) {
		cases := []struct {
			decision   string
			wantReason domain.ReasonCode
		}{
			{decision: "approved", wantReason: domain.ReasonInconclusive},
			{decision: "rejected", wantReason: domain.ReasonApprovalRequired},
			{decision: "expired", wantReason: domain.ReasonApprovalExpired},
		}
		for _, tc := range cases {
			t.Run(tc.decision, func(t *testing.T) {
				ctx := t.Context()
				clock := newRemClock()
				cfg := remConfig(t)
				cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
					TargetRef:      remHostTarget,
					RunbookID:      remSystemdRunbook,
					RunbookVersion: remRunbookVersion,
					MaxAutonomy:    domain.AutonomyL2,
				}}
				probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
				mutator := newRemHostMutator()

				first := openControlPlane(t, cfg,
					app.WithHostAdapter(probe),
					app.WithHostMutator(mutator),
					app.WithNow(clock.Now),
					app.WithExecutorConfig(remExecConfig(clock)),
					app.WithDispatchers(),
				)
				inc := postAlert(t, first.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
				if inc.State != domain.StateAwaitingApproval {
					t.Fatalf("initial state = %s, want AWAITING_APPROVAL", inc.State)
				}
				tkt, err := first.Store().GetLatestApprovalTicket(ctx, inc.IncidentID)
				if err != nil {
					t.Fatal(err)
				}
				// Decide the ticket directly while incident stays in AWAITING_APPROVAL with 0 steps.
				if _, err := first.Store().DecideApprovalTicket(ctx, tkt.TicketID, tc.decision, "operator-alice", "crash test"); err != nil {
					t.Fatal(err)
				}
				if steps, err := first.Store().ListStepsByIncident(ctx, inc.IncidentID); err != nil || len(steps) != 0 {
					t.Fatalf("expected 0 steps before crash recovery, got %+v err=%v", steps, err)
				}
				if err := first.Close(); err != nil {
					t.Fatal(err)
				}

				feishu := newFeishuReceiver(t)
				cfg.Dispatch.FeishuWebhookURL = feishu.URL
				reopened := openControlPlane(t, cfg,
					app.WithHostAdapter(probe),
					app.WithHostMutator(mutator),
					app.WithNow(clock.Now),
					app.WithExecutorConfig(remExecConfig(clock)),
				)

				gotInc, err := reopened.GetIncident(ctx, inc.IncidentID)
				if err != nil || gotInc.State != domain.StateEscalated {
					t.Fatalf("decided(%s) AWAITING_APPROVAL incident = %+v, err=%v; want ESCALATED", tc.decision, gotInc, err)
				}
				events := incidentEvents(t, reopened, inc.IncidentID)
				last := events[len(events)-1]
				if last.ToState != domain.StateEscalated || !slices.Contains(last.ReasonCodes, tc.wantReason) {
					t.Fatalf("decided(%s) recovery event = %+v; want ESCALATED with %s", tc.decision, last, tc.wantReason)
				}
				if mutator.totalWrites() != 0 {
					t.Fatalf("decided(%s) crash recovery caused %d writes", tc.decision, mutator.totalWrites())
				}
				if feishu.count() != 1 {
					t.Fatalf("decided(%s) Feishu deliveries = %d, want 1", tc.decision, feishu.count())
				}
				body := feishu.lastBody()
				for _, want := range []string{inc.IncidentID, string(domain.StateEscalated)} {
					if !strings.Contains(body, want) {
						t.Errorf("decided(%s) Feishu card missing %q: %s", tc.decision, want, body)
					}
				}
			})
		}
	})

	t.Run("crash_after_mark_reminded_before_reminder_event", func(t *testing.T) {
		t.Run("repaired_by_sweep_without_duplicates", func(t *testing.T) {
			ctx := t.Context()
			clock := newRemClock()
			feishu := newFeishuReceiver(t)
			cfg := remConfig(t)
			cfg.Dispatch.FeishuWebhookURL = feishu.URL
			cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
				TargetRef:      remHostTarget,
				RunbookID:      remSystemdRunbook,
				RunbookVersion: remRunbookVersion,
				MaxAutonomy:    domain.AutonomyL2,
			}}
			probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
			mutator := newRemHostMutator()

			cp := openControlPlane(t, cfg,
				app.WithHostAdapter(probe),
				app.WithHostMutator(mutator),
				app.WithNow(clock.Now),
				app.WithExecutorConfig(remExecConfig(clock)),
			)
			inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
			if inc.State != domain.StateAwaitingApproval || feishu.count() != 1 {
				t.Fatalf("initial inc=%+v feishu=%d", inc, feishu.count())
			}
			tkt, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID)
			if err != nil {
				t.Fatal(err)
			}

			// Simulate crash right after MarkApprovalTicketReminded before writing approval_reminder event.
			marked, err := cp.Store().MarkApprovalTicketReminded(ctx, tkt.TicketID, clock.Now().Add(901*time.Second))
			if err != nil || !marked {
				t.Fatalf("MarkApprovalTicketReminded marked=%v err=%v", marked, err)
			}
			if got := remCountReminderEvents(incidentEvents(t, cp, inc.IncidentID), tkt.TicketID); got != 0 {
				t.Fatalf("expected 0 approval_reminder events before sweep, got %d", got)
			}

			clock.Advance(901 * time.Second)
			if err := cp.SweepApprovalTickets(ctx); err != nil {
				t.Fatalf("first SweepApprovalTickets: %v", err)
			}
			if got := remCountReminderEvents(incidentEvents(t, cp, inc.IncidentID), tkt.TicketID); got != 1 {
				t.Fatalf("expected 1 approval_reminder event after repair sweep, got %d", got)
			}
			if feishu.count() != 2 {
				t.Fatalf("Feishu deliveries after repair sweep = %d, want 2", feishu.count())
			}

			// Second sweep must NOT duplicate the reminder event or Feishu card.
			clock.Advance(10 * time.Second)
			if err := cp.SweepApprovalTickets(ctx); err != nil {
				t.Fatalf("second SweepApprovalTickets: %v", err)
			}
			if got := remCountReminderEvents(incidentEvents(t, cp, inc.IncidentID), tkt.TicketID); got != 1 {
				t.Fatalf("expected still 1 approval_reminder event after second sweep, got %d", got)
			}
			if feishu.count() != 2 {
				t.Fatalf("second sweep duplicated reminder: feishu count = %d, want 2", feishu.count())
			}
		})

		t.Run("repaired_on_control_plane_startup_without_duplicates", func(t *testing.T) {
			ctx := t.Context()
			clock := newRemClock()
			feishu := newFeishuReceiver(t)
			cfg := remConfig(t)
			cfg.Dispatch.FeishuWebhookURL = feishu.URL
			cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
				TargetRef:      remHostTarget,
				RunbookID:      remSystemdRunbook,
				RunbookVersion: remRunbookVersion,
				MaxAutonomy:    domain.AutonomyL2,
			}}
			probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
			mutator := newRemHostMutator()
			opts := []app.Option{
				app.WithHostAdapter(probe),
				app.WithHostMutator(mutator),
				app.WithNow(clock.Now),
				app.WithExecutorConfig(remExecConfig(clock)),
			}

			first := openControlPlane(t, cfg, opts...)
			inc := postAlert(t, first.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
			if inc.State != domain.StateAwaitingApproval || feishu.count() != 1 {
				t.Fatalf("initial inc=%+v feishu=%d", inc, feishu.count())
			}
			tkt, err := first.Store().GetLatestApprovalTicket(ctx, inc.IncidentID)
			if err != nil {
				t.Fatal(err)
			}
			marked, err := first.Store().MarkApprovalTicketReminded(ctx, tkt.TicketID, clock.Now().Add(901*time.Second))
			if err != nil || !marked {
				t.Fatalf("MarkApprovalTicketReminded marked=%v err=%v", marked, err)
			}
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}

			clock.Advance(901 * time.Second)
			reopened := openControlPlane(t, cfg, opts...)
			if got := remCountReminderEvents(incidentEvents(t, reopened, inc.IncidentID), tkt.TicketID); got != 1 {
				t.Fatalf("expected 1 approval_reminder event after startup repair, got %d", got)
			}
			if feishu.count() != 2 {
				t.Fatalf("Feishu deliveries after startup repair = %d, want 2", feishu.count())
			}

			// A subsequent sweep or restart must NOT duplicate the reminder.
			if err := reopened.SweepApprovalTickets(ctx); err != nil {
				t.Fatalf("SweepApprovalTickets after startup repair: %v", err)
			}
			if got := remCountReminderEvents(incidentEvents(t, reopened, inc.IncidentID), tkt.TicketID); got != 1 {
				t.Fatalf("expected still 1 approval_reminder event after sweep, got %d", got)
			}
			if feishu.count() != 2 {
				t.Fatalf("duplicate reminder delivered after startup repair: feishu count = %d, want 2", feishu.count())
			}
		})
	})

	t.Run("startup_reconcile_interrupted_emits_human_ticket_notification", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		cfg := remConfig(t)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef: remHostTarget, RunbookID: remSystemdRunbook, RunbookVersion: remRunbookVersion, MaxAutonomy: domain.AutonomyL3,
		}}

		first := openControlPlane(t, cfg,
			app.WithHostAdapter(newRemHostProbe(nil)),
			app.WithHostMutator(newRemHostMutator()),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
			app.WithStartupOutboxDisabled(),
		)
		inc, created, err := first.Store().CreateOrGetActiveByDedup(ctx, domain.Incident{
			DedupKey:         "reconcile-interrupted-notify",
			Plane:            domain.PlaneHost,
			PrimaryTargetRef: remHostTarget,
			AutonomyCeiling:  domain.AutonomyL3,
			Risk:             domain.RiskR1,
			UserVisible:      true,
		}, domain.IncidentEvent{
			Actor:       "ingest",
			EventType:   "opened",
			Timestamp:   clock.Now(),
			PayloadJSON: `{"trigger":"Beszel webhook","symptom":"systemd-unit-failed","workload":"aegis-sample.service","user_visible":true}`,
		})
		if err != nil || !created {
			t.Fatalf("seed incident: created=%v err=%v", created, err)
		}
		for _, next := range []domain.IncidentState{
			domain.StateCorrelated,
			domain.StateInvestigating,
			domain.StateProposed,
		} {
			if inc, err = first.Store().Transition(ctx, inc.IncidentID, next, "seed", "seed", domain.DispatchRunbookAuto, nil, "", nil); err != nil {
				t.Fatal(err)
			}
		}
		stepKey := "step-interrupted-notify"
		actionReq := domain.ActionRequest{
			StepKey:        stepKey,
			IncidentID:     inc.IncidentID,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			Plane:          domain.PlaneHost,
			TargetRef:      remHostTarget,
			ActionKind:     domain.ActionRestartAllowlistedUnit,
			RollbackKind:   domain.RollbackStopUnit,
			Risk:           domain.RiskR1,
			HubID:          cfg.HubID,
			FencingToken:   9,
			Params:         map[string]string{"unit": remUnitName},
			Idempotent:     true,
		}
		if inc, err = first.Store().Transition(ctx, inc.IncidentID, domain.StateExecuting, "tnr-engine", "executing",
			domain.DispatchRunbookAuto, nil, "", map[string]any{"step_key": stepKey, "request": actionReq}); err != nil {
			t.Fatal(err)
		}
		inserted, err := first.Store().CreateRunningStep(ctx, domain.StepLedgerRecord{
			StepKey:      stepKey,
			IncidentID:   inc.IncidentID,
			RunbookID:    remSystemdRunbook,
			StepID:       string(domain.ActionRestartAllowlistedUnit),
			TargetRef:    remHostTarget,
			LedgerState:  "running",
			FencingToken: 9,
			RequestHash:  "sha256:interrupted-notify-seed",
		})
		if err != nil || !inserted {
			t.Fatalf("seed running step: inserted=%v err=%v", inserted, err)
		}
		if err := first.Close(); err != nil {
			t.Fatal(err)
		}

		feishu := newFeishuReceiver(t)
		cfg.Dispatch.FeishuWebhookURL = feishu.URL
		reconcileMutator := newRemHostMutator()
		reconcileMutator.onReconcile = func(_ context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
			return domain.StepReceipt{StepKey: req.StepKey, Succeeded: true, Summary: "converged on reconcile", CompletedAt: clock.Now()}, nil
		}

		reopened := openControlPlane(t, cfg,
			app.WithHostAdapter(newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "active"))),
			app.WithHostMutator(reconcileMutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
		)

		if reconcileMutator.reconcileCalls.Load() != 1 || reconcileMutator.totalWrites() != 0 {
			t.Fatalf("startup reconcile calls=%d writes=%d; want 1 and 0",
				reconcileMutator.reconcileCalls.Load(), reconcileMutator.totalWrites())
		}
		gotInc, err := reopened.GetIncident(ctx, inc.IncidentID)
		if err != nil || gotInc.State != domain.StateEscalated || gotInc.DispatchTarget != domain.DispatchHumanTicket {
			t.Fatalf("reconciled incident = %+v, err=%v; want ESCALATED / HUMAN_TICKET", gotInc, err)
		}
		if feishu.count() != 1 {
			t.Fatalf("Feishu HUMAN_TICKET deliveries = %d, want 1", feishu.count())
		}
		body := feishu.lastBody()
		for _, want := range []string{inc.IncidentID, string(domain.DispatchHumanTicket), string(domain.StateEscalated)} {
			if !strings.Contains(body, want) {
				t.Errorf("Feishu reconciled card missing %q: %s", want, body)
			}
		}
	})
}

// 16. Real dual-oracle separation regressions: symptomCleared vs independent probeHealthy.
func TestRemediationRealDualOracleSeparation(t *testing.T) {
	t.Run("systemd_active_without_secondary_health_fact_fails_closed", func(t *testing.T) {
		clock := newRemClock()
		cfg := remConfig(t)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL3,
		}}
		probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
		mutator := newRemHostMutator()
		mutator.onExecute = func(_ context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
			now := clock.Now()
			// Emit ONLY unitState=active + unit.name + restartsIn600s=0 (no secondary health probe!).
			probe.SetFacts([]domain.EvidenceFact{
				{FactID: "unit-state", Field: "evidence.systemd.unitState", Value: "active", SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
				{FactID: "unit-name", Field: "evidence.unit.name", Value: remUnitName, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
				{FactID: "unit-restarts", Field: "evidence.unit.restartsIn600s", Value: 0, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
			})
			return domain.StepReceipt{StepKey: req.StepKey, Succeeded: true, Summary: "restarted", CompletedAt: now}, nil
		}

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
		if inc.State != domain.StateRolledBack {
			t.Fatalf("missing secondary health fact state = %s, want ROLLED_BACK", inc.State)
		}
		if mutator.execCalls.Load() != 1 || mutator.rollbackCalls.Load() != 1 {
			t.Fatalf("mutator calls = exec:%d rollback:%d; want 1 and 1", mutator.execCalls.Load(), mutator.rollbackCalls.Load())
		}
		vr := remVerifyRecord(t, incidentEvents(t, cp, inc.IncidentID))
		if !vr.AlertCleared || vr.ProbeHealthy || vr.Passed {
			t.Fatalf("verification payload = %+v; want alert_cleared=true probe_healthy=false passed=false", vr)
		}
	})

	t.Run("systemd_active_with_failed_count_nonzero_rolls_back", func(t *testing.T) {
		clock := newRemClock()
		cfg := remConfig(t)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL3,
		}}
		probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
		mutator := newRemHostMutator()
		mutator.onExecute = func(_ context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
			now := clock.Now()
			probe.SetFacts([]domain.EvidenceFact{
				{FactID: "unit-state", Field: "evidence.systemd.unitState", Value: "active", SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
				{FactID: "unit-name", Field: "evidence.unit.name", Value: remUnitName, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
				{FactID: "unit-restarts", Field: "evidence.unit.restartsIn600s", Value: 0, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
				{FactID: "systemd-failed-count", Field: "evidence.systemd.failedCount", Value: 1, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
				{FactID: "ssh-up", Field: "evidence.ssh.reachable", Value: true, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
			})
			return domain.StepReceipt{StepKey: req.StepKey, Succeeded: true, Summary: "restarted", CompletedAt: now}, nil
		}

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
		if inc.State != domain.StateRolledBack {
			t.Fatalf("failedCount=1 post-exec state = %s, want ROLLED_BACK", inc.State)
		}
		if mutator.execCalls.Load() != 1 || mutator.rollbackCalls.Load() != 1 {
			t.Fatalf("mutator calls = exec:%d rollback:%d; want 1 and 1", mutator.execCalls.Load(), mutator.rollbackCalls.Load())
		}
		vr := remVerifyRecord(t, incidentEvents(t, cp, inc.IncidentID))
		if !vr.AlertCleared || vr.ProbeHealthy || vr.Passed {
			t.Fatalf("verification payload = %+v; want alert_cleared=true probe_healthy=false passed=false", vr)
		}
	})

	t.Run("disk_reclaimed_with_ssh_unreachable_escalates", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		cfg := remConfig(t)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remDiskRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL2,
		}}
		probe := newRemHostProbe(remDiskFacts(remHostTarget, 95.0, 42.0, true))
		mutator := newRemHostMutator()
		mutator.onExecute = func(_ context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
			// Disk drops below threshold (95% -> 82%), but ssh.reachable flips to false.
			probe.SetFacts(remDiskFacts(remHostTarget, 82.0, 42.0, false))
			return domain.StepReceipt{StepKey: req.StepKey, Succeeded: true, Summary: "reclaimed cache", CompletedAt: clock.Now()}, nil
		}

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remDiskAlertFmt, remHostTarget))
		if inc.State != domain.StateAwaitingApproval {
			t.Fatalf("initial disk incident state = %s, want AWAITING_APPROVAL", inc.State)
		}
		tkt, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID)
		if err != nil {
			t.Fatal(err)
		}

		gotInc, err := cp.ApproveIncident(ctx, inc.IncidentID, tkt.TicketID, "operator-alice")
		if err != nil {
			t.Fatalf("ApproveIncident returned unexpected error: %v", err)
		}
		if gotInc.State != domain.StateEscalated {
			t.Fatalf("disk reclaim with ssh.reachable=false state = %s, want ESCALATED", gotInc.State)
		}
		if mutator.execCalls.Load() != 1 || mutator.rollbackCalls.Load() != 0 {
			t.Fatalf("mutator calls = exec:%d rollback:%d; want 1 and 0", mutator.execCalls.Load(), mutator.rollbackCalls.Load())
		}
		vr := remVerifyRecord(t, incidentEvents(t, cp, inc.IncidentID))
		if !vr.AlertCleared || vr.ProbeHealthy || vr.Passed {
			t.Fatalf("verification payload = %+v; want alert_cleared=true probe_healthy=false passed=false", vr)
		}
	})

	t.Run("tunnel_port_open_with_tailscale_offline_rolls_back", func(t *testing.T) {
		const tunnelRunbook = "registered-tunnel-reconcile"
		clock := newRemClock()
		h := remHostCfg(remHostTarget, "tailscale-linux-nodes")
		h.TunnelPorts = []int{2222}
		cfg := remConfig(t, h)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      tunnelRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL3,
		}}
		makeTunnelFacts := func(portOpen, tailscaleOnline bool) []domain.EvidenceFact {
			now := clock.Now()
			return []domain.EvidenceFact{
				{FactID: "ts-online", Field: "evidence.tailscale.selfOnline", Value: tailscaleOnline, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
				{FactID: "tunnel-port", Field: "evidence.tunnel.portOpen", Value: portOpen, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
				{FactID: "ssh-up", Field: "evidence.ssh.reachable", Value: true, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
			}
		}
		probe := newRemHostProbe(makeTunnelFacts(false, true))
		mutator := newRemHostMutator()
		mutator.onExecute = func(_ context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
			// Tunnel port opens, but tailscale.selfOnline flips to false.
			probe.SetFacts(makeTunnelFacts(true, false))
			return domain.StepReceipt{StepKey: req.StepKey, Succeeded: true, Summary: "reconciled tunnel", CompletedAt: clock.Now()}, nil
		}

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		tunnelAlert := fmt.Sprintf(
			`{"status":"firing","severity":"critical","target_ref":%q,"workload":%q,"symptom_class":"ssh-tunnel-down","summary":"`+remRawAlertMarker+` tunnel port closed"}`,
			remHostTarget, remUnitName,
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", tunnelAlert)
		if inc.State != domain.StateRolledBack {
			t.Fatalf("tunnel portOpen=true with tailscale offline state = %s, want ROLLED_BACK", inc.State)
		}
		if mutator.execCalls.Load() != 1 || mutator.rollbackCalls.Load() != 1 {
			t.Fatalf("mutator calls = exec:%d rollback:%d; want 1 and 1", mutator.execCalls.Load(), mutator.rollbackCalls.Load())
		}
		if got := mutator.LastRollbackRequest().RollbackKind; got != domain.RollbackRestoreUnit {
			t.Fatalf("rollback kind = %s, want %s", got, domain.RollbackRestoreUnit)
		}
		vr := remVerifyRecord(t, incidentEvents(t, cp, inc.IncidentID))
		if !vr.AlertCleared || vr.ProbeHealthy || vr.Passed {
			t.Fatalf("verification payload = %+v; want alert_cleared=true probe_healthy=false passed=false", vr)
		}
	})

	t.Run("gpu_port_open_with_hardware_xid_rolls_back", func(t *testing.T) {
		const (
			gpuTarget  = "linux-gpu"
			gpuRunbook = "wsl-gpu-inference-recover"
			gpuRole    = "tailscale-win-gpu-nodes"
		)
		ctx := t.Context()
		clock := newRemClock()
		h := remHostCfg(gpuTarget, gpuRole)
		h.HasGPU = true
		h.SystemdUnits = []string{"vllm-worker.service"}
		cfg := remConfig(t, h)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      gpuTarget,
			RunbookID:      gpuRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL2,
		}}
		makeGPUFacts := func(portOpen, hardwareXid bool) []domain.EvidenceFact {
			now := clock.Now()
			return []domain.EvidenceFact{
				{FactID: "gpu-xid", Field: "evidence.gpu.hardwareXid", Value: hardwareXid, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: gpuTarget, ObservedAt: now},
				{FactID: "gpu-port", Field: "evidence.gpu.portOpen", Value: portOpen, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: gpuTarget, ObservedAt: now},
				{FactID: "target-role", Field: "target.role", Value: gpuRole, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: gpuTarget, ObservedAt: now},
			}
		}
		probe := newRemHostProbe(makeGPUFacts(false, false))
		mutator := newRemHostMutator()
		mutator.onExecute = func(_ context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
			// GPU port opens, but hardwareXid flips to true after execute.
			probe.SetFacts(makeGPUFacts(true, true))
			return domain.StepReceipt{StepKey: req.StepKey, Succeeded: true, Summary: "recycled vllm", CompletedAt: clock.Now()}, nil
		}

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		gpuAlert := fmt.Sprintf(
			`{"status":"firing","severity":"critical","target_ref":%q,"workload":"vllm","symptom_class":"gpu-inference-down","summary":"`+remRawAlertMarker+` vllm port unreachable"}`,
			gpuTarget,
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", gpuAlert)
		if inc.State != domain.StateAwaitingApproval {
			t.Fatalf("initial GPU incident state = %s, want AWAITING_APPROVAL", inc.State)
		}
		tkt, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID)
		if err != nil {
			t.Fatal(err)
		}

		gotInc, err := cp.ApproveIncident(ctx, inc.IncidentID, tkt.TicketID, "operator-alice")
		if err != nil {
			t.Fatalf("ApproveIncident returned unexpected error: %v", err)
		}
		if gotInc.State != domain.StateRolledBack {
			t.Fatalf("GPU portOpen=true with hardwareXid=true state = %s, want ROLLED_BACK", gotInc.State)
		}
		if mutator.execCalls.Load() != 1 || mutator.rollbackCalls.Load() != 1 {
			t.Fatalf("mutator calls = exec:%d rollback:%d; want 1 and 1", mutator.execCalls.Load(), mutator.rollbackCalls.Load())
		}
		if got := mutator.LastRollbackRequest().RollbackKind; got != domain.RollbackStopProcess {
			t.Fatalf("rollback kind = %s, want %s", got, domain.RollbackStopProcess)
		}
		// Active hardware Xid is itself a hard fault: both oracles must reject it so
		// pre-write resample (||) can never falsely resolve during an active hardware Xid.
		vr := remVerifyRecord(t, incidentEvents(t, cp, inc.IncidentID))
		if vr.AlertCleared || vr.ProbeHealthy || vr.Passed {
			t.Fatalf("verification payload = %+v; want alert_cleared=false probe_healthy=false passed=false", vr)
		}
	})

	t.Run("gpu_port_open_with_missing_hardware_xid_probe_separates_oracles_and_rolls_back", func(t *testing.T) {
		const (
			gpuTarget  = "linux-gpu-dual"
			gpuRunbook = "wsl-gpu-inference-recover"
			gpuRole    = "tailscale-win-gpu-nodes"
		)
		ctx := t.Context()
		clock := newRemClock()
		h := remHostCfg(gpuTarget, gpuRole)
		h.HasGPU = true
		h.SystemdUnits = []string{"vllm-worker.service"}
		cfg := remConfig(t, h)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      gpuTarget,
			RunbookID:      gpuRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL2,
		}}
		now := clock.Now()
		probe := newRemHostProbe([]domain.EvidenceFact{
			{FactID: "gpu-xid", Field: "evidence.gpu.hardwareXid", Value: false, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: gpuTarget, ObservedAt: now},
			{FactID: "gpu-port", Field: "evidence.gpu.portOpen", Value: false, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: gpuTarget, ObservedAt: now},
			{FactID: "target-role", Field: "target.role", Value: gpuRole, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: gpuTarget, ObservedAt: now},
		})
		mutator := newRemHostMutator()
		mutator.onExecute = func(_ context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
			// GPU port opens, hardwareXid stays false, but secondary host SSH probe flips false.
			probe.SetFacts([]domain.EvidenceFact{
				{FactID: "gpu-xid", Field: "evidence.gpu.hardwareXid", Value: false, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: gpuTarget, ObservedAt: clock.Now()},
				{FactID: "gpu-port", Field: "evidence.gpu.portOpen", Value: true, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: gpuTarget, ObservedAt: clock.Now()},
				{FactID: "ssh-up", Field: "evidence.ssh.reachable", Value: false, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: gpuTarget, ObservedAt: clock.Now()},
			})
			return domain.StepReceipt{StepKey: req.StepKey, Succeeded: true, Summary: "recycled vllm", CompletedAt: clock.Now()}, nil
		}

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		gpuAlert := fmt.Sprintf(
			`{"status":"firing","severity":"critical","target_ref":%q,"workload":"vllm","symptom_class":"gpu-inference-down","summary":"`+remRawAlertMarker+` vllm port unreachable"}`,
			gpuTarget,
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", gpuAlert)
		if inc.State != domain.StateAwaitingApproval {
			t.Fatalf("initial GPU incident state = %s, want AWAITING_APPROVAL", inc.State)
		}
		tkt, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID)
		if err != nil {
			t.Fatal(err)
		}
		gotInc, err := cp.ApproveIncident(ctx, inc.IncidentID, tkt.TicketID, "operator-alice")
		if err != nil {
			t.Fatalf("ApproveIncident returned unexpected error: %v", err)
		}
		if gotInc.State != domain.StateRolledBack {
			t.Fatalf("GPU portOpen=true with ssh.reachable=false state = %s, want ROLLED_BACK", gotInc.State)
		}
		vr := remVerifyRecord(t, incidentEvents(t, cp, inc.IncidentID))
		if !vr.AlertCleared || vr.ProbeHealthy || vr.Passed {
			t.Fatalf("verification payload = %+v; want alert_cleared=true probe_healthy=false passed=false", vr)
		}
	})

	t.Run("l3_prefixed_target_kill_switch_blocks_before_dryrun", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		cfg := remConfig(t)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL3,
		}}
		probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
		mutator := newRemHostMutator()
		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		if err := cp.SetKillSwitch(ctx, "target", "host:"+remHostTarget, domain.KillSwitchTarget, "operator-sec"); err != nil {
			t.Fatal(err)
		}
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
		if inc.State != domain.StateEscalated {
			t.Fatalf("L3 with host:-prefixed target kill-switch state = %s, want ESCALATED", inc.State)
		}
		if mutator.dryRunCalls.Load() != 0 || mutator.totalWrites() != 0 {
			t.Fatalf("L3 kill-switch invoked mutator: dryRun=%d writes=%d", mutator.dryRunCalls.Load(), mutator.totalWrites())
		}
		events := incidentEvents(t, cp, inc.IncidentID)
		if !slices.Contains(events[len(events)-1].ReasonCodes, domain.ReasonKillSwitchActive) {
			t.Fatalf("L3 kill-switch event lacks KILL_SWITCH_ACTIVE: %+v", events[len(events)-1])
		}
	})
}

// 17. Never fabricate restartsIn600s=0; bridge observed evidence.systemd.restartsIn600s faithfully.
func TestRemediationNoFabricatedRestartsIn600s(t *testing.T) {
	t.Run("missing_restarts_in_600s_stays_readonly", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		cfg := remConfig(t)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL3,
		}}
		now := clock.Now()
		// Emit failed systemd unit WITHOUT any restartsIn600s fact.
		probe := newRemHostProbe([]domain.EvidenceFact{
			{FactID: "unit-state", Field: "evidence.systemd.unitState", Value: "failed", SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
			{FactID: "unit-name", Field: "evidence.unit.name", Value: remUnitName, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
			{FactID: "systemd-failed-count", Field: "evidence.systemd.failedCount", Value: 1, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
			{FactID: "ssh-up", Field: "evidence.ssh.reachable", Value: true, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
		})
		mutator := newRemHostMutator()

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
		if inc.State != domain.StateProposed || inc.DispatchTarget != domain.DispatchHumanTicket {
			t.Fatalf("missing restartsIn600s incident = %+v; want PROPOSED / HUMAN_TICKET", inc)
		}
		card, err := cp.IncidentCard(ctx, inc.IncidentID)
		if err != nil || card.Autonomy != domain.AutonomyL1 || card.Approval != nil {
			t.Fatalf("missing restartsIn600s card = %+v, err=%v; want L1 and nil approval", card, err)
		}
		if _, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID); !errors.Is(err, fsm.ErrNotFound) {
			t.Fatalf("missing restartsIn600s unexpectedly created ticket: err=%v", err)
		}
		if mutator.dryRunCalls.Load() != 0 || mutator.totalWrites() != 0 {
			t.Fatalf("missing restartsIn600s called mutator: dryRun=%d writes=%d", mutator.dryRunCalls.Load(), mutator.totalWrites())
		}
	})

	t.Run("observed_systemd_restarts_in_600s_bridges_faithfully", func(t *testing.T) {
		t.Run("restarts_0_matches_and_executes", func(t *testing.T) {
			clock := newRemClock()
			cfg := remConfig(t)
			cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
				TargetRef:      remHostTarget,
				RunbookID:      remSystemdRunbook,
				RunbookVersion: remRunbookVersion,
				MaxAutonomy:    domain.AutonomyL3,
			}}
			makeSystemdRestartFacts := func(state string, failedCount int) []domain.EvidenceFact {
				now := clock.Now()
				return []domain.EvidenceFact{
					{FactID: "unit-state", Field: "evidence.systemd.unitState", Value: state, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
					{FactID: "unit-name", Field: "evidence.unit.name", Value: remUnitName, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
					{FactID: "systemd-restarts", Field: "evidence.systemd.restartsIn600s", Value: 0, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
					{FactID: "systemd-failed-count", Field: "evidence.systemd.failedCount", Value: failedCount, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
					{FactID: "ssh-up", Field: "evidence.ssh.reachable", Value: true, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
				}
			}
			probe := newRemHostProbe(makeSystemdRestartFacts("failed", 1))
			mutator := newRemHostMutator()
			mutator.onExecute = func(_ context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
				probe.SetFacts(makeSystemdRestartFacts("active", 0))
				return domain.StepReceipt{StepKey: req.StepKey, Succeeded: true, Summary: "restarted", CompletedAt: clock.Now()}, nil
			}

			cp := openControlPlane(t, cfg,
				app.WithHostAdapter(probe),
				app.WithHostMutator(mutator),
				app.WithNow(clock.Now),
				app.WithExecutorConfig(remExecConfig(clock)),
				app.WithDispatchers(),
			)
			inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
			if inc.State != domain.StateResolved {
				t.Fatalf("observed systemd.restartsIn600s=0 state = %s, want RESOLVED", inc.State)
			}
			if mutator.execCalls.Load() != 1 || mutator.LastExecuteRequest().RunbookID != remSystemdRunbook {
				t.Fatalf("execCalls=%d runbook=%s; want 1 and %s",
					mutator.execCalls.Load(), mutator.LastExecuteRequest().RunbookID, remSystemdRunbook)
			}
		})

		t.Run("restarts_3_is_blocked", func(t *testing.T) {
			ctx := t.Context()
			clock := newRemClock()
			cfg := remConfig(t)
			cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
				TargetRef:      remHostTarget,
				RunbookID:      remSystemdRunbook,
				RunbookVersion: remRunbookVersion,
				MaxAutonomy:    domain.AutonomyL3,
			}}
			now := clock.Now()
			probe := newRemHostProbe([]domain.EvidenceFact{
				{FactID: "unit-state", Field: "evidence.systemd.unitState", Value: "failed", SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
				{FactID: "unit-name", Field: "evidence.unit.name", Value: remUnitName, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
				{FactID: "systemd-restarts", Field: "evidence.systemd.restartsIn600s", Value: 3, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
				{FactID: "systemd-failed-count", Field: "evidence.systemd.failedCount", Value: 1, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
				{FactID: "ssh-up", Field: "evidence.ssh.reachable", Value: true, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
			})
			mutator := newRemHostMutator()

			cp := openControlPlane(t, cfg,
				app.WithHostAdapter(probe),
				app.WithHostMutator(mutator),
				app.WithNow(clock.Now),
				app.WithExecutorConfig(remExecConfig(clock)),
				app.WithDispatchers(),
			)
			inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
			if (inc.State != domain.StateProposed && inc.State != domain.StateEscalated) || inc.DispatchTarget != domain.DispatchHumanTicket {
				t.Fatalf("systemd.restartsIn600s=3 incident = %+v; want read-only PROPOSED/ESCALATED and HUMAN_TICKET", inc)
			}
			prop, dec := diagnosisRecord(t, incidentEvents(t, cp, inc.IncidentID))
			if dec.AllowExecute || prop.RecommendedAction != domain.ActionQueryReadonly || prop.RecommendedLevel != domain.AutonomyL1 {
				t.Fatalf("systemd.restartsIn600s=3 diagnosis = prop:%+v dec:%+v; want read-only L1 QueryReadonly with AllowExecute=false", prop, dec)
			}
			if _, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID); !errors.Is(err, fsm.ErrNotFound) {
				t.Fatalf("systemd.restartsIn600s=3 unexpectedly created ticket: err=%v", err)
			}
			if mutator.dryRunCalls.Load() != 0 || mutator.totalWrites() != 0 {
				t.Fatalf("systemd.restartsIn600s=3 called mutator: dryRun=%d writes=%d", mutator.dryRunCalls.Load(), mutator.totalWrites())
			}
		})

		t.Run("unavailable_restarts_is_blocked", func(t *testing.T) {
			ctx := t.Context()
			clock := newRemClock()
			cfg := remConfig(t)
			cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
				TargetRef:      remHostTarget,
				RunbookID:      remSystemdRunbook,
				RunbookVersion: remRunbookVersion,
				MaxAutonomy:    domain.AutonomyL3,
			}}
			now := clock.Now()
			probe := newRemHostProbe([]domain.EvidenceFact{
				{FactID: "unit-state", Field: "evidence.systemd.unitState", Value: "failed", SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
				{FactID: "unit-name", Field: "evidence.unit.name", Value: remUnitName, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
				{FactID: "systemd-restarts", Field: "evidence.systemd.restartsIn600s", Value: 0, Unavailable: true, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
				{FactID: "systemd-failed-count", Field: "evidence.systemd.failedCount", Value: 1, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
				{FactID: "ssh-up", Field: "evidence.ssh.reachable", Value: true, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
			})
			mutator := newRemHostMutator()

			cp := openControlPlane(t, cfg,
				app.WithHostAdapter(probe),
				app.WithHostMutator(mutator),
				app.WithNow(clock.Now),
				app.WithExecutorConfig(remExecConfig(clock)),
				app.WithDispatchers(),
			)
			inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
			if inc.State != domain.StateProposed || inc.DispatchTarget != domain.DispatchHumanTicket {
				t.Fatalf("unavailable systemd.restartsIn600s incident = %+v; want PROPOSED / HUMAN_TICKET", inc)
			}
			if _, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID); !errors.Is(err, fsm.ErrNotFound) {
				t.Fatalf("unavailable systemd.restartsIn600s unexpectedly created ticket: err=%v", err)
			}
			if mutator.dryRunCalls.Load() != 0 || mutator.totalWrites() != 0 {
				t.Fatalf("unavailable systemd.restartsIn600s called mutator: dryRun=%d writes=%d", mutator.dryRunCalls.Load(), mutator.totalWrites())
			}
		})
	})
}

// 18. Pre-action split dual-oracle regression: clearing the original symptom before Execute
// must NOT resolve as FAULT_ALREADY_CLEARED unless the independent secondary health probe is
// also present and healthy.
func TestRemediationPreActionDualOracleNoOpRequiresBoth(t *testing.T) {
	assertEscalatedWithoutAlreadyCleared := func(t *testing.T, events []domain.IncidentEvent) {
		t.Helper()
		if len(events) == 0 {
			t.Fatal("expected non-empty incident events")
		}
		for _, ev := range events {
			if slices.Contains(ev.ReasonCodes, domain.ReasonFaultAlreadyCleared) {
				t.Fatalf("unexpected FAULT_ALREADY_CLEARED reason in event %+v", ev)
			}
		}
		last := events[len(events)-1]
		if last.ToState != domain.StateEscalated {
			t.Fatalf("last event state = %s, want ESCALATED (%+v)", last.ToState, last)
		}
	}

	t.Run("systemd_active_with_failed_count_nonzero_escalates", func(t *testing.T) {
		clock := newRemClock()
		cfg := remConfig(t)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL3,
		}}
		probe := newRemHostProbe(nil)
		probe.onProbe = func(call int, _ domain.ProbeRequest) ([]domain.EvidenceFact, error) {
			if call == 1 {
				return remSystemdFacts(remHostTarget, remUnitName, "failed"), nil
			}
			now := clock.Now()
			return []domain.EvidenceFact{
				{FactID: "unit-state", Field: "evidence.systemd.unitState", Value: "active", SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
				{FactID: "unit-name", Field: "evidence.unit.name", Value: remUnitName, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
				{FactID: "unit-restarts", Field: "evidence.unit.restartsIn600s", Value: 0, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
				{FactID: "systemd-failed-count", Field: "evidence.systemd.failedCount", Value: 1, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
				{FactID: "ssh-up", Field: "evidence.ssh.reachable", Value: true, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
			}, nil
		}
		mutator := newRemHostMutator()

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
		if inc.State != domain.StateEscalated || inc.DispatchTarget != domain.DispatchHumanTicket {
			t.Fatalf("systemd cleared with failedCount=1 inc = %+v; want ESCALATED / HUMAN_TICKET", inc)
		}
		if probe.reads.Load() < 2 {
			t.Fatalf("probe reads = %d, want >= 2 (triage + pre-action resample)", probe.reads.Load())
		}
		if mutator.totalWrites() != 0 || mutator.dryRunCalls.Load() != 0 || mutator.snapCalls.Load() != 0 {
			t.Fatalf("unexpected mutator activity: dryRun=%d snap=%d writes=%d",
				mutator.dryRunCalls.Load(), mutator.snapCalls.Load(), mutator.totalWrites())
		}
		assertEscalatedWithoutAlreadyCleared(t, incidentEvents(t, cp, inc.IncidentID))
	})

	t.Run("systemd_active_without_secondary_health_facts_escalates", func(t *testing.T) {
		clock := newRemClock()
		cfg := remConfig(t)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL3,
		}}
		probe := newRemHostProbe(nil)
		probe.onProbe = func(call int, _ domain.ProbeRequest) ([]domain.EvidenceFact, error) {
			if call == 1 {
				return remSystemdFacts(remHostTarget, remUnitName, "failed"), nil
			}
			now := clock.Now()
			return []domain.EvidenceFact{
				{FactID: "unit-state", Field: "evidence.systemd.unitState", Value: "active", SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
				{FactID: "unit-name", Field: "evidence.unit.name", Value: remUnitName, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
				{FactID: "unit-restarts", Field: "evidence.unit.restartsIn600s", Value: 0, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
			}, nil
		}
		mutator := newRemHostMutator()

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
		if inc.State != domain.StateEscalated || inc.DispatchTarget != domain.DispatchHumanTicket {
			t.Fatalf("systemd cleared without secondary facts inc = %+v; want ESCALATED / HUMAN_TICKET", inc)
		}
		if probe.reads.Load() < 2 {
			t.Fatalf("probe reads = %d, want >= 2 (triage + pre-action resample)", probe.reads.Load())
		}
		if mutator.totalWrites() != 0 || mutator.dryRunCalls.Load() != 0 || mutator.snapCalls.Load() != 0 {
			t.Fatalf("unexpected mutator activity: dryRun=%d snap=%d writes=%d",
				mutator.dryRunCalls.Load(), mutator.snapCalls.Load(), mutator.totalWrites())
		}
		assertEscalatedWithoutAlreadyCleared(t, incidentEvents(t, cp, inc.IncidentID))
	})

	t.Run("disk_below_threshold_with_ssh_unreachable_escalates", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		cfg := remConfig(t)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remDiskRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL2,
		}}
		probe := newRemHostProbe(remDiskFacts(remHostTarget, 95.0, 42.0, true))
		mutator := newRemHostMutator()

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remDiskAlertFmt, remHostTarget))
		if inc.State != domain.StateAwaitingApproval {
			t.Fatalf("initial disk inc state = %s, want AWAITING_APPROVAL", inc.State)
		}
		tkt, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID)
		if err != nil {
			t.Fatal(err)
		}

		// Disk drops below threshold before Execute, while ssh.reachable flips false.
		probe.SetFacts(remDiskFacts(remHostTarget, 82.0, 42.0, false))
		gotInc, err := cp.ApproveIncident(ctx, inc.IncidentID, tkt.TicketID, "operator-alice")
		if !errors.Is(err, execute.ErrResampleFailed) {
			t.Fatalf("ApproveIncident err = %v, want execute.ErrResampleFailed", err)
		}
		if gotInc.State != domain.StateEscalated || gotInc.DispatchTarget != domain.DispatchHumanTicket {
			t.Fatalf("disk cleared with ssh.reachable=false inc = %+v; want ESCALATED / HUMAN_TICKET", gotInc)
		}
		if mutator.totalWrites() != 0 || mutator.snapCalls.Load() != 0 {
			t.Fatalf("unexpected mutator writes/snapshot: snap=%d writes=%d", mutator.snapCalls.Load(), mutator.totalWrites())
		}
		assertEscalatedWithoutAlreadyCleared(t, incidentEvents(t, cp, inc.IncidentID))
	})

	t.Run("tunnel_port_open_with_tailscale_offline_escalates", func(t *testing.T) {
		const tunnelRunbook = "registered-tunnel-reconcile"
		clock := newRemClock()
		h := remHostCfg(remHostTarget, "tailscale-linux-nodes")
		h.TunnelPorts = []int{2222}
		cfg := remConfig(t, h)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      tunnelRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL3,
		}}
		makeTunnelFacts := func(portOpen, tailscaleOnline bool) []domain.EvidenceFact {
			now := clock.Now()
			return []domain.EvidenceFact{
				{FactID: "ts-online", Field: "evidence.tailscale.selfOnline", Value: tailscaleOnline, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
				{FactID: "tunnel-port", Field: "evidence.tunnel.portOpen", Value: portOpen, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
				{FactID: "ssh-up", Field: "evidence.ssh.reachable", Value: true, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: remHostTarget, ObservedAt: now},
			}
		}
		probe := newRemHostProbe(nil)
		probe.onProbe = func(call int, _ domain.ProbeRequest) ([]domain.EvidenceFact, error) {
			if call == 1 {
				return makeTunnelFacts(false, true), nil
			}
			return makeTunnelFacts(true, false), nil
		}
		mutator := newRemHostMutator()

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		tunnelAlert := fmt.Sprintf(
			`{"status":"firing","severity":"critical","target_ref":%q,"workload":%q,"symptom_class":"ssh-tunnel-down","summary":"`+remRawAlertMarker+` tunnel port closed"}`,
			remHostTarget, remUnitName,
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", tunnelAlert)
		if inc.State != domain.StateEscalated || inc.DispatchTarget != domain.DispatchHumanTicket {
			t.Fatalf("tunnel portOpen=true with tailscale offline inc = %+v; want ESCALATED / HUMAN_TICKET", inc)
		}
		if probe.reads.Load() < 2 {
			t.Fatalf("probe reads = %d, want >= 2 (triage + pre-action resample)", probe.reads.Load())
		}
		if mutator.totalWrites() != 0 || mutator.dryRunCalls.Load() != 0 || mutator.snapCalls.Load() != 0 {
			t.Fatalf("unexpected mutator activity: dryRun=%d snap=%d writes=%d",
				mutator.dryRunCalls.Load(), mutator.snapCalls.Load(), mutator.totalWrites())
		}
		assertEscalatedWithoutAlreadyCleared(t, incidentEvents(t, cp, inc.IncidentID))
	})

	t.Run("control_systemd_cleared_and_secondary_healthy_resolves_noop", func(t *testing.T) {
		clock := newRemClock()
		cfg := remConfig(t)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL3,
		}}
		probe := newRemHostProbe(nil)
		probe.onProbe = func(call int, _ domain.ProbeRequest) ([]domain.EvidenceFact, error) {
			if call == 1 {
				return remSystemdFacts(remHostTarget, remUnitName, "failed"), nil
			}
			return remSystemdFacts(remHostTarget, remUnitName, "active"), nil
		}
		mutator := newRemHostMutator()

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
		if inc.State != domain.StateResolved {
			t.Fatalf("control cleared+healthy state = %s, want RESOLVED", inc.State)
		}
		if probe.reads.Load() < 2 {
			t.Fatalf("probe reads = %d, want >= 2 (triage + pre-action resample)", probe.reads.Load())
		}
		if mutator.totalWrites() != 0 || mutator.dryRunCalls.Load() != 0 || mutator.snapCalls.Load() != 0 {
			t.Fatalf("control no-op unexpectedly invoked mutator: dryRun=%d snap=%d writes=%d",
				mutator.dryRunCalls.Load(), mutator.snapCalls.Load(), mutator.totalWrites())
		}
		events := incidentEvents(t, cp, inc.IncidentID)
		last := events[len(events)-1]
		if last.ToState != domain.StateResolved || !slices.Contains(last.ReasonCodes, domain.ReasonFaultAlreadyCleared) {
			t.Fatalf("control last event = %+v; want RESOLVED with FAULT_ALREADY_CLEARED", last)
		}
	})
}

// 19. Legacy digestless approval ticket fail-closed across restart without backfill:
// stripping historical runbook_digest from approval_tickets and incident_events while
// mutating only spec.postCheck must NEVER cause startup recovery or reminder sweep to
// backfill the current file's digest, and ApproveIncident must fail closed.
func TestRemediationLegacyDigestlessTicketFailsClosedNoBackfill(t *testing.T) {
	stripLegacyRunbookDigests := func(t *testing.T, dbPath, incidentID, ticketID string, rewindToProposed bool) {
		t.Helper()
		ctx := t.Context()
		db, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()

		res, err := db.ExecContext(ctx, `UPDATE approval_tickets SET runbook_digest = '' WHERE ticket_id = ?`, ticketID)
		if err != nil {
			t.Fatalf("strip approval_tickets.runbook_digest: %v", err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			t.Fatalf("updated %d approval_tickets rows, want 1", n)
		}

		if _, err := db.ExecContext(ctx, `DROP TRIGGER IF EXISTS incident_events_no_update`); err != nil {
			t.Fatalf("drop update trigger: %v", err)
		}
		if rewindToProposed {
			if _, err := db.ExecContext(ctx, `DROP TRIGGER IF EXISTS incident_events_no_delete`); err != nil {
				t.Fatalf("drop delete trigger: %v", err)
			}
			if _, err := db.ExecContext(ctx, `DELETE FROM incident_events WHERE incident_id = ? AND to_state = ?`,
				incidentID, string(domain.StateAwaitingApproval)); err != nil {
				t.Fatalf("delete AWAITING_APPROVAL event: %v", err)
			}
			if _, err := db.ExecContext(ctx, `UPDATE incidents SET state = ? WHERE incident_id = ?`,
				string(domain.StateProposed), incidentID); err != nil {
				t.Fatalf("rewind incident state to PROPOSED: %v", err)
			}
		}

		rows, err := db.QueryContext(ctx, `SELECT event_id, payload_json FROM incident_events WHERE incident_id = ? ORDER BY seq ASC`, incidentID)
		if err != nil {
			t.Fatalf("query incident_events: %v", err)
		}
		type eventRow struct {
			id      int64
			payload string
		}
		var updates []eventRow
		for rows.Next() {
			var r eventRow
			if err := rows.Scan(&r.id, &r.payload); err != nil {
				_ = rows.Close()
				t.Fatal(err)
			}
			var doc map[string]any
			if err := json.Unmarshal([]byte(r.payload), &doc); err != nil {
				_ = rows.Close()
				t.Fatalf("unmarshal event %d payload: %v", r.id, err)
			}
			delete(doc, "runbook_digest")
			if approval, ok := doc["approval"].(map[string]any); ok {
				delete(approval, "runbook_digest")
			}
			raw, err := json.Marshal(doc)
			if err != nil {
				_ = rows.Close()
				t.Fatalf("marshal event %d payload: %v", r.id, err)
			}
			updates = append(updates, eventRow{id: r.id, payload: string(raw)})
		}
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		for _, u := range updates {
			if _, err := db.ExecContext(ctx, `UPDATE incident_events SET payload_json = ? WHERE event_id = ?`, u.payload, u.id); err != nil {
				t.Fatalf("update event %d payload: %v", u.id, err)
			}
		}
	}

	cases := []struct {
		name             string
		rewindToProposed bool
	}{
		{name: "awaiting_approval_restart_and_reminder_sweep", rewindToProposed: false},
		{name: "proposed_crash_recovery_and_reminder_sweep", rewindToProposed: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			clock := newRemClock()
			feishu := newFeishuReceiver(t)
			rbDir := t.TempDir()
			rbPath := remCopyShippedRunbook(t, "stateless-systemd-restart.yaml", rbDir)

			cfg := remConfig(t)
			cfg.Dispatch.FeishuWebhookURL = feishu.URL
			cfg.Remediation.RunbooksDir = rbDir
			cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
				TargetRef:      remHostTarget,
				RunbookID:      remSystemdRunbook,
				RunbookVersion: remRunbookVersion,
				MaxAutonomy:    domain.AutonomyL2,
			}}
			probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
			mutator := newRemHostMutator()
			opts := []app.Option{
				app.WithHostAdapter(probe),
				app.WithHostMutator(mutator),
				app.WithNow(clock.Now),
				app.WithExecutorConfig(remExecConfig(clock)),
			}

			first := openControlPlane(t, cfg, opts...)
			inc := postAlert(t, first.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
			if inc.State != domain.StateAwaitingApproval {
				t.Fatalf("initial incident state = %s, want AWAITING_APPROVAL", inc.State)
			}
			origTkt, err := first.Store().GetLatestApprovalTicket(ctx, inc.IncidentID)
			if err != nil {
				t.Fatal(err)
			}
			if origTkt.RunbookDigest == "" || origTkt.DryRunDigest == "" {
				t.Fatalf("initial ticket missing digests: %+v", origTkt)
			}
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}

			// Simulate a legacy pre-hardening DB row: no runbook_digest in ticket or events,
			// while dry_run_digest remains intact.
			stripLegacyRunbookDigests(t, cfg.DBPath, inc.IncidentID, origTkt.TicketID, tc.rewindToProposed)

			// Modify ONLY spec.postCheck on disk so DryRunDigest is identical while rb.Digest changes.
			raw, err := os.ReadFile(rbPath)
			if err != nil {
				t.Fatal(err)
			}
			modified := strings.Replace(string(raw), "windowSeconds: 180", "windowSeconds: 240", 1)
			if modified == string(raw) {
				t.Fatal("failed to modify spec.postCheck.windowSeconds in runbook YAML")
			}
			if err := os.WriteFile(rbPath, []byte(modified), 0o600); err != nil {
				t.Fatal(err)
			}

			// Reopen ControlPlane (runs recoverApprovalFlows), then advance past reminder window and sweep.
			reopened := openControlPlane(t, cfg, opts...)
			runbooks, err := reopened.ListRunbooks(ctx)
			if err != nil {
				t.Fatal(err)
			}
			newDigest := remFindRunbook(t, runbooks, remSystemdRunbook).Digest
			if newDigest == "" || newDigest == origTkt.RunbookDigest {
				t.Fatalf("expected modified postCheck to produce a new runbook digest: orig=%q new=%q", origTkt.RunbookDigest, newDigest)
			}

			gotInc, err := reopened.GetIncident(ctx, inc.IncidentID)
			if err != nil || gotInc.State != domain.StateAwaitingApproval {
				t.Fatalf("incident after startup recovery = %+v, err=%v; want AWAITING_APPROVAL", gotInc, err)
			}

			clock.Advance(901 * time.Second)
			if err := reopened.SweepApprovalTickets(ctx); err != nil {
				t.Fatalf("SweepApprovalTickets at +901s: %v", err)
			}

			// (a) Neither startup recovery nor reminder sweep may backfill rb.Digest into ticket or events.
			gotTkt, err := reopened.Store().GetApprovalTicket(ctx, origTkt.TicketID)
			if err != nil {
				t.Fatal(err)
			}
			if gotTkt.RemindedAt == nil {
				t.Fatalf("expected reminder sweep to mark reminded_at on %+v", gotTkt)
			}
			if gotTkt.RunbookDigest != "" {
				t.Fatalf("approval_tickets.runbook_digest was backfilled to %q, want empty", gotTkt.RunbookDigest)
			}
			if gotTkt.DryRunDigest != origTkt.DryRunDigest {
				t.Fatalf("dry_run_digest = %q, want intact %q", gotTkt.DryRunDigest, origTkt.DryRunDigest)
			}

			events := incidentEvents(t, reopened, inc.IncidentID)
			if remCountReminderEvents(events, origTkt.TicketID) != 1 {
				t.Fatalf("reminder event count = %d, want 1", remCountReminderEvents(events, origTkt.TicketID))
			}
			for _, ev := range events {
				var doc struct {
					RunbookDigest string `json:"runbook_digest"`
					Approval      *struct {
						RunbookDigest string `json:"runbook_digest"`
					} `json:"approval"`
				}
				if err := json.Unmarshal([]byte(ev.PayloadJSON), &doc); err != nil {
					t.Fatalf("decode event seq=%d payload: %v", ev.Seq, err)
				}
				if doc.RunbookDigest != "" ||
					(doc.Approval != nil && doc.Approval.RunbookDigest != "") ||
					strings.Contains(ev.PayloadJSON, newDigest) ||
					strings.Contains(ev.PayloadJSON, origTkt.RunbookDigest) {
					t.Fatalf("event seq=%d (%s) leaked or backfilled runbook_digest: %s", ev.Seq, ev.EventType, ev.PayloadJSON)
				}
			}

			// (b) ApproveIncident must fail closed with execute.ErrPolicyDenied and 0 mutator writes.
			dryRunsBefore := mutator.dryRunCalls.Load()
			if _, err := reopened.ApproveIncident(ctx, inc.IncidentID, origTkt.TicketID, "operator-alice"); !errors.Is(err, execute.ErrPolicyDenied) {
				t.Fatalf("ApproveIncident on legacy digestless ticket err = %v, want execute.ErrPolicyDenied", err)
			}
			rec := consoleRequest(reopened.Handler(), http.MethodPost,
				"/api/v1/incidents/"+inc.IncidentID+"/approve", "192.0.2.20:5000",
				fmt.Sprintf(`{"actor":"operator-alice","ticket_id":%q}`, origTkt.TicketID),
				map[string]string{"Authorization": "Bearer " + cfg.WebhookToken, "Content-Type": "application/json"})
			requireConsoleJSON(t, rec, http.StatusConflict)

			if mutator.totalWrites() != 0 || mutator.dryRunCalls.Load() != dryRunsBefore {
				t.Fatalf("legacy digestless approval invoked mutator: dryRun=%d (before=%d) writes=%d",
					mutator.dryRunCalls.Load(), dryRunsBefore, mutator.totalWrites())
			}
			finalTkt, err := reopened.Store().GetApprovalTicket(ctx, origTkt.TicketID)
			if err != nil || finalTkt.Decision != "" {
				t.Fatalf("ticket after rejected legacy approval = %+v, err=%v; want undecided", finalTkt, err)
			}
		})
	}
}

// 20. Mid-flight host-scoped & role-alias kill-switch at final write gate:
// arming a target kill-switch via host:<name>, host:host/<role>/<name>, or mixed-case <Name>
// AFTER the app-level pre-check has passed (inside Snapshot, immediately before Execute)
// must still block Execute with 0 writes and ReasonKillSwitchActive.
func TestRemediationMidFlightHostScopedKillSwitchBlocksFinalWriteGate(t *testing.T) {
	l3Cases := []struct {
		name       string
		targetRef  string
		killTarget string
	}{
		{
			name:       "l3_host_prefix_alias",
			targetRef:  remHostTarget,
			killTarget: "host:" + remHostTarget,
		},
		{
			name:       "l3_canonical_role_host_alias",
			targetRef:  remHostTarget,
			killTarget: "host:host/tailscale-linux-nodes/" + remHostTarget,
		},
		{
			name:       "l3_mixed_case_host_alias",
			targetRef:  remHostTarget,
			killTarget: "Linux-Sample",
		},
		{
			name:       "l3_role_scoped_resource_blocked_by_host_prefix",
			targetRef:  "host:systemd/tailscale-linux-nodes/" + remUnitName,
			killTarget: "host:" + remHostTarget,
		},
		{
			name:       "l3_role_scoped_resource_blocked_by_canonical_role_host",
			targetRef:  "host:systemd/tailscale-linux-nodes/" + remUnitName,
			killTarget: "host:host/tailscale-linux-nodes/" + remHostTarget,
		},
	}

	for _, tc := range l3Cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := newRemClock()
			cfg := remConfig(t)
			cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
				TargetRef:      remHostTarget,
				RunbookID:      remSystemdRunbook,
				RunbookVersion: remRunbookVersion,
				MaxAutonomy:    domain.AutonomyL3,
			}}
			probe := newRemHostProbe(remSystemdFacts(tc.targetRef, remUnitName, "failed"))
			mutator := newRemHostMutator()

			var cp *app.ControlPlane
			mutator.SetOnSnapshot(func(ctx context.Context, req domain.ActionRequest) (domain.StateSnapshot, error) {
				if err := cp.SetKillSwitch(ctx, "target", tc.killTarget, domain.KillSwitchTarget, "operator-sec"); err != nil {
					return domain.StateSnapshot{}, err
				}
				return domain.StateSnapshot{
					TargetRef:  req.TargetRef,
					Fields:     map[string]string{"unit": req.Params["unit"], "state": "captured"},
					CapturedAt: clock.Now(),
				}, nil
			})

			cp = openControlPlane(t, cfg,
				app.WithHostAdapter(probe),
				app.WithHostMutator(mutator),
				app.WithNow(clock.Now),
				app.WithExecutorConfig(remExecConfig(clock)),
				app.WithDispatchers(),
			)

			inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, tc.targetRef))
			if mutator.snapCalls.Load() != 1 {
				t.Fatalf("snapCalls = %d, want 1 (must pass app pre-check and hit in-lease write gate)", mutator.snapCalls.Load())
			}
			if mutator.execCalls.Load() != 0 || mutator.totalWrites() != 0 {
				t.Fatalf("mid-flight kill-switch %q allowed writes: exec=%d total=%d",
					tc.killTarget, mutator.execCalls.Load(), mutator.totalWrites())
			}
			if inc.State != domain.StateEscalated || inc.DispatchTarget != domain.DispatchHumanTicket {
				t.Fatalf("incident after mid-flight kill-switch %q = %+v; want ESCALATED / HUMAN_TICKET", tc.killTarget, inc)
			}
			events := incidentEvents(t, cp, inc.IncidentID)
			last := events[len(events)-1]
			if last.ToState != domain.StateEscalated || !slices.Contains(last.ReasonCodes, domain.ReasonKillSwitchActive) {
				t.Fatalf("last event after mid-flight kill-switch %q = %+v; want ESCALATED with KILL_SWITCH_ACTIVE", tc.killTarget, last)
			}
		})
	}

	t.Run("l2_approval_mid_flight_canonical_role_host_alias", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		cfg := remConfig(t)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL2,
		}}
		probe := newRemHostProbe(remSystemdFacts(remHostTarget, remUnitName, "failed"))
		mutator := newRemHostMutator()

		var cp *app.ControlPlane
		mutator.SetOnSnapshot(func(ctx context.Context, req domain.ActionRequest) (domain.StateSnapshot, error) {
			if err := cp.SetKillSwitch(ctx, "target", "host:host/tailscale-linux-nodes/"+remHostTarget, domain.KillSwitchTarget, "operator-sec"); err != nil {
				return domain.StateSnapshot{}, err
			}
			return domain.StateSnapshot{
				TargetRef:  req.TargetRef,
				Fields:     map[string]string{"unit": req.Params["unit"], "state": "captured"},
				CapturedAt: clock.Now(),
			}, nil
		})

		cp = openControlPlane(t, cfg,
			app.WithHostAdapter(probe),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
		if inc.State != domain.StateAwaitingApproval {
			t.Fatalf("initial L2 state = %s, want AWAITING_APPROVAL", inc.State)
		}
		tkt, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID)
		if err != nil {
			t.Fatal(err)
		}

		gotInc, err := cp.ApproveIncident(ctx, inc.IncidentID, tkt.TicketID, "operator-alice")
		if !errors.Is(err, execute.ErrPolicyDenied) {
			t.Fatalf("ApproveIncident under mid-flight kill-switch err = %v, want execute.ErrPolicyDenied", err)
		}
		if mutator.snapCalls.Load() != 1 {
			t.Fatalf("snapCalls = %d, want 1", mutator.snapCalls.Load())
		}
		if mutator.execCalls.Load() != 0 || mutator.totalWrites() != 0 {
			t.Fatalf("L2 mid-flight kill-switch allowed writes: exec=%d total=%d", mutator.execCalls.Load(), mutator.totalWrites())
		}
		if gotInc.State != domain.StateEscalated || gotInc.DispatchTarget != domain.DispatchHumanTicket {
			t.Fatalf("L2 incident after mid-flight kill-switch = %+v; want ESCALATED / HUMAN_TICKET", gotInc)
		}
		events := incidentEvents(t, cp, inc.IncidentID)
		last := events[len(events)-1]
		if last.ToState != domain.StateEscalated || !slices.Contains(last.ReasonCodes, domain.ReasonKillSwitchActive) {
			t.Fatalf("L2 last event after mid-flight kill-switch = %+v; want ESCALATED with KILL_SWITCH_ACTIVE", last)
		}
	})
}

type remSystemdCmdRunner struct {
	journalStdout   string
	journalErr      error
	recovered       atomic.Bool
	journalctlCalls atomic.Int32
	unexpectedCalls atomic.Int32
}

func (r *remSystemdCmdRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	if name == "tailscale" && slices.Equal(args, []string{"status", "--json"}) {
		return []byte(`{"Peer":{"n1":{"HostName":"linux-sample","DNSName":"linux-sample.example.invalid.","TailscaleIPs":["192.0.2.10"],"Online":true,"Active":true,"CurAddr":"192.0.2.10:41641"}}}`), nil
	}
	if name == "ssh" && len(args) > 0 {
		switch args[len(args)-1] {
		case "LC_ALL=C df -P /":
			return []byte("Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/vda1 1000 420 580 42% /\n"), nil
		case "LC_ALL=C df -Pi /":
			return []byte("Filesystem Inodes IUsed IFree IUse% Mounted on\n/dev/vda1 1000 120 880 12% /\n"), nil
		case "LC_ALL=C systemctl show --property=ActiveState -- " + remUnitName:
			if r.recovered.Load() {
				return []byte("ActiveState=active\n"), nil
			}
			return []byte("ActiveState=failed\n"), nil
		case "LC_ALL=C journalctl --system --no-pager --quiet --since=-600s --output=json --output-fields=MESSAGE_ID _PID=1 UNIT=" + remUnitName + " MESSAGE_ID=7d4958e842da4a758f6c1cdc7b36dcc5":
			r.journalctlCalls.Add(1)
			if r.journalErr != nil {
				return nil, r.journalErr
			}
			return []byte(r.journalStdout), nil
		case "LC_ALL=C systemctl list-units --state=failed --no-legend --no-pager --plain":
			if r.recovered.Load() {
				return nil, nil
			}
			return []byte(remUnitName + " loaded failed failed Aegis Sample Worker\n"), nil
		case "LC_ALL=C ss -tln":
			return []byte("State Recv-Q Send-Q Local Address:Port Peer Address:Port\nLISTEN 0 128 127.0.0.1:2222 0.0.0.0:*\n"), nil
		}
	}
	r.unexpectedCalls.Add(1)
	return nil, fmt.Errorf("unexpected host probe command: %s %v", name, args)
}

// 21. End-to-end real host.Adapter systemd restartsIn600s integration:
// verifies real journalctl parsing, unavailability fail-closed, and L3 execution/verification.
func TestRemediationRealHostAdapterSystemdRestartsIn600s(t *testing.T) {
	makeCfg := func(t *testing.T) domain.AegisConfig {
		t.Helper()
		h := remHostCfg(remHostTarget, "tailscale-linux-nodes")
		h.SSHHost = "aegis@linux-sample.example.invalid"
		cfg := remConfig(t, h)
		cfg.Remediation.Allowlists = []domain.TargetRunbookAllowlist{{
			TargetRef:      remHostTarget,
			RunbookID:      remSystemdRunbook,
			RunbookVersion: remRunbookVersion,
			MaxAutonomy:    domain.AutonomyL3,
		}}
		return cfg
	}

	t.Run("one_start_executes_and_resolves", func(t *testing.T) {
		clock := newRemClock()
		cfg := makeCfg(t)
		const oneStart = "{\"MESSAGE_ID\":\"7d4958e842da4a758f6c1cdc7b36dcc5\"}\n"
		runner := &remSystemdCmdRunner{journalStdout: oneStart}
		adapter := host.NewAdapter(cfg.Hosts, runner)
		mutator := newRemHostMutator()
		mutator.SetOnExecute(func(_ context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
			runner.recovered.Store(true)
			return domain.StepReceipt{
				StepKey:     req.StepKey,
				Succeeded:   true,
				Summary:     "restarted " + req.Params["unit"],
				CompletedAt: clock.Now(),
			}, nil
		})

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(adapter),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
		if inc.State != domain.StateResolved {
			t.Fatalf("real host.Adapter 0 restarts state = %s, want RESOLVED", inc.State)
		}
		if mutator.execCalls.Load() != 1 || mutator.rollbackCalls.Load() != 0 {
			t.Fatalf("mutator calls = exec:%d rollback:%d; want 1 and 0", mutator.execCalls.Load(), mutator.rollbackCalls.Load())
		}
		execReq := mutator.LastExecuteRequest()
		if execReq.RunbookID != remSystemdRunbook || execReq.Params["unit"] != remUnitName {
			t.Fatalf("executed request = %+v; want %s on %s", execReq, remSystemdRunbook, remUnitName)
		}
		if runner.journalctlCalls.Load() < 2 {
			t.Fatalf("journalctl calls = %d, want >= 2 (triage + in-lease resample/verify)", runner.journalctlCalls.Load())
		}
		if runner.unexpectedCalls.Load() != 0 {
			t.Fatalf("unexpected runner commands = %d, want 0", runner.unexpectedCalls.Load())
		}
	})

	t.Run("three_restarts_blocks_execution", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		cfg := makeCfg(t)
		const threeStarts = "{\"MESSAGE_ID\":\"7d4958e842da4a758f6c1cdc7b36dcc5\"}\n" +
			"{\"MESSAGE_ID\":\"7d4958e842da4a758f6c1cdc7b36dcc5\"}\n" +
			"{\"MESSAGE_ID\":\"7d4958e842da4a758f6c1cdc7b36dcc5\"}\n"
		runner := &remSystemdCmdRunner{journalStdout: threeStarts}
		adapter := host.NewAdapter(cfg.Hosts, runner)
		mutator := newRemHostMutator()

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(adapter),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
		if (inc.State != domain.StateProposed && inc.State != domain.StateEscalated) || inc.DispatchTarget != domain.DispatchHumanTicket {
			t.Fatalf("real host.Adapter 3 restarts inc = %+v; want PROPOSED/ESCALATED and HUMAN_TICKET", inc)
		}
		if mutator.dryRunCalls.Load() != 0 || mutator.totalWrites() != 0 {
			t.Fatalf("3 restarts invoked mutator: dryRun=%d writes=%d", mutator.dryRunCalls.Load(), mutator.totalWrites())
		}
		if _, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID); !errors.Is(err, fsm.ErrNotFound) {
			t.Fatalf("3 restarts unexpectedly created approval ticket: err=%v", err)
		}
		if runner.journalctlCalls.Load() < 1 || runner.unexpectedCalls.Load() != 0 {
			t.Fatalf("runner calls journalctl=%d unexpected=%d", runner.journalctlCalls.Load(), runner.unexpectedCalls.Load())
		}
	})

	t.Run("journalctl_permission_error_fails_closed", func(t *testing.T) {
		ctx := t.Context()
		clock := newRemClock()
		cfg := makeCfg(t)
		runner := &remSystemdCmdRunner{
			journalErr: errors.New("Failed to open system journal: Permission denied"),
		}
		adapter := host.NewAdapter(cfg.Hosts, runner)
		mutator := newRemHostMutator()

		cp := openControlPlane(t, cfg,
			app.WithHostAdapter(adapter),
			app.WithHostMutator(mutator),
			app.WithNow(clock.Now),
			app.WithExecutorConfig(remExecConfig(clock)),
			app.WithDispatchers(),
		)
		inc := postAlert(t, cp.Handler(), cfg.WebhookToken, "beszel", fmt.Sprintf(remSystemdAlertFmt, remHostTarget))
		if inc.State != domain.StateProposed || inc.DispatchTarget != domain.DispatchHumanTicket {
			t.Fatalf("real host.Adapter journalctl error inc = %+v; want PROPOSED / HUMAN_TICKET", inc)
		}
		if mutator.dryRunCalls.Load() != 0 || mutator.totalWrites() != 0 {
			t.Fatalf("journalctl permission error invoked mutator: dryRun=%d writes=%d", mutator.dryRunCalls.Load(), mutator.totalWrites())
		}
		if _, err := cp.Store().GetLatestApprovalTicket(ctx, inc.IncidentID); !errors.Is(err, fsm.ErrNotFound) {
			t.Fatalf("journalctl permission error unexpectedly created approval ticket: err=%v", err)
		}
		if runner.journalctlCalls.Load() < 1 || runner.unexpectedCalls.Load() != 0 {
			t.Fatalf("runner calls journalctl=%d unexpected=%d", runner.journalctlCalls.Load(), runner.unexpectedCalls.Load())
		}
	})
}
