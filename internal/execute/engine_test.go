package execute

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
	"github.com/magele758/aegisfleet/internal/fsm"
	"github.com/magele758/aegisfleet/internal/policy"
	"github.com/magele758/aegisfleet/internal/runbook"
)

const (
	testTarget        = "linux-node-a"
	testDigest        = "sha256:plan"
	testRunbookDigest = "sha256:runbook-v1"
	testTicket        = "tkt-1"
)

// testStore is a real fsm.Store (leases, incidents, events) with an in-memory
// approval and step ledger that follows the fsm-store shard contract.
type testStore struct {
	*fsm.Store
	failRenew atomic.Bool

	mu                          sync.Mutex
	tickets                     map[string]domain.ApprovalTicket
	steps                       []domain.StepLedgerRecord
	beforeFinishStepIfLeaseHeld func(stepKey, leaseKey, holder string, fencingToken int64)
}

func (s *testStore) RenewLease(ctx context.Context, key, holder string, token int64, ttl time.Duration) error {
	if s.failRenew.Load() {
		return fsm.ErrLeaseLost
	}
	return s.Store.RenewLease(ctx, key, holder, token, ttl)
}

func (s *testStore) GetApprovalTicket(_ context.Context, id string) (domain.ApprovalTicket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tickets[id]
	if !ok {
		return t, fsm.ErrNotFound
	}
	return t, nil
}

func (s *testStore) CreateRunningStep(_ context.Context, rec domain.StepLedgerRecord) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec.StepID == "" || rec.RequestHash == "" || rec.RunbookID == "" {
		return false, errors.New("incomplete step record")
	}
	if s.index(rec.StepKey) >= 0 {
		return false, nil
	}
	rec.LedgerState, rec.ReceiptJSON = "running", "" // the real store drops the receipt here too
	s.steps = append(s.steps, rec)
	return true, nil
}

func (s *testStore) index(key string) int {
	return slices.IndexFunc(s.steps, func(r domain.StepLedgerRecord) bool { return r.StepKey == key })
}

func (s *testStore) GetStep(_ context.Context, key string) (domain.StepLedgerRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := s.index(key); i >= 0 {
		return s.steps[i], nil
	}
	return domain.StepLedgerRecord{}, fsm.ErrNotFound
}

func (s *testStore) filter(keep func(domain.StepLedgerRecord) bool) []domain.StepLedgerRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []domain.StepLedgerRecord
	for _, r := range s.steps {
		if keep(r) {
			out = append(out, r)
		}
	}
	return out
}

func (s *testStore) ListStepsByIncident(_ context.Context, id string) ([]domain.StepLedgerRecord, error) {
	return s.filter(func(r domain.StepLedgerRecord) bool { return r.IncidentID == id }), nil
}

func (s *testStore) ListRunningSteps(context.Context) ([]domain.StepLedgerRecord, error) {
	return s.filter(func(r domain.StepLedgerRecord) bool { return r.LedgerState == "running" }), nil
}

func (s *testStore) FinishStep(_ context.Context, key, state, receipt string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.index(key)
	if i < 0 {
		return fsm.ErrNotFound
	}
	if s.steps[i].LedgerState != "running" {
		return fmt.Errorf("step %s already %s", key, s.steps[i].LedgerState)
	}
	s.steps[i].LedgerState, s.steps[i].ReceiptJSON = state, receipt
	return nil
}

func (s *testStore) FinishStepIfLeaseHeld(ctx context.Context, key, state, receipt, leaseKey, holder string, fencingToken int64) error {
	s.mu.Lock()
	hook := s.beforeFinishStepIfLeaseHeld
	s.mu.Unlock()
	if hook != nil {
		hook(key, leaseKey, holder, fencingToken)
	}
	if s.failRenew.Load() {
		return fsm.ErrLeaseLost
	}
	lease, err := s.Store.GetLease(ctx, leaseKey)
	if err != nil {
		if errors.Is(err, fsm.ErrNotFound) {
			return fmt.Errorf("%w: lease %q not found", fsm.ErrLeaseLost, leaseKey)
		}
		return err
	}
	if lease.Holder != holder || lease.FencingToken != fencingToken || lease.WriterGeneration != s.Store.WriterGeneration() || !lease.ExpiresAt.After(time.Now().UTC()) {
		return fmt.Errorf("%w: lease %q no longer held by %s (token %d)", fsm.ErrLeaseLost, leaseKey, holder, fencingToken)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.index(key)
	if i < 0 {
		return fsm.ErrNotFound
	}
	if s.steps[i].LedgerState == state {
		return nil
	}
	if s.steps[i].LedgerState == "succeeded" {
		return fmt.Errorf("%w: step %s", fsm.ErrStepAlreadySucceeded, key)
	}
	if s.steps[i].LedgerState != "running" {
		return fmt.Errorf("step %s already %s", key, s.steps[i].LedgerState)
	}
	s.steps[i].LedgerState, s.steps[i].ReceiptJSON = state, receipt
	return nil
}

// sample is one probe observation.
type sample struct {
	cleared, healthy bool
	mu               float64
	noMu             bool // ComputeMu reports missing data
	trust            domain.SourceTrust
	truncated        bool
	err              error
}

var (
	faulty  = sample{mu: 1}
	healthy = sample{cleared: true, healthy: true}
)

// fakeAdapter serves next(n) for the n-th probe; probe 1 is the in-lease resample.
type fakeAdapter struct {
	next   func(n int) sample
	extra  func(n int) []domain.EvidenceFact
	probes atomic.Int64
}

func (*fakeAdapter) Plane() domain.Plane { return domain.PlaneHost }
func (*fakeAdapter) Discover(context.Context) (domain.ResourceGraph, error) {
	return domain.ResourceGraph{}, nil
}
func (a *fakeAdapter) Probe(ctx context.Context, req domain.ProbeRequest) (domain.ProbeResult, error) {
	n := int(a.probes.Add(1))
	if err := ctx.Err(); err != nil {
		return domain.ProbeResult{}, err
	}
	if req.Risk != domain.RiskR0 {
		return domain.ProbeResult{}, errors.New("probe must be R0")
	}
	s := a.next(n)
	if s.trust == "" {
		s.trust = domain.TrustAuthenticatedProbe
	}
	facts := []domain.EvidenceFact{
		{Field: "sample", Value: s, SourceTrust: s.trust, TargetRef: req.TargetRef},
	}
	if a.extra != nil {
		facts = append(facts, a.extra(n)...)
	}
	return domain.ProbeResult{Truncated: s.truncated, Facts: facts}, s.err
}

func observed(facts []domain.EvidenceFact) sample { return facts[0].Value.(sample) }

type write func(context.Context, domain.ActionRequest) (domain.StepReceipt, error)

// fakeMutator records every call. A nil hook succeeds.
type fakeMutator struct {
	execute, rollback, reconcile write
	digest                       string

	mu       sync.Mutex
	calls    []string
	requests map[string]domain.ActionRequest
}

func (*fakeMutator) Plane() domain.Plane { return domain.PlaneHost }

func (m *fakeMutator) note(name string, req domain.ActionRequest) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, name)
	if m.requests == nil {
		m.requests = map[string]domain.ActionRequest{}
	}
	m.requests[name] = req
}

func (m *fakeMutator) count(name string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, c := range m.calls {
		if c == name {
			n++
		}
	}
	return n
}

// request returns the last request passed to the named method.
func (m *fakeMutator) request(name string) domain.ActionRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.requests[name]
}

func (m *fakeMutator) call(ctx context.Context, name string, hook write, req domain.ActionRequest) (domain.StepReceipt, error) {
	m.note(name, req)
	if hook == nil {
		return domain.StepReceipt{Succeeded: true, Summary: name + " ok"}, nil
	}
	return hook(ctx, req)
}

func (m *fakeMutator) DryRun(_ context.Context, req domain.ActionRequest) (domain.DryRunResult, error) {
	m.note("dryrun", req)
	return domain.DryRunResult{ActionKind: req.ActionKind, TargetRef: req.TargetRef, Digest: m.digest, WouldWrite: true}, nil
}

func (m *fakeMutator) Snapshot(_ context.Context, req domain.ActionRequest) (domain.StateSnapshot, error) {
	m.note("snapshot", req)
	return domain.StateSnapshot{TargetRef: req.TargetRef, Fields: map[string]string{"activeState": "inactive"}}, nil
}

func (m *fakeMutator) Execute(ctx context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
	return m.call(ctx, "execute", m.execute, req)
}

func (m *fakeMutator) Rollback(ctx context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
	return m.call(ctx, "rollback", m.rollback, req)
}

func (m *fakeMutator) Reconcile(ctx context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
	return m.call(ctx, "reconcile", m.reconcile, req)
}

// harness wires an Engine to a PROPOSED incident, the real PEP with the baseline
// Cedar policy, and a clock that only Sleep advances.
type harness struct {
	t       *testing.T
	store   *testStore
	policy  *policy.Engine
	adapter *fakeAdapter
	mutator *fakeMutator
	engine  *Engine
	inc     domain.Incident

	clockMu sync.Mutex
	now     time.Time
	slept   time.Duration
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	raw, err := fsm.Open(":memory:", "hub-test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	return newHarnessWithStore(t, raw)
}

func newHarnessWithStore(t *testing.T, raw *fsm.Store) *harness {
	t.Helper()
	h := &harness{t: t, now: time.Now().UTC()}
	pep, err := policy.NewEngine(filepath.Join("..", "..", "policies", "baseline.cedar"), domain.DefaultRuntimeDefaults(), h.clock)
	if err != nil {
		t.Fatal(err)
	}
	h.policy = pep
	h.store = &testStore{Store: raw, tickets: map[string]domain.ApprovalTicket{}}
	h.adapter = &fakeAdapter{next: func(n int) sample {
		if n == 1 {
			return faulty
		}
		return healthy
	}}
	h.mutator = &fakeMutator{digest: testDigest}
	h.engine = h.newEngine(Config{})
	h.inc = h.newIncident("dedup-1")
	return h
}

// newEngine builds an engine on the harness fakes. The store is swapped in after
// NewEngine because Dependencies only accepts a concrete *fsm.Store.
func (h *harness) newEngine(cfg Config) *Engine {
	cfg.Now, cfg.Sleep = h.clock, h.sleep
	e := NewEngine(cfg, Dependencies{Store: h.store.Store, Policy: h.policy, Adapter: h.adapter, Mutator: h.mutator})
	e.store = h.store
	return e
}

func (h *harness) clock() time.Time {
	h.clockMu.Lock()
	defer h.clockMu.Unlock()
	return h.now
}

func (h *harness) sleep(ctx context.Context, d time.Duration) error {
	h.clockMu.Lock()
	h.now, h.slept = h.now.Add(d), h.slept+d
	h.clockMu.Unlock()
	return ctx.Err()
}

func (h *harness) newIncident(dedup string) domain.Incident {
	h.t.Helper()
	ctx := context.Background()
	inc, _, err := h.store.CreateOrGetActiveByDedup(ctx, domain.Incident{
		DedupKey: dedup, Plane: domain.PlaneHost, PrimaryTargetRef: testTarget,
	}, domain.IncidentEvent{})
	if err != nil {
		h.t.Fatal(err)
	}
	for _, to := range []domain.IncidentState{domain.StateCorrelated, domain.StateInvestigating, domain.StateProposed} {
		inc = h.move(inc.IncidentID, to)
	}
	return inc
}

func (h *harness) move(id string, to domain.IncidentState) domain.Incident {
	h.t.Helper()
	inc, err := h.store.Transition(context.Background(), id, to, "test", "", "", nil, "", nil)
	if err != nil {
		h.t.Fatal(err)
	}
	return inc
}

// l3 is an allowlisted, reversible R1 unit restart.
func (h *harness) l3() Request {
	return Request{
		Incident: h.inc,
		Runbook: runbook.Policy{
			Metadata: runbook.Metadata{Name: "stateless-systemd-restart", Version: "1.0.0", Plane: domain.PlaneHost},
			Digest:   testRunbookDigest,
			Spec: runbook.PolicySpec{
				AutonomyCeiling: domain.AutonomyL3, Risk: domain.RiskR1,
				Actions:  []runbook.ActionSpec{{Kind: domain.ActionRestartAllowlistedUnit}},
				Rollback: runbook.RollbackSpec{Kind: domain.RollbackStopUnit},
			},
		},
		Action: domain.ActionRequest{
			ActionKind: domain.ActionRestartAllowlistedUnit, TargetRef: testTarget,
			Params: map[string]string{"unit": "aegis-sample.service"},
		},
		Autonomy: domain.AutonomyL3, Whitelisted: true, EvidenceTrust: domain.TrustAuthenticatedProbe,
		SymptomCleared: func(f []domain.EvidenceFact) bool { return observed(f).cleared },
		ProbeHealthy:   func(f []domain.EvidenceFact) bool { return observed(f).healthy },
		ComputeMu:      func(f []domain.EvidenceFact) (float64, bool) { return observed(f).mu, !observed(f).noMu },
	}
}

// l2 is l3 behind an approved ticket, with the incident in AWAITING_APPROVAL.
func (h *harness) l2() Request {
	h.inc = h.move(h.inc.IncidentID, domain.StateAwaitingApproval)
	req := h.l3()
	req.Autonomy, req.HumanApproved, req.Whitelisted = domain.AutonomyL2, true, false
	req.TicketID, req.DryRunDigest = testTicket, testDigest
	h.store.tickets[testTicket] = domain.ApprovalTicket{
		TicketID: testTicket, IncidentID: h.inc.IncidentID, ProposalID: "prop-1",
		RunbookID: req.Runbook.Metadata.Name, RunbookVersion: req.Runbook.Metadata.Version,
		RunbookDigest: req.Runbook.Digest,
		DryRunDigest:  testDigest, ActionKind: req.Action.ActionKind, TargetRef: testTarget,
		ExpiresAt: h.clock().Add(30 * time.Minute), Decision: "approved",
	}
	return req
}

// irreversible is an approved L2 disk reclaim, which has no rollback.
func (h *harness) irreversible() Request {
	req := h.l2()
	req.Runbook.Spec.AutonomyCeiling = domain.AutonomyL2
	req.Runbook.Spec.Rollback.Kind = domain.RollbackNone
	req.Runbook.Spec.Actions[0].Kind = domain.ActionReclaimAllowlistedFiles
	req.Action.ActionKind = domain.ActionReclaimAllowlistedFiles
	ticket := h.store.tickets[testTicket]
	ticket.ActionKind = domain.ActionReclaimAllowlistedFiles
	h.store.tickets[testTicket] = ticket
	return req
}

// path returns the incident's state sequence from PROPOSED or AWAITING_APPROVAL on.
func (h *harness) path() []domain.IncidentState {
	h.t.Helper()
	events, err := h.store.ListEvents(context.Background(), h.inc.IncidentID)
	if err != nil {
		h.t.Fatal(err)
	}
	var states []domain.IncidentState
	for _, ev := range events {
		if ev.Actor != "test" && ev.FromState != "" && ev.FromState != ev.ToState {
			states = append(states, ev.ToState)
		}
	}
	return states
}

func (h *harness) wantPath(want ...domain.IncidentState) {
	h.t.Helper()
	if got := h.path(); !slices.Equal(got, want) {
		h.t.Fatalf("state path = %v, want %v", got, want)
	}
}

// ledger returns the ledger state of a step, or "" if it was never recorded.
func (h *harness) ledger(key string) string {
	rec, _ := h.store.GetStep(context.Background(), key)
	return rec.LedgerState
}

func (h *harness) wantNoWrites() {
	h.t.Helper()
	if e, r := h.mutator.count("execute"), h.mutator.count("rollback"); e+r != 0 {
		h.t.Fatalf("writes: execute=%d rollback=%d, want none", e, r)
	}
}

// wantReleased fails if the run left its lease behind.
func (h *harness) wantReleased() {
	h.t.Helper()
	if lease, err := h.store.GetLease(context.Background(), "host:"+testTarget); !errors.Is(err, fsm.ErrNotFound) {
		h.t.Fatalf("lease still present: %+v, %v", lease, err)
	}
}

func hasReason(d domain.PolicyDecision, want domain.ReasonCode) bool {
	return slices.Contains(d.ReasonCodes, want)
}

func TestRunResolvesAfterStableWindow(t *testing.T) {
	h := newHarness(t)
	out, err := h.engine.Run(context.Background(), h.l3())
	if err != nil {
		t.Fatal(err)
	}
	if out.FinalState != domain.StateResolved || out.NoOp || out.RolledBack || out.Ambiguous {
		t.Fatalf("outcome = %+v", out)
	}
	h.wantPath(domain.StateExecuting, domain.StateVerifying, domain.StateResolved)
	if h.slept != 180*time.Second {
		t.Fatalf("stability window = %s, want 180s", h.slept)
	}
	if got := h.ledger(out.StepKey); got != "succeeded" {
		t.Fatalf("ledger = %q", got)
	}
	h.wantReleased()
}

const tamperedDigest = "sha256:tampered"

func runRequest(h *harness, req Request) (Outcome, error) {
	return h.engine.Run(context.Background(), req)
}

// mutatorCalls returns every mutator call so far, reads included.
func mutatorCalls(h *harness) []string {
	h.mutator.mu.Lock()
	defer h.mutator.mu.Unlock()
	return slices.Clone(h.mutator.calls)
}

func eventCount(h *harness) int {
	h.t.Helper()
	events, err := h.store.ListEvents(context.Background(), h.inc.IncidentID)
	if err != nil {
		h.t.Fatal(err)
	}
	return len(events)
}

func wantErr(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
}

func wantReason(t *testing.T, out Outcome, want domain.ReasonCode) {
	t.Helper()
	if !hasReason(out.Decision, want) {
		t.Fatalf("decision = %+v, want reason %s", out.Decision, want)
	}
}

func wantFinal(t *testing.T, out Outcome, want domain.IncidentState) {
	t.Helper()
	if out.FinalState != want || out.Incident.State != want {
		t.Fatalf("final state = %s, incident = %s, want %s", out.FinalState, out.Incident.State, want)
	}
}

// wantStopped checks a run that moved straight to state without a write,
// a ledger row or a leftover lease.
func wantStopped(h *harness, out Outcome, state domain.IncidentState) {
	h.t.Helper()
	h.wantNoWrites()
	h.wantPath(state)
	wantFinal(h.t, out, state)
	if out.NoOp || out.RolledBack || out.Ambiguous {
		h.t.Fatalf("outcome = %+v", out)
	}
	if got := h.ledger(out.StepKey); got != "" {
		h.t.Fatalf("ledger = %q, want no row", got)
	}
	h.wantReleased()
}

func TestRunResolvesWithoutWriteWhenAlreadyCleared(t *testing.T) {
	t.Run("cleared and healthy resolves as no-op", func(t *testing.T) {
		h := newHarness(t)
		h.adapter.next = func(int) sample { return healthy }
		out, err := runRequest(h, h.l3())
		if err != nil {
			t.Fatal(err)
		}
		if !out.NoOp {
			t.Fatalf("outcome = %+v, want NoOp", out)
		}
		wantFinal(t, out, domain.StateResolved)
		h.wantNoWrites()
		h.wantPath(domain.StateVerifying, domain.StateResolved)
		if ev := lastEvent(h); !slices.Contains(ev.ReasonCodes, domain.ReasonFaultAlreadyCleared) {
			t.Fatalf("reasons = %v, want %s", ev.ReasonCodes, domain.ReasonFaultAlreadyCleared)
		}
		h.wantReleased()
		if steps, _ := h.store.ListStepsByIncident(context.Background(), h.inc.IncidentID); len(steps) != 0 {
			t.Fatalf("ledger rows = %+v, want none", steps)
		}
		if n := h.adapter.probes.Load(); n != 1 {
			t.Fatalf("probes = %d, want 1", n)
		}
	})

	t.Run("cleared but unhealthy aborts without write", func(t *testing.T) {
		h := newHarness(t)
		h.adapter.next = func(int) sample { return sample{cleared: true, healthy: false, mu: 1} }
		req := h.l3()
		// Even with an empty when.All, cleared && !healthy must escalate without writing.
		req.Runbook.Spec.When.All = nil
		out, err := runRequest(h, req)
		wantErr(t, err, ErrResampleFailed)
		wantReason(t, out, domain.ReasonInconclusive)
		wantStopped(h, out, domain.StateEscalated)
		if steps, _ := h.store.ListStepsByIncident(context.Background(), h.inc.IncidentID); len(steps) != 0 {
			t.Fatalf("ledger rows = %+v, want none", steps)
		}
		if n := h.adapter.probes.Load(); n != 1 {
			t.Fatalf("probes = %d, want 1", n)
		}
	})

	t.Run("healthy but symptom still active proceeds to execute", func(t *testing.T) {
		h := newHarness(t)
		h.adapter.next = func(n int) sample {
			if n == 1 {
				return sample{cleared: false, healthy: true, mu: 1}
			}
			return healthy
		}
		out, err := runRequest(h, h.l3())
		if err != nil {
			t.Fatal(err)
		}
		if out.NoOp {
			t.Fatalf("outcome = %+v, want actual execution rather than NoOp", out)
		}
		wantFinal(t, out, domain.StateResolved)
		wantCalls(h, "execute", 1)
		h.wantPath(domain.StateExecuting, domain.StateVerifying, domain.StateResolved)
		wantLedger(h, out.StepKey, "succeeded")
		h.wantReleased()
	})
}

func TestRunResampleFailsClosed(t *testing.T) {
	// The unusable samples claim recovery, so trusting one would show up as a NoOp.
	for _, tc := range []struct {
		name   string
		sample sample
	}{
		{"probe error", sample{cleared: true, healthy: true, err: errors.New("ssh: connection reset")}},
		{"truncated", sample{cleared: true, healthy: true, truncated: true}},
		{"untrusted facts only", sample{cleared: true, healthy: true, trust: domain.TrustUntrustedText}},
		{"severity missing", sample{mu: 1, noMu: true}},
		{"severity NaN", sample{mu: math.NaN()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.adapter.next = func(int) sample { return tc.sample }
			out, err := runRequest(h, h.l3())
			wantErr(t, err, ErrResampleFailed)
			wantReason(t, out, domain.ReasonMissingVerifyProbe)
			wantStopped(h, out, domain.StateEscalated)
		})
	}
}

func TestRunRejectsUntrustedEvidenceAtL3(t *testing.T) {
	h := newHarness(t)
	req := h.l3()
	req.EvidenceTrust = domain.TrustUntrustedText
	out, err := runRequest(h, req)
	wantErr(t, err, ErrPolicyDenied)
	wantReason(t, out, domain.ReasonUntrustedEvidence)
	wantStopped(h, out, domain.StateEscalated)
}

func TestRunL2ResolvesWithApprovedTicket(t *testing.T) {
	for _, tc := range []struct {
		name   string
		digest string // Request.DryRunDigest
	}{
		{"digest in request and ticket", testDigest},
		{"digest in ticket only", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			req := h.l2()
			req.DryRunDigest = tc.digest
			out, err := runRequest(h, req)
			if err != nil {
				t.Fatal(err)
			}
			wantFinal(t, out, domain.StateResolved)
			h.wantPath(domain.StateExecuting, domain.StateVerifying, domain.StateResolved)
			if n := h.mutator.count("execute"); n != 1 {
				t.Fatalf("execute calls = %d, want 1", n)
			}
			if got := h.ledger(out.StepKey); got != "succeeded" {
				t.Fatalf("ledger = %q", got)
			}
			h.wantReleased()
		})
	}
}

func TestRunL2TicketBinding(t *testing.T) {
	type ticket = domain.ApprovalTicket
	for _, tc := range []struct {
		name   string
		edit   func(h *harness, req *Request, tk *ticket)
		reason domain.ReasonCode // defaults to APPROVAL_REQUIRED
	}{
		{name: "missing ticket id", edit: func(_ *harness, req *Request, _ *ticket) { req.TicketID = "" }},
		{name: "unknown ticket", edit: func(_ *harness, req *Request, _ *ticket) { req.TicketID = "tkt-unknown" }},
		{name: "undecided", edit: func(_ *harness, _ *Request, tk *ticket) { tk.Decision = "" }},
		{name: "rejected", edit: func(_ *harness, _ *Request, tk *ticket) { tk.Decision = "rejected" }},
		{name: "expired by time", edit: func(h *harness, _ *Request, tk *ticket) { tk.ExpiresAt = h.clock().Add(-time.Second) }, reason: domain.ReasonApprovalExpired},
		{name: "expires now", edit: func(h *harness, _ *Request, tk *ticket) { tk.ExpiresAt = h.clock() }, reason: domain.ReasonApprovalExpired},
		{name: "other incident", edit: func(_ *harness, _ *Request, tk *ticket) { tk.IncidentID = "inc-other" }},
		{name: "other runbook", edit: func(_ *harness, _ *Request, tk *ticket) { tk.RunbookID = "other-runbook" }},
		{name: "other runbook version", edit: func(_ *harness, _ *Request, tk *ticket) { tk.RunbookVersion = "1.0.1" }},
		{name: "missing ticket runbook digest", edit: func(_ *harness, _ *Request, tk *ticket) { tk.RunbookDigest = "" }},
		{name: "whitespace ticket runbook digest", edit: func(_ *harness, _ *Request, tk *ticket) { tk.RunbookDigest = "   " }},
		{name: "missing request runbook digest", edit: func(_ *harness, req *Request, _ *ticket) { req.Runbook.Digest = "" }},
		{name: "mismatched runbook digest", edit: func(_ *harness, _ *Request, tk *ticket) { tk.RunbookDigest = "sha256:other-runbook" }},
		{name: "other action kind", edit: func(_ *harness, _ *Request, tk *ticket) { tk.ActionKind = domain.ActionReclaimAllowlistedFiles }},
		{name: "other target", edit: func(_ *harness, _ *Request, tk *ticket) { tk.TargetRef = "linux-node-b" }},
		{name: "other digest", edit: func(_ *harness, _ *Request, tk *ticket) { tk.DryRunDigest = "sha256:other" }},
		{name: "empty digest", edit: func(_ *harness, _ *Request, tk *ticket) { tk.DryRunDigest = "" }},
		{name: "no digest anywhere", edit: func(_ *harness, req *Request, tk *ticket) { req.DryRunDigest, tk.DryRunDigest = "", "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			req := h.l2()
			tk := h.store.tickets[testTicket]
			tc.edit(h, &req, &tk)
			h.store.tickets[testTicket] = tk

			out, err := runRequest(h, req)
			wantErr(t, err, ErrPolicyDenied)
			want := tc.reason
			if want == "" {
				want = domain.ReasonApprovalRequired
			}
			if got := out.Decision.ReasonCodes; !slices.Equal(got, []domain.ReasonCode{want}) {
				t.Fatalf("reasons = %v, want [%s]", got, want)
			}
			wantStopped(h, out, domain.StateEscalated)
			if calls := mutatorCalls(h); len(calls) != 0 {
				t.Fatalf("mutator calls = %v, want none", calls)
			}
		})
	}
}

func TestRunRejectsTamperedDryRun(t *testing.T) {
	for _, tc := range []struct {
		name string
		req  func(h *harness) Request
	}{
		{"L2 request and ticket digest", (*harness).l2},
		{"L2 ticket digest only", func(h *harness) Request {
			req := h.l2()
			req.DryRunDigest = ""
			return req
		}},
		{"L3 request digest", func(h *harness) Request {
			req := h.l3()
			req.DryRunDigest = testDigest
			return req
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			req := tc.req(h)
			h.mutator.digest = tamperedDigest
			out, err := runRequest(h, req)
			wantErr(t, err, ErrPolicyDenied)
			wantStopped(h, out, domain.StateEscalated)
			if n := h.mutator.count("dryrun"); n != 1 {
				t.Fatalf("dry-runs = %d, want 1", n)
			}
		})
	}
}

func TestRunPolicyDenials(t *testing.T) {
	for _, tc := range []struct {
		name   string
		setup  func(h *harness) Request
		state  domain.IncidentState
		reason domain.ReasonCode
	}{
		{"fleet kill switch", func(h *harness) Request {
			h.policy.SetKillSwitch("fleet", "", domain.KillSwitchFleet)
			return h.l3()
		}, domain.StateEscalated, domain.ReasonKillSwitchActive},
		{"fleet kill switch over an approved ticket", func(h *harness) Request {
			h.policy.SetKillSwitch("fleet", "", domain.KillSwitchFleet)
			return h.l2()
		}, domain.StateEscalated, domain.ReasonKillSwitchActive},
		{"L3 not whitelisted", func(h *harness) Request {
			req := h.l3()
			req.Whitelisted = false
			return req
		}, domain.StateAwaitingApproval, domain.ReasonNotWhitelisted},
		{"cooldown from PROPOSED", func(h *harness) Request {
			h.policy.MarkTargetMutated(testTarget)
			return h.l3()
		}, domain.StateAwaitingApproval, domain.ReasonCooldown},
		{"cooldown from AWAITING_APPROVAL", func(h *harness) Request {
			h.policy.MarkTargetMutated(testTarget)
			return h.l2()
		}, domain.StateEscalated, domain.ReasonCooldown},
		// The lock downgrades L3 to L2, where a bare HumanApproved flag is not a ticket.
		{"locked L3 runbook without a ticket", func(h *harness) Request {
			req := h.l3()
			req.HumanApproved = true
			h.policy.RecordRunbookOutcome(req.Runbook.Metadata.Name, false, true)
			h.policy.RecordRunbookOutcome(req.Runbook.Metadata.Name, false, true)
			if !h.policy.RunbookL3Locked(req.Runbook.Metadata.Name) {
				h.t.Fatal("runbook is not locked")
			}
			return req
		}, domain.StateAwaitingApproval, domain.ReasonApprovalRequired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			out, err := runRequest(h, tc.setup(h))
			wantErr(t, err, ErrPolicyDenied)
			wantReason(t, out, tc.reason)
			wantStopped(h, out, tc.state)
		})
	}
}

func TestRunEscalatesOnLeaseConflict(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if _, err := h.store.AcquireLease(ctx, domain.PlaneHost, testTarget, "someone-else", time.Minute); err != nil {
		t.Fatal(err)
	}
	out, err := runRequest(h, h.l3())
	wantErr(t, err, fsm.ErrLeaseConflict)
	wantReason(t, out, domain.ReasonLockConflict)
	wantFinal(t, out, domain.StateEscalated)
	h.wantPath(domain.StateEscalated)
	h.wantNoWrites()
	if n := h.adapter.probes.Load(); n != 0 {
		t.Fatalf("probes = %d, want none", n)
	}
	if lease, err := h.store.GetLease(ctx, "host:"+testTarget); err != nil || lease.Holder != "someone-else" {
		t.Fatalf("lease = %+v, %v, want it left with its holder", lease, err)
	}
}

func TestRunValidationLeavesIncidentUntouched(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(req *Request)
		want error // optional
	}{
		{name: "nil SymptomCleared", edit: func(r *Request) { r.SymptomCleared = nil }},
		{name: "nil ProbeHealthy", edit: func(r *Request) { r.ProbeHealthy = nil }},
		{name: "nil ComputeMu", edit: func(r *Request) { r.ComputeMu = nil }},
		{name: "empty target", edit: func(r *Request) { r.Action.TargetRef = "" }},
		{name: "rollback kind mismatch", edit: func(r *Request) { r.Action.RollbackKind = domain.RollbackRestoreUnit }},
		{name: "action plane mismatch", edit: func(r *Request) { r.Action.Plane = domain.PlaneK8s }},
		{name: "mutator plane mismatch", edit: func(r *Request) {
			r.Incident.Plane, r.Runbook.Metadata.Plane = domain.PlaneK8s, domain.PlaneK8s
		}},
		{name: "undeclared action", edit: func(r *Request) { r.Action.ActionKind = domain.ActionReclaimAllowlistedFiles }, want: ErrPolicyDenied},
		{name: "autonomy above ceiling", edit: func(r *Request) { r.Runbook.Spec.AutonomyCeiling = domain.AutonomyL2 }, want: ErrPolicyDenied},
		{name: "probe above R0", edit: func(r *Request) { r.ProbeRequest.Risk = domain.RiskR1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			req := h.l3()
			tc.edit(&req)
			before := eventCount(h)
			out, err := runRequest(h, req)
			if err == nil {
				t.Fatalf("outcome = %+v, want an error", out)
			}
			if tc.want != nil {
				wantErr(t, err, tc.want)
			}
			wantUntouched(h, before, domain.StateProposed)
		})
	}
}

// wantUntouched checks that a refused run left no trace anywhere.
func wantUntouched(h *harness, events int, state domain.IncidentState) {
	h.t.Helper()
	if got := eventCount(h); got != events {
		h.t.Fatalf("events = %d, want %d", got, events)
	}
	inc, err := h.store.GetIncident(context.Background(), h.inc.IncidentID)
	if err != nil || inc.State != state {
		h.t.Fatalf("stored state = %s, %v, want %s", inc.State, err, state)
	}
	if calls, probes := mutatorCalls(h), h.adapter.probes.Load(); len(calls) != 0 || probes != 0 {
		h.t.Fatalf("mutator calls = %v, probes = %d, want none", calls, probes)
	}
	h.wantReleased()
}

func TestRunRefusesTerminalIncident(t *testing.T) {
	for _, path := range [][]domain.IncidentState{
		{domain.StateVerifying, domain.StateResolved},
		{domain.StateEscalated},
		{domain.StateExecuting, domain.StateRolledBack},
	} {
		final := path[len(path)-1]
		t.Run(string(final), func(t *testing.T) {
			h := newHarness(t)
			req := h.l3() // still carries the PROPOSED copy of the incident
			for _, to := range path {
				h.move(h.inc.IncidentID, to)
			}
			before := eventCount(h)
			out, err := runRequest(h, req)
			wantErr(t, err, fsm.ErrInvalidTransition)
			wantFinal(t, out, final)
			wantUntouched(h, before, final)
		})
	}
}

// seedStep records the step req would run, as an earlier attempt left it.
func seedStep(h *harness, req Request, state string) string {
	h.t.Helper()
	ctx := context.Background()
	r, err := h.engine.prepare(req)
	if err != nil {
		h.t.Fatal(err)
	}
	a := r.action
	inserted, err := h.store.CreateRunningStep(ctx, domain.StepLedgerRecord{
		StepKey: a.StepKey, IncidentID: a.IncidentID, RunbookID: a.RunbookID,
		StepID: string(a.ActionKind), TargetRef: a.TargetRef, RequestHash: "sha256:earlier",
	})
	if err != nil || !inserted {
		h.t.Fatalf("seed step: inserted=%v, %v", inserted, err)
	}
	if state != "running" {
		if err := h.store.FinishStep(ctx, a.StepKey, state, "{}"); err != nil {
			h.t.Fatal(err)
		}
	}
	return a.StepKey
}

func TestRunReusesSucceededStep(t *testing.T) {
	h := newHarness(t)
	req := h.l3()
	key := seedStep(h, req, "succeeded")
	out, err := runRequest(h, req)
	if err != nil {
		t.Fatal(err)
	}
	if out.StepKey != key {
		t.Fatalf("step key = %s, want %s", out.StepKey, key)
	}
	h.wantNoWrites()
	h.wantPath(domain.StateExecuting, domain.StateVerifying, domain.StateResolved)
	wantFinal(t, out, domain.StateResolved)
	if out.Verification == nil || !out.Verification.Passed || h.slept != 180*time.Second {
		t.Fatalf("verification = %+v after %s, want a pass after 180s", out.Verification, h.slept)
	}
	if got := h.ledger(key); got != "succeeded" {
		t.Fatalf("ledger = %q", got)
	}
	h.wantReleased()
}

func TestRunRefusesUnfinishedOrFailedStep(t *testing.T) {
	for _, tc := range []struct {
		prior, after string
		ambiguous    bool
	}{
		{prior: "running", after: "ambiguous", ambiguous: true},
		{prior: "failed", after: "failed"},
	} {
		t.Run(tc.prior, func(t *testing.T) {
			h := newHarness(t)
			req := h.l3()
			key := seedStep(h, req, tc.prior)
			out, err := runRequest(h, req)
			if err == nil || errors.Is(err, ErrAmbiguous) != tc.ambiguous || out.Ambiguous != tc.ambiguous {
				t.Fatalf("error = %v, Ambiguous = %v, want ambiguous = %v", err, out.Ambiguous, tc.ambiguous)
			}
			h.wantNoWrites()
			h.wantPath(domain.StateEscalated)
			wantFinal(t, out, domain.StateEscalated)
			if got := h.ledger(key); got != tc.after {
				t.Fatalf("ledger = %q, want %q", got, tc.after)
			}
			h.wantReleased()
		})
	}
}

func baseAction() domain.ActionRequest {
	return domain.ActionRequest{
		IncidentID: "inc-1", RunbookID: "rb", RunbookVersion: "1.0.0", TargetRef: testTarget,
		Params: map[string]string{"unit": "a.service"},
	}
}

func TestStepKeyIgnoresMapOrder(t *testing.T) {
	const n = 32
	up, down := baseAction(), baseAction()
	up.Params, down.Params = map[string]string{}, map[string]string{}
	for i := range n {
		up.Params[fmt.Sprint("k", i)] = fmt.Sprint("v", i)
		down.Params[fmt.Sprint("k", n-1-i)] = fmt.Sprint("v", n-1-i)
	}
	want := stepKey(up)
	for range 50 {
		if got := stepKey(down); got != want {
			t.Fatalf("step key = %s, want %s", got, want)
		}
	}
}

func TestStepKeySeparatesPlans(t *testing.T) {
	seen := map[string]string{stepKey(baseAction()): "base"}
	for _, tc := range []struct {
		name string
		edit func(a *domain.ActionRequest)
	}{
		{"param value", func(a *domain.ActionRequest) { a.Params["unit"] = "b.service" }},
		{"param name", func(a *domain.ActionRequest) { a.Params = map[string]string{"service": "a.service"} }},
		{"extra param", func(a *domain.ActionRequest) { a.Params["mode"] = "fast" }},
		{"no params", func(a *domain.ActionRequest) { a.Params = nil }},
		{"target", func(a *domain.ActionRequest) { a.TargetRef = "linux-node-b" }},
		{"incident", func(a *domain.ActionRequest) { a.IncidentID = "inc-2" }},
	} {
		a := baseAction()
		tc.edit(&a)
		key := stepKey(a)
		if other, dup := seen[key]; dup {
			t.Errorf("%s has the same step key as %s", tc.name, other)
		}
		seen[key] = tc.name
	}
}

const (
	testLeaseKey = "host:" + testTarget
	fastRenew    = 2 * time.Millisecond
	patience     = 5 * time.Second // far below the 90s lease, so expiry cannot satisfy a wait
)

var errWrite = errors.New("write failed")

// snapshotMutator runs hook inside Snapshot, which fakeMutator cannot intercept.
type snapshotMutator struct {
	*fakeMutator
	hook func(context.Context) error
}

func (m snapshotMutator) Snapshot(ctx context.Context, req domain.ActionRequest) (domain.StateSnapshot, error) {
	if err := m.hook(ctx); err != nil {
		return domain.StateSnapshot{}, err
	}
	return m.fakeMutator.Snapshot(ctx, req)
}

func awaitCancel(ctx context.Context, t *testing.T) {
	t.Helper()
	select {
	case <-ctx.Done():
	case <-time.After(patience):
		t.Error("ctx was not cancelled after the lease was lost")
	}
}

// loseLease fails every renewal, waits for the engine to notice, then answers.
func loseLease(h *harness, receipt domain.StepReceipt, err error) write {
	return func(ctx context.Context, _ domain.ActionRequest) (domain.StepReceipt, error) {
		h.store.failRenew.Store(true)
		awaitCancel(ctx, h.t)
		return receipt, err
	}
}

func returning(receipt domain.StepReceipt, err error) write {
	return func(context.Context, domain.ActionRequest) (domain.StepReceipt, error) { return receipt, err }
}

// rollbackUnderLease checks the fence against the live lease, then succeeds.
func rollbackUnderLease(h *harness) write {
	return func(ctx context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
		lease, err := h.store.GetLease(ctx, testLeaseKey)
		if err != nil {
			h.t.Errorf("no lease during rollback: %v", err)
		}
		if req.FencingToken <= 0 || req.FencingToken != lease.FencingToken {
			h.t.Errorf("rollback token = %d, lease token = %d", req.FencingToken, lease.FencingToken)
		}
		if !req.LeaseExpiresAt.After(time.Now()) {
			h.t.Errorf("rollback LeaseExpiresAt = %s is not in the future", req.LeaseExpiresAt)
		}
		return domain.StepReceipt{Succeeded: true}, nil
	}
}

// failFrom is faulty at probe 1, healthy until probe n, and bad from then on.
func failFrom(n int, bad sample) func(int) sample {
	return func(i int) sample {
		switch {
		case i == 1:
			return faulty
		case i < n:
			return healthy
		default:
			return bad
		}
	}
}

func advanceClock(h *harness, d time.Duration) {
	h.clockMu.Lock()
	defer h.clockMu.Unlock()
	h.now = h.now.Add(d)
}

// nextIncident points the harness at a fresh incident on the same target.
func nextIncident(h *harness, dedup string) {
	h.t.Helper()
	h.inc = h.newIncident(dedup)
	h.adapter.probes.Store(0)
}

func lastEvent(h *harness) domain.IncidentEvent {
	h.t.Helper()
	events, err := h.store.ListEvents(context.Background(), h.inc.IncidentID)
	if err != nil || len(events) == 0 {
		h.t.Fatalf("events = %v, %v", events, err)
	}
	return events[len(events)-1]
}

func wantEnd(h *harness, out Outcome, state domain.IncidentState, reason domain.ReasonCode) {
	h.t.Helper()
	inc, err := h.store.GetIncident(context.Background(), h.inc.IncidentID)
	if err != nil {
		h.t.Fatal(err)
	}
	if out.FinalState != state || inc.State != state {
		h.t.Fatalf("final state = %s, persisted = %s, want %s", out.FinalState, inc.State, state)
	}
	if ev := lastEvent(h); ev.ToState != state || !slices.Contains(ev.ReasonCodes, reason) {
		h.t.Fatalf("last event = %s %v, want %s with %s", ev.ToState, ev.ReasonCodes, state, reason)
	}
}

func wantLedger(h *harness, key, want string) {
	h.t.Helper()
	if got := h.ledger(key); got != want {
		h.t.Fatalf("ledger[%s] = %q, want %q", key, got, want)
	}
}

func wantCalls(h *harness, name string, want int) {
	h.t.Helper()
	if got := h.mutator.count(name); got != want {
		h.t.Fatalf("%s calls = %d, want %d", name, got, want)
	}
}

func wantProbes(h *harness, want int64) {
	h.t.Helper()
	if got := h.adapter.probes.Load(); got != want {
		h.t.Fatalf("probes = %d, want %d", got, want)
	}
}

func wantLeaseLost(h *harness, out Outcome, err error) {
	h.t.Helper()
	if !errors.Is(err, ErrAmbiguous) || !errors.Is(err, fsm.ErrLeaseLost) {
		h.t.Fatalf("err = %v, want ErrAmbiguous and ErrLeaseLost", err)
	}
	if !out.Ambiguous || out.RolledBack {
		h.t.Fatalf("ambiguous = %v, rolled back = %v", out.Ambiguous, out.RolledBack)
	}
	wantEnd(h, out, domain.StateEscalated, domain.ReasonLockConflict)
}

func wantRolledBack(h *harness, out Outcome, err error, reason domain.ReasonCode) {
	h.t.Helper()
	if err != nil {
		h.t.Fatalf("err = %v, want nil", err)
	}
	if !out.RolledBack || out.Ambiguous || out.Rollback == nil || !out.Rollback.Succeeded {
		h.t.Fatalf("outcome = %+v", out)
	}
	wantEnd(h, out, domain.StateRolledBack, reason)
	wantCalls(h, "rollback", 1)
	wantLedger(h, out.StepKey+":rollback", "succeeded")
	h.wantReleased()
}

func TestRunLeaseLostDuringExecute(t *testing.T) {
	const rival = "hub-rival/exec"
	tests := []struct {
		name string
		hook func(*harness) write
	}{
		{"renewal fails", func(h *harness) write {
			return loseLease(h, domain.StepReceipt{}, context.Canceled)
		}},
		{"write ignores cancellation and succeeds", func(h *harness) write {
			return loseLease(h, domain.StepReceipt{Succeeded: true}, nil)
		}},
		{"lease is stolen", func(h *harness) write {
			return func(ctx context.Context, _ domain.ActionRequest) (domain.StepReceipt, error) {
				lease, err := h.store.GetLease(ctx, testLeaseKey)
				if err != nil {
					h.t.Errorf("get lease: %v", err)
				}
				// The write ctx may end at any moment from here on.
				free := context.WithoutCancel(ctx)
				if err := h.store.Store.ReleaseLease(free, testLeaseKey, lease.Holder, lease.FencingToken); err != nil {
					h.t.Errorf("release: %v", err)
				}
				if _, err := h.store.AcquireLease(free, domain.PlaneHost, testTarget, rival, time.Minute); err != nil {
					h.t.Errorf("rival acquire: %v", err)
				}
				awaitCancel(ctx, h.t)
				return domain.StepReceipt{}, ctx.Err()
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			h.mutator.execute = tt.hook(h)
			out, err := h.newEngine(Config{LeaseRenewInterval: fastRenew}).Run(context.Background(), h.l3())
			wantLeaseLost(h, out, err)
			h.wantPath(domain.StateExecuting, domain.StateEscalated)
			wantLedger(h, out.StepKey, "ambiguous")
			wantCalls(h, "execute", 1)
			wantCalls(h, "rollback", 0)
			wantProbes(h, 1)
			if out.Verification != nil {
				t.Fatalf("verification = %+v, want none", out.Verification)
			}
			if !h.store.failRenew.Load() {
				if lease, err := h.store.GetLease(context.Background(), testLeaseKey); err != nil || lease.Holder != rival {
					t.Fatalf("rival lease = %+v, %v", lease, err)
				}
			}
		})
	}
}

func TestRunLeaseLostDuringVerification(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*harness) *Engine
	}{
		{"renewer notices during a sleep", func(h *harness) *Engine {
			e := h.newEngine(Config{LeaseRenewInterval: fastRenew})
			sleeps := 0
			e.cfg.Sleep = func(ctx context.Context, d time.Duration) error {
				if sleeps++; sleeps == 3 {
					h.store.failRenew.Store(true)
					awaitCancel(ctx, h.t)
				}
				return h.sleep(ctx, d)
			}
			return e
		}},
		{"sync confirm before rollback notices", func(h *harness) *Engine {
			h.adapter.next = func(n int) sample {
				switch n {
				case 1:
					return faulty
				case 2:
					return healthy
				}
				h.store.failRenew.Store(true)
				return faulty
			}
			return h.engine
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			out, err := tt.setup(h).Run(context.Background(), h.l3())
			wantLeaseLost(h, out, err)
			h.wantPath(domain.StateExecuting, domain.StateVerifying, domain.StateEscalated)
			wantCalls(h, "rollback", 0)
			wantLedger(h, out.StepKey, "ambiguous")
			wantLedger(h, out.StepKey+":rollback", "")
		})
	}
}

func TestRunLeaseLostDuringRollback(t *testing.T) {
	tests := []struct {
		name    string
		receipt domain.StepReceipt
		err     error
	}{
		{"rollback is cancelled", domain.StepReceipt{}, context.Canceled},
		{"rollback ignores cancellation and succeeds", domain.StepReceipt{Succeeded: true}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			h.adapter.next = failFrom(2, faulty)
			h.mutator.rollback = loseLease(h, tt.receipt, tt.err)
			out, err := h.newEngine(Config{LeaseRenewInterval: fastRenew}).Run(context.Background(), h.l3())
			wantLeaseLost(h, out, err)
			h.wantPath(domain.StateExecuting, domain.StateVerifying, domain.StateEscalated)
			wantCalls(h, "rollback", 1)
			wantLedger(h, out.StepKey, "succeeded")
			wantLedger(h, out.StepKey+":rollback", "ambiguous")
		})
	}
}

func TestRunLeaseLostBeforeWrite(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*harness) *Engine
	}{
		{"at the first probe", func(h *harness) *Engine {
			h.adapter.next = func(int) sample {
				h.store.failRenew.Store(true)
				return faulty
			}
			return h.engine
		}},
		{"during the snapshot", func(h *harness) *Engine {
			e := h.newEngine(Config{LeaseRenewInterval: fastRenew})
			e.deps.Mutator = snapshotMutator{h.mutator, func(ctx context.Context) error {
				h.store.failRenew.Store(true)
				awaitCancel(ctx, h.t)
				return ctx.Err()
			}}
			return e
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			out, err := tt.setup(h).Run(context.Background(), h.l3())
			if !errors.Is(err, fsm.ErrLeaseLost) || errors.Is(err, ErrAmbiguous) {
				t.Fatalf("err = %v, want ErrLeaseLost without ErrAmbiguous", err)
			}
			if out.Ambiguous {
				t.Fatal("a run that wrote nothing is ambiguous")
			}
			h.wantNoWrites()
			wantEnd(h, out, domain.StateEscalated, domain.ReasonLockConflict)
			h.wantPath(domain.StateEscalated)
			wantLedger(h, out.StepKey, "")
		})
	}
}

func TestRunVerificationFailureRollsBack(t *testing.T) {
	const failAt = 4
	tests := []struct {
		name   string
		bad    sample
		reason domain.ReasonCode
	}{
		{"symptom returns", sample{healthy: true}, domain.ReasonInconclusive},
		{"probe unhealthy", sample{cleared: true}, domain.ReasonInconclusive},
		{"severity regressed", sample{cleared: true, healthy: true, mu: 1.5}, domain.ReasonInconclusive},
		{"severity missing", sample{cleared: true, healthy: true, noMu: true}, domain.ReasonMissingVerifyProbe},
		{"probe error", sample{cleared: true, healthy: true, err: errors.New("ssh timeout")}, domain.ReasonMissingVerifyProbe},
		{"probe truncated", sample{cleared: true, healthy: true, truncated: true}, domain.ReasonMissingVerifyProbe},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			h.adapter.next = failFrom(failAt, tt.bad)
			h.mutator.rollback = rollbackUnderLease(h)
			out, err := h.engine.Run(context.Background(), h.l3())
			wantRolledBack(h, out, err, tt.reason)
			h.wantPath(domain.StateExecuting, domain.StateVerifying, domain.StateRolledBack)
			wantProbes(h, failAt)
			if want := (failAt - 1) * 5 * time.Second; h.slept != want {
				t.Fatalf("slept %s, want %s", h.slept, want)
			}
			if out.Verification == nil || out.Verification.Passed {
				t.Fatalf("verification = %+v, want a failure", out.Verification)
			}
			wantLedger(h, out.StepKey, "succeeded")

			req := h.mutator.request("rollback")
			if req.StepKey != out.StepKey+":rollback" || req.RollbackKind != domain.RollbackStopUnit {
				t.Fatalf("rollback request = %+v", req)
			}
			if req.Snapshot == nil || req.Snapshot.MuPre != faulty.mu || req.Snapshot.Fields["activeState"] != "inactive" {
				t.Fatalf("rollback snapshot = %+v", req.Snapshot)
			}
		})
	}
}

func TestRunRollsBackUnderKillSwitch(t *testing.T) {
	tests := []struct {
		name    string
		receipt domain.StepReceipt
		path    []domain.IncidentState
	}{
		{"verification fails", domain.StepReceipt{Succeeded: true},
			[]domain.IncidentState{domain.StateExecuting, domain.StateVerifying, domain.StateRolledBack}},
		{"write fails", domain.StepReceipt{},
			[]domain.IncidentState{domain.StateExecuting, domain.StateRolledBack}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			h.adapter.next = failFrom(2, faulty)
			h.mutator.execute = func(context.Context, domain.ActionRequest) (domain.StepReceipt, error) {
				h.policy.SetKillSwitch("fleet", "", domain.KillSwitchFleet)
				return tt.receipt, nil
			}
			h.mutator.rollback = rollbackUnderLease(h)
			out, err := h.engine.Run(context.Background(), h.l3())
			wantRolledBack(h, out, err, domain.ReasonInconclusive)
			h.wantPath(tt.path...)
		})
	}
}

func TestRunExecuteFailureRollsBack(t *testing.T) {
	tests := []struct {
		name    string
		receipt domain.StepReceipt
		err     error
		ledger  string
	}{
		{"not succeeded", domain.StepReceipt{Summary: "unit still inactive"}, nil, "failed"},
		{"ambiguous error", domain.StepReceipt{Ambiguous: true}, errWrite, "ambiguous"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			h.mutator.execute = returning(tt.receipt, tt.err)
			h.mutator.rollback = rollbackUnderLease(h)
			out, err := h.engine.Run(context.Background(), h.l3())
			wantRolledBack(h, out, err, domain.ReasonInconclusive)
			h.wantPath(domain.StateExecuting, domain.StateRolledBack)
			wantLedger(h, out.StepKey, tt.ledger)
			wantProbes(h, 1)
		})
	}
}

func TestRunIrreversibleVerificationFailureEscalates(t *testing.T) {
	h := newHarness(t)
	h.adapter.next = failFrom(3, faulty)
	out, err := h.engine.Run(context.Background(), h.irreversible())
	if err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if out.RolledBack || out.Ambiguous {
		t.Fatalf("outcome = %+v", out)
	}
	wantEnd(h, out, domain.StateEscalated, domain.ReasonMissingRollback)
	h.wantPath(domain.StateExecuting, domain.StateVerifying, domain.StateEscalated)
	wantCalls(h, "rollback", 0)
	wantLedger(h, out.StepKey, "succeeded")
	h.wantReleased()
}

func TestRunIrreversibleAmbiguousWriteEscalates(t *testing.T) {
	tests := []struct {
		name    string
		receipt domain.StepReceipt
		err     error
	}{
		{"no error", domain.StepReceipt{Ambiguous: true}, nil},
		{"with error", domain.StepReceipt{Ambiguous: true}, errWrite},
		{"claims success", domain.StepReceipt{Ambiguous: true, Succeeded: true}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			h.mutator.execute = returning(tt.receipt, tt.err)
			out, err := h.engine.Run(context.Background(), h.irreversible())
			if !errors.Is(err, ErrAmbiguous) || !out.Ambiguous || out.RolledBack {
				t.Fatalf("err = %v, outcome = %+v", err, out)
			}
			wantEnd(h, out, domain.StateEscalated, domain.ReasonMissingRollback)
			h.wantPath(domain.StateExecuting, domain.StateEscalated)
			wantCalls(h, "rollback", 0)
			wantLedger(h, out.StepKey, "ambiguous")
			h.wantReleased()
		})
	}
}

func TestRunRollbackFailureEscalates(t *testing.T) {
	tests := []struct {
		name string
		err  error
	}{
		{"error", errWrite},
		{"not succeeded", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			h.adapter.next = failFrom(3, faulty)
			h.mutator.rollback = returning(domain.StepReceipt{}, tt.err)
			out, err := h.engine.Run(context.Background(), h.l3())
			if err != nil {
				t.Fatalf("err = %v, want nil", err)
			}
			if out.RolledBack || out.Rollback == nil || out.Rollback.Succeeded {
				t.Fatalf("outcome = %+v", out)
			}
			wantEnd(h, out, domain.StateEscalated, domain.ReasonInconclusive)
			h.wantPath(domain.StateExecuting, domain.StateVerifying, domain.StateEscalated)
			wantCalls(h, "rollback", 1)
			wantLedger(h, out.StepKey+":rollback", "failed")
			h.wantReleased()
		})
	}
}

func TestRunCallerCancelled(t *testing.T) {
	inExecute := []domain.IncidentState{domain.StateExecuting, domain.StateEscalated}
	inWindow := []domain.IncidentState{domain.StateExecuting, domain.StateVerifying, domain.StateEscalated}
	cancelAt3 := func(h *harness, cancel context.CancelFunc, s sample) {
		h.adapter.next = func(n int) sample {
			switch n {
			case 1:
				return faulty
			case 2:
				return healthy
			}
			cancel()
			return s
		}
	}
	tests := []struct {
		name   string
		setup  func(*harness, context.CancelFunc)
		path   []domain.IncidentState
		ledger string
	}{
		{"during execute", func(h *harness, cancel context.CancelFunc) {
			h.mutator.execute = func(ctx context.Context, _ domain.ActionRequest) (domain.StepReceipt, error) {
				cancel()
				return domain.StepReceipt{}, ctx.Err()
			}
		}, inExecute, "ambiguous"},
		{"during execute that still succeeds", func(h *harness, cancel context.CancelFunc) {
			h.mutator.execute = func(context.Context, domain.ActionRequest) (domain.StepReceipt, error) {
				cancel()
				return domain.StepReceipt{Succeeded: true}, nil
			}
		}, inExecute, "ambiguous"},
		{"during the window", func(h *harness, cancel context.CancelFunc) {
			cancelAt3(h, cancel, healthy)
		}, inWindow, "ambiguous"},
		{"during the window with a failing sample", func(h *harness, cancel context.CancelFunc) {
			cancelAt3(h, cancel, faulty)
		}, inWindow, "ambiguous"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			tt.setup(h, cancel)
			out, err := h.engine.Run(ctx, h.l3())
			if !errors.Is(err, ErrAmbiguous) || !errors.Is(err, context.Canceled) || errors.Is(err, fsm.ErrLeaseLost) {
				t.Fatalf("err = %v, want ErrAmbiguous and context.Canceled only", err)
			}
			if !out.Ambiguous || out.RolledBack {
				t.Fatalf("outcome = %+v", out)
			}
			wantEnd(h, out, domain.StateEscalated, domain.ReasonInconclusive)
			h.wantPath(tt.path...)
			wantCalls(h, "rollback", 0)
			wantLedger(h, out.StepKey, tt.ledger)
			h.wantReleased()
		})
	}
}

func TestRunSuccessStartsCooldown(t *testing.T) {
	h := newHarness(t)
	if _, err := h.engine.Run(context.Background(), h.l3()); err != nil {
		t.Fatal(err)
	}

	nextIncident(h, "dedup-2")
	out, err := h.engine.Run(context.Background(), h.l3())
	if !errors.Is(err, ErrPolicyDenied) || !hasReason(out.Decision, domain.ReasonCooldown) {
		t.Fatalf("err = %v, decision = %+v, want a cooldown denial", err, out.Decision)
	}
	wantEnd(h, out, domain.StateAwaitingApproval, domain.ReasonCooldown)
	wantCalls(h, "execute", 1)
	h.wantReleased()

	advanceClock(h, time.Hour)
	nextIncident(h, "dedup-3")
	if out, err := h.engine.Run(context.Background(), h.l3()); err != nil || out.FinalState != domain.StateResolved {
		t.Fatalf("after the cooldown: %s, %v", out.FinalState, err)
	}
	wantCalls(h, "execute", 2)
}

func TestRunRepeatedRollbacksLockRunbook(t *testing.T) {
	h := newHarness(t)
	h.adapter.next = failFrom(2, faulty)
	runbookID := h.l3().Runbook.Metadata.Name
	for i, dedup := range []string{"dedup-2", "dedup-3"} {
		if h.policy.RunbookL3Locked(runbookID) {
			t.Fatalf("runbook locked after %d failed runs", i)
		}
		nextIncident(h, dedup)
		out, err := h.engine.Run(context.Background(), h.l3())
		if err != nil || out.FinalState != domain.StateRolledBack {
			t.Fatalf("run %d: %s, %v", i+1, out.FinalState, err)
		}
		advanceClock(h, 2*time.Hour) // past the cooldown and the breaker window
	}
	if !h.policy.RunbookL3Locked(runbookID) {
		t.Fatal("two rolled-back runs did not lock the runbook")
	}

	nextIncident(h, "dedup-4")
	out, err := h.engine.Run(context.Background(), h.l3())
	if !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("err = %v, want ErrPolicyDenied", err)
	}
	wantEnd(h, out, domain.StateAwaitingApproval, domain.ReasonApprovalRequired)
	wantCalls(h, "execute", 2)
}

// recycle is an approved L2 process recycle, an R2 action with a rollback.
func recycle(h *harness) Request {
	req := h.l2()
	req.Runbook.Spec.AutonomyCeiling = domain.AutonomyL2
	req.Runbook.Spec.Risk = domain.RiskR2
	req.Runbook.Spec.Rollback.Kind = domain.RollbackStopProcess
	req.Runbook.Spec.Actions[0].Kind = domain.ActionRecycleProcess
	req.Action.ActionKind = domain.ActionRecycleProcess
	ticket := h.store.tickets[testTicket]
	ticket.ActionKind = domain.ActionRecycleProcess
	h.store.tickets[testTicket] = ticket
	return req
}

func TestRunStabilityWindowLength(t *testing.T) {
	tests := []struct {
		name    string
		request func(*harness) Request
		gate    int
		want    time.Duration
	}{
		{"R2 default", recycle, 0, 300 * time.Second},
		{"R2 lengthened", recycle, 600, 600 * time.Second},
		{"R1 lengthened", (*harness).l3, 600, 600 * time.Second},
		{"R1 not shortened", (*harness).l3, 60, 180 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			req := tt.request(h)
			req.Runbook.Spec.Gates.VerifyStableWindowSeconds = tt.gate
			out, err := h.engine.Run(context.Background(), req)
			if err != nil || out.FinalState != domain.StateResolved {
				t.Fatalf("%s, %v", out.FinalState, err)
			}
			if h.slept != tt.want {
				t.Fatalf("stability window = %s, want %s", h.slept, tt.want)
			}
			wantProbes(h, 1+int64(tt.want/(5*time.Second)))
		})
	}
}

func TestRunRejectsConcurrentRunOfSameIncident(t *testing.T) {
	type result struct {
		out Outcome
		err error
	}
	h := newHarness(t)
	started, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	h.mutator.execute = func(context.Context, domain.ActionRequest) (domain.StepReceipt, error) {
		close(started)
		<-release
		return domain.StepReceipt{Succeeded: true}, nil
	}
	req := h.l3()
	run := func() <-chan result {
		done := make(chan result, 1)
		go func() {
			out, err := h.engine.Run(context.Background(), req)
			done <- result{out, err}
		}()
		return done
	}

	first := run()
	select {
	case <-started:
	case got := <-first:
		t.Fatalf("first run ended early: %+v", got)
	case <-time.After(patience):
		t.Fatal("first run never reached Execute")
	}

	select {
	case got := <-run():
		if got.err == nil || got.out.Ambiguous || got.out.Receipt != nil {
			t.Fatalf("second run = %+v, want a plain rejection", got)
		}
	case <-time.After(patience):
		t.Fatal("second run blocked behind the first")
	}
	h.wantPath(domain.StateExecuting)

	unblock()
	select {
	case got := <-first:
		if got.err != nil || got.out.FinalState != domain.StateResolved {
			t.Fatalf("first run = %s, %v", got.out.FinalState, got.err)
		}
	case <-time.After(patience):
		t.Fatal("first run never finished")
	}
	h.wantPath(domain.StateExecuting, domain.StateVerifying, domain.StateResolved)
	wantCalls(h, "execute", 1)
	wantCalls(h, "rollback", 0)
	h.wantReleased()
}

func TestRunRenewsLeaseDuringLongExecute(t *testing.T) {
	h := newHarness(t)
	h.mutator.execute = func(ctx context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
		// Outlive the lease term the write started with.
		select {
		case <-ctx.Done():
			return domain.StepReceipt{}, ctx.Err()
		case <-time.After(time.Until(req.LeaseExpiresAt) + 50*time.Millisecond):
			return domain.StepReceipt{Succeeded: true}, nil
		}
	}
	// A 60ms lease is lost for real when a loaded machine stalls the renewer that long.
	e := h.newEngine(Config{LeaseDuration: 300 * time.Millisecond, LeaseRenewInterval: 10 * time.Millisecond})
	out, err := e.Run(context.Background(), h.l3())
	if err != nil || out.FinalState != domain.StateResolved {
		t.Fatalf("%s, %v", out.FinalState, err)
	}
	wantLedger(h, out.StepKey, "succeeded")
	h.wantReleased()
}

// journaledAction is the request Run journals for the harness unit restart on target.
func journaledAction(h *harness, inc domain.Incident, target string) domain.ActionRequest {
	h.t.Helper()
	req := h.l3()
	a := req.Action
	a.IncidentID, a.TargetRef, a.HubID = inc.IncidentID, target, "hub-test"
	a.RunbookID, a.RunbookVersion = req.Runbook.Metadata.Name, req.Runbook.Metadata.Version
	a.Plane, a.Risk, a.RollbackKind = domain.PlaneHost, domain.RiskR1, domain.RollbackStopUnit
	a.FencingToken = 1
	a.Snapshot = &domain.StateSnapshot{TargetRef: target, MuPre: 1, Fields: map[string]string{"activeState": "inactive"}}
	a.StepKey = stepKey(a)
	return a
}

func seedRunningRow(t *testing.T, s engineStore, a domain.ActionRequest, stepID string) {
	t.Helper()
	inserted, err := s.CreateRunningStep(context.Background(), domain.StepLedgerRecord{
		StepKey: a.StepKey, IncidentID: a.IncidentID, RunbookID: a.RunbookID, StepID: stepID,
		TargetRef: a.TargetRef, FencingToken: a.FencingToken, RequestHash: "sha256:request",
	})
	if err != nil || !inserted {
		t.Fatalf("seed step: inserted=%v err=%v", inserted, err)
	}
}

func seedExecutingEvent(t *testing.T, s engineStore, a domain.ActionRequest) {
	t.Helper()
	if _, err := s.Transition(context.Background(), a.IncidentID, domain.StateExecuting, "test", "", "", nil, "", map[string]any{"request": a}); err != nil {
		t.Fatal(err)
	}
}

// crashInExecute leaves behind what Run has persisted when the process dies inside Execute.
func crashInExecute(t *testing.T, s engineStore, a domain.ActionRequest) {
	t.Helper()
	seedRunningRow(t, s, a, string(a.ActionKind))
	seedExecutingEvent(t, s, a)
}

func wantSettled(h *harness, want int) {
	h.t.Helper()
	n, err := h.engine.ReconcileInterrupted(context.Background())
	if err != nil || n != want {
		h.t.Fatalf("ReconcileInterrupted = %d, %v, want %d, nil", n, err, want)
	}
}

func wantState(t *testing.T, s engineStore, id string, want domain.IncidentState) {
	t.Helper()
	inc, err := s.GetIncident(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if inc.State != want {
		t.Fatalf("incident state = %s, want %s", inc.State, want)
	}
}

// wantRow checks a step's ledger state and that its receipt agrees with it.
func wantRow(t *testing.T, s engineStore, key, want string) {
	t.Helper()
	rec, err := s.GetStep(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	if rec.LedgerState != want {
		t.Fatalf("ledger = %q, want %q", rec.LedgerState, want)
	}
	if want == "running" {
		return
	}
	var receipt domain.StepReceipt
	if err := json.Unmarshal([]byte(rec.ReceiptJSON), &receipt); err != nil {
		t.Fatalf("receipt %q: %v", rec.ReceiptJSON, err)
	}
	if receipt.StepKey != key || receipt.CompletedAt.IsZero() ||
		receipt.Succeeded != (want == "succeeded") || receipt.Ambiguous != (want == "ambiguous") {
		t.Fatalf("receipt of a %s step = %+v", want, receipt)
	}
}

func leaseOf(t *testing.T, s engineStore, target string) fsm.Lease {
	t.Helper()
	lease, err := s.GetLease(context.Background(), "host:"+target)
	if err != nil {
		t.Fatal(err)
	}
	return lease
}

func openStore(t *testing.T, path string) *fsm.Store {
	t.Helper()
	s, err := fsm.Open(path, "hub-test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// finishFails rejects FinishStep for one step key.
type finishFails struct {
	*testStore
	key string
	err error
}

func (s *finishFails) FinishStep(ctx context.Context, key, state, receipt string) error {
	if key == s.key {
		return s.err
	}
	return s.testStore.FinishStep(ctx, key, state, receipt)
}

func TestReconcileConvergedStillEscalates(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	oldToken, err := h.store.AcquireLease(ctx, domain.PlaneHost, testTarget, "dead-run", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.ReleaseLease(ctx, "host:"+testTarget, "dead-run", oldToken); err != nil {
		t.Fatal(err)
	}
	a := journaledAction(h, h.inc, testTarget)
	a.FencingToken = oldToken
	crashInExecute(t, h.store, a)

	wantSettled(h, 1)

	if n := h.mutator.count("reconcile"); n != 1 {
		t.Fatalf("reconcile calls = %d, want 1", n)
	}
	got := h.mutator.request("reconcile")
	if got.FencingToken <= oldToken {
		t.Fatalf("fencing token = %d, want a fresh one above %d", got.FencingToken, oldToken)
	}
	if !got.LeaseExpiresAt.After(time.Now()) {
		t.Fatalf("lease expiry = %s, want the future", got.LeaseExpiresAt)
	}
	got.FencingToken, got.LeaseExpiresAt = a.FencingToken, a.LeaseExpiresAt
	if !reflect.DeepEqual(got, a) {
		t.Fatalf("reconciled request = %+v, want the journaled %+v", got, a)
	}
	wantRow(t, h.store, a.StepKey, "succeeded")
	// Converged is not verified: nobody watched the stability window.
	h.wantPath(domain.StateEscalated)
	if ev := lastEvent(h); !slices.Contains(ev.ReasonCodes, domain.ReasonMissingVerifyProbe) {
		t.Fatalf("reasons = %v, want MISSING_VERIFY_PROBE", ev.ReasonCodes)
	}
	h.wantNoWrites()
	h.wantReleased()
}

func TestReconcileUnprovenStepEscalates(t *testing.T) {
	for name, hook := range map[string]write{
		"not converged":           returning(domain.StepReceipt{Summary: "unit inactive"}, nil),
		"reconcile error":         returning(domain.StepReceipt{Succeeded: true}, errors.New("ssh: connection reset")),
		"succeeded but ambiguous": returning(domain.StepReceipt{Succeeded: true, Ambiguous: true}, nil),
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.mutator.reconcile = hook
			a := journaledAction(h, h.inc, testTarget)
			crashInExecute(t, h.store, a)

			wantSettled(h, 1)

			wantRow(t, h.store, a.StepKey, "ambiguous")
			h.wantPath(domain.StateEscalated)
			inc, err := h.store.GetIncident(context.Background(), a.IncidentID)
			if err != nil || inc.DispatchTarget != domain.DispatchHumanTicket {
				t.Fatalf("dispatch = %q, %v, want a human ticket", inc.DispatchTarget, err)
			}
			h.wantNoWrites()
			h.wantReleased()
		})
	}
}

func TestReconcileWithoutJournaledRequestUsesLedgerColumns(t *testing.T) {
	for name, seed := range map[string]func(*testing.T, *harness, domain.ActionRequest){
		"died before the EXECUTING event": func(*testing.T, *harness, domain.ActionRequest) {},
		"event carries no request": func(_ *testing.T, h *harness, a domain.ActionRequest) {
			h.move(a.IncidentID, domain.StateExecuting)
		},
		"event journals another step": func(t *testing.T, h *harness, a domain.ActionRequest) {
			a.StepKey = "another-step"
			seedExecutingEvent(t, h.store, a)
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.mutator.reconcile = returning(domain.StepReceipt{}, errors.New("unit param is required"))
			a := journaledAction(h, h.inc, testTarget)
			seedRunningRow(t, h.store, a, string(a.ActionKind))
			seed(t, h, a)

			wantSettled(h, 1)

			if n := h.mutator.count("reconcile"); n != 1 {
				t.Fatalf("reconcile calls = %d, want 1", n)
			}
			got := h.mutator.request("reconcile")
			if got.FencingToken <= 0 {
				t.Fatalf("fencing token = %d, want positive", got.FencingToken)
			}
			got.FencingToken, got.LeaseExpiresAt = 0, time.Time{}
			want := domain.ActionRequest{
				StepKey: a.StepKey, IncidentID: a.IncidentID, RunbookID: a.RunbookID, Plane: domain.PlaneHost,
				TargetRef: testTarget, ActionKind: domain.ActionRestartAllowlistedUnit, HubID: "hub-test",
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("reconciled request = %+v, want ledger columns only %+v", got, want)
			}
			wantRow(t, h.store, a.StepKey, "ambiguous")
			h.wantPath(domain.StateEscalated)
			h.wantNoWrites()
			h.wantReleased()
		})
	}
}

func TestReconcileInterruptedRollbackEscalates(t *testing.T) {
	for _, from := range []domain.IncidentState{domain.StateExecuting, domain.StateVerifying} {
		t.Run(string(from), func(t *testing.T) {
			h := newHarness(t)
			a := journaledAction(h, h.inc, testTarget)
			crashInExecute(t, h.store, a)
			if err := h.store.FinishStep(context.Background(), a.StepKey, "failed", "{}"); err != nil {
				t.Fatal(err)
			}
			if from != domain.StateExecuting {
				h.move(a.IncidentID, from)
			}
			rollback := a
			rollback.StepKey += ":rollback"
			seedRunningRow(t, h.store, rollback, string(a.RollbackKind))

			wantSettled(h, 1)

			if n := h.mutator.count("reconcile"); n != 0 {
				t.Fatalf("reconcile calls = %d, want 0", n)
			}
			wantRow(t, h.store, rollback.StepKey, "ambiguous")
			if got := h.ledger(a.StepKey); got != "failed" {
				t.Fatalf("forward step = %q, want it unchanged", got)
			}
			h.wantPath(domain.StateEscalated)
			h.wantNoWrites()
			h.wantReleased()
		})
	}
}

func TestReconcileLeavesLiveLeaseHolderAlone(t *testing.T) {
	h := newHarness(t)
	a := journaledAction(h, h.inc, testTarget)
	crashInExecute(t, h.store, a)
	if _, err := h.store.AcquireLease(context.Background(), domain.PlaneHost, testTarget, "live-run", time.Hour); err != nil {
		t.Fatal(err)
	}
	before := leaseOf(t, h.store, testTarget)

	wantSettled(h, 0)

	if n := h.mutator.count("reconcile"); n != 0 {
		t.Fatalf("reconcile calls = %d, want 0", n)
	}
	wantRow(t, h.store, a.StepKey, "running")
	wantState(t, h.store, a.IncidentID, domain.StateExecuting)
	h.wantPath()
	if after := leaseOf(t, h.store, testTarget); after != before {
		t.Fatalf("lease = %+v, want it untouched %+v", after, before)
	}
}

func TestReconcileIgnoresLeaseOfDeadGeneration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	first := openStore(t, path)
	if _, err := first.AcquireLease(context.Background(), domain.PlaneHost, testTarget, "dead-run", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openStore(t, path)
	h := newHarnessWithStore(t, reopened)
	before := leaseOf(t, h.store, testTarget)
	if before.WriterGeneration >= reopened.WriterGeneration() {
		t.Fatalf("lease generation %d is not older than %d", before.WriterGeneration, reopened.WriterGeneration())
	}
	a := journaledAction(h, h.inc, testTarget)
	crashInExecute(t, h.store, a)

	wantSettled(h, 1)

	if n := h.mutator.count("reconcile"); n != 1 {
		t.Fatalf("reconcile calls = %d, want 1", n)
	}
	wantRow(t, h.store, a.StepKey, "succeeded")
	h.wantPath(domain.StateEscalated)
	h.wantNoWrites()
	if after := leaseOf(t, h.store, testTarget); after != before {
		t.Fatalf("lease = %+v, want it untouched %+v", after, before)
	}
}

func TestReconcileCancelledLeavesStepRunning(t *testing.T) {
	for name, answer := range map[string]func(context.Context) (domain.StepReceipt, error){
		"mutator reports the cancellation": func(ctx context.Context) (domain.StepReceipt, error) { return domain.StepReceipt{}, ctx.Err() },
		"mutator answers anyway":           func(context.Context) (domain.StepReceipt, error) { return domain.StepReceipt{Succeeded: true}, nil },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			a := journaledAction(h, h.inc, testTarget)
			crashInExecute(t, h.store, a)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			h.mutator.reconcile = func(ctx context.Context, _ domain.ActionRequest) (domain.StepReceipt, error) {
				cancel()
				<-ctx.Done()
				return answer(ctx)
			}

			n, err := h.engine.ReconcileInterrupted(ctx)
			if n != 0 || !errors.Is(err, context.Canceled) {
				t.Fatalf("ReconcileInterrupted = %d, %v, want 0, context.Canceled", n, err)
			}
			wantRow(t, h.store, a.StepKey, "running")
			wantState(t, h.store, a.IncidentID, domain.StateExecuting)
			h.wantReleased()

			h.mutator.reconcile = nil
			wantSettled(h, 1)
			wantRow(t, h.store, a.StepKey, "succeeded")
			h.wantPath(domain.StateEscalated)
			h.wantNoWrites()
		})
	}
}

func TestReconcileTerminalIncidentOnlySettlesRow(t *testing.T) {
	for _, tc := range []struct {
		path      []domain.IncidentState
		converged bool
		ledger    string
	}{
		{[]domain.IncidentState{domain.StateEscalated}, true, "succeeded"},
		{[]domain.IncidentState{domain.StateRolledBack}, false, "ambiguous"},
		{[]domain.IncidentState{domain.StateVerifying, domain.StateResolved}, false, "ambiguous"},
	} {
		t.Run(string(tc.path[len(tc.path)-1]), func(t *testing.T) {
			h := newHarness(t)
			h.mutator.reconcile = returning(domain.StepReceipt{Succeeded: tc.converged}, nil)
			a := journaledAction(h, h.inc, testTarget)
			crashInExecute(t, h.store, a)
			for _, to := range tc.path {
				h.move(a.IncidentID, to)
			}
			before, err := h.store.GetIncident(context.Background(), a.IncidentID)
			if err != nil {
				t.Fatal(err)
			}

			wantSettled(h, 1)

			wantRow(t, h.store, a.StepKey, tc.ledger)
			after, err := h.store.GetIncident(context.Background(), a.IncidentID)
			if err != nil || !reflect.DeepEqual(after, before) {
				t.Fatalf("incident = %+v, %v, want it unchanged %+v", after, err, before)
			}
			h.wantPath()
			h.wantNoWrites()
			h.wantReleased()
		})
	}
}

func TestReconcileEscalatesStrandedIncident(t *testing.T) {
	h := newHarness(t)
	a := journaledAction(h, h.inc, testTarget)
	crashInExecute(t, h.store, a)
	if err := h.store.FinishStep(context.Background(), a.StepKey, "failed", "{}"); err != nil {
		t.Fatal(err)
	}
	noLedger := h.newIncident("dedup-no-ledger")
	h.move(noLedger.IncidentID, domain.StateExecuting)

	wantSettled(h, 0)

	h.wantPath(domain.StateEscalated)
	wantState(t, h.store, noLedger.IncidentID, domain.StateExecuting)
	if got := h.ledger(a.StepKey); got != "failed" {
		t.Fatalf("ledger = %q, want it unchanged", got)
	}
	if n := h.mutator.count("reconcile"); n != 0 {
		t.Fatalf("reconcile calls = %d, want 0", n)
	}
	h.wantNoWrites()
}

func TestReconcileContinuesPastFailingStep(t *testing.T) {
	targets := []string{"linux-node-a", "linux-node-b", "linux-node-c"}
	const bad = 1
	setup := func(t *testing.T) (*harness, []domain.ActionRequest) {
		h := newHarness(t)
		var steps []domain.ActionRequest
		for _, target := range targets {
			a := journaledAction(h, h.newIncident("dedup-"+target), target)
			crashInExecute(t, h.store, a)
			steps = append(steps, a)
		}
		return h, steps
	}
	check := func(t *testing.T, h *harness, steps []domain.ActionRequest, badRow string, badState domain.IncidentState) {
		t.Helper()
		if n := h.mutator.count("reconcile"); n != len(targets) {
			t.Fatalf("reconcile calls = %d, want %d", n, len(targets))
		}
		for i, a := range steps {
			row, state := "succeeded", domain.StateEscalated
			if i == bad {
				row, state = badRow, badState
			}
			wantRow(t, h.store, a.StepKey, row)
			wantState(t, h.store, a.IncidentID, state)
			if _, err := h.store.GetLease(context.Background(), "host:"+a.TargetRef); !errors.Is(err, fsm.ErrNotFound) {
				t.Fatalf("lease of %s was not released: %v", a.TargetRef, err)
			}
		}
		h.wantNoWrites()
	}

	t.Run("mutator error", func(t *testing.T) {
		h, steps := setup(t)
		var seen []string
		h.mutator.reconcile = func(_ context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
			seen = append(seen, req.TargetRef)
			if req.TargetRef == targets[bad] {
				return domain.StepReceipt{}, errors.New("host unreachable")
			}
			return domain.StepReceipt{Succeeded: true}, nil
		}
		wantSettled(h, len(targets))
		if slices.Sort(seen); !slices.Equal(seen, targets) {
			t.Fatalf("reconciled targets = %v, want %v", seen, targets)
		}
		check(t, h, steps, "ambiguous", domain.StateEscalated)
	})

	t.Run("ledger error", func(t *testing.T) {
		h, steps := setup(t)
		diskFull := errors.New("disk full")
		h.engine.store = &finishFails{testStore: h.store, key: steps[bad].StepKey, err: diskFull}
		n, err := h.engine.ReconcileInterrupted(context.Background())
		if n != len(targets)-1 || !errors.Is(err, diskFull) {
			t.Fatalf("ReconcileInterrupted = %d, %v, want %d and the ledger error", n, err, len(targets)-1)
		}
		check(t, h, steps, "running", domain.StateExecuting)
	})
}

func TestNewEngineConfig(t *testing.T) {
	h := newHarness(t)
	deps := Dependencies{Store: h.store.Store, Policy: h.policy, Adapter: h.adapter, Mutator: h.mutator}

	t.Run("defaults", func(t *testing.T) {
		for _, cfg := range []Config{{}, {LeaseDuration: -1, LeaseRenewInterval: -1, VerifyWindowR1: -1, VerifyWindowR2: -1, VerifyPollInterval: -1}} {
			got := NewEngine(cfg, deps).cfg
			if got.LeaseDuration != 90*time.Second || got.LeaseRenewInterval != 30*time.Second ||
				got.VerifyWindowR1 != 180*time.Second || got.VerifyWindowR2 != 300*time.Second || got.VerifyPollInterval != 5*time.Second {
				t.Fatalf("defaults = %+v", got)
			}
			if got.Now == nil || got.Sleep == nil {
				t.Fatal("clock hooks were not defaulted")
			}
			if got.HubID != "hub-test" {
				t.Fatalf("hub id = %q, want the store's", got.HubID)
			}
		}
	})

	t.Run("explicit values are kept", func(t *testing.T) {
		got := NewEngine(Config{
			HubID: "hub-explicit", LeaseDuration: 40 * time.Second, LeaseRenewInterval: 7 * time.Second,
			VerifyWindowR1: time.Minute, VerifyWindowR2: 2 * time.Minute, VerifyPollInterval: time.Second,
		}, deps).cfg
		if got.HubID != "hub-explicit" || got.LeaseDuration != 40*time.Second || got.LeaseRenewInterval != 7*time.Second ||
			got.VerifyWindowR1 != time.Minute || got.VerifyWindowR2 != 2*time.Minute || got.VerifyPollInterval != time.Second {
			t.Fatalf("config = %+v", got)
		}
	})

	t.Run("renewal is clamped below the lease", func(t *testing.T) {
		for _, cfg := range []Config{
			{LeaseDuration: 60 * time.Second, LeaseRenewInterval: 60 * time.Second},
			{LeaseDuration: 60 * time.Second, LeaseRenewInterval: time.Hour},
			{LeaseDuration: 10 * time.Second},      // shorter than the default renewal
			{LeaseRenewInterval: 90 * time.Second}, // equal to the default lease
		} {
			got := NewEngine(cfg, deps).cfg
			if got.LeaseRenewInterval <= 0 || got.LeaseRenewInterval >= got.LeaseDuration {
				t.Fatalf("lease %s renews every %s", got.LeaseDuration, got.LeaseRenewInterval)
			}
			if cfg.LeaseDuration > 0 && got.LeaseDuration != cfg.LeaseDuration {
				t.Fatalf("lease = %s, want %s", got.LeaseDuration, cfg.LeaseDuration)
			}
		}
	})
}

func TestEngineRejectsMissingDependencies(t *testing.T) {
	h := newHarness(t)
	a := journaledAction(h, h.inc, testTarget)
	seedRunningRow(t, h.store, a, string(a.ActionKind))

	noStore := NewEngine(Config{}, Dependencies{Policy: h.policy, Adapter: h.adapter, Mutator: h.mutator})
	noMutator := NewEngine(Config{}, Dependencies{Store: h.store.Store, Policy: h.policy, Adapter: h.adapter})
	noMutator.store = h.store
	for missing, e := range map[string]*Engine{"store": noStore, "mutator": noMutator} {
		t.Run(missing, func(t *testing.T) {
			if _, err := e.Run(context.Background(), h.l3()); err == nil || !strings.Contains(err.Error(), missing) {
				t.Fatalf("Run error = %v, want one naming the %s", err, missing)
			}
			if n, err := e.ReconcileInterrupted(context.Background()); n != 0 || err == nil || !strings.Contains(err.Error(), missing) {
				t.Fatalf("ReconcileInterrupted = %d, %v, want 0 and an error naming the %s", n, err, missing)
			}
		})
	}
	wantRow(t, h.store, a.StepKey, "running")
	wantState(t, h.store, a.IncidentID, domain.StateProposed)
	if n := h.adapter.probes.Load(); n != 0 {
		t.Fatalf("probes = %d, want 0", n)
	}
	h.wantNoWrites()
}

// TestRealStoreRunsTransaction uses the *fsm.Store ledger instead of testStore's.
func TestRealStoreRunsTransaction(t *testing.T) {
	if _, ok := reflect.TypeOf((*fsm.Store)(nil)).MethodByName("CreateRunningStep"); !ok {
		t.Skip("the fsm-store shard is not merged: *fsm.Store has no CreateRunningStep")
	}
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "a.db")
	open := func() (*harness, *Engine, engineStore) {
		raw := openStore(t, path)
		ledger, ok := any(raw).(engineStore)
		if !ok {
			t.Fatal("*fsm.Store has CreateRunningStep but does not satisfy engineStore")
		}
		h := newHarnessWithStore(t, raw)
		return h, NewEngine(Config{Now: h.clock, Sleep: h.sleep}, Dependencies{Store: raw, Policy: h.policy, Adapter: h.adapter, Mutator: h.mutator}), ledger
	}

	h, engine, ledger := open()
	out, err := engine.Run(ctx, h.l3())
	if err != nil {
		t.Fatal(err)
	}
	if out.FinalState != domain.StateResolved || out.NoOp || out.RolledBack || out.Ambiguous {
		t.Fatalf("outcome = %+v", out)
	}
	h.wantPath(domain.StateExecuting, domain.StateVerifying, domain.StateResolved)
	wantRow(t, ledger, out.StepKey, "succeeded")
	h.wantReleased()

	// The process dies inside Execute, still holding its lease.
	a := journaledAction(h, h.newIncident("dedup-crash"), testTarget)
	if a.FencingToken, err = ledger.AcquireLease(ctx, domain.PlaneHost, testTarget, "dead-run", time.Hour); err != nil {
		t.Fatal(err)
	}
	crashInExecute(t, ledger, a)
	if err := h.store.Close(); err != nil {
		t.Fatal(err)
	}

	h, engine, ledger = open()
	n, err := engine.ReconcileInterrupted(ctx)
	if err != nil || n != 1 {
		t.Fatalf("ReconcileInterrupted = %d, %v, want 1, nil", n, err)
	}
	got := h.mutator.request("reconcile")
	if !reflect.DeepEqual(got.Params, a.Params) || !reflect.DeepEqual(got.Snapshot, a.Snapshot) {
		t.Fatalf("reconciled request = %+v, want the journaled %+v", got, a)
	}
	wantRow(t, ledger, a.StepKey, "succeeded")
	wantState(t, ledger, a.IncidentID, domain.StateEscalated)
	h.wantNoWrites()
}

// stepHook runs hook after a step row is created, before the engine writes to the target.
type stepHook struct {
	*testStore
	hook func(stepKey string)
}

func (s stepHook) CreateRunningStep(ctx context.Context, rec domain.StepLedgerRecord) (bool, error) {
	inserted, err := s.testStore.CreateRunningStep(ctx, rec)
	s.hook(rec.StepKey)
	return inserted, err
}

func TestRunStopsBetweenLedgerAndWrite(t *testing.T) {
	for _, step := range []string{"forward", "rollback"} {
		t.Run(step, func(t *testing.T) {
			h := newHarness(t)
			h.adapter.next = failFrom(2, faulty)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			h.engine.store = stepHook{h.store, func(key string) {
				if strings.HasSuffix(key, ":rollback") == (step == "rollback") {
					cancel()
				}
			}}
			out, err := h.engine.Run(ctx, h.l3())
			wantErr(t, err, context.Canceled)
			wantCalls(h, "rollback", 0)
			if step == "forward" {
				h.wantNoWrites()
				wantLedger(h, out.StepKey, "skipped")
				if out.Ambiguous {
					t.Fatal("a run that wrote nothing is ambiguous")
				}
			} else {
				wantErr(t, err, ErrAmbiguous)
				wantLedger(h, out.StepKey+":rollback", "skipped")
			}
			wantEnd(h, out, domain.StateEscalated, domain.ReasonInconclusive)
			h.wantReleased()
		})
	}
}

func TestRunBoundsEveryTargetCall(t *testing.T) {
	h := newHarness(t)
	h.adapter.next = failFrom(2, faulty)
	bounded := func(ctx context.Context, _ domain.ActionRequest) (domain.StepReceipt, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("write has no deadline")
		}
		return domain.StepReceipt{Succeeded: true}, nil
	}
	h.mutator.execute, h.mutator.rollback = bounded, bounded
	h.engine.deps.Mutator = snapshotMutator{h.mutator, func(ctx context.Context) error {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("snapshot has no deadline")
		}
		return nil
	}}
	out, err := runRequest(h, h.l3())
	wantRolledBack(h, out, err, domain.ReasonInconclusive)
}

func TestRunLeavesTakenOverTargetAlone(t *testing.T) {
	h := newHarness(t)
	h.adapter.next = func(n int) sample {
		if n == 3 {
			h.move(h.inc.IncidentID, domain.StateEscalated)
		}
		return failFrom(3, faulty)(n)
	}
	out, err := runRequest(h, h.l3())
	if err == nil || out.RolledBack {
		t.Fatalf("err = %v, outcome = %+v, want a refusal to roll back", err, out)
	}
	wantFinal(t, out, domain.StateEscalated)
	wantCalls(h, "rollback", 0)
	h.wantPath(domain.StateExecuting, domain.StateVerifying)
	h.wantReleased()
}

func TestRunAmbiguousRollbackIsReported(t *testing.T) {
	h := newHarness(t)
	h.adapter.next = failFrom(2, faulty)
	h.mutator.rollback = returning(domain.StepReceipt{Ambiguous: true}, errWrite)
	out, err := runRequest(h, h.l3())
	wantErr(t, err, ErrAmbiguous)
	if !out.Ambiguous || out.RolledBack {
		t.Fatalf("outcome = %+v", out)
	}
	wantLedger(h, out.StepKey+":rollback", "ambiguous")
	wantEnd(h, out, domain.StateEscalated, domain.ReasonInconclusive)
}

func TestRunSpentTicketNeverWaitsAgain(t *testing.T) {
	h := newHarness(t)
	h.policy.MarkTargetMutated(testTarget)
	req := h.l2()
	// Move the approved ticket to an incident that is still PROPOSED.
	h.inc = h.newIncident("dedup-2")
	req.Incident = h.inc
	ticket := h.store.tickets[testTicket]
	ticket.IncidentID = h.inc.IncidentID
	h.store.tickets[testTicket] = ticket
	out, err := runRequest(h, req)
	wantErr(t, err, ErrPolicyDenied)
	wantStopped(h, out, domain.StateEscalated)
	wantReason(t, out, domain.ReasonCooldown)
}

func TestReconcileClosesStrandedIncidentsInAnyOpenState(t *testing.T) {
	type row struct{ suffix, state string }
	for name, tc := range map[string]struct {
		path []domain.IncidentState
		rows []row
		want domain.IncidentState
	}{
		"skipped before EXECUTING":     {nil, []row{{"", "skipped"}}, domain.StateEscalated},
		"died inside the window":       {[]domain.IncidentState{domain.StateExecuting, domain.StateVerifying}, []row{{"", "succeeded"}}, domain.StateEscalated},
		"rollback of a failed write":   {[]domain.IncidentState{domain.StateExecuting}, []row{{"", "failed"}, {":rollback", "succeeded"}}, domain.StateRolledBack},
		"rollback after verification":  {[]domain.IncidentState{domain.StateExecuting, domain.StateVerifying}, []row{{"", "succeeded"}, {":rollback", "succeeded"}}, domain.StateRolledBack},
		"rollback that did not finish": {[]domain.IncidentState{domain.StateExecuting}, []row{{"", "failed"}, {":rollback", "failed"}}, domain.StateEscalated},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			for _, to := range tc.path {
				h.move(h.inc.IncidentID, to)
			}
			a := journaledAction(h, h.inc, testTarget)
			for _, r := range tc.rows {
				step := a
				step.StepKey += r.suffix
				seedRunningRow(t, h.store, step, "step"+r.suffix)
				if err := h.store.FinishStep(context.Background(), step.StepKey, r.state, "{}"); err != nil {
					t.Fatal(err)
				}
			}
			wantSettled(h, 0)
			h.wantPath(tc.want)
			h.wantNoWrites()
		})
	}
}

func TestRunRejectedWriteDoesNotRollback(t *testing.T) {
	for _, tc := range []struct {
		name    string
		receipt domain.StepReceipt
		err     error
	}{
		{"rejected receipt", domain.StepReceipt{Rejected: true, Summary: "target fence busy"}, nil},
		{"non-ambiguous write error", domain.StepReceipt{}, errWrite},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.mutator.execute = returning(tc.receipt, tc.err)
			h.mutator.rollback = rollbackUnderLease(h)
			out, err := runRequest(h, h.l3())
			if err == nil {
				t.Fatal("want an error after an explicit rejection")
			}
			if out.RolledBack || out.Ambiguous {
				t.Fatalf("outcome = %+v", out)
			}
			wantCalls(h, "execute", 1)
			wantCalls(h, "rollback", 0)
			wantLedger(h, out.StepKey, "failed")
			wantEnd(h, out, domain.StateEscalated, domain.ReasonInconclusive)
			h.wantPath(domain.StateExecuting, domain.StateEscalated)
			h.wantReleased()
		})
	}
}

func TestRunReevaluatesWhenAfterResample(t *testing.T) {
	h := newHarness(t)
	req := h.l3()
	req.Runbook.Spec.When.All = []runbook.Predicate{{
		Field: "evidence.disk.usedPercent", Op: "gt", Value: 90, SourceTrust: domain.TrustAuthenticatedProbe,
	}}
	h.adapter.extra = func(int) []domain.EvidenceFact {
		return []domain.EvidenceFact{{
			Field: "disk.usedPercent", Value: 90, SourceTrust: domain.TrustAuthenticatedProbe, TargetRef: testTarget,
		}}
	}
	out, err := runRequest(h, req)
	wantErr(t, err, ErrPolicyDenied)
	wantStopped(h, out, domain.StateEscalated)
	if n := h.mutator.count("dryrun"); n != 0 {
		t.Fatalf("dry-runs = %d, want none after when failed", n)
	}
}

func TestRunRechecksKillSwitchBeforeWrite(t *testing.T) {
	h := newHarness(t)
	h.engine.store = stepHook{h.store, func(key string) {
		if !strings.HasSuffix(key, ":rollback") {
			h.policy.SetKillSwitch("fleet", "", domain.KillSwitchFleet)
		}
	}}
	out, err := runRequest(h, h.l3())
	wantErr(t, err, ErrPolicyDenied)
	wantReason(t, out, domain.ReasonKillSwitchActive)
	h.wantNoWrites()
	wantLedger(h, out.StepKey, "skipped")
	wantEnd(h, out, domain.StateEscalated, domain.ReasonKillSwitchActive)
	h.wantReleased()
}

func TestRunRejectsConcurrentMutationOfAnotherTarget(t *testing.T) {
	type result struct {
		out Outcome
		err error
	}
	h := newHarness(t)
	started, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	h.mutator.execute = func(context.Context, domain.ActionRequest) (domain.StepReceipt, error) {
		close(started)
		<-release
		return domain.StepReceipt{Succeeded: true}, nil
	}

	firstReq := h.l3()
	done := make(chan result, 1)
	go func() {
		out, err := h.engine.Run(context.Background(), firstReq)
		done <- result{out, err}
	}()
	select {
	case <-started:
	case got := <-done:
		t.Fatalf("first run ended early: %+v", got)
	case <-time.After(patience):
		t.Fatal("first run never reached Execute")
	}

	other := h.newIncidentOn("dedup-b", "linux-node-b")
	req := h.l3()
	req.Incident = other
	req.Action.TargetRef = "linux-node-b"
	out, err := h.engine.Run(context.Background(), req)
	wantErr(t, err, fsm.ErrLeaseConflict)
	wantReason(t, out, domain.ReasonLockConflict)
	wantFinal(t, out, domain.StateEscalated)
	if h.mutator.count("execute") != 1 {
		t.Fatalf("execute calls = %d, want 1", h.mutator.count("execute"))
	}

	unblock()
	select {
	case got := <-done:
		if got.err != nil || got.out.FinalState != domain.StateResolved {
			t.Fatalf("first run = %s, %v", got.out.FinalState, got.err)
		}
	case <-time.After(patience):
		t.Fatal("first run never finished")
	}
}

func (h *harness) newIncidentOn(dedup, target string) domain.Incident {
	h.t.Helper()
	ctx := context.Background()
	inc, _, err := h.store.CreateOrGetActiveByDedup(ctx, domain.Incident{
		DedupKey: dedup, Plane: domain.PlaneHost, PrimaryTargetRef: target,
	}, domain.IncidentEvent{})
	if err != nil {
		h.t.Fatal(err)
	}
	for _, to := range []domain.IncidentState{domain.StateCorrelated, domain.StateInvestigating, domain.StateProposed} {
		inc = h.move(inc.IncidentID, to)
	}
	return inc
}

func TestRunPrepareFactsEnrichesWhenAndStripsUntrusted(t *testing.T) {
	t.Run("enriches raw facts for whenHolds and oracles while stripping untrusted", func(t *testing.T) {
		h := newHarness(t)
		h.adapter.extra = func(n int) []domain.EvidenceFact {
			state := "failed"
			if n > 1 {
				state = "active"
			}
			return []domain.EvidenceFact{
				{Field: "systemd.activeState", Value: state, SourceTrust: domain.TrustAuthenticatedProbe, TargetRef: testTarget},
				{Field: "raw.untrusted", Value: "spoofed", SourceTrust: domain.TrustUntrustedText, TargetRef: testTarget},
			}
		}

		req := h.l3()
		req.Runbook.Spec.When.All = []runbook.Predicate{{
			Field: "evidence.unit.state", Op: "eq", Value: "failed", SourceTrust: domain.TrustAuthenticatedProbe,
		}}

		var sawRawUntrusted atomic.Bool
		req.PrepareFacts = func(facts []domain.EvidenceFact) []domain.EvidenceFact {
			out := slices.Clone(facts)
			for _, f := range facts {
				if f.SourceTrust != domain.TrustAuthenticatedProbe {
					sawRawUntrusted.Store(true)
				}
				if f.Field == "systemd.activeState" {
					out = append(out, domain.EvidenceFact{
						Field:       "evidence.unit.state",
						Value:       f.Value,
						SourceTrust: domain.TrustAuthenticatedProbe,
						TargetRef:   f.TargetRef,
					})
				}
			}
			// Inject an untrusted fact; engine must strip it before whenHolds & oracles.
			out = append(out, domain.EvidenceFact{
				Field:       "evidence.injected.untrusted",
				Value:       true,
				SourceTrust: domain.TrustUntrustedText,
				TargetRef:   testTarget,
			})
			return out
		}

		checkFacts := func(facts []domain.EvidenceFact) {
			hasEnriched := false
			for _, f := range facts {
				if f.SourceTrust != domain.TrustAuthenticatedProbe {
					t.Errorf("oracle received untrusted fact: %+v", f)
				}
				if f.Field == "evidence.injected.untrusted" {
					t.Errorf("oracle received injected untrusted fact: %+v", f)
				}
				if f.Field == "evidence.unit.state" {
					hasEnriched = true
				}
			}
			if !hasEnriched {
				t.Errorf("oracle did not receive PrepareFacts-enriched fact: %+v", facts)
			}
		}
		origCleared, origHealthy, origMu := req.SymptomCleared, req.ProbeHealthy, req.ComputeMu
		req.SymptomCleared = func(facts []domain.EvidenceFact) bool {
			checkFacts(facts)
			return origCleared(facts)
		}
		req.ProbeHealthy = func(facts []domain.EvidenceFact) bool {
			checkFacts(facts)
			return origHealthy(facts)
		}
		req.ComputeMu = func(facts []domain.EvidenceFact) (float64, bool) {
			checkFacts(facts)
			return origMu(facts)
		}

		out, err := runRequest(h, req)
		if err != nil {
			t.Fatal(err)
		}
		if sawRawUntrusted.Load() {
			t.Fatal("PrepareFacts received untrusted facts from raw probe")
		}
		wantFinal(t, out, domain.StateResolved)
		wantCalls(h, "execute", 1)
		wantLedger(h, out.StepKey, "succeeded")
		h.wantReleased()
	})

	t.Run("untrusted fact returned by PrepareFacts cannot satisfy whenHolds", func(t *testing.T) {
		h := newHarness(t)
		req := h.l3()
		req.Runbook.Spec.When.All = []runbook.Predicate{{
			Field: "evidence.disk.usedPercent", Op: "gt", Value: 90, SourceTrust: domain.TrustAuthenticatedProbe,
		}}
		req.PrepareFacts = func(facts []domain.EvidenceFact) []domain.EvidenceFact {
			return append(slices.Clone(facts), domain.EvidenceFact{
				Field:       "evidence.disk.usedPercent",
				Value:       99,
				SourceTrust: domain.TrustUntrustedText,
				TargetRef:   testTarget,
			})
		}

		out, err := runRequest(h, req)
		wantErr(t, err, ErrPolicyDenied)
		wantStopped(h, out, domain.StateEscalated)
		if n := h.mutator.count("dryrun"); n != 0 {
			t.Fatalf("dry-runs = %d, want 0", n)
		}
	})

	t.Run("PrepareFacts returning only untrusted facts fails closed", func(t *testing.T) {
		h := newHarness(t)
		req := h.l3()
		req.PrepareFacts = func([]domain.EvidenceFact) []domain.EvidenceFact {
			return []domain.EvidenceFact{{
				Field:       "sample",
				Value:       healthy,
				SourceTrust: domain.TrustUntrustedText,
				TargetRef:   testTarget,
			}}
		}

		out, err := runRequest(h, req)
		wantErr(t, err, ErrResampleFailed)
		wantReason(t, out, domain.ReasonMissingVerifyProbe)
		wantStopped(h, out, domain.StateEscalated)
	})

	t.Run("raw probe with only untrusted facts fails closed before PrepareFacts", func(t *testing.T) {
		h := newHarness(t)
		h.adapter.next = func(int) sample {
			return sample{cleared: true, healthy: true, trust: domain.TrustUntrustedText}
		}
		var called atomic.Bool
		req := h.l3()
		req.PrepareFacts = func([]domain.EvidenceFact) []domain.EvidenceFact {
			called.Store(true)
			return []domain.EvidenceFact{{
				Field:       "sample",
				Value:       healthy,
				SourceTrust: domain.TrustAuthenticatedProbe,
				TargetRef:   testTarget,
			}}
		}

		out, err := runRequest(h, req)
		wantErr(t, err, ErrResampleFailed)
		wantReason(t, out, domain.ReasonMissingVerifyProbe)
		wantStopped(h, out, domain.StateEscalated)
		if called.Load() {
			t.Fatal("PrepareFacts was invoked even though raw probe had no authenticated facts")
		}
	})
}

func TestRunRecordsSingleThrottleAttemptPerForwardRun(t *testing.T) {
	h := newHarness(t)
	// Reject whenever P(reject) > 0; if each run double-counted attempts in
	// recheckForward, the 3rd healthy run would hit 5 attempts vs 2 accepts and
	// spuriously self-throttle.
	h.policy.SetRandFn(func() float64 { return 0 })

	targets := []string{
		"node-1.example.invalid",
		"node-2.example.invalid",
		"node-3.example.invalid",
	}
	for i, target := range targets {
		inc := h.newIncidentOn(fmt.Sprintf("dedup-throttle-%d", i+1), target)
		h.adapter.probes.Store(0)
		req := h.l3()
		req.Incident = inc
		req.Action.TargetRef = target

		out, err := runRequest(h, req)
		if err != nil {
			t.Fatalf("run %d (%s): unexpected error: %v (decision=%+v)", i+1, target, err, out.Decision)
		}
		wantFinal(t, out, domain.StateResolved)

		snap := h.policy.SnapshotState()
		if snap.Throttle == nil {
			t.Fatalf("run %d: throttle snapshot is nil", i+1)
		}
		if gotAttempts, gotAccepts := len(snap.Throttle.Attempts), len(snap.Throttle.Accepts); gotAttempts != i+1 || gotAccepts != i+1 {
			t.Fatalf("run %d: throttle attempts=%d accepts=%d, want %d and %d", i+1, gotAttempts, gotAccepts, i+1, i+1)
		}
	}
	wantCalls(h, "execute", len(targets))
}

func TestRunHalfOpenProbeRecheckKillSwitchAndCleanRelease(t *testing.T) {
	const (
		hostName  = "web-01.example.invalid"
		targetRef = "host:systemd/web@" + hostName + "/aegis-sample.service"
	)

	setupHalfOpen := func(t *testing.T) (*harness, Request, int) {
		t.Helper()
		h := newHarness(t)
		h.policy.SetHosts([]domain.HostTargetCfg{{Name: hostName, Role: "web"}})
		h.policy.RecordHostOutcome(targetRef, false)
		h.policy.RecordHostOutcome(targetRef, false)
		if got := h.policy.SnapshotState().Breakers[targetRef].State; got != domain.BreakerOpen {
			t.Fatalf("breaker state = %q, want open", got)
		}
		advanceClock(h, 31*time.Minute)
		failuresBefore := len(h.policy.SnapshotState().Breakers[targetRef].Failures)

		h.inc = h.newIncidentOn("dedup-halfopen-1", targetRef)
		req := h.l3()
		req.Incident = h.inc
		req.Action.TargetRef = targetRef
		req.HalfOpenProbe = true
		return h, req, failuresBefore
	}

	assertCleanReleaseAndFollowup := func(t *testing.T, h *harness, req Request, failuresBefore int) {
		t.Helper()
		if lease, err := h.store.GetLease(context.Background(), "host:"+targetRef); !errors.Is(err, fsm.ErrNotFound) {
			t.Fatalf("lease still present: %+v, %v", lease, err)
		}
		snap := h.policy.SnapshotState()
		if b := snap.Breakers[targetRef]; b.State != domain.BreakerHalfOpen || len(b.Failures) != failuresBefore {
			t.Fatalf("breaker after zero-write denial = %+v, want half_open with %d failures", b, failuresBefore)
		}
		if lock := snap.RunbookLocks[req.Runbook.Metadata.Name]; lock.Consecutive != 0 || lock.Locked {
			t.Fatalf("runbook lock after zero-write denial = %+v, want untouched", lock)
		}

		// A subsequent half-open probe must acquire the released slot and close the breaker.
		h.engine.store = h.store
		h.store.failRenew.Store(false)
		h.inc = h.newIncidentOn("dedup-halfopen-2", targetRef)
		h.adapter.probes.Store(0)
		req2 := h.l3()
		req2.Incident = h.inc
		req2.Action.TargetRef = targetRef
		req2.HalfOpenProbe = true
		out2, err := runRequest(h, req2)
		if err != nil {
			t.Fatalf("follow-up half-open probe failed: %v (decision=%+v)", err, out2.Decision)
		}
		wantFinal(t, out2, domain.StateResolved)
		wantCalls(h, "execute", 1)
		if got := h.policy.SnapshotState().Breakers[targetRef].State; got != domain.BreakerClosed {
			t.Fatalf("breaker after follow-up probe = %q, want closed", got)
		}
	}

	for _, tc := range []struct {
		name    string
		killKey string
	}{
		{"host-scoped kill switch", "host:" + hostName},
		{"role-alias kill switch", "host:systemd/web/aegis-sample.service"},
		{"case-variant kill switch", "HOST:" + strings.ToUpper(hostName)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, req, failuresBefore := setupHalfOpen(t)
			h.engine.store = stepHook{h.store, func(key string) {
				if !strings.HasSuffix(key, ":rollback") {
					h.policy.SetKillSwitch("target", tc.killKey, domain.KillSwitchTarget)
				}
			}}

			out, err := runRequest(h, req)
			wantErr(t, err, ErrPolicyDenied)
			wantReason(t, out, domain.ReasonKillSwitchActive)
			h.wantNoWrites()
			wantLedger(h, out.StepKey, "skipped")
			wantEnd(h, out, domain.StateEscalated, domain.ReasonKillSwitchActive)

			h.policy.SetKillSwitch("target", tc.killKey, domain.KillSwitchClear)
			assertCleanReleaseAndFollowup(t, h, req, failuresBefore)
		})
	}

	t.Run("lease lost before write releases probe slot cleanly", func(t *testing.T) {
		h, req, failuresBefore := setupHalfOpen(t)
		h.engine.store = stepHook{h.store, func(key string) {
			if !strings.HasSuffix(key, ":rollback") {
				h.store.failRenew.Store(true)
			}
		}}

		out, err := runRequest(h, req)
		if !errors.Is(err, fsm.ErrLeaseLost) || errors.Is(err, ErrAmbiguous) {
			t.Fatalf("err = %v, want ErrLeaseLost without ErrAmbiguous", err)
		}
		if out.Ambiguous {
			t.Fatal("zero-write lease loss must not mark outcome ambiguous")
		}
		h.wantNoWrites()
		wantLedger(h, out.StepKey, "skipped")
		wantEnd(h, out, domain.StateEscalated, domain.ReasonLockConflict)

		// Release the testStore lease manually if failRenew prevented leaseGuard.close()
		// from releasing it, so the follow-up probe can acquire a fresh lease.
		if lease, lerr := h.store.GetLease(context.Background(), "host:"+targetRef); lerr == nil {
			_ = h.store.Store.ReleaseLease(context.Background(), "host:"+targetRef, lease.Holder, lease.FencingToken)
		}
		assertCleanReleaseAndFollowup(t, h, req, failuresBefore)
	})
}

// realStoreFinishHook wraps a real *fsm.Store to inject a hook immediately before
// the atomic FinishStepIfLeaseHeld SQLite transaction.
type realStoreFinishHook struct {
	*fsm.Store
	beforeFinishIfLeaseHeld func(ctx context.Context, stepKey, leaseKey, holder string, fencingToken int64)
}

func (s *realStoreFinishHook) FinishStepIfLeaseHeld(ctx context.Context, stepKey, ledgerState, receiptJSON, leaseKey, holder string, fencingToken int64) error {
	if s.beforeFinishIfLeaseHeld != nil {
		s.beforeFinishIfLeaseHeld(ctx, stepKey, leaseKey, holder, fencingToken)
	}
	return s.Store.FinishStepIfLeaseHeld(ctx, stepKey, ledgerState, receiptJSON, leaseKey, holder, fencingToken)
}

func TestRunLeaseLostAfterFinalWatchProbeWithoutBackgroundRenew(t *testing.T) {
	const rival = "hub-rival/exec"
	ctx := context.Background()
	raw := openStore(t, filepath.Join(t.TempDir(), "final-probe.db"))
	h := newHarnessWithStore(t, raw)

	// Default R1 window is 180s / 5s = 36 watch probes (+ 1 initial resample = 37).
	// Default LeaseRenewInterval is 30s, so background renewal never fires during this run.
	const finalProbe = 37
	h.adapter.next = func(n int) sample {
		if n == 1 {
			return faulty
		}
		if n == finalProbe {
			lease, err := raw.GetLease(ctx, testLeaseKey)
			if err != nil {
				t.Errorf("get lease on final probe: %v", err)
				return healthy
			}
			if err := raw.ReleaseLease(ctx, testLeaseKey, lease.Holder, lease.FencingToken); err != nil {
				t.Errorf("release lease on final probe: %v", err)
			}
			if _, err := raw.AcquireLease(ctx, domain.PlaneHost, testTarget, rival, time.Minute); err != nil {
				t.Errorf("rival acquire on final probe: %v", err)
			}
		}
		return healthy
	}

	eng := NewEngine(Config{Now: h.clock, Sleep: h.sleep}, Dependencies{
		Store: raw, Policy: h.policy, Adapter: h.adapter, Mutator: h.mutator,
	})
	out, err := eng.Run(ctx, h.l3())
	wantLeaseLost(h, out, err)
	h.wantPath(domain.StateExecuting, domain.StateVerifying, domain.StateEscalated)
	wantProbes(h, finalProbe)
	wantCalls(h, "rollback", 0)
	wantRow(t, raw, out.StepKey, "ambiguous")
	if lease, lerr := raw.GetLease(ctx, testLeaseKey); lerr != nil || lease.Holder != rival {
		t.Fatalf("rival lease = %+v, %v, want %q preserved", lease, lerr, rival)
	}
}

func TestRunLeaseLostBeforeAtomicFinishStepIfLeaseHeldRealStore(t *testing.T) {
	const rival = "hub-rival/exec"

	stealLease := func(t *testing.T, raw *fsm.Store, ctx context.Context, leaseKey, holder string, token int64) {
		t.Helper()
		if err := raw.ReleaseLease(ctx, leaseKey, holder, token); err != nil {
			t.Errorf("release lease before FinishStepIfLeaseHeld: %v", err)
		}
		if _, err := raw.AcquireLease(ctx, domain.PlaneHost, testTarget, rival, time.Minute); err != nil {
			t.Errorf("rival acquire before FinishStepIfLeaseHeld: %v", err)
		}
	}

	t.Run("verify forward settlement", func(t *testing.T) {
		ctx := context.Background()
		raw := openStore(t, filepath.Join(t.TempDir(), "verify-settle.db"))
		h := newHarnessWithStore(t, raw)

		var stolen atomic.Bool
		eng := NewEngine(Config{Now: h.clock, Sleep: h.sleep}, Dependencies{
			Store: raw, Policy: h.policy, Adapter: h.adapter, Mutator: h.mutator,
		})
		eng.store = &realStoreFinishHook{
			Store: raw,
			beforeFinishIfLeaseHeld: func(ctx context.Context, stepKey, leaseKey, holder string, token int64) {
				if !strings.HasSuffix(stepKey, rollbackStepSuffix) && stolen.CompareAndSwap(false, true) {
					stealLease(t, raw, ctx, leaseKey, holder, token)
				}
			},
		}

		out, err := eng.Run(ctx, h.l3())
		if !stolen.Load() {
			t.Fatal("beforeFinishIfLeaseHeld hook was never triggered")
		}
		wantLeaseLost(h, out, err)
		h.wantPath(domain.StateExecuting, domain.StateVerifying, domain.StateEscalated)
		wantCalls(h, "execute", 1)
		wantCalls(h, "rollback", 0)
		wantRow(t, raw, out.StepKey, "ambiguous")
		if lease, lerr := raw.GetLease(ctx, testLeaseKey); lerr != nil || lease.Holder != rival {
			t.Fatalf("rival lease = %+v, %v, want %q preserved", lease, lerr, rival)
		}
	})

	t.Run("compensate pre-converged forward settlement", func(t *testing.T) {
		ctx := context.Background()
		raw := openStore(t, filepath.Join(t.TempDir(), "compensate-forward-settle.db"))
		h := newHarnessWithStore(t, raw)
		h.adapter.next = failFrom(2, faulty)

		var stolen atomic.Bool
		eng := NewEngine(Config{Now: h.clock, Sleep: h.sleep}, Dependencies{
			Store: raw, Policy: h.policy, Adapter: h.adapter, Mutator: h.mutator,
		})
		eng.store = &realStoreFinishHook{
			Store: raw,
			beforeFinishIfLeaseHeld: func(ctx context.Context, stepKey, leaseKey, holder string, token int64) {
				if !strings.HasSuffix(stepKey, rollbackStepSuffix) && stolen.CompareAndSwap(false, true) {
					stealLease(t, raw, ctx, leaseKey, holder, token)
				}
			},
		}

		out, err := eng.Run(ctx, h.l3())
		if !stolen.Load() {
			t.Fatal("beforeFinishIfLeaseHeld hook was never triggered")
		}
		wantLeaseLost(h, out, err)
		h.wantPath(domain.StateExecuting, domain.StateVerifying, domain.StateEscalated)
		wantCalls(h, "execute", 1)
		wantCalls(h, "rollback", 0)
		wantRow(t, raw, out.StepKey, "ambiguous")
		if lease, lerr := raw.GetLease(ctx, testLeaseKey); lerr != nil || lease.Holder != rival {
			t.Fatalf("rival lease = %+v, %v, want %q preserved", lease, lerr, rival)
		}
	})

	t.Run("compensate post-rollback settlement", func(t *testing.T) {
		ctx := context.Background()
		raw := openStore(t, filepath.Join(t.TempDir(), "compensate-rollback-settle.db"))
		h := newHarnessWithStore(t, raw)
		h.adapter.next = failFrom(2, faulty)

		var stolen atomic.Bool
		eng := NewEngine(Config{Now: h.clock, Sleep: h.sleep}, Dependencies{
			Store: raw, Policy: h.policy, Adapter: h.adapter, Mutator: h.mutator,
		})
		eng.store = &realStoreFinishHook{
			Store: raw,
			beforeFinishIfLeaseHeld: func(ctx context.Context, stepKey, leaseKey, holder string, token int64) {
				if strings.HasSuffix(stepKey, rollbackStepSuffix) && stolen.CompareAndSwap(false, true) {
					stealLease(t, raw, ctx, leaseKey, holder, token)
				}
			},
		}

		out, err := eng.Run(ctx, h.l3())
		if !stolen.Load() {
			t.Fatal("beforeFinishIfLeaseHeld hook was never triggered for rollback step")
		}
		wantLeaseLost(h, out, err)
		h.wantPath(domain.StateExecuting, domain.StateVerifying, domain.StateEscalated)
		wantCalls(h, "execute", 1)
		wantCalls(h, "rollback", 1)
		wantRow(t, raw, out.StepKey, "succeeded")
		wantRow(t, raw, out.StepKey+rollbackStepSuffix, "ambiguous")
		if lease, lerr := raw.GetLease(ctx, testLeaseKey); lerr != nil || lease.Holder != rival {
			t.Fatalf("rival lease = %+v, %v, want %q preserved", lease, lerr, rival)
		}
	})
}
