package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
)

type fakeGuardrailStore struct {
	mu        sync.Mutex
	raw       []byte
	saved     bool
	loadErr   error
	saveErr   error
	onLoad    func()
	onSave    func(domain.GuardrailSnapshot)
	loadCalls int
	saveCalls int
}

func newFakeGuardrailStore() *fakeGuardrailStore {
	return &fakeGuardrailStore{}
}

func (s *fakeGuardrailStore) LoadGuardrailState(_ context.Context) (domain.GuardrailSnapshot, error) {
	s.mu.Lock()
	s.loadCalls++
	err := s.loadErr
	saved := s.saved
	raw := append([]byte(nil), s.raw...)
	cb := s.onLoad
	s.mu.Unlock()

	if cb != nil {
		cb()
	}
	if err != nil {
		return domain.GuardrailSnapshot{}, err
	}
	if !saved {
		return domain.GuardrailSnapshot{FleetKill: domain.KillSwitchClear}, nil
	}
	var snap domain.GuardrailSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return domain.GuardrailSnapshot{}, err
	}
	return snap, nil
}

func (s *fakeGuardrailStore) SaveGuardrailState(_ context.Context, snap domain.GuardrailSnapshot) error {
	s.mu.Lock()
	s.saveCalls++
	err := s.saveErr
	cb := s.onSave
	s.mu.Unlock()

	data, marshalErr := json.Marshal(snap)
	if marshalErr != nil {
		return marshalErr
	}
	if cb != nil {
		var cbCopy domain.GuardrailSnapshot
		if unmarshalErr := json.Unmarshal(data, &cbCopy); unmarshalErr != nil {
			return unmarshalErr
		}
		cb(cbCopy)
	}
	if err != nil {
		return err
	}

	s.mu.Lock()
	s.raw = data
	s.saved = true
	s.mu.Unlock()
	return nil
}

func (s *fakeGuardrailStore) setLoadErr(err error) {
	s.mu.Lock()
	s.loadErr = err
	s.mu.Unlock()
}

func (s *fakeGuardrailStore) setSaveErr(err error) {
	s.mu.Lock()
	s.saveErr = err
	s.mu.Unlock()
}

func (s *fakeGuardrailStore) setOnLoad(fn func()) {
	s.mu.Lock()
	s.onLoad = fn
	s.mu.Unlock()
}

func (s *fakeGuardrailStore) setOnSave(fn func(domain.GuardrailSnapshot)) {
	s.mu.Lock()
	s.onSave = fn
	s.mu.Unlock()
}

func (s *fakeGuardrailStore) loads() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadCalls
}

func (s *fakeGuardrailStore) saves() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveCalls
}

// uncomparableGuardrailStore intentionally includes a slice field so any
// direct interface equality check (store == e.store) panics at runtime.
type uncomparableGuardrailStore struct {
	tags    []string
	loadErr error
	saveErr error
}

func (u uncomparableGuardrailStore) LoadGuardrailState(_ context.Context) (domain.GuardrailSnapshot, error) {
	if u.loadErr != nil {
		return domain.GuardrailSnapshot{}, u.loadErr
	}
	return domain.GuardrailSnapshot{FleetKill: domain.KillSwitchClear}, nil
}

func (u uncomparableGuardrailStore) SaveGuardrailState(_ context.Context, _ domain.GuardrailSnapshot) error {
	return u.saveErr
}

func TestPersistKillSwitchRoundtrip(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 2, 1, 10, 0, 0, 0, time.UTC)
	store := newFakeGuardrailStore()

	eng1 := newTestEngine(t, now)
	eng1.SetKillSwitch("fleet", "", domain.KillSwitchFleet)
	eng1.SetKillSwitch("plane", string(domain.PlaneHost), domain.KillSwitchPlane)
	eng1.SetKillSwitch("target", "host:node-a", domain.KillSwitchTarget)
	if err := eng1.SaveToStore(ctx, store); err != nil {
		t.Fatalf("SaveToStore: %v", err)
	}

	eng2 := newTestEngine(t, now)
	if err := eng2.LoadFromStore(ctx, store); err != nil {
		t.Fatalf("LoadFromStore: %v", err)
	}

	fleet, planes, targets := eng2.KillSwitchSnapshot()
	if fleet != domain.KillSwitchFleet {
		t.Fatalf("fleet = %q, want %q", fleet, domain.KillSwitchFleet)
	}
	if planes[string(domain.PlaneHost)] != domain.KillSwitchPlane {
		t.Fatalf("planes = %v, want host=%s", planes, domain.KillSwitchPlane)
	}
	if targets["host:node-a"] != domain.KillSwitchTarget {
		t.Fatalf("targets = %v, want host:node-a=%s", targets, domain.KillSwitchTarget)
	}

	// Mutating KillSwitchSnapshot maps must not affect engine state.
	planes[string(domain.PlaneK8s)] = domain.KillSwitchPlane
	delete(planes, string(domain.PlaneHost))
	targets["host:node-b"] = domain.KillSwitchTarget
	delete(targets, "host:node-a")

	_, planesCheck, targetsCheck := eng2.KillSwitchSnapshot()
	if planesCheck[string(domain.PlaneHost)] != domain.KillSwitchPlane || len(planesCheck) != 1 {
		t.Fatalf("planes mutated through snapshot: %v", planesCheck)
	}
	if targetsCheck["host:node-a"] != domain.KillSwitchTarget || len(targetsCheck) != 1 {
		t.Fatalf("targets mutated through snapshot: %v", targetsCheck)
	}

	reqA := reqForTarget("host:node-a")
	if got := eng2.effectiveKill(reqA); got != domain.KillSwitchFleet {
		t.Fatalf("precedence with fleet+plane+target = %q, want %q", got, domain.KillSwitchFleet)
	}
	if d := eng2.Evaluate(reqA); d.AllowExecute || !hasReason(d, domain.ReasonKillSwitchActive) || d.NextState != domain.StateEscalated {
		t.Fatalf("restored fleet kill decision = %+v", d)
	}

	// Clear fleet; plane must take precedence over target and spare other planes.
	eng2.SetKillSwitch("fleet", "", domain.KillSwitchClear)
	if err := eng2.SaveToStore(ctx, store); err != nil {
		t.Fatalf("SaveToStore clear fleet: %v", err)
	}
	eng3 := newTestEngine(t, now)
	if err := eng3.LoadFromStore(ctx, store); err != nil {
		t.Fatalf("LoadFromStore clear fleet: %v", err)
	}
	fleet, planes, targets = eng3.KillSwitchSnapshot()
	if fleet != domain.KillSwitchClear || planes[string(domain.PlaneHost)] != domain.KillSwitchPlane || targets["host:node-a"] != domain.KillSwitchTarget {
		t.Fatalf("after clear fleet: fleet=%q planes=%v targets=%v", fleet, planes, targets)
	}
	if got := eng3.effectiveKill(reqA); got != domain.KillSwitchPlane {
		t.Fatalf("precedence with plane+target = %q, want %q", got, domain.KillSwitchPlane)
	}
	if d := eng3.Evaluate(reqForTarget("host:node-b")); d.AllowExecute || !hasReason(d, domain.ReasonKillSwitchActive) || d.NextState != domain.StateEscalated {
		t.Fatalf("plane kill must block host:node-b: %+v", d)
	}
	reqK8s := reqForTarget("k8s:pod-a")
	reqK8s.Plane = domain.PlaneK8s
	if d := eng3.Evaluate(reqK8s); !d.AllowExecute {
		t.Fatalf("host plane kill must not block k8s plane: %+v", d)
	}

	// Clear plane; only target kill remains.
	eng3.SetKillSwitch("plane", string(domain.PlaneHost), domain.KillSwitchClear)
	if err := eng3.SaveToStore(ctx, store); err != nil {
		t.Fatalf("SaveToStore clear plane: %v", err)
	}
	eng4 := newTestEngine(t, now)
	if err := eng4.LoadFromStore(ctx, store); err != nil {
		t.Fatalf("LoadFromStore clear plane: %v", err)
	}
	fleet, planes, targets = eng4.KillSwitchSnapshot()
	if fleet != domain.KillSwitchClear || len(planes) != 0 || targets["host:node-a"] != domain.KillSwitchTarget {
		t.Fatalf("after clear plane: fleet=%q planes=%v targets=%v", fleet, planes, targets)
	}
	if got := eng4.effectiveKill(reqA); got != domain.KillSwitchTarget {
		t.Fatalf("precedence with target only = %q, want %q", got, domain.KillSwitchTarget)
	}
	if d := eng4.Evaluate(reqA); d.AllowExecute || !hasReason(d, domain.ReasonKillSwitchActive) || d.NextState != domain.StateEscalated {
		t.Fatalf("target kill must block host:node-a: %+v", d)
	}
	if d := eng4.Evaluate(reqForTarget("host:node-b")); !d.AllowExecute {
		t.Fatalf("target kill must not block host:node-b: %+v", d)
	}

	// Clear target; all scopes are clear.
	eng4.SetKillSwitch("target", "host:node-a", domain.KillSwitchClear)
	if err := eng4.SaveToStore(ctx, store); err != nil {
		t.Fatalf("SaveToStore clear target: %v", err)
	}
	eng5 := newTestEngine(t, now)
	if err := eng5.LoadFromStore(ctx, store); err != nil {
		t.Fatalf("LoadFromStore clear target: %v", err)
	}
	fleet, planes, targets = eng5.KillSwitchSnapshot()
	if fleet != domain.KillSwitchClear || planes == nil || len(planes) != 0 || targets == nil || len(targets) != 0 {
		t.Fatalf("after clear all: fleet=%q planes=%#v targets=%#v", fleet, planes, targets)
	}
	if d := eng5.Evaluate(reqA); !d.AllowExecute {
		t.Fatalf("cleared kill switches must allow host:node-a: %+v", d)
	}
}

func TestPersistOpenBreakerAndHalfOpenRecovery(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 2, 2, 10, 0, 0, 0, time.UTC)
	clock := start
	store := newFakeGuardrailStore()
	const target = "host:node-a"

	eng1 := newClockEngine(t, &clock)
	eng1.RecordHostOutcome(target, false)
	if d := eng1.Evaluate(reqForTarget(target)); !d.AllowExecute {
		t.Fatalf("single failure must keep breaker closed: %+v", d)
	}
	if err := eng1.SaveToStore(ctx, store); err != nil {
		t.Fatalf("SaveToStore 1 failure: %v", err)
	}

	// Restoring 1 failure means 1 more failure inside the window opens the breaker.
	eng2 := newClockEngine(t, &clock)
	if err := eng2.LoadFromStore(ctx, store); err != nil {
		t.Fatalf("LoadFromStore 1 failure: %v", err)
	}
	clock = start.Add(time.Minute)
	eng2.RecordHostOutcome(target, false)
	openAt := clock
	if d := eng2.Evaluate(reqForTarget(target)); d.AllowExecute || !hasReason(d, domain.ReasonBreaker) || d.NextState != domain.StateEscalated {
		t.Fatalf("second failure after restore must open breaker: %+v", d)
	}
	if err := eng2.SaveToStore(ctx, store); err != nil {
		t.Fatalf("SaveToStore open breaker: %v", err)
	}

	// Open breaker blocks ExecuteForward on restored engine.
	eng3 := newClockEngine(t, &clock)
	if err := eng3.LoadFromStore(ctx, store); err != nil {
		t.Fatalf("LoadFromStore open breaker: %v", err)
	}
	if d := eng3.Evaluate(reqForTarget(target)); d.AllowExecute || !hasReason(d, domain.ReasonBreaker) || d.NextState != domain.StateEscalated {
		t.Fatalf("restored open breaker must block forward: %+v", d)
	}

	// Advancing past OpenUntil moves restored breaker to half_open and admits a single probe.
	clock = openAt.Add(eng3.defaults.HostBreakerOpenDuration)
	probe := reqForTarget(target)
	probe.CedarAction = domain.CedarExecuteHalfOpenProbe
	if d := eng3.Evaluate(probe); !d.AllowExecute || d.DispatchTarget != domain.DispatchRunbookAuto {
		t.Fatalf("first half_open probe = %+v", d)
	}
	if d := eng3.Evaluate(probe); d.AllowExecute || !hasReason(d, domain.ReasonLockConflict) {
		t.Fatalf("second half_open probe must fail lock conflict: %+v", d)
	}
	if d := eng3.Evaluate(reqForTarget(target)); d.AllowExecute || !hasReason(d, domain.ReasonBreaker) {
		t.Fatalf("forward during half_open must be blocked: %+v", d)
	}

	// In-flight probeHeld=true must reset to false after restore so recovery can proceed.
	eng3.mu.Lock()
	heldBefore := eng3.hosts[target] != nil && eng3.hosts[target].probeHeld
	eng3.mu.Unlock()
	if !heldBefore {
		t.Fatal("expected probeHeld=true on eng3 while probe is in flight")
	}
	if err := eng3.SaveToStore(ctx, store); err != nil {
		t.Fatalf("SaveToStore half_open probeHeld: %v", err)
	}

	eng4 := newClockEngine(t, &clock)
	if err := eng4.LoadFromStore(ctx, store); err != nil {
		t.Fatalf("LoadFromStore half_open probeHeld: %v", err)
	}
	eng4.mu.Lock()
	heldAfter := eng4.hosts[target] != nil && eng4.hosts[target].probeHeld
	eng4.mu.Unlock()
	if heldAfter {
		t.Fatal("expected probeHeld to reset to false after restore")
	}
	if d := eng4.Evaluate(probe); !d.AllowExecute || d.DispatchTarget != domain.DispatchRunbookAuto {
		t.Fatalf("recovery probe after restart = %+v", d)
	}
	if d := eng4.Evaluate(probe); d.AllowExecute || !hasReason(d, domain.ReasonLockConflict) {
		t.Fatalf("duplicate probe after restart = %+v", d)
	}
	eng4.RecordHostOutcome(target, true)
	if d := eng4.Evaluate(reqForTarget(target)); !d.AllowExecute || d.DispatchTarget != domain.DispatchRunbookAuto {
		t.Fatalf("successful probe must close breaker: %+v", d)
	}

	// Restoring an open BreakerSnapshot directly sets seen=true.
	eng5 := newClockEngine(t, &clock)
	eng5.RestoreState(domain.GuardrailSnapshot{
		Breakers: map[string]domain.BreakerSnapshot{
			target: {
				State:     domain.BreakerOpen,
				OpenUntil: clock.Add(5 * time.Minute),
			},
		},
	})
	eng5.mu.Lock()
	seen := eng5.hosts[target] != nil && eng5.hosts[target].seen
	eng5.mu.Unlock()
	if !seen {
		t.Fatal("RestoreState must mark restored open breaker as seen=true")
	}
	if d := eng5.Evaluate(reqForTarget(target)); d.AllowExecute || !hasReason(d, domain.ReasonBreaker) || d.NextState != domain.StateEscalated {
		t.Fatalf("directly restored open breaker decision = %+v", d)
	}
}

func TestPersistCooldownAndRollbackBackoff(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 2, 3, 10, 0, 0, 0, time.UTC)
	clock := start
	store := newFakeGuardrailStore()
	target := targetWithNonZeroJitter(t)
	jitter := stableJitter(target)

	eng1 := newClockEngine(t, &clock)
	eng1.MarkTargetMutated(target)
	wantUntil := start.Add(eng1.defaults.PerTargetCooldown).Add(jitter)
	if err := eng1.SaveToStore(ctx, store); err != nil {
		t.Fatalf("SaveToStore cooldown: %v", err)
	}

	eng2 := newClockEngine(t, &clock)
	if err := eng2.LoadFromStore(ctx, store); err != nil {
		t.Fatalf("LoadFromStore cooldown: %v", err)
	}
	gotCD, ok := eng2.SnapshotState().Cooldowns[target]
	if !ok {
		t.Fatalf("missing cooldown for %s after restore", target)
	}
	if !gotCD.Until.Equal(wantUntil) || gotCD.Until.Location() != time.UTC {
		t.Fatalf("restored cooldown until = %v, want %v UTC (jitter=%s)", gotCD.Until, wantUntil, jitter)
	}
	// Exact sub-second jitter must keep target cooling past base PerTargetCooldown.
	clock = start.Add(eng2.defaults.PerTargetCooldown)
	if d := eng2.Evaluate(reqForTarget(target)); d.AllowExecute || !hasReason(d, domain.ReasonCooldown) || d.NextState != domain.StateAwaitingApproval {
		t.Fatalf("cooldown jitter must still block forward: %+v", d)
	}
	clock = wantUntil.Add(-time.Millisecond)
	if d := eng2.Evaluate(reqForTarget(target)); d.AllowExecute || !hasReason(d, domain.ReasonCooldown) || d.NextState != domain.StateAwaitingApproval {
		t.Fatalf("cooldown 1ms before expiry must block forward: %+v", d)
	}
	clock = wantUntil
	if d := eng2.Evaluate(reqForTarget(target)); !d.AllowExecute {
		t.Fatalf("cooldown at expiry must allow forward: %+v", d)
	}

	// Two rollbacks saved/restored escalate the 3rd rollback using RollbackCount == 2.
	rbStore := newFakeGuardrailStore()
	clock = start
	engRB1 := newClockEngine(t, &clock)
	engRB1.MarkTargetRolledBack(target)
	engRB1.MarkTargetRolledBack(target)
	if got := engRB1.SnapshotState().Cooldowns[target].RollbackCount; got != 2 {
		t.Fatalf("engRB1 RollbackCount = %d, want 2", got)
	}
	if err := engRB1.SaveToStore(ctx, rbStore); err != nil {
		t.Fatalf("SaveToStore rollback count: %v", err)
	}

	engRB2 := newClockEngine(t, &clock)
	if err := engRB2.LoadFromStore(ctx, rbStore); err != nil {
		t.Fatalf("LoadFromStore rollback count: %v", err)
	}
	if got := engRB2.SnapshotState().Cooldowns[target].RollbackCount; got != 2 {
		t.Fatalf("engRB2 restored RollbackCount = %d, want 2", got)
	}
	clock = start.Add(5 * time.Second)
	engRB2.MarkTargetRolledBack(target)

	singleWait := rollbackQuietFor(1, engRB2.defaults)
	thirdWait := rollbackQuietFor(3, engRB2.defaults)
	if thirdWait <= singleWait {
		t.Fatalf("expected thirdWait (%s) > singleWait (%s)", thirdWait, singleWait)
	}
	wantBackoffUntil := clock.Add(thirdWait).Add(jitter)
	gotRB := engRB2.SnapshotState().Cooldowns[target]
	if gotRB.RollbackCount != 3 || !gotRB.Until.Equal(wantBackoffUntil) {
		t.Fatalf("after 3rd rollback got %+v, want count=3 until=%v", gotRB, wantBackoffUntil)
	}
	clock = clock.Add(singleWait).Add(jitter)
	if d := engRB2.Evaluate(reqForTarget(target)); d.AllowExecute || !hasReason(d, domain.ReasonCooldown) || d.NextState != domain.StateAwaitingApproval {
		t.Fatalf("escalated backoff must outlast single rollback wait: %+v", d)
	}
	clock = wantBackoffUntil.Add(-time.Millisecond)
	if d := engRB2.Evaluate(reqForTarget(target)); d.AllowExecute || !hasReason(d, domain.ReasonCooldown) || d.NextState != domain.StateAwaitingApproval {
		t.Fatalf("escalated backoff 1ms before expiry must block: %+v", d)
	}
	clock = wantBackoffUntil
	if d := engRB2.Evaluate(reqForTarget(target)); !d.AllowExecute {
		t.Fatalf("escalated backoff expiry must allow: %+v", d)
	}
}

func TestPersistRunbookL3LockAndBinding(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 2, 4, 10, 0, 0, 0, time.UTC)
	clock := start
	store := newFakeGuardrailStore()
	const (
		rbID   = "rb-restart-unit"
		target = "host:node-a"
	)

	eng1 := newClockEngine(t, &clock)
	eng1.BindTargetRunbook(target, rbID)
	eng1.RecordRunbookOutcome(rbID, false, true)
	eng1.RecordRunbookOutcome(rbID, false, true)
	if err := eng1.SaveToStore(ctx, store); err != nil {
		t.Fatalf("SaveToStore runbook lock: %v", err)
	}

	eng2 := newClockEngine(t, &clock)
	if err := eng2.LoadFromStore(ctx, store); err != nil {
		t.Fatalf("LoadFromStore runbook lock: %v", err)
	}
	if !eng2.RunbookL3Locked(rbID) {
		t.Fatalf("expected %s L3 locked after restore", rbID)
	}
	locks := eng2.ListRunbookLocks()
	rec, ok := locks[rbID]
	if !ok || !rec.Locked || rec.Consecutive != 2 {
		t.Fatalf("ListRunbookLocks[%s] = (%+v, %v), want Locked=true Consecutive=2", rbID, rec, ok)
	}
	d := eng2.Evaluate(reqForTarget(target))
	if d.AllowExecute || d.DispatchTarget != domain.DispatchHumanTicket || d.NextState != domain.StateAwaitingApproval {
		t.Fatalf("locked runbook decision = %+v", d)
	}
	if !hasReason(d, domain.ReasonApprovalRequired) || !hasReason(d, domain.ReasonBreaker) {
		t.Fatalf("locked runbook reasons = %v, want approval+breaker", d.ReasonCodes)
	}
	approved := reqForTarget(target)
	approved.HumanApproved = true
	if d := eng2.Evaluate(approved); !d.AllowExecute || d.DispatchTarget != domain.DispatchHumanTicket {
		t.Fatalf("approved locked runbook should run as L2: %+v", d)
	}
	if d := eng2.Evaluate(reqForTarget("host:node-b")); !d.AllowExecute || d.DispatchTarget != domain.DispatchRunbookAuto {
		t.Fatalf("unbound host:node-b must remain L3: %+v", d)
	}

	// Unlock persists and clears Consecutive and Rollbacks; restored engine allows L3 again.
	eng2.UnlockRunbookL3(rbID)
	if err := eng2.SaveToStore(ctx, store); err != nil {
		t.Fatalf("SaveToStore unlock: %v", err)
	}
	eng3 := newClockEngine(t, &clock)
	if err := eng3.LoadFromStore(ctx, store); err != nil {
		t.Fatalf("LoadFromStore unlock: %v", err)
	}
	if eng3.RunbookL3Locked(rbID) {
		t.Fatalf("expected %s unlocked after restore", rbID)
	}
	unlocked := eng3.ListRunbookLocks()[rbID]
	if unlocked.Locked || unlocked.Consecutive != 0 || len(unlocked.Rollbacks) != 0 {
		t.Fatalf("unlocked rec = %+v, want cleared", unlocked)
	}
	if d := eng3.Evaluate(reqForTarget(target)); !d.AllowExecute || d.DispatchTarget != domain.DispatchRunbookAuto {
		t.Fatalf("unlocked restored runbook must allow L3: %+v", d)
	}

	// 24h rollback count lock survives restart (2 rollbacks -> restore -> 3rd locks L3).
	rbStore := newFakeGuardrailStore()
	const rbRollbacks = "rb-rollbacks"
	engRB1 := newClockEngine(t, &clock)
	engRB1.BindTargetRunbook(target, rbRollbacks)
	engRB1.RecordRunbookOutcome(rbRollbacks, true, false)
	engRB1.RecordRunbookOutcome(rbRollbacks, false, false)
	engRB1.RecordRunbookOutcome(rbRollbacks, true, false)
	engRB1.RecordRunbookOutcome(rbRollbacks, false, false)
	if engRB1.RunbookL3Locked(rbRollbacks) {
		t.Fatal("two rollbacks must not lock")
	}
	if err := engRB1.SaveToStore(ctx, rbStore); err != nil {
		t.Fatalf("SaveToStore 2 rollbacks: %v", err)
	}

	clock = start.Add(time.Hour)
	engRB2 := newClockEngine(t, &clock)
	if err := engRB2.LoadFromStore(ctx, rbStore); err != nil {
		t.Fatalf("LoadFromStore 2 rollbacks: %v", err)
	}
	preRec := engRB2.ListRunbookLocks()[rbRollbacks]
	if preRec.Locked || preRec.Consecutive != 0 || len(preRec.Rollbacks) != 2 {
		t.Fatalf("restored 2-rollback rec = %+v", preRec)
	}
	engRB2.RecordRunbookOutcome(rbRollbacks, true, false)
	if !engRB2.RunbookL3Locked(rbRollbacks) {
		t.Fatal("3rd rollback inside 24h after restore must lock L3")
	}
	if d := engRB2.Evaluate(reqForTarget(target)); d.AllowExecute || !hasReason(d, domain.ReasonApprovalRequired) || !hasReason(d, domain.ReasonBreaker) {
		t.Fatalf("24h rollback lock decision = %+v", d)
	}
	engRB2.UnlockRunbookL3(rbRollbacks)
	if err := engRB2.SaveToStore(ctx, rbStore); err != nil {
		t.Fatalf("SaveToStore unlock 24h rollbacks: %v", err)
	}
	engRB3 := newClockEngine(t, &clock)
	if err := engRB3.LoadFromStore(ctx, rbStore); err != nil {
		t.Fatalf("LoadFromStore unlock 24h rollbacks: %v", err)
	}
	afterUnlock := engRB3.ListRunbookLocks()[rbRollbacks]
	if afterUnlock.Locked || afterUnlock.Consecutive != 0 || len(afterUnlock.Rollbacks) != 0 {
		t.Fatalf("unlocked 24h rollback rec = %+v, want cleared", afterUnlock)
	}

	// Empty runbook ID does not persist; clearing target binding persists deletion.
	bindStore := newFakeGuardrailStore()
	eng4 := newClockEngine(t, &clock)
	eng4.AttachStore(bindStore)
	eng4.BindTargetRunbook(target, rbID)
	savesBefore := bindStore.saves()
	if savesBefore != 1 {
		t.Fatalf("expected 1 save after BindTargetRunbook, got %d", savesBefore)
	}
	eng4.RecordRunbookOutcome("", false, true)
	eng4.RecordRunbookOutcome("", true, false)
	eng4.UnlockRunbookL3("")
	if got := bindStore.saves(); got != savesBefore {
		t.Fatalf("empty runbook outcome/unlock persisted %d extra times", got-savesBefore)
	}
	eng4.BindTargetRunbook(target, "")
	if got := bindStore.saves(); got != savesBefore+1 {
		t.Fatalf("BindTargetRunbook clear saves = %d, want %d", got, savesBefore+1)
	}
	eng5 := newClockEngine(t, &clock)
	if err := eng5.LoadFromStore(ctx, bindStore); err != nil {
		t.Fatalf("LoadFromStore cleared binding: %v", err)
	}
	if _, exists := eng5.SnapshotState().TargetRunbooks[target]; exists {
		t.Fatalf("expected target binding %s deleted after restore", target)
	}
}

func TestSnapshotAndRestoreDeepCopyAndNormalization(t *testing.T) {
	loc := time.FixedZone("UTC+8", 8*3600)
	now := time.Date(2026, 2, 5, 18, 30, 0, 123456789, loc)
	sampleTime := time.Date(2026, 2, 5, 17, 0, 0, 987654321, loc)
	futureTime := time.Date(2026, 2, 5, 19, 0, 0, 555000000, loc)

	eng := newTestEngine(t, now)
	eng.SetKillSwitch("fleet", "", domain.KillSwitchFleet)
	eng.SetKillSwitch("plane", string(domain.PlaneHost), domain.KillSwitchPlane)
	eng.SetKillSwitch("target", "host:node-a", domain.KillSwitchTarget)
	eng.RecordHostOutcome("host:node-a", false)
	eng.MarkTargetMutated("host:node-a")
	eng.BindTargetRunbook("host:node-a", "rb-restart-unit")
	eng.RecordRunbookOutcome("rb-restart-unit", true, false)

	// Mutating SnapshotState output must not mutate engine internals.
	snap := eng.SnapshotState()
	snap.FleetKill = domain.KillSwitchClear
	snap.PlaneKills[string(domain.PlaneK8s)] = domain.KillSwitchPlane
	delete(snap.PlaneKills, string(domain.PlaneHost))
	snap.TargetKills["host:node-b"] = domain.KillSwitchTarget
	delete(snap.TargetKills, "host:node-a")
	b := snap.Breakers["host:node-a"]
	b.Failures[0] = time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	snap.Breakers["host:node-a"] = b
	snap.Breakers["host:node-b"] = domain.BreakerSnapshot{State: domain.BreakerOpen}
	snap.Cooldowns["host:node-a"] = domain.CooldownRecord{RollbackCount: 99}
	rb := snap.RunbookLocks["rb-restart-unit"]
	rb.Rollbacks[0] = time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	snap.RunbookLocks["rb-restart-unit"] = rb
	snap.TargetRunbooks["host:node-a"] = "rb-mutated"

	check := eng.SnapshotState()
	if check.FleetKill != domain.KillSwitchFleet {
		t.Fatalf("FleetKill mutated: %q", check.FleetKill)
	}
	if check.PlaneKills[string(domain.PlaneHost)] != domain.KillSwitchPlane || len(check.PlaneKills) != 1 {
		t.Fatalf("PlaneKills mutated: %v", check.PlaneKills)
	}
	if check.TargetKills["host:node-a"] != domain.KillSwitchTarget || len(check.TargetKills) != 1 {
		t.Fatalf("TargetKills mutated: %v", check.TargetKills)
	}
	if !check.Breakers["host:node-a"].Failures[0].Equal(now.UTC()) || len(check.Breakers) != 1 {
		t.Fatalf("Breakers mutated: %+v", check.Breakers)
	}
	if check.Cooldowns["host:node-a"].RollbackCount != 0 {
		t.Fatalf("Cooldowns mutated: %+v", check.Cooldowns)
	}
	if !check.RunbookLocks["rb-restart-unit"].Rollbacks[0].Equal(now.UTC()) {
		t.Fatalf("RunbookLocks mutated: %+v", check.RunbookLocks)
	}
	if check.TargetRunbooks["host:node-a"] != "rb-restart-unit" {
		t.Fatalf("TargetRunbooks mutated: %v", check.TargetRunbooks)
	}

	// Mutating ListRunbookLocks output must not mutate engine internals.
	locks := eng.ListRunbookLocks()
	lRec := locks["rb-restart-unit"]
	lRec.Rollbacks[0] = time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	lRec.Locked = true
	locks["rb-restart-unit"] = lRec
	locks["rb-fake"] = domain.RunbookLockRec{Locked: true}
	locksCheck := eng.ListRunbookLocks()
	if _, exists := locksCheck["rb-fake"]; exists {
		t.Fatalf("ListRunbookLocks map leaked mutation: %v", locksCheck)
	}
	if locksCheck["rb-restart-unit"].Locked || !locksCheck["rb-restart-unit"].Rollbacks[0].Equal(now.UTC()) {
		t.Fatalf("ListRunbookLocks slice/field leaked mutation: %+v", locksCheck["rb-restart-unit"])
	}

	// Mutating KillSwitchSnapshot output must not mutate engine internals.
	_, planes, targets := eng.KillSwitchSnapshot()
	planes["extra"] = domain.KillSwitchPlane
	targets["extra"] = domain.KillSwitchTarget
	_, planesAfter, targetsAfter := eng.KillSwitchSnapshot()
	if _, exists := planesAfter["extra"]; exists {
		t.Fatalf("KillSwitchSnapshot planes leaked mutation: %v", planesAfter)
	}
	if _, exists := targetsAfter["extra"]; exists {
		t.Fatalf("KillSwitchSnapshot targets leaked mutation: %v", targetsAfter)
	}

	// Mutating snapshot passed to RestoreState after the call must not affect engine.
	inSnap := domain.GuardrailSnapshot{
		FleetKill:   domain.KillSwitchClear,
		PlaneKills:  map[string]domain.KillSwitchState{string(domain.PlaneHost): domain.KillSwitchPlane},
		TargetKills: map[string]domain.KillSwitchState{"host:node-a": domain.KillSwitchTarget},
		Breakers: map[string]domain.BreakerSnapshot{
			"host:node-a": {State: domain.BreakerOpen, Failures: []time.Time{sampleTime}, OpenUntil: futureTime},
		},
		Cooldowns: map[string]domain.CooldownRecord{
			"host:node-a": {Until: futureTime, RollbackCount: 2},
		},
		RunbookLocks: map[string]domain.RunbookLockRec{
			"rb-in": {Consecutive: 1, Rollbacks: []time.Time{sampleTime}, Locked: true},
		},
		TargetRunbooks: map[string]string{"host:node-a": "rb-in"},
	}
	eng.RestoreState(inSnap)
	inSnap.PlaneKills[string(domain.PlaneK8s)] = domain.KillSwitchPlane
	inSnap.TargetKills["host:node-b"] = domain.KillSwitchTarget
	inSnap.Breakers["host:node-a"].Failures[0] = time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	inSnap.RunbookLocks["rb-in"].Rollbacks[0] = time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	inSnap.TargetRunbooks["host:node-a"] = "rb-mutated"

	afterRestore := eng.SnapshotState()
	if len(afterRestore.PlaneKills) != 1 || len(afterRestore.TargetKills) != 1 {
		t.Fatalf("RestoreState retained caller map reference: planes=%v targets=%v", afterRestore.PlaneKills, afterRestore.TargetKills)
	}
	if !afterRestore.Breakers["host:node-a"].Failures[0].Equal(sampleTime) {
		t.Fatalf("RestoreState retained caller breaker failures slice: %+v", afterRestore.Breakers["host:node-a"])
	}
	if !afterRestore.RunbookLocks["rb-in"].Rollbacks[0].Equal(sampleTime) {
		t.Fatalf("RestoreState retained caller runbook rollbacks slice: %+v", afterRestore.RunbookLocks["rb-in"])
	}
	if afterRestore.TargetRunbooks["host:node-a"] != "rb-in" {
		t.Fatalf("RestoreState retained caller TargetRunbooks map: %v", afterRestore.TargetRunbooks)
	}

	// Zero-value RestoreState normalizes empty FleetKill and nil maps.
	eng.RestoreState(domain.GuardrailSnapshot{})
	empty := eng.SnapshotState()
	if empty.FleetKill != domain.KillSwitchClear {
		t.Fatalf("empty FleetKill = %q, want %q", empty.FleetKill, domain.KillSwitchClear)
	}
	if empty.PlaneKills == nil || len(empty.PlaneKills) != 0 ||
		empty.TargetKills == nil || len(empty.TargetKills) != 0 ||
		empty.Breakers == nil || len(empty.Breakers) != 0 ||
		empty.Cooldowns == nil || len(empty.Cooldowns) != 0 ||
		empty.RunbookLocks == nil || len(empty.RunbookLocks) != 0 ||
		empty.TargetRunbooks == nil || len(empty.TargetRunbooks) != 0 {
		t.Fatalf("expected non-nil empty maps after zero RestoreState, got %#v", empty)
	}
	if !empty.UpdatedAt.Equal(now.UTC()) || empty.UpdatedAt.Location() != time.UTC {
		t.Fatalf("UpdatedAt = %v (%v), want %v UTC", empty.UpdatedAt, empty.UpdatedAt.Location(), now.UTC())
	}

	// Dirty RestoreState normalizes states, clamps negatives, drops empties/clears,
	// preserves zero times, avoids phantom RunbookLocks, and converts times to UTC.
	eng.RestoreState(domain.GuardrailSnapshot{
		FleetKill: "",
		PlaneKills: map[string]domain.KillSwitchState{
			"host":  domain.KillSwitchClear,
			"other": "",
			"k8s":   domain.KillSwitchPlane,
		},
		TargetKills: map[string]domain.KillSwitchState{
			"host:node-a": domain.KillSwitchClear,
			"host:node-b": "",
			"host:node-c": domain.KillSwitchTarget,
		},
		Breakers: map[string]domain.BreakerSnapshot{
			"host:node-a": {State: domain.BreakerState("bogus"), Failures: []time.Time{sampleTime}, OpenUntil: time.Time{}},
			"host:node-b": {State: domain.BreakerOpen, OpenUntil: futureTime},
		},
		Cooldowns: map[string]domain.CooldownRecord{
			"host:node-a": {Until: sampleTime, RollbackCount: -5},
			"host:node-b": {Until: time.Time{}, RollbackCount: 2},
		},
		RunbookLocks: map[string]domain.RunbookLockRec{
			"":       {Consecutive: 3, Locked: true},
			"rb-neg": {Consecutive: -4, Rollbacks: []time.Time{sampleTime}, Locked: false},
		},
		TargetRunbooks: map[string]string{
			"host:node-a": "",
			"host:node-b": "rb-bound-only",
		},
	})
	norm := eng.SnapshotState()
	if norm.FleetKill != domain.KillSwitchClear {
		t.Fatalf("normalized FleetKill = %q", norm.FleetKill)
	}
	if len(norm.PlaneKills) != 1 || norm.PlaneKills["k8s"] != domain.KillSwitchPlane {
		t.Fatalf("normalized PlaneKills = %v", norm.PlaneKills)
	}
	if len(norm.TargetKills) != 1 || norm.TargetKills["host:node-c"] != domain.KillSwitchTarget {
		t.Fatalf("normalized TargetKills = %v", norm.TargetKills)
	}
	ba := norm.Breakers["host:node-a"]
	if ba.State != domain.BreakerClosed || !ba.OpenUntil.IsZero() {
		t.Fatalf("normalized breaker host:node-a = %+v", ba)
	}
	if len(ba.Failures) != 1 || !ba.Failures[0].Equal(sampleTime) || ba.Failures[0].Location() != time.UTC {
		t.Fatalf("normalized breaker failures = %v", ba.Failures)
	}
	bb := norm.Breakers["host:node-b"]
	if bb.State != domain.BreakerOpen || !bb.OpenUntil.Equal(futureTime) || bb.OpenUntil.Location() != time.UTC {
		t.Fatalf("normalized breaker host:node-b = %+v", bb)
	}
	ca := norm.Cooldowns["host:node-a"]
	if ca.RollbackCount != 0 || !ca.Until.Equal(sampleTime) || ca.Until.Location() != time.UTC {
		t.Fatalf("normalized cooldown host:node-a = %+v", ca)
	}
	cb := norm.Cooldowns["host:node-b"]
	if cb.RollbackCount != 2 || !cb.Until.IsZero() {
		t.Fatalf("normalized cooldown host:node-b = %+v", cb)
	}
	if _, exists := norm.RunbookLocks[""]; exists {
		t.Fatalf("empty runbook ID should be ignored: %v", norm.RunbookLocks)
	}
	rbNeg := norm.RunbookLocks["rb-neg"]
	if rbNeg.Consecutive != 0 || len(rbNeg.Rollbacks) != 1 || !rbNeg.Rollbacks[0].Equal(sampleTime) || rbNeg.Rollbacks[0].Location() != time.UTC {
		t.Fatalf("normalized runbook rb-neg = %+v", rbNeg)
	}
	if _, exists := norm.TargetRunbooks["host:node-a"]; exists {
		t.Fatalf("empty targetRunbook binding should be ignored: %v", norm.TargetRunbooks)
	}
	if norm.TargetRunbooks["host:node-b"] != "rb-bound-only" {
		t.Fatalf("expected targetRunbook host:node-b=rb-bound-only, got %v", norm.TargetRunbooks)
	}
	if _, exists := norm.RunbookLocks["rb-bound-only"]; exists {
		t.Fatalf("TargetRunbooks binding created phantom RunbookLocks entry: %v", norm.RunbookLocks)
	}
	if _, exists := eng.ListRunbookLocks()["rb-bound-only"]; exists {
		t.Fatalf("TargetRunbooks binding created phantom ListRunbookLocks entry")
	}
	if !norm.UpdatedAt.Equal(now.UTC()) || norm.UpdatedAt.Location() != time.UTC {
		t.Fatalf("normalized UpdatedAt = %v (%v), want %v UTC", norm.UpdatedAt, norm.UpdatedAt.Location(), now.UTC())
	}

	// Non-seen breaker entries must not be exported by SnapshotState.
	eng.mu.Lock()
	eng.hosts["host:ghost"] = &hostBreaker{state: domain.BreakerOpen, seen: false}
	eng.mu.Unlock()
	if _, exists := eng.SnapshotState().Breakers["host:ghost"]; exists {
		t.Fatal("SnapshotState exported non-seen breaker entry")
	}
}

func TestAttachStoreAutoLoadPersistAndErrors(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 2, 6, 10, 0, 0, 0, time.UTC)
	store := newFakeGuardrailStore()

	eng1 := newTestEngine(t, now)
	eng1.AttachStore(store)
	if store.loads() != 1 {
		t.Fatalf("AttachStore load calls = %d, want 1", store.loads())
	}
	if err := eng1.LastPersistError(); err != nil {
		t.Fatalf("unexpected initial LastPersistError: %v", err)
	}

	wantSaves := 0
	assertSaveInc := func(label string) {
		t.Helper()
		wantSaves++
		if got := store.saves(); got != wantSaves {
			t.Fatalf("%s: saveCalls = %d, want %d", label, got, wantSaves)
		}
	}

	eng1.SetKillSwitch("fleet", "", domain.KillSwitchFleet)
	assertSaveInc("SetKillSwitch fleet")
	eng1.SetKillSwitch("plane", string(domain.PlaneHost), domain.KillSwitchPlane)
	assertSaveInc("SetKillSwitch plane")
	eng1.SetKillSwitch("plane", string(domain.PlaneHost), domain.KillSwitchClear)
	assertSaveInc("SetKillSwitch clear plane")
	eng1.SetKillSwitch("target", "host:node-a", domain.KillSwitchTarget)
	assertSaveInc("SetKillSwitch target")
	eng1.SetKillSwitch("target", "host:node-a", domain.KillSwitchClear)
	assertSaveInc("SetKillSwitch clear target")
	eng1.SetKillSwitch("fleet", "", domain.KillSwitchClear)
	assertSaveInc("SetKillSwitch clear fleet")
	eng1.RecordHostOutcome("host:node-a", false)
	assertSaveInc("RecordHostOutcome")
	eng1.RecordRunbookOutcome("rb-restart-unit", false, true)
	assertSaveInc("RecordRunbookOutcome")
	eng1.UnlockRunbookL3("rb-restart-unit")
	assertSaveInc("UnlockRunbookL3")
	eng1.BindTargetRunbook("host:node-a", "rb-restart-unit")
	assertSaveInc("BindTargetRunbook")
	eng1.BindTargetRunbook("host:node-a", "")
	assertSaveInc("BindTargetRunbook clear")
	eng1.MarkTargetMutated("host:node-a")
	assertSaveInc("MarkTargetMutated")
	eng1.MarkTargetRolledBack("host:node-a")
	assertSaveInc("MarkTargetRolledBack")

	// Set non-trivial state via eng1 and verify eng2.AttachStore auto-loads it.
	eng1.SetKillSwitch("target", "host:node-b", domain.KillSwitchTarget)
	eng1.BindTargetRunbook("host:node-a", "rb-restart-unit")
	eng1.RecordRunbookOutcome("rb-restart-unit", false, true)
	eng1.RecordRunbookOutcome("rb-restart-unit", false, true)

	eng2 := newTestEngine(t, now)
	eng2.AttachStore(store)
	if store.loads() != 2 {
		t.Fatalf("eng2.AttachStore load calls = %d, want 2", store.loads())
	}
	snap1, err := json.Marshal(eng1.SnapshotState())
	if err != nil {
		t.Fatalf("marshal eng1: %v", err)
	}
	snap2, err := json.Marshal(eng2.SnapshotState())
	if err != nil {
		t.Fatalf("marshal eng2: %v", err)
	}
	if string(snap1) != string(snap2) {
		t.Fatalf("eng2 auto-loaded snapshot mismatch:\ngot:  %s\nwant: %s", snap2, snap1)
	}

	// Nil store arguments must fail.
	if err := eng1.LoadFromStore(ctx, nil); err == nil {
		t.Fatal("LoadFromStore(nil) must return error")
	}
	if err := eng1.SaveToStore(ctx, nil); err == nil {
		t.Fatal("SaveToStore(nil) must return error")
	}

	// LoadFromStore wraps errors and preserves existing in-memory state.
	loadSentinel := errors.New("load boom")
	badLoad := newFakeGuardrailStore()
	badLoad.setLoadErr(loadSentinel)
	err = eng2.LoadFromStore(ctx, badLoad)
	if !errors.Is(err, loadSentinel) {
		t.Fatalf("LoadFromStore err = %v, want wrap %v", err, loadSentinel)
	}
	_, _, targets := eng2.KillSwitchSnapshot()
	if targets["host:node-b"] != domain.KillSwitchTarget {
		t.Fatalf("failed LoadFromStore overwrote target kill state: %v", targets)
	}

	// SaveToStore wraps errors, accepts uncomparable stores, and leaves LastPersistError untouched.
	explicitSaveSentinel := errors.New("explicit save boom")
	err = eng1.SaveToStore(ctx, uncomparableGuardrailStore{tags: []string{"a"}, saveErr: explicitSaveSentinel})
	if !errors.Is(err, explicitSaveSentinel) {
		t.Fatalf("SaveToStore(uncomparable) err = %v, want wrap %v", err, explicitSaveSentinel)
	}
	if got := eng1.LastPersistError(); got != nil {
		t.Fatalf("explicit SaveToStore error overwrote LastPersistError: %v", got)
	}

	// Attached store save failure sets LastPersistError; explicit SaveToStore must not overwrite it.
	attachedSaveSentinel := errors.New("attached save boom")
	store.setSaveErr(attachedSaveSentinel)
	eng1.SetKillSwitch("fleet", "", domain.KillSwitchFleet)
	if got := eng1.LastPersistError(); !errors.Is(got, attachedSaveSentinel) {
		t.Fatalf("LastPersistError = %v, want wrap %v", got, attachedSaveSentinel)
	}
	err = eng1.SaveToStore(ctx, uncomparableGuardrailStore{tags: []string{"b"}, saveErr: explicitSaveSentinel})
	if !errors.Is(err, explicitSaveSentinel) {
		t.Fatalf("SaveToStore(uncomparable) second err = %v, want wrap %v", err, explicitSaveSentinel)
	}
	if got := eng1.LastPersistError(); !errors.Is(got, attachedSaveSentinel) {
		t.Fatalf("explicit SaveToStore overwrote existing LastPersistError: got %v, want %v", got, attachedSaveSentinel)
	}

	// Subsequent successful save clears LastPersistError back to nil.
	store.setSaveErr(nil)
	eng1.SetKillSwitch("fleet", "", domain.KillSwitchClear)
	if got := eng1.LastPersistError(); got != nil {
		t.Fatalf("LastPersistError after recovery save = %v, want nil", got)
	}

	// AttachStore with failing load keeps existing state, leaves the failed store
	// unattached (so later mutations cannot overwrite it), and records wrapped error.
	eng1.AttachStore(badLoad)
	if got := eng1.LastPersistError(); !errors.Is(got, loadSentinel) {
		t.Fatalf("AttachStore failing load LastPersistError = %v, want wrap %v", got, loadSentinel)
	}
	_, _, targets = eng1.KillSwitchSnapshot()
	if targets["host:node-b"] != domain.KillSwitchTarget {
		t.Fatalf("failing AttachStore load overwrote existing state: %v", targets)
	}
	eng1.SetKillSwitch("target", "host:node-c", domain.KillSwitchTarget)
	if got := badLoad.saves(); got != 0 {
		t.Fatalf("failed AttachStore must not bind store for writes, got %d saves", got)
	}
	eng1.SetKillSwitch("target", "host:node-c", domain.KillSwitchClear)
	// Previous healthy store remained attached and still accepts saves, clearing LastPersistError.
	if got := eng1.LastPersistError(); got != nil {
		t.Fatalf("expected previous healthy store to stay attached after failed swap, LastPersistError = %v", got)
	}

	// Fresh engine with failing initial AttachStore stays unattached so mutations cannot wipe store.
	engFresh := newTestEngine(t, now)
	engFresh.AttachStore(badLoad)
	if got := engFresh.LastPersistError(); !errors.Is(got, loadSentinel) {
		t.Fatalf("fresh AttachStore failing load LastPersistError = %v, want wrap %v", got, loadSentinel)
	}
	engFresh.MarkTargetMutated("host:node-a")
	if got := badLoad.saves(); got != 0 {
		t.Fatalf("fresh failed AttachStore must not write to badLoad, got %d saves", got)
	}

	// AttachStore(nil) detaches store and clears LastPersistError.
	eng1.AttachStore(nil)
	if got := eng1.LastPersistError(); got != nil {
		t.Fatalf("LastPersistError after AttachStore(nil) = %v, want nil", got)
	}
	savesBeforeDetach := store.saves()
	eng1.SetKillSwitch("fleet", "", domain.KillSwitchFleet)
	if got := store.saves(); got != savesBeforeDetach {
		t.Fatalf("detached engine still saved to old store: got %d, want %d", got, savesBeforeDetach)
	}

	// Attaching and explicitly saving with uncomparable concrete stores must not panic.
	eng3 := newTestEngine(t, now)
	eng3.AttachStore(uncomparableGuardrailStore{tags: []string{"x"}})
	eng3.SetKillSwitch("plane", string(domain.PlaneHost), domain.KillSwitchPlane)
	if err := eng3.SaveToStore(ctx, uncomparableGuardrailStore{tags: []string{"y"}}); err != nil {
		t.Fatalf("SaveToStore with uncomparable store: %v", err)
	}
}

func TestEvaluateNotBlockedBySlowStoreAndConcurrentPersistence(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 2, 7, 10, 0, 0, 0, time.UTC)

	// 1. Evaluate must complete while SaveGuardrailState is blocked (e.mu not held during I/O).
	slowStore := newFakeGuardrailStore()
	eng := newTestEngine(t, now)
	eng.AttachStore(slowStore)

	saveStarted := make(chan struct{})
	releaseSave := make(chan struct{})
	var releaseSaveOnce sync.Once
	unblockSave := func() { releaseSaveOnce.Do(func() { close(releaseSave) }) }
	defer unblockSave()
	var startOnce sync.Once
	slowStore.setOnSave(func(domain.GuardrailSnapshot) {
		startOnce.Do(func() {
			close(saveStarted)
			<-releaseSave
		})
	})

	var mutateWG sync.WaitGroup
	mutateWG.Add(1)
	go func() {
		defer mutateWG.Done()
		eng.SetKillSwitch("target", "host:node-b", domain.KillSwitchTarget)
	}()

	waitChan(t, saveStarted, "slow SaveGuardrailState to start")

	evalDone := make(chan domain.PolicyDecision, 1)
	go func() {
		evalDone <- eng.Evaluate(reqForTarget("host:node-a"))
	}()

	timer := time.NewTimer(2 * time.Second)
	select {
	case d := <-evalDone:
		timer.Stop()
		if !d.AllowExecute {
			t.Fatalf("Evaluate on unrelated host:node-a = %+v, want allow", d)
		}
	case <-timer.C:
		unblockSave()
		mutateWG.Wait()
		t.Fatal("Evaluate blocked while SaveGuardrailState was waiting")
	}
	unblockSave()
	mutateWG.Wait()

	// 2. Concurrent save ordering: delayed first save must not overwrite newer state.
	orderStore := newFakeGuardrailStore()
	engOrder := newTestEngine(t, now)
	engOrder.AttachStore(orderStore)

	const target = "host:node-a"
	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	var releaseFirstOnce sync.Once
	unblockFirst := func() { releaseFirstOnce.Do(func() { close(releaseFirst) }) }
	defer unblockFirst()
	var firstOnce sync.Once
	orderStore.setOnSave(func(domain.GuardrailSnapshot) {
		firstOnce.Do(func() {
			close(firstStarted)
			<-releaseFirst
		})
	})

	var orderWG sync.WaitGroup
	orderWG.Add(1)
	go func() {
		defer orderWG.Done()
		engOrder.SetKillSwitch("target", target, domain.KillSwitchTarget)
	}()

	waitChan(t, firstStarted, "first save in ordering test")

	orderWG.Add(1)
	go func() {
		defer orderWG.Done()
		engOrder.SetKillSwitch("target", target, domain.KillSwitchClear)
	}()

	waitUntil(t, func() bool {
		_, _, targets := engOrder.KillSwitchSnapshot()
		_, exists := targets[target]
		return !exists
	}, "second mutation to clear target before releasing first save")

	unblockFirst()
	orderWG.Wait()

	loaded, err := orderStore.LoadGuardrailState(ctx)
	if err != nil {
		t.Fatalf("LoadGuardrailState after concurrent saves: %v", err)
	}
	if _, exists := loaded.TargetKills[target]; exists {
		t.Fatalf("stale first save overwrote newer cleared state: %v", loaded.TargetKills)
	}
	if got := orderStore.saves(); got != 2 {
		t.Fatalf("expected 2 serialized saves, got %d", got)
	}

	// 3. Concurrent mutation during LoadFromStore must not be clobbered by stale load.
	loadRaceStore := newFakeGuardrailStore()
	engLoadRace := newTestEngine(t, now)
	loadStarted := make(chan struct{})
	releaseLoad := make(chan struct{})
	var releaseLoadOnce sync.Once
	unblockLoad := func() { releaseLoadOnce.Do(func() { close(releaseLoad) }) }
	defer unblockLoad()
	loadRaceStore.setOnLoad(func() {
		close(loadStarted)
		<-releaseLoad
	})
	loadErrCh := make(chan error, 1)
	go func() {
		loadErrCh <- engLoadRace.LoadFromStore(ctx, loadRaceStore)
	}()
	waitChan(t, loadStarted, "LoadFromStore to enter store")
	engLoadRace.SetKillSwitch("fleet", "", domain.KillSwitchFleet)
	unblockLoad()
	if err := <-loadErrCh; err == nil {
		t.Fatal("expected LoadFromStore to reject stale load after concurrent SetKillSwitch")
	}
	fleet, _, _ := engLoadRace.KillSwitchSnapshot()
	if fleet != domain.KillSwitchFleet {
		t.Fatalf("concurrent SetKillSwitch was clobbered by stale load: fleet=%q", fleet)
	}

	// 3. Stress test all persistence and guardrail methods concurrently under -race.
	raceStore := newFakeGuardrailStore()
	engRace := newTestEngine(t, now)
	engRace.AttachStore(raceStore)

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			tgt := fmt.Sprintf("host:node-%d", id)
			rbID := fmt.Sprintf("rb-%d", id%3)
			for i := 0; i < 20; i++ {
				if i%2 == 0 {
					engRace.SetKillSwitch("target", tgt, domain.KillSwitchTarget)
				} else {
					engRace.SetKillSwitch("target", tgt, domain.KillSwitchClear)
				}
				engRace.RecordHostOutcome(tgt, i%3 == 0)
				engRace.BindTargetRunbook(tgt, rbID)
				engRace.RecordRunbookOutcome(rbID, i%4 == 0, i%2 == 0)
				if i%5 == 0 {
					engRace.UnlockRunbookL3(rbID)
				}
				engRace.MarkTargetMutated(tgt)
				if i%3 == 0 {
					engRace.MarkTargetRolledBack(tgt)
				}
				_ = engRace.Evaluate(reqForTarget(tgt))
				snap := engRace.SnapshotState()
				if i%7 == 0 {
					engRace.RestoreState(snap)
				}
				_, _, _ = engRace.KillSwitchSnapshot()
				_ = engRace.ListRunbookLocks()
				if i%10 == 0 {
					engRace.AttachStore(raceStore)
				}
				_ = engRace.SaveToStore(ctx, raceStore)
				_ = engRace.LoadFromStore(ctx, raceStore)
				_ = engRace.LastPersistError()
			}
		}(g)
	}
	wg.Wait()
}

func newClockEngine(t *testing.T, clock *time.Time) *Engine {
	t.Helper()
	eng, err := NewEngine(baselinePath(t), domain.DefaultRuntimeDefaults(), func() time.Time { return *clock })
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return eng
}

func reqForTarget(target string) domain.PolicyRequest {
	req := l3Forward()
	req.TargetRef = target
	return req
}

func targetWithNonZeroJitter(t *testing.T) string {
	t.Helper()
	for i := 0; i < 32; i++ {
		target := fmt.Sprintf("host:node-%c", 'a'+i)
		if stableJitter(target) > 0 {
			return target
		}
	}
	t.Fatal("failed to find synthetic target with non-zero stableJitter")
	return ""
}

func waitChan(t *testing.T, ch <-chan struct{}, desc string) {
	t.Helper()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		t.Fatalf("timed out waiting for %s", desc)
	}
}

func waitUntil(t *testing.T, cond func() bool, desc string) {
	t.Helper()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for !cond() {
		select {
		case <-timer.C:
			t.Fatalf("timed out waiting for %s", desc)
		case <-ticker.C:
		}
	}
}

// neverRejectRand keeps the adaptive throttle deterministic: P(reject) = n/(n+1)
// stays below this value for any realistic attempt count.
func neverRejectRand() float64 { return 0.999999 }

func TestPersistFailureFailsClosedForwardButNotRollback(t *testing.T) {
	now := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	const target = "host:node-a"
	probeReq := func() domain.PolicyRequest {
		r := reqForTarget(target)
		r.CedarAction = domain.CedarExecuteHalfOpenProbe
		r.Breaker = domain.BreakerHalfOpen
		return r
	}
	rollbackReq := func() domain.PolicyRequest {
		r := reqForTarget(target)
		r.CedarAction = domain.CedarExecuteRollback
		return r
	}
	assertFailClosed := func(label string, d domain.PolicyDecision) {
		t.Helper()
		if d.AllowExecute || d.NextState != domain.StateEscalated || !hasReason(d, domain.ReasonInconclusive) {
			t.Fatalf("%s: decision = %+v, want fail-closed ESCALATED/INCONCLUSIVE", label, d)
		}
	}

	store := newFakeGuardrailStore()
	eng := newTestEngine(t, now)
	eng.SetRandFn(neverRejectRand)
	eng.AttachStore(store)
	if d := eng.Evaluate(reqForTarget(target)); !d.AllowExecute {
		t.Fatalf("healthy forward = %+v, want allow", d)
	}

	// An automatic save failure arms fail-closed for forward and probe only.
	sentinel := errors.New("disk full")
	store.setSaveErr(sentinel)
	eng.MarkTargetMutated("host:node-z")
	if got := eng.LastPersistError(); !errors.Is(got, sentinel) {
		t.Fatalf("LastPersistError = %v, want wrap %v", got, sentinel)
	}
	assertFailClosed("forward with persist error", eng.Evaluate(reqForTarget(target)))
	assertFailClosed("probe with persist error", eng.Evaluate(probeReq()))
	if d := eng.Evaluate(rollbackReq()); !d.AllowExecute {
		t.Fatalf("bound rollback must pass despite persist error: %+v", d)
	}
	// The denied probe must not leave the half-open slot held.
	eng.mu.Lock()
	held := eng.hosts[target] != nil && eng.hosts[target].probeHeld
	eng.mu.Unlock()
	if held {
		t.Fatal("fail-closed probe denial leaked the half-open probe slot")
	}

	// Once the store recovers, the denial schedules a retry save that clears the error.
	store.setSaveErr(nil)
	savesBefore := store.saves()
	assertFailClosed("forward observing stale persist error", eng.Evaluate(reqForTarget(target)))
	if got := store.saves(); got <= savesBefore {
		t.Fatalf("fail-closed denial did not retry persistence: saves %d -> %d", savesBefore, got)
	}
	if err := eng.LastPersistError(); err != nil {
		t.Fatalf("LastPersistError after retry = %v, want nil", err)
	}
	if d := eng.Evaluate(reqForTarget(target)); !d.AllowExecute {
		t.Fatalf("forward after recovery = %+v, want allow", d)
	}

	// A save failure while persisting this evaluation's own throttle attempt
	// denies that very forward instead of letting it run on unpersisted state.
	store.setSaveErr(sentinel)
	assertFailClosed("forward whose throttle save failed", eng.Evaluate(reqForTarget("host:node-b")))
	store.setSaveErr(nil)

	// A fresh engine whose initial load failed is unhydrated: forward is denied
	// without writing to the failed store; rollback stays permitted.
	badLoad := newFakeGuardrailStore()
	badLoad.setLoadErr(errors.New("load boom"))
	fresh := newTestEngine(t, now)
	fresh.SetRandFn(neverRejectRand)
	fresh.AttachStore(badLoad)
	assertFailClosed("unhydrated forward", fresh.Evaluate(reqForTarget(target)))
	assertFailClosed("unhydrated probe", fresh.Evaluate(probeReq()))
	if d := fresh.Evaluate(rollbackReq()); !d.AllowExecute {
		t.Fatalf("unhydrated rollback = %+v, want allow", d)
	}
	if got := badLoad.saves(); got != 0 {
		t.Fatalf("unhydrated engine wrote %d times to the failed store", got)
	}
}

func TestThrottleWindowPersistRoundtrip(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, 3, 2, 10, 0, 0, 0, time.UTC)
	store := newFakeGuardrailStore()
	eng := newClockEngine(t, &clock)
	eng.SetRandFn(neverRejectRand)
	eng.AttachStore(store)

	for i := 0; i < 6; i++ {
		clock = clock.Add(time.Second)
		if d := eng.Evaluate(reqForTarget(fmt.Sprintf("host:node-%d", i))); !d.AllowExecute {
			t.Fatalf("forward %d = %+v, want allow", i, d)
		}
	}
	loaded, err := store.LoadGuardrailState(ctx)
	if err != nil {
		t.Fatalf("LoadGuardrailState: %v", err)
	}
	if loaded.Throttle == nil || len(loaded.Throttle.Attempts) != 6 || len(loaded.Throttle.Accepts) != 0 {
		t.Fatalf("persisted throttle after attempts = %+v, want 6 attempts", loaded.Throttle)
	}

	eng.RecordHostOutcome("host:node-0", true)
	loaded, err = store.LoadGuardrailState(ctx)
	if err != nil {
		t.Fatalf("LoadGuardrailState: %v", err)
	}
	if loaded.Throttle == nil || len(loaded.Throttle.Attempts) != 6 || len(loaded.Throttle.Accepts) != 1 {
		t.Fatalf("persisted throttle after accept = %+v, want 6 attempts / 1 accept", loaded.Throttle)
	}
	for _, at := range append(append([]time.Time(nil), loaded.Throttle.Attempts...), loaded.Throttle.Accepts...) {
		if at.Location() != time.UTC {
			t.Fatalf("persisted throttle timestamp %v not UTC", at)
		}
	}

	// A restarted engine recovers the same sliding window and reject probability.
	want := eng.throttle.RejectProbability(clock)
	if want <= 0 {
		t.Fatalf("expected non-zero reject probability, got %v", want)
	}
	eng2 := newClockEngine(t, &clock)
	eng2.AttachStore(store)
	if err := eng2.LastPersistError(); err != nil {
		t.Fatalf("eng2 AttachStore: %v", err)
	}
	if got := eng2.throttle.RejectProbability(clock); got != want {
		t.Fatalf("restored reject probability = %v, want %v", got, want)
	}
	s1, _ := json.Marshal(eng.SnapshotState().Throttle)
	s2, _ := json.Marshal(eng2.SnapshotState().Throttle)
	if string(s1) != string(s2) {
		t.Fatalf("restored throttle snapshot mismatch:\ngot:  %s\nwant: %s", s2, s1)
	}

	// An attempt recorded while another save holds the persistence lock must not
	// block Evaluate and must be flushed by the lock holder before it returns.
	saveStarted := make(chan struct{})
	releaseSave := make(chan struct{})
	var startOnce sync.Once
	store.setOnSave(func(domain.GuardrailSnapshot) {
		startOnce.Do(func() {
			close(saveStarted)
			<-releaseSave
		})
	})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		eng.SetKillSwitch("target", "host:frozen", domain.KillSwitchTarget)
	}()
	waitChan(t, saveStarted, "blocking save to start")
	evalDone := make(chan domain.PolicyDecision, 1)
	go func() { evalDone <- eng.Evaluate(reqForTarget("host:node-late")) }()
	select {
	case <-evalDone:
	case <-time.After(2 * time.Second):
		close(releaseSave)
		wg.Wait()
		t.Fatal("Evaluate blocked behind an in-flight save")
	}
	close(releaseSave)
	wg.Wait()
	loaded, err = store.LoadGuardrailState(ctx)
	if err != nil {
		t.Fatalf("LoadGuardrailState: %v", err)
	}
	if loaded.Throttle == nil || len(loaded.Throttle.Attempts) != 7 {
		t.Fatalf("attempt recorded during contended save was not flushed: %+v", loaded.Throttle)
	}
	store.setOnSave(nil)

	// Entries age out of the persisted window.
	clock = clock.Add(31 * time.Minute)
	if snap := eng.SnapshotState(); snap.Throttle != nil {
		t.Fatalf("expired throttle window still persisted: %+v", snap.Throttle)
	}
}

func TestThrottleSnapshotRestoreNormalization(t *testing.T) {
	now := time.Date(2026, 3, 3, 10, 0, 0, 0, time.UTC)
	loc := time.FixedZone("UTC+8", 8*3600)
	eng := newTestEngine(t, now)

	in := domain.GuardrailSnapshot{Throttle: &domain.ThrottleSnapshot{
		Attempts: []time.Time{
			now.Add(-time.Minute).In(loc),
			{},
			now.Add(-2 * time.Minute).In(loc),
			now.Add(-time.Hour), // outside the 1800s window
		},
		Accepts: []time.Time{now.Add(-time.Minute).In(loc), {}},
	}}
	eng.RestoreState(in)
	// Mutating the caller's input after restore must not leak into the engine.
	in.Throttle.Attempts[0] = now.Add(-5 * time.Second)
	in.Throttle.Accepts[0] = time.Time{}

	got := eng.SnapshotState().Throttle
	if got == nil {
		t.Fatal("restored throttle snapshot is nil")
	}
	wantAttempts := []time.Time{now.Add(-2 * time.Minute), now.Add(-time.Minute)}
	wantAccepts := []time.Time{now.Add(-time.Minute)}
	checkTimes := func(label string, got, want []time.Time) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s = %v, want %v", label, got, want)
		}
		for i := range want {
			if !got[i].Equal(want[i]) || got[i].Location() != time.UTC {
				t.Fatalf("%s[%d] = %v, want %v in UTC", label, i, got[i], want[i])
			}
		}
	}
	checkTimes("attempts", got.Attempts, wantAttempts)
	checkTimes("accepts", got.Accepts, wantAccepts)

	// The returned snapshot is a deep copy.
	got.Attempts[0] = time.Time{}
	checkTimes("attempts after caller mutation", eng.SnapshotState().Throttle.Attempts, wantAttempts)

	// Restoring a snapshot without throttle state clears the window.
	eng.RestoreState(domain.GuardrailSnapshot{})
	if snap := eng.SnapshotState(); snap.Throttle != nil {
		t.Fatalf("throttle after empty restore = %+v, want nil", snap.Throttle)
	}
	if p := eng.throttle.RejectProbability(now); p != 0 {
		t.Fatalf("reject probability after empty restore = %v, want 0", p)
	}

	// Standalone throttle API mirrors the engine semantics.
	th := NewAdaptiveThrottle(domain.DefaultRuntimeDefaults(), neverRejectRand)
	if th.Snapshot(now) != nil {
		t.Fatal("empty throttle snapshot must be nil")
	}
	th.RecordAttempt(now.In(loc))
	th.RecordAccept(now.In(loc))
	snap := th.Snapshot(now)
	if snap == nil || len(snap.Attempts) != 1 || len(snap.Accepts) != 1 || snap.Attempts[0].Location() != time.UTC {
		t.Fatalf("standalone snapshot = %+v", snap)
	}
	th2 := NewAdaptiveThrottle(domain.DefaultRuntimeDefaults(), neverRejectRand)
	th2.Restore(snap, now)
	snap.Attempts[0] = time.Time{}
	if again := th2.Snapshot(now); again == nil || !again.Attempts[0].Equal(now) {
		t.Fatalf("standalone restore not deep-copied: %+v", again)
	}
	th2.Restore(nil, now)
	if th2.Snapshot(now) != nil {
		t.Fatal("Restore(nil) must clear the window")
	}
}

func TestTargetKillCoversHostScopedRefs(t *testing.T) {
	now := time.Date(2026, 3, 4, 10, 0, 0, 0, time.UTC)

	for _, freezeKey := range []string{"linux-edge", " linux-edge ", "host:linux-edge", "host:host/linux-edge", "Linux-Edge"} {
		t.Run(freezeKey, func(t *testing.T) {
			eng := newTestEngine(t, now)
			eng.SetRandFn(neverRejectRand)
			eng.SetKillSwitch("target", freezeKey, domain.KillSwitchTarget)

			blocked := []string{
				"host:systemd/linux-edge/nginx.service",
				"host:docker/linux-edge/web",
				"host:tunnel/linux-edge/2222",
				"host:host/linux-edge/linux-edge",
				"host:systemd/linux%2Dedge/nginx.service",
				"host:systemd/LINUX-EDGE/nginx.service",
				"host:systemd/%20linux-edge/nginx.service",
				"host:linux-edge",
				"host:disk/linux-edge",
			}
			allowed := []string{
				"host:systemd/linux-edge-2/nginx.service",
				"host:systemd/other/linux-edge",
				"host:systemd//linux-edge",
				"host:systemd/%zz/nginx.service",
				"host:/linux-edge/x",
				"k8s:linux-edge/pod",
				"linux-edge-2",
			}
			for _, ref := range blocked {
				d := eng.Evaluate(reqForTarget(ref))
				if d.AllowExecute || !hasReason(d, domain.ReasonKillSwitchActive) {
					t.Fatalf("freeze %q must block %q: %+v", freezeKey, ref, d)
				}
				if got := eng.EffectiveKillSwitch(domain.PlaneHost, ref); got != domain.KillSwitchTarget {
					t.Fatalf("EffectiveKillSwitch(%q) = %q, want target", ref, got)
				}
				rb := reqForTarget(ref)
				rb.CedarAction = domain.CedarExecuteRollback
				if d := eng.Evaluate(rb); !d.AllowExecute {
					t.Fatalf("bound rollback on frozen %q must pass: %+v", ref, d)
				}
			}
			for _, ref := range allowed {
				if d := eng.Evaluate(reqForTarget(ref)); hasReason(d, domain.ReasonKillSwitchActive) {
					t.Fatalf("freeze %q must not block %q: %+v", freezeKey, ref, d)
				}
				if got := eng.EffectiveKillSwitch(domain.PlaneHost, ref); got != domain.KillSwitchClear {
					t.Fatalf("EffectiveKillSwitch(%q) = %q, want clear", ref, got)
				}
			}

			// The scoped freeze survives a persistence roundtrip.
			restored := newTestEngine(t, now)
			restored.RestoreState(eng.SnapshotState())
			if d := restored.Evaluate(reqForTarget("host:systemd/linux-edge/nginx.service")); !hasReason(d, domain.ReasonKillSwitchActive) {
				t.Fatalf("restored engine lost scoped freeze: %+v", d)
			}

			eng.SetKillSwitch("target", freezeKey, domain.KillSwitchClear)
			if d := eng.Evaluate(reqForTarget("host:systemd/linux-edge/nginx.service")); !d.AllowExecute {
				t.Fatalf("cleared freeze still blocks: %+v", d)
			}
		})
	}

	// Escaped slashes in the scope are rejected rather than matched to a parent host.
	eng := newTestEngine(t, now)
	eng.SetRandFn(neverRejectRand)
	eng.SetKillSwitch("target", "a", domain.KillSwitchTarget)
	eng.SetKillSwitch("target", "a/b", domain.KillSwitchTarget)
	if d := eng.Evaluate(reqForTarget("host:systemd/a%2Fb/x")); hasReason(d, domain.ReasonKillSwitchActive) {
		t.Fatalf("slash-containing scope must not match a host freeze: %+v", d)
	}
	// Exact resource-qualified freezes still work and stay resource-scoped.
	eng.SetKillSwitch("target", "host:systemd/edge/nginx.service", domain.KillSwitchTarget)
	if d := eng.Evaluate(reqForTarget("host:systemd/edge/nginx.service")); !hasReason(d, domain.ReasonKillSwitchActive) {
		t.Fatalf("exact resource freeze must block: %+v", d)
	}
	if d := eng.Evaluate(reqForTarget("host:systemd/edge/sshd-other.service")); hasReason(d, domain.ReasonKillSwitchActive) {
		t.Fatalf("resource freeze must not widen to sibling resources: %+v", d)
	}
}

func TestPersistRacesClosed(t *testing.T) {
	ctx := context.Background()

	t.Run("unpersisted_kill_switch_preempted_before_persist_vs_load_from_store", func(t *testing.T) {
		now := time.Date(2026, 4, 3, 10, 0, 0, 0, time.UTC)
		store := newFakeGuardrailStore()
		eng := newTestEngine(t, now)
		eng.AttachStore(store)

		// Hold persistMu so SetKillSwitch mutates in-memory state (bumping stateGen
		// ahead of persistedGen) and blocks before persisting.
		eng.persistMu.Lock()
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			eng.SetKillSwitch("fleet", "", domain.KillSwitchFleet)
		}()

		waitUntil(t, func() bool {
			fleet, _, _ := eng.KillSwitchSnapshot()
			return fleet == domain.KillSwitchFleet
		}, "SetKillSwitch to mutate in-memory fleet kill before persisting")

		loadsBefore := store.loads()
		if err := eng.loadFromStoreLocked(ctx, store); err == nil {
			eng.persistMu.Unlock()
			wg.Wait()
			t.Fatal("loadFromStoreLocked must reject load when an unpersisted mutation is pending")
		}
		if got := store.loads(); got != loadsBefore {
			eng.persistMu.Unlock()
			wg.Wait()
			t.Fatalf("loadFromStoreLocked hit store (%d -> %d) despite unpersisted state", loadsBefore, got)
		}
		if fleet, _, _ := eng.KillSwitchSnapshot(); fleet != domain.KillSwitchFleet {
			eng.persistMu.Unlock()
			wg.Wait()
			t.Fatalf("unpersisted fleet kill was erased: %q", fleet)
		}
		eng.persistMu.Unlock()
		wg.Wait()

		// Once SetKillSwitch finishes persisting, store has fleet kill and LoadFromStore succeeds.
		loaded, err := store.LoadGuardrailState(ctx)
		if err != nil {
			t.Fatalf("LoadGuardrailState: %v", err)
		}
		if loaded.FleetKill != domain.KillSwitchFleet {
			t.Fatalf("persisted fleet kill = %q, want fleet", loaded.FleetKill)
		}
		if err := eng.LoadFromStore(ctx, store); err != nil {
			t.Fatalf("LoadFromStore after persist completed: %v", err)
		}

		// Concurrent stress: arming kill switches concurrently with LoadFromStore never erases them.
		eng2 := newTestEngine(t, now)
		store2 := newFakeGuardrailStore()
		eng2.AttachStore(store2)
		var raceWG sync.WaitGroup
		stop := make(chan struct{})
		raceWG.Add(1)
		go func() {
			defer raceWG.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_ = eng2.LoadFromStore(ctx, store2)
				}
			}
		}()
		for i := 0; i < 20; i++ {
			key := fmt.Sprintf("host:sample-%d.example.test", i)
			eng2.SetKillSwitch("target", key, domain.KillSwitchTarget)
			_, _, targets := eng2.KillSwitchSnapshot()
			if targets[key] != domain.KillSwitchTarget {
				close(stop)
				raceWG.Wait()
				t.Fatalf("target kill %q was erased by concurrent LoadFromStore", key)
			}
		}
		close(stop)
		raceWG.Wait()
	})

	t.Run("concurrent_evaluate_throttle_during_blocked_load_from_store", func(t *testing.T) {
		now := time.Date(2026, 4, 3, 11, 0, 0, 0, time.UTC)
		store := newFakeGuardrailStore()
		eng := newTestEngine(t, now)
		eng.SetRandFn(neverRejectRand)
		eng.AttachStore(store)

		loadStarted := make(chan struct{})
		releaseLoad := make(chan struct{})
		var releaseOnce sync.Once
		unblock := func() { releaseOnce.Do(func() { close(releaseLoad) }) }
		defer unblock()
		var startOnce sync.Once
		store.setOnLoad(func() {
			startOnce.Do(func() {
				close(loadStarted)
				<-releaseLoad
			})
		})

		loadErrCh := make(chan error, 1)
		go func() {
			loadErrCh <- eng.LoadFromStore(ctx, store)
		}()
		waitChan(t, loadStarted, "LoadFromStore to enter store")

		// Concurrent Evaluate records a throttle attempt while LoadFromStore is blocked.
		if d := eng.Evaluate(reqForTarget("host:sample-throttle.example.test")); !d.AllowExecute {
			unblock()
			<-loadErrCh
			t.Fatalf("Evaluate during blocked LoadFromStore = %+v, want allow", d)
		}
		unblock()

		if err := <-loadErrCh; err == nil {
			t.Fatal("LoadFromStore must reject stale load after concurrent Evaluate throttle attempt")
		}
		store.setOnLoad(nil)

		// Throttle attempt must remain in memory AND be flushed to store on unlock.
		memThrottle := eng.SnapshotState().Throttle
		if memThrottle == nil || len(memThrottle.Attempts) != 1 {
			t.Fatalf("in-memory throttle attempts = %+v, want 1", memThrottle)
		}
		loaded, err := store.LoadGuardrailState(ctx)
		if err != nil {
			t.Fatalf("LoadGuardrailState: %v", err)
		}
		if loaded.Throttle == nil || len(loaded.Throttle.Attempts) != 1 {
			t.Fatalf("persisted throttle attempts = %+v, want 1 (never overwritten to 0)", loaded.Throttle)
		}
	})

	t.Run("concurrent_half_open_probe_during_blocked_load_from_store", func(t *testing.T) {
		clock := time.Date(2026, 4, 3, 12, 0, 0, 0, time.UTC)
		store := newFakeGuardrailStore()
		eng := newClockEngine(t, &clock)
		eng.SetRandFn(neverRejectRand)
		eng.AttachStore(store)

		const target = "host:probe-race.example.test"
		eng.RecordHostOutcome(target, false)
		eng.RecordHostOutcome(target, false)
		clock = clock.Add(eng.defaults.HostBreakerOpenDuration)

		loadStarted := make(chan struct{})
		releaseLoad := make(chan struct{})
		var releaseOnce sync.Once
		unblock := func() { releaseOnce.Do(func() { close(releaseLoad) }) }
		defer unblock()
		var startOnce sync.Once
		store.setOnLoad(func() {
			startOnce.Do(func() {
				close(loadStarted)
				<-releaseLoad
			})
		})

		loadErrCh := make(chan error, 1)
		go func() {
			loadErrCh <- eng.LoadFromStore(ctx, store)
		}()
		waitChan(t, loadStarted, "LoadFromStore to enter store before probe acquire")

		probe := reqForTarget(target)
		probe.CedarAction = domain.CedarExecuteHalfOpenProbe
		if d := eng.Evaluate(probe); !d.AllowExecute {
			unblock()
			<-loadErrCh
			t.Fatalf("Evaluate(probe) during blocked LoadFromStore = %+v, want allow", d)
		}
		unblock()

		if err := <-loadErrCh; err == nil {
			t.Fatal("LoadFromStore must reject stale load after concurrent half-open probe acquire")
		}

		// probeHeld must still be true: duplicate probe fails, EvaluateRecheck allows.
		eng.mu.Lock()
		held := eng.hosts[target] != nil && eng.hosts[target].probeHeld
		eng.mu.Unlock()
		if !held {
			t.Fatal("probeHeld was reset to false by concurrent LoadFromStore")
		}
		if d := eng.Evaluate(probe); d.AllowExecute || !hasReason(d, domain.ReasonLockConflict) {
			t.Fatalf("second probe should still fail with lock conflict: %+v", d)
		}
		if d := eng.EvaluateRecheck(probe); !d.AllowExecute {
			t.Fatalf("EvaluateRecheck(probe) should still allow held probe: %+v", d)
		}
	})

	t.Run("attach_bad_store_with_concurrent_evaluate_preserves_last_persist_error", func(t *testing.T) {
		now := time.Date(2026, 4, 3, 13, 0, 0, 0, time.UTC)
		goodStore := newFakeGuardrailStore()
		badStore := newFakeGuardrailStore()
		loadBoom := errors.New("bad store unavailable")
		badStore.setLoadErr(loadBoom)

		eng := newTestEngine(t, now)
		eng.SetRandFn(neverRejectRand)
		eng.AttachStore(goodStore)
		goodSavesBefore := goodStore.saves()

		loadStarted := make(chan struct{})
		releaseLoad := make(chan struct{})
		var releaseOnce sync.Once
		unblock := func() { releaseOnce.Do(func() { close(releaseLoad) }) }
		defer unblock()
		badStore.setOnLoad(func() {
			close(loadStarted)
			<-releaseLoad
		})

		attachDone := make(chan struct{})
		go func() {
			defer close(attachDone)
			eng.AttachStore(badStore)
		}()
		waitChan(t, loadStarted, "AttachStore(badStore) to block on load")

		// Concurrent Evaluate marks persistDirty while AttachStore(badStore) holds persistMu.
		if d := eng.Evaluate(reqForTarget("host:sample-attach.example.test")); !d.AllowExecute {
			unblock()
			<-attachDone
			t.Fatalf("Evaluate while AttachStore(badStore) in flight = %+v", d)
		}
		unblock()
		<-attachDone

		if got := eng.LastPersistError(); !errors.Is(got, loadBoom) {
			t.Fatalf("LastPersistError() = %v, want wrap %v (must not be cleared by flush into old store)", got, loadBoom)
		}
		if got := badStore.saves(); got != 0 {
			t.Fatalf("badStore received %d saves, want 0", got)
		}
		if got := goodStore.saves(); got != goodSavesBefore {
			t.Fatalf("AttachStore(badStore) unlock flushed dirty state into old goodStore (%d -> %d)", goodSavesBefore, got)
		}
		// EvaluateRecheck fails closed without touching goodStore.
		if d := eng.EvaluateRecheck(reqForTarget("host:sample-attach.example.test")); d.AllowExecute || !hasReason(d, domain.ReasonInconclusive) {
			t.Fatalf("EvaluateRecheck after failed AttachStore = %+v, want fail-closed", d)
		}
		if got := eng.LastPersistError(); !errors.Is(got, loadBoom) {
			t.Fatalf("EvaluateRecheck cleared LastPersistError: %v", got)
		}
	})

	t.Run("set_kill_switch_ctx_and_unlock_runbook_ctx_persist_and_atomic_rollback", func(t *testing.T) {
		now := time.Date(2026, 4, 3, 14, 0, 0, 0, time.UTC)
		store := newFakeGuardrailStore()
		eng := newTestEngine(t, now)
		eng.SetRandFn(neverRejectRand)
		eng.AttachStore(store)

		// 1. Single-save success for fleet, plane, target.
		if err := eng.SetKillSwitchCtx(ctx, "target", "host:sample-a.example.test", domain.KillSwitchTarget); err != nil {
			t.Fatalf("SetKillSwitchCtx target: %v", err)
		}
		if got := store.saves(); got != 1 {
			t.Fatalf("SetKillSwitchCtx save calls = %d, want 1 (no double-save)", got)
		}
		if err := eng.SetKillSwitchCtx(ctx, "plane", string(domain.PlaneHost), domain.KillSwitchPlane); err != nil {
			t.Fatalf("SetKillSwitchCtx plane: %v", err)
		}
		if err := eng.SetKillSwitchCtx(ctx, "fleet", "", domain.KillSwitchFleet); err != nil {
			t.Fatalf("SetKillSwitchCtx fleet: %v", err)
		}
		if got := store.saves(); got != 3 {
			t.Fatalf("total saves = %d, want 3", got)
		}

		// 2. Save error rolls back ONLY the single key (fleet, plane, target) and leaves
		//    unrelated state and LastPersistError intact.
		saveBoom := errors.New("sqlite busy")
		store.setSaveErr(saveBoom)

		if err := eng.SetKillSwitchCtx(ctx, "fleet", "", domain.KillSwitchClear); !errors.Is(err, saveBoom) {
			t.Fatalf("SetKillSwitchCtx fleet clear err = %v, want wrap %v", err, saveBoom)
		}
		if fleet, _, _ := eng.KillSwitchSnapshot(); fleet != domain.KillSwitchFleet {
			t.Fatalf("failed fleet clear did not roll back: fleet=%q", fleet)
		}
		if err := eng.SetKillSwitchCtx(ctx, "plane", string(domain.PlaneHost), domain.KillSwitchClear); !errors.Is(err, saveBoom) {
			t.Fatalf("SetKillSwitchCtx plane clear err = %v, want wrap %v", err, saveBoom)
		}
		if _, planes, _ := eng.KillSwitchSnapshot(); planes[string(domain.PlaneHost)] != domain.KillSwitchPlane {
			t.Fatalf("failed plane clear did not roll back: planes=%v", planes)
		}
		if err := eng.SetKillSwitchCtx(ctx, "target", "host:sample-b.example.test", domain.KillSwitchTarget); !errors.Is(err, saveBoom) {
			t.Fatalf("SetKillSwitchCtx target arm err = %v, want wrap %v", err, saveBoom)
		}
		if _, _, targets := eng.KillSwitchSnapshot(); targets["host:sample-b.example.test"] != "" || targets["host:sample-a.example.test"] != domain.KillSwitchTarget {
			t.Fatalf("failed target arm corrupted targets: %v", targets)
		}
		if err := eng.LastPersistError(); err != nil {
			t.Fatalf("cleanly rolled-back SetKillSwitchCtx left LastPersistError=%v, want nil", err)
		}

		// Store recovers; subsequent LoadFromStore still succeeds (stateGen == persistedGen).
		store.setSaveErr(nil)
		if err := eng.LoadFromStore(ctx, store); err != nil {
			t.Fatalf("LoadFromStore after clean rollback: %v", err)
		}

		// Clear fleet & plane so Evaluate can record a concurrent throttle attempt.
		if err := eng.SetKillSwitchCtx(ctx, "fleet", "", domain.KillSwitchClear); err != nil {
			t.Fatalf("clear fleet: %v", err)
		}
		if err := eng.SetKillSwitchCtx(ctx, "plane", string(domain.PlaneHost), domain.KillSwitchClear); err != nil {
			t.Fatalf("clear plane: %v", err)
		}

		// 3. Concurrent unrelated Evaluate during a failing SetKillSwitchCtx is preserved
		//    and flushed once store recovers.
		saveStarted := make(chan struct{})
		releaseSave := make(chan struct{})
		var releaseOnce sync.Once
		unblock := func() { releaseOnce.Do(func() { close(releaseSave) }) }
		defer unblock()
		var firstSave sync.Once
		store.setSaveErr(saveBoom)
		store.setOnSave(func(domain.GuardrailSnapshot) {
			firstSave.Do(func() {
				close(saveStarted)
				<-releaseSave
			})
		})

		errCh := make(chan error, 1)
		go func() {
			errCh <- eng.SetKillSwitchCtx(ctx, "target", "host:sample-c.example.test", domain.KillSwitchTarget)
		}()
		waitChan(t, saveStarted, "SetKillSwitchCtx to enter SaveGuardrailState")

		// Concurrent Evaluate on unrelated target succeeds and records throttle attempt.
		if d := eng.Evaluate(reqForTarget("host:sample-d.example.test")); !d.AllowExecute {
			unblock()
			<-errCh
			t.Fatalf("concurrent Evaluate = %+v, want allow", d)
		}
		// Clear save error for subsequent flush before releasing the failing first save.
		store.setSaveErr(nil)
		// First save already captured saveErr=saveBoom before onSave ran; release it now.
		unblock()

		if err := <-errCh; !errors.Is(err, saveBoom) {
			t.Fatalf("SetKillSwitchCtx err = %v, want wrap %v", err, saveBoom)
		}
		store.setOnSave(nil)

		_, _, targets := eng.KillSwitchSnapshot()
		if _, exists := targets["host:sample-c.example.test"]; exists {
			t.Fatalf("failed SetKillSwitchCtx left host:sample-c.example.test armed: %v", targets)
		}
		if targets["host:sample-a.example.test"] != domain.KillSwitchTarget {
			t.Fatalf("unrelated target host:sample-a.example.test lost: %v", targets)
		}
		if th := eng.SnapshotState().Throttle; th == nil || len(th.Attempts) != 1 {
			t.Fatalf("concurrent throttle attempt lost on rollback: %+v", th)
		}
		loaded, err := store.LoadGuardrailState(ctx)
		if err != nil {
			t.Fatalf("LoadGuardrailState: %v", err)
		}
		if loaded.Throttle == nil || len(loaded.Throttle.Attempts) != 1 {
			t.Fatalf("concurrent throttle attempt not flushed to store: %+v", loaded.Throttle)
		}
		if _, exists := loaded.TargetKills["host:sample-c.example.test"]; exists {
			t.Fatalf("rolled-back key leaked to store: %v", loaded.TargetKills)
		}

		// 4. UnlockRunbookL3Ctx: empty ID no-op, atomic rollback on save error, single-save success.
		const rbID = "rb-ctx-sample"
		eng.RecordRunbookOutcome(rbID, true, true)
		eng.RecordRunbookOutcome(rbID, true, true)
		if !eng.RunbookL3Locked(rbID) {
			t.Fatal("expected runbook L3 locked")
		}
		savesBeforeEmpty := store.saves()
		if err := eng.UnlockRunbookL3Ctx(ctx, ""); err != nil {
			t.Fatalf("UnlockRunbookL3Ctx empty: %v", err)
		}
		if got := store.saves(); got != savesBeforeEmpty {
			t.Fatalf("empty UnlockRunbookL3Ctx saved %d times", got-savesBeforeEmpty)
		}

		store.setSaveErr(saveBoom)
		if err := eng.UnlockRunbookL3Ctx(ctx, rbID); !errors.Is(err, saveBoom) {
			t.Fatalf("UnlockRunbookL3Ctx err = %v, want wrap %v", err, saveBoom)
		}
		if !eng.RunbookL3Locked(rbID) {
			t.Fatal("failed UnlockRunbookL3Ctx did not restore L3 lock")
		}
		rec := eng.ListRunbookLocks()[rbID]
		if !rec.Locked || rec.Consecutive != 2 || len(rec.Rollbacks) != 2 {
			t.Fatalf("rolled-back runbook rec = %+v, want locked=true consecutive=2 rollbacks=2", rec)
		}
		// Failed unlock of an unknown runbook must not leave a phantom record behind.
		if err := eng.UnlockRunbookL3Ctx(ctx, "rb-never-existed"); !errors.Is(err, saveBoom) {
			t.Fatalf("UnlockRunbookL3Ctx unknown err = %v, want wrap %v", err, saveBoom)
		}
		if _, exists := eng.ListRunbookLocks()["rb-never-existed"]; exists {
			t.Fatal("failed UnlockRunbookL3Ctx left phantom runbook record")
		}

		store.setSaveErr(nil)
		savesBeforeUnlock := store.saves()
		if err := eng.UnlockRunbookL3Ctx(ctx, rbID); err != nil {
			t.Fatalf("UnlockRunbookL3Ctx success: %v", err)
		}
		if got := store.saves(); got != savesBeforeUnlock+1 {
			t.Fatalf("UnlockRunbookL3Ctx saves = %d, want %d", got, savesBeforeUnlock+1)
		}
		if eng.RunbookL3Locked(rbID) {
			t.Fatal("UnlockRunbookL3Ctx did not unlock runbook")
		}
		loaded, err = store.LoadGuardrailState(ctx)
		if err != nil {
			t.Fatalf("LoadGuardrailState after unlock: %v", err)
		}
		if loaded.RunbookLocks[rbID].Locked {
			t.Fatalf("persisted runbook lock still locked: %+v", loaded.RunbookLocks[rbID])
		}

		// 5. Unattached engine applies SetKillSwitchCtx & UnlockRunbookL3Ctx in memory and returns nil.
		detached := newTestEngine(t, now)
		if err := detached.SetKillSwitchCtx(ctx, "fleet", "", domain.KillSwitchFleet); err != nil {
			t.Fatalf("detached SetKillSwitchCtx: %v", err)
		}
		if fleet, _, _ := detached.KillSwitchSnapshot(); fleet != domain.KillSwitchFleet {
			t.Fatalf("detached fleet = %q, want fleet", fleet)
		}
		detached.RecordRunbookOutcome(rbID, false, true)
		detached.RecordRunbookOutcome(rbID, false, true)
		if err := detached.UnlockRunbookL3Ctx(ctx, rbID); err != nil {
			t.Fatalf("detached UnlockRunbookL3Ctx: %v", err)
		}
		if detached.RunbookL3Locked(rbID) {
			t.Fatal("detached UnlockRunbookL3Ctx did not unlock")
		}
	})
}
