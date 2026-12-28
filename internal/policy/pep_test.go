package policy

import (
	"math"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
)

func TestBaselineCedarParses(t *testing.T) {
	ps, err := LoadPolicySet(baselinePath(t))
	if err != nil {
		t.Fatalf("baseline.cedar failed to parse: %v", err)
	}
	if ps == nil {
		t.Fatalf("expected non-nil PolicySet")
	}
}

func TestNewEngineFailClosed(t *testing.T) {
	_, err := NewEngine(filepath.Join(t.TempDir(), "missing.cedar"), domain.DefaultRuntimeDefaults(), nil)
	if err == nil {
		t.Fatal("missing policy must fail closed")
	}
	bad := filepath.Join(t.TempDir(), "bad.cedar")
	if err := os.WriteFile(bad, []byte("forbid this is not cedar\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewEngine(bad, domain.DefaultRuntimeDefaults(), nil); err == nil {
		t.Fatal("syntax error must fail closed")
	}
}

func TestShellRejectedAtEveryAutonomy(t *testing.T) {
	eng := newTestEngine(t, time.Time{})
	for _, level := range []domain.AutonomyLevel{
		domain.AutonomyL0, domain.AutonomyL1, domain.AutonomyL2, domain.AutonomyL3, domain.AutonomyL4,
	} {
		req := l3Forward()
		req.Autonomy = level
		req.ActionKind = "Shell"
		req.HumanApproved = true
		req.Whitelisted = true
		d := eng.Evaluate(req)
		if d.AllowExecute {
			t.Fatalf("Shell at %s was allowed", level)
		}
		if !hasReason(d, domain.ReasonActionNotInCatalog) {
			t.Fatalf("Shell at %s reasons = %v", level, d.ReasonCodes)
		}
		if d.DispatchTarget != domain.DispatchHumanTicket {
			t.Fatalf("Shell at %s dispatch = %s", level, d.DispatchTarget)
		}
	}
}

func TestDeletePodOnceRejected(t *testing.T) {
	eng := newTestEngine(t, time.Time{})
	req := l3Forward()
	req.ActionKind = "DeletePodOnce"
	d := eng.Evaluate(req)
	if d.AllowExecute || !hasReason(d, domain.ReasonActionNotInCatalog) {
		t.Fatalf("DeletePodOnce decision = %+v", d)
	}
}

func TestCatalogStillWinsIfPolicyPermitsAll(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "permit-all.cedar")
	body := "permit (principal, action, resource);\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(path, domain.DefaultRuntimeDefaults(), nil)
	if err != nil {
		t.Fatal(err)
	}
	req := l3Forward()
	req.ActionKind = "Shell"
	req.Risk = domain.RiskR3
	d := eng.Evaluate(req)
	if d.AllowExecute || !hasReason(d, domain.ReasonActionNotInCatalog) {
		t.Fatalf("permit-all policy still cannot allow Shell: %+v", d)
	}
	req = l3Forward()
	req.Risk = domain.RiskR3
	d = eng.Evaluate(req)
	if d.AllowExecute || !hasReason(d, domain.ReasonR3NeverL3) {
		t.Fatalf("permit-all policy still cannot allow L3+R3: %+v", d)
	}
}

func TestL3R3Rejected(t *testing.T) {
	eng := newTestEngine(t, time.Time{})
	req := l3Forward()
	req.Risk = domain.RiskR3
	req.HumanApproved = true
	d := eng.Evaluate(req)
	if d.AllowExecute || d.DispatchTarget != domain.DispatchHumanTicket {
		t.Fatalf("L3+R3 decision = %+v", d)
	}
	if !hasReason(d, domain.ReasonR3NeverL3) || d.NextState != domain.StateEscalated {
		t.Fatalf("L3+R3 decision = %+v", d)
	}
}

func TestL3RollbackNoneRejected(t *testing.T) {
	eng := newTestEngine(t, time.Time{})
	req := l3Forward()
	req.RollbackKind = domain.RollbackNone
	req.RollbackBound = false
	req.HumanApproved = true
	d := eng.Evaluate(req)
	if d.AllowExecute || d.DispatchTarget == domain.DispatchRunbookAuto {
		t.Fatalf("L3+rollback None must not auto-execute: %+v", d)
	}
	if !hasReason(d, domain.ReasonMissingRollback) {
		t.Fatalf("reasons = %v", d.ReasonCodes)
	}
}

func TestUntrustedEvidenceRejectsL3Write(t *testing.T) {
	eng := newTestEngine(t, time.Time{})
	req := l3Forward()
	req.EvidenceTrust = domain.TrustUntrustedText
	d := eng.Evaluate(req)
	if d.AllowExecute || !hasReason(d, domain.ReasonUntrustedEvidence) {
		t.Fatalf("untrusted evidence decision = %+v", d)
	}
	if d.NextState != domain.StateEscalated {
		t.Fatalf("next = %s", d.NextState)
	}
}

func TestFaultAlreadyClearedRejectsWrite(t *testing.T) {
	eng := newTestEngine(t, time.Time{})
	req := l3Forward()
	req.FaultActiveOnCheck = false
	d := eng.Evaluate(req)
	if d.AllowExecute || !hasReason(d, domain.ReasonFaultAlreadyCleared) {
		t.Fatalf("cleared fault decision = %+v", d)
	}
	if d.NextState != domain.StateVerifying {
		t.Fatalf("cleared fault next = %s, want VERIFYING", d.NextState)
	}
}

func TestL3HappyPathAndColdStartAllow(t *testing.T) {
	eng := newTestEngine(t, time.Time{})
	d := eng.Evaluate(l3Forward())
	if !d.AllowExecute || d.DispatchTarget != domain.DispatchRunbookAuto || d.NextState != domain.StateExecuting {
		t.Fatalf("cold-start L3 decision = %+v", d)
	}
	if p := eng.throttle.RejectProbability(eng.nowFn()); p != 0 {
		t.Fatalf("requests below N_min must not reject, p=%v", p)
	}
}

func TestL1AlwaysHumanTicket(t *testing.T) {
	eng := newTestEngine(t, time.Time{})
	req := l3Forward()
	req.Autonomy = domain.AutonomyL1
	d := eng.Evaluate(req)
	if d.AllowExecute || d.DispatchTarget != domain.DispatchHumanTicket || d.NextState != domain.StateProposed {
		t.Fatalf("L1 decision = %+v", d)
	}
	if !hasReason(d, domain.ReasonAutonomyTooLow) {
		t.Fatalf("reasons = %v", d.ReasonCodes)
	}
}

func TestPhase0QueryReadonlyIsReadLoop(t *testing.T) {
	eng := newTestEngine(t, time.Time{})
	req := l3Forward()
	req.ActionKind = domain.ActionQueryReadonly
	req.Risk = domain.RiskR0
	req.CedarAction = ""
	req.Autonomy = domain.AutonomyL1
	d := eng.Evaluate(req)
	if d.AllowExecute || d.DispatchTarget != domain.DispatchSREAgentLoop {
		t.Fatalf("R0 decision = %+v", d)
	}
	req.Autonomy = domain.AutonomyL0
	d = eng.Evaluate(req)
	if d.AllowExecute || d.DispatchTarget != domain.DispatchHumanTicket {
		t.Fatalf("L0 read decision = %+v", d)
	}
}

func TestAdaptiveThrottleFormula(t *testing.T) {
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	th := NewAdaptiveThrottle(domain.DefaultRuntimeDefaults(), func() float64 { return 0 })
	for i := 0; i < 4; i++ {
		th.RecordAttempt(now)
	}
	if p := th.RejectProbability(now); p != 0 {
		t.Fatalf("requests<5 p=%v, want 0", p)
	}
	if th.ShouldReject(now) {
		t.Fatal("cold start must not reject")
	}
	th.RecordAttempt(now)
	want := 5.0 / 6.0
	if p := th.RejectProbability(now); math.Abs(p-want) > 1e-9 {
		t.Fatalf("p=%v want %v", p, want)
	}
	if !th.ShouldReject(now) {
		t.Fatal("rand 0 must reject once p>0")
	}
	th.SetRandFn(func() float64 { return 0.99 })
	if th.ShouldReject(now) {
		t.Fatal("rand above p must allow")
	}
	for i := 0; i < 10; i++ {
		th.RecordAccept(now)
	}
	if p := th.RejectProbability(now); p != 0 {
		t.Fatalf("healthy accepts must clamp p to 0, got %v", p)
	}
	later := now.Add(domain.DefaultRuntimeDefaults().ThrottleWindow + time.Second)
	th.RecordAttempt(later)
	if p := th.RejectProbability(later); p != 0 {
		t.Fatalf("expired window must drop old attempts, p=%v", p)
	}
}

func TestOverloadThrottleRejectsForward(t *testing.T) {
	now := time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC)
	var clock time.Time
	eng := newTestEngine(t, now)
	clock = now
	eng.nowFn = func() time.Time { return clock }
	eng.SetRandFn(func() float64 { return 0 })
	for i := 0; i < 8; i++ {
		eng.throttle.RecordAttempt(clock)
	}
	d := eng.Evaluate(l3Forward())
	if d.AllowExecute || !hasReason(d, domain.ReasonThrottleRejected) {
		t.Fatalf("overload decision = %+v", d)
	}
	if d.DispatchTarget != domain.DispatchHumanTicket {
		t.Fatalf("dispatch = %s", d.DispatchTarget)
	}
}

func TestHostBreakerHalfOpenSingleProbe(t *testing.T) {
	start := time.Date(2026, 1, 4, 0, 0, 0, 0, time.UTC)
	var clock time.Time
	eng := newTestEngine(t, start)
	clock = start
	eng.nowFn = func() time.Time { return clock }
	target := l3Forward().TargetRef

	eng.RecordHostOutcome(target, false)
	if d := eng.Evaluate(l3Forward()); !d.AllowExecute {
		t.Fatalf("single failure must stay closed: %+v", d)
	}
	eng.RecordHostOutcome(target, false)
	d := eng.Evaluate(l3Forward())
	if d.AllowExecute || !hasReason(d, domain.ReasonBreaker) {
		t.Fatalf("open breaker must deny forward: %+v", d)
	}

	clock = clock.Add(eng.defaults.HostBreakerOpenDuration)
	probe := l3Forward()
	probe.CedarAction = domain.CedarExecuteHalfOpenProbe
	first := eng.Evaluate(probe)
	if !first.AllowExecute || first.DispatchTarget != domain.DispatchRunbookAuto {
		t.Fatalf("half_open probe decision = %+v", first)
	}
	second := eng.Evaluate(probe)
	if second.AllowExecute || !hasReason(second, domain.ReasonLockConflict) {
		t.Fatalf("second probe decision = %+v", second)
	}
	forward := eng.Evaluate(l3Forward())
	if forward.AllowExecute || !hasReason(forward, domain.ReasonBreaker) {
		t.Fatalf("forward during half_open = %+v", forward)
	}

	eng.RecordHostOutcome(target, false)
	clock = clock.Add(time.Second)
	if d := eng.Evaluate(probe); d.AllowExecute || !hasReason(d, domain.ReasonBreaker) {
		t.Fatalf("failed probe must re-open: %+v", d)
	}

	clock = clock.Add(eng.defaults.HostBreakerOpenDuration)
	if d := eng.Evaluate(probe); !d.AllowExecute {
		t.Fatalf("new half_open probe = %+v", d)
	}
	eng.RecordHostOutcome(target, true)
	if d := eng.Evaluate(l3Forward()); !d.AllowExecute || d.DispatchTarget != domain.DispatchRunbookAuto {
		t.Fatalf("closed after successful probe = %+v", d)
	}
}

func TestBreakerWindowExpires(t *testing.T) {
	start := time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)
	var clock time.Time
	eng := newTestEngine(t, start)
	clock = start
	eng.nowFn = func() time.Time { return clock }
	target := l3Forward().TargetRef
	eng.RecordHostOutcome(target, false)
	clock = clock.Add(eng.defaults.HostBreakerWindow + time.Second)
	eng.RecordHostOutcome(target, false)
	if d := eng.Evaluate(l3Forward()); !d.AllowExecute {
		t.Fatalf("failures outside the window must not open: %+v", d)
	}
}

func TestKillSwitchBlocksForwardAllowsBoundRollback(t *testing.T) {
	eng := newTestEngine(t, time.Time{})
	eng.SetKillSwitch("fleet", "", domain.KillSwitchFleet)
	d := eng.Evaluate(l3Forward())
	if d.AllowExecute || !hasReason(d, domain.ReasonKillSwitchActive) || d.NextState != domain.StateEscalated {
		t.Fatalf("kill switch forward = %+v", d)
	}
	probe := l3Forward()
	probe.CedarAction = domain.CedarExecuteHalfOpenProbe
	probe.Breaker = domain.BreakerHalfOpen
	if d := eng.Evaluate(probe); d.AllowExecute || !hasReason(d, domain.ReasonKillSwitchActive) {
		t.Fatalf("kill switch probe = %+v", d)
	}
	rb := l3Forward()
	rb.CedarAction = domain.CedarExecuteRollback
	rb.HoldsLease = true
	d = eng.Evaluate(rb)
	if !d.AllowExecute {
		t.Fatalf("in-flight rollback must pass kill switch: %+v", d)
	}
	if hasReason(d, domain.ReasonKillSwitchActive) {
		t.Fatalf("rollback reasons = %v", d.ReasonCodes)
	}

	eng.SetKillSwitch("fleet", "", domain.KillSwitchClear)
	eng.SetKillSwitch("target", rb.TargetRef, domain.KillSwitchTarget)
	if d := eng.Evaluate(l3Forward()); d.AllowExecute {
		t.Fatal("target kill switch must block that target")
	}
	other := l3Forward()
	other.TargetRef = "host:other"
	if d := eng.Evaluate(other); !d.AllowExecute {
		t.Fatalf("unrelated target must stay allowed: %+v", d)
	}
}

func TestLostLeaseRejectsRollback(t *testing.T) {
	eng := newTestEngine(t, time.Time{})
	eng.SetKillSwitch("fleet", "", domain.KillSwitchFleet)
	rb := l3Forward()
	rb.CedarAction = domain.CedarExecuteRollback
	rb.HoldsLease = false
	d := eng.Evaluate(rb)
	if d.AllowExecute || !hasReason(d, domain.ReasonLockConflict) {
		t.Fatalf("lost lease rollback = %+v", d)
	}
	if d.NextState != domain.StateEscalated || d.DispatchTarget != domain.DispatchHumanTicket {
		t.Fatalf("lost lease routing = %+v", d)
	}
}

func TestRunbookL3LockDowngradesUntilUnlock(t *testing.T) {
	eng := newTestEngine(t, time.Time{})
	target := l3Forward().TargetRef
	const id = "rb-restart-unit"
	eng.BindTargetRunbook(target, id)
	eng.RecordRunbookOutcome(id, false, true)
	if eng.RunbookL3Locked(id) {
		t.Fatal("one failure must not lock")
	}
	eng.RecordRunbookOutcome(id, false, false)
	eng.RecordRunbookOutcome(id, false, true)
	if eng.RunbookL3Locked(id) {
		t.Fatal("success must reset the consecutive counter")
	}
	eng.RecordRunbookOutcome(id, true, false)
	if !eng.RunbookL3Locked(id) {
		t.Fatal("failure then rollback must lock")
	}
	d := eng.Evaluate(l3Forward())
	if d.AllowExecute || d.DispatchTarget == domain.DispatchRunbookAuto {
		t.Fatalf("locked L3 must not auto-execute: %+v", d)
	}
	if d.NextState != domain.StateAwaitingApproval || !hasReason(d, domain.ReasonApprovalRequired) {
		t.Fatalf("locked decision = %+v", d)
	}
	approved := l3Forward()
	approved.HumanApproved = true
	d = eng.Evaluate(approved)
	if !d.AllowExecute || d.DispatchTarget != domain.DispatchHumanTicket {
		t.Fatalf("locked runbook may continue only as L2: %+v", d)
	}
	eng.UnlockRunbookL3(id)
	if eng.RunbookL3Locked(id) {
		t.Fatal("unlock must clear the lock")
	}
	d = eng.Evaluate(l3Forward())
	if !d.AllowExecute || d.DispatchTarget != domain.DispatchRunbookAuto {
		t.Fatalf("unlocked L3 = %+v", d)
	}
}

func TestRunbook24hRollbackLock(t *testing.T) {
	start := time.Date(2026, 1, 6, 0, 0, 0, 0, time.UTC)
	var clock time.Time
	eng := newTestEngine(t, start)
	clock = start
	eng.nowFn = func() time.Time { return clock }
	const id = "rb-tunnel"
	eng.BindTargetRunbook(l3Forward().TargetRef, id)
	eng.RecordRunbookOutcome(id, true, false)
	eng.RecordRunbookOutcome(id, false, false)
	eng.RecordRunbookOutcome(id, true, false)
	eng.RecordRunbookOutcome(id, false, false)
	if eng.RunbookL3Locked(id) {
		t.Fatal("two rollbacks must not lock")
	}
	eng.RecordRunbookOutcome(id, true, false)
	if !eng.RunbookL3Locked(id) {
		t.Fatal("three rollbacks inside 24h must lock")
	}
	clock = clock.Add(runbookRollbackWindow + time.Second)
	if !eng.RunbookL3Locked(id) {
		t.Fatal("an aged window must not unlock itself")
	}
	eng.UnlockRunbookL3(id)
	clock = start
	eng.RecordRunbookOutcome(id, true, false)
	eng.RecordRunbookOutcome(id, false, false)
	eng.RecordRunbookOutcome(id, true, false)
	eng.RecordRunbookOutcome(id, false, false)
	clock = clock.Add(runbookRollbackWindow + time.Second)
	eng.RecordRunbookOutcome(id, true, false)
	if eng.RunbookL3Locked(id) {
		t.Fatal("rollbacks outside 24h must not lock")
	}
}

func TestTargetCooldownAndRollbackBackoff(t *testing.T) {
	start := time.Date(2026, 1, 7, 0, 0, 0, 0, time.UTC)
	var clock time.Time
	eng := newTestEngine(t, start)
	clock = start
	eng.nowFn = func() time.Time { return clock }
	target := l3Forward().TargetRef

	eng.MarkTargetMutated(target)
	if d := eng.Evaluate(l3Forward()); d.AllowExecute || !hasReason(d, domain.ReasonCooldown) {
		t.Fatalf("mutation cooldown = %+v", d)
	}
	clock = start.Add(eng.defaults.PerTargetCooldown + time.Second)
	if d := eng.Evaluate(l3Forward()); !d.AllowExecute {
		t.Fatalf("cooldown must expire: %+v", d)
	}

	eng.MarkTargetRolledBack(target)
	eng.MarkTargetRolledBack(target)
	eng.MarkTargetRolledBack(target)
	wait := rollbackQuietFor(3, eng.defaults)
	if wait != 2400*time.Second {
		t.Fatalf("third rollback quiet = %s", wait)
	}
	clock = clock.Add(eng.defaults.PerTargetCooldown)
	if d := eng.Evaluate(l3Forward()); d.AllowExecute || !hasReason(d, domain.ReasonCooldown) {
		t.Fatalf("backoff must outlast the standard cooldown: %+v", d)
	}
	clock = clock.Add(wait - eng.defaults.PerTargetCooldown + time.Second)
	if d := eng.Evaluate(l3Forward()); !d.AllowExecute {
		t.Fatalf("backoff expiry = %+v", d)
	}

	for i := 0; i < 6; i++ {
		eng.MarkTargetRolledBack(target)
	}
	capped := rollbackQuietFor(20, eng.defaults)
	if capped != eng.defaults.BackoffMax {
		t.Fatalf("backoff cap = %s", capped)
	}
}

func TestL2ApprovedForwardAndR2Downgrade(t *testing.T) {
	eng := newTestEngine(t, time.Time{})
	req := l3Forward()
	req.Autonomy = domain.AutonomyL2
	req.Risk = domain.RiskR2
	req.HumanApproved = false
	d := eng.Evaluate(req)
	if d.AllowExecute || d.NextState != domain.StateAwaitingApproval {
		t.Fatalf("unapproved L2 = %+v", d)
	}
	req.HumanApproved = true
	d = eng.Evaluate(req)
	if !d.AllowExecute || d.DispatchTarget != domain.DispatchHumanTicket || d.NextState != domain.StateExecuting {
		t.Fatalf("approved L2 = %+v", d)
	}

	auto := l3Forward()
	auto.Risk = domain.RiskR2
	d = eng.Evaluate(auto)
	if d.AllowExecute || d.DispatchTarget == domain.DispatchRunbookAuto {
		t.Fatalf("L3+R2 must downgrade: %+v", d)
	}
	auto.HumanApproved = true
	d = eng.Evaluate(auto)
	if !d.AllowExecute || d.DispatchTarget != domain.DispatchHumanTicket {
		t.Fatalf("L3+R2 with approval executes as L2: %+v", d)
	}
}

func TestInvalidRiskFailClosedWhenL2GatesPass(t *testing.T) {
	eng := newTestEngine(t, time.Time{})
	for _, risk := range []domain.RiskTier{"", "R9", "r1", "R4"} {
		req := l2Ready()
		req.Risk = risk
		d := eng.Evaluate(req)
		if d.AllowExecute || !hasReason(d, domain.ReasonRiskForbidsAuto) {
			t.Fatalf("risk %q decision = %+v", risk, d)
		}
	}
	req := l3Forward()
	req.Risk = ""
	d := eng.Evaluate(req)
	if d.AllowExecute || !hasReason(d, domain.ReasonRiskForbidsAuto) {
		t.Fatalf("empty risk on L3 decision = %+v", d)
	}
}

func TestInvalidAutonomyFailClosed(t *testing.T) {
	eng := newTestEngine(t, time.Time{})
	for _, level := range []domain.AutonomyLevel{"", "L9", "l2", "L5"} {
		req := l2Ready()
		req.Autonomy = level
		d := eng.Evaluate(req)
		if d.AllowExecute || !hasReason(d, domain.ReasonAutonomyTooLow) {
			t.Fatalf("autonomy %q decision = %+v", level, d)
		}
	}
}

func TestL2CedarRejectsEmptyOrUnknownRisk(t *testing.T) {
	eng := newTestEngine(t, time.Time{})
	for _, risk := range []domain.RiskTier{"", "R9", domain.RiskR0} {
		req := l2Ready()
		req.Risk = risk
		if eng.cedarAllows(req) {
			t.Fatalf("cedar L2 permit allowed risk %q", risk)
		}
	}
	for _, risk := range []domain.RiskTier{domain.RiskR1, domain.RiskR2, domain.RiskR3} {
		req := l2Ready()
		req.Risk = risk
		if !eng.cedarAllows(req) {
			t.Fatalf("cedar L2 permit rejected known risk %s", risk)
		}
	}
}

func TestForgedR1CannotPromoteCappedActionsToL3(t *testing.T) {
	eng := newTestEngine(t, time.Time{})
	kinds := []domain.ActionKind{
		domain.ActionEvictPodOnce,
		domain.ActionRolloutUndo,
		domain.ActionScaleWorkload,
		domain.ActionReclaimAllowlistedFiles,
		domain.ActionRecycleProcess,
	}
	for _, kind := range kinds {
		req := l3Forward()
		req.ActionKind = kind
		req.Risk = domain.RiskR1
		req.RollbackKind = domain.RollbackStopUnit
		req.RollbackBound = true
		req.HumanApproved = true
		d := eng.Evaluate(req)
		if d.AllowExecute || d.DispatchTarget == domain.DispatchRunbookAuto {
			t.Fatalf("%s forged R1 L3 decision = %+v", kind, d)
		}
		if !hasReason(d, domain.ReasonRiskForbidsAuto) {
			t.Fatalf("%s reasons = %v", kind, d.ReasonCodes)
		}
	}
}

func TestReclaimNoneStaysL2AndForgedRollbackRejected(t *testing.T) {
	eng := newTestEngine(t, time.Time{})
	req := l2Ready()
	req.ActionKind = domain.ActionReclaimAllowlistedFiles
	req.Risk = domain.RiskR1
	req.RollbackKind = domain.RollbackNone
	req.RollbackBound = false
	d := eng.Evaluate(req)
	if !d.AllowExecute || d.DispatchTarget != domain.DispatchHumanTicket || d.NextState != domain.StateExecuting {
		t.Fatalf("approved L2 reclaim = %+v", d)
	}

	forged := req
	forged.RollbackKind = domain.RollbackRolloutUndo
	forged.RollbackBound = true
	d = eng.Evaluate(forged)
	if d.AllowExecute || !hasReason(d, domain.ReasonMissingRollback) {
		t.Fatalf("forged reclaim compensation = %+v", d)
	}

	probed := req
	probed.Autonomy = domain.AutonomyL3
	probed.CedarAction = domain.CedarExecuteHalfOpenProbe
	probed.Breaker = domain.BreakerHalfOpen
	probed.HalfOpenProbeSlot = true
	d = eng.Evaluate(probed)
	if d.AllowExecute || d.DispatchTarget == domain.DispatchRunbookAuto {
		t.Fatalf("reclaim half-open L3 = %+v", d)
	}
}

func TestR2CappedActionsStayAtL2(t *testing.T) {
	eng := newTestEngine(t, time.Time{})
	cases := []struct {
		kind     domain.ActionKind
		rollback domain.RollbackKind
	}{
		{domain.ActionEvictPodOnce, domain.RollbackNone},
		{domain.ActionRolloutUndo, domain.RollbackRolloutUndo},
		{domain.ActionScaleWorkload, domain.RollbackNone},
		{domain.ActionRecycleProcess, domain.RollbackStopProcess},
	}
	for _, tc := range cases {
		req := l2Ready()
		req.ActionKind = tc.kind
		req.Risk = domain.RiskR2
		req.RollbackKind = tc.rollback
		req.RollbackBound = tc.rollback != domain.RollbackNone
		d := eng.Evaluate(req)
		if !d.AllowExecute || d.DispatchTarget != domain.DispatchHumanTicket {
			t.Fatalf("%s approved L2 = %+v", tc.kind, d)
		}
		auto := req
		auto.Autonomy = domain.AutonomyL3
		auto.HumanApproved = false
		d = eng.Evaluate(auto)
		if d.AllowExecute || d.DispatchTarget == domain.DispatchRunbookAuto {
			t.Fatalf("%s R2 L3 must not auto-execute: %+v", tc.kind, d)
		}
	}
}

func TestEvictPodOnceRejectsRolloutUndo(t *testing.T) {
	eng := newTestEngine(t, time.Time{})
	legal := l2Ready()
	legal.ActionKind = domain.ActionEvictPodOnce
	legal.Risk = domain.RiskR2
	legal.RollbackKind = domain.RollbackNone
	legal.RollbackBound = false
	d := eng.Evaluate(legal)
	if !d.AllowExecute || d.DispatchTarget != domain.DispatchHumanTicket || d.NextState != domain.StateExecuting {
		t.Fatalf("EvictPodOnce + None L2 = %+v", d)
	}

	forged := legal
	forged.RollbackKind = domain.RollbackRolloutUndo
	forged.RollbackBound = true
	d = eng.Evaluate(forged)
	if d.AllowExecute || !hasReason(d, domain.ReasonMissingRollback) || d.NextState != domain.StateEscalated {
		t.Fatalf("EvictPodOnce + RolloutUndo forward = %+v", d)
	}

	probe := forged
	probe.CedarAction = domain.CedarExecuteHalfOpenProbe
	probe.Breaker = domain.BreakerHalfOpen
	probe.HalfOpenProbeSlot = true
	d = eng.Evaluate(probe)
	if d.AllowExecute || !hasReason(d, domain.ReasonMissingRollback) {
		t.Fatalf("EvictPodOnce + RolloutUndo probe = %+v", d)
	}

	rb := forged
	rb.CedarAction = domain.CedarExecuteRollback
	rb.HoldsLease = true
	d = eng.Evaluate(rb)
	if d.AllowExecute || !hasReason(d, domain.ReasonMissingRollback) || d.NextState != domain.StateEscalated {
		t.Fatalf("EvictPodOnce + RolloutUndo rollback = %+v", d)
	}

	undo := l2Ready()
	undo.ActionKind = domain.ActionRolloutUndo
	undo.Risk = domain.RiskR2
	undo.RollbackKind = domain.RollbackRolloutUndo
	undo.RollbackBound = true
	d = eng.Evaluate(undo)
	if !d.AllowExecute || d.DispatchTarget != domain.DispatchHumanTicket {
		t.Fatalf("RolloutUndo + RolloutUndo L2 = %+v", d)
	}
}

func TestScaleWorkloadRejectsRolloutUndo(t *testing.T) {
	eng := newTestEngine(t, time.Time{})
	legal := l2Ready()
	legal.ActionKind = domain.ActionScaleWorkload
	legal.Risk = domain.RiskR2
	legal.RollbackKind = domain.RollbackNone
	legal.RollbackBound = false
	d := eng.Evaluate(legal)
	if !d.AllowExecute || d.DispatchTarget != domain.DispatchHumanTicket || d.NextState != domain.StateExecuting {
		t.Fatalf("ScaleWorkload + None L2 = %+v", d)
	}

	forged := legal
	forged.RollbackKind = domain.RollbackRolloutUndo
	forged.RollbackBound = true
	for _, cedarAction := range []domain.CedarAction{
		domain.CedarExecuteForward,
		domain.CedarExecuteHalfOpenProbe,
		domain.CedarExecuteRollback,
	} {
		req := forged
		req.CedarAction = cedarAction
		if cedarAction == domain.CedarExecuteHalfOpenProbe {
			req.Breaker = domain.BreakerHalfOpen
			req.HalfOpenProbeSlot = true
		}
		d = eng.Evaluate(req)
		if d.AllowExecute || !hasReason(d, domain.ReasonMissingRollback) || d.NextState != domain.StateEscalated {
			t.Fatalf("ScaleWorkload + RolloutUndo %s = %+v", cedarAction, d)
		}
	}
}

func TestActionRollbackAllowlistFailClosed(t *testing.T) {
	eng := newTestEngine(t, time.Time{})
	catalog := []domain.ActionKind{
		domain.ActionQueryReadonly,
		domain.ActionReclaimAllowlistedFiles,
		domain.ActionRestartAllowlistedUnit,
		domain.ActionRestartAllowlistedDocker,
		domain.ActionReconcileTunnel,
		domain.ActionRecycleProcess,
		domain.ActionEvictPodOnce,
		domain.ActionScaleWorkload,
		domain.ActionRolloutUndo,
	}
	if len(rollbackAllowlist) != len(catalog) {
		t.Fatalf("allowlist covers %d actions, catalog has %d", len(rollbackAllowlist), len(catalog))
	}
	for _, action := range catalog {
		if !action.InClosedCatalog() {
			t.Fatalf("%s dropped out of the forward catalog", action)
		}
		if _, ok := rollbackAllowlist[action]; !ok {
			t.Fatalf("no rollback allowlist for %s", action)
		}
	}
	legal := []struct {
		action   domain.ActionKind
		rollback domain.RollbackKind
	}{
		{domain.ActionQueryReadonly, domain.RollbackNone},
		{domain.ActionReclaimAllowlistedFiles, domain.RollbackNone},
		{domain.ActionEvictPodOnce, domain.RollbackNone},
		{domain.ActionRolloutUndo, domain.RollbackRolloutUndo},
		{domain.ActionScaleWorkload, domain.RollbackNone},
		{domain.ActionRestartAllowlistedUnit, domain.RollbackStopUnit},
		{domain.ActionRestartAllowlistedUnit, domain.RollbackRestoreUnit},
		{domain.ActionRestartAllowlistedDocker, domain.RollbackStopContainer},
		{domain.ActionReconcileTunnel, domain.RollbackRestoreUnit},
		{domain.ActionRecycleProcess, domain.RollbackStopProcess},
	}
	for _, tc := range legal {
		if !rollbackPermitted(tc.action, tc.rollback) {
			t.Fatalf("%s + %s must be permitted", tc.action, tc.rollback)
		}
	}
	if rollbackPermitted(domain.ActionEvictPodOnce, domain.RollbackRolloutUndo) ||
		rollbackPermitted(domain.ActionEvictPodOnce, domain.RollbackStopUnit) ||
		rollbackPermitted(domain.ActionEvictPodOnce, "") {
		t.Fatal("EvictPodOnce allowlist must be exactly None")
	}
	if rollbackPermitted(domain.ActionScaleWorkload, domain.RollbackRolloutUndo) ||
		!rollbackPermitted(domain.ActionScaleWorkload, domain.RollbackNone) {
		t.Fatal("ScaleWorkload allowlist must be exactly None")
	}

	illegal := []struct {
		action   domain.ActionKind
		rollback domain.RollbackKind
		risk     domain.RiskTier
	}{
		{domain.ActionReclaimAllowlistedFiles, domain.RollbackStopUnit, domain.RiskR1},
		{domain.ActionRolloutUndo, domain.RollbackNone, domain.RiskR2},
		{domain.ActionScaleWorkload, domain.RollbackStopProcess, domain.RiskR2},
		{domain.ActionScaleWorkload, domain.RollbackRolloutUndo, domain.RiskR2},
		{domain.ActionRestartAllowlistedUnit, domain.RollbackStopContainer, domain.RiskR1},
		{domain.ActionRestartAllowlistedDocker, domain.RollbackRestoreUnit, domain.RiskR1},
		{domain.ActionReconcileTunnel, domain.RollbackStopUnit, domain.RiskR1},
		{domain.ActionRecycleProcess, domain.RollbackRolloutUndo, domain.RiskR2},
		{domain.ActionQueryReadonly, domain.RollbackRolloutUndo, domain.RiskR0},
	}
	cedarActions := []domain.CedarAction{
		domain.CedarExecuteForward,
		domain.CedarExecuteHalfOpenProbe,
		domain.CedarExecuteRollback,
	}
	for _, tc := range illegal {
		for _, cedarAction := range cedarActions {
			if tc.action == domain.ActionQueryReadonly && cedarAction != domain.CedarExecuteRollback {
				continue
			}
			req := l2Ready()
			req.CedarAction = cedarAction
			req.ActionKind = tc.action
			req.Risk = tc.risk
			req.RollbackKind = tc.rollback
			req.RollbackBound = tc.rollback != domain.RollbackNone
			req.Breaker = domain.BreakerHalfOpen
			req.HalfOpenProbeSlot = true
			d := eng.Evaluate(req)
			if d.AllowExecute || !hasReason(d, domain.ReasonMissingRollback) {
				t.Fatalf("%s %s + %s = %+v", cedarAction, tc.action, tc.rollback, d)
			}
		}
	}
}

func TestQueryReadonlyIsR0AndNeverForward(t *testing.T) {
	eng := newTestEngine(t, time.Time{})
	req := l3Forward()
	req.ActionKind = domain.ActionQueryReadonly
	req.Risk = domain.RiskR0
	req.Autonomy = domain.AutonomyL1
	d := eng.Evaluate(req)
	if d.AllowExecute || !hasReason(d, domain.ReasonRiskForbidsAuto) {
		t.Fatalf("query ExecuteForward = %+v", d)
	}
	req.CedarAction = domain.CedarExecuteHalfOpenProbe
	d = eng.Evaluate(req)
	if d.AllowExecute || !hasReason(d, domain.ReasonRiskForbidsAuto) {
		t.Fatalf("query probe = %+v", d)
	}
	req.CedarAction = ""
	req.Risk = domain.RiskR1
	d = eng.Evaluate(req)
	if d.AllowExecute || !hasReason(d, domain.ReasonRiskForbidsAuto) {
		t.Fatalf("query non-R0 = %+v", d)
	}
	req.Risk = domain.RiskR0
	d = eng.Evaluate(req)
	if d.AllowExecute || d.DispatchTarget != domain.DispatchSREAgentLoop || d.NextState != domain.StateInvestigating {
		t.Fatalf("honest R0 read = %+v", d)
	}
}

func TestNotWhitelistedDeniedByCedar(t *testing.T) {
	eng := newTestEngine(t, time.Time{})
	req := l3Forward()
	req.Whitelisted = false
	d := eng.Evaluate(req)
	if d.AllowExecute || !hasReason(d, domain.ReasonNotWhitelisted) {
		t.Fatalf("whitelist decision = %+v", d)
	}
}

func TestEvaluateConcurrentWithBreakerUpdates(t *testing.T) {
	eng := newTestEngine(t, time.Time{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < 20; n++ {
				_ = eng.Evaluate(l3Forward())
				eng.RecordHostOutcome(l3Forward().TargetRef, n%2 == 0)
				eng.MarkTargetMutated(l3Forward().TargetRef)
			}
		}()
	}
	wg.Wait()
}

func TestCanonicalHostIdentityAndKillSwitchMatching(t *testing.T) {
	now := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)

	hosts := []domain.HostTargetCfg{
		{Name: "linux-sample", SSHHost: "linux-sample.example.test", Role: "edge-unique", OS: "linux"},
		{Name: "gpu-a", SSHHost: "gpu-a.example.invalid", Role: "gpu-shared", OS: "linux"},
		{Name: "gpu-b", SSHHost: "gpu-b.example.invalid", Role: "gpu-shared", OS: "linux"},
		{Name: "Upper-Node", SSHHost: "upper-node.example.org", Role: "Ops@Prod", OS: "linux"},
	}

	t.Run("host_level_freeze_variants_block_all_canonical_refs", func(t *testing.T) {
		freezeKeys := []string{
			"linux-sample",
			"  Linux-Sample  ",
			"host:linux-sample",
			"HOST:Linux-Sample",
			"host:host/linux-sample",
			"HOST:HOST/LINUX-SAMPLE",
			"host:host/edge-unique/linux-sample",
			"host:host/role/linux-sample",
		}
		blockedRefs := []string{
			"linux-sample",
			"LINUX-SAMPLE",
			"host:linux-sample",
			"HOST:Linux-Sample",
			"host:host/linux-sample",
			"host:host/edge-unique/linux-sample",
			"host:host/role/linux-sample",
			"host:systemd/role@linux-sample/a.service",
			"host:systemd/ops%40prod@linux-sample/a.service",
			"host:systemd/edge-unique/a.service",
			"host:disk/edge-unique",
			"host:disk/role@linux-sample",
			"HOST:SYSTEMD/Linux-Sample/a.service",
			"host:disk/linux-sample/%2Fvar%2Flog",
		}
		allowedRefs := []string{
			"gpu-a",
			"host:gpu-a",
			"host:host/gpu-shared/gpu-a",
			"host:systemd/gpu-shared@gpu-a/a.service",
			"host:systemd/gpu-shared/a.service",
			"host:systemd/other/linux-sample",
			"host:systemd/a%2Fb/a.service",
			"host:host/edge-unique/a%2Fb",
			"host:host//linux-sample",
			"k8s:linux-sample/pod-a",
		}

		for _, key := range freezeKeys {
			t.Run(key, func(t *testing.T) {
				eng := newTestEngine(t, now)
				eng.SetRandFn(func() float64 { return 0.999999 })
				eng.SetHosts(hosts)
				eng.SetKillSwitch("target", key, domain.KillSwitchTarget)

				for _, ref := range blockedRefs {
					if got := eng.EffectiveKillSwitch(domain.PlaneHost, ref); got != domain.KillSwitchTarget {
						t.Fatalf("key=%q EffectiveKillSwitch(%q) = %q, want target", key, ref, got)
					}
					req := l3Forward()
					req.TargetRef = ref
					if d := eng.Evaluate(req); d.AllowExecute || !hasReason(d, domain.ReasonKillSwitchActive) {
						t.Fatalf("key=%q Evaluate(%q) = %+v, want kill-switch deny", key, ref, d)
					}
					if d := eng.EvaluateRecheck(req); d.AllowExecute || !hasReason(d, domain.ReasonKillSwitchActive) {
						t.Fatalf("key=%q EvaluateRecheck(%q) = %+v, want kill-switch deny", key, ref, d)
					}
				}
				for _, ref := range allowedRefs {
					if got := eng.EffectiveKillSwitch(domain.PlaneHost, ref); got != domain.KillSwitchClear {
						t.Fatalf("key=%q EffectiveKillSwitch(%q) = %q, want clear", key, ref, got)
					}
					req := l3Forward()
					req.TargetRef = ref
					if d := eng.EvaluateRecheck(req); hasReason(d, domain.ReasonKillSwitchActive) {
						t.Fatalf("key=%q EvaluateRecheck(%q) unexpectedly blocked: %+v", key, ref, d)
					}
				}
			})
		}
	})

	t.Run("shared_role_does_not_map_to_single_host_and_percent40_preserved", func(t *testing.T) {
		eng := newTestEngine(t, now)
		eng.SetRandFn(func() float64 { return 0.999999 })
		eng.SetHosts(hosts)

		// Freezing gpu-a (one member of gpu-shared) must block gpu-a refs
		// including gpu-shared@gpu-a, but MUST NOT block gpu-b or ambiguous gpu-shared.
		eng.SetKillSwitch("target", "host:host/gpu-shared/gpu-a", domain.KillSwitchTarget)
		for _, ref := range []string{
			"gpu-a",
			"host:gpu-a",
			"host:host/gpu-shared/gpu-a",
			"host:systemd/gpu-shared@gpu-a/a.service",
			"host:systemd/gpu-a/a.service",
		} {
			if got := eng.EffectiveKillSwitch(domain.PlaneHost, ref); got != domain.KillSwitchTarget {
				t.Fatalf("gpu-a freeze should block %q, got %q", ref, got)
			}
		}
		for _, ref := range []string{
			"gpu-b",
			"host:gpu-b",
			"host:host/gpu-shared/gpu-b",
			"host:systemd/gpu-shared@gpu-b/a.service",
			"host:systemd/gpu-shared/a.service",
		} {
			if got := eng.EffectiveKillSwitch(domain.PlaneHost, ref); got != domain.KillSwitchClear {
				t.Fatalf("gpu-a freeze must not block %q, got %q", ref, got)
			}
		}

		// %40 in role with raw @ separator and exact-case unique role Ops@Prod -> upper-node.
		eng.SetKillSwitch("target", "upper-node", domain.KillSwitchTarget)
		for _, ref := range []string{
			"host:systemd/Ops%40Prod@Upper-Node/a.service",
			"host:systemd/Ops%40Prod/a.service",
			"host:disk/Ops%40Prod",
		} {
			if got := eng.EffectiveKillSwitch(domain.PlaneHost, ref); got != domain.KillSwitchTarget {
				t.Fatalf("upper-node freeze should block %q, got %q", ref, got)
			}
		}
		if got := eng.EffectiveKillSwitch(domain.PlaneHost, "host:disk/ops%40prod"); got != domain.KillSwitchClear {
			t.Fatalf("upper-node freeze with role Ops@Prod must not block differently-cased role ops@prod, got %q", got)
		}
	})

	t.Run("resource_level_freeze_matches_normalized_same_resource_and_never_widens", func(t *testing.T) {
		eng := newTestEngine(t, now)
		eng.SetRandFn(func() float64 { return 0.999999 })
		eng.SetHosts(hosts)

		// Resource-level freeze with unique role matches same kind+name on host name.
		eng.SetKillSwitch("target", "host:systemd/edge-unique/a.service", domain.KillSwitchTarget)
		for _, ref := range []string{
			"host:systemd/edge-unique/a.service",
			"host:systemd/linux-sample/a.service",
			"HOST:SYSTEMD/Linux-Sample/a.service",
			"host:systemd/edge-unique@linux-sample/a.service",
		} {
			if got := eng.EffectiveKillSwitch(domain.PlaneHost, ref); got != domain.KillSwitchTarget {
				t.Fatalf("resource freeze should block %q, got %q", ref, got)
			}
		}
		// Never widens to sibling resources, different kind, or bare host.
		for _, ref := range []string{
			"host:systemd/linux-sample/b.service",
			"host:systemd/edge-unique/b.service",
			"host:docker/linux-sample/a.service",
			"host:disk/linux-sample",
			"host:linux-sample",
			"linux-sample",
			"host:host/linux-sample",
		} {
			if got := eng.EffectiveKillSwitch(domain.PlaneHost, ref); got != domain.KillSwitchClear {
				t.Fatalf("resource freeze must not widen to %q, got %q", ref, got)
			}
		}

		// Shared role resource freeze must NOT widen to gpu-a by hostname.
		eng.SetKillSwitch("target", "host:systemd/gpu-shared/a.service", domain.KillSwitchTarget)
		if got := eng.EffectiveKillSwitch(domain.PlaneHost, "host:systemd/gpu-a/a.service"); got != domain.KillSwitchClear {
			t.Fatalf("shared-role resource freeze widened to gpu-a: %q", got)
		}
		if got := eng.EffectiveKillSwitch(domain.PlaneHost, "host:systemd/GPU-SHARED/a.service"); got != domain.KillSwitchTarget {
			t.Fatalf("same shared-role resource in another case should match, got %q", got)
		}

		// 2-segment kind != host is resource-level (must not widen to sibling kinds or bare host).
		eng.SetKillSwitch("target", "host:disk/gpu-a", domain.KillSwitchTarget)
		if got := eng.EffectiveKillSwitch(domain.PlaneHost, "host:disk/GPU-A"); got != domain.KillSwitchTarget {
			t.Fatalf("host:disk/gpu-a should match host:disk/GPU-A, got %q", got)
		}
		for _, ref := range []string{"host:systemd/gpu-a/a.service", "host:gpu-a", "gpu-a"} {
			if got := eng.EffectiveKillSwitch(domain.PlaneHost, ref); got != domain.KillSwitchClear {
				t.Fatalf("host:disk/gpu-a must not widen to %q, got %q", ref, got)
			}
		}
	})

	t.Run("plane_kills_trimmed_case_insensitive_and_bare_k8s_isolated", func(t *testing.T) {
		eng := newTestEngine(t, now)
		eng.SetRandFn(func() float64 { return 0.999999 })

		eng.RestoreState(domain.GuardrailSnapshot{
			PlaneKills: map[string]domain.KillSwitchState{
				" HOST ": domain.KillSwitchPlane,
			},
		})
		if got := eng.EffectiveKillSwitch(domain.PlaneHost, "host:linux-sample"); got != domain.KillSwitchPlane {
			t.Fatalf("case-insensitive trimmed plane kill = %q, want plane", got)
		}
		if d := eng.Evaluate(l3Forward()); d.AllowExecute || !hasReason(d, domain.ReasonKillSwitchActive) {
			t.Fatalf("Evaluate with padded uppercase plane kill = %+v", d)
		}
		if got := eng.EffectiveKillSwitch(domain.PlaneK8s, "k8s:default/pod-a"); got != domain.KillSwitchClear {
			t.Fatalf("host plane kill leaked to k8s: %q", got)
		}

		// Bare target ref on k8s plane must not match a host:-prefixed freeze.
		eng.RestoreState(domain.GuardrailSnapshot{})
		eng.SetKillSwitch("target", "host:linux-sample", domain.KillSwitchTarget)
		if got := eng.EffectiveKillSwitch(domain.PlaneK8s, "linux-sample"); got != domain.KillSwitchClear {
			t.Fatalf("host:linux-sample freeze leaked to bare k8s target: %q", got)
		}
	})
}

func TestEvaluateRecheckAndReleaseHalfOpenProbe(t *testing.T) {
	start := time.Date(2026, 4, 2, 10, 0, 0, 0, time.UTC)
	clock := start
	eng, err := NewEngine(baselinePath(t), domain.DefaultRuntimeDefaults(), func() time.Time { return clock })
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	eng.SetHosts([]domain.HostTargetCfg{{Name: "linux-sample", SSHHost: "linux-sample.example.test", Role: "edge-unique", OS: "linux"}})

	t.Run("forward_recheck_is_side_effect_free_and_enforces_hard_gates", func(t *testing.T) {
		eng.SetRandFn(func() float64 { return 0 })
		req := l3Forward()
		req.TargetRef = "host:systemd/edge-unique@linux-sample/a.service"

		// Recheck records zero throttle attempts and never bumps stateGen.
		genBefore := eng.stateGen
		for i := 0; i < 10; i++ {
			if d := eng.EvaluateRecheck(req); !d.AllowExecute || d.DispatchTarget != domain.DispatchRunbookAuto {
				t.Fatalf("EvaluateRecheck[%d] = %+v, want allow", i, d)
			}
		}
		if snap := eng.SnapshotState(); snap.Throttle != nil {
			t.Fatalf("EvaluateRecheck recorded throttle attempts: %+v", snap.Throttle)
		}
		if eng.stateGen != genBefore {
			t.Fatalf("EvaluateRecheck bumped stateGen %d -> %d", genBefore, eng.stateGen)
		}

		// Overload throttle so Evaluate rejects with ReasonThrottleRejected,
		// while EvaluateRecheck still allows (non-probabilistic).
		for i := 0; i < 8; i++ {
			eng.throttle.RecordAttempt(clock)
		}
		if d := eng.Evaluate(req); d.AllowExecute || !hasReason(d, domain.ReasonThrottleRejected) {
			t.Fatalf("overloaded Evaluate = %+v, want throttle reject", d)
		}
		attemptsBefore := len(eng.SnapshotState().Throttle.Attempts)
		if d := eng.EvaluateRecheck(req); !d.AllowExecute {
			t.Fatalf("EvaluateRecheck must ignore probabilistic throttle: %+v", d)
		}
		if got := len(eng.SnapshotState().Throttle.Attempts); got != attemptsBefore {
			t.Fatalf("EvaluateRecheck mutated attempt count %d -> %d", attemptsBefore, got)
		}

		// Hard gate: host-scoped kill switch denies EvaluateRecheck.
		eng.SetKillSwitch("target", "linux-sample", domain.KillSwitchTarget)
		if d := eng.EvaluateRecheck(req); d.AllowExecute || !hasReason(d, domain.ReasonKillSwitchActive) {
			t.Fatalf("EvaluateRecheck with host kill switch = %+v", d)
		}
		eng.SetKillSwitch("target", "linux-sample", domain.KillSwitchClear)

		// Hard gate: cooldown denies EvaluateRecheck.
		eng.MarkTargetMutated(req.TargetRef)
		if d := eng.EvaluateRecheck(req); d.AllowExecute || !hasReason(d, domain.ReasonCooldown) {
			t.Fatalf("EvaluateRecheck under cooldown = %+v", d)
		}
		clock = clock.Add(eng.defaults.PerTargetCooldown + 2*time.Second)

		// Hard gate: runbook L3 lock downgrades EvaluateRecheck.
		eng.BindTargetRunbook(req.TargetRef, "rb-recheck")
		eng.RecordRunbookOutcome("rb-recheck", false, true)
		eng.RecordRunbookOutcome("rb-recheck", false, true)
		if d := eng.EvaluateRecheck(req); d.AllowExecute || !hasReason(d, domain.ReasonApprovalRequired) {
			t.Fatalf("EvaluateRecheck under runbook L3 lock = %+v", d)
		}
		eng.UnlockRunbookL3("rb-recheck")

		// Hard gate: Cedar denies non-whitelisted request.
		unlisted := req
		unlisted.Whitelisted = false
		if d := eng.EvaluateRecheck(unlisted); d.AllowExecute || !hasReason(d, domain.ReasonNotWhitelisted) {
			t.Fatalf("EvaluateRecheck non-whitelisted = %+v", d)
		}

		// Hard gate: persist error fails closed without setting persistDirty.
		eng.mu.Lock()
		eng.lastPersistErr = os.ErrPermission
		eng.persistDirty = false
		eng.mu.Unlock()
		if d := eng.EvaluateRecheck(req); d.AllowExecute || !hasReason(d, domain.ReasonInconclusive) || d.NextState != domain.StateEscalated {
			t.Fatalf("EvaluateRecheck with persist error = %+v", d)
		}
		eng.mu.Lock()
		dirty := eng.persistDirty
		eng.lastPersistErr = nil
		eng.mu.Unlock()
		if dirty {
			t.Fatal("EvaluateRecheck set persistDirty on persist error")
		}
	})

	t.Run("half_open_probe_recheck_and_release", func(t *testing.T) {
		probeTarget := "host:systemd/edge-unique@linux-sample/probe.service"
		probe := l3Forward()
		probe.TargetRef = probeTarget
		probe.CedarAction = domain.CedarExecuteHalfOpenProbe

		// Trip breaker open, then advance past open duration.
		eng.RecordHostOutcome(probeTarget, false)
		eng.RecordHostOutcome(probeTarget, false)
		clock = clock.Add(eng.defaults.HostBreakerOpenDuration)

		// Recheck before probe slot is acquired must deny with ReasonLockConflict
		// even if caller fabricates BreakerHalfOpen + HalfOpenProbeSlot.
		forged := probe
		forged.Breaker = domain.BreakerHalfOpen
		forged.HalfOpenProbeSlot = true
		if d := eng.EvaluateRecheck(forged); d.AllowExecute || !hasReason(d, domain.ReasonLockConflict) || d.NextState != domain.StateEscalated {
			t.Fatalf("EvaluateRecheck without held probe slot = %+v, want lock conflict", d)
		}

		// Acquire probe slot via Evaluate.
		if d := eng.Evaluate(probe); !d.AllowExecute || d.DispatchTarget != domain.DispatchRunbookAuto {
			t.Fatalf("Evaluate(probe) = %+v, want allow", d)
		}
		// Second Evaluate is rejected (slot held).
		if d := eng.Evaluate(probe); d.AllowExecute || !hasReason(d, domain.ReasonLockConflict) {
			t.Fatalf("second Evaluate(probe) = %+v, want lock conflict", d)
		}
		// EvaluateRecheck succeeds while slot + lease are held.
		genHeld := eng.stateGen
		if d := eng.EvaluateRecheck(probe); !d.AllowExecute || d.DispatchTarget != domain.DispatchRunbookAuto {
			t.Fatalf("EvaluateRecheck(probe) with held slot = %+v, want allow", d)
		}
		if eng.stateGen != genHeld {
			t.Fatalf("EvaluateRecheck(probe) bumped stateGen %d -> %d", genHeld, eng.stateGen)
		}
		// Missing lease denies recheck.
		noLease := probe
		noLease.HoldsLease = false
		if d := eng.EvaluateRecheck(noLease); d.AllowExecute || !hasReason(d, domain.ReasonLockConflict) {
			t.Fatalf("EvaluateRecheck(probe) without lease = %+v", d)
		}
		// Host-scoped kill switch denies recheck on held probe.
		eng.SetKillSwitch("target", "linux-sample", domain.KillSwitchTarget)
		if d := eng.EvaluateRecheck(probe); d.AllowExecute || !hasReason(d, domain.ReasonKillSwitchActive) {
			t.Fatalf("EvaluateRecheck(probe) under host kill switch = %+v", d)
		}
		eng.SetKillSwitch("target", "linux-sample", domain.KillSwitchClear)
		// Cedar gate still enforced on held probe.
		unlisted := probe
		unlisted.Whitelisted = false
		if d := eng.EvaluateRecheck(unlisted); d.AllowExecute || !hasReason(d, domain.ReasonNotWhitelisted) {
			t.Fatalf("EvaluateRecheck(probe) non-whitelisted = %+v", d)
		}
		// Persist error fails closed on held probe.
		eng.mu.Lock()
		eng.lastPersistErr = os.ErrPermission
		eng.mu.Unlock()
		if d := eng.EvaluateRecheck(probe); d.AllowExecute || !hasReason(d, domain.ReasonInconclusive) {
			t.Fatalf("EvaluateRecheck(probe) under persist error = %+v", d)
		}
		eng.mu.Lock()
		eng.lastPersistErr = nil
		eng.mu.Unlock()

		// ReleaseHalfOpenProbe frees the slot without tripping the breaker or recording failures.
		eng.mu.Lock()
		failuresBefore := len(eng.hosts[probeTarget].failures)
		genBeforeRelease := eng.stateGen
		eng.mu.Unlock()

		eng.ReleaseHalfOpenProbe(probeTarget)

		eng.mu.Lock()
		b := eng.hosts[probeTarget]
		heldAfter := b.probeHeld
		stateAfter := b.state
		failuresAfter := len(b.failures)
		genAfterRelease := eng.stateGen
		eng.mu.Unlock()

		if heldAfter {
			t.Fatal("ReleaseHalfOpenProbe left probeHeld=true")
		}
		if stateAfter != domain.BreakerHalfOpen {
			t.Fatalf("ReleaseHalfOpenProbe changed breaker state to %q, want half_open", stateAfter)
		}
		if failuresAfter != failuresBefore {
			t.Fatalf("ReleaseHalfOpenProbe changed failure count %d -> %d", failuresBefore, failuresAfter)
		}
		if genAfterRelease != genBeforeRelease+1 {
			t.Fatalf("ReleaseHalfOpenProbe stateGen %d -> %d, want +1", genBeforeRelease, genAfterRelease)
		}

		// Calling ReleaseHalfOpenProbe again when not held is a no-op.
		eng.ReleaseHalfOpenProbe(probeTarget)
		eng.ReleaseHalfOpenProbe("host:unknown-sample")
		if eng.stateGen != genAfterRelease {
			t.Fatalf("no-op ReleaseHalfOpenProbe bumped stateGen %d -> %d", genAfterRelease, eng.stateGen)
		}

		// Recheck now denies (slot released), while a fresh Evaluate can re-acquire it.
		if d := eng.EvaluateRecheck(probe); d.AllowExecute || !hasReason(d, domain.ReasonLockConflict) {
			t.Fatalf("EvaluateRecheck after release = %+v, want lock conflict", d)
		}
		if d := eng.Evaluate(probe); !d.AllowExecute {
			t.Fatalf("Evaluate(probe) after release = %+v, want allow", d)
		}
	})
}

func baselinePath(t *testing.T) string {
	t.Helper()
	candidates := []string{
		filepath.Join("..", "..", "policies", "baseline.cedar"),
		"policies/baseline.cedar",
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	t.Fatal("baseline.cedar not found")
	return ""
}

func newTestEngine(t *testing.T, now time.Time) *Engine {
	t.Helper()
	clock := now
	if clock.IsZero() {
		clock = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	eng, err := NewEngine(baselinePath(t), domain.DefaultRuntimeDefaults(), func() time.Time { return clock })
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return eng
}

func l2Ready() domain.PolicyRequest {
	req := l3Forward()
	req.Autonomy = domain.AutonomyL2
	req.Risk = domain.RiskR2
	req.HumanApproved = true
	return req
}

func l3Forward() domain.PolicyRequest {
	return domain.PolicyRequest{
		Principal:          "diag-agent",
		CedarAction:        domain.CedarExecuteForward,
		ActionKind:         domain.ActionRestartAllowlistedUnit,
		TargetRef:          "host:web-1",
		Plane:              domain.PlaneHost,
		Autonomy:           domain.AutonomyL3,
		Risk:               domain.RiskR1,
		RollbackKind:       domain.RollbackStopUnit,
		RollbackBound:      true,
		HasVerifyProbe:     true,
		Whitelisted:        true,
		HoldsLease:         true,
		Breaker:            domain.BreakerClosed,
		KillSwitch:         domain.KillSwitchClear,
		EvidenceTrust:      domain.TrustAuthenticatedProbe,
		FaultActiveOnCheck: true,
	}
}

func hasReason(d domain.PolicyDecision, want domain.ReasonCode) bool {
	for _, code := range d.ReasonCodes {
		if code == want {
			return true
		}
	}
	return false
}
