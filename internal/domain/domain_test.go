package domain

import "testing"

func TestValidTransitionInvariants(t *testing.T) {
	// ROLLED_BACK must be strictly terminal (no edge to ESCALATED).
	if ValidTransition(StateRolledBack, StateEscalated) {
		t.Fatalf("ROLLED_BACK must not transition to ESCALATED")
	}
	if !StateRolledBack.IsTerminal() || !StateResolved.IsTerminal() || !StateEscalated.IsTerminal() {
		t.Fatalf("expected RESOLVED, ESCALATED, ROLLED_BACK to be terminal")
	}

	// RESOLVED cannot be reached directly from PROPOSED or AWAITING_APPROVAL (must pass VERIFYING).
	if ValidTransition(StateProposed, StateResolved) {
		t.Fatalf("PROPOSED must pass VERIFYING before RESOLVED")
	}
	if ValidTransition(StateAwaitingApproval, StateResolved) {
		t.Fatalf("AWAITING_APPROVAL must pass VERIFYING before RESOLVED")
	}
	if !ValidTransition(StateProposed, StateVerifying) || !ValidTransition(StateVerifying, StateResolved) {
		t.Fatalf("PROPOSED -> VERIFYING -> RESOLVED must be allowed")
	}

	// CODING_AGENT_PR returns to AWAITING_APPROVAL from EXECUTING.
	if !ValidTransition(StateExecuting, StateAwaitingApproval) {
		t.Fatalf("EXECUTING -> AWAITING_APPROVAL must be allowed for CODING_AGENT_PR")
	}
}

func TestClosedCatalogAndLeaseKey(t *testing.T) {
	if ActionKind("DeletePodOnce").InClosedCatalog() {
		t.Fatalf("DeletePodOnce must not exist in closed catalog")
	}
	if !ActionEvictPodOnce.InClosedCatalog() || !ActionScaleWorkload.InClosedCatalog() {
		t.Fatalf("EvictPodOnce and ScaleWorkload must be in closed catalog")
	}
	if !RollbackRolloutUndo.InClosedCatalog() || !RollbackStopContainer.InClosedCatalog() {
		t.Fatalf("RolloutUndo and StopAllowlistedContainer must be in rollback catalog")
	}
	key, err := LeaseKey(PlaneHost, "linux-node-a")
	if err != nil || key != "host:linux-node-a" {
		t.Fatalf("unexpected lease key: %q err=%v", key, err)
	}
	if _, err := LeaseKey(Plane("tailscale-host"), "linux-node-a"); err == nil {
		t.Fatalf("non-canonical plane 'tailscale-host' must be rejected")
	}
}

func TestRuntimeDefaultsMatchContract(t *testing.T) {
	d := DefaultRuntimeDefaults()
	if d.MaxInvestigationSteps != 10 || d.MaxInvestigationInputToks != 80000 || d.MaxInvestigationOutputToks != 4000 {
		t.Fatalf("unexpected investigation budget: %+v", d)
	}
	if d.GlobalMaxConcurrentWrites != 1 || d.ThrottleMinRequests != 5 || d.ThrottleK != 2.0 {
		t.Fatalf("unexpected concurrency/throttle defaults: %+v", d)
	}
}
