package policy

import "github.com/magele758/aegisfleet/internal/domain"

// actionCeiling is the closed-catalog minimum-risk and autonomy ceiling.
// Actions missing from the table keep the generic R1 L3 gates
// (RestartAllowlistedUnit, RestartAllowlistedContainer, ReconcileAllowlistedTunnel).
// Rollback pairing is not a ceiling rewrite; rollbackAllowlist is the authority.
type actionCeiling struct {
	minRisk       domain.RiskTier
	onlyRisk      domain.RiskTier
	maxAutonomy   domain.AutonomyLevel
	forceRollback domain.RollbackKind
	forbidForward bool
}

// actionCeilings is the Phase 0 / Phase 1 ceiling table.
// ReclaimAllowlistedFiles is R1 but rollback.kind is None, so L3 is impossible.
// Evict / undo / scale / process recycle are at least R2 and stop at L2.
// QueryReadonly is exactly R0 and never a forward write.
var actionCeilings = map[domain.ActionKind]actionCeiling{
	domain.ActionQueryReadonly: {
		onlyRisk:      domain.RiskR0,
		forbidForward: true,
	},
	domain.ActionReclaimAllowlistedFiles: {
		minRisk:       domain.RiskR1,
		maxAutonomy:   domain.AutonomyL2,
		forceRollback: domain.RollbackNone,
	},
	domain.ActionEvictPodOnce:   {minRisk: domain.RiskR2, maxAutonomy: domain.AutonomyL2},
	domain.ActionRolloutUndo:    {minRisk: domain.RiskR2, maxAutonomy: domain.AutonomyL2},
	domain.ActionScaleWorkload:  {minRisk: domain.RiskR2, maxAutonomy: domain.AutonomyL2},
	domain.ActionRecycleProcess: {minRisk: domain.RiskR2, maxAutonomy: domain.AutonomyL2},
}

// rollbackAllowlist is the exact RollbackKind set for every closed-catalog action.
// None is an explicit member, never a wildcard. A pair that is absent is illegal
// and must fail closed, including EvictPodOnce carrying any compensating operator.
var rollbackAllowlist = map[domain.ActionKind]map[domain.RollbackKind]struct{}{
	domain.ActionQueryReadonly: {
		domain.RollbackNone: {},
	},
	domain.ActionReclaimAllowlistedFiles: {
		domain.RollbackNone: {},
	},
	domain.ActionEvictPodOnce: {
		domain.RollbackNone: {},
	},
	domain.ActionRolloutUndo: {
		domain.RollbackRolloutUndo: {},
	},
	// Scaling a Deployment does not create a revision. rollout undo restores the
	// Pod template only, so ScaleWorkload cannot be paired with RolloutUndo.
	domain.ActionScaleWorkload: {
		domain.RollbackNone: {},
	},
	domain.ActionRestartAllowlistedUnit: {
		domain.RollbackStopUnit:    {},
		domain.RollbackRestoreUnit: {},
	},
	domain.ActionRestartAllowlistedDocker: {
		domain.RollbackStopContainer: {},
	},
	domain.ActionReconcileTunnel: {
		domain.RollbackRestoreUnit: {},
	},
	domain.ActionRecycleProcess: {
		domain.RollbackStopProcess: {},
	},
}

// enforceActionBinding applies the ceiling table to a mutable request.
// A true result is a fail-closed deny that Evaluate must return as-is.
// The only mutation is the honest R2 L3→L2 clamp. Illegal rollback pairs are
// not rewritten into None; enforceRollbackBinding rejects them.
func enforceActionBinding(req *domain.PolicyRequest) (domain.PolicyDecision, bool) {
	spec, ok := actionCeilings[req.ActionKind]
	if !ok {
		return domain.PolicyDecision{}, false
	}
	if spec.onlyRisk != "" && req.Risk != spec.onlyRisk {
		return deny(domain.StateEscalated, domain.ReasonRiskForbidsAuto), true
	}
	if spec.forbidForward && isForwardOrProbe(req.CedarAction) {
		return deny(domain.StateEscalated, domain.ReasonRiskForbidsAuto), true
	}
	if spec.minRisk != "" && riskRank(req.Risk) < riskRank(spec.minRisk) {
		return deny(domain.StateEscalated, domain.ReasonRiskForbidsAuto), true
	}
	if spec.maxAutonomy != domain.AutonomyL2 || req.Autonomy != domain.AutonomyL3 || !isForwardOrProbe(req.CedarAction) {
		return domain.PolicyDecision{}, false
	}
	// Forged non-None rollback cannot promote an irreversible reclaim to L3.
	if spec.forceRollback == domain.RollbackNone && req.Risk != domain.RiskR3 {
		return deny(domain.StateAwaitingApproval, domain.ReasonRiskForbidsAuto, domain.ReasonMissingRollback), true
	}
	// Honest R2 stays inside the L2 ceiling. R3 falls through to the L3 red line.
	if req.Risk == domain.RiskR2 {
		req.Autonomy = domain.AutonomyL2
	}
	return domain.PolicyDecision{}, false
}

// rollbackPermitted reports whether rollback is in action's explicit allowlist.
// Unknown actions and the empty kind are not permitted.
func rollbackPermitted(action domain.ActionKind, rollback domain.RollbackKind) bool {
	allowed, ok := rollbackAllowlist[action]
	if !ok {
		return false
	}
	_, ok = allowed[rollback]
	return ok
}

// enforceRollbackBinding fail-closes every execution Cedar action whose
// (ActionKind, RollbackKind) pair is outside rollbackAllowlist.
// Caller must already know action is in the forward catalog, so an unknown
// action keeps ReasonActionNotInCatalog from checkCatalog.
func enforceRollbackBinding(req domain.PolicyRequest) (domain.PolicyDecision, bool) {
	switch req.CedarAction {
	case domain.CedarExecuteForward, domain.CedarExecuteHalfOpenProbe, domain.CedarExecuteRollback:
	default:
		return domain.PolicyDecision{}, false
	}
	if rollbackPermitted(req.ActionKind, req.RollbackKind) {
		return domain.PolicyDecision{}, false
	}
	return deny(domain.StateEscalated, domain.ReasonMissingRollback), true
}

func riskRank(r domain.RiskTier) int {
	switch r {
	case domain.RiskR0:
		return 0
	case domain.RiskR1:
		return 1
	case domain.RiskR2:
		return 2
	case domain.RiskR3:
		return 3
	default:
		return -1
	}
}
