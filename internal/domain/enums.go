package domain

import "fmt"

// IncidentState represents the 10 canonical AegisFleet incident lifecycle states.
type IncidentState string

const (
	StateDetected         IncidentState = "DETECTED"
	StateCorrelated       IncidentState = "CORRELATED"
	StateInvestigating    IncidentState = "INVESTIGATING"
	StateProposed         IncidentState = "PROPOSED"
	StateAwaitingApproval IncidentState = "AWAITING_APPROVAL"
	StateExecuting        IncidentState = "EXECUTING"
	StateVerifying        IncidentState = "VERIFYING"
	StateResolved         IncidentState = "RESOLVED"
	StateEscalated        IncidentState = "ESCALATED"
	StateRolledBack       IncidentState = "ROLLED_BACK"
)

// AllIncidentStates returns all 10 canonical states.
func AllIncidentStates() []IncidentState {
	return []IncidentState{
		StateDetected,
		StateCorrelated,
		StateInvestigating,
		StateProposed,
		StateAwaitingApproval,
		StateExecuting,
		StateVerifying,
		StateResolved,
		StateEscalated,
		StateRolledBack,
	}
}

// IsTerminal reports whether the incident state is a terminal state.
// Note: ROLLED_BACK is terminal (emits HUMAN_TICKET side-channel; never transitions to ESCALATED).
func (s IncidentState) IsTerminal() bool {
	return s == StateResolved || s == StateEscalated || s == StateRolledBack
}

var allowedTransitions = map[IncidentState]map[IncidentState]bool{
	StateDetected: {
		StateCorrelated: true,
	},
	StateCorrelated: {
		StateInvestigating: true,
		StateEscalated:     true,
	},
	StateInvestigating: {
		StateProposed:  true,
		StateEscalated: true,
	},
	StateProposed: {
		StateAwaitingApproval: true,
		StateExecuting:        true,
		StateVerifying:        true, // Human "acknowledged, no action needed" fast probe confirmation.
		StateEscalated:        true,
	},
	StateAwaitingApproval: {
		StateExecuting: true,
		StateVerifying: true, // Human dismiss fast probe OR post-merge effective_at recorded.
		StateEscalated: true,
	},
	StateExecuting: {
		StateAwaitingApproval: true, // CODING_AGENT_PR waiting for merge & release approval.
		StateVerifying:        true,
		StateRolledBack:       true,
		StateEscalated:        true,
	},
	StateVerifying: {
		StateResolved:   true,
		StateRolledBack: true,
		StateEscalated:  true,
	},
}

// ValidTransition enforces the canonical 10-state FSM transition table.
// Every path to RESOLVED must pass through VERIFYING; ROLLED_BACK is terminal.
func ValidTransition(from, to IncidentState) bool {
	if from == "" && to == StateDetected {
		return true
	}
	next, ok := allowedTransitions[from]
	if !ok {
		return false
	}
	return next[to]
}

// Plane is the canonical control plane enum ("host" or "k8s").
type Plane string

const (
	PlaneHost Plane = "host"
	PlaneK8s  Plane = "k8s"
)

func (p Plane) Valid() bool {
	return p == PlaneHost || p == PlaneK8s
}

// AutonomyLevel represents L0-L4 autonomy tiers.
type AutonomyLevel string

const (
	AutonomyL0 AutonomyLevel = "L0"
	AutonomyL1 AutonomyLevel = "L1"
	AutonomyL2 AutonomyLevel = "L2"
	AutonomyL3 AutonomyLevel = "L3"
	AutonomyL4 AutonomyLevel = "L4"
)

func (a AutonomyLevel) Rank() int {
	switch a {
	case AutonomyL0:
		return 0
	case AutonomyL1:
		return 1
	case AutonomyL2:
		return 2
	case AutonomyL3:
		return 3
	case AutonomyL4:
		return 4
	default:
		return -1
	}
}

func (a AutonomyLevel) Valid() bool {
	return a.Rank() >= 0
}

// RiskTier represents R0-R3 action risk levels.
type RiskTier string

const (
	RiskR0 RiskTier = "R0"
	RiskR1 RiskTier = "R1"
	RiskR2 RiskTier = "R2"
	RiskR3 RiskTier = "R3"
)

func (r RiskTier) Valid() bool {
	switch r {
	case RiskR0, RiskR1, RiskR2, RiskR3:
		return true
	default:
		return false
	}
}

// DispatchTarget represents the 4 canonical routing targets.
type DispatchTarget string

const (
	DispatchHumanTicket    DispatchTarget = "HUMAN_TICKET"
	DispatchRunbookAuto    DispatchTarget = "RUNBOOK_AUTO"
	DispatchSREAgentLoop   DispatchTarget = "SRE_AGENT_LOOP"
	DispatchCodingAgentPR  DispatchTarget = "CODING_AGENT_PR"
)

func (d DispatchTarget) Valid() bool {
	switch d {
	case DispatchHumanTicket, DispatchRunbookAuto, DispatchSREAgentLoop, DispatchCodingAgentPR:
		return true
	default:
		return false
	}
}

// ActionKind is the closed forward action catalog enforced by PEP and Typed Executor.
// Note: DeletePodOnce is intentionally absent; EvictPodOnce uses Kubernetes policy/v1 Eviction API.
type ActionKind string

const (
	ActionQueryReadonly            ActionKind = "QueryReadonly"
	ActionReclaimAllowlistedFiles  ActionKind = "ReclaimAllowlistedFiles"
	ActionRestartAllowlistedUnit   ActionKind = "RestartAllowlistedUnit"
	ActionRestartAllowlistedDocker ActionKind = "RestartAllowlistedContainer"
	ActionReconcileTunnel          ActionKind = "ReconcileAllowlistedTunnel"
	ActionRecycleProcess           ActionKind = "RecycleAllowlistedProcess"
	ActionEvictPodOnce             ActionKind = "EvictPodOnce"
	ActionScaleWorkload            ActionKind = "ScaleWorkload"
	ActionRolloutUndo              ActionKind = "RolloutUndo"
)

var allowedForwardActions = map[ActionKind]bool{
	ActionQueryReadonly:            true,
	ActionReclaimAllowlistedFiles:  true,
	ActionRestartAllowlistedUnit:   true,
	ActionRestartAllowlistedDocker: true,
	ActionReconcileTunnel:          true,
	ActionRecycleProcess:           true,
	ActionEvictPodOnce:             true,
	ActionScaleWorkload:            true,
	ActionRolloutUndo:              true,
}

func (a ActionKind) InClosedCatalog() bool {
	return allowedForwardActions[a]
}

// RollbackKind is the closed rollback operator catalog.
type RollbackKind string

const (
	RollbackStopUnit      RollbackKind = "StopAllowlistedUnit"
	RollbackStopContainer RollbackKind = "StopAllowlistedContainer"
	RollbackStopProcess   RollbackKind = "StopAllowlistedProcess"
	RollbackRestoreUnit   RollbackKind = "RestoreUnitState"
	RollbackRolloutUndo   RollbackKind = "RolloutUndo"
	RollbackNone          RollbackKind = "None"
)

var allowedRollbackKinds = map[RollbackKind]bool{
	RollbackStopUnit:      true,
	RollbackStopContainer: true,
	RollbackStopProcess:   true,
	RollbackRestoreUnit:   true,
	RollbackRolloutUndo:   true,
	RollbackNone:          true,
}

func (r RollbackKind) InClosedCatalog() bool {
	return allowedRollbackKinds[r]
}

// CedarAction separates forward execution, half-open probe, and rollback authorization.
type CedarAction string

const (
	CedarExecuteForward       CedarAction = "ExecuteForward"
	CedarExecuteHalfOpenProbe CedarAction = "ExecuteHalfOpenProbe"
	CedarExecuteRollback      CedarAction = "ExecuteRollback"
)

// SourceTrust tracks provenance of evidence facts to block prompt-injection & untrusted writes.
type SourceTrust string

const (
	TrustAuthenticatedProbe SourceTrust = "authenticated_probe"
	TrustUntrustedText      SourceTrust = "untrusted_text"
)

// BreakerState represents circuit breaker states.
type BreakerState string

const (
	BreakerClosed   BreakerState = "closed"
	BreakerOpen     BreakerState = "open"
	BreakerHalfOpen BreakerState = "half_open"
)

// KillSwitchState represents operator emergency stop states.
type KillSwitchState string

const (
	KillSwitchClear  KillSwitchState = "clear"
	KillSwitchFleet  KillSwitchState = "fleet"
	KillSwitchPlane  KillSwitchState = "plane"
	KillSwitchTarget KillSwitchState = "target"
)

// ReasonCode enumerates canonical policy decision reason codes.
type ReasonCode string

const (
	ReasonAutonomyTooLow      ReasonCode = "AUTONOMY_TOO_LOW"
	ReasonRiskForbidsAuto     ReasonCode = "RISK_FORBIDS_AUTO"
	ReasonR3NeverL3           ReasonCode = "R3_NEVER_L3"
	ReasonConfidenceLow       ReasonCode = "CONFIDENCE_LOW"
	ReasonInconclusive        ReasonCode = "INCONCLUSIVE"
	ReasonCooldown            ReasonCode = "COOLDOWN"
	ReasonBreaker             ReasonCode = "BREAKER"
	ReasonLockConflict        ReasonCode = "LOCK_CONFLICT"
	ReasonMissingRollback     ReasonCode = "MISSING_ROLLBACK"
	ReasonMissingVerifyProbe  ReasonCode = "MISSING_VERIFY_PROBE"
	ReasonNotWhitelisted      ReasonCode = "NOT_WHITELISTED"
	ReasonApprovalRequired    ReasonCode = "APPROVAL_REQUIRED"
	ReasonApprovalExpired     ReasonCode = "APPROVAL_EXPIRED"
	ReasonEmptyObservation    ReasonCode = "EMPTY_OBSERVATION"
	ReasonBudgetExhausted     ReasonCode = "BUDGET_EXHAUSTED"
	ReasonUntrustedEvidence   ReasonCode = "UNTRUSTED_EVIDENCE"
	ReasonKillSwitchActive    ReasonCode = "KILL_SWITCH_ACTIVE"
	ReasonActionNotInCatalog  ReasonCode = "ACTION_NOT_IN_CATALOG"
	ReasonThrottleRejected    ReasonCode = "THROTTLE_REJECTED"
	ReasonFaultAlreadyCleared ReasonCode = "FAULT_ALREADY_CLEARED"
)

// LeaseKey formats the canonical single-resource exclusive lock key "{plane}:{resource_key}".
func LeaseKey(plane Plane, resourceKey string) (string, error) {
	if !plane.Valid() {
		return "", fmt.Errorf("invalid plane %q", plane)
	}
	if resourceKey == "" {
		return "", fmt.Errorf("empty resource key")
	}
	return fmt.Sprintf("%s:%s", plane, resourceKey), nil
}
