package policy

import (
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	cedar "github.com/cedar-policy/cedar-go"

	"github.com/magele758/aegisfleet/internal/domain"
)

// LoadPolicySet parses a Cedar policy file and fails closed on any syntax error.
func LoadPolicySet(path string) (*cedar.PolicySet, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read cedar policy %s: %w", path, err)
	}
	ps, err := cedar.NewPolicySetFromBytes(path, raw)
	if err != nil {
		return nil, fmt.Errorf("parse cedar policy %s: %w", path, err)
	}
	return ps, nil
}

// Engine is the Cedar PEP plus the host breaker, runbook L3 lock,
// per-target cooldown, and cold-start-safe adaptive throttle.
// A missing or unparsable policy refuses to construct the engine (fail closed).
type Engine struct {
	policies *cedar.PolicySet
	defaults domain.RuntimeDefaults
	nowFn    func() time.Time
	throttle *AdaptiveThrottle

	mu             sync.Mutex
	fleetKill      domain.KillSwitchState
	planeKills     map[string]domain.KillSwitchState
	targetKills    map[string]domain.KillSwitchState
	hostNames      map[string]struct{}
	uniqueRoleHost map[string]string
	hosts          map[string]*hostBreaker
	cooldowns      map[string]*targetCooldown
	runbooks       map[string]*runbookLock
	targetRunbooks map[string]string
	persistMu      sync.Mutex
	store          domain.GuardrailStore
	lastPersistErr error
	stateGen       uint64
	persistedGen   uint64
	// persistDirty marks guardrail state (e.g. throttle attempts recorded by
	// Evaluate) that changed without a blocking save. Guarded by e.mu.
	persistDirty bool
}

// NewEngine loads policyPath and installs the canonical guardrail clocks.
// nowFn may be nil, in which case time.Now is used. defaults may be partial;
// zero guardrail fields are filled from domain.DefaultRuntimeDefaults.
func NewEngine(policyPath string, defaults domain.RuntimeDefaults, nowFn func() time.Time) (*Engine, error) {
	ps, err := LoadPolicySet(policyPath)
	if err != nil {
		return nil, err
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	defaults = fillDefaults(defaults)
	return &Engine{
		policies:       ps,
		defaults:       defaults,
		nowFn:          nowFn,
		throttle:       NewAdaptiveThrottle(defaults, nil),
		fleetKill:      domain.KillSwitchClear,
		planeKills:     map[string]domain.KillSwitchState{},
		targetKills:    map[string]domain.KillSwitchState{},
		hostNames:      map[string]struct{}{},
		uniqueRoleHost: map[string]string{},
		hosts:          map[string]*hostBreaker{},
		cooldowns:      map[string]*targetCooldown{},
		runbooks:       map[string]*runbookLock{},
		targetRunbooks: map[string]string{},
	}, nil
}

// SetHosts updates the host inventory used for canonical host-identity
// resolution in kill-switch matching. Roles shared by more than one distinct
// host are not mapped to a single host.
func (e *Engine) SetHosts(hosts []domain.HostTargetCfg) {
	hostNames := make(map[string]struct{}, len(hosts))
	roleHosts := make(map[string]map[string]struct{})
	for _, h := range hosts {
		name := strings.ToLower(strings.TrimSpace(h.Name))
		if name == "" {
			continue
		}
		hostNames[name] = struct{}{}
		// Preserve role case to match host adapter discovery and resource refs.
		role := strings.TrimSpace(h.Role)
		if role == "" {
			continue
		}
		set := roleHosts[role]
		if set == nil {
			set = make(map[string]struct{}, 1)
			roleHosts[role] = set
		}
		set[name] = struct{}{}
	}
	uniqueRoleHost := make(map[string]string, len(roleHosts))
	for role, set := range roleHosts {
		if len(set) == 1 {
			for name := range set {
				uniqueRoleHost[role] = name
			}
		}
	}
	e.mu.Lock()
	e.hostNames = hostNames
	e.uniqueRoleHost = uniqueRoleHost
	e.mu.Unlock()
}

// SetRandFn injects the throttle's uniform [0, 1) source.
func (e *Engine) SetRandFn(fn func() float64) {
	e.throttle.SetRandFn(fn)
}

// SetKillSwitch arms or clears an emergency stop.
// scope is "fleet", "plane", or "target". target is the plane name or target_ref.
// Any non-clear state blocks ExecuteForward and ExecuteHalfOpenProbe.
// ExecuteRollback is intentionally not blocked here; Cedar permits it only
// when the rollback is bound, kind is not None, and the caller still holds the lease.
func (e *Engine) SetKillSwitch(scope, target string, state domain.KillSwitchState) {
	scope = strings.ToLower(strings.TrimSpace(scope))
	target = strings.TrimSpace(target)
	e.mu.Lock()
	canonical := canonicalKill(scope, state)
	switch scope {
	case "plane":
		if canonical == domain.KillSwitchClear {
			delete(e.planeKills, target)
		} else {
			e.planeKills[target] = canonical
		}
	case "target":
		if canonical == domain.KillSwitchClear {
			delete(e.targetKills, target)
		} else {
			e.targetKills[target] = canonical
		}
	default:
		e.fleetKill = canonical
		if canonical != domain.KillSwitchClear && canonical != domain.KillSwitchFleet {
			e.fleetKill = domain.KillSwitchFleet
		}
	}
	e.stateGen++
	shouldPersist := e.store != nil
	e.mu.Unlock()
	if shouldPersist {
		e.persistIfAttached()
	}
}

// RecordHostOutcome feeds the per-target breaker and, on success, the throttle accept counter.
// Two failures inside the breaker window open it. A success in half_open closes it.
// A failure in half_open opens it again.
func (e *Engine) RecordHostOutcome(targetRef string, succeeded bool) {
	e.mu.Lock()
	now := e.nowFn()
	b := e.ensureHost(targetRef)
	_ = b.effective(now)
	if succeeded {
		if b.state != domain.BreakerOpen {
			b.state = domain.BreakerClosed
			b.failures = nil
			b.probeHeld = false
			b.openUntil = time.Time{}
		}
		e.throttle.RecordAccept(now)
	} else {
		b.failures = pruneTimes(b.failures, now, e.defaults.HostBreakerWindow)
		b.failures = append(b.failures, now)
		if b.state == domain.BreakerHalfOpen {
			b.tripOpen(now, e.defaults.HostBreakerOpenDuration)
		} else if b.state != domain.BreakerOpen && len(b.failures) >= e.defaults.HostBreakerFailThreshold {
			b.tripOpen(now, e.defaults.HostBreakerOpenDuration)
		}
	}
	e.stateGen++
	shouldPersist := e.store != nil
	e.mu.Unlock()
	if shouldPersist {
		e.persistIfAttached()
	}
}

// RecordRunbookOutcome applies the single-runbook L3 lock.
// Consecutive failures or rollbacks reaching the threshold, or enough rollbacks
// inside 24h, drop that runbook to L2 until UnlockRunbookL3.
func (e *Engine) RecordRunbookOutcome(runbookID string, rollback bool, failed bool) {
	if runbookID == "" {
		return
	}
	e.mu.Lock()
	now := e.nowFn()
	rb := e.ensureRunbook(runbookID)
	if failed || rollback {
		rb.consecutive++
	} else if !rb.locked {
		rb.consecutive = 0
	}
	if rollback {
		rb.rollbacks = pruneTimes(rb.rollbacks, now, runbookRollbackWindow)
		rb.rollbacks = append(rb.rollbacks, now)
	} else {
		rb.rollbacks = pruneTimes(rb.rollbacks, now, runbookRollbackWindow)
	}
	if rb.consecutive >= e.defaults.RunbookConsecutiveFailLock || len(rb.rollbacks) >= e.defaults.Runbook24hRollbackLock {
		rb.locked = true
	}
	e.stateGen++
	shouldPersist := e.store != nil
	e.mu.Unlock()
	if shouldPersist {
		e.persistIfAttached()
	}
}

// UnlockRunbookL3 clears a runbook's L3 lock and its counters.
func (e *Engine) UnlockRunbookL3(runbookID string) {
	if runbookID == "" {
		return
	}
	e.mu.Lock()
	rb := e.ensureRunbook(runbookID)
	rb.locked = false
	rb.consecutive = 0
	rb.rollbacks = nil
	e.stateGen++
	shouldPersist := e.store != nil
	e.mu.Unlock()
	if shouldPersist {
		e.persistIfAttached()
	}
}

// RunbookL3Locked reports whether the runbook has been dropped back to L2.
func (e *Engine) RunbookL3Locked(runbookID string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	rb := e.runbooks[runbookID]
	return rb != nil && rb.locked
}

// BindTargetRunbook associates a target_ref with the runbook whose L3 lock
// Evaluate consults. PolicyRequest has no runbook id, so dispatch binds first.
func (e *Engine) BindTargetRunbook(targetRef, runbookID string) {
	e.mu.Lock()
	if runbookID == "" {
		delete(e.targetRunbooks, targetRef)
	} else {
		e.targetRunbooks[targetRef] = runbookID
		e.ensureRunbook(runbookID)
	}
	e.stateGen++
	shouldPersist := e.store != nil
	e.mu.Unlock()
	if shouldPersist {
		e.persistIfAttached()
	}
}

// MarkTargetMutated starts the per-target auto-repair cooldown (default 1800s).
func (e *Engine) MarkTargetMutated(targetRef string) {
	e.mu.Lock()
	now := e.nowFn()
	e.extendCooldown(targetRef, now.Add(e.defaults.PerTargetCooldown).Add(stableJitter(targetRef)))
	e.stateGen++
	shouldPersist := e.store != nil
	e.mu.Unlock()
	if shouldPersist {
		e.persistIfAttached()
	}
}

// MarkTargetRolledBack starts the later of the standard cooldown, the minimum
// silence, and the capped exponential backoff. The window never shrinks an
// existing quiet period. A stable sub-second jitter keeps hosts from aligning.
func (e *Engine) MarkTargetRolledBack(targetRef string) {
	e.mu.Lock()
	now := e.nowFn()
	st := e.ensureCooldown(targetRef)
	st.rollbackCount++
	wait := rollbackQuietFor(st.rollbackCount, e.defaults)
	e.extendCooldown(targetRef, now.Add(wait).Add(stableJitter(targetRef)))
	e.stateGen++
	shouldPersist := e.store != nil
	e.mu.Unlock()
	if shouldPersist {
		e.persistIfAttached()
	}
}

// evalEffects collects side effects of evaluateLocked that must be handled
// after e.mu is released (store I/O never runs under e.mu).
type evalEffects struct {
	// throttleMutated reports that a forward attempt was recorded in the throttle window.
	throttleMutated bool
	// persistRetry reports a fail-closed denial caused by a persistence error;
	// a save retry lets the engine self-heal once the store recovers.
	persistRetry bool
}

// Evaluate decides one PARC request. Earlier hard denies win.
// Order: risk and autonomy validity, action ceiling binding, action-rollback
// allowlist (ExecuteForward, ExecuteHalfOpenProbe, ExecuteRollback), closed
// catalogs, persistence fail-closed, kill switch, breaker, cooldown,
// runbook/R2 downgrade, L3 red lines, adaptive throttle, Cedar authorize,
// dispatch mapping.
//
// When the guardrail store reports a persistence error, ExecuteForward and
// ExecuteHalfOpenProbe fail closed (ESCALATED, INCONCLUSIVE); bound in-flight
// ExecuteRollback is never blocked by persistence health.
//
// Throttle attempts recorded here are persisted without waiting for an
// in-flight save: if the persistence lock is free the save happens
// synchronously (and a failed save denies this forward), otherwise the current
// lock holder flushes the dirty state before it returns.
func (e *Engine) Evaluate(req domain.PolicyRequest) domain.PolicyDecision {
	var fx evalEffects
	e.mu.Lock()
	decision := e.evaluateLocked(req, false, &fx)
	flush := (fx.throttleMutated || fx.persistRetry) && e.store != nil
	e.mu.Unlock()
	if !flush {
		return decision
	}
	_ = e.flushDirty(fx.persistRetry)
	if fx.throttleMutated && decision.AllowExecute && isForwardOrProbe(req.CedarAction) {
		if err := e.LastPersistError(); err != nil {
			return deny(domain.StateEscalated, domain.ReasonInconclusive)
		}
	}
	return decision
}

// EvaluateRecheck re-evaluates every non-probabilistic hard gate for an
// already-admitted request without mutating throttle, half-open probe slot,
// breaker, or persistence state.
func (e *Engine) EvaluateRecheck(req domain.PolicyRequest) domain.PolicyDecision {
	var fx evalEffects
	e.mu.Lock()
	decision := e.evaluateLocked(req, true, &fx)
	e.mu.Unlock()
	return decision
}

// ReleaseHalfOpenProbe releases an acquired half-open probe slot without
// recording a breaker failure or incrementing runbook failure counters.
func (e *Engine) ReleaseHalfOpenProbe(targetRef string) {
	e.mu.Lock()
	if b := e.hosts[targetRef]; b != nil && b.probeHeld {
		b.probeHeld = false
		e.stateGen++
	}
	e.mu.Unlock()
}

// evaluateLocked implements Evaluate (recheck == false) and EvaluateRecheck
// (recheck == true). Caller must hold e.mu.
func (e *Engine) evaluateLocked(req domain.PolicyRequest, recheck bool, fx *evalEffects) domain.PolicyDecision {
	now := e.nowFn()

	if !req.Risk.Valid() {
		return deny(domain.StateEscalated, domain.ReasonRiskForbidsAuto)
	}
	if !req.Autonomy.Valid() {
		return deny(domain.StateProposed, domain.ReasonAutonomyTooLow)
	}
	if decision, ok := enforceActionBinding(&req); ok {
		return decision
	}
	// Catalog membership stays in checkCatalog so unknown actions keep
	// ReasonActionNotInCatalog. In-catalog execution must also match the
	// rollback allowlist; EvictPodOnce + RolloutUndo is not rewritten to None.
	if req.ActionKind.InClosedCatalog() {
		if decision, ok := enforceRollbackBinding(req); ok {
			return decision
		}
	}

	if decision, ok := e.checkCatalog(req); ok {
		return decision
	}

	// Persistence fail-closed: an unhydrated engine or one whose last automatic
	// save failed must not authorize new target writes, because a restart could
	// resurrect stale guardrails. Rollback stays permitted.
	if isForwardOrProbe(req.CedarAction) && e.lastPersistErr != nil {
		if !recheck && e.store != nil {
			e.persistDirty = true
			fx.persistRetry = true
		}
		return deny(domain.StateEscalated, domain.ReasonInconclusive)
	}

	req.KillSwitch = e.effectiveKill(req)
	if isForwardOrProbe(req.CedarAction) && killActive(req.KillSwitch) {
		return deny(domain.StateEscalated, domain.ReasonKillSwitchActive)
	}

	breaker := e.effectiveBreaker(req, now, !recheck)
	req.Breaker = breaker
	req.CooldownActive = req.CooldownActive || e.cooling(req.TargetRef, now)

	if isForwardOrProbe(req.CedarAction) {
		if breaker == domain.BreakerOpen {
			return deny(domain.StateEscalated, domain.ReasonBreaker)
		}
		if req.CedarAction == domain.CedarExecuteForward && breaker == domain.BreakerHalfOpen {
			return deny(domain.StateEscalated, domain.ReasonBreaker)
		}
		if req.CedarAction == domain.CedarExecuteHalfOpenProbe && breaker != domain.BreakerHalfOpen {
			return deny(domain.StateEscalated, domain.ReasonBreaker)
		}
		if req.CooldownActive {
			return deny(domain.StateAwaitingApproval, domain.ReasonCooldown)
		}
	}

	requested := req.Autonomy
	effective := e.effectiveAutonomy(req)
	req.Autonomy = effective

	if isForwardOrProbe(req.CedarAction) && requested == domain.AutonomyL3 && effective == domain.AutonomyL3 {
		if decision, ok := l3RedLine(req); ok {
			return decision
		}
	}
	if isForwardOrProbe(req.CedarAction) && effective == domain.AutonomyL2 && req.HumanApproved &&
		req.EvidenceTrust == domain.TrustAuthenticatedProbe && !req.FaultActiveOnCheck {
		return deny(domain.StateVerifying, domain.ReasonFaultAlreadyCleared)
	}

	if !recheck && executableForward(req, effective) {
		e.throttle.RecordAttempt(now)
		e.stateGen++
		if e.store != nil {
			e.persistDirty = true
		}
		fx.throttleMutated = true
		if e.throttle.ShouldReject(now) {
			return deny(domain.StateAwaitingApproval, domain.ReasonThrottleRejected)
		}
	}

	acquired := false
	if req.CedarAction == domain.CedarExecuteHalfOpenProbe && breaker == domain.BreakerHalfOpen {
		if recheck {
			b := e.hosts[req.TargetRef]
			if !req.HoldsLease || b == nil || b.state != domain.BreakerHalfOpen || !b.probeHeld {
				return deny(domain.StateEscalated, domain.ReasonLockConflict)
			}
			req.HalfOpenProbeSlot = true
		} else {
			if !req.HoldsLease || !e.tryAcquireProbe(req.TargetRef) {
				return deny(domain.StateEscalated, domain.ReasonLockConflict)
			}
			e.stateGen++
			req.HalfOpenProbeSlot = true
			acquired = true
		}
	}

	allowed := e.cedarAllows(req)
	if acquired && !allowed {
		e.releaseProbe(req.TargetRef)
	}
	if !allowed {
		return e.mapDeny(req, requested, effective)
	}
	return mapAllow(req, effective)
}

func (e *Engine) checkCatalog(req domain.PolicyRequest) (domain.PolicyDecision, bool) {
	if !req.ActionKind.InClosedCatalog() {
		return deny(domain.StateEscalated, domain.ReasonActionNotInCatalog), true
	}
	if req.ActionKind == domain.ActionQueryReadonly {
		if req.Autonomy == domain.AutonomyL0 || req.Autonomy == "" {
			return deny(domain.StateCorrelated, domain.ReasonAutonomyTooLow), true
		}
		return domain.PolicyDecision{
			AllowExecute:   false,
			DispatchTarget: domain.DispatchSREAgentLoop,
			NextState:      domain.StateInvestigating,
		}, true
	}
	if req.Risk == domain.RiskR0 && isForwardOrProbe(req.CedarAction) {
		return deny(domain.StateEscalated, domain.ReasonRiskForbidsAuto), true
	}
	if req.RollbackKind != "" && !req.RollbackKind.InClosedCatalog() {
		return deny(domain.StateEscalated, domain.ReasonMissingRollback), true
	}
	if req.CedarAction == domain.CedarExecuteRollback {
		if req.RollbackKind == "" || req.RollbackKind == domain.RollbackNone || !req.RollbackBound {
			return deny(domain.StateEscalated, domain.ReasonMissingRollback), true
		}
		if !req.HoldsLease {
			return deny(domain.StateEscalated, domain.ReasonLockConflict), true
		}
	}
	return domain.PolicyDecision{}, false
}

func l3RedLine(req domain.PolicyRequest) (domain.PolicyDecision, bool) {
	if req.Risk == domain.RiskR3 {
		return deny(domain.StateEscalated, domain.ReasonR3NeverL3), true
	}
	if req.RollbackKind == domain.RollbackNone || req.RollbackKind == "" || !req.RollbackBound {
		return deny(domain.StateAwaitingApproval, domain.ReasonMissingRollback), true
	}
	if req.EvidenceTrust != domain.TrustAuthenticatedProbe {
		return deny(domain.StateEscalated, domain.ReasonUntrustedEvidence), true
	}
	if !req.FaultActiveOnCheck {
		return deny(domain.StateVerifying, domain.ReasonFaultAlreadyCleared), true
	}
	if req.Inconclusive {
		return deny(domain.StateEscalated, domain.ReasonInconclusive), true
	}
	return domain.PolicyDecision{}, false
}

func (e *Engine) effectiveAutonomy(req domain.PolicyRequest) domain.AutonomyLevel {
	if req.Autonomy != domain.AutonomyL3 && req.Autonomy != domain.AutonomyL4 {
		return req.Autonomy
	}
	if req.Autonomy == domain.AutonomyL4 {
		return req.Autonomy
	}
	if e.runbookLocked(req.TargetRef) {
		return domain.AutonomyL2
	}
	if req.Risk == domain.RiskR2 {
		return domain.AutonomyL2
	}
	return req.Autonomy
}

func (e *Engine) mapDeny(req domain.PolicyRequest, requested, effective domain.AutonomyLevel) domain.PolicyDecision {
	if requested == domain.AutonomyL0 || requested == domain.AutonomyL1 || requested == "" {
		return deny(domain.StateProposed, domain.ReasonAutonomyTooLow)
	}
	if requested == domain.AutonomyL4 {
		return domain.PolicyDecision{
			AllowExecute:   false,
			DispatchTarget: domain.DispatchCodingAgentPR,
			NextState:      domain.StateAwaitingApproval,
			ReasonCodes:    []domain.ReasonCode{domain.ReasonApprovalRequired},
		}
	}
	if req.Risk == domain.RiskR3 && requested.Rank() >= domain.AutonomyL3.Rank() {
		return deny(domain.StateEscalated, domain.ReasonR3NeverL3)
	}
	if requested == domain.AutonomyL3 && (req.RollbackKind == domain.RollbackNone || !req.RollbackBound) && effective == domain.AutonomyL3 {
		return deny(domain.StateAwaitingApproval, domain.ReasonMissingRollback)
	}
	if requested == domain.AutonomyL3 && req.EvidenceTrust != domain.TrustAuthenticatedProbe && effective == domain.AutonomyL3 {
		return deny(domain.StateEscalated, domain.ReasonUntrustedEvidence)
	}
	if !req.Whitelisted && effective == domain.AutonomyL3 {
		return deny(domain.StateAwaitingApproval, domain.ReasonNotWhitelisted)
	}
	if !req.HasVerifyProbe {
		return deny(domain.StateAwaitingApproval, domain.ReasonMissingVerifyProbe)
	}
	if !req.HoldsLease {
		return deny(domain.StateEscalated, domain.ReasonLockConflict)
	}
	if effective == domain.AutonomyL2 && !req.HumanApproved {
		codes := []domain.ReasonCode{domain.ReasonApprovalRequired}
		if e.runbookLocked(req.TargetRef) {
			codes = append(codes, domain.ReasonBreaker)
		}
		if req.Risk == domain.RiskR2 {
			codes = append(codes, domain.ReasonRiskForbidsAuto)
		}
		return domain.PolicyDecision{
			AllowExecute:   false,
			DispatchTarget: domain.DispatchHumanTicket,
			NextState:      domain.StateAwaitingApproval,
			ReasonCodes:    codes,
		}
	}
	if req.Risk == domain.RiskR2 {
		return deny(domain.StateAwaitingApproval, domain.ReasonRiskForbidsAuto)
	}
	return deny(domain.StateEscalated, domain.ReasonApprovalRequired)
}

func mapAllow(req domain.PolicyRequest, effective domain.AutonomyLevel) domain.PolicyDecision {
	switch req.CedarAction {
	case domain.CedarExecuteRollback:
		return domain.PolicyDecision{
			AllowExecute:   true,
			DispatchTarget: domain.DispatchHumanTicket,
			NextState:      domain.StateExecuting,
		}
	case domain.CedarExecuteForward, domain.CedarExecuteHalfOpenProbe:
		if effective == domain.AutonomyL3 && req.Risk == domain.RiskR1 {
			return domain.PolicyDecision{
				AllowExecute:   true,
				DispatchTarget: domain.DispatchRunbookAuto,
				NextState:      domain.StateExecuting,
			}
		}
		if effective == domain.AutonomyL2 {
			return domain.PolicyDecision{
				AllowExecute:   true,
				DispatchTarget: domain.DispatchHumanTicket,
				NextState:      domain.StateExecuting,
			}
		}
	}
	return deny(domain.StateEscalated, domain.ReasonApprovalRequired)
}

func (e *Engine) cedarAllows(req domain.PolicyRequest) bool {
	cedarReq := cedar.Request{
		Principal: cedar.NewEntityUID("Agent", cedar.String(req.Principal)),
		Action:    cedar.NewEntityUID("Action", cedar.String(req.CedarAction)),
		Resource:  cedar.NewEntityUID("Target", cedar.String(req.TargetRef)),
		Context:   cedarContext(req),
	}
	entities := cedarEntities(req)
	decision, diag := cedar.Authorize(e.policies, entities, cedarReq)
	if len(diag.Errors) > 0 {
		return false
	}
	return decision == cedar.Allow
}

func cedarContext(req domain.PolicyRequest) cedar.Record {
	return cedar.NewRecord(cedar.RecordMap{
		"actionKind":         cedar.String(req.ActionKind),
		"autonomy":           cedar.String(req.Autonomy),
		"risk":               cedar.String(req.Risk),
		"rollbackKind":       cedar.String(req.RollbackKind),
		"plane":              cedar.String(req.Plane),
		"breaker":            cedar.String(req.Breaker),
		"killSwitch":         cedar.String(req.KillSwitch),
		"evidenceTrust":      cedar.String(req.EvidenceTrust),
		"rollbackBound":      cbool(req.RollbackBound),
		"hasVerifyProbe":     cbool(req.HasVerifyProbe),
		"whitelisted":        cbool(req.Whitelisted),
		"holdsLease":         cbool(req.HoldsLease),
		"halfOpenProbeSlot":  cbool(req.HalfOpenProbeSlot),
		"faultActiveOnCheck": cbool(req.FaultActiveOnCheck),
		"cooldownActive":     cbool(req.CooldownActive),
		"humanApproved":      cbool(req.HumanApproved),
		"inconclusive":       cbool(req.Inconclusive),
	})
}

func cedarEntities(req domain.PolicyRequest) cedar.EntityMap {
	principal := cedar.NewEntityUID("Agent", cedar.String(req.Principal))
	resource := cedar.NewEntityUID("Target", cedar.String(req.TargetRef))
	action := cedar.NewEntityUID("Action", cedar.String(req.CedarAction))
	blank := cedar.NewRecord(cedar.RecordMap{})
	parents := cedar.NewEntityUIDSet()
	return cedar.EntityMap{
		principal: {UID: principal, Parents: parents, Attributes: blank},
		resource:  {UID: resource, Parents: parents, Attributes: blank},
		action:    {UID: action, Parents: parents, Attributes: blank},
	}
}

func cbool(v bool) cedar.Boolean {
	if v {
		return cedar.True
	}
	return cedar.False
}

func deny(next domain.IncidentState, reasons ...domain.ReasonCode) domain.PolicyDecision {
	return domain.PolicyDecision{
		AllowExecute:   false,
		DispatchTarget: domain.DispatchHumanTicket,
		NextState:      next,
		ReasonCodes:    append([]domain.ReasonCode(nil), reasons...),
	}
}

func isForwardOrProbe(action domain.CedarAction) bool {
	return action == domain.CedarExecuteForward || action == domain.CedarExecuteHalfOpenProbe
}

func executableForward(req domain.PolicyRequest, effective domain.AutonomyLevel) bool {
	if req.CedarAction != domain.CedarExecuteForward {
		return false
	}
	if effective == domain.AutonomyL3 {
		return true
	}
	return effective == domain.AutonomyL2 && req.HumanApproved
}

func killActive(state domain.KillSwitchState) bool {
	return state != "" && state != domain.KillSwitchClear
}

func (e *Engine) effectiveKill(req domain.PolicyRequest) domain.KillSwitchState {
	if state := e.effectiveKillLocked(req.Plane, req.TargetRef); killActive(state) {
		return state
	}
	if killActive(req.KillSwitch) {
		return req.KillSwitch
	}
	if req.KillSwitch == "" {
		return domain.KillSwitchClear
	}
	return req.KillSwitch
}

// EffectiveKillSwitch reports the engine-side emergency stop that applies to a
// write against targetRef on plane, using the same fleet → plane → target
// precedence and canonical host-identity resolution as Evaluate. It returns
// KillSwitchClear when nothing is armed.
func (e *Engine) EffectiveKillSwitch(plane domain.Plane, targetRef string) domain.KillSwitchState {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.effectiveKillLocked(plane, targetRef)
}

func (e *Engine) effectiveKillLocked(plane domain.Plane, targetRef string) domain.KillSwitchState {
	if killActive(e.fleetKill) {
		return canonicalKill("fleet", e.fleetKill)
	}
	if state := e.planeKillLocked(plane); killActive(state) {
		return state
	}
	if state := e.targetKillLocked(plane, targetRef); killActive(state) {
		return state
	}
	return domain.KillSwitchClear
}

func (e *Engine) planeKillLocked(plane domain.Plane) domain.KillSwitchState {
	want := strings.TrimSpace(string(plane))
	if want == "" {
		return domain.KillSwitchClear
	}
	if state := e.planeKills[want]; killActive(state) {
		return state
	}
	for k, state := range e.planeKills {
		if !killActive(state) {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(k), want) {
			return state
		}
	}
	return domain.KillSwitchClear
}

type parsedHostTarget struct {
	valid       bool
	hostLevel   bool
	hasResource bool
	kind        string
	hasName     bool
	resName     string
	hosts       []string
}

// targetKillLocked returns the target-scope kill state covering ref on plane:
// an exact target_ref match, a normalized same-resource match, or a host-level
// freeze covering ref's canonical host identity. Resource-level freezes never
// widen to sibling resources or bare hosts. Caller must hold e.mu.
func (e *Engine) targetKillLocked(plane domain.Plane, ref string) domain.KillSwitchState {
	if state := e.targetKills[ref]; killActive(state) {
		return state
	}
	trimmedRef := strings.TrimSpace(ref)
	if trimmedRef != ref {
		if state := e.targetKills[trimmedRef]; killActive(state) {
			return state
		}
	}
	if trimmedRef == "" {
		return domain.KillSwitchClear
	}

	target := e.parseHostTargetLocked(plane, trimmedRef, false)
	for key, state := range e.targetKills {
		if !killActive(state) {
			continue
		}
		trimmedKey := strings.TrimSpace(key)
		if trimmedKey == "" {
			continue
		}
		if trimmedKey == trimmedRef {
			return state
		}
		if !target.valid {
			continue
		}
		keyParsed := e.parseHostTargetLocked(domain.PlaneHost, trimmedKey, true)
		if !keyParsed.valid {
			continue
		}
		if keyParsed.hostLevel {
			if hostsOverlap(keyParsed.hosts, target.hosts) {
				return state
			}
			continue
		}
		// Resource-level kill key: never widen to sibling resources or bare host.
		if keyParsed.hasResource && target.hasResource &&
			keyParsed.kind == target.kind &&
			keyParsed.hasName == target.hasName &&
			keyParsed.resName == target.resName &&
			hostsOverlap(keyParsed.hosts, target.hosts) {
			return state
		}
	}
	return domain.KillSwitchClear
}

// parseHostTargetLocked parses a host-plane ref or kill key into its canonical
// host identity candidates and host-level vs resource-level classification.
// Caller must hold e.mu.
func (e *Engine) parseHostTargetLocked(plane domain.Plane, raw string, isKillKey bool) parsedHostTarget {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return parsedHostTarget{}
	}
	hasHostPrefix := len(trimmed) >= 5 && strings.EqualFold(trimmed[:5], "host:")
	if !hasHostPrefix {
		if strings.ContainsAny(trimmed, ":/") {
			return parsedHostTarget{}
		}
		if !isKillKey && plane != domain.PlaneHost {
			return parsedHostTarget{}
		}
		return parsedHostTarget{
			valid:     true,
			hostLevel: true,
			hosts:     []string{strings.ToLower(trimmed)},
		}
	}

	rest := trimmed[5:]
	if rest == "" {
		return parsedHostTarget{}
	}
	parts := strings.Split(rest, "/")
	switch len(parts) {
	case 1:
		name, ok := unescapeHostSegment(parts[0])
		if !ok {
			return parsedHostTarget{}
		}
		return parsedHostTarget{
			valid:     true,
			hostLevel: true,
			hosts:     []string{strings.ToLower(name)},
		}

	case 2:
		if parts[0] == "" || strings.TrimSpace(parts[0]) != parts[0] {
			return parsedHostTarget{}
		}
		kind := strings.ToLower(parts[0])
		if kind == "host" {
			scope, ok := unescapeHostSegment(parts[1])
			if !ok {
				return parsedHostTarget{}
			}
			return parsedHostTarget{
				valid:     true,
				hostLevel: true,
				hosts:     []string{strings.ToLower(scope)},
			}
		}
		hosts, ok := e.extractScopeHostsLocked(parts[1])
		if !ok {
			return parsedHostTarget{}
		}
		return parsedHostTarget{
			valid:       true,
			hasResource: true,
			kind:        kind,
			hosts:       hosts,
		}

	case 3:
		if parts[0] == "" || strings.TrimSpace(parts[0]) != parts[0] {
			return parsedHostTarget{}
		}
		kind := strings.ToLower(parts[0])
		if kind == "host" {
			roleOrName, ok1 := unescapeHostSegment(parts[1])
			hostName, ok2 := unescapeHostSegment(parts[2])
			if !ok1 || !ok2 {
				return parsedHostTarget{}
			}
			lowerRole := strings.ToLower(roleOrName)
			lowerHost := strings.ToLower(hostName)
			hosts := addHostCandidate(nil, lowerHost)
			if lowerRole != lowerHost {
				if mapped, ok := e.uniqueRoleHost[lowerRole]; ok {
					if mapped == lowerHost {
						hosts = addHostCandidate(hosts, lowerRole)
					} else if _, hostKnown := e.hostNames[lowerHost]; !hostKnown {
						hosts = addHostCandidate(hosts, mapped)
					}
				}
			}
			return parsedHostTarget{
				valid:     true,
				hostLevel: true,
				hosts:     hosts,
			}
		}
		hosts, ok := e.extractScopeHostsLocked(parts[1])
		if !ok {
			return parsedHostTarget{}
		}
		resName, ok := unescapeResourceName(parts[2])
		if !ok {
			return parsedHostTarget{}
		}
		return parsedHostTarget{
			valid:       true,
			hasResource: true,
			kind:        kind,
			hasName:     true,
			resName:     resName,
			hosts:       hosts,
		}

	default:
		return parsedHostTarget{}
	}
}

// extractScopeHostsLocked extracts normalized lowercase host candidates from a
// resource-qualified rawScope segment (either raw role@host or plain scope).
// Checking raw '@' before PathUnescape preserves '%40' inside roles.
// Caller must hold e.mu.
func (e *Engine) extractScopeHostsLocked(rawScope string) ([]string, bool) {
	if rawScope == "" {
		return nil, false
	}
	if rawRole, rawHost, hasAt := strings.Cut(rawScope, "@"); hasAt {
		if _, ok := unescapeHostSegment(rawRole); !ok {
			return nil, false
		}
		hostName, ok := unescapeHostSegment(rawHost)
		if !ok {
			return nil, false
		}
		return addHostCandidate(nil, hostName), true
	}
	scope, ok := unescapeHostSegment(rawScope)
	if !ok {
		return nil, false
	}
	lowerScope := strings.ToLower(scope)
	hosts := addHostCandidate(nil, lowerScope)
	if mapped, ok := e.uniqueRoleHost[scope]; ok {
		hosts = addHostCandidate(hosts, mapped)
	}
	return hosts, true
}

func unescapeHostSegment(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	unescaped, err := url.PathUnescape(raw)
	if err != nil {
		return "", false
	}
	unescaped = strings.TrimSpace(unescaped)
	if unescaped == "" || strings.Contains(unescaped, "/") {
		return "", false
	}
	return unescaped, true
}

func unescapeResourceName(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	unescaped, err := url.PathUnescape(raw)
	if err != nil {
		return "", false
	}
	unescaped = strings.TrimSpace(unescaped)
	if unescaped == "" {
		return "", false
	}
	return unescaped, true
}

func addHostCandidate(dst []string, v string) []string {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" {
		return dst
	}
	for _, existing := range dst {
		if existing == v {
			return dst
		}
	}
	return append(dst, v)
}

func hostsOverlap(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}

func peekBreakerState(b *hostBreaker, now time.Time) domain.BreakerState {
	if b == nil || !b.seen {
		return domain.BreakerClosed
	}
	if b.state == domain.BreakerOpen && !now.Before(b.openUntil) {
		return domain.BreakerHalfOpen
	}
	if b.state == "" {
		return domain.BreakerClosed
	}
	return b.state
}

func (e *Engine) effectiveBreaker(req domain.PolicyRequest, now time.Time, mutate bool) domain.BreakerState {
	b := e.hosts[req.TargetRef]
	engineState := domain.BreakerClosed
	if b != nil && b.seen {
		if mutate {
			engineState = b.effective(now)
		} else {
			engineState = peekBreakerState(b, now)
		}
	}
	return worseBreaker(engineState, req.Breaker)
}

func (e *Engine) cooling(target string, now time.Time) bool {
	st := e.cooldowns[target]
	if st == nil {
		return false
	}
	return now.Before(st.until)
}

func (e *Engine) runbookLocked(target string) bool {
	id := e.targetRunbooks[target]
	if id == "" {
		return false
	}
	rb := e.runbooks[id]
	return rb != nil && rb.locked
}

func (e *Engine) tryAcquireProbe(target string) bool {
	b := e.ensureHost(target)
	if b.probeHeld {
		return false
	}
	if b.state != domain.BreakerOpen {
		b.state = domain.BreakerHalfOpen
	}
	b.probeHeld = true
	b.seen = true
	return true
}

func (e *Engine) releaseProbe(target string) {
	if b := e.hosts[target]; b != nil {
		b.probeHeld = false
	}
}

func (e *Engine) ensureHost(target string) *hostBreaker {
	b := e.hosts[target]
	if b == nil {
		b = &hostBreaker{state: domain.BreakerClosed, seen: true}
		e.hosts[target] = b
	}
	b.seen = true
	return b
}

func (e *Engine) ensureCooldown(target string) *targetCooldown {
	st := e.cooldowns[target]
	if st == nil {
		st = &targetCooldown{}
		e.cooldowns[target] = st
	}
	return st
}

func (e *Engine) extendCooldown(target string, until time.Time) {
	st := e.ensureCooldown(target)
	if until.After(st.until) {
		st.until = until
	}
}

func (e *Engine) ensureRunbook(id string) *runbookLock {
	rb := e.runbooks[id]
	if rb == nil {
		rb = &runbookLock{}
		e.runbooks[id] = rb
	}
	return rb
}

func canonicalKill(scope string, state domain.KillSwitchState) domain.KillSwitchState {
	if state == "" || state == domain.KillSwitchClear {
		return domain.KillSwitchClear
	}
	switch scope {
	case "plane":
		return domain.KillSwitchPlane
	case "target":
		return domain.KillSwitchTarget
	default:
		return domain.KillSwitchFleet
	}
}

func fillDefaults(d domain.RuntimeDefaults) domain.RuntimeDefaults {
	base := domain.DefaultRuntimeDefaults()
	if d.PerTargetCooldown == 0 {
		d.PerTargetCooldown = base.PerTargetCooldown
	}
	if d.RollbackMinSilence == 0 {
		d.RollbackMinSilence = base.RollbackMinSilence
	}
	if d.BackoffMax == 0 {
		d.BackoffMax = base.BackoffMax
	}
	if d.HostBreakerWindow == 0 {
		d.HostBreakerWindow = base.HostBreakerWindow
	}
	if d.HostBreakerFailThreshold == 0 {
		d.HostBreakerFailThreshold = base.HostBreakerFailThreshold
	}
	if d.HostBreakerOpenDuration == 0 {
		d.HostBreakerOpenDuration = base.HostBreakerOpenDuration
	}
	if d.RunbookConsecutiveFailLock == 0 {
		d.RunbookConsecutiveFailLock = base.RunbookConsecutiveFailLock
	}
	if d.Runbook24hRollbackLock == 0 {
		d.Runbook24hRollbackLock = base.Runbook24hRollbackLock
	}
	if d.ThrottleWindow == 0 {
		d.ThrottleWindow = base.ThrottleWindow
	}
	if d.ThrottleK == 0 {
		d.ThrottleK = base.ThrottleK
	}
	if d.ThrottleMinRequests == 0 {
		d.ThrottleMinRequests = base.ThrottleMinRequests
	}
	return d
}
