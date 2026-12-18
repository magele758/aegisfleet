package policy

import (
	"fmt"
	"os"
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
	hosts          map[string]*hostBreaker
	cooldowns      map[string]*targetCooldown
	runbooks       map[string]*runbookLock
	targetRunbooks map[string]string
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
		hosts:          map[string]*hostBreaker{},
		cooldowns:      map[string]*targetCooldown{},
		runbooks:       map[string]*runbookLock{},
		targetRunbooks: map[string]string{},
	}, nil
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
	e.mu.Lock()
	defer e.mu.Unlock()
	canonical := canonicalKill(scope, state)
	switch scope {
	case "plane":
		if canonical == domain.KillSwitchClear {
			delete(e.planeKills, target)
			return
		}
		e.planeKills[target] = canonical
	case "target":
		if canonical == domain.KillSwitchClear {
			delete(e.targetKills, target)
			return
		}
		e.targetKills[target] = canonical
	default:
		e.fleetKill = canonical
		if canonical != domain.KillSwitchClear && canonical != domain.KillSwitchFleet {
			e.fleetKill = domain.KillSwitchFleet
		}
	}
}

// RecordHostOutcome feeds the per-target breaker and, on success, the throttle accept counter.
// Two failures inside the breaker window open it. A success in half_open closes it.
// A failure in half_open opens it again.
func (e *Engine) RecordHostOutcome(targetRef string, succeeded bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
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
		return
	}
	b.failures = pruneTimes(b.failures, now, e.defaults.HostBreakerWindow)
	b.failures = append(b.failures, now)
	if b.state == domain.BreakerHalfOpen {
		b.tripOpen(now, e.defaults.HostBreakerOpenDuration)
		return
	}
	if b.state == domain.BreakerOpen {
		return
	}
	if len(b.failures) >= e.defaults.HostBreakerFailThreshold {
		b.tripOpen(now, e.defaults.HostBreakerOpenDuration)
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
	defer e.mu.Unlock()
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
}

// UnlockRunbookL3 clears a runbook's L3 lock and its counters.
func (e *Engine) UnlockRunbookL3(runbookID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	rb := e.ensureRunbook(runbookID)
	rb.locked = false
	rb.consecutive = 0
	rb.rollbacks = nil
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
	defer e.mu.Unlock()
	if runbookID == "" {
		delete(e.targetRunbooks, targetRef)
		return
	}
	e.targetRunbooks[targetRef] = runbookID
	e.ensureRunbook(runbookID)
}

// MarkTargetMutated starts the per-target auto-repair cooldown (default 1800s).
func (e *Engine) MarkTargetMutated(targetRef string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.nowFn()
	e.extendCooldown(targetRef, now.Add(e.defaults.PerTargetCooldown).Add(stableJitter(targetRef)))
}

// MarkTargetRolledBack starts the later of the standard cooldown, the minimum
// silence, and the capped exponential backoff. The window never shrinks an
// existing quiet period. A stable sub-second jitter keeps hosts from aligning.
func (e *Engine) MarkTargetRolledBack(targetRef string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.nowFn()
	st := e.ensureCooldown(targetRef)
	st.rollbackCount++
	wait := rollbackQuietFor(st.rollbackCount, e.defaults)
	e.extendCooldown(targetRef, now.Add(wait).Add(stableJitter(targetRef)))
}

// Evaluate decides one PARC request. Earlier hard denies win.
// Order: risk and autonomy validity, action ceiling binding, action-rollback
// allowlist (ExecuteForward, ExecuteHalfOpenProbe, ExecuteRollback), closed
// catalogs, kill switch, breaker, cooldown, runbook/R2 downgrade,
// L3 red lines, adaptive throttle, Cedar authorize, dispatch mapping.
func (e *Engine) Evaluate(req domain.PolicyRequest) domain.PolicyDecision {
	e.mu.Lock()
	defer e.mu.Unlock()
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

	req.KillSwitch = e.effectiveKill(req)
	if isForwardOrProbe(req.CedarAction) && killActive(req.KillSwitch) {
		return deny(domain.StateEscalated, domain.ReasonKillSwitchActive)
	}

	breaker := e.effectiveBreaker(req, now)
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

	if executableForward(req, effective) {
		e.throttle.RecordAttempt(now)
		if e.throttle.ShouldReject(now) {
			return deny(domain.StateAwaitingApproval, domain.ReasonThrottleRejected)
		}
	}

	acquired := false
	if req.CedarAction == domain.CedarExecuteHalfOpenProbe && breaker == domain.BreakerHalfOpen {
		if !req.HoldsLease || !e.tryAcquireProbe(req.TargetRef) {
			return deny(domain.StateEscalated, domain.ReasonLockConflict)
		}
		req.HalfOpenProbeSlot = true
		acquired = true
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
	if e.fleetKill != "" && e.fleetKill != domain.KillSwitchClear {
		return e.fleetKill
	}
	if state := e.planeKills[string(req.Plane)]; killActive(state) {
		return state
	}
	if state := e.targetKills[req.TargetRef]; killActive(state) {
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

func (e *Engine) effectiveBreaker(req domain.PolicyRequest, now time.Time) domain.BreakerState {
	b := e.hosts[req.TargetRef]
	engineState := domain.BreakerClosed
	if b != nil && b.seen {
		engineState = b.effective(now)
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
