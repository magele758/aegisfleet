package execute

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
	"github.com/magele758/aegisfleet/internal/fsm"
	"github.com/magele758/aegisfleet/internal/runbook"
	"github.com/magele758/aegisfleet/internal/verify"
)

const (
	ledgerRunning   = "running"
	ledgerSucceeded = "succeeded"
	ledgerFailed    = "failed"
	ledgerAmbiguous = "ambiguous"
	ledgerSkipped   = "skipped"

	ticketApproved      = "approved"
	ticketExpired       = "expired"
	rollbackStepSuffix  = ":rollback"
	defaultActor        = "tnr-engine"
	defaultVerifyPoll   = 5 * time.Second
	durableWriteTimeout = 15 * time.Second

	// The lease renews for as long as a call runs, so a hung target must time out here.
	targetReadTimeout  = 30 * time.Second
	targetWriteTimeout = 5 * time.Minute
)

// engineStore is the part of *fsm.Store the engine uses. NewEngine binds it by
// assertion, so a Store without the approval and step-ledger methods makes every
// call fail closed instead of running without a ledger.
type engineStore interface {
	WriterGeneration() int64
	GetIncident(ctx context.Context, id string) (domain.Incident, error)
	ListIncidents(ctx context.Context, openOnly bool) ([]domain.Incident, error)
	ListEvents(ctx context.Context, incidentID string) ([]domain.IncidentEvent, error)
	Transition(ctx context.Context, incidentID string, to domain.IncidentState, actor, eventType string,
		dispatch domain.DispatchTarget, reasons []domain.ReasonCode, snapshotRef string, payload any) (domain.Incident, error)

	AcquireLease(ctx context.Context, plane domain.Plane, resourceKey, holder string, ttl time.Duration) (int64, error)
	RenewLease(ctx context.Context, leaseKey, holder string, fencingToken int64, ttl time.Duration) error
	ReleaseLease(ctx context.Context, leaseKey, holder string, fencingToken int64) error
	GetLease(ctx context.Context, leaseKey string) (fsm.Lease, error)

	GetApprovalTicket(ctx context.Context, ticketID string) (domain.ApprovalTicket, error)
	CreateRunningStep(ctx context.Context, rec domain.StepLedgerRecord) (bool, error)
	GetStep(ctx context.Context, stepKey string) (domain.StepLedgerRecord, error)
	ListStepsByIncident(ctx context.Context, incidentID string) ([]domain.StepLedgerRecord, error)
	ListRunningSteps(ctx context.Context) ([]domain.StepLedgerRecord, error)
	FinishStep(ctx context.Context, stepKey, ledgerState, receiptJSON string) error
	FinishStepIfLeaseHeld(ctx context.Context, stepKey, ledgerState, receiptJSON, leaseKey, holder string, fencingToken int64) error
}

// Engine runs one remediation as a transaction: it either proves recovery over a
// stability window, rolls back under the same lease, or escalates to a human.
type Engine struct {
	cfg      Config
	deps     Dependencies
	store    engineStore
	inflight sync.Map    // incident_id; rejects a second concurrent Run of one incident
	mutating atomic.Bool // v1 allows only one active mutation target at a time
}

// NewEngine fills zero config values from domain.DefaultRuntimeDefaults.
// Missing dependencies are reported by Run and ReconcileInterrupted.
func NewEngine(cfg Config, deps Dependencies) *Engine {
	defaults := domain.DefaultRuntimeDefaults()
	cfg.LeaseDuration = positiveOr(cfg.LeaseDuration, defaults.LeaseDuration)
	cfg.LeaseRenewInterval = positiveOr(cfg.LeaseRenewInterval, defaults.LeaseRenewInterval)
	if cfg.LeaseRenewInterval >= cfg.LeaseDuration {
		cfg.LeaseRenewInterval = cfg.LeaseDuration / 3
	}
	cfg.VerifyWindowR1 = positiveOr(cfg.VerifyWindowR1, defaults.VerifyWindowR1)
	cfg.VerifyWindowR2 = positiveOr(cfg.VerifyWindowR2, defaults.VerifyWindowR2)
	cfg.VerifyPollInterval = positiveOr(cfg.VerifyPollInterval, defaultVerifyPoll)
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Sleep == nil {
		cfg.Sleep = sleepContext
	}
	e := &Engine{cfg: cfg, deps: deps}
	if deps.Store != nil {
		e.store, _ = any(deps.Store).(engineStore)
		if e.cfg.HubID == "" {
			e.cfg.HubID = deps.Store.HubID()
		}
	}
	return e
}

func positiveOr(v, fallback time.Duration) time.Duration {
	if v > 0 {
		return v
	}
	return fallback
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// run carries the state of one Run call.
type run struct {
	e              *Engine
	req            Request
	action         domain.ActionRequest
	actor          string
	digest         string // dry-run digest the plan must reproduce; empty if none was pinned
	lease          *leaseGuard
	muPre          float64
	recorded       bool // the breaker already has this attempt's outcome
	writeAttempted bool // Mutator.Execute has been invoked for this run
	out            Outcome
}

// Run executes one authorized remediation.
//
// SymptomCleared, ProbeHealthy and ComputeMu are all required: without the three
// oracles a write could not be verified. They only receive authenticated_probe facts.
//
// The error is nil whenever the transaction reached RESOLVED, ROLLED_BACK, or an
// ESCALATED caused by a failed action, verification or rollback; inspect
// Outcome.FinalState. ErrPolicyDenied, ErrResampleFailed and fsm.ErrLeaseConflict
// mean nothing was written. ErrAmbiguous means the target state is unknown.
//
// Cancelling ctx after the write starts abandons verification and escalates, so do
// not pass a context tied to an HTTP request.
func (e *Engine) Run(ctx context.Context, req Request) (Outcome, error) {
	out := Outcome{Incident: req.Incident, FinalState: req.Incident.State}
	r, err := e.prepare(req)
	if err != nil {
		return out, err
	}
	id := req.Incident.IncidentID
	if _, busy := e.inflight.LoadOrStore(id, struct{}{}); busy {
		return out, fmt.Errorf("execute: incident %s already has an execution in flight", id)
	}
	defer e.inflight.Delete(id)

	if !e.mutating.CompareAndSwap(false, true) {
		r.out = out
		return r.escalate(ctx, fmt.Errorf("execute: another target is already mutating: %w", fsm.ErrLeaseConflict), domain.ReasonLockConflict)
	}
	defer e.mutating.Store(false)

	inc, err := e.store.GetIncident(ctx, id)
	if err != nil {
		return out, fmt.Errorf("execute: load incident: %w", err)
	}
	r.out.Incident, r.out.FinalState = inc, inc.State
	if inc.State != domain.StateProposed && inc.State != domain.StateAwaitingApproval {
		return r.out, fmt.Errorf("execute: incident %s cannot start from %s: %w", id, inc.State, fsm.ErrInvalidTransition)
	}

	r.digest = req.DryRunDigest
	if req.Autonomy == domain.AutonomyL2 {
		if reason, err := r.verifyTicket(ctx); err != nil {
			return r.escalate(ctx, err, reason)
		}
	}

	key, err := domain.LeaseKey(r.action.Plane, r.action.TargetRef)
	if err != nil {
		return r.out, fmt.Errorf("execute: %w", err)
	}
	holder := e.cfg.HubID + "/" + fsm.NewID("exec")
	acquiredAt := time.Now()
	token, err := e.store.AcquireLease(ctx, r.action.Plane, r.action.TargetRef, holder, e.cfg.LeaseDuration)
	if err != nil {
		return r.escalate(ctx, fmt.Errorf("execute: acquire lease: %w", err), domain.ReasonLockConflict)
	}
	execCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	r.lease = e.guardLease(ctx, key, holder, token, acquiredAt, cancel)
	defer r.lease.close()
	return r.transact(execCtx)
}

// prepare validates the request and pins the action to its incident and runbook.
func (e *Engine) prepare(req Request) (*run, error) {
	if err := e.ready(); err != nil {
		return nil, err
	}
	rb, a := req.Runbook, req.Action
	switch {
	case e.deps.Policy == nil:
		return nil, errors.New("execute: policy engine is required")
	case e.deps.Adapter == nil:
		return nil, errors.New("execute: read-only adapter is required")
	case strings.TrimSpace(req.Incident.IncidentID) == "":
		return nil, errors.New("execute: incident_id is required")
	case rb.Metadata.Name == "":
		return nil, errors.New("execute: runbook name is required")
	case a.ActionKind == "":
		return nil, errors.New("execute: action_kind is required")
	case strings.TrimSpace(a.TargetRef) == "":
		return nil, errors.New("execute: target_ref is required")
	case req.SymptomCleared == nil || req.ProbeHealthy == nil || req.ComputeMu == nil:
		return nil, errors.New("execute: SymptomCleared, ProbeHealthy and ComputeMu are required")
	}
	// An empty field inherits the pinned value. A conflicting one is an error, never
	// a silent rewrite: the approved dry-run digest covers these fields.
	if err := errors.Join(
		pin("incident_id", &a.IncidentID, req.Incident.IncidentID),
		pin("runbook_id", &a.RunbookID, rb.Metadata.Name),
		pin("runbook_version", &a.RunbookVersion, rb.Metadata.Version),
		pin("plane", &a.Plane, rb.Metadata.Plane),
		pin("plane", &a.Plane, req.Incident.Plane),
		pin("risk", &a.Risk, rb.Spec.Risk),
		pin("rollback_kind", &a.RollbackKind, rb.Spec.Rollback.Kind),
	); err != nil {
		return nil, err
	}
	if a.Plane != e.deps.Mutator.Plane() || a.Plane != e.deps.Adapter.Plane() {
		return nil, fmt.Errorf("execute: plane %q does not match the adapter and mutator", a.Plane)
	}
	if len(rb.Spec.Actions) > 0 && !slices.ContainsFunc(rb.Spec.Actions, func(s runbook.ActionSpec) bool { return s.Kind == a.ActionKind }) {
		return nil, fmt.Errorf("%w: runbook %s does not declare action %s", ErrPolicyDenied, rb.Metadata.Name, a.ActionKind)
	}
	if c := rb.Spec.AutonomyCeiling; c.Valid() && req.Autonomy.Rank() > c.Rank() {
		return nil, fmt.Errorf("%w: autonomy %s exceeds the %s ceiling of runbook %s", ErrPolicyDenied, req.Autonomy, c, rb.Metadata.Name)
	}

	probe := &req.ProbeRequest
	if probe.Plane == "" {
		probe.Plane = a.Plane
	}
	if probe.TargetRef == "" {
		probe.TargetRef = a.TargetRef
	}
	if probe.Risk == "" {
		probe.Risk = domain.RiskR0
	}
	if probe.Risk != domain.RiskR0 {
		return nil, fmt.Errorf("execute: probe risk must be R0, got %q", probe.Risk)
	}

	a.StepKey = stepKey(a)
	a.HubID = e.cfg.HubID
	r := &run{e: e, req: req, action: a, actor: req.Actor}
	if r.actor == "" {
		r.actor = defaultActor
	}
	r.out.StepKey = a.StepKey
	return r, nil
}

func (e *Engine) ready() error {
	switch {
	case e.deps.Store == nil:
		return errors.New("execute: store is required")
	case e.store == nil:
		return errors.New("execute: store has no approval ticket and step ledger support")
	case e.deps.Mutator == nil:
		return errors.New("execute: mutator is required")
	}
	return nil
}

func pin[T ~string](field string, got *T, want T) error {
	if *got == "" {
		*got = want
		return nil
	}
	if want != "" && *got != want {
		return fmt.Errorf("execute: action %s %q does not match %q", field, *got, want)
	}
	return nil
}

// stepKey is the idempotency key of the forward step. NUL separators keep
// adjacent fields from running into each other.
func stepKey(a domain.ActionRequest) string {
	params := a.Params
	if params == nil {
		params = map[string]string{}
	}
	canonical, _ := json.Marshal(params) // a string map always marshals, with sorted keys
	return sha256Hex(strings.Join([]string{a.IncidentID, a.RunbookID, a.RunbookVersion, a.TargetRef, string(canonical)}, "\x00"))
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// verifyTicket checks that the L2 ticket approves exactly this plan and pins its digest.
func (r *run) verifyTicket(ctx context.Context) (domain.ReasonCode, error) {
	if r.req.TicketID == "" {
		return domain.ReasonApprovalRequired, fmt.Errorf("%w: L2 execution needs an approval ticket", ErrPolicyDenied)
	}
	t, err := r.e.store.GetApprovalTicket(ctx, r.req.TicketID)
	if err != nil {
		return domain.ReasonApprovalRequired, fmt.Errorf("%w: load approval ticket: %w", ErrPolicyDenied, err)
	}
	if t.Decision == ticketExpired || !t.ExpiresAt.After(r.e.cfg.Now()) {
		return domain.ReasonApprovalExpired, fmt.Errorf("%w: ticket %s expired", ErrPolicyDenied, t.TicketID)
	}
	var problem string
	switch {
	case t.Decision != ticketApproved:
		problem = "is not approved"
	case t.IncidentID != r.action.IncidentID:
		problem = "belongs to another incident"
	case t.RunbookID != r.action.RunbookID || t.RunbookVersion != r.action.RunbookVersion:
		problem = "approves another runbook version"
	case strings.TrimSpace(t.RunbookDigest) == "" || strings.TrimSpace(r.req.Runbook.Digest) == "" || t.RunbookDigest != r.req.Runbook.Digest:
		problem = "runbook digest mismatch or missing"
	case t.ActionKind != r.action.ActionKind:
		problem = "approves another action"
	case t.TargetRef != r.action.TargetRef:
		problem = "approves another target"
	case t.DryRunDigest == "" || (r.req.DryRunDigest != "" && t.DryRunDigest != r.req.DryRunDigest):
		problem = "approves another dry-run digest"
	default:
		r.digest = t.DryRunDigest
		return "", nil
	}
	return domain.ReasonApprovalRequired, fmt.Errorf("%w: ticket %s %s", ErrPolicyDenied, t.TicketID, problem)
}

// transact runs under the lease. ctx is cancelled as soon as the lease is lost.
func (r *run) transact(ctx context.Context) (Outcome, error) {
	facts, err := r.probe(ctx)
	if err != nil {
		return r.abort(ctx, fmt.Errorf("%w: %w", ErrResampleFailed, err), domain.ReasonMissingVerifyProbe)
	}
	cleared, healthy := r.req.SymptomCleared(facts), r.req.ProbeHealthy(facts)
	if cleared && healthy {
		return r.resolveWithoutWrite(ctx)
	}
	if cleared {
		return r.abort(ctx, fmt.Errorf("%w: symptom cleared before write but health probe is unhealthy or missing", ErrResampleFailed), domain.ReasonInconclusive)
	}
	if !r.whenHolds(facts) {
		return r.abort(ctx, fmt.Errorf("%w: runbook when no longer holds after the in-lease resample", ErrPolicyDenied), domain.ReasonInconclusive)
	}
	// Measure mu_pre and mu_post with the same function so they are comparable.
	muPre, ok := r.severity(facts)
	if !ok {
		return r.abort(ctx, fmt.Errorf("%w: severity before the write is unavailable", ErrResampleFailed), domain.ReasonMissingVerifyProbe)
	}
	r.muPre = muPre

	mutator := r.e.deps.Mutator
	readCtx, cancel := context.WithTimeout(ctx, targetReadTimeout)
	defer cancel()
	plan, err := mutator.DryRun(readCtx, r.action)
	if err != nil {
		return r.abort(ctx, fmt.Errorf("execute: dry-run: %w", err), domain.ReasonInconclusive)
	}
	if r.digest != "" && plan.Digest != r.digest {
		return r.abort(ctx, fmt.Errorf("%w: dry-run digest %q differs from the approved %q", ErrPolicyDenied, plan.Digest, r.digest), domain.ReasonApprovalRequired)
	}
	snapshot, err := mutator.Snapshot(readCtx, r.action)
	if err != nil {
		return r.abort(ctx, fmt.Errorf("execute: snapshot: %w", err), domain.ReasonInconclusive)
	}
	snapshot.MuPre = muPre
	r.action.Snapshot = &snapshot

	// PolicyRequest carries no runbook id; the L3 lock is looked up through this binding.
	r.e.deps.Policy.BindTargetRunbook(r.action.TargetRef, r.action.RunbookID)
	forward := domain.CedarExecuteForward
	if r.req.HalfOpenProbe {
		forward = domain.CedarExecuteHalfOpenProbe
	}
	r.out.Decision = r.e.deps.Policy.Evaluate(r.policyRequest(forward, r.lease.confirm()))
	if !r.out.Decision.AllowExecute {
		return r.denied(ctx)
	}
	if r.req.HalfOpenProbe {
		// The PEP now holds the single probe slot. Release it cleanly if the run
		// exits before attempting a write; once a write has started, record a
		// failure on any unexpected early return so the slot never leaks.
		defer func() {
			if r.recorded {
				return
			}
			if r.writeAttempted {
				r.record(false, false, true)
				return
			}
			r.e.deps.Policy.ReleaseHalfOpenProbe(r.action.TargetRef)
		}()
	}
	return r.execute(ctx, plan)
}

func (r *run) resolveWithoutWrite(ctx context.Context) (Outcome, error) {
	r.out.NoOp = true
	cleared := []domain.ReasonCode{domain.ReasonFaultAlreadyCleared}
	if err := r.transition(ctx, domain.StateVerifying, "", cleared, r.payload()); err != nil {
		return r.out, err
	}
	return r.out, r.transition(ctx, domain.StateResolved, "", cleared, r.payload())
}

func (r *run) denied(ctx context.Context) (Outcome, error) {
	d := r.out.Decision
	cause := fmt.Errorf("%w: %v", ErrPolicyDenied, d.ReasonCodes)
	// Only an L3 attempt can still wait for a human. An L2 ticket is already spent,
	// so waiting again would strand the incident.
	if d.NextState == domain.StateAwaitingApproval && r.out.FinalState == domain.StateProposed &&
		r.req.Autonomy != domain.AutonomyL2 && !r.lease.lost.Load() {
		return r.out, errors.Join(cause, r.transition(ctx, domain.StateAwaitingApproval, d.DispatchTarget, d.ReasonCodes, r.payload()))
	}
	return r.abort(ctx, cause, d.ReasonCodes...)
}

// execute records the step, performs the forward write and hands over to verification.
func (r *run) execute(ctx context.Context, plan domain.DryRunResult) (Outcome, error) {
	r.lease.stamp(&r.action)
	inserted, err := r.beginStep(ctx, r.action, string(r.action.ActionKind))
	if err != nil {
		return r.abort(ctx, err, domain.ReasonInconclusive)
	}
	if !inserted {
		prior, err := r.e.store.GetStep(ctx, r.action.StepKey)
		if err != nil {
			return r.abort(ctx, fmt.Errorf("execute: load step: %w", err), domain.ReasonInconclusive)
		}
		if prior.LedgerState == ledgerRunning {
			cause := errors.New("an earlier attempt of this step never reported an outcome")
			return r.ambiguous(ctx, errors.Join(cause, r.finishStep(ctx, r.action.StepKey, ledgerAmbiguous, domain.StepReceipt{Ambiguous: true, Summary: cause.Error()})), false)
		}
		if prior.LedgerState != ledgerSucceeded {
			return r.abort(ctx, fmt.Errorf("execute: step %s already finished as %s", r.action.StepKey, prior.LedgerState), domain.ReasonInconclusive)
		}
	}

	// The ledger row holds no arguments, so this event is what lets
	// ReconcileInterrupted rebuild the request after a crash.
	payload := r.payload()
	payload["request"] = r.action
	payload["decision"] = r.out.Decision
	payload["dry_run_digest"] = plan.Digest
	payload["dry_run_summary"] = plan.Summary
	payload["mu_pre"] = r.muPre
	if err := r.transition(ctx, domain.StateExecuting, r.out.Decision.DispatchTarget, nil, payload); err != nil {
		if inserted {
			err = errors.Join(err, r.finishStep(ctx, r.action.StepKey, ledgerSkipped, domain.StepReceipt{Summary: "not executed"}))
		}
		return r.abort(ctx, err, domain.ReasonInconclusive)
	}

	if !inserted {
		r.out.Receipt = &domain.StepReceipt{StepKey: r.action.StepKey, Succeeded: true, NoOp: true, Summary: "step already succeeded; not executed again", CompletedAt: r.now()}
		return r.verify(ctx)
	}
	if r.halted(ctx) {
		return r.abort(ctx, errors.Join(ctx.Err(), r.finishStep(ctx, r.action.StepKey, ledgerSkipped, domain.StepReceipt{Summary: "not executed"})), domain.ReasonInconclusive)
	}
	if denied, err := r.recheckForward(ctx); err != nil {
		return r.abort(ctx, errors.Join(err, r.finishStep(ctx, r.action.StepKey, ledgerSkipped, domain.StepReceipt{Summary: "not executed"})), domain.ReasonInconclusive)
	} else if denied {
		_ = r.finishStep(ctx, r.action.StepKey, ledgerSkipped, domain.StepReceipt{Summary: "not executed"})
		return r.denied(ctx)
	}
	r.writeAttempted = true
	receipt, err := r.perform(ctx, r.action, r.e.deps.Mutator.Execute)
	r.out.Receipt = &receipt
	switch {
	case r.halted(ctx):
		return r.ambiguous(ctx, errors.Join(err, r.markAmbiguous(ctx, r.action.StepKey, receipt)), false)
	case err != nil: // the write happened but its outcome could not be recorded
		r.record(false, false, true)
		return r.escalate(ctx, err, domain.ReasonInconclusive)
	case receipt.Rejected:
		r.record(false, false, true)
		summary := receipt.Summary
		if summary == "" {
			summary = "target rejected the write"
		}
		return r.escalate(ctx, fmt.Errorf("execute: %s", summary), domain.ReasonInconclusive)
	case !receipt.Succeeded:
		return r.compensate(ctx, domain.ReasonInconclusive)
	}
	return r.verify(ctx)
}

// verify watches the stability window and settles the transaction.
func (r *run) verify(ctx context.Context) (Outcome, error) {
	if err := r.transition(ctx, domain.StateVerifying, "", nil, r.payload()); err != nil {
		r.record(false, false, true)
		return r.escalate(ctx, errors.Join(err, r.markAmbiguous(ctx, r.action.StepKey, r.forwardReceipt())), domain.ReasonInconclusive)
	}
	result, err := r.watch(ctx)
	if !result.CheckedAt.IsZero() {
		r.out.Verification = &result
	}
	if err != nil || r.halted(ctx) {
		return r.ambiguous(ctx, errors.Join(err, r.markAmbiguous(ctx, r.action.StepKey, r.forwardReceipt())), false)
	}
	if !result.Passed {
		return r.compensate(ctx, result.ReasonCodes...)
	}
	if !r.lease.confirm() || r.halted(ctx) {
		return r.ambiguous(ctx, r.markAmbiguous(ctx, r.action.StepKey, r.forwardReceipt()), false)
	}
	if out, err, stopped := r.settleOrFail(ctx, r.action.StepKey, r.forwardReceipt(), false); stopped {
		return out, err
	}
	if r.halted(ctx) {
		return r.ambiguous(ctx, nil, false)
	}
	r.record(true, false, false)
	r.e.deps.Policy.MarkTargetMutated(r.action.TargetRef)
	return r.out, r.transition(ctx, domain.StateResolved, "", nil, r.payload())
}

// watch samples the three oracles once per poll interval and stops at the first
// failure. It counts slept time rather than wall time, so probe latency can only
// lengthen the window.
func (r *run) watch(ctx context.Context) (domain.VerifyResult, error) {
	var result domain.VerifyResult
	for left := r.window(); left > 0; {
		wait := min(left, r.e.cfg.VerifyPollInterval)
		if err := r.e.cfg.Sleep(ctx, wait); err != nil {
			return result, err
		}
		left -= wait
		facts, err := r.probe(ctx)
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		var cleared, healthy, measured bool
		var muPost float64
		if err == nil {
			cleared, healthy = r.req.SymptomCleared(facts), r.req.ProbeHealthy(facts)
			muPost, measured = r.severity(facts)
		}
		result = verify.EvaluateTriad(cleared, healthy, r.muPre, muPost, !measured)
		result.CheckedAt = r.now()
		if !result.Passed {
			break
		}
	}
	return result, nil
}

// window returns the configured stability window. A runbook may only lengthen it,
// and only by asking for more than the canonical default of its risk tier.
func (r *run) window() time.Duration {
	defaults := domain.DefaultRuntimeDefaults()
	window, floor := r.e.cfg.VerifyWindowR1, defaults.VerifyWindowR1
	if r.action.Risk != domain.RiskR1 {
		window, floor = r.e.cfg.VerifyWindowR2, defaults.VerifyWindowR2
	}
	spec := r.req.Runbook.Spec
	asked := time.Duration(max(spec.Gates.VerifyStableWindowSeconds, spec.PostCheck.WindowSeconds)) * time.Second
	if asked > floor {
		window = max(window, asked)
	}
	return window
}

// compensate rolls back under the lease, or escalates when no rollback is bound.
func (r *run) compensate(ctx context.Context, reasons ...domain.ReasonCode) (Outcome, error) {
	if r.halted(ctx) || !r.lease.confirm() {
		return r.ambiguous(ctx, r.markAmbiguous(ctx, r.action.StepKey, r.forwardReceipt()), false)
	}
	if rec := r.forwardReceipt(); rec.Succeeded {
		if out, err, stopped := r.settleOrFail(ctx, r.action.StepKey, rec, false); stopped {
			return out, err
		}
	}
	if !r.rollbackBound() {
		r.record(false, false, true)
		var cause error
		if r.out.Receipt != nil && r.out.Receipt.Ambiguous {
			r.out.Ambiguous, cause = true, ErrAmbiguous
		}
		return r.escalate(ctx, cause, append(slices.Clone(reasons), domain.ReasonMissingRollback)...)
	}
	// A human may have taken the incident over during the window; the target is theirs now.
	inc, err := r.e.store.GetIncident(ctx, r.action.IncidentID)
	if err == nil && inc.State.IsTerminal() {
		r.out.Incident, r.out.FinalState = inc, inc.State
		r.record(false, false, true)
		return r.out, fmt.Errorf("execute: incident %s was closed as %s during execution; target not rolled back", inc.IncidentID, inc.State)
	}
	// confirm renews the lease synchronously, so no rollback starts on a stale lock.
	decision := r.e.deps.Policy.Evaluate(r.policyRequest(domain.CedarExecuteRollback, r.lease.confirm()))
	if r.halted(ctx) {
		return r.ambiguous(ctx, r.markAmbiguous(ctx, r.action.StepKey, r.forwardReceipt()), false)
	}
	if !decision.AllowExecute {
		r.record(false, false, true)
		return r.escalate(ctx, fmt.Errorf("%w: rollback: %v", ErrPolicyDenied, decision.ReasonCodes), decision.ReasonCodes...)
	}

	action := r.action
	action.StepKey += rollbackStepSuffix
	r.lease.stamp(&action)
	inserted, err := r.beginStep(ctx, action, string(action.RollbackKind))
	if err == nil && !inserted {
		err = fmt.Errorf("execute: rollback step %s already exists", action.StepKey)
	}
	if err != nil {
		r.record(false, false, true)
		return r.escalate(ctx, err, domain.ReasonInconclusive)
	}
	if r.halted(ctx) {
		return r.ambiguous(ctx, r.finishStep(ctx, action.StepKey, ledgerSkipped, domain.StepReceipt{Summary: "not executed"}), false)
	}
	receipt, err := r.perform(ctx, action, r.e.deps.Mutator.Rollback)
	r.out.Rollback = &receipt
	if r.halted(ctx) {
		return r.ambiguous(ctx, errors.Join(err, r.markAmbiguous(ctx, action.StepKey, receipt)), true)
	}
	if !receipt.Succeeded {
		if receipt.Ambiguous {
			r.out.Ambiguous, err = true, errors.Join(ErrAmbiguous, err)
		}
		r.record(false, true, true)
		return r.escalate(ctx, err, append(slices.Clone(reasons), domain.ReasonInconclusive)...)
	}
	if !r.lease.confirm() || r.halted(ctx) {
		return r.ambiguous(ctx, r.markAmbiguous(ctx, action.StepKey, r.rollbackReceipt(receipt)), true)
	}
	if out, err, stopped := r.settleOrFail(ctx, action.StepKey, r.rollbackReceipt(receipt), true); stopped {
		return out, err
	}
	if r.halted(ctx) {
		return r.ambiguous(ctx, nil, true)
	}
	r.out.RolledBack = true
	r.record(false, true, false)
	r.e.deps.Policy.MarkTargetRolledBack(r.action.TargetRef)
	return r.out, errors.Join(err, r.transition(ctx, domain.StateRolledBack, domain.DispatchHumanTicket, reasons, r.payload()))
}

func (r *run) rollbackBound() bool {
	return r.action.RollbackKind != "" && r.action.RollbackKind != domain.RollbackNone
}

func (r *run) policyRequest(action domain.CedarAction, holdsLease bool) domain.PolicyRequest {
	return domain.PolicyRequest{
		Principal:          r.e.cfg.HubID,
		CedarAction:        action,
		ActionKind:         r.action.ActionKind,
		TargetRef:          r.action.TargetRef,
		Plane:              r.action.Plane,
		Autonomy:           r.req.Autonomy,
		Risk:               r.action.Risk,
		RollbackKind:       r.action.RollbackKind,
		RollbackBound:      r.rollbackBound(),
		HasVerifyProbe:     true,
		Whitelisted:        r.req.Whitelisted,
		HoldsLease:         holdsLease,
		EvidenceTrust:      r.req.EvidenceTrust,
		FaultActiveOnCheck: true,
		Confidence:         r.out.Incident.Confidence,
		// Only L2 verified a ticket. Otherwise an L3 request that the PEP downgrades
		// to L2 could pass on an approval nobody gave.
		HumanApproved: r.req.HumanApproved && r.req.Autonomy == domain.AutonomyL2,
	}
}

// probe takes one R0 sample, optionally transforms it via PrepareFacts, and keeps
// only authenticated facts.
func (r *run) probe(ctx context.Context) ([]domain.EvidenceFact, error) {
	ctx, cancel := context.WithTimeout(ctx, targetReadTimeout)
	defer cancel()
	res, err := r.e.deps.Adapter.Probe(ctx, r.req.ProbeRequest)
	if err != nil {
		return nil, fmt.Errorf("probe: %w", err)
	}
	if res.Truncated {
		return nil, errors.New("probe result was truncated")
	}
	facts := authenticatedFacts(res.Facts)
	if len(facts) == 0 {
		return nil, errors.New("probe returned no authenticated facts")
	}
	if r.req.PrepareFacts != nil {
		facts = authenticatedFacts(r.req.PrepareFacts(facts))
		if len(facts) == 0 {
			return nil, errors.New("probe returned no authenticated facts")
		}
	}
	return facts, nil
}

func authenticatedFacts(in []domain.EvidenceFact) []domain.EvidenceFact {
	out := make([]domain.EvidenceFact, 0, len(in))
	for _, f := range in {
		if f.SourceTrust == domain.TrustAuthenticatedProbe {
			out = append(out, f)
		}
	}
	return out
}

func (r *run) severity(facts []domain.EvidenceFact) (float64, bool) {
	mu, ok := r.req.ComputeMu(facts)
	return mu, ok && !math.IsNaN(mu) && !math.IsInf(mu, 0)
}

func (r *run) beginStep(ctx context.Context, a domain.ActionRequest, stepID string) (bool, error) {
	body, err := json.Marshal(a)
	if err != nil {
		return false, fmt.Errorf("execute: encode step request: %w", err)
	}
	ctx, cancel := durable(ctx)
	defer cancel()
	inserted, err := r.e.store.CreateRunningStep(ctx, domain.StepLedgerRecord{
		StepKey:      a.StepKey,
		IncidentID:   a.IncidentID,
		RunbookID:    a.RunbookID,
		StepID:       stepID,
		TargetRef:    a.TargetRef,
		LedgerState:  ledgerRunning,
		FencingToken: a.FencingToken,
		RequestHash:  "sha256:" + sha256Hex(string(body)),
	})
	if err != nil {
		return false, fmt.Errorf("execute: record running step: %w", err)
	}
	return inserted, nil
}

// perform runs one ledgered write and records how it ended. The returned error is
// a ledger failure only; the write's own failure is in the receipt.
func (r *run) perform(ctx context.Context, a domain.ActionRequest, write func(context.Context, domain.ActionRequest) (domain.StepReceipt, error)) (domain.StepReceipt, error) {
	writeCtx, cancel := context.WithTimeout(ctx, targetWriteTimeout)
	defer cancel()
	receipt, err := write(writeCtx, a)
	receipt.StepKey = a.StepKey
	if err != nil {
		receipt.Succeeded = false
		if receipt.Summary == "" {
			receipt.Summary = err.Error()
		}
	}
	if receipt.CompletedAt.IsZero() {
		receipt.CompletedAt = r.now()
	}
	// A lost lease outranks whatever the write reported.
	if r.lease.lost.Load() || (!receipt.Succeeded && writeCtx.Err() != nil) {
		receipt.Ambiguous = true
	}
	// An explicit rejection wrote nothing. A non-ambiguous write error is the
	// same class of refusal: compensating would be the first mutation.
	if !receipt.Ambiguous && (receipt.Rejected || (err != nil && !receipt.Succeeded)) {
		receipt.Rejected, receipt.Succeeded = true, false
	}
	state := ledgerFailed
	switch {
	case receipt.Ambiguous:
		receipt.Succeeded, receipt.Rejected = false, false
		state = ledgerAmbiguous
	case receipt.Succeeded:
		// Keep the row running until the transaction settles. FinishStep cannot
		// rewrite succeeded to ambiguous if the lease is lost later.
		return receipt, nil
	}
	return receipt, r.finishStep(ctx, a.StepKey, state, receipt)
}

func (r *run) finishStep(ctx context.Context, key, state string, receipt domain.StepReceipt) error {
	return r.e.finishStep(ctx, key, state, receipt)
}

func (r *run) whenHolds(facts []domain.EvidenceFact) bool {
	when := r.req.Runbook.Spec.When
	if len(when.All) == 0 {
		return true
	}
	return runbook.EvaluatePredicates(when, facts)
}

// recheckForward repeats every non-probabilistic PEP gate immediately before the write.
// Two durable writes sit between the first Evaluate and Mutator.Execute.
func (r *run) recheckForward(ctx context.Context) (bool, error) {
	holds := r.lease.confirm()
	if !holds || r.lease.lost.Load() {
		return false, fsm.ErrLeaseLost
	}
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	forward := domain.CedarExecuteForward
	if r.req.HalfOpenProbe {
		forward = domain.CedarExecuteHalfOpenProbe
	}
	r.out.Decision = r.e.deps.Policy.EvaluateRecheck(r.policyRequest(forward, holds))
	return !r.out.Decision.AllowExecute, nil
}

func (r *run) forwardReceipt() domain.StepReceipt {
	if r.out.Receipt != nil {
		return *r.out.Receipt
	}
	return domain.StepReceipt{StepKey: r.action.StepKey, Succeeded: true, Summary: "step already succeeded; not executed again", CompletedAt: r.now()}
}

func (r *run) rollbackReceipt(receipt domain.StepReceipt) domain.StepReceipt {
	if receipt.StepKey == "" {
		receipt.StepKey = r.action.StepKey + rollbackStepSuffix
	}
	if receipt.CompletedAt.IsZero() {
		receipt.CompletedAt = r.now()
	}
	return receipt
}

func (r *run) settleSucceeded(ctx context.Context, key string, receipt domain.StepReceipt) error {
	receipt.StepKey = key
	receipt.Succeeded, receipt.Ambiguous, receipt.Rejected = true, false, false
	if receipt.CompletedAt.IsZero() {
		receipt.CompletedAt = r.now()
	}
	body, err := json.Marshal(receipt)
	if err != nil {
		return fmt.Errorf("execute: encode receipt: %w", err)
	}
	ctx, cancel := durable(ctx)
	defer cancel()
	if err := r.e.store.FinishStepIfLeaseHeld(ctx, key, ledgerSucceeded, string(body), r.lease.key, r.lease.holder, r.lease.token); err != nil {
		return fmt.Errorf("execute: finish step as %s: %w", ledgerSucceeded, err)
	}
	return nil
}

func (r *run) settleOrFail(ctx context.Context, key string, receipt domain.StepReceipt, rolledBack bool) (Outcome, error, bool) {
	err := r.settleSucceeded(ctx, key, receipt)
	if err == nil {
		return Outcome{}, nil, false
	}
	if errors.Is(err, fsm.ErrLeaseLost) || r.halted(ctx) {
		if errors.Is(err, fsm.ErrLeaseLost) {
			r.lease.fail()
		}
		markErr := r.markAmbiguous(ctx, key, receipt)
		if !errors.Is(err, fsm.ErrLeaseLost) {
			markErr = errors.Join(err, markErr)
		}
		out, ambErr := r.ambiguous(ctx, markErr, rolledBack)
		return out, ambErr, true
	}
	r.record(false, rolledBack, true)
	out, escErr := r.escalate(ctx, err, domain.ReasonInconclusive)
	return out, escErr, true
}

func (r *run) markAmbiguous(ctx context.Context, key string, receipt domain.StepReceipt) error {
	ctx, cancel := durable(ctx)
	defer cancel()
	rec, err := r.e.store.GetStep(ctx, key)
	if err != nil {
		if errors.Is(err, fsm.ErrNotFound) {
			return nil
		}
		return fmt.Errorf("execute: load step: %w", err)
	}
	if rec.LedgerState != ledgerRunning {
		return nil
	}
	receipt.StepKey = key
	receipt.Succeeded, receipt.Ambiguous = false, true
	if receipt.Summary == "" {
		receipt.Summary = "lease lost or execution stopped with uncertain target state"
	}
	if receipt.CompletedAt.IsZero() {
		receipt.CompletedAt = r.now()
	}
	return r.finishStep(ctx, key, ledgerAmbiguous, receipt)
}

func (e *Engine) finishStep(ctx context.Context, key, state string, receipt domain.StepReceipt) error {
	receipt.StepKey = key
	body, err := json.Marshal(receipt)
	if err != nil {
		return fmt.Errorf("execute: encode receipt: %w", err)
	}
	ctx, cancel := durable(ctx)
	defer cancel()
	if err := e.store.FinishStep(ctx, key, state, string(body)); err != nil {
		return fmt.Errorf("execute: finish step as %s: %w", state, err)
	}
	return nil
}

// record feeds the per-target breaker and the per-runbook L3 lock.
func (r *run) record(succeeded, rolledBack, failed bool) {
	r.recorded = true
	r.e.deps.Policy.RecordHostOutcome(r.action.TargetRef, succeeded)
	r.e.deps.Policy.RecordRunbookOutcome(r.action.RunbookID, rolledBack, failed)
}

// halted reports that the run may no longer write: the lease is gone or ctx ended.
func (r *run) halted(ctx context.Context) bool {
	return r.lease.lost.Load() || ctx.Err() != nil
}

// ambiguous ends a run whose target state is unknown. It never rolls back: without
// the lease another holder may already be acting on the target.
func (r *run) ambiguous(ctx context.Context, cause error, rolledBack bool) (Outcome, error) {
	r.out.Ambiguous = true
	reason := domain.ReasonInconclusive
	if r.lease.lost.Load() {
		reason = domain.ReasonLockConflict
		cause = errors.Join(fsm.ErrLeaseLost, cause)
	} else if ctx.Err() != nil {
		cause = errors.Join(ctx.Err(), cause)
	}
	r.record(false, rolledBack, true)
	return r.escalate(ctx, errors.Join(ErrAmbiguous, cause), reason)
}

// abort ends a run that wrote nothing.
func (r *run) abort(ctx context.Context, cause error, reasons ...domain.ReasonCode) (Outcome, error) {
	if r.lease.lost.Load() {
		cause = errors.Join(fsm.ErrLeaseLost, cause)
		reasons = []domain.ReasonCode{domain.ReasonLockConflict}
	}
	return r.escalate(ctx, cause, reasons...)
}

// escalate hands the incident to a human and returns cause plus any write error.
func (r *run) escalate(ctx context.Context, cause error, reasons ...domain.ReasonCode) (Outcome, error) {
	if r.out.Decision.NextState == "" {
		r.out.Decision = domain.PolicyDecision{DispatchTarget: domain.DispatchHumanTicket, NextState: domain.StateEscalated, ReasonCodes: reasons}
	}
	payload := r.payload()
	if cause != nil {
		payload["error"] = cause.Error()
	}
	return r.out, errors.Join(cause, r.transition(ctx, domain.StateEscalated, domain.DispatchHumanTicket, reasons, payload))
}

func (r *run) transition(ctx context.Context, to domain.IncidentState, dispatch domain.DispatchTarget, reasons []domain.ReasonCode, payload map[string]any) error {
	ctx, cancel := durable(ctx)
	defer cancel()
	inc, err := r.e.store.Transition(ctx, r.action.IncidentID, to, r.actor, "", dispatch, reasons, "", payload)
	if err != nil {
		return fmt.Errorf("execute: transition to %s: %w", to, err)
	}
	r.out.Incident, r.out.FinalState = inc, inc.State
	return nil
}

func (r *run) payload() map[string]any {
	p := map[string]any{
		"step_key":        r.action.StepKey,
		"runbook_id":      r.action.RunbookID,
		"runbook_version": r.action.RunbookVersion,
		"action_kind":     r.action.ActionKind,
		"target_ref":      r.action.TargetRef,
		"risk":            r.action.Risk,
	}
	if r.req.TicketID != "" {
		p["ticket_id"] = r.req.TicketID
	}
	if r.out.Receipt != nil {
		p["receipt"] = r.out.Receipt
	}
	if r.out.Rollback != nil {
		p["rollback"] = r.out.Rollback
	}
	if v := r.out.Verification; v != nil {
		p["verification"] = v
		if !v.MissingData {
			p["mu_pre"], p["mu_post"] = v.MuPre, v.MuPost
		}
	}
	return p
}

func (r *run) now() time.Time { return r.e.cfg.Now().UTC() }

// durable detaches a state write from cancellation: once a run has acted, a lost
// lease or a shutdown must not stop it from recording what happened.
func durable(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), durableWriteTimeout)
}

// leaseGuard keeps one lease alive and cancels the run when it can no longer prove
// ownership. It uses the real clock because the store judges expiry by it.
type leaseGuard struct {
	store  engineStore
	ctx    context.Context // detached from the caller's cancellation
	key    string
	holder string
	token  int64
	ttl    time.Duration
	every  time.Duration
	cancel context.CancelFunc

	lost     atomic.Bool
	deadline *time.Timer // fires if no renewal lands before the lease expires
	stop     chan struct{}
	done     chan struct{}

	mu      sync.Mutex // serializes renewals and guards expires
	expires time.Time
}

func (e *Engine) guardLease(ctx context.Context, key, holder string, token int64, acquiredAt time.Time, cancel context.CancelFunc) *leaseGuard {
	g := &leaseGuard{
		store: e.store, ctx: context.WithoutCancel(ctx), key: key, holder: holder, token: token,
		ttl: e.cfg.LeaseDuration, every: e.cfg.LeaseRenewInterval, cancel: cancel,
		stop: make(chan struct{}), done: make(chan struct{}), expires: acquiredAt.Add(e.cfg.LeaseDuration),
	}
	g.deadline = time.AfterFunc(time.Until(g.expires), g.fail)
	go g.renew()
	return g
}

func (g *leaseGuard) renew() {
	defer close(g.done)
	ticker := time.NewTicker(g.every)
	defer ticker.Stop()
	for {
		select {
		case <-g.stop:
			return
		case <-ticker.C:
			if !g.confirm() {
				return
			}
		}
	}
}

// confirm renews the lease now and reports whether this run still owns it.
// Any renewal error counts as a loss; there is no retry.
func (g *leaseGuard) confirm() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.lost.Load() {
		return false
	}
	start := time.Now()
	ctx, cancel := context.WithDeadline(g.ctx, g.expires)
	defer cancel()
	if err := g.store.RenewLease(ctx, g.key, g.holder, g.token, g.ttl); err != nil {
		g.fail()
		return false
	}
	g.expires = start.Add(g.ttl)
	g.deadline.Reset(time.Until(g.expires))
	return !g.lost.Load()
}

func (g *leaseGuard) fail() {
	g.lost.Store(true)
	g.cancel()
}

// stamp writes the current fence into a request about to be sent to the target.
func (g *leaseGuard) stamp(a *domain.ActionRequest) {
	g.mu.Lock()
	defer g.mu.Unlock()
	a.FencingToken = g.token
	a.LeaseExpiresAt = g.expires.UTC()
}

func (g *leaseGuard) close() {
	close(g.stop)
	<-g.done
	g.deadline.Stop()
	if g.lost.Load() {
		return
	}
	ctx, cancel := durable(g.ctx)
	defer cancel()
	_ = g.store.ReleaseLease(ctx, g.key, g.holder, g.token) // on failure the lease simply expires
}

// ReconcileInterrupted settles steps a previous process left running and returns
// how many it settled. It never writes to a target. A converged target settles the
// step as succeeded, but its incident is still escalated: nobody watched the
// stability window. Call it at startup before recovering VERIFYING incidents,
// because a single recovery probe there would resolve them without that window.
func (e *Engine) ReconcileInterrupted(ctx context.Context) (int, error) {
	if err := e.ready(); err != nil {
		return 0, err
	}
	steps, err := e.store.ListRunningSteps(ctx)
	if err != nil {
		return 0, fmt.Errorf("execute: list running steps: %w", err)
	}
	settled := 0
	var errs []error
	for _, rec := range steps {
		ok, err := e.reconcileStep(ctx, rec)
		if ok {
			settled++
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("execute: reconcile step %s: %w", rec.StepKey, err))
		}
	}
	if err := e.closeStranded(ctx); err != nil {
		errs = append(errs, err)
	}
	return settled, errors.Join(errs...)
}

func (e *Engine) reconcileStep(ctx context.Context, rec domain.StepLedgerRecord) (bool, error) {
	if _, live := e.inflight.Load(rec.IncidentID); live {
		return false, nil
	}
	plane := e.deps.Mutator.Plane()
	key, err := domain.LeaseKey(plane, rec.TargetRef)
	if err != nil {
		return false, err
	}
	req := e.journaledRequest(ctx, rec)
	holder := e.cfg.HubID + "/" + fsm.NewID("reconcile")
	acquiredAt := time.Now()
	token, err := e.store.AcquireLease(ctx, plane, rec.TargetRef, holder, e.cfg.LeaseDuration)
	switch {
	case err == nil:
		req.FencingToken, req.LeaseExpiresAt = token, acquiredAt.Add(e.cfg.LeaseDuration).UTC()
		defer func() {
			ctx, cancel := durable(ctx)
			defer cancel()
			_ = e.store.ReleaseLease(ctx, key, holder, token) // on failure the lease simply expires
		}()
	case errors.Is(err, fsm.ErrLeaseConflict):
		held, err := e.store.GetLease(ctx, key)
		if err != nil && !errors.Is(err, fsm.ErrNotFound) {
			return false, err
		}
		if err == nil && held.WriterGeneration == e.store.WriterGeneration() {
			return false, nil // a live run of this process owns the target
		}
		// The holder died with an older writer generation. Reading the target is safe
		// without its lease, and waiting up to 90s for expiry would block startup.
	default:
		return false, err
	}

	receipt := domain.StepReceipt{Summary: "interrupted rollback; target state unknown"}
	if !strings.HasSuffix(rec.StepKey, rollbackStepSuffix) {
		readCtx, cancel := context.WithTimeout(ctx, e.cfg.LeaseDuration)
		receipt, err = e.deps.Mutator.Reconcile(readCtx, req)
		cancel()
		if ctx.Err() != nil {
			return false, ctx.Err() // stopped before an answer; leave the step for the next start
		}
		if err != nil {
			receipt.Succeeded = false
			receipt.Summary = err.Error()
		}
	}
	state, reason := ledgerSucceeded, domain.ReasonMissingVerifyProbe
	if !receipt.Succeeded || receipt.Ambiguous {
		receipt.Succeeded, receipt.Ambiguous = false, true
		state, reason = ledgerAmbiguous, domain.ReasonInconclusive
	}
	if receipt.CompletedAt.IsZero() {
		receipt.CompletedAt = e.cfg.Now().UTC()
	}
	if err := e.finishStep(ctx, rec.StepKey, state, receipt); err != nil {
		return false, err
	}
	return true, e.closeInterrupted(ctx, rec.IncidentID, domain.StateEscalated, reason, map[string]any{"step_key": rec.StepKey, "receipt": receipt})
}

// journaledRequest returns the request stored with the EXECUTING event. If the
// process died before that event, only the ledger columns are known and a real
// mutator will refuse the request, which settles the step as ambiguous.
func (e *Engine) journaledRequest(ctx context.Context, rec domain.StepLedgerRecord) domain.ActionRequest {
	events, _ := e.store.ListEvents(ctx, rec.IncidentID)
	for _, ev := range slices.Backward(events) {
		var body struct {
			Request *domain.ActionRequest `json:"request"`
		}
		if ev.ToState == domain.StateExecuting && json.Unmarshal([]byte(ev.PayloadJSON), &body) == nil &&
			body.Request != nil && body.Request.StepKey == rec.StepKey {
			return *body.Request
		}
	}
	return domain.ActionRequest{
		StepKey: rec.StepKey, IncidentID: rec.IncidentID, RunbookID: rec.RunbookID, Plane: e.deps.Mutator.Plane(),
		TargetRef: rec.TargetRef, ActionKind: domain.ActionKind(rec.StepID), HubID: e.cfg.HubID, FencingToken: rec.FencingToken,
	}
}

// closeStranded covers a crash between finishing a step and moving its incident:
// no step is running, yet nothing would ever move the incident again.
func (e *Engine) closeStranded(ctx context.Context) error {
	incidents, err := e.store.ListIncidents(ctx, true)
	if err != nil {
		return fmt.Errorf("execute: list open incidents: %w", err)
	}
	var errs []error
	for _, inc := range incidents {
		if _, live := e.inflight.Load(inc.IncidentID); live {
			continue
		}
		steps, err := e.store.ListStepsByIncident(ctx, inc.IncidentID)
		if err != nil {
			errs = append(errs, fmt.Errorf("execute: list steps of %s: %w", inc.IncidentID, err))
			continue
		}
		running := slices.ContainsFunc(steps, func(s domain.StepLedgerRecord) bool { return s.LedgerState == ledgerRunning })
		if len(steps) == 0 || running {
			continue // nothing was attempted, or a live run that reconcileStep left alone
		}
		to := domain.StateEscalated
		if slices.ContainsFunc(steps, func(s domain.StepLedgerRecord) bool {
			return s.LedgerState == ledgerSucceeded && strings.HasSuffix(s.StepKey, rollbackStepSuffix)
		}) {
			to = domain.StateRolledBack
		}
		payload := map[string]any{"error": "execution was interrupted after its last step finished"}
		if err := e.closeInterrupted(ctx, inc.IncidentID, to, domain.ReasonInconclusive, payload); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// closeInterrupted ends an incident unless it is already terminal.
func (e *Engine) closeInterrupted(ctx context.Context, id string, to domain.IncidentState, reason domain.ReasonCode, payload map[string]any) error {
	ctx, cancel := durable(ctx)
	defer cancel()
	inc, err := e.store.GetIncident(ctx, id)
	if err != nil {
		return fmt.Errorf("execute: load incident %s: %w", id, err)
	}
	if inc.State.IsTerminal() {
		return nil
	}
	if _, err := e.store.Transition(ctx, id, to, defaultActor, "", domain.DispatchHumanTicket, []domain.ReasonCode{reason}, "", payload); err != nil {
		return fmt.Errorf("execute: move interrupted incident %s to %s: %w", id, to, err)
	}
	return nil
}
