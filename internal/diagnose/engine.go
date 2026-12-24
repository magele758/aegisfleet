package diagnose

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/magele758/aegisfleet/internal/domain"
)

// Engine implements the AegisFleet hybrid diagnosis pipeline:
//   - Stage 0: deterministic rule pre-check (0 LLM tokens, authenticated_probe only).
//   - Stage 1: budget-constrained read-only SRE_AGENT_LOOP (R0 probes only, strict
//     prompt-injection isolation, closed-set action enforcement, honest abstention).
type Engine struct {
	defaults domain.RuntimeDefaults
	advisor  AdvisorClient
	nowFn    func() time.Time
}

// NewEngine constructs a hybrid diagnosis Engine using canonical runtime defaults.
// Any non-positive budget field in defaults falls back to domain.DefaultRuntimeDefaults().
func NewEngine(defaults domain.RuntimeDefaults, advisor AdvisorClient, nowFn func() time.Time) *Engine {
	defaults = normalizeRuntimeDefaults(defaults)
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &Engine{
		defaults: defaults,
		advisor:  advisor,
		nowFn:    nowFn,
	}
}

func normalizeRuntimeDefaults(defaults domain.RuntimeDefaults) domain.RuntimeDefaults {
	canon := domain.DefaultRuntimeDefaults()
	if defaults.MaxInvestigationSteps <= 0 {
		defaults.MaxInvestigationSteps = canon.MaxInvestigationSteps
	}
	if defaults.MaxInvestigationDuration <= 0 {
		defaults.MaxInvestigationDuration = canon.MaxInvestigationDuration
	}
	if defaults.MaxInvestigationInputToks <= 0 {
		defaults.MaxInvestigationInputToks = canon.MaxInvestigationInputToks
	}
	if defaults.MaxInvestigationOutputToks <= 0 {
		defaults.MaxInvestigationOutputToks = canon.MaxInvestigationOutputToks
	}
	return defaults
}

func (e *Engine) effectiveDefaults() domain.RuntimeDefaults {
	if e == nil {
		return domain.DefaultRuntimeDefaults()
	}
	return normalizeRuntimeDefaults(e.defaults)
}

func (e *Engine) nowUTC() time.Time {
	if e == nil || e.nowFn == nil {
		return time.Now().UTC()
	}
	return e.nowFn().UTC()
}

// Diagnose executes Stage 0 deterministic pre-check first; only when Stage 0 does not match,
// autonomy is at least L1, and an AdvisorClient is enabled does it run the bounded read-only
// Stage 1 SRE_AGENT_LOOP.
func (e *Engine) Diagnose(
	ctx context.Context,
	inc domain.Incident,
	bundle domain.EvidenceBundle,
	adapter domain.TargetAdapter,
	extraProbes []domain.ProbeRequest,
) (domain.Proposal, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	defaults := e.effectiveDefaults()
	startTime := e.nowUTC()
	incidentID := inc.IncidentID
	if incidentID == "" {
		incidentID = bundle.IncidentID
	}
	plane := inc.Plane
	if !plane.Valid() {
		plane = bundle.Plane
	}
	targetRef := inc.PrimaryTargetRef
	if targetRef == "" {
		targetRef = bundle.TargetRef
	}
	ceiling := effectiveAutonomyCeiling(inc.AutonomyCeiling)

	// Stage 0: deterministic rule pre-check (0 LLM tokens, authenticated_probe & !Unavailable only).
	if prop, matched := evaluateStage0(inc, bundle, startTime); matched {
		if prop.IncidentID == "" {
			prop.IncidentID = incidentID
		}
		return prop, nil
	}

	// Copy working facts & validated snapshot refs so caller's EvidenceBundle is never mutated.
	workingFacts := make([]domain.EvidenceFact, len(bundle.Facts))
	copy(workingFacts, bundle.Facts)
	snapshotRefs := collectSnapshotRefs(workingFacts, bundle.SnapshotRefs)

	// L0 (Observe only) MUST NOT invoke Stage 1 SRE_AGENT_LOOP probes or Advisor.
	if ceiling == domain.AutonomyL0 {
		return e.buildAbstainedProposal(
			incidentID,
			ceiling,
			string(domain.ReasonAutonomyTooLow),
			"Target autonomy ceiling is L0 (observe only); Stage 1 SRE_AGENT_LOOP is not dispatched.",
			snapshotRefs,
			0, 0, 0,
			nil,
		), nil
	}

	// Stage 1 requires an enabled advisor; if nil or disabled, abstain honestly with 0 LLM tokens and 0 probes.
	if e == nil || !advisorIsEnabled(e.advisor) {
		reason := abstentionReasonForEvidence(workingFacts)
		return e.buildAbstainedProposal(
			incidentID,
			ceiling,
			reason,
			"Stage 0 deterministic rules did not match and Advisor is not enabled; escalating for human triage.",
			snapshotRefs,
			0, 0, 0,
			nil,
		), nil
	}

	// Stage 1: budget-constrained read-only SRE_AGENT_LOOP.
	stepsUsed := 0
	inputTokensUsed := 0
	outputTokensUsed := 0
	disabledProbeKinds := make(map[string]bool)
	lastProbeErrSig := make(map[string]string)

	// Lock the K8s incident namespace scope from TargetRef, initial extraProbes, and
	// initial authenticated facts (recomputed once after extraProbes complete, then frozen).
	nsLock := resolveK8sNamespaceLock(plane, targetRef, bundle.TargetRef, extraProbes, workingFacts)

	// validateAdvisorProbes enforces R0, allowed probe kinds, and target/namespace scoping even when adapter == nil.
	validateAdvisorProbes := func(probes []domain.ProbeRequest) *domain.Proposal {
		allowedSet := allowedProbeKindSet(plane)
		for _, req := range probes {
			if req.Risk != domain.RiskR0 {
				p := e.buildAbstainedProposal(
					incidentID,
					ceiling,
					string(domain.ReasonRiskForbidsAuto),
					fmt.Sprintf("Rejected non-R0 NextProbe from Advisor (probe_kind=%q, risk=%q).", req.ProbeKind, req.Risk),
					snapshotRefs,
					stepsUsed, inputTokensUsed, outputTokensUsed,
					nil,
				)
				return &p
			}
			if req.ProbeKind == "" || strings.TrimSpace(req.ProbeKind) != req.ProbeKind || !allowedSet[req.ProbeKind] {
				p := e.buildAbstainedProposal(
					incidentID,
					ceiling,
					string(domain.ReasonActionNotInCatalog),
					fmt.Sprintf("Rejected unauthorized NextProbe kind %q from Advisor.", req.ProbeKind),
					snapshotRefs,
					stepsUsed, inputTokensUsed, outputTokensUsed,
					nil,
				)
				return &p
			}
			if req.TargetRef != "" && req.TargetRef != targetRef {
				p := e.buildAbstainedProposal(
					incidentID,
					ceiling,
					string(domain.ReasonNotWhitelisted),
					fmt.Sprintf("Rejected cross-target NextProbe %q (expected %q) from Advisor.", req.TargetRef, targetRef),
					snapshotRefs,
					stepsUsed, inputTokensUsed, outputTokensUsed,
					nil,
				)
				return &p
			}
			if req.Plane != "" && (!req.Plane.Valid() || (plane.Valid() && req.Plane != plane)) {
				p := e.buildAbstainedProposal(
					incidentID,
					ceiling,
					string(domain.ReasonInconclusive),
					fmt.Sprintf("Rejected cross-plane NextProbe %q (expected %q) from Advisor.", req.Plane, plane),
					snapshotRefs,
					stepsUsed, inputTokensUsed, outputTokensUsed,
					nil,
				)
				return &p
			}
			if plane == domain.PlaneK8s {
				if reqNS := incidentNamespace(req.TargetRef); reqNS != "" && (nsLock.conflict || nsLock.namespace == "" || reqNS != nsLock.namespace) {
					p := e.buildAbstainedProposal(
						incidentID,
						ceiling,
						string(domain.ReasonNotWhitelisted),
						"Rejected cross-namespace NextProbe target_ref from Advisor.",
						snapshotRefs,
						stepsUsed, inputTokensUsed, outputTokensUsed,
						nil,
					)
					return &p
				}
			}
			if msg := probeParamsViolation(plane, req.ProbeKind, req.Params, nsLock); msg != "" {
				p := e.buildAbstainedProposal(
					incidentID,
					ceiling,
					string(domain.ReasonNotWhitelisted),
					"Rejected NextProbe parameters outside the allowlist or incident namespace ("+msg+").",
					snapshotRefs,
					stepsUsed, inputTokensUsed, outputTokensUsed,
					nil,
				)
				return &p
			}
		}
		return nil
	}

	// Helper to run a slice of R0 probes under hard budget and duplicate-error protection.
	runProbes := func(probes []domain.ProbeRequest, fromAdvisor bool) (abstainProp *domain.Proposal, err error) {
		for _, req := range probes {
			if err := ctx.Err(); err != nil {
				reason := string(domain.ReasonInconclusive)
				if errors.Is(err, context.DeadlineExceeded) || e.elapsedAtOrOverLimit(defaults, startTime) {
					reason = string(domain.ReasonBudgetExhausted)
				}
				p := e.buildAbstainedProposal(
					incidentID,
					ceiling,
					reason,
					"Investigation context cancelled or deadline exceeded before completing R0 probe.",
					snapshotRefs,
					stepsUsed, inputTokensUsed, outputTokensUsed,
					nil,
				)
				return &p, err
			}
			// Hard R0-only enforcement before touching adapter.
			if req.Risk != domain.RiskR0 {
				p := e.buildAbstainedProposal(
					incidentID,
					ceiling,
					string(domain.ReasonRiskForbidsAuto),
					fmt.Sprintf("Rejected non-R0 probe request (probe_kind=%q, risk=%q) in read-only SRE_AGENT_LOOP.", req.ProbeKind, req.Risk),
					snapshotRefs,
					stepsUsed, inputTokensUsed, outputTokensUsed,
					nil,
				)
				if fromAdvisor {
					return &p, nil
				}
				return &p, fmt.Errorf("%w: probe_kind=%q risk=%q", ErrNonReadOnlyProbe, req.ProbeKind, req.Risk)
			}
			if adapter == nil {
				continue
			}
			if !req.Plane.Valid() && plane.Valid() {
				req.Plane = plane
			}
			if req.TargetRef == "" && targetRef != "" {
				req.TargetRef = targetRef
			}
			if fromAdvisor && plane == domain.PlaneK8s && isNamespacedK8sProbeKind(strings.TrimSpace(req.ProbeKind)) && nsLock.namespace != "" {
				if req.Params == nil || req.Params["namespace"] == "" {
					pinned := make(map[string]string, len(req.Params)+1)
					for k, v := range req.Params {
						pinned[k] = v
					}
					pinned["namespace"] = nsLock.namespace
					req.Params = pinned
				}
			}
			if adapter.Plane().Valid() && req.Plane.Valid() && adapter.Plane() != req.Plane {
				p := e.buildAbstainedProposal(
					incidentID,
					ceiling,
					string(domain.ReasonInconclusive),
					fmt.Sprintf("Rejected cross-plane probe request (req.plane=%q, adapter.plane=%q).", req.Plane, adapter.Plane()),
					snapshotRefs,
					stepsUsed, inputTokensUsed, outputTokensUsed,
					nil,
				)
				if fromAdvisor {
					return &p, nil
				}
				return &p, fmt.Errorf("diagnose: probe plane %q does not match adapter plane %q", req.Plane, adapter.Plane())
			}
			if disabledProbeKinds[req.ProbeKind] {
				continue
			}
			remaining := e.remainingDuration(defaults, startTime)
			if remaining <= 0 || stepsUsed >= defaults.MaxInvestigationSteps {
				p := e.buildAbstainedProposal(
					incidentID,
					ceiling,
					string(domain.ReasonBudgetExhausted),
					"Investigation budget exhausted before executing R0 probe.",
					snapshotRefs,
					stepsUsed, inputTokensUsed, outputTokensUsed,
					nil,
				)
				return &p, nil
			}

			stepsUsed++
			probeCtx, cancel := context.WithTimeout(ctx, remaining)
			res, probeErr := adapter.Probe(probeCtx, req)
			cancel()
			if probeErr != nil {
				if errors.Is(probeErr, context.DeadlineExceeded) && ctx.Err() == nil {
					p := e.buildAbstainedProposal(
						incidentID,
						ceiling,
						string(domain.ReasonBudgetExhausted),
						"Investigation duration budget exhausted during R0 probe.",
						snapshotRefs,
						stepsUsed, inputTokensUsed, outputTokensUsed,
						nil,
					)
					return &p, nil
				}
				sig := req.ProbeKind + ":" + probeErr.Error()
				if lastProbeErrSig[req.ProbeKind] == sig {
					disabledProbeKinds[req.ProbeKind] = true
				} else {
					lastProbeErrSig[req.ProbeKind] = sig
				}
				if e.elapsedExceeded(defaults, startTime) {
					p := e.buildAbstainedProposal(
						incidentID,
						ceiling,
						string(domain.ReasonBudgetExhausted),
						"Investigation duration budget exhausted during R0 probe.",
						snapshotRefs,
						stepsUsed, inputTokensUsed, outputTokensUsed,
						nil,
					)
					return &p, nil
				}
				continue
			}
			delete(lastProbeErrSig, req.ProbeKind)

			if len(res.RawSnapshot) > 0 {
				sum := sha256.Sum256(res.RawSnapshot)
				snapshotRefs = appendUniqueString(snapshotRefs, "sha256:"+hex.EncodeToString(sum[:]))
			}
			if len(res.Facts) > 0 {
				workingFacts = append(workingFacts, res.Facts...)
				snapshotRefs = collectSnapshotRefs(workingFacts, snapshotRefs)
			}
			if e.elapsedExceeded(defaults, startTime) {
				p := e.buildAbstainedProposal(
					incidentID,
					ceiling,
					string(domain.ReasonBudgetExhausted),
					"Investigation duration budget exceeded after R0 probe.",
					snapshotRefs,
					stepsUsed, inputTokensUsed, outputTokensUsed,
					nil,
				)
				return &p, nil
			}
		}
		return nil, nil
	}

	// Execute caller-provided extra R0 probes first, then freeze the incident namespace scope.
	if len(extraProbes) > 0 {
		if prop, err := runProbes(extraProbes, false); prop != nil {
			return *prop, err
		}
		if plane == domain.PlaneK8s {
			nsLock = resolveK8sNamespaceLock(plane, targetRef, bundle.TargetRef, extraProbes, workingFacts)
		}
	}

	// Honest abstention when there is no usable authenticated_probe evidence at all.
	if !hasUsableAuthenticatedEvidence(workingFacts) {
		reason := abstentionReasonForEvidence(workingFacts)
		summary := "No authenticated_probe observation is available; abstaining to avoid empty-observation hallucination."
		if reason == string(domain.ReasonUntrustedEvidence) {
			summary = "Only untrusted evidence is available (zero authenticated_probe facts); abstaining and escalating to human triage."
		}
		return e.buildAbstainedProposal(
			incidentID,
			ceiling,
			reason,
			summary,
			snapshotRefs,
			stepsUsed, inputTokensUsed, outputTokensUsed,
			nil,
		), nil
	}

	// Bounded read-only Advisor loop.
	for {
		if err := ctx.Err(); err != nil {
			reason := string(domain.ReasonInconclusive)
			if errors.Is(err, context.DeadlineExceeded) || e.elapsedAtOrOverLimit(defaults, startTime) {
				reason = string(domain.ReasonBudgetExhausted)
			}
			return e.buildAbstainedProposal(
				incidentID,
				ceiling,
				reason,
				"Investigation cancelled or timed out before Advisor step.",
				snapshotRefs,
				stepsUsed, inputTokensUsed, outputTokensUsed,
				nil,
			), err
		}

		// Hard budget checks BEFORE invoking Advisor.
		if e.budgetExceededBeforeStep(defaults, startTime, stepsUsed, inputTokensUsed, outputTokensUsed) {
			return e.buildAbstainedProposal(
				incidentID,
				ceiling,
				string(domain.ReasonBudgetExhausted),
				fmt.Sprintf(
					"Investigation hard budget exhausted (steps=%d/%d, elapsed=%s/%s, input_tokens=%d/%d, output_tokens=%d/%d).",
					stepsUsed, defaults.MaxInvestigationSteps,
					e.nowUTC().Sub(startTime).Truncate(time.Millisecond), defaults.MaxInvestigationDuration,
					inputTokensUsed, defaults.MaxInvestigationInputToks,
					outputTokensUsed, defaults.MaxInvestigationOutputToks,
				),
				snapshotRefs,
				stepsUsed, inputTokensUsed, outputTokensUsed,
				nil,
			), nil
		}

		// Prompt-injection isolation: only pass sanitized structured authenticated_probe facts + validated snapshot_refs pointers.
		sanitizedFacts, refs := SanitizeFactsForAdvisor(workingFacts, snapshotRefs)
		snapshotRefs = refs
		if !hasUsableAuthenticatedEvidence(sanitizedFacts) {
			return e.buildAbstainedProposal(
				incidentID,
				ceiling,
				abstentionReasonForEvidence(workingFacts),
				"No structured authenticated_probe facts remain after prompt-injection isolation; abstaining.",
				snapshotRefs,
				stepsUsed, inputTokensUsed, outputTokensUsed,
				nil,
			), nil
		}

		// Snapshot sanitized FactIDs before invoking Advisor so a custom AdvisorClient
		// mutating input.Facts cannot tamper with the post-sanitization FactID set.
		sanitizedFactIDs := make(map[string]struct{}, len(sanitizedFacts))
		for _, f := range sanitizedFacts {
			id := strings.TrimSpace(f.FactID)
			if id != "" {
				sanitizedFactIDs[id] = struct{}{}
			}
		}
		promptFacts := make([]domain.EvidenceFact, len(sanitizedFacts))
		copy(promptFacts, sanitizedFacts)

		stepsUsed++
		input := AdvisorInput{
			IncidentID:        incidentID,
			Plane:             plane,
			TargetRef:         targetRef,
			AutonomyCeiling:   ceiling,
			Step:              stepsUsed,
			MaxSteps:          defaults.MaxInvestigationSteps,
			Facts:             promptFacts,
			SnapshotRefs:      cloneStrings(snapshotRefs),
			TruncatedKeys:     sanitizeIdentifierList(bundle.TruncatedKeys),
			AllowedActions:    closedForwardActionCatalog(),
			AllowedProbeKinds: allowedProbeKindsForPlane(plane, disabledProbeKinds),
		}

		remaining := e.remainingDuration(defaults, startTime)
		if remaining <= 0 {
			return e.buildAbstainedProposal(
				incidentID,
				ceiling,
				string(domain.ReasonBudgetExhausted),
				"Investigation duration budget exhausted before Advisor call.",
				snapshotRefs,
				stepsUsed, inputTokensUsed, outputTokensUsed,
				nil,
			), nil
		}
		callCtx, cancel := context.WithTimeout(ctx, remaining)
		out, err := e.advisor.Propose(callCtx, input)
		cancel()

		// Always account for reported tokens even if the Advisor returned invalid JSON.
		inputTokensUsed = addTokensSaturating(inputTokensUsed, out.InputTokens)
		outputTokensUsed = addTokensSaturating(outputTokensUsed, out.OutputTokens)

		if err != nil {
			if errors.Is(err, ErrAdvisorDisabled) {
				return e.buildAbstainedProposal(
					incidentID,
					ceiling,
					string(domain.ReasonInconclusive),
					"Advisor is disabled; escalating to human triage with zero LLM tokens.",
					snapshotRefs,
					0, 0, 0,
					nil,
				), nil
			}
			if errors.Is(err, context.DeadlineExceeded) || e.elapsedExceeded(defaults, startTime) {
				return e.buildAbstainedProposal(
					incidentID,
					ceiling,
					string(domain.ReasonBudgetExhausted),
					"Investigation duration budget exceeded while awaiting Advisor response.",
					snapshotRefs,
					stepsUsed, inputTokensUsed, outputTokensUsed,
					nil,
				), nil
			}
			if errors.Is(err, ErrInvalidAdvisorJSON) {
				return e.buildAbstainedProposal(
					incidentID,
					ceiling,
					string(domain.ReasonInconclusive),
					"Advisor returned invalid JSON schema; discarding proposal and escalating to human triage.",
					snapshotRefs,
					stepsUsed, inputTokensUsed, outputTokensUsed,
					nil,
				), nil
			}
			return e.buildAbstainedProposal(
				incidentID,
				ceiling,
				string(domain.ReasonInconclusive),
				"Advisor invocation failed; escalating to human triage.",
				snapshotRefs,
				stepsUsed, inputTokensUsed, outputTokensUsed,
				nil,
			), err
		}

		// Hard budget checks IMMEDIATELY AFTER Advisor response: discard over-budget proposals.
		if e.budgetExceededAfterStep(defaults, startTime, stepsUsed, inputTokensUsed, outputTokensUsed) {
			return e.buildAbstainedProposal(
				incidentID,
				ceiling,
				string(domain.ReasonBudgetExhausted),
				fmt.Sprintf(
					"Investigation hard budget exceeded after Advisor step (steps=%d/%d, elapsed=%s/%s, input_tokens=%d/%d, output_tokens=%d/%d); discarding proposal.",
					stepsUsed, defaults.MaxInvestigationSteps,
					e.nowUTC().Sub(startTime).Truncate(time.Millisecond), defaults.MaxInvestigationDuration,
					inputTokensUsed, defaults.MaxInvestigationInputToks,
					outputTokensUsed, defaults.MaxInvestigationOutputToks,
				),
				snapshotRefs,
				stepsUsed, inputTokensUsed, outputTokensUsed,
				nil,
			), nil
		}

		// Validate Advisor NextProbes unconditionally (even when adapter == nil or out.Inconclusive == true)
		// to block R1+/disallowed/cross-namespace probes before trusting any part of the output.
		if len(out.NextProbes) > 0 {
			if out.RecommendedAction != "" && !out.RecommendedAction.InClosedCatalog() {
				return e.buildAbstainedProposal(
					incidentID,
					ceiling,
					string(domain.ReasonActionNotInCatalog),
					fmt.Sprintf("Advisor proposed illegal action %q outside closed catalog; rejected and escalated.", out.RecommendedAction),
					snapshotRefs,
					stepsUsed, inputTokensUsed, outputTokensUsed,
					nil,
				), nil
			}
			if prop := validateAdvisorProbes(out.NextProbes); prop != nil {
				return *prop, nil
			}
			// Before executing any NextProbes or continuing the loop, validate any hypotheses
			// returned in this intermediate round so duplicates, unknown EvidenceIDs, or
			// non-empty EvidenceIDs on empty_observation immediately fail closed.
			if len(out.Hypotheses) > 0 {
				if msg := validateIntermediateHypotheses(out.Hypotheses, sanitizedFactIDs); msg != "" {
					return e.buildAbstainedProposal(
						incidentID,
						ceiling,
						string(domain.ReasonInconclusive),
						msg,
						snapshotRefs,
						stepsUsed, inputTokensUsed, outputTokensUsed,
						nil,
					), nil
				}
			}
			if !out.Inconclusive && adapter != nil {
				// If budget is already saturated so another Advisor round cannot run, stop with BUDGET_EXHAUSTED.
				if e.budgetExceededBeforeStep(defaults, startTime, stepsUsed, inputTokensUsed, outputTokensUsed) {
					return e.buildAbstainedProposal(
						incidentID,
						ceiling,
						string(domain.ReasonBudgetExhausted),
						"Investigation budget exhausted before executing follow-up Advisor R0 probes.",
						snapshotRefs,
						stepsUsed, inputTokensUsed, outputTokensUsed,
						nil,
					), nil
				}
				if prop, probeErr := runProbes(out.NextProbes, true); prop != nil {
					return *prop, probeErr
				}
				continue
			}
		}

		// Finalize and strictly validate the Advisor output into a safe domain.Proposal.
		return e.validateAndBuildAdvisorProposal(
			inc,
			bundle,
			workingFacts,
			sanitizedFactIDs,
			incidentID,
			plane,
			ceiling,
			out,
			snapshotRefs,
			stepsUsed,
			inputTokensUsed,
			outputTokensUsed,
		), nil
	}
}

func (e *Engine) remainingDuration(defaults domain.RuntimeDefaults, startTime time.Time) time.Duration {
	return defaults.MaxInvestigationDuration - e.nowUTC().Sub(startTime)
}

func (e *Engine) elapsedAtOrOverLimit(defaults domain.RuntimeDefaults, startTime time.Time) bool {
	return e.nowUTC().Sub(startTime) >= defaults.MaxInvestigationDuration
}

func (e *Engine) elapsedExceeded(defaults domain.RuntimeDefaults, startTime time.Time) bool {
	return e.nowUTC().Sub(startTime) > defaults.MaxInvestigationDuration
}

func (e *Engine) budgetExceededBeforeStep(defaults domain.RuntimeDefaults, startTime time.Time, steps, inToks, outToks int) bool {
	if e.nowUTC().Sub(startTime) >= defaults.MaxInvestigationDuration {
		return true
	}
	if steps >= defaults.MaxInvestigationSteps {
		return true
	}
	if inToks >= defaults.MaxInvestigationInputToks {
		return true
	}
	if outToks >= defaults.MaxInvestigationOutputToks {
		return true
	}
	return false
}

func (e *Engine) budgetExceededAfterStep(defaults domain.RuntimeDefaults, startTime time.Time, steps, inToks, outToks int) bool {
	if e.nowUTC().Sub(startTime) > defaults.MaxInvestigationDuration {
		return true
	}
	if steps > defaults.MaxInvestigationSteps {
		return true
	}
	if inToks > defaults.MaxInvestigationInputToks {
		return true
	}
	if outToks > defaults.MaxInvestigationOutputToks {
		return true
	}
	return false
}

type actionPolicyMeta struct {
	minRisk           domain.RiskTier
	plane             domain.Plane // "" means both planes
	forceRollbackNone bool
}

var forwardActionMeta = map[domain.ActionKind]actionPolicyMeta{
	domain.ActionQueryReadonly:            {minRisk: domain.RiskR0, plane: "", forceRollbackNone: true},
	domain.ActionReclaimAllowlistedFiles:  {minRisk: domain.RiskR1, plane: domain.PlaneHost, forceRollbackNone: true},
	domain.ActionRestartAllowlistedUnit:   {minRisk: domain.RiskR1, plane: domain.PlaneHost},
	domain.ActionRestartAllowlistedDocker: {minRisk: domain.RiskR1, plane: domain.PlaneHost},
	domain.ActionReconcileTunnel:          {minRisk: domain.RiskR1, plane: domain.PlaneHost},
	domain.ActionRecycleProcess:           {minRisk: domain.RiskR2, plane: domain.PlaneHost},
	domain.ActionEvictPodOnce:             {minRisk: domain.RiskR2, plane: domain.PlaneK8s, forceRollbackNone: true},
	domain.ActionScaleWorkload:            {minRisk: domain.RiskR2, plane: domain.PlaneK8s},
	domain.ActionRolloutUndo:              {minRisk: domain.RiskR2, plane: domain.PlaneK8s},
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

func maxRiskTier(a, b domain.RiskTier) domain.RiskTier {
	if riskRank(b) > riskRank(a) {
		return b
	}
	return a
}

func (e *Engine) validateAndBuildAdvisorProposal(
	inc domain.Incident,
	bundle domain.EvidenceBundle,
	workingFacts []domain.EvidenceFact,
	sanitizedFactIDs map[string]struct{},
	incidentID string,
	plane domain.Plane,
	ceiling domain.AutonomyLevel,
	out AdvisorOutput,
	snapshotRefs []string,
	stepsUsed, inputTokensUsed, outputTokensUsed int,
) domain.Proposal {
	// 1. Closed-set action validation: reject any action outside domain.ActionKind closed catalog
	// (e.g. "Shell", "DeletePodOnce", "TailscaleAclApply", rollback ops used as forward actions).
	if out.RecommendedAction != "" && !out.RecommendedAction.InClosedCatalog() {
		return e.buildAbstainedProposal(
			incidentID,
			ceiling,
			string(domain.ReasonActionNotInCatalog),
			fmt.Sprintf("Advisor recommended action %q is outside closed forward action catalog; proposal rejected.", out.RecommendedAction),
			snapshotRefs,
			stepsUsed, inputTokensUsed, outputTokensUsed,
			nil,
		)
	}

	// 2. Closed-set rollback kind validation.
	rollback := out.RollbackKind
	if rollback == "" {
		rollback = domain.RollbackNone
	}
	if !rollback.InClosedCatalog() {
		return e.buildAbstainedProposal(
			incidentID,
			ceiling,
			string(domain.ReasonActionNotInCatalog),
			fmt.Sprintf("Advisor recommended rollback_kind %q is outside closed rollback catalog; proposal rejected.", rollback),
			snapshotRefs,
			stepsUsed, inputTokensUsed, outputTokensUsed,
			nil,
		)
	}

	// 3. Respect explicit Advisor abstention cleanly, still validating every cited EvidenceID
	//    against the round's sanitized FactID set, enforcing empty EvidenceIDs on empty_observation,
	//    and rejecting duplicate hypotheses/IDs.
	if out.Inconclusive {
		if msg := hypothesisEvidenceViolation(out.Hypotheses, sanitizedFactIDs); msg != "" {
			return e.buildAbstainedProposal(
				incidentID,
				ceiling,
				string(domain.ReasonInconclusive),
				msg,
				snapshotRefs,
				stepsUsed, inputTokensUsed, outputTokensUsed,
				nil,
			)
		}
		if hasDuplicateHypothesisIDs(out.Hypotheses) || hasDuplicateHypotheses(out.Hypotheses) {
			return e.buildAbstainedProposal(
				incidentID,
				ceiling,
				string(domain.ReasonInconclusive),
				"Advisor abstention hypotheses contain duplicates after normalizing statement and component; proposal rejected.",
				snapshotRefs,
				stepsUsed, inputTokensUsed, outputTokensUsed,
				nil,
			)
		}
		reason := sanitizeReasonCode(out.AbstainReason)
		summary := strings.TrimSpace(out.Summary)
		if summary == "" {
			summary = "Advisor abstained due to insufficient or conflicting evidence."
		}
		return e.buildAbstainedProposal(
			incidentID,
			ceiling,
			reason,
			summary,
			snapshotRefs,
			stepsUsed, inputTokensUsed, outputTokensUsed,
			normalizeAbstainedHypotheses(out.Hypotheses),
		)
	}

	// 4. Mandatory >= 2 distinct competing hypotheses with explicit valid observation_quality,
	//    strictly empty EvidenceIDs on empty_observation, and every cited EvidenceID verified
	//    against sanitizedFactIDs.
	if len(out.Hypotheses) < 2 {
		return e.buildAbstainedProposal(
			incidentID,
			ceiling,
			string(domain.ReasonInconclusive),
			fmt.Sprintf("Advisor returned only %d hypothesis; at least 2 competing hypotheses are required.", len(out.Hypotheses)),
			snapshotRefs,
			stepsUsed, inputTokensUsed, outputTokensUsed,
			nil,
		)
	}

	if hasDuplicateHypothesisIDs(out.Hypotheses) {
		return e.buildAbstainedProposal(
			incidentID,
			ceiling,
			string(domain.ReasonInconclusive),
			"Advisor hypotheses contain duplicates (repeated hypothesis ID); all hypotheses must be distinct.",
			snapshotRefs,
			stepsUsed, inputTokensUsed, outputTokensUsed,
			nil,
		)
	}

	usedIDs := collectExplicitHypothesisIDs(out.Hypotheses)
	nextAutoID := 1
	hypotheses := make([]domain.Hypothesis, len(out.Hypotheses))
	confirmedOpenCount := 0
	confirmedTotalCount := 0
	negativeCount := 0
	for i, h := range out.Hypotheses {
		if normalizeHypothesisText(h.Statement) == "" {
			return e.buildAbstainedProposal(
				incidentID,
				ceiling,
				string(domain.ReasonInconclusive),
				"Advisor returned a hypothesis with an empty statement; proposal rejected.",
				snapshotRefs,
				stepsUsed, inputTokensUsed, outputTokensUsed,
				nil,
			)
		}
		if !isValidObservationQuality(h.ObservationQuality) {
			return e.buildAbstainedProposal(
				incidentID,
				ceiling,
				string(domain.ReasonInconclusive),
				fmt.Sprintf("Advisor hypothesis %d has invalid observation_quality %q; must be confirmed, negative_evidence, or empty_observation.", i+1, h.ObservationQuality),
				snapshotRefs,
				stepsUsed, inputTokensUsed, outputTokensUsed,
				nil,
			)
		}
		if h.ObservationQuality == ObsQualityEmptyObservation && len(h.EvidenceIDs) > 0 {
			return e.buildAbstainedProposal(
				incidentID,
				ceiling,
				string(domain.ReasonInconclusive),
				"Advisor hypothesis with empty_observation must have empty EvidenceIDs; proposal rejected.",
				snapshotRefs,
				stepsUsed, inputTokensUsed, outputTokensUsed,
				nil,
			)
		}
		for _, id := range h.EvidenceIDs {
			if _, ok := sanitizedFactIDs[strings.TrimSpace(id)]; !ok {
				return e.buildAbstainedProposal(
					incidentID,
					ceiling,
					string(domain.ReasonInconclusive),
					"Advisor hypothesis cited an EvidenceID that is not in the sanitized fact set; proposal rejected.",
					snapshotRefs,
					stepsUsed, inputTokensUsed, outputTokensUsed,
					nil,
				)
			}
		}
		h.ID = strings.TrimSpace(h.ID)
		if h.ID == "" {
			h.ID, nextAutoID = allocateHypothesisID(usedIDs, nextAutoID)
		}
		if h.Status == "" {
			h.Status = "open"
		} else if h.Status != "open" && h.Status != "rejected" {
			return e.buildAbstainedProposal(
				incidentID,
				ceiling,
				string(domain.ReasonInconclusive),
				fmt.Sprintf("Advisor hypothesis %q has invalid status %q.", h.ID, h.Status),
				snapshotRefs,
				stepsUsed, inputTokensUsed, outputTokensUsed,
				nil,
			)
		}
		if math.IsNaN(h.Confidence) || math.IsInf(h.Confidence, 0) || h.Confidence < 0 || h.Confidence > 1 {
			return e.buildAbstainedProposal(
				incidentID,
				ceiling,
				string(domain.ReasonInconclusive),
				fmt.Sprintf("Advisor hypothesis %q has out-of-range confidence %v.", h.ID, h.Confidence),
				snapshotRefs,
				stepsUsed, inputTokensUsed, outputTokensUsed,
				nil,
			)
		}
		h.EvidenceIDs = normalizeEvidenceIDs(h.EvidenceIDs)
		switch h.ObservationQuality {
		case ObsQualityConfirmed:
			confirmedTotalCount++
			if h.Status == "open" {
				confirmedOpenCount++
			}
		case ObsQualityNegativeEvidence:
			negativeCount++
		}
		hypotheses[i] = h
	}

	if hasDuplicateHypotheses(hypotheses) {
		return e.buildAbstainedProposal(
			incidentID,
			ceiling,
			string(domain.ReasonInconclusive),
			"Advisor hypotheses contain duplicates after normalizing statement and component; all hypotheses must be distinct.",
			snapshotRefs,
			stepsUsed, inputTokensUsed, outputTokensUsed,
			nil,
		)
	}

	// 5. Empty observation guard: if every hypothesis is empty_observation, honestly abstain.
	if confirmedTotalCount == 0 && negativeCount == 0 {
		return e.buildAbstainedProposal(
			incidentID,
			ceiling,
			string(domain.ReasonEmptyObservation),
			"All Advisor hypotheses report empty_observation; abstaining rather than fabricating a root cause.",
			snapshotRefs,
			stepsUsed, inputTokensUsed, outputTokensUsed,
			hypotheses,
		)
	}

	// If no open confirmed observation exists, forbid proposing any mutating action.
	if confirmedOpenCount == 0 && out.RecommendedAction != "" && out.RecommendedAction != domain.ActionQueryReadonly {
		return e.buildAbstainedProposal(
			incidentID,
			ceiling,
			string(domain.ReasonEmptyObservation),
			"Cannot recommend a mutating action without at least one open confirmed observation; abstaining.",
			snapshotRefs,
			stepsUsed, inputTokensUsed, outputTokensUsed,
			hypotheses,
		)
	}

	// 6. Enforce catalog-owned action plane, minimum risk, rollback invariants, control-plane-hub R3,
	//    autonomy ceiling, and read-only Phase 0 K8s boundaries. (LLM NEVER downgrades risk!)
	action := out.RecommendedAction
	if action == "" {
		action = domain.ActionQueryReadonly
	}
	meta, metaOK := forwardActionMeta[action]
	if !metaOK {
		return e.buildAbstainedProposal(
			incidentID,
			ceiling,
			string(domain.ReasonActionNotInCatalog),
			fmt.Sprintf("Action %q has no catalog policy metadata; proposal rejected.", action),
			snapshotRefs,
			stepsUsed, inputTokensUsed, outputTokensUsed,
			nil,
		)
	}
	if plane.Valid() && meta.plane != "" && meta.plane != plane {
		return e.buildAbstainedProposal(
			incidentID,
			ceiling,
			string(domain.ReasonActionNotInCatalog),
			fmt.Sprintf("Advisor recommended cross-plane action %q (requires plane=%q, incident plane=%q); proposal rejected.", action, meta.plane, plane),
			snapshotRefs,
			stepsUsed, inputTokensUsed, outputTokensUsed,
			nil,
		)
	}

	risk := out.RecommendedRisk
	if risk == "" {
		risk = meta.minRisk
	} else if !risk.Valid() {
		return e.buildAbstainedProposal(
			incidentID,
			ceiling,
			string(domain.ReasonInconclusive),
			fmt.Sprintf("Advisor returned invalid recommended_risk %q.", risk),
			snapshotRefs,
			stepsUsed, inputTokensUsed, outputTokensUsed,
			nil,
		)
	}
	// Never trust LLM risk self-declaration below catalog minimum risk.
	risk = maxRiskTier(risk, meta.minRisk)

	if meta.forceRollbackNone {
		rollback = domain.RollbackNone
	}

	// Control-plane-hub boundary: any mutating action on control-plane-hub is elevated to R3.
	factIdx := newFactIndex(workingFacts)
	if isHub, _ := isControlPlaneHub(inc, bundle, factIdx); isHub && action != domain.ActionQueryReadonly {
		risk = domain.RiskR3
	}

	level := out.RecommendedLevel
	if level == "" {
		level = capAutonomyLevel(domain.AutonomyL1, ceiling)
	} else if !level.Valid() {
		return e.buildAbstainedProposal(
			incidentID,
			ceiling,
			string(domain.ReasonInconclusive),
			fmt.Sprintf("Advisor returned invalid recommended_level %q.", level),
			snapshotRefs,
			stepsUsed, inputTokensUsed, outputTokensUsed,
			nil,
		)
	}
	// Never exceed incident autonomy ceiling.
	level = capAutonomyLevel(level, ceiling)
	// R3, R2, and uncompensated actions (rollback.kind: None) are strictly capped at L2 (never L3).
	if risk == domain.RiskR3 || risk == domain.RiskR2 || rollback == domain.RollbackNone {
		if level.Rank() > domain.AutonomyL2.Rank() {
			level = domain.AutonomyL2
		}
	}
	// Phase 0 Kubernetes read-only guard: never propose autonomous cluster writes under L1 ceiling.
	if plane == domain.PlaneK8s && ceiling.Rank() <= domain.AutonomyL1.Rank() && action != domain.ActionQueryReadonly {
		action = domain.ActionQueryReadonly
		risk = domain.RiskR0
		rollback = domain.RollbackNone
		level = ceiling
	}

	// Validate dispatch target if provided; LLM Advisor can NEVER route directly to RUNBOOK_AUTO
	// (RUNBOOK_AUTO requires 0-token deterministic predicates) and always concludes to HUMAN_TICKET.
	if out.DispatchTarget != "" && !out.DispatchTarget.Valid() {
		return e.buildAbstainedProposal(
			incidentID,
			ceiling,
			string(domain.ReasonInconclusive),
			fmt.Sprintf("Advisor returned invalid dispatch_target %q.", out.DispatchTarget),
			snapshotRefs,
			stepsUsed, inputTokensUsed, outputTokensUsed,
			nil,
		)
	}
	dispatch := domain.DispatchHumanTicket

	summary := strings.TrimSpace(out.Summary)
	if summary == "" {
		summary = "Bounded read-only Advisor investigation completed; escalating structured hypotheses for human decision."
	}

	return domain.Proposal{
		ProposalID:        newProposalID(),
		IncidentID:        incidentID,
		Summary:           summary,
		Hypotheses:        hypotheses,
		Inconclusive:      false,
		RecommendedAction: action,
		RecommendedRisk:   risk,
		RecommendedLevel:  level,
		DispatchTarget:    dispatch,
		RunbookID:         out.RunbookID,
		RollbackKind:      rollback,
		DryRunSummary:     out.DryRunSummary,
		PostCheckPlan:     out.PostCheckPlan,
		EvidenceHashes:    cloneStrings(snapshotRefs),
		DiagnoserMode:     ModeAdvisorLoop,
		StepsUsed:         stepsUsed,
		InputTokensUsed:   inputTokensUsed,
		OutputTokensUsed:  outputTokensUsed,
		CreatedAt:         e.nowUTC(),
	}
}

func (e *Engine) buildAbstainedProposal(
	incidentID string,
	ceiling domain.AutonomyLevel,
	abstainReason string,
	summary string,
	snapshotRefs []string,
	stepsUsed, inputTokensUsed, outputTokensUsed int,
	hypotheses []domain.Hypothesis,
) domain.Proposal {
	if len(hypotheses) < 2 {
		hypotheses = []domain.Hypothesis{
			{
				ID:                 "h1",
				Statement:          "Insufficient authenticated probe evidence or investigation stopped by guardrail; root cause cannot be confirmed.",
				Component:          "unknown",
				Confidence:         0,
				EvidenceIDs:        []string{},
				ObservationQuality: ObsQualityEmptyObservation,
				Status:             "open",
				CounterCheck:       "Collect fresh R0 authenticated probes and inspect raw snapshots via snapshot_refs.",
			},
			{
				ID:                 "h2",
				Statement:          "Transient anomaly or upstream dependency fault outside current observation scope.",
				Component:          "external_dependency",
				Confidence:         0,
				EvidenceIDs:        []string{},
				ObservationQuality: ObsQualityEmptyObservation,
				Status:             "open",
				CounterCheck:       "Verify service health probes and recent change records before taking any mutating action.",
			},
		}
	}

	return domain.Proposal{
		ProposalID:        newProposalID(),
		IncidentID:        incidentID,
		Summary:           summary,
		Hypotheses:        hypotheses,
		Inconclusive:      true,
		AbstainReason:     abstainReason,
		RecommendedAction: "",
		RecommendedRisk:   domain.RiskR0,
		RecommendedLevel:  capAutonomyLevel(domain.AutonomyL1, ceiling),
		DispatchTarget:    domain.DispatchHumanTicket,
		RollbackKind:      domain.RollbackNone,
		EvidenceHashes:    cloneStrings(snapshotRefs),
		DiagnoserMode:     ModeAbstained,
		StepsUsed:         stepsUsed,
		InputTokensUsed:   inputTokensUsed,
		OutputTokensUsed:  outputTokensUsed,
		CreatedAt:         e.nowUTC(),
	}
}

func normalizeAbstainedHypotheses(in []domain.Hypothesis) []domain.Hypothesis {
	if len(in) == 0 {
		return nil
	}
	usedIDs := collectExplicitHypothesisIDs(in)
	nextAutoID := 1
	out := make([]domain.Hypothesis, 0, len(in))
	for _, h := range in {
		if normalizeHypothesisText(h.Statement) == "" {
			continue
		}
		h.ID = strings.TrimSpace(h.ID)
		if h.ID == "" {
			h.ID, nextAutoID = allocateHypothesisID(usedIDs, nextAutoID)
		}
		if !isValidObservationQuality(h.ObservationQuality) {
			h.ObservationQuality = ObsQualityEmptyObservation
		}
		if h.Status != "open" && h.Status != "rejected" {
			h.Status = "open"
		}
		if math.IsNaN(h.Confidence) || math.IsInf(h.Confidence, 0) || h.Confidence < 0 {
			h.Confidence = 0
		} else if h.Confidence > 1 {
			h.Confidence = 1
		}
		if h.ObservationQuality == ObsQualityEmptyObservation {
			h.EvidenceIDs = []string{}
		} else {
			h.EvidenceIDs = normalizeEvidenceIDs(h.EvidenceIDs)
		}
		out = append(out, h)
	}
	return out
}

func normalizeEvidenceIDs(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, id := range in {
		trimmed := strings.TrimSpace(id)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func collectExplicitHypothesisIDs(hyps []domain.Hypothesis) map[string]struct{} {
	used := make(map[string]struct{}, len(hyps))
	for _, h := range hyps {
		if id := strings.TrimSpace(h.ID); id != "" {
			used[id] = struct{}{}
		}
	}
	return used
}

func allocateHypothesisID(used map[string]struct{}, start int) (string, int) {
	n := start
	for {
		cand := fmt.Sprintf("h%d", n)
		n++
		if _, exists := used[cand]; !exists {
			used[cand] = struct{}{}
			return cand, n
		}
	}
}

func hasDuplicateHypothesisIDs(hyps []domain.Hypothesis) bool {
	seen := make(map[string]struct{}, len(hyps))
	for _, h := range hyps {
		id := strings.TrimSpace(h.ID)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			return true
		}
		seen[id] = struct{}{}
	}
	return false
}

func hypothesisEvidenceViolation(hyps []domain.Hypothesis, sanitizedFactIDs map[string]struct{}) string {
	for _, h := range hyps {
		if h.ObservationQuality == ObsQualityEmptyObservation || !isValidObservationQuality(h.ObservationQuality) {
			if len(h.EvidenceIDs) > 0 {
				return "Advisor hypothesis with empty_observation must have empty EvidenceIDs; proposal rejected."
			}
			continue
		}
		for _, id := range h.EvidenceIDs {
			if _, ok := sanitizedFactIDs[strings.TrimSpace(id)]; !ok {
				return "Advisor hypothesis cited an EvidenceID that is not in the sanitized fact set; proposal rejected."
			}
		}
	}
	return ""
}

func allHypothesisEvidenceIDsKnown(hyps []domain.Hypothesis, sanitizedFactIDs map[string]struct{}) bool {
	return hypothesisEvidenceViolation(hyps, sanitizedFactIDs) == ""
}

func validateIntermediateHypotheses(hyps []domain.Hypothesis, sanitizedFactIDs map[string]struct{}) string {
	if hasDuplicateHypothesisIDs(hyps) {
		return "Advisor intermediate hypotheses contain duplicates (repeated hypothesis ID); proposal rejected without executing NextProbes."
	}
	for i, h := range hyps {
		if normalizeHypothesisText(h.Statement) == "" {
			return "Advisor intermediate hypothesis has an empty statement; proposal rejected without executing NextProbes."
		}
		if h.ObservationQuality != "" && !isValidObservationQuality(h.ObservationQuality) {
			return fmt.Sprintf("Advisor intermediate hypothesis %d has invalid observation_quality %q; proposal rejected without executing NextProbes.", i+1, h.ObservationQuality)
		}
		if h.Status != "" && h.Status != "open" && h.Status != "rejected" {
			return fmt.Sprintf("Advisor intermediate hypothesis %d has invalid status %q; proposal rejected without executing NextProbes.", i+1, h.Status)
		}
		if math.IsNaN(h.Confidence) || math.IsInf(h.Confidence, 0) || h.Confidence < 0 || h.Confidence > 1 {
			return fmt.Sprintf("Advisor intermediate hypothesis %d has out-of-range confidence %v; proposal rejected without executing NextProbes.", i+1, h.Confidence)
		}
	}
	if msg := hypothesisEvidenceViolation(hyps, sanitizedFactIDs); msg != "" {
		return msg
	}
	if hasDuplicateHypotheses(hyps) {
		return "Advisor intermediate hypotheses contain duplicates after normalizing statement and component; proposal rejected without executing NextProbes."
	}
	return ""
}

var validReasonCodes = map[domain.ReasonCode]bool{
	domain.ReasonAutonomyTooLow:      true,
	domain.ReasonRiskForbidsAuto:     true,
	domain.ReasonR3NeverL3:           true,
	domain.ReasonConfidenceLow:       true,
	domain.ReasonInconclusive:        true,
	domain.ReasonCooldown:            true,
	domain.ReasonBreaker:             true,
	domain.ReasonLockConflict:        true,
	domain.ReasonMissingRollback:     true,
	domain.ReasonMissingVerifyProbe:  true,
	domain.ReasonNotWhitelisted:      true,
	domain.ReasonApprovalRequired:    true,
	domain.ReasonApprovalExpired:     true,
	domain.ReasonEmptyObservation:    true,
	domain.ReasonBudgetExhausted:     true,
	domain.ReasonUntrustedEvidence:   true,
	domain.ReasonKillSwitchActive:    true,
	domain.ReasonActionNotInCatalog:  true,
	domain.ReasonThrottleRejected:    true,
	domain.ReasonFaultAlreadyCleared: true,
}

func sanitizeReasonCode(raw string) string {
	rc := domain.ReasonCode(strings.TrimSpace(raw))
	if validReasonCodes[rc] {
		return string(rc)
	}
	return string(domain.ReasonInconclusive)
}

func addTokensSaturating(current, delta int) int {
	if delta <= 0 {
		return current
	}
	if current > math.MaxInt-delta {
		return math.MaxInt
	}
	return current + delta
}

type advisorEnabler interface {
	Enabled() bool
}

func advisorIsEnabled(a AdvisorClient) bool {
	if a == nil {
		return false
	}
	if checker, ok := a.(advisorEnabler); ok {
		return checker.Enabled()
	}
	return true
}

func hasUsableAuthenticatedEvidence(facts []domain.EvidenceFact) bool {
	for _, f := range facts {
		if f.SourceTrust == domain.TrustAuthenticatedProbe && !f.Unavailable && f.Value != nil {
			return true
		}
	}
	return false
}

func abstentionReasonForEvidence(facts []domain.EvidenceFact) string {
	hasAuthAvailable := false
	hasAuthUnavailable := false
	hasUntrusted := false
	for _, f := range facts {
		if f.SourceTrust == domain.TrustAuthenticatedProbe {
			if f.Unavailable || f.Value == nil {
				hasAuthUnavailable = true
			} else {
				hasAuthAvailable = true
			}
		} else {
			hasUntrusted = true
		}
	}
	if hasAuthAvailable {
		return string(domain.ReasonInconclusive)
	}
	if hasUntrusted && !hasAuthUnavailable {
		return string(domain.ReasonUntrustedEvidence)
	}
	return string(domain.ReasonEmptyObservation)
}

func allowedProbeKindsForPlane(plane domain.Plane, disabled map[string]bool) []string {
	var candidates []string
	switch plane {
	case domain.PlaneK8s:
		candidates = []string{"k8s_pod", "k8s_node", "k8s_event", "k8s_deployment"}
	default:
		candidates = []string{"disk", "systemd", "docker", "tunnel", "gpu", "tailscale", "launchd", "win_service", "win_proxy", "win_update", "win_nic", "win_eventlog", "wsl"}
	}
	out := make([]string, 0, len(candidates))
	for _, c := range candidates {
		if !disabled[c] {
			out = append(out, c)
		}
	}
	return out
}

func hasDuplicateHypotheses(hyps []domain.Hypothesis) bool {
	seen := make(map[string]struct{}, len(hyps))
	for _, h := range hyps {
		if normalizeHypothesisText(h.Statement) == "" {
			continue
		}
		ident := hypothesisIdentity(h.Statement, h.Component)
		if _, dup := seen[ident]; dup {
			return true
		}
		seen[ident] = struct{}{}
	}
	return false
}

func hypothesisIdentity(statement, component string) string {
	return normalizeHypothesisText(statement) + "\x00" + normalizeHypothesisText(component)
}

func normalizeHypothesisText(s string) string {
	// Strip invisible Unicode format runes (e.g. ZWSP, BOM) so they cannot evade deduplication.
	cleaned := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	cleaned = strings.ToLower(strings.TrimSpace(cleaned))
	cleaned = strings.Join(strings.Fields(cleaned), " ")
	return strings.TrimFunc(cleaned, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsPunct(r) || r == '`'
	})
}

type k8sNamespaceLock struct {
	namespace string
	conflict  bool
}

func (l *k8sNamespaceLock) observe(raw string) {
	ns := strings.TrimSpace(raw)
	if ns == "" {
		return
	}
	if !isValidK8sNamespace(ns) {
		l.conflict = true
		return
	}
	if l.namespace == "" {
		l.namespace = ns
		return
	}
	if l.namespace != ns {
		l.conflict = true
	}
}

func resolveK8sNamespaceLock(
	plane domain.Plane,
	targetRef string,
	bundleTargetRef string,
	extraProbes []domain.ProbeRequest,
	facts []domain.EvidenceFact,
) k8sNamespaceLock {
	if plane != domain.PlaneK8s {
		return k8sNamespaceLock{}
	}
	var lock k8sNamespaceLock
	lock.observe(incidentNamespace(targetRef))
	if bundleTargetRef != "" && bundleTargetRef != targetRef {
		lock.observe(incidentNamespace(bundleTargetRef))
	}
	for _, req := range extraProbes {
		if req.Params != nil {
			if rawNS, ok := req.Params["namespace"]; ok && strings.TrimSpace(rawNS) != "" {
				lock.observe(rawNS)
			}
		}
		lock.observe(incidentNamespace(req.TargetRef))
	}
	for _, f := range facts {
		observeAuthenticatedFactNamespaces(f, &lock)
	}
	return lock
}

func observeAuthenticatedFactNamespaces(f domain.EvidenceFact, lock *k8sNamespaceLock) {
	if f.SourceTrust != domain.TrustAuthenticatedProbe {
		return
	}
	if !f.Unavailable && f.Value != nil {
		if s, ok := validateStringValue(f.Value); ok {
			switch {
			case f.Field == "namespace" || f.Field == "evidence.namespace" || f.Field == "evidence.k8s.namespace" || f.Field == "k8s.namespace":
				if isValidK8sNamespace(s) {
					lock.observe(s)
				}
			case f.Field == "k8s.pod.pending" || f.Field == "k8s.pod.unschedulable" || f.Field == "k8s.deployment.unavailable_replicas":
				if isValidK8sScopedRef(s) {
					ns, _, _ := strings.Cut(s, "/")
					lock.observe(ns)
				}
			case f.Field == "k8s.pod.crash_loop_back_off" || f.Field == "k8s.pod.oom_killed" || f.Field == "k8s.pod.image_pull_back_off":
				if isValidK8sContainerRef(s) {
					ns, _, _ := strings.Cut(s, "/")
					lock.observe(ns)
				}
			case strings.HasPrefix(f.Field, "k8s.pod."):
				if isValidK8sScopedRef(s) || isValidK8sContainerRef(s) {
					ns, _, _ := strings.Cut(s, "/")
					lock.observe(ns)
				}
			case strings.HasPrefix(f.Field, "k8s.deployment."):
				if isValidK8sScopedRef(s) {
					ns, _, _ := strings.Cut(s, "/")
					lock.observe(ns)
				}
			}
		}
	}
	if refNS := incidentNamespace(f.TargetRef); refNS != "" {
		lock.observe(refNS)
	}
}

var namespacedK8sRefKinds = map[string]bool{
	"k8s:pod":                     true,
	"k8s:deployment":              true,
	"k8s:replicaset":              true,
	"k8s:statefulset":             true,
	"k8s:daemonset":               true,
	"k8s:service":                 true,
	"k8s:job":                     true,
	"k8s:cronjob":                 true,
	"k8s:configmap":               true,
	"k8s:secret":                  true,
	"k8s:ingress":                 true,
	"k8s:event":                   true,
	"k8s:pvc":                     true,
	"k8s:persistentvolumeclaim":   true,
	"k8s:endpoint":                true,
	"k8s:endpoints":               true,
	"k8s:endpointslice":           true,
	"k8s:hpa":                     true,
	"k8s:horizontalpodautoscaler": true,
}

var clusterScopedK8sRefKinds = map[string]bool{
	"k8s:cluster":                  true,
	"k8s:node":                     true,
	"k8s:pv":                       true,
	"k8s:persistentvolume":         true,
	"k8s:storageclass":             true,
	"k8s:clusterrole":              true,
	"k8s:clusterrolebinding":       true,
	"k8s:crd":                      true,
	"k8s:customresourcedefinition": true,
	"k8s:ingressclass":             true,
	"k8s:namespace":                true,
	"k8s:ns":                       true,
}

// incidentNamespace extracts the namespace embedded in a canonical namespaced K8s TargetRef
// (k8s:<kind>/<cluster>/<namespace>/<name>, 3-segment shorthand k8s:<namespaced-kind>/<namespace>/<name>,
// or k8s:namespace/<cluster>/<namespace>). Cluster-level and cluster-scoped refs return "".
func incidentNamespace(targetRef string) string {
	ref := strings.TrimSpace(targetRef)
	if len(ref) < 4 || !strings.EqualFold(ref[:4], "k8s:") {
		return ""
	}
	parts := strings.Split(ref, "/")
	if len(parts) < 3 {
		return ""
	}
	kind := strings.ToLower(strings.TrimSpace(parts[0]))
	var ns string
	switch {
	case len(parts) == 3 && (kind == "k8s:namespace" || kind == "k8s:ns"):
		ns = strings.TrimSpace(parts[2])
	case clusterScopedK8sRefKinds[kind]:
		return ""
	case len(parts) >= 4:
		ns = strings.TrimSpace(parts[2])
	case len(parts) == 3 && namespacedK8sRefKinds[kind]:
		ns = strings.TrimSpace(parts[1])
	default:
		return ""
	}
	if !isValidK8sNamespace(ns) {
		return ""
	}
	return ns
}

func isNamespacedK8sProbeKind(kind string) bool {
	switch kind {
	case "k8s_pod", "k8s_event", "k8s_deployment":
		return true
	default:
		return false
	}
}

const maxWindowsParamLen = 256

type probeParamScope struct {
	plane     domain.Plane
	probeKind string
}

// k8sProbeParamKeys applies to every k8s probe kind; namespace is additionally bound to the incident.
var k8sProbeParamKeys = map[string]bool{"namespace": true, "pod": true, "container": true}

// hostProbeParamKeys mirrors the single parameter each host probe kind accepts in planStep
// (internal/adapter/host/adapter.go). Unlisted kinds take no parameters.
var hostProbeParamKeys = map[probeParamScope]map[string]bool{
	{domain.PlaneHost, "systemd"}:     {"unit": true},
	{domain.PlaneHost, "docker"}:      {"container": true},
	{domain.PlaneHost, "tunnel"}:      {"port": true},
	{domain.PlaneHost, "launchd"}:     {"label": true},
	{domain.PlaneHost, "win_service"}: {"service": true},
	{domain.PlaneHost, "win_nic"}:     {"adapter": true},
	{domain.PlaneHost, "wsl"}:         {"distro": true},
}

func allowedProbeParamKeys(plane domain.Plane, probeKind string) map[string]bool {
	if plane == domain.PlaneK8s && strings.HasPrefix(probeKind, "k8s_") {
		return k8sProbeParamKeys
	}
	return hostProbeParamKeys[probeParamScope{plane, probeKind}]
}

func probeParamsViolation(plane domain.Plane, probeKind string, params map[string]string, nsLock k8sNamespaceLock) string {
	allowedKeys := allowedProbeParamKeys(plane, probeKind)
	hasNamespaceParam := false
	for key, value := range params {
		if !allowedKeys[key] {
			return "disallowed parameter key"
		}
		if !isAllowedProbeParamValue(key, value) {
			return "disallowed parameter value"
		}
		if key == "namespace" {
			hasNamespaceParam = true
			if !isValidK8sNamespace(value) {
				return "disallowed parameter value"
			}
			if nsLock.conflict {
				return "conflicting incident namespace scope"
			}
			if nsLock.namespace == "" {
				return "unbound incident namespace"
			}
			if value != nsLock.namespace {
				return "cross-namespace parameter"
			}
		}
	}
	if plane == domain.PlaneK8s && isNamespacedK8sProbeKind(probeKind) {
		if nsLock.conflict {
			return "conflicting incident namespace scope"
		}
		if !hasNamespaceParam && nsLock.namespace == "" {
			return "unbound incident namespace"
		}
	}
	return ""
}

func isAllowedProbeParamValue(key, value string) bool {
	if value == "" || strings.TrimSpace(value) != value {
		return false
	}
	switch key {
	case "pod":
		return isValidK8sDNSSubdomain(value)
	case "service", "distro":
		return isValidWindowsParamValue(value, false)
	case "adapter":
		return isValidWindowsParamValue(value, true)
	}
	if len(value) > maxIdentifierLen {
		return false
	}
	if key == "port" {
		port, err := strconv.Atoi(value)
		if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != value {
			return false
		}
		return true
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || c == '@'
		if !ok {
			return false
		}
	}
	return true
}

// isValidWindowsParamValue mirrors validWindowsValue in internal/adapter/host/windows.go.
// The caller has already rejected empty and untrimmed values.
func isValidWindowsParamValue(value string, pattern bool) bool {
	if len(value) > maxWindowsParamLen || !utf8.ValidString(value) {
		return false
	}
	for _, char := range value {
		if unicode.IsLetter(char) || unicode.IsNumber(char) || strings.ContainsRune(" ._@-", char) {
			continue
		}
		if pattern && (char == '*' || char == '?') {
			continue
		}
		return false
	}
	return true
}

func allowedProbeKindSet(plane domain.Plane) map[string]bool {
	kinds := allowedProbeKindsForPlane(plane, nil)
	set := make(map[string]bool, len(kinds))
	for _, k := range kinds {
		set[k] = true
	}
	return set
}

func cloneStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func appendUniqueString(list []string, item string) []string {
	if !isSafeSnapshotRef(item) {
		return list
	}
	for _, existing := range list {
		if existing == item {
			return list
		}
	}
	return append(list, item)
}
