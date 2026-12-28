package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strings"
	"time"

	"github.com/magele758/aegisfleet/internal/diagnose"
	"github.com/magele758/aegisfleet/internal/domain"
	"github.com/magele758/aegisfleet/internal/fsm"
	"github.com/magele758/aegisfleet/internal/verify"
)

const maxHostTargetRefLen = 1024

var (
	ErrDismissUnverified = errors.New("incident remains escalated because recovery was not verified")
	ErrInvalidSignal     = errors.New("invalid signal plane or target")
	targetPattern        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:@%/+\[\]-]{0,254}$`)
	hostTargetPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:@%/+\[\]-]*$`)
)

func validSignalTargetRef(ref string) bool {
	if strings.HasPrefix(ref, "host:") {
		return len(ref) <= maxHostTargetRefLen && hostTargetPattern.MatchString(ref)
	}
	return targetPattern.MatchString(ref)
}

type policyEventData struct {
	eventData
	Risk           domain.RiskTier       `json:"risk"`
	Confidence     float64               `json:"confidence"`
	DispatchTarget domain.DispatchTarget `json:"dispatch_target"`
	MuPre          *float64              `json:"mu_pre"`
	MuPost         *float64              `json:"mu_post"`
}

func (c *ControlPlane) HandleSignal(ctx context.Context, sig domain.SignalEnvelope) (domain.Incident, error) {
	if !sig.Plane.Valid() || !validSignalTargetRef(sig.TargetRef) {
		return domain.Incident{}, ErrInvalidSignal
	}
	sig = c.normalizeSignal(sig)
	unlock := c.lockTarget(sig.Plane, sig.TargetRef)
	inc, pendingL3, err := c.handleSignalCore(ctx, sig, nil)
	unlock()
	if err == nil && pendingL3 != nil {
		inc, err = c.runPendingL3(ctx, pendingL3)
	}
	return c.completeMutation(ctx, inc, err)
}

func (c *ControlPlane) handleSignal(ctx context.Context, sig domain.SignalEnvelope, observations *domain.ProbeResult) (domain.Incident, error) {
	inc, pendingL3, err := c.handleSignalCore(ctx, sig, observations)
	if err == nil && pendingL3 != nil {
		c.spawnPendingL3(pendingL3)
	}
	return inc, err
}

func (c *ControlPlane) handleSignalCore(ctx context.Context, sig domain.SignalEnvelope, observations *domain.ProbeResult) (domain.Incident, *pendingL3Run, error) {
	now := c.now().UTC()
	// Paging follows Hub receipt time. Raw summaries never influence correlation.
	correlationSignal := sig
	correlationSignal.ObservedAt, correlationSignal.RawSummary = now, ""
	d := c.correlator.Decide(correlationSignal)
	if !d.ShouldCreateOrAttach {
		return domain.Incident{}, nil, nil
	}
	prior, err := c.latestByDedup(ctx, d.DedupKey)
	if err != nil {
		return domain.Incident{}, nil, err
	}
	if !sig.Firing && (prior.IncidentID == "" || prior.State.IsTerminal()) {
		return prior, nil, nil
	}
	if prior.State == domain.StateEscalated {
		// ESCALATED is terminal and owns the still-unresolved alert. Further
		// evidence can be retained without opening parallel tickets.
		if _, _, err := c.storeSignalSnapshot(ctx, prior.IncidentID, sig); err != nil {
			return prior, nil, err
		}
		_, err := c.readJournal(ctx, prior, true)
		return prior, nil, err
	}

	data := eventData{
		Trigger: triggerFor(sig), SignalID: fsm.NewID("signal"), UserVisible: sig.Firing && sig.UserVisible,
		Namespace: sig.Namespace, Workload: sig.Workload, Symptom: sig.SymptomClass,
	}
	if targetPattern.MatchString(sig.SignalID) {
		data.SignalID = sig.SignalID
	}
	if prior.State == domain.StateProposed || prior.State == domain.StateAwaitingApproval {
		j, err := c.readJournal(ctx, prior, true)
		if err != nil {
			return prior, nil, err
		}
		c.preparePage(&data, prior, d.ShouldPage, d.SuppressedReason, j.firstPage)
	}
	payload, err := json.Marshal(data)
	if err != nil {
		return prior, nil, err
	}
	inc, _, err := c.store.CreateOrGetActiveByDedup(ctx, domain.Incident{
		DedupKey: d.DedupKey, Plane: sig.Plane, PrimaryTargetRef: sig.TargetRef,
		AutonomyCeiling: c.targetMaxAutonomy(sig.Plane, sig.TargetRef), UserVisible: data.UserVisible,
	}, domain.IncidentEvent{
		Actor: "ingest", EventType: "opened", Timestamp: now, PayloadJSON: string(payload),
	})
	if err != nil {
		return inc, nil, err
	}
	signalRef, _, err := c.storeSignalSnapshot(ctx, inc.IncidentID, sig)
	if err != nil {
		return inc, nil, err
	}
	if inc.State == domain.StateProposed || inc.State == domain.StateAwaitingApproval {
		_, err := c.readJournal(ctx, inc, true)
		return inc, nil, err
	}
	if !sig.Firing || inc.State == domain.StateVerifying || inc.State == domain.StateExecuting {
		return inc, nil, nil
	}

	inc, err = c.startInvestigation(ctx, inc)
	if err != nil {
		return inc, nil, err
	}
	if inc.State != domain.StateInvestigating {
		return inc, nil, nil
	}
	j, err := c.readJournal(ctx, inc, false)
	if err != nil {
		return inc, nil, err
	}
	collector := &recordingAdapter{TargetAdapter: c.adapter(inc.Plane), store: c.store, incidentID: inc.IncidentID}
	bundle, err := c.collectEvidence(ctx, inc, j, collector, signalRef, observations)
	if err != nil {
		return inc, nil, err
	}
	investigation, cancel := context.WithTimeout(ctx, c.defaults.MaxInvestigationDuration)
	defer cancel()
	extraProbes := initialK8sProbes(inc, j.namespace, bundle.Facts)
	proposal, diagnoseErr := c.diagnoser.Diagnose(investigation, inc, bundle, collector, extraProbes)
	if collector.err != nil {
		return inc, nil, collector.err
	}
	if diagnoseErr != nil && proposal.ProposalID == "" {
		return inc, nil, diagnoseErr
	}
	trust := domain.TrustUntrustedText
	for _, fact := range bundle.Facts {
		if fact.SourceTrust == domain.TrustAuthenticatedProbe && !fact.Unavailable && fact.Value != nil {
			trust = domain.TrustAuthenticatedProbe
			break
		}
	}

	if c.cfg.Remediation.Enabled && inc.Plane == domain.PlaneHost {
		if handledInc, pendingL3, handled, err := c.tryHostRemediation(ctx, inc, j, bundle, proposal, trust, d, signalRef); handled {
			return handledInc, pendingL3, err
		}
	}

	action := proposal.RecommendedAction
	if action == "" && proposal.DiagnoserMode == diagnose.ModeAbstained &&
		proposal.AbstainReason != string(domain.ReasonActionNotInCatalog) {
		action = domain.ActionQueryReadonly
	}
	cedarAction := domain.CedarExecuteForward
	if action == domain.ActionQueryReadonly {
		cedarAction = "" // Evaluate handles read-only queries through the action catalog.
	}
	proposalConfidence := confidence(proposal)
	decision := c.policy.Evaluate(domain.PolicyRequest{
		Principal: c.cfg.HubID, CedarAction: cedarAction,
		ActionKind: action, Autonomy: phaseZeroCeiling(inc.AutonomyCeiling),
		Plane: inc.Plane, TargetRef: inc.PrimaryTargetRef, Risk: proposal.RecommendedRisk,
		RollbackKind: proposal.RollbackKind, EvidenceTrust: trust,
		Inconclusive: proposal.Inconclusive, Confidence: proposalConfidence,
	})
	// The PEP may recommend entering the investigation loop for QueryReadonly.
	// This investigation has already finished, and Phase 0 routes it to a human.
	next := domain.StateProposed
	if proposal.Inconclusive || decision.NextState == domain.StateEscalated {
		next = domain.StateEscalated
	}
	if proposal.Inconclusive && len(decision.ReasonCodes) == 0 {
		decision.ReasonCodes = []domain.ReasonCode{domain.ReasonInconclusive}
	}
	decision.AllowExecute = false
	decision.DispatchTarget, decision.NextState = domain.DispatchHumanTicket, next
	proposal.RecommendedLevel = phaseZeroCeiling(inc.AutonomyCeiling)
	proposal.DispatchTarget = domain.DispatchHumanTicket
	policyData := policyEventData{
		eventData: eventData{Proposal: &proposal, Decision: &decision, UserVisible: inc.UserVisible},
		Risk:      proposal.RecommendedRisk, Confidence: proposalConfidence, DispatchTarget: decision.DispatchTarget,
		MuPre: inc.MuPre, MuPost: inc.MuPost,
	}
	c.preparePage(&policyData.eventData, inc, d.ShouldPage, d.SuppressedReason, j.firstPage)
	inc, err = c.store.Transition(ctx, inc.IncidentID, next, "policy", "policy_evaluated",
		decision.DispatchTarget, decision.ReasonCodes, signalRef, policyData)
	if err != nil {
		return inc, nil, err
	}
	_, err = c.readJournal(ctx, inc, true)
	return inc, nil, err
}

func phaseZeroCeiling(level domain.AutonomyLevel) domain.AutonomyLevel {
	if level == domain.AutonomyL0 {
		return level
	}
	return domain.AutonomyL1
}

func (c *ControlPlane) latestByDedup(ctx context.Context, key string) (domain.Incident, error) {
	incidents, err := c.store.ListIncidents(ctx, false)
	if err != nil {
		return domain.Incident{}, err
	}
	var latest domain.Incident
	for _, inc := range incidents {
		if inc.DedupKey != key {
			continue
		}
		if !inc.State.IsTerminal() {
			return inc, nil
		}
		if latest.IncidentID == "" || !inc.OpenedAt.Before(latest.OpenedAt) {
			latest = inc
		}
	}
	return latest, nil
}

func (c *ControlPlane) preparePage(data *eventData, inc domain.Incident, shouldPage bool, reason string, alreadyPaged bool) {
	if len(c.channels) == 0 || !data.UserVisible || alreadyPaged {
		return
	}
	// The correlator reserves budget on observation. An observation on an
	// already paged incident can reserve a slot without sending anything.
	// The journal enforces the budget using actual first-page intents.
	if !shouldPage && reason != "flap_window" && reason != "page_budget" {
		return
	}
	now := c.now().UTC()
	if previous, ok := c.pages.Load(targetKey(inc.Plane, inc.PrimaryTargetRef)); ok &&
		now.Before(previous.(time.Time).Add(c.defaults.PageBudgetWindow)) {
		return
	}
	data.PageAt, data.Channels = &now, c.channels
}

func (c *ControlPlane) startInvestigation(ctx context.Context, inc domain.Incident) (domain.Incident, error) {
	var err error
	if inc.State == domain.StateDetected {
		inc, err = c.store.Transition(ctx, inc.IncidentID, domain.StateCorrelated, "correlator", "correlated", "", nil, "", nil)
		if err != nil {
			return inc, err
		}
	}
	if inc.State == domain.StateCorrelated {
		return c.store.Transition(ctx, inc.IncidentID, domain.StateInvestigating, "diagnoser", "investigating", "", nil, "", nil)
	}
	return inc, nil
}

func confidence(proposal domain.Proposal) float64 {
	result := 0.0
	for _, h := range proposal.Hypotheses {
		if h.Status == "open" && h.Confidence > result && h.Confidence <= 1 {
			result = h.Confidence
		}
	}
	return result
}

func triggerFor(sig domain.SignalEnvelope) string {
	switch sig.Source {
	case "beszel":
		return "Beszel webhook"
	case "uptime_kuma", "kuma":
		return "Uptime Kuma webhook"
	case "alertmanager":
		return "Alertmanager webhook"
	case "probe":
		return "Fleet health probe"
	default:
		return "Monitoring alert"
	}
}

func (c *ControlPlane) storeSignalSnapshot(ctx context.Context, id string, sig domain.SignalEnvelope) (string, string, error) {
	raw := sig.RawPayload
	if len(raw) == 0 {
		raw = []byte(sig.RawSummary)
	}
	if len(raw) == 0 {
		return "", "", nil
	}
	return c.store.PutSnapshot(ctx, id, "untrusted_signal", raw)
}

func (c *ControlPlane) AckIncident(ctx context.Context, id, actor string) (domain.Incident, error) {
	return c.humanAction(ctx, id, actor, "ack")
}

func (c *ControlPlane) TakeoverIncident(ctx context.Context, id, actor string) (domain.Incident, error) {
	return c.humanAction(ctx, id, actor, "takeover")
}

func (c *ControlPlane) DismissIncident(ctx context.Context, id, actor string) (domain.Incident, error) {
	return c.humanAction(ctx, id, actor, "dismiss")
}

func (c *ControlPlane) humanAction(ctx context.Context, id, actor, operation string) (domain.Incident, error) {
	inc, err := c.store.GetIncident(ctx, id)
	if err != nil {
		return inc, err
	}
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return inc, errors.New("human actor is required")
	}
	unlock := c.lockTarget(inc.Plane, inc.PrimaryTargetRef)
	inc, err = c.applyHumanAction(ctx, id, actor, operation)
	unlock()
	return c.completeMutation(ctx, inc, err)
}

func (c *ControlPlane) applyHumanAction(ctx context.Context, id, actor, operation string) (domain.Incident, error) {
	inc, err := c.store.GetIncident(ctx, id)
	if err != nil {
		return inc, err
	}
	j, err := c.readJournal(ctx, inc, true)
	if err != nil {
		return inc, err
	}
	switch operation {
	case "ack":
		if inc.State.IsTerminal() {
			return inc, fmt.Errorf("%w: cannot acknowledge %s", fsm.ErrInvalidTransition, inc.State)
		}
		updated, _, err := c.store.CreateOrGetActiveByDedup(ctx, inc, domain.IncidentEvent{
			Actor: actor, PayloadJSON: `{"operation":"ack"}`,
		})
		return updated, err
	case "takeover":
		if inc.State == domain.StateEscalated {
			return inc, nil
		}
		if inc.State == domain.StateDetected {
			inc, err = c.store.Transition(ctx, id, domain.StateCorrelated, "correlator", "correlated", "", nil, "", nil)
			if err != nil {
				return inc, err
			}
		}
		data := eventData{Operation: operation}
		if j.firstPage {
			data.Channels = c.channels
		}
		return c.humanTransition(ctx, inc, domain.StateEscalated, actor, "human_takeover", data, "", nil)
	case "dismiss":
		return c.verifyDismiss(ctx, inc, j, actor)
	default:
		return inc, fmt.Errorf("unknown human operation %q", operation)
	}
}

func (c *ControlPlane) verifyDismiss(ctx context.Context, inc domain.Incident, j incidentJournal, actor string) (domain.Incident, error) {
	if inc.State == domain.StateResolved {
		return inc, nil
	}
	if inc.State == domain.StateEscalated {
		followUp, err := c.latestByDedup(ctx, inc.DedupKey)
		if err != nil {
			return inc, err
		}
		if followUp.State == domain.StateResolved && followUp.RelatedIncidentID == inc.IncidentID {
			return followUp, nil
		}
		// The canonical FSM leaves the escalated record immutable. A human
		// retry opens or resumes a linked incident for a fresh recovery check.
		data := eventData{
			Operation: "dismiss_retry", Trigger: j.trigger, UserVisible: inc.UserVisible,
			Namespace: j.namespace, Workload: j.workload, Symptom: j.symptom, Proposal: j.proposal,
		}
		body, err := json.Marshal(data)
		if err != nil {
			return inc, err
		}
		inc, _, err = c.store.CreateOrGetActiveByDedup(ctx, domain.Incident{
			DedupKey: inc.DedupKey, RelatedIncidentID: inc.IncidentID, Plane: inc.Plane,
			PrimaryTargetRef: inc.PrimaryTargetRef, AutonomyCeiling: phaseZeroCeiling(inc.AutonomyCeiling),
			UserVisible: inc.UserVisible, DispatchTarget: domain.DispatchHumanTicket,
		}, domain.IncidentEvent{Actor: actor, EventType: "dismiss_retry", PayloadJSON: string(body)})
		if err != nil {
			return inc, err
		}
	}
	inc, err := c.startInvestigation(ctx, inc)
	if err != nil {
		return inc, err
	}
	if inc.State == domain.StateInvestigating {
		inc, err = c.store.Transition(ctx, inc.IncidentID, domain.StateProposed, actor, "human_proposed_dismiss",
			domain.DispatchHumanTicket, nil, "", nil)
		if err != nil {
			return inc, err
		}
	}
	if inc.State != domain.StateVerifying {
		inc, err = c.store.Transition(ctx, inc.IncidentID, domain.StateVerifying, actor, "human_dismiss",
			domain.DispatchHumanTicket, nil, "", nil)
		if err != nil {
			return inc, err
		}
	}
	// Finish the durable outcome even if the caller disconnects during the probe.
	inc, err = c.finishVerification(ctx, inc, j, actor, false)
	if err == nil && inc.State == domain.StateEscalated {
		err = ErrDismissUnverified
	}
	return inc, err
}

func (c *ControlPlane) recoverVerifying(ctx context.Context) error {
	incidents, err := c.store.ListIncidentsByState(ctx, domain.StateVerifying)
	if err != nil {
		return fmt.Errorf("list interrupted verifications: %w", err)
	}
	for _, inc := range incidents {
		j, err := c.readJournal(ctx, inc, false)
		if err != nil {
			return fmt.Errorf("read interrupted verification %s: %w", inc.IncidentID, err)
		}
		if _, err := c.finishVerification(ctx, inc, j, "startup", true); err != nil {
			return fmt.Errorf("recover verification %s: %w", inc.IncidentID, err)
		}
	}
	return nil
}

func (c *ControlPlane) finishVerification(ctx context.Context, inc domain.Incident, j incidentJournal, actor string, recovering bool) (domain.Incident, error) {
	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	check := &dismissAdapter{control: c, journal: j, incident: inc}
	var adapter domain.TargetAdapter
	if check.TargetAdapter = c.adapter(inc.Plane); check.TargetAdapter != nil {
		adapter = check
	}
	result := verify.VerifyFastDismiss(probeCtx, inc, adapter, c.probeRequest(inc, j))
	cancel()

	next := domain.StateEscalated
	if result.Passed {
		next = domain.StateResolved
	}
	event := "fast_dismiss_verified"
	data := eventData{Operation: "dismiss", Verification: &result}
	if recovering {
		event, data.Operation = "startup_verification_completed", "startup_verify"
	}
	if j.firstPage || recovering && !result.Passed {
		data.Channels = c.channels
	}
	finishCtx, cancelFinish := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancelFinish()
	return c.humanTransition(finishCtx, inc, next, actor, event, data, check.snapshotRef, result.ReasonCodes)
}

func (c *ControlPlane) humanTransition(ctx context.Context, inc domain.Incident, next domain.IncidentState, actor, event string, data eventData, snapshot string, reasons []domain.ReasonCode) (domain.Incident, error) {
	updated, err := c.store.Transition(ctx, inc.IncidentID, next, actor, event, domain.DispatchHumanTicket, reasons, snapshot, data)
	if err != nil {
		return inc, err
	}
	if _, err := c.readJournal(ctx, updated, true); err != nil {
		return updated, err
	}
	return updated, nil
}

func (c *ControlPlane) collectEvidence(ctx context.Context, inc domain.Incident, j incidentJournal, collector *recordingAdapter, sigRef string, result *domain.ProbeResult) (domain.EvidenceBundle, error) {
	bundle := domain.EvidenceBundle{IncidentID: inc.IncidentID, Plane: inc.Plane, TargetRef: inc.PrimaryTargetRef, CollectedAt: c.now().UTC()}
	if sigRef != "" {
		bundle.SnapshotRefs = append(bundle.SnapshotRefs, sigRef)
	}
	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	req := c.probeRequest(inc, j)
	var observed domain.ProbeResult
	if result == nil {
		var err error
		observed, err = collector.Probe(probeCtx, req)
		if err != nil && ctx.Err() == nil {
			log.Printf("R0 investigation for %s returned incomplete observations", inc.IncidentID)
		}
	} else {
		observed = collector.record(ctx, req, *result)
	}
	bundle.Facts = observed.Facts
	bundle.SnapshotRefs = append(bundle.SnapshotRefs, collector.refs...)
	return bundle, errors.Join(collector.err, ctx.Err())
}
