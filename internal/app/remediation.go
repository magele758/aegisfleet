package app

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/magele758/aegisfleet/internal/correlate"
	"github.com/magele758/aegisfleet/internal/diagnose"
	"github.com/magele758/aegisfleet/internal/domain"
	"github.com/magele758/aegisfleet/internal/execute"
	"github.com/magele758/aegisfleet/internal/fsm"
	"github.com/magele758/aegisfleet/internal/runbook"
)

const (
	maxHostReclaimBytes int64 = 5 << 30
	runbookLockWindow         = 24 * time.Hour
)

var (
	ErrInvalidCommand      = errors.New("invalid remediation command")
	ErrRemediationDisabled = errors.New("host remediation is disabled")
	ErrTicketNotFound      = errors.New("no open approval ticket for incident")
	ErrTicketMismatch      = errors.New("approval ticket does not match incident")
)

// KillSwitchStatus describes the live fleet, plane, and target emergency-stop state.
type KillSwitchStatus struct {
	Active  bool                              `json:"active"`
	Fleet   domain.KillSwitchState            `json:"fleet"`
	Planes  map[string]domain.KillSwitchState `json:"planes"`
	Targets map[string]domain.KillSwitchState `json:"targets"`
}

// RunbookStatus describes one registered runbook and its runtime L3 lock state.
type RunbookStatus struct {
	RunbookID       string                 `json:"runbook_id"`
	Version         string                 `json:"version"`
	Plane           domain.Plane           `json:"plane"`
	Risk            domain.RiskTier        `json:"risk"`
	AutonomyCeiling domain.AutonomyLevel   `json:"autonomy_ceiling"`
	DispatchTarget  domain.DispatchTarget  `json:"dispatch_target"`
	ActionKind      domain.ActionKind      `json:"action_kind,omitempty"`
	RollbackKind    domain.RollbackKind    `json:"rollback_kind"`
	Digest          string                 `json:"digest"`
	Enabled         bool                   `json:"enabled"`
	L3Locked        bool                   `json:"l3_locked"`
	ConsecutiveFail int                    `json:"consecutive_failures"`
	Rollbacks24h    int                    `json:"rollbacks_24h"`
	Lock            *domain.RunbookLockRec `json:"lock,omitempty"`
}

// GuardrailsStatus summarizes persisted runtime safety guardrails and runbooks.
type GuardrailsStatus struct {
	RemediationEnabled bool                              `json:"remediation_enabled"`
	KillSwitch         KillSwitchStatus                  `json:"kill_switch"`
	Breakers           map[string]domain.BreakerSnapshot `json:"breakers"`
	Cooldowns          map[string]domain.CooldownRecord  `json:"cooldowns"`
	RunbookLocks       map[string]domain.RunbookLockRec  `json:"runbook_locks"`
	Runbooks           []RunbookStatus                   `json:"runbooks"`
	UpdatedAt          time.Time                         `json:"updated_at"`
}

func upsertRegistryRunbooks(ctx context.Context, store *fsm.Store, reg *runbook.Registry, now func() time.Time) error {
	if store == nil || reg == nil {
		return nil
	}
	ts := time.Now().UTC()
	if now != nil {
		ts = now().UTC()
	}
	for _, rb := range reg.List() {
		raw, err := json.Marshal(rb)
		if err != nil {
			return fmt.Errorf("marshal runbook %s@%s: %w", rb.Metadata.Name, rb.Metadata.Version, err)
		}
		if err := store.UpsertRunbook(ctx, domain.RunbookRecord{
			RunbookID:      rb.Metadata.Name,
			RunbookVersion: rb.Metadata.Version,
			Digest:         rb.Digest,
			DocJSON:        string(raw),
			Enabled:        true,
			UpdatedAt:      ts,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (c *ControlPlane) targetMaxAutonomy(plane domain.Plane, targetRef string) domain.AutonomyLevel {
	if !c.cfg.Remediation.Enabled || plane != domain.PlaneHost || c.cfg.AutonomyCeiling == domain.AutonomyL0 {
		return phaseZeroCeiling(c.cfg.AutonomyCeiling)
	}
	hostCfg := c.hostConfig(targetRef)
	if hostCfg != nil && isControlPlaneHub(hostCfg.Role) {
		return domain.AutonomyL1
	}
	best := domain.AutonomyL1
	for _, al := range c.cfg.Remediation.Allowlists {
		if !al.MaxAutonomy.Valid() {
			continue
		}
		if al.TargetRef != targetRef && (hostCfg == nil || hostCfg.Name == "" || al.TargetRef != hostCfg.Name) {
			continue
		}
		level := clampRemediationLevel(al.MaxAutonomy)
		if level.Rank() > best.Rank() {
			best = level
		}
	}
	return best
}

func (c *ControlPlane) allowlistFor(targetRef string, rb runbook.Policy) domain.AutonomyLevel {
	if c.cfg.AutonomyCeiling == domain.AutonomyL0 {
		return domain.AutonomyL0
	}
	if !c.cfg.Remediation.Enabled || rb.Metadata.Plane != domain.PlaneHost {
		return domain.AutonomyL1
	}
	hostCfg := c.hostConfig(targetRef)
	if hostCfg != nil && isControlPlaneHub(hostCfg.Role) {
		return domain.AutonomyL1
	}

	var exactMatched, hostMatched bool
	exactLevel, hostLevel := domain.AutonomyL3, domain.AutonomyL3
	for _, al := range c.cfg.Remediation.Allowlists {
		if al.RunbookID != rb.Metadata.Name || al.RunbookVersion != rb.Metadata.Version {
			continue
		}
		if !al.MaxAutonomy.Valid() {
			continue
		}
		level := clampRemediationLevel(al.MaxAutonomy)
		if al.TargetRef == targetRef {
			if !exactMatched || level.Rank() < exactLevel.Rank() {
				exactLevel = level
			}
			exactMatched = true
			continue
		}
		if hostCfg != nil && hostCfg.Name != "" && al.TargetRef == hostCfg.Name {
			if !hostMatched || level.Rank() < hostLevel.Rank() {
				hostLevel = level
			}
			hostMatched = true
		}
	}

	var allowed domain.AutonomyLevel
	switch {
	case exactMatched:
		allowed = exactLevel
	case hostMatched:
		allowed = hostLevel
	default:
		return domain.AutonomyL1
	}

	if rb.Spec.AutonomyCeiling.Valid() && rb.Spec.AutonomyCeiling.Rank() < allowed.Rank() {
		allowed = rb.Spec.AutonomyCeiling
	}
	return clampRunbookAutonomy(allowed, rb)
}

func (c *ControlPlane) killSwitchActive() bool {
	if c.policy == nil {
		return false
	}
	fleet, planes, targets := c.policy.KillSwitchSnapshot()
	if fleet != "" && fleet != domain.KillSwitchClear {
		return true
	}
	for _, st := range planes {
		if st != "" && st != domain.KillSwitchClear {
			return true
		}
	}
	for _, st := range targets {
		if st != "" && st != domain.KillSwitchClear {
			return true
		}
	}
	return false
}

func (c *ControlPlane) isKillSwitchBlocking(plane domain.Plane, targetRef string) bool {
	if c.policy == nil {
		return false
	}
	return c.policy.EffectiveKillSwitch(plane, targetRef) != domain.KillSwitchClear
}

func (c *ControlPlane) effectiveOverviewAutonomy() domain.AutonomyLevel {
	if c.cfg.AutonomyCeiling == domain.AutonomyL0 {
		return domain.AutonomyL0
	}
	best := phaseZeroCeiling(c.cfg.AutonomyCeiling)
	if !c.cfg.Remediation.Enabled {
		return best
	}
	for _, al := range c.cfg.Remediation.Allowlists {
		if !al.MaxAutonomy.Valid() {
			continue
		}
		if h := c.hostConfig(al.TargetRef); h != nil && isControlPlaneHub(h.Role) {
			continue
		}
		level := clampRemediationLevel(al.MaxAutonomy)
		if c.runbooks != nil {
			rb, err := c.runbooks.Get(al.RunbookID, al.RunbookVersion)
			if err != nil {
				continue
			}
			level = c.allowlistFor(al.TargetRef, rb)
		}
		if level.Rank() > best.Rank() {
			best = level
		}
	}
	if best.Rank() > domain.AutonomyL3.Rank() {
		return domain.AutonomyL3
	}
	return best
}

func isControlPlaneHub(role string) bool {
	return strings.EqualFold(strings.TrimSpace(role), "control-plane-hub")
}

func clampRemediationLevel(level domain.AutonomyLevel) domain.AutonomyLevel {
	if level.Rank() >= domain.AutonomyL3.Rank() {
		return domain.AutonomyL3
	}
	if level.Rank() < domain.AutonomyL1.Rank() {
		return domain.AutonomyL1
	}
	return level
}

func clampRunbookAutonomy(level domain.AutonomyLevel, rb runbook.Policy) domain.AutonomyLevel {
	if level == domain.AutonomyL0 {
		return domain.AutonomyL0
	}
	if !level.Valid() || level.Rank() < domain.AutonomyL1.Rank() {
		return domain.AutonomyL1
	}
	if rb.Spec.Risk == domain.RiskR3 {
		return domain.AutonomyL1
	}
	if level.Rank() >= domain.AutonomyL4.Rank() {
		level = domain.AutonomyL3
	}
	if level.Rank() >= domain.AutonomyL3.Rank() {
		if rb.Spec.Risk != domain.RiskR1 ||
			rb.Spec.Rollback.Kind == "" ||
			rb.Spec.Rollback.Kind == domain.RollbackNone ||
			runbookHasReclaimAction(rb) {
			level = domain.AutonomyL2
		}
	}
	return level
}

func runbookHasReclaimAction(rb runbook.Policy) bool {
	for _, act := range rb.Spec.Actions {
		if act.Kind == domain.ActionReclaimAllowlistedFiles {
			return true
		}
	}
	return false
}

type factScope struct {
	resourceKind string
	resourceName string
	targetRef    string
	facts        []domain.EvidenceFact
}

type matchedCandidate struct {
	rb            runbook.Policy
	allowed       domain.AutonomyLevel
	action        domain.ActionRequest
	scope         factScope
	symptomMatch  bool
	paramsCompact string
}

type pendingL3Run struct {
	inc    domain.Incident
	j      incidentJournal
	prop   domain.Proposal
	rb     runbook.Policy
	action domain.ActionRequest
	trust  domain.SourceTrust
	d      correlate.Decision
}

func (c *ControlPlane) tryHostRemediation(
	ctx context.Context,
	inc domain.Incident,
	j incidentJournal,
	bundle domain.EvidenceBundle,
	proposal domain.Proposal,
	trust domain.SourceTrust,
	d correlate.Decision,
	signalRef string,
) (domain.Incident, *pendingL3Run, bool, error) {
	if !c.cfg.Remediation.Enabled ||
		inc.Plane != domain.PlaneHost ||
		c.runbooks == nil ||
		c.hostMutator == nil ||
		c.executor == nil ||
		trust != domain.TrustAuthenticatedProbe ||
		proposal.RecommendedRisk == domain.RiskR3 ||
		proposal.AbstainReason == string(domain.ReasonActionNotInCatalog) ||
		proposal.AbstainReason == string(domain.ReasonNotWhitelisted) ||
		proposal.AbstainReason == string(domain.ReasonUntrustedEvidence) ||
		proposal.AbstainReason == string(domain.ReasonRiskForbidsAuto) ||
		(proposal.RecommendedAction != "" && !proposal.RecommendedAction.InClosedCatalog()) {
		return inc, nil, false, nil
	}

	hostCfg := c.hostConfig(inc.PrimaryTargetRef)
	if hostCfg != nil && isControlPlaneHub(hostCfg.Role) {
		return inc, nil, false, nil
	}

	scopes := c.buildScopedFactSets(inc, j, bundle.Facts, hostCfg)
	if len(scopes) == 0 {
		return inc, nil, false, nil
	}

	cand, found, err := c.selectRunbookCandidate(ctx, inc, j, scopes, hostCfg)
	if err != nil {
		return inc, nil, true, err
	}
	if !found {
		return inc, nil, false, nil
	}

	rb := cand.rb
	actionReq := cand.action
	l3Locked := c.policy.RunbookL3Locked(rb.Metadata.Name)
	canAutoL3 := cand.allowed == domain.AutonomyL3 &&
		!l3Locked &&
		rb.Spec.Risk == domain.RiskR1 &&
		rb.Spec.Rollback.Kind != "" &&
		rb.Spec.Rollback.Kind != domain.RollbackNone &&
		actionReq.ActionKind != domain.ActionReclaimAllowlistedFiles

	if !canAutoL3 {
		updated, handled, err := c.enterL2Approval(ctx, inc, j, bundle, proposal, rb, actionReq, l3Locked, d, signalRef)
		return updated, nil, handled, err
	}

	return c.prepareL3Auto(ctx, inc, j, bundle, proposal, trust, rb, actionReq, d, signalRef)
}

func (c *ControlPlane) selectRunbookCandidate(
	ctx context.Context,
	inc domain.Incident,
	j incidentJournal,
	scopes []factScope,
	hostCfg *domain.HostTargetCfg,
) (matchedCandidate, bool, error) {
	var candidates []matchedCandidate
	seen := make(map[string]struct{})

	for _, scope := range scopes {
		matches := c.runbooks.Match(domain.PlaneHost, scope.facts)
		for _, rb := range matches {
			if len(rb.Spec.Actions) == 0 {
				continue
			}
			if rec, err := c.store.GetRunbook(ctx, rb.Metadata.Name); err == nil && !rec.Enabled {
				continue
			} else if err != nil && !errors.Is(err, fsm.ErrNotFound) {
				return matchedCandidate{}, false, err
			}

			allowed := c.allowlistFor(inc.PrimaryTargetRef, rb)
			if allowed.Rank() < domain.AutonomyL2.Rank() {
				continue
			}
			if !scopeCompatibleWithAction(scope, rb.Spec.Actions[0].Kind) {
				continue
			}

			actionReq, ok := c.buildActionRequest(inc, j, rb, scope, hostCfg)
			if !ok {
				continue
			}

			paramsJSON := canonicalParamsJSON(actionReq.Params)
			dedup := rb.Metadata.Name + "\x00" + rb.Metadata.Version + "\x00" + actionReq.TargetRef + "\x00" + paramsJSON
			if _, exists := seen[dedup]; exists {
				continue
			}
			seen[dedup] = struct{}{}

			candidates = append(candidates, matchedCandidate{
				rb:            rb,
				allowed:       allowed,
				action:        actionReq,
				scope:         scope,
				symptomMatch:  symptomMatchesAction(j.symptom, actionReq.ActionKind),
				paramsCompact: paramsJSON,
			})
		}
	}

	if len(candidates) == 0 {
		return matchedCandidate{}, false, nil
	}

	slices.SortFunc(candidates, func(a, b matchedCandidate) int {
		if a.symptomMatch != b.symptomMatch {
			if a.symptomMatch {
				return -1
			}
			return 1
		}
		return cmp.Or(
			strings.Compare(a.rb.Metadata.Name, b.rb.Metadata.Name),
			strings.Compare(a.rb.Metadata.Version, b.rb.Metadata.Version),
			strings.Compare(a.scope.targetRef, b.scope.targetRef),
			strings.Compare(a.paramsCompact, b.paramsCompact),
		)
	})
	return candidates[0], true, nil
}

func scopeCompatibleWithAction(scope factScope, kind domain.ActionKind) bool {
	if scope.resourceKind == "" {
		return true
	}
	switch kind {
	case domain.ActionReclaimAllowlistedFiles:
		return false
	case domain.ActionRestartAllowlistedUnit:
		return scope.resourceKind == "systemd"
	case domain.ActionRestartAllowlistedDocker:
		return scope.resourceKind == "docker"
	case domain.ActionReconcileTunnel:
		return scope.resourceKind == "tunnel" || scope.resourceKind == "systemd"
	case domain.ActionRecycleProcess:
		return scope.resourceKind == "gpu" || scope.resourceKind == "systemd" || scope.resourceKind == "docker"
	default:
		return true
	}
}

func symptomMatchesAction(symptom string, kind domain.ActionKind) bool {
	s := strings.ToLower(strings.TrimSpace(symptom))
	if s == "" {
		return false
	}
	switch kind {
	case domain.ActionReclaimAllowlistedFiles:
		return strings.Contains(s, "disk") || strings.Contains(s, "inode")
	case domain.ActionRestartAllowlistedUnit:
		return strings.Contains(s, "systemd") || s == "service"
	case domain.ActionRestartAllowlistedDocker:
		return strings.Contains(s, "docker") || strings.Contains(s, "container")
	case domain.ActionReconcileTunnel:
		return strings.Contains(s, "tunnel")
	case domain.ActionRecycleProcess:
		return strings.Contains(s, "gpu") || strings.Contains(s, "vllm") || strings.Contains(s, "comfy")
	default:
		return false
	}
}

func (c *ControlPlane) createOrReuseApprovalTicket(
	ctx context.Context,
	inc domain.Incident,
	proposalID string,
	rb runbook.Policy,
	actionReq domain.ActionRequest,
	dryRunDigest string,
	now time.Time,
) (domain.ApprovalTicket, error) {
	paramsJSON := canonicalParamsJSON(actionReq.Params)
	existing, err := c.store.GetLatestApprovalTicket(ctx, inc.IncidentID)
	if err == nil {
		existingParams, pErr := decodeParamsJSON(existing.ParamsJSON)
		if pErr == nil &&
			strings.TrimSpace(existing.Decision) == "" &&
			existing.ExpiresAt.After(now) &&
			existing.IncidentID == inc.IncidentID &&
			existing.RunbookID == rb.Metadata.Name &&
			existing.RunbookVersion == rb.Metadata.Version &&
			strings.TrimSpace(existing.RunbookDigest) != "" &&
			existing.RunbookDigest == rb.Digest &&
			existing.ActionKind == actionReq.ActionKind &&
			existing.TargetRef == actionReq.TargetRef &&
			existing.DryRunDigest == dryRunDigest &&
			canonicalParamsJSON(existingParams) == paramsJSON {
			return existing, nil
		}
	} else if !errors.Is(err, fsm.ErrNotFound) {
		return domain.ApprovalTicket{}, err
	}

	ttl := c.approvalTicketTTL(rb)
	return c.store.CreateApprovalTicket(ctx, domain.ApprovalTicket{
		TicketID:       fsm.NewID("tkt"),
		IncidentID:     inc.IncidentID,
		ProposalID:     proposalID,
		RunbookID:      rb.Metadata.Name,
		RunbookVersion: rb.Metadata.Version,
		RunbookDigest:  rb.Digest,
		DryRunDigest:   dryRunDigest,
		ActionKind:     actionReq.ActionKind,
		TargetRef:      actionReq.TargetRef,
		ParamsJSON:     paramsJSON,
		CreatedAt:      now,
		ExpiresAt:      now.Add(ttl),
	})
}

func (c *ControlPlane) enterL2Approval(
	ctx context.Context,
	inc domain.Incident,
	j incidentJournal,
	bundle domain.EvidenceBundle,
	proposal domain.Proposal,
	rb runbook.Policy,
	actionReq domain.ActionRequest,
	l3Locked bool,
	d correlate.Decision,
	signalRef string,
) (domain.Incident, bool, error) {
	dryCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	plan, dryErr := c.hostMutator.DryRun(dryCtx, actionReq)
	cancel()
	if dryErr != nil || strings.TrimSpace(plan.Digest) == "" {
		prop := c.buildRunbookProposal(inc, bundle, proposal, rb, actionReq, domain.AutonomyL2, domain.DispatchHumanTicket, "")
		prop.Inconclusive = true
		prop.AbstainReason = string(domain.ReasonInconclusive)

		dec := domain.PolicyDecision{
			AllowExecute:   false,
			DispatchTarget: domain.DispatchHumanTicket,
			NextState:      domain.StateEscalated,
			ReasonCodes:    []domain.ReasonCode{domain.ReasonInconclusive},
		}
		propPayload := policyEventData{
			eventData: eventData{
				Proposal:       &prop,
				Decision:       &dec,
				RunbookID:      rb.Metadata.Name,
				RunbookVersion: rb.Metadata.Version,
				RunbookDigest:  rb.Digest,
				UserVisible:    inc.UserVisible,
			},
			Risk:           prop.RecommendedRisk,
			Confidence:     proposalConfidenceOrDefault(prop),
			DispatchTarget: domain.DispatchHumanTicket,
			MuPre:          inc.MuPre,
			MuPost:         inc.MuPost,
		}
		var err error
		inc, err = c.store.Transition(ctx, inc.IncidentID, domain.StateProposed, "policy", "policy_evaluated",
			domain.DispatchHumanTicket, []domain.ReasonCode{domain.ReasonInconclusive}, signalRef, propPayload)
		if err != nil {
			return inc, true, err
		}
		escData := eventData{
			Operation:      "dry_run_failed",
			Proposal:       &prop,
			Decision:       &dec,
			RunbookID:      rb.Metadata.Name,
			RunbookVersion: rb.Metadata.Version,
			RunbookDigest:  rb.Digest,
			UserVisible:    inc.UserVisible,
		}
		c.preparePage(&escData, inc, d.ShouldPage, d.SuppressedReason, j.firstPage)
		inc, err = c.store.Transition(ctx, inc.IncidentID, domain.StateEscalated, "policy", "dry_run_failed",
			domain.DispatchHumanTicket, []domain.ReasonCode{domain.ReasonInconclusive}, "", escData)
		if err != nil {
			return inc, true, err
		}
		_, err = c.readJournal(ctx, inc, true)
		return inc, true, err
	}

	prop := c.buildRunbookProposal(inc, bundle, proposal, rb, actionReq, domain.AutonomyL2, domain.DispatchHumanTicket, plan.Summary)
	reasons := []domain.ReasonCode{domain.ReasonApprovalRequired}
	if l3Locked {
		reasons = append(reasons, domain.ReasonBreaker)
	}
	decision := domain.PolicyDecision{
		AllowExecute:   false,
		DispatchTarget: domain.DispatchHumanTicket,
		NextState:      domain.StateAwaitingApproval,
		ReasonCodes:    reasons,
	}
	policyData := policyEventData{
		eventData: eventData{
			Proposal:       &prop,
			Decision:       &decision,
			RunbookID:      rb.Metadata.Name,
			RunbookVersion: rb.Metadata.Version,
			RunbookDigest:  rb.Digest,
			DryRunSummary:  plan.Summary,
			Action:         &actionReq,
			UserVisible:    inc.UserVisible,
		},
		Risk:           prop.RecommendedRisk,
		Confidence:     proposalConfidenceOrDefault(prop),
		DispatchTarget: domain.DispatchHumanTicket,
		MuPre:          inc.MuPre,
		MuPost:         inc.MuPost,
	}

	var err error
	inc, err = c.store.Transition(ctx, inc.IncidentID, domain.StateProposed, "policy", "policy_evaluated",
		domain.DispatchHumanTicket, reasons, signalRef, policyData)
	if err != nil {
		return inc, true, err
	}

	now := c.now().UTC()
	ticket, err := c.createOrReuseApprovalTicket(ctx, inc, prop.ProposalID, rb, actionReq, plan.Digest, now)
	if err != nil {
		return inc, true, err
	}
	if ticket.ProposalID != "" {
		prop.ProposalID = ticket.ProposalID
	}

	summary := ticket.Summary()
	awaitData := eventData{
		Proposal:       &prop,
		Decision:       &decision,
		RunbookID:      rb.Metadata.Name,
		RunbookVersion: rb.Metadata.Version,
		RunbookDigest:  rb.Digest,
		DryRunSummary:  plan.Summary,
		Approval:       &summary,
		Action:         &actionReq,
		UserVisible:    inc.UserVisible,
	}
	c.preparePage(&awaitData, inc, d.ShouldPage, d.SuppressedReason, j.firstPage)
	if len(awaitData.Channels) == 0 && len(c.channels) > 0 {
		awaitData.Channels = c.channels
	}
	inc, err = c.store.Transition(ctx, inc.IncidentID, domain.StateAwaitingApproval, "policy", "approval_requested",
		domain.DispatchHumanTicket, reasons, "", awaitData)
	if err != nil {
		return inc, true, err
	}
	_, err = c.readJournal(ctx, inc, true)
	return inc, true, err
}

func (c *ControlPlane) prepareL3Auto(
	ctx context.Context,
	inc domain.Incident,
	j incidentJournal,
	bundle domain.EvidenceBundle,
	proposal domain.Proposal,
	trust domain.SourceTrust,
	rb runbook.Policy,
	actionReq domain.ActionRequest,
	d correlate.Decision,
	signalRef string,
) (domain.Incident, *pendingL3Run, bool, error) {
	prop := c.buildRunbookProposal(inc, bundle, proposal, rb, actionReq, domain.AutonomyL3, domain.DispatchRunbookAuto, "")
	decision := domain.PolicyDecision{
		AllowExecute:   true,
		DispatchTarget: domain.DispatchRunbookAuto,
		NextState:      domain.StateExecuting,
	}
	policyData := policyEventData{
		eventData: eventData{
			Proposal:       &prop,
			Decision:       &decision,
			RunbookID:      rb.Metadata.Name,
			RunbookVersion: rb.Metadata.Version,
			RunbookDigest:  rb.Digest,
			Action:         &actionReq,
			UserVisible:    inc.UserVisible,
		},
		Risk:           prop.RecommendedRisk,
		Confidence:     proposalConfidenceOrDefault(prop),
		DispatchTarget: domain.DispatchRunbookAuto,
		MuPre:          inc.MuPre,
		MuPost:         inc.MuPost,
	}

	var err error
	inc, err = c.store.Transition(ctx, inc.IncidentID, domain.StateProposed, "policy", "policy_evaluated",
		domain.DispatchRunbookAuto, nil, signalRef, policyData)
	if err != nil {
		return inc, nil, true, err
	}

	return inc, &pendingL3Run{
		inc:    inc,
		j:      j,
		prop:   prop,
		rb:     rb,
		action: actionReq,
		trust:  trust,
		d:      d,
	}, true, nil
}

func (c *ControlPlane) runPendingL3(ctx context.Context, pending *pendingL3Run) (domain.Incident, error) {
	if pending == nil {
		return domain.Incident{}, nil
	}
	c.activeRuns.Add(1)
	defer c.activeRuns.Done()

	inc := pending.inc
	j := pending.j
	rb := pending.rb
	actionReq := pending.action

	runCtx := context.WithoutCancel(ctx)
	if c.isKillSwitchBlocking(inc.Plane, actionReq.TargetRef) {
		unlock := c.lockTarget(inc.Plane, inc.PrimaryTargetRef)
		current, err := c.store.GetIncident(runCtx, inc.IncidentID)
		if err != nil {
			unlock()
			return inc, err
		}
		if current.State.IsTerminal() {
			unlock()
			return current, nil
		}
		escData := eventData{
			Operation:      "kill_switch_blocked",
			Proposal:       &pending.prop,
			RunbookID:      rb.Metadata.Name,
			RunbookVersion: rb.Metadata.Version,
			RunbookDigest:  rb.Digest,
			Action:         &actionReq,
			UserVisible:    current.UserVisible,
			Channels:       c.channels,
		}
		updated, err := c.store.Transition(runCtx, current.IncidentID, domain.StateEscalated, "runbook-auto", "kill_switch_blocked",
			domain.DispatchHumanTicket, []domain.ReasonCode{domain.ReasonKillSwitchActive}, "", escData)
		if err == nil {
			_, err = c.readJournal(runCtx, updated, true)
		}
		unlock()
		return updated, err
	}

	probeReq := c.remediationProbeRequest(inc, j, rb, actionReq)
	oracles := c.verificationOracles(inc, j, rb, actionReq)
	execReq := execute.Request{
		Incident:       inc,
		Runbook:        rb,
		Action:         actionReq,
		Autonomy:       domain.AutonomyL3,
		HumanApproved:  false,
		Whitelisted:    true,
		EvidenceTrust:  pending.trust,
		Actor:          "runbook-auto",
		ProbeRequest:   probeReq,
		HalfOpenProbe:  c.isBreakerHalfOpen(actionReq.TargetRef),
		PrepareFacts:   oracles.prepare,
		SymptomCleared: oracles.symptomCleared,
		ProbeHealthy:   oracles.probeHealthy,
		ComputeMu:      oracles.computeMu,
	}

	outcome, execErr := c.executor.Run(runCtx, execReq)
	if outcome.Incident.IncidentID == "" {
		return inc, execErr
	}
	if execErr != nil && !outcome.FinalState.IsTerminal() && outcome.FinalState != domain.StateAwaitingApproval {
		return outcome.Incident, execErr
	}

	if outcome.FinalState == domain.StateAwaitingApproval {
		unlock := c.lockTarget(outcome.Incident.Plane, outcome.Incident.PrimaryTargetRef)
		updated, _, err := c.finalizeDowngradedApproval(runCtx, outcome.Incident, j, pending.prop, outcome.Decision, rb, actionReq, pending.d)
		unlock()
		return updated, err
	}

	notifyAlways := outcome.FinalState == domain.StateEscalated || outcome.FinalState == domain.StateRolledBack
	if err := c.enqueueOutcomeNotification(runCtx, outcome.Incident, notifyAlways); err != nil {
		return outcome.Incident, err
	}
	return outcome.Incident, nil
}

func (c *ControlPlane) spawnPendingL3(pending *pendingL3Run) {
	if pending == nil {
		return
	}
	c.activeRuns.Add(1)
	go func() {
		defer c.activeRuns.Done()
		inc, err := c.runPendingL3(context.Background(), pending)
		if err != nil {
			slog.Warn("async L3 remediation failed",
				"incident_id", pending.inc.IncidentID,
				"target", redactConsoleURLs(pending.inc.PrimaryTargetRef),
				"err", redactConsoleURLs(err.Error()))
			if inc.IncidentID == "" || !inc.State.IsTerminal() {
				return
			}
		}
		flushCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, _, flushErr := c.FlushOutbox(flushCtx); flushErr != nil {
			slog.Warn("async L3 outbox flush failed",
				"incident_id", pending.inc.IncidentID,
				"err", redactConsoleURLs(flushErr.Error()))
		}
	}()
}

func (c *ControlPlane) finalizeDowngradedApproval(
	ctx context.Context,
	inc domain.Incident,
	j incidentJournal,
	prop domain.Proposal,
	decision domain.PolicyDecision,
	rb runbook.Policy,
	actionReq domain.ActionRequest,
	d correlate.Decision,
) (domain.Incident, bool, error) {
	current, err := c.store.GetIncident(ctx, inc.IncidentID)
	if err != nil {
		return inc, true, err
	}
	if current.State != domain.StateAwaitingApproval {
		return current, true, nil
	}
	inc = current

	dryCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	plan, dryErr := c.hostMutator.DryRun(dryCtx, actionReq)
	cancel()
	if dryErr != nil || strings.TrimSpace(plan.Digest) == "" {
		escData := eventData{
			Operation:      "dry_run_failed",
			Proposal:       &prop,
			RunbookID:      rb.Metadata.Name,
			RunbookVersion: rb.Metadata.Version,
			RunbookDigest:  rb.Digest,
			UserVisible:    inc.UserVisible,
			Channels:       c.channels,
		}
		updated, err := c.store.Transition(ctx, inc.IncidentID, domain.StateEscalated, "policy", "dry_run_failed",
			domain.DispatchHumanTicket, []domain.ReasonCode{domain.ReasonInconclusive}, "", escData)
		if err != nil {
			return inc, true, err
		}
		_, err = c.readJournal(ctx, updated, true)
		return updated, true, err
	}

	now := c.now().UTC()
	ticket, err := c.createOrReuseApprovalTicket(ctx, inc, prop.ProposalID, rb, actionReq, plan.Digest, now)
	if err != nil {
		return inc, true, err
	}
	if ticket.ProposalID != "" {
		prop.ProposalID = ticket.ProposalID
	}

	prop.RecommendedLevel = domain.AutonomyL2
	prop.DispatchTarget = domain.DispatchHumanTicket
	prop.DryRunSummary = plan.Summary
	summary := ticket.Summary()
	ticketData := eventData{
		Operation:      "approval_ticket_created",
		Proposal:       &prop,
		Decision:       &decision,
		RunbookID:      rb.Metadata.Name,
		RunbookVersion: rb.Metadata.Version,
		RunbookDigest:  rb.Digest,
		DryRunSummary:  plan.Summary,
		Approval:       &summary,
		Action:         &actionReq,
		UserVisible:    inc.UserVisible,
	}
	c.preparePage(&ticketData, inc, d.ShouldPage, d.SuppressedReason, j.firstPage)
	if len(ticketData.Channels) == 0 && len(c.channels) > 0 {
		ticketData.Channels = c.channels
	}
	payload, err := json.Marshal(ticketData)
	if err != nil {
		return inc, true, err
	}
	updated, _, err := c.store.CreateOrGetActiveByDedup(ctx, inc, domain.IncidentEvent{
		Actor:          "policy",
		EventType:      "approval_ticket_created",
		DispatchTarget: domain.DispatchHumanTicket,
		ReasonCodes:    decision.ReasonCodes,
		Timestamp:      now,
		PayloadJSON:    string(payload),
	})
	if err != nil {
		return inc, true, err
	}
	_, err = c.readJournal(ctx, updated, true)
	return updated, true, err
}

func (c *ControlPlane) buildRunbookProposal(
	inc domain.Incident,
	bundle domain.EvidenceBundle,
	base domain.Proposal,
	rb runbook.Policy,
	actionReq domain.ActionRequest,
	level domain.AutonomyLevel,
	dispatchTarget domain.DispatchTarget,
	dryRunSummary string,
) domain.Proposal {
	prop := base
	if prop.ProposalID == "" {
		prop.ProposalID = fsm.NewID("prop")
	}
	prop.IncidentID = inc.IncidentID
	// Never carry untrusted Advisor prose or hypotheses onto a deterministic runbook card.
	if prop.DiagnoserMode != diagnose.ModeDeterministicRule {
		prop.Summary = ""
		prop.Hypotheses = nil
	}
	if strings.TrimSpace(prop.Summary) == "" {
		prop.Summary = fmt.Sprintf("Runbook %s@%s matched %s", rb.Metadata.Name, rb.Metadata.Version, inc.PrimaryTargetRef)
	}
	prop.RecommendedAction = actionReq.ActionKind
	prop.RecommendedRisk = rb.Spec.Risk
	prop.RecommendedLevel = level
	prop.DispatchTarget = dispatchTarget
	prop.RunbookID = rb.Metadata.Name
	prop.RollbackKind = rb.Spec.Rollback.Kind
	prop.DryRunSummary = dryRunSummary
	prop.PostCheckPlan = formatPostCheckPlan(rb)
	prop.Inconclusive = false
	prop.AbstainReason = ""
	prop.DiagnoserMode = diagnose.ModeDeterministicRule
	if len(prop.EvidenceHashes) == 0 && len(bundle.SnapshotRefs) > 0 {
		prop.EvidenceHashes = slices.Clone(bundle.SnapshotRefs)
	}
	if prop.CreatedAt.IsZero() {
		prop.CreatedAt = c.now().UTC()
	}
	return prop
}

func proposalConfidenceOrDefault(prop domain.Proposal) float64 {
	conf := confidence(prop)
	if conf <= 0 {
		return 1.0
	}
	return conf
}

func formatPostCheckPlan(rb runbook.Policy) string {
	window := rb.Spec.PostCheck.WindowSeconds
	if window <= 0 {
		window = rb.Spec.Gates.VerifyStableWindowSeconds
	}
	if window <= 0 {
		if rb.Spec.Risk == domain.RiskR1 {
			window = 180
		} else {
			window = 300
		}
	}
	if len(rb.Spec.PostCheck.All) == 0 {
		return fmt.Sprintf("Verify probe health stably for %ds", window)
	}
	fields := make([]string, 0, len(rb.Spec.PostCheck.All))
	for _, pred := range rb.Spec.PostCheck.All {
		fields = append(fields, fmt.Sprintf("%s %s %v", pred.Field, pred.Op, pred.Value))
	}
	return fmt.Sprintf("Verify %s stably for %ds", strings.Join(fields, " & "), window)
}

func (c *ControlPlane) approvalTicketTTL(rb runbook.Policy) time.Duration {
	ttl := c.defaults.ApprovalTicketTTL
	if ttl <= 0 {
		ttl = 1800 * time.Second
	}
	if rb.Spec.Gates.ApprovalTimeoutSeconds > 0 {
		rbTTL := time.Duration(rb.Spec.Gates.ApprovalTimeoutSeconds) * time.Second
		if rbTTL < ttl {
			ttl = rbTTL
		}
	}
	return ttl
}

func (c *ControlPlane) approvalReminderInterval(runbookID, version string) time.Duration {
	interval := c.defaults.ApprovalReminderInterval
	if interval <= 0 {
		interval = 900 * time.Second
	}
	if c.runbooks != nil && runbookID != "" && version != "" {
		if rb, err := c.runbooks.Get(runbookID, version); err == nil && rb.Spec.Gates.ApprovalReminderSeconds > 0 {
			rbInterval := time.Duration(rb.Spec.Gates.ApprovalReminderSeconds) * time.Second
			if rbInterval < interval {
				interval = rbInterval
			}
		}
	}
	return interval
}

func (c *ControlPlane) isBreakerHalfOpen(targetRef string) bool {
	if c.policy == nil {
		return false
	}
	snap := c.policy.SnapshotState()
	b, ok := snap.Breakers[targetRef]
	if !ok {
		return false
	}
	if b.State == domain.BreakerHalfOpen {
		return true
	}
	now := c.now().UTC()
	return b.State == domain.BreakerOpen && !b.OpenUntil.IsZero() && !now.Before(b.OpenUntil)
}

// ApproveIncident validates and executes an operator-approved L2 plan.
func (c *ControlPlane) ApproveIncident(ctx context.Context, id, ticketID, actor string) (domain.Incident, error) {
	actor = strings.TrimSpace(actor)
	id = strings.TrimSpace(id)
	ticketID = strings.TrimSpace(ticketID)
	if actor == "" || id == "" {
		return domain.Incident{}, fmt.Errorf("%w: incident id and actor are required", ErrInvalidCommand)
	}
	inc, err := c.store.GetIncident(ctx, id)
	if err != nil {
		return domain.Incident{}, err
	}

	unlock := c.lockTarget(inc.Plane, inc.PrimaryTargetRef)
	inc, j, rb, actionReq, approvedTicket, err := c.prepareApproveLocked(ctx, id, ticketID, actor)
	unlock()
	if err != nil {
		if inc.IncidentID != "" && inc.State.IsTerminal() {
			flushCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			_, _, flushErr := c.FlushOutbox(flushCtx)
			cancel()
			return inc, errors.Join(err, flushErr)
		}
		return inc, err
	}

	c.activeRuns.Add(1)
	defer c.activeRuns.Done()

	probeReq := c.remediationProbeRequest(inc, j, rb, actionReq)
	oracles := c.verificationOracles(inc, j, rb, actionReq)
	execReq := execute.Request{
		Incident:       inc,
		Runbook:        rb,
		Action:         actionReq,
		Autonomy:       domain.AutonomyL2,
		HumanApproved:  true,
		Whitelisted:    true,
		EvidenceTrust:  domain.TrustAuthenticatedProbe,
		TicketID:       approvedTicket.TicketID,
		Actor:          actor,
		DryRunDigest:   approvedTicket.DryRunDigest,
		ProbeRequest:   probeReq,
		HalfOpenProbe:  c.isBreakerHalfOpen(actionReq.TargetRef),
		PrepareFacts:   oracles.prepare,
		SymptomCleared: oracles.symptomCleared,
		ProbeHealthy:   oracles.probeHealthy,
		ComputeMu:      oracles.computeMu,
	}

	runCtx := context.WithoutCancel(ctx)
	outcome, execErr := c.executor.Run(runCtx, execReq)
	updated := outcome.Incident
	var safetyErr error
	if execErr != nil && outcome.FinalState == domain.StateAwaitingApproval &&
		!strings.Contains(execErr.Error(), "already has an execution in flight") {
		unlock := c.lockTarget(inc.Plane, inc.PrimaryTargetRef)
		curInc, curErr := c.store.GetIncident(runCtx, inc.IncidentID)
		curTicket, tktErr := c.store.GetApprovalTicket(runCtx, approvedTicket.TicketID)
		steps, stepErr := c.store.ListStepsByIncident(runCtx, inc.IncidentID)
		if curErr == nil && tktErr == nil && stepErr == nil &&
			curInc.State == domain.StateAwaitingApproval &&
			curTicket.Decision == "approved" &&
			len(steps) == 0 {
			summary := curTicket.Summary()
			escData := eventData{
				Operation:      "approval_execution_failed",
				RunbookID:      curTicket.RunbookID,
				RunbookVersion: curTicket.RunbookVersion,
				RunbookDigest:  rb.Digest,
				Approval:       &summary,
				UserVisible:    curInc.UserVisible,
				Channels:       c.channels,
			}
			escInc, escErr := c.store.Transition(runCtx, curInc.IncidentID, domain.StateEscalated, "system", "approval_execution_failed",
				domain.DispatchHumanTicket, []domain.ReasonCode{domain.ReasonInconclusive}, "", escData)
			if escErr != nil {
				safetyErr = escErr
			} else {
				updated = escInc
				outcome.FinalState = escInc.State
				_, safetyErr = c.readJournal(runCtx, escInc, true)
			}
		}
		unlock()
	}
	if updated.IncidentID == "" {
		return inc, errors.Join(execErr, safetyErr)
	}

	var notifyErr error
	if outcome.FinalState != domain.StateAwaitingApproval {
		notifyAlways := outcome.FinalState == domain.StateEscalated ||
			outcome.FinalState == domain.StateRolledBack ||
			updated.UserVisible ||
			approvedTicket.TicketID != ""
		notifyErr = c.enqueueOutcomeNotification(runCtx, updated, notifyAlways)
	}

	var flushErr error
	if execErr == nil || updated.State.IsTerminal() {
		flushCtx, cancel := context.WithTimeout(runCtx, 10*time.Second)
		defer cancel()
		_, _, flushErr = c.FlushOutbox(flushCtx)
	}
	return updated, errors.Join(execErr, safetyErr, notifyErr, flushErr)
}

func (c *ControlPlane) prepareApproveLocked(
	ctx context.Context,
	id, ticketID, actor string,
) (domain.Incident, incidentJournal, runbook.Policy, domain.ActionRequest, domain.ApprovalTicket, error) {
	inc, err := c.store.GetIncident(ctx, id)
	if err != nil {
		return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{}, err
	}
	if inc.Plane != domain.PlaneHost {
		return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{},
			fmt.Errorf("%w: only host incidents support remediation approval", fsm.ErrInvalidTransition)
	}
	if inc.State != domain.StateAwaitingApproval {
		return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{},
			fmt.Errorf("%w: incident %s is in state %s", fsm.ErrInvalidTransition, inc.IncidentID, inc.State)
	}
	if !c.cfg.Remediation.Enabled || c.runbooks == nil || c.hostMutator == nil || c.executor == nil {
		return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{}, ErrRemediationDisabled
	}

	ticketID = strings.TrimSpace(ticketID)
	if ticketID == "" {
		return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{},
			fmt.Errorf("%w: approval requires explicit ticket_id", ErrInvalidCommand)
	}

	ticket, err := c.store.GetApprovalTicket(ctx, ticketID)
	if errors.Is(err, fsm.ErrNotFound) {
		return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{}, ErrTicketNotFound
	}
	if err != nil {
		return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{}, err
	}
	if ticket.IncidentID != id {
		return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{}, ErrTicketMismatch
	}
	if strings.TrimSpace(ticket.Decision) != "" {
		return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{},
			fmt.Errorf("%w: ticket %s already %s", fsm.ErrTicketAlreadyDecided, ticket.TicketID, ticket.Decision)
	}

	now := c.now().UTC()
	if !ticket.ExpiresAt.After(now) {
		expiredInc, expErr := c.expireIncidentTicketLocked(ctx, inc, ticket)
		return expiredInc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{},
			errors.Join(fsm.ErrTicketExpired, expErr)
	}

	if ticket.TargetRef != inc.PrimaryTargetRef {
		return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{},
			fmt.Errorf("%w: ticket target %q does not match incident target %q", ErrTicketMismatch, ticket.TargetRef, inc.PrimaryTargetRef)
	}

	j, err := c.readJournal(ctx, inc, false)
	if err != nil {
		return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{}, err
	}

	if strings.TrimSpace(ticket.ProposalID) == "" ||
		j.proposal == nil ||
		strings.TrimSpace(j.proposal.ProposalID) == "" ||
		ticket.ProposalID != j.proposal.ProposalID {
		return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{},
			fmt.Errorf("%w: approval ticket proposal mismatch", ErrTicketMismatch)
	}

	if j.proposal.Inconclusive ||
		j.proposal.RecommendedRisk == domain.RiskR3 ||
		j.proposal.AbstainReason == string(domain.ReasonUntrustedEvidence) ||
		j.proposal.AbstainReason == string(domain.ReasonActionNotInCatalog) ||
		j.proposal.AbstainReason == string(domain.ReasonNotWhitelisted) ||
		j.proposal.AbstainReason == string(domain.ReasonRiskForbidsAuto) ||
		(j.proposal.RecommendedAction != "" && !j.proposal.RecommendedAction.InClosedCatalog()) {
		return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{},
			fmt.Errorf("%w: proposal %s is not eligible for approval execution", execute.ErrPolicyDenied, j.proposal.ProposalID)
	}

	if (j.runbookID != "" && ticket.RunbookID != j.runbookID) ||
		(j.runbookVersion != "" && ticket.RunbookVersion != j.runbookVersion) ||
		(j.proposal.RunbookID != "" && ticket.RunbookID != j.proposal.RunbookID) ||
		(j.proposal.RecommendedAction != "" && ticket.ActionKind != j.proposal.RecommendedAction) {
		return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{},
			fmt.Errorf("%w: approval ticket runbook %s@%s does not match journal %s@%s",
				ErrTicketMismatch, ticket.RunbookID, ticket.RunbookVersion, j.runbookID, j.runbookVersion)
	}

	rb, err := c.runbooks.Get(ticket.RunbookID, ticket.RunbookVersion)
	if err != nil {
		return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{},
			fmt.Errorf("%w: runbook %s@%s unavailable", execute.ErrPolicyDenied, ticket.RunbookID, ticket.RunbookVersion)
	}
	if strings.TrimSpace(rb.Digest) == "" {
		return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{},
			fmt.Errorf("%w: runbook %s@%s missing digest", execute.ErrPolicyDenied, rb.Metadata.Name, rb.Metadata.Version)
	}
	ticketDigest := strings.TrimSpace(ticket.RunbookDigest)
	journalDigest := strings.TrimSpace(j.runbookDigest)
	if ticketDigest == "" {
		return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{},
			fmt.Errorf("%w: approval ticket %s missing runbook digest", execute.ErrPolicyDenied, ticket.TicketID)
	}
	if journalDigest != "" && ticketDigest != journalDigest {
		return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{},
			fmt.Errorf("%w: approval ticket runbook digest does not match journal", execute.ErrPolicyDenied)
	}
	expectedDigest := ticketDigest
	if rb.Digest != expectedDigest {
		return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{},
			fmt.Errorf("%w: runbook %s@%s digest changed since approval ticket creation", execute.ErrPolicyDenied, rb.Metadata.Name, rb.Metadata.Version)
	}
	if rec, err := c.store.GetRunbook(ctx, rb.Metadata.Name); err == nil {
		if !rec.Enabled {
			return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{},
				fmt.Errorf("%w: runbook %s is disabled", execute.ErrPolicyDenied, rb.Metadata.Name)
		}
		if rec.RunbookVersion == rb.Metadata.Version && rec.Digest != "" && rec.Digest != rb.Digest {
			return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{},
				fmt.Errorf("%w: runbook %s@%s digest mismatch against registry", execute.ErrPolicyDenied, rb.Metadata.Name, rb.Metadata.Version)
		}
	} else if !errors.Is(err, fsm.ErrNotFound) {
		return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{}, err
	}

	hostCfg := c.hostConfig(ticket.TargetRef)
	if hostCfg != nil && isControlPlaneHub(hostCfg.Role) {
		return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{},
			fmt.Errorf("%w: target %s is a control-plane-hub", execute.ErrPolicyDenied, ticket.TargetRef)
	}
	if len(c.cfg.Hosts) > 0 && hostCfg == nil {
		return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{},
			fmt.Errorf("%w: target %s is not a registered host", execute.ErrPolicyDenied, ticket.TargetRef)
	}
	if c.allowlistFor(ticket.TargetRef, rb).Rank() < domain.AutonomyL2.Rank() {
		return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{},
			fmt.Errorf("%w: target %s is not allowlisted for %s@%s", execute.ErrPolicyDenied, ticket.TargetRef, rb.Metadata.Name, rb.Metadata.Version)
	}

	actionReq, err := c.reconstructActionRequest(inc, j, ticket, rb)
	if err != nil {
		return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{},
			fmt.Errorf("%w: %v", execute.ErrPolicyDenied, err)
	}

	if c.isKillSwitchBlocking(inc.Plane, ticket.TargetRef) {
		escInc, escErr := c.escalateKillSwitchTicketLocked(ctx, inc, ticket, rb.Digest)
		return escInc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{},
			errors.Join(fmt.Errorf("%w: kill switch active", execute.ErrPolicyDenied), escErr)
	}

	dryCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	plan, dryErr := c.hostMutator.DryRun(dryCtx, actionReq)
	cancel()
	if dryErr != nil || strings.TrimSpace(plan.Digest) == "" {
		if dryErr != nil {
			return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{},
				fmt.Errorf("%w: dry-run verification failed: %w", execute.ErrPolicyDenied, dryErr)
		}
		return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{},
			fmt.Errorf("%w: dry-run verification failed: empty digest", execute.ErrPolicyDenied)
	}
	if plan.Digest != ticket.DryRunDigest {
		escInc, escErr := c.escalateTamperedTicketLocked(ctx, inc, ticket, "dry-run digest mismatch")
		return escInc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{},
			errors.Join(fmt.Errorf("%w: dry-run digest mismatch", execute.ErrPolicyDenied), escErr)
	}

	approvedTicket, err := c.store.DecideApprovalTicket(ctx, ticket.TicketID, "approved", actor, "")
	if errors.Is(err, fsm.ErrTicketExpired) {
		expiredInc, expErr := c.expireIncidentTicketLocked(ctx, inc, ticket)
		return expiredInc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{},
			errors.Join(fsm.ErrTicketExpired, expErr)
	}
	if err != nil {
		return inc, incidentJournal{}, runbook.Policy{}, domain.ActionRequest{}, domain.ApprovalTicket{}, err
	}

	return inc, j, rb, actionReq, approvedTicket, nil
}

func (c *ControlPlane) expireIncidentTicketLocked(ctx context.Context, inc domain.Incident, ticket domain.ApprovalTicket) (domain.Incident, error) {
	decided, err := c.store.DecideApprovalTicket(ctx, ticket.TicketID, "expired", "system", "approval ticket expired")
	if err != nil && !errors.Is(err, fsm.ErrTicketAlreadyDecided) {
		return inc, err
	}
	if err == nil {
		ticket = decided
	} else if refreshed, rerr := c.store.GetApprovalTicket(ctx, ticket.TicketID); rerr == nil {
		ticket = refreshed
	}
	if inc.State.IsTerminal() {
		return inc, nil
	}
	summary := ticket.Summary()
	data := eventData{
		Operation:      "approval_expired",
		RunbookID:      ticket.RunbookID,
		RunbookVersion: ticket.RunbookVersion,
		Approval:       &summary,
		UserVisible:    inc.UserVisible,
		Channels:       c.channels,
	}
	updated, err := c.store.Transition(ctx, inc.IncidentID, domain.StateEscalated, "system", "approval_expired",
		domain.DispatchHumanTicket, []domain.ReasonCode{domain.ReasonApprovalExpired}, "", data)
	if err != nil {
		return inc, err
	}
	_, err = c.readJournal(ctx, updated, true)
	return updated, err
}

func (c *ControlPlane) escalateKillSwitchTicketLocked(ctx context.Context, inc domain.Incident, ticket domain.ApprovalTicket, runbookDigest string) (domain.Incident, error) {
	decided, err := c.store.DecideApprovalTicket(ctx, ticket.TicketID, "rejected", "system", "kill-switch active")
	if err != nil && !errors.Is(err, fsm.ErrTicketAlreadyDecided) {
		return inc, err
	}
	if err == nil {
		ticket = decided
	} else if refreshed, rerr := c.store.GetApprovalTicket(ctx, ticket.TicketID); rerr == nil {
		ticket = refreshed
	}
	summary := ticket.Summary()
	data := eventData{
		Operation:      "kill_switch_blocked",
		RunbookID:      ticket.RunbookID,
		RunbookVersion: ticket.RunbookVersion,
		RunbookDigest:  runbookDigest,
		Approval:       &summary,
		UserVisible:    inc.UserVisible,
		Channels:       c.channels,
	}
	updated, err := c.store.Transition(ctx, inc.IncidentID, domain.StateEscalated, "system", "kill_switch_blocked",
		domain.DispatchHumanTicket, []domain.ReasonCode{domain.ReasonKillSwitchActive}, "", data)
	if err != nil {
		return inc, err
	}
	_, err = c.readJournal(ctx, updated, true)
	return updated, err
}

func (c *ControlPlane) escalateTamperedTicketLocked(ctx context.Context, inc domain.Incident, ticket domain.ApprovalTicket, reason string) (domain.Incident, error) {
	decided, err := c.store.DecideApprovalTicket(ctx, ticket.TicketID, "rejected", "system", reason)
	if err != nil && !errors.Is(err, fsm.ErrTicketAlreadyDecided) {
		return inc, err
	}
	if err == nil {
		ticket = decided
	} else if refreshed, rerr := c.store.GetApprovalTicket(ctx, ticket.TicketID); rerr == nil {
		ticket = refreshed
	}
	summary := ticket.Summary()
	data := eventData{
		Operation:      "approval_tampered",
		RunbookID:      ticket.RunbookID,
		RunbookVersion: ticket.RunbookVersion,
		Approval:       &summary,
		UserVisible:    inc.UserVisible,
		Channels:       c.channels,
	}
	updated, err := c.store.Transition(ctx, inc.IncidentID, domain.StateEscalated, "system", "approval_tampered",
		domain.DispatchHumanTicket, []domain.ReasonCode{domain.ReasonApprovalRequired}, "", data)
	if err != nil {
		return inc, err
	}
	_, err = c.readJournal(ctx, updated, true)
	return updated, err
}

func (c *ControlPlane) reconstructActionRequest(
	inc domain.Incident,
	j incidentJournal,
	ticket domain.ApprovalTicket,
	rb runbook.Policy,
) (domain.ActionRequest, error) {
	if ticket.TargetRef != inc.PrimaryTargetRef {
		return domain.ActionRequest{}, fmt.Errorf("ticket target %q does not match incident target %q", ticket.TargetRef, inc.PrimaryTargetRef)
	}
	hostCfg := c.hostConfig(ticket.TargetRef)
	if hostCfg != nil && isControlPlaneHub(hostCfg.Role) {
		return domain.ActionRequest{}, fmt.Errorf("target %s is a control-plane-hub", ticket.TargetRef)
	}
	if len(c.cfg.Hosts) > 0 && hostCfg == nil {
		return domain.ActionRequest{}, fmt.Errorf("target %s is not a registered host", ticket.TargetRef)
	}

	var matchedSpec *runbook.ActionSpec
	for i := range rb.Spec.Actions {
		if rb.Spec.Actions[i].Kind == ticket.ActionKind {
			matchedSpec = &rb.Spec.Actions[i]
			break
		}
	}
	if matchedSpec == nil {
		return domain.ActionRequest{}, fmt.Errorf("runbook %s does not declare action %s", rb.Metadata.Name, ticket.ActionKind)
	}

	params, err := decodeParamsJSON(ticket.ParamsJSON)
	if err != nil {
		return domain.ActionRequest{}, fmt.Errorf("decode ticket params: %w", err)
	}

	req := domain.ActionRequest{
		IncidentID:     inc.IncidentID,
		RunbookID:      ticket.RunbookID,
		RunbookVersion: ticket.RunbookVersion,
		Plane:          domain.PlaneHost,
		TargetRef:      ticket.TargetRef,
		ActionKind:     ticket.ActionKind,
		RollbackKind:   rb.Spec.Rollback.Kind,
		Risk:           rb.Spec.Risk,
		HubID:          c.cfg.HubID,
		Params:         params,
		Idempotent:     ticket.ActionKind != domain.ActionReclaimAllowlistedFiles,
	}
	if matchedSpec.Kind == domain.ActionReclaimAllowlistedFiles {
		req.AllowPrefixes = slices.Clone(matchedSpec.AllowPrefixes)
		req.DenyPrefixes = slices.Clone(matchedSpec.DenyPrefixes)
		req.MaxBytes = effectiveReclaimMaxBytes(rb, *matchedSpec)
		req.MinAgeHours = matchedSpec.MinAgeHours
	}
	if matchedSpec.Kind == domain.ActionRestartAllowlistedDocker {
		req.RequireLabel = matchedSpec.RequireLabel
	}

	if j.action != nil {
		if j.action.ActionKind != ticket.ActionKind ||
			j.action.TargetRef != ticket.TargetRef ||
			canonicalParamsJSON(j.action.Params) != canonicalParamsJSON(req.Params) {
			return domain.ActionRequest{}, fmt.Errorf("approval ticket action does not match journal action")
		}
	}

	if err := validateReconstructedParams(req, *matchedSpec, hostCfg); err != nil {
		return domain.ActionRequest{}, err
	}
	return req, nil
}

func validateReconstructedParams(req domain.ActionRequest, spec runbook.ActionSpec, hostCfg *domain.HostTargetCfg) error {
	switch req.ActionKind {
	case domain.ActionReclaimAllowlistedFiles:
		if _, _, isRes := parseHostResourceRef(req.TargetRef); isRes {
			return fmt.Errorf("reclaim action requires a host target, got %q", req.TargetRef)
		}
		if spec.FollowSymlink || len(req.AllowPrefixes) == 0 {
			return fmt.Errorf("reclaim action requires allowPrefixes without followSymlinks")
		}
		if req.MaxBytes < 0 || req.MaxBytes > maxHostReclaimBytes || req.MinAgeHours < 0 {
			return fmt.Errorf("reclaim limits out of bounds")
		}
		for _, allow := range req.AllowPrefixes {
			if !safeReclaimPrefix(allow) || strings.HasPrefix(allow, "/var/tmp/aegisfleet-lock-") || prefixInList(allow, req.DenyPrefixes) {
				return fmt.Errorf("unsafe allowPrefix %q", allow)
			}
		}
		for k := range req.Params {
			if k != "prefixes" {
				return fmt.Errorf("unexpected param %q for %s", k, req.ActionKind)
			}
		}
		if raw, ok := req.Params["prefixes"]; ok {
			parts := strings.Split(raw, ",")
			for _, p := range parts {
				if strings.TrimSpace(p) != p || !safeReclaimPrefix(p) || strings.HasPrefix(p, "/var/tmp/aegisfleet-lock-") {
					return fmt.Errorf("unsafe reclaim prefix %q", p)
				}
				if prefixInList(p, req.DenyPrefixes) {
					return fmt.Errorf("reclaim prefix %q is denied", p)
				}
				if !prefixInList(p, req.AllowPrefixes) {
					return fmt.Errorf("reclaim prefix %q is outside allowPrefixes", p)
				}
			}
		}
		return nil

	case domain.ActionRestartAllowlistedUnit:
		for k := range req.Params {
			if k != "unit" {
				return fmt.Errorf("unexpected param %q for %s", k, req.ActionKind)
			}
		}
		unit, ok := req.Params["unit"]
		if !ok || strings.TrimSpace(unit) != unit {
			return fmt.Errorf("missing or invalid unit param for %s", req.ActionKind)
		}
		registered, valid := validateUnitTarget(unit, spec, hostCfg)
		if !valid || registered != unit {
			return fmt.Errorf("unit %q is not allowlisted or registered", unit)
		}
		if kind, name, isRes := parseHostResourceRef(req.TargetRef); isRes && (kind != "systemd" || !systemdNamesEqual(name, unit)) {
			return fmt.Errorf("unit %q does not match target %q", unit, req.TargetRef)
		}
		return nil

	case domain.ActionRestartAllowlistedDocker:
		for k := range req.Params {
			if k != "container" {
				return fmt.Errorf("unexpected param %q for %s", k, req.ActionKind)
			}
		}
		container, ok := req.Params["container"]
		if !ok || strings.TrimSpace(container) != container || !validateContainerTarget(container, spec, hostCfg) {
			return fmt.Errorf("container %q is not allowlisted or registered", container)
		}
		if kind, name, isRes := parseHostResourceRef(req.TargetRef); isRes && (kind != "docker" || name != container) {
			return fmt.Errorf("container %q does not match target %q", container, req.TargetRef)
		}
		return nil

	case domain.ActionReconcileTunnel:
		for k := range req.Params {
			if k != "unit" && k != "port" {
				return fmt.Errorf("unexpected param %q for %s", k, req.ActionKind)
			}
		}
		unit, ok := req.Params["unit"]
		if !ok || strings.TrimSpace(unit) != unit {
			return fmt.Errorf("missing or invalid unit param for %s", req.ActionKind)
		}
		registered, valid := validateUnitTarget(unit, spec, hostCfg)
		if !valid || registered != unit {
			return fmt.Errorf("tunnel unit %q is not allowlisted or registered", unit)
		}
		portStr, hasPort := req.Params["port"]
		if hasPort {
			if strings.TrimSpace(portStr) != portStr || portStr == "" {
				return fmt.Errorf("invalid tunnel port %q", portStr)
			}
			portNum, err := strconv.Atoi(portStr)
			if err != nil || portNum < 1 || portNum > 65535 || strconv.Itoa(portNum) != portStr {
				return fmt.Errorf("invalid tunnel port %q", portStr)
			}
			if hostCfg != nil && !slices.Contains(hostCfg.TunnelPorts, portNum) {
				return fmt.Errorf("tunnel port %d is not registered on host", portNum)
			}
		} else if hostCfg != nil && len(hostCfg.TunnelPorts) > 1 {
			return fmt.Errorf("tunnel action requires an explicit registered port")
		}
		if kind, name, isRes := parseHostResourceRef(req.TargetRef); isRes {
			switch kind {
			case "tunnel":
				if hasPort && name != portStr {
					return fmt.Errorf("tunnel port %q does not match target %q", portStr, req.TargetRef)
				}
			case "systemd":
				if !systemdNamesEqual(name, unit) {
					return fmt.Errorf("tunnel unit %q does not match target %q", unit, req.TargetRef)
				}
			default:
				return fmt.Errorf("incompatible target %q for %s", req.TargetRef, req.ActionKind)
			}
		}
		return nil

	case domain.ActionRecycleProcess:
		for k := range req.Params {
			switch k {
			case "process", "hardwareXid", "unit", "container":
			default:
				return fmt.Errorf("unexpected param %q for %s", k, req.ActionKind)
			}
		}
		process := req.Params["process"]
		if process != "vllm" && process != "comfyui" {
			return fmt.Errorf("unsupported recycle process %q", process)
		}
		if len(spec.AllowNames) > 0 && !slices.Contains(spec.AllowNames, process) {
			return fmt.Errorf("recycle process %q is not allowlisted", process)
		}
		if slices.Contains(spec.DenyNames, process) {
			return fmt.Errorf("recycle process %q is denied", process)
		}
		if req.Params["hardwareXid"] != "false" {
			return fmt.Errorf("recycle process requires hardwareXid=false")
		}
		unit, hasUnit := req.Params["unit"]
		container, hasContainer := req.Params["container"]
		if hasUnit == hasContainer {
			return fmt.Errorf("recycle process requires exactly one of unit or container")
		}
		if hasUnit {
			if unit == "" || strings.TrimSpace(unit) != unit || isCoreDeniedUnit(unit) {
				return fmt.Errorf("invalid or denied recycle unit %q", unit)
			}
			if hostCfg != nil && !slices.Contains(hostCfg.SystemdUnits, unit) {
				return fmt.Errorf("recycle unit %q is not registered on host", unit)
			}
		}
		if hasContainer {
			if container == "" || strings.TrimSpace(container) != container || isCoreDeniedUnit(container) {
				return fmt.Errorf("invalid or denied recycle container %q", container)
			}
			if hostCfg != nil && !slices.Contains(hostCfg.DockerNames, container) {
				return fmt.Errorf("recycle container %q is not registered on host", container)
			}
		}
		if kind, name, isRes := parseHostResourceRef(req.TargetRef); isRes {
			switch kind {
			case "systemd":
				if !hasUnit || !systemdNamesEqual(name, unit) {
					return fmt.Errorf("recycle unit %q does not match target %q", unit, req.TargetRef)
				}
			case "docker":
				if !hasContainer || name != container {
					return fmt.Errorf("recycle container %q does not match target %q", container, req.TargetRef)
				}
			case "gpu":
			default:
				return fmt.Errorf("incompatible target %q for %s", req.TargetRef, req.ActionKind)
			}
		}
		return nil

	default:
		return fmt.Errorf("unsupported host action %q", req.ActionKind)
	}
}

// RejectIncident rejects an open L2 approval ticket and escalates the incident.
func (c *ControlPlane) RejectIncident(ctx context.Context, id, ticketID, actor, reason string) (domain.Incident, error) {
	actor = strings.TrimSpace(actor)
	id = strings.TrimSpace(id)
	ticketID = strings.TrimSpace(ticketID)
	reason = strings.TrimSpace(reason)
	if actor == "" || id == "" {
		return domain.Incident{}, fmt.Errorf("%w: incident id and actor are required", ErrInvalidCommand)
	}
	inc, err := c.store.GetIncident(ctx, id)
	if err != nil {
		return domain.Incident{}, err
	}

	unlock := c.lockTarget(inc.Plane, inc.PrimaryTargetRef)
	updated, err := c.rejectIncidentLocked(ctx, id, ticketID, actor, reason)
	unlock()
	return c.completeMutation(ctx, updated, err)
}

func (c *ControlPlane) rejectIncidentLocked(ctx context.Context, id, ticketID, actor, reason string) (domain.Incident, error) {
	inc, err := c.store.GetIncident(ctx, id)
	if err != nil {
		return inc, err
	}
	if inc.State != domain.StateAwaitingApproval {
		return inc, fmt.Errorf("%w: incident %s is in state %s", fsm.ErrInvalidTransition, inc.IncidentID, inc.State)
	}

	var (
		ticket    domain.ApprovalTicket
		hasTicket bool
	)
	if ticketID != "" {
		ticket, err = c.store.GetApprovalTicket(ctx, ticketID)
		if errors.Is(err, fsm.ErrNotFound) {
			return inc, ErrTicketNotFound
		}
		if err != nil {
			return inc, err
		}
		if ticket.IncidentID != id {
			return inc, ErrTicketMismatch
		}
		hasTicket = true
	} else {
		ticket, err = c.store.GetLatestApprovalTicket(ctx, id)
		if err == nil {
			hasTicket = true
		} else if !errors.Is(err, fsm.ErrNotFound) {
			return inc, err
		}
	}

	data := eventData{
		Operation:   "reject",
		UserVisible: inc.UserVisible,
		Channels:    c.channels,
	}
	if hasTicket {
		decided, err := c.store.DecideApprovalTicket(ctx, ticket.TicketID, "rejected", actor, reason)
		if err != nil {
			return inc, err
		}
		summary := decided.Summary()
		data.Approval = &summary
		data.RunbookID = decided.RunbookID
		data.RunbookVersion = decided.RunbookVersion
	}

	updated, err := c.store.Transition(ctx, inc.IncidentID, domain.StateEscalated, actor, "approval_rejected",
		domain.DispatchHumanTicket, []domain.ReasonCode{domain.ReasonApprovalRequired}, "", data)
	if err != nil {
		return inc, err
	}
	_, err = c.readJournal(ctx, updated, true)
	return updated, err
}

// SetKillSwitch arms or clears an emergency stop and persists guardrail state.
func (c *ControlPlane) SetKillSwitch(ctx context.Context, scope, target string, state domain.KillSwitchState, actor string) error {
	actor = strings.TrimSpace(actor)
	scope = strings.ToLower(strings.TrimSpace(scope))
	target = strings.TrimSpace(target)
	state = domain.KillSwitchState(strings.ToLower(strings.TrimSpace(string(state))))

	if actor == "" {
		return fmt.Errorf("%w: actor is required", ErrInvalidCommand)
	}
	switch state {
	case domain.KillSwitchClear, domain.KillSwitchFleet, domain.KillSwitchPlane, domain.KillSwitchTarget:
	default:
		return fmt.Errorf("%w: invalid kill-switch state %q", ErrInvalidCommand, state)
	}
	switch scope {
	case "fleet":
		if target != "" && target != "fleet" {
			return fmt.Errorf("%w: fleet scope does not accept target %q", ErrInvalidCommand, target)
		}
		target = ""
	case "plane":
		if !domain.Plane(target).Valid() {
			return fmt.Errorf("%w: plane scope requires target host or k8s", ErrInvalidCommand)
		}
	case "target":
		if target == "" {
			return fmt.Errorf("%w: target scope requires non-empty target", ErrInvalidCommand)
		}
	default:
		return fmt.Errorf("%w: invalid kill-switch scope %q", ErrInvalidCommand, scope)
	}

	if err := c.policy.SetKillSwitchCtx(ctx, scope, target, state); err != nil {
		return err
	}
	slog.Warn("kill switch updated",
		"scope", scope,
		"target", redactConsoleURLs(target),
		"state", state,
		"actor", redactConsoleURLs(actor))
	return nil
}

// GetGuardrailsStatus returns the current kill-switch, breaker, cooldown, lock, and runbook status.
func (c *ControlPlane) GetGuardrailsStatus(ctx context.Context) GuardrailsStatus {
	var (
		snap    domain.GuardrailSnapshot
		fleet   = domain.KillSwitchClear
		planes  = make(map[string]domain.KillSwitchState)
		targets = make(map[string]domain.KillSwitchState)
	)
	if c.policy != nil {
		snap = c.policy.SnapshotState()
		f, p, t := c.policy.KillSwitchSnapshot()
		if f != "" {
			fleet = f
		}
		if p != nil {
			planes = p
		}
		if t != nil {
			targets = t
		}
	}
	breakers := snap.Breakers
	if breakers == nil {
		breakers = make(map[string]domain.BreakerSnapshot)
	}
	cooldowns := snap.Cooldowns
	if cooldowns == nil {
		cooldowns = make(map[string]domain.CooldownRecord)
	}
	locks := snap.RunbookLocks
	if locks == nil {
		locks = make(map[string]domain.RunbookLockRec)
	}
	runbooks, err := c.ListRunbooks(ctx)
	if err != nil || runbooks == nil {
		runbooks = []RunbookStatus{}
	}
	updatedAt := snap.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = c.now().UTC()
	}
	return GuardrailsStatus{
		RemediationEnabled: c.cfg.Remediation.Enabled,
		KillSwitch: KillSwitchStatus{
			Active:  c.killSwitchActive(),
			Fleet:   fleet,
			Planes:  planes,
			Targets: targets,
		},
		Breakers:     breakers,
		Cooldowns:    cooldowns,
		RunbookLocks: locks,
		Runbooks:     runbooks,
		UpdatedAt:    updatedAt,
	}
}

// ListRunbooks merges in-memory runbooks, persisted registry rows, and L3 lock records.
func (c *ControlPlane) ListRunbooks(ctx context.Context) ([]RunbookStatus, error) {
	storeRecs, err := c.store.ListRunbooks(ctx)
	if err != nil {
		return nil, err
	}
	storeByID := make(map[string]domain.RunbookRecord, len(storeRecs))
	for _, rec := range storeRecs {
		storeByID[rec.RunbookID] = rec
	}
	var locks map[string]domain.RunbookLockRec
	if c.policy != nil {
		locks = c.policy.ListRunbookLocks()
	}

	now := c.now().UTC()
	out := make([]RunbookStatus, 0, len(storeRecs))
	seenIDs := make(map[string]bool)

	if c.runbooks != nil {
		for _, rb := range c.runbooks.List() {
			enabled := true
			if rec, ok := storeByID[rb.Metadata.Name]; ok {
				enabled = rec.Enabled
			}
			st := runbookStatusFromPolicy(rb, enabled)
			applyRunbookLock(&st, locks[rb.Metadata.Name], hasLock(locks, rb.Metadata.Name), now)
			out = append(out, st)
			seenIDs[rb.Metadata.Name] = true
		}
	}

	for _, rec := range storeRecs {
		if seenIDs[rec.RunbookID] {
			continue
		}
		st := RunbookStatus{
			RunbookID: rec.RunbookID,
			Version:   rec.RunbookVersion,
			Digest:    rec.Digest,
			Enabled:   rec.Enabled,
		}
		var rb runbook.Policy
		if err := json.Unmarshal([]byte(rec.DocJSON), &rb); err == nil {
			if rb.Metadata.Version != "" && st.Version == "" {
				st.Version = rb.Metadata.Version
			}
			if rb.Digest != "" && st.Digest == "" {
				st.Digest = rb.Digest
			}
			st.Plane = rb.Metadata.Plane
			st.Risk = rb.Spec.Risk
			st.AutonomyCeiling = rb.Spec.AutonomyCeiling
			st.DispatchTarget = rb.Spec.DispatchTarget
			if len(rb.Spec.Actions) > 0 {
				st.ActionKind = rb.Spec.Actions[0].Kind
			}
			st.RollbackKind = rb.Spec.Rollback.Kind
		}
		applyRunbookLock(&st, locks[rec.RunbookID], hasLock(locks, rec.RunbookID), now)
		out = append(out, st)
		seenIDs[rec.RunbookID] = true
	}

	for id, lock := range locks {
		if seenIDs[id] {
			continue
		}
		st := RunbookStatus{RunbookID: id}
		applyRunbookLock(&st, lock, true, now)
		out = append(out, st)
	}

	slices.SortFunc(out, func(a, b RunbookStatus) int {
		return cmp.Or(
			strings.Compare(a.RunbookID, b.RunbookID),
			strings.Compare(a.Version, b.Version),
		)
	})
	return out, nil
}

func runbookStatusFromPolicy(rb runbook.Policy, enabled bool) RunbookStatus {
	st := RunbookStatus{
		RunbookID:       rb.Metadata.Name,
		Version:         rb.Metadata.Version,
		Plane:           rb.Metadata.Plane,
		Risk:            rb.Spec.Risk,
		AutonomyCeiling: rb.Spec.AutonomyCeiling,
		DispatchTarget:  rb.Spec.DispatchTarget,
		RollbackKind:    rb.Spec.Rollback.Kind,
		Digest:          rb.Digest,
		Enabled:         enabled,
	}
	if len(rb.Spec.Actions) > 0 {
		st.ActionKind = rb.Spec.Actions[0].Kind
	}
	return st
}

func hasLock(locks map[string]domain.RunbookLockRec, id string) bool {
	if locks == nil {
		return false
	}
	_, ok := locks[id]
	return ok
}

func applyRunbookLock(st *RunbookStatus, lock domain.RunbookLockRec, ok bool, now time.Time) {
	if !ok {
		return
	}
	lockCopy := domain.RunbookLockRec{
		Consecutive: lock.Consecutive,
		Rollbacks:   slices.Clone(lock.Rollbacks),
		Locked:      lock.Locked,
	}
	st.L3Locked = lockCopy.Locked
	st.ConsecutiveFail = lockCopy.Consecutive
	cutoff := now.Add(-runbookLockWindow)
	for _, ts := range lockCopy.Rollbacks {
		if !ts.Before(cutoff) {
			st.Rollbacks24h++
		}
	}
	st.Lock = &lockCopy
}

// UnlockRunbookL3 clears a runbook's L3 auto-lock after operator confirmation.
func (c *ControlPlane) UnlockRunbookL3(ctx context.Context, runbookID, actor string) error {
	runbookID = strings.TrimSpace(runbookID)
	actor = strings.TrimSpace(actor)
	if runbookID == "" || actor == "" {
		return fmt.Errorf("%w: runbook id and actor are required", ErrInvalidCommand)
	}

	exists := false
	if c.runbooks != nil {
		for _, rb := range c.runbooks.List() {
			if rb.Metadata.Name == runbookID {
				exists = true
				break
			}
		}
	}
	if !exists {
		if _, err := c.store.GetRunbook(ctx, runbookID); err == nil {
			exists = true
		} else if !errors.Is(err, fsm.ErrNotFound) {
			return err
		}
	}
	if !exists && c.policy != nil {
		if _, ok := c.policy.ListRunbookLocks()[runbookID]; ok {
			exists = true
		}
	}
	if !exists {
		return fmt.Errorf("%w: runbook %s", fsm.ErrNotFound, runbookID)
	}

	if err := c.policy.UnlockRunbookL3Ctx(ctx, runbookID); err != nil {
		return err
	}
	slog.Info("runbook L3 lock unlocked",
		"runbook_id", redactConsoleURLs(runbookID),
		"actor", redactConsoleURLs(actor))
	return nil
}

func (c *ControlPlane) recoverApprovalFlows(ctx context.Context) error {
	openIncidents, err := c.store.ListIncidents(ctx, true)
	if err != nil {
		return fmt.Errorf("list open incidents for approval recovery: %w", err)
	}

	var errs []error
	for _, listed := range openIncidents {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		unlock := c.lockTarget(listed.Plane, listed.PrimaryTargetRef)
		recErr := c.recoverApprovalIncidentLocked(ctx, listed.IncidentID)
		unlock()
		if recErr != nil {
			errs = append(errs, recErr)
		}
	}

	openTickets, err := c.store.ListOpenApprovalTickets(ctx)
	if err != nil {
		errs = append(errs, fmt.Errorf("list open approval tickets: %w", err))
		return errors.Join(errs...)
	}
	now := c.now().UTC()
	for _, ticket := range openTickets {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		inc, err := c.store.GetIncident(ctx, ticket.IncidentID)
		if errors.Is(err, fsm.ErrNotFound) {
			if _, decErr := c.store.DecideApprovalTicket(ctx, ticket.TicketID, "superseded", "system", "incident not found"); decErr != nil && !errors.Is(decErr, fsm.ErrTicketAlreadyDecided) {
				errs = append(errs, decErr)
			}
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		unlock := c.lockTarget(inc.Plane, inc.PrimaryTargetRef)
		curInc, getErr := c.store.GetIncident(ctx, ticket.IncidentID)
		if getErr == nil {
			switch {
			case curInc.State.IsTerminal():
				if _, decErr := c.store.DecideApprovalTicket(ctx, ticket.TicketID, "superseded", "system", "incident already terminal"); decErr != nil && !errors.Is(decErr, fsm.ErrTicketAlreadyDecided) {
					errs = append(errs, decErr)
				}
			case curInc.State == domain.StateAwaitingApproval:
				if latest, lerr := c.store.GetLatestApprovalTicket(ctx, curInc.IncidentID); lerr == nil && latest.TicketID != ticket.TicketID {
					if _, decErr := c.store.DecideApprovalTicket(ctx, ticket.TicketID, "superseded", "system", "superseded by newer ticket"); decErr != nil && !errors.Is(decErr, fsm.ErrTicketAlreadyDecided) {
						errs = append(errs, decErr)
					}
				}
			case !ticket.ExpiresAt.After(now):
				if _, decErr := c.store.DecideApprovalTicket(ctx, ticket.TicketID, "expired", "system", "approval ticket expired"); decErr != nil && !errors.Is(decErr, fsm.ErrTicketAlreadyDecided) {
					errs = append(errs, decErr)
				}
			}
		} else if !errors.Is(getErr, fsm.ErrNotFound) {
			errs = append(errs, getErr)
		}
		unlock()
	}

	return errors.Join(errs...)
}

func (c *ControlPlane) recoverApprovalIncidentLocked(ctx context.Context, incidentID string) error {
	inc, err := c.store.GetIncident(ctx, incidentID)
	if errors.Is(err, fsm.ErrNotFound) || inc.State.IsTerminal() {
		return nil
	}
	if err != nil {
		return err
	}

	now := c.now().UTC()
	switch inc.State {
	case domain.StateProposed:
		ticket, err := c.store.GetLatestApprovalTicket(ctx, inc.IncidentID)
		if err == nil {
			j, jErr := c.readJournal(ctx, inc, false)
			if jErr != nil {
				return jErr
			}
			rbDigest := historicalRunbookDigest(ticket, j.runbookDigest)
			if strings.TrimSpace(ticket.Decision) == "" {
				if !ticket.ExpiresAt.After(now) {
					_, expErr := c.expireIncidentTicketLocked(ctx, inc, ticket)
					return expErr
				}
				summary := ticket.Summary()
				awaitData := eventData{
					RunbookID:      ticket.RunbookID,
					RunbookVersion: ticket.RunbookVersion,
					RunbookDigest:  rbDigest,
					Approval:       &summary,
					UserVisible:    inc.UserVisible,
					Channels:       c.channels,
				}
				updated, tErr := c.store.Transition(ctx, inc.IncidentID, domain.StateAwaitingApproval, "system", "approval_requested",
					domain.DispatchHumanTicket, []domain.ReasonCode{domain.ReasonApprovalRequired}, "", awaitData)
				if tErr != nil {
					return tErr
				}
				_, err = c.readJournal(ctx, updated, true)
				return err
			}

			reason := domain.ReasonApprovalRequired
			op := "approval_interrupted"
			switch ticket.Decision {
			case "expired":
				reason = domain.ReasonApprovalExpired
				op = "approval_expired"
			case "rejected":
				reason = domain.ReasonApprovalRequired
				op = "approval_rejected"
			}
			summary := ticket.Summary()
			escData := eventData{
				Operation:      op,
				RunbookID:      ticket.RunbookID,
				RunbookVersion: ticket.RunbookVersion,
				RunbookDigest:  rbDigest,
				Approval:       &summary,
				UserVisible:    inc.UserVisible,
				Channels:       c.channels,
			}
			updated, tErr := c.store.Transition(ctx, inc.IncidentID, domain.StateEscalated, "system", op,
				domain.DispatchHumanTicket, []domain.ReasonCode{reason}, "", escData)
			if tErr != nil {
				return tErr
			}
			_, err = c.readJournal(ctx, updated, true)
			return err
		}
		if !errors.Is(err, fsm.ErrNotFound) {
			return err
		}

		j, jErr := c.readJournal(ctx, inc, false)
		if jErr != nil {
			return jErr
		}
		if inc.DispatchTarget == domain.DispatchRunbookAuto ||
			(j.decision != nil && j.decision.NextState == domain.StateAwaitingApproval) {
			escData := eventData{
				Operation:      "startup_recovery_escalated",
				RunbookID:      j.runbookID,
				RunbookVersion: j.runbookVersion,
				RunbookDigest:  j.runbookDigest,
				UserVisible:    inc.UserVisible,
				Channels:       c.channels,
			}
			updated, tErr := c.store.Transition(ctx, inc.IncidentID, domain.StateEscalated, "system", "startup_recovery_escalated",
				domain.DispatchHumanTicket, []domain.ReasonCode{domain.ReasonInconclusive}, "", escData)
			if tErr != nil {
				return tErr
			}
			_, err = c.readJournal(ctx, updated, true)
			return err
		}
		return nil

	case domain.StateAwaitingApproval:
		ticket, err := c.store.GetLatestApprovalTicket(ctx, inc.IncidentID)
		if errors.Is(err, fsm.ErrNotFound) {
			j, jErr := c.readJournal(ctx, inc, false)
			if jErr != nil {
				return jErr
			}
			escData := eventData{
				Operation:      "approval_ticket_missing",
				RunbookID:      j.runbookID,
				RunbookVersion: j.runbookVersion,
				RunbookDigest:  j.runbookDigest,
				UserVisible:    inc.UserVisible,
				Channels:       c.channels,
			}
			updated, tErr := c.store.Transition(ctx, inc.IncidentID, domain.StateEscalated, "system", "approval_ticket_missing",
				domain.DispatchHumanTicket, []domain.ReasonCode{domain.ReasonApprovalRequired}, "", escData)
			if tErr != nil {
				return tErr
			}
			_, err = c.readJournal(ctx, updated, true)
			return err
		}
		if err != nil {
			return err
		}

		if strings.TrimSpace(ticket.Decision) != "" {
			reason := domain.ReasonInconclusive
			op := "approval_interrupted"
			switch ticket.Decision {
			case "expired":
				reason = domain.ReasonApprovalExpired
				op = "approval_expired"
			case "rejected":
				reason = domain.ReasonApprovalRequired
				op = "approval_rejected"
			}
			summary := ticket.Summary()
			escData := eventData{
				Operation:      op,
				RunbookID:      ticket.RunbookID,
				RunbookVersion: ticket.RunbookVersion,
				Approval:       &summary,
				UserVisible:    inc.UserVisible,
				Channels:       c.channels,
			}
			updated, tErr := c.store.Transition(ctx, inc.IncidentID, domain.StateEscalated, "system", op,
				domain.DispatchHumanTicket, []domain.ReasonCode{reason}, "", escData)
			if tErr != nil {
				return tErr
			}
			_, err = c.readJournal(ctx, updated, true)
			return err
		}

		if !ticket.ExpiresAt.After(now) {
			_, expErr := c.expireIncidentTicketLocked(ctx, inc, ticket)
			return expErr
		}

		j, jErr := c.readJournal(ctx, inc, false)
		if jErr != nil {
			return jErr
		}
		hasTicketEvent := false
		for _, ev := range j.events {
			var data eventData
			if json.Unmarshal([]byte(ev.PayloadJSON), &data) != nil {
				continue
			}
			if data.Approval != nil && data.Approval.TicketID == ticket.TicketID {
				if len(c.channels) == 0 || len(data.Channels) > 0 {
					hasTicketEvent = true
					break
				}
			}
		}
		if !hasTicketEvent {
			summary := ticket.Summary()
			rbDigest := historicalRunbookDigest(ticket, j.runbookDigest)
			ticketData := eventData{
				Operation:      "approval_ticket_created",
				RunbookID:      ticket.RunbookID,
				RunbookVersion: ticket.RunbookVersion,
				RunbookDigest:  rbDigest,
				Approval:       &summary,
				UserVisible:    inc.UserVisible,
				Channels:       c.channels,
			}
			if j.proposal != nil {
				propCopy := *j.proposal
				propCopy.RecommendedLevel = domain.AutonomyL2
				propCopy.DispatchTarget = domain.DispatchHumanTicket
				ticketData.Proposal = &propCopy
			}
			payload, mErr := json.Marshal(ticketData)
			if mErr != nil {
				return mErr
			}
			updated, _, aErr := c.store.CreateOrGetActiveByDedup(ctx, inc, domain.IncidentEvent{
				Actor:          "system",
				EventType:      "approval_ticket_created",
				DispatchTarget: domain.DispatchHumanTicket,
				ReasonCodes:    []domain.ReasonCode{domain.ReasonApprovalRequired},
				Timestamp:      now,
				PayloadJSON:    string(payload),
			})
			if aErr != nil {
				return aErr
			}
			if _, rErr := c.readJournal(ctx, updated, true); rErr != nil {
				return rErr
			}
			inc = updated
		}
		if ticket.RemindedAt != nil {
			return c.ensureReminderRecordedLocked(ctx, inc, ticket)
		}
		return nil
	}

	return nil
}

func historicalRunbookDigest(ticket domain.ApprovalTicket, journalDigest string) string {
	if d := strings.TrimSpace(ticket.RunbookDigest); d != "" {
		return d
	}
	return strings.TrimSpace(journalDigest)
}

// SweepApprovalTickets sends due reminders (without revoking tickets) and expires
// overdue tickets to ESCALATED. It never auto-approves.
func (c *ControlPlane) SweepApprovalTickets(ctx context.Context) error {
	tickets, err := c.store.ListOpenApprovalTickets(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, t := range tickets {
		if ctx.Err() != nil {
			break
		}
		inc, err := c.store.GetIncident(ctx, t.IncidentID)
		if errors.Is(err, fsm.ErrNotFound) {
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		unlock := c.lockTarget(inc.Plane, inc.PrimaryTargetRef)
		sweepErr := c.sweepOneTicketLocked(ctx, t.IncidentID, t.TicketID)
		unlock()
		if sweepErr != nil {
			errs = append(errs, sweepErr)
		}
	}
	if len(c.channels) > 0 && ctx.Err() == nil {
		if _, _, err := c.FlushOutbox(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (c *ControlPlane) sweepOneTicketLocked(ctx context.Context, incidentID, ticketID string) error {
	inc, err := c.store.GetIncident(ctx, incidentID)
	if errors.Is(err, fsm.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	ticket, err := c.store.GetApprovalTicket(ctx, ticketID)
	if errors.Is(err, fsm.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if strings.TrimSpace(ticket.Decision) != "" {
		return nil
	}
	now := c.now().UTC()
	if inc.State != domain.StateAwaitingApproval {
		if inc.State.IsTerminal() {
			if _, err := c.store.DecideApprovalTicket(ctx, ticket.TicketID, "superseded", "system", "incident already terminal"); err != nil && !errors.Is(err, fsm.ErrTicketAlreadyDecided) {
				return err
			}
			return nil
		}
		if !ticket.ExpiresAt.After(now) {
			if _, err := c.store.DecideApprovalTicket(ctx, ticket.TicketID, "expired", "system", "approval ticket expired"); err != nil && !errors.Is(err, fsm.ErrTicketAlreadyDecided) {
				return err
			}
		}
		return nil
	}

	if !ticket.ExpiresAt.After(now) {
		_, err := c.expireIncidentTicketLocked(ctx, inc, ticket)
		return err
	}

	if ticket.RemindedAt != nil {
		return c.ensureReminderRecordedLocked(ctx, inc, ticket)
	}
	reminderInterval := c.approvalReminderInterval(ticket.RunbookID, ticket.RunbookVersion)
	if now.Before(ticket.CreatedAt.Add(reminderInterval)) {
		return nil
	}
	marked, err := c.store.MarkApprovalTicketReminded(ctx, ticket.TicketID, now)
	if err != nil {
		return err
	}
	if !marked {
		if refreshed, rerr := c.store.GetApprovalTicket(ctx, ticket.TicketID); rerr == nil &&
			refreshed.RemindedAt != nil && strings.TrimSpace(refreshed.Decision) == "" {
			return c.ensureReminderRecordedLocked(ctx, inc, refreshed)
		}
		return nil
	}

	remindedAt := now
	ticket.RemindedAt = &remindedAt
	return c.ensureReminderRecordedLocked(ctx, inc, ticket)
}

func (c *ControlPlane) ensureReminderRecordedLocked(ctx context.Context, inc domain.Incident, ticket domain.ApprovalTicket) error {
	if ticket.RemindedAt == nil {
		return nil
	}
	j, err := c.readJournal(ctx, inc, false)
	if err != nil {
		return err
	}
	for _, ev := range j.events {
		var data eventData
		if json.Unmarshal([]byte(ev.PayloadJSON), &data) != nil {
			continue
		}
		if data.Operation == "approval_reminder" &&
			(data.Approval == nil || data.Approval.TicketID == "" || data.Approval.TicketID == ticket.TicketID) {
			_, err = c.readJournal(ctx, inc, true)
			return err
		}
	}

	remindedAt := ticket.RemindedAt.UTC()
	summary := ticket.Summary()
	remData := eventData{
		Operation:      "approval_reminder",
		RunbookID:      ticket.RunbookID,
		RunbookVersion: ticket.RunbookVersion,
		RunbookDigest:  historicalRunbookDigest(ticket, j.runbookDigest),
		Approval:       &summary,
		UserVisible:    inc.UserVisible,
		Channels:       c.channels,
	}
	payload, err := json.Marshal(remData)
	if err != nil {
		return err
	}
	updated, _, err := c.store.CreateOrGetActiveByDedup(ctx, inc, domain.IncidentEvent{
		Actor:       "system",
		EventType:   "approval_reminder",
		Timestamp:   remindedAt,
		PayloadJSON: string(payload),
	})
	if err != nil {
		return err
	}
	_, err = c.readJournal(ctx, updated, true)
	return err
}

// --- Fact scoping, bridging, and typed ActionRequest construction ---

func parseHostResourceRef(ref string) (kind, name string, ok bool) {
	if !strings.HasPrefix(ref, "host:") {
		return "", "", false
	}
	rest := strings.TrimPrefix(ref, "host:")
	kind, scoped, hasSlash := strings.Cut(rest, "/")
	if !hasSlash || kind == "" || kind == "host" {
		return "", "", false
	}
	rawScope, rawName, hasName := strings.Cut(scoped, "/")
	if !hasName || rawScope == "" || rawName == "" || strings.Contains(rawName, "/") {
		return "", "", false
	}
	name, err := url.PathUnescape(rawName)
	if err != nil || name == "" {
		return "", "", false
	}
	return kind, name, true
}

func normalizeFactField(field string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(field)), "evidence.")
}

func hasFactField(facts []domain.EvidenceFact, canonical string) bool {
	for _, f := range facts {
		if f.SourceTrust != domain.TrustAuthenticatedProbe {
			continue
		}
		if normalizeFactField(f.Field) == canonical {
			return true
		}
	}
	return false
}

func hasUsableTrustedFact(facts []domain.EvidenceFact) bool {
	for _, f := range facts {
		if f.SourceTrust == domain.TrustAuthenticatedProbe && !f.Unavailable && f.Value != nil {
			return true
		}
	}
	return false
}

func firstObservedAt(facts []domain.EvidenceFact, fallback time.Time) time.Time {
	for _, f := range facts {
		if !f.ObservedAt.IsZero() {
			return f.ObservedAt.UTC()
		}
	}
	return fallback.UTC()
}

func (c *ControlPlane) buildScopedFactSets(
	inc domain.Incident,
	_ incidentJournal,
	rawFacts []domain.EvidenceFact,
	hostCfg *domain.HostTargetCfg,
) []factScope {
	trusted := make([]domain.EvidenceFact, 0, len(rawFacts))
	for _, f := range rawFacts {
		if f.SourceTrust == domain.TrustAuthenticatedProbe {
			trusted = append(trusted, f)
		}
	}
	if !hasUsableTrustedFact(trusted) {
		return nil
	}

	var baseFacts []domain.EvidenceFact
	type group struct {
		kind, name, ref string
		facts           []domain.EvidenceFact
	}
	groups := make(map[string]*group)
	var groupKeys []string

	for _, f := range trusted {
		if kind, name, ok := parseHostResourceRef(f.TargetRef); ok {
			g, exists := groups[f.TargetRef]
			if !exists {
				g = &group{kind: kind, name: name, ref: f.TargetRef}
				groups[f.TargetRef] = g
				groupKeys = append(groupKeys, f.TargetRef)
			}
			g.facts = append(g.facts, f)
			continue
		}
		baseFacts = append(baseFacts, f)
	}
	slices.Sort(groupKeys)

	var scopes []factScope
	if incKind, incName, isRes := parseHostResourceRef(inc.PrimaryTargetRef); isRes {
		if g, ok := groups[inc.PrimaryTargetRef]; ok {
			combined := make([]domain.EvidenceFact, 0, len(baseFacts)+len(g.facts))
			combined = append(combined, baseFacts...)
			combined = append(combined, g.facts...)
			if bridged := c.enrichAndBridgeFacts(combined, g.kind, g.name, inc, hostCfg); len(bridged) > 0 {
				scopes = append(scopes, factScope{
					resourceKind: g.kind,
					resourceName: g.name,
					targetRef:    g.ref,
					facts:        bridged,
				})
			}
			return scopes
		}
		matched := false
		for _, key := range groupKeys {
			g := groups[key]
			if g.kind != incKind || g.name != incName {
				continue
			}
			matched = true
			combined := make([]domain.EvidenceFact, 0, len(baseFacts)+len(g.facts))
			combined = append(combined, baseFacts...)
			combined = append(combined, g.facts...)
			if bridged := c.enrichAndBridgeFacts(combined, g.kind, g.name, inc, hostCfg); len(bridged) > 0 {
				scopes = append(scopes, factScope{
					resourceKind: g.kind,
					resourceName: g.name,
					targetRef:    g.ref,
					facts:        bridged,
				})
			}
		}
		if !matched && len(groups) == 0 {
			if bridged := c.enrichAndBridgeFacts(baseFacts, incKind, incName, inc, hostCfg); len(bridged) > 0 {
				scopes = append(scopes, factScope{
					resourceKind: incKind,
					resourceName: incName,
					targetRef:    inc.PrimaryTargetRef,
					facts:        bridged,
				})
			}
		}
		return scopes
	}

	for _, key := range groupKeys {
		g := groups[key]
		combined := make([]domain.EvidenceFact, 0, len(baseFacts)+len(g.facts))
		combined = append(combined, baseFacts...)
		combined = append(combined, g.facts...)
		if bridged := c.enrichAndBridgeFacts(combined, g.kind, g.name, inc, hostCfg); len(bridged) > 0 {
			scopes = append(scopes, factScope{
				resourceKind: g.kind,
				resourceName: g.name,
				targetRef:    g.ref,
				facts:        bridged,
			})
		}
	}
	if len(baseFacts) > 0 {
		if bridged := c.enrichAndBridgeFacts(baseFacts, "", "", inc, hostCfg); len(bridged) > 0 {
			scopes = append(scopes, factScope{
				targetRef: inc.PrimaryTargetRef,
				facts:     bridged,
			})
		}
	}
	return scopes
}

func (c *ControlPlane) enrichAndBridgeFacts(
	facts []domain.EvidenceFact,
	scopeKind, scopeName string,
	inc domain.Incident,
	hostCfg *domain.HostTargetCfg,
) []domain.EvidenceFact {
	if !hasUsableTrustedFact(facts) {
		return nil
	}
	out := slices.Clone(facts)
	obsAt := firstObservedAt(out, c.now())

	if hostCfg != nil {
		if !hasFactField(out, "target.role") {
			out = append(out, domain.EvidenceFact{
				Field:       "target.role",
				Value:       strings.TrimSpace(hostCfg.Role),
				SourceTrust: domain.TrustAuthenticatedProbe,
				Collector:   "inventory",
				TargetRef:   inc.PrimaryTargetRef,
				ObservedAt:  obsAt,
			})
		}
		if osName := strings.TrimSpace(hostCfg.OS); osName != "" && !hasFactField(out, "os") {
			out = append(out, domain.EvidenceFact{
				Field:       "evidence.os",
				Value:       osName,
				SourceTrust: domain.TrustAuthenticatedProbe,
				Collector:   "inventory",
				TargetRef:   inc.PrimaryTargetRef,
				ObservedAt:  obsAt,
			})
		}
	}

	// Bridge real host.Adapter systemd unitState -> canonical runbook unit.* fields.
	var systemdFacts []domain.EvidenceFact
	hasUsableSystemd := false
	for _, f := range facts {
		if f.SourceTrust == domain.TrustAuthenticatedProbe && normalizeFactField(f.Field) == "systemd.unitstate" {
			systemdFacts = append(systemdFacts, f)
			if !f.Unavailable && f.Value != nil {
				hasUsableSystemd = true
			}
		}
	}
	if len(systemdFacts) > 0 {
		if !hasFactField(out, "unit.activestate") {
			for _, sf := range systemdFacts {
				aliased := sf
				aliased.Field = "evidence.unit.activeState"
				out = append(out, aliased)
			}
		}
		if hasUsableSystemd {
			ref := systemdFacts[0].TargetRef
			if ref == "" {
				ref = inc.PrimaryTargetRef
			}
			if !hasFactField(out, "unit.kind") {
				out = append(out, domain.EvidenceFact{
					Field:       "evidence.unit.kind",
					Value:       "systemd",
					SourceTrust: domain.TrustAuthenticatedProbe,
					Collector:   "host",
					TargetRef:   ref,
					ObservedAt:  obsAt,
				})
			}
			if !hasFactField(out, "unit.name") {
				if unitName := resolveSystemdUnitName(systemdFacts, scopeKind, scopeName, inc, hostCfg); unitName != "" {
					out = append(out, domain.EvidenceFact{
						Field:       "evidence.unit.name",
						Value:       unitName,
						SourceTrust: domain.TrustAuthenticatedProbe,
						Collector:   "host",
						TargetRef:   ref,
						ObservedAt:  obsAt,
					})
				}
			}
		}
	}

	// Alias trusted evidence.systemd.restartsIn600s -> evidence.unit.restartsIn600s
	// preserving exact value, availability, and metadata; never fabricate a default 0.
	if !hasFactField(out, "unit.restartsin600s") {
		for _, f := range facts {
			if f.SourceTrust == domain.TrustAuthenticatedProbe && normalizeFactField(f.Field) == "systemd.restartsin600s" {
				aliased := f
				aliased.Field = "evidence.unit.restartsIn600s"
				out = append(out, aliased)
			}
		}
	}

	// Extract docker container name from host:docker/<scope>/<name> when absent.
	// Never fabricate evidence.docker.statelessLabel.
	if !hasFactField(out, "docker.name") {
		if dockerName, ref := resolveDockerNameFromRef(facts, scopeKind, scopeName, inc); dockerName != "" {
			out = append(out, domain.EvidenceFact{
				Field:       "evidence.docker.name",
				Value:       dockerName,
				SourceTrust: domain.TrustAuthenticatedProbe,
				Collector:   "host",
				TargetRef:   ref,
				ObservedAt:  obsAt,
			})
		}
	}

	return out
}

func resolveSystemdUnitName(
	systemdFacts []domain.EvidenceFact,
	scopeKind, scopeName string,
	inc domain.Incident,
	hostCfg *domain.HostTargetCfg,
) string {
	if scopeKind == "systemd" && scopeName != "" {
		return scopeName
	}
	var unique string
	for _, f := range systemdFacts {
		if kind, name, ok := parseHostResourceRef(f.TargetRef); ok && kind == "systemd" {
			if unique == "" {
				unique = name
			} else if unique != name {
				unique = ""
				break
			}
		}
	}
	if unique != "" {
		return unique
	}
	if kind, name, ok := parseHostResourceRef(inc.PrimaryTargetRef); ok && kind == "systemd" {
		return name
	}
	if hostCfg != nil && len(hostCfg.SystemdUnits) == 1 {
		return hostCfg.SystemdUnits[0]
	}
	return ""
}

func resolveDockerNameFromRef(
	facts []domain.EvidenceFact,
	scopeKind, scopeName string,
	inc domain.Incident,
) (string, string) {
	hasUsableDocker := false
	var uniqueName, uniqueRef string
	for _, f := range facts {
		if f.SourceTrust != domain.TrustAuthenticatedProbe {
			continue
		}
		if strings.HasPrefix(normalizeFactField(f.Field), "docker.") && !f.Unavailable && f.Value != nil {
			hasUsableDocker = true
		}
		if kind, name, ok := parseHostResourceRef(f.TargetRef); ok && kind == "docker" {
			if uniqueName == "" {
				uniqueName, uniqueRef = name, f.TargetRef
			} else if uniqueName != name {
				uniqueName, uniqueRef = "", ""
			}
		}
	}
	if !hasUsableDocker {
		return "", ""
	}
	if scopeKind == "docker" && scopeName != "" {
		ref := uniqueRef
		if ref == "" {
			ref = inc.PrimaryTargetRef
		}
		return scopeName, ref
	}
	if uniqueName != "" {
		return uniqueName, uniqueRef
	}
	if kind, name, ok := parseHostResourceRef(inc.PrimaryTargetRef); ok && kind == "docker" {
		return name, inc.PrimaryTargetRef
	}
	return "", ""
}

func (c *ControlPlane) buildActionRequest(
	inc domain.Incident,
	j incidentJournal,
	rb runbook.Policy,
	scope factScope,
	hostCfg *domain.HostTargetCfg,
) (domain.ActionRequest, bool) {
	if len(rb.Spec.Actions) == 0 {
		return domain.ActionRequest{}, false
	}
	spec := rb.Spec.Actions[0]
	req := domain.ActionRequest{
		IncidentID:     inc.IncidentID,
		RunbookID:      rb.Metadata.Name,
		RunbookVersion: rb.Metadata.Version,
		Plane:          domain.PlaneHost,
		TargetRef:      inc.PrimaryTargetRef,
		ActionKind:     spec.Kind,
		RollbackKind:   rb.Spec.Rollback.Kind,
		Risk:           rb.Spec.Risk,
		HubID:          c.cfg.HubID,
		Params:         map[string]string{},
		Idempotent:     spec.Kind != domain.ActionReclaimAllowlistedFiles,
	}

	switch spec.Kind {
	case domain.ActionReclaimAllowlistedFiles:
		if _, _, isRes := parseHostResourceRef(inc.PrimaryTargetRef); isRes {
			return domain.ActionRequest{}, false
		}
		if spec.FollowSymlink || len(spec.AllowPrefixes) == 0 {
			return domain.ActionRequest{}, false
		}
		maxBytes := effectiveReclaimMaxBytes(rb, spec)
		if maxBytes < 0 || maxBytes > maxHostReclaimBytes || spec.MinAgeHours < 0 {
			return domain.ActionRequest{}, false
		}
		for _, prefix := range spec.AllowPrefixes {
			if !safeReclaimPrefix(prefix) || strings.HasPrefix(prefix, "/var/tmp/aegisfleet-lock-") || prefixInList(prefix, spec.DenyPrefixes) {
				return domain.ActionRequest{}, false
			}
		}
		req.AllowPrefixes = slices.Clone(spec.AllowPrefixes)
		req.DenyPrefixes = slices.Clone(spec.DenyPrefixes)
		req.MaxBytes = maxBytes
		req.MinAgeHours = spec.MinAgeHours
		return req, true

	case domain.ActionRestartAllowlistedUnit:
		if present, ok := allNumericFactsSatisfy(scope.facts, "unit.restartsin600s", func(v float64) bool { return v >= 0 && v < 3 }); present && !ok {
			return domain.ActionRequest{}, false
		}
		if present, ok := allNumericFactsSatisfy(scope.facts, "systemd.restartsin600s", func(v float64) bool { return v >= 0 && v < 3 }); present && !ok {
			return domain.ActionRequest{}, false
		}
		unit := stringFact(scope.facts, "unit.name")
		if unit == "" && scope.resourceKind == "systemd" {
			unit = scope.resourceName
		}
		if unit == "" {
			if kind, name, ok := parseHostResourceRef(inc.PrimaryTargetRef); ok && kind == "systemd" {
				unit = name
			}
		}
		if unit == "" {
			unit = strings.TrimSpace(j.workload)
		}
		if unit == "" && hostCfg != nil && len(hostCfg.SystemdUnits) == 1 {
			unit = hostCfg.SystemdUnits[0]
		}
		registered, ok := validateUnitTarget(unit, spec, hostCfg)
		if !ok {
			return domain.ActionRequest{}, false
		}
		req.Params["unit"] = registered
		return req, true

	case domain.ActionRestartAllowlistedDocker:
		if present, ok := allNumericFactsSatisfy(scope.facts, "docker.restartsin600s", func(v float64) bool { return v >= 0 && v < 3 }); present && !ok {
			return domain.ActionRequest{}, false
		}
		container := stringFact(scope.facts, "docker.name")
		if container == "" && scope.resourceKind == "docker" {
			container = scope.resourceName
		}
		if container == "" {
			if kind, name, ok := parseHostResourceRef(inc.PrimaryTargetRef); ok && kind == "docker" {
				container = name
			}
		}
		if container == "" {
			container = strings.TrimSpace(j.workload)
		}
		if container == "" && hostCfg != nil && len(hostCfg.DockerNames) == 1 {
			container = hostCfg.DockerNames[0]
		}
		if !validateContainerTarget(container, spec, hostCfg) {
			return domain.ActionRequest{}, false
		}
		req.Params["container"] = container
		req.RequireLabel = spec.RequireLabel
		return req, true

	case domain.ActionReconcileTunnel:
		unit := resolveTunnelUnit(scope, j, spec, hostCfg)
		registered, ok := validateUnitTarget(unit, spec, hostCfg)
		if !ok {
			return domain.ActionRequest{}, false
		}
		port, ok := resolveTunnelPort(inc, scope, hostCfg)
		if !ok {
			return domain.ActionRequest{}, false
		}
		req.Params["unit"] = registered
		if port != "" {
			req.Params["port"] = port
		}
		return req, true

	case domain.ActionRecycleProcess:
		hwXid, ok := boolFact(scope.facts, "gpu.hardwarexid")
		if !ok || hwXid {
			return domain.ActionRequest{}, false
		}
		if xidNum, hasXid, validXid := numericFact(scope.facts, "gpu.xid"); hasXid && (!validXid || xidNum != 0) {
			return domain.ActionRequest{}, false
		}
		process := resolveRecycleProcessName(scope, j, spec, hostCfg)
		if process != "vllm" && process != "comfyui" {
			return domain.ActionRequest{}, false
		}
		if len(spec.AllowNames) > 0 && !slices.Contains(spec.AllowNames, process) {
			return domain.ActionRequest{}, false
		}
		if slices.Contains(spec.DenyNames, process) {
			return domain.ActionRequest{}, false
		}
		unit, container, ok := resolveRecycleBackingResource(inc, scope, process, hostCfg)
		if !ok {
			return domain.ActionRequest{}, false
		}
		req.Params["process"] = process
		req.Params["hardwareXid"] = "false"
		if unit != "" {
			req.Params["unit"] = unit
		} else {
			req.Params["container"] = container
		}
		return req, true

	default:
		return domain.ActionRequest{}, false
	}
}

func effectiveReclaimMaxBytes(rb runbook.Policy, spec runbook.ActionSpec) int64 {
	maxBytes := spec.MaxBytes
	if rb.Spec.Gates.MaxDeleteBytes > 0 && (maxBytes == 0 || rb.Spec.Gates.MaxDeleteBytes < maxBytes) {
		maxBytes = rb.Spec.Gates.MaxDeleteBytes
	}
	return maxBytes
}

func isCoreDeniedUnit(name string) bool {
	unit, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(name)), "@")
	unit = strings.TrimSuffix(strings.TrimSuffix(unit, ".service"), ".socket")
	if unit == "" || unit == "ssh" {
		return true
	}
	return slices.Contains(runbook.CoreDeniedUnits, unit)
}

func systemdNamesEqual(a, b string) bool {
	if a == b {
		return true
	}
	if strings.ContainsAny(a, "@/") || strings.ContainsAny(b, "@/") {
		return false
	}
	return strings.TrimSuffix(a, ".service") == strings.TrimSuffix(b, ".service")
}

func validateUnitTarget(unit string, spec runbook.ActionSpec, hostCfg *domain.HostTargetCfg) (string, bool) {
	unit = strings.TrimSpace(unit)
	if unit == "" || isCoreDeniedUnit(unit) {
		return "", false
	}
	for _, denied := range spec.DenyNames {
		if systemdNamesEqual(unit, denied) {
			return "", false
		}
	}
	if len(spec.AllowNames) > 0 && !slices.ContainsFunc(spec.AllowNames, func(a string) bool {
		return systemdNamesEqual(unit, a)
	}) {
		return "", false
	}
	if hostCfg != nil {
		for _, reg := range hostCfg.SystemdUnits {
			if reg == unit {
				return reg, true
			}
		}
		for _, reg := range hostCfg.SystemdUnits {
			if systemdNamesEqual(reg, unit) {
				return reg, true
			}
		}
		return "", false
	}
	return unit, true
}

func validateContainerTarget(container string, spec runbook.ActionSpec, hostCfg *domain.HostTargetCfg) bool {
	container = strings.TrimSpace(container)
	if container == "" || isCoreDeniedUnit(container) {
		return false
	}
	if slices.Contains(spec.DenyNames, container) {
		return false
	}
	if len(spec.AllowNames) > 0 && !slices.Contains(spec.AllowNames, container) {
		return false
	}
	if hostCfg != nil && !slices.Contains(hostCfg.DockerNames, container) {
		return false
	}
	return true
}

func resolveTunnelUnit(scope factScope, j incidentJournal, spec runbook.ActionSpec, hostCfg *domain.HostTargetCfg) string {
	for _, candidate := range []string{
		stringFact(scope.facts, "tunnel.unit"),
		stringFact(scope.facts, "unit.name"),
		strings.TrimSpace(j.workload),
	} {
		if candidate != "" {
			if reg, ok := validateUnitTarget(candidate, spec, hostCfg); ok {
				return reg
			}
		}
	}
	if hostCfg != nil {
		for _, candidate := range hostCfg.SystemdUnits {
			if reg, ok := validateUnitTarget(candidate, spec, hostCfg); ok {
				return reg
			}
		}
	}
	if hostCfg == nil && len(spec.AllowNames) == 1 {
		return spec.AllowNames[0]
	}
	return ""
}

func resolveTunnelPort(inc domain.Incident, scope factScope, hostCfg *domain.HostTargetCfg) (string, bool) {
	port := ""
	if scope.resourceKind == "tunnel" && scope.resourceName != "" {
		port = scope.resourceName
	} else if kind, name, ok := parseHostResourceRef(inc.PrimaryTargetRef); ok && kind == "tunnel" {
		port = name
	} else if p := stringFact(scope.facts, "tunnel.port"); p != "" {
		port = p
	} else if num, has, ok := numericFact(scope.facts, "tunnel.port"); has && ok && num >= 1 && num <= 65535 {
		port = strconv.Itoa(int(num))
	} else if hostCfg != nil && len(hostCfg.TunnelPorts) == 1 {
		port = strconv.Itoa(hostCfg.TunnelPorts[0])
	}

	if port == "" {
		if hostCfg != nil && len(hostCfg.TunnelPorts) > 1 {
			return "", false
		}
		return "", true
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", false
	}
	if hostCfg != nil && len(hostCfg.TunnelPorts) > 0 && !slices.Contains(hostCfg.TunnelPorts, n) {
		return "", false
	}
	return strconv.Itoa(n), true
}

func resolveRecycleProcessName(scope factScope, j incidentJournal, spec runbook.ActionSpec, hostCfg *domain.HostTargetCfg) string {
	for _, candidate := range []string{
		strings.ToLower(strings.TrimSpace(stringFact(scope.facts, "gpu.process"))),
		strings.ToLower(strings.TrimSpace(stringFact(scope.facts, "process.name"))),
		strings.ToLower(strings.TrimSpace(j.workload)),
	} {
		if candidate == "vllm" || candidate == "comfyui" {
			return candidate
		}
	}
	if hostCfg != nil {
		for _, name := range append(slices.Clone(hostCfg.SystemdUnits), hostCfg.DockerNames...) {
			lower := strings.ToLower(name)
			if strings.Contains(lower, "vllm") {
				return "vllm"
			}
			if strings.Contains(lower, "comfyui") {
				return "comfyui"
			}
		}
	}
	for _, candidate := range spec.AllowNames {
		lower := strings.ToLower(strings.TrimSpace(candidate))
		if lower == "vllm" || lower == "comfyui" {
			return lower
		}
	}
	return ""
}

func resolveRecycleBackingResource(inc domain.Incident, scope factScope, process string, hostCfg *domain.HostTargetCfg) (unit, container string, ok bool) {
	if scope.resourceKind == "systemd" && scope.resourceName != "" {
		if !isCoreDeniedUnit(scope.resourceName) && (hostCfg == nil || slices.Contains(hostCfg.SystemdUnits, scope.resourceName)) {
			return scope.resourceName, "", true
		}
		return "", "", false
	}
	if scope.resourceKind == "docker" && scope.resourceName != "" {
		if !isCoreDeniedUnit(scope.resourceName) && (hostCfg == nil || slices.Contains(hostCfg.DockerNames, scope.resourceName)) {
			return "", scope.resourceName, true
		}
		return "", "", false
	}
	if kind, name, isRes := parseHostResourceRef(inc.PrimaryTargetRef); isRes {
		if kind == "systemd" && !isCoreDeniedUnit(name) && (hostCfg == nil || slices.Contains(hostCfg.SystemdUnits, name)) {
			return name, "", true
		}
		if kind == "docker" && !isCoreDeniedUnit(name) && (hostCfg == nil || slices.Contains(hostCfg.DockerNames, name)) {
			return "", name, true
		}
	}
	if u := stringFact(scope.facts, "unit.name"); u != "" && !isCoreDeniedUnit(u) {
		if hostCfg == nil || slices.Contains(hostCfg.SystemdUnits, u) {
			return u, "", true
		}
	}
	if d := stringFact(scope.facts, "docker.name"); d != "" && !isCoreDeniedUnit(d) {
		if hostCfg == nil || slices.Contains(hostCfg.DockerNames, d) {
			return "", d, true
		}
	}
	if hostCfg == nil {
		return "", "", false
	}
	for _, u := range hostCfg.SystemdUnits {
		if !isCoreDeniedUnit(u) && strings.Contains(strings.ToLower(u), process) {
			return u, "", true
		}
	}
	for _, d := range hostCfg.DockerNames {
		if !isCoreDeniedUnit(d) && strings.Contains(strings.ToLower(d), process) {
			return "", d, true
		}
	}
	if len(hostCfg.SystemdUnits) == 1 && !isCoreDeniedUnit(hostCfg.SystemdUnits[0]) {
		return hostCfg.SystemdUnits[0], "", true
	}
	if len(hostCfg.DockerNames) == 1 && !isCoreDeniedUnit(hostCfg.DockerNames[0]) {
		return "", hostCfg.DockerNames[0], true
	}
	return "", "", false
}

var protectedReclaimDirs = []string{"/etc", "/home", "/root", "/var/lib", "/var/log", "/boot", "/dev", "/proc", "/sys", "/run"}

func safeReclaimPrefix(p string) bool {
	if !path.IsAbs(p) || path.Clean(p) != p || p == "/" {
		return false
	}
	for _, d := range protectedReclaimDirs {
		if p == d || strings.HasPrefix(p, d+"/") || strings.HasPrefix(d, p+"/") {
			return false
		}
	}
	return true
}

func prefixInList(p string, list []string) bool {
	for _, d := range list {
		if d == "/" {
			if p == "/" {
				return true
			}
			continue
		}
		if p == d || strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return false
}

func canonicalParamsJSON(params map[string]string) string {
	if len(params) == 0 {
		return "{}"
	}
	raw, err := json.Marshal(params)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func decodeParamsJSON(raw string) (map[string]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" {
		return map[string]string{}, nil
	}
	var out map[string]string
	if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = map[string]string{}
	}
	return out, nil
}

func stringFact(facts []domain.EvidenceFact, canonical string) string {
	for _, f := range facts {
		if f.SourceTrust != domain.TrustAuthenticatedProbe || f.Unavailable || f.Value == nil {
			continue
		}
		if normalizeFactField(f.Field) == canonical {
			if s, ok := f.Value.(string); ok {
				return s
			}
		}
	}
	return ""
}

func boolFact(facts []domain.EvidenceFact, canonical string) (bool, bool) {
	found := false
	result := false
	for _, f := range facts {
		if f.SourceTrust != domain.TrustAuthenticatedProbe || normalizeFactField(f.Field) != canonical {
			continue
		}
		if f.Unavailable || f.Value == nil {
			return false, false
		}
		v, ok := f.Value.(bool)
		if !ok {
			return false, false
		}
		if !found {
			result, found = v, true
		} else if result != v {
			return false, false
		}
	}
	return result, found
}

func numericFact(facts []domain.EvidenceFact, canonical string) (float64, bool, bool) {
	for _, f := range facts {
		if f.SourceTrust != domain.TrustAuthenticatedProbe || normalizeFactField(f.Field) != canonical {
			continue
		}
		if f.Unavailable || f.Value == nil {
			return 0, true, false
		}
		n, ok := healthNumber(f.Value)
		return n, true, ok
	}
	return 0, false, false
}

// --- Verification oracles & probe requests ---

type oracleTriad struct {
	prepare        func(facts []domain.EvidenceFact) []domain.EvidenceFact
	symptomCleared func(facts []domain.EvidenceFact) bool
	probeHealthy   func(facts []domain.EvidenceFact) bool
	computeMu      func(facts []domain.EvidenceFact) (float64, bool)
}

func (c *ControlPlane) remediationProbeRequest(
	inc domain.Incident,
	j incidentJournal,
	_ runbook.Policy,
	actionReq domain.ActionRequest,
) domain.ProbeRequest {
	hostCfg := c.hostConfig(inc.PrimaryTargetRef)
	_, _, isRes := parseHostResourceRef(inc.PrimaryTargetRef)
	hostTarget := inc.PrimaryTargetRef
	if isRes && hostCfg != nil && hostCfg.Name != "" {
		hostTarget = hostCfg.Name
	}

	switch actionReq.ActionKind {
	case domain.ActionReclaimAllowlistedFiles, domain.ActionReconcileTunnel:
		return domain.ProbeRequest{
			Plane:     domain.PlaneHost,
			TargetRef: hostTarget,
			ProbeKind: "all",
			Risk:      domain.RiskR0,
		}
	case domain.ActionRestartAllowlistedUnit:
		if (hostCfg != nil && hostCfg.Name != "") || !isRes {
			return domain.ProbeRequest{
				Plane:     domain.PlaneHost,
				TargetRef: hostTarget,
				ProbeKind: "all",
				Risk:      domain.RiskR0,
			}
		}
		req := domain.ProbeRequest{
			Plane:     domain.PlaneHost,
			TargetRef: inc.PrimaryTargetRef,
			ProbeKind: "systemd",
			Risk:      domain.RiskR0,
		}
		if unit := actionReq.Params["unit"]; unit != "" {
			req.Params = map[string]string{"unit": unit}
		}
		return req
	case domain.ActionRestartAllowlistedDocker:
		if (hostCfg != nil && hostCfg.Name != "") || !isRes {
			return domain.ProbeRequest{
				Plane:     domain.PlaneHost,
				TargetRef: hostTarget,
				ProbeKind: "all",
				Risk:      domain.RiskR0,
			}
		}
		req := domain.ProbeRequest{
			Plane:     domain.PlaneHost,
			TargetRef: inc.PrimaryTargetRef,
			ProbeKind: "docker",
			Risk:      domain.RiskR0,
		}
		if container := actionReq.Params["container"]; container != "" {
			req.Params = map[string]string{"container": container}
		}
		return req
	case domain.ActionRecycleProcess:
		if (hostCfg != nil && hostCfg.Name != "") || !isRes {
			return domain.ProbeRequest{
				Plane:     domain.PlaneHost,
				TargetRef: hostTarget,
				ProbeKind: "all",
				Risk:      domain.RiskR0,
			}
		}
		return domain.ProbeRequest{
			Plane:     domain.PlaneHost,
			TargetRef: hostTarget,
			ProbeKind: "gpu",
			Risk:      domain.RiskR0,
		}
	default:
		return c.probeRequest(inc, j)
	}
}

func (c *ControlPlane) verificationOracles(
	inc domain.Incident,
	j incidentJournal,
	rb runbook.Policy,
	actionReq domain.ActionRequest,
) oracleTriad {
	hostCfg := c.hostConfig(inc.PrimaryTargetRef)
	postCheck := runbook.PredicateGroup{All: rb.Spec.PostCheck.All}

	var diskUsedPreds []runbook.Predicate
	for _, pred := range postCheck.All {
		if normalizeFactField(pred.Field) == "disk.usedpercent" {
			diskUsedPreds = append(diskUsedPreds, pred)
		}
	}

	prepare := func(facts []domain.EvidenceFact) []domain.EvidenceFact {
		return c.prepareVerificationFacts(facts, inc, j, actionReq, hostCfg)
	}

	symptomCleared := func(facts []domain.EvidenceFact) bool {
		prepared := prepare(facts)
		if !hasUsableTrustedFact(prepared) {
			return false
		}
		if !hasTypedFactsForAction(prepared, actionReq.ActionKind, postCheck.All) {
			explicitPresent, explicitHealthy := evalExplicitHealthFacts(prepared)
			return explicitPresent && explicitHealthy
		}
		if faultActiveBlocked(prepared) {
			return false
		}

		switch actionReq.ActionKind {
		case domain.ActionReclaimAllowlistedFiles:
			if present, ok := allNumericFactsSatisfy(prepared, "disk.usedpercent", func(v float64) bool { return v >= 0 }); !present || !ok {
				return false
			}
			if len(diskUsedPreds) > 0 {
				if !runbook.EvaluatePredicates(runbook.PredicateGroup{All: diskUsedPreds}, prepared) {
					return false
				}
			} else if present, ok := allNumericFactsSatisfy(prepared, "disk.usedpercent", func(v float64) bool { return v >= 0 && v < 90 }); !present || !ok {
				return false
			}
			if present, ok := allNumericFactsSatisfy(prepared, "disk.inodeusedpercent", func(v float64) bool { return v >= 0 && v < 98 }); present && !ok {
				return false
			}
			return true

		case domain.ActionRestartAllowlistedUnit:
			active, valid := allStringFactsMatch(prepared, "unit.activestate", "active")
			if !valid || !active {
				return false
			}
			if present, ok := allNumericFactsSatisfy(prepared, "unit.restartsin600s", func(v float64) bool { return v >= 0 && v < 3 }); present && !ok {
				return false
			}
			if present, ok := allNumericFactsSatisfy(prepared, "systemd.restartsin600s", func(v float64) bool { return v >= 0 && v < 3 }); present && !ok {
				return false
			}
			return true

		case domain.ActionRestartAllowlistedDocker:
			running, valid := allStringFactsMatch(prepared, "docker.state", "running")
			if !valid || !running {
				return false
			}
			if present, ok := allNumericFactsSatisfy(prepared, "docker.restartsin600s", func(v float64) bool { return v >= 0 && v < 3 }); present && !ok {
				return false
			}
			return true

		case domain.ActionReconcileTunnel:
			present, ok := allBoolFactsEqual(prepared, "tunnel.portopen", true)
			return present && ok

		case domain.ActionRecycleProcess:
			if present, ok := allBoolFactsEqual(prepared, "gpu.hardwarexid", false); present && !ok {
				return false
			}
			if present, ok := allNumericFactsSatisfy(prepared, "gpu.xid", func(v float64) bool { return v == 0 }); present && !ok {
				return false
			}
			present, ok := allBoolFactsEqual(prepared, "gpu.portopen", true)
			return present && ok

		default:
			if len(postCheck.All) == 0 {
				return false
			}
			return runbook.EvaluatePredicates(runbook.PredicateGroup{All: postCheck.All[:1]}, prepared)
		}
	}

	probeHealthy := func(facts []domain.EvidenceFact) bool {
		prepared := prepare(facts)
		if !hasUsableTrustedFact(prepared) {
			return false
		}
		if !hasTypedFactsForAction(prepared, actionReq.ActionKind, postCheck.All) {
			explicitPresent, explicitHealthy := evalExplicitProbeHealth(prepared)
			return explicitPresent && explicitHealthy
		}

		switch actionReq.ActionKind {
		case domain.ActionReclaimAllowlistedFiles:
			if present, ok := allNumericFactsSatisfy(prepared, "disk.usedpercent", func(v float64) bool { return v >= 0 }); !present || !ok {
				return false
			}
			if len(postCheck.All) > 0 {
				if !runbook.EvaluatePredicates(postCheck, prepared) {
					return false
				}
			} else if present, ok := allNumericFactsSatisfy(prepared, "disk.usedpercent", func(v float64) bool { return v >= 0 && v < 90 }); !present || !ok {
				return false
			}
			if present, ok := allBoolFactsEqual(prepared, "ssh.reachable", true); !present || !ok {
				return false
			}
			if present, ok := allNumericFactsSatisfy(prepared, "disk.inodeusedpercent", func(v float64) bool { return v >= 0 && v < 98 }); present && !ok {
				return false
			}
			if present, ok := allBoolFactsEqual(prepared, "tailscale.selfonline", true); present && !ok {
				return false
			}
			if _, explicitAllHealthy := evalExplicitProbeHealth(prepared); !explicitAllHealthy {
				return false
			}
			return true

		case domain.ActionRestartAllowlistedUnit:
			if len(postCheck.All) > 0 {
				if !runbook.EvaluatePredicates(postCheck, prepared) {
					return false
				}
			} else if active, valid := allStringFactsMatch(prepared, "unit.activestate", "active"); !valid || !active {
				return false
			}
			if present, ok := allNumericFactsSatisfy(prepared, "unit.restartsin600s", func(v float64) bool { return v >= 0 && v < 3 }); present && !ok {
				return false
			}
			if present, ok := allNumericFactsSatisfy(prepared, "systemd.restartsin600s", func(v float64) bool { return v >= 0 && v < 3 }); present && !ok {
				return false
			}
			secondaryCount := 0
			if present, ok := allNumericFactsSatisfy(prepared, "systemd.failedcount", func(v float64) bool { return v == 0 }); present {
				if !ok {
					return false
				}
				secondaryCount++
			}
			if present, ok := allBoolFactsEqual(prepared, "ssh.reachable", true); present {
				if !ok {
					return false
				}
				secondaryCount++
			}
			if present, ok := allBoolFactsEqual(prepared, "tailscale.selfonline", true); present {
				if !ok {
					return false
				}
				secondaryCount++
			}
			explicitProbePresent, explicitAllHealthy := evalExplicitProbeHealth(prepared)
			if !explicitAllHealthy {
				return false
			}
			if explicitProbePresent {
				secondaryCount++
			}
			return secondaryCount > 0

		case domain.ActionRestartAllowlistedDocker:
			if len(postCheck.All) > 0 {
				if !runbook.EvaluatePredicates(postCheck, prepared) {
					return false
				}
			} else if running, valid := allStringFactsMatch(prepared, "docker.state", "running"); !valid || !running {
				return false
			}
			if present, ok := allNumericFactsSatisfy(prepared, "docker.restartsin600s", func(v float64) bool { return v >= 0 && v < 3 }); present && !ok {
				return false
			}
			secondaryCount := 0
			if hasFactField(prepared, "docker.health") {
				matched, valid := allStringFactsMatch(prepared, "docker.health", "healthy")
				if !valid || !matched {
					return false
				}
				secondaryCount++
			}
			if present, ok := allBoolFactsEqual(prepared, "docker.oomkilled", false); present {
				if !ok {
					return false
				}
				secondaryCount++
			}
			if present, ok := allBoolFactsEqual(prepared, "ssh.reachable", true); present {
				if !ok {
					return false
				}
				secondaryCount++
			}
			if present, ok := allBoolFactsEqual(prepared, "tailscale.selfonline", true); present {
				if !ok {
					return false
				}
				secondaryCount++
			}
			explicitProbePresent, explicitAllHealthy := evalExplicitProbeHealth(prepared)
			if !explicitAllHealthy {
				return false
			}
			if explicitProbePresent {
				secondaryCount++
			}
			return secondaryCount > 0

		case domain.ActionReconcileTunnel:
			if len(postCheck.All) > 0 {
				if !runbook.EvaluatePredicates(postCheck, prepared) {
					return false
				}
			} else if present, ok := allBoolFactsEqual(prepared, "tunnel.portopen", true); !present || !ok {
				return false
			}
			secondaryCount := 0
			if present, ok := allBoolFactsEqual(prepared, "tailscale.selfonline", true); present {
				if !ok {
					return false
				}
				secondaryCount++
			}
			if present, ok := allBoolFactsEqual(prepared, "ssh.reachable", true); present {
				if !ok {
					return false
				}
				secondaryCount++
			}
			if hasFactField(prepared, "unit.activestate") {
				matched, valid := allStringFactsMatch(prepared, "unit.activestate", "active")
				if !valid || !matched {
					return false
				}
				secondaryCount++
			}
			explicitProbePresent, explicitAllHealthy := evalExplicitProbeHealth(prepared)
			if !explicitAllHealthy {
				return false
			}
			if explicitProbePresent {
				secondaryCount++
			}
			return secondaryCount > 0

		case domain.ActionRecycleProcess:
			if len(postCheck.All) > 0 {
				if !runbook.EvaluatePredicates(postCheck, prepared) {
					return false
				}
			} else if present, ok := allBoolFactsEqual(prepared, "gpu.portopen", true); !present || !ok {
				return false
			}
			if present, ok := allBoolFactsEqual(prepared, "gpu.hardwarexid", false); !present || !ok {
				return false
			}
			if present, ok := allNumericFactsSatisfy(prepared, "gpu.xid", func(v float64) bool { return v == 0 }); present && !ok {
				return false
			}
			if present, ok := allBoolFactsEqual(prepared, "gpu.visible", true); present && !ok {
				return false
			}
			if present, ok := allBoolFactsEqual(prepared, "ssh.reachable", true); present && !ok {
				return false
			}
			if (actionReq.Params["unit"] != "" || actionReq.Params["container"] == "") && hasFactField(prepared, "unit.activestate") {
				if matched, valid := allStringFactsMatch(prepared, "unit.activestate", "active"); !valid || !matched {
					return false
				}
			}
			if (actionReq.Params["container"] != "" || actionReq.Params["unit"] == "") && hasFactField(prepared, "docker.state") {
				if matched, valid := allStringFactsMatch(prepared, "docker.state", "running"); !valid || !matched {
					return false
				}
			}
			if _, explicitAllHealthy := evalExplicitProbeHealth(prepared); !explicitAllHealthy {
				return false
			}
			return true

		default:
			if len(postCheck.All) == 0 || !runbook.EvaluatePredicates(postCheck, prepared) {
				return false
			}
			_, explicitAllHealthy := evalExplicitProbeHealth(prepared)
			return explicitAllHealthy
		}
	}

	computeMu := func(facts []domain.EvidenceFact) (float64, bool) {
		prepared := prepare(facts)
		if !hasUsableTrustedFact(prepared) || hasUnavailableExplicitHealth(prepared) {
			return 0, false
		}
		if explicitPresent, explicitHealthy := evalExplicitHealthFacts(prepared); explicitPresent && !hasAnyPredicateField(prepared, postCheck.All) {
			if explicitHealthy {
				return 0, true
			}
			return 1, true
		}

		switch actionReq.ActionKind {
		case domain.ActionReclaimAllowlistedFiles:
			used, hasUsed, okUsed := numericFact(prepared, "disk.usedpercent")
			if !hasUsed || !okUsed || used < 0 {
				return 0, false
			}
			sshUp, hasSSH := boolFact(prepared, "ssh.reachable")
			if hasFactField(prepared, "ssh.reachable") && !hasSSH {
				return 0, false
			}
			if hasSSH && !sshUp {
				return used + 100, true
			}
			return used, true

		case domain.ActionRestartAllowlistedUnit:
			if !hasFactField(prepared, "unit.activestate") {
				return 0, false
			}
			active, valid := allStringFactsMatch(prepared, "unit.activestate", "active")
			if !valid {
				return 0, false
			}
			mu := 0.0
			if !active {
				mu = 1.0
			}
			if failedCount, hasCount, okCount := numericFact(prepared, "systemd.failedcount"); hasCount {
				if !okCount || failedCount < 0 {
					return 0, false
				}
				mu += failedCount
			}
			return mu, true

		case domain.ActionRestartAllowlistedDocker:
			if !hasFactField(prepared, "docker.state") {
				return 0, false
			}
			running, valid := allStringFactsMatch(prepared, "docker.state", "running")
			if !valid {
				return 0, false
			}
			if running {
				return 0, true
			}
			return 1, true

		case domain.ActionReconcileTunnel:
			portOpen, okPort := boolFact(prepared, "tunnel.portopen")
			if !okPort {
				return 0, false
			}
			tailscaleOnline, okTS := boolFact(prepared, "tailscale.selfonline")
			if hasFactField(prepared, "tailscale.selfonline") && !okTS {
				return 0, false
			}
			if predicateRequiresField(postCheck.All, "tailscale.selfonline") && !okTS {
				return 0, false
			}
			mu := 0.0
			if !portOpen {
				mu += 1.0
			}
			if okTS && !tailscaleOnline {
				mu += 1.0
			}
			return mu, true

		case domain.ActionRecycleProcess:
			portOpen, okPort := boolFact(prepared, "gpu.portopen")
			if !okPort {
				return 0, false
			}
			hwXid, okXid := boolFact(prepared, "gpu.hardwarexid")
			if !okXid || hwXid {
				return 0, false
			}
			if xidNum, hasNumXid, okNumXid := numericFact(prepared, "gpu.xid"); hasNumXid && (!okNumXid || xidNum != 0) {
				return 0, false
			}
			mu := 0.0
			if !portOpen {
				mu += 1.0
			}
			return mu, true
		}

		if len(postCheck.All) > 0 && hasAnyPredicateField(prepared, postCheck.All) {
			failed := 0
			for _, pred := range postCheck.All {
				canon := normalizeFactField(pred.Field)
				if !hasFactField(prepared, canon) || hasUnavailableField(prepared, canon) {
					return 0, false
				}
				if !runbook.EvaluatePredicates(runbook.PredicateGroup{All: []runbook.Predicate{pred}}, prepared) {
					failed++
				}
			}
			return float64(failed), true
		}
		return 0, false
	}

	return oracleTriad{
		prepare:        prepare,
		symptomCleared: symptomCleared,
		probeHealthy:   probeHealthy,
		computeMu:      computeMu,
	}
}

func (c *ControlPlane) prepareVerificationFacts(
	rawFacts []domain.EvidenceFact,
	inc domain.Incident,
	_ incidentJournal,
	actionReq domain.ActionRequest,
	hostCfg *domain.HostTargetCfg,
) []domain.EvidenceFact {
	filtered := make([]domain.EvidenceFact, 0, len(rawFacts))
	var scopeKind, scopeName string

	for _, f := range rawFacts {
		if f.SourceTrust != domain.TrustAuthenticatedProbe {
			continue
		}
		if kind, name, isRes := parseHostResourceRef(f.TargetRef); isRes {
			switch actionReq.ActionKind {
			case domain.ActionRestartAllowlistedUnit:
				if kind == "systemd" {
					if unit := actionReq.Params["unit"]; unit != "" && !systemdNamesEqual(name, unit) {
						continue
					}
					scopeKind, scopeName = kind, name
				}
			case domain.ActionRestartAllowlistedDocker:
				if kind == "docker" {
					if container := actionReq.Params["container"]; container != "" && name != container {
						continue
					}
					scopeKind, scopeName = kind, name
				}
			case domain.ActionReconcileTunnel:
				if kind == "tunnel" {
					if port := actionReq.Params["port"]; port != "" && name != port {
						continue
					}
					scopeKind, scopeName = kind, name
				} else if kind == "systemd" {
					if unit := actionReq.Params["unit"]; unit != "" && !systemdNamesEqual(name, unit) {
						continue
					}
					if scopeKind == "" {
						scopeKind, scopeName = kind, name
					}
				}
			case domain.ActionRecycleProcess:
				if kind == "systemd" {
					unit := actionReq.Params["unit"]
					if unit == "" || !systemdNamesEqual(name, unit) {
						continue
					}
					if scopeKind == "" {
						scopeKind, scopeName = kind, name
					}
				} else if kind == "docker" {
					container := actionReq.Params["container"]
					if container == "" || name != container {
						continue
					}
					if scopeKind == "" {
						scopeKind, scopeName = kind, name
					}
				}
			}
		}
		filtered = append(filtered, f)
	}
	if !hasUsableTrustedFact(filtered) {
		return filtered
	}
	if scopeKind == "" {
		switch actionReq.ActionKind {
		case domain.ActionRestartAllowlistedUnit:
			if unit := strings.TrimSpace(actionReq.Params["unit"]); unit != "" {
				scopeKind, scopeName = "systemd", unit
			}
		case domain.ActionRestartAllowlistedDocker:
			if container := strings.TrimSpace(actionReq.Params["container"]); container != "" {
				scopeKind, scopeName = "docker", container
			}
		case domain.ActionReconcileTunnel:
			if unit := strings.TrimSpace(actionReq.Params["unit"]); unit != "" {
				scopeKind, scopeName = "systemd", unit
			}
		case domain.ActionRecycleProcess:
			if unit := strings.TrimSpace(actionReq.Params["unit"]); unit != "" {
				scopeKind, scopeName = "systemd", unit
			} else if container := strings.TrimSpace(actionReq.Params["container"]); container != "" {
				scopeKind, scopeName = "docker", container
			}
		}
	}
	return c.enrichAndBridgeFacts(filtered, scopeKind, scopeName, inc, hostCfg)
}

func hasTypedFactsForAction(facts []domain.EvidenceFact, kind domain.ActionKind, postCheck []runbook.Predicate) bool {
	if hasAnyPredicateField(facts, postCheck) {
		return true
	}
	var fields []string
	switch kind {
	case domain.ActionReclaimAllowlistedFiles:
		fields = []string{"disk.usedpercent", "disk.inodeusedpercent", "ssh.reachable", "tailscale.selfonline"}
	case domain.ActionRestartAllowlistedUnit:
		fields = []string{"unit.activestate", "systemd.unitstate", "unit.restartsin600s", "systemd.failedcount", "ssh.reachable", "tailscale.selfonline"}
	case domain.ActionRestartAllowlistedDocker:
		fields = []string{"docker.state", "docker.restartsin600s", "docker.health", "docker.oomkilled", "ssh.reachable", "tailscale.selfonline"}
	case domain.ActionReconcileTunnel:
		fields = []string{"tunnel.portopen", "tailscale.selfonline", "ssh.reachable", "unit.activestate", "systemd.unitstate"}
	case domain.ActionRecycleProcess:
		fields = []string{"gpu.portopen", "gpu.hardwarexid", "gpu.xid", "gpu.visible", "ssh.reachable", "unit.activestate", "systemd.unitstate", "docker.state"}
	}
	for _, field := range fields {
		if hasFactField(facts, field) {
			return true
		}
	}
	return false
}

func faultActiveBlocked(facts []domain.EvidenceFact) bool {
	for _, f := range facts {
		if f.SourceTrust != domain.TrustAuthenticatedProbe || f.Field != "fault_active" {
			continue
		}
		if f.Unavailable || f.Value == nil {
			return true
		}
		v, ok := f.Value.(bool)
		if !ok || v {
			return true
		}
	}
	return false
}

func evalExplicitProbeHealth(facts []domain.EvidenceFact) (probeSignalsPresent bool, allHealthy bool) {
	allHealthy = true
	for _, f := range facts {
		if f.SourceTrust != domain.TrustAuthenticatedProbe {
			continue
		}
		switch f.Field {
		case "probe_healthy", "healthy":
			probeSignalsPresent = true
			if f.Unavailable || f.Value == nil {
				allHealthy = false
				continue
			}
			v, ok := f.Value.(bool)
			if !ok || !v {
				allHealthy = false
			}
		case "probe.healthz":
			probeSignalsPresent = true
			if f.Unavailable || f.Value == nil {
				allHealthy = false
				continue
			}
			s, ok := f.Value.(string)
			if !ok || s != "ok" {
				allHealthy = false
			}
		case "fault_active":
			if f.Unavailable || f.Value == nil {
				allHealthy = false
				continue
			}
			v, ok := f.Value.(bool)
			if !ok || v {
				allHealthy = false
			}
		}
	}
	return probeSignalsPresent, allHealthy
}

func allNumericFactsSatisfy(facts []domain.EvidenceFact, canonical string, pred func(float64) bool) (present bool, ok bool) {
	ok = true
	for _, f := range facts {
		if f.SourceTrust != domain.TrustAuthenticatedProbe || normalizeFactField(f.Field) != canonical {
			continue
		}
		present = true
		if f.Unavailable || f.Value == nil {
			return true, false
		}
		n, valid := healthNumber(f.Value)
		if !valid || !pred(n) {
			ok = false
		}
	}
	return present, present && ok
}

func allBoolFactsEqual(facts []domain.EvidenceFact, canonical string, expected bool) (present bool, ok bool) {
	ok = true
	for _, f := range facts {
		if f.SourceTrust != domain.TrustAuthenticatedProbe || normalizeFactField(f.Field) != canonical {
			continue
		}
		present = true
		if f.Unavailable || f.Value == nil {
			return true, false
		}
		v, valid := f.Value.(bool)
		if !valid || v != expected {
			ok = false
		}
	}
	return present, present && ok
}

func evalExplicitHealthFacts(facts []domain.EvidenceFact) (present bool, healthy bool) {
	healthy = true
	for _, f := range facts {
		if f.SourceTrust != domain.TrustAuthenticatedProbe {
			continue
		}
		// Require distinct symptom-clearance signals; probe_healthy/probe.healthz
		// belong to the independent ProbeHealthy oracle so one fact cannot pass both.
		switch f.Field {
		case "fault_active":
			present = true
			if f.Unavailable || f.Value == nil {
				return true, false
			}
			v, ok := f.Value.(bool)
			if !ok || v {
				healthy = false
			}
		case "symptom_cleared":
			present = true
			if f.Unavailable || f.Value == nil {
				return true, false
			}
			v, ok := f.Value.(bool)
			if !ok || !v {
				healthy = false
			}
		}
	}
	return present, healthy
}

func hasUnavailableExplicitHealth(facts []domain.EvidenceFact) bool {
	for _, f := range facts {
		if f.SourceTrust != domain.TrustAuthenticatedProbe {
			continue
		}
		switch f.Field {
		case "probe_healthy", "healthy", "fault_active":
			if f.Unavailable || f.Value == nil {
				return true
			}
			if _, ok := f.Value.(bool); !ok {
				return true
			}
		case "probe.healthz":
			if f.Unavailable || f.Value == nil {
				return true
			}
			if s, ok := f.Value.(string); !ok || s == "" {
				return true
			}
		}
	}
	return false
}

func hasAnyPredicateField(facts []domain.EvidenceFact, preds []runbook.Predicate) bool {
	for _, pred := range preds {
		if hasFactField(facts, normalizeFactField(pred.Field)) {
			return true
		}
	}
	return false
}

func predicateRequiresField(preds []runbook.Predicate, canonical string) bool {
	for _, pred := range preds {
		if normalizeFactField(pred.Field) == canonical {
			return true
		}
	}
	return false
}

func hasUnavailableField(facts []domain.EvidenceFact, canonical string) bool {
	for _, f := range facts {
		if f.SourceTrust == domain.TrustAuthenticatedProbe && normalizeFactField(f.Field) == canonical {
			if f.Unavailable || f.Value == nil {
				return true
			}
		}
	}
	return false
}

func allStringFactsMatch(facts []domain.EvidenceFact, canonical, expected string) (matched bool, valid bool) {
	seen := false
	allMatch := true
	for _, f := range facts {
		if f.SourceTrust != domain.TrustAuthenticatedProbe || normalizeFactField(f.Field) != canonical {
			continue
		}
		if f.Unavailable || f.Value == nil {
			return false, false
		}
		s, ok := f.Value.(string)
		if !ok || s == "" {
			return false, false
		}
		seen = true
		if s != expected {
			allMatch = false
		}
	}
	return allMatch && seen, seen
}
