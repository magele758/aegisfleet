package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/magele758/aegisfleet/internal/diagnose"
	"github.com/magele758/aegisfleet/internal/dispatch"
	"github.com/magele758/aegisfleet/internal/domain"
	"github.com/magele758/aegisfleet/internal/fsm"
)

const journalOutboxKeyFormat = "%s:%012d:%s"

type outboxStore struct {
	*fsm.Store
	channels    []string
	maxAttempts int
}

func (s outboxStore) ListPendingOutbox(ctx context.Context) ([]domain.OutboxEntry, error) {
	entries, err := s.Store.ListPendingOutbox(ctx, s.maxAttempts)
	if err != nil {
		return nil, err
	}
	type destination struct{ incident, channel string }
	oldest := make(map[destination]string)
	for _, entry := range entries {
		if !slices.Contains(s.channels, entry.Channel) {
			continue
		}
		key := destination{entry.IncidentID, entry.Channel}
		if previous := oldest[key]; previous == "" || entry.OutboxKey < previous {
			oldest[key] = entry.OutboxKey
		}
	}
	// An older revision may still be retrying. Sending the new revision
	// first could let the retry replace a newer Plannotator card.
	return slices.DeleteFunc(entries, func(entry domain.OutboxEntry) bool {
		return oldest[destination{entry.IncidentID, entry.Channel}] != entry.OutboxKey
	}), nil
}

func (s outboxStore) MarkOutboxFailed(ctx context.Context, key string, attempt int) error {
	return s.Store.MarkOutboxFailed(ctx, key, fmt.Sprintf("channel delivery attempt %d failed", attempt))
}

func (s outboxStore) MarkOutboxAmbiguous(ctx context.Context, key, errMsg string) error {
	return s.Store.MarkOutboxAmbiguous(ctx, key, redactConsoleURLs(errMsg))
}

func (c *ControlPlane) FlushOutbox(ctx context.Context) (int, int, error) {
	if len(c.channels) == 0 {
		return 0, 0, nil
	}
	return c.outbox.FlushOnce(ctx)
}

type eventData struct {
	Trigger        string                        `json:"trigger,omitempty"`
	SignalID       string                        `json:"signal_id,omitempty"`
	Namespace      string                        `json:"namespace,omitempty"`
	Workload       string                        `json:"workload,omitempty"`
	Symptom        string                        `json:"symptom,omitempty"`
	UserVisible    bool                          `json:"user_visible,omitempty"`
	Operation      string                        `json:"operation,omitempty"`
	StepKey        string                        `json:"step_key,omitempty"`
	TicketID       string                        `json:"ticket_id,omitempty"`
	Proposal       *domain.Proposal              `json:"proposal,omitempty"`
	Decision       *domain.PolicyDecision        `json:"decision,omitempty"`
	Verification   *domain.VerifyResult          `json:"verification,omitempty"`
	RunbookID      string                        `json:"runbook_id,omitempty"`
	RunbookVersion string                        `json:"runbook_version,omitempty"`
	RunbookDigest  string                        `json:"runbook_digest,omitempty"`
	DryRunSummary  string                        `json:"dry_run_summary,omitempty"`
	Approval       *domain.ApprovalTicketSummary `json:"approval,omitempty"`
	Action         *domain.ActionRequest         `json:"action,omitempty"`
	Channels       []string                      `json:"channels,omitempty"`
	PageAt         *time.Time                    `json:"page_at,omitempty"`
}

type incidentJournal struct {
	trigger, namespace, workload, symptom                   string
	proposal                                                *domain.Proposal
	decision                                                *domain.PolicyDecision
	runbookID, runbookVersion, runbookDigest, dryRunSummary string
	approval                                                *domain.ApprovalTicketSummary
	action                                                  *domain.ActionRequest
	firstPage                                               bool
	events                                                  []domain.IncidentEvent
}

func isExecutionOutcomeEvent(ev domain.IncidentEvent, data eventData) bool {
	if strings.TrimSpace(data.StepKey) == "" && strings.TrimSpace(data.TicketID) == "" {
		return false
	}
	if ev.Actor == "tnr-engine" || ev.Actor == "runbook-auto" {
		return true
	}
	return ev.EventType == "escalated" || ev.EventType == "rolled_back" || ev.EventType == "resolved"
}

func (c *ControlPlane) recoverNotifications(ctx context.Context, enqueue bool) error {
	incidents, err := c.store.ListIncidents(ctx, false)
	if err != nil {
		return err
	}
	for _, inc := range incidents {
		j, err := c.readJournal(ctx, inc, enqueue)
		if err != nil {
			return err
		}
		if enqueue && len(c.channels) != 0 && inc.State.IsTerminal() && len(j.events) > 0 {
			last := j.events[len(j.events)-1]
			if last.ToState == inc.State {
				var lastData eventData
				_ = json.Unmarshal([]byte(last.PayloadJSON), &lastData)
				if len(lastData.Channels) == 0 && isExecutionOutcomeEvent(last, lastData) {
					if (inc.State == domain.StateEscalated || inc.State == domain.StateRolledBack) &&
						inc.DispatchTarget == domain.DispatchHumanTicket {
						if err := c.enqueueOutcomeNotification(ctx, inc, true); err != nil {
							return err
						}
					} else if inc.State == domain.StateResolved {
						if err := c.enqueueOutcomeNotification(ctx, inc, strings.TrimSpace(lastData.TicketID) != ""); err != nil {
							return err
						}
					}
				}
			}
		}
	}
	return nil
}

func (c *ControlPlane) readJournal(ctx context.Context, inc domain.Incident, enqueue bool) (incidentJournal, error) {
	events, err := c.store.ListEvents(ctx, inc.IncidentID)
	if err != nil {
		return incidentJournal{}, err
	}
	journal := incidentJournal{events: events}
	replayed := inc
	replayed.UserVisible = false
	for _, event := range events {
		var data eventData
		// Existing upstream event producers may use other payload shapes.
		if err := json.Unmarshal([]byte(event.PayloadJSON), &data); err != nil {
			continue
		}
		if journal.trigger == "" {
			journal.trigger = data.Trigger
			journal.namespace, journal.workload, journal.symptom = data.Namespace, data.Workload, data.Symptom
		}
		if data.Proposal != nil {
			journal.proposal = data.Proposal
		}
		if data.Decision != nil {
			decisionCopy := *data.Decision
			decisionCopy.ReasonCodes = slices.Clone(data.Decision.ReasonCodes)
			journal.decision = &decisionCopy
		}
		if data.RunbookID != "" {
			journal.runbookID = data.RunbookID
		}
		if data.RunbookVersion != "" {
			journal.runbookVersion = data.RunbookVersion
		}
		if d := strings.TrimSpace(data.RunbookDigest); d != "" && journal.runbookDigest == "" {
			journal.runbookDigest = d
		}
		if data.DryRunSummary != "" {
			journal.dryRunSummary = data.DryRunSummary
		}
		if data.Approval != nil {
			approvalCopy := *data.Approval
			journal.approval = &approvalCopy
		}
		if data.Action != nil {
			actionCopy := *data.Action
			journal.action = &actionCopy
		}
		if data.PageAt != nil {
			journal.firstPage = true
			c.rememberPage(inc, *data.PageAt)
		}
		replayed.UserVisible = replayed.UserVisible || data.UserVisible
		replayed.State = event.ToState
		replayed.UpdatedAt = event.Timestamp
		if event.DispatchTarget != "" {
			replayed.DispatchTarget = event.DispatchTarget
		}
		if enqueue && len(data.Channels) != 0 {
			if err := c.enqueueCard(ctx, replayed, journal, event, data.Channels); err != nil {
				return journal, err
			}
		}
	}
	return journal, nil
}

func (c *ControlPlane) rememberPage(inc domain.Incident, at time.Time) {
	key := targetKey(inc.Plane, inc.PrimaryTargetRef)
	previous, loaded := c.pages.LoadOrStore(key, at)
	for loaded && at.After(previous.(time.Time)) {
		if c.pages.CompareAndSwap(key, previous, at) {
			return
		}
		previous, loaded = c.pages.Load(key)
	}
}

func (c *ControlPlane) consoleURLForIncident(incidentID string) string {
	base := strings.TrimSpace(c.cfg.ConsoleBaseURL)
	incidentID = strings.TrimSpace(incidentID)
	if base == "" || incidentID == "" {
		return ""
	}
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		strings.ContainsAny(base, "?#") {
		return ""
	}
	if u.Path == "" {
		u.Path = "/"
	}
	q := url.Values{}
	q.Set("incident", incidentID)
	u.RawQuery = q.Encode()
	u.Fragment = ""
	return u.String()
}

func (c *ControlPlane) latestApprovalSummary(ctx context.Context, incidentID string) (*domain.ApprovalTicketSummary, error) {
	if strings.TrimSpace(incidentID) == "" {
		return nil, nil
	}
	ticket, err := c.store.GetLatestApprovalTicket(ctx, incidentID)
	if err != nil {
		if errors.Is(err, fsm.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	summary := ticket.Summary()
	return &summary, nil
}

func (c *ControlPlane) enqueueCard(ctx context.Context, inc domain.Incident, j incidentJournal, event domain.IncidentEvent, channels []string) error {
	var liveApproval *domain.ApprovalTicketSummary
	if j.approval == nil && inc.State == domain.StateAwaitingApproval {
		var err error
		liveApproval, err = c.latestApprovalSummary(ctx, inc.IncidentID)
		if err != nil {
			return err
		}
	}
	card := c.buildCard(inc, j, liveApproval)
	return c.enqueueCardPayload(ctx, inc.IncidentID, event, channels, card)
}

func (c *ControlPlane) enqueueCardPayload(ctx context.Context, incidentID string, event domain.IncidentEvent, channels []string, card domain.IncidentCard) error {
	payload, err := json.Marshal(card)
	if err != nil {
		return err
	}
	for _, channel := range channels {
		if !slices.Contains(c.channels, channel) {
			continue
		}
		key := fmt.Sprintf(journalOutboxKeyFormat, incidentID, event.Seq, channel)
		if _, err := c.store.EnqueueOutbox(ctx, domain.OutboxEntry{
			OutboxKey: key, IncidentID: incidentID, Channel: channel,
			PayloadJSON: string(payload), UpdatedAt: event.Timestamp,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (c *ControlPlane) enqueueOutcomeNotification(ctx context.Context, inc domain.Incident, notifyAlways bool) error {
	if len(c.channels) == 0 || inc.IncidentID == "" {
		return nil
	}
	j, err := c.readJournal(ctx, inc, false)
	if err != nil {
		return err
	}
	if !notifyAlways && !inc.UserVisible && !j.firstPage {
		return nil
	}
	if len(j.events) == 0 {
		return nil
	}
	lastEvent := j.events[len(j.events)-1]
	liveSummary, err := c.latestApprovalSummary(ctx, inc.IncidentID)
	if err != nil {
		return err
	}
	card := c.buildCard(inc, j, liveSummary)
	return c.enqueueCardPayload(ctx, inc.IncidentID, lastEvent, c.channels, card)
}

func (c *ControlPlane) IncidentCard(ctx context.Context, id string) (domain.IncidentCard, error) {
	inc, err := c.store.GetIncident(ctx, id)
	if err != nil {
		return domain.IncidentCard{}, err
	}
	j, err := c.readJournal(ctx, inc, false)
	if err != nil {
		return domain.IncidentCard{}, err
	}
	liveSummary, err := c.latestApprovalSummary(ctx, inc.IncidentID)
	if err != nil {
		return domain.IncidentCard{}, err
	}
	return c.buildCard(inc, j, liveSummary), nil
}

func (c *ControlPlane) buildCard(inc domain.Incident, j incidentJournal, liveApproval *domain.ApprovalTicketSummary) domain.IncidentCard {
	var card domain.IncidentCard
	if j.proposal != nil {
		proposal := *j.proposal
		proposal.EvidenceHashes = slices.Clone(proposal.EvidenceHashes)
		for i, ref := range proposal.EvidenceHashes {
			if digest, ok := strings.CutPrefix(ref, "snap://sha256/"); ok {
				proposal.EvidenceHashes[i] = "sha256:" + digest
			}
		}
		// Advisor prose stays in the local event ledger. Cards use fixed text for
		// Advisor results and abstentions because prose can echo observations.
		if proposal.DiagnoserMode != diagnose.ModeDeterministicRule {
			proposal.Summary = "Read-only investigation requires human triage."
			if !proposal.Inconclusive {
				proposal.Summary = "Read-only Advisor investigation completed. Review the linked evidence."
			}
			proposal.Hypotheses = nil
			proposal.DryRunSummary, proposal.PostCheckPlan = "", ""
		} else {
			if proposal.DryRunSummary == "" && j.dryRunSummary != "" {
				proposal.DryRunSummary = j.dryRunSummary
			}
			if proposal.RunbookID == "" && j.runbookID != "" {
				proposal.RunbookID = j.runbookID
			}
		}
		if (inc.State == domain.StateRolledBack || inc.State == domain.StateEscalated) && inc.DispatchTarget == domain.DispatchHumanTicket {
			proposal.DispatchTarget = domain.DispatchHumanTicket
		}
		card = dispatch.BuildIncidentCard(inc, &proposal, j.trigger)
	} else {
		card = dispatch.BuildIncidentCard(inc, nil, j.trigger)
		if j.dryRunSummary != "" && card.DryRunSummary == "" {
			card.DryRunSummary = j.dryRunSummary
		}
	}

	approval := liveApproval
	if approval == nil {
		approval = j.approval
	}
	if approval != nil {
		approvalCopy := *approval
		if approvalCopy.RemindedAt != nil {
			remindedAt := *approvalCopy.RemindedAt
			approvalCopy.RemindedAt = &remindedAt
		}
		card.Approval = &approvalCopy
	}
	if inc.State != domain.StateAwaitingApproval || card.Approval == nil {
		card.Actions = slices.DeleteFunc(card.Actions, func(action string) bool {
			return action == dispatch.ActionApprove
		})
	}
	if card.RunbookID == "" {
		if j.runbookID != "" {
			card.RunbookID = j.runbookID
		} else if card.Approval != nil && card.Approval.RunbookID != "" {
			card.RunbookID = card.Approval.RunbookID
		}
	}
	if j.runbookVersion != "" {
		card.RunbookVersion = j.runbookVersion
	} else if card.Approval != nil && card.Approval.RunbookVersion != "" {
		card.RunbookVersion = card.Approval.RunbookVersion
	}
	card.ConsoleURL = c.consoleURLForIncident(inc.IncidentID)
	card.Summary = redactConsoleURLs(card.Summary)
	card.Trigger = redactConsoleURLs(card.Trigger)
	card.TargetRef = redactConsoleURLs(card.TargetRef)
	card.AbstainReason = redactConsoleURLs(card.AbstainReason)
	card.DryRunSummary = redactConsoleURLs(card.DryRunSummary)
	card.PostCheckPlan = redactConsoleURLs(card.PostCheckPlan)
	for i := range card.Hypotheses {
		card.Hypotheses[i].Statement = redactConsoleURLs(card.Hypotheses[i].Statement)
	}
	return card
}

func (c *ControlPlane) completeMutation(ctx context.Context, inc domain.Incident, mutationErr error) (domain.Incident, error) {
	if inc.IncidentID == "" || (mutationErr != nil && !errors.Is(mutationErr, ErrDismissUnverified)) {
		return inc, mutationErr
	}
	flushCtx := ctx
	if flushCtx.Err() != nil {
		var cancel context.CancelFunc
		flushCtx, cancel = context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
	}
	_, _, err := c.FlushOutbox(flushCtx)
	return inc, errors.Join(mutationErr, err)
}
