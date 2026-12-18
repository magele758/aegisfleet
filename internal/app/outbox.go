package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

func (c *ControlPlane) FlushOutbox(ctx context.Context) (int, int, error) {
	if len(c.channels) == 0 {
		return 0, 0, nil
	}
	return c.outbox.FlushOnce(ctx)
}

type eventData struct {
	Trigger      string                 `json:"trigger,omitempty"`
	SignalID     string                 `json:"signal_id,omitempty"`
	Namespace    string                 `json:"namespace,omitempty"`
	Workload     string                 `json:"workload,omitempty"`
	Symptom      string                 `json:"symptom,omitempty"`
	UserVisible  bool                   `json:"user_visible,omitempty"`
	Operation    string                 `json:"operation,omitempty"`
	Proposal     *domain.Proposal       `json:"proposal,omitempty"`
	Decision     *domain.PolicyDecision `json:"decision,omitempty"`
	Verification *domain.VerifyResult   `json:"verification,omitempty"`
	Channels     []string               `json:"channels,omitempty"`
	PageAt       *time.Time             `json:"page_at,omitempty"`
}

type incidentJournal struct {
	trigger, namespace, workload, symptom string
	proposal                              *domain.Proposal
	firstPage                             bool
	events                                []domain.IncidentEvent
}

func (c *ControlPlane) recoverNotifications(ctx context.Context, enqueue bool) error {
	incidents, err := c.store.ListIncidents(ctx, false)
	if err != nil {
		return err
	}
	for _, inc := range incidents {
		if _, err := c.readJournal(ctx, inc, enqueue); err != nil {
			return err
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

func (c *ControlPlane) enqueueCard(ctx context.Context, inc domain.Incident, j incidentJournal, event domain.IncidentEvent, channels []string) error {
	card := buildCard(inc, j)
	payload, err := json.Marshal(card)
	if err != nil {
		return err
	}
	for _, channel := range channels {
		if !slices.Contains(c.channels, channel) {
			continue
		}
		key := fmt.Sprintf(journalOutboxKeyFormat, inc.IncidentID, event.Seq, channel)
		if _, err := c.store.EnqueueOutbox(ctx, domain.OutboxEntry{
			OutboxKey: key, IncidentID: inc.IncidentID, Channel: channel,
			PayloadJSON: string(payload), UpdatedAt: event.Timestamp,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (c *ControlPlane) IncidentCard(ctx context.Context, id string) (domain.IncidentCard, error) {
	inc, err := c.store.GetIncident(ctx, id)
	if err != nil {
		return domain.IncidentCard{}, err
	}
	j, err := c.readJournal(ctx, inc, false)
	return buildCard(inc, j), err
}

func buildCard(inc domain.Incident, j incidentJournal) domain.IncidentCard {
	if j.proposal == nil {
		return dispatch.BuildIncidentCard(inc, nil, j.trigger)
	}
	proposal := *j.proposal
	proposal.DispatchTarget = domain.DispatchHumanTicket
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
	}
	return dispatch.BuildIncidentCard(inc, &proposal, j.trigger)
}

func (c *ControlPlane) completeMutation(ctx context.Context, inc domain.Incident, mutationErr error) (domain.Incident, error) {
	if inc.IncidentID == "" || (mutationErr != nil && !errors.Is(mutationErr, ErrDismissUnverified)) {
		return inc, mutationErr
	}
	_, _, err := c.FlushOutbox(ctx)
	return inc, errors.Join(mutationErr, err)
}
