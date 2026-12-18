package fsm

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
)

const incidentSelectColumns = `incident_id, state, dedup_key, plane, primary_target_ref, autonomy_ceiling,
	risk, confidence, dispatch_target, mu_pre, mu_post, related_incident_id,
	user_visible, opened_at, updated_at`

type incidentRowScanner interface {
	Scan(dest ...any) error
}

// CreateOrGetActiveByDedup atomically finds an active (non-terminal) incident with
// the same dedup_key or opens a new DETECTED incident.
//
// When an active incident already exists, an append-only "signal_attached" event is
// recorded without mutating the incident's state, user_visible is upgraded if newly
// set, updated_at is refreshed, and (existing, false, nil) is returned.
//
// When no active incident exists, a new DETECTED incident is inserted (linking
// related_incident_id to the most recent terminal incident with the same dedup_key
// if not already provided), an opening seq=1 event is appended, and (inc, true, nil)
// is returned.
func (s *Store) CreateOrGetActiveByDedup(ctx context.Context, inc domain.Incident, ev domain.IncidentEvent) (domain.Incident, bool, error) {
	if strings.TrimSpace(inc.DedupKey) == "" {
		return domain.Incident{}, false, fmt.Errorf("fsm: empty dedup_key")
	}
	if ev.DispatchTarget != "" && !ev.DispatchTarget.Valid() {
		return domain.Incident{}, false, fmt.Errorf("fsm: invalid event dispatch_target %q", ev.DispatchTarget)
	}

	payloadJSON, err := marshalPayload(ev.PayloadJSON)
	if err != nil {
		return domain.Incident{}, false, fmt.Errorf("fsm: marshal event payload: %w", err)
	}
	reasonsJSON, err := marshalReasonCodes(ev.ReasonCodes)
	if err != nil {
		return domain.Incident{}, false, fmt.Errorf("fsm: marshal event reason codes: %w", err)
	}

	var (
		result  domain.Incident
		created bool
	)

	err = s.withWriteTx(ctx, func(tx *sql.Tx) error {
		existing, err := scanIncidentRow(tx.QueryRowContext(ctx,
			`SELECT `+incidentSelectColumns+`
			 FROM incidents
			 WHERE dedup_key = ?
			   AND state NOT IN (?, ?, ?)
			 ORDER BY opened_at DESC, incident_id ASC
			 LIMIT 1`,
			inc.DedupKey,
			string(domain.StateResolved),
			string(domain.StateEscalated),
			string(domain.StateRolledBack),
		))
		if err == nil {
			nextSeq, err := nextIncidentEventSeqTx(ctx, tx, existing.IncidentID)
			if err != nil {
				return err
			}

			ts := s.now()
			if !ev.Timestamp.IsZero() {
				ts = ev.Timestamp.UTC()
			}
			actor := ev.Actor
			if actor == "" {
				actor = "correlator"
			}

			if _, err := tx.ExecContext(ctx,
				`INSERT INTO incident_events (
					incident_id, seq, ts, from_state, to_state, actor, event_type,
					dispatch_target, reason_codes_json, snapshot_ref, payload_json
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				existing.IncidentID,
				nextSeq,
				formatTime(ts),
				incidentNullString(string(existing.State)),
				string(existing.State),
				actor,
				"signal_attached",
				incidentNullString(string(ev.DispatchTarget)),
				reasonsJSON,
				incidentNullString(ev.SnapshotRef),
				payloadJSON,
			); err != nil {
				return fmt.Errorf("fsm: append signal_attached event for %s: %w", existing.IncidentID, err)
			}

			if inc.UserVisible && !existing.UserVisible {
				existing.UserVisible = true
			}
			existing.UpdatedAt = ts

			if _, err := tx.ExecContext(ctx,
				`UPDATE incidents SET user_visible = ?, updated_at = ? WHERE incident_id = ?`,
				incidentBoolToInt(existing.UserVisible),
				formatTime(ts),
				existing.IncidentID,
			); err != nil {
				return fmt.Errorf("fsm: update active incident %s: %w", existing.IncidentID, err)
			}

			result = existing
			created = false
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("fsm: query active incident for dedup_key %q: %w", inc.DedupKey, err)
		}

		if !inc.Plane.Valid() {
			return fmt.Errorf("fsm: invalid plane %q", inc.Plane)
		}
		if strings.TrimSpace(inc.PrimaryTargetRef) == "" {
			return fmt.Errorf("fsm: empty primary_target_ref")
		}
		if inc.AutonomyCeiling == "" {
			inc.AutonomyCeiling = domain.AutonomyL1
		} else if !inc.AutonomyCeiling.Valid() {
			return fmt.Errorf("fsm: invalid autonomy_ceiling %q", inc.AutonomyCeiling)
		}
		if inc.Risk != "" && !inc.Risk.Valid() {
			return fmt.Errorf("fsm: invalid risk %q", inc.Risk)
		}
		if inc.DispatchTarget != "" && !inc.DispatchTarget.Valid() {
			return fmt.Errorf("fsm: invalid dispatch_target %q", inc.DispatchTarget)
		}
		if math.IsNaN(inc.Confidence) || inc.Confidence < 0 || inc.Confidence > 1 {
			return fmt.Errorf("fsm: invalid confidence %v (must be in [0, 1])", inc.Confidence)
		}
		if inc.State == "" {
			inc.State = domain.StateDetected
		}
		if !domain.ValidTransition("", inc.State) {
			return fmt.Errorf("%w: %q -> %s", ErrInvalidTransition, "", inc.State)
		}
		if inc.IncidentID == "" {
			inc.IncidentID = NewID("inc")
		}

		if inc.RelatedIncidentID == "" {
			var prevID string
			prevErr := tx.QueryRowContext(ctx,
				`SELECT incident_id
				 FROM incidents
				 WHERE dedup_key = ?
				   AND state IN (?, ?, ?)
				 ORDER BY updated_at DESC, incident_id ASC
				 LIMIT 1`,
				inc.DedupKey,
				string(domain.StateResolved),
				string(domain.StateEscalated),
				string(domain.StateRolledBack),
			).Scan(&prevID)
			if prevErr == nil {
				inc.RelatedIncidentID = prevID
			} else if !errors.Is(prevErr, sql.ErrNoRows) {
				return fmt.Errorf("fsm: lookup prior terminal incident for dedup_key %q: %w", inc.DedupKey, prevErr)
			}
		}

		now := s.now()
		if inc.OpenedAt.IsZero() {
			inc.OpenedAt = now
		} else {
			inc.OpenedAt = inc.OpenedAt.UTC()
		}
		evTs := ev.Timestamp.UTC()
		if evTs.IsZero() {
			evTs = inc.OpenedAt
		}
		inc.UpdatedAt = evTs
		if inc.OpenedAt.After(evTs) {
			inc.UpdatedAt = inc.OpenedAt
		}

		if inc.MuPre != nil {
			v := *inc.MuPre
			inc.MuPre = &v
		}
		if inc.MuPost != nil {
			v := *inc.MuPost
			inc.MuPost = &v
		}

		// Keep seq=1 live projection aligned with ReconcileProjections when the
		// opening event payload carries summary fields for unset incident columns.
		openingPatch := extractEventSummary(payloadJSON)
		if inc.Risk == "" && openingPatch.hasRisk {
			inc.Risk = openingPatch.risk
		}
		if inc.Confidence == 0 && openingPatch.hasConfidence {
			inc.Confidence = openingPatch.confidence
		}
		if inc.DispatchTarget == "" && openingPatch.hasDispatch {
			inc.DispatchTarget = openingPatch.dispatchTarget
		}
		if inc.MuPre == nil && openingPatch.muPre != nil {
			v := *openingPatch.muPre
			inc.MuPre = &v
		}
		if inc.MuPost == nil && openingPatch.muPost != nil {
			v := *openingPatch.muPost
			inc.MuPost = &v
		}

		if _, err := tx.ExecContext(ctx,
			`INSERT INTO incidents (
				incident_id, state, dedup_key, plane, primary_target_ref, autonomy_ceiling,
				risk, confidence, dispatch_target, mu_pre, mu_post, related_incident_id,
				user_visible, opened_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			inc.IncidentID,
			string(inc.State),
			inc.DedupKey,
			string(inc.Plane),
			inc.PrimaryTargetRef,
			string(inc.AutonomyCeiling),
			incidentNullString(string(inc.Risk)),
			incidentNullConfidence(inc.Confidence),
			incidentNullString(string(inc.DispatchTarget)),
			incidentNullFloatPtr(inc.MuPre),
			incidentNullFloatPtr(inc.MuPost),
			incidentNullString(inc.RelatedIncidentID),
			incidentBoolToInt(inc.UserVisible),
			formatTime(inc.OpenedAt),
			formatTime(inc.UpdatedAt),
		); err != nil {
			return fmt.Errorf("fsm: insert incident %s: %w", inc.IncidentID, err)
		}

		actor := ev.Actor
		if actor == "" {
			actor = "ingest"
		}
		eventType := ev.EventType
		if eventType == "" {
			eventType = "opened"
		}
		evDispatch := ev.DispatchTarget
		if evDispatch == "" {
			evDispatch = inc.DispatchTarget
		}

		if _, err := tx.ExecContext(ctx,
			`INSERT INTO incident_events (
				incident_id, seq, ts, from_state, to_state, actor, event_type,
				dispatch_target, reason_codes_json, snapshot_ref, payload_json
			) VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			inc.IncidentID,
			formatTime(evTs),
			sql.NullString{},
			string(domain.StateDetected),
			actor,
			eventType,
			incidentNullString(string(evDispatch)),
			reasonsJSON,
			incidentNullString(ev.SnapshotRef),
			payloadJSON,
		); err != nil {
			return fmt.Errorf("fsm: insert opening event for %s: %w", inc.IncidentID, err)
		}

		result = inc
		created = true
		return nil
	})
	if err != nil {
		return domain.Incident{}, false, err
	}
	return result, created, nil
}

// Transition validates and executes a canonical FSM state transition for incidentID,
// appending an immutable event to incident_events and updating the incidents projection
// in a single write transaction.
func (s *Store) Transition(
	ctx context.Context,
	incidentID string,
	to domain.IncidentState,
	actor, eventType string,
	dispatch domain.DispatchTarget,
	reasons []domain.ReasonCode,
	snapshotRef string,
	payload any,
) (domain.Incident, error) {
	if strings.TrimSpace(incidentID) == "" {
		return domain.Incident{}, fmt.Errorf("fsm: empty incident_id")
	}
	if dispatch != "" && !dispatch.Valid() {
		return domain.Incident{}, fmt.Errorf("fsm: invalid dispatch_target %q", dispatch)
	}
	if actor == "" {
		actor = "system"
	}
	if eventType == "" {
		eventType = defaultTransitionEventType(to)
	}

	payloadJSON, err := marshalPayload(payload)
	if err != nil {
		return domain.Incident{}, fmt.Errorf("fsm: marshal transition payload: %w", err)
	}
	reasonsJSON, err := marshalReasonCodes(reasons)
	if err != nil {
		return domain.Incident{}, fmt.Errorf("fsm: marshal transition reason codes: %w", err)
	}

	var updated domain.Incident
	err = s.withWriteTx(ctx, func(tx *sql.Tx) error {
		inc, err := getIncidentTx(ctx, tx, incidentID)
		if err != nil {
			return err
		}
		if !domain.ValidTransition(inc.State, to) {
			return fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, inc.State, to)
		}

		nextSeq, err := nextIncidentEventSeqTx(ctx, tx, incidentID)
		if err != nil {
			return err
		}

		now := s.now()
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO incident_events (
				incident_id, seq, ts, from_state, to_state, actor, event_type,
				dispatch_target, reason_codes_json, snapshot_ref, payload_json
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			incidentID,
			nextSeq,
			formatTime(now),
			incidentNullString(string(inc.State)),
			string(to),
			actor,
			eventType,
			incidentNullString(string(dispatch)),
			reasonsJSON,
			incidentNullString(snapshotRef),
			payloadJSON,
		); err != nil {
			return fmt.Errorf("fsm: insert transition event for %s: %w", incidentID, err)
		}

		patch := extractEventSummary(payloadJSON)
		nextDispatch := inc.DispatchTarget
		if dispatch != "" {
			nextDispatch = dispatch
		} else if patch.hasDispatch {
			nextDispatch = patch.dispatchTarget
		}
		nextRisk := inc.Risk
		if patch.hasRisk {
			nextRisk = patch.risk
		}
		nextConfidence := inc.Confidence
		if patch.hasConfidence {
			nextConfidence = patch.confidence
		}
		nextMuPre := inc.MuPre
		if patch.muPre != nil {
			v := *patch.muPre
			nextMuPre = &v
		}
		nextMuPost := inc.MuPost
		if patch.muPost != nil {
			v := *patch.muPost
			nextMuPost = &v
		}

		if _, err := tx.ExecContext(ctx,
			`UPDATE incidents
			 SET state = ?, risk = ?, confidence = ?, dispatch_target = ?, mu_pre = ?, mu_post = ?, updated_at = ?
			 WHERE incident_id = ?`,
			string(to),
			incidentNullString(string(nextRisk)),
			incidentNullConfidence(nextConfidence),
			incidentNullString(string(nextDispatch)),
			incidentNullFloatPtr(nextMuPre),
			incidentNullFloatPtr(nextMuPost),
			formatTime(now),
			incidentID,
		); err != nil {
			return fmt.Errorf("fsm: update incident %s state: %w", incidentID, err)
		}

		inc.State = to
		inc.Risk = nextRisk
		inc.Confidence = nextConfidence
		inc.DispatchTarget = nextDispatch
		inc.MuPre = nextMuPre
		inc.MuPost = nextMuPost
		inc.UpdatedAt = now
		updated = inc
		return nil
	})
	if err != nil {
		return domain.Incident{}, err
	}
	return updated, nil
}

// GetIncident loads a single incident projection by ID.
// Returns a wrapped ErrNotFound if no matching incident exists.
func (s *Store) GetIncident(ctx context.Context, id string) (domain.Incident, error) {
	if strings.TrimSpace(id) == "" {
		return domain.Incident{}, fmt.Errorf("fsm: empty incident_id")
	}

	var inc domain.Incident
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		var err error
		inc, err = getIncidentTx(ctx, tx, id)
		return err
	})
	if err != nil {
		return domain.Incident{}, err
	}
	return inc, nil
}

// ListIncidents returns incident projections ordered by opened_at DESC, incident_id ASC.
// When openOnly is true, terminal states (RESOLVED, ESCALATED, ROLLED_BACK) are excluded.
func (s *Store) ListIncidents(ctx context.Context, openOnly bool) ([]domain.Incident, error) {
	out := make([]domain.Incident, 0)
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		var (
			rows *sql.Rows
			err  error
		)
		if openOnly {
			rows, err = tx.QueryContext(ctx,
				`SELECT `+incidentSelectColumns+`
				 FROM incidents
				 WHERE state NOT IN (?, ?, ?)
				 ORDER BY opened_at DESC, incident_id ASC`,
				string(domain.StateResolved),
				string(domain.StateEscalated),
				string(domain.StateRolledBack),
			)
		} else {
			rows, err = tx.QueryContext(ctx,
				`SELECT `+incidentSelectColumns+`
				 FROM incidents
				 ORDER BY opened_at DESC, incident_id ASC`,
			)
		}
		if err != nil {
			return fmt.Errorf("fsm: list incidents: %w", err)
		}
		defer rows.Close()

		for rows.Next() {
			inc, err := scanIncidentRow(rows)
			if err != nil {
				return fmt.Errorf("fsm: scan incident row: %w", err)
			}
			out = append(out, inc)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("fsm: iterate incident rows: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ListIncidentsByState returns incident projections currently in state,
// ordered by opened_at DESC, incident_id ASC.
func (s *Store) ListIncidentsByState(ctx context.Context, state domain.IncidentState) ([]domain.Incident, error) {
	if strings.TrimSpace(string(state)) == "" {
		return nil, fmt.Errorf("fsm: empty incident state")
	}

	out := make([]domain.Incident, 0)
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx,
			`SELECT `+incidentSelectColumns+`
			 FROM incidents
			 WHERE state = ?
			 ORDER BY opened_at DESC, incident_id ASC`,
			string(state),
		)
		if err != nil {
			return fmt.Errorf("fsm: list incidents by state %s: %w", state, err)
		}
		defer rows.Close()

		for rows.Next() {
			inc, err := scanIncidentRow(rows)
			if err != nil {
				return fmt.Errorf("fsm: scan incident row: %w", err)
			}
			out = append(out, inc)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("fsm: iterate incident rows: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ListEvents returns all append-only events for incidentID ordered by seq ASC.
func (s *Store) ListEvents(ctx context.Context, incidentID string) ([]domain.IncidentEvent, error) {
	if strings.TrimSpace(incidentID) == "" {
		return nil, fmt.Errorf("fsm: empty incident_id")
	}

	var out []domain.IncidentEvent
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		var err error
		out, err = listIncidentEventsTx(ctx, tx, incidentID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ReconcileProjections replays every incident's append-only event log in seq order,
// validating FSM transition integrity and repairing any drifted state, dispatch_target,
// updated_at, and summary fields (risk, confidence, mu_pre, mu_post) on the materialized
// incidents table.
//
// A pre-upgrade database may have applied UpdateIncidentSummary directly onto the
// projection without a summary_updated event. When proj.state matches the replay,
// updated_at is strictly newer than the last event, and at least one summary field
// is a non-empty difference, those newer fields are kept and a summary_updated
// migration event is appended in the same transaction. A state mismatch, a cleared
// projection, or updated_at <= the last event still rebuilds from the event log.
func (s *Store) ReconcileProjections(ctx context.Context) error {
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		projections, err := listIncidentProjectionsTx(ctx, tx)
		if err != nil {
			return err
		}

		for _, proj := range projections {
			events, err := listIncidentEventsTx(ctx, tx, proj.id)
			if err != nil {
				return err
			}
			if len(events) == 0 {
				continue
			}

			var (
				curState       domain.IncidentState
				lastDispatch   domain.DispatchTarget
				lastRisk       domain.RiskTier
				lastConfidence float64
				hasConfidence  bool
				lastMuPre      *float64
				lastMuPost     *float64
				lastTS         time.Time
			)
			for _, ev := range events {
				if ev.FromState != "" && ev.FromState == ev.ToState && ev.ToState == curState {
					// Non-transition observation event (e.g., signal_attached, summary_updated); state stays unchanged.
				} else {
					if !domain.ValidTransition(curState, ev.ToState) {
						return fmt.Errorf(
							"fsm: corrupt event log for incident %s at seq %d (%w: %q -> %q)",
							proj.id, ev.Seq, ErrInvalidTransition, curState, ev.ToState,
						)
					}
					curState = ev.ToState
				}
				if ev.EventType != "signal_attached" {
					patch := extractEventSummary(ev.PayloadJSON)
					if ev.DispatchTarget != "" {
						lastDispatch = ev.DispatchTarget
					} else if patch.hasDispatch {
						lastDispatch = patch.dispatchTarget
					}
					if patch.hasRisk {
						lastRisk = patch.risk
					}
					if patch.hasConfidence {
						lastConfidence = patch.confidence
						hasConfidence = true
					}
					if patch.muPre != nil {
						v := *patch.muPre
						lastMuPre = &v
					}
					if patch.muPost != nil {
						v := *patch.muPost
						lastMuPost = &v
					}
				}
				lastTS = ev.Timestamp
			}

			targetDispatch := proj.dispatchTarget
			if lastDispatch != "" {
				targetDispatch = lastDispatch
			}
			targetRisk := proj.risk
			if lastRisk != "" {
				targetRisk = lastRisk
			}
			targetConfidence := proj.confidence
			if hasConfidence {
				targetConfidence = lastConfidence
			}
			targetMuPre := proj.muPre
			if lastMuPre != nil {
				targetMuPre = lastMuPre
			}
			targetMuPost := proj.muPost
			if lastMuPost != nil {
				targetMuPost = lastMuPost
			}
			rowUpdatedAt := lastTS

			// Keep a pre-upgrade summary that was written straight onto the projection.
			// The backfilled event makes the next replay reproduce the same fields.
			if payload, ok := legacySummaryMigration(proj, curState, lastTS, lastRisk, hasConfidence, lastConfidence, lastDispatch, lastMuPre, lastMuPost); ok {
				if err := appendLegacySummaryEvent(ctx, tx, proj, curState, payload); err != nil {
					return err
				}
				if payload.Risk != "" {
					targetRisk = payload.Risk
				}
				if payload.Confidence > 0 {
					targetConfidence = payload.Confidence
				}
				if payload.DispatchTarget != "" {
					targetDispatch = payload.DispatchTarget
				}
				if payload.MuPre != nil {
					targetMuPre = payload.MuPre
				}
				if payload.MuPost != nil {
					targetMuPost = payload.MuPost
				}
				rowUpdatedAt = proj.updatedAt
			}

			needsUpdate := proj.state != curState ||
				proj.dispatchTarget != targetDispatch ||
				proj.risk != targetRisk ||
				proj.confidence != targetConfidence ||
				!equalFloatPtr(proj.muPre, targetMuPre) ||
				!equalFloatPtr(proj.muPost, targetMuPost) ||
				(!lastTS.IsZero() && proj.updatedAt.Before(lastTS))

			if needsUpdate {
				updatedAt := rowUpdatedAt
				if updatedAt.IsZero() {
					updatedAt = s.now()
				}
				if _, err := tx.ExecContext(ctx,
					`UPDATE incidents
					 SET state = ?, dispatch_target = ?, risk = ?, confidence = ?, mu_pre = ?, mu_post = ?, updated_at = ?
					 WHERE incident_id = ?`,
					string(curState),
					incidentNullString(string(targetDispatch)),
					incidentNullString(string(targetRisk)),
					incidentNullConfidence(targetConfidence),
					incidentNullFloatPtr(targetMuPre),
					incidentNullFloatPtr(targetMuPost),
					formatTime(updatedAt),
					proj.id,
				); err != nil {
					return fmt.Errorf("fsm: reconcile incident %s projection: %w", proj.id, err)
				}
			}
		}
		return nil
	})
}

// legacySummaryMigration reports a pre-upgrade summary that must be kept.
// The projection state matches the replay, updated_at is strictly after the last
// event, and at least one of risk, confidence, dispatch_target, mu_pre, or mu_post
// differs with a non-empty projection value. Empty or cleared fields are not kept;
// the caller rebuilds those from the event log.
func legacySummaryMigration(
	proj incidentProjectionRow,
	curState domain.IncidentState,
	lastTS time.Time,
	lastRisk domain.RiskTier,
	hasConfidence bool,
	lastConfidence float64,
	lastDispatch domain.DispatchTarget,
	lastMuPre, lastMuPost *float64,
) (summaryUpdatedPayload, bool) {
	if proj.state != curState || lastTS.IsZero() || !proj.updatedAt.After(lastTS) {
		return summaryUpdatedPayload{}, false
	}

	var (
		payload summaryUpdatedPayload
		kept    bool
	)
	if proj.risk.Valid() && proj.risk != lastRisk {
		payload.Risk = proj.risk
		kept = true
	}
	if isValidConfidence(proj.confidence) && (!hasConfidence || proj.confidence != lastConfidence) {
		payload.Confidence = proj.confidence
		kept = true
	}
	if proj.dispatchTarget.Valid() && proj.dispatchTarget != lastDispatch {
		payload.DispatchTarget = proj.dispatchTarget
		kept = true
	}
	if proj.muPre != nil && isFiniteFloat(*proj.muPre) && !equalFloatPtr(proj.muPre, lastMuPre) {
		v := *proj.muPre
		payload.MuPre = &v
		kept = true
	}
	if proj.muPost != nil && isFiniteFloat(*proj.muPost) && !equalFloatPtr(proj.muPost, lastMuPost) {
		v := *proj.muPost
		payload.MuPost = &v
		kept = true
	}
	if !kept {
		return summaryUpdatedPayload{}, false
	}
	return payload, true
}

func appendLegacySummaryEvent(
	ctx context.Context,
	tx *sql.Tx,
	proj incidentProjectionRow,
	curState domain.IncidentState,
	payload summaryUpdatedPayload,
) error {
	payloadJSON, err := marshalPayload(payload)
	if err != nil {
		return fmt.Errorf("fsm: marshal legacy summary_updated for %s: %w", proj.id, err)
	}
	nextSeq, err := nextIncidentEventSeqTx(ctx, tx, proj.id)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO incident_events (
			incident_id, seq, ts, from_state, to_state, actor, event_type,
			dispatch_target, reason_codes_json, snapshot_ref, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		proj.id,
		nextSeq,
		formatTime(proj.updatedAt),
		incidentNullString(string(curState)),
		string(curState),
		"migration",
		"summary_updated",
		incidentNullString(string(payload.DispatchTarget)),
		"[]",
		sql.NullString{},
		payloadJSON,
	); err != nil {
		return fmt.Errorf("fsm: backfill summary_updated for %s: %w", proj.id, err)
	}
	return nil
}

type summaryUpdatedPayload struct {
	Risk           domain.RiskTier       `json:"risk,omitempty"`
	Confidence     float64               `json:"confidence,omitempty"`
	DispatchTarget domain.DispatchTarget `json:"dispatch_target,omitempty"`
	MuPre          *float64              `json:"mu_pre,omitempty"`
	MuPost         *float64              `json:"mu_post,omitempty"`
}

// UpdateIncidentSummary applies partial-safe updates to an incident's risk tier,
// confidence score, dispatch target, and pre/post verification metrics (mu_pre, mu_post).
// Within a single SQLite write transaction, it appends an immutable "summary_updated"
// observation event to incident_events before updating the materialized incidents
// projection and updated_at timestamp.
func (s *Store) UpdateIncidentSummary(
	ctx context.Context,
	id string,
	risk domain.RiskTier,
	confidence float64,
	dispatch domain.DispatchTarget,
	muPre, muPost *float64,
) error {
	if strings.TrimSpace(id) == "" {
		return fmt.Errorf("fsm: empty incident_id")
	}
	if risk != "" && !risk.Valid() {
		return fmt.Errorf("fsm: invalid risk %q", risk)
	}
	if dispatch != "" && !dispatch.Valid() {
		return fmt.Errorf("fsm: invalid dispatch_target %q", dispatch)
	}
	if math.IsNaN(confidence) || confidence < 0 || confidence > 1 {
		return fmt.Errorf("fsm: invalid confidence %v (must be in [0, 1])", confidence)
	}
	if muPre != nil && !isFiniteFloat(*muPre) {
		return fmt.Errorf("fsm: invalid mu_pre %v (must be finite)", *muPre)
	}
	if muPost != nil && !isFiniteFloat(*muPost) {
		return fmt.Errorf("fsm: invalid mu_post %v (must be finite)", *muPost)
	}

	var payload summaryUpdatedPayload
	hasUpdate := false
	if risk != "" {
		payload.Risk = risk
		hasUpdate = true
	}
	if confidence > 0 {
		payload.Confidence = confidence
		hasUpdate = true
	}
	if dispatch != "" {
		payload.DispatchTarget = dispatch
		hasUpdate = true
	}
	if muPre != nil {
		v := *muPre
		payload.MuPre = &v
		hasUpdate = true
	}
	if muPost != nil {
		v := *muPost
		payload.MuPost = &v
		hasUpdate = true
	}

	var (
		payloadJSON string
		err         error
	)
	if hasUpdate {
		payloadJSON, err = marshalPayload(payload)
		if err != nil {
			return fmt.Errorf("fsm: marshal summary_updated payload: %w", err)
		}
	}

	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		inc, err := getIncidentTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if !hasUpdate {
			return nil
		}

		nextSeq, err := nextIncidentEventSeqTx(ctx, tx, inc.IncidentID)
		if err != nil {
			return err
		}

		now := s.now()
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO incident_events (
				incident_id, seq, ts, from_state, to_state, actor, event_type,
				dispatch_target, reason_codes_json, snapshot_ref, payload_json
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			inc.IncidentID,
			nextSeq,
			formatTime(now),
			incidentNullString(string(inc.State)),
			string(inc.State),
			"control-plane",
			"summary_updated",
			incidentNullString(string(dispatch)),
			"[]",
			sql.NullString{},
			payloadJSON,
		); err != nil {
			return fmt.Errorf("fsm: insert summary_updated event for %s: %w", inc.IncidentID, err)
		}

		if risk != "" {
			inc.Risk = risk
		}
		if confidence > 0 {
			inc.Confidence = confidence
		}
		if dispatch != "" {
			inc.DispatchTarget = dispatch
		}
		if muPre != nil {
			v := *muPre
			inc.MuPre = &v
		}
		if muPost != nil {
			v := *muPost
			inc.MuPost = &v
		}

		if _, err := tx.ExecContext(ctx,
			`UPDATE incidents
			 SET risk = ?, confidence = ?, dispatch_target = ?, mu_pre = ?, mu_post = ?, updated_at = ?
			 WHERE incident_id = ?`,
			incidentNullString(string(inc.Risk)),
			incidentNullConfidence(inc.Confidence),
			incidentNullString(string(inc.DispatchTarget)),
			incidentNullFloatPtr(inc.MuPre),
			incidentNullFloatPtr(inc.MuPost),
			formatTime(now),
			inc.IncidentID,
		); err != nil {
			return fmt.Errorf("fsm: update incident %s summary: %w", inc.IncidentID, err)
		}
		return nil
	})
}

type incidentProjectionRow struct {
	id             string
	state          domain.IncidentState
	dispatchTarget domain.DispatchTarget
	risk           domain.RiskTier
	confidence     float64
	muPre          *float64
	muPost         *float64
	updatedAt      time.Time
}

func listIncidentProjectionsTx(ctx context.Context, tx *sql.Tx) ([]incidentProjectionRow, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT incident_id, state, dispatch_target, risk, confidence, mu_pre, mu_post, updated_at
		 FROM incidents
		 ORDER BY incident_id ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("fsm: list incident projections: %w", err)
	}
	defer rows.Close()

	out := make([]incidentProjectionRow, 0)
	for rows.Next() {
		var (
			id           string
			stateStr     string
			dispatchNS   sql.NullString
			riskNS       sql.NullString
			confidenceNF sql.NullFloat64
			muPreNF      sql.NullFloat64
			muPostNF     sql.NullFloat64
			updatedAtRaw string
		)
		if err := rows.Scan(&id, &stateStr, &dispatchNS, &riskNS, &confidenceNF, &muPreNF, &muPostNF, &updatedAtRaw); err != nil {
			return nil, fmt.Errorf("fsm: scan incident projection: %w", err)
		}
		proj := incidentProjectionRow{
			id:    id,
			state: domain.IncidentState(stateStr),
		}
		if dispatchNS.Valid {
			proj.dispatchTarget = domain.DispatchTarget(dispatchNS.String)
		}
		if riskNS.Valid {
			proj.risk = domain.RiskTier(riskNS.String)
		}
		if confidenceNF.Valid {
			proj.confidence = confidenceNF.Float64
		}
		if muPreNF.Valid {
			v := muPreNF.Float64
			proj.muPre = &v
		}
		if muPostNF.Valid {
			v := muPostNF.Float64
			proj.muPost = &v
		}
		if parsedTS, err := parseTime(updatedAtRaw); err == nil {
			proj.updatedAt = parsedTS
		}
		out = append(out, proj)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("fsm: iterate incident projections: %w", err)
	}
	return out, nil
}

type eventSummaryPatch struct {
	risk           domain.RiskTier
	hasRisk        bool
	confidence     float64
	hasConfidence  bool
	dispatchTarget domain.DispatchTarget
	hasDispatch    bool
	muPre          *float64
	muPost         *float64
}

type eventVerificationSummary struct {
	MuPre        *float64 `json:"mu_pre"`
	MuPost       *float64 `json:"mu_post"`
	NoRegression bool     `json:"no_regression"`
	AlertCleared bool     `json:"alert_cleared"`
	MissingData  bool     `json:"missing_data"`
}

func extractEventSummary(payloadJSON string) eventSummaryPatch {
	trimmed := strings.TrimSpace(payloadJSON)
	if trimmed == "" || trimmed == "{}" || trimmed == "null" || trimmed[0] != '{' {
		return eventSummaryPatch{}
	}

	// Decode each recognized key independently so an unrelated type mismatch on one
	// field (e.g., "decision": "approved" string vs PolicyDecision object) cannot
	// discard valid summary fields in the same payload.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &fields); err != nil {
		return eventSummaryPatch{}
	}

	var (
		patch        eventSummaryPatch
		proposal     *domain.Proposal
		decision     *domain.PolicyDecision
		verification *eventVerificationSummary
		hypotheses   []domain.Hypothesis
	)

	if raw, ok := fields["proposal"]; ok {
		var p domain.Proposal
		if err := json.Unmarshal(raw, &p); err == nil {
			proposal = &p
		}
	}
	if raw, ok := fields["decision"]; ok {
		var d domain.PolicyDecision
		if err := json.Unmarshal(raw, &d); err == nil {
			decision = &d
		}
	}
	if raw, ok := fields["verification"]; ok {
		var v eventVerificationSummary
		if err := json.Unmarshal(raw, &v); err == nil {
			verification = &v
		}
	}
	if raw, ok := fields["hypotheses"]; ok {
		var hs []domain.Hypothesis
		if err := json.Unmarshal(raw, &hs); err == nil {
			hypotheses = hs
		}
	}

	// Risk tier: prefer top-level risk, then recommended_risk, then nested proposal.recommended_risk.
	for _, key := range []string{"risk", "recommended_risk"} {
		if raw, ok := fields[key]; ok {
			var s string
			if err := json.Unmarshal(raw, &s); err == nil {
				if candidate := domain.RiskTier(strings.TrimSpace(s)); candidate.Valid() {
					patch.risk = candidate
					patch.hasRisk = true
					break
				}
			}
		}
	}
	if !patch.hasRisk && proposal != nil && proposal.RecommendedRisk.Valid() {
		patch.risk = proposal.RecommendedRisk
		patch.hasRisk = true
	}

	// Confidence: prefer top-level confidence in (0, 1], then max open hypothesis confidence.
	if raw, ok := fields["confidence"]; ok {
		var c *float64
		if err := json.Unmarshal(raw, &c); err == nil && c != nil && isValidConfidence(*c) {
			patch.confidence = *c
			patch.hasConfidence = true
		}
	}
	if !patch.hasConfidence && proposal != nil {
		if c, ok := maxHypothesisConfidence(proposal.Hypotheses); ok {
			patch.confidence = c
			patch.hasConfidence = true
		}
	}
	if !patch.hasConfidence && len(hypotheses) > 0 {
		if c, ok := maxHypothesisConfidence(hypotheses); ok {
			patch.confidence = c
			patch.hasConfidence = true
		}
	}

	// Dispatch target fallback when not explicitly set on the event column.
	if raw, ok := fields["dispatch_target"]; ok {
		var s string
		if err := json.Unmarshal(raw, &s); err == nil {
			if dt := domain.DispatchTarget(strings.TrimSpace(s)); dt.Valid() {
				patch.dispatchTarget = dt
				patch.hasDispatch = true
			}
		}
	}
	if !patch.hasDispatch && decision != nil && decision.DispatchTarget.Valid() {
		patch.dispatchTarget = decision.DispatchTarget
		patch.hasDispatch = true
	}
	if !patch.hasDispatch && proposal != nil && proposal.DispatchTarget.Valid() {
		patch.dispatchTarget = proposal.DispatchTarget
		patch.hasDispatch = true
	}

	// Verification severity metrics: explicit top-level pointers accept 0.0.
	if raw, ok := fields["mu_pre"]; ok {
		var v *float64
		if err := json.Unmarshal(raw, &v); err == nil && v != nil && isFiniteFloat(*v) {
			val := *v
			patch.muPre = &val
		}
	}
	if raw, ok := fields["mu_post"]; ok {
		var v *float64
		if err := json.Unmarshal(raw, &v); err == nil && v != nil && isFiniteFloat(*v) {
			val := *v
			patch.muPost = &val
		}
	}
	if verification != nil && !verification.MissingData {
		v := verification
		hasSeverity := v.NoRegression || v.AlertCleared ||
			(v.MuPre != nil && isFiniteFloat(*v.MuPre) && *v.MuPre != 0) ||
			(v.MuPost != nil && isFiniteFloat(*v.MuPost) && *v.MuPost != 0)
		if hasSeverity {
			if patch.muPre == nil && v.MuPre != nil && isFiniteFloat(*v.MuPre) {
				val := *v.MuPre
				patch.muPre = &val
			}
			if patch.muPost == nil && v.MuPost != nil && isFiniteFloat(*v.MuPost) {
				val := *v.MuPost
				patch.muPost = &val
			}
		}
	}

	return patch
}

func isFiniteFloat(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0)
}

func isValidConfidence(v float64) bool {
	return isFiniteFloat(v) && v > 0 && v <= 1
}

func maxHypothesisConfidence(hyps []domain.Hypothesis) (float64, bool) {
	var (
		best  float64
		found bool
	)
	for _, h := range hyps {
		if h.Status != "" && h.Status != "open" {
			continue
		}
		if isValidConfidence(h.Confidence) && (!found || h.Confidence > best) {
			best = h.Confidence
			found = true
		}
	}
	return best, found
}

func equalFloatPtr(a, b *float64) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func getIncidentTx(ctx context.Context, tx *sql.Tx, id string) (domain.Incident, error) {
	inc, err := scanIncidentRow(tx.QueryRowContext(ctx,
		`SELECT `+incidentSelectColumns+` FROM incidents WHERE incident_id = ?`,
		id,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Incident{}, fmt.Errorf("%w: incident %s", ErrNotFound, id)
	}
	if err != nil {
		return domain.Incident{}, fmt.Errorf("fsm: query incident %s: %w", id, err)
	}
	return inc, nil
}

func listIncidentEventsTx(ctx context.Context, tx *sql.Tx, incidentID string) ([]domain.IncidentEvent, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT event_id, incident_id, seq, ts, from_state, to_state, actor, event_type,
		        dispatch_target, reason_codes_json, snapshot_ref, payload_json
		 FROM incident_events
		 WHERE incident_id = ?
		 ORDER BY seq ASC`,
		incidentID,
	)
	if err != nil {
		return nil, fmt.Errorf("fsm: list events for %s: %w", incidentID, err)
	}
	defer rows.Close()

	out := make([]domain.IncidentEvent, 0)
	for rows.Next() {
		ev, err := scanIncidentEventRow(rows)
		if err != nil {
			return nil, fmt.Errorf("fsm: scan event row for %s: %w", incidentID, err)
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("fsm: iterate event rows for %s: %w", incidentID, err)
	}
	return out, nil
}

func nextIncidentEventSeqTx(ctx context.Context, tx *sql.Tx, incidentID string) (int, error) {
	var nextSeq int
	if err := tx.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(seq), 0) + 1 FROM incident_events WHERE incident_id = ?`,
		incidentID,
	).Scan(&nextSeq); err != nil {
		return 0, fmt.Errorf("fsm: compute next event seq for %s: %w", incidentID, err)
	}
	return nextSeq, nil
}

func scanIncidentRow(scanner incidentRowScanner) (domain.Incident, error) {
	var (
		inc            domain.Incident
		stateStr       string
		planeStr       string
		autonomyStr    string
		riskNS         sql.NullString
		confidenceNF   sql.NullFloat64
		dispatchNS     sql.NullString
		muPreNF        sql.NullFloat64
		muPostNF       sql.NullFloat64
		relatedNS      sql.NullString
		userVisibleInt int
		openedAtStr    string
		updatedAtStr   string
	)
	if err := scanner.Scan(
		&inc.IncidentID,
		&stateStr,
		&inc.DedupKey,
		&planeStr,
		&inc.PrimaryTargetRef,
		&autonomyStr,
		&riskNS,
		&confidenceNF,
		&dispatchNS,
		&muPreNF,
		&muPostNF,
		&relatedNS,
		&userVisibleInt,
		&openedAtStr,
		&updatedAtStr,
	); err != nil {
		return domain.Incident{}, err
	}

	inc.State = domain.IncidentState(stateStr)
	inc.Plane = domain.Plane(planeStr)
	inc.AutonomyCeiling = domain.AutonomyLevel(autonomyStr)
	if riskNS.Valid {
		inc.Risk = domain.RiskTier(riskNS.String)
	}
	if confidenceNF.Valid {
		inc.Confidence = confidenceNF.Float64
	}
	if dispatchNS.Valid {
		inc.DispatchTarget = domain.DispatchTarget(dispatchNS.String)
	}
	if muPreNF.Valid {
		v := muPreNF.Float64
		inc.MuPre = &v
	}
	if muPostNF.Valid {
		v := muPostNF.Float64
		inc.MuPost = &v
	}
	if relatedNS.Valid {
		inc.RelatedIncidentID = relatedNS.String
	}
	inc.UserVisible = userVisibleInt != 0

	openedAt, err := parseTime(openedAtStr)
	if err != nil {
		return domain.Incident{}, fmt.Errorf("parse opened_at for incident %s: %w", inc.IncidentID, err)
	}
	updatedAt, err := parseTime(updatedAtStr)
	if err != nil {
		return domain.Incident{}, fmt.Errorf("parse updated_at for incident %s: %w", inc.IncidentID, err)
	}
	inc.OpenedAt = openedAt
	inc.UpdatedAt = updatedAt
	return inc, nil
}

func scanIncidentEventRow(scanner incidentRowScanner) (domain.IncidentEvent, error) {
	var (
		ev          domain.IncidentEvent
		tsStr       string
		fromStateNS sql.NullString
		toStateStr  string
		dispatchNS  sql.NullString
		reasonsRaw  string
		snapshotNS  sql.NullString
	)
	if err := scanner.Scan(
		&ev.EventID,
		&ev.IncidentID,
		&ev.Seq,
		&tsStr,
		&fromStateNS,
		&toStateStr,
		&ev.Actor,
		&ev.EventType,
		&dispatchNS,
		&reasonsRaw,
		&snapshotNS,
		&ev.PayloadJSON,
	); err != nil {
		return domain.IncidentEvent{}, err
	}

	ts, err := parseTime(tsStr)
	if err != nil {
		return domain.IncidentEvent{}, fmt.Errorf("parse event ts (id=%d): %w", ev.EventID, err)
	}
	reasons, err := unmarshalReasonCodes(reasonsRaw)
	if err != nil {
		return domain.IncidentEvent{}, fmt.Errorf("parse event reason_codes (id=%d): %w", ev.EventID, err)
	}

	ev.Timestamp = ts
	if fromStateNS.Valid {
		ev.FromState = domain.IncidentState(fromStateNS.String)
	}
	ev.ToState = domain.IncidentState(toStateStr)
	if dispatchNS.Valid {
		ev.DispatchTarget = domain.DispatchTarget(dispatchNS.String)
	}
	ev.ReasonCodes = reasons
	if snapshotNS.Valid {
		ev.SnapshotRef = snapshotNS.String
	}
	return ev, nil
}

func defaultTransitionEventType(to domain.IncidentState) string {
	switch to {
	case domain.StateCorrelated:
		return "correlated"
	case domain.StateInvestigating:
		return "investigation_started"
	case domain.StateProposed:
		return "proposal_ready"
	case domain.StateAwaitingApproval:
		return "approval_requested"
	case domain.StateExecuting:
		return "execution_started"
	case domain.StateVerifying:
		return "verify_started"
	case domain.StateResolved:
		return "resolved"
	case domain.StateEscalated:
		return "escalated"
	case domain.StateRolledBack:
		return "rolled_back"
	default:
		return "transition"
	}
}

func incidentNullString(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}

func incidentNullFloatPtr(v *float64) sql.NullFloat64 {
	if v == nil {
		return sql.NullFloat64{}
	}
	return sql.NullFloat64{Float64: *v, Valid: true}
}

func incidentNullConfidence(v float64) sql.NullFloat64 {
	if v == 0 {
		return sql.NullFloat64{}
	}
	return sql.NullFloat64{Float64: v, Valid: true}
}

func incidentBoolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
