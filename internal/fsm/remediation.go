package fsm

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
)

var (
	// ErrTicketExpired indicates an approval ticket cannot be approved after expires_at.
	ErrTicketExpired = errors.New("fsm: ticket expired")
	// ErrTicketAlreadyDecided indicates an approval ticket already has a terminal decision.
	ErrTicketAlreadyDecided = errors.New("fsm: ticket already decided")
	// ErrStepAlreadySucceeded indicates a succeeded step cannot move to a different ledger state.
	ErrStepAlreadySucceeded = errors.New("fsm: step already succeeded")
)

const (
	approvalTicketsV2DDL = `CREATE TABLE IF NOT EXISTS approval_tickets (
  ticket_id TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL,
  proposal_id TEXT NOT NULL DEFAULT '',
  runbook_id TEXT NOT NULL DEFAULT '',
  runbook_version TEXT NOT NULL DEFAULT '',
  runbook_digest TEXT NOT NULL DEFAULT '',
  dry_run_digest TEXT NOT NULL DEFAULT '',
  action_kind TEXT NOT NULL DEFAULT '',
  target_ref TEXT NOT NULL DEFAULT '',
  params_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL DEFAULT '',
  expires_at TEXT NOT NULL,
  reminded_at TEXT,
  decision TEXT,
  decided_by TEXT,
  decision_reason TEXT,
  decided_at TEXT
);`

	runbookRegistryV2DDL = `CREATE TABLE IF NOT EXISTS runbook_registry (
  runbook_id TEXT PRIMARY KEY,
  runbook_version TEXT NOT NULL DEFAULT '',
  digest TEXT NOT NULL DEFAULT '',
  doc_json TEXT NOT NULL,
  enabled INTEGER NOT NULL,
  updated_at TEXT NOT NULL DEFAULT ''
);`

	guardrailStateDDL = `CREATE TABLE IF NOT EXISTS guardrail_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  snapshot_json TEXT NOT NULL,
  updated_at TEXT NOT NULL
);`

	approvalTicketSelectColumns = `ticket_id, incident_id, proposal_id, runbook_id, runbook_version,
	runbook_digest, dry_run_digest, action_kind, target_ref, params_json, created_at, expires_at,
	reminded_at, decision, decided_by, decision_reason, decided_at`

	stepLedgerSelectColumns = `step_key, incident_id, runbook_id, step_id, target_ref,
	ledger_state, fencing_token, request_hash, receipt_json, created_at, updated_at`

	runbookSelectColumns = `runbook_id, runbook_version, digest, doc_json, enabled, updated_at`
)

var (
	approvalTicketV2Columns = []schemaColumn{
		{name: "proposal_id", ddl: "proposal_id TEXT NOT NULL DEFAULT ''"},
		{name: "runbook_id", ddl: "runbook_id TEXT NOT NULL DEFAULT ''"},
		{name: "runbook_version", ddl: "runbook_version TEXT NOT NULL DEFAULT ''"},
		{name: "runbook_digest", ddl: "runbook_digest TEXT NOT NULL DEFAULT ''"},
		{name: "dry_run_digest", ddl: "dry_run_digest TEXT NOT NULL DEFAULT ''"},
		{name: "action_kind", ddl: "action_kind TEXT NOT NULL DEFAULT ''"},
		{name: "target_ref", ddl: "target_ref TEXT NOT NULL DEFAULT ''"},
		{name: "params_json", ddl: "params_json TEXT NOT NULL DEFAULT '{}'"},
		{name: "created_at", ddl: "created_at TEXT NOT NULL DEFAULT ''"},
		{name: "reminded_at", ddl: "reminded_at TEXT"},
		{name: "decided_by", ddl: "decided_by TEXT"},
		{name: "decision_reason", ddl: "decision_reason TEXT"},
	}

	runbookRegistryV2Columns = []schemaColumn{
		{name: "runbook_version", ddl: "runbook_version TEXT NOT NULL DEFAULT ''"},
		{name: "digest", ddl: "digest TEXT NOT NULL DEFAULT ''"},
		{name: "updated_at", ddl: "updated_at TEXT NOT NULL DEFAULT ''"},
	}

	remediationIndexes = []string{
		`CREATE INDEX IF NOT EXISTS idx_approval_tickets_incident ON approval_tickets(incident_id);`,
		`CREATE INDEX IF NOT EXISTS idx_approval_tickets_expiry ON approval_tickets(decision, expires_at);`,
		`CREATE INDEX IF NOT EXISTS idx_step_ledger_state ON step_ledger(ledger_state);`,
		`CREATE INDEX IF NOT EXISTS idx_step_ledger_incident ON step_ledger(incident_id);`,
	}

	allowedTicketDecisions = map[string]bool{
		"approved":   true,
		"rejected":   true,
		"expired":    true,
		"superseded": true,
	}

	allowedTerminalStepStates = map[string]bool{
		"succeeded": true,
		"failed":    true,
		"ambiguous": true,
		"skipped":   true,
	}
)

type schemaColumn struct {
	name string
	ddl  string
}

type rowScanner interface {
	Scan(dest ...any) error
}

var _ domain.GuardrailStore = (*Store)(nil)

// migrateSchemaV2 upgrades Phase 0 v1 tables to the v2 remediation schema.
// It is idempotent: missing tables are created, missing columns are added, and
// indexes/guardrail_state are ensured with IF NOT EXISTS.
func migrateSchemaV2(ctx context.Context, tx *sql.Tx) error {
	if err := migrateTableV2(ctx, tx, "approval_tickets", approvalTicketsV2DDL, approvalTicketV2Columns); err != nil {
		return err
	}
	if err := migrateTableV2(ctx, tx, "runbook_registry", runbookRegistryV2DDL, runbookRegistryV2Columns); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, guardrailStateDDL); err != nil {
		return fmt.Errorf("fsm: create guardrail_state: %w", err)
	}
	for _, stmt := range remediationIndexes {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("fsm: create remediation index: %w", err)
		}
	}
	return nil
}

func migrateTableV2(ctx context.Context, tx *sql.Tx, table, createDDL string, columns []schemaColumn) error {
	existing, err := tableColumnSet(ctx, tx, table)
	if err != nil {
		return err
	}
	if len(existing) == 0 {
		if _, err := tx.ExecContext(ctx, createDDL); err != nil {
			return fmt.Errorf("fsm: create %s: %w", table, err)
		}
		existing, err = tableColumnSet(ctx, tx, table)
		if err != nil {
			return err
		}
	}
	for _, col := range columns {
		if existing[strings.ToLower(col.name)] {
			continue
		}
		stmt := fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s", table, col.ddl)
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("fsm: add %s.%s: %w", table, col.name, err)
		}
	}
	return nil
}

func tableColumnSet(ctx context.Context, tx *sql.Tx, table string) (map[string]bool, error) {
	rows, err := tx.QueryContext(ctx, "PRAGMA table_info("+table+")")
	if err != nil {
		return nil, fmt.Errorf("fsm: pragma table_info(%s): %w", table, err)
	}
	defer rows.Close()

	cols := make(map[string]bool)
	for rows.Next() {
		var (
			cid       int
			name      string
			ctype     string
			notnull   int
			dfltValue sql.NullString
			pk        int
		)
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dfltValue, &pk); err != nil {
			return nil, fmt.Errorf("fsm: scan table_info(%s): %w", table, err)
		}
		cols[strings.ToLower(name)] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("fsm: iterate table_info(%s): %w", table, err)
	}
	return cols, nil
}

// CreateApprovalTicket inserts a new undecided approval ticket.
func (s *Store) CreateApprovalTicket(ctx context.Context, t domain.ApprovalTicket) (domain.ApprovalTicket, error) {
	if strings.TrimSpace(t.TicketID) == "" {
		return domain.ApprovalTicket{}, fmt.Errorf("fsm: create approval ticket: empty ticket_id")
	}
	if strings.TrimSpace(t.IncidentID) == "" {
		return domain.ApprovalTicket{}, fmt.Errorf("fsm: create approval ticket: empty incident_id")
	}
	if strings.TrimSpace(t.ProposalID) == "" {
		return domain.ApprovalTicket{}, fmt.Errorf("fsm: create approval ticket: empty proposal_id")
	}
	if strings.TrimSpace(t.RunbookID) == "" {
		return domain.ApprovalTicket{}, fmt.Errorf("fsm: create approval ticket: empty runbook_id")
	}
	if strings.TrimSpace(t.RunbookVersion) == "" {
		return domain.ApprovalTicket{}, fmt.Errorf("fsm: create approval ticket: empty runbook_version")
	}
	if strings.TrimSpace(t.DryRunDigest) == "" {
		return domain.ApprovalTicket{}, fmt.Errorf("fsm: create approval ticket: empty dry_run_digest")
	}
	if strings.TrimSpace(string(t.ActionKind)) == "" {
		return domain.ApprovalTicket{}, fmt.Errorf("fsm: create approval ticket: empty action_kind")
	}
	if strings.TrimSpace(t.TargetRef) == "" {
		return domain.ApprovalTicket{}, fmt.Errorf("fsm: create approval ticket: empty target_ref")
	}
	if t.ExpiresAt.IsZero() {
		return domain.ApprovalTicket{}, fmt.Errorf("fsm: create approval ticket: empty expires_at")
	}

	paramsJSON, err := marshalPayload(t.ParamsJSON)
	if err != nil {
		return domain.ApprovalTicket{}, fmt.Errorf("fsm: create approval ticket %s: %w", t.TicketID, err)
	}
	createdAt := t.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = s.now()
	}
	expiresAt := t.ExpiresAt.UTC()

	stored := domain.ApprovalTicket{
		TicketID:       t.TicketID,
		IncidentID:     t.IncidentID,
		ProposalID:     t.ProposalID,
		RunbookID:      t.RunbookID,
		RunbookVersion: t.RunbookVersion,
		RunbookDigest:  t.RunbookDigest,
		DryRunDigest:   t.DryRunDigest,
		ActionKind:     t.ActionKind,
		TargetRef:      t.TargetRef,
		ParamsJSON:     paramsJSON,
		CreatedAt:      createdAt,
		ExpiresAt:      expiresAt,
	}

	err = s.withWriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO approval_tickets (
				ticket_id, incident_id, proposal_id, runbook_id, runbook_version,
				runbook_digest, dry_run_digest, action_kind, target_ref, params_json, created_at,
				expires_at, reminded_at, decision, decided_by, decision_reason, decided_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, NULL)`,
			stored.TicketID,
			stored.IncidentID,
			stored.ProposalID,
			stored.RunbookID,
			stored.RunbookVersion,
			stored.RunbookDigest,
			stored.DryRunDigest,
			string(stored.ActionKind),
			stored.TargetRef,
			stored.ParamsJSON,
			formatTime(stored.CreatedAt),
			formatTime(stored.ExpiresAt),
		); err != nil {
			return fmt.Errorf("fsm: insert approval ticket %s: %w", stored.TicketID, err)
		}
		return nil
	})
	if err != nil {
		return domain.ApprovalTicket{}, err
	}
	return stored, nil
}

// GetApprovalTicket loads one approval ticket by ID.
func (s *Store) GetApprovalTicket(ctx context.Context, ticketID string) (domain.ApprovalTicket, error) {
	if strings.TrimSpace(ticketID) == "" {
		return domain.ApprovalTicket{}, fmt.Errorf("fsm: empty ticket_id")
	}

	var ticket domain.ApprovalTicket
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		var err error
		ticket, err = getApprovalTicketTx(ctx, tx, ticketID)
		return err
	})
	if err != nil {
		return domain.ApprovalTicket{}, err
	}
	return ticket, nil
}

// GetLatestApprovalTicket returns the newest ticket for an incident.
func (s *Store) GetLatestApprovalTicket(ctx context.Context, incidentID string) (domain.ApprovalTicket, error) {
	if strings.TrimSpace(incidentID) == "" {
		return domain.ApprovalTicket{}, fmt.Errorf("fsm: empty incident_id")
	}

	var ticket domain.ApprovalTicket
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		row := tx.QueryRowContext(ctx,
			`SELECT `+approvalTicketSelectColumns+`
			 FROM approval_tickets
			 WHERE incident_id = ?
			 ORDER BY created_at DESC, ticket_id DESC
			 LIMIT 1`,
			incidentID,
		)
		got, err := scanApprovalTicket(row)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: approval ticket for incident %s", ErrNotFound, incidentID)
		}
		if err != nil {
			return fmt.Errorf("fsm: query latest approval ticket for %s: %w", incidentID, err)
		}
		ticket = got
		return nil
	})
	if err != nil {
		return domain.ApprovalTicket{}, err
	}
	return ticket, nil
}

// DecideApprovalTicket atomically records a terminal decision on an open ticket.
func (s *Store) DecideApprovalTicket(ctx context.Context, ticketID, decision, decidedBy, reason string) (domain.ApprovalTicket, error) {
	if strings.TrimSpace(ticketID) == "" {
		return domain.ApprovalTicket{}, fmt.Errorf("fsm: empty ticket_id")
	}
	decision = strings.TrimSpace(decision)
	if !allowedTicketDecisions[decision] {
		return domain.ApprovalTicket{}, fmt.Errorf("fsm: invalid ticket decision %q", decision)
	}

	var updated domain.ApprovalTicket
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		ticket, err := getApprovalTicketTx(ctx, tx, ticketID)
		if err != nil {
			return err
		}
		if strings.TrimSpace(ticket.Decision) != "" {
			return fmt.Errorf("%w: ticket %s", ErrTicketAlreadyDecided, ticketID)
		}

		now := s.now()
		if decision == "approved" && !ticket.ExpiresAt.After(now) {
			return fmt.Errorf("%w: ticket %s", ErrTicketExpired, ticketID)
		}

		res, err := tx.ExecContext(ctx,
			`UPDATE approval_tickets
			 SET decision = ?, decided_by = ?, decision_reason = ?, decided_at = ?
			 WHERE ticket_id = ? AND (decision IS NULL OR decision = '')`,
			decision,
			incidentNullString(decidedBy),
			incidentNullString(reason),
			formatTime(now),
			ticketID,
		)
		if err != nil {
			return fmt.Errorf("fsm: decide approval ticket %s: %w", ticketID, err)
		}
		rowsAffected, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("fsm: decide approval ticket %s rows affected: %w", ticketID, err)
		}
		if rowsAffected != 1 {
			return fmt.Errorf("%w: ticket %s", ErrTicketAlreadyDecided, ticketID)
		}

		ticket.Decision = decision
		ticket.DecidedBy = decidedBy
		ticket.DecisionReason = reason
		decidedAt := now
		ticket.DecidedAt = &decidedAt
		updated = ticket
		return nil
	})
	if err != nil {
		return domain.ApprovalTicket{}, err
	}
	return updated, nil
}

// MarkApprovalTicketReminded sets reminded_at on an open, not-yet-reminded ticket.
// It never mutates expires_at or decision. Returns true iff a row was updated.
func (s *Store) MarkApprovalTicketReminded(ctx context.Context, ticketID string, at time.Time) (bool, error) {
	if strings.TrimSpace(ticketID) == "" {
		return false, fmt.Errorf("fsm: empty ticket_id")
	}
	if at.IsZero() {
		at = s.now()
	} else {
		at = at.UTC()
	}

	var updated bool
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := getApprovalTicketTx(ctx, tx, ticketID); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE approval_tickets
			 SET reminded_at = ?
			 WHERE ticket_id = ?
			   AND (decision IS NULL OR decision = '')
			   AND reminded_at IS NULL`,
			formatTime(at),
			ticketID,
		)
		if err != nil {
			return fmt.Errorf("fsm: mark approval ticket %s reminded: %w", ticketID, err)
		}
		rowsAffected, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("fsm: mark approval ticket %s reminded rows affected: %w", ticketID, err)
		}
		updated = rowsAffected == 1
		return nil
	})
	if err != nil {
		return false, err
	}
	return updated, nil
}

// ListOpenApprovalTickets returns undecided tickets ordered by expires_at ASC, ticket_id ASC.
func (s *Store) ListOpenApprovalTickets(ctx context.Context) ([]domain.ApprovalTicket, error) {
	out := make([]domain.ApprovalTicket, 0)
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx,
			`SELECT `+approvalTicketSelectColumns+`
			 FROM approval_tickets
			 WHERE decision IS NULL OR decision = ''
			 ORDER BY expires_at ASC, ticket_id ASC`,
		)
		if err != nil {
			return fmt.Errorf("fsm: list open approval tickets: %w", err)
		}
		defer rows.Close()

		for rows.Next() {
			ticket, err := scanApprovalTicket(rows)
			if err != nil {
				return fmt.Errorf("fsm: scan open approval ticket: %w", err)
			}
			out = append(out, ticket)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("fsm: iterate open approval tickets: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// CreateRunningStep inserts a running step ledger row. Returns true if inserted,
// or false if step_key already existed.
func (s *Store) CreateRunningStep(ctx context.Context, rec domain.StepLedgerRecord) (bool, error) {
	if strings.TrimSpace(rec.StepKey) == "" {
		return false, fmt.Errorf("fsm: create running step: empty step_key")
	}
	if strings.TrimSpace(rec.IncidentID) == "" {
		return false, fmt.Errorf("fsm: create running step: empty incident_id")
	}
	if strings.TrimSpace(rec.RunbookID) == "" {
		return false, fmt.Errorf("fsm: create running step: empty runbook_id")
	}
	if strings.TrimSpace(rec.StepID) == "" {
		return false, fmt.Errorf("fsm: create running step: empty step_id")
	}
	if strings.TrimSpace(rec.TargetRef) == "" {
		return false, fmt.Errorf("fsm: create running step: empty target_ref")
	}
	if strings.TrimSpace(rec.RequestHash) == "" {
		return false, fmt.Errorf("fsm: create running step: empty request_hash")
	}

	createdAt := rec.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = s.now()
	}
	updatedAt := rec.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = s.now()
	}

	var inserted bool
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO step_ledger (
				step_key, incident_id, runbook_id, step_id, target_ref, ledger_state,
				fencing_token, request_hash, receipt_json, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, 'running', ?, ?, NULL, ?, ?)`,
			rec.StepKey,
			rec.IncidentID,
			rec.RunbookID,
			rec.StepID,
			rec.TargetRef,
			rec.FencingToken,
			rec.RequestHash,
			formatTime(createdAt),
			formatTime(updatedAt),
		)
		if err != nil {
			return fmt.Errorf("fsm: insert running step %s: %w", rec.StepKey, err)
		}
		rowsAffected, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("fsm: insert running step %s rows affected: %w", rec.StepKey, err)
		}
		inserted = rowsAffected > 0
		return nil
	})
	if err != nil {
		return false, err
	}
	return inserted, nil
}

// GetStep loads one step ledger record by step_key.
func (s *Store) GetStep(ctx context.Context, stepKey string) (domain.StepLedgerRecord, error) {
	if strings.TrimSpace(stepKey) == "" {
		return domain.StepLedgerRecord{}, fmt.Errorf("fsm: empty step_key")
	}

	var rec domain.StepLedgerRecord
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		var err error
		rec, err = getStepTx(ctx, tx, stepKey)
		return err
	})
	if err != nil {
		return domain.StepLedgerRecord{}, err
	}
	return rec, nil
}

// ListStepsByIncident returns step ledger rows for an incident ordered by created_at ASC, step_key ASC.
func (s *Store) ListStepsByIncident(ctx context.Context, incidentID string) ([]domain.StepLedgerRecord, error) {
	if strings.TrimSpace(incidentID) == "" {
		return nil, fmt.Errorf("fsm: empty incident_id")
	}

	out := make([]domain.StepLedgerRecord, 0)
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		var err error
		out, err = queryStepsTx(ctx, tx,
			`SELECT `+stepLedgerSelectColumns+`
			 FROM step_ledger
			 WHERE incident_id = ?
			 ORDER BY created_at ASC, step_key ASC`,
			incidentID,
		)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ListRunningSteps returns step ledger rows currently in the running state.
func (s *Store) ListRunningSteps(ctx context.Context) ([]domain.StepLedgerRecord, error) {
	out := make([]domain.StepLedgerRecord, 0)
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		var err error
		out, err = queryStepsTx(ctx, tx,
			`SELECT `+stepLedgerSelectColumns+`
			 FROM step_ledger
			 WHERE ledger_state = 'running'
			 ORDER BY created_at ASC, step_key ASC`,
		)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// FinishStep transitions a step ledger row to a terminal state and stores the receipt.
func (s *Store) FinishStep(ctx context.Context, stepKey, ledgerState, receiptJSON string) error {
	if strings.TrimSpace(stepKey) == "" {
		return fmt.Errorf("fsm: empty step_key")
	}
	ledgerState = strings.TrimSpace(ledgerState)
	if !allowedTerminalStepStates[ledgerState] {
		return fmt.Errorf("fsm: finish step %s: invalid ledger_state %q", stepKey, ledgerState)
	}

	receipt, err := marshalPayload(receiptJSON)
	if err != nil {
		return fmt.Errorf("fsm: finish step %s: %w", stepKey, err)
	}

	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		current, err := getStepTx(ctx, tx, stepKey)
		if err != nil {
			return err
		}

		if current.LedgerState == ledgerState {
			return nil
		}
		if current.LedgerState == "succeeded" {
			return fmt.Errorf("%w: step %s", ErrStepAlreadySucceeded, stepKey)
		}

		switch current.LedgerState {
		case "running":
			// Any allowed terminal state is a legal finish from running.
		case "ambiguous":
			if ledgerState != "succeeded" {
				return fmt.Errorf("fsm: finish step %s: cannot transition from ambiguous to %s", stepKey, ledgerState)
			}
		case "failed", "skipped":
			return fmt.Errorf("fsm: finish step %s: cannot transition from %s to %s", stepKey, current.LedgerState, ledgerState)
		default:
			return fmt.Errorf("fsm: finish step %s: cannot transition from %s to %s", stepKey, current.LedgerState, ledgerState)
		}

		if _, err := tx.ExecContext(ctx,
			`UPDATE step_ledger
			 SET ledger_state = ?, receipt_json = ?, updated_at = ?
			 WHERE step_key = ?`,
			ledgerState,
			receipt,
			formatTime(s.now()),
			stepKey,
		); err != nil {
			return fmt.Errorf("fsm: finish step %s: %w", stepKey, err)
		}
		return nil
	})
}

// FinishStepIfLeaseHeld atomically verifies that the caller still holds an unexpired
// lease with the matching holder, fencing token, and current writer generation, and
// settles a running step ledger row to a terminal state in the same write transaction.
// Unlike FinishStep, it refuses to transition non-running states (including ambiguous)
// so live execution settlement can never overwrite an already-ambiguous/failed/skipped step.
func (s *Store) FinishStepIfLeaseHeld(ctx context.Context, stepKey, ledgerState, receiptJSON, leaseKey, holder string, fencingToken int64) error {
	if strings.TrimSpace(stepKey) == "" {
		return fmt.Errorf("fsm: empty step_key")
	}
	ledgerState = strings.TrimSpace(ledgerState)
	if !allowedTerminalStepStates[ledgerState] {
		return fmt.Errorf("fsm: finish step %s: invalid ledger_state %q", stepKey, ledgerState)
	}
	if strings.TrimSpace(leaseKey) == "" {
		return fmt.Errorf("fsm: finish step %s: empty lease_key", stepKey)
	}
	if strings.TrimSpace(holder) == "" {
		return fmt.Errorf("fsm: finish step %s: empty holder", stepKey)
	}
	if fencingToken <= 0 {
		return fmt.Errorf("fsm: finish step %s: fencing_token must be positive", stepKey)
	}

	receipt, err := marshalPayload(receiptJSON)
	if err != nil {
		return fmt.Errorf("fsm: finish step %s: %w", stepKey, err)
	}

	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		now := s.now()

		var (
			rowHolder string
			rowToken  int64
			rowGen    int64
			expRaw    string
		)
		err := tx.QueryRowContext(ctx,
			`SELECT holder, fencing_token, writer_generation, expires_at FROM leases WHERE lease_key = ?`,
			leaseKey,
		).Scan(&rowHolder, &rowToken, &rowGen, &expRaw)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: lease %q not found", ErrLeaseLost, leaseKey)
		}
		if err != nil {
			return fmt.Errorf("fsm: query lease %s for finish step %s: %w", leaseKey, stepKey, err)
		}

		expiresAt, err := parseTime(expRaw)
		if err != nil {
			return fmt.Errorf("fsm: lease %s expires_at: %w", leaseKey, err)
		}
		if rowHolder != holder || rowToken != fencingToken || rowGen != s.writerGeneration || !expiresAt.After(now) {
			return fmt.Errorf("%w: lease %q no longer held by %s (token %d)", ErrLeaseLost, leaseKey, holder, fencingToken)
		}

		current, err := getStepTx(ctx, tx, stepKey)
		if err != nil {
			return err
		}
		planePart, _, hasColon := strings.Cut(leaseKey, ":")
		if !hasColon {
			return fmt.Errorf("%w: invalid lease key %q for step %s", ErrLeaseLost, leaseKey, stepKey)
		}
		stepLeaseKey, err := domain.LeaseKey(domain.Plane(planePart), current.TargetRef)
		if err != nil || stepLeaseKey != leaseKey {
			return fmt.Errorf("%w: lease %q does not match step %s target %q", ErrLeaseLost, leaseKey, stepKey, current.TargetRef)
		}
		if current.FencingToken != fencingToken {
			return fmt.Errorf("%w: lease token %d does not match step %s token %d", ErrLeaseLost, fencingToken, stepKey, current.FencingToken)
		}
		if current.LedgerState == ledgerState {
			return nil
		}
		if current.LedgerState == "succeeded" {
			return fmt.Errorf("%w: step %s", ErrStepAlreadySucceeded, stepKey)
		}
		if current.LedgerState != "running" {
			return fmt.Errorf("fsm: finish step %s: cannot settle from %s to %s", stepKey, current.LedgerState, ledgerState)
		}

		res, err := tx.ExecContext(ctx,
			`UPDATE step_ledger
			 SET ledger_state = ?, receipt_json = ?, updated_at = ?
			 WHERE step_key = ? AND ledger_state = 'running'`,
			ledgerState,
			receipt,
			formatTime(now),
			stepKey,
		)
		if err != nil {
			return fmt.Errorf("fsm: finish step %s: %w", stepKey, err)
		}
		rowsAffected, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("fsm: finish step %s rows affected: %w", stepKey, err)
		}
		if rowsAffected != 1 {
			return fmt.Errorf("fsm: finish step %s: expected 1 updated row, got %d", stepKey, rowsAffected)
		}
		return nil
	})
}

// UpsertRunbook inserts or updates a runbook registry row.
// Existing enabled flags are preserved so a reload cannot re-enable an operator-disabled runbook.
func (s *Store) UpsertRunbook(ctx context.Context, rec domain.RunbookRecord) error {
	if strings.TrimSpace(rec.RunbookID) == "" {
		return fmt.Errorf("fsm: upsert runbook: empty runbook_id")
	}

	docJSON, err := marshalPayload(rec.DocJSON)
	if err != nil {
		return fmt.Errorf("fsm: upsert runbook %s: %w", rec.RunbookID, err)
	}
	updatedAt := rec.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = s.now()
	}

	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		var existingEnabled int
		err := tx.QueryRowContext(ctx,
			`SELECT enabled FROM runbook_registry WHERE runbook_id = ?`,
			rec.RunbookID,
		).Scan(&existingEnabled)
		if err == nil {
			if _, err := tx.ExecContext(ctx,
				`UPDATE runbook_registry
				 SET runbook_version = ?, digest = ?, doc_json = ?, updated_at = ?
				 WHERE runbook_id = ?`,
				rec.RunbookVersion,
				rec.Digest,
				docJSON,
				formatTime(updatedAt),
				rec.RunbookID,
			); err != nil {
				return fmt.Errorf("fsm: update runbook %s: %w", rec.RunbookID, err)
			}
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("fsm: query runbook %s: %w", rec.RunbookID, err)
		}

		if _, err := tx.ExecContext(ctx,
			`INSERT INTO runbook_registry (runbook_id, runbook_version, digest, doc_json, enabled, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			rec.RunbookID,
			rec.RunbookVersion,
			rec.Digest,
			docJSON,
			incidentBoolToInt(rec.Enabled),
			formatTime(updatedAt),
		); err != nil {
			return fmt.Errorf("fsm: insert runbook %s: %w", rec.RunbookID, err)
		}
		return nil
	})
}

// SetRunbookEnabled updates the operator enable/disable flag for a registered runbook.
func (s *Store) SetRunbookEnabled(ctx context.Context, runbookID string, enabled bool) error {
	if strings.TrimSpace(runbookID) == "" {
		return fmt.Errorf("fsm: empty runbook_id")
	}

	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE runbook_registry SET enabled = ? WHERE runbook_id = ?`,
			incidentBoolToInt(enabled),
			runbookID,
		)
		if err != nil {
			return fmt.Errorf("fsm: set runbook %s enabled: %w", runbookID, err)
		}
		rowsAffected, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("fsm: set runbook %s enabled rows affected: %w", runbookID, err)
		}
		if rowsAffected == 0 {
			return fmt.Errorf("%w: runbook %s", ErrNotFound, runbookID)
		}
		return nil
	})
}

// GetRunbook loads one runbook registry record.
func (s *Store) GetRunbook(ctx context.Context, runbookID string) (domain.RunbookRecord, error) {
	if strings.TrimSpace(runbookID) == "" {
		return domain.RunbookRecord{}, fmt.Errorf("fsm: empty runbook_id")
	}

	var rec domain.RunbookRecord
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		got, err := scanRunbook(tx.QueryRowContext(ctx,
			`SELECT `+runbookSelectColumns+` FROM runbook_registry WHERE runbook_id = ?`,
			runbookID,
		))
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: runbook %s", ErrNotFound, runbookID)
		}
		if err != nil {
			return fmt.Errorf("fsm: query runbook %s: %w", runbookID, err)
		}
		rec = got
		return nil
	})
	if err != nil {
		return domain.RunbookRecord{}, err
	}
	return rec, nil
}

// ListRunbooks returns all runbook registry records ordered by runbook_id ASC.
func (s *Store) ListRunbooks(ctx context.Context) ([]domain.RunbookRecord, error) {
	out := make([]domain.RunbookRecord, 0)
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx,
			`SELECT `+runbookSelectColumns+`
			 FROM runbook_registry
			 ORDER BY runbook_id ASC`,
		)
		if err != nil {
			return fmt.Errorf("fsm: list runbooks: %w", err)
		}
		defer rows.Close()

		for rows.Next() {
			rec, err := scanRunbook(rows)
			if err != nil {
				return fmt.Errorf("fsm: scan runbook: %w", err)
			}
			out = append(out, rec)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("fsm: iterate runbooks: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// LoadGuardrailState returns the persisted fleet guardrail snapshot.
// A missing row yields a zero snapshot with FleetKill=clear.
func (s *Store) LoadGuardrailState(ctx context.Context) (domain.GuardrailSnapshot, error) {
	var snap domain.GuardrailSnapshot
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		var raw string
		err := tx.QueryRowContext(ctx,
			`SELECT snapshot_json FROM guardrail_state WHERE id = 1`,
		).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			snap = domain.GuardrailSnapshot{FleetKill: domain.KillSwitchClear}
			return nil
		}
		if err != nil {
			return fmt.Errorf("fsm: load guardrail state: %w", err)
		}
		if err := json.Unmarshal([]byte(raw), &snap); err != nil {
			return fmt.Errorf("fsm: unmarshal guardrail state: %w", err)
		}
		if snap.FleetKill == "" {
			snap.FleetKill = domain.KillSwitchClear
		}
		return nil
	})
	if err != nil {
		return domain.GuardrailSnapshot{}, err
	}
	return snap, nil
}

// SaveGuardrailState atomically replaces the singleton guardrail snapshot row.
func (s *Store) SaveGuardrailState(ctx context.Context, snap domain.GuardrailSnapshot) error {
	if snap.FleetKill == "" {
		snap.FleetKill = domain.KillSwitchClear
	}
	if snap.UpdatedAt.IsZero() {
		snap.UpdatedAt = s.now()
	} else {
		snap.UpdatedAt = snap.UpdatedAt.UTC()
	}

	raw, err := json.Marshal(snap)
	if err != nil {
		return fmt.Errorf("fsm: marshal guardrail state: %w", err)
	}

	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR REPLACE INTO guardrail_state (id, snapshot_json, updated_at)
			 VALUES (1, ?, ?)`,
			string(raw),
			formatTime(snap.UpdatedAt),
		); err != nil {
			return fmt.Errorf("fsm: save guardrail state: %w", err)
		}
		return nil
	})
}

func getApprovalTicketTx(ctx context.Context, tx *sql.Tx, ticketID string) (domain.ApprovalTicket, error) {
	ticket, err := scanApprovalTicket(tx.QueryRowContext(ctx,
		`SELECT `+approvalTicketSelectColumns+` FROM approval_tickets WHERE ticket_id = ?`,
		ticketID,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.ApprovalTicket{}, fmt.Errorf("%w: approval ticket %s", ErrNotFound, ticketID)
	}
	if err != nil {
		return domain.ApprovalTicket{}, fmt.Errorf("fsm: query approval ticket %s: %w", ticketID, err)
	}
	return ticket, nil
}

func scanApprovalTicket(scanner rowScanner) (domain.ApprovalTicket, error) {
	var (
		ticket         domain.ApprovalTicket
		actionKind     string
		createdAtRaw   string
		expiresAtRaw   string
		remindedAtNS   sql.NullString
		decisionNS     sql.NullString
		decidedByNS    sql.NullString
		decisionReason sql.NullString
		decidedAtNS    sql.NullString
	)
	if err := scanner.Scan(
		&ticket.TicketID,
		&ticket.IncidentID,
		&ticket.ProposalID,
		&ticket.RunbookID,
		&ticket.RunbookVersion,
		&ticket.RunbookDigest,
		&ticket.DryRunDigest,
		&actionKind,
		&ticket.TargetRef,
		&ticket.ParamsJSON,
		&createdAtRaw,
		&expiresAtRaw,
		&remindedAtNS,
		&decisionNS,
		&decidedByNS,
		&decisionReason,
		&decidedAtNS,
	); err != nil {
		return domain.ApprovalTicket{}, err
	}

	ticket.ActionKind = domain.ActionKind(actionKind)
	createdAt, err := parseTime(createdAtRaw)
	if err != nil {
		return domain.ApprovalTicket{}, fmt.Errorf("parse created_at for ticket %s: %w", ticket.TicketID, err)
	}
	expiresAt, err := parseTime(expiresAtRaw)
	if err != nil {
		return domain.ApprovalTicket{}, fmt.Errorf("parse expires_at for ticket %s: %w", ticket.TicketID, err)
	}
	ticket.CreatedAt = createdAt
	ticket.ExpiresAt = expiresAt

	remindedAt, err := parseOptionalTime(remindedAtNS)
	if err != nil {
		return domain.ApprovalTicket{}, fmt.Errorf("parse reminded_at for ticket %s: %w", ticket.TicketID, err)
	}
	ticket.RemindedAt = remindedAt
	ticket.Decision = nullStringValue(decisionNS)
	ticket.DecidedBy = nullStringValue(decidedByNS)
	ticket.DecisionReason = nullStringValue(decisionReason)
	decidedAt, err := parseOptionalTime(decidedAtNS)
	if err != nil {
		return domain.ApprovalTicket{}, fmt.Errorf("parse decided_at for ticket %s: %w", ticket.TicketID, err)
	}
	ticket.DecidedAt = decidedAt
	return ticket, nil
}

func getStepTx(ctx context.Context, tx *sql.Tx, stepKey string) (domain.StepLedgerRecord, error) {
	rec, err := scanStep(tx.QueryRowContext(ctx,
		`SELECT `+stepLedgerSelectColumns+` FROM step_ledger WHERE step_key = ?`,
		stepKey,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.StepLedgerRecord{}, fmt.Errorf("%w: step %s", ErrNotFound, stepKey)
	}
	if err != nil {
		return domain.StepLedgerRecord{}, fmt.Errorf("fsm: query step %s: %w", stepKey, err)
	}
	return rec, nil
}

func queryStepsTx(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]domain.StepLedgerRecord, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("fsm: query steps: %w", err)
	}
	defer rows.Close()

	out := make([]domain.StepLedgerRecord, 0)
	for rows.Next() {
		rec, err := scanStep(rows)
		if err != nil {
			return nil, fmt.Errorf("fsm: scan step: %w", err)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("fsm: iterate steps: %w", err)
	}
	return out, nil
}

func scanStep(scanner rowScanner) (domain.StepLedgerRecord, error) {
	var (
		rec          domain.StepLedgerRecord
		receiptNS    sql.NullString
		createdAtRaw string
		updatedAtRaw string
	)
	if err := scanner.Scan(
		&rec.StepKey,
		&rec.IncidentID,
		&rec.RunbookID,
		&rec.StepID,
		&rec.TargetRef,
		&rec.LedgerState,
		&rec.FencingToken,
		&rec.RequestHash,
		&receiptNS,
		&createdAtRaw,
		&updatedAtRaw,
	); err != nil {
		return domain.StepLedgerRecord{}, err
	}
	rec.ReceiptJSON = nullStringValue(receiptNS)
	createdAt, err := parseTime(createdAtRaw)
	if err != nil {
		return domain.StepLedgerRecord{}, fmt.Errorf("parse created_at for step %s: %w", rec.StepKey, err)
	}
	updatedAt, err := parseTime(updatedAtRaw)
	if err != nil {
		return domain.StepLedgerRecord{}, fmt.Errorf("parse updated_at for step %s: %w", rec.StepKey, err)
	}
	rec.CreatedAt = createdAt
	rec.UpdatedAt = updatedAt
	return rec, nil
}

func scanRunbook(scanner rowScanner) (domain.RunbookRecord, error) {
	var (
		rec          domain.RunbookRecord
		enabledInt   int
		updatedAtRaw string
	)
	if err := scanner.Scan(
		&rec.RunbookID,
		&rec.RunbookVersion,
		&rec.Digest,
		&rec.DocJSON,
		&enabledInt,
		&updatedAtRaw,
	); err != nil {
		return domain.RunbookRecord{}, err
	}
	rec.Enabled = enabledInt != 0
	updatedAt, err := parseTime(updatedAtRaw)
	if err != nil {
		return domain.RunbookRecord{}, fmt.Errorf("parse updated_at for runbook %s: %w", rec.RunbookID, err)
	}
	rec.UpdatedAt = updatedAt
	return rec, nil
}

func parseOptionalTime(ns sql.NullString) (*time.Time, error) {
	if !ns.Valid || strings.TrimSpace(ns.String) == "" {
		return nil, nil
	}
	ts, err := parseTime(ns.String)
	if err != nil {
		return nil, err
	}
	return &ts, nil
}

func nullStringValue(ns sql.NullString) string {
	if !ns.Valid {
		return ""
	}
	return ns.String
}
