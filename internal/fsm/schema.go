package fsm

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
)

const (
	schemaVersion = 2
	// Fixed-width UTC RFC3339Nano format so TEXT timestamps sort monotonically in SQLite.
	utcTimeFormat = "2006-01-02T15:04:05.000000000Z"
)

var (
	// ErrNotFound indicates the requested incident, snapshot, or outbox record does not exist.
	ErrNotFound = errors.New("fsm: not found")
	// ErrInvalidTransition indicates a state transition violates domain.ValidTransition.
	ErrInvalidTransition = errors.New("fsm: invalid state transition")
	// ErrLockHeld indicates another process holds the exclusive SQLite hub lock file.
	ErrLockHeld = errors.New("fsm: database lock already held")
	// ErrLeaseConflict indicates an unexpired lease is currently held on the resource.
	ErrLeaseConflict = errors.New("fsm: lease already held")
	// ErrLeaseLost indicates a lease is missing, expired, or held by another holder/token/generation.
	ErrLeaseLost = errors.New("fsm: lease not held or expired")
	// ErrStoreClosed indicates an operation was attempted after Store.Close.
	ErrStoreClosed = errors.New("fsm: store is closed")
)

// Lease represents an exclusive single-resource fencing lease in SQLite.
type Lease struct {
	LeaseKey         string    `json:"lease_key"`
	Holder           string    `json:"holder"`
	HubID            string    `json:"hub_id"`
	FencingToken     int64     `json:"fencing_token"`
	WriterGeneration int64     `json:"writer_generation"`
	ExpiresAt        time.Time `json:"expires_at"`
}

var schemaDDL = []string{
	`CREATE TABLE IF NOT EXISTS schema_meta (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  schema_version INTEGER NOT NULL,
  writer_generation INTEGER NOT NULL,
  last_fencing_token INTEGER NOT NULL DEFAULT 0,
  hub_id TEXT NOT NULL,
  updated_at TEXT NOT NULL
);`,

	`CREATE TABLE IF NOT EXISTS incidents (
  incident_id TEXT PRIMARY KEY,
  state TEXT NOT NULL,
  dedup_key TEXT NOT NULL,
  plane TEXT NOT NULL,
  primary_target_ref TEXT NOT NULL,
  autonomy_ceiling TEXT NOT NULL,
  risk TEXT,
  confidence REAL,
  dispatch_target TEXT,
  mu_pre REAL,
  mu_post REAL,
  related_incident_id TEXT,
  user_visible INTEGER NOT NULL DEFAULT 0,
  opened_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);`,

	`CREATE TABLE IF NOT EXISTS incident_events (
  event_id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
  seq INTEGER NOT NULL,
  ts TEXT NOT NULL,
  from_state TEXT,
  to_state TEXT NOT NULL,
  actor TEXT NOT NULL,
  event_type TEXT NOT NULL,
  dispatch_target TEXT,
  reason_codes_json TEXT NOT NULL DEFAULT '[]',
  snapshot_ref TEXT,
  payload_json TEXT NOT NULL,
  UNIQUE (incident_id, seq)
);`,

	`CREATE TRIGGER IF NOT EXISTS incident_events_no_update
BEFORE UPDATE ON incident_events
BEGIN
  SELECT RAISE(ABORT, 'append-only');
END;`,

	`CREATE TRIGGER IF NOT EXISTS incident_events_no_delete
BEFORE DELETE ON incident_events
BEGIN
  SELECT RAISE(ABORT, 'append-only');
END;`,

	`CREATE TRIGGER IF NOT EXISTS incident_events_no_replace
BEFORE INSERT ON incident_events
WHEN (NEW.event_id IS NOT NULL AND EXISTS (SELECT 1 FROM incident_events WHERE event_id = NEW.event_id))
  OR EXISTS (SELECT 1 FROM incident_events WHERE incident_id = NEW.incident_id AND seq = NEW.seq)
BEGIN
  SELECT RAISE(ABORT, 'append-only');
END;`,

	`CREATE TABLE IF NOT EXISTS leases (
  lease_key TEXT PRIMARY KEY,
  holder TEXT NOT NULL,
  hub_id TEXT NOT NULL,
  fencing_token INTEGER NOT NULL,
  writer_generation INTEGER NOT NULL,
  expires_at TEXT NOT NULL
);`,

	`CREATE TABLE IF NOT EXISTS step_ledger (
  step_key TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
  runbook_id TEXT NOT NULL,
  step_id TEXT NOT NULL,
  target_ref TEXT NOT NULL,
  ledger_state TEXT NOT NULL,
  fencing_token INTEGER NOT NULL,
  request_hash TEXT NOT NULL,
  receipt_json TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);`,

	`CREATE TABLE IF NOT EXISTS evidence_snapshots (
  snapshot_ref TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL,
  tool TEXT NOT NULL,
  body BLOB NOT NULL,
  sha256 TEXT NOT NULL,
  created_at TEXT NOT NULL
);`,

	`CREATE TABLE IF NOT EXISTS resource_nodes (
  ref TEXT PRIMARY KEY,
  plane TEXT NOT NULL,
  kind TEXT NOT NULL,
  labels_json TEXT NOT NULL,
  updated_at TEXT NOT NULL
);`,

	`CREATE TABLE IF NOT EXISTS resource_edges (
  src TEXT NOT NULL,
  dst TEXT NOT NULL,
  rel TEXT NOT NULL,
  PRIMARY KEY (src, dst, rel)
);`,

	`CREATE TABLE IF NOT EXISTS change_index (
  change_id TEXT PRIMARY KEY,
  source TEXT NOT NULL,
  merged_at TEXT,
  effective_at TEXT,
  target_refs_json TEXT NOT NULL,
  invalidated INTEGER NOT NULL DEFAULT 0
);`,

	`CREATE TABLE IF NOT EXISTS runbook_registry (
  runbook_id TEXT PRIMARY KEY,
  runbook_version TEXT NOT NULL DEFAULT '',
  digest TEXT NOT NULL DEFAULT '',
  doc_json TEXT NOT NULL,
  enabled INTEGER NOT NULL,
  updated_at TEXT NOT NULL DEFAULT ''
);`,

	`CREATE TABLE IF NOT EXISTS approval_tickets (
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
);`,

	`CREATE TABLE IF NOT EXISTS guardrail_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  snapshot_json TEXT NOT NULL,
  updated_at TEXT NOT NULL
);`,

	`CREATE TABLE IF NOT EXISTS dispatch_outbox (
  outbox_key TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL,
  channel TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  delivery_state TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL
);`,

	`CREATE INDEX IF NOT EXISTS idx_incidents_state ON incidents(state);`,
	`CREATE INDEX IF NOT EXISTS idx_incidents_dedup ON incidents(dedup_key);`,
	`CREATE INDEX IF NOT EXISTS idx_leases_expiry ON leases(expires_at);`,
	`CREATE INDEX IF NOT EXISTS idx_incident_events_incident ON incident_events(incident_id, seq);`,
	`CREATE INDEX IF NOT EXISTS idx_dispatch_outbox_state ON dispatch_outbox(delivery_state, attempts);`,
	`CREATE INDEX IF NOT EXISTS idx_evidence_snapshots_incident ON evidence_snapshots(incident_id);`,
	`CREATE INDEX IF NOT EXISTS idx_resource_edges_dst ON resource_edges(dst);`,
	`CREATE INDEX IF NOT EXISTS idx_approval_tickets_incident ON approval_tickets(incident_id);`,
	`CREATE INDEX IF NOT EXISTS idx_approval_tickets_expiry ON approval_tickets(decision, expires_at);`,
	`CREATE INDEX IF NOT EXISTS idx_step_ledger_state ON step_ledger(ledger_state);`,
	`CREATE INDEX IF NOT EXISTS idx_step_ledger_incident ON step_ledger(incident_id);`,
}

func formatTime(t time.Time) string {
	return t.UTC().Format(utcTimeFormat)
}

func parseTime(raw string) (time.Time, error) {
	if raw == "" {
		return time.Time{}, nil
	}
	if ts, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return ts.UTC(), nil
	}
	ts, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse timestamp %q: %w", raw, err)
	}
	return ts.UTC(), nil
}

func marshalPayload(payload any) (string, error) {
	if payload == nil {
		return "{}", nil
	}
	switch v := payload.(type) {
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return "{}", nil
		}
		if json.Valid([]byte(trimmed)) {
			return trimmed, nil
		}
		b, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		return string(b), nil
	case []byte:
		trimmed := strings.TrimSpace(string(v))
		if trimmed == "" {
			return "{}", nil
		}
		if json.Valid([]byte(trimmed)) {
			return trimmed, nil
		}
		b, err := json.Marshal(string(v))
		if err != nil {
			return "", err
		}
		return string(b), nil
	case json.RawMessage:
		trimmed := strings.TrimSpace(string(v))
		if trimmed == "" {
			return "{}", nil
		}
		if json.Valid([]byte(trimmed)) {
			return trimmed, nil
		}
		return "", fmt.Errorf("invalid raw JSON payload")
	default:
		b, err := json.Marshal(payload)
		if err != nil {
			return "", fmt.Errorf("marshal payload: %w", err)
		}
		return string(b), nil
	}
}

func marshalReasonCodes(reasons []domain.ReasonCode) (string, error) {
	if len(reasons) == 0 {
		return "[]", nil
	}
	b, err := json.Marshal(reasons)
	if err != nil {
		return "", fmt.Errorf("marshal reason codes: %w", err)
	}
	return string(b), nil
}

func unmarshalReasonCodes(raw string) ([]domain.ReasonCode, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "[]" || trimmed == "null" {
		return nil, nil
	}
	var out []domain.ReasonCode
	if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
		return nil, fmt.Errorf("unmarshal reason codes: %w", err)
	}
	return out, nil
}
