package fsm

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
	_ "modernc.org/sqlite"
)

const (
	testDigest     = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testTargetRef  = "host:linux-node-a"
	testRunbookID  = "rb-sample-restart"
	testIncidentID = "inc-ticket-1"
)

var phase0V1DDL = []string{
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
  doc_json TEXT NOT NULL,
  enabled INTEGER NOT NULL
);`,
	`CREATE TABLE IF NOT EXISTS approval_tickets (
  ticket_id TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  decision TEXT,
  decided_at TEXT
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
}

func TestMigrateSchemaV1ToV2(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "phase0-v1.db")
	expiresAt := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	expiresAtRaw := formatTime(expiresAt)
	updatedAtRaw := formatTime(time.Date(2026, 3, 4, 5, 0, 0, 0, time.UTC))

	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw v1 sqlite: %v", err)
	}
	for _, stmt := range phase0V1DDL {
		if _, err := raw.ExecContext(ctx, stmt); err != nil {
			_ = raw.Close()
			t.Fatalf("apply v1 ddl: %v\nstmt=%s", err, stmt)
		}
	}
	if _, err := raw.ExecContext(ctx,
		`INSERT INTO schema_meta (id, schema_version, writer_generation, last_fencing_token, hub_id, updated_at)
		 VALUES (1, 1, 1, 0, 'hub-v1', ?)`,
		updatedAtRaw,
	); err != nil {
		_ = raw.Close()
		t.Fatalf("insert v1 schema_meta: %v", err)
	}
	if _, err := raw.ExecContext(ctx,
		`INSERT INTO runbook_registry (runbook_id, doc_json, enabled) VALUES (?, ?, 0)`,
		testRunbookID, `{"name":"rb-sample-restart","version":"1.0.0"}`,
	); err != nil {
		_ = raw.Close()
		t.Fatalf("insert v1 runbook_registry: %v", err)
	}
	if _, err := raw.ExecContext(ctx,
		`INSERT INTO approval_tickets (ticket_id, incident_id, expires_at, decision, decided_at)
		 VALUES (?, ?, ?, NULL, NULL)`,
		"ticket-v1", testIncidentID, expiresAtRaw,
	); err != nil {
		_ = raw.Close()
		t.Fatalf("insert v1 approval_tickets: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw v1 sqlite: %v", err)
	}

	assertMigrated := func(t *testing.T, s *Store) {
		t.Helper()
		runbookCols := pragmaTableColumns(t, s.db, "runbook_registry")
		for _, col := range []string{"runbook_id", "runbook_version", "digest", "doc_json", "enabled", "updated_at"} {
			if !runbookCols[col] {
				t.Fatalf("runbook_registry missing v2 column %q after migration", col)
			}
		}
		ticketCols := pragmaTableColumns(t, s.db, "approval_tickets")
		for _, col := range []string{
			"ticket_id", "incident_id", "proposal_id", "runbook_id", "runbook_version",
			"runbook_digest", "dry_run_digest", "action_kind", "target_ref", "params_json",
			"created_at", "expires_at", "reminded_at", "decision", "decided_by",
			"decision_reason", "decided_at",
		} {
			if !ticketCols[col] {
				t.Fatalf("approval_tickets missing v2 column %q after migration", col)
			}
		}

		var schemaVersion int
		if err := s.db.QueryRowContext(ctx, `SELECT schema_version FROM schema_meta WHERE id = 1`).Scan(&schemaVersion); err != nil {
			t.Fatalf("query schema_meta.schema_version: %v", err)
		}
		if schemaVersion != 2 {
			t.Fatalf("expected schema_version=2 after migration, got %d", schemaVersion)
		}

		var guardrailTable string
		if err := s.db.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'guardrail_state'`).Scan(&guardrailTable); err != nil {
			t.Fatalf("expected guardrail_state table after migration: %v", err)
		}

		rb, err := s.GetRunbook(ctx, testRunbookID)
		if err != nil {
			t.Fatalf("GetRunbook after migration: %v", err)
		}
		if rb.Enabled {
			t.Fatalf("migrated runbook must remain disabled")
		}
		if rb.DocJSON != `{"name":"rb-sample-restart","version":"1.0.0"}` {
			t.Fatalf("migrated runbook doc_json changed: %q", rb.DocJSON)
		}

		ticket, err := s.GetApprovalTicket(ctx, "ticket-v1")
		if err != nil {
			t.Fatalf("GetApprovalTicket after migration: %v", err)
		}
		if ticket.Decision != "" {
			t.Fatalf("migrated ticket decision = %q, want empty", ticket.Decision)
		}
		if !ticket.ExpiresAt.Equal(expiresAt) {
			t.Fatalf("migrated ticket expires_at = %s, want %s", ticket.ExpiresAt.UTC(), expiresAt)
		}
		if ticket.IncidentID != testIncidentID {
			t.Fatalf("migrated ticket incident_id = %q, want %q", ticket.IncidentID, testIncidentID)
		}
		if ticket.RunbookDigest != "" {
			t.Fatalf("migrated v1 ticket runbook_digest = %q, want empty", ticket.RunbookDigest)
		}
	}

	s1, err := Open(dbPath, "hub-v1")
	if err != nil {
		t.Fatalf("fsm.Open v1 db: %v", err)
	}
	assertMigrated(t, s1)

	created, err := s1.CreateApprovalTicket(ctx, sampleTicket("ticket-after-migrate", testIncidentID, expiresAt.Add(time.Hour), expiresAt))
	if err != nil {
		_ = s1.Close()
		t.Fatalf("CreateApprovalTicket after migration: %v", err)
	}
	if created.TicketID != "ticket-after-migrate" {
		_ = s1.Close()
		t.Fatalf("CreateApprovalTicket after migration returned ticket_id %q", created.TicketID)
	}
	if err := s1.SaveGuardrailState(ctx, domain.GuardrailSnapshot{
		FleetKill: domain.KillSwitchClear,
		UpdatedAt: expiresAt,
	}); err != nil {
		_ = s1.Close()
		t.Fatalf("SaveGuardrailState after migration: %v", err)
	}
	if err := s1.Close(); err != nil {
		t.Fatalf("close migrated store: %v", err)
	}

	s2, err := Open(dbPath, "hub-v1")
	if err != nil {
		t.Fatalf("re-open migrated db: %v", err)
	}
	defer func() { _ = s2.Close() }()
	assertMigrated(t, s2)

	got, err := s2.GetApprovalTicket(ctx, "ticket-after-migrate")
	if err != nil {
		t.Fatalf("ticket created after migration missing on reopen: %v", err)
	}
	if got.ProposalID != "prop-1" {
		t.Fatalf("reopened ticket proposal_id = %q", got.ProposalID)
	}
	snap, err := s2.LoadGuardrailState(ctx)
	if err != nil {
		t.Fatalf("LoadGuardrailState after reopen: %v", err)
	}
	if snap.FleetKill != domain.KillSwitchClear {
		t.Fatalf("reopened guardrail FleetKill = %q, want clear", snap.FleetKill)
	}
}

func TestCreateApprovalTicketDefaultsAndGet(t *testing.T) {
	ctx := context.Background()
	s := openTempStore(t, filepath.Join(t.TempDir(), "tickets-create.db"), "hub-1")
	clock := newFakeClock(time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC))
	s.setClock(clock.Now)

	in := sampleTicket("ticket-a", testIncidentID, clock.Now().Add(30*time.Minute), time.Time{})
	in.ParamsJSON = ""
	created, err := s.CreateApprovalTicket(ctx, in)
	if err != nil {
		t.Fatalf("CreateApprovalTicket: %v", err)
	}
	if created.ParamsJSON != "{}" {
		t.Fatalf("default ParamsJSON = %q, want {}", created.ParamsJSON)
	}
	if !created.CreatedAt.Equal(clock.Now()) {
		t.Fatalf("default CreatedAt = %s, want %s", created.CreatedAt.UTC(), clock.Now())
	}

	got, err := s.GetApprovalTicket(ctx, "ticket-a")
	if err != nil {
		t.Fatalf("GetApprovalTicket: %v", err)
	}
	if got.TicketID != "ticket-a" || got.IncidentID != testIncidentID || got.RunbookID != testRunbookID {
		t.Fatalf("GetApprovalTicket mismatch: %+v", got)
	}
	if got.ParamsJSON != "{}" {
		t.Fatalf("stored ParamsJSON = %q, want {}", got.ParamsJSON)
	}
	if !got.CreatedAt.Equal(clock.Now()) {
		t.Fatalf("stored CreatedAt = %s, want %s", got.CreatedAt.UTC(), clock.Now())
	}
	if got.Decision != "" {
		t.Fatalf("new ticket decision = %q, want empty", got.Decision)
	}
}

func TestGetLatestApprovalTicketOrdering(t *testing.T) {
	ctx := context.Background()
	s := openTempStore(t, filepath.Join(t.TempDir(), "tickets-latest.db"), "hub-1")
	start := time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC)

	older := sampleTicket("ticket-old", testIncidentID, start.Add(time.Hour), start)
	if _, err := s.CreateApprovalTicket(ctx, older); err != nil {
		t.Fatalf("create older ticket: %v", err)
	}
	sameA := sampleTicket("ticket-new-a", testIncidentID, start.Add(2*time.Hour), start.Add(time.Minute))
	if _, err := s.CreateApprovalTicket(ctx, sameA); err != nil {
		t.Fatalf("create ticket-new-a: %v", err)
	}
	sameB := sampleTicket("ticket-new-b", testIncidentID, start.Add(2*time.Hour), start.Add(time.Minute))
	if _, err := s.CreateApprovalTicket(ctx, sameB); err != nil {
		t.Fatalf("create ticket-new-b: %v", err)
	}

	latest, err := s.GetLatestApprovalTicket(ctx, testIncidentID)
	if err != nil {
		t.Fatalf("GetLatestApprovalTicket: %v", err)
	}
	if latest.TicketID != "ticket-new-b" {
		t.Fatalf("latest ticket = %q, want ticket-new-b (created_at DESC, ticket_id DESC)", latest.TicketID)
	}
}

func TestListOpenApprovalTicketsOrdering(t *testing.T) {
	ctx := context.Background()
	s := openTempStore(t, filepath.Join(t.TempDir(), "tickets-open.db"), "hub-1")
	start := time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC)

	tickets := []domain.ApprovalTicket{
		sampleTicket("ticket-b", testIncidentID, start.Add(40*time.Minute), start),
		sampleTicket("ticket-c", testIncidentID, start.Add(10*time.Minute), start),
		sampleTicket("ticket-a", testIncidentID, start.Add(10*time.Minute), start),
		sampleTicket("ticket-decided", testIncidentID, start.Add(5*time.Minute), start),
	}
	for _, ticket := range tickets {
		if _, err := s.CreateApprovalTicket(ctx, ticket); err != nil {
			t.Fatalf("create %s: %v", ticket.TicketID, err)
		}
	}
	if _, err := s.DecideApprovalTicket(ctx, "ticket-decided", "rejected", "operator-a", "no"); err != nil {
		t.Fatalf("decide ticket-decided: %v", err)
	}

	open, err := s.ListOpenApprovalTickets(ctx)
	if err != nil {
		t.Fatalf("ListOpenApprovalTickets: %v", err)
	}
	if len(open) != 3 {
		t.Fatalf("open tickets = %d, want 3", len(open))
	}
	want := []string{"ticket-a", "ticket-c", "ticket-b"}
	for i, id := range want {
		if open[i].TicketID != id {
			t.Fatalf("open[%d] = %q, want %q (expires_at ASC, ticket_id ASC)", i, open[i].TicketID, id)
		}
	}
}

func TestMarkApprovalTicketReminded(t *testing.T) {
	ctx := context.Background()
	s := openTempStore(t, filepath.Join(t.TempDir(), "tickets-remind.db"), "hub-1")
	clock := newFakeClock(time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC))
	s.setClock(clock.Now)

	expiresAt := clock.Now().Add(30 * time.Minute)
	if _, err := s.CreateApprovalTicket(ctx, sampleTicket("ticket-a", testIncidentID, expiresAt, clock.Now())); err != nil {
		t.Fatalf("CreateApprovalTicket: %v", err)
	}

	clock.Advance(15 * time.Minute)
	ok, err := s.MarkApprovalTicketReminded(ctx, "ticket-a", clock.Now())
	if err != nil {
		t.Fatalf("first MarkApprovalTicketReminded: %v", err)
	}
	if !ok {
		t.Fatalf("first reminder should succeed")
	}
	got, err := s.GetApprovalTicket(ctx, "ticket-a")
	if err != nil {
		t.Fatalf("GetApprovalTicket after reminder: %v", err)
	}
	if got.RemindedAt == nil || !got.RemindedAt.Equal(clock.Now()) {
		t.Fatalf("reminded_at = %v, want %s", got.RemindedAt, clock.Now())
	}
	if !got.ExpiresAt.Equal(expiresAt) {
		t.Fatalf("reminder changed expires_at to %s", got.ExpiresAt.UTC())
	}
	if got.Decision != "" {
		t.Fatalf("reminder changed decision to %q", got.Decision)
	}

	ok, err = s.MarkApprovalTicketReminded(ctx, "ticket-a", clock.Now().Add(time.Minute))
	if err != nil {
		t.Fatalf("second MarkApprovalTicketReminded: %v", err)
	}
	if ok {
		t.Fatalf("second reminder should return false")
	}
	got, err = s.GetApprovalTicket(ctx, "ticket-a")
	if err != nil {
		t.Fatalf("GetApprovalTicket after second reminder: %v", err)
	}
	if got.RemindedAt == nil || !got.RemindedAt.Equal(clock.Now()) {
		t.Fatalf("second reminder mutated reminded_at: %v", got.RemindedAt)
	}
	if !got.ExpiresAt.Equal(expiresAt) || got.Decision != "" {
		t.Fatalf("second reminder mutated expires_at/decision: expires=%s decision=%q", got.ExpiresAt.UTC(), got.Decision)
	}

	if _, err := s.CreateApprovalTicket(ctx, sampleTicket("ticket-b", testIncidentID, expiresAt.Add(time.Hour), clock.Now())); err != nil {
		t.Fatalf("create ticket-b: %v", err)
	}
	if _, err := s.DecideApprovalTicket(ctx, "ticket-b", "approved", "operator-a", "ok"); err != nil {
		t.Fatalf("decide ticket-b: %v", err)
	}
	ok, err = s.MarkApprovalTicketReminded(ctx, "ticket-b", clock.Now())
	if err != nil {
		t.Fatalf("reminder after decide: %v", err)
	}
	if ok {
		t.Fatalf("reminder after decide should return false")
	}
	decided, err := s.GetApprovalTicket(ctx, "ticket-b")
	if err != nil {
		t.Fatalf("GetApprovalTicket ticket-b: %v", err)
	}
	if decided.Decision != "approved" {
		t.Fatalf("reminder after decide changed decision to %q", decided.Decision)
	}
}

func TestDecideApprovalTicket(t *testing.T) {
	ctx := context.Background()
	s := openTempStore(t, filepath.Join(t.TempDir(), "tickets-decide.db"), "hub-1")
	clock := newFakeClock(time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC))
	s.setClock(clock.Now)
	expiresAt := clock.Now().Add(30 * time.Minute)

	cases := []struct {
		ticketID string
		decision string
	}{
		{"ticket-approved", "approved"},
		{"ticket-rejected", "rejected"},
		{"ticket-expired", "expired"},
		{"ticket-superseded", "superseded"},
	}
	for _, tc := range cases {
		if _, err := s.CreateApprovalTicket(ctx, sampleTicket(tc.ticketID, testIncidentID, expiresAt, clock.Now())); err != nil {
			t.Fatalf("create %s: %v", tc.ticketID, err)
		}
		got, err := s.DecideApprovalTicket(ctx, tc.ticketID, tc.decision, "operator-a", "reason-"+tc.decision)
		if err != nil {
			t.Fatalf("DecideApprovalTicket %s: %v", tc.decision, err)
		}
		if got.Decision != tc.decision {
			t.Fatalf("%s decision = %q, want %q", tc.ticketID, got.Decision, tc.decision)
		}
		if got.DecidedBy != "operator-a" || got.DecisionReason != "reason-"+tc.decision {
			t.Fatalf("%s decided_by/reason mismatch: %+v", tc.ticketID, got)
		}
		if got.DecidedAt == nil || !got.DecidedAt.Equal(clock.Now()) {
			t.Fatalf("%s decided_at = %v, want %s", tc.ticketID, got.DecidedAt, clock.Now())
		}
	}

	if _, err := s.DecideApprovalTicket(ctx, "ticket-approved", "rejected", "operator-b", "again"); !errors.Is(err, ErrTicketAlreadyDecided) {
		t.Fatalf("double decide: got %v, want ErrTicketAlreadyDecided", err)
	}
	still, err := s.GetApprovalTicket(ctx, "ticket-approved")
	if err != nil {
		t.Fatalf("GetApprovalTicket after double decide: %v", err)
	}
	if still.Decision != "approved" {
		t.Fatalf("double decide mutated decision to %q", still.Decision)
	}

	if _, err := s.DecideApprovalTicket(ctx, "ticket-approved", "maybe", "operator-a", "bad"); err == nil {
		t.Fatalf("invalid decision string should be rejected")
	}
}

func TestDecideApprovalTicketExpiredAndMissing(t *testing.T) {
	ctx := context.Background()
	s := openTempStore(t, filepath.Join(t.TempDir(), "tickets-expiry.db"), "hub-1")
	clock := newFakeClock(time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC))
	s.setClock(clock.Now)

	expiresAt := clock.Now().Add(30 * time.Minute)
	if _, err := s.CreateApprovalTicket(ctx, sampleTicket("ticket-a", testIncidentID, expiresAt, clock.Now())); err != nil {
		t.Fatalf("CreateApprovalTicket: %v", err)
	}

	clock.Advance(30 * time.Minute)
	if expiresAt.After(clock.Now()) {
		t.Fatalf("test setup: expiresAt should not be after now")
	}
	if _, err := s.DecideApprovalTicket(ctx, "ticket-a", "approved", "operator-a", "late"); !errors.Is(err, ErrTicketExpired) {
		t.Fatalf("approve after expiry: got %v, want ErrTicketExpired", err)
	}
	got, err := s.GetApprovalTicket(ctx, "ticket-a")
	if err != nil {
		t.Fatalf("GetApprovalTicket after expired approve: %v", err)
	}
	if got.Decision != "" {
		t.Fatalf("expired approve mutated decision to %q", got.Decision)
	}

	if _, err := s.GetApprovalTicket(ctx, "ticket-missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get missing ticket: got %v, want ErrNotFound", err)
	}
	if _, err := s.DecideApprovalTicket(ctx, "ticket-missing", "approved", "operator-a", "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Decide missing ticket: got %v, want ErrNotFound", err)
	}
}

func TestCreateApprovalTicketValidation(t *testing.T) {
	ctx := context.Background()
	s := openTempStore(t, filepath.Join(t.TempDir(), "tickets-validate.db"), "hub-1")
	start := time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC)
	base := sampleTicket("ticket-a", testIncidentID, start.Add(30*time.Minute), start)

	mutators := []struct {
		name string
		mut  func(*domain.ApprovalTicket)
	}{
		{"TicketID", func(tix *domain.ApprovalTicket) { tix.TicketID = "" }},
		{"IncidentID", func(tix *domain.ApprovalTicket) { tix.IncidentID = "" }},
		{"ProposalID", func(tix *domain.ApprovalTicket) { tix.ProposalID = "" }},
		{"RunbookID", func(tix *domain.ApprovalTicket) { tix.RunbookID = "" }},
		{"RunbookVersion", func(tix *domain.ApprovalTicket) { tix.RunbookVersion = "" }},
		{"DryRunDigest", func(tix *domain.ApprovalTicket) { tix.DryRunDigest = "" }},
		{"ActionKind", func(tix *domain.ApprovalTicket) { tix.ActionKind = "" }},
		{"TargetRef", func(tix *domain.ApprovalTicket) { tix.TargetRef = "" }},
		{"ExpiresAt", func(tix *domain.ApprovalTicket) { tix.ExpiresAt = time.Time{} }},
	}
	for _, tc := range mutators {
		tix := base
		tc.mut(&tix)
		if _, err := s.CreateApprovalTicket(ctx, tix); err == nil {
			t.Fatalf("CreateApprovalTicket with empty %s should fail", tc.name)
		}
	}
}

func TestStepLedgerLifecycle(t *testing.T) {
	ctx := context.Background()
	s := openTempStore(t, filepath.Join(t.TempDir(), "steps.db"), "hub-1")
	clock := newFakeClock(time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC))
	s.setClock(clock.Now)

	inc := seedIncident(t, ctx, s, testIncidentID, "host:linux-node-a:restart")

	stepA := domain.StepLedgerRecord{
		StepKey:      "step-a",
		IncidentID:   inc.IncidentID,
		RunbookID:    testRunbookID,
		StepID:       "restart-unit",
		TargetRef:    testTargetRef,
		FencingToken: 1,
		RequestHash:  testDigest,
		CreatedAt:    clock.Now(),
		UpdatedAt:    clock.Now(),
	}
	inserted, err := s.CreateRunningStep(ctx, stepA)
	if err != nil {
		t.Fatalf("first CreateRunningStep: %v", err)
	}
	if !inserted {
		t.Fatalf("first CreateRunningStep should return true")
	}
	inserted, err = s.CreateRunningStep(ctx, stepA)
	if err != nil {
		t.Fatalf("second CreateRunningStep: %v", err)
	}
	if inserted {
		t.Fatalf("second CreateRunningStep should return false")
	}

	got, err := s.GetStep(ctx, "step-a")
	if err != nil {
		t.Fatalf("GetStep: %v", err)
	}
	if got.LedgerState != "running" || got.IncidentID != inc.IncidentID || got.RequestHash != testDigest {
		t.Fatalf("GetStep mismatch: %+v", got)
	}

	clock.Advance(time.Second)
	stepB := stepA
	stepB.StepKey = "step-b"
	stepB.StepID = "verify-unit"
	stepB.CreatedAt = clock.Now()
	stepB.UpdatedAt = clock.Now()
	if inserted, err := s.CreateRunningStep(ctx, stepB); err != nil || !inserted {
		t.Fatalf("CreateRunningStep step-b: inserted=%v err=%v", inserted, err)
	}

	listed, err := s.ListStepsByIncident(ctx, inc.IncidentID)
	if err != nil {
		t.Fatalf("ListStepsByIncident: %v", err)
	}
	if len(listed) != 2 || listed[0].StepKey != "step-a" || listed[1].StepKey != "step-b" {
		t.Fatalf("ListStepsByIncident order = %#v, want step-a then step-b", stepKeys(listed))
	}

	running, err := s.ListRunningSteps(ctx)
	if err != nil {
		t.Fatalf("ListRunningSteps: %v", err)
	}
	if len(running) != 2 {
		t.Fatalf("ListRunningSteps = %d, want 2", len(running))
	}

	if err := s.FinishStep(ctx, "step-a", "succeeded", `{"ok":true}`); err != nil {
		t.Fatalf("FinishStep succeeded: %v", err)
	}
	if err := s.FinishStep(ctx, "step-a", "failed", `{"ok":false}`); !errors.Is(err, ErrStepAlreadySucceeded) {
		t.Fatalf("FinishStep after succeeded: got %v, want ErrStepAlreadySucceeded", err)
	}
	got, err = s.GetStep(ctx, "step-a")
	if err != nil {
		t.Fatalf("GetStep after no-regress: %v", err)
	}
	if got.LedgerState != "succeeded" {
		t.Fatalf("succeeded step regressed to %q", got.LedgerState)
	}

	if err := s.FinishStep(ctx, "step-b", "ambiguous", `{"lease":"lost"}`); err != nil {
		t.Fatalf("FinishStep ambiguous: %v", err)
	}
	got, err = s.GetStep(ctx, "step-b")
	if err != nil {
		t.Fatalf("GetStep step-b: %v", err)
	}
	if got.LedgerState != "ambiguous" {
		t.Fatalf("step-b state = %q, want ambiguous", got.LedgerState)
	}

	clock.Advance(time.Second)
	stepC := stepA
	stepC.StepKey = "step-c"
	stepC.StepID = "rollback-unit"
	stepC.CreatedAt = clock.Now()
	stepC.UpdatedAt = clock.Now()
	if inserted, err := s.CreateRunningStep(ctx, stepC); err != nil || !inserted {
		t.Fatalf("CreateRunningStep step-c: inserted=%v err=%v", inserted, err)
	}
	if err := s.FinishStep(ctx, "step-c", "running", `{}`); err == nil {
		t.Fatalf("FinishStep invalid state should be rejected")
	}
	got, err = s.GetStep(ctx, "step-c")
	if err != nil {
		t.Fatalf("GetStep step-c: %v", err)
	}
	if got.LedgerState != "running" {
		t.Fatalf("invalid FinishStep mutated state to %q", got.LedgerState)
	}

	running, err = s.ListRunningSteps(ctx)
	if err != nil {
		t.Fatalf("ListRunningSteps after finishes: %v", err)
	}
	if len(running) != 1 || running[0].StepKey != "step-c" {
		t.Fatalf("ListRunningSteps after finishes = %#v, want only step-c", stepKeys(running))
	}

	if _, err := s.GetStep(ctx, "step-missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetStep missing: got %v, want ErrNotFound", err)
	}
	if err := s.FinishStep(ctx, "step-missing", "failed", `{}`); !errors.Is(err, ErrNotFound) {
		t.Fatalf("FinishStep missing: got %v, want ErrNotFound", err)
	}
}

func TestRunbookUpsertPreservesEnabled(t *testing.T) {
	ctx := context.Background()
	s := openTempStore(t, filepath.Join(t.TempDir(), "runbooks.db"), "hub-1")
	clock := newFakeClock(time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC))
	s.setClock(clock.Now)

	rec := domain.RunbookRecord{
		RunbookID:      testRunbookID,
		RunbookVersion: "1.0.0",
		Digest:         testDigest,
		DocJSON:        `{"name":"rb-sample-restart"}`,
		Enabled:        true,
		UpdatedAt:      clock.Now(),
	}
	if err := s.UpsertRunbook(ctx, rec); err != nil {
		t.Fatalf("UpsertRunbook insert: %v", err)
	}
	got, err := s.GetRunbook(ctx, testRunbookID)
	if err != nil {
		t.Fatalf("GetRunbook after insert: %v", err)
	}
	if !got.Enabled {
		t.Fatalf("inserted runbook should be enabled")
	}

	if err := s.SetRunbookEnabled(ctx, testRunbookID, false); err != nil {
		t.Fatalf("SetRunbookEnabled false: %v", err)
	}

	rec.Enabled = true
	rec.RunbookVersion = "1.0.1"
	rec.DocJSON = `{"name":"rb-sample-restart","reload":true}`
	rec.UpdatedAt = clock.Now().Add(time.Minute)
	if err := s.UpsertRunbook(ctx, rec); err != nil {
		t.Fatalf("UpsertRunbook reload: %v", err)
	}
	got, err = s.GetRunbook(ctx, testRunbookID)
	if err != nil {
		t.Fatalf("GetRunbook after reload: %v", err)
	}
	if got.Enabled {
		t.Fatalf("UpsertRunbook must preserve operator-disabled flag")
	}
	if got.RunbookVersion != "1.0.1" {
		t.Fatalf("reload should update version, got %q", got.RunbookVersion)
	}

	listed, err := s.ListRunbooks(ctx)
	if err != nil {
		t.Fatalf("ListRunbooks: %v", err)
	}
	if len(listed) != 1 || listed[0].RunbookID != testRunbookID || listed[0].Enabled {
		t.Fatalf("ListRunbooks = %+v", listed)
	}

	if err := s.SetRunbookEnabled(ctx, "rb-missing", true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SetRunbookEnabled missing: got %v, want ErrNotFound", err)
	}
}

func TestGuardrailStateRoundTripAndReload(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "guardrails.db")
	s := openTempStore(t, dbPath, "hub-1")

	empty, err := s.LoadGuardrailState(ctx)
	if err != nil {
		t.Fatalf("LoadGuardrailState empty: %v", err)
	}
	if empty.FleetKill != domain.KillSwitchClear {
		t.Fatalf("empty FleetKill = %q, want clear", empty.FleetKill)
	}

	failAt := time.Date(2026, 4, 5, 6, 0, 0, 0, time.UTC)
	openUntil := time.Date(2026, 4, 5, 6, 30, 0, 0, time.UTC)
	cooldownUntil := time.Date(2026, 4, 5, 7, 0, 0, 0, time.UTC)
	rollbackAt := time.Date(2026, 4, 5, 5, 50, 0, 0, time.UTC)
	updatedAt := time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC)
	snap := domain.GuardrailSnapshot{
		FleetKill: domain.KillSwitchFleet,
		PlaneKills: map[string]domain.KillSwitchState{
			string(domain.PlaneHost): domain.KillSwitchPlane,
		},
		TargetKills: map[string]domain.KillSwitchState{
			testTargetRef: domain.KillSwitchTarget,
		},
		Breakers: map[string]domain.BreakerSnapshot{
			testTargetRef: {
				State:     domain.BreakerOpen,
				Failures:  []time.Time{failAt},
				OpenUntil: openUntil,
			},
		},
		Cooldowns: map[string]domain.CooldownRecord{
			testTargetRef: {Until: cooldownUntil, RollbackCount: 2},
		},
		RunbookLocks: map[string]domain.RunbookLockRec{
			testRunbookID: {Consecutive: 2, Rollbacks: []time.Time{rollbackAt}, Locked: true},
		},
		TargetRunbooks: map[string]string{
			testTargetRef: testRunbookID,
		},
		UpdatedAt: updatedAt,
	}
	if err := s.SaveGuardrailState(ctx, snap); err != nil {
		t.Fatalf("SaveGuardrailState: %v", err)
	}
	loaded, err := s.LoadGuardrailState(ctx)
	if err != nil {
		t.Fatalf("LoadGuardrailState: %v", err)
	}
	assertGuardrailSnapshot(t, loaded, snap)

	if err := s.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
	s2 := openTempStore(t, dbPath, "hub-1")
	reloaded, err := s2.LoadGuardrailState(ctx)
	if err != nil {
		t.Fatalf("LoadGuardrailState after reopen: %v", err)
	}
	assertGuardrailSnapshot(t, reloaded, snap)
}

func sampleTicket(ticketID, incidentID string, expiresAt, createdAt time.Time) domain.ApprovalTicket {
	return domain.ApprovalTicket{
		TicketID:       ticketID,
		IncidentID:     incidentID,
		ProposalID:     "prop-1",
		RunbookID:      testRunbookID,
		RunbookVersion: "1.0.0",
		DryRunDigest:   testDigest,
		ActionKind:     domain.ActionRestartAllowlistedUnit,
		TargetRef:      testTargetRef,
		ParamsJSON:     `{"unit":"aegis-sample.service"}`,
		CreatedAt:      createdAt,
		ExpiresAt:      expiresAt,
	}
}

func seedIncident(t *testing.T, ctx context.Context, s *Store, incidentID, dedupKey string) domain.Incident {
	t.Helper()
	inc, created, err := s.CreateOrGetActiveByDedup(ctx,
		domain.Incident{
			IncidentID:       incidentID,
			DedupKey:         dedupKey,
			Plane:            domain.PlaneHost,
			PrimaryTargetRef: testTargetRef,
			AutonomyCeiling:  domain.AutonomyL2,
		},
		domain.IncidentEvent{
			Actor:       "ingest",
			EventType:   "signal_detected",
			PayloadJSON: `{"signal_id":"sig-restart-1"}`,
		},
	)
	if err != nil || !created {
		t.Fatalf("CreateOrGetActiveByDedup: created=%v err=%v", created, err)
	}
	return inc
}

func pragmaTableColumns(t *testing.T, db *sql.DB, table string) map[string]bool {
	t.Helper()
	rows, err := db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		t.Fatalf("PRAGMA table_info(%s): %v", table, err)
	}
	defer func() { _ = rows.Close() }()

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
			t.Fatalf("scan table_info(%s): %v", table, err)
		}
		cols[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate table_info(%s): %v", table, err)
	}
	return cols
}

func stepKeys(recs []domain.StepLedgerRecord) []string {
	out := make([]string, 0, len(recs))
	for _, rec := range recs {
		out = append(out, rec.StepKey)
	}
	return out
}

func assertGuardrailSnapshot(t *testing.T, got, want domain.GuardrailSnapshot) {
	t.Helper()
	if got.FleetKill != want.FleetKill {
		t.Fatalf("FleetKill = %q, want %q", got.FleetKill, want.FleetKill)
	}
	if got.PlaneKills[string(domain.PlaneHost)] != want.PlaneKills[string(domain.PlaneHost)] {
		t.Fatalf("PlaneKills = %#v, want %#v", got.PlaneKills, want.PlaneKills)
	}
	if got.TargetKills[testTargetRef] != want.TargetKills[testTargetRef] {
		t.Fatalf("TargetKills = %#v, want %#v", got.TargetKills, want.TargetKills)
	}
	gotBreaker := got.Breakers[testTargetRef]
	wantBreaker := want.Breakers[testTargetRef]
	if gotBreaker.State != wantBreaker.State || !gotBreaker.OpenUntil.Equal(wantBreaker.OpenUntil) {
		t.Fatalf("breaker = %+v, want %+v", gotBreaker, wantBreaker)
	}
	if len(gotBreaker.Failures) != 1 || !gotBreaker.Failures[0].Equal(wantBreaker.Failures[0]) {
		t.Fatalf("breaker failures = %v, want %v", gotBreaker.Failures, wantBreaker.Failures)
	}
	gotCooldown := got.Cooldowns[testTargetRef]
	wantCooldown := want.Cooldowns[testTargetRef]
	if !gotCooldown.Until.Equal(wantCooldown.Until) || gotCooldown.RollbackCount != wantCooldown.RollbackCount {
		t.Fatalf("cooldown = %+v, want %+v", gotCooldown, wantCooldown)
	}
	gotLock := got.RunbookLocks[testRunbookID]
	wantLock := want.RunbookLocks[testRunbookID]
	if gotLock.Consecutive != wantLock.Consecutive || gotLock.Locked != wantLock.Locked {
		t.Fatalf("runbook lock = %+v, want %+v", gotLock, wantLock)
	}
	if len(gotLock.Rollbacks) != 1 || !gotLock.Rollbacks[0].Equal(wantLock.Rollbacks[0]) {
		t.Fatalf("runbook lock rollbacks = %v, want %v", gotLock.Rollbacks, wantLock.Rollbacks)
	}
	if got.TargetRunbooks[testTargetRef] != want.TargetRunbooks[testTargetRef] {
		t.Fatalf("TargetRunbooks = %#v, want %#v", got.TargetRunbooks, want.TargetRunbooks)
	}
	if !got.UpdatedAt.Equal(want.UpdatedAt) {
		t.Fatalf("UpdatedAt = %s, want %s", got.UpdatedAt.UTC(), want.UpdatedAt.UTC())
	}
}

func TestFinishStepIfLeaseHeldSuccessAndIdempotent(t *testing.T) {
	ctx := context.Background()
	s := openTempStore(t, filepath.Join(t.TempDir(), "finish-lease-ok.db"), "hub-1")
	clock := newFakeClock(time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC))
	s.setClock(clock.Now)

	inc := seedIncident(t, ctx, s, testIncidentID, "host:linux-node-a:finish-ok")
	leaseKey, err := domain.LeaseKey(domain.PlaneHost, testTargetRef)
	if err != nil {
		t.Fatalf("LeaseKey: %v", err)
	}
	token, err := s.AcquireLease(ctx, domain.PlaneHost, testTargetRef, "worker-a", 30*time.Second)
	if err != nil {
		t.Fatalf("AcquireLease: %v", err)
	}

	step := domain.StepLedgerRecord{
		StepKey:      "step-live-ok",
		IncidentID:   inc.IncidentID,
		RunbookID:    testRunbookID,
		StepID:       "restart-unit",
		TargetRef:    testTargetRef,
		FencingToken: token,
		RequestHash:  testDigest,
		CreatedAt:    clock.Now(),
		UpdatedAt:    clock.Now(),
	}
	if inserted, err := s.CreateRunningStep(ctx, step); err != nil || !inserted {
		t.Fatalf("CreateRunningStep: inserted=%v err=%v", inserted, err)
	}

	clock.Advance(5 * time.Second)
	receipt := `{"step_key":"step-live-ok","succeeded":true}`
	if err := s.FinishStepIfLeaseHeld(ctx, step.StepKey, "succeeded", receipt, leaseKey, "worker-a", token); err != nil {
		t.Fatalf("FinishStepIfLeaseHeld: %v", err)
	}

	got, err := s.GetStep(ctx, step.StepKey)
	if err != nil {
		t.Fatalf("GetStep: %v", err)
	}
	if got.LedgerState != "succeeded" {
		t.Fatalf("LedgerState = %q, want succeeded", got.LedgerState)
	}
	if got.ReceiptJSON != receipt {
		t.Fatalf("ReceiptJSON = %q, want %q", got.ReceiptJSON, receipt)
	}
	if !got.UpdatedAt.Equal(clock.Now()) {
		t.Fatalf("UpdatedAt = %s, want %s", got.UpdatedAt.UTC(), clock.Now())
	}

	// Idempotent repeat while lease is still held succeeds without error.
	clock.Advance(5 * time.Second)
	if err := s.FinishStepIfLeaseHeld(ctx, step.StepKey, "succeeded", `{"other":true}`, leaseKey, "worker-a", token); err != nil {
		t.Fatalf("idempotent FinishStepIfLeaseHeld: %v", err)
	}
	got2, err := s.GetStep(ctx, step.StepKey)
	if err != nil {
		t.Fatalf("GetStep after idempotent call: %v", err)
	}
	if got2.LedgerState != "succeeded" || got2.ReceiptJSON != receipt {
		t.Fatalf("idempotent call mutated step: %+v", got2)
	}
}

func TestFinishStepIfLeaseHeldLeaseFailuresLeaveRunning(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC)
	leaseKey, err := domain.LeaseKey(domain.PlaneHost, testTargetRef)
	if err != nil {
		t.Fatalf("LeaseKey: %v", err)
	}

	newStep := func(t *testing.T, s *Store, clock *fakeClock, stepKey string, token int64) {
		t.Helper()
		inc := seedIncident(t, ctx, s, "inc-"+stepKey, "dedup-"+stepKey)
		inserted, err := s.CreateRunningStep(ctx, domain.StepLedgerRecord{
			StepKey:      stepKey,
			IncidentID:   inc.IncidentID,
			RunbookID:    testRunbookID,
			StepID:       "restart-unit",
			TargetRef:    testTargetRef,
			FencingToken: token,
			RequestHash:  testDigest,
			CreatedAt:    clock.Now(),
			UpdatedAt:    clock.Now(),
		})
		if err != nil || !inserted {
			t.Fatalf("CreateRunningStep(%s): inserted=%v err=%v", stepKey, inserted, err)
		}
	}

	assertStillRunning := func(t *testing.T, s *Store, stepKey string) {
		t.Helper()
		got, err := s.GetStep(ctx, stepKey)
		if err != nil {
			t.Fatalf("GetStep(%s): %v", stepKey, err)
		}
		if got.LedgerState != "running" {
			t.Fatalf("step %s ledger_state = %q, want running", stepKey, got.LedgerState)
		}
		if got.ReceiptJSON != "" {
			t.Fatalf("step %s receipt_json = %q, want empty", stepKey, got.ReceiptJSON)
		}
	}

	t.Run("released_or_missing_lease", func(t *testing.T) {
		s := openTempStore(t, filepath.Join(t.TempDir(), "released.db"), "hub-1")
		clock := newFakeClock(start)
		s.setClock(clock.Now)

		token, err := s.AcquireLease(ctx, domain.PlaneHost, testTargetRef, "worker-a", 30*time.Second)
		if err != nil {
			t.Fatalf("AcquireLease: %v", err)
		}
		newStep(t, s, clock, "step-released", token)

		if err := s.ReleaseLease(ctx, leaseKey, "worker-a", token); err != nil {
			t.Fatalf("ReleaseLease: %v", err)
		}
		err = s.FinishStepIfLeaseHeld(ctx, "step-released", "succeeded", `{"ok":true}`, leaseKey, "worker-a", token)
		if !errors.Is(err, ErrLeaseLost) {
			t.Fatalf("FinishStepIfLeaseHeld after release: got %v, want ErrLeaseLost", err)
		}
		assertStillRunning(t, s, "step-released")
	})

	t.Run("expired_lease_boundary_and_past", func(t *testing.T) {
		s := openTempStore(t, filepath.Join(t.TempDir(), "expired.db"), "hub-1")
		clock := newFakeClock(start)
		s.setClock(clock.Now)

		token, err := s.AcquireLease(ctx, domain.PlaneHost, testTargetRef, "worker-a", 30*time.Second)
		if err != nil {
			t.Fatalf("AcquireLease: %v", err)
		}
		newStep(t, s, clock, "step-expired", token)

		// Exact boundary: expires_at == now must fail.
		clock.Advance(30 * time.Second)
		err = s.FinishStepIfLeaseHeld(ctx, "step-expired", "succeeded", `{"ok":true}`, leaseKey, "worker-a", token)
		if !errors.Is(err, ErrLeaseLost) {
			t.Fatalf("FinishStepIfLeaseHeld at exact expiry: got %v, want ErrLeaseLost", err)
		}
		assertStillRunning(t, s, "step-expired")

		// Past boundary: expires_at < now must also fail.
		clock.Advance(5 * time.Second)
		err = s.FinishStepIfLeaseHeld(ctx, "step-expired", "succeeded", `{"ok":true}`, leaseKey, "worker-a", token)
		if !errors.Is(err, ErrLeaseLost) {
			t.Fatalf("FinishStepIfLeaseHeld past expiry: got %v, want ErrLeaseLost", err)
		}
		assertStillRunning(t, s, "step-expired")
	})

	t.Run("stolen_by_another_holder_and_token_incremented", func(t *testing.T) {
		s := openTempStore(t, filepath.Join(t.TempDir(), "stolen.db"), "hub-1")
		clock := newFakeClock(start)
		s.setClock(clock.Now)

		token1, err := s.AcquireLease(ctx, domain.PlaneHost, testTargetRef, "worker-a", 10*time.Second)
		if err != nil {
			t.Fatalf("AcquireLease worker-a: %v", err)
		}
		newStep(t, s, clock, "step-stolen", token1)

		clock.Advance(11 * time.Second)
		token2, err := s.AcquireLease(ctx, domain.PlaneHost, testTargetRef, "worker-b", 30*time.Second)
		if err != nil {
			t.Fatalf("AcquireLease worker-b: %v", err)
		}
		if token2 <= token1 {
			t.Fatalf("expected strictly monotonic token: token1=%d token2=%d", token1, token2)
		}

		// Old holder with old token fails.
		err = s.FinishStepIfLeaseHeld(ctx, "step-stolen", "succeeded", `{"ok":true}`, leaseKey, "worker-a", token1)
		if !errors.Is(err, ErrLeaseLost) {
			t.Fatalf("FinishStepIfLeaseHeld old holder/token: got %v, want ErrLeaseLost", err)
		}
		// Old holder even guessing new token fails.
		err = s.FinishStepIfLeaseHeld(ctx, "step-stolen", "succeeded", `{"ok":true}`, leaseKey, "worker-a", token2)
		if !errors.Is(err, ErrLeaseLost) {
			t.Fatalf("FinishStepIfLeaseHeld wrong holder: got %v, want ErrLeaseLost", err)
		}
		// Current holder with stale token fails.
		err = s.FinishStepIfLeaseHeld(ctx, "step-stolen", "succeeded", `{"ok":true}`, leaseKey, "worker-b", token1)
		if !errors.Is(err, ErrLeaseLost) {
			t.Fatalf("FinishStepIfLeaseHeld stale token: got %v, want ErrLeaseLost", err)
		}
		assertStillRunning(t, s, "step-stolen")
	})

	t.Run("writer_generation_mismatch", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "writer-gen.db")
		s1, err := Open(dbPath, "hub-1")
		if err != nil {
			t.Fatalf("Open s1: %v", err)
		}
		clock := newFakeClock(start)
		s1.setClock(clock.Now)

		token, err := s1.AcquireLease(ctx, domain.PlaneHost, testTargetRef, "worker-a", 5*time.Minute)
		if err != nil {
			_ = s1.Close()
			t.Fatalf("AcquireLease s1: %v", err)
		}
		newStep(t, s1, clock, "step-gen", token)
		gen1 := s1.WriterGeneration()
		if err := s1.Close(); err != nil {
			t.Fatalf("Close s1: %v", err)
		}

		// Reopening increments writer_generation while the lease row retains gen1 and is still unexpired.
		s2 := openTempStore(t, dbPath, "hub-1")
		s2.setClock(clock.Now)
		if s2.WriterGeneration() <= gen1 {
			t.Fatalf("expected writer generation bump: gen1=%d gen2=%d", gen1, s2.WriterGeneration())
		}

		err = s2.FinishStepIfLeaseHeld(ctx, "step-gen", "succeeded", `{"ok":true}`, leaseKey, "worker-a", token)
		if !errors.Is(err, ErrLeaseLost) {
			t.Fatalf("FinishStepIfLeaseHeld writer_generation mismatch: got %v, want ErrLeaseLost", err)
		}
		assertStillRunning(t, s2, "step-gen")
	})
}

func TestFinishStepIfLeaseHeldStepStateRejections(t *testing.T) {
	ctx := context.Background()
	s := openTempStore(t, filepath.Join(t.TempDir(), "finish-lease-states.db"), "hub-1")
	clock := newFakeClock(time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC))
	s.setClock(clock.Now)

	inc := seedIncident(t, ctx, s, testIncidentID, "host:linux-node-a:states")
	leaseKey, err := domain.LeaseKey(domain.PlaneHost, testTargetRef)
	if err != nil {
		t.Fatalf("LeaseKey: %v", err)
	}
	token, err := s.AcquireLease(ctx, domain.PlaneHost, testTargetRef, "worker-a", time.Minute)
	if err != nil {
		t.Fatalf("AcquireLease: %v", err)
	}

	createStep := func(stepKey string) {
		t.Helper()
		inserted, err := s.CreateRunningStep(ctx, domain.StepLedgerRecord{
			StepKey:      stepKey,
			IncidentID:   inc.IncidentID,
			RunbookID:    testRunbookID,
			StepID:       stepKey,
			TargetRef:    testTargetRef,
			FencingToken: token,
			RequestHash:  testDigest,
			CreatedAt:    clock.Now(),
			UpdatedAt:    clock.Now(),
		})
		if err != nil || !inserted {
			t.Fatalf("CreateRunningStep(%s): inserted=%v err=%v", stepKey, inserted, err)
		}
	}

	// Ambiguous step must NOT be upgraded to succeeded via live lease settlement.
	createStep("step-ambiguous")
	if err := s.FinishStep(ctx, "step-ambiguous", "ambiguous", `{"reason":"interrupted"}`); err != nil {
		t.Fatalf("FinishStep ambiguous: %v", err)
	}
	if err := s.FinishStepIfLeaseHeld(ctx, "step-ambiguous", "succeeded", `{"ok":true}`, leaseKey, "worker-a", token); err == nil {
		t.Fatalf("FinishStepIfLeaseHeld must reject ambiguous -> succeeded")
	} else if errors.Is(err, ErrLeaseLost) {
		t.Fatalf("expected state transition error, not ErrLeaseLost: %v", err)
	}
	got, err := s.GetStep(ctx, "step-ambiguous")
	if err != nil {
		t.Fatalf("GetStep step-ambiguous: %v", err)
	}
	if got.LedgerState != "ambiguous" || got.ReceiptJSON != `{"reason":"interrupted"}` {
		t.Fatalf("ambiguous step was mutated: %+v", got)
	}

	// Failed step must NOT transition to succeeded.
	createStep("step-failed")
	if err := s.FinishStep(ctx, "step-failed", "failed", `{"reason":"boom"}`); err != nil {
		t.Fatalf("FinishStep failed: %v", err)
	}
	if err := s.FinishStepIfLeaseHeld(ctx, "step-failed", "succeeded", `{"ok":true}`, leaseKey, "worker-a", token); err == nil {
		t.Fatalf("FinishStepIfLeaseHeld must reject failed -> succeeded")
	}
	got, err = s.GetStep(ctx, "step-failed")
	if err != nil {
		t.Fatalf("GetStep step-failed: %v", err)
	}
	if got.LedgerState != "failed" {
		t.Fatalf("failed step was mutated: %+v", got)
	}

	// Skipped step must NOT transition to succeeded.
	createStep("step-skipped")
	if err := s.FinishStep(ctx, "step-skipped", "skipped", `{"reason":"noop"}`); err != nil {
		t.Fatalf("FinishStep skipped: %v", err)
	}
	if err := s.FinishStepIfLeaseHeld(ctx, "step-skipped", "succeeded", `{"ok":true}`, leaseKey, "worker-a", token); err == nil {
		t.Fatalf("FinishStepIfLeaseHeld must reject skipped -> succeeded")
	}
	got, err = s.GetStep(ctx, "step-skipped")
	if err != nil {
		t.Fatalf("GetStep step-skipped: %v", err)
	}
	if got.LedgerState != "skipped" {
		t.Fatalf("skipped step was mutated: %+v", got)
	}

	// Succeeded step cannot regress to failed.
	createStep("step-succeeded")
	if err := s.FinishStepIfLeaseHeld(ctx, "step-succeeded", "succeeded", `{"ok":true}`, leaseKey, "worker-a", token); err != nil {
		t.Fatalf("FinishStepIfLeaseHeld succeeded: %v", err)
	}
	if err := s.FinishStepIfLeaseHeld(ctx, "step-succeeded", "failed", `{"ok":false}`, leaseKey, "worker-a", token); !errors.Is(err, ErrStepAlreadySucceeded) {
		t.Fatalf("FinishStepIfLeaseHeld succeeded -> failed: got %v, want ErrStepAlreadySucceeded", err)
	}

	// Missing step returns ErrNotFound.
	if err := s.FinishStepIfLeaseHeld(ctx, "step-missing", "succeeded", `{"ok":true}`, leaseKey, "worker-a", token); !errors.Is(err, ErrNotFound) {
		t.Fatalf("FinishStepIfLeaseHeld missing step: got %v, want ErrNotFound", err)
	}

	// Invalid arguments fail fast.
	if err := s.FinishStepIfLeaseHeld(ctx, "", "succeeded", `{}`, leaseKey, "worker-a", token); err == nil {
		t.Fatalf("empty stepKey should fail")
	}
	if err := s.FinishStepIfLeaseHeld(ctx, "step-succeeded", "running", `{}`, leaseKey, "worker-a", token); err == nil {
		t.Fatalf("non-terminal ledgerState should fail")
	}
	if err := s.FinishStepIfLeaseHeld(ctx, "step-succeeded", "succeeded", `{}`, "", "worker-a", token); err == nil {
		t.Fatalf("empty leaseKey should fail")
	}
	if err := s.FinishStepIfLeaseHeld(ctx, "step-succeeded", "succeeded", `{}`, leaseKey, "", token); err == nil {
		t.Fatalf("empty holder should fail")
	}
	if err := s.FinishStepIfLeaseHeld(ctx, "step-succeeded", "succeeded", `{}`, leaseKey, "worker-a", 0); err == nil {
		t.Fatalf("non-positive fencingToken should fail")
	}
}

func TestApprovalTicketRunbookDigestRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := openTempStore(t, filepath.Join(t.TempDir(), "tickets-digest.db"), "hub-1")
	start := time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC)
	clock := newFakeClock(start)
	s.setClock(clock.Now)

	const runbookDigest1 = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	const runbookDigest2 = "sha256:2222222222222222222222222222222222222222222222222222222222222222"

	// Backward compatibility: empty RunbookDigest is permitted at the Store layer.
	legacyStyle := sampleTicket("ticket-empty-digest", testIncidentID, start.Add(20*time.Minute), start)
	legacyStyle.RunbookDigest = ""
	createdLegacy, err := s.CreateApprovalTicket(ctx, legacyStyle)
	if err != nil {
		t.Fatalf("CreateApprovalTicket empty RunbookDigest: %v", err)
	}
	if createdLegacy.RunbookDigest != "" {
		t.Fatalf("created empty RunbookDigest = %q, want empty", createdLegacy.RunbookDigest)
	}

	t1 := sampleTicket("ticket-digest-1", testIncidentID, start.Add(30*time.Minute), start.Add(time.Minute))
	t1.RunbookDigest = runbookDigest1
	created1, err := s.CreateApprovalTicket(ctx, t1)
	if err != nil {
		t.Fatalf("CreateApprovalTicket t1: %v", err)
	}
	if created1.RunbookDigest != runbookDigest1 {
		t.Fatalf("created1.RunbookDigest = %q, want %q", created1.RunbookDigest, runbookDigest1)
	}

	t2 := sampleTicket("ticket-digest-2", testIncidentID, start.Add(40*time.Minute), start.Add(2*time.Minute))
	t2.RunbookDigest = runbookDigest2
	if _, err := s.CreateApprovalTicket(ctx, t2); err != nil {
		t.Fatalf("CreateApprovalTicket t2: %v", err)
	}

	got1, err := s.GetApprovalTicket(ctx, "ticket-digest-1")
	if err != nil {
		t.Fatalf("GetApprovalTicket t1: %v", err)
	}
	if got1.RunbookDigest != runbookDigest1 {
		t.Fatalf("GetApprovalTicket RunbookDigest = %q, want %q", got1.RunbookDigest, runbookDigest1)
	}

	latest, err := s.GetLatestApprovalTicket(ctx, testIncidentID)
	if err != nil {
		t.Fatalf("GetLatestApprovalTicket: %v", err)
	}
	if latest.TicketID != "ticket-digest-2" || latest.RunbookDigest != runbookDigest2 {
		t.Fatalf("GetLatestApprovalTicket = (%q, %q), want (ticket-digest-2, %q)", latest.TicketID, latest.RunbookDigest, runbookDigest2)
	}

	open, err := s.ListOpenApprovalTickets(ctx)
	if err != nil {
		t.Fatalf("ListOpenApprovalTickets: %v", err)
	}
	if len(open) != 3 {
		t.Fatalf("ListOpenApprovalTickets count = %d, want 3", len(open))
	}
	wantDigests := map[string]string{
		"ticket-empty-digest": "",
		"ticket-digest-1":     runbookDigest1,
		"ticket-digest-2":     runbookDigest2,
	}
	for _, item := range open {
		want, ok := wantDigests[item.TicketID]
		if !ok {
			t.Fatalf("unexpected open ticket %q", item.TicketID)
		}
		if item.RunbookDigest != want {
			t.Fatalf("ListOpenApprovalTickets[%s].RunbookDigest = %q, want %q", item.TicketID, item.RunbookDigest, want)
		}
	}

	decided, err := s.DecideApprovalTicket(ctx, "ticket-digest-1", "approved", "operator-a", "looks good")
	if err != nil {
		t.Fatalf("DecideApprovalTicket: %v", err)
	}
	if decided.RunbookDigest != runbookDigest1 {
		t.Fatalf("DecideApprovalTicket RunbookDigest = %q, want %q", decided.RunbookDigest, runbookDigest1)
	}
}

func TestMigratePreExistingV2ApprovalTicketsAddsRunbookDigest(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "pre-existing-v2.db")
	createdAt := time.Date(2026, 3, 4, 5, 0, 0, 0, time.UTC)
	expiresAt := time.Date(2026, 3, 4, 6, 0, 0, 0, time.UTC)

	// Build a pre-existing v2 SQLite DB whose approval_tickets table predates runbook_digest.
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw v2 sqlite: %v", err)
	}
	for _, stmt := range phase0V1DDL {
		if _, err := raw.ExecContext(ctx, stmt); err != nil {
			_ = raw.Close()
			t.Fatalf("apply base ddl: %v", err)
		}
	}
	legacyV2Statements := []string{
		`DROP TABLE approval_tickets;`,
		`CREATE TABLE approval_tickets (
  ticket_id TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL,
  proposal_id TEXT NOT NULL DEFAULT '',
  runbook_id TEXT NOT NULL DEFAULT '',
  runbook_version TEXT NOT NULL DEFAULT '',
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
		`DROP TABLE runbook_registry;`,
		runbookRegistryV2DDL,
		guardrailStateDDL,
	}
	for _, stmt := range legacyV2Statements {
		if _, err := raw.ExecContext(ctx, stmt); err != nil {
			_ = raw.Close()
			t.Fatalf("apply legacy v2 ddl: %v\nstmt=%s", err, stmt)
		}
	}
	if _, err := raw.ExecContext(ctx,
		`INSERT INTO schema_meta (id, schema_version, writer_generation, last_fencing_token, hub_id, updated_at)
		 VALUES (1, 2, 3, 0, 'hub-v2', ?)`,
		formatTime(createdAt),
	); err != nil {
		_ = raw.Close()
		t.Fatalf("insert v2 schema_meta: %v", err)
	}
	if _, err := raw.ExecContext(ctx,
		`INSERT INTO approval_tickets (
			ticket_id, incident_id, proposal_id, runbook_id, runbook_version,
			dry_run_digest, action_kind, target_ref, params_json, created_at, expires_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"ticket-legacy-v2",
		testIncidentID,
		"prop-legacy",
		testRunbookID,
		"1.0.0",
		testDigest,
		string(domain.ActionRestartAllowlistedUnit),
		testTargetRef,
		`{"unit":"aegis-sample.service"}`,
		formatTime(createdAt),
		formatTime(expiresAt),
	); err != nil {
		_ = raw.Close()
		t.Fatalf("insert legacy v2 ticket: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw v2 sqlite: %v", err)
	}

	s1, err := Open(dbPath, "hub-v2")
	if err != nil {
		t.Fatalf("Open pre-existing v2 db: %v", err)
	}
	ticketCols := pragmaTableColumns(t, s1.db, "approval_tickets")
	if !ticketCols["runbook_digest"] {
		_ = s1.Close()
		t.Fatalf("approval_tickets missing runbook_digest after Open() migration")
	}

	legacy, err := s1.GetApprovalTicket(ctx, "ticket-legacy-v2")
	if err != nil {
		_ = s1.Close()
		t.Fatalf("GetApprovalTicket legacy v2 row: %v", err)
	}
	if legacy.RunbookDigest != "" {
		_ = s1.Close()
		t.Fatalf("legacy row RunbookDigest = %q, want empty", legacy.RunbookDigest)
	}
	if legacy.ProposalID != "prop-legacy" || legacy.DryRunDigest != testDigest {
		_ = s1.Close()
		t.Fatalf("legacy row fields corrupted: %+v", legacy)
	}

	const newRunbookDigest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	newTicket := sampleTicket("ticket-new-v2", testIncidentID, expiresAt.Add(time.Hour), createdAt.Add(time.Minute))
	newTicket.RunbookDigest = newRunbookDigest
	if _, err := s1.CreateApprovalTicket(ctx, newTicket); err != nil {
		_ = s1.Close()
		t.Fatalf("CreateApprovalTicket after v2 column migration: %v", err)
	}
	if err := s1.Close(); err != nil {
		t.Fatalf("close s1: %v", err)
	}

	// Reopening must be idempotent and preserve both legacy and new rows.
	s2, err := Open(dbPath, "hub-v2")
	if err != nil {
		t.Fatalf("reopen migrated v2 db: %v", err)
	}
	defer func() { _ = s2.Close() }()

	gotLegacy, err := s2.GetApprovalTicket(ctx, "ticket-legacy-v2")
	if err != nil {
		t.Fatalf("GetApprovalTicket legacy after reopen: %v", err)
	}
	if gotLegacy.RunbookDigest != "" {
		t.Fatalf("reopened legacy RunbookDigest = %q, want empty", gotLegacy.RunbookDigest)
	}

	gotNew, err := s2.GetApprovalTicket(ctx, "ticket-new-v2")
	if err != nil {
		t.Fatalf("GetApprovalTicket new after reopen: %v", err)
	}
	if gotNew.RunbookDigest != newRunbookDigest {
		t.Fatalf("reopened new RunbookDigest = %q, want %q", gotNew.RunbookDigest, newRunbookDigest)
	}

	latest, err := s2.GetLatestApprovalTicket(ctx, testIncidentID)
	if err != nil {
		t.Fatalf("GetLatestApprovalTicket after reopen: %v", err)
	}
	if latest.TicketID != "ticket-new-v2" || latest.RunbookDigest != newRunbookDigest {
		t.Fatalf("reopened latest = (%q, %q), want (ticket-new-v2, %q)", latest.TicketID, latest.RunbookDigest, newRunbookDigest)
	}
}
