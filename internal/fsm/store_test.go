package fsm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{now: start.UTC()}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	return c.now
}

func floatPtr(v float64) *float64 {
	return &v
}

func openTempStore(t *testing.T, dbPath, hubID string) *Store {
	t.Helper()
	s, err := Open(dbPath, hubID)
	if err != nil {
		t.Fatalf("Open(%q, %q) failed: %v", dbPath, hubID, err)
	}
	t.Cleanup(func() {
		_ = s.Close()
	})
	return s
}

func walkTransitions(t *testing.T, ctx context.Context, s *Store, incidentID string, states ...domain.IncidentState) domain.Incident {
	t.Helper()
	var inc domain.Incident
	var err error
	for _, st := range states {
		inc, err = s.Transition(ctx, incidentID, st, "test-driver", "", "", nil, "", map[string]string{"step": string(st)})
		if err != nil {
			t.Fatalf("Transition(%s -> %s) failed: %v", incidentID, st, err)
		}
	}
	return inc
}

func TestOpenPragmasSchemaAndWriterGeneration(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "aegisfleet.db")

	s1, err := Open(dbPath, "hub-alpha")
	if err != nil {
		t.Fatalf("first Open failed: %v", err)
	}
	defer func() { _ = s1.Close() }()

	if s1.HubID() != "hub-alpha" {
		t.Fatalf("expected HubID hub-alpha, got %q", s1.HubID())
	}
	if s1.DBPath() != dbPath {
		t.Fatalf("expected DBPath %q, got %q", dbPath, s1.DBPath())
	}
	if err := s1.Ping(ctx); err != nil {
		t.Fatalf("Ping failed: %v", err)
	}

	var journalMode string
	if err := s1.db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&journalMode); err != nil {
		t.Fatalf("query PRAGMA journal_mode: %v", err)
	}
	if strings.ToLower(journalMode) != "wal" {
		t.Fatalf("expected PRAGMA journal_mode=wal, got %q", journalMode)
	}

	var synchronous int
	if err := s1.db.QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&synchronous); err != nil {
		t.Fatalf("query PRAGMA synchronous: %v", err)
	}
	if synchronous != 2 {
		t.Fatalf("expected PRAGMA synchronous=2 (FULL), got %d", synchronous)
	}

	var busyTimeout int
	if err := s1.db.QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&busyTimeout); err != nil {
		t.Fatalf("query PRAGMA busy_timeout: %v", err)
	}
	if busyTimeout != 5000 {
		t.Fatalf("expected PRAGMA busy_timeout=5000, got %d", busyTimeout)
	}

	var foreignKeys int
	if err := s1.db.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&foreignKeys); err != nil {
		t.Fatalf("query PRAGMA foreign_keys: %v", err)
	}
	if foreignKeys != 1 {
		t.Fatalf("expected PRAGMA foreign_keys=1, got %d", foreignKeys)
	}

	var recursiveTriggers int
	if err := s1.db.QueryRowContext(ctx, `PRAGMA recursive_triggers`).Scan(&recursiveTriggers); err != nil {
		t.Fatalf("query PRAGMA recursive_triggers: %v", err)
	}
	if recursiveTriggers != 1 {
		t.Fatalf("expected PRAGMA recursive_triggers=1, got %d", recursiveTriggers)
	}

	// Verify pooled connections beyond the first also receive PRAGMA recursive_triggers=ON via DSN.
	conn1, err := s1.db.Conn(ctx)
	if err != nil {
		t.Fatalf("acquire pool conn1: %v", err)
	}
	defer func() { _ = conn1.Close() }()
	conn2, err := s1.db.Conn(ctx)
	if err != nil {
		t.Fatalf("acquire pool conn2: %v", err)
	}
	defer func() { _ = conn2.Close() }()
	var pooledRecursiveTriggers int
	if err := conn2.QueryRowContext(ctx, `PRAGMA recursive_triggers`).Scan(&pooledRecursiveTriggers); err != nil {
		t.Fatalf("query PRAGMA recursive_triggers on conn2: %v", err)
	}
	if pooledRecursiveTriggers != 1 {
		t.Fatalf("expected PRAGMA recursive_triggers=1 on pooled conn2, got %d", pooledRecursiveTriggers)
	}
	if err := conn2.Close(); err != nil {
		t.Fatalf("close conn2: %v", err)
	}
	if err := conn1.Close(); err != nil {
		t.Fatalf("close conn1: %v", err)
	}

	rows, err := s1.db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		t.Fatalf("query sqlite_master: %v", err)
	}
	tables := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			t.Fatalf("scan table name: %v", err)
		}
		tables[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		t.Fatalf("iterate sqlite_master: %v", err)
	}
	_ = rows.Close()

	requiredTables := []string{
		"schema_meta",
		"incidents",
		"incident_events",
		"leases",
		"step_ledger",
		"evidence_snapshots",
		"resource_nodes",
		"resource_edges",
		"change_index",
		"runbook_registry",
		"approval_tickets",
		"dispatch_outbox",
	}
	for _, tbl := range requiredTables {
		if !tables[tbl] {
			t.Fatalf("expected required table %q to exist in sqlite_master", tbl)
		}
	}

	if got := s1.WriterGeneration(); got != 1 {
		t.Fatalf("expected WriterGeneration=1 on first open, got %d", got)
	}
	if err := s1.Close(); err != nil {
		t.Fatalf("close s1: %v", err)
	}
	if err := s1.Ping(ctx); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("expected ErrStoreClosed after Close, got %v", err)
	}

	s2, err := Open(dbPath, "hub-alpha")
	if err != nil {
		t.Fatalf("second Open failed: %v", err)
	}
	if got := s2.WriterGeneration(); got != 2 {
		_ = s2.Close()
		t.Fatalf("expected WriterGeneration=2 on second open, got %d", got)
	}
	if err := s2.Close(); err != nil {
		t.Fatalf("close s2: %v", err)
	}

	s3, err := Open(dbPath, "hub-beta")
	if err != nil {
		t.Fatalf("third Open with different hubID failed: %v", err)
	}
	defer func() { _ = s3.Close() }()
	if got := s3.WriterGeneration(); got != 3 {
		t.Fatalf("expected WriterGeneration=3 on third open, got %d", got)
	}
	if s3.HubID() != "hub-beta" {
		t.Fatalf("expected HubID hub-beta, got %q", s3.HubID())
	}

	memStore, err := Open(":memory:", "hub-mem")
	if err != nil {
		t.Fatalf("Open(:memory:) failed: %v", err)
	}
	defer func() { _ = memStore.Close() }()
	if memStore.WriterGeneration() != 1 {
		t.Fatalf("expected in-memory WriterGeneration=1, got %d", memStore.WriterGeneration())
	}
	if err := memStore.Ping(ctx); err != nil {
		t.Fatalf("in-memory Ping failed: %v", err)
	}
	var memRecursiveTriggers int
	if err := memStore.db.QueryRowContext(ctx, `PRAGMA recursive_triggers`).Scan(&memRecursiveTriggers); err != nil {
		t.Fatalf("query in-memory PRAGMA recursive_triggers: %v", err)
	}
	if memRecursiveTriggers != 1 {
		t.Fatalf("expected in-memory PRAGMA recursive_triggers=1, got %d", memRecursiveTriggers)
	}

	rawMemDB, err := OpenMemory()
	if err != nil {
		t.Fatalf("OpenMemory() failed: %v", err)
	}
	defer func() { _ = rawMemDB.Close() }()
	if err := rawMemDB.PingContext(ctx); err != nil {
		t.Fatalf("OpenMemory Ping failed: %v", err)
	}

	id1 := NewID("inc")
	id2 := NewID("inc")
	if !strings.HasPrefix(id1, "inc-") || len(id1) <= len("inc-") {
		t.Fatalf("unexpected NewID format: %q", id1)
	}
	if id1 == id2 {
		t.Fatalf("expected distinct IDs from NewID, got %q twice", id1)
	}
}

func TestExclusiveProcessFileLock(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "exclusive.db")

	s1, err := Open(dbPath, "hub-1")
	if err != nil {
		t.Fatalf("Open hub-1 failed: %v", err)
	}
	defer func() { _ = s1.Close() }()

	lockPath := dbPath + ".lock"
	if _, err := os.Stat(lockPath); err != nil {
		t.Fatalf("expected lock file %q to exist: %v", lockPath, err)
	}

	s2, err := Open(dbPath, "hub-2")
	if err == nil {
		_ = s2.Close()
		t.Fatalf("expected second Open while hub-1 holds lock to fail with ErrLockHeld")
	}
	if !errors.Is(err, ErrLockHeld) {
		t.Fatalf("expected errors.Is(err, ErrLockHeld), got: %v", err)
	}
	if s2 != nil {
		t.Fatalf("expected nil store on lock conflict")
	}

	if err := s1.Close(); err != nil {
		t.Fatalf("close hub-1: %v", err)
	}

	s3, err := Open(dbPath, "hub-2")
	if err != nil {
		t.Fatalf("Open hub-2 after hub-1 close failed: %v", err)
	}
	defer func() { _ = s3.Close() }()

	if s3.WriterGeneration() != 2 {
		t.Fatalf("expected WriterGeneration=2 after handoff, got %d", s3.WriterGeneration())
	}
	if s3.HubID() != "hub-2" {
		t.Fatalf("expected HubID hub-2, got %q", s3.HubID())
	}
}

func TestExclusiveProcessFileLockSymlinkAliases(t *testing.T) {
	t.Run("existing_file_symlink_alias", func(t *testing.T) {
		root := t.TempDir()
		realDir := filepath.Join(root, "real")
		aliasDir := filepath.Join(root, "alias")
		if err := os.MkdirAll(realDir, 0o755); err != nil {
			t.Fatalf("mkdir realDir: %v", err)
		}
		if err := os.MkdirAll(aliasDir, 0o755); err != nil {
			t.Fatalf("mkdir aliasDir: %v", err)
		}

		realPath := filepath.Join(realDir, "aegis.db")
		aliasPath := filepath.Join(aliasDir, "alias.db")

		s1, err := Open(realPath, "hub-real")
		if err != nil {
			t.Fatalf("Open realPath failed: %v", err)
		}
		defer func() { _ = s1.Close() }()

		if err := os.Symlink(realPath, aliasPath); err != nil {
			t.Fatalf("symlink aliasPath -> realPath: %v", err)
		}

		if s2, err := Open(aliasPath, "hub-alias"); err == nil {
			_ = s2.Close()
			t.Fatalf("expected Open via symlink alias while realPath holds lock to fail with ErrLockHeld")
		} else if !errors.Is(err, ErrLockHeld) {
			t.Fatalf("expected ErrLockHeld via symlink alias, got: %v", err)
		}

		if err := s1.Close(); err != nil {
			t.Fatalf("close hub-real: %v", err)
		}

		// Reopen via symlink alias, then verify realPath is locked out.
		s2, err := Open(aliasPath, "hub-alias")
		if err != nil {
			t.Fatalf("Open aliasPath after close failed: %v", err)
		}
		defer func() { _ = s2.Close() }()
		if s2.WriterGeneration() != 2 {
			t.Fatalf("expected WriterGeneration=2 across symlink handoff, got %d", s2.WriterGeneration())
		}

		if s3, err := Open(realPath, "hub-real-2"); err == nil {
			_ = s3.Close()
			t.Fatalf("expected Open via realPath while symlink alias holds lock to fail with ErrLockHeld")
		} else if !errors.Is(err, ErrLockHeld) {
			t.Fatalf("expected ErrLockHeld via realPath, got: %v", err)
		}
	})

	t.Run("symlink_parent_dir_before_file_exists", func(t *testing.T) {
		root := t.TempDir()
		realDir := filepath.Join(root, "real-dir")
		linkDir := filepath.Join(root, "link-dir")
		if err := os.MkdirAll(realDir, 0o755); err != nil {
			t.Fatalf("mkdir realDir: %v", err)
		}
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatalf("symlink linkDir -> realDir: %v", err)
		}

		linkPath := filepath.Join(linkDir, "fresh.db")
		realPath := filepath.Join(realDir, "fresh.db")

		s1, err := Open(linkPath, "hub-linkdir")
		if err != nil {
			t.Fatalf("Open via symlink parent dir failed: %v", err)
		}
		defer func() { _ = s1.Close() }()

		if s2, err := Open(realPath, "hub-realdir"); err == nil {
			_ = s2.Close()
			t.Fatalf("expected Open via real dir while symlink dir holds lock to fail with ErrLockHeld")
		} else if !errors.Is(err, ErrLockHeld) {
			t.Fatalf("expected ErrLockHeld via real dir, got: %v", err)
		}
	})

	t.Run("dangling_leaf_symlink_before_target_exists", func(t *testing.T) {
		root := t.TempDir()
		realDir := filepath.Join(root, "real")
		aliasDir := filepath.Join(root, "alias")
		if err := os.MkdirAll(realDir, 0o755); err != nil {
			t.Fatalf("mkdir realDir: %v", err)
		}
		if err := os.MkdirAll(aliasDir, 0o755); err != nil {
			t.Fatalf("mkdir aliasDir: %v", err)
		}

		realPath := filepath.Join(realDir, "deferred.db")
		danglingPath := filepath.Join(aliasDir, "dangling.db")
		if err := os.Symlink(realPath, danglingPath); err != nil {
			t.Fatalf("create dangling symlink: %v", err)
		}

		s1, err := Open(danglingPath, "hub-dangling")
		if err != nil {
			t.Fatalf("Open via dangling symlink failed: %v", err)
		}
		defer func() { _ = s1.Close() }()

		if s2, err := Open(realPath, "hub-real"); err == nil {
			_ = s2.Close()
			t.Fatalf("expected Open via target path while dangling symlink holds lock to fail with ErrLockHeld")
		} else if !errors.Is(err, ErrLockHeld) {
			t.Fatalf("expected ErrLockHeld via target path, got: %v", err)
		}
	})

	t.Run("nested_missing_dirs_under_symlink_ancestor_and_relative_symlink", func(t *testing.T) {
		root := t.TempDir()
		realDir := filepath.Join(root, "real-root")
		linkDir := filepath.Join(root, "link-root")
		if err := os.MkdirAll(realDir, 0o755); err != nil {
			t.Fatalf("mkdir realDir: %v", err)
		}
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatalf("symlink linkDir -> realDir: %v", err)
		}

		linkNested := filepath.Join(linkDir, "sub1", "sub2", "nested.db")
		realNested := filepath.Join(realDir, "sub1", "sub2", "nested.db")

		s1, err := Open(linkNested, "hub-nested")
		if err != nil {
			t.Fatalf("Open nested under symlink failed: %v", err)
		}
		defer func() { _ = s1.Close() }()

		if s2, err := Open(realNested, "hub-nested-real"); err == nil {
			_ = s2.Close()
			t.Fatalf("expected ErrLockHeld for nested path under real ancestor")
		} else if !errors.Is(err, ErrLockHeld) {
			t.Fatalf("expected ErrLockHeld, got: %v", err)
		}

		// Relative symlink inside a symlinked parent directory.
		relOriginDir := filepath.Join(root, "a", "b")
		relTargetDir := filepath.Join(root, "target")
		if err := os.MkdirAll(relOriginDir, 0o755); err != nil {
			t.Fatalf("mkdir relOriginDir: %v", err)
		}
		if err := os.MkdirAll(relTargetDir, 0o755); err != nil {
			t.Fatalf("mkdir relTargetDir: %v", err)
		}
		shortcutDir := filepath.Join(root, "shortcut")
		if err := os.Symlink(relOriginDir, shortcutDir); err != nil {
			t.Fatalf("symlink shortcutDir: %v", err)
		}
		relSymlink := filepath.Join(relOriginDir, "rel.db")
		if err := os.Symlink(filepath.Join("..", "..", "target", "shared.db"), relSymlink); err != nil {
			t.Fatalf("create relative symlink: %v", err)
		}

		s3, err := Open(filepath.Join(shortcutDir, "rel.db"), "hub-rel")
		if err != nil {
			t.Fatalf("Open via shortcut relative symlink failed: %v", err)
		}
		defer func() { _ = s3.Close() }()

		if s4, err := Open(filepath.Join(relTargetDir, "shared.db"), "hub-target"); err == nil {
			_ = s4.Close()
			t.Fatalf("expected ErrLockHeld when opening relative symlink target directly")
		} else if !errors.Is(err, ErrLockHeld) {
			t.Fatalf("expected ErrLockHeld for relative symlink target, got: %v", err)
		}
	})

	t.Run("dangling_intermediate_dir_symlink_and_relative_file_uri", func(t *testing.T) {
		root := t.TempDir()
		missingRealDir := filepath.Join(root, "future-real-dir")
		danglingDirLink := filepath.Join(root, "dangling-dir-link")
		if err := os.Symlink(missingRealDir, danglingDirLink); err != nil {
			t.Fatalf("create dangling dir symlink: %v", err)
		}

		s1, err := Open(filepath.Join(danglingDirLink, "sub.db"), "hub-dangling-dir")
		if err != nil {
			t.Fatalf("Open through dangling intermediate dir symlink failed: %v", err)
		}
		defer func() { _ = s1.Close() }()

		if s2, err := Open(filepath.Join(missingRealDir, "sub.db"), "hub-real-dir"); err == nil {
			_ = s2.Close()
			t.Fatalf("expected ErrLockHeld against materialized target of dangling dir symlink")
		} else if !errors.Is(err, ErrLockHeld) {
			t.Fatalf("expected ErrLockHeld, got: %v", err)
		}

		// Relative file: URI shares the same canonical .lock as the plain path.
		cwd, err := os.Getwd()
		if err != nil {
			t.Fatalf("getwd: %v", err)
		}
		relDir := t.TempDir()
		if err := os.Chdir(relDir); err != nil {
			t.Fatalf("chdir %s: %v", relDir, err)
		}
		t.Cleanup(func() { _ = os.Chdir(cwd) })

		s3, err := Open("file:uri_shared.db?cache=shared", "hub-uri")
		if err != nil {
			t.Fatalf("Open relative file: URI failed: %v", err)
		}
		defer func() { _ = s3.Close() }()

		if s4, err := Open(filepath.Join(relDir, "uri_shared.db"), "hub-plain"); err == nil {
			_ = s4.Close()
			t.Fatalf("expected ErrLockHeld between relative file: URI and plain path")
		} else if !errors.Is(err, ErrLockHeld) {
			t.Fatalf("expected ErrLockHeld for relative file: URI vs plain path, got: %v", err)
		}
	})
}

func TestAppendOnlyEventTriggers(t *testing.T) {
	ctx := context.Background()
	s := openTempStore(t, filepath.Join(t.TempDir(), "append_only.db"), "hub-1")

	inc, created, err := s.CreateOrGetActiveByDedup(ctx,
		domain.Incident{
			DedupKey:         "host:linux-node-a:oom",
			Plane:            domain.PlaneHost,
			PrimaryTargetRef: "host:linux-node-a",
			AutonomyCeiling:  domain.AutonomyL1,
		},
		domain.IncidentEvent{
			Actor:       "ingest",
			EventType:   "signal_detected",
			PayloadJSON: `{"signal_id":"sig-oom-1"}`,
		},
	)
	if err != nil || !created {
		t.Fatalf("CreateOrGetActiveByDedup failed: created=%v err=%v", created, err)
	}

	before, err := s.ListEvents(ctx, inc.IncidentID)
	if err != nil {
		t.Fatalf("ListEvents before tamper: %v", err)
	}
	if len(before) != 1 {
		t.Fatalf("expected 1 opening event, got %d", len(before))
	}

	if _, err := s.db.ExecContext(ctx, `UPDATE incident_events SET actor = 'tampered' WHERE incident_id = ?`, inc.IncidentID); err == nil {
		t.Fatalf("expected direct UPDATE on incident_events to be blocked by trigger")
	} else if !strings.Contains(strings.ToLower(err.Error()), "append-only") {
		t.Fatalf("expected UPDATE trigger error to mention 'append-only', got: %v", err)
	}

	if _, err := s.db.ExecContext(ctx, `DELETE FROM incident_events WHERE incident_id = ?`, inc.IncidentID); err == nil {
		t.Fatalf("expected direct DELETE on incident_events to be blocked by trigger")
	} else if !strings.Contains(strings.ToLower(err.Error()), "append-only") {
		t.Fatalf("expected DELETE trigger error to mention 'append-only', got: %v", err)
	}

	// INSERT OR REPLACE colliding on event_id PK must be rejected with append-only.
	if _, err := s.db.ExecContext(ctx,
		`INSERT OR REPLACE INTO incident_events (
			event_id, incident_id, seq, ts, from_state, to_state, actor, event_type,
			dispatch_target, reason_codes_json, snapshot_ref, payload_json
		) VALUES (?, ?, ?, ?, NULL, 'DETECTED', 'attacker', 'forged', NULL, '[]', NULL, '{"tampered":true}')`,
		before[0].EventID, inc.IncidentID, 99, formatTime(time.Now().UTC()),
	); err == nil {
		t.Fatalf("expected INSERT OR REPLACE by event_id on incident_events to be blocked")
	} else if !strings.Contains(strings.ToLower(err.Error()), "append-only") {
		t.Fatalf("expected INSERT OR REPLACE (event_id) error to mention 'append-only', got: %v", err)
	}

	// INSERT OR REPLACE colliding on UNIQUE(incident_id, seq) without explicit event_id must be rejected.
	if _, err := s.db.ExecContext(ctx,
		`INSERT OR REPLACE INTO incident_events (
			incident_id, seq, ts, from_state, to_state, actor, event_type,
			dispatch_target, reason_codes_json, snapshot_ref, payload_json
		) VALUES (?, ?, ?, NULL, 'DETECTED', 'attacker', 'forged', NULL, '[]', NULL, '{"tampered":true}')`,
		inc.IncidentID, before[0].Seq, formatTime(time.Now().UTC()),
	); err == nil {
		t.Fatalf("expected INSERT OR REPLACE by (incident_id, seq) on incident_events to be blocked")
	} else if !strings.Contains(strings.ToLower(err.Error()), "append-only") {
		t.Fatalf("expected INSERT OR REPLACE (incident_id, seq) error to mention 'append-only', got: %v", err)
	}

	// Defense-in-depth: even if an external connection disables recursive_triggers,
	// BEFORE INSERT trigger incident_events_no_replace still rejects INSERT OR REPLACE.
	conn, err := s.db.Conn(ctx)
	if err != nil {
		t.Fatalf("acquire raw conn: %v", err)
	}
	defer func() {
		_, _ = conn.ExecContext(ctx, `PRAGMA recursive_triggers=ON`)
		_ = conn.Close()
	}()
	if _, err := conn.ExecContext(ctx, `PRAGMA recursive_triggers=OFF`); err != nil {
		t.Fatalf("disable recursive_triggers on raw conn: %v", err)
	}
	if _, err := conn.ExecContext(ctx,
		`INSERT OR REPLACE INTO incident_events (
			event_id, incident_id, seq, ts, from_state, to_state, actor, event_type,
			dispatch_target, reason_codes_json, snapshot_ref, payload_json
		) VALUES (?, ?, ?, ?, NULL, 'DETECTED', 'attacker', 'forged', NULL, '[]', NULL, '{"tampered":true}')`,
		before[0].EventID, inc.IncidentID, 100, formatTime(time.Now().UTC()),
	); err == nil {
		t.Fatalf("expected BEFORE INSERT trigger to block INSERT OR REPLACE by event_id even with recursive_triggers=OFF")
	} else if !strings.Contains(strings.ToLower(err.Error()), "append-only") {
		t.Fatalf("expected BEFORE INSERT error (event_id) to mention 'append-only', got: %v", err)
	}
	if _, err := conn.ExecContext(ctx,
		`INSERT OR REPLACE INTO incident_events (
			incident_id, seq, ts, from_state, to_state, actor, event_type,
			dispatch_target, reason_codes_json, snapshot_ref, payload_json
		) VALUES (?, ?, ?, NULL, 'DETECTED', 'attacker', 'forged', NULL, '[]', NULL, '{"tampered":true}')`,
		inc.IncidentID, before[0].Seq, formatTime(time.Now().UTC()),
	); err == nil {
		t.Fatalf("expected BEFORE INSERT trigger to block INSERT OR REPLACE by (incident_id, seq) even with recursive_triggers=OFF")
	} else if !strings.Contains(strings.ToLower(err.Error()), "append-only") {
		t.Fatalf("expected BEFORE INSERT error (incident_id, seq) to mention 'append-only', got: %v", err)
	}
	if _, err := conn.ExecContext(ctx, `PRAGMA recursive_triggers=ON`); err != nil {
		t.Fatalf("restore recursive_triggers on raw conn: %v", err)
	}

	after, err := s.ListEvents(ctx, inc.IncidentID)
	if err != nil {
		t.Fatalf("ListEvents after tamper attempts: %v", err)
	}
	if len(after) != 1 {
		t.Fatalf("expected 1 intact event after blocked tamper attempts, got %d", len(after))
	}
	if after[0].EventID != before[0].EventID ||
		after[0].Seq != 1 ||
		after[0].Actor != "ingest" ||
		after[0].EventType != "signal_detected" ||
		after[0].ToState != domain.StateDetected ||
		after[0].PayloadJSON != before[0].PayloadJSON {
		t.Fatalf("event was altered despite trigger: before=%+v after=%+v", before[0], after[0])
	}
}

func TestIncidentDedupLifecycleAndTransitions(t *testing.T) {
	ctx := context.Background()
	s := openTempStore(t, filepath.Join(t.TempDir(), "lifecycle.db"), "hub-1")

	const dedupKey = "host:linux-node-a:disk_full"

	inc1, created, err := s.CreateOrGetActiveByDedup(ctx,
		domain.Incident{
			DedupKey:         dedupKey,
			Plane:            domain.PlaneHost,
			PrimaryTargetRef: "host:linux-node-a",
			AutonomyCeiling:  domain.AutonomyL2,
			UserVisible:      false,
		},
		domain.IncidentEvent{
			Actor:       "ingest",
			EventType:   "signal_detected",
			PayloadJSON: `{"signal_id":"sig-1"}`,
		},
	)
	if err != nil {
		t.Fatalf("first CreateOrGetActiveByDedup failed: %v", err)
	}
	if !created {
		t.Fatalf("expected created=true on first call")
	}
	if inc1.IncidentID == "" || inc1.State != domain.StateDetected {
		t.Fatalf("unexpected created incident: %+v", inc1)
	}
	if inc1.RelatedIncidentID != "" {
		t.Fatalf("expected empty RelatedIncidentID on first incident, got %q", inc1.RelatedIncidentID)
	}

	// Second call with same dedup_key while active attaches signal without changing state.
	incDup, created, err := s.CreateOrGetActiveByDedup(ctx,
		domain.Incident{
			DedupKey:         dedupKey,
			Plane:            domain.PlaneHost,
			PrimaryTargetRef: "host:linux-node-a",
			AutonomyCeiling:  domain.AutonomyL2,
			UserVisible:      true,
		},
		domain.IncidentEvent{
			Actor:       "correlator",
			PayloadJSON: `{"signal_id":"sig-2"}`,
		},
	)
	if err != nil {
		t.Fatalf("duplicate CreateOrGetActiveByDedup failed: %v", err)
	}
	if created {
		t.Fatalf("expected created=false for active dedup_key")
	}
	if incDup.IncidentID != inc1.IncidentID {
		t.Fatalf("expected same IncidentID %q, got %q", inc1.IncidentID, incDup.IncidentID)
	}
	if incDup.State != domain.StateDetected {
		t.Fatalf("expected state to remain DETECTED, got %s", incDup.State)
	}
	if !incDup.UserVisible {
		t.Fatalf("expected UserVisible to upgrade to true on attached user-visible signal")
	}

	evs, err := s.ListEvents(ctx, inc1.IncidentID)
	if err != nil {
		t.Fatalf("ListEvents after dedup: %v", err)
	}
	if len(evs) != 2 {
		t.Fatalf("expected 2 events after dedup, got %d", len(evs))
	}
	if evs[0].Seq != 1 || evs[1].Seq != 2 || evs[1].EventType != "signal_attached" || evs[1].ToState != domain.StateDetected {
		t.Fatalf("unexpected dedup events: %+v", evs)
	}

	// Walk full lifecycle: DETECTED -> CORRELATED -> INVESTIGATING -> PROPOSED -> AWAITING_APPROVAL -> EXECUTING -> VERIFYING -> RESOLVED.
	if _, err := s.Transition(ctx, inc1.IncidentID, domain.StateCorrelated, "correlator", "correlated", "", nil, "", nil); err != nil {
		t.Fatalf("DETECTED -> CORRELATED: %v", err)
	}
	if _, err := s.Transition(ctx, inc1.IncidentID, domain.StateInvestigating, "diagnoser", "investigation_started", domain.DispatchSREAgentLoop, nil, "", nil); err != nil {
		t.Fatalf("CORRELATED -> INVESTIGATING: %v", err)
	}
	if _, err := s.Transition(ctx, inc1.IncidentID, domain.StateProposed, "diagnoser", "proposal_ready", domain.DispatchHumanTicket, nil, "snap://sha256/abc", map[string]any{"confidence": 0.9}); err != nil {
		t.Fatalf("INVESTIGATING -> PROPOSED: %v", err)
	}
	if _, err := s.Transition(ctx, inc1.IncidentID, domain.StateAwaitingApproval, "pep", "approval_requested", domain.DispatchHumanTicket, []domain.ReasonCode{domain.ReasonApprovalRequired}, "", nil); err != nil {
		t.Fatalf("PROPOSED -> AWAITING_APPROVAL: %v", err)
	}
	if _, err := s.Transition(ctx, inc1.IncidentID, domain.StateExecuting, "executor", "execution_started", domain.DispatchRunbookAuto, nil, "", nil); err != nil {
		t.Fatalf("AWAITING_APPROVAL -> EXECUTING: %v", err)
	}
	if _, err := s.Transition(ctx, inc1.IncidentID, domain.StateVerifying, "verifier", "verify_started", "", nil, "", nil); err != nil {
		t.Fatalf("EXECUTING -> VERIFYING: %v", err)
	}

	openBeforeResolve, err := s.ListIncidents(ctx, true)
	if err != nil {
		t.Fatalf("ListIncidents(openOnly=true) while verifying: %v", err)
	}
	if len(openBeforeResolve) != 1 || openBeforeResolve[0].IncidentID != inc1.IncidentID {
		t.Fatalf("expected active incident in ListIncidents(true), got %+v", openBeforeResolve)
	}

	resolved, err := s.Transition(ctx, inc1.IncidentID, domain.StateResolved, "verifier", "verified_ok", "", nil, "", map[string]any{"mu_post": 0.0})
	if err != nil {
		t.Fatalf("VERIFYING -> RESOLVED: %v", err)
	}
	if resolved.State != domain.StateResolved {
		t.Fatalf("expected RESOLVED, got %s", resolved.State)
	}

	openAfterResolve, err := s.ListIncidents(ctx, true)
	if err != nil {
		t.Fatalf("ListIncidents(openOnly=true) after resolve: %v", err)
	}
	if len(openAfterResolve) != 0 {
		t.Fatalf("expected 0 open incidents after RESOLVED, got %+v", openAfterResolve)
	}

	allAfterResolve, err := s.ListIncidents(ctx, false)
	if err != nil {
		t.Fatalf("ListIncidents(openOnly=false) after resolve: %v", err)
	}
	if len(allAfterResolve) != 1 || allAfterResolve[0].IncidentID != inc1.IncidentID || allAfterResolve[0].State != domain.StateResolved {
		t.Fatalf("expected resolved incident in ListIncidents(false), got %+v", allAfterResolve)
	}

	evs, err = s.ListEvents(ctx, inc1.IncidentID)
	if err != nil {
		t.Fatalf("ListEvents after full lifecycle: %v", err)
	}
	if len(evs) != 9 {
		t.Fatalf("expected 9 events (seq 1..9), got %d", len(evs))
	}
	for i, ev := range evs {
		if ev.Seq != i+1 {
			t.Fatalf("expected seq %d at index %d, got %d", i+1, i, ev.Seq)
		}
	}
	if len(evs[5].ReasonCodes) != 1 || evs[5].ReasonCodes[0] != domain.ReasonApprovalRequired {
		t.Fatalf("expected approval_required reason code on seq=6 event, got %+v", evs[5].ReasonCodes)
	}

	// Same dedup_key AFTER RESOLVED creates a brand-new incident linked to the prior incident.
	incReopen, created, err := s.CreateOrGetActiveByDedup(ctx,
		domain.Incident{
			DedupKey:         dedupKey,
			Plane:            domain.PlaneHost,
			PrimaryTargetRef: "host:linux-node-a",
			AutonomyCeiling:  domain.AutonomyL2,
		},
		domain.IncidentEvent{
			Actor:       "ingest",
			EventType:   "signal_detected",
			PayloadJSON: `{"signal_id":"sig-recur-1"}`,
		},
	)
	if err != nil {
		t.Fatalf("re-open CreateOrGetActiveByDedup after RESOLVED failed: %v", err)
	}
	if !created {
		t.Fatalf("expected created=true for same dedup_key after prior incident reached RESOLVED")
	}
	if incReopen.IncidentID == inc1.IncidentID {
		t.Fatalf("expected distinct IncidentID after RESOLVED, got same %q", incReopen.IncidentID)
	}
	if incReopen.State != domain.StateDetected {
		t.Fatalf("expected new incident state DETECTED, got %s", incReopen.State)
	}
	if incReopen.RelatedIncidentID != inc1.IncidentID {
		t.Fatalf("expected RelatedIncidentID=%q, got %q", inc1.IncidentID, incReopen.RelatedIncidentID)
	}
	fetchedReopen, err := s.GetIncident(ctx, incReopen.IncidentID)
	if err != nil {
		t.Fatalf("GetIncident(incReopen): %v", err)
	}
	if fetchedReopen.RelatedIncidentID != inc1.IncidentID {
		t.Fatalf("persisted RelatedIncidentID mismatch: got %q want %q", fetchedReopen.RelatedIncidentID, inc1.IncidentID)
	}

	// CODING_AGENT_PR path: EXECUTING -> AWAITING_APPROVAL -> VERIFYING -> RESOLVED.
	prInc, created, err := s.CreateOrGetActiveByDedup(ctx,
		domain.Incident{
			DedupKey:         "k8s:prod/api:crashloop",
			Plane:            domain.PlaneK8s,
			PrimaryTargetRef: "k8s:prod/deployment/api",
			AutonomyCeiling:  domain.AutonomyL4,
		},
		domain.IncidentEvent{
			Actor:       "ingest",
			EventType:   "signal_detected",
			PayloadJSON: `{"pod":"api-0"}`,
		},
	)
	if err != nil || !created {
		t.Fatalf("create CODING_AGENT_PR incident failed: created=%v err=%v", created, err)
	}
	walkTransitions(t, ctx, s, prInc.IncidentID,
		domain.StateCorrelated,
		domain.StateInvestigating,
		domain.StateProposed,
		domain.StateAwaitingApproval,
		domain.StateExecuting,
	)
	prReview, err := s.Transition(ctx, prInc.IncidentID, domain.StateAwaitingApproval, "coding-agent", "pr_ready_for_review", domain.DispatchCodingAgentPR, nil, "", map[string]string{"pr": "https://example.invalid/pr/42"})
	if err != nil {
		t.Fatalf("CODING_AGENT_PR EXECUTING -> AWAITING_APPROVAL failed: %v", err)
	}
	if prReview.State != domain.StateAwaitingApproval || prReview.DispatchTarget != domain.DispatchCodingAgentPR {
		t.Fatalf("unexpected CODING_AGENT_PR review state: %+v", prReview)
	}
	prFinal := walkTransitions(t, ctx, s, prInc.IncidentID, domain.StateVerifying, domain.StateResolved)
	if prFinal.State != domain.StateResolved {
		t.Fatalf("expected CODING_AGENT_PR final state RESOLVED, got %s", prFinal.State)
	}

	// Test UpdateIncidentSummary including partial update preserving earlier fields.
	if err := s.UpdateIncidentSummary(ctx, incReopen.IncidentID, domain.RiskR1, 0.87, domain.DispatchRunbookAuto, floatPtr(3.5), nil); err != nil {
		t.Fatalf("first UpdateIncidentSummary failed: %v", err)
	}
	gotSummary1, err := s.GetIncident(ctx, incReopen.IncidentID)
	if err != nil {
		t.Fatalf("GetIncident after first summary update: %v", err)
	}
	if gotSummary1.Risk != domain.RiskR1 ||
		gotSummary1.Confidence != 0.87 ||
		gotSummary1.DispatchTarget != domain.DispatchRunbookAuto ||
		gotSummary1.MuPre == nil || *gotSummary1.MuPre != 3.5 ||
		gotSummary1.MuPost != nil {
		t.Fatalf("unexpected summary after first update: %+v", gotSummary1)
	}

	// Partial update: only set MuPost=0.0; earlier fields must be preserved.
	if err := s.UpdateIncidentSummary(ctx, incReopen.IncidentID, "", 0, "", nil, floatPtr(0.0)); err != nil {
		t.Fatalf("partial UpdateIncidentSummary failed: %v", err)
	}
	gotSummary2, err := s.GetIncident(ctx, incReopen.IncidentID)
	if err != nil {
		t.Fatalf("GetIncident after partial summary update: %v", err)
	}
	if gotSummary2.Risk != domain.RiskR1 ||
		gotSummary2.Confidence != 0.87 ||
		gotSummary2.DispatchTarget != domain.DispatchRunbookAuto ||
		gotSummary2.MuPre == nil || *gotSummary2.MuPre != 3.5 ||
		gotSummary2.MuPost == nil || *gotSummary2.MuPost != 0.0 {
		t.Fatalf("partial summary update did not preserve earlier fields: %+v", gotSummary2)
	}

	if err := s.UpdateIncidentSummary(ctx, "inc-does-not-exist", domain.RiskR1, 0.5, "", nil, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on UpdateIncidentSummary for unknown id, got %v", err)
	}
	if _, err := s.GetIncident(ctx, "inc-does-not-exist"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on GetIncident for unknown id, got %v", err)
	}
}

func TestIllegalTransitionsRejected(t *testing.T) {
	ctx := context.Background()
	s := openTempStore(t, filepath.Join(t.TempDir(), "illegal.db"), "hub-1")

	cases := []struct {
		name      string
		setupPath []domain.IncidentState
		from      domain.IncidentState
		illegalTo domain.IncidentState
	}{
		{
			name:      "PROPOSED_to_RESOLVED_must_pass_VERIFYING",
			setupPath: []domain.IncidentState{domain.StateCorrelated, domain.StateInvestigating, domain.StateProposed},
			from:      domain.StateProposed,
			illegalTo: domain.StateResolved,
		},
		{
			name:      "AWAITING_APPROVAL_to_RESOLVED_must_pass_VERIFYING",
			setupPath: []domain.IncidentState{domain.StateCorrelated, domain.StateInvestigating, domain.StateProposed, domain.StateAwaitingApproval},
			from:      domain.StateAwaitingApproval,
			illegalTo: domain.StateResolved,
		},
		{
			name:      "DETECTED_to_INVESTIGATING_skipping_CORRELATED",
			setupPath: nil,
			from:      domain.StateDetected,
			illegalTo: domain.StateInvestigating,
		},
		{
			name:      "ROLLED_BACK_to_ESCALATED_terminal",
			setupPath: []domain.IncidentState{domain.StateCorrelated, domain.StateInvestigating, domain.StateProposed, domain.StateExecuting, domain.StateVerifying, domain.StateRolledBack},
			from:      domain.StateRolledBack,
			illegalTo: domain.StateEscalated,
		},
		{
			name:      "ROLLED_BACK_to_RESOLVED_terminal",
			setupPath: []domain.IncidentState{domain.StateCorrelated, domain.StateInvestigating, domain.StateProposed, domain.StateExecuting, domain.StateVerifying, domain.StateRolledBack},
			from:      domain.StateRolledBack,
			illegalTo: domain.StateResolved,
		},
		{
			name:      "RESOLVED_to_DETECTED_terminal",
			setupPath: []domain.IncidentState{domain.StateCorrelated, domain.StateInvestigating, domain.StateProposed, domain.StateVerifying, domain.StateResolved},
			from:      domain.StateResolved,
			illegalTo: domain.StateDetected,
		},
		{
			name:      "ESCALATED_to_INVESTIGATING_terminal",
			setupPath: []domain.IncidentState{domain.StateCorrelated, domain.StateEscalated},
			from:      domain.StateEscalated,
			illegalTo: domain.StateInvestigating,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inc, created, err := s.CreateOrGetActiveByDedup(ctx,
				domain.Incident{
					DedupKey:         "illegal:" + tc.name,
					Plane:            domain.PlaneHost,
					PrimaryTargetRef: "host:linux-node-a",
					AutonomyCeiling:  domain.AutonomyL3,
				},
				domain.IncidentEvent{
					Actor:       "ingest",
					EventType:   "signal_detected",
					PayloadJSON: `{}`,
				},
			)
			if err != nil || !created {
				t.Fatalf("seed incident failed: created=%v err=%v", created, err)
			}
			if len(tc.setupPath) > 0 {
				inc = walkTransitions(t, ctx, s, inc.IncidentID, tc.setupPath...)
			}
			if inc.State != tc.from {
				t.Fatalf("expected setup state %s, got %s", tc.from, inc.State)
			}

			eventsBefore, err := s.ListEvents(ctx, inc.IncidentID)
			if err != nil {
				t.Fatalf("ListEvents before illegal transition: %v", err)
			}

			_, err = s.Transition(ctx, inc.IncidentID, tc.illegalTo, "bad-actor", "illegal_attempt", "", nil, "", nil)
			if err == nil {
				t.Fatalf("expected Transition(%s -> %s) to fail with ErrInvalidTransition", tc.from, tc.illegalTo)
			}
			if !errors.Is(err, ErrInvalidTransition) {
				t.Fatalf("expected errors.Is(err, ErrInvalidTransition), got: %v", err)
			}

			afterInc, err := s.GetIncident(ctx, inc.IncidentID)
			if err != nil {
				t.Fatalf("GetIncident after rejected transition: %v", err)
			}
			if afterInc.State != tc.from {
				t.Fatalf("rejected transition mutated state: got %s want %s", afterInc.State, tc.from)
			}

			eventsAfter, err := s.ListEvents(ctx, inc.IncidentID)
			if err != nil {
				t.Fatalf("ListEvents after rejected transition: %v", err)
			}
			if len(eventsAfter) != len(eventsBefore) {
				t.Fatalf("rejected transition appended event(s): before=%d after=%d", len(eventsBefore), len(eventsAfter))
			}
		})
	}
}

func TestCrashRecoveryReconcileProjections(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "reconcile.db")

	s, err := Open(dbPath, "hub-1")
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = s.Close() }()

	// Incident A -> VERIFYING with DispatchRunbookAuto (plus a non-transition signal_attached event).
	incA, _, err := s.CreateOrGetActiveByDedup(ctx,
		domain.Incident{
			DedupKey:         "host:linux-node-a:systemd_worker",
			Plane:            domain.PlaneHost,
			PrimaryTargetRef: "host:linux-node-a",
			AutonomyCeiling:  domain.AutonomyL3,
		},
		domain.IncidentEvent{Actor: "ingest", EventType: "signal_detected", PayloadJSON: `{"unit":"worker.service"}`},
	)
	if err != nil {
		t.Fatalf("create incA: %v", err)
	}
	if _, created, err := s.CreateOrGetActiveByDedup(ctx,
		domain.Incident{
			DedupKey:         "host:linux-node-a:systemd_worker",
			Plane:            domain.PlaneHost,
			PrimaryTargetRef: "host:linux-node-a",
			AutonomyCeiling:  domain.AutonomyL3,
		},
		domain.IncidentEvent{Actor: "correlator", PayloadJSON: `{"dup":true}`},
	); err != nil || created {
		t.Fatalf("attach signal to incA: created=%v err=%v", created, err)
	}
	walkTransitions(t, ctx, s, incA.IncidentID,
		domain.StateCorrelated,
		domain.StateInvestigating,
		domain.StateProposed,
		domain.StateExecuting,
	)
	if _, err := s.Transition(ctx, incA.IncidentID, domain.StateVerifying, "executor", "verify_started", domain.DispatchRunbookAuto, nil, "", nil); err != nil {
		t.Fatalf("incA -> VERIFYING: %v", err)
	}

	// Incident B -> ROLLED_BACK with DispatchHumanTicket.
	incB, _, err := s.CreateOrGetActiveByDedup(ctx,
		domain.Incident{
			DedupKey:         "host:gpu1:docker_vllm",
			Plane:            domain.PlaneHost,
			PrimaryTargetRef: "host:gpu1",
			AutonomyCeiling:  domain.AutonomyL3,
		},
		domain.IncidentEvent{Actor: "ingest", EventType: "signal_detected", PayloadJSON: `{"container":"vllm"}`},
	)
	if err != nil {
		t.Fatalf("create incB: %v", err)
	}
	walkTransitions(t, ctx, s, incB.IncidentID,
		domain.StateCorrelated,
		domain.StateInvestigating,
		domain.StateProposed,
		domain.StateExecuting,
		domain.StateVerifying,
	)
	if _, err := s.Transition(ctx, incB.IncidentID, domain.StateRolledBack, "verifier", "rolled_back", domain.DispatchHumanTicket, nil, "", nil); err != nil {
		t.Fatalf("incB -> ROLLED_BACK: %v", err)
	}

	corruptProjections := func(store *Store) {
		t.Helper()
		for _, id := range []string{incA.IncidentID, incB.IncidentID} {
			if _, err := store.db.ExecContext(ctx,
				`UPDATE incidents SET state = 'DETECTED', dispatch_target = '' WHERE incident_id = ?`,
				id,
			); err != nil {
				t.Fatalf("corrupt projection for %s: %v", id, err)
			}
		}
	}

	assertRestored := func(store *Store, label string) {
		t.Helper()
		gotA, err := store.GetIncident(ctx, incA.IncidentID)
		if err != nil {
			t.Fatalf("%s: GetIncident(incA): %v", label, err)
		}
		if gotA.State != domain.StateVerifying || gotA.DispatchTarget != domain.DispatchRunbookAuto {
			t.Fatalf("%s: incA mismatch: state=%s dispatch=%s", label, gotA.State, gotA.DispatchTarget)
		}
		gotB, err := store.GetIncident(ctx, incB.IncidentID)
		if err != nil {
			t.Fatalf("%s: GetIncident(incB): %v", label, err)
		}
		if gotB.State != domain.StateRolledBack || gotB.DispatchTarget != domain.DispatchHumanTicket {
			t.Fatalf("%s: incB mismatch: state=%s dispatch=%s", label, gotB.State, gotB.DispatchTarget)
		}
	}

	// Case A: Direct ReconcileProjections call repairs drifted projections.
	corruptProjections(s)
	driftedA, err := s.GetIncident(ctx, incA.IncidentID)
	if err != nil || driftedA.State != domain.StateDetected || driftedA.DispatchTarget != "" {
		t.Fatalf("expected incA projection to be corrupted before reconcile, got %+v err=%v", driftedA, err)
	}

	if err := s.ReconcileProjections(ctx); err != nil {
		t.Fatalf("ReconcileProjections failed: %v", err)
	}
	assertRestored(s, "direct ReconcileProjections")

	// Case B: Corrupt again, Close, and Open -> startup crash recovery repairs automatically.
	corruptProjections(s)
	if err := s.Close(); err != nil {
		t.Fatalf("Close before crash-recovery reopen: %v", err)
	}

	s2, err := Open(dbPath, "hub-recovered")
	if err != nil {
		t.Fatalf("reopen for crash recovery failed: %v", err)
	}
	defer func() { _ = s2.Close() }()
	assertRestored(s2, "startup Open crash recovery")
}

func TestReconcileProjectionsRestoresSummaryFieldsAndListByState(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "reconcile_summary.db")
	clock := newFakeClock(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))

	s, err := Open(dbPath, "hub-1")
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = s.Close() }()
	s.setClock(clock.Now)

	// Incident 1: top-level summary fields across multiple events, ending in RESOLVED with mu_post=0.0.
	incTop, _, err := s.CreateOrGetActiveByDedup(ctx,
		domain.Incident{
			DedupKey:         "host:linux-node-a:summary-top",
			Plane:            domain.PlaneHost,
			PrimaryTargetRef: "host:linux-node-a",
			AutonomyCeiling:  domain.AutonomyL3,
		},
		domain.IncidentEvent{Actor: "ingest", EventType: "signal_detected", PayloadJSON: `{"signal":"s1"}`},
	)
	if err != nil {
		t.Fatalf("create incTop: %v", err)
	}
	clock.Advance(10 * time.Second)
	walkTransitions(t, ctx, s, incTop.IncidentID, domain.StateCorrelated, domain.StateInvestigating)
	clock.Advance(10 * time.Second)
	if _, err := s.Transition(ctx, incTop.IncidentID, domain.StateProposed, "diagnoser", "proposal_ready",
		domain.DispatchRunbookAuto, nil, "snap://sha256/111",
		map[string]any{"risk": "R1", "confidence": 0.88, "mu_pre": 4.25},
	); err != nil {
		t.Fatalf("incTop -> PROPOSED: %v", err)
	}
	clock.Advance(10 * time.Second)
	walkTransitions(t, ctx, s, incTop.IncidentID, domain.StateExecuting, domain.StateVerifying)
	clock.Advance(10 * time.Second)
	resolvedTS := clock.Now()
	if _, err := s.Transition(ctx, incTop.IncidentID, domain.StateResolved, "verifier", "verified_ok",
		"", nil, "",
		map[string]any{"mu_post": 0.0},
	); err != nil {
		t.Fatalf("incTop -> RESOLVED: %v", err)
	}

	// Incident 2: nested proposal/decision/verification payload shapes, stuck in VERIFYING.
	clock.Advance(10 * time.Second)
	incVerify, _, err := s.CreateOrGetActiveByDedup(ctx,
		domain.Incident{
			DedupKey:         "k8s:prod/api:summary-nested",
			Plane:            domain.PlaneK8s,
			PrimaryTargetRef: "k8s:prod/deployment/api",
			AutonomyCeiling:  domain.AutonomyL2,
		},
		domain.IncidentEvent{Actor: "ingest", EventType: "signal_detected", PayloadJSON: `{}`},
	)
	if err != nil {
		t.Fatalf("create incVerify: %v", err)
	}
	walkTransitions(t, ctx, s, incVerify.IncidentID, domain.StateCorrelated, domain.StateInvestigating)
	clock.Advance(10 * time.Second)
	if _, err := s.Transition(ctx, incVerify.IncidentID, domain.StateProposed, "policy", "policy_evaluated",
		"", nil, "",
		map[string]any{
			"proposal": domain.Proposal{
				RecommendedRisk: domain.RiskR2,
				DispatchTarget:  domain.DispatchHumanTicket,
				Hypotheses: []domain.Hypothesis{
					{ID: "h1", Confidence: 0.99, Status: "rejected"},
					{ID: "h2", Confidence: 0.79, Status: "open"},
					{ID: "h3", Confidence: 0.93, Status: "open"},
				},
			},
			"decision": domain.PolicyDecision{
				DispatchTarget: domain.DispatchHumanTicket,
			},
		},
	); err != nil {
		t.Fatalf("incVerify -> PROPOSED: %v", err)
	}
	clock.Advance(10 * time.Second)
	verifyTS := clock.Now()
	if _, err := s.Transition(ctx, incVerify.IncidentID, domain.StateVerifying, "verifier", "verify_started",
		"", nil, "",
		map[string]any{
			"verification": domain.VerifyResult{
				NoRegression: true,
				MuPre:        2.5,
				MuPost:       1.25,
			},
		},
	); err != nil {
		t.Fatalf("incVerify -> VERIFYING: %v", err)
	}

	// Verify ListIncidentsByState before corruption.
	verifying, err := s.ListIncidentsByState(ctx, domain.StateVerifying)
	if err != nil {
		t.Fatalf("ListIncidentsByState(VERIFYING): %v", err)
	}
	if len(verifying) != 1 || verifying[0].IncidentID != incVerify.IncidentID {
		t.Fatalf("expected only incVerify in VERIFYING, got %+v", verifying)
	}
	resolvedList, err := s.ListIncidentsByState(ctx, domain.StateResolved)
	if err != nil {
		t.Fatalf("ListIncidentsByState(RESOLVED): %v", err)
	}
	if len(resolvedList) != 1 || resolvedList[0].IncidentID != incTop.IncidentID {
		t.Fatalf("expected only incTop in RESOLVED, got %+v", resolvedList)
	}
	emptyList, err := s.ListIncidentsByState(ctx, domain.StateExecuting)
	if err != nil {
		t.Fatalf("ListIncidentsByState(EXECUTING): %v", err)
	}
	if emptyList == nil || len(emptyList) != 0 {
		t.Fatalf("expected non-nil empty slice for EXECUTING, got %#v", emptyList)
	}
	if _, err := s.ListIncidentsByState(ctx, ""); err == nil {
		t.Fatalf("expected error on empty state")
	}

	// Corrupt every materialized summary column and updated_at on both incidents.
	for _, id := range []string{incTop.IncidentID, incVerify.IncidentID} {
		if _, err := s.db.ExecContext(ctx,
			`UPDATE incidents
			 SET state = 'DETECTED', dispatch_target = NULL, risk = NULL, confidence = NULL,
			     mu_pre = NULL, mu_post = NULL, updated_at = '1970-01-01T00:00:00.000000000Z'
			 WHERE incident_id = ?`,
			id,
		); err != nil {
			t.Fatalf("corrupt summary columns for %s: %v", id, err)
		}
	}

	// ReconcileProjections must restore 100% of fields from incident_events.
	if err := s.ReconcileProjections(ctx); err != nil {
		t.Fatalf("ReconcileProjections failed: %v", err)
	}

	gotTop, err := s.GetIncident(ctx, incTop.IncidentID)
	if err != nil {
		t.Fatalf("GetIncident(incTop): %v", err)
	}
	if gotTop.State != domain.StateResolved ||
		gotTop.DispatchTarget != domain.DispatchRunbookAuto ||
		gotTop.Risk != domain.RiskR1 ||
		gotTop.Confidence != 0.88 ||
		gotTop.MuPre == nil || *gotTop.MuPre != 4.25 ||
		gotTop.MuPost == nil || *gotTop.MuPost != 0.0 ||
		!gotTop.UpdatedAt.Equal(resolvedTS) {
		t.Fatalf("incTop projection not fully restored: %+v (want ts=%v)", gotTop, resolvedTS)
	}

	gotVerify, err := s.GetIncident(ctx, incVerify.IncidentID)
	if err != nil {
		t.Fatalf("GetIncident(incVerify): %v", err)
	}
	if gotVerify.State != domain.StateVerifying ||
		gotVerify.DispatchTarget != domain.DispatchHumanTicket ||
		gotVerify.Risk != domain.RiskR2 ||
		gotVerify.Confidence != 0.93 ||
		gotVerify.MuPre == nil || *gotVerify.MuPre != 2.5 ||
		gotVerify.MuPost == nil || *gotVerify.MuPost != 1.25 ||
		!gotVerify.UpdatedAt.Equal(verifyTS) {
		t.Fatalf("incVerify projection not fully restored: %+v (want ts=%v)", gotVerify, verifyTS)
	}

	// Corrupt ONLY summary fields (keeping state/dispatch intact) and reopen to verify startup recovery.
	if _, err := s.db.ExecContext(ctx,
		`UPDATE incidents SET risk = 'R0', confidence = 0.11, mu_pre = 99.0, mu_post = 99.0 WHERE incident_id = ?`,
		incTop.IncidentID,
	); err != nil {
		t.Fatalf("corrupt summary-only columns: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close s: %v", err)
	}

	s2, err := Open(dbPath, "hub-reopened")
	if err != nil {
		t.Fatalf("reopen failed: %v", err)
	}
	defer func() { _ = s2.Close() }()

	gotTop2, err := s2.GetIncident(ctx, incTop.IncidentID)
	if err != nil {
		t.Fatalf("GetIncident(incTop) after reopen: %v", err)
	}
	if gotTop2.Risk != domain.RiskR1 ||
		gotTop2.Confidence != 0.88 ||
		gotTop2.MuPre == nil || *gotTop2.MuPre != 4.25 ||
		gotTop2.MuPost == nil || *gotTop2.MuPost != 0.0 {
		t.Fatalf("startup ReconcileProjections did not repair summary-only drift: %+v", gotTop2)
	}

	recoveredVerifying, err := s2.ListIncidentsByState(ctx, domain.StateVerifying)
	if err != nil {
		t.Fatalf("ListIncidentsByState(VERIFYING) after reopen: %v", err)
	}
	if len(recoveredVerifying) != 1 || recoveredVerifying[0].IncidentID != incVerify.IncidentID {
		t.Fatalf("expected incVerify in VERIFYING after reopen, got %+v", recoveredVerifying)
	}

	// Mixed scalar/struct keys in payload_json (e.g. "decision":"approved" alongside risk/confidence/mu_post)
	// must not prevent extracting valid summary fields, and UpdateIncidentSummary-only fields survive ReconcileProjections.
	incMixed, _, err := s2.CreateOrGetActiveByDedup(ctx,
		domain.Incident{
			DedupKey:         "host:linux-node-a:summary-mixed",
			Plane:            domain.PlaneHost,
			PrimaryTargetRef: "host:linux-node-a",
			AutonomyCeiling:  domain.AutonomyL2,
		},
		domain.IncidentEvent{Actor: "ingest", EventType: "signal_detected", PayloadJSON: `{}`},
	)
	if err != nil {
		t.Fatalf("create incMixed: %v", err)
	}
	walkTransitions(t, ctx, s2, incMixed.IncidentID, domain.StateCorrelated, domain.StateInvestigating)
	if _, err := s2.Transition(ctx, incMixed.IncidentID, domain.StateProposed, "approver", "proposal_ready",
		domain.DispatchHumanTicket, nil, "",
		map[string]any{"decision": "approved", "verification": "pending", "risk": "R2", "confidence": 0.86, "mu_pre": 3.0},
	); err != nil {
		t.Fatalf("incMixed -> PROPOSED: %v", err)
	}
	// Add a summary-only mu_post via UpdateIncidentSummary (no event carries mu_post).
	if err := s2.UpdateIncidentSummary(ctx, incMixed.IncidentID, "", 0, "", nil, floatPtr(1.5)); err != nil {
		t.Fatalf("UpdateIncidentSummary incMixed: %v", err)
	}
	if _, err := s2.db.ExecContext(ctx,
		`UPDATE incidents SET risk = NULL, confidence = NULL, mu_pre = NULL WHERE incident_id = ?`,
		incMixed.IncidentID,
	); err != nil {
		t.Fatalf("corrupt incMixed: %v", err)
	}
	if err := s2.ReconcileProjections(ctx); err != nil {
		t.Fatalf("ReconcileProjections incMixed: %v", err)
	}
	gotMixed, err := s2.GetIncident(ctx, incMixed.IncidentID)
	if err != nil {
		t.Fatalf("GetIncident(incMixed): %v", err)
	}
	if gotMixed.Risk != domain.RiskR2 ||
		gotMixed.Confidence != 0.86 ||
		gotMixed.MuPre == nil || *gotMixed.MuPre != 3.0 ||
		gotMixed.MuPost == nil || *gotMixed.MuPost != 1.5 {
		t.Fatalf("incMixed mismatch after ReconcileProjections: %+v", gotMixed)
	}
}

func TestUpdateIncidentSummaryEventSourcingAndReconcileFidelity(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "summary_event_sourcing.db")
	clock := newFakeClock(time.Date(2026, 12, 18, 13, 0, 0, 0, time.UTC))

	s, err := Open(dbPath, "hub-1")
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = s.Close() }()
	s.setClock(clock.Now)

	inc, created, err := s.CreateOrGetActiveByDedup(ctx,
		domain.Incident{
			DedupKey:         "host:linux-node-a:p0-5-summary-replay",
			Plane:            domain.PlaneHost,
			PrimaryTargetRef: "host:linux-node-a",
			AutonomyCeiling:  domain.AutonomyL3,
		},
		domain.IncidentEvent{Actor: "ingest", EventType: "signal_detected", PayloadJSON: `{"signal":"sig-1"}`},
	)
	if err != nil || !created {
		t.Fatalf("create incident: created=%v err=%v", created, err)
	}

	clock.Advance(5 * time.Second)
	walkTransitions(t, ctx, s, inc.IncidentID, domain.StateCorrelated, domain.StateInvestigating)

	// Transition writes old risk / confidence / dispatch_target / mu_pre into incident_events.
	clock.Advance(5 * time.Second)
	if _, err := s.Transition(ctx, inc.IncidentID, domain.StateProposed, "diagnoser", "proposal_ready",
		domain.DispatchSREAgentLoop, nil, "snap://sha256/old",
		map[string]any{
			"risk":       "R1",
			"confidence": 0.62,
			"mu_pre":     5.5,
		},
	); err != nil {
		t.Fatalf("Transition -> PROPOSED with old summary fields: %v", err)
	}

	// UpdateIncidentSummary updates risk, confidence, dispatch_target, mu_pre to new values.
	clock.Advance(5 * time.Second)
	summaryTS1 := clock.Now()
	if err := s.UpdateIncidentSummary(ctx, inc.IncidentID,
		domain.RiskR2, 0.94, domain.DispatchRunbookAuto, floatPtr(2.25), nil,
	); err != nil {
		t.Fatalf("first UpdateIncidentSummary failed: %v", err)
	}

	// Partial UpdateIncidentSummary sets only mu_post=0.0; earlier updated fields must remain intact.
	clock.Advance(5 * time.Second)
	summaryTS2 := clock.Now()
	if err := s.UpdateIncidentSummary(ctx, inc.IncidentID,
		"", 0, "", nil, floatPtr(0.0),
	); err != nil {
		t.Fatalf("partial UpdateIncidentSummary(mu_post=0.0) failed: %v", err)
	}

	// Verify immutable summary_updated observation events were atomically appended.
	evs, err := s.ListEvents(ctx, inc.IncidentID)
	if err != nil {
		t.Fatalf("ListEvents after UpdateIncidentSummary: %v", err)
	}
	if len(evs) != 6 {
		t.Fatalf("expected 6 events (open + 3 transitions + 2 summary_updated), got %d", len(evs))
	}

	ev1 := evs[4]
	if ev1.Seq != 5 ||
		ev1.EventType != "summary_updated" ||
		ev1.FromState != domain.StateProposed ||
		ev1.ToState != domain.StateProposed ||
		ev1.Actor != "control-plane" ||
		ev1.DispatchTarget != domain.DispatchRunbookAuto ||
		!ev1.Timestamp.Equal(summaryTS1) {
		t.Fatalf("unexpected first summary_updated event: %+v", ev1)
	}
	var payload1 map[string]any
	if err := json.Unmarshal([]byte(ev1.PayloadJSON), &payload1); err != nil {
		t.Fatalf("unmarshal first summary_updated payload %q: %v", ev1.PayloadJSON, err)
	}
	if len(payload1) != 4 ||
		payload1["risk"] != string(domain.RiskR2) ||
		payload1["confidence"] != 0.94 ||
		payload1["dispatch_target"] != string(domain.DispatchRunbookAuto) ||
		payload1["mu_pre"] != 2.25 {
		t.Fatalf("unexpected first summary_updated payload keys/values: %#v", payload1)
	}
	if _, hasMuPost := payload1["mu_post"]; hasMuPost {
		t.Fatalf("expected nil mu_post to be omitted from first summary_updated payload: %#v", payload1)
	}

	ev2 := evs[5]
	if ev2.Seq != 6 ||
		ev2.EventType != "summary_updated" ||
		ev2.FromState != domain.StateProposed ||
		ev2.ToState != domain.StateProposed ||
		ev2.Actor != "control-plane" ||
		ev2.DispatchTarget != "" ||
		!ev2.Timestamp.Equal(summaryTS2) {
		t.Fatalf("unexpected second summary_updated event: %+v", ev2)
	}
	var payload2 map[string]any
	if err := json.Unmarshal([]byte(ev2.PayloadJSON), &payload2); err != nil {
		t.Fatalf("unmarshal second summary_updated payload %q: %v", ev2.PayloadJSON, err)
	}
	if len(payload2) != 1 || payload2["mu_post"] != 0.0 {
		t.Fatalf("expected second summary_updated payload to contain only mu_post=0, got: %#v", payload2)
	}

	// Regression core [P0-5]: WITHOUT corrupting the projection, call ReconcileProjections directly.
	// Newer summary_updated values MUST NOT be rolled back by the earlier Transition event.
	if err := s.ReconcileProjections(ctx); err != nil {
		t.Fatalf("direct ReconcileProjections without corruption failed: %v", err)
	}
	gotClean, err := s.GetIncident(ctx, inc.IncidentID)
	if err != nil {
		t.Fatalf("GetIncident after direct ReconcileProjections: %v", err)
	}
	if gotClean.State != domain.StateProposed ||
		gotClean.Risk != domain.RiskR2 ||
		gotClean.Confidence != 0.94 ||
		gotClean.DispatchTarget != domain.DispatchRunbookAuto ||
		gotClean.MuPre == nil || *gotClean.MuPre != 2.25 ||
		gotClean.MuPost == nil || *gotClean.MuPost != 0.0 ||
		!gotClean.UpdatedAt.Equal(summaryTS2) {
		t.Fatalf("direct ReconcileProjections rolled back UpdateIncidentSummary fields: got %+v", gotClean)
	}

	// Corrupt the entire projection and verify ReconcileProjections rebuilds 100% of summary_updated fields.
	if _, err := s.db.ExecContext(ctx,
		`UPDATE incidents
		 SET state = 'DETECTED', risk = NULL, confidence = NULL, dispatch_target = NULL,
		     mu_pre = NULL, mu_post = NULL, updated_at = '1970-01-01T00:00:00.000000000Z'
		 WHERE incident_id = ?`,
		inc.IncidentID,
	); err != nil {
		t.Fatalf("corrupt projection: %v", err)
	}
	if err := s.ReconcileProjections(ctx); err != nil {
		t.Fatalf("ReconcileProjections after wipe failed: %v", err)
	}
	gotRebuilt, err := s.GetIncident(ctx, inc.IncidentID)
	if err != nil {
		t.Fatalf("GetIncident after wipe reconcile: %v", err)
	}
	if gotRebuilt.State != domain.StateProposed ||
		gotRebuilt.Risk != domain.RiskR2 ||
		gotRebuilt.Confidence != 0.94 ||
		gotRebuilt.DispatchTarget != domain.DispatchRunbookAuto ||
		gotRebuilt.MuPre == nil || *gotRebuilt.MuPre != 2.25 ||
		gotRebuilt.MuPost == nil || *gotRebuilt.MuPost != 0.0 ||
		!gotRebuilt.UpdatedAt.Equal(summaryTS2) {
		t.Fatalf("ReconcileProjections did not rebuild summary_updated fields after wipe: got %+v", gotRebuilt)
	}

	// Continue lifecycle to RESOLVED (writing a transition mu_post=1.25), then override via UpdateIncidentSummary
	// on the terminal state and confirm direct ReconcileProjections + reopen recovery preserve the override.
	clock.Advance(5 * time.Second)
	walkTransitions(t, ctx, s, inc.IncidentID, domain.StateExecuting, domain.StateVerifying)
	clock.Advance(5 * time.Second)
	if _, err := s.Transition(ctx, inc.IncidentID, domain.StateResolved, "verifier", "verified_ok",
		"", nil, "", map[string]any{"mu_post": 1.25},
	); err != nil {
		t.Fatalf("Transition -> RESOLVED: %v", err)
	}

	clock.Advance(5 * time.Second)
	terminalSummaryTS := clock.Now()
	if err := s.UpdateIncidentSummary(ctx, inc.IncidentID,
		domain.RiskR3, 0.99, domain.DispatchHumanTicket, floatPtr(1.75), floatPtr(0.25),
	); err != nil {
		t.Fatalf("UpdateIncidentSummary on terminal RESOLVED incident failed: %v", err)
	}

	// All-empty partial call is a no-op (no spurious event appended) while invalid/non-finite args fail.
	evsBeforeNoop, err := s.ListEvents(ctx, inc.IncidentID)
	if err != nil {
		t.Fatalf("ListEvents before no-op: %v", err)
	}
	if err := s.UpdateIncidentSummary(ctx, inc.IncidentID, "", 0, "", nil, nil); err != nil {
		t.Fatalf("no-op UpdateIncidentSummary failed: %v", err)
	}
	evsAfterNoop, err := s.ListEvents(ctx, inc.IncidentID)
	if err != nil {
		t.Fatalf("ListEvents after no-op: %v", err)
	}
	if len(evsAfterNoop) != len(evsBeforeNoop) {
		t.Fatalf("expected no-op UpdateIncidentSummary not to append events: before=%d after=%d", len(evsBeforeNoop), len(evsAfterNoop))
	}
	if err := s.UpdateIncidentSummary(ctx, "inc-missing-noop", "", 0, "", nil, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for unknown incident even on empty update, got %v", err)
	}
	if err := s.UpdateIncidentSummary(ctx, inc.IncidentID, "", 0, "", floatPtr(math.NaN()), nil); err == nil {
		t.Fatalf("expected error for NaN mu_pre")
	}
	if err := s.UpdateIncidentSummary(ctx, inc.IncidentID, "", 0, "", nil, floatPtr(math.Inf(1))); err == nil {
		t.Fatalf("expected error for +Inf mu_post")
	}

	if err := s.ReconcileProjections(ctx); err != nil {
		t.Fatalf("direct ReconcileProjections after terminal UpdateIncidentSummary failed: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close store before reopen: %v", err)
	}

	s2, err := Open(dbPath, "hub-reopened")
	if err != nil {
		t.Fatalf("reopen store failed: %v", err)
	}
	defer func() { _ = s2.Close() }()

	gotFinal, err := s2.GetIncident(ctx, inc.IncidentID)
	if err != nil {
		t.Fatalf("GetIncident after reopen: %v", err)
	}
	if gotFinal.State != domain.StateResolved ||
		gotFinal.Risk != domain.RiskR3 ||
		gotFinal.Confidence != 0.99 ||
		gotFinal.DispatchTarget != domain.DispatchHumanTicket ||
		gotFinal.MuPre == nil || *gotFinal.MuPre != 1.75 ||
		gotFinal.MuPost == nil || *gotFinal.MuPost != 0.25 ||
		!gotFinal.UpdatedAt.Equal(terminalSummaryTS) {
		t.Fatalf("reopen ReconcileProjections mismatch on terminal UpdateIncidentSummary: got %+v (want ts=%v)", gotFinal, terminalSummaryTS)
	}
}

func TestReconcileProjectionsPreservesLegacySummaryAndBackfillsEvent(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "legacy_summary.db")
	clock := newFakeClock(time.Date(2026, 12, 18, 14, 0, 0, 0, time.UTC))

	s, err := Open(dbPath, "hub-1")
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = s.Close() }()
	s.setClock(clock.Now)

	inc, created, err := s.CreateOrGetActiveByDedup(ctx,
		domain.Incident{
			DedupKey:         "host:linux-node-a:legacy-summary",
			Plane:            domain.PlaneHost,
			PrimaryTargetRef: "host:linux-node-a",
			AutonomyCeiling:  domain.AutonomyL3,
		},
		domain.IncidentEvent{Actor: "ingest", EventType: "signal_detected", PayloadJSON: `{"signal":"sig-legacy"}`},
	)
	if err != nil || !created {
		t.Fatalf("create incident: created=%v err=%v", created, err)
	}

	clock.Advance(5 * time.Second)
	walkTransitions(t, ctx, s, inc.IncidentID, domain.StateCorrelated, domain.StateInvestigating)

	clock.Advance(5 * time.Second)
	if _, err := s.Transition(ctx, inc.IncidentID, domain.StateProposed, "diagnoser", "proposal_ready",
		domain.DispatchSREAgentLoop, nil, "snap://sha256/old",
		map[string]any{
			"risk":       "R1",
			"confidence": 0.5,
			"mu_pre":     5.5,
		},
	); err != nil {
		t.Fatalf("Transition -> PROPOSED with old summary fields: %v", err)
	}

	before, err := s.ListEvents(ctx, inc.IncidentID)
	if err != nil {
		t.Fatalf("ListEvents before legacy SQL update: %v", err)
	}
	if len(before) == 0 {
		t.Fatal("expected opening and transition events")
	}
	lastEventTS := before[len(before)-1].Timestamp
	legacyTS := lastEventTS.Add(10 * time.Second)

	// Pre-upgrade UpdateIncidentSummary wrote the projection directly and never
	// appended summary_updated. updated_at is strictly newer than the event log.
	if _, err := s.db.ExecContext(ctx,
		`UPDATE incidents
		 SET risk = ?, confidence = ?, dispatch_target = ?, mu_pre = ?, updated_at = ?
		 WHERE incident_id = ?`,
		string(domain.RiskR2),
		0.75,
		string(domain.DispatchRunbookAuto),
		1.25,
		formatTime(legacyTS),
		inc.IncidentID,
	); err != nil {
		t.Fatalf("direct SQL legacy summary update: %v", err)
	}

	if err := s.ReconcileProjections(ctx); err != nil {
		t.Fatalf("first ReconcileProjections: %v", err)
	}
	assertLegacySummaryKept(t, ctx, s, inc.IncidentID, legacyTS)

	evs, err := s.ListEvents(ctx, inc.IncidentID)
	if err != nil {
		t.Fatalf("ListEvents after first reconcile: %v", err)
	}
	if len(evs) != len(before)+1 {
		t.Fatalf("expected one backfilled event, before=%d after=%d", len(before), len(evs))
	}
	migrated := evs[len(evs)-1]
	if migrated.EventType != "summary_updated" ||
		migrated.Actor != "migration" ||
		migrated.FromState != domain.StateProposed ||
		migrated.ToState != domain.StateProposed ||
		migrated.DispatchTarget != domain.DispatchRunbookAuto ||
		!migrated.Timestamp.Equal(legacyTS) {
		t.Fatalf("unexpected migration event: %+v", migrated)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(migrated.PayloadJSON), &payload); err != nil {
		t.Fatalf("unmarshal migration payload %q: %v", migrated.PayloadJSON, err)
	}
	if len(payload) != 4 ||
		payload["risk"] != string(domain.RiskR2) ||
		payload["confidence"] != 0.75 ||
		payload["dispatch_target"] != string(domain.DispatchRunbookAuto) ||
		payload["mu_pre"] != 1.25 {
		t.Fatalf("unexpected migration payload: %#v", payload)
	}

	if err := s.ReconcileProjections(ctx); err != nil {
		t.Fatalf("second ReconcileProjections: %v", err)
	}
	assertLegacySummaryKept(t, ctx, s, inc.IncidentID, legacyTS)
	evsAgain, err := s.ListEvents(ctx, inc.IncidentID)
	if err != nil {
		t.Fatalf("ListEvents after second reconcile: %v", err)
	}
	if len(evsAgain) != len(evs) {
		t.Fatalf("second reconcile appended another event: before=%d after=%d", len(evs), len(evsAgain))
	}

	// State mismatch still rebuilds from the log, which now includes the migration event.
	corruptTS := legacyTS.Add(30 * time.Second)
	if _, err := s.db.ExecContext(ctx,
		`UPDATE incidents
		 SET state = 'DETECTED', risk = NULL, confidence = NULL, dispatch_target = NULL,
		     mu_pre = NULL, mu_post = NULL, updated_at = ?
		 WHERE incident_id = ?`,
		formatTime(corruptTS),
		inc.IncidentID,
	); err != nil {
		t.Fatalf("corrupt projection: %v", err)
	}
	if err := s.ReconcileProjections(ctx); err != nil {
		t.Fatalf("ReconcileProjections after state mismatch: %v", err)
	}
	assertLegacySummaryKept(t, ctx, s, inc.IncidentID, legacyTS)
	evsFinal, err := s.ListEvents(ctx, inc.IncidentID)
	if err != nil {
		t.Fatalf("ListEvents after mismatch reconcile: %v", err)
	}
	if len(evsFinal) != len(evs) {
		t.Fatalf("state-mismatch rebuild appended an event: before=%d after=%d", len(evs), len(evsFinal))
	}
}

func assertLegacySummaryKept(t *testing.T, ctx context.Context, s *Store, incidentID string, updatedAt time.Time) {
	t.Helper()
	got, err := s.GetIncident(ctx, incidentID)
	if err != nil {
		t.Fatalf("GetIncident: %v", err)
	}
	if got.State != domain.StateProposed ||
		got.Risk != domain.RiskR2 ||
		got.Confidence != 0.75 ||
		got.DispatchTarget != domain.DispatchRunbookAuto ||
		got.MuPre == nil || *got.MuPre != 1.25 ||
		got.MuPost != nil ||
		!got.UpdatedAt.Equal(updatedAt) {
		t.Fatalf("legacy summary was not kept: %+v (want updated_at=%v)", got, updatedAt)
	}
}

func TestSnapshotsAndResourceGraph(t *testing.T) {
	ctx := context.Background()
	s := openTempStore(t, filepath.Join(t.TempDir(), "snap_graph.db"), "hub-1")

	body := []byte("dmesg: Out of memory: Killed process 4210 (python)\n")
	sum := sha256.Sum256(body)
	expectedSHA := hex.EncodeToString(sum[:])

	ref1, sha1, err := s.PutSnapshot(ctx, "inc-snap-1", "host.dmesg_window", body)
	if err != nil {
		t.Fatalf("first PutSnapshot failed: %v", err)
	}
	if sha1 != expectedSHA {
		t.Fatalf("expected sha256 %s, got %s", expectedSHA, sha1)
	}
	if ref1 != "snap://sha256/"+expectedSHA {
		t.Fatalf("unexpected snapshotRef %q", ref1)
	}

	// Duplicate body deduplicates cleanly and returns the exact same ref and digest.
	ref2, sha2, err := s.PutSnapshot(ctx, "inc-snap-2", "host.dmesg_window", body)
	if err != nil {
		t.Fatalf("second PutSnapshot with identical body failed: %v", err)
	}
	if ref2 != ref1 || sha2 != sha1 {
		t.Fatalf("expected identical ref/sha on duplicate PutSnapshot: got (%q,%q) want (%q,%q)", ref2, sha2, ref1, sha1)
	}

	gotBody, gotSHA, err := s.GetSnapshot(ctx, ref1)
	if err != nil {
		t.Fatalf("GetSnapshot failed: %v", err)
	}
	if !bytes.Equal(gotBody, body) || gotSHA != expectedSHA {
		t.Fatalf("GetSnapshot mismatch: body=%q sha=%q", string(gotBody), gotSHA)
	}

	// Mutating returned slice must not corrupt subsequent reads.
	gotBody[0] = 'X'
	gotBodyAgain, _, err := s.GetSnapshot(ctx, ref1)
	if err != nil || !bytes.Equal(gotBodyAgain, body) {
		t.Fatalf("expected isolated snapshot copy, got %q err=%v", string(gotBodyAgain), err)
	}

	if _, _, err := s.GetSnapshot(ctx, "snap://sha256/0000000000000000000000000000000000000000000000000000000000000000"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for unknown snapshot ref, got %v", err)
	}

	// Resource graph: insert nodes + edges, then upsert updated labels and verify graph & 1-hop neighbors.
	initialGraph := domain.ResourceGraph{
		Nodes: []domain.ResourceNode{
			{
				Ref:    "host:linux-node-a",
				Plane:  domain.PlaneHost,
				Kind:   "host",
				Labels: map[string]string{"role": "linux", "gpu": "false"},
			},
			{
				Ref:    "docker:linux-node-a/comfyui",
				Plane:  domain.PlaneHost,
				Kind:   "container",
				Labels: map[string]string{"image": "comfyui:v1"},
			},
			{
				Ref:    "host:mac-node-a",
				Plane:  domain.PlaneHost,
				Kind:   "host",
				Labels: map[string]string{"role": "darwin"},
			},
			{
				Ref:    "k8s:prod/node/node-1",
				Plane:  domain.PlaneK8s,
				Kind:   "node",
				Labels: map[string]string{"zone": "us-east-1a"},
			},
			{
				Ref:    "k8s:prod/pod/api-0",
				Plane:  domain.PlaneK8s,
				Kind:   "pod",
				Labels: map[string]string{"app": "api"},
			},
		},
		Edges: []domain.ResourceEdge{
			{Src: "host:linux-node-a", Dst: "docker:linux-node-a/comfyui", Rel: "hosts"},
			{Src: "host:mac-node-a", Dst: "host:linux-node-a", Rel: "tailscale_peer"},
			{Src: "k8s:prod/node/node-1", Dst: "k8s:prod/pod/api-0", Rel: "schedules"},
		},
	}
	if err := s.UpsertResourceGraph(ctx, initialGraph); err != nil {
		t.Fatalf("initial UpsertResourceGraph failed: %v", err)
	}

	// Upsert updated labels on host:linux-node-a and re-insert duplicate edge.
	updateGraph := domain.ResourceGraph{
		Nodes: []domain.ResourceNode{
			{
				Ref:    "host:linux-node-a",
				Plane:  domain.PlaneHost,
				Kind:   "host",
				Labels: map[string]string{"role": "gpu-worker", "gpu": "true"},
			},
		},
		Edges: []domain.ResourceEdge{
			{Src: "host:linux-node-a", Dst: "docker:linux-node-a/comfyui", Rel: "hosts"},
		},
	}
	if err := s.UpsertResourceGraph(ctx, updateGraph); err != nil {
		t.Fatalf("update UpsertResourceGraph failed: %v", err)
	}

	fullGraph, err := s.GetResourceGraph(ctx)
	if err != nil {
		t.Fatalf("GetResourceGraph failed: %v", err)
	}
	if len(fullGraph.Nodes) != 5 {
		t.Fatalf("expected 5 nodes, got %d", len(fullGraph.Nodes))
	}
	if len(fullGraph.Edges) != 3 {
		t.Fatalf("expected 3 deduplicated edges, got %d", len(fullGraph.Edges))
	}

	nodeMap := make(map[string]domain.ResourceNode, len(fullGraph.Nodes))
	for _, n := range fullGraph.Nodes {
		nodeMap[n.Ref] = n
	}
	updatedHost, ok := nodeMap["host:linux-node-a"]
	if !ok {
		t.Fatalf("host:linux-node-a missing from GetResourceGraph")
	}
	if updatedHost.Labels["role"] != "gpu-worker" || updatedHost.Labels["gpu"] != "true" {
		t.Fatalf("expected updated labels on host:linux-node-a, got %+v", updatedHost.Labels)
	}

	neighbors, edges, err := s.GetNeighbors(ctx, "host:linux-node-a")
	if err != nil {
		t.Fatalf("GetNeighbors(host:linux-node-a) failed: %v", err)
	}
	if len(neighbors) != 2 {
		t.Fatalf("expected 2 1-hop neighbors for host:linux-node-a, got %d (%+v)", len(neighbors), neighbors)
	}
	neighborRefs := map[string]bool{}
	for _, n := range neighbors {
		neighborRefs[n.Ref] = true
	}
	if !neighborRefs["docker:linux-node-a/comfyui"] || !neighborRefs["host:mac-node-a"] {
		t.Fatalf("unexpected 1-hop neighbors for host:linux-node-a: %+v", neighbors)
	}
	if len(edges) != 2 {
		t.Fatalf("expected 2 incident edges for host:linux-node-a, got %d (%+v)", len(edges), edges)
	}
}

func TestLeaseExclusivityExpiryTakeoverAndMonotonicFencing(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "leases.db")

	clock := newFakeClock(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))

	s1, err := Open(dbPath, "hub-1")
	if err != nil {
		t.Fatalf("Open hub-1 failed: %v", err)
	}
	defer func() { _ = s1.Close() }()
	s1.setClock(clock.Now)

	// Invalid plane or empty resource key rejected via domain.LeaseKey.
	if _, err := s1.AcquireLease(ctx, domain.Plane("tailscale-host"), "linux-node-a", "holder-a", 90*time.Second); err == nil {
		t.Fatalf("expected invalid plane to be rejected")
	}
	if _, err := s1.AcquireLease(ctx, domain.PlaneHost, "", "holder-a", 90*time.Second); err == nil {
		t.Fatalf("expected empty resourceKey to be rejected")
	}

	leaseKey, err := domain.LeaseKey(domain.PlaneHost, "linux-node-a")
	if err != nil || leaseKey != "host:linux-node-a" {
		t.Fatalf("unexpected LeaseKey: %q err=%v", leaseKey, err)
	}

	// Holder A acquires host:linux-node-a.
	tok1, err := s1.AcquireLease(ctx, domain.PlaneHost, "linux-node-a", "holder-a", 90*time.Second)
	if err != nil {
		t.Fatalf("Holder A AcquireLease failed: %v", err)
	}
	if tok1 <= 0 {
		t.Fatalf("expected tok1 > 0, got %d", tok1)
	}

	l1, err := s1.GetLease(ctx, leaseKey)
	if err != nil {
		t.Fatalf("GetLease after acquire: %v", err)
	}
	if l1.Holder != "holder-a" || l1.HubID != "hub-1" || l1.FencingToken != tok1 || l1.WriterGeneration != 1 {
		t.Fatalf("unexpected lease metadata: %+v", l1)
	}
	if !l1.ExpiresAt.Equal(clock.Now().Add(90 * time.Second)) {
		t.Fatalf("unexpected ExpiresAt: got %v want %v", l1.ExpiresAt, clock.Now().Add(90*time.Second))
	}

	// Holder B cannot acquire before expiry.
	if _, err := s1.AcquireLease(ctx, domain.PlaneHost, "linux-node-a", "holder-b", 90*time.Second); !errors.Is(err, ErrLeaseConflict) {
		t.Fatalf("expected ErrLeaseConflict for holder-b before expiry, got %v", err)
	}
	// Holder A itself cannot re-acquire via AcquireLease before expiry.
	if _, err := s1.AcquireLease(ctx, domain.PlaneHost, "linux-node-a", "holder-a", 90*time.Second); !errors.Is(err, ErrLeaseConflict) {
		t.Fatalf("expected ErrLeaseConflict for holder-a duplicate acquire before expiry, got %v", err)
	}

	// Holder A renews with tok1; wrong holder or wrong token fails with ErrLeaseLost.
	clock.Advance(30 * time.Second)
	if err := s1.RenewLease(ctx, leaseKey, "holder-a", tok1, 90*time.Second); err != nil {
		t.Fatalf("Holder A RenewLease failed: %v", err)
	}
	l1Renewed, err := s1.GetLease(ctx, leaseKey)
	if err != nil {
		t.Fatalf("GetLease after renew: %v", err)
	}
	if !l1Renewed.ExpiresAt.Equal(clock.Now().Add(90 * time.Second)) {
		t.Fatalf("expected renewed ExpiresAt=%v, got %v", clock.Now().Add(90*time.Second), l1Renewed.ExpiresAt)
	}

	if err := s1.RenewLease(ctx, leaseKey, "holder-b", tok1, 90*time.Second); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("expected ErrLeaseLost on renew by wrong holder, got %v", err)
	}
	if err := s1.RenewLease(ctx, leaseKey, "holder-a", tok1+42, 90*time.Second); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("expected ErrLeaseLost on renew with wrong token, got %v", err)
	}

	// Advance clock past expiry -> Holder A renew fails with ErrLeaseLost.
	clock.Advance(91 * time.Second)
	if err := s1.RenewLease(ctx, leaseKey, "holder-a", tok1, 90*time.Second); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("expected ErrLeaseLost on expired lease renew, got %v", err)
	}

	// Holder B takes over expired lease with strictly larger fencing token.
	tok2, err := s1.AcquireLease(ctx, domain.PlaneHost, "linux-node-a", "holder-b", 90*time.Second)
	if err != nil {
		t.Fatalf("Holder B takeover AcquireLease failed: %v", err)
	}
	if tok2 <= tok1 {
		t.Fatalf("expected strictly monotonic token tok2 > tok1, got tok1=%d tok2=%d", tok1, tok2)
	}

	// Stale holder A release fails with ErrLeaseLost.
	if err := s1.ReleaseLease(ctx, leaseKey, "holder-a", tok1); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("expected ErrLeaseLost on stale release by holder-a, got %v", err)
	}

	// Holder B releases with tok2.
	if err := s1.ReleaseLease(ctx, leaseKey, "holder-b", tok2); err != nil {
		t.Fatalf("Holder B ReleaseLease failed: %v", err)
	}
	if _, err := s1.GetLease(ctx, leaseKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after ReleaseLease, got %v", err)
	}

	// Holder C acquires after release -> strictly monotonic tok3 > tok2.
	tok3, err := s1.AcquireLease(ctx, domain.PlaneHost, "linux-node-a", "holder-c", 90*time.Second)
	if err != nil {
		t.Fatalf("Holder C AcquireLease failed: %v", err)
	}
	if tok3 <= tok2 {
		t.Fatalf("expected strictly monotonic token tok3 > tok2 after release, got tok2=%d tok3=%d", tok2, tok3)
	}

	// Across store restart: old writer_generation renew fails with ErrLeaseLost; after expiry new acquire yields tok4 > tok3.
	if err := s1.Close(); err != nil {
		t.Fatalf("close s1 before restart: %v", err)
	}

	s2, err := Open(dbPath, "hub-2")
	if err != nil {
		t.Fatalf("reopen s2 failed: %v", err)
	}
	defer func() { _ = s2.Close() }()
	s2.setClock(clock.Now)

	if s2.WriterGeneration() != 2 {
		t.Fatalf("expected WriterGeneration=2 on reopen, got %d", s2.WriterGeneration())
	}

	clock.Advance(10 * time.Second) // Still before holder-c expiry.
	if err := s2.RenewLease(ctx, leaseKey, "holder-c", tok3, 90*time.Second); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("expected ErrLeaseLost when renewing old writer_generation lease after restart, got %v", err)
	}
	if err := s2.ReleaseLease(ctx, leaseKey, "holder-c", tok3); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("expected ErrLeaseLost when releasing old writer_generation lease after restart, got %v", err)
	}
	if _, err := s2.AcquireLease(ctx, domain.PlaneHost, "linux-node-a", "holder-d", 90*time.Second); !errors.Is(err, ErrLeaseConflict) {
		t.Fatalf("expected ErrLeaseConflict before old lease expires after restart, got %v", err)
	}

	clock.Advance(85 * time.Second) // Total 95s > 90s TTL -> expired.
	tok4, err := s2.AcquireLease(ctx, domain.PlaneHost, "linux-node-a", "holder-d", 90*time.Second)
	if err != nil {
		t.Fatalf("Holder D AcquireLease after restart+expiry failed: %v", err)
	}
	if tok4 <= tok3 {
		t.Fatalf("expected strictly monotonic tok4 > tok3 across restart, got tok3=%d tok4=%d", tok3, tok4)
	}
	l4, err := s2.GetLease(ctx, leaseKey)
	if err != nil {
		t.Fatalf("GetLease after restart takeover: %v", err)
	}
	if l4.Holder != "holder-d" || l4.HubID != "hub-2" || l4.WriterGeneration != 2 || l4.FencingToken != tok4 {
		t.Fatalf("unexpected lease row after restart takeover: %+v", l4)
	}
}

func TestOutboxIdempotencyRetryAndDelivery(t *testing.T) {
	ctx := context.Background()
	s := openTempStore(t, filepath.Join(t.TempDir(), "outbox.db"), "hub-1")

	entry1 := domain.OutboxEntry{
		OutboxKey:   "obx-inc1-feishu-v1",
		IncidentID:  "inc-1",
		Channel:     "feishu",
		PayloadJSON: `{"incident_id":"inc-1","summary":"Disk usage 96%"}`,
	}

	inserted, err := s.EnqueueOutbox(ctx, entry1)
	if err != nil {
		t.Fatalf("first EnqueueOutbox failed: %v", err)
	}
	if !inserted {
		t.Fatalf("expected first EnqueueOutbox to return inserted=true")
	}

	// Duplicate outbox_key must be idempotent (false, nil).
	insertedDup, err := s.EnqueueOutbox(ctx, entry1)
	if err != nil {
		t.Fatalf("duplicate EnqueueOutbox failed: %v", err)
	}
	if insertedDup {
		t.Fatalf("expected duplicate EnqueueOutbox to return inserted=false")
	}

	pending, err := s.ListPendingOutbox(ctx, 5)
	if err != nil {
		t.Fatalf("ListPendingOutbox(5) failed: %v", err)
	}
	if len(pending) != 1 || pending[0].OutboxKey != entry1.OutboxKey || pending[0].DeliveryState != "pending" || pending[0].Attempts != 0 {
		t.Fatalf("unexpected pending outbox list: %+v", pending)
	}

	// Fail attempts 1 and 2: remains eligible while attempts < 3.
	if err := s.MarkOutboxFailed(ctx, entry1.OutboxKey, "http 502 bad gateway"); err != nil {
		t.Fatalf("MarkOutboxFailed #1: %v", err)
	}
	pending, err = s.ListPendingOutbox(ctx, 3)
	if err != nil {
		t.Fatalf("ListPendingOutbox(3) after fail #1: %v", err)
	}
	if len(pending) != 1 || pending[0].Attempts != 1 || pending[0].DeliveryState != "failed" {
		t.Fatalf("expected entry1 with attempts=1, got %+v", pending)
	}

	var lastErr string
	if err := s.db.QueryRowContext(ctx, `SELECT last_error FROM dispatch_outbox WHERE outbox_key = ?`, entry1.OutboxKey).Scan(&lastErr); err != nil {
		t.Fatalf("query last_error: %v", err)
	}
	if lastErr != "http 502 bad gateway" {
		t.Fatalf("expected recorded last_error %q, got %q", "http 502 bad gateway", lastErr)
	}

	if err := s.MarkOutboxFailed(ctx, entry1.OutboxKey, "http 503 unavailable"); err != nil {
		t.Fatalf("MarkOutboxFailed #2: %v", err)
	}
	pending, err = s.ListPendingOutbox(ctx, 3)
	if err != nil {
		t.Fatalf("ListPendingOutbox(3) after fail #2: %v", err)
	}
	if len(pending) != 1 || pending[0].Attempts != 2 {
		t.Fatalf("expected entry1 with attempts=2, got %+v", pending)
	}

	// Fail attempt 3: disappears from ListPendingOutbox(ctx, 3), still visible under maxAttempts=5.
	if err := s.MarkOutboxFailed(ctx, entry1.OutboxKey, "context deadline exceeded"); err != nil {
		t.Fatalf("MarkOutboxFailed #3: %v", err)
	}
	pendingAt3, err := s.ListPendingOutbox(ctx, 3)
	if err != nil {
		t.Fatalf("ListPendingOutbox(3) after fail #3: %v", err)
	}
	if len(pendingAt3) != 0 {
		t.Fatalf("expected entry1 to disappear at attempts==3 for maxAttempts=3, got %+v", pendingAt3)
	}
	pendingAt5, err := s.ListPendingOutbox(ctx, 5)
	if err != nil {
		t.Fatalf("ListPendingOutbox(5) after fail #3: %v", err)
	}
	if len(pendingAt5) != 1 || pendingAt5[0].Attempts != 3 {
		t.Fatalf("expected entry1 with attempts=3 under maxAttempts=5, got %+v", pendingAt5)
	}

	// Second entry marked delivered disappears from ListPendingOutbox.
	entry2 := domain.OutboxEntry{
		OutboxKey:   "obx-inc2-plannotator-v1",
		IncidentID:  "inc-2",
		Channel:     "plannotator",
		PayloadJSON: `{"incident_id":"inc-2"}`,
	}
	if inserted, err := s.EnqueueOutbox(ctx, entry2); err != nil || !inserted {
		t.Fatalf("enqueue entry2 failed: inserted=%v err=%v", inserted, err)
	}
	pendingBeforeDeliver, err := s.ListPendingOutbox(ctx, 3)
	if err != nil {
		t.Fatalf("ListPendingOutbox(3) before deliver: %v", err)
	}
	if len(pendingBeforeDeliver) != 1 || pendingBeforeDeliver[0].OutboxKey != entry2.OutboxKey {
		t.Fatalf("expected entry2 in ListPendingOutbox(3) before deliver, got %+v", pendingBeforeDeliver)
	}
	if err := s.MarkOutboxDelivered(ctx, entry2.OutboxKey); err != nil {
		t.Fatalf("MarkOutboxDelivered failed: %v", err)
	}
	pendingAfterDeliver, err := s.ListPendingOutbox(ctx, 3)
	if err != nil {
		t.Fatalf("ListPendingOutbox(3) after deliver: %v", err)
	}
	if len(pendingAfterDeliver) != 0 {
		t.Fatalf("expected delivered entry2 to disappear from ListPendingOutbox(3), got %+v", pendingAfterDeliver)
	}
	pendingAt5AfterDeliver, err := s.ListPendingOutbox(ctx, 5)
	if err != nil {
		t.Fatalf("ListPendingOutbox(5) after deliver: %v", err)
	}
	if len(pendingAt5AfterDeliver) != 1 || pendingAt5AfterDeliver[0].OutboxKey != entry1.OutboxKey {
		t.Fatalf("expected only entry1 under maxAttempts=5 after entry2 delivered, got %+v", pendingAt5AfterDeliver)
	}

	// Unknown key returns ErrNotFound.
	if err := s.MarkOutboxDelivered(ctx, "obx-does-not-exist"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound from MarkOutboxDelivered on unknown key, got %v", err)
	}
	if err := s.MarkOutboxFailed(ctx, "obx-does-not-exist", "boom"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound from MarkOutboxFailed on unknown key, got %v", err)
	}
}

func TestOutboxTwoPhaseSendingRecoveryAndAmbiguous(t *testing.T) {
	ctx := context.Background()
	s := openTempStore(t, filepath.Join(t.TempDir(), "outbox_2pc.db"), "hub-1")

	feishuEntry := domain.OutboxEntry{
		OutboxKey:   "obx-feishu-crash-1",
		IncidentID:  "inc-crash-1",
		Channel:     "feishu",
		PayloadJSON: `{"incident_id":"inc-crash-1","summary":"Disk full"}`,
	}
	retryEntry := domain.OutboxEntry{
		OutboxKey:   "obx-retry-2",
		IncidentID:  "inc-retry-2",
		Channel:     "plannotator",
		PayloadJSON: `{"incident_id":"inc-retry-2","summary":"Pod crashloop"}`,
	}
	for _, entry := range []domain.OutboxEntry{feishuEntry, retryEntry} {
		if inserted, err := s.EnqueueOutbox(ctx, entry); err != nil || !inserted {
			t.Fatalf("EnqueueOutbox(%s) failed: inserted=%v err=%v", entry.OutboxKey, inserted, err)
		}
	}

	// Empty key validation & unknown key behavior.
	if _, err := s.MarkOutboxSending(ctx, ""); err == nil {
		t.Fatalf("expected error on empty outboxKey for MarkOutboxSending")
	}
	if claimed, err := s.MarkOutboxSending(ctx, "obx-unknown"); err != nil || claimed {
		t.Fatalf("expected (false, nil) for unknown key in MarkOutboxSending, got (%v, %v)", claimed, err)
	}
	if err := s.MarkOutboxAmbiguous(ctx, "", "reason"); err == nil {
		t.Fatalf("expected error on empty outboxKey for MarkOutboxAmbiguous")
	}
	if err := s.MarkOutboxAmbiguous(ctx, "obx-unknown", "reason"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound from MarkOutboxAmbiguous on unknown key, got %v", err)
	}

	// Concurrent claim race on feishuEntry: exactly 1 caller must win MarkOutboxSending.
	const contenders = 8
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		wins     int
		claimErr error
	)
	for i := 0; i < contenders; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := s.MarkOutboxSending(ctx, feishuEntry.OutboxKey)
			mu.Lock()
			defer mu.Unlock()
			if err != nil && claimErr == nil {
				claimErr = err
			}
			if ok {
				wins++
			}
		}()
	}
	wg.Wait()
	if claimErr != nil {
		t.Fatalf("concurrent MarkOutboxSending failed: %v", claimErr)
	}
	if wins != 1 {
		t.Fatalf("expected exactly 1 winner from concurrent MarkOutboxSending, got %d", wins)
	}

	// Second sequential claim on 'sending' row must return false without incrementing attempts.
	if claimed, err := s.MarkOutboxSending(ctx, feishuEntry.OutboxKey); err != nil || claimed {
		t.Fatalf("expected second MarkOutboxSending on sending row to return (false, nil), got (%v, %v)", claimed, err)
	}

	// ListSendingOutbox returns feishuEntry with attempts=1; ListPendingOutbox excludes it.
	sending, err := s.ListSendingOutbox(ctx)
	if err != nil {
		t.Fatalf("ListSendingOutbox failed: %v", err)
	}
	if len(sending) != 1 || sending[0].OutboxKey != feishuEntry.OutboxKey ||
		sending[0].DeliveryState != "sending" || sending[0].Attempts != 1 {
		t.Fatalf("unexpected ListSendingOutbox result: %+v", sending)
	}

	pending, err := s.ListPendingOutbox(ctx, 5)
	if err != nil {
		t.Fatalf("ListPendingOutbox failed: %v", err)
	}
	if len(pending) != 1 || pending[0].OutboxKey != retryEntry.OutboxKey {
		t.Fatalf("expected ListPendingOutbox to exclude 'sending' row and return only retryEntry, got %+v", pending)
	}

	// Simulate crash recovery for non-idempotent Feishu channel -> MarkOutboxAmbiguous.
	const ambiguousReason = "process crashed while delivery was in-flight"
	if err := s.MarkOutboxAmbiguous(ctx, feishuEntry.OutboxKey, ambiguousReason); err != nil {
		t.Fatalf("MarkOutboxAmbiguous failed: %v", err)
	}

	// After MarkOutboxAmbiguous: absent from both ListSendingOutbox and ListPendingOutbox,
	// cannot be re-claimed by MarkOutboxSending, and reason persisted in last_error.
	sendingAfter, err := s.ListSendingOutbox(ctx)
	if err != nil || len(sendingAfter) != 0 {
		t.Fatalf("expected 0 sending rows after MarkOutboxAmbiguous, got %+v err=%v", sendingAfter, err)
	}
	if claimed, err := s.MarkOutboxSending(ctx, feishuEntry.OutboxKey); err != nil || claimed {
		t.Fatalf("expected MarkOutboxSending on ambiguous_sent row to return (false, nil), got (%v, %v)", claimed, err)
	}
	var gotState, gotReason string
	var gotAttempts int
	if err := s.db.QueryRowContext(ctx,
		`SELECT delivery_state, attempts, last_error FROM dispatch_outbox WHERE outbox_key = ?`,
		feishuEntry.OutboxKey,
	).Scan(&gotState, &gotAttempts, &gotReason); err != nil {
		t.Fatalf("query ambiguous_sent row: %v", err)
	}
	if gotState != "ambiguous_sent" || gotAttempts != 1 || gotReason != ambiguousReason {
		t.Fatalf("unexpected ambiguous_sent row state=%q attempts=%d last_error=%q", gotState, gotAttempts, gotReason)
	}
	pendingAfterAmbiguous, err := s.ListPendingOutbox(ctx, 5)
	if err != nil {
		t.Fatalf("ListPendingOutbox after ambiguous: %v", err)
	}
	if len(pendingAfterAmbiguous) != 1 || pendingAfterAmbiguous[0].OutboxKey != retryEntry.OutboxKey {
		t.Fatalf("expected ListPendingOutbox to exclude ambiguous_sent row, got %+v", pendingAfterAmbiguous)
	}

	// Two-phase send failure & retry on retryEntry:
	// pending -> MarkOutboxSending (attempts=1) -> MarkOutboxFailed (state=failed, attempts stays 1)
	// -> MarkOutboxSending (attempts=2) -> MarkOutboxDelivered -> cannot claim again.
	if claimed, err := s.MarkOutboxSending(ctx, retryEntry.OutboxKey); err != nil || !claimed {
		t.Fatalf("claim retryEntry #1: claimed=%v err=%v", claimed, err)
	}
	if err := s.MarkOutboxFailed(ctx, retryEntry.OutboxKey, "temporary 503"); err != nil {
		t.Fatalf("MarkOutboxFailed after sending: %v", err)
	}
	retryPending, err := s.ListPendingOutbox(ctx, 5)
	if err != nil {
		t.Fatalf("ListPendingOutbox after two-phase fail: %v", err)
	}
	if len(retryPending) != 1 || retryPending[0].DeliveryState != "failed" || retryPending[0].Attempts != 1 {
		t.Fatalf("expected failed entry with attempts=1 (no double increment), got %+v", retryPending)
	}
	if claimed, err := s.MarkOutboxSending(ctx, retryEntry.OutboxKey); err != nil || !claimed {
		t.Fatalf("re-claim failed retryEntry #2: claimed=%v err=%v", claimed, err)
	}
	sendingRetry, err := s.ListSendingOutbox(ctx)
	if err != nil || len(sendingRetry) != 1 || sendingRetry[0].Attempts != 2 {
		t.Fatalf("expected retryEntry in sending with attempts=2, got %+v err=%v", sendingRetry, err)
	}
	if err := s.MarkOutboxDelivered(ctx, retryEntry.OutboxKey); err != nil {
		t.Fatalf("MarkOutboxDelivered retryEntry: %v", err)
	}
	if claimed, err := s.MarkOutboxSending(ctx, retryEntry.OutboxKey); err != nil || claimed {
		t.Fatalf("expected MarkOutboxSending on delivered row to return (false, nil), got (%v, %v)", claimed, err)
	}

	// Terminal / quarantined state guards: MarkOutboxFailed cannot regress delivered or ambiguous_sent,
	// and MarkOutboxAmbiguous cannot downgrade delivered.
	if err := s.MarkOutboxFailed(ctx, feishuEntry.OutboxKey, "stale failure"); err == nil {
		t.Fatalf("expected MarkOutboxFailed to reject regressing ambiguous_sent row")
	}
	if err := s.MarkOutboxFailed(ctx, retryEntry.OutboxKey, "stale failure"); err == nil {
		t.Fatalf("expected MarkOutboxFailed to reject regressing delivered row")
	}
	if err := s.MarkOutboxAmbiguous(ctx, retryEntry.OutboxKey, "late recovery"); err == nil {
		t.Fatalf("expected MarkOutboxAmbiguous to reject downgrading delivered row")
	}
	if pendingFinal, err := s.ListPendingOutbox(ctx, 5); err != nil || len(pendingFinal) != 0 {
		t.Fatalf("expected 0 pending entries after terminal/quarantined guards, got %+v err=%v", pendingFinal, err)
	}
}

func TestOutboxRecentAndCountsByState(t *testing.T) {
	ctx := context.Background()

	t.Run("empty_table", func(t *testing.T) {
		s := openTempStore(t, filepath.Join(t.TempDir(), "outbox_empty.db"), "hub-1")

		for _, limit := range []int{-10, 0, 1, 100, 600} {
			entries, err := s.ListRecentOutbox(ctx, limit)
			if err != nil {
				t.Fatalf("ListRecentOutbox(%d) on empty table failed: %v", limit, err)
			}
			if entries == nil {
				t.Fatalf("ListRecentOutbox(%d) on empty table returned nil slice", limit)
			}
			if len(entries) != 0 {
				t.Fatalf("ListRecentOutbox(%d) on empty table returned %d entries, want 0", limit, len(entries))
			}
			encoded, err := json.Marshal(entries)
			if err != nil {
				t.Fatalf("json.Marshal empty outbox slice: %v", err)
			}
			if string(encoded) != "[]" {
				t.Fatalf("expected empty outbox slice JSON [], got %s", string(encoded))
			}
		}

		counts, err := s.OutboxCountsByState(ctx)
		if err != nil {
			t.Fatalf("OutboxCountsByState on empty table failed: %v", err)
		}
		if counts == nil {
			t.Fatalf("OutboxCountsByState on empty table returned nil map")
		}
		if len(counts) != 0 {
			t.Fatalf("OutboxCountsByState on empty table returned %+v, want empty map", counts)
		}
		encodedCounts, err := json.Marshal(counts)
		if err != nil {
			t.Fatalf("json.Marshal empty outbox counts: %v", err)
		}
		if string(encodedCounts) != "{}" {
			t.Fatalf("expected empty outbox counts JSON {}, got %s", string(encodedCounts))
		}
	})

	t.Run("multi_state_ordering_tiebreak_and_truncation", func(t *testing.T) {
		s := openTempStore(t, filepath.Join(t.TempDir(), "outbox_multi_state.db"), "hub-1")
		base := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
		clock := newFakeClock(base)
		s.setClock(clock.Now)

		seed := []domain.OutboxEntry{
			{
				OutboxKey:   "obx-01-pending-oldest",
				IncidentID:  "inc-linux-node-a-1",
				Channel:     "feishu",
				PayloadJSON: `{"target":"host:linux-node-a","symptom":"disk_high"}`,
				UpdatedAt:   base.Add(1 * time.Second),
			},
			{
				OutboxKey:   "obx-02-delivered-early",
				IncidentID:  "inc-linux-node-b-1",
				Channel:     "plannotator",
				PayloadJSON: `{"target":"host:linux-node-b","symptom":"unit_failed"}`,
				UpdatedAt:   base.Add(2 * time.Second),
			},
			{
				OutboxKey:   "obx-03-failed",
				IncidentID:  "inc-mac-node-a-1",
				Channel:     "feishu",
				PayloadJSON: `{"target":"host:mac-node-a","symptom":"launchd_exit"}`,
				UpdatedAt:   base.Add(2 * time.Second),
			},
			{
				OutboxKey:   "obx-04-ambiguous",
				IncidentID:  "inc-k8s-worker-1",
				Channel:     "feishu",
				PayloadJSON: `{"target":"k8s:cluster-readonly/default/web","symptom":"crashloop"}`,
				UpdatedAt:   base.Add(2 * time.Second),
			},
			// Insert obx-05-tie-b BEFORE obx-05-tie-a at the exact same timestamp to verify outbox_key ASC tie-breaking.
			{
				OutboxKey:   "obx-05-tie-b",
				IncidentID:  "inc-linux-node-a-2",
				Channel:     "plannotator",
				PayloadJSON: `{"target":"host:linux-node-a","symptom":"oom"}`,
				UpdatedAt:   base.Add(5 * time.Second),
			},
			{
				OutboxKey:   "obx-05-tie-a",
				IncidentID:  "inc-linux-node-b-2",
				Channel:     "feishu",
				PayloadJSON: `{"target":"host:linux-node-b","symptom":"oom"}`,
				UpdatedAt:   base.Add(4 * time.Second),
			},
			{
				OutboxKey:   "obx-06-delivered-latest",
				IncidentID:  "inc-k8s-worker-2",
				Channel:     "plannotator",
				PayloadJSON: `{"target":"k8s:cluster-readonly/default/api","symptom":"probe_fail"}`,
				UpdatedAt:   base.Add(3 * time.Second),
			},
		}
		for _, entry := range seed {
			if inserted, err := s.EnqueueOutbox(ctx, entry); err != nil || !inserted {
				t.Fatalf("EnqueueOutbox(%s) failed: inserted=%v err=%v", entry.OutboxKey, inserted, err)
			}
		}

		// Transition entries across all 5 states with deterministic timestamps:
		// t+2s: obx-02-delivered-early -> delivered
		clock.Advance(2 * time.Second)
		if err := s.MarkOutboxDelivered(ctx, "obx-02-delivered-early"); err != nil {
			t.Fatalf("MarkOutboxDelivered early: %v", err)
		}

		// t+3s: obx-03-failed -> sending -> failed (attempts=1)
		clock.Advance(1 * time.Second)
		if claimed, err := s.MarkOutboxSending(ctx, "obx-03-failed"); err != nil || !claimed {
			t.Fatalf("MarkOutboxSending failed entry: claimed=%v err=%v", claimed, err)
		}
		if err := s.MarkOutboxFailed(ctx, "obx-03-failed", "http 503 upstream"); err != nil {
			t.Fatalf("MarkOutboxFailed: %v", err)
		}

		// t+4s: obx-04-ambiguous -> sending -> ambiguous_sent (attempts=1)
		clock.Advance(1 * time.Second)
		if claimed, err := s.MarkOutboxSending(ctx, "obx-04-ambiguous"); err != nil || !claimed {
			t.Fatalf("MarkOutboxSending ambiguous entry: claimed=%v err=%v", claimed, err)
		}
		if err := s.MarkOutboxAmbiguous(ctx, "obx-04-ambiguous", "interrupted in-flight"); err != nil {
			t.Fatalf("MarkOutboxAmbiguous: %v", err)
		}

		// t+5s: obx-05-tie-a -> sending (exact same updated_at as obx-05-tie-b!)
		clock.Advance(1 * time.Second)
		if claimed, err := s.MarkOutboxSending(ctx, "obx-05-tie-a"); err != nil || !claimed {
			t.Fatalf("MarkOutboxSending tie-a: claimed=%v err=%v", claimed, err)
		}

		// t+6s: obx-06-delivered-latest -> sending -> delivered (attempts=1)
		clock.Advance(1 * time.Second)
		if claimed, err := s.MarkOutboxSending(ctx, "obx-06-delivered-latest"); err != nil || !claimed {
			t.Fatalf("MarkOutboxSending latest: claimed=%v err=%v", claimed, err)
		}
		if err := s.MarkOutboxDelivered(ctx, "obx-06-delivered-latest"); err != nil {
			t.Fatalf("MarkOutboxDelivered latest: %v", err)
		}

		// Verify OutboxCountsByState across all 5 delivery states.
		counts, err := s.OutboxCountsByState(ctx)
		if err != nil {
			t.Fatalf("OutboxCountsByState failed: %v", err)
		}
		wantCounts := map[string]int{
			"pending":        2,
			"sending":        1,
			"delivered":      2,
			"failed":         1,
			"ambiguous_sent": 1,
		}
		if len(counts) != len(wantCounts) {
			t.Fatalf("OutboxCountsByState len=%d (%+v), want %d (%+v)", len(counts), counts, len(wantCounts), wantCounts)
		}
		for state, want := range wantCounts {
			if got := counts[state]; got != want {
				t.Fatalf("OutboxCountsByState[%q] = %d, want %d (full=%+v)", state, got, want, counts)
			}
		}

		// Verify ListRecentOutbox returns all 7 entries ordered by updated_at DESC, outbox_key ASC.
		all, err := s.ListRecentOutbox(ctx, 20)
		if err != nil {
			t.Fatalf("ListRecentOutbox(20) failed: %v", err)
		}
		wantOrder := []struct {
			key      string
			state    string
			attempts int
			ts       time.Time
		}{
			{"obx-06-delivered-latest", "delivered", 1, base.Add(6 * time.Second)},
			{"obx-05-tie-a", "sending", 1, base.Add(5 * time.Second)},
			{"obx-05-tie-b", "pending", 0, base.Add(5 * time.Second)},
			{"obx-04-ambiguous", "ambiguous_sent", 1, base.Add(4 * time.Second)},
			{"obx-03-failed", "failed", 1, base.Add(3 * time.Second)},
			{"obx-02-delivered-early", "delivered", 0, base.Add(2 * time.Second)},
			{"obx-01-pending-oldest", "pending", 0, base.Add(1 * time.Second)},
		}
		if len(all) != len(wantOrder) {
			t.Fatalf("ListRecentOutbox(20) len=%d, want %d", len(all), len(wantOrder))
		}
		for i, want := range wantOrder {
			got := all[i]
			if got.OutboxKey != want.key || got.DeliveryState != want.state || got.Attempts != want.attempts || !got.UpdatedAt.Equal(want.ts) {
				t.Fatalf("ListRecentOutbox[%d] = {key=%q state=%q attempts=%d ts=%v}, want {key=%q state=%q attempts=%d ts=%v}",
					i, got.OutboxKey, got.DeliveryState, got.Attempts, got.UpdatedAt,
					want.key, want.state, want.attempts, want.ts)
			}
		}

		// Verify truncation respects limit and preserves tie-break boundary.
		top2, err := s.ListRecentOutbox(ctx, 2)
		if err != nil {
			t.Fatalf("ListRecentOutbox(2) failed: %v", err)
		}
		if len(top2) != 2 || top2[0].OutboxKey != "obx-06-delivered-latest" || top2[1].OutboxKey != "obx-05-tie-a" {
			t.Fatalf("unexpected ListRecentOutbox(2): %+v", top2)
		}

		// Completing the sole 'sending' row removes 'sending' from counts and promotes it to the newest row.
		clock.Advance(1 * time.Second)
		if err := s.MarkOutboxDelivered(ctx, "obx-05-tie-a"); err != nil {
			t.Fatalf("MarkOutboxDelivered tie-a: %v", err)
		}
		countsAfter, err := s.OutboxCountsByState(ctx)
		if err != nil {
			t.Fatalf("OutboxCountsByState after transition failed: %v", err)
		}
		if _, exists := countsAfter["sending"]; exists {
			t.Fatalf("expected 'sending' key to be absent when count drops to 0, got %+v", countsAfter)
		}
		if countsAfter["delivered"] != 3 || countsAfter["pending"] != 2 || countsAfter["failed"] != 1 || countsAfter["ambiguous_sent"] != 1 {
			t.Fatalf("unexpected counts after completing sending row: %+v", countsAfter)
		}
		top1, err := s.ListRecentOutbox(ctx, 1)
		if err != nil {
			t.Fatalf("ListRecentOutbox(1) failed: %v", err)
		}
		if len(top1) != 1 || top1[0].OutboxKey != "obx-05-tie-a" || top1[0].DeliveryState != "delivered" {
			t.Fatalf("expected obx-05-tie-a to become newest entry after update, got %+v", top1)
		}
	})

	t.Run("limit_default_and_clamp", func(t *testing.T) {
		s := openTempStore(t, ":memory:", "hub-limit-test")
		base := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)

		const totalRows = 520
		for i := 0; i < totalRows; i++ {
			state := "pending"
			switch i % 5 {
			case 1:
				state = "sending"
			case 2:
				state = "delivered"
			case 3:
				state = "failed"
			case 4:
				state = "ambiguous_sent"
			}
			entry := domain.OutboxEntry{
				OutboxKey:     fmt.Sprintf("obx-%04d", i),
				IncidentID:    fmt.Sprintf("inc-node-%02d", i%10),
				Channel:       "feishu",
				PayloadJSON:   fmt.Sprintf(`{"seq":%d}`, i),
				DeliveryState: state,
				Attempts:      i % 4,
				UpdatedAt:     base.Add(time.Duration(i) * time.Second),
			}
			if inserted, err := s.EnqueueOutbox(ctx, entry); err != nil || !inserted {
				t.Fatalf("EnqueueOutbox(%d) failed: inserted=%v err=%v", i, inserted, err)
			}
		}

		// Default limit when limit <= 0 is 100.
		for _, rawLimit := range []int{0, -1, -250} {
			entries, err := s.ListRecentOutbox(ctx, rawLimit)
			if err != nil {
				t.Fatalf("ListRecentOutbox(%d) failed: %v", rawLimit, err)
			}
			if len(entries) != 100 {
				t.Fatalf("ListRecentOutbox(%d) len=%d, want 100", rawLimit, len(entries))
			}
			if entries[0].OutboxKey != "obx-0519" || entries[99].OutboxKey != "obx-0420" {
				t.Fatalf("ListRecentOutbox(%d) range = [%s .. %s], want [obx-0519 .. obx-0420]",
					rawLimit, entries[0].OutboxKey, entries[99].OutboxKey)
			}
		}

		// Exact limit within (0, 500].
		exact25, err := s.ListRecentOutbox(ctx, 25)
		if err != nil {
			t.Fatalf("ListRecentOutbox(25) failed: %v", err)
		}
		if len(exact25) != 25 || exact25[0].OutboxKey != "obx-0519" || exact25[24].OutboxKey != "obx-0495" {
			t.Fatalf("ListRecentOutbox(25) mismatch: len=%d first=%s last=%s",
				len(exact25), exact25[0].OutboxKey, exact25[len(exact25)-1].OutboxKey)
		}

		// Clamp limit > 500 to 500.
		for _, rawLimit := range []int{500, 501, 2000} {
			entries, err := s.ListRecentOutbox(ctx, rawLimit)
			if err != nil {
				t.Fatalf("ListRecentOutbox(%d) failed: %v", rawLimit, err)
			}
			if len(entries) != 500 {
				t.Fatalf("ListRecentOutbox(%d) len=%d, want 500", rawLimit, len(entries))
			}
			if entries[0].OutboxKey != "obx-0519" || entries[499].OutboxKey != "obx-0020" {
				t.Fatalf("ListRecentOutbox(%d) range = [%s .. %s], want [obx-0519 .. obx-0020]",
					rawLimit, entries[0].OutboxKey, entries[499].OutboxKey)
			}
		}

		counts, err := s.OutboxCountsByState(ctx)
		if err != nil {
			t.Fatalf("OutboxCountsByState(520 rows) failed: %v", err)
		}
		sum := 0
		for _, n := range counts {
			sum += n
		}
		if sum != totalRows {
			t.Fatalf("OutboxCountsByState total=%d (%+v), want %d", sum, counts, totalRows)
		}
		for _, st := range []string{"pending", "sending", "delivered", "failed", "ambiguous_sent"} {
			if counts[st] != totalRows/5 {
				t.Fatalf("OutboxCountsByState[%q]=%d, want %d", st, counts[st], totalRows/5)
			}
		}
	})

	t.Run("closed_store_and_canceled_context", func(t *testing.T) {
		s, err := Open(filepath.Join(t.TempDir(), "outbox_closed.db"), "hub-closed")
		if err != nil {
			t.Fatalf("Open failed: %v", err)
		}

		canceledCtx, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := s.ListRecentOutbox(canceledCtx, 10); err == nil {
			t.Fatalf("expected error from ListRecentOutbox with canceled context")
		}
		if _, err := s.OutboxCountsByState(canceledCtx); err == nil {
			t.Fatalf("expected error from OutboxCountsByState with canceled context")
		}

		if err := s.Close(); err != nil {
			t.Fatalf("Close failed: %v", err)
		}
		if _, err := s.ListRecentOutbox(ctx, 10); !errors.Is(err, ErrStoreClosed) {
			t.Fatalf("expected ErrStoreClosed from ListRecentOutbox after Close, got %v", err)
		}
		if _, err := s.OutboxCountsByState(ctx); !errors.Is(err, ErrStoreClosed) {
			t.Fatalf("expected ErrStoreClosed from OutboxCountsByState after Close, got %v", err)
		}
	})
}

func TestOutboxReadQueriesConcurrentSafety(t *testing.T) {
	ctx := context.Background()
	s := openTempStore(t, filepath.Join(t.TempDir(), "outbox_concurrent.db"), "hub-concurrent")

	const initialRows = 5
	for i := 0; i < initialRows; i++ {
		key := fmt.Sprintf("obx-seed-%02d", i)
		if inserted, err := s.EnqueueOutbox(ctx, domain.OutboxEntry{
			OutboxKey:   key,
			IncidentID:  fmt.Sprintf("inc-linux-node-%02d", i),
			Channel:     "feishu",
			PayloadJSON: fmt.Sprintf(`{"seed":%d}`, i),
		}); err != nil || !inserted {
			t.Fatalf("seed EnqueueOutbox(%s) failed: inserted=%v err=%v", key, inserted, err)
		}
	}
	if err := s.MarkOutboxDelivered(ctx, "obx-seed-00"); err != nil {
		t.Fatalf("seed deliver: %v", err)
	}
	if _, err := s.MarkOutboxSending(ctx, "obx-seed-01"); err != nil {
		t.Fatalf("seed sending: %v", err)
	}
	if err := s.MarkOutboxFailed(ctx, "obx-seed-02", "http 502"); err != nil {
		t.Fatalf("seed failed: %v", err)
	}
	if _, err := s.MarkOutboxSending(ctx, "obx-seed-03"); err != nil {
		t.Fatalf("seed sending before ambiguous: %v", err)
	}
	if err := s.MarkOutboxAmbiguous(ctx, "obx-seed-03", "crash recovery"); err != nil {
		t.Fatalf("seed ambiguous: %v", err)
	}

	const (
		numWriters = 3
		writerOps  = 6
		numReaders = 4
		readerOps  = 15
	)

	var (
		wg    sync.WaitGroup
		errMu sync.Mutex
		errs  []error
	)
	recordErr := func(err error) {
		if err == nil {
			return
		}
		errMu.Lock()
		errs = append(errs, err)
		errMu.Unlock()
	}

	for w := 0; w < numWriters; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := 0; i < writerOps; i++ {
				key := fmt.Sprintf("obx-w%d-i%02d", workerID, i)
				if _, err := s.EnqueueOutbox(ctx, domain.OutboxEntry{
					OutboxKey:   key,
					IncidentID:  fmt.Sprintf("inc-worker-node-%d-%d", workerID, i),
					Channel:     "plannotator",
					PayloadJSON: fmt.Sprintf(`{"worker":%d,"op":%d}`, workerID, i),
				}); err != nil {
					recordErr(fmt.Errorf("writer %d-%d EnqueueOutbox: %w", workerID, i, err))
					return
				}

				switch i % 4 {
				case 0:
					if _, err := s.MarkOutboxSending(ctx, key); err != nil {
						recordErr(fmt.Errorf("writer %d-%d MarkOutboxSending: %w", workerID, i, err))
						return
					}
					if err := s.MarkOutboxDelivered(ctx, key); err != nil {
						recordErr(fmt.Errorf("writer %d-%d MarkOutboxDelivered: %w", workerID, i, err))
						return
					}
				case 1:
					if _, err := s.MarkOutboxSending(ctx, key); err != nil {
						recordErr(fmt.Errorf("writer %d-%d MarkOutboxSending: %w", workerID, i, err))
						return
					}
					if err := s.MarkOutboxFailed(ctx, key, "temporary timeout"); err != nil {
						recordErr(fmt.Errorf("writer %d-%d MarkOutboxFailed: %w", workerID, i, err))
						return
					}
				case 2:
					if _, err := s.MarkOutboxSending(ctx, key); err != nil {
						recordErr(fmt.Errorf("writer %d-%d MarkOutboxSending: %w", workerID, i, err))
						return
					}
					if err := s.MarkOutboxAmbiguous(ctx, key, "simulated interrupted send"); err != nil {
						recordErr(fmt.Errorf("writer %d-%d MarkOutboxAmbiguous: %w", workerID, i, err))
						return
					}
				case 3:
					// Leave as pending or sending to keep active mix while readers scan.
					if workerID%2 == 0 {
						if _, err := s.MarkOutboxSending(ctx, key); err != nil {
							recordErr(fmt.Errorf("writer %d-%d MarkOutboxSending: %w", workerID, i, err))
							return
						}
					}
				}
			}
		}(w)
	}

	for r := 0; r < numReaders; r++ {
		wg.Add(1)
		go func(readerID int) {
			defer wg.Done()
			limits := []int{0, 5, 100, 600}
			for i := 0; i < readerOps; i++ {
				reqLimit := limits[i%len(limits)]
				effectiveLimit := reqLimit
				if effectiveLimit <= 0 {
					effectiveLimit = 100
				} else if effectiveLimit > 500 {
					effectiveLimit = 500
				}

				entries, err := s.ListRecentOutbox(ctx, reqLimit)
				if err != nil {
					recordErr(fmt.Errorf("reader %d-%d ListRecentOutbox(%d): %w", readerID, i, reqLimit, err))
					return
				}
				if entries == nil {
					recordErr(fmt.Errorf("reader %d-%d ListRecentOutbox(%d) returned nil", readerID, i, reqLimit))
					return
				}
				if len(entries) > effectiveLimit {
					recordErr(fmt.Errorf("reader %d-%d ListRecentOutbox(%d) len=%d exceeds effective limit %d", readerID, i, reqLimit, len(entries), effectiveLimit))
					return
				}
				for j := 1; j < len(entries); j++ {
					prev := entries[j-1]
					cur := entries[j]
					if prev.UpdatedAt.Before(cur.UpdatedAt) || (prev.UpdatedAt.Equal(cur.UpdatedAt) && prev.OutboxKey >= cur.OutboxKey) {
						recordErr(fmt.Errorf("reader %d-%d out-of-order entries at %d: prev=(%s,%v) cur=(%s,%v)",
							readerID, i, j, prev.OutboxKey, prev.UpdatedAt, cur.OutboxKey, cur.UpdatedAt))
						return
					}
				}

				counts, err := s.OutboxCountsByState(ctx)
				if err != nil {
					recordErr(fmt.Errorf("reader %d-%d OutboxCountsByState: %w", readerID, i, err))
					return
				}
				if counts == nil {
					recordErr(fmt.Errorf("reader %d-%d OutboxCountsByState returned nil", readerID, i))
					return
				}
				total := 0
				for st, n := range counts {
					if n <= 0 {
						recordErr(fmt.Errorf("reader %d-%d OutboxCountsByState returned non-positive count %d for %q", readerID, i, n, st))
						return
					}
					total += n
				}
				if total < initialRows {
					recordErr(fmt.Errorf("reader %d-%d OutboxCountsByState total=%d < initialRows=%d", readerID, i, total, initialRows))
					return
				}
			}
		}(r)
	}

	wg.Wait()
	if len(errs) > 0 {
		t.Fatalf("concurrent outbox read/write encountered %d error(s); first: %v", len(errs), errs[0])
	}

	const expectedTotal = initialRows + numWriters*writerOps
	finalCounts, err := s.OutboxCountsByState(ctx)
	if err != nil {
		t.Fatalf("final OutboxCountsByState failed: %v", err)
	}
	gotTotal := 0
	for _, n := range finalCounts {
		gotTotal += n
	}
	if gotTotal != expectedTotal {
		t.Fatalf("final OutboxCountsByState total=%d (%+v), want %d", gotTotal, finalCounts, expectedTotal)
	}

	finalEntries, err := s.ListRecentOutbox(ctx, 500)
	if err != nil {
		t.Fatalf("final ListRecentOutbox(500) failed: %v", err)
	}
	if len(finalEntries) != expectedTotal {
		t.Fatalf("final ListRecentOutbox(500) len=%d, want %d", len(finalEntries), expectedTotal)
	}
	for j := 1; j < len(finalEntries); j++ {
		prev := finalEntries[j-1]
		cur := finalEntries[j]
		if prev.UpdatedAt.Before(cur.UpdatedAt) || (prev.UpdatedAt.Equal(cur.UpdatedAt) && prev.OutboxKey >= cur.OutboxKey) {
			t.Fatalf("final ListRecentOutbox out of order at %d: prev=(%s,%v) cur=(%s,%v)",
				j, prev.OutboxKey, prev.UpdatedAt, cur.OutboxKey, cur.UpdatedAt)
		}
	}
}

func TestOnlineBackupAndConcurrentSafety(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	livePath := filepath.Join(tmpDir, "live.db")
	backupPath := filepath.Join(tmpDir, "backup", "snapshot.db")

	live := openTempStore(t, livePath, "hub-live")

	// Seed pre-backup state across incidents, events, snapshots, resource graph, leases, and outbox.
	preInc, created, err := live.CreateOrGetActiveByDedup(ctx,
		domain.Incident{
			DedupKey:         "host:backup-node:pre",
			Plane:            domain.PlaneHost,
			PrimaryTargetRef: "host:backup-node",
			AutonomyCeiling:  domain.AutonomyL2,
			UserVisible:      true,
		},
		domain.IncidentEvent{
			Actor:       "ingest",
			EventType:   "signal_detected",
			PayloadJSON: `{"signal":"pre-backup"}`,
		},
	)
	if err != nil || !created {
		t.Fatalf("seed preInc failed: created=%v err=%v", created, err)
	}
	walkTransitions(t, ctx, live, preInc.IncidentID, domain.StateCorrelated, domain.StateInvestigating)
	if err := live.UpdateIncidentSummary(ctx, preInc.IncidentID, domain.RiskR1, 0.91, domain.DispatchSREAgentLoop, floatPtr(2.0), nil); err != nil {
		t.Fatalf("seed preInc summary: %v", err)
	}

	preSnapBody := []byte("pre-backup snapshot payload: systemd unit failed\n")
	preSnapRef, preSnapSHA, err := live.PutSnapshot(ctx, preInc.IncidentID, "host.systemd_failed", preSnapBody)
	if err != nil {
		t.Fatalf("seed PutSnapshot: %v", err)
	}

	if err := live.UpsertResourceGraph(ctx, domain.ResourceGraph{
		Nodes: []domain.ResourceNode{
			{Ref: "host:backup-node", Plane: domain.PlaneHost, Kind: "host", Labels: map[string]string{"env": "prod"}},
			{Ref: "svc:backup-node/api", Plane: domain.PlaneHost, Kind: "systemd", Labels: map[string]string{"unit": "api.service"}},
		},
		Edges: []domain.ResourceEdge{
			{Src: "host:backup-node", Dst: "svc:backup-node/api", Rel: "runs"},
		},
	}); err != nil {
		t.Fatalf("seed UpsertResourceGraph: %v", err)
	}

	preTok, err := live.AcquireLease(ctx, domain.PlaneHost, "backup-node", "holder-live", 5*time.Minute)
	if err != nil {
		t.Fatalf("seed AcquireLease: %v", err)
	}

	if inserted, err := live.EnqueueOutbox(ctx, domain.OutboxEntry{
		OutboxKey:   "obx-pre-backup",
		IncidentID:  preInc.IncidentID,
		Channel:     "feishu",
		PayloadJSON: `{"msg":"pre-backup"}`,
	}); err != nil || !inserted {
		t.Fatalf("seed EnqueueOutbox: inserted=%v err=%v", inserted, err)
	}

	// Run concurrent writers, readers, and online BackupTo under -race.
	var (
		wg    sync.WaitGroup
		errMu sync.Mutex
		errs  []error
	)
	recordErr := func(err error) {
		if err == nil {
			return
		}
		errMu.Lock()
		errs = append(errs, err)
		errMu.Unlock()
	}

	workStarted := make(chan struct{})
	var startOnce sync.Once
	signalStarted := func() {
		startOnce.Do(func() { close(workStarted) })
	}

	const (
		numWriters = 3
		writerOps  = 4
		numReaders = 4
		readerOps  = 10
	)

	for w := 0; w < numWriters; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			defer signalStarted()
			for i := 0; i < writerOps; i++ {
				inc, _, err := live.CreateOrGetActiveByDedup(ctx,
					domain.Incident{
						DedupKey:         fmt.Sprintf("concurrent:w%d:i%d", workerID, i),
						Plane:            domain.PlaneHost,
						PrimaryTargetRef: fmt.Sprintf("host:node-%d", workerID),
						AutonomyCeiling:  domain.AutonomyL1,
					},
					domain.IncidentEvent{
						Actor:       "concurrent-writer",
						EventType:   "signal_detected",
						PayloadJSON: fmt.Sprintf(`{"w":%d,"i":%d}`, workerID, i),
					},
				)
				if err != nil {
					recordErr(fmt.Errorf("writer %d-%d create: %w", workerID, i, err))
					return
				}
				signalStarted()

				if _, err := live.Transition(ctx, inc.IncidentID, domain.StateCorrelated, "concurrent-writer", "correlated", "", nil, "", nil); err != nil {
					recordErr(fmt.Errorf("writer %d-%d transition: %w", workerID, i, err))
					return
				}
				if _, _, err := live.PutSnapshot(ctx, inc.IncidentID, "probe", []byte(fmt.Sprintf("snap-w%d-i%d", workerID, i))); err != nil {
					recordErr(fmt.Errorf("writer %d-%d snapshot: %w", workerID, i, err))
					return
				}
			}
		}(w)
	}

	for r := 0; r < numReaders; r++ {
		wg.Add(1)
		go func(readerID int) {
			defer wg.Done()
			for i := 0; i < readerOps; i++ {
				if _, err := live.GetIncident(ctx, preInc.IncidentID); err != nil {
					recordErr(fmt.Errorf("reader %d-%d GetIncident: %w", readerID, i, err))
					return
				}
				if _, err := live.ListIncidents(ctx, true); err != nil {
					recordErr(fmt.Errorf("reader %d-%d ListIncidents: %w", readerID, i, err))
					return
				}
				if _, err := live.ListEvents(ctx, preInc.IncidentID); err != nil {
					recordErr(fmt.Errorf("reader %d-%d ListEvents: %w", readerID, i, err))
					return
				}
				if body, sha, err := live.GetSnapshot(ctx, preSnapRef); err != nil {
					recordErr(fmt.Errorf("reader %d-%d GetSnapshot: %w", readerID, i, err))
					return
				} else if !bytes.Equal(body, preSnapBody) || sha != preSnapSHA {
					recordErr(fmt.Errorf("reader %d-%d snapshot content mismatch", readerID, i))
					return
				}
				if _, err := live.GetResourceGraph(ctx); err != nil {
					recordErr(fmt.Errorf("reader %d-%d GetResourceGraph: %w", readerID, i, err))
					return
				}
				if _, err := live.ListPendingOutbox(ctx, 5); err != nil {
					recordErr(fmt.Errorf("reader %d-%d ListPendingOutbox: %w", readerID, i, err))
					return
				}
			}
		}(r)
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		<-workStarted
		if err := live.BackupTo(ctx, backupPath); err != nil {
			recordErr(fmt.Errorf("BackupTo: %w", err))
		}
	}()

	wg.Wait()
	if len(errs) > 0 {
		t.Fatalf("concurrent workload/backup encountered %d error(s); first: %v", len(errs), errs[0])
	}

	// Open the backup in a completely separate Store while live is still open.
	restored := openTempStore(t, backupPath, "hub-restore")

	gotInc, err := restored.GetIncident(ctx, preInc.IncidentID)
	if err != nil {
		t.Fatalf("restored GetIncident(preInc): %v", err)
	}
	if gotInc.State != domain.StateInvestigating ||
		gotInc.Risk != domain.RiskR1 ||
		gotInc.Confidence != 0.91 ||
		gotInc.DispatchTarget != domain.DispatchSREAgentLoop ||
		gotInc.MuPre == nil || *gotInc.MuPre != 2.0 {
		t.Fatalf("restored preInc mismatch: %+v", gotInc)
	}

	gotEvents, err := restored.ListEvents(ctx, preInc.IncidentID)
	if err != nil {
		t.Fatalf("restored ListEvents(preInc): %v", err)
	}
	if len(gotEvents) != 4 {
		t.Fatalf("expected 4 restored events for preInc (open + 2 transitions + summary_updated), got %d", len(gotEvents))
	}
	if gotEvents[3].EventType != "summary_updated" ||
		gotEvents[3].Actor != "control-plane" ||
		gotEvents[3].FromState != domain.StateInvestigating ||
		gotEvents[3].ToState != domain.StateInvestigating {
		t.Fatalf("unexpected restored summary_updated event: %+v", gotEvents[3])
	}

	gotSnap, gotSHA, err := restored.GetSnapshot(ctx, preSnapRef)
	if err != nil {
		t.Fatalf("restored GetSnapshot: %v", err)
	}
	if !bytes.Equal(gotSnap, preSnapBody) || gotSHA != preSnapSHA {
		t.Fatalf("restored snapshot mismatch: got (%q, %q)", string(gotSnap), gotSHA)
	}

	gotGraph, err := restored.GetResourceGraph(ctx)
	if err != nil {
		t.Fatalf("restored GetResourceGraph: %v", err)
	}
	if len(gotGraph.Nodes) != 2 || len(gotGraph.Edges) != 1 {
		t.Fatalf("restored resource graph mismatch: nodes=%d edges=%d", len(gotGraph.Nodes), len(gotGraph.Edges))
	}
	gotNeighbors, gotEdges, err := restored.GetNeighbors(ctx, "host:backup-node")
	if err != nil || len(gotNeighbors) != 1 || len(gotEdges) != 1 || gotNeighbors[0].Ref != "svc:backup-node/api" {
		t.Fatalf("restored GetNeighbors mismatch: neighbors=%+v edges=%+v err=%v", gotNeighbors, gotEdges, err)
	}

	gotLease, err := restored.GetLease(ctx, "host:backup-node")
	if err != nil {
		t.Fatalf("restored GetLease: %v", err)
	}
	if gotLease.Holder != "holder-live" || gotLease.FencingToken != preTok {
		t.Fatalf("restored lease mismatch: %+v", gotLease)
	}

	gotOutbox, err := restored.ListPendingOutbox(ctx, 5)
	if err != nil {
		t.Fatalf("restored ListPendingOutbox: %v", err)
	}
	foundPreOutbox := false
	for _, entry := range gotOutbox {
		if entry.OutboxKey == "obx-pre-backup" && entry.IncidentID == preInc.IncidentID {
			foundPreOutbox = true
			break
		}
	}
	if !foundPreOutbox {
		t.Fatalf("expected obx-pre-backup in restored outbox, got %+v", gotOutbox)
	}

	// Verify live store can still write cleanly without interfering with restored store.
	postInc, created, err := live.CreateOrGetActiveByDedup(ctx,
		domain.Incident{
			DedupKey:         "host:backup-node:post-backup",
			Plane:            domain.PlaneHost,
			PrimaryTargetRef: "host:backup-node",
			AutonomyCeiling:  domain.AutonomyL1,
		},
		domain.IncidentEvent{
			Actor:       "ingest",
			EventType:   "signal_detected",
			PayloadJSON: `{"signal":"post-backup"}`,
		},
	)
	if err != nil || !created {
		t.Fatalf("live write after backup failed: created=%v err=%v", created, err)
	}
	if _, err := live.Transition(ctx, postInc.IncidentID, domain.StateCorrelated, "correlator", "correlated", "", nil, "", nil); err != nil {
		t.Fatalf("live transition after backup failed: %v", err)
	}

	// Restored DB must remain completely isolated from post-backup live writes.
	if _, err := restored.GetIncident(ctx, postInc.IncidentID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected restored backup to be isolated from post-backup live write, got err=%v", err)
	}
}
