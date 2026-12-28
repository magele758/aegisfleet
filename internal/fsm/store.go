package fsm

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite"
)

// NewID generates a unique identifier for incidents, tickets, and steps.
func NewID(prefix string) string {
	return prefix + "-" + uuid.NewString()[:12]
}

// OpenMemory opens an in-memory SQLite connection (Wave 0 contract stub).
func OpenMemory() (*sql.DB, error) {
	return sql.Open("sqlite", ":memory:")
}

// Store is the single-writer SQLite WAL persistence layer for the AegisFleet
// 10-state incident FSM, content-addressed evidence snapshots, resource graph,
// single-resource fencing leases, and durable notification outbox.
type Store struct {
	db               *sql.DB
	dbPath           string
	hubID            string
	writerGeneration int64
	lockFile         *os.File
	writeMu          sync.Mutex
	closed           atomic.Bool

	clockMu sync.RWMutex
	nowFn   func() time.Time
}

func isMemoryPath(dbPath string) bool {
	trimmed := strings.TrimSpace(dbPath)
	return trimmed == ":memory:" ||
		strings.HasPrefix(trimmed, "file::memory:") ||
		strings.Contains(trimmed, "mode=memory")
}

func buildSQLiteDSN(dbPath string) string {
	const pragmas = "_busy_timeout=5000&_foreign_keys=ON&_journal_mode=WAL&_synchronous=FULL&_pragma=recursive_triggers(ON)"
	if strings.Contains(dbPath, "?") {
		return dbPath + "&" + pragmas
	}
	return dbPath + "?" + pragmas
}

// resolveCanonicalDBPath resolves dbPath to a clean absolute path with symlinks
// evaluated, including relative/absolute file: URIs, symlinked parent directories,
// existing symlinked targets, and dangling leaf or intermediate directory symlinks.
func resolveCanonicalDBPath(dbPath string) (string, error) {
	raw := strings.TrimSpace(dbPath)
	if strings.HasPrefix(raw, "file:") {
		if u, err := url.Parse(raw); err == nil {
			switch {
			case u.Path != "":
				raw = u.Path
			case u.Opaque != "":
				if unescaped, uerr := url.PathUnescape(u.Opaque); uerr == nil {
					raw = unescaped
				} else {
					raw = u.Opaque
				}
			}
		} else {
			raw = strings.TrimPrefix(raw, "file:")
			if idx := strings.IndexByte(raw, '?'); idx >= 0 {
				raw = raw[:idx]
			}
		}
	} else if idx := strings.IndexByte(raw, '?'); idx >= 0 {
		raw = raw[:idx]
	}

	abs, err := filepath.Abs(raw)
	if err != nil {
		return "", err
	}
	abs = filepath.Clean(abs)

	// Iteratively resolve symlinks, handling both dangling leaf symlinks and
	// dangling intermediate directory symlinks with a POSIX SYMLOOP_MAX hop limit.
	const maxSymlinkHops = 40
	cur := abs
	hops := 0
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Clean(resolved), nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}

		var tail []string
		dir := cur
		followedDangling := false
		for {
			if resolved, err := filepath.EvalSymlinks(dir); err == nil {
				parts := make([]string, 0, 1+len(tail))
				parts = append(parts, resolved)
				for i := len(tail) - 1; i >= 0; i-- {
					parts = append(parts, tail[i])
				}
				return filepath.Clean(filepath.Join(parts...)), nil
			} else if !errors.Is(err, os.ErrNotExist) {
				return "", err
			}

			if fi, lerr := os.Lstat(dir); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
				if hops >= maxSymlinkHops {
					return "", fmt.Errorf("too many symbolic links resolving %s", dbPath)
				}
				hops++
				target, rerr := os.Readlink(dir)
				if rerr != nil {
					return "", rerr
				}
				if !filepath.IsAbs(target) {
					parentDir := filepath.Dir(dir)
					if resolvedParent, perr := filepath.EvalSymlinks(parentDir); perr == nil {
						parentDir = resolvedParent
					}
					target = filepath.Join(parentDir, target)
				}
				parts := make([]string, 0, 1+len(tail))
				parts = append(parts, target)
				for i := len(tail) - 1; i >= 0; i-- {
					parts = append(parts, tail[i])
				}
				cur = filepath.Clean(filepath.Join(parts...))
				followedDangling = true
				break
			} else if lerr != nil && !errors.Is(lerr, os.ErrNotExist) {
				return "", lerr
			}

			parent := filepath.Dir(dir)
			if parent == dir {
				return filepath.Clean(cur), nil
			}
			tail = append(tail, filepath.Base(dir))
			dir = parent
		}
		if !followedDangling {
			return filepath.Clean(cur), nil
		}
	}
}

// Open initializes (or reopens) a persistent SQLite WAL Store with exclusive
// process file locking on disk paths, strict PRAGMAs, monotonic writer_generation,
// append-only event triggers, and startup projection reconciliation.
func Open(dbPath, hubID string) (*Store, error) {
	dbPath = strings.TrimSpace(dbPath)
	if dbPath == "" {
		return nil, fmt.Errorf("fsm: empty dbPath")
	}
	if hubID == "" {
		hubID = "hub-primary"
	}

	inMem := isMemoryPath(dbPath)
	openTarget := dbPath
	var lockFile *os.File
	if !inMem {
		canonicalPath, err := resolveCanonicalDBPath(dbPath)
		if err != nil {
			return nil, fmt.Errorf("fsm: resolve db path %s: %w", dbPath, err)
		}
		dir := filepath.Dir(canonicalPath)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("fsm: create db dir %s: %w", dir, err)
			}
		}
		if resolvedAfterMkdir, rerr := resolveCanonicalDBPath(canonicalPath); rerr == nil {
			canonicalPath = resolvedAfterMkdir
		}
		lockPath := canonicalPath + ".lock"
		lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return nil, fmt.Errorf("fsm: open lock file %s: %w", lockPath, err)
		}
		if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			_ = lf.Close()
			return nil, fmt.Errorf("%w (%s): %v", ErrLockHeld, lockPath, err)
		}
		// Best-effort diagnostics inside lock file.
		_ = lf.Truncate(0)
		_, _ = lf.Seek(0, 0)
		_, _ = fmt.Fprintf(lf, "hub_id=%s\npid=%d\n", hubID, os.Getpid())
		lockFile = lf

		if !strings.HasPrefix(dbPath, "file:") && !strings.Contains(dbPath, "?") {
			openTarget = canonicalPath
		}
	}

	cleanupLock := func() {
		if lockFile != nil {
			_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
			_ = lockFile.Close()
		}
	}

	dsn := buildSQLiteDSN(openTarget)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		cleanupLock()
		return nil, fmt.Errorf("fsm: open sqlite %s: %w", dbPath, err)
	}

	if inMem {
		// All operations on an in-memory DB must share one connection so schema & state remain visible.
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)
	} else {
		// Allow concurrent short read transactions alongside serialized single-writer transactions.
		db.SetMaxOpenConns(8)
		db.SetMaxIdleConns(4)
	}

	ctx := context.Background()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		cleanupLock()
		return nil, fmt.Errorf("fsm: ping sqlite: %w", err)
	}

	// Explicitly enforce required PRAGMAs on initial connection in addition to DSN parameters.
	const pragmaSQL = `
PRAGMA journal_mode=WAL;
PRAGMA synchronous=FULL;
PRAGMA busy_timeout=5000;
PRAGMA foreign_keys=ON;
PRAGMA recursive_triggers=ON;
`
	if _, err := db.ExecContext(ctx, pragmaSQL); err != nil {
		_ = db.Close()
		cleanupLock()
		return nil, fmt.Errorf("fsm: apply pragmas: %w", err)
	}

	s := &Store{
		db:       db,
		dbPath:   dbPath,
		hubID:    hubID,
		lockFile: lockFile,
		nowFn:    func() time.Time { return time.Now().UTC() },
	}

	if err := s.initSchemaAndGeneration(ctx); err != nil {
		_ = s.Close()
		return nil, err
	}

	if err := s.ReconcileProjections(ctx); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("fsm: startup reconcile projections: %w", err)
	}

	return s, nil
}

func (s *Store) initSchemaAndGeneration(ctx context.Context) error {
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		for _, stmt := range schemaDDL {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("fsm: apply schema ddl: %w", err)
			}
		}

		if err := migrateSchemaV2(ctx, tx); err != nil {
			return fmt.Errorf("fsm: migrate schema v2: %w", err)
		}

		nowStr := formatTime(s.now())
		var gen int64
		err := tx.QueryRowContext(ctx, `SELECT writer_generation FROM schema_meta WHERE id = 1`).Scan(&gen)
		if errors.Is(err, sql.ErrNoRows) {
			gen = 1
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO schema_meta (id, schema_version, writer_generation, last_fencing_token, hub_id, updated_at)
				 VALUES (1, ?, ?, 0, ?, ?)`,
				schemaVersion, gen, s.hubID, nowStr,
			); err != nil {
				return fmt.Errorf("fsm: insert schema_meta: %w", err)
			}
		} else if err != nil {
			return fmt.Errorf("fsm: query schema_meta: %w", err)
		} else {
			gen++
			if _, err := tx.ExecContext(ctx,
				`UPDATE schema_meta SET schema_version = ?, writer_generation = ?, hub_id = ?, updated_at = ? WHERE id = 1`,
				schemaVersion, gen, s.hubID, nowStr,
			); err != nil {
				return fmt.Errorf("fsm: increment writer_generation: %w", err)
			}
		}

		s.writerGeneration = gen
		return nil
	})
}

// Close flushes and closes the SQLite connection pool and releases the exclusive process lock.
func (s *Store) Close() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.closed.Swap(true) {
		return nil
	}

	var errs []error
	if s.db != nil {
		if err := s.db.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close db: %w", err))
		}
	}
	if s.lockFile != nil {
		if err := syscall.Flock(int(s.lockFile.Fd()), syscall.LOCK_UN); err != nil {
			errs = append(errs, fmt.Errorf("unlock file: %w", err))
		}
		if err := s.lockFile.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close lock file: %w", err))
		}
		s.lockFile = nil
	}
	return errors.Join(errs...)
}

// HubID returns the Hub identifier associated with this Store instance.
func (s *Store) HubID() string {
	return s.hubID
}

// WriterGeneration returns the monotonically incremented writer generation acquired on Open.
func (s *Store) WriterGeneration() int64 {
	return s.writerGeneration
}

// DBPath returns the database path or URI passed to Open.
func (s *Store) DBPath() string {
	return s.dbPath
}

// Ping verifies that the underlying SQLite database is reachable and responsive.
func (s *Store) Ping(ctx context.Context) error {
	if s.closed.Load() {
		return ErrStoreClosed
	}
	return s.db.PingContext(ctx)
}

func (s *Store) now() time.Time {
	s.clockMu.RLock()
	fn := s.nowFn
	s.clockMu.RUnlock()
	return fn().UTC()
}

func (s *Store) setClock(fn func() time.Time) {
	s.clockMu.Lock()
	if fn == nil {
		s.nowFn = func() time.Time { return time.Now().UTC() }
	} else {
		s.nowFn = fn
	}
	s.clockMu.Unlock()
}

func (s *Store) withWriteTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	if s.closed.Load() {
		return ErrStoreClosed
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.closed.Load() {
		return ErrStoreClosed
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("fsm: begin write tx: %w", err)
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("fsm: commit write tx: %w", err)
	}
	return nil
}

func (s *Store) withReadTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	if s.closed.Load() {
		return ErrStoreClosed
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return fmt.Errorf("fsm: begin read tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()
	return fn(tx)
}

// BackupTo performs an online hot backup of the SQLite database to destPath using
// SQLite's VACUUM INTO statement, writing to a temporary sibling file and atomically
// renaming it into place.
func (s *Store) BackupTo(ctx context.Context, destPath string) error {
	destPath = strings.TrimSpace(destPath)
	if destPath == "" {
		return fmt.Errorf("fsm: empty backup destination path")
	}
	if isMemoryPath(destPath) {
		return fmt.Errorf("fsm: backup destination cannot be an in-memory path")
	}

	if !isMemoryPath(s.dbPath) {
		srcCanon, err1 := resolveCanonicalDBPath(s.dbPath)
		dstCanon, err2 := resolveCanonicalDBPath(destPath)
		if err1 == nil && err2 == nil && srcCanon == dstCanon {
			return fmt.Errorf("fsm: backup destination cannot match live database path %s", destPath)
		}
	}

	dir := filepath.Dir(destPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("fsm: create backup dir %s: %w", dir, err)
		}
	}

	if s.closed.Load() {
		return ErrStoreClosed
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.closed.Load() {
		return ErrStoreClosed
	}

	tmpPath := fmt.Sprintf("%s.tmp-%s", destPath, uuid.NewString()[:8])
	_ = os.Remove(tmpPath)

	if _, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("fsm: vacuum backup into %s: %w", destPath, err)
	}

	if err := os.Rename(tmpPath, destPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("fsm: finalize backup %s: %w", destPath, err)
	}

	return nil
}
