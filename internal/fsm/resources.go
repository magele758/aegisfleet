package fsm

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
)

const (
	snapshotRefPrefix        = "snap://sha256/"
	defaultRecentOutboxLimit = 100
	maxRecentOutboxLimit     = 500
)

// PutSnapshot stores a raw evidence payload in the content-addressed evidence_snapshots
// table and returns its canonical snap://sha256/<hex> reference and lowercase SHA-256 hex digest.
// Identical payloads are deduplicated via INSERT OR IGNORE.
func (s *Store) PutSnapshot(ctx context.Context, incidentID, tool string, body []byte) (snapshotRef string, sha256Hex string, err error) {
	if body == nil {
		body = []byte{}
	}

	sum := sha256.Sum256(body)
	sha256Hex = hex.EncodeToString(sum[:])
	snapshotRef = snapshotRefPrefix + sha256Hex

	err = s.withWriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO evidence_snapshots (snapshot_ref, incident_id, tool, body, sha256, created_at)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			snapshotRef, incidentID, tool, body, sha256Hex, formatTime(s.now()),
		); err != nil {
			return fmt.Errorf("fsm: put snapshot %s: %w", snapshotRef, err)
		}
		return nil
	})
	if err != nil {
		return "", "", err
	}
	return snapshotRef, sha256Hex, nil
}

// GetSnapshot loads a content-addressed snapshot by reference, verifies its SHA-256
// integrity against the stored digest, and returns an isolated copy of the payload bytes.
func (s *Store) GetSnapshot(ctx context.Context, snapshotRef string) ([]byte, string, error) {
	if strings.TrimSpace(snapshotRef) == "" {
		return nil, "", fmt.Errorf("fsm: get snapshot: empty snapshot_ref")
	}

	var (
		body      []byte
		sha256Hex string
	)
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		var (
			rawBody   []byte
			storedSHA string
		)
		err := tx.QueryRowContext(ctx,
			`SELECT body, sha256 FROM evidence_snapshots WHERE snapshot_ref = ?`,
			snapshotRef,
		).Scan(&rawBody, &storedSHA)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: snapshot %s", ErrNotFound, snapshotRef)
		}
		if err != nil {
			return fmt.Errorf("fsm: query snapshot %s: %w", snapshotRef, err)
		}

		sum := sha256.Sum256(rawBody)
		actualSHA := hex.EncodeToString(sum[:])
		if actualSHA != storedSHA {
			return fmt.Errorf("fsm: snapshot %s corruption detected: computed sha256 %s != stored %s", snapshotRef, actualSHA, storedSHA)
		}

		if len(rawBody) == 0 {
			body = []byte{}
		} else {
			body = make([]byte, len(rawBody))
			copy(body, rawBody)
		}
		sha256Hex = storedSHA
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	return body, sha256Hex, nil
}

// AcquireLease acquires (or takes over after expiration) an exclusive single-resource
// lease identified by {plane}:{resourceKey} and returns a strictly monotonic fencing token.
func (s *Store) AcquireLease(ctx context.Context, plane domain.Plane, resourceKey, holder string, ttl time.Duration) (int64, error) {
	leaseKey, err := domain.LeaseKey(plane, resourceKey)
	if err != nil {
		return 0, fmt.Errorf("fsm: acquire lease: %w", err)
	}
	if strings.TrimSpace(holder) == "" {
		return 0, fmt.Errorf("fsm: acquire lease: empty holder")
	}
	if ttl <= 0 {
		return 0, fmt.Errorf("fsm: acquire lease: ttl must be positive")
	}

	var token int64
	err = s.withWriteTx(ctx, func(tx *sql.Tx) error {
		now := s.now()

		var (
			existingHolder string
			existingToken  int64
			existingExpRaw string
		)
		err := tx.QueryRowContext(ctx,
			`SELECT holder, fencing_token, expires_at FROM leases WHERE lease_key = ?`,
			leaseKey,
		).Scan(&existingHolder, &existingToken, &existingExpRaw)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("fsm: query existing lease %s: %w", leaseKey, err)
		}
		if err == nil {
			existingExpires, parseErr := parseTime(existingExpRaw)
			if parseErr != nil {
				return fmt.Errorf("fsm: lease %s expires_at: %w", leaseKey, parseErr)
			}
			if existingExpires.After(now) {
				return fmt.Errorf("%w: %s held by %s until %s", ErrLeaseConflict, leaseKey, existingHolder, formatTime(existingExpires))
			}
		}

		var lastToken int64
		if err := tx.QueryRowContext(ctx,
			`SELECT last_fencing_token FROM schema_meta WHERE id = 1`,
		).Scan(&lastToken); err != nil {
			return fmt.Errorf("fsm: query last_fencing_token: %w", err)
		}

		nextToken := lastToken + 1
		if existingToken >= nextToken {
			nextToken = existingToken + 1
		}

		if _, err := tx.ExecContext(ctx,
			`UPDATE schema_meta SET last_fencing_token = ?, updated_at = ? WHERE id = 1`,
			nextToken, formatTime(now),
		); err != nil {
			return fmt.Errorf("fsm: update last_fencing_token: %w", err)
		}

		if _, err := tx.ExecContext(ctx,
			`INSERT INTO leases (lease_key, holder, hub_id, fencing_token, writer_generation, expires_at)
			 VALUES (?, ?, ?, ?, ?, ?)
			 ON CONFLICT(lease_key) DO UPDATE SET
			   holder = excluded.holder,
			   hub_id = excluded.hub_id,
			   fencing_token = excluded.fencing_token,
			   writer_generation = excluded.writer_generation,
			   expires_at = excluded.expires_at`,
			leaseKey, holder, s.hubID, nextToken, s.writerGeneration, formatTime(now.Add(ttl)),
		); err != nil {
			return fmt.Errorf("fsm: upsert lease %s: %w", leaseKey, err)
		}

		token = nextToken
		return nil
	})
	if err != nil {
		return 0, err
	}
	return token, nil
}

// RenewLease extends an active lease only if it is still held by the same holder,
// fencing token, and current writer generation and has not yet expired.
func (s *Store) RenewLease(ctx context.Context, leaseKey, holder string, fencingToken int64, ttl time.Duration) error {
	if strings.TrimSpace(leaseKey) == "" {
		return fmt.Errorf("fsm: renew lease: empty lease_key")
	}
	if strings.TrimSpace(holder) == "" {
		return fmt.Errorf("fsm: renew lease: empty holder")
	}
	if fencingToken <= 0 {
		return fmt.Errorf("fsm: renew lease: fencing_token must be positive")
	}
	if ttl <= 0 {
		return fmt.Errorf("fsm: renew lease: ttl must be positive")
	}

	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		now := s.now()

		var (
			rowHolder string
			rowHubID  string
			rowToken  int64
			rowGen    int64
			expRaw    string
		)
		err := tx.QueryRowContext(ctx,
			`SELECT holder, hub_id, fencing_token, writer_generation, expires_at FROM leases WHERE lease_key = ?`,
			leaseKey,
		).Scan(&rowHolder, &rowHubID, &rowToken, &rowGen, &expRaw)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: lease %s not found", ErrLeaseLost, leaseKey)
		}
		if err != nil {
			return fmt.Errorf("fsm: query lease %s for renew: %w", leaseKey, err)
		}

		expiresAt, err := parseTime(expRaw)
		if err != nil {
			return fmt.Errorf("fsm: lease %s expires_at: %w", leaseKey, err)
		}

		if rowHolder != holder || rowToken != fencingToken || rowGen != s.writerGeneration || !expiresAt.After(now) {
			return fmt.Errorf("%w: lease %s cannot be renewed (holder=%s hub=%s token=%d gen=%d expires=%s)",
				ErrLeaseLost, leaseKey, rowHolder, rowHubID, rowToken, rowGen, formatTime(expiresAt))
		}

		res, err := tx.ExecContext(ctx,
			`UPDATE leases SET expires_at = ?
			 WHERE lease_key = ? AND holder = ? AND fencing_token = ? AND writer_generation = ?`,
			formatTime(now.Add(ttl)), leaseKey, holder, fencingToken, s.writerGeneration,
		)
		if err != nil {
			return fmt.Errorf("fsm: renew lease %s: %w", leaseKey, err)
		}
		rowsAffected, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("fsm: renew lease %s rows affected: %w", leaseKey, err)
		}
		if rowsAffected != 1 {
			return fmt.Errorf("%w: lease %s cannot be renewed", ErrLeaseLost, leaseKey)
		}
		return nil
	})
}

// ReleaseLease deletes a lease record if and only if the caller still owns it under
// the matching holder, fencing token, and current writer generation.
func (s *Store) ReleaseLease(ctx context.Context, leaseKey, holder string, fencingToken int64) error {
	if strings.TrimSpace(leaseKey) == "" {
		return fmt.Errorf("fsm: release lease: empty lease_key")
	}
	if strings.TrimSpace(holder) == "" {
		return fmt.Errorf("fsm: release lease: empty holder")
	}
	if fencingToken <= 0 {
		return fmt.Errorf("fsm: release lease: fencing_token must be positive")
	}

	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`DELETE FROM leases WHERE lease_key = ? AND holder = ? AND fencing_token = ? AND writer_generation = ?`,
			leaseKey, holder, fencingToken, s.writerGeneration,
		)
		if err != nil {
			return fmt.Errorf("fsm: release lease %s: %w", leaseKey, err)
		}
		rowsAffected, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("fsm: release lease %s rows affected: %w", leaseKey, err)
		}
		if rowsAffected == 0 {
			return fmt.Errorf("%w: lease %s not held by %s token=%d gen=%d",
				ErrLeaseLost, leaseKey, holder, fencingToken, s.writerGeneration)
		}
		return nil
	})
}

// GetLease returns the current lease row for leaseKey, or ErrNotFound if absent.
func (s *Store) GetLease(ctx context.Context, leaseKey string) (Lease, error) {
	if strings.TrimSpace(leaseKey) == "" {
		return Lease{}, fmt.Errorf("fsm: get lease: empty lease_key")
	}

	var lease Lease
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		var expRaw string
		err := tx.QueryRowContext(ctx,
			`SELECT lease_key, holder, hub_id, fencing_token, writer_generation, expires_at
			 FROM leases WHERE lease_key = ?`,
			leaseKey,
		).Scan(&lease.LeaseKey, &lease.Holder, &lease.HubID, &lease.FencingToken, &lease.WriterGeneration, &expRaw)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: lease %s", ErrNotFound, leaseKey)
		}
		if err != nil {
			return fmt.Errorf("fsm: query lease %s: %w", leaseKey, err)
		}
		expiresAt, err := parseTime(expRaw)
		if err != nil {
			return fmt.Errorf("fsm: lease %s expires_at: %w", leaseKey, err)
		}
		lease.ExpiresAt = expiresAt
		return nil
	})
	if err != nil {
		return Lease{}, err
	}
	return lease, nil
}

// EnqueueOutbox idempotently inserts a durable notification delivery entry keyed by OutboxKey.
// It returns true if a new entry was inserted, or false if the key already existed.
func (s *Store) EnqueueOutbox(ctx context.Context, entry domain.OutboxEntry) (bool, error) {
	if strings.TrimSpace(entry.OutboxKey) == "" {
		return false, fmt.Errorf("fsm: enqueue outbox: empty outbox_key")
	}
	if strings.TrimSpace(entry.IncidentID) == "" {
		return false, fmt.Errorf("fsm: enqueue outbox: empty incident_id")
	}
	if strings.TrimSpace(entry.Channel) == "" {
		return false, fmt.Errorf("fsm: enqueue outbox: empty channel")
	}

	payloadJSON, err := marshalPayload(entry.PayloadJSON)
	if err != nil {
		return false, fmt.Errorf("fsm: enqueue outbox %s: %w", entry.OutboxKey, err)
	}

	deliveryState := strings.TrimSpace(entry.DeliveryState)
	if deliveryState == "" {
		deliveryState = "pending"
	}

	attempts := entry.Attempts
	if attempts < 0 {
		attempts = 0
	}

	var inserted bool
	err = s.withWriteTx(ctx, func(tx *sql.Tx) error {
		updatedAt := entry.UpdatedAt.UTC()
		if updatedAt.IsZero() {
			updatedAt = s.now()
		}

		res, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO dispatch_outbox
			 (outbox_key, incident_id, channel, payload_json, delivery_state, attempts, last_error, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, '', ?)`,
			entry.OutboxKey, entry.IncidentID, entry.Channel, payloadJSON, deliveryState, attempts, formatTime(updatedAt),
		)
		if err != nil {
			return fmt.Errorf("fsm: enqueue outbox %s: %w", entry.OutboxKey, err)
		}
		rowsAffected, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("fsm: enqueue outbox %s rows affected: %w", entry.OutboxKey, err)
		}
		inserted = rowsAffected > 0
		return nil
	})
	if err != nil {
		return false, err
	}
	return inserted, nil
}

// ListPendingOutbox returns all pending/retryable outbox entries with attempts strictly
// below maxAttempts, ordered oldest-first by updated_at then outbox_key.
// Entries in 'sending', 'delivered', or 'ambiguous_sent' states are excluded.
func (s *Store) ListPendingOutbox(ctx context.Context, maxAttempts int) ([]domain.OutboxEntry, error) {
	if maxAttempts <= 0 {
		maxAttempts = domain.DefaultRuntimeDefaults().OutboxMaxAttempts
	}

	var entries []domain.OutboxEntry
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		var err error
		entries, err = queryOutboxEntriesTx(ctx, tx,
			`SELECT outbox_key, incident_id, channel, payload_json, delivery_state, attempts, updated_at
			 FROM dispatch_outbox
			 WHERE delivery_state IN ('pending', 'failed') AND attempts < ?
			 ORDER BY updated_at ASC, outbox_key ASC`,
			maxAttempts,
		)
		return err
	})
	if err != nil {
		return nil, err
	}
	return entries, nil
}

// MarkOutboxSending atomically claims a pending (or retryable failed) outbox entry for
// delivery by transitioning delivery_state to 'sending' and incrementing attempts.
// It returns true if and only if exactly 1 row was claimed.
func (s *Store) MarkOutboxSending(ctx context.Context, outboxKey string) (bool, error) {
	if strings.TrimSpace(outboxKey) == "" {
		return false, fmt.Errorf("fsm: mark outbox sending: empty outbox_key")
	}

	var claimed bool
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE dispatch_outbox
			 SET delivery_state = 'sending', attempts = attempts + 1, updated_at = ?
			 WHERE outbox_key = ? AND delivery_state IN ('pending', 'failed')`,
			formatTime(s.now()), outboxKey,
		)
		if err != nil {
			return fmt.Errorf("fsm: mark outbox sending %s: %w", outboxKey, err)
		}
		rowsAffected, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("fsm: mark outbox sending %s rows affected: %w", outboxKey, err)
		}
		claimed = rowsAffected == 1
		return nil
	})
	if err != nil {
		return false, err
	}
	return claimed, nil
}

// ListSendingOutbox returns all outbox entries currently in the 'sending' state,
// ordered oldest-first by updated_at then outbox_key, for startup crash recovery.
func (s *Store) ListSendingOutbox(ctx context.Context) ([]domain.OutboxEntry, error) {
	var entries []domain.OutboxEntry
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		var err error
		entries, err = queryOutboxEntriesTx(ctx, tx,
			`SELECT outbox_key, incident_id, channel, payload_json, delivery_state, attempts, updated_at
			 FROM dispatch_outbox
			 WHERE delivery_state = 'sending'
			 ORDER BY updated_at ASC, outbox_key ASC`,
		)
		return err
	})
	if err != nil {
		return nil, err
	}
	return entries, nil
}

// OutboxAuditEntry is a sanitized outbox projection without raw payload_json,
// used by read-only operational consoles and delivery audit views.
type OutboxAuditEntry struct {
	OutboxKey     string
	IncidentID    string
	Channel       string
	DeliveryState string
	Attempts      int
	LastError     string
	CreatedAt     *time.Time
	UpdatedAt     time.Time
}

// ListRecentOutboxAudit returns up to limit sanitized outbox audit rows
// (omitting payload_json, including last_error and journal event creation time),
// ordered newest-first by updated_at DESC then outbox_key ASC.
// Limits <= 0 default to 100, and limits > 500 are clamped to 500.
func (s *Store) ListRecentOutboxAudit(ctx context.Context, limit int) ([]OutboxAuditEntry, error) {
	if limit <= 0 {
		limit = defaultRecentOutboxLimit
	} else if limit > maxRecentOutboxLimit {
		limit = maxRecentOutboxLimit
	}

	entries := make([]OutboxAuditEntry, 0)
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		const query = `
			WITH recent AS (
				SELECT outbox_key, incident_id, channel, delivery_state, attempts, last_error, updated_at
				FROM dispatch_outbox
				ORDER BY updated_at DESC, outbox_key ASC
				LIMIT ?
			)
			SELECT o.outbox_key, o.incident_id, o.channel, o.delivery_state, o.attempts,
			       COALESCE(o.last_error, ''), COALESCE(e.ts, ''), o.updated_at
			FROM recent o
			LEFT JOIN incident_events e ON e.incident_id = o.incident_id
			  AND o.outbox_key = printf('%s:%012d:%s', e.incident_id, e.seq, o.channel)
			ORDER BY o.updated_at DESC, o.outbox_key ASC`
		rows, err := tx.QueryContext(ctx, query, limit)
		if err != nil {
			return fmt.Errorf("fsm: list recent outbox audit: %w", err)
		}
		defer rows.Close()

		for rows.Next() {
			var (
				row       OutboxAuditEntry
				createdAt string
				updatedAt string
			)
			if err := rows.Scan(
				&row.OutboxKey,
				&row.IncidentID,
				&row.Channel,
				&row.DeliveryState,
				&row.Attempts,
				&row.LastError,
				&createdAt,
				&updatedAt,
			); err != nil {
				return fmt.Errorf("fsm: scan outbox audit row: %w", err)
			}
			ts, err := parseTime(updatedAt)
			if err != nil {
				return fmt.Errorf("fsm: parse outbox updated_at: %w", err)
			}
			row.UpdatedAt = ts
			if createdAt != "" {
				cts, err := parseTime(createdAt)
				if err != nil {
					return fmt.Errorf("fsm: parse outbox created_at: %w", err)
				}
				row.CreatedAt = &cts
			}
			entries = append(entries, row)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("fsm: iterate outbox audit rows: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return entries, nil
}

// ListRecentOutbox returns up to limit outbox entries across all delivery states,
// ordered newest-first by updated_at DESC then outbox_key ASC.
// Limits <= 0 default to 100, and limits > 500 are clamped to 500.
// An empty table returns a non-nil empty slice.
func (s *Store) ListRecentOutbox(ctx context.Context, limit int) ([]domain.OutboxEntry, error) {
	if limit <= 0 {
		limit = defaultRecentOutboxLimit
	} else if limit > maxRecentOutboxLimit {
		limit = maxRecentOutboxLimit
	}

	var entries []domain.OutboxEntry
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		var err error
		entries, err = queryOutboxEntriesTx(ctx, tx,
			`SELECT outbox_key, incident_id, channel, payload_json, delivery_state, attempts, updated_at
			 FROM dispatch_outbox
			 ORDER BY updated_at DESC, outbox_key ASC
			 LIMIT ?`,
			limit,
		)
		return err
	})
	if err != nil {
		return nil, err
	}
	if entries == nil {
		entries = make([]domain.OutboxEntry, 0)
	}
	return entries, nil
}

// OutboxCountsByState returns the number of dispatch_outbox entries aggregated by
// delivery_state. An empty table returns a non-nil empty map.
func (s *Store) OutboxCountsByState(ctx context.Context) (map[string]int, error) {
	counts := make(map[string]int)
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx,
			`SELECT delivery_state, COUNT(*)
			 FROM dispatch_outbox
			 GROUP BY delivery_state`,
		)
		if err != nil {
			return fmt.Errorf("fsm: count outbox by state: %w", err)
		}
		defer rows.Close()

		for rows.Next() {
			var (
				state string
				count int
			)
			if err := rows.Scan(&state, &count); err != nil {
				return fmt.Errorf("fsm: scan outbox state count: %w", err)
			}
			counts[state] = count
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("fsm: iterate outbox state counts: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return counts, nil
}

// MarkOutboxAmbiguous transitions an interrupted non-idempotent outbox entry to
// 'ambiguous_sent' with reason recorded in last_error so restart recovery will not
// resend a potentially already-delivered notification. Refuses to downgrade an already
// 'delivered' entry.
func (s *Store) MarkOutboxAmbiguous(ctx context.Context, outboxKey, reason string) error {
	if strings.TrimSpace(outboxKey) == "" {
		return fmt.Errorf("fsm: mark outbox ambiguous: empty outbox_key")
	}

	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		var currentState string
		err := tx.QueryRowContext(ctx,
			`SELECT delivery_state FROM dispatch_outbox WHERE outbox_key = ?`,
			outboxKey,
		).Scan(&currentState)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: outbox %s", ErrNotFound, outboxKey)
		}
		if err != nil {
			return fmt.Errorf("fsm: query outbox %s before marking ambiguous: %w", outboxKey, err)
		}
		if currentState == "delivered" {
			return fmt.Errorf("fsm: mark outbox ambiguous %s: cannot downgrade delivered entry", outboxKey)
		}

		if _, err := tx.ExecContext(ctx,
			`UPDATE dispatch_outbox
			 SET delivery_state = 'ambiguous_sent', last_error = ?, updated_at = ?
			 WHERE outbox_key = ?`,
			reason, formatTime(s.now()), outboxKey,
		); err != nil {
			return fmt.Errorf("fsm: mark outbox ambiguous %s: %w", outboxKey, err)
		}
		return nil
	})
}

func queryOutboxEntriesTx(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]domain.OutboxEntry, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("fsm: query outbox entries: %w", err)
	}
	defer rows.Close()

	entries := make([]domain.OutboxEntry, 0)
	for rows.Next() {
		var (
			entry      domain.OutboxEntry
			updatedRaw string
		)
		if err := rows.Scan(
			&entry.OutboxKey,
			&entry.IncidentID,
			&entry.Channel,
			&entry.PayloadJSON,
			&entry.DeliveryState,
			&entry.Attempts,
			&updatedRaw,
		); err != nil {
			return nil, fmt.Errorf("fsm: scan outbox entry: %w", err)
		}
		updatedAt, err := parseTime(updatedRaw)
		if err != nil {
			return nil, fmt.Errorf("fsm: outbox %s updated_at: %w", entry.OutboxKey, err)
		}
		entry.UpdatedAt = updatedAt
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("fsm: iterate outbox entries: %w", err)
	}
	return entries, nil
}

// MarkOutboxDelivered marks an outbox entry as delivered and clears last_error.
func (s *Store) MarkOutboxDelivered(ctx context.Context, key string) error {
	if strings.TrimSpace(key) == "" {
		return fmt.Errorf("fsm: mark outbox delivered: empty key")
	}

	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE dispatch_outbox
			 SET delivery_state = 'delivered', last_error = '', updated_at = ?
			 WHERE outbox_key = ?`,
			formatTime(s.now()), key,
		)
		if err != nil {
			return fmt.Errorf("fsm: mark outbox delivered %s: %w", key, err)
		}
		rowsAffected, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("fsm: mark outbox delivered %s rows affected: %w", key, err)
		}
		if rowsAffected == 0 {
			return fmt.Errorf("%w: outbox %s", ErrNotFound, key)
		}
		return nil
	})
}

// MarkOutboxFailed records a failed delivery attempt and stores errMsg.
// For backward compatibility, attempts is incremented unless the entry was already
// incremented upon claiming via MarkOutboxSending (delivery_state = 'sending').
// Refuses to regress terminal 'delivered' or quarantined 'ambiguous_sent' entries.
func (s *Store) MarkOutboxFailed(ctx context.Context, key, errMsg string) error {
	if strings.TrimSpace(key) == "" {
		return fmt.Errorf("fsm: mark outbox failed: empty key")
	}

	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		var currentState string
		err := tx.QueryRowContext(ctx,
			`SELECT delivery_state FROM dispatch_outbox WHERE outbox_key = ?`,
			key,
		).Scan(&currentState)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: outbox %s", ErrNotFound, key)
		}
		if err != nil {
			return fmt.Errorf("fsm: query outbox %s before marking failed: %w", key, err)
		}
		if currentState == "delivered" || currentState == "ambiguous_sent" {
			return fmt.Errorf("fsm: mark outbox failed %s: cannot regress state %s", key, currentState)
		}

		if _, err := tx.ExecContext(ctx,
			`UPDATE dispatch_outbox
			 SET delivery_state = 'failed',
			     attempts = CASE WHEN delivery_state = 'sending' THEN attempts ELSE attempts + 1 END,
			     last_error = ?,
			     updated_at = ?
			 WHERE outbox_key = ?`,
			errMsg, formatTime(s.now()), key,
		); err != nil {
			return fmt.Errorf("fsm: mark outbox failed %s: %w", key, err)
		}
		return nil
	})
}

// UpsertResourceGraph atomically upserts all resource nodes and inserts any new edges
// in the lightweight SQLite topology graph.
func (s *Store) UpsertResourceGraph(ctx context.Context, g domain.ResourceGraph) error {
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		now := s.now()

		for _, node := range g.Nodes {
			if strings.TrimSpace(node.Ref) == "" {
				return fmt.Errorf("fsm: upsert resource graph: empty node ref")
			}
			if !node.Plane.Valid() {
				return fmt.Errorf("fsm: upsert resource graph: invalid plane %q for node %s", node.Plane, node.Ref)
			}
			if strings.TrimSpace(node.Kind) == "" {
				return fmt.Errorf("fsm: upsert resource graph: empty kind for node %s", node.Ref)
			}

			labelsJSON, err := marshalResourceLabels(node.Labels)
			if err != nil {
				return fmt.Errorf("fsm: upsert resource graph node %s: %w", node.Ref, err)
			}

			ts := node.UpdatedAt.UTC()
			if ts.IsZero() {
				ts = now
			}

			if _, err := tx.ExecContext(ctx,
				`INSERT INTO resource_nodes (ref, plane, kind, labels_json, updated_at)
				 VALUES (?, ?, ?, ?, ?)
				 ON CONFLICT(ref) DO UPDATE SET
				   plane = excluded.plane,
				   kind = excluded.kind,
				   labels_json = excluded.labels_json,
				   updated_at = excluded.updated_at`,
				node.Ref, string(node.Plane), node.Kind, labelsJSON, formatTime(ts),
			); err != nil {
				return fmt.Errorf("fsm: upsert resource node %s: %w", node.Ref, err)
			}
		}

		for _, edge := range g.Edges {
			if strings.TrimSpace(edge.Src) == "" || strings.TrimSpace(edge.Dst) == "" || strings.TrimSpace(edge.Rel) == "" {
				return fmt.Errorf("fsm: upsert resource graph: invalid edge (%q -> %q rel=%q)", edge.Src, edge.Dst, edge.Rel)
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT OR IGNORE INTO resource_edges (src, dst, rel) VALUES (?, ?, ?)`,
				edge.Src, edge.Dst, edge.Rel,
			); err != nil {
				return fmt.Errorf("fsm: insert resource edge %s->%s (%s): %w", edge.Src, edge.Dst, edge.Rel, err)
			}
		}

		return nil
	})
}

// GetResourceGraph returns all nodes (ordered by ref ASC) and all edges
// (ordered by src ASC, dst ASC, rel ASC) from the resource graph.
func (s *Store) GetResourceGraph(ctx context.Context) (domain.ResourceGraph, error) {
	graph := domain.ResourceGraph{
		Nodes: make([]domain.ResourceNode, 0),
		Edges: make([]domain.ResourceEdge, 0),
	}

	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		nodes, err := queryResourceNodesWithArgs(ctx, tx,
			`SELECT ref, plane, kind, labels_json, updated_at FROM resource_nodes ORDER BY ref ASC`,
		)
		if err != nil {
			return err
		}

		edges, err := queryResourceEdgesWithArgs(ctx, tx,
			`SELECT src, dst, rel FROM resource_edges ORDER BY src ASC, dst ASC, rel ASC`,
		)
		if err != nil {
			return err
		}

		graph.Nodes = nodes
		graph.Edges = edges
		return nil
	})
	if err != nil {
		return domain.ResourceGraph{}, err
	}
	return graph, nil
}

// GetNeighbors returns all unique 1-hop neighbor resource nodes (excluding ref itself
// unless a self-loop edge exists) and all incident edges where src = ref OR dst = ref.
func (s *Store) GetNeighbors(ctx context.Context, ref string) ([]domain.ResourceNode, []domain.ResourceEdge, error) {
	if strings.TrimSpace(ref) == "" {
		return nil, nil, fmt.Errorf("fsm: get neighbors: empty ref")
	}

	var (
		nodes []domain.ResourceNode
		edges []domain.ResourceEdge
	)

	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		var err error
		edges, err = queryResourceEdgesWithArgs(ctx, tx,
			`SELECT src, dst, rel FROM resource_edges WHERE src = ? OR dst = ? ORDER BY src ASC, dst ASC, rel ASC`,
			ref, ref,
		)
		if err != nil {
			return err
		}

		neighborSet := make(map[string]struct{}, len(edges))
		for _, edge := range edges {
			if edge.Src == ref && edge.Dst == ref {
				neighborSet[ref] = struct{}{}
				continue
			}
			if edge.Src == ref {
				neighborSet[edge.Dst] = struct{}{}
			}
			if edge.Dst == ref {
				neighborSet[edge.Src] = struct{}{}
			}
		}

		neighborRefs := make([]string, 0, len(neighborSet))
		for neighborRef := range neighborSet {
			neighborRefs = append(neighborRefs, neighborRef)
		}

		nodes, err = queryResourceNodesByRefs(ctx, tx, neighborRefs)
		if err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return nodes, edges, nil
}

func marshalResourceLabels(labels map[string]string) (string, error) {
	if len(labels) == 0 {
		return "{}", nil
	}
	b, err := json.Marshal(labels)
	if err != nil {
		return "", fmt.Errorf("marshal labels: %w", err)
	}
	return string(b), nil
}

func unmarshalResourceLabels(raw string) (map[string]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" || trimmed == "null" {
		return nil, nil
	}
	var out map[string]string
	if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
		return nil, fmt.Errorf("unmarshal labels: %w", err)
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func queryResourceNodesWithArgs(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]domain.ResourceNode, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("fsm: query resource nodes: %w", err)
	}
	defer rows.Close()

	nodes := make([]domain.ResourceNode, 0)
	for rows.Next() {
		var (
			node       domain.ResourceNode
			planeRaw   string
			labelsRaw  string
			updatedRaw string
		)
		if err := rows.Scan(&node.Ref, &planeRaw, &node.Kind, &labelsRaw, &updatedRaw); err != nil {
			return nil, fmt.Errorf("fsm: scan resource node: %w", err)
		}
		node.Plane = domain.Plane(planeRaw)
		labels, err := unmarshalResourceLabels(labelsRaw)
		if err != nil {
			return nil, fmt.Errorf("fsm: resource node %s: %w", node.Ref, err)
		}
		node.Labels = labels
		updatedAt, err := parseTime(updatedRaw)
		if err != nil {
			return nil, fmt.Errorf("fsm: resource node %s updated_at: %w", node.Ref, err)
		}
		node.UpdatedAt = updatedAt
		nodes = append(nodes, node)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("fsm: iterate resource nodes: %w", err)
	}
	return nodes, nil
}

func queryResourceEdgesWithArgs(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]domain.ResourceEdge, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("fsm: query resource edges: %w", err)
	}
	defer rows.Close()

	edges := make([]domain.ResourceEdge, 0)
	for rows.Next() {
		var edge domain.ResourceEdge
		if err := rows.Scan(&edge.Src, &edge.Dst, &edge.Rel); err != nil {
			return nil, fmt.Errorf("fsm: scan resource edge: %w", err)
		}
		edges = append(edges, edge)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("fsm: iterate resource edges: %w", err)
	}
	return edges, nil
}

func queryResourceNodesByRefs(ctx context.Context, tx *sql.Tx, refs []string) ([]domain.ResourceNode, error) {
	if len(refs) == 0 {
		return make([]domain.ResourceNode, 0), nil
	}

	sortedRefs := make([]string, len(refs))
	copy(sortedRefs, refs)
	sort.Strings(sortedRefs)

	const chunkSize = 500
	nodes := make([]domain.ResourceNode, 0, len(sortedRefs))

	for start := 0; start < len(sortedRefs); start += chunkSize {
		end := start + chunkSize
		if end > len(sortedRefs) {
			end = len(sortedRefs)
		}
		chunk := sortedRefs[start:end]

		placeholders := strings.Repeat("?,", len(chunk))
		placeholders = placeholders[:len(placeholders)-1]

		args := make([]any, len(chunk))
		for i, r := range chunk {
			args[i] = r
		}

		query := fmt.Sprintf(
			`SELECT ref, plane, kind, labels_json, updated_at FROM resource_nodes WHERE ref IN (%s) ORDER BY ref ASC`,
			placeholders,
		)
		chunkNodes, err := queryResourceNodesWithArgs(ctx, tx, query, args...)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, chunkNodes...)
	}

	return nodes, nil
}
