package dispatch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
)

// OutboxStore is the durable outbox subset used by OutboxWorker.
// The required methods stay compatible with older in-memory fakes:
//
//	ListPendingOutbox(ctx context.Context) ([]domain.OutboxEntry, error)
//	MarkOutboxDelivered(ctx context.Context, outboxKey string) error
//	MarkOutboxFailed(ctx context.Context, outboxKey string, attempts int) error
//
// MarkOutboxFailed stores the absolute attempt count (the worker increments).
// delivery_state stays pending until the caller escalates; once attempts reach
// the cap, FlushOnce will not send that outbox_key again.
//
// Stores that also implement TwoPhaseOutbox (including *fsm.Store, whose
// ListPendingOutbox / MarkOutboxFailed signatures differ and are adapted by
// the caller) force the two-phase protocol: claim 'sending' on disk before
// Send, and quarantine non-idempotent channels in RecoverInterrupted.
type OutboxStore interface {
	ListPendingOutbox(ctx context.Context) ([]domain.OutboxEntry, error)
	MarkOutboxDelivered(ctx context.Context, outboxKey string) error
	MarkOutboxFailed(ctx context.Context, outboxKey string, attempts int) error
}

// TwoPhaseOutbox is the crash-recovery extension. When the concrete store
// implements it, OutboxWorker always claims before sending and never replays
// a non-idempotent channel that was left in 'sending'.
type TwoPhaseOutbox interface {
	MarkOutboxSending(ctx context.Context, outboxKey string) (bool, error)
	ListSendingOutbox(ctx context.Context) ([]domain.OutboxEntry, error)
	MarkOutboxAmbiguous(ctx context.Context, outboxKey, reason string) error
}

// OutboxWorker routes pending outbox rows to channel dispatchers.
// A delivered outbox_key is never sent again by this process, including when
// the store mark fails and a later FlushOnce replays the same pending row.
// Rows that already have MaxAttempts failures are left for the caller to escalate
// to ESCALATED; this worker does not change incident state.
type OutboxWorker struct {
	Store       OutboxStore
	dispatchers map[string]domain.Dispatcher
	// MaxAttempts defaults to domain.RuntimeDefaults.OutboxMaxAttempts (5).
	MaxAttempts int

	mu   sync.Mutex
	sent map[string]struct{}
}

// NewOutboxWorker registers dispatchers by their Channel() name.
func NewOutboxWorker(store OutboxStore, dispatchers ...domain.Dispatcher) *OutboxWorker {
	m := make(map[string]domain.Dispatcher, len(dispatchers))
	for _, d := range dispatchers {
		if d == nil || d.Channel() == "" {
			continue
		}
		m[d.Channel()] = d
	}
	return &OutboxWorker{
		Store:       store,
		dispatchers: m,
		sent:        map[string]struct{}{},
	}
}

// FlushOnce delivers each pending outbox row at most once.
// delivered counts rows newly marked delivered. failed counts rows whose attempt
// counter was incremented on this call. Store errors and a cancelled context
// are returned in err; a per-channel send failure is counted in failed.
//
// When Store implements TwoPhaseOutbox, the row is persisted as 'sending'
// before Dispatcher.Send. A lost claim is skipped. Rows this process already
// handed to the channel are only marked delivered, never sent again.
func (w *OutboxWorker) FlushOnce(ctx context.Context) (delivered, failed int, err error) {
	if w == nil || w.Store == nil {
		return 0, 0, fmt.Errorf("outbox store is nil")
	}
	if err := ctx.Err(); err != nil {
		return 0, 0, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.sent == nil {
		w.sent = map[string]struct{}{}
	}

	if tp, ok := w.twoPhase(); ok {
		n, ackErr := w.ackKnownSends(ctx, tp)
		if ackErr != nil {
			return 0, 0, ackErr
		}
		delivered += n
	}

	entries, err := w.Store.ListPendingOutbox(ctx)
	if err != nil {
		return delivered, 0, fmt.Errorf("list pending outbox: %w", err)
	}
	seen := make(map[string]struct{}, len(entries))
	maxAttempts := w.maxAttempts()
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return delivered, failed, err
		}
		if entry.OutboxKey == "" {
			failed++
			continue
		}
		if _, dup := seen[entry.OutboxKey]; dup {
			continue
		}
		seen[entry.OutboxKey] = struct{}{}

		if _, ok := w.sent[entry.OutboxKey]; ok {
			if err := w.Store.MarkOutboxDelivered(ctx, entry.OutboxKey); err != nil {
				return delivered, failed, fmt.Errorf("mark outbox delivered %s: %w", entry.OutboxKey, err)
			}
			delivered++
			continue
		}
		if entry.Attempts >= maxAttempts {
			// Budget is exhausted. Caller upgrades the incident to ESCALATED.
			continue
		}

		card, err := decodeCard(entry.PayloadJSON)
		if err != nil {
			if ferr := w.fail(ctx, entry); ferr != nil {
				return delivered, failed, ferr
			}
			failed++
			continue
		}
		d, ok := w.dispatchers[entry.Channel]
		if !ok || d == nil {
			if ferr := w.fail(ctx, entry); ferr != nil {
				return delivered, failed, ferr
			}
			failed++
			continue
		}
		if tp, ok := w.twoPhase(); ok {
			claimed, cerr := tp.MarkOutboxSending(ctx, entry.OutboxKey)
			if cerr != nil {
				return delivered, failed, fmt.Errorf("mark outbox sending %s: %w", entry.OutboxKey, cerr)
			}
			if !claimed {
				continue
			}
		}
		if err := d.Send(withIdempotencyKey(ctx, entry.OutboxKey), card); err != nil {
			if errors.Is(err, ErrDeliveryAmbiguous) && !idempotentChannel(entry.Channel) {
				if tp, ok := w.twoPhase(); ok {
					ambCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
					aerr := tp.MarkOutboxAmbiguous(ambCtx, entry.OutboxKey, err.Error())
					cancel()
					if aerr != nil {
						return delivered, failed, fmt.Errorf("mark outbox ambiguous %s: %w", entry.OutboxKey, aerr)
					}
					continue
				}
			}
			if ferr := w.fail(ctx, entry); ferr != nil {
				return delivered, failed, ferr
			}
			failed++
			continue
		}
		w.sent[entry.OutboxKey] = struct{}{}
		if err := w.Store.MarkOutboxDelivered(ctx, entry.OutboxKey); err != nil {
			return delivered, failed, fmt.Errorf("mark outbox delivered %s: %w", entry.OutboxKey, err)
		}
		delivered++
	}
	return delivered, failed, nil
}

// RecoverInterrupted scans rows left in 'sending' after a crash.
// Non-idempotent channels (Feishu and any unknown remote) are marked
// ambiguous and are never resent: a crash after HTTP 200 and before
// MarkOutboxDelivered must not deal a second card. Idempotent local
// channels (Plannotator file overwrite, CLI) are sent again with the same
// outbox key, or only marked delivered when this process already observed
// Send success.
func (w *OutboxWorker) RecoverInterrupted(ctx context.Context) error {
	if w == nil || w.Store == nil {
		return fmt.Errorf("outbox store is nil")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	tp, ok := w.twoPhase()
	if !ok {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.sent == nil {
		w.sent = map[string]struct{}{}
	}
	entries, err := tp.ListSendingOutbox(ctx)
	if err != nil {
		return fmt.Errorf("list sending outbox: %w", err)
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.OutboxKey == "" {
			continue
		}
		if _, known := w.sent[entry.OutboxKey]; known {
			if err := w.Store.MarkOutboxDelivered(ctx, entry.OutboxKey); err != nil {
				return fmt.Errorf("mark outbox delivered %s: %w", entry.OutboxKey, err)
			}
			continue
		}
		if !idempotentChannel(entry.Channel) {
			reason := fmt.Sprintf("interrupted while sending on non-idempotent channel %q; not resent", entry.Channel)
			if err := tp.MarkOutboxAmbiguous(ctx, entry.OutboxKey, reason); err != nil {
				return fmt.Errorf("mark outbox ambiguous %s: %w", entry.OutboxKey, err)
			}
			continue
		}
		if err := w.redeliverIdempotent(ctx, entry); err != nil {
			return err
		}
	}
	return nil
}

func (w *OutboxWorker) redeliverIdempotent(ctx context.Context, entry domain.OutboxEntry) error {
	card, err := decodeCard(entry.PayloadJSON)
	if err != nil {
		return w.failAbsolute(ctx, entry.OutboxKey, entry.Attempts)
	}
	d, ok := w.dispatchers[entry.Channel]
	if !ok || d == nil {
		return w.failAbsolute(ctx, entry.OutboxKey, entry.Attempts)
	}
	if err := d.Send(withIdempotencyKey(ctx, entry.OutboxKey), card); err != nil {
		return w.failAbsolute(ctx, entry.OutboxKey, entry.Attempts)
	}
	w.sent[entry.OutboxKey] = struct{}{}
	if err := w.Store.MarkOutboxDelivered(ctx, entry.OutboxKey); err != nil {
		return fmt.Errorf("mark outbox delivered %s: %w", entry.OutboxKey, err)
	}
	return nil
}

// ackKnownSends closes the ledger for sends this process already finished
// when MarkOutboxDelivered failed and the row is stuck in 'sending'.
func (w *OutboxWorker) ackKnownSends(ctx context.Context, tp TwoPhaseOutbox) (int, error) {
	if len(w.sent) == 0 {
		return 0, nil
	}
	entries, err := tp.ListSendingOutbox(ctx)
	if err != nil {
		return 0, fmt.Errorf("list sending outbox: %w", err)
	}
	n := 0
	for _, entry := range entries {
		if _, ok := w.sent[entry.OutboxKey]; !ok {
			continue
		}
		if err := w.Store.MarkOutboxDelivered(ctx, entry.OutboxKey); err != nil {
			return n, fmt.Errorf("mark outbox delivered %s: %w", entry.OutboxKey, err)
		}
		n++
	}
	return n, nil
}

func (w *OutboxWorker) twoPhase() (TwoPhaseOutbox, bool) {
	tp, ok := w.Store.(TwoPhaseOutbox)
	return tp, ok && tp != nil
}

func (w *OutboxWorker) fail(ctx context.Context, entry domain.OutboxEntry) error {
	next := entry.Attempts + 1
	if next < 1 {
		next = 1
	}
	return w.failAbsolute(ctx, entry.OutboxKey, next)
}

// failAbsolute records the absolute attempt count. Callers that already
// incremented via MarkOutboxSending pass the post-claim value so a store
// which assigns the count does not bump it a second time. *fsm.Store ignores
// the count while the row is 'sending' and keeps the claim increment.
func (w *OutboxWorker) failAbsolute(ctx context.Context, outboxKey string, attempts int) error {
	if attempts < 1 {
		attempts = 1
	}
	if err := w.Store.MarkOutboxFailed(ctx, outboxKey, attempts); err != nil {
		return fmt.Errorf("mark outbox failed %s: %w", outboxKey, err)
	}
	return nil
}

func idempotentChannel(channel string) bool {
	switch channel {
	case ChannelPlannotator, ChannelCLI:
		return true
	default:
		return false
	}
}

type idempotencyCtxKey struct{}

func withIdempotencyKey(ctx context.Context, key string) context.Context {
	if ctx == nil || key == "" {
		return ctx
	}
	return context.WithValue(ctx, idempotencyCtxKey{}, key)
}

func idempotencyKeyFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	key, _ := ctx.Value(idempotencyCtxKey{}).(string)
	return key
}

func (w *OutboxWorker) maxAttempts() int {
	if w.MaxAttempts > 0 {
		return w.MaxAttempts
	}
	n := domain.DefaultRuntimeDefaults().OutboxMaxAttempts
	if n <= 0 {
		return 5
	}
	return n
}

func decodeCard(payload string) (domain.IncidentCard, error) {
	if strings.TrimSpace(payload) == "" {
		return domain.IncidentCard{}, fmt.Errorf("empty outbox payload")
	}
	var card domain.IncidentCard
	if err := json.Unmarshal([]byte(payload), &card); err != nil {
		return domain.IncidentCard{}, fmt.Errorf("decode outbox payload: %w", err)
	}
	if card.IncidentID == "" {
		return domain.IncidentCard{}, fmt.Errorf("outbox payload missing incident_id")
	}
	return card, nil
}
