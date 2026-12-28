package policy

import (
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
)

// AdaptiveThrottle is the Google SRE client-side throttle.
// P(reject) = 0 while requests < N_min (cold start must not be rejected).
// Otherwise P(reject) = max(0, (requests - K*accepts) / (requests + 1))
// over a sliding window. randFn is injectable so tests stay deterministic.
type AdaptiveThrottle struct {
	window      time.Duration
	k           float64
	minRequests int
	randFn      func() float64

	mu       sync.Mutex
	attempts []time.Time
	accepts  []time.Time
}

// NewAdaptiveThrottle builds a throttle from the canonical runtime defaults.
// A nil randFn draws from math/rand/v2.
func NewAdaptiveThrottle(defaults domain.RuntimeDefaults, randFn func() float64) *AdaptiveThrottle {
	defaults = fillDefaults(defaults)
	if randFn == nil {
		randFn = rand.Float64
	}
	return &AdaptiveThrottle{
		window:      defaults.ThrottleWindow,
		k:           defaults.ThrottleK,
		minRequests: defaults.ThrottleMinRequests,
		randFn:      randFn,
	}
}

// SetRandFn replaces the uniform [0, 1) source used by ShouldReject.
func (t *AdaptiveThrottle) SetRandFn(fn func() float64) {
	if fn == nil {
		fn = rand.Float64
	}
	t.mu.Lock()
	t.randFn = fn
	t.mu.Unlock()
}

// RecordAttempt records one ExecuteForward attempt inside the sliding window.
func (t *AdaptiveThrottle) RecordAttempt(at time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.attempts = pruneTimes(t.attempts, at, t.window)
	t.attempts = append(t.attempts, at)
}

// RecordAccept records one verified-success accept inside the sliding window.
func (t *AdaptiveThrottle) RecordAccept(at time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.accepts = pruneTimes(t.accepts, at, t.window)
	t.accepts = append(t.accepts, at)
}

// RejectProbability returns P(reject) at the given instant. It does not record.
func (t *AdaptiveThrottle) RejectProbability(at time.Time) float64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.rejectProbabilityLocked(at)
}

// ShouldReject reports whether this attempt is locally discarded.
// rand in [0, 1) rejects when it is strictly below P(reject).
func (t *AdaptiveThrottle) ShouldReject(at time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.rejectProbabilityLocked(at)
	if p <= 0 {
		return false
	}
	return t.randFn() < p
}

func (t *AdaptiveThrottle) rejectProbabilityLocked(at time.Time) float64 {
	t.attempts = pruneTimes(t.attempts, at, t.window)
	t.accepts = pruneTimes(t.accepts, at, t.window)
	requests := len(t.attempts)
	if requests < t.minRequests {
		return 0
	}
	p := (float64(requests) - t.k*float64(len(t.accepts))) / float64(requests+1)
	if p < 0 {
		return 0
	}
	if p > 1 {
		return 1
	}
	return p
}

// Snapshot returns a normalized deep copy (UTC, zero instants dropped, sorted)
// of the sliding-window attempts and accepts still inside the window at now.
// It returns nil when the window is empty.
func (t *AdaptiveThrottle) Snapshot(now time.Time) *domain.ThrottleSnapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.snapshotLocked(now)
}

// Restore replaces the sliding window with normalized deep copies from snap,
// discarding entries already outside the window at now. A nil snap clears it.
func (t *AdaptiveThrottle) Restore(snap *domain.ThrottleSnapshot, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.restoreLocked(snap, now)
}

// snapshot and restore are the engine-internal entry points called while e.mu
// is held; they take t.mu (lock order e.mu -> t.mu).
func (t *AdaptiveThrottle) snapshot(now time.Time) *domain.ThrottleSnapshot {
	return t.Snapshot(now)
}

func (t *AdaptiveThrottle) restore(snap *domain.ThrottleSnapshot, now time.Time) {
	t.Restore(snap, now)
}

func (t *AdaptiveThrottle) snapshotLocked(now time.Time) *domain.ThrottleSnapshot {
	t.attempts = pruneTimes(t.attempts, now, t.window)
	t.accepts = pruneTimes(t.accepts, now, t.window)
	attempts := normalizeThrottleTimes(t.attempts)
	accepts := normalizeThrottleTimes(t.accepts)
	if len(attempts) == 0 && len(accepts) == 0 {
		return nil
	}
	return &domain.ThrottleSnapshot{Attempts: attempts, Accepts: accepts}
}

func (t *AdaptiveThrottle) restoreLocked(snap *domain.ThrottleSnapshot, now time.Time) {
	if snap == nil {
		t.attempts = nil
		t.accepts = nil
		return
	}
	t.attempts = pruneTimes(normalizeThrottleTimes(snap.Attempts), now, t.window)
	t.accepts = pruneTimes(normalizeThrottleTimes(snap.Accepts), now, t.window)
}

// normalizeThrottleTimes returns a freshly allocated, ascending copy of src in
// UTC with zero instants removed, or nil when nothing remains.
func normalizeThrottleTimes(src []time.Time) []time.Time {
	var out []time.Time
	for _, at := range src {
		if at.IsZero() {
			continue
		}
		out = append(out, at.UTC())
	}
	if len(out) == 0 {
		return nil
	}
	slices.SortFunc(out, func(a, b time.Time) int { return a.Compare(b) })
	return out
}

func pruneTimes(ts []time.Time, now time.Time, window time.Duration) []time.Time {
	if len(ts) == 0 {
		return ts
	}
	cutoff := now.Add(-window)
	kept := ts[:0]
	for _, tsAt := range ts {
		if !tsAt.Before(cutoff) {
			kept = append(kept, tsAt)
		}
	}
	return kept
}
