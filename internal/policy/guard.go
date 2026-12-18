package policy

import (
	"hash/fnv"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
)

const runbookRollbackWindow = 24 * time.Hour

// hostBreaker is one target's closed / open / half_open machine.
// Two failures inside HostBreakerWindow open the breaker for HostBreakerOpenDuration.
// When that deadline passes, the next observation moves it to half_open.
// half_open admits a single ExecuteHalfOpenProbe; success closes, failure re-opens.
type hostBreaker struct {
	state     domain.BreakerState
	failures  []time.Time
	openUntil time.Time
	probeHeld bool
	seen      bool
}

func (b *hostBreaker) effective(now time.Time) domain.BreakerState {
	if b == nil || !b.seen {
		return domain.BreakerClosed
	}
	if b.state == domain.BreakerOpen && !now.Before(b.openUntil) {
		b.state = domain.BreakerHalfOpen
		b.probeHeld = false
	}
	if b.state == "" {
		return domain.BreakerClosed
	}
	return b.state
}

func (b *hostBreaker) tripOpen(now time.Time, openFor time.Duration) {
	b.state = domain.BreakerOpen
	b.openUntil = now.Add(openFor)
	b.probeHeld = false
	b.seen = true
}

// targetCooldown remembers the latest quiet-until instant and how many
// rollbacks have stacked the exponential backoff.
type targetCooldown struct {
	until         time.Time
	rollbackCount int
}

// runbookLock drops one Runbook from L3 back to L2.
// Lock when consecutive failures-or-rollbacks reach the threshold,
// or when rollbacks inside 24h reach the threshold. Only Unlock clears it.
type runbookLock struct {
	consecutive int
	rollbacks   []time.Time
	locked      bool
}

// rollbackQuietFor is the latest of the standard cooldown, the minimum
// silence, and the capped exponential backoff for the n-th rollback (n >= 1).
// Full jitter is applied by the caller as a stable sub-second offset so the
// safety window itself is never shortened.
func rollbackQuietFor(n int, d domain.RuntimeDefaults) time.Duration {
	if n < 1 {
		n = 1
	}
	shift := n - 1
	if shift > 16 {
		shift = 16
	}
	exp := d.RollbackMinSilence << shift
	if exp <= 0 || exp > d.BackoffMax {
		exp = d.BackoffMax
	}
	wait := d.PerTargetCooldown
	if d.RollbackMinSilence > wait {
		wait = d.RollbackMinSilence
	}
	if exp > wait {
		wait = exp
	}
	return wait
}

// stableJitter spreads periodic retries by hash(target) without moving the
// quiet window by a full second.
func stableJitter(target string) time.Duration {
	h := fnv.New64a()
	_, _ = h.Write([]byte(target))
	return time.Duration(h.Sum64()%1000) * time.Millisecond
}

func worseBreaker(a, b domain.BreakerState) domain.BreakerState {
	if breakerRank(a) >= breakerRank(b) {
		return normalizeBreaker(a)
	}
	return normalizeBreaker(b)
}

func breakerRank(s domain.BreakerState) int {
	switch s {
	case domain.BreakerOpen:
		return 3
	case domain.BreakerHalfOpen:
		return 2
	default:
		return 1
	}
}

func normalizeBreaker(s domain.BreakerState) domain.BreakerState {
	switch s {
	case domain.BreakerOpen, domain.BreakerHalfOpen, domain.BreakerClosed:
		return s
	default:
		return domain.BreakerClosed
	}
}
