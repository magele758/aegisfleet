package policy

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
)

// SnapshotState returns a normalized deep copy of the engine's persistable guardrail state.
func (e *Engine) SnapshotState() domain.GuardrailSnapshot {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.snapshotStateLocked()
}

// snapshotStateLocked builds a normalized deep copy of guardrail state. Caller must hold e.mu.
func (e *Engine) snapshotStateLocked() domain.GuardrailSnapshot {
	now := e.nowFn()
	breakers := make(map[string]domain.BreakerSnapshot, len(e.hosts))
	for target, b := range e.hosts {
		if b == nil || !b.seen {
			continue
		}
		breakers[target] = domain.BreakerSnapshot{
			State:     normalizeBreaker(b.state),
			Failures:  cloneTimesUTC(b.failures),
			OpenUntil: utcTime(b.openUntil),
		}
	}

	cooldowns := make(map[string]domain.CooldownRecord, len(e.cooldowns))
	for target, st := range e.cooldowns {
		if st == nil {
			continue
		}
		cooldowns[target] = domain.CooldownRecord{
			Until:         utcTime(st.until),
			RollbackCount: st.rollbackCount,
		}
	}

	targetRunbooks := make(map[string]string, len(e.targetRunbooks))
	for target, rbID := range e.targetRunbooks {
		if rbID == "" {
			continue
		}
		targetRunbooks[target] = rbID
	}

	return domain.GuardrailSnapshot{
		FleetKill:      canonicalKill("fleet", e.fleetKill),
		PlaneKills:     cloneKillMap("plane", e.planeKills),
		TargetKills:    cloneKillMap("target", e.targetKills),
		Breakers:       breakers,
		Cooldowns:      cooldowns,
		RunbookLocks:   e.listRunbookLocksLocked(),
		TargetRunbooks: targetRunbooks,
		Throttle:       e.throttle.snapshot(now),
		UpdatedAt:      now.UTC(),
	}
}

// RestoreState replaces all persistable guardrail fields with freshly allocated,
// normalized deep copies from snap.
func (e *Engine) RestoreState(snap domain.GuardrailSnapshot) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.restoreStateLocked(snap)
}

// restoreStateLocked installs normalized deep copies from snap and advances stateGen.
// Caller must hold e.mu.
func (e *Engine) restoreStateLocked(snap domain.GuardrailSnapshot) {

	fleetKill := canonicalKill("fleet", snap.FleetKill)
	planeKills := cloneKillMap("plane", snap.PlaneKills)
	targetKills := cloneKillMap("target", snap.TargetKills)

	hosts := make(map[string]*hostBreaker, len(snap.Breakers))
	for target, b := range snap.Breakers {
		hosts[target] = &hostBreaker{
			state:     normalizeBreaker(b.State),
			failures:  cloneTimesUTC(b.Failures),
			openUntil: utcTime(b.OpenUntil),
			probeHeld: false,
			seen:      true,
		}
	}

	cooldowns := make(map[string]*targetCooldown, len(snap.Cooldowns))
	for target, c := range snap.Cooldowns {
		rollbackCount := c.RollbackCount
		if rollbackCount < 0 {
			rollbackCount = 0
		}
		cooldowns[target] = &targetCooldown{
			until:         utcTime(c.Until),
			rollbackCount: rollbackCount,
		}
	}

	runbooks := make(map[string]*runbookLock, len(snap.RunbookLocks))
	for id, rb := range snap.RunbookLocks {
		if id == "" {
			continue
		}
		consecutive := rb.Consecutive
		if consecutive < 0 {
			consecutive = 0
		}
		runbooks[id] = &runbookLock{
			consecutive: consecutive,
			rollbacks:   cloneTimesUTC(rb.Rollbacks),
			locked:      rb.Locked,
		}
	}

	targetRunbooks := make(map[string]string, len(snap.TargetRunbooks))
	for target, rbID := range snap.TargetRunbooks {
		if rbID == "" {
			continue
		}
		targetRunbooks[target] = rbID
	}

	e.fleetKill = fleetKill
	e.planeKills = planeKills
	e.targetKills = targetKills
	e.hosts = hosts
	e.cooldowns = cooldowns
	e.runbooks = runbooks
	e.targetRunbooks = targetRunbooks
	e.throttle.restore(snap.Throttle, e.nowFn())
	e.stateGen++
	e.persistedGen = e.stateGen
	e.persistDirty = false
}

// KillSwitchSnapshot returns a read-only deep copy of the canonical fleet, plane,
// and target kill-switch states.
func (e *Engine) KillSwitchSnapshot() (fleet domain.KillSwitchState, planes map[string]domain.KillSwitchState, targets map[string]domain.KillSwitchState) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return canonicalKill("fleet", e.fleetKill),
		cloneKillMap("plane", e.planeKills),
		cloneKillMap("target", e.targetKills)
}

// ListRunbookLocks returns a deep copy of all runbook L3 lock records.
func (e *Engine) ListRunbookLocks() map[string]domain.RunbookLockRec {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.listRunbookLocksLocked()
}

// listRunbookLocksLocked copies all non-nil runbook lock records. Caller must hold e.mu.
func (e *Engine) listRunbookLocksLocked() map[string]domain.RunbookLockRec {
	out := make(map[string]domain.RunbookLockRec, len(e.runbooks))
	for id, rb := range e.runbooks {
		if rb == nil {
			continue
		}
		out[id] = domain.RunbookLockRec{
			Consecutive: rb.consecutive,
			Rollbacks:   cloneTimesUTC(rb.rollbacks),
			Locked:      rb.locked,
		}
	}
	return out
}

// AttachStore binds store for automatic persistence after guardrail mutations and
// immediately loads its snapshot when store is non-nil. If the initial load fails
// (or races with a concurrent mutation), the previous attached store is kept and
// LastPersistError records the error so an unhydrated engine never overwrites store.
// Passing nil detaches persistence and clears the recorded persistence error.
// Lock order is strictly persistMu -> e.mu; e.mu is never held during store I/O.
func (e *Engine) AttachStore(store domain.GuardrailStore) {
	e.persistMu.Lock()
	defer e.unlockPersist()

	if store == nil {
		e.mu.Lock()
		e.store = nil
		e.lastPersistErr = nil
		e.persistDirty = false
		e.persistedGen = 0
		e.mu.Unlock()
		return
	}
	err := e.loadFromStoreLocked(context.Background(), store)
	e.mu.Lock()
	if err == nil {
		e.store = store
	}
	e.lastPersistErr = err
	e.mu.Unlock()
}

// LoadFromStore loads a guardrail snapshot from store and restores it into the engine.
// On load error or concurrent mutation during load, existing engine state is left untouched.
// It does not update LastPersistError.
func (e *Engine) LoadFromStore(ctx context.Context, store domain.GuardrailStore) error {
	if store == nil {
		return errors.New("policy: nil guardrail store")
	}
	e.persistMu.Lock()
	defer e.unlockPersist()
	return e.loadFromStoreLocked(ctx, store)
}

// loadFromStoreLocked reads from store without holding e.mu and restores on success
// only if no unpersisted or concurrent guardrail mutation occurred.
// Caller must hold e.persistMu and must not hold e.mu.
func (e *Engine) loadFromStoreLocked(ctx context.Context, store domain.GuardrailStore) error {
	e.mu.Lock()
	if e.store != nil && sameStore(store, e.store) && (e.stateGen != e.persistedGen || e.persistDirty) {
		e.mu.Unlock()
		return errors.New("policy: concurrent guardrail mutation during load")
	}
	startGen := e.stateGen
	e.mu.Unlock()

	snap, err := store.LoadGuardrailState(ctx)
	if err != nil {
		return fmt.Errorf("policy: load guardrail state: %w", err)
	}

	e.mu.Lock()
	// Snapshot any in-flight half-open probe slots so a store reload cannot drop them.
	heldProbes := make(map[string]struct{})
	for target, b := range e.hosts {
		if b != nil && b.probeHeld {
			heldProbes[target] = struct{}{}
		}
	}
	if e.stateGen != startGen {
		e.mu.Unlock()
		return errors.New("policy: concurrent guardrail mutation during load")
	}
	e.restoreStateLocked(snap)
	for target := range heldProbes {
		b := e.ensureHost(target)
		b.probeHeld = true
		if b.state == domain.BreakerClosed {
			b.state = domain.BreakerHalfOpen
		}
	}
	e.mu.Unlock()
	return nil
}

// SaveToStore snapshots current engine guardrail state and writes it to store.
// It does not update LastPersistError, and uses safe comparison against any
// attached store so uncomparable store values never panic.
func (e *Engine) SaveToStore(ctx context.Context, store domain.GuardrailStore) error {
	if store == nil {
		return errors.New("policy: nil guardrail store")
	}
	e.persistMu.Lock()
	defer e.unlockPersist()
	return e.saveToStoreLocked(ctx, store)
}

func (e *Engine) saveToStoreLocked(ctx context.Context, store domain.GuardrailStore) error {
	e.mu.Lock()
	snap := e.snapshotStateLocked()
	snapGen := e.stateGen
	e.mu.Unlock()

	if err := store.SaveGuardrailState(ctx, snap); err != nil {
		return fmt.Errorf("policy: save guardrail state: %w", err)
	}

	e.mu.Lock()
	if e.store != nil && sameStore(store, e.store) {
		if snapGen > e.persistedGen {
			e.persistedGen = snapGen
		}
		if e.stateGen == snapGen {
			e.persistDirty = false
		}
	}
	e.mu.Unlock()
	return nil
}

// SetKillSwitchCtx atomically updates one kill-switch entry and persists the
// guardrail snapshot using ctx when a store is attached. If persisting fails,
// only that single key is reverted in memory without disturbing unrelated
// concurrent guardrail mutations.
func (e *Engine) SetKillSwitchCtx(ctx context.Context, scope, target string, state domain.KillSwitchState) error {
	scope = strings.ToLower(strings.TrimSpace(scope))
	target = strings.TrimSpace(target)
	canonical := canonicalKill(scope, state)

	e.persistMu.Lock()
	defer e.unlockPersist()

	e.mu.Lock()
	preGen := e.stateGen
	wasSynced := e.persistedGen == preGen && !e.persistDirty

	var (
		prevFleet       domain.KillSwitchState
		prevPlane       domain.KillSwitchState
		hadPlane        bool
		prevTarget      domain.KillSwitchState
		hadTarget       bool
		appliedFleetVal domain.KillSwitchState
	)
	store := e.store
	if canonical == domain.KillSwitchClear && store != nil {
		// Clearing must persist before opening the in-memory gate so a failed save
		// can never let a concurrent forward write slip through.
		snap := e.snapshotStateLocked()
		switch scope {
		case "plane":
			delete(snap.PlaneKills, target)
		case "target":
			delete(snap.TargetKills, target)
		default:
			snap.FleetKill = domain.KillSwitchClear
		}
		e.mu.Unlock()

		if err := store.SaveGuardrailState(ctx, snap); err != nil {
			return fmt.Errorf("policy: save guardrail state: %w", err)
		}

		e.mu.Lock()
		switch scope {
		case "plane":
			delete(e.planeKills, target)
		case "target":
			delete(e.targetKills, target)
		default:
			e.fleetKill = domain.KillSwitchClear
		}
		e.stateGen++
		if e.stateGen > e.persistedGen {
			e.persistedGen = e.stateGen
		}
		e.persistDirty = false
		e.lastPersistErr = nil
		e.mu.Unlock()
		return nil
	}
	switch scope {
	case "plane":
		prevPlane, hadPlane = e.planeKills[target]
		if canonical == domain.KillSwitchClear {
			delete(e.planeKills, target)
		} else {
			e.planeKills[target] = canonical
		}
	case "target":
		prevTarget, hadTarget = e.targetKills[target]
		if canonical == domain.KillSwitchClear {
			delete(e.targetKills, target)
		} else {
			e.targetKills[target] = canonical
		}
	default:
		prevFleet = e.fleetKill
		appliedFleetVal = canonical
		if appliedFleetVal != domain.KillSwitchClear && appliedFleetVal != domain.KillSwitchFleet {
			appliedFleetVal = domain.KillSwitchFleet
		}
		e.fleetKill = appliedFleetVal
	}
	e.stateGen++
	if store == nil {
		e.mu.Unlock()
		return nil
	}
	snap := e.snapshotStateLocked()
	snapGen := e.stateGen
	e.mu.Unlock()

	if err := store.SaveGuardrailState(ctx, snap); err != nil {
		e.mu.Lock()
		noConcurrent := e.stateGen == snapGen
		reverted := false
		switch scope {
		case "plane":
			cur, curOK := e.planeKills[target]
			unchanged := (canonical == domain.KillSwitchClear && !curOK) || (canonical != domain.KillSwitchClear && curOK && cur == canonical)
			if unchanged {
				if hadPlane {
					e.planeKills[target] = prevPlane
				} else {
					delete(e.planeKills, target)
				}
				reverted = true
			}
		case "target":
			cur, curOK := e.targetKills[target]
			unchanged := (canonical == domain.KillSwitchClear && !curOK) || (canonical != domain.KillSwitchClear && curOK && cur == canonical)
			if unchanged {
				if hadTarget {
					e.targetKills[target] = prevTarget
				} else {
					delete(e.targetKills, target)
				}
				reverted = true
			}
		default:
			if e.fleetKill == appliedFleetVal {
				e.fleetKill = prevFleet
				reverted = true
			}
		}
		e.stateGen++
		if wasSynced && noConcurrent && reverted && !e.persistDirty {
			e.persistedGen = e.stateGen
		}
		e.mu.Unlock()
		return fmt.Errorf("policy: save guardrail state: %w", err)
	}

	e.mu.Lock()
	if snapGen > e.persistedGen {
		e.persistedGen = snapGen
	}
	if e.stateGen == snapGen {
		e.persistDirty = false
	}
	e.lastPersistErr = nil
	e.mu.Unlock()
	return nil
}

// UnlockRunbookL3Ctx atomically clears a runbook's L3 lock and persists the
// guardrail snapshot using ctx when a store is attached. Memory is only
// unlocked after persisting succeeds so a failed save never opens a brief
// window where concurrent forward writes pass.
func (e *Engine) UnlockRunbookL3Ctx(ctx context.Context, runbookID string) error {
	if runbookID == "" {
		return nil
	}

	e.persistMu.Lock()
	defer e.unlockPersist()

	e.mu.Lock()
	store := e.store
	if store != nil {
		snap := e.snapshotStateLocked()
		delete(snap.RunbookLocks, runbookID)
		e.mu.Unlock()

		if err := store.SaveGuardrailState(ctx, snap); err != nil {
			return fmt.Errorf("policy: save guardrail state: %w", err)
		}

		e.mu.Lock()
		rb := e.ensureRunbook(runbookID)
		rb.locked = false
		rb.consecutive = 0
		rb.rollbacks = nil
		e.stateGen++
		if e.stateGen > e.persistedGen {
			e.persistedGen = e.stateGen
		}
		e.persistDirty = false
		e.lastPersistErr = nil
		e.mu.Unlock()
		return nil
	}
	rb := e.ensureRunbook(runbookID)
	rb.locked = false
	rb.consecutive = 0
	rb.rollbacks = nil
	e.stateGen++
	e.mu.Unlock()
	return nil
}

// LastPersistError returns the error from the most recent automatic load or save attempt.
func (e *Engine) LastPersistError() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lastPersistErr
}

// autoPersistTimeout bounds automatic guardrail saves so a hung store cannot
// stall Evaluate or mutators indefinitely; a timeout arms fail-closed.
const autoPersistTimeout = 5 * time.Second

// persistIfAttached snapshots and persists guardrail state when a store is attached.
// Lock order is strictly persistMu -> e.mu; e.mu is released before store I/O.
func (e *Engine) persistIfAttached() {
	e.persistMu.Lock()
	defer e.unlockPersist()
	_ = e.persistLocked()
}

// persistLocked snapshots and saves guardrail state to the attached store and
// records the outcome in LastPersistError.
// Caller must hold e.persistMu and must not hold e.mu.
func (e *Engine) persistLocked() error {
	e.mu.Lock()
	store := e.store
	if store == nil {
		e.mu.Unlock()
		return nil
	}
	snap := e.snapshotStateLocked()
	snapGen := e.stateGen
	e.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), autoPersistTimeout)
	err := store.SaveGuardrailState(ctx, snap)
	cancel()
	if err != nil {
		err = fmt.Errorf("policy: save guardrail state: %w", err)
	}

	e.mu.Lock()
	if err == nil {
		if snapGen > e.persistedGen {
			e.persistedGen = snapGen
		}
		if e.stateGen == snapGen {
			e.persistDirty = false
		}
	} else if e.stateGen == snapGen {
		e.persistDirty = false
	}
	e.lastPersistErr = err
	e.mu.Unlock()
	return err
}

// unlockPersist releases persistMu and then flushes any dirty state that a
// non-blocking writer (Evaluate) recorded while the lock was held, so a
// failed TryLock never loses an update. Flushing is skipped when
// LastPersistError is non-nil so a failed AttachStore or save is never masked
// by flushing into a previously attached store.
func (e *Engine) unlockPersist() {
	e.persistMu.Unlock()
	e.flushDirty(false)
}

// flushDirty persists pending dirty guardrail state to the attached store
// without ever waiting on persistMu: if another goroutine holds it, that holder
// flushes after unlocking. When allowErrRetry is false, it skips flushing if
// LastPersistError is already set. It reports whether this caller performed a save.
// Caller must hold neither e.mu nor e.persistMu.
func (e *Engine) flushDirty(allowErrRetry bool) bool {
	saved := false
	for {
		e.mu.Lock()
		pending := e.persistDirty && e.store != nil && (allowErrRetry || e.lastPersistErr == nil)
		e.mu.Unlock()
		if !pending {
			return saved
		}
		if !e.persistMu.TryLock() {
			return saved
		}
		e.mu.Lock()
		stillPending := e.persistDirty && e.store != nil && (allowErrRetry || e.lastPersistErr == nil)
		e.mu.Unlock()
		if !stillPending {
			e.persistMu.Unlock()
			return saved
		}
		err := e.persistLocked()
		saved = true
		e.persistMu.Unlock()
		if err != nil {
			return saved
		}
		allowErrRetry = false
	}
}

func sameStore(a, b domain.GuardrailStore) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	ta, tb := reflect.TypeOf(a), reflect.TypeOf(b)
	if ta != tb || !ta.Comparable() {
		return false
	}
	return a == b
}

func cloneKillMap(scope string, src map[string]domain.KillSwitchState) map[string]domain.KillSwitchState {
	out := make(map[string]domain.KillSwitchState, len(src))
	for k, v := range src {
		canonical := canonicalKill(scope, v)
		if !killActive(canonical) {
			continue
		}
		out[k] = canonical
	}
	return out
}

func cloneTimesUTC(src []time.Time) []time.Time {
	if len(src) == 0 {
		return nil
	}
	out := make([]time.Time, len(src))
	for i, t := range src {
		out[i] = utcTime(t)
	}
	return out
}

func utcTime(t time.Time) time.Time {
	if t.IsZero() {
		return time.Time{}
	}
	return t.UTC()
}
