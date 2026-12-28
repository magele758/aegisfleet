package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/magele758/aegisfleet/internal/app"
	"github.com/magele758/aegisfleet/internal/domain"
	"github.com/magele758/aegisfleet/internal/fsm"
	"github.com/magele758/aegisfleet/internal/runbook"
)

func runKillSwitch(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprint(stderr, usage)
		if len(args) == 0 {
			return errors.New("kill-switch command required")
		}
		return flag.ErrHelp
	}
	action := args[0]
	switch action {
	case "status", "set", "clear":
	default:
		return fmt.Errorf("unknown kill-switch command %q", action)
	}
	flags := commandFlags("kill-switch "+action, stderr)
	config := flags.String("config", "", "YAML configuration path")
	asJSON := flags.Bool("json", false, "print JSON")
	scope := flags.String("scope", "fleet", "kill-switch scope")
	target := flags.String("target", "", "plane name or target ref")
	cfg, err := loadConfig(flags, args[1:], config)
	if err != nil {
		return err
	}
	if action == "status" {
		status, err := getGuardrailsStatus(ctx, cfg)
		if err != nil {
			return err
		}
		return printGuardrails(stdout, status, *asJSON)
	}
	normalizedScope, normalizedTarget, err := normalizeKillSwitchScope(*scope, *target)
	if err != nil {
		return err
	}
	state := domain.KillSwitchClear
	if action == "set" {
		switch normalizedScope {
		case "fleet":
			state = domain.KillSwitchFleet
		case "plane":
			state = domain.KillSwitchPlane
		case "target":
			state = domain.KillSwitchTarget
		}
	}
	status, err := setKillSwitch(ctx, cfg, normalizedScope, normalizedTarget, state, cliActor())
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(stdout, status)
	}
	return printKillSwitch(stdout, status.KillSwitch)
}

func runRunbook(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprint(stderr, usage)
		if len(args) == 0 {
			return errors.New("runbook command required")
		}
		return flag.ErrHelp
	}
	action := args[0]
	switch action {
	case "list", "unlock":
	default:
		return fmt.Errorf("unknown runbook command %q", action)
	}
	flags := commandFlags("runbook "+action, stderr)
	config := flags.String("config", "", "YAML configuration path")
	asJSON := flags.Bool("json", false, "print JSON")
	if action == "list" {
		cfg, err := loadConfig(flags, args[1:], config)
		if err != nil {
			return err
		}
		runbooks, err := listRunbooks(ctx, cfg)
		if err != nil {
			return err
		}
		return printRunbooks(stdout, runbooks, *asJSON)
	}
	id := flags.String("id", "", "runbook ID")
	positionals := args[1:]
	var positionalID string
	if len(positionals) > 0 && !strings.HasPrefix(positionals[0], "-") {
		positionalID, positionals = positionals[0], positionals[1:]
	}
	if err := flags.Parse(positionals); err != nil {
		return err
	}
	if positionalID == "" && flags.NArg() == 1 {
		positionalID = flags.Arg(0)
	} else if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments %q", flags.Args())
	}
	if *id != "" && positionalID != "" {
		return errors.New("provide the runbook ID once")
	}
	if *id == "" {
		*id = positionalID
	}
	if strings.TrimSpace(*id) == "" {
		return errors.New("runbook unlock requires --id")
	}
	cfg, err := readConfig(*config)
	if err != nil {
		return err
	}
	runbookID := strings.TrimSpace(*id)
	status, err := unlockRunbook(ctx, cfg, runbookID, cliActor())
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(stdout, status)
	}
	if _, err := fmt.Fprintf(stdout, "unlocked runbook %s\n", runbookID); err != nil {
		return err
	}
	return printRunbooks(stdout, status.Runbooks, false)
}

func approveOrRejectIncident(ctx context.Context, cfg domain.AegisConfig, action, id, ticketID, reason, actor string) (inc domain.Incident, err error) {
	plane, err := app.New(cfg)
	if errors.Is(err, fsm.ErrLockHeld) {
		socket, err := newControlClient(cfg.DBPath)
		if err != nil {
			return inc, err
		}
		defer socket.CloseIdleConnections()
		switch action {
		case "approve":
			err = socket.json(ctx, http.MethodPost, incidentPath(id)+"/approve", struct {
				Actor    string `json:"actor"`
				TicketID string `json:"ticket_id"`
			}{Actor: actor, TicketID: ticketID}, &inc)
		case "reject":
			err = socket.json(ctx, http.MethodPost, incidentPath(id)+"/reject", struct {
				Actor    string `json:"actor"`
				TicketID string `json:"ticket_id"`
				Reason   string `json:"reason"`
			}{Actor: actor, TicketID: ticketID, Reason: reason}, &inc)
		default:
			err = fmt.Errorf("unknown incident action %q", action)
		}
		return inc, err
	}
	if err != nil {
		return inc, err
	}
	defer func() { err = errors.Join(err, plane.Close()) }()
	switch action {
	case "approve":
		return plane.ApproveIncident(ctx, id, ticketID, actor)
	case "reject":
		return plane.RejectIncident(ctx, id, ticketID, actor, reason)
	default:
		return inc, fmt.Errorf("unknown incident action %q", action)
	}
}

func getGuardrailsStatus(ctx context.Context, cfg domain.AegisConfig) (app.GuardrailsStatus, error) {
	status, err := offlineGuardrailsStatus(ctx, cfg)
	if errors.Is(err, fsm.ErrLockHeld) {
		return guardrailsFromHub(ctx, cfg)
	}
	return status, err
}

func guardrailsFromHub(ctx context.Context, cfg domain.AegisConfig) (status app.GuardrailsStatus, err error) {
	socket, err := newControlClient(cfg.DBPath)
	if err != nil {
		return status, err
	}
	defer socket.CloseIdleConnections()
	err = socket.json(ctx, http.MethodGet, "/api/v1/guardrails", nil, &status)
	return status, err
}

func setKillSwitch(ctx context.Context, cfg domain.AegisConfig, scope, target string, state domain.KillSwitchState, actor string) (status app.GuardrailsStatus, err error) {
	plane, err := app.New(cfg)
	if errors.Is(err, fsm.ErrLockHeld) {
		socket, err := newControlClient(cfg.DBPath)
		if err != nil {
			return status, err
		}
		defer socket.CloseIdleConnections()
		err = socket.json(ctx, http.MethodPost, "/api/v1/kill-switch", struct {
			Scope  string                 `json:"scope"`
			Target string                 `json:"target"`
			State  domain.KillSwitchState `json:"state"`
			Actor  string                 `json:"actor"`
		}{Scope: scope, Target: target, State: state, Actor: actor}, &status)
		return status, err
	}
	if err != nil {
		return status, err
	}
	defer func() { err = errors.Join(err, plane.Close()) }()
	if err := plane.SetKillSwitch(ctx, scope, target, state, actor); err != nil {
		return status, err
	}
	return plane.GetGuardrailsStatus(ctx), nil
}

func listRunbooks(ctx context.Context, cfg domain.AegisConfig) (runbooks []app.RunbookStatus, err error) {
	status, err := offlineGuardrailsStatus(ctx, cfg)
	if errors.Is(err, fsm.ErrLockHeld) {
		socket, err := newControlClient(cfg.DBPath)
		if err != nil {
			return nil, err
		}
		defer socket.CloseIdleConnections()
		err = socket.json(ctx, http.MethodGet, "/api/v1/runbooks", nil, &runbooks)
		return runbooks, err
	}
	return status.Runbooks, err
}

func offlineGuardrailsStatus(ctx context.Context, cfg domain.AegisConfig) (app.GuardrailsStatus, error) {
	snapshot, records, err := readOfflineRemediation(ctx, cfg.DBPath)
	if err != nil {
		return app.GuardrailsStatus{}, err
	}
	var registry *runbook.Registry
	if cfg.Remediation.Enabled {
		registry, err = runbook.LoadDir(cfg.Remediation.RunbooksDir)
		if err != nil {
			return app.GuardrailsStatus{}, err
		}
	}

	now := time.Now().UTC()
	fleet := domain.KillSwitchClear
	if snapshot.FleetKill != "" && snapshot.FleetKill != domain.KillSwitchClear {
		fleet = domain.KillSwitchFleet
	}
	planes := activeKillSwitches(snapshot.PlaneKills, domain.KillSwitchPlane)
	targets := activeKillSwitches(snapshot.TargetKills, domain.KillSwitchTarget)
	if snapshot.Breakers == nil {
		snapshot.Breakers = make(map[string]domain.BreakerSnapshot)
	}
	if snapshot.Cooldowns == nil {
		snapshot.Cooldowns = make(map[string]domain.CooldownRecord)
	}
	if snapshot.RunbookLocks == nil {
		snapshot.RunbookLocks = make(map[string]domain.RunbookLockRec)
	}
	if snapshot.UpdatedAt.IsZero() {
		snapshot.UpdatedAt = now
	}

	return app.GuardrailsStatus{
		RemediationEnabled: cfg.Remediation.Enabled,
		KillSwitch: app.KillSwitchStatus{
			Active:  fleet != domain.KillSwitchClear || len(planes) > 0 || len(targets) > 0,
			Fleet:   fleet,
			Planes:  planes,
			Targets: targets,
		},
		Breakers:     snapshot.Breakers,
		Cooldowns:    snapshot.Cooldowns,
		RunbookLocks: snapshot.RunbookLocks,
		Runbooks:     offlineRunbookStatuses(registry, records, snapshot.RunbookLocks, now),
		UpdatedAt:    snapshot.UpdatedAt,
	}, nil
}

func activeKillSwitches(states map[string]domain.KillSwitchState, active domain.KillSwitchState) map[string]domain.KillSwitchState {
	filtered := make(map[string]domain.KillSwitchState, len(states))
	for target, state := range states {
		if state != "" && state != domain.KillSwitchClear {
			filtered[target] = active
		}
	}
	return filtered
}

func readOfflineRemediation(ctx context.Context, dbPath string) (domain.GuardrailSnapshot, map[string]domain.RunbookRecord, error) {
	var empty domain.GuardrailSnapshot
	for {
		if err := ctx.Err(); err != nil {
			return empty, nil, err
		}
		path, err := remediationDBPath(dbPath)
		if err != nil || path == "" {
			return empty, nil, err
		}
		lockPath := path + ".lock"
		lock, err := os.Open(lockPath)
		if err == nil {
			err = syscall.Flock(int(lock.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
			if err != nil {
				if errors.Is(err, syscall.EWOULDBLOCK) {
					err = fsm.ErrLockHeld
				}
				return empty, nil, errors.Join(err, lock.Close())
			}
			snapshot, records, err := readRemediationDB(ctx, path)
			return snapshot, records, errors.Join(err, lock.Close())
		}
		if !errors.Is(err, os.ErrNotExist) {
			return empty, nil, err
		}

		// A copied database may have no lock file. The FSM creates the lock
		// before writing and leaves it behind, so retry if a writer just started.
		snapshot, records, readErr := readRemediationDB(ctx, path)
		path, err = remediationDBPath(dbPath)
		if err != nil {
			return empty, nil, err
		}
		if _, err := os.Stat(path + ".lock"); errors.Is(err, os.ErrNotExist) {
			return snapshot, records, readErr
		} else if err != nil {
			return empty, nil, err
		}
	}
}

func remediationDBPath(dbPath string) (string, error) {
	path := strings.TrimSpace(dbPath)
	if path == ":memory:" || strings.HasPrefix(path, "file::memory:") || strings.Contains(path, "mode=memory") {
		return "", nil
	}
	if strings.HasPrefix(path, "file:") {
		u, err := url.Parse(path)
		if err != nil {
			return "", fmt.Errorf("parse database path: %w", err)
		}
		if u.Host != "" && u.Host != "localhost" {
			return "", errors.New("database URI must address a local file")
		}
		path = u.Path
		if u.Opaque != "" {
			path, err = url.PathUnescape(u.Opaque)
			if err != nil {
				return "", fmt.Errorf("decode database path: %w", err)
			}
		}
	} else {
		path, _, _ = strings.Cut(path, "?")
	}
	if path == "" {
		return "", errors.New("empty database path")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	canonical, err := filepath.EvalSymlinks(abs)
	if errors.Is(err, os.ErrNotExist) {
		return abs, nil
	}
	return canonical, err
}

func readRemediationDB(ctx context.Context, path string) (snapshot domain.GuardrailSnapshot, records map[string]domain.RunbookRecord, err error) {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return snapshot, nil, nil
	}
	if err != nil {
		return snapshot, nil, err
	}
	if !info.Mode().IsRegular() {
		return snapshot, nil, fmt.Errorf("database is not a regular file: %s", path)
	}
	if info.Size() == 0 {
		return snapshot, nil, fmt.Errorf("database is empty: %s", path)
	}

	journal, err := nonemptyDatabaseSidecar(path + "-journal")
	if err != nil {
		return snapshot, nil, err
	}
	if journal {
		return snapshot, nil, errors.New("database has a rollback journal and requires recovery before read-only inspection")
	}
	wal, err := nonemptyDatabaseSidecar(path + "-wal")
	if err != nil {
		return snapshot, nil, err
	}
	params := url.Values{
		"mode":    {"ro"},
		"_pragma": {"temp_store(MEMORY)", "query_only(ON)"},
	}
	if wal {
		// Exclusive SQLite locking mode with the no-lock VFS keeps the WAL
		// index in memory. The existing FSM lock excludes its writers.
		params.Set("vfs", "unix-none")
		params.Add("_pragma", "locking_mode(EXCLUSIVE)")
	} else {
		// Immutable mode skips the WAL. Use it only for a checkpointed
		// database, where it avoids creating a temporary WAL or SHM file.
		params.Set("immutable", "1")
	}
	dsn := url.URL{
		Scheme:   "file",
		Path:     path,
		RawQuery: params.Encode(),
	}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return snapshot, nil, err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	db.SetMaxOpenConns(1)

	var hasSnapshot, hasRegistry bool
	err = db.QueryRowContext(ctx, `SELECT
		EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'guardrail_state'),
		EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'runbook_registry')`).Scan(&hasSnapshot, &hasRegistry)
	if err != nil {
		return snapshot, nil, fmt.Errorf("read remediation schema: %w", err)
	}
	if !hasSnapshot || !hasRegistry {
		var version int
		if err := db.QueryRowContext(ctx, `SELECT schema_version FROM schema_meta WHERE id = 1`).Scan(&version); err != nil {
			return snapshot, nil, fmt.Errorf("read remediation schema version: %w", err)
		}
		if version != 1 {
			return snapshot, nil, fmt.Errorf("remediation tables missing from database schema v%d", version)
		}
	}
	if hasSnapshot {
		var raw []byte
		err := db.QueryRowContext(ctx, `SELECT snapshot_json FROM guardrail_state WHERE id = 1`).Scan(&raw)
		if err == nil {
			if err := json.Unmarshal(raw, &snapshot); err != nil {
				return snapshot, nil, fmt.Errorf("decode guardrail state: %w", err)
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return snapshot, nil, fmt.Errorf("read guardrail state: %w", err)
		}
	}
	if hasRegistry {
		records, err = readRemediationRunbookRecords(ctx, db)
	}
	return snapshot, records, err
}

func nonemptyDatabaseSidecar(path string) (bool, error) {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("database sidecar is not a regular file: %s", path)
	}
	return info.Size() > 0, nil
}

func readRemediationRunbookRecords(ctx context.Context, db *sql.DB) (map[string]domain.RunbookRecord, error) {
	var columns int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM pragma_table_info('runbook_registry')
		WHERE name IN ('runbook_version', 'digest')`).Scan(&columns); err != nil {
		return nil, fmt.Errorf("read runbook registry schema: %w", err)
	}
	var query string
	switch columns {
	case 0:
		query = `SELECT runbook_id, doc_json, enabled, '', '' FROM runbook_registry`
	case 2:
		query = `SELECT runbook_id, doc_json, enabled, runbook_version, digest FROM runbook_registry`
	default:
		return nil, errors.New("incomplete runbook registry schema")
	}
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("read runbook registry: %w", err)
	}
	defer rows.Close()
	records := make(map[string]domain.RunbookRecord)
	for rows.Next() {
		var rec domain.RunbookRecord
		var enabled int
		if err := rows.Scan(&rec.RunbookID, &rec.DocJSON, &enabled, &rec.RunbookVersion, &rec.Digest); err != nil {
			return nil, fmt.Errorf("read runbook registry row: %w", err)
		}
		rec.Enabled = enabled != 0
		records[rec.RunbookID] = rec
	}
	return records, rows.Err()
}

func offlineRunbookStatuses(registry *runbook.Registry, records map[string]domain.RunbookRecord, locks map[string]domain.RunbookLockRec, now time.Time) []app.RunbookStatus {
	out := make([]app.RunbookStatus, 0, len(records))
	seen := make(map[string]bool)
	for _, rb := range registry.List() {
		status := offlineRunbookStatus(rb)
		rec, stored := records[status.RunbookID]
		status.Enabled = !stored || rec.Enabled
		out = append(out, status)
		seen[status.RunbookID] = true
	}
	for id, rec := range records {
		if seen[id] {
			continue
		}
		var rb runbook.Policy
		if err := json.Unmarshal([]byte(rec.DocJSON), &rb); err != nil {
			rb = runbook.Policy{}
		}
		status := offlineRunbookStatus(rb)
		status.RunbookID = id
		status.Enabled = rec.Enabled
		if rec.RunbookVersion != "" {
			status.Version = rec.RunbookVersion
		}
		if rec.Digest != "" {
			status.Digest = rec.Digest
		}
		out = append(out, status)
		seen[id] = true
	}
	for id := range locks {
		if !seen[id] {
			out = append(out, app.RunbookStatus{RunbookID: id})
		}
	}
	cutoff := now.Add(-24 * time.Hour)
	for i := range out {
		status := &out[i]
		if lock, ok := locks[status.RunbookID]; ok {
			status.Lock = &lock
			status.L3Locked = lock.Locked
			status.ConsecutiveFail = lock.Consecutive
			for _, rollback := range lock.Rollbacks {
				if !rollback.Before(cutoff) {
					status.Rollbacks24h++
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RunbookID == out[j].RunbookID {
			return out[i].Version < out[j].Version
		}
		return out[i].RunbookID < out[j].RunbookID
	})
	return out
}

func offlineRunbookStatus(rb runbook.Policy) app.RunbookStatus {
	status := app.RunbookStatus{
		RunbookID:       rb.Metadata.Name,
		Version:         rb.Metadata.Version,
		Plane:           rb.Metadata.Plane,
		Risk:            rb.Spec.Risk,
		AutonomyCeiling: rb.Spec.AutonomyCeiling,
		DispatchTarget:  rb.Spec.DispatchTarget,
		RollbackKind:    rb.Spec.Rollback.Kind,
		Digest:          rb.Digest,
	}
	if len(rb.Spec.Actions) > 0 {
		status.ActionKind = rb.Spec.Actions[0].Kind
	}
	return status
}

func unlockRunbook(ctx context.Context, cfg domain.AegisConfig, id, actor string) (status app.GuardrailsStatus, err error) {
	plane, err := app.New(cfg)
	if errors.Is(err, fsm.ErrLockHeld) {
		socket, err := newControlClient(cfg.DBPath)
		if err != nil {
			return status, err
		}
		defer socket.CloseIdleConnections()
		err = socket.json(ctx, http.MethodPost, "/api/v1/runbooks/"+url.PathEscape(id)+"/unlock", struct {
			Actor string `json:"actor"`
		}{Actor: actor}, &status)
		return status, err
	}
	if err != nil {
		return status, err
	}
	defer func() { err = errors.Join(err, plane.Close()) }()
	if err := plane.UnlockRunbookL3(ctx, id, actor); err != nil {
		return status, err
	}
	return plane.GetGuardrailsStatus(ctx), nil
}

func normalizeKillSwitchScope(scope, target string) (string, string, error) {
	scope = strings.ToLower(strings.TrimSpace(scope))
	if scope == "" {
		scope = "fleet"
	}
	target = strings.TrimSpace(target)
	switch scope {
	case "fleet":
		return scope, target, nil
	case "plane", "target":
		if target == "" {
			return "", "", fmt.Errorf("kill-switch %s requires --target", scope)
		}
		return scope, target, nil
	default:
		return "", "", fmt.Errorf("invalid kill-switch scope %q", scope)
	}
}

func printGuardrails(stdout io.Writer, status app.GuardrailsStatus, asJSON bool) error {
	if asJSON {
		return printJSON(stdout, status)
	}
	return printKillSwitch(stdout, status.KillSwitch)
}

func printKillSwitch(stdout io.Writer, status app.KillSwitchStatus) error {
	table := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintf(table, "ACTIVE\t%t\n", status.Active)
	fmt.Fprintf(table, "FLEET\t%s\n", status.Fleet)
	fmt.Fprintf(table, "PLANES\t%s\n", formatKillSwitchMap(status.Planes))
	fmt.Fprintf(table, "TARGETS\t%s\n", formatKillSwitchMap(status.Targets))
	return table.Flush()
}

func formatKillSwitchMap(values map[string]domain.KillSwitchState) string {
	if len(values) == 0 {
		return "-"
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, key+"="+string(values[key]))
	}
	return strings.Join(parts, ",")
}

func printRunbooks(stdout io.Writer, runbooks []app.RunbookStatus, asJSON bool) error {
	if asJSON {
		if runbooks == nil {
			runbooks = []app.RunbookStatus{}
		}
		return printJSON(stdout, runbooks)
	}
	table := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(table, "RUNBOOK ID\tVERSION\tPLANE\tRISK\tCEILING\tENABLED\tL3 LOCKED")
	for _, rb := range runbooks {
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%t\t%t\n", rb.RunbookID, rb.Version, rb.Plane, rb.Risk, rb.AutonomyCeiling, rb.Enabled, rb.L3Locked)
	}
	return table.Flush()
}
