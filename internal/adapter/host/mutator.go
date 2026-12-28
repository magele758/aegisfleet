package host

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
	"github.com/magele758/aegisfleet/internal/runbook"
)

const (
	maxReclaimBytes = 5 << 30
	healLabel       = "aegisfleet.io/heal"
	statelessLabel  = healLabel + "=stateless"
)

var (
	mutationName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	unitName     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]{0,247}$`)
	reclaimPath  = regexp.MustCompile(`^(/[A-Za-z0-9_.-]+)+$`)
	containerID  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hardDenies   = []string{"/", "/etc", "/home", "/root", "/var/lib", "/var/log", "/boot", "/dev", "/proc", "/sys", "/run"}
)

// Mutator executes the closed catalog of host actions through registered SSH targets.
type Mutator struct {
	adapter Adapter
}

var _ domain.TargetMutator = (*Mutator)(nil)

func NewMutator(hosts []domain.HostTargetCfg, runner CmdRunner) *Mutator {
	return &Mutator{adapter: *NewAdapter(hosts, runner)}
}

func (*Mutator) Plane() domain.Plane { return domain.PlaneHost }

type mutationPlan struct {
	host *configuredHost
	kind string
	name string
	port int

	// containerID pins forward mutations, rollbacks, and reconciles to the snapshotted container.
	containerID string

	prefixes   []string
	denies     []string
	maxBytes   int64
	minMinutes int
}

func (m *Mutator) plan(req domain.ActionRequest) (mutationPlan, error) {
	var p mutationPlan
	if req.Plane != "" && req.Plane != domain.PlaneHost {
		return p, errors.New("host mutator requires host plane")
	}
	h, selected, err := m.adapter.findTarget(req.TargetRef)
	if err != nil {
		return p, err
	}
	if strings.EqualFold(strings.TrimSpace(h.cfg.Role), "control-plane-hub") {
		return p, errors.New("host mutation denied on control-plane-hub")
	}
	if h.cfg.Name == "" || h.destination == "" || h.cfg.SSHPort < 0 || h.cfg.SSHPort > 65535 {
		return p, errors.New("invalid mutation host SSH configuration")
	}
	if !h.isLinux() {
		return p, fmt.Errorf("host mutation requires a Linux SSH endpoint, got %q", h.cfg.OS)
	}
	p.host = h
	var rollbackKinds []domain.RollbackKind
	var allowedParams []string
	switch req.ActionKind {
	case domain.ActionReclaimAllowlistedFiles:
		p.kind = "disk"
		rollbackKinds = []domain.RollbackKind{domain.RollbackNone}
		allowedParams = []string{"prefixes"}
		err = p.configureReclaim(req)
	case domain.ActionRestartAllowlistedUnit:
		p.kind = "systemd"
		rollbackKinds = []domain.RollbackKind{domain.RollbackStopUnit, domain.RollbackRestoreUnit}
		allowedParams = []string{"unit"}
	case domain.ActionRestartAllowlistedDocker:
		p.kind = "docker"
		rollbackKinds = []domain.RollbackKind{domain.RollbackStopContainer}
		allowedParams = []string{"container"}
	case domain.ActionReconcileTunnel:
		p.kind = "systemd"
		rollbackKinds = []domain.RollbackKind{domain.RollbackRestoreUnit}
		allowedParams = []string{"unit", "port"}
	case domain.ActionRecycleProcess:
		rollbackKinds = []domain.RollbackKind{domain.RollbackStopProcess}
		allowedParams = []string{"process", "unit", "container", "hardwareXid", "port"}
		switch req.Params["process"] {
		case "vllm", "comfyui":
		default:
			return p, errors.New("process must be vllm or comfyui")
		}
		if req.Params["hardwareXid"] != "false" {
			return p, errors.New("process recycle requires hardwareXid=false")
		}
		_, hasUnit := req.Params["unit"]
		_, hasContainer := req.Params["container"]
		if hasUnit == hasContainer {
			return p, errors.New("process recycle requires exactly one unit or container")
		}
		p.kind = "systemd"
		if hasContainer {
			p.kind = "docker"
		}
	default:
		return p, fmt.Errorf("unsupported host action %q", req.ActionKind)
	}
	if err != nil {
		return p, err
	}
	if !slices.Contains(rollbackKinds, req.RollbackKind) {
		return p, fmt.Errorf("rollback %q is not allowed for %s", req.RollbackKind, req.ActionKind)
	}
	for k := range req.Params {
		if !slices.Contains(allowedParams, k) {
			return p, fmt.Errorf("unexpected parameter %q for %s", k, req.ActionKind)
		}
	}
	if p.kind != "disk" && (len(req.AllowPrefixes) != 0 || len(req.DenyPrefixes) != 0 || req.MaxBytes != 0 || req.MinAgeHours != 0) {
		return p, errors.New("reclaim limits require the reclaim action")
	}
	if req.RequireLabel != "" && (p.kind != "docker" || req.RequireLabel != statelessLabel) {
		return p, errors.New("unsupported container label requirement")
	}
	if err := p.bindResource(req, selected); err != nil {
		return p, err
	}
	return p, nil
}

func (p *mutationPlan) bindResource(req domain.ActionRequest, selected registeredResource) error {
	var registeredName string
	switch p.kind {
	case "systemd":
		registeredName = req.Params["unit"]
		if !unitName.MatchString(registeredName) || strings.HasSuffix(registeredName, "@") {
			return errors.New("invalid systemd unit")
		}
		p.name = registeredName
		if !strings.HasSuffix(p.name, ".service") {
			p.name += ".service"
		}
		if coreUnit(p.name) {
			return errors.New("core systemd unit denied")
		}
	case "docker":
		registeredName = req.Params["container"]
		if !mutationName.MatchString(registeredName) {
			return errors.New("invalid Docker container")
		}
		p.name = registeredName
	case "disk":
		if selected.kind != "" {
			return errors.New("file reclaim requires a host target")
		}
		return nil
	}
	if !slices.Contains(p.host.names(p.kind), registeredName) {
		return fmt.Errorf("unregistered %s resource %q", p.kind, registeredName)
	}

	port, specified := req.Params["port"]
	if selected.kind == "tunnel" && req.ActionKind == domain.ActionReconcileTunnel {
		if specified && selected.name != port {
			return errors.New("port does not match tunnel target")
		}
		port, specified = selected.name, true
	} else if selected.kind != "" && (selected.kind != p.kind || selected.name != registeredName) {
		return errors.New("parameters do not match registered target resource")
	}
	registeredPorts := p.host.names("tunnel")
	if !specified && req.ActionKind == domain.ActionReconcileTunnel {
		switch len(registeredPorts) {
		case 0:
		case 1:
			port, specified = registeredPorts[0], true
		default:
			return errors.New("tunnel action requires an explicit registered port")
		}
	}
	if specified {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || !slices.Contains(registeredPorts, port) {
			return errors.New("unregistered or invalid listener port")
		}
		p.port = n
	}
	return nil
}

// coreUnit also catches aliases of a core service: sockets, template instances and
// Debian's ssh. The runbook loader applies the same rule.
func coreUnit(name string) bool {
	unit, _, _ := strings.Cut(strings.ToLower(name), "@")
	unit = strings.TrimSuffix(strings.TrimSuffix(unit, ".service"), ".socket")
	return unit == "ssh" || slices.Contains(runbook.CoreDeniedUnits, unit)
}

func (p *mutationPlan) configureReclaim(req domain.ActionRequest) error {
	p.maxBytes = req.MaxBytes
	if p.maxBytes == 0 {
		p.maxBytes = maxReclaimBytes
	}
	if p.maxBytes < 0 || p.maxBytes > maxReclaimBytes {
		return errors.New("reclaim maxBytes out of range")
	}
	age := req.MinAgeHours
	if age == 0 {
		age = 24
	}
	if age < 0 || age > math.MaxInt32/60 {
		return errors.New("reclaim minAgeHours out of range")
	}
	p.minMinutes = age * 60
	p.denies = append(slices.Clone(hardDenies), req.DenyPrefixes...)
	for _, deny := range p.denies {
		if deny != "/" && !validReclaimPrefix(deny) {
			return fmt.Errorf("invalid denied prefix %q", deny)
		}
	}
	slices.Sort(p.denies)
	p.denies = slices.Compact(p.denies)

	if len(req.AllowPrefixes) == 0 {
		return errors.New("reclaim requires allowPrefixes")
	}
	for _, allow := range req.AllowPrefixes {
		if !validReclaimPrefix(allow) || deniedPrefix(allow, p.denies) {
			return fmt.Errorf("unsafe allowed prefix %q", allow)
		}
	}
	p.prefixes = slices.Clone(req.AllowPrefixes)
	if raw, supplied := req.Params["prefixes"]; supplied {
		p.prefixes = strings.Split(raw, ",")
	}
	slices.Sort(p.prefixes)
	p.prefixes = slices.Compact(p.prefixes)
	for i, prefix := range p.prefixes {
		if !validReclaimPrefix(prefix) || deniedPrefix(prefix, p.denies) {
			return fmt.Errorf("unsafe reclaim prefix %q", prefix)
		}
		if !slices.ContainsFunc(req.AllowPrefixes, func(allow string) bool { return underPrefix(prefix, allow) }) {
			return fmt.Errorf("reclaim prefix %q is outside allowPrefixes", prefix)
		}
		if slices.ContainsFunc(p.prefixes[:i], func(other string) bool { return underPrefix(prefix, other) }) {
			return errors.New("overlapping reclaim prefixes")
		}
	}
	return nil
}

func validReclaimPrefix(value string) bool {
	return len(value) <= 1024 && reclaimPath.MatchString(value) && path.Clean(value) == value
}

// The root entry in the deny list excludes / itself, not all descendants.
func underPrefix(value, prefix string) bool {
	return value == prefix || (prefix != "/" && strings.HasPrefix(value, prefix+"/"))
}

func deniedPrefix(value string, denies []string) bool {
	return strings.HasPrefix(value, "/var/tmp/aegisfleet-lock-") ||
		strings.Contains(value, "/.aegisfleet-reclaim-stage-") ||
		strings.HasSuffix(value, "/.aegisfleet-reclaim-recovery") ||
		strings.Contains(value, "/.aegisfleet-reclaim-recovery/") ||
		slices.ContainsFunc(denies, func(deny string) bool { return underPrefix(value, deny) })
}

func (m *Mutator) DryRun(ctx context.Context, req domain.ActionRequest) (domain.DryRunResult, error) {
	p, err := m.plan(req)
	if err != nil {
		return domain.DryRunResult{}, err
	}
	fields, err := m.inspect(ctx, p)
	if err != nil {
		return domain.DryRunResult{}, err
	}
	if req.RollbackKind == domain.RollbackRestoreUnit && !restorableState(fields["activeState"]) {
		return domain.DryRunResult{}, errors.New("current unit state cannot be restored")
	}
	digest, err := p.digest(req)
	if err != nil {
		return domain.DryRunResult{}, err
	}
	summary := fmt.Sprintf("Would apply %s to %s", req.ActionKind, p.name)
	wouldWrite := true
	if p.kind == "disk" {
		summary = fmt.Sprintf("Would reclaim %s eligible files (%s bytes)", fields["files"], fields["bytes"])
		wouldWrite = fields["files"] != "0"
	}
	return domain.DryRunResult{
		ActionKind: req.ActionKind, TargetRef: req.TargetRef, Summary: summary,
		Digest: digest, Details: fields, WouldWrite: wouldWrite, CheckedAt: time.Now().UTC(),
	}, nil
}

func (p mutationPlan) digest(req domain.ActionRequest) (string, error) {
	// Effective policy controls are part of the plan, even when supplied through
	// typed fields rather than Params.
	params := make(map[string]any, len(req.Params)+6)
	for key, value := range req.Params {
		params[key] = value
	}
	params["rollbackKind"] = req.RollbackKind
	if p.kind == "disk" {
		params["prefixes"] = p.prefixes
		params["denyPrefixes"] = p.denies
		params["maxBytes"] = p.maxBytes
		params["minAgeMinutes"] = p.minMinutes
	}
	if p.kind == "docker" {
		params["requireLabel"] = statelessLabel
	}
	if p.port != 0 {
		params["port"] = strconv.Itoa(p.port)
	}
	body, err := json.Marshal(map[string]any{
		"actionKind": req.ActionKind, "targetRef": req.TargetRef, "params": params,
	})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(body)), nil
}

func (m *Mutator) Snapshot(ctx context.Context, req domain.ActionRequest) (domain.StateSnapshot, error) {
	p, err := m.plan(req)
	if err != nil {
		return domain.StateSnapshot{}, err
	}
	fields, err := m.inspect(ctx, p)
	if err != nil {
		return domain.StateSnapshot{}, err
	}
	snapshot := domain.StateSnapshot{TargetRef: req.TargetRef, Fields: fields, CapturedAt: time.Now().UTC()}
	switch {
	case p.kind == "disk":
		usage, err := m.remote(ctx, p, "df -P -B1 -- /")
		if err != nil {
			return domain.StateSnapshot{}, err
		}
		used, free, err := diskBaseline(string(usage))
		if err != nil {
			return domain.StateSnapshot{}, err
		}
		fields["diskUsedPercent"], fields["diskFreeBytes"] = strconv.Itoa(used), strconv.FormatUint(free, 10)
		snapshot.MuPre = float64(used)
	default:
		if req.RollbackKind == domain.RollbackRestoreUnit && !restorableState(fields["activeState"]) {
			return domain.StateSnapshot{}, errors.New("current unit state cannot be restored")
		}
		if !converged(p, fields) {
			snapshot.MuPre = 1
		}
	}
	return snapshot, nil
}

func diskBaseline(output string) (int, uint64, error) {
	used, err := rootUsagePercent(output)
	if err != nil {
		return 0, 0, err
	}
	for line := range strings.Lines(output) {
		columns := strings.Fields(line)
		if len(columns) >= 6 && columns[len(columns)-1] == "/" {
			free, err := strconv.ParseUint(columns[len(columns)-3], 10, 64)
			return used, free, err
		}
	}
	return 0, 0, errors.New("root disk capacity missing")
}

func restorableState(state string) bool { return state == "active" || state == "inactive" }

func (m *Mutator) Execute(ctx context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
	p, err := m.plan(req)
	if err != nil {
		return domain.StepReceipt{}, err
	}
	if p.kind == "docker" {
		if err := p.bindDockerSnapshot(req); err != nil {
			return domain.StepReceipt{StepKey: req.StepKey, Rejected: true}, err
		}
	}
	if req.RollbackKind == domain.RollbackRestoreUnit && req.Snapshot != nil {
		if _, err := p.rollbackOp(req); err != nil {
			return domain.StepReceipt{}, err
		}
	}
	return m.mutate(ctx, req, p, "restart")
}

func (m *Mutator) Rollback(ctx context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
	p, err := m.plan(req)
	if err != nil {
		return domain.StepReceipt{}, err
	}
	op, err := p.rollbackOp(req)
	if err != nil {
		return domain.StepReceipt{StepKey: req.StepKey, Rejected: true}, err
	}
	return m.mutate(ctx, req, p, op)
}

func (p *mutationPlan) bindDockerSnapshot(req domain.ActionRequest) error {
	snapshot := req.Snapshot
	if snapshot == nil || snapshot.TargetRef != req.TargetRef {
		return errors.New("container action requires a snapshot bound to this target")
	}
	if snapshot.Fields["container"] != p.name {
		return errors.New("snapshot belongs to a different container")
	}
	id := snapshot.Fields["container_id"]
	if id == "" || !containerID.MatchString(id) {
		return errors.New("snapshot does not contain a valid container_id")
	}
	p.containerID = id
	return nil
}

// rollbackOp selects the inverse operation and binds it to the recorded container.
func (p *mutationPlan) rollbackOp(req domain.ActionRequest) (string, error) {
	switch req.RollbackKind {
	case domain.RollbackNone:
		return "", errors.New("no rollback is available for this action")
	case domain.RollbackRestoreUnit:
		snapshot := req.Snapshot
		if snapshot == nil || snapshot.TargetRef != req.TargetRef {
			return "", errors.New("restore requires a snapshot bound to this target")
		}
		if snapshot.Fields["unit"] != p.name {
			return "", errors.New("snapshot belongs to a different unit")
		}
		switch snapshot.Fields["activeState"] {
		case "active":
			return "start", nil
		case "inactive":
			return "stop", nil
		default:
			return "", errors.New("snapshot does not contain a restorable activeState")
		}
	default:
		if p.kind == "docker" {
			if err := p.bindDockerSnapshot(req); err != nil {
				return "", err
			}
		}
		return "stop", nil
	}
}

func (m *Mutator) Reconcile(ctx context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
	p, err := m.plan(req)
	if err != nil {
		return domain.StepReceipt{}, err
	}
	wantRollback := strings.HasSuffix(req.StepKey, ":rollback")
	var op string
	if wantRollback {
		op, err = p.rollbackOp(req)
		if err != nil {
			return domain.StepReceipt{StepKey: req.StepKey, Rejected: true}, err
		}
	} else if p.kind == "docker" {
		if err := p.bindDockerSnapshot(req); err != nil {
			return domain.StepReceipt{StepKey: req.StepKey, Rejected: true}, err
		}
	}
	fields, err := m.inspect(ctx, p)
	receipt := domain.StepReceipt{StepKey: req.StepKey, CompletedAt: time.Now().UTC(), Details: fields}
	if err != nil {
		receipt.Ambiguous = true
		return receipt, err
	}
	if wantRollback {
		if p.kind == "systemd" {
			receipt.Succeeded = (op == "stop" && fields["activeState"] == "inactive") ||
				(op == "start" && fields["activeState"] == "active")
		} else {
			receipt.Succeeded = (fields["containerState"] == "exited" || fields["containerState"] == "created") &&
				p.containerID == fields["container_id"]
		}
	} else {
		receipt.Succeeded = converged(p, fields)
		if p.kind == "docker" && p.containerID != fields["container_id"] {
			receipt.Succeeded = false
		}
		if req.ActionKind == domain.ActionReconcileTunnel && p.port == 0 {
			receipt.Succeeded = false
		}
	}
	receipt.NoOp, receipt.Ambiguous = receipt.Succeeded, !receipt.Succeeded
	receipt.Summary = "Could not establish convergence by inspection"
	if receipt.Succeeded {
		receipt.Summary = "Target already in desired state"
	}
	return receipt, nil
}

func converged(p mutationPlan, fields map[string]string) bool {
	if p.port != 0 && fields["portOpen"] != "true" {
		return false
	}
	switch p.kind {
	case "systemd":
		return fields["activeState"] == "active"
	case "docker":
		return fields["containerState"] == "running"
	default:
		// A scan after interruption cannot prove whether a capped delete ran.
		return false
	}
}

func (m *Mutator) inspect(ctx context.Context, p mutationPlan) (map[string]string, error) {
	fields := make(map[string]string)
	var output []byte
	var err error
	switch p.kind {
	case "systemd":
		output, err = m.remote(ctx, p, unitFunctions+`unit_state "$1"; printf 'ActiveState=%s\n' "$active"`, p.name)
		if err == nil {
			state, ok := strings.CutPrefix(strings.TrimSpace(string(output)), "ActiveState=")
			if !ok || !knownActiveState(state) {
				return nil, errors.New("invalid systemd inspection result")
			}
			fields["unit"], fields["activeState"] = p.name, state
		}
	case "docker":
		output, err = m.remote(ctx, p, dockerFunctions+`container_state "$1"; printf '%s %s %s %s\n' "$label" "$state" "$id" "$name"`, p.name)
		if err == nil {
			words := strings.Fields(string(output))
			if len(words) != 4 || words[0] != "stateless" || !dockerState(words[1]) || !containerID.MatchString(words[2]) || words[3] != "/"+p.name {
				return nil, errors.New("container inspection lacks valid state, ID or stateless label")
			}
			fields["container"], fields["containerState"] = p.name, words[1]
			fields["container_id"], fields["label"] = words[2], statelessLabel
		}
	case "disk":
		output, err = m.remote(ctx, p, reclaimFunctions+`reclaim "$@"`, p.reclaimArgs("preview")...)
		if err == nil {
			return reclaimStats(output, p.maxBytes)
		}
	}
	if err != nil {
		return nil, err
	}
	if p.port != 0 {
		s := m.adapter.session(ctx, p.host)
		listeners, err := s.listenerTable([]int{p.port})
		if err != nil {
			return nil, err
		}
		fields["port"], fields["portOpen"] = strconv.Itoa(p.port), strconv.FormatBool(listeners[p.port])
	}
	return fields, nil
}

func knownActiveState(state string) bool {
	switch state {
	case "active", "inactive", "failed", "activating", "deactivating", "reloading", "maintenance", "refreshing":
		return true
	default:
		return false
	}
}

func reclaimStats(output []byte, limit int64) (map[string]string, error) {
	parts := strings.Fields(string(output))
	if len(parts) != 2 {
		return nil, errors.New("invalid reclaim statistics")
	}
	files, filesErr := strconv.ParseUint(parts[0], 10, 64)
	size, sizeErr := strconv.ParseUint(parts[1], 10, 64)
	if filesErr != nil || sizeErr != nil || size > uint64(limit) || (files == 0 && size != 0) {
		return nil, errors.New("invalid reclaim statistics")
	}
	return map[string]string{"files": strconv.FormatUint(files, 10), "bytes": strconv.FormatUint(size, 10)}, nil
}

func (p mutationPlan) reclaimArgs(mode string) []string {
	args := []string{mode, strconv.FormatInt(p.maxBytes, 10), strconv.Itoa(p.minMinutes), strconv.Itoa(len(p.denies))}
	args = append(args, p.denies...)
	return append(args, p.prefixes...)
}

func (m *Mutator) mutate(ctx context.Context, req domain.ActionRequest, p mutationPlan, op string) (domain.StepReceipt, error) {
	// Rejected means that the target was not changed, so there is nothing to undo.
	r := domain.StepReceipt{StepKey: req.StepKey, Rejected: true}
	if req.FencingToken <= 0 || !mutationName.MatchString(req.HubID) || !req.LeaseExpiresAt.After(time.Now()) {
		return r, errors.New("positive fencing_token, valid hub ID and unexpired lease are required")
	}
	if err := ctx.Err(); err != nil {
		return r, err
	}
	r.Rejected = false

	// Physical resources use the same fence across target aliases and action
	// kinds. All reclaim plans share one fence because prefixes can overlap.
	resource := p.kind + "/" + p.name
	lock := fmt.Sprintf("/var/tmp/aegisfleet-lock-%x.lock", sha256.Sum256([]byte(resource)))
	args := []string{lock, req.HubID, strconv.FormatInt(req.FencingToken, 10), strconv.FormatInt(req.LeaseExpiresAt.Unix(), 10)}
	var script string
	switch p.kind {
	case "systemd":
		script = unitFunctions + unitMutation
		requireRestorable := op == "restart" && req.RollbackKind == domain.RollbackRestoreUnit && req.Snapshot == nil
		args = append(args, op, p.name, strconv.FormatBool(requireRestorable))
	case "docker":
		script = dockerFunctions + dockerMutation
		args = append(args, op, p.name, p.containerID)
	case "disk":
		script = reclaimFunctions + `reclaim "$@"`
		args = append(args, p.reclaimArgs("delete")...)
	}
	output, err := m.remote(ctx, p, fenceFunctions+acquireFence+script+"\nprintf 'AEGISFLEET_OK\\n'\n", args...)
	r.CompletedAt = time.Now().UTC()
	if err != nil {
		var rejection *remoteMutationRejection
		r.Rejected = errors.As(err, &rejection)
		r.Ambiguous = !r.Rejected
		if p.kind == "disk" && !r.Rejected {
			if details := parseStrandedReclaim(output); details != nil {
				r.Details = details
				err = fmt.Errorf("%w (stranded file %q from %q in stage %q; recovery manifest %q)",
					err, details["stranded_file"], details["original_path"], details["stranded_stage"], details["recovery_manifest"])
			}
		}
		return r, err
	}
	body, ok := strings.CutSuffix(string(output), "AEGISFLEET_OK\n")
	if !ok {
		r.Ambiguous = true
		return r, errors.New("SSH mutation did not return a completion marker")
	}
	switch p.kind {
	case "disk":
		r.Details, err = reclaimStats([]byte(body), p.maxBytes)
		if err != nil {
			r.Ambiguous = true
			return r, err
		}
		r.NoOp = r.Details["files"] == "0"
	case "docker":
		id := strings.TrimSuffix(body, "\n")
		if !containerID.MatchString(id) || id != p.containerID {
			r.Ambiguous = true
			return r, errors.New("SSH mutation did not identify the pinned container")
		}
		r.Details = map[string]string{"container_id": id}
	default:
		if body != "" {
			r.Ambiguous = true
			return r, errors.New("unexpected SSH mutation output")
		}
	}
	r.Succeeded, r.Summary = true, "Host operation completed under target fence"
	return r, nil
}

func parseStrandedReclaim(output []byte) map[string]string {
	for line := range strings.Lines(string(output)) {
		line = strings.TrimRight(line, "\r\n")
		rest, ok := strings.CutPrefix(line, "AEGISFLEET_STRANDED\t")
		if !ok {
			continue
		}
		parts := strings.Split(rest, "\t")
		if len(parts) != 5 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
			continue
		}
		stage, file, orig, reason, manifestState := parts[0], parts[1], parts[2], parts[3], parts[4]
		if reason == "" {
			reason = "reverify_failed"
		}
		details := map[string]string{
			"stranded_stage":  stage,
			"stranded_file":   file,
			"original_path":   orig,
			"stranded_reason": reason,
			"manifest_status": manifestState,
		}
		if manifestState == "ok" {
			details["recovery_manifest"] = path.Join(stage, ".aegisfleet-reclaim-recovery")
		}
		return details
	}
	return nil
}

// remoteMutationRejection is a refusal that the target script issued before it
// changed the target.
type remoteMutationRejection struct{ reason string }

func (e *remoteMutationRejection) Error() string { return e.reason }

func (m *Mutator) remote(ctx context.Context, p mutationPlan, script string, args ...string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// OpenSSH joins command arguments before passing them to the remote shell.
	// Only fixed scripts are executable; input travels in quoted positional words.
	words := []string{"/bin/bash", "-p", "-c", quoteMutationWord(mutatorShell + script), "aegisfleet"}
	for _, arg := range args {
		words = append(words, quoteMutationWord(arg))
	}
	s := m.adapter.session(ctx, p.host)
	output, err := s.runner.Run(ctx, "ssh", s.sshArgs(strings.Join(words, " "))...)
	if cause := ctx.Err(); cause != nil {
		return nil, cause
	}
	if err != nil {
		var rejection error
		switch strings.TrimSpace(string(output)) {
		case "AEGISFLEET_REJECT:stale_fencing_token":
			rejection = &remoteMutationRejection{"stale fencing_token"}
		case "AEGISFLEET_REJECT:lease_expired":
			rejection = &remoteMutationRejection{"target lease expired"}
		case "AEGISFLEET_REJECT:fence_busy":
			rejection = &remoteMutationRejection{"target fence busy"}
		case "AEGISFLEET_REJECT:unsafe_fence":
			rejection = &remoteMutationRejection{"invalid or unsafe target fence"}
		case "AEGISFLEET_REJECT:unit_identity":
			rejection = &remoteMutationRejection{"systemd unit missing, unloaded or aliased"}
		case "AEGISFLEET_REJECT:unrestorable_unit":
			rejection = &remoteMutationRejection{"current unit state cannot be restored"}
		case "AEGISFLEET_REJECT:container_label":
			rejection = &remoteMutationRejection{"Docker container lacks required stateless label or valid identity"}
		case "AEGISFLEET_REJECT:container_identity":
			rejection = &remoteMutationRejection{"Docker container identity does not match pinned snapshot"}
		case "AEGISFLEET_REJECT:reclaim_prefix":
			rejection = &remoteMutationRejection{"reclaim prefix missing, invalid or contains symlink"}
		case "AEGISFLEET_REJECT:open_file_check":
			rejection = &remoteMutationRejection{"reclaim requires a privileged open-file check"}
		}
		if rejection != nil {
			err = rejection
		}
		return output, fmt.Errorf("SSH action on %q: %w", p.host.cfg.Name, err)
	}
	return output, nil
}

func quoteMutationWord(word string) string {
	return "'" + strings.ReplaceAll(word, "'", `'"'"'`) + "'"
}

// These remote scripts require Linux Bash and coreutils. They are fixed program
// text. No request values are substituted into their source.
const mutatorShell = `set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset BASH_ENV ENV CDPATH DOCKER_HOST DOCKER_CONTEXT DBUS_SYSTEM_BUS_ADDRESS
reject() { printf 'AEGISFLEET_REJECT:%s\n' "$1"; exit 64; }
`

const fenceFunctions = `
lease_live() {
    local now
    now=$(date +%s) && [[ $now =~ ^[0-9]{1,12}$ && $now -lt $deadline ]]
}
safe_fence_file() {
    [[ ! -L $1 && -f $1 && -O $1 && $(stat -c '%a:%h' -- "$1") == 600:1 ]]
}
`

const acquireFence = `
lock=$1 hub=$2 token=$3 deadline=$4
shift 4
lease_live || reject lease_expired
umask 077
mkdir -m 700 -- "$lock" 2>/dev/null || :
[[ ! -L $lock && -d $lock && -O $lock && $(stat -c %a -- "$lock") == 700 ]] || reject unsafe_fence
guard="$lock/guard"
if [[ -e $guard || -L $guard ]]; then
    safe_fence_file "$guard" || reject unsafe_fence
fi
exec 9>>"$guard"
flock -n 9 || reject fence_busy
lease_live || reject lease_expired
record="$lock/generation"
recordExpiry=$deadline
if [[ -e $record || -L $record ]]; then
    safe_fence_file "$record" && [[ $(stat -c %s -- "$record") -le 180 ]] || reject unsafe_fence
    old=$(cat -- "$record") || reject unsafe_fence
    [[ $old =~ ^([A-Za-z0-9][A-Za-z0-9_.-]{0,127})\ ([1-9][0-9]{0,18})\ ([1-9][0-9]{0,11})$ ]] || reject unsafe_fence
    oldHub=${BASH_REMATCH[1]} oldToken=${BASH_REMATCH[2]} oldExpiry=${BASH_REMATCH[3]}
    if [[ ${#oldToken} -gt ${#token} ]] || [[ ${#oldToken} -eq ${#token} && $oldToken > $token ]]; then
        reject stale_fencing_token
    fi
    if [[ $oldHub != "$hub" ]] && { [[ $oldToken == "$token" ]] || [[ $(date +%s) -lt $oldExpiry ]]; }; then
        reject stale_fencing_token
    fi
    if [[ $oldToken == "$token" && $oldExpiry -gt $deadline ]]; then
        recordExpiry=$oldExpiry
    fi
fi
temp=$(mktemp -- "$lock/.generation.XXXXXXXX") || reject unsafe_fence
trap 'rm -f -- "$temp"' EXIT
printf '%s %s %s\n' "$hub" "$token" "$recordExpiry" >"$temp" || reject unsafe_fence
mv -fT -- "$temp" "$record" || reject unsafe_fence
trap - EXIT
`

const unitFunctions = `
unit_state() {
    local result key value id= loaded=
    active=
    result=$(systemctl show --property=Id,LoadState,ActiveState -- "$1") || reject unit_identity
    while IFS='=' read -r key value; do
        case "$key" in
            Id) id=$value ;;
            LoadState) loaded=$value ;;
            ActiveState) active=$value ;;
        esac
    done <<< "$result"
    [[ $id == "$1" && $loaded == loaded && $active =~ ^(active|inactive|failed|activating|deactivating|reloading|maintenance|refreshing)$ ]] || reject unit_identity
}
`

const unitMutation = `
unit_state "$2"
if [[ $3 == true && $active != active && $active != inactive ]]; then
    reject unrestorable_unit
fi
lease_live || reject lease_expired
systemctl "$1" -- "$2" >/dev/null
`

const dockerFunctions = `
local_docker() { docker --host=unix:///var/run/docker.sock "$@"; }
container_state() {
    local result extra
    result=$(local_docker inspect --type container --format '{{index .Config.Labels "aegisfleet.io/heal"}} {{.State.Status}} {{.Id}} {{.Name}}' -- "$1") || reject container_label
    read -r label state id name extra <<< "$result"
    [[ $result == "$label $state $id $name" && $name == "/$1" && $label == stateless && $id =~ ^[0-9a-f]{64}$ && $state =~ ^(created|restarting|running|removing|paused|exited|dead)$ ]] || reject container_label
}
`

const dockerMutation = `
container_state "$2"
[[ -n $3 && $id == "$3" ]] || reject container_identity
lease_live || reject lease_expired
local_docker "$1" -- "$id" >/dev/null
printf '%s\n' "$id"
`

// Reclaim runs in directories that other users can write to, so a path can name a
// different object right after it was checked. Each file therefore moves into a
// private directory on the same filesystem, is checked again there, and only then
// is deleted. A file that fails the second check moves back. No reject call may
// follow open_stage, because a rejection promises an unchanged target.
const reclaimFunctions = `
reclaim() {
    local mode=$1 limit=$2 age=$3 denyCount=$4 root deny mount dev totals files=0 bytes=0
    local -a prune=( -path '/var/tmp/aegisfleet-lock-*' -o -name '.aegisfleet-reclaim-stage-*' -o -name '.aegisfleet-reclaim-recovery' )
    shift 4
    while ((denyCount > 0)); do
        deny=$1
        shift
        denyCount=$((denyCount - 1))
        if [[ $deny != / ]]; then
            prune+=( -o -path "$deny" -o -path "$deny/*" )
        fi
    done
    for root; do
        [[ -d $root && $(realpath -e -- "$root") == "$root" ]] || reject reclaim_prefix
    done
    # An unprivileged file-table check can hide another user's open files.
    [[ $EUID == 0 ]] && command -v fuser >/dev/null || reject open_file_check
    # find -xdev enters bind mounts of the same device. Files there belong to
    # another tree, and mv would have to copy them.
    if [[ -r /proc/self/mountinfo ]]; then
        while read -r _ _ _ _ mount _; do
            # The kernel escapes space, tab, newline and backslash in octal.
            mount=${mount//\\040/ } mount=${mount//\\011/$'\t'}
            mount=${mount//\\012/$'\n'} mount=${mount//\\134/\\}
            for root; do
                [[ $mount != "$root"/* ]] || prune+=( -o -path "$mount" )
            done
        done < /proc/self/mountinfo
    fi

    for root; do
        [[ $(realpath -e -- "$root") == "$root" ]] || return 1
        dev=$(stat -c %d -- "$root") || return 1
        [[ $mode == preview ]] || open_stage "$root" || return 1
        exec 3>&1
        totals=$(find -P "$root" -xdev \( "${prune[@]}" \) -prune -o -type f -mmin "+$age" -print0 |
            count_reclaim "$mode" "$dev" "$((limit - bytes))" "$age") || { exec 3>&-; return 1; }
        exec 3>&-
        files=$((files + ${totals% *}))
        bytes=$((bytes + ${totals#* }))
        [[ $mode == preview ]] || close_stage || return 1
    done
    printf '%s %s\n' "$files" "$bytes"
}

# The stage and its parent are pinned through open descriptors, so renaming
# either directory or replacing the stage cannot redirect moves, deletes, or rmdir.
open_stage() {
    lease_live || return 1
    rootDir=$1
    stage= stageName= stagePath= stageID=
    exec 7<"$rootDir" || return 1
    rootPath=/proc/self/fd/7
    local resolved modeInfo
    if [[ -L $rootDir ]] || ! resolved=$(readlink -- "$rootPath") || [[ $resolved != "$rootDir" ]]; then
        exec 7<&-
        rootDir= rootPath=
        return 1
    fi
    if ! stage=$(mktemp -d -- "$rootPath/.aegisfleet-reclaim-stage-XXXXXXXX"); then
        exec 7<&-
        rootDir= rootPath=
        return 1
    fi
    stageName=${stage##*/}
    stage=$rootDir/$stageName
    if [[ -z $stageName || $stageName != .aegisfleet-reclaim-stage-* ]] || ! exec 8<"$rootPath/$stageName"; then
        exec 7<&-
        rootDir= rootPath= stage= stageName=
        return 1
    fi
    stagePath=/proc/self/fd/8
    if [[ -L "$rootPath/$stageName" ]] ||
        ! resolved=$(readlink -- "$stagePath") || [[ $resolved != "$stage" ]] ||
        ! modeInfo=$(stat -c '%u %a' -- "$stagePath/.") || ! [[ $modeInfo =~ ^$EUID\ 2?700$ ]] ||
        ! stageID=$(stat -c '%d:%i %u %a' -- "$stagePath/."); then
        exec 8<&- 7<&-
        rootDir= rootPath= stage= stageName= stagePath= stageID=
        return 1
    fi
    trap exit_stage EXIT
}

exit_stage() {
    local rc=$?
    close_stage || rc=1
    exit "$rc"
}

close_stage() {
    trap - EXIT
    local ok=0 rmrc=0 resolved curID links preLinks
    if [[ -n ${stageName:-} && ! -L "$rootPath/$stageName" ]] &&
        resolved=$(readlink -- "$rootPath") && [[ $resolved == "$rootDir" ]] &&
        resolved=$(readlink -- "$stagePath") && [[ $resolved == "$stage" ]] &&
        curID=$(stat -c '%d:%i %u %a' -- "$rootPath/$stageName") && [[ $curID == "$stageID" ]] &&
        preLinks=$(stat -L -c '%h' -- "$stagePath") && [[ $preLinks == 2 ]]; then
        ok=1
    fi
    if [[ $ok == 1 ]]; then
        rmdir -- "$rootPath/$stageName" || rmrc=$?
        if [[ $rmrc == 0 && $stagePath == /proc/self/fd/* ]]; then
            links=$(stat -L -c '%h' -- "$stagePath") || links=
            [[ $links == 0 ]] || rmrc=1
        fi
    else
        rmrc=1
    fi
    exec 8<&- 7<&- || :
    rootDir= rootPath= stage= stageName= stagePath= stageID=
    return "$rmrc"
}

escape_field() {
    printf '%q' "$1"
}

write_manifest() {
    local sDir=$1 sPath=$2 sName=$3 orig=$4 reason=$5
    local manifest="$sPath/.aegisfleet-reclaim-recovery"
    (
        umask 077
        printf 'stage=%s\nstaged_file=%s\noriginal_path=%s\nreason=%s\n' \
            "$(escape_field "$sDir")" "$(escape_field "$sName")" "$(escape_field "$orig")" "$(escape_field "$reason")" >"$manifest"
    )
}

record_stranded() {
    local sDir=$1 sPath=$2 sName=$3 orig=$4 reason=$5 manifestState=ok
    if ! write_manifest "$sDir" "$sPath" "$sName" "$orig" "$reason"; then
        manifestState=manifest_failed
    fi
    printf 'AEGISFLEET_STRANDED\t%s\t%s\t%s\t%s\t%s\n' \
        "$(escape_field "$sDir")" "$(escape_field "$sName")" "$(escape_field "$orig")" "$(escape_field "$reason")" "$manifestState" >&3 || :
}

count_reclaim() {
    local mode=$1 dev=$2 limit=$3 age=$4 files=0 bytes=0 candidate size
    while IFS= read -r -d '' candidate; do
        size=$(reclaim_file "$mode" "$dev" "$((limit - bytes))" "$age" "$candidate") || return 1
        if [[ -n $size ]]; then
            files=$((files + 1))
            bytes=$((bytes + size))
        fi
    done
    printf '%s %s\n' "$files" "$bytes"
}

# Prints the size of a reclaimed file, or nothing for a skipped one.
reclaim_file() {
    local mode=$1 dev=$2 remaining=$3 age=$4 candidate=$5
    local parent=${candidate%/*} name=${candidate##*/} before fastAfter item verified= reason=reverify_failed open status=0
    [[ $name != ".aegisfleet-reclaim-recovery" ]] || return 0
    cd -P -- "$parent" || return 0
    # The pwd builtin can print a cached path. The pwd program asks the kernel.
    [[ $(env pwd -P) == "$parent" ]] || return 0
    before=$(eligible "./$name" "$dev" "$remaining" "$age") || return 0
    if [[ $mode == preview ]]; then
        printf '%s\n' "${before%% *}"
        return 0
    fi

    item=$stagePath/$name
    lease_live || return 1
    # Persist recovery intent before moving the file out of its original path so
    # an interruption mid-move never leaves an unrecorded staged file.
    write_manifest "$stage" "$stagePath" "$name" "$parent/$name" "in_flight" || return 1
    # mv -n can exit 0 without moving, so look at the result instead.
    mv -nT -- "./$name" "$item" || :
    if [[ ! -e $item && ! -L $item ]]; then
        rm -f -- "$stagePath/.aegisfleet-reclaim-recovery" || :
        return 0
    fi
    # Fast pre-fuser check: verify file type, parent path, and stat metadata before slow fuser.
    # The move itself updates ctime, so compare everything before the bar.
    if [[ -f $item && ! -L $item && $(env pwd -P) == "$parent" ]] &&
        fastAfter=$(eligible_meta "$item" "$dev" "$remaining" "$age") &&
        [[ ${fastAfter%|*} == "${before%|*}" ]]; then
        open=$(fuser "$item" 2>&1) || status=$?
        if [[ $status == 1 && -z $open && -f $item && ! -L $item ]] &&
            [[ $(stat -c '%s %d %h %Y %i %y|%z' -- "$item") == "$fastAfter" && $(env pwd -P) == "$parent" ]]; then
            verified=true
            if lease_live; then
                if rm -- "$item"; then
                    rm -f -- "$stagePath/.aegisfleet-reclaim-recovery" || :
                    printf '%s\n' "${fastAfter%% *}"
                    return 0
                fi
                reason=rm_failed
            else
                reason=lease_expired
            fi
        fi
    fi
    mv -nT -- "$item" "./$name" || :
    # A new file may have taken the old name. Record recovery info and stop.
    if [[ -e $item || -L $item ]]; then
        record_stranded "$stage" "$stagePath" "$name" "$parent/$name" "$reason"
        return 1
    fi
    rm -f -- "$stagePath/.aegisfleet-reclaim-recovery" || :
    [[ -z $verified ]] && lease_live
}

eligible_meta() {
    local file=$1 dev=$2 remaining=$3 age=$4 format='%s %d %h %Y %i %y|%z'
    local info size actualDev links modified now
    [[ -f $file && ! -L $file ]] || return 1
    info=$(stat -c "$format" -- "$file") || return 1
    read -r size actualDev links modified _ <<< "$info"
    [[ $actualDev == "$dev" && $links == 1 && $size =~ ^[0-9]{1,10}$ && $size -le $remaining ]] || return 1
    now=$(date +%s) || return 1
    [[ $modified =~ ^-?[0-9]{1,12}$ && $((now - modified)) -ge $(((age + 1) * 60)) ]] || return 1
    printf '%s\n' "$info"
}

# Prints size, identity and ctime of a file that may be reclaimed.
eligible() {
    local file=$1 dev=$2 remaining=$3 age=$4 format='%s %d %h %Y %i %y|%z'
    local info open status=0
    info=$(eligible_meta "$file" "$dev" "$remaining" "$age") || return 1
    # psmisc fuser has no -- option. Every path here starts with ./ or /proc.
    open=$(fuser "$file" 2>&1) || status=$?
    [[ $status == 1 && -z $open ]] || return 1
    [[ -f $file && ! -L $file && $(stat -c "$format" -- "$file") == "$info" ]] || return 1
    printf '%s\n' "$info"
}
`
