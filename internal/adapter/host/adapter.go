// Package host implements the read-only adapter for Tailscale and SSH hosts.
package host

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
)

const (
	maxSnapshotBytes    = 16 * 1024
	windowsProbeTimeout = 25 * time.Second
)

var (
	resourceName = regexp.MustCompile(`^[a-zA-Z0-9_.@-]+$`)
	portNumber   = regexp.MustCompile(`^[0-9]+$`)
)

// Adapter runs a closed set of read-only probes against registered hosts.
type Adapter struct {
	hosts  []configuredHost
	runner CmdRunner
}

var _ domain.TargetAdapter = (*Adapter)(nil)

// NewAdapter registers the supplied hosts. A nil runner uses the local OpenSSH
// client and Tailscale CLI through ExecRunner.
func NewAdapter(hosts []domain.HostTargetCfg, runner CmdRunner) *Adapter {
	if runner == nil {
		runner = ExecRunner{}
	}
	return &Adapter{hosts: configureHosts(hosts), runner: runner}
}

func (*Adapter) Plane() domain.Plane { return domain.PlaneHost }

// Probe collects facts and a bounded raw snapshot. It can return
// partial observations with an error if one of the requested checks fails.
func (a *Adapter) Probe(ctx context.Context, req domain.ProbeRequest) (domain.ProbeResult, error) {
	if req.Risk != domain.RiskR0 {
		return domain.ProbeResult{}, fmt.Errorf("host probes require risk %s, got %q", domain.RiskR0, req.Risk)
	}
	if req.Plane != "" && req.Plane != domain.PlaneHost {
		return domain.ProbeResult{}, fmt.Errorf("host adapter cannot probe plane %q", req.Plane)
	}
	h, selected, err := a.findTarget(req.TargetRef)
	if err != nil {
		return domain.ProbeResult{}, err
	}
	if h.destination == "" {
		return domain.ProbeResult{}, fmt.Errorf("invalid SSH destination for host %q", h.cfg.Name)
	}
	steps, err := h.plan(req, selected)
	if err != nil {
		return domain.ProbeResult{}, err
	}
	if h.isWindows() {
		for i, step := range steps {
			if step.kind == "tailscale" {
				continue
			}
			cfg, err := newWindowsProbeConfig(h.cfg, step)
			if err != nil {
				return domain.ProbeResult{}, fmt.Errorf("%s probe: %w", step.kind, err)
			}
			steps[i].windows = &cfg
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, windowsProbeTimeout)
		defer cancel()
	}
	s := a.session(ctx, h)
	s.stopOnSSHFailure = req.ProbeKind == "all"
	if selected.kind == "" {
		if authenticatedFactValue("evidence.os", h.cfg.OS, false) {
			s.fact("evidence.os", h.cfg.OS, false)
		} else {
			s.fact("evidence.os", nil, true)
		}
	}
	var failures []error
	for _, step := range steps {
		if err := ctx.Err(); err != nil {
			failures = append(failures, err)
			break
		}
		if err := s.run(step); err != nil {
			failures = append(failures, fmt.Errorf("%s probe: %w", step.kind, err))
		}
	}
	if req.ProbeKind == "all" && !h.isWindows() && s.sshAttempted {
		if !s.sshReachable && s.sshIncomplete {
			s.fact("evidence.ssh.reachable", nil, true)
		} else {
			s.fact("evidence.ssh.reachable", s.sshReachable, false)
		}
	}
	return s.result, errors.Join(failures...)
}

type probeStep struct {
	kind    string
	names   []string
	windows *windowsProbeConfig
}

func (h *configuredHost) plan(req domain.ProbeRequest, selected registeredResource) ([]probeStep, error) {
	if req.ProbeKind != "all" {
		step, err := h.planStep(req.ProbeKind, req.Params, selected)
		return []probeStep{step}, err
	}
	if len(req.Params) != 0 || selected.kind != "" {
		return nil, fmt.Errorf("all probe requires a host target and no parameters")
	}
	if h.isWindows() {
		steps := []probeStep{{kind: "win_batch"}}
		if h.windowsTailscaleConfigured() {
			steps = append([]probeStep{{kind: "tailscale"}}, steps...)
		}
		return steps, nil
	}
	kinds := []string{"tailscale", "disk"}
	if h.isLinux() {
		kinds = append(kinds, "systemd")
	}
	for _, kind := range []string{"launchd", "docker", "tunnel"} {
		if len(h.names(kind)) != 0 {
			kinds = append(kinds, kind)
		}
	}
	if h.cfg.HasGPU {
		kinds = append(kinds, "gpu")
	}
	var steps []probeStep
	for _, kind := range kinds {
		step, err := h.planStep(kind, nil, registeredResource{})
		if err != nil {
			return nil, err
		}
		steps = append(steps, step)
	}
	return steps, nil
}

func (h *configuredHost) planStep(kind string, params map[string]string, selected registeredResource) (probeStep, error) {
	step := probeStep{kind: kind}
	if selected.kind != "" && selected.kind != kind {
		return step, fmt.Errorf("%s probe cannot target a %s resource", kind, selected.kind)
	}
	var param string
	switch kind {
	case "disk", "gpu", "tailscale":
	case "systemd":
		if !h.isLinux() {
			return step, fmt.Errorf("systemd probe is unsupported on %q", h.cfg.OS)
		}
		param = "unit"
	case "launchd":
		if h.cfg.OS != "darwin" {
			return step, fmt.Errorf("launchd probe is unsupported on %q", h.cfg.OS)
		}
		param = "label"
	case "docker":
		if h.isWindows() {
			return step, fmt.Errorf("docker probe is unsupported on %q", h.cfg.OS)
		}
		param = "container"
	case "tunnel":
		param = "port"
	case "win_service", "win_nic", "wsl", "win_proxy", "win_update", "win_eventlog":
		if !h.isWindows() {
			return step, fmt.Errorf("%s probe is unsupported on %q", kind, h.cfg.OS)
		}
		switch kind {
		case "win_service":
			param = "service"
		case "win_nic":
			param = "adapter"
		case "wsl":
			param = "distro"
		}
	default:
		return step, fmt.Errorf("unknown host probe kind %q", kind)
	}
	for key := range params {
		if key != param || param == "" {
			return step, fmt.Errorf("unexpected parameter %q for %s probe", key, kind)
		}
	}
	if param == "" {
		return step, nil
	}
	name := selected.name
	if input, ok := params[param]; ok {
		if kind == "win_nic" && h.cfg.Windows != nil && h.cfg.Windows.NICPower != nil &&
			input != "" && input == h.cfg.Windows.NICPower.AdapterPattern {
			input = "nic"
		}
		value, err := checkedResourceName(kind, input)
		if err != nil {
			return step, err
		}
		if name != "" && name != value {
			return step, fmt.Errorf("parameter %q does not match target resource", param)
		}
		name = value
	}
	for _, registered := range h.names(kind) {
		if name != "" && name != registered {
			continue
		}
		if _, err := checkedResourceName(kind, registered); err != nil {
			return step, fmt.Errorf("configuration of host %q: %w", h.cfg.Name, err)
		}
		step.names = append(step.names, registered)
	}
	if len(step.names) == 0 && (name != "" || kind == "docker" || kind == "tunnel") {
		return step, fmt.Errorf("no matching registered %s resource on host %q", kind, h.cfg.Name)
	}
	return step, nil
}

func checkedResourceName(kind, value string) (string, error) {
	switch kind {
	case "win_service", "win_proxy", "wsl":
		return checkedWindowsName(kind, value)
	case "win_nic":
		if value != "nic" {
			return "", fmt.Errorf("invalid Windows NIC resource %q", value)
		}
		return value, nil
	}
	if kind == "tunnel" {
		port, err := strconv.ParseUint(value, 10, 16)
		if err != nil || port == 0 || !portNumber.MatchString(value) {
			return "", fmt.Errorf("invalid tunnel port %q, want decimal 1..65535", value)
		}
		return strconv.FormatUint(port, 10), nil
	}
	if !resourceName.MatchString(value) {
		return "", fmt.Errorf("invalid %s name %q", kind, value)
	}
	return value, nil
}

type probeSession struct {
	ctx              context.Context
	target           domain.HostTargetCfg
	host             *configuredHost
	runner           CmdRunner
	result           domain.ProbeResult
	sshAttempted     bool
	sshReachable     bool
	sshIncomplete    bool
	stopOnSSHFailure bool
	sshTransportErr  error
}

func (a *Adapter) session(ctx context.Context, h *configuredHost) *probeSession {
	return &probeSession{
		ctx: ctx, target: h.cfg, host: h, runner: a.runner,
		result: domain.ProbeResult{ObservedAt: time.Now().UTC()},
	}
}

func (s *probeSession) run(step probeStep) error {
	if step.windows != nil {
		return s.windows(step.kind, *step.windows)
	}
	switch step.kind {
	case "disk":
		return s.disk()
	case "systemd":
		return s.systemd(step.names)
	case "tunnel":
		ports := make([]int, 0, len(step.names))
		for _, name := range step.names {
			port, _ := strconv.Atoi(name) // validated by planStep
			ports = append(ports, port)
		}
		return s.tunnel(ports)
	case "gpu":
		return s.gpu()
	case "tailscale":
		return s.tailscale()
	case "docker":
		return s.docker(step.names)
	case "launchd":
		var failures []error
		for _, name := range step.names {
			if err := s.launchd(name); err != nil {
				failures = append(failures, fmt.Errorf("%s: %w", name, err))
			}
		}
		return errors.Join(failures...)
	default:
		return fmt.Errorf("unknown host probe kind %q", step.kind)
	}
}

func (s *probeSession) fact(field string, value any, unavailable bool) {
	s.record(s.host.ref, field, value, unavailable)
}

func (s *probeSession) resourceFact(kind, name, field string, value any, unavailable bool) bool {
	return s.record(s.host.resourceRef(kind, name), field, value, unavailable)
}

func (s *probeSession) record(targetRef, field string, value any, unavailable bool) bool {
	authenticated := authenticatedFactValue(field, value, unavailable)
	trust := domain.TrustUntrustedText
	if authenticated {
		trust = domain.TrustAuthenticatedProbe
	}
	s.result.Facts = append(s.result.Facts, domain.EvidenceFact{
		FactID: rand.Text(), Field: field, Value: value, Unavailable: unavailable,
		SourceTrust: trust, Collector: "host", TargetRef: targetRef,
		ObservedAt: s.result.ObservedAt,
	})
	return authenticated
}

func authenticatedFactValue(field string, value any, unavailable bool) bool {
	switch v := value.(type) {
	case nil:
		return unavailable
	case bool, int, int64:
		return true
	case string:
		switch field {
		case "evidence.os":
			return v == "linux" || v == "darwin" || v == "windows-wsl2" || v == "windows"
		case "evidence.winservice.state":
			switch v {
			case "running", "stopped", "start_pending", "stop_pending", "paused", "missing":
				return true
			}
		case "evidence.winservice.startType":
			return v == "auto" || v == "manual" || v == "disabled" || v == "unknown"
		case "evidence.wsl.distroState":
			return v == "running" || v == "stopped" || v == "installing" || v == "missing"
		case "evidence.systemd.unitState":
			switch v {
			case "active", "inactive", "failed", "activating", "deactivating", "reloading", "unknown":
				return true
			}
		case "evidence.launchd.state":
			switch v {
			case "running", "not running", "waiting", "spawn scheduled":
				return true
			}
		case "evidence.docker.state":
			return dockerState(v) || v == "missing"
		case "evidence.tailscale.path":
			return v == "offline" || v == "direct" || v == "derp"
		}
	}
	return false
}

func (s *probeSession) capture(output []byte) {
	if len(output) == 0 || s.result.Truncated {
		return
	}
	snapshot := s.result.RawSnapshot
	if len(snapshot) != 0 && snapshot[len(snapshot)-1] != '\n' && len(snapshot) < maxSnapshotBytes {
		snapshot = append(snapshot, '\n')
	}
	remaining := maxSnapshotBytes - len(snapshot)
	if len(output) > remaining {
		s.result.Truncated = true
		output = output[:remaining]
	}
	s.result.RawSnapshot = append(snapshot, output...)
}
