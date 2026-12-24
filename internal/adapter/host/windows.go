package host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/magele758/aegisfleet/internal/domain"
)

type windowsBatchSnapshot struct {
	Disk      windowsDiskSnapshot               `json:"disk,omitempty"`
	Tunnel    map[string]*bool                  `json:"tunnel,omitempty"`
	GPU       windowsGPUSnapshot                `json:"gpu,omitempty"`
	Services  map[string]windowsServiceSnapshot `json:"services,omitempty"`
	Tailscale windowsTailscaleSnapshot          `json:"tailscale,omitempty"`
	Update    windowsUpdateSnapshot             `json:"update,omitempty"`
	Proxy     windowsProxySnapshot              `json:"proxy,omitempty"`
	NIC       windowsNICSnapshot                `json:"nic,omitempty"`
	EventLog  windowsEventSnapshot              `json:"eventLog,omitempty"`
	WSL       windowsWSLSnapshot                `json:"wsl,omitempty"`
}

type windowsDiskSnapshot struct {
	UsedPercent *int `json:"usedPercent,omitempty"`
}

type windowsGPUSnapshot struct {
	Visible *bool              `json:"visible,omitempty"`
	Devices []windowsGPUDevice `json:"devices,omitempty"`
}

type windowsGPUDevice struct {
	Name               *string `json:"name,omitempty"`
	MemoryUsedMiB      *int64  `json:"memoryUsedMiB,omitempty"`
	MemoryTotalMiB     *int64  `json:"memoryTotalMiB,omitempty"`
	UtilizationPercent *int64  `json:"utilizationPercent,omitempty"`
	TemperatureCelsius *int64  `json:"temperatureCelsius,omitempty"`
}

type windowsServiceSnapshot struct {
	State     *string `json:"state,omitempty"`
	StartType *string `json:"startType,omitempty"`
}

type windowsTailscaleSnapshot struct {
	BackendState    *string `json:"backendState,omitempty"`
	HealthWarnCount *int    `json:"healthWarnCount,omitempty"`
}

type windowsUpdateSnapshot struct {
	AUOptions                 *int  `json:"auOptions,omitempty"`
	NoAutoRebootLoggedOn      *bool `json:"noAutoRebootLoggedOn,omitempty"`
	OrchestratorRebootEnabled *bool `json:"orchestratorRebootEnabled,omitempty"`
	RebootPendingReasonsCount *int  `json:"rebootPendingReasonsCount,omitempty"`
}

type windowsProxySnapshot struct {
	Ports                map[string]*bool `json:"ports,omitempty"`
	ProcessRunning       *bool            `json:"processRunning,omitempty"`
	ServiceRunning       *bool            `json:"serviceRunning,omitempty"`
	SessionID            *int             `json:"sessionId,omitempty"`
	TUNActive            *bool            `json:"tunActive,omitempty"`
	TailnetRouteHijacked *bool            `json:"tailnetRouteHijacked,omitempty"`
}

type windowsNICSnapshot struct {
	LinkUp          *bool `json:"linkUp,omitempty"`
	LinkSpeedMbps   *int  `json:"linkSpeedMbps,omitempty"`
	EEEEnabled      *bool `json:"eeeEnabled,omitempty"`
	PnPCapabilities *int  `json:"pnpCapabilities,omitempty"`
}

type windowsEventSnapshot struct {
	PlannedRebootCount      *int  `json:"plannedRebootCount,omitempty"`
	WURebootDetected        *bool `json:"wuRebootDetected,omitempty"`
	UnexpectedShutdownCount *int  `json:"unexpectedShutdownCount,omitempty"`
	NICResetCount           *int  `json:"nicResetCount,omitempty"`
	LastEventID             *int  `json:"lastEventId,omitempty"`
}

type windowsWSLSnapshot struct {
	List        *string `json:"list,omitempty"`
	MemoryBytes *int64  `json:"memoryBytes,omitempty"`
}

func decodeWindowsBatch(output []byte) (windowsBatchSnapshot, error) {
	if !utf8.Valid(output) {
		return windowsBatchSnapshot{}, errors.New("parse Windows probe JSON: invalid UTF-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(output))
	decoder.DisallowUnknownFields()
	var snapshot *windowsBatchSnapshot
	if err := decoder.Decode(&snapshot); err != nil {
		return windowsBatchSnapshot{}, fmt.Errorf("parse Windows probe JSON: %w", err)
	}
	if snapshot == nil {
		return windowsBatchSnapshot{}, errors.New("parse Windows probe JSON: expected an object")
	}
	if decoder.Decode(new(json.RawMessage)) != io.EOF {
		return windowsBatchSnapshot{}, errors.New("parse Windows probe JSON: unexpected trailing input")
	}
	return *snapshot, nil
}

type windowsProbeConfig struct {
	domain.WindowsHostCfg
	TunnelPorts      []int `json:"tunnel_ports,omitempty"`
	HasGPU           bool  `json:"-"`
	includeTailscale bool  `json:"-"`
}

func (h *configuredHost) windowsTailscaleConfigured() bool {
	if h.cfg.TailscaleNode != "" {
		return true
	}
	if h.cfg.Windows == nil {
		return false
	}
	return windowsServicesIncludeTailscale(h.cfg.Windows.Services)
}

func windowsServicesIncludeTailscale(services []domain.WinServiceCfg) bool {
	for _, service := range services {
		if strings.EqualFold(service.Name, "Tailscale") {
			return true
		}
	}
	return false
}

func checkedWindowsName(kind, value string) (string, error) {
	if !validWindowsValue(value, false) {
		return "", fmt.Errorf("invalid %s name %q", kind, value)
	}
	return value, nil
}

func validWindowsValue(value string, pattern bool) bool {
	if value == "" || strings.TrimSpace(value) != value || len(value) > 256 || !utf8.ValidString(value) {
		return false
	}
	for _, char := range value {
		if unicode.IsLetter(char) || unicode.IsNumber(char) || strings.ContainsRune(" ._@-", char) {
			continue
		}
		// These are the only wildcard operators admitted to -like, where the
		// validated value is data and never parsed as PowerShell source.
		if pattern && (char == '*' || char == '?') {
			continue
		}
		return false
	}
	return true
}

func newWindowsProbeConfig(target domain.HostTargetCfg, step probeStep) (windowsProbeConfig, error) {
	var cfg domain.AegisConfig
	cfg.Hosts = []domain.HostTargetCfg{target}
	if target.Windows == nil {
		cfg.Hosts[0].Windows = new(domain.WindowsHostCfg)
	} else {
		windows := *target.Windows
		windows.Services = slices.Clone(windows.Services)
		if windows.EventLog != nil {
			value := *windows.EventLog
			windows.EventLog = &value
		}
		if windows.WSL != nil {
			value := *windows.WSL
			windows.WSL = &value
		}
		cfg.Hosts[0].Windows = &windows
	}
	cfg.ApplyDefaults()
	host := cfg.Hosts[0]
	if err := host.Validate(); err != nil {
		return windowsProbeConfig{}, err
	}

	windows := host.Windows
	for _, service := range windows.Services {
		if _, err := checkedWindowsName("Windows service", service.Name); err != nil {
			return windowsProbeConfig{}, err
		}
	}
	if proxy := windows.Proxy; proxy != nil {
		for _, name := range []string{proxy.ProcessName, proxy.ServiceName} {
			if name != "" && !validWindowsValue(name, false) {
				return windowsProbeConfig{}, fmt.Errorf("invalid Windows proxy name %q", name)
			}
		}
		if proxy.TUNInterfaceHint != "" && !validWindowsValue(proxy.TUNInterfaceHint, true) {
			return windowsProbeConfig{}, fmt.Errorf("invalid Windows TUN interface hint %q", proxy.TUNInterfaceHint)
		}
	}
	if nic := windows.NICPower; nic != nil && nic.AdapterPattern != "" && !validWindowsValue(nic.AdapterPattern, true) {
		return windowsProbeConfig{}, fmt.Errorf("invalid Windows NIC adapter pattern %q", nic.AdapterPattern)
	}
	if wsl := windows.WSL; wsl != nil {
		for _, distro := range wsl.Distros {
			if _, err := checkedWindowsName("WSL distro", distro); err != nil {
				return windowsProbeConfig{}, err
			}
		}
	}

	out := windowsProbeConfig{
		WindowsHostCfg:   *windows,
		HasGPU:           target.HasGPU,
		includeTailscale: target.TailscaleNode != "" || windowsServicesIncludeTailscale(windows.Services),
	}
	switch step.kind {
	case "win_batch":
		out.TunnelPorts = host.TunnelPorts
	case "tunnel":
		for _, name := range step.names {
			port, _ := strconv.Atoi(name) // validated by planStep
			out.TunnelPorts = append(out.TunnelPorts, port)
		}
	case "win_service":
		out.Services = slices.DeleteFunc(out.Services, func(service domain.WinServiceCfg) bool {
			return !slices.Contains(step.names, service.Name)
		})
		out.includeTailscale = target.TailscaleNode != "" || windowsServicesIncludeTailscale(out.Services)
	case "wsl":
		if out.WSL != nil {
			out.WSL.Distros = slices.DeleteFunc(slices.Clone(out.WSL.Distros), func(distro string) bool {
				return !slices.Contains(step.names, distro)
			})
		}
	}
	return out, nil
}

func (cfg windowsProbeConfig) script(kind string) (string, error) {
	config, err := json.Marshal(cfg)
	if err != nil {
		return "", fmt.Errorf("encode Windows probe configuration: %w", err)
	}
	var script strings.Builder
	script.WriteString("$WarningPreference = 'SilentlyContinue'\n$cfg = ConvertFrom-Json @'\n")
	script.Write(config)
	script.WriteString("\n'@\n$result = @{}\n")
	if cfg.includeWindowsSection(kind, "tunnel") || cfg.includeWindowsSection(kind, "win_proxy") {
		script.WriteString(windowsListenerScript)
	}
	queryTailscale := cfg.includeTailscale && (kind == "win_batch" || kind == "win_service")
	if cfg.includeWindowsSection(kind, "gpu") || cfg.includeWindowsSection(kind, "win_service") || queryTailscale {
		script.WriteString(windowsNativeScript)
	}
	for _, section := range windowsProbeSections {
		if cfg.includeWindowsSection(kind, section.kind) {
			script.WriteString(section.script)
		}
	}
	if queryTailscale {
		script.WriteString(windowsRemoteTailscaleScript)
	}
	script.WriteString("ConvertTo-Json -InputObject $result -Depth 8 -Compress\n")
	return script.String(), nil
}

func (cfg windowsProbeConfig) includeWindowsSection(kind, section string) bool {
	if kind == section {
		return true
	}
	if kind != "win_batch" {
		return false
	}
	switch section {
	case "disk":
		return true
	case "tunnel":
		return len(cfg.TunnelPorts) > 0
	case "gpu":
		return cfg.HasGPU
	case "win_service":
		return len(cfg.Services) > 0
	case "win_update":
		return cfg.UpdatePolicy != nil
	case "win_proxy":
		return cfg.Proxy != nil
	case "win_nic":
		return cfg.NICPower != nil
	case "win_eventlog":
		return cfg.EventLog != nil
	case "wsl":
		return cfg.WSL != nil
	}
	return false
}

func (s *probeSession) windows(kind string, cfg windowsProbeConfig) error {
	script, err := cfg.script(kind)
	if err != nil {
		return err
	}
	output, err := s.remotePowerShell(cfg.Shell, script)
	if err != nil {
		s.recordWindowsSSHFailure(err)
		s.recordWindowsBatch(kind, cfg, windowsBatchSnapshot{})
		return err
	}
	batch, err := decodeWindowsBatch(output)
	if err != nil {
		s.fact("evidence.ssh.reachable", true, false)
		s.recordWindowsBatch(kind, cfg, windowsBatchSnapshot{})
		return err
	}
	s.fact("evidence.ssh.reachable", true, false)
	s.recordWindowsBatch(kind, cfg, batch)
	// Text such as GPU display names and the WSL console table is unnecessary
	// in the snapshot. The parsed observations are already present as facts.
	for i := range batch.GPU.Devices {
		batch.GPU.Devices[i].Name = nil
	}
	batch.WSL.List = nil
	snapshot, err := json.Marshal(batch)
	if err != nil {
		return fmt.Errorf("encode Windows probe snapshot: %w", err)
	}
	s.capture(snapshot)
	return nil
}

func (s *probeSession) recordWindowsSSHFailure(err error) {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		s.fact("evidence.ssh.reachable", nil, true)
		return
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		code := exitErr.ExitCode()
		if code > 0 && code < 255 {
			s.fact("evidence.ssh.reachable", true, false)
			return
		}
		if code < 0 {
			s.fact("evidence.ssh.reachable", nil, true)
			return
		}
	}
	s.fact("evidence.ssh.reachable", false, false)
}

func windowsFact[T bool | int | int64 | string](s *probeSession, target, field string, value *T) {
	if value == nil {
		s.record(target, field, nil, true)
		return
	}
	s.record(target, field, *value, false)
}

func windowsInt[T int | int64](value *T, minValue, maxValue T) *T {
	if value != nil && *value >= minValue && *value <= maxValue {
		return value
	}
	return nil
}

func windowsEnum(value *string, allowed ...string) *string {
	if value != nil && slices.Contains(allowed, *value) {
		return value
	}
	return nil
}

func (s *probeSession) recordWindowsBatch(kind string, cfg windowsProbeConfig, batch windowsBatchSnapshot) {
	host := s.host.ref
	if cfg.includeWindowsSection(kind, "disk") {
		windowsFact(s, host, "evidence.disk.usedPercent", windowsInt(batch.Disk.UsedPercent, 0, 100))
	}
	if cfg.includeWindowsSection(kind, "tunnel") {
		for _, port := range cfg.TunnelPorts {
			name := strconv.Itoa(port)
			windowsFact(s, s.host.resourceRef("tunnel", name), "evidence.tunnel.portOpen", batch.Tunnel[name])
		}
	}
	if cfg.includeWindowsSection(kind, "gpu") {
		s.recordWindowsGPU(batch.GPU)
	}
	if cfg.includeWindowsSection(kind, "win_service") {
		s.recordWindowsServices(cfg.Services, batch.Services)
	}
	if emitWindowsTailscaleFacts(kind, cfg, batch) {
		var active *bool
		if state := windowsEnum(batch.Tailscale.BackendState, "Running", "Stopped", "NeedsLogin", "NeedsMachineAuth", "NoState", "Starting", "InUseOtherUser"); state != nil {
			active = new(*state == "Running")
		}
		windowsFact(s, host, "evidence.tailscale.tailscaledActive", active)
		windowsFact(s, host, "evidence.tailscale.remoteHealthWarnCount", windowsInt(batch.Tailscale.HealthWarnCount, 0, math.MaxInt))
	}
	if cfg.includeWindowsSection(kind, "win_update") {
		s.recordWindowsUpdate(cfg.UpdatePolicy, batch.Update)
	}
	if cfg.includeWindowsSection(kind, "win_proxy") {
		s.recordWindowsProxy(cfg.Proxy, batch.Proxy)
	}
	if cfg.includeWindowsSection(kind, "win_nic") {
		s.recordWindowsNIC(cfg.NICPower, batch.NIC)
	}
	if cfg.includeWindowsSection(kind, "win_eventlog") {
		s.recordWindowsEventLog(batch.EventLog)
	}
	if cfg.includeWindowsSection(kind, "wsl") {
		s.recordWindowsWSL(cfg.WSL, batch.WSL)
	}
}

func emitWindowsTailscaleFacts(kind string, cfg windowsProbeConfig, batch windowsBatchSnapshot) bool {
	if batch.Tailscale.BackendState != nil || batch.Tailscale.HealthWarnCount != nil {
		return true
	}
	if kind != "win_service" {
		return false
	}
	for _, service := range cfg.Services {
		if strings.EqualFold(service.Name, "Tailscale") {
			return true
		}
	}
	return false
}

func (s *probeSession) recordWindowsGPU(gpu windowsGPUSnapshot) {
	host := s.host.ref
	windowsFact(s, host, "evidence.gpu.visible", gpu.Visible)
	if len(gpu.Devices) == 0 {
		gpu.Devices = []windowsGPUDevice{{}}
	}
	for index, device := range gpu.Devices {
		prefix := "evidence.gpu"
		if len(gpu.Devices) > 1 {
			prefix = fmt.Sprintf("evidence.gpu[%d]", index)
		}
		windowsFact(s, host, prefix+".name", device.Name)
		windowsFact(s, host, prefix+".memoryUsedMiB", windowsInt(device.MemoryUsedMiB, 0, math.MaxInt64))
		windowsFact(s, host, prefix+".memoryTotalMiB", windowsInt(device.MemoryTotalMiB, 0, math.MaxInt64))
		windowsFact(s, host, prefix+".utilizationPercent", windowsInt(device.UtilizationPercent, 0, 100))
		windowsFact(s, host, prefix+".temperatureCelsius", device.TemperatureCelsius)
	}
}

func (s *probeSession) recordWindowsServices(configs []domain.WinServiceCfg, states map[string]windowsServiceSnapshot) {
	for _, cfg := range configs {
		target := s.host.resourceRef("win_service", cfg.Name)
		entry := states[cfg.Name]
		state := windowsEnum(entry.State, "running", "stopped", "start_pending", "stop_pending", "paused", "missing")
		start := windowsEnum(entry.StartType, "auto", "manual", "disabled", "unknown")
		var match *bool
		if start != nil && *start != "unknown" {
			match = new(*start == cfg.ExpectedStartType)
		}
		windowsFact(s, target, "evidence.winservice.state", state)
		windowsFact(s, target, "evidence.winservice.startType", start)
		windowsFact(s, target, "evidence.winservice.startTypeMatch", match)
		s.record(target, "evidence.winservice.expectedRunning", cfg.ExpectedStartType == "auto", false)
		s.record(target, "evidence.winservice.critical", cfg.Critical, false)
	}
}

func (s *probeSession) recordWindowsUpdate(cfg *domain.WinUpdatePolicyCfg, update windowsUpdateSnapshot) {
	host := s.host.ref
	options := windowsInt(update.AUOptions, 0, math.MaxInt)
	var checks []*bool
	if cfg != nil {
		if cfg.ExpectedAUOptions != 0 {
			var auMatch *bool
			if options != nil {
				auMatch = new(*options == cfg.ExpectedAUOptions)
			}
			checks = append(checks, auMatch)
		}
		if cfg.RequireNoAutoRebootLoggedOn {
			checks = append(checks, update.NoAutoRebootLoggedOn)
		}
	}
	match := allWindowsChecks(checks)
	var pending *bool
	reasons := windowsInt(update.RebootPendingReasonsCount, 0, 4)
	if reasons != nil {
		pending = new(*reasons > 0)
	}
	windowsFact(s, host, "evidence.winupdate.auOptions", options)
	windowsFact(s, host, "evidence.winupdate.auPolicyMatch", match)
	windowsFact(s, host, "evidence.winupdate.noAutoRebootLoggedOn", update.NoAutoRebootLoggedOn)
	if cfg != nil && cfg.CheckOrchestratorRebootTask {
		windowsFact(s, host, "evidence.winupdate.orchestratorRebootEnabled", update.OrchestratorRebootEnabled)
	}
	if cfg != nil && cfg.CheckRebootPending {
		windowsFact(s, host, "evidence.winupdate.rebootPending", pending)
		windowsFact(s, host, "evidence.winupdate.rebootPendingReasonsCount", reasons)
	}
}

func allWindowsChecks(values []*bool) *bool {
	if len(values) == 0 {
		return nil
	}
	unknown := false
	for _, value := range values {
		switch {
		case value == nil:
			unknown = true
		case !*value:
			return new(false)
		}
	}
	if unknown {
		return nil
	}
	return new(true)
}

func (s *probeSession) recordWindowsProxy(cfg *domain.WinProxyCfg, proxy windowsProxySnapshot) {
	target := s.host.ref
	var ports []*bool
	var asService *bool
	session := windowsInt(proxy.SessionID, 0, math.MaxInt)
	if cfg != nil {
		name := cfg.ProcessName
		if name == "" {
			name = cfg.ServiceName
		}
		if name == "" {
			name = "proxy"
		}
		target = s.host.resourceRef("win_proxy", name)
		for _, port := range cfg.ListenPorts {
			ports = append(ports, proxy.Ports[strconv.Itoa(port)])
		}
		var sessionZero *bool
		switch {
		case session != nil:
			sessionZero = new(*session == 0)
		case proxy.ProcessRunning != nil && !*proxy.ProcessRunning:
			sessionZero = new(false)
		}
		switch {
		case cfg.ServiceName == "":
			if cfg.RequireSession0 {
				asService = sessionZero
			}
		case cfg.RequireSession0 && cfg.ProcessName != "":
			asService = allWindowsChecks([]*bool{proxy.ServiceRunning, sessionZero})
		default:
			asService = proxy.ServiceRunning
		}
	}
	if cfg != nil && len(cfg.ListenPorts) > 0 {
		windowsFact(s, target, "evidence.proxy.portOpen", allWindowsChecks(ports))
	}
	windowsFact(s, target, "evidence.proxy.processRunning", proxy.ProcessRunning)
	if cfg == nil || cfg.ServiceName != "" || cfg.RequireSession0 {
		windowsFact(s, target, "evidence.proxy.runningAsService", asService)
	}
	windowsFact(s, target, "evidence.proxy.sessionId", session)
	windowsFact(s, target, "evidence.proxy.tunActive", proxy.TUNActive)
	windowsFact(s, target, "evidence.proxy.tailnetRouteHijacked", proxy.TailnetRouteHijacked)
}

func (s *probeSession) recordWindowsNIC(cfg *domain.WinNICPowerCfg, nic windowsNICSnapshot) {
	target := s.host.ref
	var checks []*bool
	var pnpEnabled, pnpMatches, eeeMatches, linkSpeedMatches *bool
	if nic.PnPCapabilities != nil && *nic.PnPCapabilities >= 0 {
		pnpEnabled = new(*nic.PnPCapabilities&0x18 != 0x18)
	}
	speed := windowsInt(nic.LinkSpeedMbps, 0, math.MaxInt)
	if cfg != nil {
		target = s.host.resourceRef("win_nic", "nic")
		if cfg.ForbidEEE {
			if nic.EEEEnabled != nil {
				eeeMatches = new(!*nic.EEEEnabled)
			}
			checks = append(checks, eeeMatches)
		}
		if cfg.RequirePnPCapabilities != nil {
			if pnpEnabled != nil {
				pnpMatches = new(*nic.PnPCapabilities == *cfg.RequirePnPCapabilities)
			}
			checks = append(checks, pnpMatches)
		}
		if cfg.ExpectedMinLinkMbps > 0 {
			if speed != nil {
				linkSpeedMatches = new(*speed >= cfg.ExpectedMinLinkMbps)
			}
			checks = append(checks, nic.LinkUp, linkSpeedMatches)
		}
	}
	windowsFact(s, target, "evidence.winnic.linkUp", nic.LinkUp)
	windowsFact(s, target, "evidence.winnic.linkSpeedMbps", speed)
	windowsFact(s, target, "evidence.winnic.eeeEnabled", nic.EEEEnabled)
	windowsFact(s, target, "evidence.winnic.pnpPowerSavingEnabled", pnpEnabled)
	windowsFact(s, target, "evidence.winnic.policyCompliant", allWindowsChecks(checks))
}

func (s *probeSession) recordWindowsEventLog(event windowsEventSnapshot) {
	host := s.host.ref
	windowsFact(s, host, "evidence.winevent.plannedRebootCount", windowsInt(event.PlannedRebootCount, 0, 49))
	windowsFact(s, host, "evidence.winevent.wuRebootDetected", event.WURebootDetected)
	windowsFact(s, host, "evidence.winevent.unexpectedShutdownCount", windowsInt(event.UnexpectedShutdownCount, 0, 49))
	windowsFact(s, host, "evidence.winevent.nicResetCount", windowsInt(event.NICResetCount, 0, 49))
	windowsFact(s, host, "evidence.winevent.lastEventId", windowsInt(event.LastEventID, 1, 65535))
}

func (s *probeSession) recordWindowsWSL(cfg *domain.WinWSLCfg, wsl windowsWSLSnapshot) {
	var exceeded *bool
	memory := windowsInt(wsl.MemoryBytes, 0, math.MaxInt64)
	if cfg != nil {
		for _, distro := range cfg.Distros {
			windowsFact(s, s.host.resourceRef("wsl", distro), "evidence.wsl.distroState", windowsDistroState(wsl.List, distro))
		}
		if memory != nil {
			exceeded = new(float64(*memory) > cfg.MaxMemoryGiB*(1<<30))
		}
	}
	windowsFact(s, s.host.ref, "evidence.wsl.memoryBytes", memory)
	windowsFact(s, s.host.ref, "evidence.wsl.memoryExceeded", exceeded)
}

var windowsWSLHeader = regexp.MustCompile(`(?i)^(?:NAME\s+STATE\s+VERSION|名称\s+状态\s+版本)$`)
var windowsWSLRow = regexp.MustCompile(`^(.+?)\s+(\S+)\s+(?:[12]|-)$`)

func windowsDistroState(list *string, distro string) *string {
	if list == nil {
		return nil
	}
	// Windows PowerShell can expose WSL's UTF-16LE console table as text
	// containing NULs when decoding redirected native stdout.
	clean := strings.NewReplacer("\x00", "", "\r", "", "\ufeff", "").Replace(*list)
	table := false
	for line := range strings.Lines(clean) {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "*"))
		if windowsWSLHeader.MatchString(line) {
			table = true
			continue
		}
		row := windowsWSLRow.FindStringSubmatch(line)
		if row == nil || !strings.EqualFold(row[1], distro) {
			continue
		}
		switch strings.ToLower(row[2]) {
		case "running", "正在运行", "运行中":
			return new("running")
		case "stopped", "已停止":
			return new("stopped")
		case "installing", "正在安装", "安装中":
			return new("installing")
		default:
			return nil
		}
	}
	if table {
		return new("missing")
	}
	return nil
}

var windowsProbeSections = [...]struct {
	kind   string
	script string
}{
	{"disk", windowsDiskScript},
	{"tunnel", windowsTunnelScript},
	{"gpu", windowsGPUScript},
	{"win_service", windowsServicesScript},
	{"win_update", windowsUpdateScript},
	{"win_proxy", windowsProxyScript},
	{"win_nic", windowsNICScript},
	{"win_eventlog", windowsEventLogScript},
	{"wsl", windowsWSLScript},
}

const windowsDiskScript = `
try {
    $disks = @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3')
    $usage = @()
    foreach ($drive in $cfg.disk_drives) {
        $disk = $disks | Where-Object { $_.DeviceID -eq ($drive + ':') } | Select-Object -First 1
        if ($null -eq $disk.Size -or $null -eq $disk.FreeSpace -or $disk.Size -le 0 -or $disk.FreeSpace -gt $disk.Size) {
            break
        }
        $size = [decimal]$disk.Size
        $free = [decimal]$disk.FreeSpace
        $usage += [int][Math]::Ceiling(100 * ($size - $free) / $size)
    }
    if ($usage.Count -eq $cfg.disk_drives.Count) {
        $result.disk = @{usedPercent = [int](($usage | Measure-Object -Maximum).Maximum)}
    }
} catch {}
`

const windowsListenerScript = `
$listeners = $null
if ($cfg.tunnel_ports -or $cfg.proxy.listen_ports) {
    try {
        $listeners = @(Get-NetTCPConnection -State Listen | ForEach-Object { $_.LocalPort })
    } catch {
        if ($_.FullyQualifiedErrorId -match '^CmdletizationQuery_NotFound_State(,|$)') {
            $listeners = @()
        }
    }
}
`

const windowsTunnelScript = `
if ($null -ne $listeners) {
    $result.tunnel = @{}
    foreach ($port in $cfg.tunnel_ports) {
        $result.tunnel[[string]$port] = $listeners -contains $port
    }
}
`

const windowsNativeScript = `
function Invoke-ProbeApplication([string]$path, [string[]]$arguments) {
    # Windows PowerShell can expose redirected native stderr as error records.
    # Local preferences keep one native diagnostic from discarding its stdout.
    $ErrorActionPreference = 'Continue'
    $PSNativeCommandUseErrorActionPreference = $false
    $rows = @(& $path @arguments 2>&1)
    return @{rows = $rows; exitCode = $LASTEXITCODE}
}
`

const windowsGPUScript = `
function Read-GPUInteger($value) {
    [long]$parsed = 0
    if ([long]::TryParse($value.Trim(), [ref]$parsed)) { return $parsed }
    return $null
}
try {
    $utility = Get-Command -Name 'nvidia-smi.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    $gpuPath = $utility.Source
    if (-not $gpuPath) {
        foreach ($path in @(
            (Join-Path $env:ProgramFiles 'NVIDIA Corporation\NVSMI\nvidia-smi.exe'),
            (Join-Path $env:SystemRoot 'System32\nvidia-smi.exe')
        )) {
            if (Test-Path -LiteralPath $path -PathType Leaf) { $gpuPath = $path; break }
        }
    }
    if ($gpuPath) {
        $call = Invoke-ProbeApplication $gpuPath @('--query-gpu=name,memory.used,memory.total,utilization.gpu,temperature.gpu', '--format=csv,noheader,nounits')
        if (($call.rows -join ' ') -match '(?i)No devices were found') {
            $result.gpu = @{visible = $false}
        } elseif ($call.exitCode -eq 0) {
            $lines = @($call.rows | Where-Object { $_ -is [string] })
            $devices = @(
                foreach ($row in ($lines | ConvertFrom-Csv -Header name,used,total,utilization,temp)) {
                    if ($row.name -and $null -ne $row.temp) {
                        @{
                            name = $row.name.Trim()
                            memoryUsedMiB = Read-GPUInteger $row.used
                            memoryTotalMiB = Read-GPUInteger $row.total
                            utilizationPercent = Read-GPUInteger $row.utilization
                            temperatureCelsius = Read-GPUInteger $row.temp
                        }
                    }
                }
            )
            if ($devices.Count -gt 0) { $result.gpu = @{visible = $true; devices = $devices} }
        }
    }
} catch {}
`

const windowsServicesScript = `
try {
    if ($cfg.services) {
        $services = @(Get-CimInstance -ClassName Win32_Service)
        $result.services = @{}
        foreach ($wanted in $cfg.services) {
            $service = $services | Where-Object { $_.Name -eq $wanted.name } | Select-Object -First 1
            if (-not $service) { $result.services[$wanted.name] = @{state = 'missing'}; continue }
            $state = switch ($service.State) {
                'Running' { 'running' }
                'Stopped' { 'stopped' }
                'Start Pending' { 'start_pending' }
                'Stop Pending' { 'stop_pending' }
                'Paused' { 'paused' }
            }
            $startType = switch ($service.StartMode) {
                'Auto' { 'auto' }
                'Manual' { 'manual' }
                'Disabled' { 'disabled' }
                default { if ($service.StartMode) { 'unknown' } }
            }
            $result.services[$wanted.name] = @{state = $state; startType = $startType}
        }
    }
} catch {}
`

const windowsRemoteTailscaleScript = `
try {
    $tailscale = Get-Command -Name 'tailscale.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    $tailscalePath = $tailscale.Source
    if (-not $tailscalePath) {
        $path = Join-Path $env:ProgramFiles 'Tailscale\tailscale.exe'
        if (Test-Path -LiteralPath $path -PathType Leaf) { $tailscalePath = $path }
    }
    if ($tailscalePath) {
        $call = Invoke-ProbeApplication $tailscalePath @('status', '--json', '--peers=false')
        $lines = @($call.rows | Where-Object { $_ -is [string] })
        if ($lines.Count -gt 0) {
            $status = ConvertFrom-Json -InputObject ($lines -join [Environment]::NewLine)
            $result.tailscale = @{backendState = $status.BackendState}
            if ($status.PSObject.Properties['Health']) {
                $result.tailscale.healthWarnCount = @($status.Health | Where-Object { $_ -is [string] }).Count
            }
        }
    }
} catch {}
`

const windowsUpdateScript = `
$update = @{}
$au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
try {
    if (Test-Path -LiteralPath $au) {
        $policy = Get-ItemProperty -LiteralPath $au
        $update.auOptions = $policy.AUOptions
        if ($policy.NoAutoRebootWithLoggedOnUsers -in 0,1) {
            $update.noAutoRebootLoggedOn = $policy.NoAutoRebootWithLoggedOnUsers -eq 1
        }
    }
} catch {}

if ($cfg.update_policy.check_orchestrator_reboot_task) {
    try {
        $tasks = @(Get-ScheduledTask -TaskPath '\Microsoft\Windows\UpdateOrchestrator\' -TaskName 'Reboot*')
        if ($tasks | Where-Object { $_.State -and $_.State -notin 'Disabled','Unknown' }) {
            $update.orchestratorRebootEnabled = $true
        } elseif (-not ($tasks | Where-Object { -not $_.State -or $_.State -eq 'Unknown' })) {
            $update.orchestratorRebootEnabled = $false
        }
    } catch {
        if ($_.FullyQualifiedErrorId -match '^CmdletizationQuery_NotFound_(TaskName|TaskPath)(,|$)') {
            $update.orchestratorRebootEnabled = $false
        }
    }
}

if ($cfg.update_policy.check_reboot_pending) {
    try {
        $reasons = 0
        if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $reasons++ }
        if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $reasons++ }
        $manager = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
        if ((Get-ItemProperty -LiteralPath $manager).PendingFileRenameOperations) { $reasons++ }
        $updates = 'HKLM:\SOFTWARE\Microsoft\Updates'
        if ((Test-Path -LiteralPath $updates) -and (Get-ItemProperty -LiteralPath $updates).UpdateExeVolatile -gt 0) { $reasons++ }
        $update.rebootPendingReasonsCount = $reasons
    } catch {}
}
$result.update = $update
`

const windowsProxyScript = `
if ($cfg.proxy) {
    $proxy = @{}
    if ($null -ne $listeners) {
        $proxy.ports = @{}
        foreach ($port in $cfg.proxy.listen_ports) {
            $proxy.ports[[string]$port] = $listeners -contains $port
        }
    }
    if ($cfg.proxy.process_name) {
        try {
            $processName = $cfg.proxy.process_name -replace '(?i)\.exe$', ''
            $processes = @(Get-Process -Name $processName)
            $proxy.processRunning = $processes.Count -gt 0
            $sessions = @($processes | ForEach-Object { $_.SessionId } | Where-Object { $null -ne $_ })
            if ($sessions.Count -gt 0) {
                # If multiple instances exist, surface an interactive session.
                $proxy.sessionId = [int](($sessions | Measure-Object -Maximum).Maximum)
            }
        } catch {
            if ($_.FullyQualifiedErrorId -match '^NoProcessFoundForGivenName(,|$)') {
                $proxy.processRunning = $false
            }
        }
    }
    if ($cfg.proxy.service_name) {
        try {
            $service = Get-Service -Name $cfg.proxy.service_name
            if ($null -ne $service.Status) { $proxy.serviceRunning = $service.Status -eq 'Running' }
        } catch {
            if ($_.FullyQualifiedErrorId -match '^NoServiceFoundForGivenName(,|$)') {
                $proxy.serviceRunning = $false
            }
        }
    }
    try {
        $interfaces = @(Get-NetIPInterface -AddressFamily IPv4)
        $hint = $cfg.proxy.tun_interface_hint
        $tun = @()
        if ($hint) {
            $pat = '*' + $hint + '*'
            $tun = @($interfaces | Where-Object { $_.InterfaceAlias -like $pat })
            if ($tun | Where-Object { $_.ConnectionState -eq 'Connected' }) {
                $proxy.tunActive = $true
            } elseif (-not ($tun | Where-Object { $null -eq $_.ConnectionState })) {
                $proxy.tunActive = $false
            }
        }
        $routes = @(Get-NetRoute -AddressFamily IPv4)
        $proxy.tailnetRouteHijacked = $false
        foreach ($route in $routes) {
            # The reserved Tailnet range is 100.64.0.0/10. Ignore default
            # routes and include more specific routes in that range.
            if ($route.DestinationPrefix -match '^100\.(\d{1,3})\.\d{1,3}\.\d{1,3}/(\d{1,2})$' -and
                [int]$Matches[1] -ge 64 -and [int]$Matches[1] -le 127 -and [int]$Matches[2] -ge 10) {
                if ($route.InterfaceAlias -notlike '*Tailscale*' -and
                    (-not $hint -or $tun.InterfaceIndex -contains $route.InterfaceIndex)) {
                    $proxy.tailnetRouteHijacked = $true
                    break
                }
            }
        }
    } catch {}
    $result.proxy = $proxy
}
`

const windowsNICScript = `
if ($cfg.nic_power) {
    $nic = @{}
    $adapter = $null
    try {
        $pat = $cfg.nic_power.adapter_pattern
        if ($pat) {
            $adapters = @(Get-NetAdapter | Where-Object { $_.Name -like $pat -or $_.InterfaceDescription -like $pat })
        } else {
            $adapters = @(Get-NetAdapter -Physical)
        }
        if ($adapters.Count -eq 1) { $adapter = $adapters[0] }
    } catch {}
    if ($adapter) {
        if ($adapter.Status) { $nic.linkUp = $adapter.Status -eq 'Up' }
        try {
            $bps = $null
            if ($null -ne $adapter.ReceiveLinkSpeed -and $null -ne $adapter.TransmitLinkSpeed) {
                $bps = [Math]::Min([double]$adapter.ReceiveLinkSpeed, [double]$adapter.TransmitLinkSpeed)
            } elseif ($adapter.LinkSpeed -match '^\s*(\d+(?:[.,]\d+)?)\s*([KMGT]?)bps\s*$') {
                $number = [double]::Parse($Matches[1].Replace(',', '.'), [Globalization.CultureInfo]::InvariantCulture)
                $units = @{K=1000; M=1000000; G=1000000000; T=1000000000000}
                $scale = 1
                if ($Matches[2]) { $scale = $units[$Matches[2]] }
                $bps = $number * $scale
            }
            if ($null -ne $bps -and $bps -ge 0 -and $bps -le (1000000.0 * [int]::MaxValue)) {
                $nic.linkSpeedMbps = [int][Math]::Floor($bps / 1000000)
            }
        } catch {}
        try {
            $name = [System.Management.Automation.WildcardPattern]::Escape($adapter.Name)
            $advanced = @(Get-NetAdapterAdvancedProperty -Name $name -AllProperties | Where-Object {
                ($_.RegistryKeyword -match 'EEE|Energy|GreenEthernet|PowerSavingMode|SelectiveSuspend' -or
                $_.DisplayName -match 'Energy Efficient|Green Ethernet|Power Saving|Selective Suspend') -and
                $_.RegistryKeyword -notmatch 'Max.*Speed$' -and
                $_.DisplayName -notmatch 'Max Support Speed'
            })
            $enabled = $false
            $known = $advanced.Count -gt 0
            foreach ($property in $advanced) {
                if ($property.DisplayValue -match '^(Enabled|On|启用|已启用|开启|已开启)$' -or $property.RegistryValue -match '^[1-9]\d*$') {
                    $enabled = $true
                } elseif ($property.DisplayValue -notmatch '^(Disabled|Off|禁用|已禁用|关闭|已关闭)$' -and $property.RegistryValue -notmatch '^0$') {
                    $known = $false
                }
            }
            if ($enabled -or $known) { $nic.eeeEnabled = $enabled }
        } catch {}
        try {
            $class = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}'
            $interfaceId = ([string]$adapter.InterfaceGuid).Trim('{}')
            if ($interfaceId) {
                foreach ($subkey in (Get-ChildItem -LiteralPath $class -ErrorAction SilentlyContinue)) {
                    if ($subkey.PSChildName -notmatch '^\d{4}$') { continue }
                    $properties = Get-ItemProperty -LiteralPath $subkey.PSPath -ErrorAction SilentlyContinue
                    if (([string]$properties.NetCfgInstanceId).Trim('{}') -eq $interfaceId) {
                        $nic.pnpCapabilities = $properties.PnPCapabilities
                        break
                    }
                }
            }
        } catch {}
    }
    $result.nic = $nic
}
`

const windowsEventLogScript = `
$lookback = 60
$planned = @(1074)
$unexpected = @(41,6008)
$nicResets = @(4266)
if ($cfg.event_log) {
    $lookback = $cfg.event_log.lookback_minutes
    $planned = @($cfg.event_log.planned_ids)
    $unexpected = @($cfg.event_log.unexpected_ids)
    $nicResets = @($cfg.event_log.nic_reset_ids)
}
function Read-ProbeWinEvents([object[]]$ids) {
    $wanted = @($ids | Where-Object { $null -ne $_ })
    if ($wanted.Count -eq 0) { return @{ ok = $true; items = @() } }
    try {
        $events = @(Get-WinEvent -FilterHashtable @{
            LogName = 'System'
            Id = $wanted
            StartTime = (Get-Date).AddMinutes(-$lookback)
        } -MaxEvents 50)
        return @{ ok = $true; items = @($events) }
    } catch {
        if ($_.FullyQualifiedErrorId -match '^NoMatchingEventsFound(,|$)') { return @{ ok = $true; items = @() } }
        return @{ ok = $false; items = @() }
    }
}
$plannedRes = Read-ProbeWinEvents $planned
$unexpectedRes = Read-ProbeWinEvents $unexpected
$nicResetRes = Read-ProbeWinEvents $nicResets
$plannedEvents = $null
$unexpectedEvents = $null
$nicResetEvents = $null
if ($plannedRes.ok) { $plannedEvents = @($plannedRes.items) }
if ($unexpectedRes.ok) { $unexpectedEvents = @($unexpectedRes.items) }
if ($nicResetRes.ok) { $nicResetEvents = @($nicResetRes.items) }
$restartEvents = $plannedEvents
$restartTruncated = $false
if ($planned -contains 1074) {
    if ($plannedRes.ok -and $plannedRes.items.Count -ge 50) { $restartTruncated = $true }
} else {
    $restartRes = Read-ProbeWinEvents @(1074)
    if ($restartRes.ok) {
        $restartEvents = @($restartRes.items)
        if ($restartRes.items.Count -ge 50) { $restartTruncated = $true }
    } else {
        $restartEvents = $null
    }
}
$event = @{plannedRebootCount = $null; wuRebootDetected = $false; unexpectedShutdownCount = $null; nicResetCount = $null}
if ($plannedRes.ok) {
    if ($plannedRes.items.Count -ge 50) { $event.plannedRebootCount = $null } else { $event.plannedRebootCount = $plannedRes.items.Count }
}
if ($unexpectedRes.ok) {
    if ($unexpectedRes.items.Count -ge 50) { $event.unexpectedShutdownCount = $null } else { $event.unexpectedShutdownCount = $unexpectedRes.items.Count }
}
if ($nicResetRes.ok) {
    if ($nicResetRes.items.Count -ge 50) { $event.nicResetCount = $null } else { $event.nicResetCount = $nicResetRes.items.Count }
}
$newest = $null
foreach ($group in @($plannedEvents, $unexpectedEvents, $nicResetEvents, $restartEvents)) {
    if ($null -eq $group -or $group.Count -eq 0) { continue }
    $candidate = $group[0]
    if ($null -eq $newest) { $newest = $candidate; continue }
    if ($null -ne $candidate.TimeCreated -and $null -ne $newest.TimeCreated -and $candidate.TimeCreated -gt $newest.TimeCreated) {
        $newest = $candidate
    }
}
if ($null -ne $newest) { $event.lastEventId = $newest.Id }
$unreadableRestart = $false
if ($null -eq $restartEvents) {
    $event.wuRebootDetected = $null
} else {
    foreach ($entry in $restartEvents) {
        if ($entry.Id -eq 1074) {
            try {
                $message = $entry.Message
                if ([string]::IsNullOrWhiteSpace($message)) {
                    $unreadableRestart = $true
                } elseif ($message -match '(?i)\b(UsoClient|TiWorker|MoUsoCoreWorker|wuauserv)(?:\.exe)?\b') {
                    $event.wuRebootDetected = $true
                }
            } catch { $unreadableRestart = $true }
        }
    }
    if (($unreadableRestart -or $restartTruncated) -and -not $event.wuRebootDetected) { $event.wuRebootDetected = $null }
}
$result.eventLog = $event
`

const windowsWSLScript = `
if ($cfg.wsl) {
    $wsl = @{}
    try {
        $exe = Get-Command -Name 'wsl.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($exe) {
            $info = New-Object System.Diagnostics.ProcessStartInfo
            $info.FileName = $exe.Source
            $info.Arguments = '-l -v'
            $info.UseShellExecute = $false
            $info.RedirectStandardOutput = $true
            $info.StandardOutputEncoding = [Text.Encoding]::Unicode
            $info.RedirectStandardError = $true
            $process = [Diagnostics.Process]::Start($info)
            try {
                $stdout = $process.StandardOutput.ReadToEndAsync()
                $stderr = $process.StandardError.ReadToEndAsync()
                if ($process.WaitForExit(4000) -and $process.ExitCode -eq 0) {
                    $wsl.list = $stdout.GetAwaiter().GetResult()
                }
            } finally {
                $process.Dispose()
            }
        }
    } catch {}
    try {
        $vms = @(Get-Process | Where-Object { $_.ProcessName -in 'vmmem','vmmemWSL' })
        if (-not ($vms | Where-Object { $null -eq $_.WorkingSet64 })) {
            $memory = [long]0
            foreach ($vm in $vms) { $memory += [long]$vm.WorkingSet64 }
            $wsl.memoryBytes = $memory
        }
    } catch {}
    $result.wsl = $wsl
}
`
