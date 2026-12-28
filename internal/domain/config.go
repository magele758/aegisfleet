package domain

import (
	"fmt"
	"math"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// AegisConfig is the top-level YAML configuration for `aegisfleet serve` and CLI commands.
type AegisConfig struct {
	HubID           string          `yaml:"hub_id" json:"hub_id"`
	ListenAddr      string          `yaml:"listen_addr" json:"listen_addr"`
	DBPath          string          `yaml:"db_path" json:"db_path"`
	PolicyPath      string          `yaml:"policy_path" json:"policy_path"`
	AutonomyCeiling AutonomyLevel   `yaml:"autonomy_ceiling" json:"autonomy_ceiling"`
	PollIntervalSec int             `yaml:"poll_interval_sec" json:"poll_interval_sec"`
	WebhookToken    string          `yaml:"webhook_token" json:"webhook_token"`
	Hosts           []HostTargetCfg `yaml:"hosts" json:"hosts"`
	Clusters        []K8sTargetCfg  `yaml:"clusters" json:"clusters"`
	Advisor         AdvisorCfg      `yaml:"advisor" json:"advisor"`
	Dispatch        DispatchCfg     `yaml:"dispatch" json:"dispatch"`
	Watchdog        WatchdogCfg     `yaml:"watchdog" json:"watchdog"`
	ConsoleBaseURL  string          `yaml:"console_base_url,omitempty" json:"console_base_url,omitempty"`
	Remediation     RemediationCfg  `yaml:"remediation,omitempty" json:"remediation,omitempty"`
}

// HostTargetCfg describes a managed Tailscale/SSH host target.
type HostTargetCfg struct {
	Name            string          `yaml:"name" json:"name"`
	SSHHost         string          `yaml:"ssh_host" json:"ssh_host"`
	TailscaleNode   string          `yaml:"tailscale_node,omitempty" json:"tailscale_node,omitempty"`
	SSHPort         int             `yaml:"ssh_port,omitempty" json:"ssh_port,omitempty"`
	Role            string          `yaml:"role" json:"role"` // control-plane-hub | tailscale-linux-nodes | tailscale-mac-nodes | tailscale-win-gpu-nodes | cloud-vps-gpu-nodes
	OS              string          `yaml:"os" json:"os"`     // linux | darwin | windows-wsl2 | windows
	HasGPU          bool            `yaml:"has_gpu" json:"has_gpu"`
	SystemdUnits    []string        `yaml:"systemd_units,omitempty" json:"systemd_units,omitempty"`
	DockerNames     []string        `yaml:"docker_names,omitempty" json:"docker_names,omitempty"`
	TunnelPorts     []int           `yaml:"tunnel_ports,omitempty" json:"tunnel_ports,omitempty"`
	LaunchdLabels   []string        `yaml:"launchd_labels,omitempty" json:"launchd_labels,omitempty"`
	DiskWarnPercent float64         `yaml:"disk_warn_percent,omitempty" json:"disk_warn_percent,omitempty"`
	Windows         *WindowsHostCfg `yaml:"windows,omitempty" json:"windows,omitempty"`
}

// WindowsHostCfg describes optional native Windows R0 read-only probe settings.
type WindowsHostCfg struct {
	Shell        string              `yaml:"shell,omitempty" json:"shell,omitempty"` // powershell | pwsh
	DiskDrives   []string            `yaml:"disk_drives,omitempty" json:"disk_drives,omitempty"`
	Services     []WinServiceCfg     `yaml:"services,omitempty" json:"services,omitempty"`
	UpdatePolicy *WinUpdatePolicyCfg `yaml:"update_policy,omitempty" json:"update_policy,omitempty"`
	Proxy        *WinProxyCfg        `yaml:"proxy,omitempty" json:"proxy,omitempty"`
	NICPower     *WinNICPowerCfg     `yaml:"nic_power,omitempty" json:"nic_power,omitempty"`
	EventLog     *WinEventLogCfg     `yaml:"event_log,omitempty" json:"event_log,omitempty"`
	WSL          *WinWSLCfg          `yaml:"wsl,omitempty" json:"wsl,omitempty"`
}

// WinServiceCfg defines a Windows service to monitor via R0 probes.
type WinServiceCfg struct {
	Name              string `yaml:"name" json:"name"`
	ExpectedStartType string `yaml:"expected_start_type,omitempty" json:"expected_start_type,omitempty"` // auto | manual | disabled
	Critical          bool   `yaml:"critical,omitempty" json:"critical,omitempty"`
}

// WinUpdatePolicyCfg defines Windows Update policy and reboot-pending checks.
type WinUpdatePolicyCfg struct {
	ExpectedAUOptions           int  `yaml:"expected_au_options,omitempty" json:"expected_au_options,omitempty"` // 0 = unchecked, else 1..5
	RequireNoAutoRebootLoggedOn bool `yaml:"require_no_auto_reboot_logged_on,omitempty" json:"require_no_auto_reboot_logged_on,omitempty"`
	CheckRebootPending          bool `yaml:"check_reboot_pending,omitempty" json:"check_reboot_pending,omitempty"`
	CheckOrchestratorRebootTask bool `yaml:"check_orchestrator_reboot_task,omitempty" json:"check_orchestrator_reboot_task,omitempty"`
}

// WinProxyCfg defines Windows local proxy / TUN daemon checks.
type WinProxyCfg struct {
	ProcessName      string `yaml:"process_name,omitempty" json:"process_name,omitempty"`
	ServiceName      string `yaml:"service_name,omitempty" json:"service_name,omitempty"`
	ListenPorts      []int  `yaml:"listen_ports,omitempty" json:"listen_ports,omitempty"`
	RequireSession0  bool   `yaml:"require_session0,omitempty" json:"require_session0,omitempty"`
	TUNInterfaceHint string `yaml:"tun_interface_hint,omitempty" json:"tun_interface_hint,omitempty"`
}

// WinNICPowerCfg defines Windows NIC power-management and link-speed checks.
// AdapterPattern is matched against either adapter Name or InterfaceDescription.
type WinNICPowerCfg struct {
	AdapterPattern         string `yaml:"adapter_pattern,omitempty" json:"adapter_pattern,omitempty"`
	RequirePnPCapabilities *int   `yaml:"require_pnp_capabilities,omitempty" json:"require_pnp_capabilities,omitempty"` // nil = unchecked, e.g. 24 = 0x18
	ForbidEEE              bool   `yaml:"forbid_eee,omitempty" json:"forbid_eee,omitempty"`
	ExpectedMinLinkMbps    int    `yaml:"expected_min_link_mbps,omitempty" json:"expected_min_link_mbps,omitempty"` // >= 0
}

// WinEventLogCfg defines Windows Event Log lookback and event ID classification.
type WinEventLogCfg struct {
	LookbackMinutes int   `yaml:"lookback_minutes,omitempty" json:"lookback_minutes,omitempty"` // default 60; range 5..1440
	PlannedIDs      []int `yaml:"planned_ids,omitempty" json:"planned_ids,omitempty"`           // default [1074]
	UnexpectedIDs   []int `yaml:"unexpected_ids,omitempty" json:"unexpected_ids,omitempty"`     // default [41, 6008]
	NICResetIDs     []int `yaml:"nic_reset_ids,omitempty" json:"nic_reset_ids,omitempty"`       // default [4266]
}

// WinWSLCfg defines WSL2 health and memory ceiling checks on a Windows host.
type WinWSLCfg struct {
	Distros      []string `yaml:"distros,omitempty" json:"distros,omitempty"`
	MaxMemoryGiB float64  `yaml:"max_memory_gib,omitempty" json:"max_memory_gib,omitempty"` // default 48; must be > 0
}

// K8sTargetCfg describes a read-only Kubernetes cluster target.
type K8sTargetCfg struct {
	Name       string   `yaml:"name" json:"name"`
	Kubeconfig string   `yaml:"kubeconfig,omitempty" json:"kubeconfig,omitempty"`
	Context    string   `yaml:"context,omitempty" json:"context,omitempty"`
	Namespaces []string `yaml:"namespaces,omitempty" json:"namespaces,omitempty"`
}

// AdvisorCfg configures the optional bounded read-only LLM Advisor (OpenAI-compatible API).
// When Enabled is false or Endpoint is empty, Diagnoser operates in zero-token deterministic rule mode.
type AdvisorCfg struct {
	Enabled    bool   `yaml:"enabled" json:"enabled"`
	Endpoint   string `yaml:"endpoint,omitempty" json:"endpoint,omitempty"`
	Model      string `yaml:"model,omitempty" json:"model,omitempty"`
	APIKeyEnv  string `yaml:"api_key_env,omitempty" json:"api_key_env,omitempty"`
	TimeoutSec int    `yaml:"timeout_sec,omitempty" json:"timeout_sec,omitempty"`
}

// DispatchCfg configures Phase 0 notification targets.
type DispatchCfg struct {
	FeishuWebhookURL    string `yaml:"feishu_webhook_url,omitempty" json:"feishu_webhook_url,omitempty"`
	FeishuWebhookEnv    string `yaml:"feishu_webhook_env,omitempty" json:"feishu_webhook_env,omitempty"`
	PlannotatorDir      string `yaml:"plannotator_dir,omitempty" json:"plannotator_dir,omitempty"`
	PlannotatorEndpoint string `yaml:"plannotator_endpoint,omitempty" json:"plannotator_endpoint,omitempty"`
}

// WatchdogCfg configures outbound Dead Man's Snitch heartbeats from the Hub.
type WatchdogCfg struct {
	SnitchURL   string `yaml:"snitch_url,omitempty" json:"snitch_url,omitempty"`
	IntervalSec int    `yaml:"interval_sec,omitempty" json:"interval_sec,omitempty"`
}

// LoadConfig reads, defaults, and validates an AegisConfig YAML file.
// Factory default AutonomyCeiling is strictly L1 (read-only triage + HUMAN_TICKET).
func LoadConfig(path string) (AegisConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return AegisConfig{}, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg AegisConfig
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return AegisConfig{}, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return AegisConfig{}, fmt.Errorf("validate config %s: %w", path, err)
	}
	return cfg, nil
}

// ApplyDefaults populates safe factory defaults without weakening autonomy limits.
func (c *AegisConfig) ApplyDefaults() {
	if c.HubID == "" {
		c.HubID = "hub-primary"
	}
	if c.ListenAddr == "" {
		c.ListenAddr = "127.0.0.1:8787"
	}
	if c.DBPath == "" {
		c.DBPath = "./aegisfleet.db"
	}
	if c.PolicyPath == "" {
		c.PolicyPath = "./policies/baseline.cedar"
	}
	if c.AutonomyCeiling == "" {
		c.AutonomyCeiling = AutonomyL1
	}
	if c.PollIntervalSec <= 0 {
		c.PollIntervalSec = 60
	}
	if c.Advisor.TimeoutSec <= 0 {
		c.Advisor.TimeoutSec = 30
	}
	if c.Watchdog.IntervalSec <= 0 {
		c.Watchdog.IntervalSec = 60
	}
	if strings.TrimSpace(c.Remediation.RunbooksDir) == "" {
		c.Remediation.RunbooksDir = "./runbooks"
	}
	for i := range c.Hosts {
		if c.Hosts[i].DiskWarnPercent <= 0 {
			c.Hosts[i].DiskWarnPercent = 90
		}
		if c.Hosts[i].OS == "" {
			c.Hosts[i].OS = "linux"
		}
		if c.Hosts[i].Windows != nil {
			c.Hosts[i].Windows.applyDefaults()
		}
	}
}

func (w *WindowsHostCfg) applyDefaults() {
	if w.Shell == "" {
		w.Shell = "powershell"
	}
	if len(w.DiskDrives) == 0 {
		w.DiskDrives = []string{"C"}
	}
	for i := range w.Services {
		if w.Services[i].ExpectedStartType == "" {
			w.Services[i].ExpectedStartType = "auto"
		}
	}
	if w.EventLog != nil {
		if w.EventLog.LookbackMinutes == 0 {
			w.EventLog.LookbackMinutes = 60
		}
		if len(w.EventLog.PlannedIDs) == 0 {
			w.EventLog.PlannedIDs = []int{1074}
		}
		if len(w.EventLog.UnexpectedIDs) == 0 {
			w.EventLog.UnexpectedIDs = []int{41, 6008}
		}
		if len(w.EventLog.NICResetIDs) == 0 {
			w.EventLog.NICResetIDs = []int{4266}
		}
	}
	if w.WSL != nil {
		if w.WSL.MaxMemoryGiB == 0 {
			w.WSL.MaxMemoryGiB = 48
		}
	}
}

// Validate enforces structural invariants on configuration.
func (c AegisConfig) Validate() error {
	if !c.AutonomyCeiling.Valid() {
		return fmt.Errorf("invalid autonomy_ceiling %q", c.AutonomyCeiling)
	}
	if c.PollIntervalSec < 5 {
		return fmt.Errorf("poll_interval_sec %d must be >= 5", c.PollIntervalSec)
	}
	for _, h := range c.Hosts {
		if err := h.Validate(); err != nil {
			return err
		}
	}
	for _, k := range c.Clusters {
		if k.Name == "" {
			return fmt.Errorf("cluster target requires non-empty name")
		}
	}
	if raw := strings.TrimSpace(c.ConsoleBaseURL); raw != "" {
		parsed, err := url.Parse(raw)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" ||
			parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" ||
			strings.ContainsAny(raw, "?#") {
			return fmt.Errorf("invalid console_base_url (must be http/https origin/path URL without credentials, query, or fragment)")
		}
	}
	for i, al := range c.Remediation.Allowlists {
		if strings.TrimSpace(al.TargetRef) == "" || strings.TrimSpace(al.RunbookID) == "" || strings.TrimSpace(al.RunbookVersion) == "" {
			return fmt.Errorf("remediation.allowlists[%d] requires target_ref, runbook_id, and runbook_version", i)
		}
		switch al.MaxAutonomy {
		case AutonomyL1, AutonomyL2, AutonomyL3:
		default:
			return fmt.Errorf("remediation.allowlists[%d]: invalid max_autonomy %q (allowed: L1, L2, L3)", i, al.MaxAutonomy)
		}
	}
	return nil
}

// Validate checks structural invariants on a single host target configuration.
func (h HostTargetCfg) Validate() error {
	if h.Name == "" || h.SSHHost == "" {
		return fmt.Errorf("host target requires non-empty name and ssh_host")
	}
	switch h.OS {
	case "", "linux", "darwin", "windows-wsl2", "windows":
	default:
		return fmt.Errorf("host %q: invalid os %q (allowed: linux, darwin, windows-wsl2, windows)", h.Name, h.OS)
	}
	if h.SSHPort < 0 || h.SSHPort > 65535 {
		return fmt.Errorf("host %q: invalid ssh_port %d (must be 0 or 1..65535)", h.Name, h.SSHPort)
	}
	for _, port := range h.TunnelPorts {
		if port < 1 || port > 65535 {
			return fmt.Errorf("host %q: invalid tunnel_ports entry %d (must be 1..65535)", h.Name, port)
		}
	}
	if h.Windows != nil {
		if err := h.Windows.validate(h.Name); err != nil {
			return err
		}
	}
	return nil
}

// ValidWindowsValue reports whether value is a safe Windows identifier or
// wildcard pattern (when pattern is true) for use in PowerShell probe configs.
// Values must be non-empty, valid UTF-8 without leading or trailing whitespace,
// at most 256 bytes, and contain only letters, digits, or " ._@-" (plus '*' and
// '?' when pattern is true).
func ValidWindowsValue(value string, pattern bool) bool {
	if value == "" || strings.TrimSpace(value) != value || len(value) > 256 || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsLetter(r) || unicode.IsNumber(r) || strings.ContainsRune(" ._@-", r) {
			continue
		}
		if pattern && (r == '*' || r == '?') {
			continue
		}
		return false
	}
	return true
}

func (w *WindowsHostCfg) validate(hostName string) error {
	switch w.Shell {
	case "", "powershell", "pwsh":
	default:
		return fmt.Errorf("host %q: invalid windows.shell %q (allowed: powershell, pwsh)", hostName, w.Shell)
	}
	for _, drive := range w.DiskDrives {
		if len(drive) != 1 || drive[0] < 'A' || drive[0] > 'Z' {
			return fmt.Errorf("host %q: invalid windows.disk_drives entry %q (must be single uppercase ASCII letter A-Z)", hostName, drive)
		}
	}
	for i, svc := range w.Services {
		if strings.TrimSpace(svc.Name) == "" {
			return fmt.Errorf("host %q: windows.services[%d] requires non-empty name", hostName, i)
		}
		if !ValidWindowsValue(svc.Name, false) {
			return fmt.Errorf("host %q: invalid windows.services[%d].name %q", hostName, i, svc.Name)
		}
		switch svc.ExpectedStartType {
		case "", "auto", "manual", "disabled":
		default:
			return fmt.Errorf("host %q: windows.services[%d] (%q): invalid expected_start_type %q (allowed: auto, manual, disabled)", hostName, i, svc.Name, svc.ExpectedStartType)
		}
	}
	if w.UpdatePolicy != nil {
		if w.UpdatePolicy.ExpectedAUOptions < 0 || w.UpdatePolicy.ExpectedAUOptions > 5 {
			return fmt.Errorf("host %q: invalid windows.update_policy.expected_au_options %d (must be 0 or 1..5)", hostName, w.UpdatePolicy.ExpectedAUOptions)
		}
	}
	if w.Proxy != nil {
		if w.Proxy.ProcessName != "" && !ValidWindowsValue(w.Proxy.ProcessName, false) {
			return fmt.Errorf("host %q: invalid windows.proxy.process_name %q", hostName, w.Proxy.ProcessName)
		}
		if w.Proxy.ServiceName != "" && !ValidWindowsValue(w.Proxy.ServiceName, false) {
			return fmt.Errorf("host %q: invalid windows.proxy.service_name %q", hostName, w.Proxy.ServiceName)
		}
		if w.Proxy.TUNInterfaceHint != "" && !ValidWindowsValue(w.Proxy.TUNInterfaceHint, true) {
			return fmt.Errorf("host %q: invalid windows.proxy.tun_interface_hint %q", hostName, w.Proxy.TUNInterfaceHint)
		}
		for _, port := range w.Proxy.ListenPorts {
			if port < 1 || port > 65535 {
				return fmt.Errorf("host %q: invalid windows.proxy.listen_ports entry %d (must be 1..65535)", hostName, port)
			}
		}
	}
	if w.NICPower != nil {
		if w.NICPower.AdapterPattern != "" && !ValidWindowsValue(w.NICPower.AdapterPattern, true) {
			return fmt.Errorf("host %q: invalid windows.nic_power.adapter_pattern %q", hostName, w.NICPower.AdapterPattern)
		}
		if w.NICPower.RequirePnPCapabilities != nil && *w.NICPower.RequirePnPCapabilities < 0 {
			return fmt.Errorf("host %q: invalid windows.nic_power.require_pnp_capabilities %d (must be >= 0)", hostName, *w.NICPower.RequirePnPCapabilities)
		}
		if w.NICPower.ExpectedMinLinkMbps < 0 {
			return fmt.Errorf("host %q: invalid windows.nic_power.expected_min_link_mbps %d (must be >= 0)", hostName, w.NICPower.ExpectedMinLinkMbps)
		}
	}
	if w.EventLog != nil {
		if w.EventLog.LookbackMinutes < 5 || w.EventLog.LookbackMinutes > 1440 {
			return fmt.Errorf("host %q: invalid windows.event_log.lookback_minutes %d (must be 5..1440)", hostName, w.EventLog.LookbackMinutes)
		}
		for _, id := range w.EventLog.PlannedIDs {
			if id <= 0 {
				return fmt.Errorf("host %q: invalid windows.event_log.planned_ids entry %d (must be > 0)", hostName, id)
			}
		}
		for _, id := range w.EventLog.UnexpectedIDs {
			if id <= 0 {
				return fmt.Errorf("host %q: invalid windows.event_log.unexpected_ids entry %d (must be > 0)", hostName, id)
			}
		}
		for _, id := range w.EventLog.NICResetIDs {
			if id <= 0 {
				return fmt.Errorf("host %q: invalid windows.event_log.nic_reset_ids entry %d (must be > 0)", hostName, id)
			}
		}
	}
	if w.WSL != nil {
		if math.IsNaN(w.WSL.MaxMemoryGiB) || math.IsInf(w.WSL.MaxMemoryGiB, 0) || w.WSL.MaxMemoryGiB <= 0 {
			return fmt.Errorf("host %q: invalid windows.wsl.max_memory_gib %v (must be > 0)", hostName, w.WSL.MaxMemoryGiB)
		}
		for i, distro := range w.WSL.Distros {
			if strings.TrimSpace(distro) == "" {
				return fmt.Errorf("host %q: windows.wsl.distros[%d] must be non-empty", hostName, i)
			}
			if !ValidWindowsValue(distro, false) {
				return fmt.Errorf("host %q: invalid windows.wsl.distros[%d] %q", hostName, i, distro)
			}
		}
	}
	return nil
}

// PollInterval returns the configured polling cadence as a time.Duration.
func (c AegisConfig) PollInterval() time.Duration {
	if c.PollIntervalSec <= 0 {
		return 60 * time.Second
	}
	return time.Duration(c.PollIntervalSec) * time.Second
}
