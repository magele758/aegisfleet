package domain

import (
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// AegisConfig is the top-level YAML configuration for `aegisfleet serve` and CLI commands.
type AegisConfig struct {
	HubID           string           `yaml:"hub_id" json:"hub_id"`
	ListenAddr      string           `yaml:"listen_addr" json:"listen_addr"`
	DBPath          string           `yaml:"db_path" json:"db_path"`
	PolicyPath      string           `yaml:"policy_path" json:"policy_path"`
	AutonomyCeiling AutonomyLevel    `yaml:"autonomy_ceiling" json:"autonomy_ceiling"`
	PollIntervalSec int              `yaml:"poll_interval_sec" json:"poll_interval_sec"`
	WebhookToken    string           `yaml:"webhook_token" json:"webhook_token"`
	Hosts           []HostTargetCfg  `yaml:"hosts" json:"hosts"`
	Clusters        []K8sTargetCfg   `yaml:"clusters" json:"clusters"`
	Advisor         AdvisorCfg       `yaml:"advisor" json:"advisor"`
	Dispatch        DispatchCfg      `yaml:"dispatch" json:"dispatch"`
	Watchdog        WatchdogCfg      `yaml:"watchdog" json:"watchdog"`
}

// HostTargetCfg describes a managed Tailscale/SSH host target.
type HostTargetCfg struct {
	Name            string   `yaml:"name" json:"name"`
	SSHHost         string   `yaml:"ssh_host" json:"ssh_host"`
	Role            string   `yaml:"role" json:"role"` // control-plane-hub | tailscale-linux-nodes | tailscale-mac-nodes | tailscale-win-gpu-nodes | cloud-vps-gpu-nodes
	OS              string   `yaml:"os" json:"os"`     // linux | darwin | windows-wsl2
	HasGPU          bool     `yaml:"has_gpu" json:"has_gpu"`
	SystemdUnits    []string `yaml:"systemd_units,omitempty" json:"systemd_units,omitempty"`
	DockerNames     []string `yaml:"docker_names,omitempty" json:"docker_names,omitempty"`
	TunnelPorts     []int    `yaml:"tunnel_ports,omitempty" json:"tunnel_ports,omitempty"`
	LaunchdLabels   []string `yaml:"launchd_labels,omitempty" json:"launchd_labels,omitempty"`
	DiskWarnPercent float64  `yaml:"disk_warn_percent,omitempty" json:"disk_warn_percent,omitempty"`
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
	for i := range c.Hosts {
		if c.Hosts[i].DiskWarnPercent <= 0 {
			c.Hosts[i].DiskWarnPercent = 90
		}
		if c.Hosts[i].OS == "" {
			c.Hosts[i].OS = "linux"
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
		if h.Name == "" || h.SSHHost == "" {
			return fmt.Errorf("host target requires non-empty name and ssh_host")
		}
	}
	for _, k := range c.Clusters {
		if k.Name == "" {
			return fmt.Errorf("cluster target requires non-empty name")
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
