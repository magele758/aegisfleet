package domain

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestValidTransitionInvariants(t *testing.T) {
	// ROLLED_BACK must be strictly terminal (no edge to ESCALATED).
	if ValidTransition(StateRolledBack, StateEscalated) {
		t.Fatalf("ROLLED_BACK must not transition to ESCALATED")
	}
	if !StateRolledBack.IsTerminal() || !StateResolved.IsTerminal() || !StateEscalated.IsTerminal() {
		t.Fatalf("expected RESOLVED, ESCALATED, ROLLED_BACK to be terminal")
	}

	// RESOLVED cannot be reached directly from PROPOSED or AWAITING_APPROVAL (must pass VERIFYING).
	if ValidTransition(StateProposed, StateResolved) {
		t.Fatalf("PROPOSED must pass VERIFYING before RESOLVED")
	}
	if ValidTransition(StateAwaitingApproval, StateResolved) {
		t.Fatalf("AWAITING_APPROVAL must pass VERIFYING before RESOLVED")
	}
	if !ValidTransition(StateProposed, StateVerifying) || !ValidTransition(StateVerifying, StateResolved) {
		t.Fatalf("PROPOSED -> VERIFYING -> RESOLVED must be allowed")
	}

	// CODING_AGENT_PR returns to AWAITING_APPROVAL from EXECUTING.
	if !ValidTransition(StateExecuting, StateAwaitingApproval) {
		t.Fatalf("EXECUTING -> AWAITING_APPROVAL must be allowed for CODING_AGENT_PR")
	}
}

func TestClosedCatalogAndLeaseKey(t *testing.T) {
	if ActionKind("DeletePodOnce").InClosedCatalog() {
		t.Fatalf("DeletePodOnce must not exist in closed catalog")
	}
	if !ActionEvictPodOnce.InClosedCatalog() || !ActionScaleWorkload.InClosedCatalog() {
		t.Fatalf("EvictPodOnce and ScaleWorkload must be in closed catalog")
	}
	if !RollbackRolloutUndo.InClosedCatalog() || !RollbackStopContainer.InClosedCatalog() {
		t.Fatalf("RolloutUndo and StopAllowlistedContainer must be in rollback catalog")
	}
	key, err := LeaseKey(PlaneHost, "linux-node-a")
	if err != nil || key != "host:linux-node-a" {
		t.Fatalf("unexpected lease key: %q err=%v", key, err)
	}
	if _, err := LeaseKey(Plane("tailscale-host"), "linux-node-a"); err == nil {
		t.Fatalf("non-canonical plane 'tailscale-host' must be rejected")
	}
}

func TestRuntimeDefaultsMatchContract(t *testing.T) {
	d := DefaultRuntimeDefaults()
	if d.MaxInvestigationSteps != 10 || d.MaxInvestigationInputToks != 80000 || d.MaxInvestigationOutputToks != 4000 {
		t.Fatalf("unexpected investigation budget: %+v", d)
	}
	if d.GlobalMaxConcurrentWrites != 1 || d.ThrottleMinRequests != 5 || d.ThrottleK != 2.0 {
		t.Fatalf("unexpected concurrency/throttle defaults: %+v", d)
	}
}

func intPtr(v int) *int { return &v }

func writeTempConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}
	return path
}

func baseValidConfig(host HostTargetCfg) AegisConfig {
	return AegisConfig{
		AutonomyCeiling: AutonomyL1,
		PollIntervalSec: 60,
		Hosts:           []HostTargetCfg{host},
	}
}

func TestHostConfigApplyDefaults(t *testing.T) {
	cfg := AegisConfig{
		Hosts: []HostTargetCfg{
			{
				Name:    "legacy-default-os",
				SSHHost: "100.64.0.1",
			},
			{
				Name:    "win-nil-block",
				SSHHost: "100.64.0.2",
				OS:      "windows",
			},
			{
				Name:    "win-empty-subconfigs",
				SSHHost: "100.64.0.3",
				OS:      "windows",
				Windows: &WindowsHostCfg{},
			},
			{
				Name:    "win-all-defaults",
				SSHHost: "100.64.0.4",
				OS:      "windows",
				Windows: &WindowsHostCfg{
					Services: []WinServiceCfg{
						{Name: "sshd", Critical: true},
						{Name: "wuauserv", ExpectedStartType: "manual"},
					},
					EventLog: &WinEventLogCfg{},
					WSL:      &WinWSLCfg{Distros: []string{"Ubuntu-24.04"}},
				},
			},
			{
				Name:    "win-explicit-values",
				SSHHost: "100.64.0.5",
				OS:      "windows",
				Windows: &WindowsHostCfg{
					Shell:      "pwsh",
					DiskDrives: []string{"C", "D"},
					Services:   []WinServiceCfg{{Name: "Tailscale", ExpectedStartType: "disabled"}},
					EventLog: &WinEventLogCfg{
						LookbackMinutes: 180,
						PlannedIDs:      []int{1074, 1076},
						UnexpectedIDs:   []int{41},
						NICResetIDs:     []int{4266, 27},
					},
					WSL: &WinWSLCfg{Distros: []string{"Ubuntu"}, MaxMemoryGiB: 32.5},
				},
			},
		},
	}

	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected defaulted config to validate, got: %v", err)
	}

	// Host 0: empty OS defaults to linux, Windows stays nil.
	if cfg.Hosts[0].OS != "linux" {
		t.Fatalf("expected empty OS to default to linux, got %q", cfg.Hosts[0].OS)
	}
	if cfg.Hosts[0].Windows != nil {
		t.Fatalf("expected nil Windows to remain nil for linux host")
	}

	// Host 1: os=windows with nil Windows MUST NOT allocate Windows.
	if cfg.Hosts[1].Windows != nil {
		t.Fatalf("ApplyDefaults must NOT allocate Windows when nil")
	}

	// Host 2: non-nil Windows populates Shell & DiskDrives without allocating nil sub-configs.
	w2 := cfg.Hosts[2].Windows
	if w2.Shell != "powershell" {
		t.Fatalf("expected default shell powershell, got %q", w2.Shell)
	}
	if !reflect.DeepEqual(w2.DiskDrives, []string{"C"}) {
		t.Fatalf("expected default DiskDrives [C], got %v", w2.DiskDrives)
	}
	if w2.UpdatePolicy != nil || w2.Proxy != nil || w2.NICPower != nil || w2.EventLog != nil || w2.WSL != nil {
		t.Fatalf("ApplyDefaults must NOT allocate nil sub-configs inside Windows: %+v", w2)
	}

	// Host 3: service ExpectedStartType, EventLog defaults, WSL MaxMemoryGiB default.
	w3 := cfg.Hosts[3].Windows
	if w3.Services[0].ExpectedStartType != "auto" || w3.Services[1].ExpectedStartType != "manual" {
		t.Fatalf("unexpected service start types: %+v", w3.Services)
	}
	if w3.EventLog.LookbackMinutes != 60 {
		t.Fatalf("expected default LookbackMinutes 60, got %d", w3.EventLog.LookbackMinutes)
	}
	if !reflect.DeepEqual(w3.EventLog.PlannedIDs, []int{1074}) {
		t.Fatalf("unexpected PlannedIDs: %v", w3.EventLog.PlannedIDs)
	}
	if !reflect.DeepEqual(w3.EventLog.UnexpectedIDs, []int{41, 6008}) {
		t.Fatalf("unexpected UnexpectedIDs: %v", w3.EventLog.UnexpectedIDs)
	}
	if !reflect.DeepEqual(w3.EventLog.NICResetIDs, []int{4266}) {
		t.Fatalf("unexpected NICResetIDs: %v", w3.EventLog.NICResetIDs)
	}
	if w3.WSL.MaxMemoryGiB != 48 {
		t.Fatalf("expected default WSL MaxMemoryGiB 48, got %v", w3.WSL.MaxMemoryGiB)
	}

	// Host 4: explicit values preserved.
	w4 := cfg.Hosts[4].Windows
	if w4.Shell != "pwsh" || !reflect.DeepEqual(w4.DiskDrives, []string{"C", "D"}) {
		t.Fatalf("explicit shell/disk_drives overwritten: %+v", w4)
	}
	if w4.Services[0].ExpectedStartType != "disabled" {
		t.Fatalf("explicit expected_start_type overwritten: %+v", w4.Services[0])
	}
	if w4.EventLog.LookbackMinutes != 180 || !reflect.DeepEqual(w4.EventLog.PlannedIDs, []int{1074, 1076}) ||
		!reflect.DeepEqual(w4.EventLog.UnexpectedIDs, []int{41}) || !reflect.DeepEqual(w4.EventLog.NICResetIDs, []int{4266, 27}) {
		t.Fatalf("explicit event_log values overwritten: %+v", w4.EventLog)
	}
	if w4.WSL.MaxMemoryGiB != 32.5 {
		t.Fatalf("explicit wsl.max_memory_gib overwritten: %v", w4.WSL.MaxMemoryGiB)
	}

	// Idempotence check.
	before, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal before second ApplyDefaults: %v", err)
	}
	cfg.ApplyDefaults()
	after, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal after second ApplyDefaults: %v", err)
	}
	if string(before) != string(after) {
		t.Fatalf("ApplyDefaults is not idempotent:\nbefore=%s\nafter=%s", before, after)
	}
}

func TestWindowsConfigRoundTrip(t *testing.T) {
	yamlDoc := `
hub_id: hub-primary
autonomy_ceiling: L1
poll_interval_sec: 60
clusters: []
hosts:
  - name: win4090
    ssh_host: admin@win4090
    tailscale_node: win4090.tailnet.ts.net
    ssh_port: 2222
    role: tailscale-win-gpu-nodes
    os: windows
    has_gpu: true
    tunnel_ports:
      - 8443
    disk_warn_percent: 85
    windows:
      shell: pwsh
      disk_drives:
        - C
        - D
      services:
        - name: sshd
          expected_start_type: auto
          critical: true
        - name: Tailscale
          critical: true
        - name: DiagTrack
          expected_start_type: disabled
      update_policy:
        expected_au_options: 2
        require_no_auto_reboot_logged_on: true
        check_reboot_pending: true
        check_orchestrator_reboot_task: true
      proxy:
        process_name: mihomo.exe
        service_name: mihomo
        listen_ports:
          - 7890
          - 7891
        require_session0: true
        tun_interface_hint: Meta
      nic_power:
        adapter_pattern: Realtek*
        require_pnp_capabilities: 0x18
        forbid_eee: true
        expected_min_link_mbps: 1000
      event_log:
        lookback_minutes: 120
        planned_ids:
          - 1074
        unexpected_ids:
          - 41
          - 6008
        nic_reset_ids:
          - 4266
      wsl:
        distros:
          - Ubuntu-24.04
        max_memory_gib: 48
  - name: win-pnp-zero
    ssh_host: win-pnp-zero
    os: windows
    windows:
      nic_power:
        adapter_pattern: Ethernet
        require_pnp_capabilities: 0
`
	path := writeTempConfig(t, yamlDoc)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig valid windows config failed: %v", err)
	}
	if len(cfg.Hosts) != 2 {
		t.Fatalf("expected 2 hosts, got %d", len(cfg.Hosts))
	}

	h := cfg.Hosts[0]
	if h.TailscaleNode != "win4090.tailnet.ts.net" || h.SSHPort != 2222 || h.OS != "windows" {
		t.Fatalf("unexpected host fields: %+v", h)
	}
	if h.Windows == nil {
		t.Fatalf("expected non-nil Windows config")
	}
	if h.Windows.Shell != "pwsh" || !reflect.DeepEqual(h.Windows.DiskDrives, []string{"C", "D"}) {
		t.Fatalf("unexpected Windows shell/drives: %+v", h.Windows)
	}
	if len(h.Windows.Services) != 3 || h.Windows.Services[1].ExpectedStartType != "auto" {
		t.Fatalf("unexpected Windows services: %+v", h.Windows.Services)
	}
	if h.Windows.UpdatePolicy == nil || h.Windows.UpdatePolicy.ExpectedAUOptions != 2 ||
		!h.Windows.UpdatePolicy.RequireNoAutoRebootLoggedOn || !h.Windows.UpdatePolicy.CheckRebootPending ||
		!h.Windows.UpdatePolicy.CheckOrchestratorRebootTask {
		t.Fatalf("unexpected Windows update_policy: %+v", h.Windows.UpdatePolicy)
	}
	if h.Windows.Proxy == nil || h.Windows.Proxy.ProcessName != "mihomo.exe" || h.Windows.Proxy.ServiceName != "mihomo" ||
		!reflect.DeepEqual(h.Windows.Proxy.ListenPorts, []int{7890, 7891}) || !h.Windows.Proxy.RequireSession0 ||
		h.Windows.Proxy.TUNInterfaceHint != "Meta" {
		t.Fatalf("unexpected Windows proxy: %+v", h.Windows.Proxy)
	}
	if h.Windows.NICPower == nil || h.Windows.NICPower.AdapterPattern != "Realtek*" ||
		h.Windows.NICPower.RequirePnPCapabilities == nil || *h.Windows.NICPower.RequirePnPCapabilities != 24 ||
		!h.Windows.NICPower.ForbidEEE || h.Windows.NICPower.ExpectedMinLinkMbps != 1000 {
		t.Fatalf("unexpected Windows nic_power: %+v", h.Windows.NICPower)
	}
	if h.Windows.EventLog == nil || h.Windows.EventLog.LookbackMinutes != 120 {
		t.Fatalf("unexpected Windows event_log: %+v", h.Windows.EventLog)
	}
	if h.Windows.WSL == nil || !reflect.DeepEqual(h.Windows.WSL.Distros, []string{"Ubuntu-24.04"}) || h.Windows.WSL.MaxMemoryGiB != 48 {
		t.Fatalf("unexpected Windows wsl: %+v", h.Windows.WSL)
	}

	// Verify explicit 0 for *int pointer survives distinct from nil.
	hZero := cfg.Hosts[1]
	if hZero.Windows == nil || hZero.Windows.NICPower == nil || hZero.Windows.NICPower.RequirePnPCapabilities == nil ||
		*hZero.Windows.NICPower.RequirePnPCapabilities != 0 {
		t.Fatalf("expected non-nil RequirePnPCapabilities=0, got %+v", hZero.Windows)
	}

	// YAML round-trip.
	encodedYAML, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("yaml.Marshal failed: %v", err)
	}
	var decodedYAML AegisConfig
	if err := yaml.Unmarshal(encodedYAML, &decodedYAML); err != nil {
		t.Fatalf("yaml.Unmarshal failed: %v", err)
	}
	decodedYAML.ApplyDefaults()
	if err := decodedYAML.Validate(); err != nil {
		t.Fatalf("decoded YAML failed Validate: %v", err)
	}
	if !reflect.DeepEqual(cfg.Hosts, decodedYAML.Hosts) {
		t.Fatalf("YAML round-trip Hosts mismatch:\nencoded=\n%s\nwant0=%+v\ngot0=%+v\nwant1=%+v\ngot1=%+v",
			encodedYAML, cfg.Hosts[0].Windows, decodedYAML.Hosts[0].Windows, cfg.Hosts[1].Windows.NICPower, decodedYAML.Hosts[1].Windows.NICPower)
	}
	if !reflect.DeepEqual(cfg, decodedYAML) {
		t.Fatalf("YAML round-trip mismatch:\nencoded=\n%s\nwant=%#v\ngot=%#v", encodedYAML, cfg, decodedYAML)
	}

	// JSON round-trip.
	encodedJSON, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	var decodedJSON AegisConfig
	if err := json.Unmarshal(encodedJSON, &decodedJSON); err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}
	if err := decodedJSON.Validate(); err != nil {
		t.Fatalf("decoded JSON failed Validate: %v", err)
	}
	if !reflect.DeepEqual(cfg, decodedJSON) {
		t.Fatalf("JSON round-trip mismatch:\nwant=%+v\ngot=%+v", cfg, decodedJSON)
	}
}

func TestValidWindowsValue(t *testing.T) {
	cases := []struct {
		name    string
		value   string
		pattern bool
		want    bool
	}{
		{"plain identifier", "sshd", false, true},
		{"dots hyphens underscores at space", "mihomo_1.exe @svc-0", false, true},
		{"unicode letters", "以太网", false, true},
		{"exact 256 ASCII bytes", strings.Repeat("a", 256), false, true},
		{"257 ASCII bytes rejected", strings.Repeat("a", 257), false, false},
		{"255 UTF-8 bytes allowed", strings.Repeat("网", 85), false, true},
		{"258 UTF-8 bytes rejected", strings.Repeat("网", 86), false, false},
		{"wildcard star allowed in pattern", "Realtek*", true, true},
		{"wildcard question allowed in pattern", "eth?", true, true},
		{"wildcard star rejected when not pattern", "Realtek*", false, false},
		{"wildcard question rejected when not pattern", "eth?", false, false},
		{"empty rejected", "", false, false},
		{"empty pattern rejected", "", true, false},
		{"whitespace only rejected", "   ", true, false},
		{"leading space rejected", " sshd", false, false},
		{"trailing space rejected", "sshd ", false, false},
		{"pipe rejected in pattern", "Realtek|Intel", true, false},
		{"single quote rejected", "sshd'x", true, false},
		{"double quote rejected", `sshd"x`, true, false},
		{"semicolon rejected", "sshd;id", true, false},
		{"dollar rejected", "$env:PATH", true, false},
		{"backtick rejected", "Realtek`n*", true, false},
		{"newline rejected", "a\nb", true, false},
		{"carriage return rejected", "a\rb", true, false},
		{"tab rejected", "a\tb", true, false},
		{"nul rejected", "a\x00b", true, false},
		{"invalid utf8 rejected", string([]byte{'a', 0xff, 'b'}), true, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidWindowsValue(tc.value, tc.pattern); got != tc.want {
				t.Fatalf("ValidWindowsValue(%q, %v) = %v, want %v", tc.value, tc.pattern, got, tc.want)
			}
		})
	}
}

func TestHostConfigValidation(t *testing.T) {
	validCases := []struct {
		name string
		host HostTargetCfg
	}{
		{
			name: "empty OS allowed directly in Validate",
			host: HostTargetCfg{Name: "h1", SSHHost: "h1"},
		},
		{
			name: "linux with valid ports",
			host: HostTargetCfg{Name: "h1", SSHHost: "h1", OS: "linux", SSHPort: 22, TunnelPorts: []int{1, 8443, 65535}},
		},
		{
			name: "darwin",
			host: HostTargetCfg{Name: "mac", SSHHost: "mac", OS: "darwin", SSHPort: 0},
		},
		{
			name: "windows-wsl2",
			host: HostTargetCfg{Name: "wsl", SSHHost: "wsl", OS: "windows-wsl2", SSHPort: 65535},
		},
		{
			name: "windows boundary values",
			host: HostTargetCfg{
				Name:    "win",
				SSHHost: "win",
				OS:      "windows",
				Windows: &WindowsHostCfg{
					Shell:        "powershell",
					DiskDrives:   []string{"A", "C", "Z"},
					Services:     []WinServiceCfg{{Name: "sshd", ExpectedStartType: "auto"}, {Name: "svc2", ExpectedStartType: "manual"}, {Name: "svc3", ExpectedStartType: "disabled"}},
					UpdatePolicy: &WinUpdatePolicyCfg{ExpectedAUOptions: 0},
					Proxy:        &WinProxyCfg{ListenPorts: []int{1, 7890, 65535}},
					NICPower:     &WinNICPowerCfg{RequirePnPCapabilities: intPtr(0), ExpectedMinLinkMbps: 0},
					EventLog:     &WinEventLogCfg{LookbackMinutes: 5, PlannedIDs: []int{1074}, UnexpectedIDs: []int{41}, NICResetIDs: []int{4266}},
					WSL:          &WinWSLCfg{MaxMemoryGiB: 0.5},
				},
			},
		},
		{
			name: "windows upper boundary values",
			host: HostTargetCfg{
				Name:    "win",
				SSHHost: "win",
				OS:      "windows",
				Windows: &WindowsHostCfg{
					Shell:        "pwsh",
					Services:     []WinServiceCfg{{Name: strings.Repeat("a", 256)}},
					UpdatePolicy: &WinUpdatePolicyCfg{ExpectedAUOptions: 5},
					Proxy: &WinProxyCfg{
						ProcessName:      "mihomo.exe",
						ServiceName:      "mihomo_svc@01",
						TUNInterfaceHint: "Example TUN*?",
					},
					NICPower: &WinNICPowerCfg{
						AdapterPattern:         "Realtek Gaming*?",
						RequirePnPCapabilities: nil,
						ExpectedMinLinkMbps:    10000,
					},
					EventLog: &WinEventLogCfg{LookbackMinutes: 1440},
					WSL:      &WinWSLCfg{Distros: []string{"Ubuntu-24.04", "以太网"}, MaxMemoryGiB: 48},
				},
			},
		},
	}

	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			cfg := baseValidConfig(tc.host)
			if err := cfg.Validate(); err != nil {
				t.Fatalf("expected valid config, got error: %v", err)
			}
		})
	}

	invalidCases := []struct {
		name    string
		host    HostTargetCfg
		wantSub string
	}{
		{
			name:    "invalid OS",
			host:    HostTargetCfg{Name: "h1", SSHHost: "h1", OS: "freebsd"},
			wantSub: "invalid os",
		},
		{
			name:    "invalid OS case-sensitive",
			host:    HostTargetCfg{Name: "h1", SSHHost: "h1", OS: "Windows"},
			wantSub: "invalid os",
		},
		{
			name:    "negative SSHPort",
			host:    HostTargetCfg{Name: "h1", SSHHost: "h1", OS: "linux", SSHPort: -1},
			wantSub: "ssh_port",
		},
		{
			name:    "overflow SSHPort",
			host:    HostTargetCfg{Name: "h1", SSHHost: "h1", OS: "linux", SSHPort: 65536},
			wantSub: "ssh_port",
		},
		{
			name:    "zero TunnelPort",
			host:    HostTargetCfg{Name: "h1", SSHHost: "h1", OS: "linux", TunnelPorts: []int{0}},
			wantSub: "tunnel_ports",
		},
		{
			name:    "overflow TunnelPort",
			host:    HostTargetCfg{Name: "h1", SSHHost: "h1", OS: "linux", TunnelPorts: []int{443, 65536}},
			wantSub: "tunnel_ports",
		},
		{
			name:    "invalid Shell cmd",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{Shell: "cmd"}},
			wantSub: "windows.shell",
		},
		{
			name:    "invalid Shell bash",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{Shell: "bash"}},
			wantSub: "windows.shell",
		},
		{
			name:    "lowercase DiskDrive",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{DiskDrives: []string{"c"}}},
			wantSub: "disk_drives",
		},
		{
			name:    "colon DiskDrive",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{DiskDrives: []string{"C:"}}},
			wantSub: "disk_drives",
		},
		{
			name:    "empty DiskDrive",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{DiskDrives: []string{""}}},
			wantSub: "disk_drives",
		},
		{
			name:    "digit DiskDrive",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{DiskDrives: []string{"1"}}},
			wantSub: "disk_drives",
		},
		{
			name:    "empty Service Name",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{Services: []WinServiceCfg{{Name: "  "}}}},
			wantSub: "windows.services[0]",
		},
		{
			name:    "invalid Service ExpectedStartType",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{Services: []WinServiceCfg{{Name: "sshd", ExpectedStartType: "delayed"}}}},
			wantSub: "expected_start_type",
		},
		{
			name:    "negative ExpectedAUOptions",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{UpdatePolicy: &WinUpdatePolicyCfg{ExpectedAUOptions: -1}}},
			wantSub: "expected_au_options",
		},
		{
			name:    "too large ExpectedAUOptions",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{UpdatePolicy: &WinUpdatePolicyCfg{ExpectedAUOptions: 6}}},
			wantSub: "expected_au_options",
		},
		{
			name:    "zero proxy ListenPort",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{Proxy: &WinProxyCfg{ListenPorts: []int{0}}}},
			wantSub: "listen_ports",
		},
		{
			name:    "overflow proxy ListenPort",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{Proxy: &WinProxyCfg{ListenPorts: []int{7890, 70000}}}},
			wantSub: "listen_ports",
		},
		{
			name:    "negative RequirePnPCapabilities",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{NICPower: &WinNICPowerCfg{RequirePnPCapabilities: intPtr(-1)}}},
			wantSub: "require_pnp_capabilities",
		},
		{
			name:    "negative ExpectedMinLinkMbps",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{NICPower: &WinNICPowerCfg{ExpectedMinLinkMbps: -10}}},
			wantSub: "expected_min_link_mbps",
		},
		{
			name:    "LookbackMinutes below range",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{EventLog: &WinEventLogCfg{LookbackMinutes: 4}}},
			wantSub: "lookback_minutes",
		},
		{
			name:    "LookbackMinutes zero without defaults",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{EventLog: &WinEventLogCfg{LookbackMinutes: 0}}},
			wantSub: "lookback_minutes",
		},
		{
			name:    "LookbackMinutes above range",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{EventLog: &WinEventLogCfg{LookbackMinutes: 1441}}},
			wantSub: "lookback_minutes",
		},
		{
			name:    "non-positive PlannedID",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{EventLog: &WinEventLogCfg{LookbackMinutes: 60, PlannedIDs: []int{0}}}},
			wantSub: "planned_ids",
		},
		{
			name:    "non-positive UnexpectedID",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{EventLog: &WinEventLogCfg{LookbackMinutes: 60, UnexpectedIDs: []int{-41}}}},
			wantSub: "unexpected_ids",
		},
		{
			name:    "non-positive NICResetID",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{EventLog: &WinEventLogCfg{LookbackMinutes: 60, NICResetIDs: []int{0}}}},
			wantSub: "nic_reset_ids",
		},
		{
			name:    "WSL MaxMemoryGiB zero without defaults",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{WSL: &WinWSLCfg{MaxMemoryGiB: 0}}},
			wantSub: "max_memory_gib",
		},
		{
			name:    "WSL MaxMemoryGiB negative",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{WSL: &WinWSLCfg{MaxMemoryGiB: -4}}},
			wantSub: "max_memory_gib",
		},
		{
			name:    "WSL MaxMemoryGiB NaN",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{WSL: &WinWSLCfg{MaxMemoryGiB: math.NaN()}}},
			wantSub: "max_memory_gib",
		},
		{
			name:    "WSL MaxMemoryGiB Inf",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{WSL: &WinWSLCfg{MaxMemoryGiB: math.Inf(1)}}},
			wantSub: "max_memory_gib",
		},
		{
			name:    "WSL empty Distro entry",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{WSL: &WinWSLCfg{Distros: []string{"Ubuntu", " "}, MaxMemoryGiB: 48}}},
			wantSub: "distros",
		},
		{
			name:    "NIC AdapterPattern rejects pipe Realtek|Intel",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{NICPower: &WinNICPowerCfg{AdapterPattern: "Realtek|Intel"}}},
			wantSub: "adapter_pattern",
		},
		{
			name:    "NIC AdapterPattern rejects quotes",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{NICPower: &WinNICPowerCfg{AdapterPattern: "Realtek'*"}}},
			wantSub: "adapter_pattern",
		},
		{
			name:    "NIC AdapterPattern rejects double quotes",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{NICPower: &WinNICPowerCfg{AdapterPattern: `Realtek"Intel`}}},
			wantSub: "adapter_pattern",
		},
		{
			name:    "NIC AdapterPattern rejects semicolon",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{NICPower: &WinNICPowerCfg{AdapterPattern: "Realtek;whoami"}}},
			wantSub: "adapter_pattern",
		},
		{
			name:    "NIC AdapterPattern rejects backtick",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{NICPower: &WinNICPowerCfg{AdapterPattern: "Realtek`n*"}}},
			wantSub: "adapter_pattern",
		},
		{
			name:    "NIC AdapterPattern rejects dollar",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{NICPower: &WinNICPowerCfg{AdapterPattern: "$env:NIC"}}},
			wantSub: "adapter_pattern",
		},
		{
			name:    "NIC AdapterPattern rejects leading space",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{NICPower: &WinNICPowerCfg{AdapterPattern: " Realtek*"}}},
			wantSub: "adapter_pattern",
		},
		{
			name:    "NIC AdapterPattern rejects trailing space",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{NICPower: &WinNICPowerCfg{AdapterPattern: "Realtek* "}}},
			wantSub: "adapter_pattern",
		},
		{
			name:    "NIC AdapterPattern rejects >256 bytes",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{NICPower: &WinNICPowerCfg{AdapterPattern: strings.Repeat("a", 257)}}},
			wantSub: "adapter_pattern",
		},
		{
			name:    "Service Name rejects semicolon",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{Services: []WinServiceCfg{{Name: "sshd;whoami"}}}},
			wantSub: "windows.services[0].name",
		},
		{
			name:    "Service Name rejects quotes",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{Services: []WinServiceCfg{{Name: "Tailscale'; Other"}}}},
			wantSub: "windows.services[0].name",
		},
		{
			name:    "Service Name rejects wildcard",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{Services: []WinServiceCfg{{Name: "sshd*"}}}},
			wantSub: "windows.services[0].name",
		},
		{
			name:    "Service Name rejects leading space",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{Services: []WinServiceCfg{{Name: " sshd"}}}},
			wantSub: "windows.services[0].name",
		},
		{
			name:    "Service Name rejects trailing space",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{Services: []WinServiceCfg{{Name: "sshd "}}}},
			wantSub: "windows.services[0].name",
		},
		{
			name:    "Service Name rejects >256 bytes",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{Services: []WinServiceCfg{{Name: strings.Repeat("s", 257)}}}},
			wantSub: "windows.services[0].name",
		},
		{
			name:    "Proxy ProcessName rejects pipe",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{Proxy: &WinProxyCfg{ProcessName: "proxy|Other"}}},
			wantSub: "process_name",
		},
		{
			name:    "Proxy ProcessName rejects wildcard",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{Proxy: &WinProxyCfg{ProcessName: "mihomo*"}}},
			wantSub: "process_name",
		},
		{
			name:    "Proxy ProcessName rejects trailing space",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{Proxy: &WinProxyCfg{ProcessName: "mihomo.exe "}}},
			wantSub: "process_name",
		},
		{
			name:    "Proxy ProcessName rejects >256 bytes",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{Proxy: &WinProxyCfg{ProcessName: strings.Repeat("p", 257)}}},
			wantSub: "process_name",
		},
		{
			name:    "Proxy ServiceName rejects semicolon",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{Proxy: &WinProxyCfg{ServiceName: "mihomo;stop"}}},
			wantSub: "service_name",
		},
		{
			name:    "Proxy ServiceName rejects wildcard",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{Proxy: &WinProxyCfg{ServiceName: "mihomo?"}}},
			wantSub: "service_name",
		},
		{
			name:    "Proxy ServiceName rejects leading space",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{Proxy: &WinProxyCfg{ServiceName: " mihomo"}}},
			wantSub: "service_name",
		},
		{
			name:    "Proxy ServiceName rejects >256 bytes",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{Proxy: &WinProxyCfg{ServiceName: strings.Repeat("v", 257)}}},
			wantSub: "service_name",
		},
		{
			name:    "Proxy TUNInterfaceHint rejects pipe",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{Proxy: &WinProxyCfg{TUNInterfaceHint: "Meta|WG"}}},
			wantSub: "tun_interface_hint",
		},
		{
			name:    "Proxy TUNInterfaceHint rejects quotes",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{Proxy: &WinProxyCfg{TUNInterfaceHint: `Meta"TUN`}}},
			wantSub: "tun_interface_hint",
		},
		{
			name:    "Proxy TUNInterfaceHint rejects leading space",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{Proxy: &WinProxyCfg{TUNInterfaceHint: " Meta"}}},
			wantSub: "tun_interface_hint",
		},
		{
			name:    "Proxy TUNInterfaceHint rejects >256 bytes",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{Proxy: &WinProxyCfg{TUNInterfaceHint: strings.Repeat("t", 257)}}},
			wantSub: "tun_interface_hint",
		},
		{
			name:    "WSL Distro rejects control char",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{WSL: &WinWSLCfg{Distros: []string{"Example\rName"}, MaxMemoryGiB: 48}}},
			wantSub: "windows.wsl.distros[0]",
		},
		{
			name:    "WSL Distro rejects semicolon",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{WSL: &WinWSLCfg{Distros: []string{"Ubuntu;id"}, MaxMemoryGiB: 48}}},
			wantSub: "windows.wsl.distros[0]",
		},
		{
			name:    "WSL Distro rejects quotes",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{WSL: &WinWSLCfg{Distros: []string{"Ubuntu'24"}, MaxMemoryGiB: 48}}},
			wantSub: "windows.wsl.distros[0]",
		},
		{
			name:    "WSL Distro rejects wildcard",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{WSL: &WinWSLCfg{Distros: []string{"Ubuntu*"}, MaxMemoryGiB: 48}}},
			wantSub: "windows.wsl.distros[0]",
		},
		{
			name:    "WSL Distro rejects leading space",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{WSL: &WinWSLCfg{Distros: []string{" Ubuntu"}, MaxMemoryGiB: 48}}},
			wantSub: "windows.wsl.distros[0]",
		},
		{
			name:    "WSL Distro rejects trailing space",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{WSL: &WinWSLCfg{Distros: []string{"Ubuntu "}, MaxMemoryGiB: 48}}},
			wantSub: "windows.wsl.distros[0]",
		},
		{
			name:    "WSL Distro rejects >256 bytes",
			host:    HostTargetCfg{Name: "w", SSHHost: "w", OS: "windows", Windows: &WindowsHostCfg{WSL: &WinWSLCfg{Distros: []string{strings.Repeat("d", 257)}, MaxMemoryGiB: 48}}},
			wantSub: "windows.wsl.distros[0]",
		},
	}

	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			cfg := baseValidConfig(tc.host)
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got %q", tc.wantSub, err.Error())
			}
		})
	}
}

func TestLoadConfigRejectsNegativeNumericOverrides(t *testing.T) {
	// Ensure ApplyDefaults does not silently rewrite explicit negative numeric values into defaults.
	cases := []struct {
		name    string
		yaml    string
		wantSub string
	}{
		{
			name: "negative lookback_minutes",
			yaml: `
hosts:
  - name: win
    ssh_host: win
    os: windows
    windows:
      event_log:
        lookback_minutes: -5
`,
			wantSub: "lookback_minutes",
		},
		{
			name: "negative wsl max_memory_gib",
			yaml: `
hosts:
  - name: win
    ssh_host: win
    os: windows
    windows:
      wsl:
        max_memory_gib: -8
`,
			wantSub: "max_memory_gib",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeTempConfig(t, tc.yaml)
			_, err := LoadConfig(path)
			if err == nil {
				t.Fatalf("expected LoadConfig to fail with %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got %q", tc.wantSub, err.Error())
			}
		})
	}
}

func TestLegacyConfigBackwardCompatibility(t *testing.T) {
	legacyYAML := `
hub_id: hub-primary
listen_addr: "127.0.0.1:8787"
autonomy_ceiling: L1
poll_interval_sec: 60
hosts:
  - name: linux-a
    ssh_host: linux-a
    role: tailscale-linux-nodes
    os: linux
    systemd_units:
      - worker.service
    docker_names:
      - metrics
    tunnel_ports:
      - 8443
    disk_warn_percent: 90
  - name: mac-a
    ssh_host: mac-a
    role: tailscale-mac-nodes
    os: darwin
    launchd_labels:
      - com.example.agent
  - name: wsl-a
    ssh_host: wsl-a
    role: tailscale-win-gpu-nodes
    os: windows-wsl2
    has_gpu: true
  - name: implicit-linux
    ssh_host: implicit-linux
`
	path := writeTempConfig(t, legacyYAML)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("legacy config failed LoadConfig: %v", err)
	}
	if len(cfg.Hosts) != 4 {
		t.Fatalf("expected 4 hosts, got %d", len(cfg.Hosts))
	}
	if cfg.Hosts[3].OS != "linux" {
		t.Fatalf("expected omitted OS to default to linux, got %q", cfg.Hosts[3].OS)
	}
	for _, h := range cfg.Hosts {
		if h.TailscaleNode != "" || h.SSHPort != 0 || h.Windows != nil {
			t.Fatalf("legacy host %q unexpectedly populated new optional fields: %+v", h.Name, h)
		}
	}

	// Verify omitempty excludes new fields when absent.
	outYAML, err := yaml.Marshal(cfg.Hosts)
	if err != nil {
		t.Fatalf("yaml.Marshal legacy hosts: %v", err)
	}
	for _, omitted := range []string{"tailscale_node", "ssh_port", "windows:"} {
		if strings.Contains(string(outYAML), omitted) {
			t.Fatalf("expected %q to be omitted from legacy YAML:\n%s", omitted, outYAML)
		}
	}
	outJSON, err := json.Marshal(cfg.Hosts)
	if err != nil {
		t.Fatalf("json.Marshal legacy hosts: %v", err)
	}
	for _, omitted := range []string{"tailscale_node", "ssh_port", `"windows"`} {
		if strings.Contains(string(outJSON), omitted) {
			t.Fatalf("expected %q to be omitted from legacy JSON:\n%s", omitted, outJSON)
		}
	}

	// Also validate the repository's example config if present.
	examplePath := filepath.Join("..", "..", "deploy", "config.example.yaml")
	if _, err := os.Stat(examplePath); err == nil {
		exCfg, err := LoadConfig(examplePath)
		if err != nil {
			t.Fatalf("LoadConfig(%s) failed: %v", examplePath, err)
		}
		for _, h := range exCfg.Hosts {
			if h.Windows != nil {
				t.Fatalf("example config host %q should keep Windows nil", h.Name)
			}
		}
	}
}
