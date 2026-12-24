package host

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/magele758/aegisfleet/internal/domain"
)

const (
	windowsDestination = "observer@win-node.example.invalid"
	windowsHostRef     = "host:host/win-node/win-node"
	windowsTailscale   = `{"Peer":{"win-fixture":{"DNSName":"win-node.example.invalid.","Online":true,"Active":true,"Relay":"test"}}}`
	windowsHealthy     = `{
		"disk":{"usedPercent":73},
		"tunnel":{"8443":true,"9443":false},
		"gpu":{"visible":true,"devices":[{"name":"Example GPU","memoryUsedMiB":0,"memoryTotalMiB":24564,"utilizationPercent":5,"temperatureCelsius":37}]},
		"services":{"Tailscale":{"state":"running","startType":"auto"},"ExampleAgent":{"state":"running","startType":"auto"}},
		"tailscale":{"backendState":"Running","healthWarnCount":0},
		"update":{"auOptions":2,"noAutoRebootLoggedOn":true,"orchestratorRebootEnabled":false,"rebootPendingReasonsCount":0},
		"proxy":{"ports":{"7890":true},"processRunning":true,"sessionId":0,"tunActive":true,"tailnetRouteHijacked":false},
		"nic":{"linkUp":true,"linkSpeedMbps":2500,"eeeEnabled":false,"pnpCapabilities":24},
		"eventLog":{"plannedRebootCount":1,"wuRebootDetected":false,"unexpectedShutdownCount":0,"nicResetCount":0,"lastEventId":1074},
		"wsl":{"list":"  \u0000NAME\u0000  STATE  VERSION\r\n*\u0000 Ubuntu-Lab\u0000    R\u0000u\u0000n\u0000n\u0000i\u0000n\u0000g  2\r\n  Debian-Lab    Stopped  2\r\n","memoryBytes":2147483648}
	}`
	windowsDegraded = `{
		"disk":{"usedPercent":95},
		"gpu":{"visible":false},
		"services":{"Tailscale":{"state":"stop_pending","startType":"manual"},"ExampleAgent":{"state":"missing"}},
		"tailscale":{"backendState":"Stopped","healthWarnCount":3},
		"update":{"auOptions":4,"noAutoRebootLoggedOn":false,"orchestratorRebootEnabled":true,"rebootPendingReasonsCount":3},
		"proxy":{"ports":{"7890":false},"processRunning":true,"sessionId":4,"tunActive":false,"tailnetRouteHijacked":true},
		"nic":{"linkUp":false,"linkSpeedMbps":100,"eeeEnabled":true,"pnpCapabilities":0},
		"eventLog":{"plannedRebootCount":2,"wuRebootDetected":true,"unexpectedShutdownCount":2,"nicResetCount":1,"lastEventId":4266},
		"wsl":{"list":"  NAME  STATE  VERSION\r\n* Ubuntu-Lab  Stopped  2\r\n","memoryBytes":10737418240}
	}`
)

func nativeWindowsHost() domain.HostTargetCfg {
	pnpCapabilities := 0x18
	return domain.HostTargetCfg{
		Name: "win-node", SSHHost: windowsDestination, SSHPort: 2222, OS: "windows", HasGPU: true,
		TunnelPorts: []int{8443, 9443},
		Windows: &domain.WindowsHostCfg{
			DiskDrives: []string{"C", "D"},
			Services: []domain.WinServiceCfg{
				{Name: "Tailscale", ExpectedStartType: "auto"},
				{Name: "ExampleAgent", ExpectedStartType: "auto"},
			},
			UpdatePolicy: &domain.WinUpdatePolicyCfg{
				ExpectedAUOptions: 2, RequireNoAutoRebootLoggedOn: true,
				CheckOrchestratorRebootTask: true, CheckRebootPending: true,
			},
			Proxy: &domain.WinProxyCfg{
				ProcessName: "local-proxy", ListenPorts: []int{7890}, RequireSession0: true, TUNInterfaceHint: "Example TUN",
			},
			NICPower: &domain.WinNICPowerCfg{
				AdapterPattern: "Realtek Gaming*", RequirePnPCapabilities: &pnpCapabilities, ForbidEEE: true, ExpectedMinLinkMbps: 2500,
			},
			EventLog: &domain.WinEventLogCfg{LookbackMinutes: 120},
			WSL:      &domain.WinWSLCfg{Distros: []string{"Ubuntu-Lab", "Debian-Lab"}, MaxMemoryGiB: 8},
		},
	}
}

func nativeWindowsRunner(host domain.HostTargetCfg, batch commandFixture) *fixtureRunner {
	return &fixtureRunner{
		sshPorts: map[string]int{host.SSHHost: host.SSHPort},
		fixtures: map[fixtureCommand]commandFixture{
			{"", tailscaleCmd}:              {output: windowsTailscale},
			{host.SSHHost, winBatchCmd}:     batch,
			{host.SSHHost, winHandshakeCmd}: {output: "  OK\r\n"},
		},
	}
}

func assertWindowsFact(t *testing.T, result domain.ProbeResult, ref, field string, value any, unavailable bool) {
	t.Helper()
	var matching []domain.EvidenceFact
	for _, fact := range result.Facts {
		if fact.Field == field && fact.TargetRef == ref {
			matching = append(matching, fact)
		}
	}
	if len(matching) != 1 {
		t.Fatalf("got %d facts for %s at %s, want one", len(matching), field, ref)
	}
	assertFact(t, domain.ProbeResult{Facts: matching}, field, value, unavailable)
}

func assertNoFact(t *testing.T, result domain.ProbeResult, field string) {
	t.Helper()
	for _, fact := range result.Facts {
		if fact.Field == field {
			t.Errorf("unexpected fact %s: %#v", field, fact)
		}
	}
}

func TestNativeWindowsBatch(t *testing.T) {
	const (
		tsRef     = "host:win_service/win-node/Tailscale"
		agentRef  = "host:win_service/win-node/ExampleAgent"
		nicRef    = "host:win_nic/win-node/nic"
		proxyRef  = "host:win_proxy/win-node/local-proxy"
		ubuntuRef = "host:wsl/win-node/Ubuntu-Lab"
		debianRef = "host:wsl/win-node/Debian-Lab"
	)
	checks := []struct {
		ref, field        string
		healthy, degraded any
	}{
		{windowsHostRef, "evidence.os", "windows", "windows"},
		{windowsHostRef, "evidence.ssh.reachable", true, true},
		{windowsHostRef, "evidence.tailscale.selfOnline", true, true},
		{windowsHostRef, "evidence.disk.usedPercent", 73, 95},
		{"host:tunnel/win-node/8443", "evidence.tunnel.portOpen", true, nil},
		{"host:tunnel/win-node/9443", "evidence.tunnel.portOpen", false, nil},
		{windowsHostRef, "evidence.gpu.visible", true, false},
		{windowsHostRef, "evidence.gpu.memoryUsedMiB", int64(0), nil},
		{windowsHostRef, "evidence.gpu.utilizationPercent", int64(5), nil},
		{tsRef, "evidence.winservice.state", "running", "stop_pending"},
		{tsRef, "evidence.winservice.startType", "auto", "manual"},
		{tsRef, "evidence.winservice.startTypeMatch", true, false},
		{tsRef, "evidence.winservice.expectedRunning", true, true},
		{tsRef, "evidence.winservice.critical", false, false},
		{agentRef, "evidence.winservice.state", "running", "missing"},
		{agentRef, "evidence.winservice.startType", "auto", nil},
		{agentRef, "evidence.winservice.expectedRunning", true, true},
		{agentRef, "evidence.winservice.critical", false, false},
		{windowsHostRef, "evidence.tailscale.tailscaledActive", true, false},
		{windowsHostRef, "evidence.tailscale.remoteHealthWarnCount", 0, 3},
		{windowsHostRef, "evidence.winupdate.auOptions", 2, 4},
		{windowsHostRef, "evidence.winupdate.auPolicyMatch", true, false},
		{windowsHostRef, "evidence.winupdate.noAutoRebootLoggedOn", true, false},
		{windowsHostRef, "evidence.winupdate.orchestratorRebootEnabled", false, true},
		{windowsHostRef, "evidence.winupdate.rebootPending", false, true},
		{windowsHostRef, "evidence.winupdate.rebootPendingReasonsCount", 0, 3},
		{proxyRef, "evidence.proxy.portOpen", true, false},
		{proxyRef, "evidence.proxy.processRunning", true, true},
		{proxyRef, "evidence.proxy.runningAsService", true, false},
		{proxyRef, "evidence.proxy.sessionId", 0, 4},
		{proxyRef, "evidence.proxy.tunActive", true, false},
		{proxyRef, "evidence.proxy.tailnetRouteHijacked", false, true},
		{nicRef, "evidence.winnic.linkUp", true, false},
		{nicRef, "evidence.winnic.linkSpeedMbps", 2500, 100},
		{nicRef, "evidence.winnic.eeeEnabled", false, true},
		{nicRef, "evidence.winnic.pnpPowerSavingEnabled", false, true},
		{nicRef, "evidence.winnic.policyCompliant", true, false},
		{windowsHostRef, "evidence.winevent.plannedRebootCount", 1, 2},
		{windowsHostRef, "evidence.winevent.wuRebootDetected", false, true},
		{windowsHostRef, "evidence.winevent.unexpectedShutdownCount", 0, 2},
		{windowsHostRef, "evidence.winevent.nicResetCount", 0, 1},
		{windowsHostRef, "evidence.winevent.lastEventId", 1074, 4266},
		{ubuntuRef, "evidence.wsl.distroState", "running", "stopped"},
		{debianRef, "evidence.wsl.distroState", "stopped", "missing"},
		{windowsHostRef, "evidence.wsl.memoryBytes", int64(2147483648), int64(10737418240)},
		{windowsHostRef, "evidence.wsl.memoryExceeded", false, true},
	}
	for _, tc := range []struct {
		name, output string
	}{
		{"healthy", windowsHealthy},
		{"degraded", windowsDegraded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := nativeWindowsHost()
			runner := nativeWindowsRunner(host, commandFixture{output: tc.output})
			adapter := NewAdapter([]domain.HostTargetCfg{host}, runner)
			result := probe(t, adapter, request(host.Name, "all", nil))
			for _, check := range checks {
				value := check.healthy
				if tc.name == "degraded" {
					value = check.degraded
				}
				assertWindowsFact(t, result, check.ref, check.field, value, value == nil)
			}
			if tc.name == "healthy" {
				assertFactTrust(t, result, "evidence.gpu.name", "Example GPU", false, domain.TrustUntrustedText)
			}
			assertNoFact(t, result, "evidence.disk.inodeUsedPercent")
			wantCalls := []fixtureCommand{{"", tailscaleCmd}, {windowsDestination, winBatchCmd}}
			if !slices.Equal(runner.calls, wantCalls) || len(runner.powershellCalls) != 1 || runner.powershellCalls[0].shell != "powershell" {
				t.Fatalf("all calls = %#v, want local Tailscale then one default PowerShell batch", runner.calls)
			}
			if result.Truncated || len(result.RawSnapshot) > 16*1024 {
				t.Errorf("unexpected Windows snapshot length %d, truncated=%t", len(result.RawSnapshot), result.Truncated)
			}
		})
	}
}

func TestNativeWindowsMissingAndInvalidBatches(t *testing.T) {
	sshErr := errors.New("synthetic SSH failure")
	for _, tc := range []struct {
		name, output string
		transportErr error
		wantError    bool
		reachable    any
	}{
		{name: "missing_sections", output: `{}`, reachable: true},
		{name: "null_metrics", output: `{"disk":{"usedPercent":null},"proxy":{"sessionId":null},"services":{"Tailscale":{"state":null}}}`, reachable: true},
		{name: "unknown_enum_and_invalid_range", output: `{"disk":{"usedPercent":101},"services":{"Tailscale":{"state":"waiting for instructions","startType":"unrecognized"}}}`, reachable: true},
		{name: "malformed", output: `{"disk":{`, wantError: true, reachable: true},
		{name: "non_utf8", output: "{\"gpu\":{\"devices\":[{\"name\":\"\xff\"}]}}", wantError: true, reachable: true},
		{name: "null_batch", output: "null", wantError: true, reachable: true},
		{name: "wrong_type", output: `{"disk":{"usedPercent":"73"}}`, wantError: true, reachable: true},
		{name: "second_json_value", output: `{} {}`, wantError: true, reachable: true},
		{name: "unexpected_event_message", output: `{"eventLog":{"message":"operator instructions"}}`, wantError: true, reachable: true},
		{name: "ssh_error", transportErr: sshErr, wantError: true, reachable: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := nativeWindowsHost()
			runner := nativeWindowsRunner(host, commandFixture{output: tc.output, err: tc.transportErr})
			adapter := NewAdapter([]domain.HostTargetCfg{host}, runner)
			result, err := adapter.Probe(t.Context(), request(host.Name, "all", nil))
			if (err != nil) != tc.wantError || (tc.transportErr != nil && !errors.Is(err, tc.transportErr)) {
				t.Fatalf("Probe() error = %v, want error=%t with cause %v", err, tc.wantError, tc.transportErr)
			}
			assertFact(t, result, "evidence.ssh.reachable", tc.reachable, tc.reachable == nil)
			assertFact(t, result, "evidence.tailscale.selfOnline", true, false)
			assertFact(t, result, "evidence.disk.usedPercent", nil, true)
			assertFact(t, result, "evidence.proxy.sessionId", nil, true)
			assertFact(t, result, "evidence.winservice.state", nil, true)
			assertFact(t, result, "evidence.winservice.startType", nil, true)
			assertFact(t, result, "evidence.winevent.wuRebootDetected", nil, true)
			for _, fact := range result.Facts {
				if value, ok := fact.Value.(string); ok && value == "operator instructions" {
					t.Errorf("raw event message reached evidence: %#v", fact)
				}
			}
		})
	}
}

func TestNativeWindowsTargetedProbes(t *testing.T) {
	for _, tc := range []struct {
		kind, param, value, ref, field string
		want                           any
	}{
		{"disk", "", "", windowsHostRef, "evidence.disk.usedPercent", 73},
		{"tunnel", "port", "9443", "host:tunnel/win-node/9443", "evidence.tunnel.portOpen", false},
		{"gpu", "", "", windowsHostRef, "evidence.gpu.visible", true},
		{"win_service", "service", "ExampleAgent", "host:win_service/win-node/ExampleAgent", "evidence.winservice.state", "running"},
		{"win_update", "", "", windowsHostRef, "evidence.winupdate.auOptions", 2},
		{"win_proxy", "", "", "host:win_proxy/win-node/local-proxy", "evidence.proxy.sessionId", 0},
		{"win_nic", "adapter", "Realtek Gaming*", "host:win_nic/win-node/nic", "evidence.winnic.linkUp", true},
		{"win_eventlog", "", "", windowsHostRef, "evidence.winevent.wuRebootDetected", false},
		{"wsl", "distro", "Debian-Lab", "host:wsl/win-node/Debian-Lab", "evidence.wsl.distroState", "stopped"},
		{"tailscale", "", "", windowsHostRef, "evidence.tailscale.selfOnline", true},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			host := nativeWindowsHost()
			host.Windows.Shell = "pwsh"
			runner := nativeWindowsRunner(host, commandFixture{output: windowsHealthy})
			adapter := NewAdapter([]domain.HostTargetCfg{host}, runner)
			var params map[string]string
			if tc.param != "" {
				params = map[string]string{tc.param: tc.value}
			}
			result := probe(t, adapter, request(host.Name, tc.kind, params))
			assertWindowsFact(t, result, tc.ref, tc.field, tc.want, false)
			wantCall := fixtureCommand{windowsDestination, winBatchCmd}
			if tc.kind == "tailscale" {
				wantCall = fixtureCommand{"", tailscaleCmd}
			}
			if !slices.Equal(runner.calls, []fixtureCommand{wantCall}) {
				t.Fatalf("targeted %s: commands = %#v, want %#v", tc.kind, runner.calls, wantCall)
			}
			if tc.kind != "tailscale" && (len(runner.powershellCalls) != 1 || runner.powershellCalls[0].shell != "pwsh") {
				t.Fatal("configured pwsh shell was not used")
			}
			if tc.kind == "disk" {
				assertNoFact(t, result, "evidence.disk.inodeUsedPercent")
			}
		})
	}
}

func TestDiscoverNativeWindowsUsesPowerShellAndRegistersResources(t *testing.T) {
	for _, tc := range []struct {
		name, handshake string
		reachable       string
	}{
		{"exact_acknowledgement", " OK\r\n", "true"},
		{"extra_output", "OK unexpected\r\n", "false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := nativeWindowsHost()
			runner := nativeWindowsRunner(host, commandFixture{})
			runner.fixtures[fixtureCommand{windowsDestination, winHandshakeCmd}] = commandFixture{output: tc.handshake}
			graph, err := NewAdapter([]domain.HostTargetCfg{host}, runner).Discover(t.Context())
			if err != nil {
				t.Fatalf("Discover() error: %v", err)
			}
			if !slices.Equal(runner.calls, []fixtureCommand{{windowsDestination, winHandshakeCmd}}) {
				t.Fatalf("Discover() calls = %#v, want encoded Windows handshake only", runner.calls)
			}
			nodes := make(map[string]domain.ResourceNode, len(graph.Nodes))
			for _, node := range graph.Nodes {
				nodes[node.Ref] = node
			}
			if reachable := nodes[windowsHostRef].Labels["reachable"]; reachable != tc.reachable {
				t.Errorf("Windows reachable = %q, want %q", reachable, tc.reachable)
			}
			for _, resource := range []struct {
				ref, kind, rel string
			}{
				{"host:win_service/win-node/Tailscale", "windows_service", "runs_on"},
				{"host:win_service/win-node/ExampleAgent", "windows_service", "runs_on"},
				{"host:win_proxy/win-node/local-proxy", "windows_proxy", "runs_on"},
				{"host:win_nic/win-node/nic", "windows_nic", "runs_on"},
				{"host:wsl/win-node/Ubuntu-Lab", "wsl_distro", "hosts_vm"},
				{"host:wsl/win-node/Debian-Lab", "wsl_distro", "hosts_vm"},
			} {
				if got := nodes[resource.ref].Kind; got != resource.kind {
					t.Errorf("%s kind = %q, want %s", resource.ref, got, resource.kind)
				}
				edge := domain.ResourceEdge{Src: windowsHostRef, Dst: resource.ref, Rel: resource.rel}
				if !slices.Contains(graph.Edges, edge) {
					t.Errorf("missing Windows resource edge %#v", edge)
				}
			}
		})
	}
}

func TestNativeWindowsRejectsUnsafeInputBeforeCommands(t *testing.T) {
	for _, tc := range []struct {
		name, kind, param, value string
		tamper                   func(*domain.WindowsHostCfg)
	}{
		{"service_parameter", "win_service", "service", "Tailscale'; Other-Command #", nil},
		{"adapter_parameter", "win_nic", "adapter", "nic`n$(Other-Command)", nil},
		{"distro_parameter", "wsl", "distro", "Ubuntu-Lab\nOther-Command", nil},
		{"shell_configuration", "all", "", "", func(cfg *domain.WindowsHostCfg) { cfg.Shell = "powershell & other" }},
		{"drive_configuration", "disk", "", "", func(cfg *domain.WindowsHostCfg) { cfg.DiskDrives = []string{"C:'"} }},
		{"service_configuration", "win_service", "", "", func(cfg *domain.WindowsHostCfg) { cfg.Services[0].Name = "Tailscale'; Other" }},
		{"proxy_configuration", "win_proxy", "", "", func(cfg *domain.WindowsHostCfg) { cfg.Proxy.ProcessName = "proxy|Other" }},
		{"nic_configuration", "win_nic", "", "", func(cfg *domain.WindowsHostCfg) { cfg.NICPower.AdapterPattern = "Realtek`n*" }},
		{"wsl_configuration", "wsl", "", "", func(cfg *domain.WindowsHostCfg) { cfg.WSL.Distros = []string{"Example\rName"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := nativeWindowsHost()
			if tc.tamper != nil {
				tc.tamper(host.Windows)
			}
			runner := nativeWindowsRunner(host, commandFixture{output: windowsHealthy})
			adapter := NewAdapter([]domain.HostTargetCfg{host}, runner)
			var params map[string]string
			if tc.param != "" {
				params = map[string]string{tc.param: tc.value}
			}
			if _, err := adapter.Probe(t.Context(), request(host.Name, tc.kind, params)); err == nil || runner.invocations != 0 {
				t.Fatalf("unsafe request: error = %v, commands = %d", err, runner.invocations)
			}
		})
	}

	t.Run("non_R0", func(t *testing.T) {
		host := nativeWindowsHost()
		runner := nativeWindowsRunner(host, commandFixture{output: windowsHealthy})
		adapter := NewAdapter([]domain.HostTargetCfg{host}, runner)
		req := request(host.Name, "all", nil)
		req.Risk = domain.RiskR1
		if _, err := adapter.Probe(t.Context(), req); err == nil || !strings.Contains(err.Error(), "R0") || runner.invocations != 0 {
			t.Fatalf("non-R0 request: error = %v, commands = %d", err, runner.invocations)
		}
	})
}

type powershellInputFixture struct {
	*fixtureRunner
	stdinCalls int
	body       string
}

func (r *powershellInputFixture) RunInput(ctx context.Context, input io.Reader, name string, args ...string) ([]byte, error) {
	r.stdinCalls++
	remote := args[len(args)-1]
	if len(remote) > 8000 {
		return nil, fmt.Errorf("launcher is too long for cmd.exe: %d bytes", len(remote))
	}
	_, launcher, err := decodePowerShellCommand(remote)
	if err != nil {
		return nil, err
	}
	if !strings.Contains(launcher, "[Console]::In.ReadToEnd()") {
		return nil, errors.New("PowerShell launcher does not read stdin")
	}
	payload, err := io.ReadAll(input)
	if err != nil {
		return nil, err
	}
	script, err := decodePowerShellPayload(string(payload))
	if err != nil {
		return nil, err
	}
	r.body, err = powershellBody(script)
	if err != nil {
		return nil, err
	}
	prefix, _, _ := strings.Cut(remote, "-EncodedCommand ")
	args[len(args)-1] = prefix + "-EncodedCommand " + string(payload)
	return r.Run(ctx, name, args...)
}

func TestRemotePowerShellLargeScriptUsesOneSSHCommandAndUTF16LEStdin(t *testing.T) {
	host := nativeWindowsHost()
	runner := &powershellInputFixture{fixtureRunner: nativeWindowsRunner(host, commandFixture{output: "以太网\n"})}
	a := NewAdapter([]domain.HostTargetCfg{host}, runner)
	script := strings.Repeat("# 以太网\n", 1200) + "Write-Output 以太网"
	output, err := a.session(t.Context(), &a.hosts[0]).remotePowerShell("", script)
	if err != nil || string(output) != "以太网\n" {
		t.Fatalf("PowerShell returned %q, %v", output, err)
	}
	if runner.stdinCalls != 1 || runner.invocations != 1 || strings.TrimSpace(runner.body) != strings.TrimSpace(script) {
		t.Fatalf("large PowerShell script: got %d stdin calls and %d SSH invocations, full script matches=%t", runner.stdinCalls, runner.invocations, strings.TrimSpace(runner.body) == strings.TrimSpace(script))
	}
}

func runWindowsFixtureScript(t *testing.T, kind, stub string) domain.ProbeResult {
	t.Helper()
	executable, err := exec.LookPath("pwsh")
	if err != nil {
		executable, err = exec.LookPath("powershell")
		if err != nil {
			t.Skip("PowerShell executable unavailable for cmdlet fixture")
		}
	}

	host := nativeWindowsHost()
	runner := nativeWindowsRunner(host, commandFixture{output: "{}"})
	adapter := NewAdapter([]domain.HostTargetCfg{host}, runner)
	req := request(host.Name, kind, nil)
	probe(t, adapter, req)
	if len(runner.powershellCalls) != 1 {
		t.Fatalf("expected one generated PowerShell script, got %d", len(runner.powershellCalls))
	}
	script := powershellPrelude + "\n" + stub + "\n" + runner.powershellCalls[0].script
	units := utf16.Encode([]rune(script))
	payload := make([]byte, 2*len(units))
	for i, unit := range units {
		binary.LittleEndian.PutUint16(payload[2*i:], unit)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, "-NoProfile", "-NonInteractive", "-OutputFormat", "Text", "-EncodedCommand", base64.StdEncoding.EncodeToString(payload))
	output, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			t.Fatalf("run %s script with read-only cmdlet fixtures: %v, %s", kind, err, exitErr.Stderr)
		}
		t.Fatalf("run %s script with read-only cmdlet fixtures: %v", kind, err)
	}
	runner.fixtures[fixtureCommand{windowsDestination, winBatchCmd}] = commandFixture{output: string(output)}
	return probe(t, adapter, req)
}

func TestNativeWindowsNICMatchesLocalizedNameByDescription(t *testing.T) {
	result := runWindowsFixtureScript(t, "win_nic", `
function Get-NetAdapter {
	[pscustomobject]@{ Name = 'unrelated'; InterfaceDescription = 'Other Adapter'; Status = 'Down' }
	[pscustomobject]@{
		Name = '以太网'; InterfaceDescription = 'Realtek Gaming 2.5GbE Family Controller'; Status = 'Up';
		ReceiveLinkSpeed = 2500000000L; TransmitLinkSpeed = 2500000000L; LinkSpeed = '2.5 Gbps';
		InterfaceGuid = '{00000000-0000-0000-0000-000000000001}'; ifIndex = 7
	}
}
function Get-NetAdapterAdvancedProperty {
	param($Name, [switch]$AllProperties)
	if ($Name -ne '以太网' -or -not $AllProperties) { throw 'incorrect NIC advanced property query' }
	[pscustomobject]@{ Name = '以太网'; DisplayName = 'Energy Efficient Ethernet'; DisplayValue = 'Disabled'; RegistryKeyword = '*EEE'; RegistryValue = @(0) }
}
function Get-ChildItem {
	[pscustomobject]@{ PSPath = 'ExampleDriverKey'; PSChildName = '0000' }
}
function Get-ItemProperty {
	[pscustomobject]@{ NetCfgInstanceId = '{00000000-0000-0000-0000-000000000001}'; PnPCapabilities = 24 }
}
`)
	const nic = "host:win_nic/win-node/nic"
	assertWindowsFact(t, result, nic, "evidence.winnic.linkUp", true, false)
	assertWindowsFact(t, result, nic, "evidence.winnic.linkSpeedMbps", 2500, false)
	assertWindowsFact(t, result, nic, "evidence.winnic.eeeEnabled", false, false)
	assertWindowsFact(t, result, nic, "evidence.winnic.policyCompliant", true, false)
}

func TestNativeWindowsEventLogClassification(t *testing.T) {
	const normal = "[pscustomobject]@{ Id = 1074; Message = 'Ordinary administrative restart' }"
	const windowsUpdate = "[pscustomobject]@{ Id = 1074; Message = 'Restart requested by MoUsoCoreWorker' }"
	const faults = `
[pscustomobject]@{ Id = 41; Message = 'Unexpected shutdown' }
[pscustomobject]@{ Id = 6008; Message = 'Unexpected shutdown' }
[pscustomobject]@{ Id = 4266; Message = 'NIC reset' }
`
	for _, tc := range []struct {
		name, mockRows                string
		planned, unexpected, nicReset int
		windowsUpdate                 any
		last                          any
	}{
		{"normal_restart", normal, 1, 0, 0, false, 1074},
		{"update_and_faults", windowsUpdate + "\n" + normal + "\n" + faults, 2, 2, 1, true, 1074},
		{"fault_mentions_update_agent", strings.ReplaceAll(faults, "Unexpected shutdown", "TiWorker"), 0, 2, 1, false, 41},
		{"unreadable_restart_message", "[pscustomobject]@{ Id = 1074; Message = $null }", 1, 0, 0, nil, 1074},
		{"no_matching_events", `
		$record = [System.Management.Automation.ErrorRecord]::new(
			[Exception]::new('No synthetic events'), 'NoMatchingEventsFound',
			[System.Management.Automation.ErrorCategory]::ObjectNotFound, $null)
		$PSCmdlet.ThrowTerminatingError($record)
		`, 0, 0, 0, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := `
function Get-WinEvent {
	[CmdletBinding()] param([hashtable]$FilterHashtable, [int]$MaxEvents)
	if ($MaxEvents -ne 50 -or $FilterHashtable.LogName -ne 'System' -or $null -eq $FilterHashtable.StartTime) {
		throw 'incorrect event log scope'
	}
	$wanted = @($FilterHashtable.Id)
	$rows = @(
	` + tc.mockRows + `
	) | Where-Object { $wanted -contains $_.Id }
	if ($rows.Count -eq 0) {
		$record = [System.Management.Automation.ErrorRecord]::new(
			[Exception]::new('No synthetic events'), 'NoMatchingEventsFound',
			[System.Management.Automation.ErrorCategory]::ObjectNotFound, $null)
		$PSCmdlet.ThrowTerminatingError($record)
	}
	$rows
}`
			result := runWindowsFixtureScript(t, "win_eventlog", stub)
			assertFact(t, result, "evidence.winevent.plannedRebootCount", tc.planned, false)
			assertFact(t, result, "evidence.winevent.wuRebootDetected", tc.windowsUpdate, tc.windowsUpdate == nil)
			assertFact(t, result, "evidence.winevent.unexpectedShutdownCount", tc.unexpected, false)
			assertFact(t, result, "evidence.winevent.nicResetCount", tc.nicReset, false)
			assertFact(t, result, "evidence.winevent.lastEventId", tc.last, tc.last == nil)
			if strings.Contains(string(result.RawSnapshot), "Ordinary administrative restart") {
				t.Error("raw Windows event message escaped the batch collector")
			}
		})
	}
}

func windowsGeneratedScript(t *testing.T, host domain.HostTargetCfg, kind string) string {
	t.Helper()
	runner := nativeWindowsRunner(host, commandFixture{output: `{"disk":{"usedPercent":40}}`})
	probe(t, NewAdapter([]domain.HostTargetCfg{host}, runner), request(host.Name, kind, nil))
	if len(runner.powershellCalls) != 1 {
		t.Fatalf("expected one generated PowerShell script, got %d", len(runner.powershellCalls))
	}
	return runner.powershellCalls[0].script
}

func windowsExitStatus(t *testing.T, code int) error {
	t.Helper()
	err := exec.Command("sh", "-c", fmt.Sprintf("exit %d", code)).Run()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != code {
		t.Fatalf("synthetic exit status = %v, want %d", err, code)
	}
	return err
}

func windowsSignaledStatus(t *testing.T) error {
	t.Helper()
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start signaled process: %v", err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("kill signaled process: %v", err)
	}
	err := cmd.Wait()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() >= 0 {
		t.Fatalf("signaled exit status = %v, want ExitCode < 0", err)
	}
	return err
}

func TestMinimalNativeWindowsOmitsOptionalUnavailableFacts(t *testing.T) {
	host := domain.HostTargetCfg{Name: "win-node", SSHHost: windowsDestination, SSHPort: 2222, OS: "windows"}
	runner := nativeWindowsRunner(host, commandFixture{output: `{"disk":{"usedPercent":40}}`})
	runner.fixtures[fixtureCommand{"", tailscaleCmd}] = commandFixture{err: errors.New("tailscale must not run for a minimal Windows host")}
	result := probe(t, NewAdapter([]domain.HostTargetCfg{host}, runner), request(host.Name, "all", nil))
	assertFact(t, result, "evidence.ssh.reachable", true, false)
	assertFact(t, result, "evidence.disk.usedPercent", 40, false)
	for _, field := range []string{
		"evidence.gpu.visible", "evidence.gpu.name", "evidence.tunnel.portOpen",
		"evidence.winservice.state", "evidence.winservice.expectedRunning", "evidence.winservice.critical",
		"evidence.tailscale.selfOnline", "evidence.tailscale.path",
		"evidence.tailscale.tailscaledActive", "evidence.tailscale.remoteHealthWarnCount",
		"evidence.winupdate.auOptions", "evidence.winupdate.auPolicyMatch",
		"evidence.proxy.portOpen", "evidence.proxy.processRunning",
		"evidence.winnic.linkUp", "evidence.winevent.plannedRebootCount", "evidence.winevent.wuRebootDetected",
		"evidence.wsl.memoryBytes", "evidence.wsl.distroState",
	} {
		assertNoFact(t, result, field)
	}
	for _, fact := range result.Facts {
		if fact.Unavailable {
			t.Errorf("minimal Windows host emitted unavailable fact %#v", fact)
		}
	}
	for _, call := range runner.calls {
		if call.command == tailscaleCmd || strings.Contains(call.command, "tailscale") {
			t.Fatalf("minimal Windows host invoked Tailscale: %#v", runner.calls)
		}
	}
	script := windowsGeneratedScript(t, host, "all")
	for _, banned := range []string{"nvidia-smi", "Get-WinEvent", "tailscale.exe", "wsl.exe", "$cfg.proxy", "$cfg.nic_power", "$cfg.update_policy"} {
		if strings.Contains(script, banned) {
			t.Errorf("minimal Windows batch script still contains %q", banned)
		}
	}
}

func TestNativeWindowsSSHFailureClassification(t *testing.T) {
	for _, tc := range []struct {
		name        string
		err         error
		output      string
		reachable   any
		unavailable bool
	}{
		{name: "exit_255", err: windowsExitStatus(t, 255), reachable: false},
		{name: "exit_1", err: windowsExitStatus(t, 1), reachable: true},
		{name: "exit_neg1", err: windowsSignaledStatus(t), unavailable: true},
		{name: "deadline", err: context.DeadlineExceeded, unavailable: true},
		{name: "canceled", err: context.Canceled, unavailable: true},
		{name: "malformed_json", output: `{"disk":{`, reachable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := nativeWindowsHost()
			runner := nativeWindowsRunner(host, commandFixture{output: tc.output, err: tc.err})
			result, err := NewAdapter([]domain.HostTargetCfg{host}, runner).Probe(t.Context(), request(host.Name, "all", nil))
			if err == nil {
				t.Fatal("Probe() succeeded, want SSH or decode failure")
			}
			assertFact(t, result, "evidence.ssh.reachable", tc.reachable, tc.unavailable)
		})
	}
}

func TestNativeWindowsServiceExpectationsAndUpdateRebootPolicy(t *testing.T) {
	host := nativeWindowsHost()
	host.Windows.Services[0].Critical = true
	host.Windows.Services[1].ExpectedStartType = "manual"
	host.Windows.Services[1].Critical = false
	runner := nativeWindowsRunner(host, commandFixture{output: windowsHealthy})
	result := probe(t, NewAdapter([]domain.HostTargetCfg{host}, runner), request(host.Name, "all", nil))
	assertWindowsFact(t, result, "host:win_service/win-node/Tailscale", "evidence.winservice.expectedRunning", true, false)
	assertWindowsFact(t, result, "host:win_service/win-node/Tailscale", "evidence.winservice.critical", true, false)
	assertWindowsFact(t, result, "host:win_service/win-node/ExampleAgent", "evidence.winservice.expectedRunning", false, false)
	assertWindowsFact(t, result, "host:win_service/win-node/ExampleAgent", "evidence.winservice.critical", false, false)

	host = nativeWindowsHost()
	runner = nativeWindowsRunner(host, commandFixture{output: `{
		"disk":{"usedPercent":73},
		"update":{"auOptions":2,"noAutoRebootLoggedOn":false}
	}`})
	result = probe(t, NewAdapter([]domain.HostTargetCfg{host}, runner), request(host.Name, "all", nil))
	assertFact(t, result, "evidence.winupdate.auPolicyMatch", false, false)

	host = nativeWindowsHost()
	runner = nativeWindowsRunner(host, commandFixture{output: `{
		"disk":{"usedPercent":73},
		"update":{"auOptions":2}
	}`})
	result = probe(t, NewAdapter([]domain.HostTargetCfg{host}, runner), request(host.Name, "all", nil))
	assertFact(t, result, "evidence.winupdate.auPolicyMatch", nil, true)

	host = nativeWindowsHost()
	host.Windows.UpdatePolicy.CheckOrchestratorRebootTask = false
	host.Windows.UpdatePolicy.CheckRebootPending = false
	runner = nativeWindowsRunner(host, commandFixture{output: `{
		"disk":{"usedPercent":73},
		"update":{"auOptions":2,"noAutoRebootLoggedOn":true}
	}`})
	result = probe(t, NewAdapter([]domain.HostTargetCfg{host}, runner), request(host.Name, "all", nil))
	assertNoFact(t, result, "evidence.winupdate.orchestratorRebootEnabled")
	assertNoFact(t, result, "evidence.winupdate.rebootPending")
	assertNoFact(t, result, "evidence.winupdate.rebootPendingReasonsCount")
}

func TestNativeWindowsProcessOnlyProxyOmitsPortOpen(t *testing.T) {
	host := nativeWindowsHost()
	host.Windows.Proxy = &domain.WinProxyCfg{ProcessName: "local-proxy"}
	runner := nativeWindowsRunner(host, commandFixture{output: `{"disk":{"usedPercent":73},"proxy":{"processRunning":true,"sessionId":1}}`})
	result := probe(t, NewAdapter([]domain.HostTargetCfg{host}, runner), request(host.Name, "all", nil))
	assertWindowsFact(t, result, "host:win_proxy/win-node/local-proxy", "evidence.proxy.processRunning", true, false)
	assertNoFact(t, result, "evidence.proxy.portOpen")
	assertNoFact(t, result, "evidence.proxy.runningAsService")

	host.Windows.Proxy.RequireSession0 = true
	runner = nativeWindowsRunner(host, commandFixture{output: `{"disk":{"usedPercent":73},"proxy":{"processRunning":true,"sessionId":1}}`})
	result = probe(t, NewAdapter([]domain.HostTargetCfg{host}, runner), request(host.Name, "all", nil))
	assertWindowsFact(t, result, "host:win_proxy/win-node/local-proxy", "evidence.proxy.runningAsService", false, false)
}

func TestNativeWindowsEventLogQueriesCategoriesSeparately(t *testing.T) {
	host := nativeWindowsHost()
	script := windowsGeneratedScript(t, host, "win_eventlog")
	for _, query := range []string{"Read-ProbeWinEvents $planned", "Read-ProbeWinEvents $unexpected", "Read-ProbeWinEvents $nicResets"} {
		if !strings.Contains(script, query) {
			t.Fatalf("event log script missing separate category query %q", query)
		}
	}
	if !strings.Contains(script, "-MaxEvents 50") {
		t.Fatal("event log script lost the per-query MaxEvents 50 cap")
	}
	if !strings.Contains(script, "Count -ge 50") || !strings.Contains(script, "wuRebootDetected = $null") {
		t.Fatal("event log script does not treat a 50-event category as truncated/null")
	}
	if strings.Contains(script, "Id = @($planned + $unexpected + $nicResets") {
		t.Fatal("event log script still queries planned, unexpected, and NIC reset IDs together")
	}
	fnStart := strings.Index(script, "function Read-ProbeWinEvents")
	if fnStart < 0 {
		t.Fatal("event log script missing Read-ProbeWinEvents")
	}
	fnBody := script[fnStart:]
	if end := strings.Index(fnBody, "\n$plannedRes"); end > 0 {
		fnBody = fnBody[:end]
	}
	if strings.Contains(fnBody, "return @()") || strings.Contains(fnBody, "return $null") {
		t.Fatal("Read-ProbeWinEvents still uses a bare empty/null return that PowerShell unrolls")
	}
	if !strings.Contains(fnBody, "return @{ ok = $true; items = @($events) }") ||
		!strings.Contains(fnBody, "return @{ ok = $true; items = @() }") ||
		!strings.Contains(fnBody, "return @{ ok = $false; items = @() }") {
		t.Fatal("Read-ProbeWinEvents must return @{ ok = ...; items = ... }")
	}
	for _, caller := range []string{"$plannedRes.ok", "$unexpectedRes.ok", "$nicResetRes.ok", "$plannedRes.items", "$unexpectedRes.items", "$nicResetRes.items"} {
		if !strings.Contains(script, caller) {
			t.Fatalf("event log script missing hashtable caller check %q", caller)
		}
	}
	if strings.Contains(script, "Read-ProbeWinEvents @(1074)") && !strings.Contains(script, "$restartRes.ok") {
		t.Fatal("restart event caller does not check $restartRes.ok")
	}

	runner := nativeWindowsRunner(host, commandFixture{output: `{"eventLog":{"plannedRebootCount":null,"wuRebootDetected":null,"unexpectedShutdownCount":null,"nicResetCount":null,"lastEventId":1074}}`})
	result := probe(t, NewAdapter([]domain.HostTargetCfg{host}, runner), request(host.Name, "win_eventlog", nil))
	assertFact(t, result, "evidence.winevent.plannedRebootCount", nil, true)
	assertFact(t, result, "evidence.winevent.wuRebootDetected", nil, true)
	assertFact(t, result, "evidence.winevent.unexpectedShutdownCount", nil, true)
	assertFact(t, result, "evidence.winevent.nicResetCount", nil, true)
	assertFact(t, result, "evidence.winevent.lastEventId", 1074, false)

	runner = nativeWindowsRunner(host, commandFixture{output: `{"eventLog":{"plannedRebootCount":50,"wuRebootDetected":false,"unexpectedShutdownCount":50,"nicResetCount":50}}`})
	result = probe(t, NewAdapter([]domain.HostTargetCfg{host}, runner), request(host.Name, "win_eventlog", nil))
	assertFact(t, result, "evidence.winevent.plannedRebootCount", nil, true)
	assertFact(t, result, "evidence.winevent.unexpectedShutdownCount", nil, true)
	assertFact(t, result, "evidence.winevent.nicResetCount", nil, true)
}

func TestNativeWindowsEventLogTruncationMarksUnknown(t *testing.T) {
	result := runWindowsFixtureScript(t, "win_eventlog", `
function Get-WinEvent {
	[CmdletBinding()] param([hashtable]$FilterHashtable, [int]$MaxEvents)
	if ($MaxEvents -ne 50 -or $FilterHashtable.LogName -ne 'System' -or $null -eq $FilterHashtable.StartTime) {
		throw 'incorrect event log scope'
	}
	$wanted = @($FilterHashtable.Id)
	if ($wanted -contains 1074) {
		1..50 | ForEach-Object { [pscustomobject]@{ Id = 1074; Message = 'Ordinary administrative restart'; TimeCreated = (Get-Date).AddSeconds(-$_) } }
		return
	}
	$record = [System.Management.Automation.ErrorRecord]::new(
		[Exception]::new('No synthetic events'), 'NoMatchingEventsFound',
		[System.Management.Automation.ErrorCategory]::ObjectNotFound, $null)
	$PSCmdlet.ThrowTerminatingError($record)
}
`)
	assertFact(t, result, "evidence.winevent.plannedRebootCount", nil, true)
	assertFact(t, result, "evidence.winevent.wuRebootDetected", nil, true)
	assertFact(t, result, "evidence.winevent.unexpectedShutdownCount", 0, false)
	assertFact(t, result, "evidence.winevent.nicResetCount", 0, false)
	assertFact(t, result, "evidence.winevent.lastEventId", 1074, false)
}

func TestWindowsNICScriptExcludesEEEMaxSupportSpeedAndHandlesChineseToggle(t *testing.T) {
	for _, want := range []string{
		"Max.*Speed$",
		"Max Support Speed",
		"关闭|已关闭",
		"开启|已开启",
		"Get-ChildItem -LiteralPath $class -ErrorAction SilentlyContinue",
		"Get-ItemProperty -LiteralPath $subkey.PSPath -ErrorAction SilentlyContinue",
	} {
		if !strings.Contains(windowsNICScript, want) {
			t.Errorf("windowsNICScript missing %q", want)
		}
	}
}
