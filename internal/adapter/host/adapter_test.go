package host

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/magele758/aegisfleet/internal/domain"
)

const (
	linuxDestination = "aegis@linux.tailnet.ts.net"
	macDestination   = "aegis@mac.tailnet.ts.net"
	wslDestination   = "aegis@wsl.tailnet.ts.net"
	failedUnitsCmd   = "systemctl list-units --state=failed --no-legend --no-pager --plain"
	dockerListCmd    = "docker ps -a --format '{{.Names}}|{{.State}}'"
	lsofListenCmd    = "lsof -nP -iTCP '-sTCP:LISTEN' -F n"
	gpuQueryCmd      = "nvidia-smi '--query-gpu=name,memory.used,memory.total,utilization.gpu,temperature.gpu' '--format=csv,noheader,nounits'"
	tailscaleCmd     = "tailscale status --json"
	winBatchCmd      = "PowerShell batch"
	winHandshakeCmd  = "Write-Output OK"
)

type fixtureCommand struct {
	destination string
	command     string
}

type commandFixture struct {
	output string
	err    error
}

type powershellCall struct {
	shell  string
	script string
}

type fixtureRunner struct {
	fixtures        map[fixtureCommand]commandFixture
	sshPorts        map[string]int
	invocations     int
	calls           []fixtureCommand
	controlPaths    []string
	powershellCalls []powershellCall
}

func (r *fixtureRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	r.invocations++
	call := fixtureCommand{command: strings.Join(append([]string{name}, args...), " ")}
	if name == "ssh" {
		separator := slices.Index(args, "--")
		if separator < 0 || separator%2 != 0 || len(args) != separator+3 {
			r.calls = append(r.calls, call)
			return nil, fmt.Errorf("unexpected SSH argument structure: %v", args)
		}

		destination := args[separator+1]
		options := make(map[string]bool)
		var controlPath string
		port := 0
		for i := 0; i < separator; i += 2 {
			switch args[i] {
			case "-o":
				options[args[i+1]] = true
				if value, ok := strings.CutPrefix(args[i+1], "ControlPath="); ok {
					controlPath = value
				}
			case "-p":
				value, err := strconv.Atoi(args[i+1])
				if err != nil || port != 0 || value < 1 || value > 65535 {
					return nil, fmt.Errorf("invalid SSH port option: %q", args[i+1])
				}
				port = value
			default:
				return nil, fmt.Errorf("unexpected SSH option %q", args[i])
			}
		}
		if want := r.sshPorts[destination]; port != want {
			return nil, fmt.Errorf("SSH port = %d, want %d", port, want)
		}
		for _, option := range []string{"BatchMode=yes", "ConnectTimeout=5", "ControlMaster=auto", "ControlPersist=60s", "ServerAliveInterval=5", "ServerAliveCountMax=2"} {
			if !options[option] {
				return nil, fmt.Errorf("missing SSH option %s", option)
			}
		}
		if controlPath == "" {
			return nil, errors.New("missing SSH ControlPath")
		}
		r.controlPaths = append(r.controlPaths, controlPath)
		remote := args[separator+2]
		command, posix := strings.CutPrefix(remote, "LC_ALL=C ")
		if !posix {
			shell, script, err := decodePowerShellCommand(remote)
			if err != nil {
				return nil, err
			}
			script, err = powershellBody(script)
			if err != nil {
				return nil, err
			}
			r.powershellCalls = append(r.powershellCalls, powershellCall{shell, script})
			command = winBatchCmd
			if strings.TrimSpace(script) == winHandshakeCmd {
				command = winHandshakeCmd
			}
		}
		call = fixtureCommand{destination, command}
	}
	r.calls = append(r.calls, call)
	fixture, ok := r.fixtures[call]
	if !ok {
		return nil, fmt.Errorf("unexpected command %q for %q", call.command, call.destination)
	}
	return []byte(fixture.output), fixture.err
}

func decodePowerShellCommand(command string) (shell, script string, err error) {
	args := strings.Fields(command)
	options := []string{"-NoProfile", "-NonInteractive", "-OutputFormat", "Text", "-EncodedCommand"}
	if len(args) != len(options)+2 || (args[0] != "powershell" && args[0] != "pwsh") || !slices.Equal(args[1:len(args)-1], options) {
		return "", "", errors.New("unexpected SSH PowerShell arguments")
	}
	script, err = decodePowerShellPayload(args[len(args)-1])
	return args[0], script, err
}

func decodePowerShellPayload(payload string) (string, error) {
	encoded, err := base64.StdEncoding.DecodeString(payload)
	if err != nil || len(encoded)%2 != 0 {
		return "", errors.New("invalid PowerShell UTF-16LE Base64 payload")
	}
	units := make([]uint16, len(encoded)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(encoded[2*i:])
	}
	return string(utf16.Decode(units)), nil
}

const powershellPrelude = "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); $ProgressPreference='SilentlyContinue'; $ErrorActionPreference='Stop';"

func powershellBody(script string) (string, error) {
	body, ok := strings.CutPrefix(script, powershellPrelude)
	if !ok {
		return "", errors.New("missing PowerShell UTF-8 output or error-handling prelude")
	}
	return body, nil
}

func linuxHost() domain.HostTargetCfg {
	return domain.HostTargetCfg{
		Name: "linux", SSHHost: linuxDestination, Role: "tailscale-linux-nodes", OS: "linux",
		SystemdUnits: []string{"aegis-tunnel@build.service"}, DockerNames: []string{"metrics"}, TunnelPorts: []int{8443, 443},
	}
}

func macHost() domain.HostTargetCfg {
	return domain.HostTargetCfg{
		Name: "mac", SSHHost: macDestination, Role: "tailscale-mac-nodes", OS: "darwin",
		TunnelPorts: []int{8443}, LaunchdLabels: []string{"com.aegis.agent"},
	}
}

func wslHost() domain.HostTargetCfg {
	return domain.HostTargetCfg{Name: "wsl", SSHHost: wslDestination, OS: "windows-wsl2", HasGPU: true}
}

func request(target, kind string, params map[string]string) domain.ProbeRequest {
	return domain.ProbeRequest{
		Plane: domain.PlaneHost, TargetRef: target, ProbeKind: kind, Risk: domain.RiskR0, Params: params,
	}
}

func probe(t *testing.T, adapter *Adapter, req domain.ProbeRequest) domain.ProbeResult {
	t.Helper()
	result, err := adapter.Probe(t.Context(), req)
	if err != nil {
		t.Fatalf("Probe(%q) error: %v", req.ProbeKind, err)
	}
	return result
}

func assertFact(t *testing.T, result domain.ProbeResult, field string, want any, unavailable bool) domain.EvidenceFact {
	t.Helper()
	return assertFactTrust(t, result, field, want, unavailable, domain.TrustAuthenticatedProbe)
}

func assertFactTrust(t *testing.T, result domain.ProbeResult, field string, want any, unavailable bool, trust domain.SourceTrust) domain.EvidenceFact {
	t.Helper()
	for _, fact := range result.Facts {
		if fact.Field != field {
			continue
		}
		if !reflect.DeepEqual(fact.Value, want) || fact.Unavailable != unavailable {
			t.Errorf("%s = %#v (unavailable %t), want %#v (unavailable %t)", field, fact.Value, fact.Unavailable, want, unavailable)
		}
		if fact.SourceTrust != trust || fact.ObservedAt.IsZero() || fact.TargetRef == "" {
			t.Errorf("%s provenance = %#v, want trust %q and observation metadata", field, fact, trust)
		}
		return fact
	}
	t.Fatalf("missing %s in %#v", field, result.Facts)
	return domain.EvidenceFact{}
}

const (
	linuxDisk      = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 100 79 21 79% /\n"
	linuxInodes    = "Filesystem Inodes IUsed IFree IUse% Mounted on\n/dev/sda1 1000 903 97 90% /\n"
	linuxListeners = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\nLISTEN 0 128 127.0.0.1:8443 0.0.0.0:*\nLISTEN 0 128 [::]:18443 [::]:*\n"
)

func TestAdapterRejectsNonR0BeforeLookup(t *testing.T) {
	for _, risk := range []domain.RiskTier{"", domain.RiskR1, domain.RiskR2, domain.RiskR3, "Unknown"} {
		t.Run(fmt.Sprintf("risk_%s", risk), func(t *testing.T) {
			runner := &fixtureRunner{}
			adapter := NewAdapter([]domain.HostTargetCfg{linuxHost()}, runner)
			req := request("unknown-target", "unknown-kind", nil)
			req.Risk = risk
			result, err := adapter.Probe(t.Context(), req)
			if err == nil || !strings.Contains(err.Error(), "R0") {
				t.Fatalf("Probe() error = %v, want R0 guard before lookup or dispatch", err)
			}
			if runner.invocations != 0 || len(result.Facts) != 0 || len(result.RawSnapshot) != 0 {
				t.Fatalf("rejected request produced calls %#v or evidence %#v", runner.calls, result)
			}
		})
	}
}

func TestAdapterRejectsInvalidProbeParametersBeforeExecution(t *testing.T) {
	for _, tc := range []struct {
		name, target, kind, key, value string
		inConfig                       bool
	}{
		{"shell_separator", "linux", "systemd", "unit", "aegis-tunnel@build.service;other", true},
		{"empty_unit", "linux", "systemd", "unit", "", true},
		{"unregistered_unit", "linux", "systemd", "unit", "other.service", false},
		{"container_whitespace", "linux", "docker", "container", "metrics\nother", true},
		{"container_glob", "linux", "docker", "container", "metrics*", true},
		{"unregistered_container", "linux", "docker", "container", "other", false},
		{"port_zero", "linux", "tunnel", "port", "0", true},
		{"port_overflow", "linux", "tunnel", "port", "65536", true},
		{"port_extra_tokens", "linux", "tunnel", "port", "8443 443", false},
		{"unregistered_port", "linux", "tunnel", "port", "22", false},
		{"launchd_namespace", "mac", "launchd", "label", "system/com.aegis.agent", true},
		{"unregistered_label", "mac", "launchd", "label", "com.other", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fixtureRunner{}
			linux, mac := linuxHost(), macHost()
			if tc.inConfig {
				switch tc.kind {
				case "systemd":
					linux.SystemdUnits = append(linux.SystemdUnits, tc.value)
				case "docker":
					linux.DockerNames = append(linux.DockerNames, tc.value)
				case "tunnel":
					port, err := strconv.Atoi(tc.value)
					if err != nil {
						t.Fatal(err)
					}
					linux.TunnelPorts = append(linux.TunnelPorts, port)
				case "launchd":
					mac.LaunchdLabels = append(mac.LaunchdLabels, tc.value)
				}
			}
			adapter := NewAdapter([]domain.HostTargetCfg{linux, mac}, runner)
			if _, err := adapter.Probe(t.Context(), request(tc.target, tc.kind, map[string]string{tc.key: tc.value})); err == nil {
				t.Fatal("invalid probe parameters accepted")
			}
			if runner.invocations != 0 {
				t.Fatalf("invalid parameters reached command runner: %#v", runner.calls)
			}
		})
	}
}

func TestLinuxProbes(t *testing.T) {
	const unit = "aegis-tunnel@build.service"
	runner := &fixtureRunner{fixtures: map[fixtureCommand]commandFixture{
		{linuxDestination, "df -P /"}:                                          {output: linuxDisk},
		{linuxDestination, "df -Pi /"}:                                         {output: linuxInodes},
		{linuxDestination, "systemctl show --property=ActiveState -- " + unit}: {output: "ActiveState=active\n"},
		{linuxDestination, failedUnitsCmd}:                                     {output: "a.service loaded failed failed A\nb.service loaded failed failed B\n"},
		{linuxDestination, dockerListCmd}:                                      {output: "metrics-backup|exited\nmetrics|running\n"},
		{linuxDestination, "ss -tln"}:                                          {output: linuxListeners},
	}}
	adapter := NewAdapter([]domain.HostTargetCfg{linuxHost()}, runner)
	if got := adapter.Plane(); got != domain.PlaneHost {
		t.Errorf("Plane() = %s, want %s", got, domain.PlaneHost)
	}

	disk := probe(t, adapter, request("linux", "disk", nil))
	assertFact(t, disk, "evidence.disk.usedPercent", 79, false)
	assertFact(t, disk, "evidence.disk.inodeUsedPercent", 90, false)
	if !strings.Contains(string(disk.RawSnapshot), linuxDisk) || !strings.Contains(string(disk.RawSnapshot), linuxInodes) || disk.Truncated {
		t.Errorf("unexpected disk snapshot: %#v", disk)
	}

	systemd := probe(t, adapter, request("linux", "systemd", map[string]string{"unit": unit}))
	state := assertFact(t, systemd, "evidence.systemd.unitState", "active", false)
	if expected := "host:systemd/tailscale-linux-nodes/" + unit; state.TargetRef != expected {
		t.Errorf("unit state ref = %q, want %q", state.TargetRef, expected)
	}
	assertFact(t, systemd, "evidence.systemd.failedCount", 2, false)

	docker := probe(t, adapter, request("linux", "docker", map[string]string{"container": "metrics"}))
	assertFact(t, docker, "evidence.docker.state", "running", false)

	openPort := probe(t, adapter, request("linux", "tunnel", map[string]string{"port": "8443"}))
	assertFact(t, openPort, "evidence.tunnel.portOpen", true, false)
	closedPort := probe(t, adapter, request("linux", "tunnel", map[string]string{"port": "443"}))
	assertFact(t, closedPort, "evidence.tunnel.portOpen", false, false)

	for _, path := range runner.controlPaths[1:] {
		if path != runner.controlPaths[0] {
			t.Fatalf("SSH observations for the same host use different ControlPaths: %v", runner.controlPaths)
		}
	}
}

func TestBracketedIPv6SSHDestination(t *testing.T) {
	host := linuxHost()
	host.SSHHost = "reader@[2001:db8::1]"
	host.SSHPort = 2222
	runner := &fixtureRunner{
		sshPorts: map[string]int{"reader@2001:db8::1": host.SSHPort},
		fixtures: map[fixtureCommand]commandFixture{
			{"reader@2001:db8::1", dockerListCmd}: {output: "metrics|running\n"},
		},
	}
	adapter := NewAdapter([]domain.HostTargetCfg{host}, runner)
	result := probe(t, adapter, request("linux", "docker", map[string]string{"container": "metrics"}))
	assertFact(t, result, "evidence.docker.state", "running", false)
}

func TestDarwinProbes(t *testing.T) {
	runner := &fixtureRunner{fixtures: map[fixtureCommand]commandFixture{
		{macDestination, "df -P /"}:                                {output: "Filesystem 512-blocks Used Available Capacity Mounted on\n/dev/disk3s1s1 100 79 21 79% /\n"},
		{macDestination, "df -Pi /"}:                               {output: "Filesystem 512-blocks Used Available Capacity iused ifree %iused Mounted on\n/dev/disk3s1s1 100 79 21 79% 30 70 30% /\n"},
		{macDestination, lsofListenCmd}:                            {output: "p123\nPTCP\nn*:8443\n"},
		{macDestination, "launchctl print system/com.aegis.agent"}: {output: "system/com.aegis.agent = {\n\tstate = running\n}\n"},
	}}
	adapter := NewAdapter([]domain.HostTargetCfg{macHost()}, runner)
	disk := probe(t, adapter, request("mac", "disk", nil))
	assertFact(t, disk, "evidence.disk.usedPercent", 79, false)
	assertFact(t, disk, "evidence.disk.inodeUsedPercent", 30, false)

	tunnel := probe(t, adapter, request("mac", "tunnel", map[string]string{"port": "8443"}))
	assertFact(t, tunnel, "evidence.tunnel.portOpen", true, false)

	launchd := probe(t, adapter, request("mac", "launchd", map[string]string{"label": "com.aegis.agent"}))
	assertFact(t, launchd, "evidence.launchd.state", "running", false)
}

func TestDarwinTunnelFallsBackToFullListenerTable(t *testing.T) {
	const table = "Active Internet connections (including servers)\n" +
		"Proto Recv-Q Send-Q Local Address Foreign Address (state)\n" +
		"tcp46 0 0 *.8443 *.* LISTEN\n" +
		"tcp4 0 0 127.0.0.1.443 127.0.0.1.45166 ESTABLISHED\n"
	host := macHost()
	host.TunnelPorts = []int{8443, 443}
	runner := &fixtureRunner{fixtures: map[fixtureCommand]commandFixture{
		{macDestination, lsofListenCmd}:        {output: "p123\nPTCP\nn*:18443\n"},
		{macDestination, "netstat -an -p tcp"}: {output: table},
	}}
	adapter := NewAdapter([]domain.HostTargetCfg{host}, runner)
	result := probe(t, adapter, request("mac", "tunnel", nil))
	byRef := make(map[string]domain.EvidenceFact)
	for _, fact := range result.Facts {
		if fact.Field == "evidence.tunnel.portOpen" {
			byRef[fact.TargetRef] = fact
		}
	}
	for ref, want := range map[string]bool{
		"host:tunnel/tailscale-mac-nodes/8443": true,
		"host:tunnel/tailscale-mac-nodes/443":  false,
	} {
		fact, ok := byRef[ref]
		if !ok || fact.Unavailable || fact.Value != want {
			t.Errorf("listener at %q = %#v, want available %t", ref, fact, want)
		}
	}
}

func TestUnrecognizedServiceStatesAreUntrusted(t *testing.T) {
	const unrecognized = "active with operator instructions"
	for _, tc := range []struct {
		host     domain.HostTargetCfg
		kind     string
		field    string
		fixtures map[fixtureCommand]commandFixture
	}{
		{
			linuxHost(), "systemd", "evidence.systemd.unitState",
			map[fixtureCommand]commandFixture{
				{linuxDestination, "systemctl show --property=ActiveState -- aegis-tunnel@build.service"}: {output: "ActiveState=" + unrecognized + "\n"},
				{linuxDestination, failedUnitsCmd}: {},
			},
		},
		{
			macHost(), "launchd", "evidence.launchd.state",
			map[fixtureCommand]commandFixture{
				{macDestination, "launchctl print system/com.aegis.agent"}: {output: "system/com.aegis.agent = {\n\tstate = " + unrecognized + "\n}\n"},
			},
		},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			adapter := NewAdapter([]domain.HostTargetCfg{tc.host}, &fixtureRunner{fixtures: tc.fixtures})
			result, err := adapter.Probe(t.Context(), request(tc.host.Name, tc.kind, nil))
			if err == nil || strings.Contains(err.Error(), unrecognized) {
				t.Fatalf("Probe() error = %v, want generic unrecognized-state error", err)
			}
			assertFactTrust(t, result, tc.field, unrecognized, false, domain.TrustUntrustedText)
			if !strings.Contains(string(result.RawSnapshot), unrecognized) {
				t.Errorf("unrecognized state missing from raw snapshot: %q", result.RawSnapshot)
			}
			if tc.kind == "systemd" {
				assertFact(t, result, "evidence.systemd.failedCount", 0, false)
			}
		})
	}
}

func TestUnrecognizedDockerStateStaysInSnapshot(t *testing.T) {
	for _, state := range []string{"running with operator instructions", "missing"} {
		t.Run(state, func(t *testing.T) {
			output := "metrics|" + state + "\n"
			runner := &fixtureRunner{fixtures: map[fixtureCommand]commandFixture{
				{linuxDestination, dockerListCmd}: {output: output},
			}}
			adapter := NewAdapter([]domain.HostTargetCfg{linuxHost()}, runner)
			result, err := adapter.Probe(t.Context(), request("linux", "docker", nil))
			if err == nil || len(result.Facts) != 1 || string(result.RawSnapshot) != output {
				t.Fatalf("Probe() = %#v, %v, want raw-only invalid container state", result, err)
			}
			assertFact(t, result, "evidence.os", "linux", false)
		})
	}
}

func TestWSL2GPUReportsUnavailableIndependentlyOfZero(t *testing.T) {
	runner := &fixtureRunner{fixtures: map[fixtureCommand]commandFixture{
		{wslDestination, gpuQueryCmd}: {output: "NVIDIA RTX 4090, 0, 24564, [N/A], [Not Supported]\n"},
	}}
	adapter := NewAdapter([]domain.HostTargetCfg{wslHost()}, runner)
	gpu := probe(t, adapter, request("wsl", "gpu", nil))
	assertFactTrust(t, gpu, "evidence.gpu.name", "NVIDIA RTX 4090", false, domain.TrustUntrustedText)
	assertFact(t, gpu, "evidence.gpu.memoryUsedMiB", int64(0), false)
	assertFact(t, gpu, "evidence.gpu.memoryTotalMiB", int64(24564), false)
	assertFact(t, gpu, "evidence.gpu.utilizationPercent", nil, true)
	assertFact(t, gpu, "evidence.gpu.temperatureCelsius", nil, true)
}

func TestGPUProbeOnHostWithoutGPU(t *testing.T) {
	runner := &fixtureRunner{}
	adapter := NewAdapter([]domain.HostTargetCfg{linuxHost()}, runner)
	result := probe(t, adapter, request("linux", "gpu", nil))
	for _, field := range []string{"name", "memoryUsedMiB", "memoryTotalMiB", "utilizationPercent", "temperatureCelsius"} {
		assertFact(t, result, "evidence.gpu."+field, nil, true)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("GPU probe on host without GPU ran commands: %#v", runner.calls)
	}
}

func TestTailscalePath(t *testing.T) {
	for _, tc := range []struct {
		name, fields string
		want         any
		online       bool
		unavailable  bool
	}{
		{"derp", `"Online":true,"Active":true,"Relay":"sin"`, "derp", true, false},
		{"direct", `"Online":true,"Active":true,"Relay":"sin","CurAddr":"198.51.100.2:41641"`, "direct", true, false},
		{"offline", `"Online":false,"Relay":"sin"`, "offline", false, false},
		{"idle", `"Online":true,"Active":false,"Relay":"sin"`, nil, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fixtureRunner{fixtures: map[fixtureCommand]commandFixture{
				{"", tailscaleCmd}: {output: `{"Self":{"HostName":"hub","Online":true},"Peer":{"nodekey:peer":{"HostName":"linux","DNSName":"linux.tailnet.ts.net.",` + tc.fields + `}}}`},
			}}
			adapter := NewAdapter([]domain.HostTargetCfg{linuxHost()}, runner)
			status := probe(t, adapter, request("linux", "tailscale", nil))
			assertFact(t, status, "evidence.tailscale.path", tc.want, tc.unavailable)
			assertFact(t, status, "evidence.tailscale.selfOnline", tc.online, false)
			if !reflect.DeepEqual(runner.calls, []fixtureCommand{{"", tailscaleCmd}}) {
				t.Fatalf("Tailscale path used unexpected commands: %#v", runner.calls)
			}
		})
	}
}

func TestTailscaleSnapshotIncludesOnlyMatchedNode(t *testing.T) {
	host := linuxHost()
	host.TailscaleNode = "observer.tailnet.ts.net"
	peers := map[string]any{
		"explicit": map[string]any{
			"HostName": "observer", "DNSName": "observer.tailnet.ts.net.",
			"Online": true, "Active": true, "Relay": "sin", "PeerRelay": "", "CurAddr": "",
		},
		"ssh-destination": map[string]any{
			"DNSName": "linux.tailnet.ts.net.", "Online": false,
		},
	}
	for i := range 100 {
		peers[fmt.Sprintf("peer-%d", i)] = map[string]any{
			"HostName": "unrelated-" + strings.Repeat("x", 300),
			"Online":   true,
		}
	}
	output, err := json.Marshal(map[string]any{"Peer": peers})
	if err != nil || len(output) < 30*1024 {
		t.Fatalf("large Tailscale fixture = %d bytes, error %v", len(output), err)
	}
	runner := &fixtureRunner{fixtures: map[fixtureCommand]commandFixture{
		{"", tailscaleCmd}: {output: string(output)},
	}}
	adapter := NewAdapter([]domain.HostTargetCfg{host}, runner)
	status := probe(t, adapter, request(host.Name, "tailscale", nil))
	assertFact(t, status, "evidence.tailscale.selfOnline", true, false)
	assertFact(t, status, "evidence.tailscale.path", "derp", false)
	if status.Truncated || len(status.RawSnapshot) >= 1024 {
		t.Fatalf("Tailscale snapshot len = %d, truncated = %t", len(status.RawSnapshot), status.Truncated)
	}
	var summary map[string]any
	if err := json.Unmarshal(status.RawSnapshot, &summary); err != nil {
		t.Fatalf("decode matched-node summary: %v", err)
	}
	want := map[string]any{
		"host_name": "observer", "dns_name": "observer.tailnet.ts.net.", "online": true,
		"active": true, "path": "derp", "relay": "sin", "peer_relay": "",
	}
	if !reflect.DeepEqual(summary, want) {
		t.Errorf("Tailscale snapshot = %#v, want %#v", summary, want)
	}
}

func TestTailscaleFallsBackFromExplicitNodeToSSHThenName(t *testing.T) {
	const output = `{"Peer":{"ssh":{"DNSName":"linux.tailnet.ts.net.","Online":true},"name":{"HostName":"linux-name","Online":false}}}`
	host := linuxHost()
	host.Name = "linux-name"
	host.SSHHost = linuxDestination
	host.TailscaleNode = "absent.tailnet.ts.net"
	runner := &fixtureRunner{fixtures: map[fixtureCommand]commandFixture{
		{"", tailscaleCmd}: {output: output},
	}}
	status := probe(t, NewAdapter([]domain.HostTargetCfg{host}, runner), request(host.Name, "tailscale", nil))
	assertFact(t, status, "evidence.tailscale.selfOnline", true, false)

	host.SSHHost = "linux-alias"
	host.TailscaleNode = ""
	runner = &fixtureRunner{fixtures: map[fixtureCommand]commandFixture{
		{"", tailscaleCmd}: {output: output},
	}}
	status = probe(t, NewAdapter([]domain.HostTargetCfg{host}, runner), request(host.Name, "tailscale", nil))
	assertFact(t, status, "evidence.tailscale.selfOnline", false, false)
}

func TestTailscaleAbsentIPOrFQDNDoesNotMatchPeerByName(t *testing.T) {
	const output = `{"Peer":{"other":{"HostName":"linux-name","DNSName":"other.tailnet.ts.net.","TailscaleIPs":["100.64.0.8"],"Online":true}}}`
	for _, destination := range []string{"100.64.0.9", "missing.tailnet.ts.net", "aegis@missing.tailnet.ts.net"} {
		t.Run(destination, func(t *testing.T) {
			host := linuxHost()
			host.Name = "linux-name"
			host.SSHHost = destination
			runner := &fixtureRunner{fixtures: map[fixtureCommand]commandFixture{
				{"", tailscaleCmd}: {output: output},
			}}
			result, err := NewAdapter([]domain.HostTargetCfg{host}, runner).Probe(t.Context(), request(host.Name, "tailscale", nil))
			if err == nil {
				t.Fatal("Probe() succeeded, want absent Tailscale node")
			}
			assertNoAvailableTailscaleFacts(t, result)
		})
	}

	host := linuxHost()
	host.Name = "linux-name"
	host.SSHHost = linuxDestination
	host.TailscaleNode = "absent.tailnet.ts.net"
	runner := &fixtureRunner{fixtures: map[fixtureCommand]commandFixture{
		{"", tailscaleCmd}: {output: output},
	}}
	result, err := NewAdapter([]domain.HostTargetCfg{host}, runner).Probe(t.Context(), request(host.Name, "tailscale", nil))
	if err == nil {
		t.Fatal("Probe() succeeded, want configured Tailscale node to stay unmatched")
	}
	assertNoAvailableTailscaleFacts(t, result)
}

func assertNoAvailableTailscaleFacts(t *testing.T, result domain.ProbeResult) {
	t.Helper()
	for _, fact := range result.Facts {
		if strings.HasPrefix(fact.Field, "evidence.tailscale.") && !fact.Unavailable {
			t.Errorf("absent IP/FQDN attached another peer: %#v", fact)
		}
	}
}

func TestRawSnapshotTruncationDoesNotCutParsedEvidence(t *testing.T) {
	const limit = 16 * 1024
	for _, tc := range []struct {
		name      string
		size      int
		truncated bool
	}{
		{"exact_limit", limit, false},
		{"above_limit", limit + 4096, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			used := strings.Repeat("x", tc.size-len(linuxDisk)-len(linuxInodes)-1) + "\n" + linuxDisk
			raw := used + linuxInodes
			runner := &fixtureRunner{fixtures: map[fixtureCommand]commandFixture{
				{linuxDestination, "df -P /"}:  {output: used},
				{linuxDestination, "df -Pi /"}: {output: linuxInodes},
			}}
			adapter := NewAdapter([]domain.HostTargetCfg{linuxHost()}, runner)
			status := probe(t, adapter, request("linux", "disk", nil))
			if status.Truncated != tc.truncated || string(status.RawSnapshot) != raw[:limit] {
				t.Fatalf("snapshot len = %d, truncated = %t, want matching %d-byte prefix and truncated = %t", len(status.RawSnapshot), status.Truncated, limit, tc.truncated)
			}
			assertFact(t, status, "evidence.disk.usedPercent", 79, false)
			assertFact(t, status, "evidence.disk.inodeUsedPercent", 90, false)
		})
	}
}

func TestAllKeepsOtherEvidenceWhenACollectorFails(t *testing.T) {
	const unit = "aegis-tunnel@build.service"
	host := linuxHost()
	host.DockerNames = []string{"metrics", "metrics-backup"}
	host.TunnelPorts = []int{8443}
	dockerErr := errors.New("docker unavailable")
	runner := &fixtureRunner{fixtures: map[fixtureCommand]commandFixture{
		{linuxDestination, "df -P /"}:                                          {output: linuxDisk},
		{linuxDestination, "df -Pi /"}:                                         {output: linuxInodes},
		{linuxDestination, "systemctl show --property=ActiveState -- " + unit}: {output: "ActiveState=failed\n"},
		{linuxDestination, systemdRestartsCmd(unit)}:                           {output: ""},
		{linuxDestination, failedUnitsCmd}:                                     {output: unit + " loaded failed failed A\n"},
		{linuxDestination, dockerListCmd}:                                      {err: dockerErr},
		{linuxDestination, "ss -tln"}:                                          {output: linuxListeners},
		{"", tailscaleCmd}:                                                     {output: `{"Peer":{"nodekey:peer":{"DNSName":"linux.tailnet.ts.net.","Online":true,"Active":true,"Relay":"sin"}}}`},
	}}
	adapter := NewAdapter([]domain.HostTargetCfg{host}, runner)
	result, err := adapter.Probe(t.Context(), request("linux", "all", nil))
	if !errors.Is(err, dockerErr) {
		t.Fatalf("all error = %v, want wrapped docker failure", err)
	}
	assertFact(t, result, "evidence.disk.usedPercent", 79, false)
	assertFact(t, result, "evidence.disk.inodeUsedPercent", 90, false)
	assertFact(t, result, "evidence.systemd.unitState", "failed", false)
	assertFact(t, result, "evidence.systemd.restartsIn600s", nil, true)
	assertFact(t, result, "evidence.systemd.failedCount", 1, false)
	assertFact(t, result, "evidence.tunnel.portOpen", true, false)
	assertFact(t, result, "evidence.tailscale.path", "derp", false)
	assertFact(t, result, "evidence.os", "linux", false)
	assertFact(t, result, "evidence.ssh.reachable", true, false)
	if len(runner.calls) == 0 || runner.calls[0] != (fixtureCommand{"", tailscaleCmd}) {
		t.Fatalf("all must start with local Tailscale status: %#v", runner.calls)
	}
	calls := make(map[fixtureCommand]int)
	for _, call := range runner.calls {
		calls[call]++
	}
	for command := range runner.fixtures {
		if calls[command] != 1 {
			t.Errorf("all called %#v %d times, want 1", command, calls[command])
		}
		delete(calls, command)
	}
	if len(calls) > 0 {
		t.Errorf("all issued unexpected commands: %#v", calls)
	}
}

func TestAllReportsUnreachableSSHAlongsideOnlineTailscale(t *testing.T) {
	const sshDestination = "aegis@ssh-node.example.invalid"
	host := domain.HostTargetCfg{Name: "linux", SSHHost: sshDestination, OS: "linux"}
	sshErr := errors.New("connection timed out")
	runner := &fixtureRunner{fixtures: map[fixtureCommand]commandFixture{
		{"", tailscaleCmd}:               {output: `{"Peer":{"fixture":{"DNSName":"ssh-node.example.invalid.","HostName":"linux","Online":true}}}`},
		{sshDestination, "df -P /"}:      {err: sshErr},
		{sshDestination, "df -Pi /"}:     {err: sshErr},
		{sshDestination, failedUnitsCmd}: {err: sshErr},
	}}
	adapter := NewAdapter([]domain.HostTargetCfg{host}, runner)
	result, err := adapter.Probe(t.Context(), request(host.Name, "all", nil))
	if !errors.Is(err, sshErr) {
		t.Fatalf("Probe() error = %v, want SSH error", err)
	}
	assertFact(t, result, "evidence.tailscale.selfOnline", true, false)
	assertFact(t, result, "evidence.ssh.reachable", false, false)
	if len(runner.calls) < 2 || runner.calls[0] != (fixtureCommand{"", tailscaleCmd}) {
		t.Fatalf("all must start with Tailscale before remote attempts: %#v", runner.calls)
	}
}

func TestAllPOSIXCanceledOrDeadlineSSHIsUnavailable(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"deadline", context.DeadlineExceeded},
		{"canceled", context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := linuxHost()
			runner := &fixtureRunner{fixtures: map[fixtureCommand]commandFixture{
				{"", tailscaleCmd}:            {output: `{"Peer":{"fixture":{"DNSName":"linux.tailnet.ts.net.","Online":true}}}`},
				{linuxDestination, "df -P /"}: {err: tc.err},
			}}
			result, err := NewAdapter([]domain.HostTargetCfg{host}, runner).Probe(t.Context(), request(host.Name, "all", nil))
			if !errors.Is(err, tc.err) {
				t.Fatalf("Probe() error = %v, want %v", err, tc.err)
			}
			assertFact(t, result, "evidence.ssh.reachable", nil, true)
		})
	}
}

func TestLiteralRoleAtDoesNotCollideWithMultiHostScope(t *testing.T) {
	hosts := configureHosts([]domain.HostTargetCfg{
		{Name: "solo", SSHHost: "solo.example.invalid", Role: "office@edge", OS: "linux", SystemdUnits: []string{"nginx"}},
		{Name: "edge", SSHHost: "edge.example.invalid", Role: "office", OS: "linux", SystemdUnits: []string{"nginx"}},
		{Name: "core", SSHHost: "core.example.invalid", Role: "office", OS: "linux", SystemdUnits: []string{"nginx"}},
	})
	if len(hosts) != 3 {
		t.Fatalf("configureHosts() = %d hosts, want 3", len(hosts))
	}
	literal := hosts[0].resourceRef("systemd", "nginx")
	multi := hosts[1].resourceRef("systemd", "nginx")
	if hosts[0].scope != "office%40edge" {
		t.Fatalf("literal role scope = %q, want office%%40edge", hosts[0].scope)
	}
	if hosts[1].scope != "office@edge" {
		t.Fatalf("multi-host scope = %q, want office@edge", hosts[1].scope)
	}
	if literal == multi {
		t.Fatalf("literal role office@edge collided with multi-host office/edge: %q", literal)
	}
}

func TestAllStopsRemoteAttemptsAfterSSHTransportFailure(t *testing.T) {
	sshErr := exec.CommandContext(t.Context(), "sh", "-c", "exit 255").Run()
	var exitErr *exec.ExitError
	if !errors.As(sshErr, &exitErr) || exitErr.ExitCode() != 255 {
		t.Fatalf("synthetic SSH exit status = %v, want exit 255", sshErr)
	}
	host := linuxHost()
	runner := &fixtureRunner{fixtures: map[fixtureCommand]commandFixture{
		{"", tailscaleCmd}:            {output: `{"Peer":{"fixture":{"DNSName":"linux.tailnet.ts.net.","HostName":"linux","Online":false}}}`},
		{linuxDestination, "df -P /"}: {err: sshErr},
	}}
	adapter := NewAdapter([]domain.HostTargetCfg{host}, runner)
	result, err := adapter.Probe(t.Context(), request(host.Name, "all", nil))
	if !errors.Is(err, sshErr) {
		t.Fatalf("Probe() error = %v, want the initial SSH transport failure", err)
	}
	assertFact(t, result, "evidence.tailscale.selfOnline", false, false)
	assertFact(t, result, "evidence.ssh.reachable", false, false)
	want := []fixtureCommand{{"", tailscaleCmd}, {linuxDestination, "df -P /"}}
	if !slices.Equal(runner.calls, want) || runner.invocations != len(want) {
		t.Fatalf("Probe() commands = %#v (%d attempts), want %#v", runner.calls, runner.invocations, want)
	}
}

func TestDiscoverRetainsRegisteredResourcesAndReachability(t *testing.T) {
	const (
		linuxRef  = "host:host/tailscale-linux-nodes/linux"
		macRef    = "host:host/tailscale-mac-nodes/mac"
		unitRef   = "host:systemd/tailscale-linux-nodes/aegis-tunnel@build.service"
		dockerRef = "host:docker/tailscale-linux-nodes/metrics"
		tunnelRef = "host:tunnel/tailscale-linux-nodes/8443"
		macJobRef = "host:launchd/tailscale-mac-nodes/com.aegis.agent"
	)
	runner := &fixtureRunner{fixtures: map[fixtureCommand]commandFixture{
		{linuxDestination, "true"}: {},
		{macDestination, "true"}:   {err: errors.New("connection timed out")},
		{linuxDestination, "systemctl show --property=ActiveState -- aegis-tunnel@build.service"}: {output: "ActiveState=active\n"},
		{linuxDestination, failedUnitsCmd}: {output: ""},
	}}
	adapter := NewAdapter([]domain.HostTargetCfg{linuxHost(), macHost()}, runner)
	graph, err := adapter.Discover(t.Context())
	if err != nil {
		t.Fatalf("Discover() error: %v", err)
	}
	if want := []fixtureCommand{{linuxDestination, "true"}, {macDestination, "true"}}; len(runner.calls) != len(want) || !slices.Contains(runner.calls, want[0]) || !slices.Contains(runner.calls, want[1]) {
		t.Fatalf("Discover() command calls = %#v, want %#v", runner.calls, want)
	}
	nodes := make(map[string]domain.ResourceNode, len(graph.Nodes))
	for _, node := range graph.Nodes {
		if _, duplicate := nodes[node.Ref]; duplicate {
			t.Errorf("duplicate discovered node ref %q", node.Ref)
		}
		if node.Plane != domain.PlaneHost {
			t.Errorf("node %q plane = %q, want %q", node.Ref, node.Plane, domain.PlaneHost)
		}
		nodes[node.Ref] = node
	}
	for ref, kind := range map[string]string{
		linuxRef: "tailscale_device", macRef: "tailscale_device", unitRef: "systemd_unit", dockerRef: "docker_container", tunnelRef: "ssh_tunnel", macJobRef: "launchd_job",
	} {
		if got := nodes[ref].Kind; got != kind {
			t.Errorf("node %q kind = %q, want %q", ref, got, kind)
		}
	}
	if nodes[linuxRef].Labels["reachable"] != "true" || nodes[macRef].Labels["reachable"] != "false" {
		t.Errorf("incorrect host reachability labels: linux = %#v, mac = %#v", nodes[linuxRef].Labels, nodes[macRef].Labels)
	}
	for _, expected := range []domain.ResourceEdge{
		{Src: linuxRef, Dst: unitRef, Rel: "runs_on"},
		{Src: linuxRef, Dst: dockerRef, Rel: "runs_on"},
		{Src: linuxRef, Dst: tunnelRef, Rel: "tunnels_to"},
	} {
		if !slices.Contains(graph.Edges, expected) {
			t.Errorf("missing discovered edge %#v", expected)
		}
	}

	result := probe(t, adapter, request(unitRef, "systemd", nil))
	state := assertFact(t, result, "evidence.systemd.unitState", "active", false)
	if state.TargetRef != unitRef {
		t.Errorf("probe of discovered ref %q returned unit state for %q", unitRef, state.TargetRef)
	}
}

func TestFailedObservationDoesNotPublishFalseHealthFacts(t *testing.T) {
	runner := &fixtureRunner{fixtures: map[fixtureCommand]commandFixture{
		{linuxDestination, "ss -tln"}:     {err: errors.New("ss unavailable")},
		{linuxDestination, lsofListenCmd}: {err: errors.New("lsof unavailable")},
		{"", tailscaleCmd}:                {output: `{"Peer":{"nodekey:other":{"DNSName":"other.tailnet.ts.net.","Online":false}}}`},
	}}
	adapter := NewAdapter([]domain.HostTargetCfg{linuxHost()}, runner)
	for _, req := range []domain.ProbeRequest{
		request("linux", "tunnel", map[string]string{"port": "8443"}),
		request("linux", "tailscale", nil),
	} {
		result, err := adapter.Probe(t.Context(), req)
		if err == nil {
			t.Errorf("%s returned no error for a failed observation", req.ProbeKind)
		}
		assertFact(t, result, "evidence.os", "linux", false)
		for _, fact := range result.Facts {
			if !fact.Unavailable && fact.Field != "evidence.os" {
				t.Errorf("%s published an available fact after a failed observation: %#v", req.ProbeKind, fact)
			}
		}
	}
}

func systemdRestartsCmd(unit string) string {
	return "journalctl --system --no-pager --quiet --since=-600s --output=json --output-fields=MESSAGE_ID _PID=1 UNIT=" +
		unit + " MESSAGE_ID=" + systemdUnitStartedMessageID
}

func TestSystemdProbeReportsRestartsIn600s(t *testing.T) {
	const (
		unit  = "aegis-tunnel@build.service"
		field = "evidence.systemd.restartsIn600s"
	)
	host := linuxHost()
	host.SSHHost = "aegis@systemd-node.example.invalid"
	dest := host.SSHHost
	for _, tc := range []struct {
		name        string
		journal     commandFixture
		want        any
		unavailable bool
	}{
		{
			name:        "empty journal fails closed as unavailable",
			journal:     commandFixture{output: ""},
			want:        nil,
			unavailable: true,
		},
		{
			name: "two restarts",
			journal: commandFixture{output: strings.Join([]string{
				`{"__CURSOR":"c1","__REALTIME_TIMESTAMP":"1700000000000000","MESSAGE_ID":"` + systemdUnitStartedMessageID + `"}`,
				"",
				`{"__CURSOR":"c2","MESSAGE_ID":"` + systemdUnitStartedMessageID + `"}`,
			}, "\n") + "\n"},
			want:        2,
			unavailable: false,
		},
		{
			name:        "journalctl failure",
			journal:     commandFixture{err: errors.New("permission denied")},
			want:        nil,
			unavailable: true,
		},
		{
			name:        "malformed JSON line",
			journal:     commandFixture{output: `{"MESSAGE_ID":"` + systemdUnitStartedMessageID + `"}` + "\n{not-json\n"},
			want:        nil,
			unavailable: true,
		},
		{
			name:        "unexpected MESSAGE_ID",
			journal:     commandFixture{output: `{"MESSAGE_ID":"00000000000000000000000000000000"}` + "\n"},
			want:        nil,
			unavailable: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fixtureRunner{fixtures: map[fixtureCommand]commandFixture{
				{dest, "systemctl show --property=ActiveState -- " + unit}: {output: "ActiveState=active\n"},
				{dest, systemdRestartsCmd(unit)}:                           tc.journal,
				{dest, failedUnitsCmd}:                                     {output: ""},
			}}
			result := probe(t, NewAdapter([]domain.HostTargetCfg{host}, runner), request(host.Name, "systemd", map[string]string{"unit": unit}))
			assertFact(t, result, "evidence.systemd.unitState", "active", false)
			assertFact(t, result, "evidence.systemd.failedCount", 0, false)
			fact := assertFactTrust(t, result, field, tc.want, tc.unavailable, domain.TrustAuthenticatedProbe)
			if wantRef := "host:systemd/tailscale-linux-nodes/" + unit; fact.TargetRef != wantRef {
				t.Errorf("%s ref = %q, want %q", field, fact.TargetRef, wantRef)
			}
			if result.Truncated || strings.Contains(string(result.RawSnapshot), systemdUnitStartedMessageID) {
				t.Errorf("journalctl output polluted RawSnapshot: %q", result.RawSnapshot)
			}
		})
	}
}
