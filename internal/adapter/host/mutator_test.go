package host

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
)

const mutationTestDestination = "aegis@node.example.invalid"

type mutationTestRunner struct {
	calls int
	run   func(command string) ([]byte, error)
}

func (r *mutationTestRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	r.calls++
	want := []string{
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=5",
		"-o", "ServerAliveInterval=5",
		"-o", "ServerAliveCountMax=2",
		"-o", "ControlMaster=auto",
		"-o", "ControlPersist=60s",
		"-o", "ControlPath=~/.ssh/af-%C",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UpdateHostKeys=no",
		"-o", "ClearAllForwardings=yes",
		"-o", "ForwardAgent=no",
		"-o", "ForwardX11=no",
		"-o", "PermitLocalCommand=no",
		"-o", "RequestTTY=no",
		"-p", "2222", "--", mutationTestDestination,
	}
	if name != "ssh" || len(args) != len(want)+1 || !slices.Equal(args[:len(want)], want) {
		return nil, fmt.Errorf("unexpected SSH invocation %s %q", name, args)
	}
	if r.run == nil {
		return nil, errors.New("unexpected SSH call")
	}
	return r.run(args[len(want)])
}

func mutationTestHost() domain.HostTargetCfg {
	return domain.HostTargetCfg{
		Name: "sample", SSHHost: mutationTestDestination, SSHPort: 2222, OS: "linux",
		Role: "tailscale-linux-nodes", SystemdUnits: []string{"aegis-sample.service", "tunnel-sample.service"},
		DockerNames: []string{"aegis-sample"}, TunnelPorts: []int{4848},
	}
}

func mutationTestRequest() domain.ActionRequest {
	return domain.ActionRequest{
		StepKey: "sample-step", TargetRef: "sample", Plane: domain.PlaneHost, Risk: domain.RiskR1, HubID: "sample-hub",
		ActionKind: domain.ActionRestartAllowlistedUnit, RollbackKind: domain.RollbackStopUnit,
		FencingToken: 7, LeaseExpiresAt: time.Now().Add(time.Hour),
		Params: map[string]string{"unit": "aegis-sample.service"},
	}
}

func mutationEntrypoints(m *Mutator) []struct {
	name   string
	invoke func(context.Context, domain.ActionRequest) error
} {
	return []struct {
		name   string
		invoke func(context.Context, domain.ActionRequest) error
	}{
		{"DryRun", func(ctx context.Context, req domain.ActionRequest) error {
			_, err := m.DryRun(ctx, req)
			return err
		}},
		{"Snapshot", func(ctx context.Context, req domain.ActionRequest) error {
			_, err := m.Snapshot(ctx, req)
			return err
		}},
		{"Execute", func(ctx context.Context, req domain.ActionRequest) error {
			_, err := m.Execute(ctx, req)
			return err
		}},
		{"Rollback", func(ctx context.Context, req domain.ActionRequest) error {
			_, err := m.Rollback(ctx, req)
			return err
		}},
		{"Reconcile", func(ctx context.Context, req domain.ActionRequest) error {
			_, err := m.Reconcile(ctx, req)
			return err
		}},
	}
}

func assertMutationLocallyRejected(t *testing.T, hosts []domain.HostTargetCfg, req domain.ActionRequest) {
	t.Helper()
	runner := &mutationTestRunner{}
	m := NewMutator(hosts, runner)
	for _, method := range mutationEntrypoints(m) {
		if err := method.invoke(t.Context(), req); err == nil {
			t.Errorf("%s should reject invalid input", method.name)
		}
	}
	if runner.calls != 0 {
		t.Errorf("invalid input caused %d SSH calls", runner.calls)
	}
}

func TestMutatorRejectsUnsafeRequestsBeforeSSH(t *testing.T) {
	tests := []struct {
		name   string
		change func(*domain.HostTargetCfg, *domain.ActionRequest)
	}{
		{"empty target", func(_ *domain.HostTargetCfg, req *domain.ActionRequest) { req.TargetRef = "" }},
		{"unknown target", func(_ *domain.HostTargetCfg, req *domain.ActionRequest) { req.TargetRef = "unknown" }},
		{"control-plane hub", func(h *domain.HostTargetCfg, _ *domain.ActionRequest) { h.Role = "control-plane-hub" }},
		{"malformed destination", func(h *domain.HostTargetCfg, _ *domain.ActionRequest) { h.SSHHost = "-oProxyCommand=x" }},
		{"wrong plane", func(_ *domain.HostTargetCfg, req *domain.ActionRequest) { req.Plane = domain.PlaneK8s }},
		{"read-only catalog kind", func(_ *domain.HostTargetCfg, req *domain.ActionRequest) { req.ActionKind = domain.ActionQueryReadonly }},
		{"Kubernetes catalog kind", func(_ *domain.HostTargetCfg, req *domain.ActionRequest) { req.ActionKind = domain.ActionEvictPodOnce }},
		{"unknown forward kind", func(_ *domain.HostTargetCfg, req *domain.ActionRequest) { req.ActionKind = "unregistered" }},
		{"unknown rollback kind", func(_ *domain.HostTargetCfg, req *domain.ActionRequest) { req.RollbackKind = "unregistered" }},
		{"Kubernetes rollback kind", func(_ *domain.HostTargetCfg, req *domain.ActionRequest) {
			req.RollbackKind = domain.RollbackRolloutUndo
		}},
		{"incompatible rollback kind", func(_ *domain.HostTargetCfg, req *domain.ActionRequest) {
			req.RollbackKind = domain.RollbackStopContainer
		}},
		{"unregistered unit", func(_ *domain.HostTargetCfg, req *domain.ActionRequest) { req.Params["unit"] = "unregistered.service" }},
		{"injected unit", func(h *domain.HostTargetCfg, req *domain.ActionRequest) {
			req.Params["unit"] = "sample.service; invalid"
			h.SystemdUnits = append(h.SystemdUnits, req.Params["unit"])
		}},
		{"option-like unit", func(h *domain.HostTargetCfg, req *domain.ActionRequest) {
			req.Params["unit"] = "-sample.service"
			h.SystemdUnits = append(h.SystemdUnits, req.Params["unit"])
		}},
		{"mismatched unit target", func(h *domain.HostTargetCfg, req *domain.ActionRequest) {
			req.TargetRef = "host:systemd/" + h.Role + "/tunnel-sample.service"
		}},
		{"unregistered container", func(_ *domain.HostTargetCfg, req *domain.ActionRequest) {
			req.ActionKind, req.RollbackKind = domain.ActionRestartAllowlistedDocker, domain.RollbackStopContainer
			req.Params = map[string]string{"container": "unknown"}
		}},
		{"unapproved process kind", func(_ *domain.HostTargetCfg, req *domain.ActionRequest) {
			req.ActionKind, req.RollbackKind = domain.ActionRecycleProcess, domain.RollbackStopProcess
			req.Params["process"], req.Params["hardwareXid"] = "unknown", "false"
		}},
		{"process hardware Xid", func(_ *domain.HostTargetCfg, req *domain.ActionRequest) {
			req.ActionKind, req.RollbackKind = domain.ActionRecycleProcess, domain.RollbackStopProcess
			req.Params["process"], req.Params["hardwareXid"] = "vllm", "true"
		}},
		{"process without hardware Xid evidence", func(_ *domain.HostTargetCfg, req *domain.ActionRequest) {
			req.ActionKind, req.RollbackKind = domain.ActionRecycleProcess, domain.RollbackStopProcess
			req.Params["process"] = "vllm"
		}},
		{"process with unreadable hardware Xid", func(_ *domain.HostTargetCfg, req *domain.ActionRequest) {
			req.ActionKind, req.RollbackKind = domain.ActionRecycleProcess, domain.RollbackStopProcess
			req.Params["process"], req.Params["hardwareXid"] = "vllm", ""
		}},
		{"arbitrary command parameter", func(_ *domain.HostTargetCfg, req *domain.ActionRequest) { req.Params["command"] = "unregistered" }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h, req := mutationTestHost(), mutationTestRequest()
			tc.change(&h, &req)
			assertMutationLocallyRejected(t, []domain.HostTargetCfg{h}, req)
		})
	}

	t.Run("ambiguous target", func(t *testing.T) {
		h := mutationTestHost()
		assertMutationLocallyRejected(t, []domain.HostTargetCfg{h, h}, mutationTestRequest())
	})
}

func TestMutatorRejectsCoreUnitsAcrossOperators(t *testing.T) {
	for _, base := range []string{"ssh", "sshd", "tailscaled", "docker", "kubelet", "containerd", "aegisfleet", "aegisfleet-controller", "SSHD"} {
		for _, suffix := range []string{"", ".service", ".socket", "@foo", "@foo.service", "@foo.socket"} {
			unit := base + suffix
			t.Run(unit, func(t *testing.T) {
				h := mutationTestHost()
				h.SystemdUnits = []string{unit}
				req := mutationTestRequest()
				req.Params["unit"] = unit
				assertMutationLocallyRejected(t, []domain.HostTargetCfg{h}, req)

				req.ActionKind, req.RollbackKind = domain.ActionReconcileTunnel, domain.RollbackRestoreUnit
				assertMutationLocallyRejected(t, []domain.HostTargetCfg{h}, req)

				req.ActionKind, req.RollbackKind = domain.ActionRecycleProcess, domain.RollbackStopProcess
				req.Params["process"], req.Params["hardwareXid"] = "vllm", "false"
				assertMutationLocallyRejected(t, []domain.HostTargetCfg{h}, req)
			})
		}
	}
}

func TestMutatorRequiresValidFenceForWrites(t *testing.T) {
	runner := &mutationTestRunner{}
	m := NewMutator([]domain.HostTargetCfg{mutationTestHost()}, runner)
	if m.Plane() != domain.PlaneHost {
		t.Fatalf("Plane = %q", m.Plane())
	}
	for _, tc := range []struct {
		name   string
		change func(*domain.ActionRequest)
	}{
		{"zero token", func(req *domain.ActionRequest) { req.FencingToken = 0 }},
		{"negative token", func(req *domain.ActionRequest) { req.FencingToken = -1 }},
		{"empty holder", func(req *domain.ActionRequest) { req.HubID = "" }},
		{"invalid holder", func(req *domain.ActionRequest) { req.HubID = "sample/hub" }},
		{"expired lease", func(req *domain.ActionRequest) { req.LeaseExpiresAt = time.Now().Add(-time.Minute) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := mutationTestRequest()
			tc.change(&req)
			got, err := m.Execute(t.Context(), req)
			if err == nil || got.Succeeded || !got.Rejected || got.Ambiguous {
				t.Errorf("Execute accepted invalid fence: %+v, %v", got, err)
			}
			got, err = m.Rollback(t.Context(), req)
			if err == nil || got.Succeeded || !got.Rejected || got.Ambiguous {
				t.Errorf("Rollback accepted invalid fence: %+v, %v", got, err)
			}
		})
	}
	if runner.calls != 0 {
		t.Fatalf("invalid fencing tokens caused %d SSH calls", runner.calls)
	}
}

func mutationReclaimRequest(path string) domain.ActionRequest {
	req := mutationTestRequest()
	req.ActionKind, req.RollbackKind = domain.ActionReclaimAllowlistedFiles, domain.RollbackNone
	req.Params = map[string]string{"prefixes": path}
	req.AllowPrefixes = []string{path}
	req.MinAgeHours = 1
	return req
}

func TestMutatorRejectsUnsafeReclaimBeforeSSH(t *testing.T) {
	h := mutationTestHost()
	for _, prefix := range []string{
		"relative", "/tmp/safe/../outside", "/tmp//cache", "/tmp/./cache", "/tmp/sample;example", "/",
		"/etc", "/home", "/root", "/var/lib", "/var/log", "/boot", "/etc/config", "/home/sample/cache",
		"/tmp/.aegisfleet-reclaim-stage-abcdefgh",
		"/tmp/.aegisfleet-reclaim-recovery",
		"/tmp/.aegisfleet-reclaim-recovery/nested",
	} {
		t.Run(prefix, func(t *testing.T) {
			assertMutationLocallyRejected(t, []domain.HostTargetCfg{h}, mutationReclaimRequest(prefix))
		})
	}
	for _, tc := range []struct {
		name   string
		change func(*domain.ActionRequest)
	}{
		{"empty allowlist", func(req *domain.ActionRequest) { req.AllowPrefixes = nil }},
		{"outside allowlist", func(req *domain.ActionRequest) { req.Params["prefixes"] = "/tmp/sample-cache-other" }},
		{"denied prefix", func(req *domain.ActionRequest) { req.DenyPrefixes = []string{"/tmp/sample-cache"} }},
		{"cap exceeds five GiB", func(req *domain.ActionRequest) { req.MaxBytes = (5 << 30) + 1 }},
		{"negative cap", func(req *domain.ActionRequest) { req.MaxBytes = -1 }},
		{"negative age", func(req *domain.ActionRequest) { req.MinAgeHours = -1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := mutationReclaimRequest("/tmp/sample-cache")
			tc.change(&req)
			assertMutationLocallyRejected(t, []domain.HostTargetCfg{h}, req)
		})
	}
}

type mutationShellFixture struct {
	*mutationTestRunner
	root        string
	lockRoot    string
	trace       string
	unitState   string
	unitID      string
	label       string
	dockerState string
	dockerName  string
	dockerID    string
	portOpen    bool
}

const mutationFixtureDockerID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func newMutationShellFixture(t *testing.T) *mutationShellFixture {
	t.Helper()
	if _, err := os.Stat("/bin/bash"); err != nil {
		t.Skip("local Bash is required to exercise the fixed remote script")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	lockRoot := filepath.Join(root, "locks")
	bin := filepath.Join(root, "bin")
	for _, dir := range []string{lockRoot, bin} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	writeFixtureCmd := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/bash\nset -eu\n"+body), 0700); err != nil {
			t.Fatal(err)
		}
	}
	writeFixtureCmd("systemctl", `
printf 'systemctl %s\n' "$*" >> "$MUTATOR_TEST_TRACE"
case "$1" in
show)
	[[ "$#" = 4 && "$2" = --property=Id,LoadState,ActiveState && "$3" = -- ]] || exit 90
	for arg do :; done
	printf 'Id=%s\nLoadState=loaded\nActiveState=%s\n' "${MUTATOR_TEST_UNIT_ID:-$arg}" "$MUTATOR_TEST_UNIT_STATE"
	;;
start|restart|stop) [[ "$#" = 3 && "$2" = -- ]] || exit 90 ;;
*) exit 90 ;;
esac
`)
	writeFixtureCmd("docker", `
printf 'docker %s\n' "$*" >> "$MUTATOR_TEST_TRACE"
[[ "$1" = --host=unix:///var/run/docker.sock ]] || exit 91
shift
case "$1" in
inspect)
	[[ "$#" = 7 && "$2 $3 $4 $6" = "--type container --format --" ]] || exit 90
	[[ "$5" = '{{index .Config.Labels "aegisfleet.io/heal"}} {{.State.Status}} {{.Id}} {{.Name}}' ]] || exit 90
	for arg do :; done
	printf '%s %s %s %s\n' "$MUTATOR_TEST_LABEL" "$MUTATOR_TEST_DOCKER_STATE" "$MUTATOR_TEST_DOCKER_ID" "${MUTATOR_TEST_DOCKER_NAME:-/$arg}"
	;;
restart|stop)
	[[ "$#" = 3 && "$2" = -- ]] || exit 90
	for arg do :; done
	[[ "$arg" = "$MUTATOR_TEST_DOCKER_ID" ]] || exit 92
	;;
*) exit 90 ;;
esac
`)
	writeFixtureCmd("ss", `
printf 'ss %s\n' "$*" >> "$MUTATOR_TEST_TRACE"
printf 'State Recv-Q Send-Q Local Address:Port Peer Address:Port\n'
if [[ "$MUTATOR_TEST_PORT_OPEN" = true ]]; then
	printf 'LISTEN 0 4096 127.0.0.1:4848 0.0.0.0:*\n'
fi
`)
	writeFixtureCmd("fuser", `
# Like psmisc, treat -- as a usage error.
[[ "$#" = 1 && "$1" != -* ]] || { printf 'No process specification given\n' >&2; exit 1; }
case "$1" in
./open.log) exit 0 ;;
./scan-error.log) printf 'incomplete file-table scan\n' >&2; exit 1 ;;
./*) exit 1 ;;
*/opened-late.log) exit 0 ;;
*) exit 1 ;;
esac
`)
	writeFixtureCmd("df", `
[[ "$#" = 4 && "$1" = -P && "$2" = -B1 && "$3" = -- && "$4" = / ]] || exit 90
printf '%s\n' 'Filesystem   1-blocks  Used  Available Capacity Mounted on' '/dev/sample 10000 7500 2500 75% /'
`)
	writeFixtureCmd("rm", `
case "$#" in
2) [[ "$1" = -- ]] || exit 90 ;;
3) [[ "$1" = -f && "$2" = -- ]] || exit 90 ;;
*) exit 90 ;;
esac
for arg do :; done
case "$arg" in
./*)
	[[ "$(pwd -P)" = "$MUTATOR_TEST_ROOT/"* && "${arg#./}" != */* && "$arg" != ./.. ]] || exit 91
	;;
"$MUTATOR_TEST_ROOT/"* | /proc/self/fd/8/*)
	[[ "$arg" != */../* && "$arg" != */.. ]] || exit 91
	;;
*) exit 91 ;;
esac
printf 'rm in %s\n' "$(cd -P -- "${arg%/*}" && env pwd -P)" >> "$MUTATOR_TEST_TRACE"
exec /bin/rm "$@"
`)
	writeFixtureCmd("date", `
[[ ! -e "$MUTATOR_TEST_ROOT/lease-expired" ]] || { printf '99999999999\n'; exit 0; }
exec /bin/date "$@"
`)
	// A test can install a hook that runs right before each reclaim move.
	moveCmd := `
[[ "$#" = 4 && "$2" = -- && ( "$1" = -fT || "$1" = -nT ) ]] || exit 90
if [[ "$1" = -nT && -e "$MUTATOR_TEST_ROOT/on-move" ]]; then
	. "$MUTATOR_TEST_ROOT/on-move"
fi
`
	if runtime.GOOS == "darwin" {
		writeFixtureCmd("mv", moveCmd+`exec /bin/mv "${1%T}" -- "$3" "$4"`)
	} else {
		writeFixtureCmd("mv", moveCmd+`exec /bin/mv "$@"`)
	}
	if runtime.GOOS == "darwin" {
		// Translate only the GNU utility options used by the Linux scripts.
		writeFixtureCmd("stat", `
follow=
if [[ "${1:-}" = -L ]]; then
	follow=-L
	shift
fi
[[ "$#" = 4 && "$1" = -c && "$3" = -- ]] || exit 90
case "$2" in
%a:%h) format='%OLp:%l' ;;
%a) format='%OLp' ;;
%s) format='%z' ;;
%d) format='%d' ;;
%h) format='%l' ;;
'%u %a') format='%u %OLp' ;;
'%d:%i %u %a') format='%d:%i %u %OLp' ;;
'%s %d %h %Y %i %y|%z') format='%z %d %l %m %i %Fm|%Fc' ;;
*) exit 90 ;;
esac
exec /usr/bin/stat ${follow:+"$follow"} -f "$format" -- "$4"
`)
		writeFixtureCmd("readlink", `
[[ "$#" = 2 && "$1" = -- && -d "$2" ]] || exit 90
printf '%s\n' "$2"
`)
		writeFixtureCmd("realpath", `
[[ "$#" = 3 && "$1" = -e && "$2" = -- ]] || exit 90
cd -P -- "$3"
pwd -P
`)
	}
	if _, err := exec.LookPath("flock"); err != nil {
		// The serial fencing cases use a fixture when the local OS has no flock.
		writeFixtureCmd("flock", `[[ "$*" = "-n 9" ]] || exit 90
printf 'flock %s\n' "$*" >> "$MUTATOR_TEST_TRACE"`)
	}
	f := &mutationShellFixture{
		root: root, lockRoot: lockRoot, trace: filepath.Join(root, "trace"),
		unitState: "active", label: "stateless", dockerState: "running", dockerID: mutationFixtureDockerID, portOpen: true,
	}
	f.mutationTestRunner = &mutationTestRunner{run: func(command string) ([]byte, error) {
		const fixedPath = "PATH=/usr/sbin:/usr/bin:/sbin:/bin"
		switch {
		case command == "LC_ALL=C ss -tln":
			command = `"$MUTATOR_TEST_BIN/ss" -tln`
		case strings.HasPrefix(command, "/bin/bash -p -c ") && strings.Contains(command, fixedPath):
			command = strings.ReplaceAll(command, fixedPath, `PATH="$MUTATOR_TEST_BIN:/usr/sbin:/usr/bin:/sbin:/bin"`)
			command = strings.ReplaceAll(command, "/var/tmp", lockRoot)
			command = strings.ReplaceAll(command, "/proc/self/mountinfo", filepath.Join(root, "mountinfo"))
			// Root-only open-file detection is exercised through the fuser fixture.
			command = strings.ReplaceAll(command, "$EUID == 0", "0 == 0")
			if runtime.GOOS == "darwin" {
				// Darwin has no /proc, so parent and stage are addressed by name.
				command = strings.ReplaceAll(command, "rootPath=/proc/self/fd/7", "rootPath=$rootDir")
				command = strings.ReplaceAll(command, "stagePath=/proc/self/fd/8", "stagePath=$stage")
			}
		default:
			return nil, fmt.Errorf("unexpected remote launcher %q", command)
		}
		cmd := exec.CommandContext(t.Context(), "/bin/bash", "-c", command)
		cmd.Dir = root
		cmd.Env = []string{
			"HOME=" + root,
			"MUTATOR_TEST_ROOT=" + root,
			"MUTATOR_TEST_BIN=" + bin,
			"MUTATOR_TEST_TRACE=" + f.trace,
			"MUTATOR_TEST_UNIT_STATE=" + f.unitState,
			"MUTATOR_TEST_UNIT_ID=" + f.unitID,
			"MUTATOR_TEST_LABEL=" + f.label,
			"MUTATOR_TEST_DOCKER_STATE=" + f.dockerState,
			"MUTATOR_TEST_DOCKER_NAME=" + f.dockerName,
			"MUTATOR_TEST_DOCKER_ID=" + f.dockerID,
			fmt.Sprintf("MUTATOR_TEST_PORT_OPEN=%t", f.portOpen),
		}
		return cmd.Output()
	}}
	return f
}

// onMove installs shell code that runs before every reclaim move. $3 is the source
// and $4 the destination. A forward move has a source of the form ./name.
func (f *mutationShellFixture) onMove(t *testing.T, code string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.root, "on-move"), []byte(code), 0600); err != nil {
		t.Fatal(err)
	}
}

func (f *mutationShellFixture) operations(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(f.trace)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return string(raw)
}

func mutationWrites(trace string) []string {
	var writes []string
	for _, line := range strings.Split(trace, "\n") {
		args := strings.Fields(line)
		if len(args) < 2 {
			continue
		}
		switch args[0] {
		case "systemctl":
		case "docker":
			if len(args) < 3 {
				continue
			}
			args = append(args[:1], args[2:]...)
		default:
			continue
		}
		switch args[1] {
		case "start", "restart", "stop":
			writes = append(writes, strings.Join([]string{args[0], args[1], args[len(args)-1]}, " "))
		}
	}
	return writes
}

func TestMutatorExecuteAndRollbackClosedOperators(t *testing.T) {
	tests := []struct {
		name         string
		action       domain.ActionKind
		rollback     domain.RollbackKind
		params       map[string]string
		savedState   string
		wantWrite    string
		wantRollback string
	}{
		{
			name: "systemd", action: domain.ActionRestartAllowlistedUnit, rollback: domain.RollbackStopUnit,
			params:    map[string]string{"unit": "aegis-sample.service"},
			wantWrite: "systemctl restart aegis-sample.service", wantRollback: "systemctl stop aegis-sample.service",
		},
		{
			name: "container", action: domain.ActionRestartAllowlistedDocker, rollback: domain.RollbackStopContainer,
			params:    map[string]string{"container": "aegis-sample"},
			wantWrite: "docker restart " + mutationFixtureDockerID, wantRollback: "docker stop " + mutationFixtureDockerID,
		},
		{
			name: "tunnel restore inactive", action: domain.ActionReconcileTunnel, rollback: domain.RollbackRestoreUnit,
			params: map[string]string{"unit": "tunnel-sample.service", "port": "4848"}, savedState: "inactive",
			wantWrite: "systemctl restart tunnel-sample.service", wantRollback: "systemctl stop tunnel-sample.service",
		},
		{
			name: "tunnel restore active", action: domain.ActionReconcileTunnel, rollback: domain.RollbackRestoreUnit,
			params: map[string]string{"unit": "tunnel-sample.service", "port": "4848"}, savedState: "active",
			wantWrite: "systemctl restart tunnel-sample.service", wantRollback: "systemctl start tunnel-sample.service",
		},
		{
			name: "process unit", action: domain.ActionRecycleProcess, rollback: domain.RollbackStopProcess,
			params:    map[string]string{"process": "vllm", "unit": "aegis-sample.service", "hardwareXid": "false"},
			wantWrite: "systemctl restart aegis-sample.service", wantRollback: "systemctl stop aegis-sample.service",
		},
		{
			name: "process container", action: domain.ActionRecycleProcess, rollback: domain.RollbackStopProcess,
			params:    map[string]string{"process": "comfyui", "container": "aegis-sample", "hardwareXid": "false"},
			wantWrite: "docker restart " + mutationFixtureDockerID, wantRollback: "docker stop " + mutationFixtureDockerID,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newMutationShellFixture(t)
			m := NewMutator([]domain.HostTargetCfg{mutationTestHost()}, f)
			req := mutationTestRequest()
			req.ActionKind, req.RollbackKind, req.Params = tc.action, tc.rollback, tc.params
			if tc.action == domain.ActionReconcileTunnel {
				req.TargetRef = "host:tunnel/tailscale-linux-nodes/4848"
			}
			if tc.action == domain.ActionRecycleProcess {
				req.Risk = domain.RiskR2
			}
			if tc.savedState != "" {
				f.unitState = tc.savedState
				snapshot, err := m.Snapshot(t.Context(), req)
				if err != nil || snapshot.Fields["activeState"] != tc.savedState || snapshot.TargetRef != req.TargetRef {
					t.Fatalf("Snapshot = %+v, %v", snapshot, err)
				}
				req.Snapshot = &snapshot
				f.unitState = "active"
			} else if tc.params["container"] != "" {
				snapshot, err := m.Snapshot(t.Context(), req)
				if err != nil || snapshot.Fields["container_id"] != mutationFixtureDockerID || snapshot.TargetRef != req.TargetRef {
					t.Fatalf("Snapshot = %+v, %v", snapshot, err)
				}
				req.Snapshot = &snapshot
			}
			got, err := m.Execute(t.Context(), req)
			if err != nil || !got.Succeeded || got.StepKey != req.StepKey {
				t.Fatalf("Execute = %+v, %v; operations: %s", got, err, f.operations(t))
			}
			// Force the currently observed state away from an active snapshot.
			if tc.savedState == "active" {
				f.unitState = "inactive"
			}
			req.StepKey += ":rollback"
			got, err = m.Rollback(t.Context(), req)
			if err != nil || !got.Succeeded || got.StepKey != req.StepKey {
				t.Fatalf("Rollback = %+v, %v; operations: %s", got, err, f.operations(t))
			}
			if operations := f.operations(t); !slices.Equal(mutationWrites(operations), []string{tc.wantWrite, tc.wantRollback}) {
				t.Fatalf("unexpected operations:\n%s", operations)
			}
		})
	}
}

func TestMutatorRejectsInvalidRollbackSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name     string
		snapshot *domain.StateSnapshot
	}{
		{"missing", nil},
		{"foreign target", &domain.StateSnapshot{TargetRef: "other", Fields: map[string]string{"unit": "aegis-sample.service", "activeState": "active"}}},
		{"different unit", &domain.StateSnapshot{TargetRef: "sample", Fields: map[string]string{"unit": "tunnel-sample.service", "activeState": "active"}}},
		{"transitional activeState", &domain.StateSnapshot{TargetRef: "sample", Fields: map[string]string{"unit": "aegis-sample.service", "activeState": "activating"}}},
		{"unrecognized activeState", &domain.StateSnapshot{TargetRef: "sample", Fields: map[string]string{"unit": "aegis-sample.service", "activeState": "invalid"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := mutationTestRequest()
			req.RollbackKind, req.Snapshot = domain.RollbackRestoreUnit, tc.snapshot
			runner := &mutationTestRunner{}
			got, err := NewMutator([]domain.HostTargetCfg{mutationTestHost()}, runner).Rollback(t.Context(), req)
			if err == nil || got.Succeeded || runner.calls != 0 {
				t.Fatalf("invalid snapshot yielded %+v, %v, %d SSH calls", got, err, runner.calls)
			}
		})
	}
}

func TestMutatorDryRunDigestAndZeroWrites(t *testing.T) {
	f := newMutationShellFixture(t)
	m := NewMutator([]domain.HostTargetCfg{mutationTestHost()}, f)
	req := mutationTestRequest()
	req.ActionKind, req.RollbackKind, req.Risk = domain.ActionRecycleProcess, domain.RollbackStopProcess, domain.RiskR2
	req.FencingToken, req.LeaseExpiresAt = 0, time.Time{}
	req.Params = map[string]string{"process": "vllm", "unit": "aegis-sample.service", "hardwareXid": "false"}
	first, err := m.DryRun(t.Context(), req)
	if err != nil || !first.WouldWrite || first.Summary == "" {
		t.Fatalf("DryRun = %+v, %v", first, err)
	}
	hexDigest, prefixed := strings.CutPrefix(first.Digest, "sha256:")
	rawDigest, err := hex.DecodeString(hexDigest)
	if !prefixed || len(rawDigest) != 32 || err != nil {
		t.Fatalf("invalid SHA-256 digest %q", first.Digest)
	}
	req.Params = map[string]string{"hardwareXid": "false", "unit": "aegis-sample.service", "process": "vllm"}
	second, err := m.DryRun(t.Context(), req)
	if err != nil || first.Digest != second.Digest {
		t.Fatalf("reordered parameters produced %q, %v; want %q", second.Digest, err, first.Digest)
	}
	req.Params["process"] = "comfyui"
	altered, err := m.DryRun(t.Context(), req)
	if err != nil || altered.Digest == first.Digest {
		t.Fatalf("changed process produced %q, %v; original %q", altered.Digest, err, first.Digest)
	}
	files, err := os.ReadDir(f.lockRoot)
	if err != nil || len(files) != 0 || len(mutationWrites(f.operations(t))) != 0 {
		t.Fatalf("DryRun had side effects: locks %v, error %v, operations %s", files, err, f.operations(t))
	}
}

func TestMutatorRetainsFenceAcrossMutatorInstancesAndTargetAliases(t *testing.T) {
	f := newMutationShellFixture(t)
	hosts := []domain.HostTargetCfg{mutationTestHost()}
	req := mutationTestRequest()
	got, err := NewMutator(hosts, f).Execute(t.Context(), req)
	if err != nil || !got.Succeeded {
		t.Fatalf("initial Execute = %+v, %v; operations: %s", got, err, f.operations(t))
	}
	// A new controller instance has no local state from the first call.
	m := NewMutator(hosts, f)
	req.TargetRef = "host:systemd/tailscale-linux-nodes/aegis-sample.service"
	req.FencingToken--
	for _, mutate := range []func(context.Context, domain.ActionRequest) (domain.StepReceipt, error){m.Execute, m.Rollback} {
		got, err = mutate(t.Context(), req)
		if err == nil || got.Succeeded || !strings.Contains(strings.ToLower(err.Error()), "stale") {
			t.Fatalf("stale fence = %+v, %v", got, err)
		}
	}
	if got := mutationWrites(f.operations(t)); !slices.Equal(got, []string{"systemctl restart aegis-sample.service"}) {
		t.Fatalf("stale requests changed target: %v", got)
	}
	req.FencingToken += 2
	got, err = m.Execute(t.Context(), req)
	if err != nil || !got.Succeeded {
		t.Fatalf("newer Execute = %+v, %v; operations: %s", got, err, f.operations(t))
	}
}

func TestMutatorRejectsForeignAndMalformedTargetFences(t *testing.T) {
	f := newMutationShellFixture(t)
	m := NewMutator([]domain.HostTargetCfg{mutationTestHost()}, f)
	req := mutationTestRequest()
	got, err := m.Execute(t.Context(), req)
	if err != nil || !got.Succeeded {
		t.Fatalf("initial Execute = %+v, %v", got, err)
	}

	foreign := req
	foreign.HubID = "other-hub"
	foreign.FencingToken++
	got, err = m.Execute(t.Context(), foreign)
	if err == nil || got.Succeeded || got.Ambiguous || !got.Rejected {
		t.Fatalf("foreign holder during live lease = %+v, %v", got, err)
	}

	records, err := filepath.Glob(filepath.Join(f.lockRoot, "aegisfleet-lock-*.lock", "generation"))
	if err != nil || len(records) != 1 {
		t.Fatalf("expected one generation record, got %v, %v", records, err)
	}
	if err := os.WriteFile(records[0], []byte("malformed generation\n"), 0600); err != nil {
		t.Fatal(err)
	}
	req.FencingToken++
	got, err = m.Rollback(t.Context(), req)
	if err == nil || got.Succeeded || got.Ambiguous || !got.Rejected || !strings.Contains(err.Error(), "unsafe target fence") {
		t.Fatalf("malformed target fence = %+v, %v", got, err)
	}
	if got := mutationWrites(f.operations(t)); !slices.Equal(got, []string{"systemctl restart aegis-sample.service"}) {
		t.Fatalf("rejected requests changed target: %v", got)
	}
}

func TestMutatorRejectsUntrustedContainerAndUnitIdentity(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*mutationShellFixture)
	}{
		{"Docker missing label", func(f *mutationShellFixture) { f.label = "<no value>" }},
		{"Docker other label value", func(f *mutationShellFixture) { f.label = "stateful" }},
		{"Docker wrong identity", func(f *mutationShellFixture) { f.dockerName = "/unrelated" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMutationShellFixture(t)
			tc.change(f)
			m := NewMutator([]domain.HostTargetCfg{mutationTestHost()}, f)
			req := mutationTestRequest()
			req.ActionKind, req.RollbackKind = domain.ActionRestartAllowlistedDocker, domain.RollbackStopContainer
			req.Params = map[string]string{"container": "aegis-sample"}
			req.Snapshot = &domain.StateSnapshot{
				TargetRef: req.TargetRef,
				Fields: map[string]string{
					"container":    "aegis-sample",
					"container_id": mutationFixtureDockerID,
				},
			}
			for _, method := range mutationEntrypoints(m) {
				if err := method.invoke(t.Context(), req); err == nil {
					t.Errorf("%s accepted invalid container inspect output", method.name)
				}
			}
			if operations := f.operations(t); !strings.Contains(operations, " inspect ") || len(mutationWrites(operations)) != 0 {
				t.Fatalf("expected inspect and no writes, got:\n%s", operations)
			}
		})
	}
	t.Run("systemd alias to core unit", func(t *testing.T) {
		f := newMutationShellFixture(t)
		f.unitID = "sshd.service"
		m := NewMutator([]domain.HostTargetCfg{mutationTestHost()}, f)
		for _, method := range mutationEntrypoints(m) {
			if err := method.invoke(t.Context(), mutationTestRequest()); err == nil {
				t.Errorf("%s accepted an alias to a different unit", method.name)
			}
		}
		if operations := f.operations(t); !strings.Contains(operations, "systemctl show ") || len(mutationWrites(operations)) != 0 {
			t.Fatalf("expected show and no writes, got:\n%s", operations)
		}
	})
}

func TestMutatorReconcileUsesObservedStateWithoutWrites(t *testing.T) {
	f := newMutationShellFixture(t)
	m := NewMutator([]domain.HostTargetCfg{mutationTestHost()}, f)
	req := mutationTestRequest()
	req.FencingToken = 0
	got, err := m.Reconcile(t.Context(), req)
	if err != nil || !got.Succeeded {
		t.Fatalf("active unit Reconcile = %+v, %v", got, err)
	}
	f.unitState = "inactive"
	if got, _ = m.Reconcile(t.Context(), req); got.Succeeded {
		t.Fatalf("inactive unit Reconcile claims success: %+v", got)
	}
	f.unitState = "active"
	req.ActionKind, req.RollbackKind = domain.ActionRestartAllowlistedDocker, domain.RollbackStopContainer
	req.Params = map[string]string{"container": "aegis-sample"}
	req.Snapshot = &domain.StateSnapshot{
		TargetRef: req.TargetRef,
		Fields: map[string]string{
			"container":    "aegis-sample",
			"container_id": mutationFixtureDockerID,
		},
	}
	got, err = m.Reconcile(t.Context(), req)
	if err != nil || !got.Succeeded {
		t.Fatalf("running container Reconcile = %+v, %v", got, err)
	}
	f.dockerState = "exited"
	got, _ = m.Reconcile(t.Context(), req)
	if got.Succeeded {
		t.Fatalf("exited container Reconcile claims success: %+v", got)
	}
	req.Snapshot = nil
	req.ActionKind, req.RollbackKind = domain.ActionReconcileTunnel, domain.RollbackRestoreUnit
	req.Params = map[string]string{"unit": "tunnel-sample.service", "port": "4848"}
	f.portOpen = false
	got, _ = m.Reconcile(t.Context(), req)
	if got.Succeeded {
		t.Fatalf("tunnel with unopened port Reconcile claims success: %+v", got)
	}
	f.portOpen = true
	got, err = m.Reconcile(t.Context(), req)
	if err != nil || !got.Succeeded {
		t.Fatalf("tunnel with open port Reconcile = %+v, %v; operations: %s", got, err, f.operations(t))
	}
	if operations := f.operations(t); len(mutationWrites(operations)) != 0 {
		t.Fatalf("Reconcile performed writes:\n%s", operations)
	}
}

func TestMutatorRejectsSymlinksInReclaimPrefix(t *testing.T) {
	f := newMutationShellFixture(t)
	cache := filepath.Join(f.root, "cache")
	link := filepath.Join(f.root, "cache-link")
	if err := os.MkdirAll(filepath.Join(cache, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(cache, link); err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{link, filepath.Join(link, "nested")} {
		t.Run(filepath.Base(prefix), func(t *testing.T) {
			m := NewMutator([]domain.HostTargetCfg{mutationTestHost()}, f)
			req := mutationReclaimRequest(prefix)
			for _, operator := range mutationEntrypoints(m) {
				if operator.name == "Rollback" {
					continue
				}
				err := operator.invoke(t.Context(), req)
				if err == nil || !strings.Contains(err.Error(), "symlink") {
					t.Errorf("%s accepted a symlink prefix or failed elsewhere: %v", operator.name, err)
				}
			}
		})
	}
}

func TestMutatorReclaimRespectsScopeAgeOpenFilesAndByteCap(t *testing.T) {
	f := newMutationShellFixture(t)
	cache := filepath.Join(f.root, "cache")
	denied := filepath.Join(cache, "retain")
	if err := os.MkdirAll(denied, 0700); err != nil {
		t.Fatal(err)
	}
	create := func(path, content string, old bool) string {
		t.Helper()
		if err := os.WriteFile(path, []byte(strings.Repeat(content, 1000)), 0600); err != nil {
			t.Fatal(err)
		}
		if old {
			then := time.Now().Add(-3 * time.Hour)
			if err := os.Chtimes(path, then, then); err != nil {
				t.Fatal(err)
			}
		}
		return path
	}
	stranded := filepath.Join(cache, ".aegisfleet-reclaim-stage-stranded")
	mounted := filepath.Join(cache, "disk 1")
	for _, dir := range []string{stranded, mounted} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	mountinfo := "25 1 8:1 / / rw - ext4 /dev/sample rw\n" +
		"26 25 8:1 /srv/other " + filepath.Join(cache, `disk\0401`) + " rw - ext4 /dev/sample rw\n"
	if err := os.WriteFile(filepath.Join(f.root, "mountinfo"), []byte(mountinfo), 0600); err != nil {
		t.Fatal(err)
	}
	old := []string{
		create(filepath.Join(cache, "first.log"), "12345", true),
		create(filepath.Join(cache, "second.log"), "123456", true),
	}
	outside := create(filepath.Join(f.root, "outside.log"), "12", true)
	symlink := filepath.Join(cache, "symlink.log")
	if err := os.Symlink(outside, symlink); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command("touch", "-h", "-r", outside, symlink).CombinedOutput(); err != nil {
		t.Fatalf("touch -h: %v: %s", err, output)
	}
	hardlink := filepath.Join(cache, "hardlink.log")
	if err := os.Link(outside, hardlink); err != nil {
		t.Fatal(err)
	}
	retain := []string{
		outside, symlink, hardlink,
		create(filepath.Join(denied, "deny.log"), "12", true),
		create(filepath.Join(cache, "open.log"), "12", true),
		create(filepath.Join(cache, "scan-error.log"), "12", true),
		create(filepath.Join(cache, "fresh.log"), "12", false),
		create(filepath.Join(cache, "oversized.log"), "1234567890", true),
		create(filepath.Join(cache, ".aegisfleet-reclaim-recovery"), "12", true),
		create(filepath.Join(stranded, "stranded.log"), "12", true),
		create(filepath.Join(mounted, "mounted.log"), "12", true),
	}
	unmodified := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	if err := os.Chtimes(cache, unmodified, unmodified); err != nil {
		t.Fatal(err)
	}
	req := mutationReclaimRequest(cache)
	req.MaxBytes, req.DenyPrefixes = 8000, []string{denied}
	m := NewMutator([]domain.HostTargetCfg{mutationTestHost()}, f)
	preview, err := m.DryRun(t.Context(), req)
	if err != nil || !preview.WouldWrite || preview.Details["files"] != "1" ||
		(preview.Details["bytes"] != "5000" && preview.Details["bytes"] != "6000") {
		t.Fatalf("DryRun = %+v, %v", preview, err)
	}
	if info, err := os.Stat(cache); err != nil || !info.ModTime().Equal(unmodified) {
		t.Fatalf("DryRun wrote to the reclaim prefix: %v", err)
	}
	for _, name := range append(slices.Clone(old), retain...) {
		if _, err := os.Lstat(name); err != nil {
			t.Fatalf("DryRun removed %s: %v", filepath.Base(name), err)
		}
	}
	snapshot, err := m.Snapshot(t.Context(), req)
	if err != nil || snapshot.MuPre != 75 || snapshot.Fields["diskFreeBytes"] != "2500" || snapshot.TargetRef != req.TargetRef {
		t.Fatalf("Snapshot = %+v, %v", snapshot, err)
	}
	smaller := req
	smaller.MaxBytes = 7000
	changed, err := m.DryRun(t.Context(), smaller)
	if err != nil || changed.Digest == preview.Digest {
		t.Fatalf("changed cap left dry-run digest unchanged: %s, %v", changed.Digest, err)
	}
	receipt, err := m.Execute(t.Context(), req)
	if err != nil || !receipt.Succeeded || receipt.Details["files"] != "1" ||
		(receipt.Details["bytes"] != "5000" && receipt.Details["bytes"] != "6000") {
		t.Fatalf("Execute = %+v, %v", receipt, err)
	}
	removed := 0
	for _, name := range old {
		_, err := os.Stat(name)
		if errors.Is(err, os.ErrNotExist) {
			removed++
		} else if err != nil {
			t.Fatal(err)
		}
	}
	if removed != 1 {
		t.Fatalf("removed %d eligible files, want 1 under byte cap", removed)
	}
	for _, name := range retain {
		if _, err := os.Lstat(name); err != nil {
			t.Fatalf("reclaim removed protected file %s: %v", filepath.Base(name), err)
		}
	}
	if stages := reclaimStages(t, cache); !slices.Equal(stages, []string{stranded}) {
		t.Fatalf("reclaim left staging directories: %v", stages)
	}
	reconciled, err := m.Reconcile(t.Context(), req)
	if err != nil || reconciled.Succeeded || !reconciled.Ambiguous {
		t.Fatalf("reclaim Reconcile = %+v, %v", reconciled, err)
	}
	rolledBack, err := m.Rollback(t.Context(), req)
	if err == nil || rolledBack.Succeeded {
		t.Fatalf("irreversible reclaim Rollback = %+v, %v", rolledBack, err)
	}
}

func TestMutatorMarksLostMutationReplyAmbiguous(t *testing.T) {
	for _, tc := range []struct {
		name   string
		output string
		err    error
	}{
		{"missing success marker", "", nil},
		{"transport error", "", errors.New("SSH transport closed")},
		{"cancelled transport", "AEGISFLEET_OK\n", context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &mutationTestRunner{run: func(_ string) ([]byte, error) { return []byte(tc.output), tc.err }}
			got, err := NewMutator([]domain.HostTargetCfg{mutationTestHost()}, runner).Execute(t.Context(), mutationTestRequest())
			if err == nil || got.Succeeded || !got.Ambiguous || got.Rejected || runner.calls != 1 {
				t.Fatalf("Execute = %+v, %v, %d SSH calls", got, err, runner.calls)
			}
		})
	}
}

func reclaimStages(t *testing.T, dir string) []string {
	t.Helper()
	stages, err := filepath.Glob(filepath.Join(dir, ".aegisfleet-reclaim-stage-*"))
	if err != nil {
		t.Fatal(err)
	}
	return stages
}

type reclaimRace struct {
	*mutationShellFixture
	cache, victim string
}

// newReclaimRace creates an untouched file and a victim that a hook can change
// between the first check and the move.
func newReclaimRace(t *testing.T, victim string) reclaimRace {
	t.Helper()
	f := newMutationShellFixture(t)
	r := reclaimRace{f, filepath.Join(f.root, "cache"), filepath.Join(f.root, "cache", "nested", victim)}
	if err := os.MkdirAll(filepath.Dir(r.victim), 0700); err != nil {
		t.Fatal(err)
	}
	then := time.Now().Add(-3 * time.Hour)
	for path, content := range map[string]string{
		filepath.Join(r.cache, "control.log"): "12345", r.victim: "original", filepath.Join(f.root, "outside.log"): "external",
	} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, then, then); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func (r reclaimRace) execute(t *testing.T) (domain.StepReceipt, error) {
	t.Helper()
	return NewMutator([]domain.HostTargetCfg{mutationTestHost()}, r).Execute(t.Context(), mutationReclaimRequest(r.cache))
}

func assertFileContent(t *testing.T, path, want string) {
	t.Helper()
	if got, err := os.ReadFile(path); err != nil || string(got) != want {
		t.Fatalf("%s = %q, %v; want %q", filepath.Base(path), got, err, want)
	}
}

func TestMutatorReclaimRestoresFilesChangedAfterTheFirstCheck(t *testing.T) {
	for _, tc := range []struct {
		name, victim, change string
		survivor, content    string
	}{
		{"replaced by another inode", "victim.log", `cp -p ./victim.log ./new; printf REPLACED > ./new; touch -r ./victim.log ./new; /bin/mv -f ./new ./victim.log`, "cache/nested/victim.log", "REPLACED"},
		{"grown with the old mtime", "victim.log", `cp -p ./victim.log ./ref; printf ' and more' >> ./victim.log; touch -r ./ref ./victim.log; /bin/rm ./ref`, "cache/nested/victim.log", "original and more"},
		{"rewritten", "victim.log", `printf modified > ./victim.log`, "cache/nested/victim.log", "modified"},
		{"hard link added", "victim.log", `ln ./victim.log "$MUTATOR_TEST_ROOT/link.log"`, "cache/nested/victim.log", "original"},
		{"replaced by a symlink", "victim.log", `/bin/rm ./victim.log; ln -s "$MUTATOR_TEST_ROOT/outside.log" ./victim.log`, "cache/nested/victim.log", "external"},
		{"replaced by a directory", "victim.log", `/bin/rm ./victim.log; mkdir ./victim.log; printf kept > ./victim.log/file`, "cache/nested/victim.log/file", "kept"},
		{"opened", "opened-late.log", ``, "cache/nested/opened-late.log", "original"},
		{"parent moved out of the prefix", "victim.log", `/bin/mv ../nested "$MUTATOR_TEST_ROOT/moved"; mkdir "$MUTATOR_TEST_ROOT/cache/nested"`, "moved/victim.log", "original"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newReclaimRace(t, tc.victim)
			r.onMove(t, `if [[ "$3" = "./`+tc.victim+`" ]]; then `+tc.change+"\n:; fi\n")
			got, err := r.execute(t)
			if err != nil || !got.Succeeded || got.Details["files"] != "1" || got.Details["bytes"] != "5" {
				t.Fatalf("Execute = %+v, %v; want only the untouched file reclaimed", got, err)
			}
			assertFileContent(t, filepath.Join(r.root, tc.survivor), tc.content)
			assertFileContent(t, filepath.Join(r.root, "outside.log"), "external")
			if stages := reclaimStages(t, r.cache); len(stages) != 0 {
				t.Fatalf("reclaim left staging directories: %v", stages)
			}
		})
	}
}

func TestMutatorReclaimSkipsParentSwappedForSymlink(t *testing.T) {
	r := newReclaimRace(t, "victim.log")
	target := filepath.Join(r.root, "external")
	if err := os.Rename(filepath.Dir(r.victim), target); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Dir(r.victim), 0700); err != nil {
		t.Fatal(err)
	}
	decoy := filepath.Join(filepath.Dir(r.victim), "victim.log")
	if err := os.WriteFile(decoy, []byte("decoy"), 0600); err != nil {
		t.Fatal(err)
	}
	then := time.Now().Add(-3 * time.Hour)
	if err := os.Chtimes(decoy, then, then); err != nil {
		t.Fatal(err)
	}
	// List the real directory, then swap it before any file reaches the checks.
	find := `#!/bin/bash
/usr/bin/find "$@" > "$MUTATOR_TEST_ROOT/found"
/bin/mv "$MUTATOR_TEST_ROOT/cache/nested" "$MUTATOR_TEST_ROOT/decoy"
ln -s "$MUTATOR_TEST_ROOT/external" "$MUTATOR_TEST_ROOT/cache/nested"
cat "$MUTATOR_TEST_ROOT/found"
`
	if err := os.WriteFile(filepath.Join(r.root, "bin", "find"), []byte(find), 0700); err != nil {
		t.Fatal(err)
	}
	r.onMove(t, `if [[ "$3" = ./victim.log ]]; then : > "$MUTATOR_TEST_ROOT/moved"; fi`)
	if got, err := r.execute(t); err != nil || got.Details["files"] != "1" {
		t.Fatalf("Execute = %+v, %v; want only the untouched file reclaimed", got, err)
	}
	assertFileContent(t, filepath.Join(r.root, "decoy", "victim.log"), "decoy")
	assertFileContent(t, filepath.Join(target, "victim.log"), "original")
	if _, err := os.Lstat(filepath.Join(r.root, "moved")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a file outside the prefix entered the stage: %v", err)
	}
}

func TestMutatorReclaimStopsWhenAStagedFileCannotReturn(t *testing.T) {
	r := newReclaimRace(t, "victim.log")
	r.onMove(t, `case "$3" in
./victim.log) ln ./victim.log "$MUTATOR_TEST_ROOT/link.log" ;;
*/victim.log) printf newcomer > "$4" ;;
esac
`)
	// List the victim first, so control.log shows whether reclaim stopped.
	find := "#!/bin/bash\nprintf '%s\\0' \"$MUTATOR_TEST_ROOT/cache/nested/victim.log\" \"$MUTATOR_TEST_ROOT/cache/control.log\"\n"
	if err := os.WriteFile(filepath.Join(r.root, "bin", "find"), []byte(find), 0700); err != nil {
		t.Fatal(err)
	}
	got, err := r.execute(t)
	if err == nil || got.Succeeded || got.Rejected || !got.Ambiguous {
		t.Fatalf("Execute = %+v, %v; want an ambiguous failure", got, err)
	}
	assertFileContent(t, r.victim, "newcomer")
	assertFileContent(t, filepath.Join(r.cache, "control.log"), "12345")
	stages := reclaimStages(t, r.cache)
	if len(stages) != 1 {
		t.Fatalf("staging directories = %v, want the one that holds the file", stages)
	}
	assertFileContent(t, filepath.Join(stages[0], "victim.log"), "original")

	manifestPath := filepath.Join(stages[0], ".aegisfleet-reclaim-recovery")
	manifestInfo, statErr := os.Lstat(manifestPath)
	if statErr != nil || !manifestInfo.Mode().IsRegular() || manifestInfo.Mode().Perm() != 0600 {
		t.Fatalf("recovery manifest stat = %v, %v; want regular 0600 file", manifestInfo, statErr)
	}
	manifestRaw, readErr := os.ReadFile(manifestPath)
	if readErr != nil {
		t.Fatalf("read recovery manifest: %v", readErr)
	}
	wantManifest := fmt.Sprintf("stage=%s\nstaged_file=victim.log\noriginal_path=%s\nreason=reverify_failed\n", stages[0], r.victim)
	if string(manifestRaw) != wantManifest {
		t.Fatalf("recovery manifest = %q, want %q", string(manifestRaw), wantManifest)
	}
	for k, want := range map[string]string{
		"stranded_stage":    stages[0],
		"stranded_file":     "victim.log",
		"original_path":     r.victim,
		"recovery_manifest": manifestPath,
		"stranded_reason":   "reverify_failed",
	} {
		if got.Details[k] != want {
			t.Errorf("receipt.Details[%q] = %q, want %q (all details: %#v)", k, got.Details[k], want, got.Details)
		}
	}
	for _, needle := range []string{stages[0], r.victim, manifestPath} {
		if !strings.Contains(err.Error(), needle) {
			t.Errorf("error %q missing %q", err.Error(), needle)
		}
	}
}

func TestMutatorReclaimDoesNotRemoveReplacementEmptyStageDirectory(t *testing.T) {
	r := newReclaimRace(t, "victim.log")
	r.onMove(t, `if [[ ! -e "$MUTATOR_TEST_ROOT/real-stage" ]]; then
	(
		cd "$MUTATOR_TEST_ROOT/cache"
		for s in .aegisfleet-reclaim-stage-*; do
			[[ -d "$s" ]] || continue
			/bin/mv "$s" "$MUTATOR_TEST_ROOT/real-stage"
			mkdir -m 700 "$s"
			printf '%s\n' "$MUTATOR_TEST_ROOT/cache/$s" > "$MUTATOR_TEST_ROOT/replacement-stage"
		done
	)
fi
`)
	got, err := r.execute(t)
	if err == nil || got.Succeeded || got.Rejected || !got.Ambiguous {
		t.Fatalf("Execute = %+v, %v; want an ambiguous failure", got, err)
	}
	rawPath, readErr := os.ReadFile(filepath.Join(r.root, "replacement-stage"))
	if readErr != nil {
		t.Fatalf("read replacement stage path: %v", readErr)
	}
	replacementStage := strings.TrimSpace(string(rawPath))
	info, statErr := os.Lstat(replacementStage)
	if statErr != nil || !info.IsDir() {
		t.Fatalf("replacement empty stage directory %q was removed or altered: %v, %v", replacementStage, info, statErr)
	}
	entries, dirErr := os.ReadDir(replacementStage)
	if dirErr != nil || len(entries) != 0 {
		t.Fatalf("replacement stage directory %q entries = %v, %v; want empty directory preserved", replacementStage, entries, dirErr)
	}
}

func TestMutatorReclaimReturnsStagedFileWhenLeaseExpires(t *testing.T) {
	r := newReclaimRace(t, "victim.log")
	if err := os.Remove(filepath.Join(r.cache, "control.log")); err != nil {
		t.Fatal(err)
	}
	r.onMove(t, `: > "$MUTATOR_TEST_ROOT/lease-expired"`)
	got, err := r.execute(t)
	if err == nil || got.Succeeded || got.Rejected || !got.Ambiguous {
		t.Fatalf("Execute = %+v, %v; want an ambiguous failure", got, err)
	}
	assertFileContent(t, r.victim, "original")
	if stages := reclaimStages(t, r.cache); len(stages) != 0 {
		t.Fatalf("reclaim left staging directories: %v", stages)
	}
}

func TestMutatorReclaimIgnoresReplacedStageDirectory(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the stage descriptor path requires /proc")
	}
	r := newReclaimRace(t, "victim.log")
	outside := filepath.Join(r.root, "outside")
	if err := os.Mkdir(outside, 0700); err != nil {
		t.Fatal(err)
	}
	r.onMove(t, `cd "$MUTATOR_TEST_ROOT/cache"
for stage in .aegisfleet-reclaim-stage-*; do
	[[ -L "$stage" ]] || { /bin/mv "$stage" "$MUTATOR_TEST_ROOT/real-stage"; ln -s "$MUTATOR_TEST_ROOT/outside" "$stage"; }
done
cd - >/dev/null
`)
	got, err := r.execute(t)
	// The files are gone, but the stage could not be removed under its own name.
	if err == nil || got.Succeeded || !got.Ambiguous {
		t.Fatalf("Execute = %+v, %v; want an ambiguous failure", got, err)
	}
	if trace := r.operations(t); strings.Contains(trace, "rm in "+outside) || !strings.Contains(trace, "rm in "+filepath.Join(r.root, "real-stage")) {
		t.Fatalf("replaced stage redirected files:\n%s", trace)
	}
	if _, err := os.Lstat(r.victim); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("victim was not reclaimed through the open stage: %v", err)
	}
}

func TestMutatorReportsTargetRejections(t *testing.T) {
	for _, reason := range []string{
		"stale_fencing_token", "lease_expired", "fence_busy", "unsafe_fence", "unit_identity", "unrestorable_unit",
		"container_label", "container_identity", "reclaim_prefix", "open_file_check",
	} {
		t.Run(reason, func(t *testing.T) {
			runner := &mutationTestRunner{run: func(string) ([]byte, error) {
				return []byte("AEGISFLEET_REJECT:" + reason + "\n"), errors.New("exit status 64")
			}}
			m := NewMutator([]domain.HostTargetCfg{mutationTestHost()}, runner)
			for _, mutate := range []func(context.Context, domain.ActionRequest) (domain.StepReceipt, error){m.Execute, m.Rollback} {
				got, err := mutate(t.Context(), mutationTestRequest())
				if err == nil || got.Succeeded || got.Ambiguous || !got.Rejected {
					t.Fatalf("rejected mutation = %+v, %v", got, err)
				}
			}
		})
	}
}

func TestMutatorBindsDockerRollbackToForwardContainer(t *testing.T) {
	f := newMutationShellFixture(t)
	m := NewMutator([]domain.HostTargetCfg{mutationTestHost()}, f)
	req := mutationTestRequest()
	req.ActionKind, req.RollbackKind = domain.ActionRestartAllowlistedDocker, domain.RollbackStopContainer
	req.Params = map[string]string{"container": "aegis-sample"}
	snapshot, err := m.Snapshot(t.Context(), req)
	if err != nil || snapshot.Fields["container_id"] != mutationFixtureDockerID {
		t.Fatalf("Snapshot = %+v, %v", snapshot, err)
	}
	req.Snapshot = &snapshot
	forward, err := m.Execute(t.Context(), req)
	if err != nil || !forward.Succeeded || forward.Details["container_id"] != mutationFixtureDockerID {
		t.Fatalf("Execute = %+v, %v", forward, err)
	}
	restarted := []string{"docker restart " + mutationFixtureDockerID}

	req.StepKey += ":rollback"
	f.dockerID = strings.Repeat("b", 64)
	got, err := m.Rollback(t.Context(), req)
	if err == nil || got.Succeeded || got.Ambiguous || !got.Rejected {
		t.Fatalf("Rollback of a recreated container = %+v, %v", got, err)
	}
	f.dockerState = "exited"
	if got, _ = m.Reconcile(t.Context(), req); got.Succeeded {
		t.Fatalf("Reconcile accepted a recreated container: %+v", got)
	}
	if writes := mutationWrites(f.operations(t)); !slices.Equal(writes, restarted) {
		t.Fatalf("recreated container was changed: %v", writes)
	}

	f.dockerID = mutationFixtureDockerID
	if got, err = m.Reconcile(t.Context(), req); err != nil || !got.Succeeded {
		t.Fatalf("Reconcile of the original container = %+v, %v", got, err)
	}
	if got, err = m.Rollback(t.Context(), req); err != nil || !got.Succeeded {
		t.Fatalf("Rollback of the original container = %+v, %v", got, err)
	}
	if writes := mutationWrites(f.operations(t)); !slices.Equal(writes, append(restarted, "docker stop "+mutationFixtureDockerID)) {
		t.Fatalf("unexpected container writes: %v", writes)
	}

	req.Snapshot.Fields["container_id"] = "short"
	calls := f.calls
	if got, err = m.Rollback(t.Context(), req); err == nil || got.Succeeded || f.calls != calls {
		t.Fatalf("Rollback with an invalid container_id = %+v, %v", got, err)
	}
}

func TestMutatorPinsDockerForwardAndReconcileToSnapshot(t *testing.T) {
	t.Run("recreated between Snapshot and Execute", func(t *testing.T) {
		f := newMutationShellFixture(t)
		m := NewMutator([]domain.HostTargetCfg{mutationTestHost()}, f)
		req := mutationTestRequest()
		req.ActionKind, req.RollbackKind = domain.ActionRestartAllowlistedDocker, domain.RollbackStopContainer
		req.Params = map[string]string{"container": "aegis-sample"}
		snapshot, err := m.Snapshot(t.Context(), req)
		if err != nil || snapshot.Fields["container_id"] != mutationFixtureDockerID {
			t.Fatalf("Snapshot = %+v, %v", snapshot, err)
		}
		req.Snapshot = &snapshot
		f.dockerID = strings.Repeat("b", 64)
		got, err := m.Execute(t.Context(), req)
		if err == nil || got.Succeeded || !got.Rejected || got.Ambiguous {
			t.Fatalf("Execute of recreated container = %+v, %v; want Rejected without Ambiguous", got, err)
		}
		if writes := mutationWrites(f.operations(t)); len(writes) != 0 {
			t.Fatalf("recreated container suffered writes: %v", writes)
		}
	})

	t.Run("mismatched container ID returned by remote mutation is ambiguous", func(t *testing.T) {
		otherID := strings.Repeat("d", 64)
		runner := &mutationTestRunner{run: func(string) ([]byte, error) {
			return []byte(otherID + "\nAEGISFLEET_OK\n"), nil
		}}
		m := NewMutator([]domain.HostTargetCfg{mutationTestHost()}, runner)
		req := mutationTestRequest()
		req.ActionKind, req.RollbackKind = domain.ActionRestartAllowlistedDocker, domain.RollbackStopContainer
		req.Params = map[string]string{"container": "aegis-sample"}
		req.Snapshot = &domain.StateSnapshot{
			TargetRef: req.TargetRef,
			Fields: map[string]string{
				"container":    "aegis-sample",
				"container_id": mutationFixtureDockerID,
			},
		}
		got, err := m.Execute(t.Context(), req)
		if err == nil || got.Succeeded || got.Rejected || !got.Ambiguous {
			t.Fatalf("Execute with mismatched returned ID = %+v, %v; want Ambiguous", got, err)
		}
	})

	t.Run("forward Reconcile rejects different container ID even when running", func(t *testing.T) {
		f := newMutationShellFixture(t)
		m := NewMutator([]domain.HostTargetCfg{mutationTestHost()}, f)
		req := mutationTestRequest()
		req.ActionKind, req.RollbackKind = domain.ActionRestartAllowlistedDocker, domain.RollbackStopContainer
		req.Params = map[string]string{"container": "aegis-sample"}
		req.Snapshot = &domain.StateSnapshot{
			TargetRef: req.TargetRef,
			Fields: map[string]string{
				"container":    "aegis-sample",
				"container_id": mutationFixtureDockerID,
			},
		}
		f.dockerState = "running"
		f.dockerID = strings.Repeat("c", 64)
		got, err := m.Reconcile(t.Context(), req)
		if err != nil || got.Succeeded || !got.Ambiguous {
			t.Fatalf("forward Reconcile with different container_id = %+v, %v; want Succeeded=false, Ambiguous=true", got, err)
		}
		if writes := mutationWrites(f.operations(t)); len(writes) != 0 {
			t.Fatalf("Reconcile performed writes: %v", writes)
		}
	})

	t.Run("invalid snapshot rejected locally with zero SSH calls", func(t *testing.T) {
		cases := []struct {
			name     string
			snapshot *domain.StateSnapshot
		}{
			{"nil snapshot", nil},
			{"missing container_id", &domain.StateSnapshot{TargetRef: "sample", Fields: map[string]string{"container": "aegis-sample"}}},
			{"empty container_id", &domain.StateSnapshot{TargetRef: "sample", Fields: map[string]string{"container": "aegis-sample", "container_id": ""}}},
			{"invalid container_id", &domain.StateSnapshot{TargetRef: "sample", Fields: map[string]string{"container": "aegis-sample", "container_id": "not-hex"}}},
			{"wrong TargetRef", &domain.StateSnapshot{TargetRef: "other-host", Fields: map[string]string{"container": "aegis-sample", "container_id": mutationFixtureDockerID}}},
			{"different container", &domain.StateSnapshot{TargetRef: "sample", Fields: map[string]string{"container": "other-container", "container_id": mutationFixtureDockerID}}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				runner := &mutationTestRunner{}
				m := NewMutator([]domain.HostTargetCfg{mutationTestHost()}, runner)
				req := mutationTestRequest()
				req.ActionKind, req.RollbackKind = domain.ActionRestartAllowlistedDocker, domain.RollbackStopContainer
				req.Params = map[string]string{"container": "aegis-sample"}
				req.Snapshot = tc.snapshot

				if got, err := m.Execute(t.Context(), req); err == nil || got.Succeeded || !got.Rejected || got.Ambiguous {
					t.Errorf("Execute = %+v, %v; want local rejection", got, err)
				}
				if got, err := m.Reconcile(t.Context(), req); err == nil || got.Succeeded || !got.Rejected || got.Ambiguous {
					t.Errorf("forward Reconcile = %+v, %v; want local rejection", got, err)
				}
				req.StepKey += ":rollback"
				if got, err := m.Rollback(t.Context(), req); err == nil || got.Succeeded || !got.Rejected || got.Ambiguous {
					t.Errorf("Rollback = %+v, %v; want local rejection", got, err)
				}
				if got, err := m.Reconcile(t.Context(), req); err == nil || got.Succeeded || !got.Rejected || got.Ambiguous {
					t.Errorf("rollback Reconcile = %+v, %v; want local rejection", got, err)
				}
				if runner.calls != 0 {
					t.Errorf("invalid snapshot caused %d SSH calls, want 0", runner.calls)
				}
			})
		}
	})
}

func TestDockerProbeReportsOnlyObservedHealLabels(t *testing.T) {
	const (
		field    = "evidence.docker.statelessLabel"
		labelCmd = `docker ps -a --filter label=aegisfleet.io/heal --format '{{.Names}}|{{json (.Label "aegisfleet.io/heal")}}'`
	)
	for _, tc := range []struct {
		name        string
		labels      commandFixture
		want        any
		unavailable bool
		trust       domain.SourceTrust
	}{
		{"stateless", commandFixture{output: "metrics-backup|\"stateful\"\nmetrics|\"stateless\"\n"}, statelessLabel, false, domain.TrustAuthenticatedProbe},
		{"other value", commandFixture{output: "metrics|\"stateful\"\n"}, "aegisfleet.io/heal=stateful", false, domain.TrustUntrustedText},
		{"label on another container", commandFixture{output: "metrics-backup|\"stateless\"\n"}, nil, false, ""},
		{"label forging a row", commandFixture{output: `metrics-backup|"x\nmetrics|\"stateless\""` + "\n"}, nil, false, ""},
		{"empty value", commandFixture{output: "metrics|\"\"\n"}, nil, false, ""},
		{"no labels", commandFixture{}, nil, false, ""},
		{"command failure", commandFixture{err: errors.New("docker unavailable")}, nil, true, domain.TrustAuthenticatedProbe},
		{"malformed row", commandFixture{output: "metrics|stateless\n"}, nil, true, domain.TrustAuthenticatedProbe},
		{"timeout", commandFixture{err: context.DeadlineExceeded}, nil, true, domain.TrustAuthenticatedProbe},
		{"oversized value", commandFixture{output: "metrics|\"" + strings.Repeat("x", 17<<10) + "\"\n"}, nil, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fixtureRunner{fixtures: map[fixtureCommand]commandFixture{
				{linuxDestination, dockerListCmd}: {output: "metrics-backup|running\nmetrics|exited\n"},
				{linuxDestination, labelCmd}:      tc.labels,
			}}
			result := probe(t, NewAdapter([]domain.HostTargetCfg{linuxHost()}, runner), request("linux", "docker", nil))
			assertFact(t, result, "evidence.docker.state", "exited", false)
			if result.Truncated || strings.Contains(string(result.RawSnapshot), "stateless") {
				t.Fatalf("label query reached the snapshot: %q", result.RawSnapshot)
			}
			if tc.trust != "" {
				fact := assertFactTrust(t, result, field, tc.want, tc.unavailable, tc.trust)
				if want := "host:docker/tailscale-linux-nodes/metrics"; fact.TargetRef != want {
					t.Fatalf("label ref = %q, want %q", fact.TargetRef, want)
				}
			}
			for _, fact := range result.Facts {
				if fact.Field == field && tc.trust == "" {
					t.Errorf("probe published an unobserved label: %#v", fact)
				}
				if strings.HasSuffix(fact.Field, "restartsIn600s") {
					t.Errorf("probe published an unmeasured restart count: %#v", fact)
				}
			}
		})
	}

	runner := &fixtureRunner{fixtures: map[fixtureCommand]commandFixture{{linuxDestination, dockerListCmd}: {}}}
	result := probe(t, NewAdapter([]domain.HostTargetCfg{linuxHost()}, runner), request("linux", "docker", nil))
	assertFact(t, result, "evidence.docker.state", "missing", false)
	if len(runner.calls) != 1 {
		t.Fatalf("missing container triggered a label query: %#v", runner.calls)
	}
}
