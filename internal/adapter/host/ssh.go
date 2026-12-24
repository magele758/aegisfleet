package host

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// CmdRunner runs a command with the supplied arguments and returns its stdout.
type CmdRunner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// ExecRunner runs commands through the local OS without invoking a local shell.
type ExecRunner struct{}

const maxCommandStdout = 2 << 20

var errStdoutLimit = errors.New("command stdout exceeds 2 MiB")

func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return ExecRunner{}.RunInput(ctx, nil, name, args...)
}

// RunInput runs a command with the supplied stdin stream.
func (ExecRunner) RunInput(ctx context.Context, input io.Reader, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = input
	// A descendant can keep stderr open after the command exits.
	cmd.WaitDelay = time.Second
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr stderrPrefix
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = stdout.Close() })
	defer stop()

	output, readErr := io.ReadAll(io.LimitReader(stdout, maxCommandStdout))
	if readErr == nil && len(output) == maxCommandStdout {
		// Check for overflow without retaining any bytes past the limit.
		var extra [1]byte
		_, readErr = io.ReadFull(stdout, extra[:])
		switch readErr {
		case io.EOF:
			readErr = nil
		case nil:
			readErr = errStdoutLimit
		}
	}
	if readErr != nil {
		_ = stdout.Close()
		_ = cmd.Process.Kill()
	}
	waitErr := cmd.Wait()
	if err := ctx.Err(); err != nil {
		return output, err
	}
	if readErr != nil {
		return output, readErr
	}
	if exitErr, ok := waitErr.(*exec.ExitError); ok {
		exitErr.Stderr = stderr
	}
	return output, waitErr
}

// stderrPrefix preserves bounded stderr for probes that distinguish a silent
// nonzero exit from a diagnostic on stderr.
type stderrPrefix []byte

func (s *stderrPrefix) Write(p []byte) (int, error) {
	const maxStderr = 64 << 10
	*s = append(*s, p[:min(len(p), maxStderr-len(*s))]...)
	return len(p), nil
}

var (
	sshHostName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$`)
	shellWord   = regexp.MustCompile(`^[a-zA-Z0-9_./=@-]+$`)
)

func sshDestination(destination string) string {
	user, address, hasUser := strings.Cut(destination, "@")
	if !hasUser {
		address = user
	} else if !sshHostName.MatchString(user) {
		return ""
	}
	if sshHostName.MatchString(address) {
		return destination
	}
	if strings.HasPrefix(address, "[") && strings.HasSuffix(address, "]") {
		address = address[1 : len(address)-1]
	}
	ip, err := netip.ParseAddr(address)
	if err != nil || (ip.Zone() != "" && !sshHostName.MatchString(ip.Zone())) {
		return ""
	}
	if hasUser {
		return user + "@" + address
	}
	return address
}

func (s *probeSession) remote(command string, args ...string) ([]byte, error) {
	if s.sshTransportErr != nil {
		return nil, s.sshTransportErr
	}
	if err := s.ctx.Err(); err != nil {
		s.markSSHIncomplete(err)
		return nil, err
	}
	// OpenSSH sends one command string to the remote shell. Each caller selects
	// a fixed template and any resource arguments come from the validated plan.
	words := []string{"LC_ALL=C", command}
	for _, arg := range args {
		if !shellWord.MatchString(arg) {
			arg = "'" + strings.ReplaceAll(arg, "'", `'"'"'`) + "'"
		}
		words = append(words, arg)
	}
	s.sshAttempted = true
	output, err := s.runLocal(s.runner.Run, true, "ssh", s.sshArgs(strings.Join(words, " "))...)
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		s.sshReachable = true
	case errors.As(err, &exitErr):
		// OpenSSH propagates a remote command's status and reserves 255 for
		// transport errors. A failing probe command can still prove reachability.
		code := exitErr.ExitCode()
		if code > 0 && code < 255 {
			s.sshReachable = true
		} else if code == 255 && s.stopOnSSHFailure && !s.sshReachable {
			s.sshTransportErr = err
		}
	}
	s.markSSHIncomplete(err)
	return output, err
}

func (s *probeSession) markSSHIncomplete(err error) {
	if s.sshReachable {
		return
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || s.ctx.Err() != nil {
		s.sshIncomplete = true
	}
}

func (s *probeSession) sshArgs(command string) []string {
	args := []string{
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
	}
	if s.target.SSHPort > 0 {
		args = append(args, "-p", strconv.Itoa(s.target.SSHPort))
	}
	return append(args, "--", s.host.destination, command)
}

func (s *probeSession) remotePowerShell(shell, script string) ([]byte, error) {
	if shell == "" {
		shell = "powershell"
	}
	if shell != "powershell" && shell != "pwsh" {
		return nil, fmt.Errorf("unsupported Windows probe shell %q", shell)
	}
	const setup = "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); $ProgressPreference='SilentlyContinue'; $ErrorActionPreference='Stop';"
	payload := encodePowerShell(setup + "\n" + script)
	command := shell + " -NoProfile -NonInteractive -OutputFormat Text -EncodedCommand "
	// The default Windows SSH shell (cmd.exe) limits command lines to 8191
	// characters. Send large scripts over stdin within the same SSH call.
	const maxInlineCommand = 8000
	if len(command)+len(payload) > maxInlineCommand {
		if runner, ok := s.runner.(interface {
			RunInput(context.Context, io.Reader, string, ...string) ([]byte, error)
		}); ok {
			const launcher = `$body = [Console]::In.ReadToEnd(); & ([ScriptBlock]::Create([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($body))))`
			run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
				return runner.RunInput(ctx, strings.NewReader(payload), name, args...)
			}
			return s.runLocal(run, false, "ssh", s.sshArgs(command+encodePowerShell(launcher))...)
		}
	}
	return s.localQuiet("ssh", s.sshArgs(command+payload)...)
}

func encodePowerShell(script string) string {
	codeUnits := utf16.Encode([]rune(script))
	encoded := make([]byte, len(codeUnits)*2)
	for i, unit := range codeUnits {
		binary.LittleEndian.PutUint16(encoded[i*2:], unit)
	}
	return base64.StdEncoding.EncodeToString(encoded)
}

func (s *probeSession) localQuiet(name string, args ...string) ([]byte, error) {
	return s.runLocal(s.runner.Run, false, name, args...)
}

func (s *probeSession) runLocal(run func(context.Context, string, ...string) ([]byte, error), capture bool, name string, args ...string) ([]byte, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	output, err := run(s.ctx, name, args...)
	if capture {
		s.capture(output)
	}
	if cause := s.ctx.Err(); cause != nil {
		return output, cause
	}
	if err != nil {
		return output, fmt.Errorf("%s for host %q: %w", name, s.target.Name, err)
	}
	return output, nil
}
