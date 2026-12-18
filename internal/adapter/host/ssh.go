package host

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os/exec"
	"regexp"
	"strings"
	"time"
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
	cmd := exec.CommandContext(ctx, name, args...)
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
	// OpenSSH sends one command string to the remote shell. Each caller selects
	// a fixed template and any resource arguments come from the validated plan.
	words := []string{"LC_ALL=C", command}
	for _, arg := range args {
		if !shellWord.MatchString(arg) {
			arg = "'" + strings.ReplaceAll(arg, "'", `'"'"'`) + "'"
		}
		words = append(words, arg)
	}
	return s.local("ssh",
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=5",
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
		"--", s.host.destination, strings.Join(words, " "),
	)
}

func (s *probeSession) local(name string, args ...string) ([]byte, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	output, err := s.runner.Run(s.ctx, name, args...)
	s.capture(output)
	if cause := s.ctx.Err(); cause != nil {
		return output, cause
	}
	if err != nil {
		return output, fmt.Errorf("%s for host %q: %w", name, s.target.Name, err)
	}
	return output, nil
}
