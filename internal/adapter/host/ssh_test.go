package host

import (
	"context"
	"errors"
	"os/exec"
	"strconv"
	"testing"
	"time"
)

func TestExecRunnerBoundsStdout(t *testing.T) {
	const limit = 2 << 20
	for _, tc := range []struct {
		name  string
		bytes int
		want  int
		err   error
	}{
		{name: "below limit", bytes: 12, want: 12},
		{name: "exact limit", bytes: limit, want: limit},
		{name: "above limit", bytes: 4 * limit, want: limit, err: errStdoutLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			out, err := (ExecRunner{}).Run(ctx, "head", "-c", strconv.Itoa(tc.bytes), "/dev/zero")
			if len(out) != tc.want || !errors.Is(err, tc.err) {
				t.Fatalf("Run returned %d bytes and %v, want %d bytes and %v", len(out), err, tc.want, tc.err)
			}
		})
	}
}

func TestExecRunnerPreservesExitStderr(t *testing.T) {
	out, err := (ExecRunner{}).Run(t.Context(), "sh", "-c", "printf diagnostic >&2; exit 1")
	var exitErr *exec.ExitError
	if len(out) != 0 || !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 || string(exitErr.Stderr) != "diagnostic" {
		t.Fatalf("Run returned stdout %q and error %#v", out, err)
	}
}
