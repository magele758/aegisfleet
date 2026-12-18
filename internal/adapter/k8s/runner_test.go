package k8s

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestCommandRunnerBoundsStdout(t *testing.T) {
	bin := t.TempDir()
	script := `#!/bin/sh
exec head -c "$2" /dev/zero
`
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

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
			out, err := (commandRunner{}).Run(ctx, "get", strconv.Itoa(tc.bytes))
			if len(out) != tc.want || !errors.Is(err, tc.err) {
				t.Fatalf("Run returned %d bytes and %v, want %d bytes and %v", len(out), err, tc.want, tc.err)
			}
		})
	}
}
