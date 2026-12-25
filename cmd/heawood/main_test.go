package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string // substring
		wantStderr string // substring
	}{
		{"version", []string{"version"}, 0, "heawood dev\n", ""},
		{"help without arguments", []string{}, 0, "Find attack paths", ""},
		{"unknown command", []string{"nope"}, 2, "", `unknown command "nope"`},
		{"extra argument", []string{"version", "extra"}, 2, "", "heawood:"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tt.args, &stdout, &stderr)
			if code != tt.wantCode ||
				!strings.Contains(stdout.String(), tt.wantStdout) ||
				!strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("run(%q) = %d, stdout %q, stderr %q", tt.args, code, stdout.String(), stderr.String())
			}
		})
	}
}
