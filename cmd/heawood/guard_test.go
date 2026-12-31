package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/heawoodhq/heawood/internal/guard/policy"
)

func runCLI(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestGuardInitAndValidate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "heawood.yaml")
	code, out, errOut := runCLI("guard", "init", "--policy", path)
	if code != 0 || !strings.Contains(out, "wrote") || errOut != "" {
		t.Fatalf("init = %d %q %q", code, out, errOut)
	}
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runCLI("guard", "init", "--policy", path)
	if code != 2 || !strings.Contains(errOut, "already exists") {
		t.Fatalf("second init = %d %q", code, errOut)
	}
	second, _ := os.ReadFile(path)
	if string(first) != string(second) {
		t.Fatal("existing policy was replaced")
	}
	code, out, errOut = runCLI("policy", "validate", "--policy", path)
	if code != 0 || !strings.Contains(out, "ok ") || errOut != "" {
		t.Fatalf("validate = %d %q %q", code, out, errOut)
	}
}

func TestGuardPolicyInvalidExitCode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(path, []byte("version: 2\nmode: strict\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCLI("policy", "validate", "--policy", path)
	if code != 2 || !strings.Contains(errOut, "unsupported_version") {
		t.Fatalf("validate bad = %d %q", code, errOut)
	}
}

func TestPolicyList(t *testing.T) {
	code, out, errOut := runCLI("policy", "list")
	if code != 0 || errOut != "" {
		t.Fatalf("list = %d %q", code, errOut)
	}
	for _, want := range []string{"HW-PII-01", "LLM02:2026", "HW-TOOL-01", "LLM03:2026", "HW-BUDGET-01"} {
		if !strings.Contains(out, want) {
			t.Fatalf("list output missing %q:\n%s", want, out)
		}
	}
}

func TestGuardDoctor(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "heawood.yaml")
	if err := os.WriteFile(path, policy.Starter(), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI("guard", "doctor", "--policy", path)
	if code != 0 || errOut != "" || !strings.Contains(out, "policy: ok") || !strings.Contains(out, "HW-PII-01: ok") {
		t.Fatalf("doctor = %d %q %q", code, out, errOut)
	}
	code, _, errOut = runCLI("guard", "doctor", "--policy", path, "--adapter", "unknown-host")
	if code != 2 || !strings.Contains(errOut, "unknown adapter") {
		t.Fatalf("doctor unknown adapter = %d %q", code, errOut)
	}
}
