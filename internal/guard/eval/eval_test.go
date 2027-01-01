package eval

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOWASPFixures(t *testing.T) {
	root := filepath.Join("..", "..", "..", "fixtures", "guard", "owasp-llm-2026")
	report, err := Run(root)
	if err != nil {
		t.Fatal(err)
	}
	if report.Rules != 13 {
		t.Fatalf("rules = %d, want 13", report.Rules)
	}
	if report.Cases < 26 {
		t.Fatalf("cases = %d, want at least 26", report.Cases)
	}
	t.Logf("rules=%d cases=%d", report.Rules, report.Cases)
}

func TestFixtureRunnerFailsMissingAndUnknown(t *testing.T) {
	base := filepath.Join("..", "..", "..", "fixtures", "guard", "owasp-llm-2026")
	policyBytes, err := os.ReadFile(filepath.Join(base, "policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "policy.yaml"), policyBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(root); err == nil {
		t.Fatal("empty fixture root was accepted")
	}
	// Unknown rule directory must fail.
	if err := os.Mkdir(filepath.Join(root, "HW-UNKNOWN-99"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(root); err == nil {
		t.Fatal("unknown fixture rule directory was accepted")
	}
	// Missing required cases for a known rule must fail.
	root2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(root2, "policy.yaml"), policyBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{"HW-PII-01"} {
		dir := filepath.Join(root2, rule)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "trigger.json"), []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Run(root2); err == nil {
		t.Fatal("incomplete fixture set was accepted")
	}
}
