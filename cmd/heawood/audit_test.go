package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heawoodhq/heawood/pkg/cloud"
	"github.com/heawoodhq/heawood/pkg/graph"
	"github.com/heawoodhq/heawood/pkg/render"
	"github.com/heawoodhq/heawood/pkg/store"
)

// saved writes a database holding one of the AWS fixtures.
func saved(t *testing.T, fixture string) string {
	t.Helper()
	raw, err := os.ReadFile("../../pkg/providers/aws/testdata/" + fixture)
	if err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(t.TempDir(), "state.db")
	s, err := store.Open(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	err = s.Save(context.Background(), graph.New(), store.Meta{Provider: cloud.AWS, Account: "111111111111", TakenAt: time.Now(), Snapshot: raw})
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func heawood(args ...string) (string, int) {
	var out bytes.Buffer
	code := run(args, &out, &out)
	return out.String(), code
}

func TestAudit(t *testing.T) {
	db := saved(t, "misconfigured.json")
	out, code := heawood("audit", "--db", db)
	if code != 0 {
		t.Fatal(code, out)
	}
	for _, want := range []string{"CRITICAL  HW-EXP-010", "└─ reaches on", "runs as ─▶ web (role)", "Fix: ", "findings: "} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if _, code := heawood("audit", "--db", db, "--fail-on", "critical"); code != 1 {
		t.Error("fail-on: exit", code)
	}
	if _, code := heawood("audit", "--db", db, "--fail-on", "awful"); code != 2 {
		t.Error("bad severity: exit", code)
	}
}

// The demo's agent paths have to be readable in one screenshot.
func TestAuditAgentsDemo(t *testing.T) {
	out, code := heawood("audit", "--agents", "--db", saved(t, "agentcore-demo.json"))
	if code != 0 {
		t.Fatal(code, out)
	}
	for _, want := range []string{
		"demo_support_agent (agent)",
		"runs as demo-agent-runtime (role)",
		"can read, write, delete demo-customer-exports-111111111111-us-east-1 (bucket)",
		"calls demo-gateway (gateway)",
		"calls support-tools (tool): lookup_customer, export_customers, delete_records, send_email",
		"HW-AGT-102",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	lines := strings.Split(out, "\n")
	if len(lines) > 45 {
		t.Errorf("%d lines is more than a screen:\n%s", len(lines), out)
	}
	for _, line := range lines[:12] {
		if len([]rune(line)) > 110 {
			t.Errorf("too wide: %q", line)
		}
	}
}

func TestAuditJSON(t *testing.T) {
	out, code := heawood("audit", "--json", "--db", saved(t, "misconfigured.json"))
	var got struct {
		Account  string
		Findings []struct {
			Rule, Severity string
			Path           *struct{ Nodes []struct{ ID string } }
		}
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil || code != 0 {
		t.Fatal(err, code)
	}
	if got.Account != "111111111111" || len(got.Findings) < 20 || got.Findings[0].Severity != "critical" {
		t.Errorf("%+v", got)
	}
}

func TestAuditWithoutASnapshot(t *testing.T) {
	db := filepath.Join(t.TempDir(), "none.db")
	out, code := heawood("audit", "--db", db)
	if code != 2 || !strings.Contains(out, "run heawood sync first") {
		t.Error(code, out)
	}
	if _, err := os.Stat(db); err == nil {
		t.Error("audit created the database")
	}
}

func TestNamesCannotControlTheTerminal(t *testing.T) {
	if got := render.Clean("a\x1b[31mred\u202e\nb"); got != "a?[31mred??b" {
		t.Errorf("%q", got)
	}
}

func TestDiff(t *testing.T) {
	db := saved(t, "plan/account.json")
	out, code := heawood("diff", "--plan", "../../pkg/providers/aws/testdata/plan/plan.json", "--db", db)
	if code != 1 {
		t.Fatal("a critical change must exit 1:", code, out)
	}
	for _, want := range []string{"Newly opened paths:", "internet", "acme-customer-data (bucket)", "HW-EXP-011"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	empty := filepath.Join(t.TempDir(), "empty.json")
	if err := os.WriteFile(empty, []byte(`{"format_version":"1.2"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, code := heawood("diff", "--plan", empty, "--db", db); code != 0 || !strings.Contains(out, "no new path") {
		t.Error(code, out)
	}
	if out, code := heawood("diff", "--db", db); code != 2 {
		t.Error("diff without a plan:", code, out)
	}
}

func TestDiffSARIF(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"diff", "--sarif", "--plan", "../../pkg/providers/aws/testdata/plan/plan.json", "--db", saved(t, "plan/account.json")}, &stdout, &stderr)
	var log struct {
		Version string
		Runs    []struct {
			Results []struct {
				RuleID, Level string
				Locations     []any
			}
		}
	}
	if err := json.Unmarshal(stdout.Bytes(), &log); err != nil || code != 1 {
		t.Fatal(err, code, stderr.String())
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 || len(log.Runs[0].Results) != 5 || log.Runs[0].Results[0].Level != "error" || len(log.Runs[0].Results[0].Locations) != 1 {
		t.Errorf("%+v", log)
	}
}
