package aws

import (
	"encoding/json"
	"flag"
	"os"
	"slices"
	"testing"

	"github.com/heawoodhq/heawood/pkg/rules"
)

var update = flag.Bool("update", false, "rewrite golden files")

// The rules that ship. Each must fire on the fixture and say how to fix it.
var shipped = []string{
	"HW-AGT-101", "HW-AGT-102", "HW-AGT-103", "HW-DB-001", "HW-EC2-003",
	"HW-EXP-001", "HW-EXP-010", "HW-EXP-011", "HW-EXP-012",
	"HW-IAM-005", "HW-IAM-007", "HW-IAM-010", "HW-IAM-013",
	"HW-NET-001", "HW-NET-002", "HW-NET-003", "HW-RP-002",
	"HW-S3-001", "HW-S3-003", "HW-S3-004",
}

func TestEveryRuleFiresWithAFix(t *testing.T) {
	raw, err := os.ReadFile("testdata/misconfigured.json")
	if err != nil {
		t.Fatal(err)
	}
	got, err := Analyzer{}.Analyze("111111111111", raw)
	if err != nil {
		t.Fatal(err)
	}
	var fired, lines []string
	for _, f := range got.Findings {
		if f.Fix.Summary == "" || len(f.Fix.Commands) == 0 || f.Title == "" || f.Name == "" {
			t.Errorf("%s is incomplete: %+v", f.Key(), f)
		}
		fired = append(fired, f.Rule)
		lines = append(lines, f.Severity.String()+" "+f.Key())
	}
	slices.Sort(fired)
	if fired = slices.Compact(fired); !slices.Equal(fired, shipped) {
		t.Errorf("fired %v\nwant  %v", fired, shipped)
	}
	golden, err := json.MarshalIndent(lines, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	const file = "testdata/expected-findings.json"
	if *update {
		if err := os.WriteFile(file, append(golden, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(file)
	if err != nil || string(want) != string(golden)+"\n" {
		t.Errorf("findings differ from %s; run with -update and review\n%s", file, golden)
	}
}

func TestNothingFiresOnAnEmptyAccount(t *testing.T) {
	got, err := Analyzer{}.Analyze("111111111111", []byte("{}"))
	if err != nil || len(got.Findings) != 0 {
		t.Fatal(err, got.Findings)
	}
	if _, err := (Analyzer{}).Analyze("1", []byte("not json")); err == nil {
		t.Error("a bad snapshot was accepted")
	}
}

func TestRiskyPorts(t *testing.T) {
	for ports, want := range map[string]bool{
		"22/tcp": true, "443/tcp": false, "80, 443/tcp": false, "20-25/tcp": true, "all tcp ports": true,
		"53/udp": false, "443/tcp and 22/udp": false, "8000-9300/tcp": true,
	} {
		if risky(ports) != want {
			t.Errorf("%q", ports)
		}
	}
	if rules.Severity(9).String() != "unknown" {
		t.Error("severity")
	}
}
