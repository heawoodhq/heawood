// Command guardtest runs the guard protocol fixtures against an executable.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/heawoodhq/heawood/internal/guard/blackbox"
)

func main() {
	os.Exit(run())
}

func run() int {
	binary := flag.String("binary", "", "path to the heawood executable")
	contracts := flag.String("contracts", "contracts/v1", "path to the frozen v1 contracts directory")
	policy := flag.String("policy", "", "path to the fixture policy (default <contracts>/fixture-v1.policy.yaml)")
	fixtures := flag.String("fixtures", "", "path to the OWASP fixture pack (default <repo>/fixtures/guard/owasp-llm-2026)")
	flag.Parse()
	if *binary == "" {
		fmt.Fprintln(os.Stderr, "usage: guardtest --binary /path/to/heawood [--contracts contracts/v1] [--policy FILE]")
		return 2
	}
	contractsDir, err := filepath.Abs(*contracts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "guardtest: %v\n", err)
		return 2
	}
	policyPath := *policy
	if policyPath == "" {
		policyPath = filepath.Join(contractsDir, "fixture-v1.policy.yaml")
	}
	fixturesDir := *fixtures
	if fixturesDir == "" {
		fixturesDir = filepath.Join(contractsDir, "..", "..", "fixtures", "guard", "owasp-llm-2026")
	}
	fixturesDir, err = filepath.Abs(fixturesDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "guardtest: %v\n", err)
		return 2
	}
	report, err := blackbox.Run(context.Background(), blackbox.Options{
		Binary:       *binary,
		ContractsDir: contractsDir,
		PolicyPath:   policyPath,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "guardtest: %v\n", err)
		return 1
	}
	for _, result := range report.Results {
		status := "FAIL"
		if result.Passed {
			status = "PASS"
		}
		fmt.Printf("%s %s %s\n", status, result.CaseID, result.Detail)
	}
	fmt.Printf("scenarios: %d passed, %d failed\n", report.Passed, report.Failed)
	if report.Failed > 0 {
		return 1
	}
	fixtureReport, err := blackbox.RunRuntimeFixtures(context.Background(), blackbox.FixtureOptions{
		Binary:       *binary,
		ContractsDir: contractsDir,
		FixtureRoot:  fixturesDir,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "guardtest: fixtures: %v\n", err)
		return 1
	}
	fmt.Printf("runtime fixtures: %d cases across %d rules\n", fixtureReport.Cases, fixtureReport.Rules)
	return 0
}
