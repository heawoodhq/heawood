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
	return 0
}
