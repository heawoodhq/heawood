// Command guardref writes the generated OWASP LLM 2026 rule reference.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/heawoodhq/heawood/internal/guard/policy"
)

func main() {
	out := flag.String("out", "", "output file (default stdout)")
	flag.Parse()
	data, err := policy.RuleReference()
	if err != nil {
		fmt.Fprintf(os.Stderr, "guardref: %v\n", err)
		os.Exit(1)
	}
	if *out == "" {
		_, _ = os.Stdout.Write(data)
		return
	}
	if err := os.WriteFile(*out, data, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "guardref: %v\n", err)
		os.Exit(1)
	}
}
