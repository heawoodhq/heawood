package main

import (
	"fmt"

	"github.com/heawoodhq/heawood/fixtures"
	"github.com/heawoodhq/heawood/internal/guard/eval"
	"github.com/heawoodhq/heawood/internal/guard/policy"
	"github.com/spf13/cobra"
)

func newEvalCmd() *cobra.Command {
	var pack string
	var offline bool
	var format string
	cmd := &cobra.Command{
		Use:   "eval",
		Short: "Run offline guard fixtures and report coverage",
		Long:  "Runs the embedded guard fixture corpus offline and prints per-rule coverage. Review and evaluation rules stay separate from runtime controls, and missing evidence or unsupported checks are not shown as passes.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !offline {
				return fmt.Errorf("offline evaluation is required: use --offline")
			}
			if pack != policy.PackID {
				return fmt.Errorf("unsupported pack")
			}
			report, err := eval.RunCoverageFS(fixtures.OWASP, "guard/owasp-llm-2026", nil)
			if err != nil {
				return err
			}
			switch format {
			case "text":
				_, err = fmt.Fprint(cmd.OutOrStdout(), report.Text())
				return err
			case "json":
				data, err := report.JSON()
				if err != nil {
					return err
				}
				_, err = cmd.OutOrStdout().Write(data)
				return err
			default:
				return fmt.Errorf("unsupported format")
			}
		},
	}
	cmd.Flags().StringVar(&pack, "pack", policy.PackID, "guard rule pack to evaluate")
	cmd.Flags().BoolVar(&offline, "offline", false, "run offline fixtures without network or credentials")
	cmd.Flags().StringVar(&format, "format", "text", "output format: text or json")
	return cmd
}
