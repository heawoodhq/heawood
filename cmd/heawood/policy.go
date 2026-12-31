package main

import (
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/heawoodhq/heawood/internal/guard/policy"
	"github.com/spf13/cobra"
)

func newPolicyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "policy",
		Short: "Validate and inspect guard policies",
		Long:  "Validate and inspect local guard policies offline.",
	}
	cmd.AddCommand(newPolicyValidateCmd(), newPolicyListCmd())
	return cmd
}

func newPolicyValidateCmd() *cobra.Command {
	var path string
	cmd := &cobra.Command{
		Use:   "validate",
		Short: "Validate a guard policy offline",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			snap, err := policy.LoadFile(path)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "ok %s\n", snap.Revision())
			return err
		},
	}
	cmd.Flags().StringVar(&path, "policy", "heawood.yaml", "policy file to validate")
	return cmd
}

func newPolicyListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List embedded guard rules and risk mappings",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cat, err := policy.EmbeddedCatalog()
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			if _, err := fmt.Fprintln(w, "RULE\tRISK\tSTAGE\tDECISION\tREQUIRES"); err != nil {
				return err
			}
			for _, r := range cat.SortedRules() {
				if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", r.ID, r.Risk, r.Stage, r.Decision, strings.Join(r.Requires, ",")); err != nil {
					return err
				}
			}
			return w.Flush()
		},
	}
}
