package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/heawoodhq/heawood/internal/guard/engine"
	"github.com/heawoodhq/heawood/internal/guard/policy"
	"github.com/heawoodhq/heawood/internal/guard/server"
	"github.com/heawoodhq/heawood/internal/guard/state"
	"github.com/spf13/cobra"
)

func newGuardCmd() *cobra.Command {
	guardCmd := &cobra.Command{
		Use:   "guard",
		Short: "Local agent policy checks",
		Long:  "Local policy checks for coding agents. Heawood only reads configuration and evaluates policy; the host keeps credentials and executes tools.",
	}
	guardCmd.AddCommand(newGuardInitCmd(), newGuardDoctorCmd(), newGuardServeCmd())
	return guardCmd
}

func newGuardServeCmd() *cobra.Command {
	var policyPath string
	var statePath string
	var profile string
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Serve the guard JSON-RPC v1 protocol over stdio",
		Long:  "Reads one JSON-RPC object per line from standard input and writes one reply per line to standard output. The protocol uses standard output only; diagnostics go to standard error. Policy and state paths are trusted startup configuration.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			snap, err := policy.LoadFile(policyPath)
			if err != nil {
				return err
			}
			if statePath == "" {
				statePath, err = state.DefaultPath()
				if err != nil {
					return err
				}
			}
			st, err := state.Open(cmd.Context(), statePath)
			if err != nil {
				return err
			}
			svc, err := engine.New(engine.Config{Profile: profile, Policy: snap, State: st})
			if err != nil {
				_ = st.Close()
				return err
			}
			serveErr := server.Serve(cmd.Context(), server.Config{
				Service: svc,
				Policy:  snap,
				Version: version,
			}, cmd.InOrStdin(), cmd.OutOrStdout())
			return errors.Join(serveErr, st.Close())
		},
	}
	cmd.Flags().StringVar(&policyPath, "policy", "heawood.yaml", "policy file to serve")
	cmd.Flags().StringVar(&statePath, "state", "", "guard state database (default ~/.heawood/guard.db)")
	cmd.Flags().StringVar(&profile, "profile", "default", "trusted guard profile ID")
	return cmd
}

func newGuardInitCmd() *cobra.Command {
	var path string
	cmd := &cobra.Command{
		Use:   "init [file]",
		Short: "Write a starter guard policy",
		Long:  "Writes a starter guard policy without replacing an existing file. The default path is heawood.yaml.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 && !cmd.Flags().Changed("policy") {
				path = args[0]
			}
			if path == "" {
				path = "heawood.yaml"
			}
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
			if err != nil {
				if errors.Is(err, os.ErrExist) {
					return fmt.Errorf("policy file already exists: %s", path)
				}
				return fmt.Errorf("write %s: %w", path, err)
			}
			_, writeErr := f.Write(policy.Starter())
			closeErr := f.Close()
			if writeErr != nil {
				return fmt.Errorf("write %s: %w", path, writeErr)
			}
			if closeErr != nil {
				return fmt.Errorf("write %s: %w", path, closeErr)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "wrote %s\n", path)
			return err
		},
	}
	cmd.Flags().StringVar(&path, "policy", "heawood.yaml", "policy file to write")
	return cmd
}

func newGuardDoctorCmd() *cobra.Command {
	var policyPath string
	var adapter string
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Check guard policy and adapter capabilities",
		Long:  "Checks the policy file and compares each required rule's capabilities with the selected adapter. Use exit 0 for a valid setup and 2 for a configuration or setup error.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			snap, err := policy.LoadFile(policyPath)
			if err != nil {
				return err
			}
			caps, ok := adapterCapabilities(adapter)
			if !ok {
				return fmt.Errorf("unknown adapter: %s", adapter)
			}
			out := cmd.OutOrStdout()
			if _, err := fmt.Fprintf(out, "policy: ok (%s)\nadapter: %s\n", snap.Revision(), adapter); err != nil {
				return err
			}
			required := snap.Required()
			for _, id := range required {
				rule, ok := snap.Rule(id)
				if !ok {
					return fmt.Errorf("required rule metadata missing: %s", id)
				}
				var missing []string
				var have []string
				for _, flag := range rule.Requires {
					if caps[flag] {
						have = append(have, flag)
					} else {
						missing = append(missing, flag)
					}
				}
				if len(missing) > 0 {
					return fmt.Errorf("missing capability for %s: %s", id, strings.Join(missing, ","))
				}
				if _, err := fmt.Fprintf(out, "%s: ok (%s)\n", id, strings.Join(have, ",")); err != nil {
					return err
				}
			}
			_, err = fmt.Fprintf(out, "required rules: %d\n", len(required))
			return err
		},
	}
	cmd.Flags().StringVar(&policyPath, "policy", "heawood.yaml", "policy file to check")
	cmd.Flags().StringVar(&adapter, "adapter", "stdio", "adapter capability profile to check")
	return cmd
}

func adapterCapabilities(name string) (map[string]bool, bool) {
	switch name {
	case "stdio", "local":
		return map[string]bool{
			"inspect": true, "block": true, "rewrite": true, "approve": true, "observe_outcome": true,
		}, true
	default:
		return nil, false
	}
}
