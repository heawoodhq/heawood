package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/heawoodhq/heawood/pkg/graph"
	"github.com/heawoodhq/heawood/pkg/render"
	"github.com/heawoodhq/heawood/pkg/rules"
	"github.com/spf13/cobra"
)

// errFound makes the command exit with status 1: it worked, and found something
// the caller asked to be stopped by.
var errFound = errors.New("findings")

type report struct {
	Cloud       string          `json:"cloud"`
	Account     string          `json:"account"`
	TakenAt     time.Time       `json:"takenAt"`
	Limitations []string        `json:"limitations"`
	Findings    []rules.Finding `json:"findings"`
	AgentPaths  []graph.Path    `json:"agentPaths,omitempty"`
}

func newAuditCmd() *cobra.Command {
	var db, failOn, htmlFile string
	var agents, asJSON bool
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Show what is wrong in the saved snapshot",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			threshold, err := severity(failOn)
			if err != nil {
				return err
			}
			done := working(cmd.ErrOrStderr(), "Working out what can reach what")
			defer func() { done() }()
			if htmlFile != "" {
				page, err := htmlReport(cmd.Context(), db)
				if err != nil {
					return err
				}
				// It describes the account, as the snapshot does.
				if err := os.WriteFile(htmlFile, page, 0o600); err != nil {
					return err
				}
			}
			s, err := loadSnapshot(cmd.Context(), db)
			if err != nil {
				return err
			}
			done()
			done = func() {}
			findings := s.analysis.Findings
			r := report{
				Cloud: string(s.meta.Provider), Account: s.meta.Account, TakenAt: s.meta.TakenAt,
				Limitations: s.meta.Limitations, Findings: findings,
			}
			if agents {
				r.Findings = slices.DeleteFunc(slices.Clone(findings), func(f rules.Finding) bool { return !strings.HasPrefix(f.Rule, "HW-AGT-") })
				r.AgentPaths = rules.AgentPaths(s.analysis.Graph)
			}

			if asJSON {
				// Empty lists, not null, for whatever reads this.
				if r.Findings == nil {
					r.Findings = []rules.Finding{}
				}
				if r.Limitations == nil {
					r.Limitations = []string{}
				}
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				if err := enc.Encode(r); err != nil {
					return err
				}
			} else {
				printReport(newScreen(cmd.OutOrStdout()), s.analysis.Graph, r, agents)
			}
			if failOn != "" && slices.ContainsFunc(r.Findings, func(f rules.Finding) bool { return f.Severity >= threshold }) {
				return errFound
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&db, "db", "", "snapshot file (default ~/.heawood/state.db)")
	cmd.Flags().BoolVar(&agents, "agents", false, "show what each agent can reach, and agent findings only")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "exit with status 1 on a finding this bad or worse: low, medium, high or critical")
	cmd.Flags().StringVar(&htmlFile, "html", "", "also write the whole report to this file as a web page")
	return cmd
}

func severity(name string) (rules.Severity, error) {
	for s := rules.Info; s <= rules.Critical; s++ {
		if name == s.String() || name == "" {
			return s, nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q", name)
}

func printReport(w screen, g *graph.Graph, r report, agents bool) {
	title := "Audit"
	if agents {
		title = "What each agent can reach"
	}
	w.title(title)
	fmt.Fprintf(w, "%s account %s, read %s\n", r.Cloud, r.Account, r.TakenAt.Local().Format("2006-01-02 15:04"))
	if n := len(r.Limitations); n > 0 {
		fmt.Fprintf(w, "%s%s\n", w.mark("!", w.Warn), render.Paint(w.Warn, fmt.Sprintf("%d things could not be read, so this may be incomplete.", n)))
	}
	fmt.Fprintln(w)
	if agents {
		if len(r.AgentPaths) == 0 {
			fmt.Fprint(w, "No agent reaches a tool or data store.\n\n")
		}
		render.Tree(w, w.Style, g, r.AgentPaths)
	}
	render.Findings(w, w.Style, r.Findings)
	fmt.Fprintln(w, render.Summary(w.Style, r.Findings))
}
