package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/heawoodhq/heawood/pkg/agent"
	"github.com/heawoodhq/heawood/pkg/provider"
	"github.com/heawoodhq/heawood/pkg/providers/aws"
	"github.com/spf13/cobra"
)

// showPlan asks Terraform for the JSON of a saved plan.
func showPlan(ctx context.Context, program, dir, file string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, "show", "-json", "--", file)
	cmd.Dir = dir
	var errOut bytes.Buffer
	cmd.Stderr = &errOut
	out, err := cmd.Output()
	if err != nil {
		first, _, _ := strings.Cut(strings.TrimSpace(errOut.String()), "\n")
		return nil, fmt.Errorf("%s show failed: %v %s", program, err, first)
	}
	return out, nil
}

// hookInput is what Claude Code gives a PreToolUse hook.
type hookInput struct {
	CWD       string `json:"cwd"`
	ToolName  string `json:"tool_name"`
	ToolInput struct {
		Command string `json:"command"`
	} `json:"tool_input"`
}

type hookOutput struct {
	HookSpecificOutput struct {
		HookEventName            string `json:"hookEventName"`
		PermissionDecision       string `json:"permissionDecision"`
		PermissionDecisionReason string `json:"permissionDecisionReason"`
	} `json:"hookSpecificOutput"`
}

func newHookCmd() *cobra.Command {
	hook := &cobra.Command{Use: "hook", Short: "Check a coding agent's commands before they run"}
	var db string
	var maxAge time.Duration
	claude := &cobra.Command{
		Use:   "claude-code",
		Short: "A PreToolUse hook for Claude Code's Bash tool",
		Long: "Reads a PreToolUse event on standard input. A command that would newly expose\n" +
			"something is denied, and one that can't be checked is put to you. Otherwise it\n" +
			"says nothing, and Claude Code's own permissions apply.\n\n" +
			"It is a guardrail against mistakes, not a security boundary.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			start := time.Now()
			d := decide(cmd.Context(), cmd.InOrStdin(), db, maxAge)
			took := time.Since(start).Round(time.Millisecond)
			fmt.Fprintf(cmd.ErrOrStderr(), "heawood: %s in %s\n", d.Verdict, took)
			if d.Verdict == agent.Pass {
				return nil
			}
			var out hookOutput
			out.HookSpecificOutput.HookEventName = "PreToolUse"
			out.HookSpecificOutput.PermissionDecision = d.Verdict.String()
			out.HookSpecificOutput.PermissionDecisionReason = fmt.Sprintf("Heawood (checked in %s):\n%s", took, d.Reason)
			return json.NewEncoder(cmd.OutOrStdout()).Encode(out)
		},
	}
	claude.Flags().StringVar(&db, "db", "", "snapshot file (default ~/.heawood/state.db)")
	claude.Flags().DurationVar(&maxAge, "max-age", 24*time.Hour, "ask about any change when the snapshot is older than this (0 to never)")
	hook.AddCommand(claude)
	return hook
}

// decide never fails: Claude Code runs the command if a hook breaks, so
// anything that goes wrong here has to become a question.
func decide(ctx context.Context, stdin io.Reader, db string, maxAge time.Duration) (d agent.Decision) {
	ask := func(why any) agent.Decision {
		return agent.Decision{Verdict: agent.Ask, Reason: fmt.Sprintf("The check failed, so decide for yourself: %v", why)}
	}
	defer func() {
		if r := recover(); r != nil {
			d = ask(r)
		}
	}()
	var in hookInput
	if err := json.NewDecoder(io.LimitReader(stdin, 4<<20)).Decode(&in); err != nil {
		return ask(err)
	}
	if in.ToolName != "Bash" {
		return agent.Decision{}
	}
	if in.ToolInput.Command == "" {
		return ask(errors.New("no command in the event"))
	}
	if in.CWD == "" {
		in.CWD, _ = os.Getwd()
	}
	return checker(db, maxAge).Check(ctx, in.ToolInput.Command, in.CWD)
}

// checker checks command lines against the saved snapshot.
func checker(db string, maxAge time.Duration) agent.Checker {
	return agent.Checker{
		Planner: aws.Analyzer{},
		Load: func(ctx context.Context) (agent.Snapshot, error) {
			s, err := loadSnapshot(ctx, db)
			if err != nil {
				return agent.Snapshot{}, err
			}
			planner, ok := s.analyzer.(provider.Planner)
			if !ok {
				return agent.Snapshot{}, errors.New("previewing changes is not supported for this cloud")
			}
			return agent.Snapshot{Account: s.meta.Account, TakenAt: s.meta.TakenAt, Data: s.meta.Snapshot, Planner: planner}, nil
		},
		ShowPlan: showPlan,
		MaxAge:   maxAge,
		Now:      time.Now,
	}
}
