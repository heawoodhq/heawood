package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/heawoodhq/heawood/pkg/agent"
	"github.com/heawoodhq/heawood/pkg/graph"
	"github.com/heawoodhq/heawood/pkg/render"
	"github.com/heawoodhq/heawood/pkg/rules"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/spf13/cobra"
)

type blastInput struct {
	Command  string `json:"command,omitempty" jsonschema:"a shell command you are about to run, such as an aws command or terraform apply tfplan; nothing is run"`
	CWD      string `json:"cwd,omitempty" jsonschema:"the directory the command would run in"`
	Resource string `json:"resource,omitempty" jsonschema:"the name or ARN of an existing workload, role, agent or other resource, to see what data it can reach now"`
}

// The most paths worth returning for one resource.
const maxPaths = 20

// blastRadius answers check_blast_radius.
func blastRadius(ctx context.Context, db string, maxAge time.Duration, in blastInput) (string, error) {
	switch {
	case (in.Command == "") == (in.Resource == ""):
		return "", errors.New("give either command or resource")
	case in.Command != "":
		if in.CWD == "" {
			in.CWD, _ = os.Getwd()
		}
		d := checker(db, maxAge).Check(ctx, in.Command, in.CWD)
		if d.Verdict == agent.Pass {
			return "pass: nothing this checks would be newly exposed. That is not proof that the command is safe.", nil
		}
		return d.Verdict.String() + ": " + d.Reason, nil
	}
	s, err := loadSnapshot(ctx, db)
	if err != nil {
		return "", err
	}
	g := s.analysis.Graph
	var matches []graph.Node
	for _, n := range g.Nodes() {
		if string(n.ID) == in.Resource || n.Name == in.Resource {
			matches = append(matches, n)
		}
	}
	switch {
	case len(matches) == 0:
		return "", fmt.Errorf("nothing in the snapshot is called %q", in.Resource)
	case len(matches) > 1:
		ids := make([]string, len(matches))
		for i, n := range matches {
			ids[i] = string(n.ID)
		}
		return "", fmt.Errorf("several resources are called %q, so use one of: %s", in.Resource, strings.Join(ids, ", "))
	}
	paths := g.Paths(graph.Query{From: []graph.NodeID{matches[0].ID}, Target: rules.IsData})
	var b strings.Builder
	fmt.Fprintf(&b, "%s can reach %d data stores (snapshot read %s).\n", render.Label(matches[0]), len(paths), s.meta.TakenAt.Format("2006-01-02 15:04 MST"))
	for i, p := range paths[:min(len(paths), maxPaths)] {
		if i == 0 {
			b.WriteString("\n")
		}
		render.Path(&b, render.Plain, "", p)
	}
	if extra := len(paths) - maxPaths; extra > 0 {
		fmt.Fprintf(&b, "…and %d more.\n", extra)
	}
	if n := len(s.meta.Limitations); n > 0 {
		fmt.Fprintf(&b, "%d things could not be read, so this may be incomplete.\n", n)
	}
	return b.String(), nil
}

func newMCPServer(db string, maxAge time.Duration) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: "heawood", Version: version}, nil)
	mcp.AddTool(server, &mcp.Tool{
		Name: "check_blast_radius",
		Description: "Before changing cloud resources, give the command to see what it would newly expose. " +
			"Or give a resource to see what data it can reach. Works from a saved snapshot and changes nothing.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: new(bool)},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in blastInput) (*mcp.CallToolResult, any, error) {
		text, err := blastRadius(ctx, db, maxAge, in)
		if err != nil {
			return nil, nil, err
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}, nil, nil
	})
	return server
}

func newMCPCmd() *cobra.Command {
	var db string
	var maxAge time.Duration
	cmd := &cobra.Command{
		Use:   "mcp",
		Short: "Serve check_blast_radius to an MCP client over standard input and output",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return newMCPServer(db, maxAge).Run(cmd.Context(), &mcp.StdioTransport{})
		},
	}
	cmd.Flags().StringVar(&db, "db", "", "snapshot file (default ~/.heawood/state.db)")
	cmd.Flags().DurationVar(&maxAge, "max-age", 24*time.Hour, "say when the snapshot is older than this (0 to never)")
	return cmd
}
