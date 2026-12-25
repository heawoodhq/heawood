package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// A client talks to the built program over its standard input and output.
func TestMCPOverStdio(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "heawood")
	if out, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	ctx := context.Background()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: exec.Command(binary, "mcp", "--db", saved(t, "agentcore-demo.json"))}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	tools, err := session.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != 1 || tools.Tools[0].Name != "check_blast_radius" {
		t.Fatal(err, tools)
	}
	call := func(args map[string]any) (string, bool) {
		t.Helper()
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "check_blast_radius", Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		return res.Content[0].(*mcp.TextContent).Text, res.IsError
	}
	if text, failed := call(map[string]any{"resource": "demo_support_agent"}); failed || !strings.Contains(text, "demo-customer-exports") {
		t.Error(text)
	}
	if text, failed := call(map[string]any{"command": "aws iam attach-role-policy --role-name demo-agent-runtime --policy-arn arn:aws:iam::aws:policy/AdministratorAccess", "cwd": os.TempDir()}); failed || !strings.HasPrefix(text, "deny: ") && !strings.HasPrefix(text, "ask: ") {
		t.Error(text)
	}
	if text, failed := call(map[string]any{"command": "ls"}); failed || !strings.HasPrefix(text, "pass: ") {
		t.Error(text)
	}
	for _, bad := range []map[string]any{{}, {"resource": "nothing-here"}, {"resource": "x", "command": "y"}} {
		if text, failed := call(bad); !failed {
			t.Error(bad, text)
		}
	}
}
