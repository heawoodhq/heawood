package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func hook(t *testing.T, command string, args ...string) (hookOutput, string) {
	t.Helper()
	event, err := json.Marshal(map[string]any{"cwd": t.TempDir(), "tool_name": "Bash", "tool_input": map[string]string{"command": command}})
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	cmd := newHookCmd()
	cmd.SetIn(bytes.NewReader(event))
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs(append([]string{"claude-code"}, args...))
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	var out hookOutput
	if stdout.Len() > 0 {
		if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
			t.Fatal(err, stdout.String())
		}
	}
	return out, stderr.String()
}

func TestHookDeniesARiskyCommandWithThePath(t *testing.T) {
	db := saved(t, "plan/account.json")
	// The account fixture has no instance, so open a database instead.
	out, timing := hook(t, "aws s3api put-bucket-policy --bucket acme-customer-data --policy '{\"Statement\":{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::acme-customer-data/*\"}}' && aws s3api delete-public-access-block --bucket acme-customer-data && aws s3control delete-public-access-block --account-id 111111111111", "--db", db)
	d := out.HookSpecificOutput
	for _, want := range []string{"internet", "can read", "acme-customer-data (bucket)", "HW-S3-003", "If it did, these problems would be new", "Instead: ", "checked in "} {
		if !strings.Contains(d.PermissionDecisionReason, want) {
			t.Errorf("reason lacks %q:\n%s", want, d.PermissionDecisionReason)
		}
	}
	if d.PermissionDecision != "deny" || d.HookEventName != "PreToolUse" || !strings.Contains(timing, "deny in ") {
		t.Error(d.PermissionDecision, timing)
	}
}

func TestHookNeverApproves(t *testing.T) {
	db := saved(t, "plan/account.json")
	for _, command := range []string{"ls", "aws s3 ls", "aws ec2 describe-instances"} {
		if out, _ := hook(t, command, "--db", db); out.HookSpecificOutput.PermissionDecision != "" {
			t.Error(command, out)
		}
	}
	if out, _ := hook(t, "aws ec2 terminate-instances --instance-ids i-1", "--db", db); out.HookSpecificOutput.PermissionDecision != "ask" {
		t.Error("unmodelled:", out)
	}
	if out, _ := hook(t, "aws iam create-user --user-name x", "--db", filepath.Join(t.TempDir(), "none.db")); out.HookSpecificOutput.PermissionDecision != "ask" {
		t.Error("no snapshot:", out)
	}
}

func TestHookAsksAboutInputItCannotRead(t *testing.T) {
	var stdout bytes.Buffer
	cmd := newHookCmd()
	cmd.SetIn(strings.NewReader("not json"))
	cmd.SetOut(&stdout)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"claude-code"})
	if err := cmd.Execute(); err != nil || !strings.Contains(stdout.String(), `"ask"`) {
		t.Error(err, stdout.String())
	}
}

// The decision has to be quick enough not to be noticed.
func TestHookIsQuick(t *testing.T) {
	db := saved(t, "misconfigured.json")
	start := time.Now()
	hook(t, "aws ec2 authorize-security-group-ingress --group-id sg-web --port 22 --cidr 0.0.0.0/0", "--db", db)
	if took := time.Since(start); took > 2*time.Second {
		t.Error(took)
	}
}
