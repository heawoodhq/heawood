package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/heawoodhq/heawood/pkg/cloud"
	"github.com/heawoodhq/heawood/pkg/provider"
	"github.com/heawoodhq/heawood/pkg/rules"
)

// fake is a planner for which "cloud open" is severe, "cloud odd" is unchecked,
// "cloud minor" is a small finding and "cloud safe" is fine.
type fake struct{ seen *provider.Change }

func (fake) Cloud() cloud.Name { return "" }

func (fake) Analyze(string, []byte) (provider.Analysis, error) { return provider.Analysis{}, nil }

func (fake) Mutates(argv []string) bool { return argv[0] == "cloud" && argv[len(argv)-1] != "read" }

func (f fake) Preview(_ string, _ []byte, c provider.Change) (provider.Preview, error) {
	if f.seen != nil {
		*f.seen = c
	}
	var p provider.Preview
	words := strings.Fields(string(c.TerraformPlan))
	for _, argv := range c.Commands {
		words = append(words, argv[1:]...)
	}
	for _, w := range words {
		switch w {
		case "open":
			p.After.Findings = append(p.After.Findings, rules.Finding{Rule: "X-1", Severity: rules.Critical, Title: "Opened", Resource: "a", Name: "a\x1b[2J"})
		case "minor":
			p.After.Findings = append(p.After.Findings, rules.Finding{Rule: "X-2", Severity: rules.Medium, Title: "Small", Resource: "b"})
		case "odd":
			p.Unchecked = append(p.Unchecked, "cloud odd: not modelled")
		}
	}
	return p, nil
}

func checker(age time.Duration, loadErr error) Checker {
	now := time.Date(2030, 1, 2, 0, 0, 0, 0, time.UTC)
	return Checker{
		Planner: fake{},
		Load: func(context.Context) (Snapshot, error) {
			return Snapshot{TakenAt: now.Add(-age), Planner: fake{}}, loadErr
		},
		ShowPlan: func(_ context.Context, _, dir, file string) ([]byte, error) {
			return os.ReadFile(filepath.Join(dir, file))
		},
		MaxAge: 24 * time.Hour,
		Now:    func() time.Time { return now },
	}
}

func TestVerdicts(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{"good.plan": "safe", "bad.plan": "open"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		line string
		want Verdict
	}{
		// Nothing to do with a cloud.
		{"go test ./... && git status", Pass},
		{"grep -r aws . | head", Pass},
		{"echo 'cloud open'", Pass},
		// Commands.
		{"cloud safe", Pass},
		{"cloud open read", Pass},
		{"cloud open", Deny},
		{"cloud minor", Ask},
		{"cloud odd", Ask},
		{"cloud safe && cloud open", Deny},
		{"A=1 sudo -E cloud open", Deny},
		{"env X=y timeout 5 cloud open", Deny},
		{"sudo -u deploy cloud open", Deny},
		{"sudo -nu deploy cloud open", Deny},
		{"sudo -uroot --group ops cloud open", Deny},
		{"env -u AWS_PROFILE cloud open", Deny},
		{"timeout -s KILL 30 cloud open", Deny},
		{"nice -n 5 stdbuf -oL cloud open", Deny},
		{"sudo -u deploy cloud safe", Pass},
		{"sudo -u deploy terraform apply bad.plan", Deny},
		// Programs that run another, and could change what it does.
		{"aws-vault exec prod -- cloud open", Ask},
		{"aws-vault exec prod -- cloud safe", Ask},
		{"aws-vault exec prod -- cloud open read", Pass},
		{"aws-vault exec prod -- terraform apply bad.plan", Ask},
		{"aws-vault exec prod -- terraform plan -out=tfplan", Pass},
		{"aws-vault exec prod -- bash -c 'cloud open'", Ask},
		{"aws-vault exec prod -- bash -c 'cloud open read'", Pass},
		{"sudo -u deploy op run -- /usr/local/bin/terraform apply", Ask},
		{"find . -name x -exec cloud open {} ;", Ask},
		{"watch -n 5 cloud open", Ask},
		{"ssh host 'terraform apply -auto-approve'", Ask},
		{"env -S 'aws iam create-user'", Ask},
		{"cat list | xargs -I{} sh -c 'aws iam delete-user {}'", Ask},
		{"aws-vault exec prod -- true && cloud open", Deny},
		// Words that only look like one.
		{"echo cloud open", Pass},
		{"find . -name cloud -type d", Pass},
		{"cp -r pkg/terraform apply", Pass},
		{"go test ./pkg/terraform apply", Pass},
		{"git commit -m 'terraform apply'", Pass},
		{"kubectl exec pod -- sh -c \"echo $HOME\"", Pass},
		{"brew install terraform", Pass},
		{"bash -c 'cloud open'", Deny},
		{`sh -lc "cloud open"`, Deny},
		{"eval cloud open", Deny},
		{"x=$(cloud open)", Deny},
		{"(cd /tmp; cloud open) | tee log", Deny},
		{`cloud \
  open`, Deny},
		// Things that can't be seen.
		{"$TOOL apply # aws", Ask},
		{"echo aws | bash", Ask},
		{"cat list | xargs aws ec2 terminate-instances", Ask},
		{`bash -c "$SCRIPT"`, Ask},
		{"aws ec2 (", Ask},
		// Terraform.
		{"terraform plan -out=tfplan", Pass},
		{"terraform init && terraform validate", Pass},
		{"terraform apply good.plan", Pass},
		{"terraform apply -input=false -no-color good.plan", Pass},
		{"tofu apply bad.plan", Deny},
		{"terraform apply bad.plan", Deny},
		{"terraform apply", Deny},
		{"terraform apply -auto-approve", Deny},
		{"terraform apply -var x=1", Deny},
		{"terraform plan -out=good.plan && terraform apply good.plan", Deny},
		{"cp bad.plan good.plan; terraform apply good.plan", Deny},
		{"terraform apply good.plan > good.plan", Deny},
		{"terraform apply missing.plan", Ask},
		{"terraform destroy", Ask},
		{"terraform state rm aws_s3_bucket_public_access_block.b", Ask},
		{"terragrunt apply", Ask},
		{"cd " + dir + " && terraform apply bad.plan", Deny},
		{"terraform -chdir=" + dir + " apply good.plan", Pass},
		{"cd $WHERE && terraform apply good.plan", Deny},
	}
	for _, c := range cases {
		got := checker(time.Hour, nil).Check(context.Background(), c.line, dir)
		if got.Verdict != c.want {
			t.Errorf("%q: %v, want %v (%s)", c.line, got.Verdict, c.want, got.Reason)
		}
		if got.Verdict != Pass && got.Reason == "" {
			t.Errorf("%q: no reason", c.line)
		}
		if strings.ContainsRune(got.Reason, '\x1b') {
			t.Errorf("%q: control characters in the reason", c.line)
		}
	}
}

func TestStaleOrMissingSnapshot(t *testing.T) {
	ctx := context.Background()
	old := checker(72*time.Hour, nil)
	for line, want := range map[string]Verdict{"cloud safe": Ask, "cloud open": Deny, "cloud open read": Pass, "ls": Pass} {
		if got := old.Check(ctx, line, "/"); got.Verdict != want {
			t.Errorf("stale %q: %v", line, got.Verdict)
		}
	}
	none := checker(0, errors.New("run heawood sync first"))
	got := none.Check(ctx, "cloud open", "/")
	if got.Verdict != Ask || !strings.Contains(got.Reason, "heawood sync") {
		t.Error(got)
	}
	// Reading needs no snapshot.
	if got := none.Check(ctx, "cloud open read && ls", "/"); got.Verdict != Pass {
		t.Error(got)
	}
}

func TestCommandsAreSplitAsTheShellWould(t *testing.T) {
	s := parseScript(`cloud put --doc '{"a": "$x"}' --name "a b" --id=$ID c\ d`, "/w")
	want := []string{"cloud", "put", "--doc", `{"a": "$x"}`, "--name", "a b", "$…", "c d"}
	if len(s.commands) != 1 || !slices.Equal(s.commands[0].args, want) {
		t.Errorf("%+v", s.commands)
	}
}

func TestFilesAreReadOnlyWhenTheyCannotChange(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "p.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for line, ok := range map[string]bool{
		"cloud put file://p.json":                      true,
		"cd . && cloud put file://p.json":              true,
		"echo x >p.json; cloud put file://p.json":      false,
		"./write-policy && cloud put file://p.json":    false,
		"cloud put file://p.json 2>&1":                 true,
		"cloud put file://p.json 2>/dev/null":          true,
		"cd $X && cloud put file://p.json":             false,
		"cloud put file://" + dir + "/p.json && ls -l": true,
	} {
		s := parseScript(line, dir)
		i := slices.IndexFunc(s.commands, func(c command) bool { return c.args[0] == "cloud" })
		path := strings.TrimPrefix(s.commands[i].args[2], "file://")
		_, err := readFile(s.commands[i : i+1])(path)
		if (err == nil) != ok {
			t.Errorf("%q: %v", line, err)
		}
	}
}
