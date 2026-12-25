package aws

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/heawoodhq/heawood/pkg/diff"
	"github.com/heawoodhq/heawood/pkg/provider"
)

const account = "111111111111"

func read(t *testing.T, file string) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/" + file)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func preview(t *testing.T, snapshot, plan []byte) (diff.Result, provider.Preview) {
	t.Helper()
	p, err := Analyzer{}.Preview(account, snapshot, provider.Change{TerraformPlan: plan})
	if err != nil {
		t.Fatal(err)
	}
	return diff.Compare(p.Before, p.After), p
}

func newKeys(r diff.Result) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.Severity.String()+" "+f.Rule+" "+last(string(f.Resource)))
	}
	return out
}

// plan.json was made by Terraform from testdata/plan/main.tf.
func TestPreviewARealPlan(t *testing.T) {
	got, p := preview(t, read(t, "plan/account.json"), read(t, "plan/plan.json"))
	want := []string{
		"critical HW-EXP-011 new:aws_instance.web",
		"high HW-EXP-001 new:aws_instance.web",
		"high HW-EXP-012 new:aws_instance.web",
		"high HW-NET-001 new:aws_security_group.web",
		"medium HW-EC2-003 new:aws_instance.web",
	}
	// last() splits on colons, so compare the ends.
	for i := range want {
		want[i] = strings.Replace(want[i], "new:", "", 1)
	}
	if keys := newKeys(got); !slices.Equal(keys, want) {
		t.Errorf("findings %q", keys)
	}
	if len(got.Paths) != 1 || got.Paths[0].Nodes[len(got.Paths[0].Nodes)-1].Name != "acme-customer-data" || len(got.Paths[0].Nodes) != 4 {
		t.Errorf("paths %+v", got.Paths)
	}
	if len(p.Unchecked) != 0 {
		t.Errorf("unchecked %v", p.Unchecked)
	}
}

// tf builds a plan with one change for each argument.
func tf(t *testing.T, changes ...string) []byte {
	t.Helper()
	plan := `{"format_version":"1.2","resource_changes":[` + strings.Join(changes, ",") + `]}`
	if !json.Valid([]byte(plan)) {
		t.Fatalf("bad plan %s", plan)
	}
	return []byte(plan)
}

func change(address, action, before, after string) string {
	kind, _, _ := strings.Cut(address, ".")
	return `{"address":"` + address + `","mode":"managed","type":"` + kind + `","change":{"actions":["` + action + `"],"before":` + before + `,"after":` + after + `}}`
}

func TestPreviewReportsOnlyWhatIsNew(t *testing.T) {
	open := read(t, "misconfigured.json")
	// Removing an open rule adds nothing.
	got, _ := preview(t, open, tf(t, change("aws_vpc_security_group_ingress_rule.ssh", "delete",
		`{"security_group_id":"sg-web","ip_protocol":"tcp","from_port":22,"to_port":22,"cidr_ipv4":"0.0.0.0/0"}`, "null")))
	if !got.Empty() {
		t.Errorf("closing a port reported %v %v", newKeys(got), got.Paths)
	}
	// A plan that changes nothing adds nothing.
	got, _ = preview(t, open, tf(t, change("aws_s3_bucket.public", "no-op", `{"bucket":"public"}`, `{"bucket":"public"}`)))
	if !got.Empty() {
		t.Errorf("no-op reported %v", newKeys(got))
	}
}

func TestPreviewChanges(t *testing.T) {
	account := read(t, "plan/account.json")
	bucket := `"bucket":"acme-customer-data"`
	cases := []struct {
		name    string
		changes []string
		want    []string // rules that become new
	}{
		{"a public bucket policy", []string{
			change("aws_s3_account_public_access_block.a", "delete", `{}`, "null"),
			change("aws_s3_bucket_policy.p", "create", "null", `{`+bucket+`,"policy":"{\"Statement\":{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::acme-customer-data/*\"}}"}`),
		}, []string{"HW-S3-001", "HW-S3-003"}},
		{"a public database", []string{
			change("aws_security_group.db", "create", "null", `{"name":"db","vpc_id":"vpc-default","ingress":[{"protocol":"tcp","from_port":5432,"to_port":5432,"cidr_blocks":["0.0.0.0/0"]}]}`),
			change("aws_db_instance.orders", "create", "null", `{"identifier":"orders","engine":"postgres","publicly_accessible":true,"vpc_security_group_ids":["new:aws_security_group.db"]}`),
		}, []string{"HW-DB-001", "HW-NET-003"}},
		{"an admin role anyone can assume", []string{
			change("aws_iam_role.r", "create", "null", `{"name":"ops","assume_role_policy":"{\"Statement\":{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"sts:AssumeRole\"}}"}`),
			change("aws_iam_role_policy_attachment.a", "create", "null", `{"role":"ops","policy_arn":"arn:aws:iam::aws:policy/AdministratorAccess"}`),
		}, []string{"HW-IAM-005", "HW-IAM-010"}},
		{"a public function", []string{
			change("aws_lambda_function.f", "create", "null", `{"function_name":"f","role":"arn:aws:iam::111111111111:role/f"}`),
			change("aws_lambda_function_url.u", "create", "null", `{"function_name":"f","authorization_type":"NONE"}`),
			change("aws_lambda_permission.p", "create", "null", `{"function_name":"f","principal":"*","action":"lambda:InvokeFunctionUrl"}`),
		}, []string{"HW-RP-002"}},
		{"an SSH rule of the older kind", []string{
			change("aws_security_group.s", "create", "null", `{"name":"s","vpc_id":"vpc-default"}`),
			change("aws_security_group_rule.r", "create", "null", `{"type":"ingress","security_group_id":"new:aws_security_group.s","protocol":"tcp","from_port":22,"to_port":22,"cidr_blocks":["0.0.0.0/0"]}`),
		}, []string{"HW-NET-001"}},
	}
	for _, c := range cases {
		got, p := preview(t, account, tf(t, c.changes...))
		var found []string
		for _, f := range got.Findings {
			found = append(found, f.Rule)
		}
		slices.Sort(found)
		if !slices.Equal(found, c.want) || len(p.Unchecked) != 0 {
			t.Errorf("%s: %v, unchecked %v", c.name, found, p.Unchecked)
		}
	}
}

func TestPreviewSaysWhatItCouldNotCheck(t *testing.T) {
	_, p := preview(t, []byte("{}"), tf(t,
		change("aws_eks_cluster.c", "create", "null", `{}`),
		change("aws_cloudwatch_log_group.l", "create", "null", `{}`),
		change("random_id.r", "create", "null", `{}`),
		change("aws_vpc_security_group_ingress_rule.r", "create", "null", `{"security_group_id":"sg-unknown","ip_protocol":"-1","cidr_ipv4":"0.0.0.0/0"}`),
		change("aws_iam_role_policy_attachment.a", "create", "null", `{"role":"nobody","policy_arn":"arn:aws:iam::aws:policy/Mystery"}`),
	))
	if len(p.Unchecked) != 3 {
		t.Errorf("unchecked %v", p.Unchecked)
	}
	if _, err := (Analyzer{}).Preview(account, []byte("{}"), provider.Change{TerraformPlan: []byte("PK")}); err == nil {
		t.Error("a binary plan was accepted")
	}
}
