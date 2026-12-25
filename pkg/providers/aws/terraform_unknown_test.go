package aws

import (
	"slices"
	"testing"

	"github.com/heawoodhq/heawood/pkg/providers/aws/inventory"
)

// plan-unknown/plan.json was made by Terraform from the main.tf next to it.
func TestPreviewFollowsOrReportsUnknownValues(t *testing.T) {
	got, p := preview(t, read(t, "plan/account.json"), read(t, "plan-unknown/plan.json"))
	// Only the inline route to a new gateway exposes the instance.
	want := []string{"high HW-EXP-001 aws_instance.web", "high HW-NET-001 aws_security_group.web", "medium HW-EC2-003 aws_instance.web"}
	if keys := newKeys(got); !slices.Equal(keys, want) {
		t.Errorf("findings %q", keys)
	}
	unchecked := []string{
		"aws_eip.office: aws_eip is not modelled",
		"aws_iam_role.app[0]: inline_policy.policy is not known until apply",
		"aws_s3_bucket_policy.public: the policy is not known until apply",
		"aws_security_group.dynamic: ingress.security_groups is not known until apply",
		"aws_security_group_rule.office: cidr_blocks is not known until apply",
		"aws_vpc.new: aws_vpc is not modelled",
	}
	if have := slices.Sorted(slices.Values(p.Unchecked)); !slices.Equal(have, unchecked) {
		t.Errorf("unchecked %q", have)
	}
}

func TestStandInsForUnknownValues(t *testing.T) {
	edit := &editor{s: &snapshot{}, account: account}
	if err := edit.terraform(read(t, "plan-unknown/plan.json")); err != nil {
		t.Fatal(err)
	}
	f := edit.s.Compute.Functions[0]
	if f.RoleARN != "arn:aws:iam::111111111111:role/app" {
		t.Errorf("an indexed role is %q", f.RoleARN)
	}
	if !slices.Equal(f.SubnetIDs, []string{"new:aws_subnet.new[0]", "new:aws_subnet.new[1]"}) || !slices.Equal(f.SecurityGroupIDs, []string{"new:aws_security_group.app"}) {
		t.Errorf("function network %q %q", f.SubnetIDs, f.SecurityGroupIDs)
	}
	app := find(edit.s.Network.SecurityGroups, func(g inventory.SecurityGroup) bool { return g.Name == "app" })
	if len(app.Ingress) != 1 || app.Ingress[0].GroupID != "new:aws_security_group.web" {
		t.Errorf("app ingress %+v", app.Ingress)
	}
}

func TestUnknownValuesFromElsewhere(t *testing.T) {
	const create = `"mode":"managed","change":{"actions":["create"],"before":null,`
	plan := func(changes, resources string) []byte {
		return []byte(`{"format_version":"1.2","resource_changes":[` + changes + `],"configuration":{"root_module":{"resources":[` + resources + `]}}}`)
	}
	instance := `{"address":"aws_instance.i","type":"aws_instance",` + create + `"after":{"subnet_id":"subnet-public"},"after_unknown":{"vpc_security_group_ids":true,"associate_public_ip_address":true}}}`
	group := `{"address":"aws_security_group.a","type":"aws_security_group",` + create + `"after":{"name":"a"},"after_unknown":{"id":true,"ingress":true}}}`
	refs := func(list string) string {
		return `{"address":"aws_instance.i","expressions":{"vpc_security_group_ids":{"references":[` + list + `]}}}`
	}
	const missing = "aws_instance.i: vpc_security_group_ids is not known until apply"
	cases := []struct {
		name, changes, resources string
		want                     []string
	}{
		{"a module's output", instance, refs(`"module.m.sg","module.m"`), []string{missing}},
		{"partly a module's output", instance + "," + group, refs(`"module.m.sg","module.m","aws_security_group.a.id","aws_security_group.a"`), []string{missing}},
		{"another resource", instance + "," + group, refs(`"aws_security_group.a.id","aws_security_group.a"`), nil},
		{"picked by AWS", instance, "", nil},
	}
	for _, c := range cases {
		_, p := preview(t, read(t, "plan/account.json"), plan(c.changes, c.resources))
		if !slices.Equal(p.Unchecked, c.want) {
			t.Errorf("%s: unchecked %q", c.name, p.Unchecked)
		}
	}
}
