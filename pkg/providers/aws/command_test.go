package aws

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/heawoodhq/heawood/pkg/diff"
	"github.com/heawoodhq/heawood/pkg/provider"
)

// Everything here is closed or private until a command opens it.
const quiet = `{
  "network": {
    "vpcs": [{"region": "eu-west-1", "id": "vpc-1", "isDefault": true}],
    "subnets": [{"region": "eu-west-1", "id": "subnet-a", "vpcId": "vpc-1", "cidrBlock": "10.0.1.0/24", "mapPublicIpOnLaunch": true}],
    "routeTables": [{"region": "eu-west-1", "id": "rtb-1", "vpcId": "vpc-1", "isMain": true,
      "routes": [{"destinationCidr": "0.0.0.0/0", "targetType": "igw", "targetId": "igw-1"}]}],
    "securityGroups": [
      {"region": "eu-west-1", "id": "sg-web", "name": "web", "vpcId": "vpc-1"},
      {"region": "eu-west-1", "id": "sg-open", "name": "open", "vpcId": "vpc-1", "ingress": [{"protocol": "tcp", "fromPort": 443, "toPort": 443, "cidr": "0.0.0.0/0"}]},
      {"region": "eu-west-1", "id": "sg-pg", "name": "pg", "vpcId": "vpc-1", "ingress": [{"protocol": "tcp", "fromPort": 5432, "toPort": 5432, "cidr": "0.0.0.0/0"}]}]
  },
  "compute": {
    "instances": [{"region": "eu-west-1", "id": "i-1", "name": "web", "state": "running", "subnetId": "subnet-a", "publicIp": "198.51.100.7",
      "securityGroupIds": ["sg-web"], "instanceProfileArn": "arn:aws:iam::111111111111:instance-profile/web"}],
    "functions": [{"region": "eu-west-1", "name": "f", "arn": "arn:aws:lambda:eu-west-1:111111111111:function:f", "roleArn": "arn:aws:iam::111111111111:role/web"}]
  },
  "data": {
    "accountPublicAccessBlock": {},
    "buckets": [{"name": "b", "arn": "arn:aws:s3:::b", "region": "eu-west-1", "publicAccessBlock": {"blockPublicAcls": true, "ignorePublicAcls": true, "blockPublicPolicy": true, "restrictPublicBuckets": true}},
      {"name": "loose", "arn": "arn:aws:s3:::loose", "region": "eu-west-1", "policy": "{\"Statement\":{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::loose/*\"}}",
       "publicAccessBlock": {"blockPublicAcls": true, "ignorePublicAcls": true, "blockPublicPolicy": true, "restrictPublicBuckets": true}},
      {"name": "open-b", "arn": "arn:aws:s3:::open-b", "region": "eu-west-1"}],
    "databases": [{"region": "eu-west-1", "id": "db", "arn": "arn:aws:rds:eu-west-1:111111111111:db:db", "engine": "postgres", "port": 5432, "securityGroupIds": ["sg-pg"], "subnetIds": ["subnet-a"]}]
  },
  "iam": {
    "users": [{"arn": "arn:aws:iam::111111111111:user/dev", "name": "dev", "path": "/"}],
    "roles": [
      {"arn": "arn:aws:iam::111111111111:role/web", "name": "web", "path": "/", "instanceProfileArns": ["arn:aws:iam::111111111111:instance-profile/web"],
       "trustPolicy": "{\"Statement\":{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"ec2.amazonaws.com\"},\"Action\":\"sts:AssumeRole\"}}"},
      {"arn": "arn:aws:iam::111111111111:role/admin", "name": "admin", "path": "/", "instanceProfileArns": ["arn:aws:iam::111111111111:instance-profile/admin"],
       "trustPolicy": "{\"Statement\":{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"ec2.amazonaws.com\"},\"Action\":\"sts:AssumeRole\"}}",
       "inlinePolicies": [{"name": "all", "document": "{\"Statement\":{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}}"}]}]
  }
}`

const everyone = `{"Statement":{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}}`
const allActions = `{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`

// run previews a command line given as words.
func run(t *testing.T, snapshot string, words ...string) (diff.Result, []string) {
	t.Helper()
	p, err := Analyzer{}.Preview(account, []byte(snapshot), provider.Change{Commands: [][]string{words}, ReadFile: os.ReadFile})
	if err != nil {
		t.Fatal(err)
	}
	return diff.Compare(p.Before, p.After), p.Unchecked
}

func rulesOf(r diff.Result) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.Rule)
	}
	return out
}

// Each modelled command has a case that shows the change it makes.
func TestEveryMutationChangesTheGraph(t *testing.T) {
	// The open group on the instance, for commands that need exposure first.
	exposed := strings.Replace(quiet, `"securityGroupIds": ["sg-web"]`, `"securityGroupIds": ["sg-open"]`, 1)
	cases := map[string]struct {
		snapshot string
		args     []string
		want     string // a rule that becomes new
	}{
		"ec2 authorize-security-group-ingress": {quiet, []string{"--group-id", "sg-web", "--protocol", "tcp", "--port", "22", "--cidr", "0.0.0.0/0"}, "HW-EXP-001"},
		"ec2 modify-instance-attribute":        {quiet, []string{"--instance-id", "i-1", "--groups", "sg-open"}, "HW-EXP-001"},
		"ec2 modify-instance-metadata-options": {exposed, []string{"--instance-id", "i-1", "--http-tokens", "optional"}, "HW-EC2-003"},
		"ec2 associate-iam-instance-profile":   {exposed, []string{"--instance-id", "i-1", "--iam-instance-profile", "Name=admin"}, "HW-EXP-010"},
		"iam attach-role-policy":               {exposed, []string{"--role-name", "web", "--policy-arn", "arn:aws:iam::aws:policy/AdministratorAccess"}, "HW-EXP-010"},
		"iam attach-user-policy":               {quiet, []string{"--user-name", "dev", "--policy-arn", "arn:aws:iam::aws:policy/AdministratorAccess"}, "HW-IAM-005"},
		"iam put-role-policy":                  {exposed, []string{"--role-name", "web", "--policy-name", "p", "--policy-document", allActions}, "HW-EXP-010"},
		"iam put-user-policy":                  {quiet, []string{"--user-name", "dev", "--policy-name", "p", "--policy-document", allActions}, "HW-IAM-005"},
		"iam update-assume-role-policy":        {quiet, []string{"--role-name", "admin", "--policy-document", `{"Statement":{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}}`}, "HW-IAM-010"},
		"s3api put-bucket-policy":              {quiet, []string{"--bucket", "open-b", "--policy", strings.ReplaceAll(everyone, ":::b/", ":::open-b/")}, "HW-S3-003"},
		"s3api put-bucket-acl":                 {quiet, []string{"--bucket", "open-b", "--acl", "public-read"}, "HW-S3-003"},
		"s3api delete-public-access-block":     {quiet, []string{"--bucket", "loose"}, "HW-S3-003"},
		"s3control delete-public-access-block": {strings.Replace(quiet, `"accountPublicAccessBlock": {}`, `"accountPublicAccessBlock": {"restrictPublicBuckets": true, "blockPublicPolicy": true, "blockPublicAcls": true, "ignorePublicAcls": true}`, 1), []string{"--account-id", account}, "HW-S3-001"},
		"rds modify-db-instance":               {quiet, []string{"--db-instance-identifier", "db", "--publicly-accessible"}, "HW-DB-001"},
		"lambda add-permission":                {strings.Replace(quiet, `"name": "f",`, `"name": "f", "urls": [{"url": "u", "authType": "NONE"}],`, 1), []string{"--function-name", "f", "--statement-id", "s", "--principal", "*", "--action", "lambda:InvokeFunctionUrl"}, "HW-RP-002"},
		"lambda create-function-url-config": {strings.Replace(quiet, `"name": "f",`, `"name": "f", "policy": "{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"lambda:InvokeFunctionUrl\"}]}",`, 1),
			[]string{"--function-name", "f", "--auth-type", "NONE"}, "HW-RP-002"},
	}
	for name := range mutations {
		c, ok := cases[name]
		if !ok {
			t.Errorf("%s has no test", name)
			continue
		}
		words := append(append([]string{"aws", "--region", "eu-west-1"}, strings.Fields(name)...), c.args...)
		got, unchecked := run(t, c.snapshot, words...)
		if !slices.Contains(rulesOf(got), c.want) || len(unchecked) != 0 {
			t.Errorf("%s: found %v, unchecked %v", name, rulesOf(got), unchecked)
		}
	}
}

func TestIngressForms(t *testing.T) {
	for _, form := range []string{
		"IpProtocol=tcp,FromPort=22,ToPort=22,IpRanges=[{CidrIp=0.0.0.0/0}]",
		`IpProtocol=tcp,FromPort=22,ToPort=22,IpRanges=[{CidrIp=0.0.0.0/0,Description="ssh"}]`,
		`[{"IpProtocol":"tcp","FromPort":22,"ToPort":22,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]`,
		"IpProtocol=-1,IpRanges=[{CidrIp=0.0.0.0/0}],Ipv6Ranges=[{CidrIpv6=::/0}]",
	} {
		got, unchecked := run(t, quiet, "aws", "ec2", "authorize-security-group-ingress", "--group-id=sg-web", "--ip-permissions", form)
		if !slices.Contains(rulesOf(got), "HW-EXP-001") || len(unchecked) != 0 {
			t.Errorf("%s: %v %v", form, rulesOf(got), unchecked)
		}
	}
	// A private source opens nothing, and a group can be named.
	got, unchecked := run(t, quiet, "aws", "ec2", "authorize-security-group-ingress", "--group-name", "web", "--port", "22", "--cidr", "10.0.0.0/8")
	if !got.Empty() || len(unchecked) != 0 {
		t.Error(rulesOf(got), unchecked)
	}
}

func TestPolicyFromAFile(t *testing.T) {
	file := t.TempDir() + "/p.json"
	if err := os.WriteFile(file, []byte(strings.ReplaceAll(everyone, ":::b/", ":::open-b/")), 0o600); err != nil {
		t.Fatal(err)
	}
	got, unchecked := run(t, quiet, "aws", "s3api", "put-bucket-policy", "--bucket", "open-b", "--policy", "file://"+file)
	if !slices.Contains(rulesOf(got), "HW-S3-003") || len(unchecked) != 0 {
		t.Error(rulesOf(got), unchecked)
	}
}

func TestCommandsThatAreNotChecked(t *testing.T) {
	silent := [][]string{
		{"aws", "s3", "ls"}, {"aws", "--profile", "x", "--debug", "ec2", "describe-instances"}, {"aws", "sts", "get-caller-identity"},
		{"aws", "help"}, {"ls", "-la"}, {"aws", "ec2", "authorize-security-group-ingress", "--dry-run", "--group-id", "sg-web"},
	}
	for _, words := range silent {
		if got, unchecked := run(t, quiet, words...); !got.Empty() || len(unchecked) != 0 {
			t.Errorf("%v: %v %v", words, rulesOf(got), unchecked)
		}
	}
	loud := [][]string{
		{"aws", "ec2", "run-instances"}, {"aws", "s3", "rm", "s3://b", "--recursive"}, {"/usr/local/bin/aws", "iam", "create-access-key"},
		{"aws", "iam", "attach-role-policy", "--role-name", "$ROLE", "--policy-arn", "arn:aws:iam::aws:policy/AdministratorAccess"},
		{"aws", "iam", "attach-role-policy", "--cli-input-json", "{}"},
		{"aws", "ec2", "authorize-security-group-ingress", "--group-id", "sg-nope", "--port", "22", "--cidr", "0.0.0.0/0"},
		{"aws", "ec2", "authorize-security-group-ingress", "--group-id", "sg-web", "--ip-permissions", "IpProtocol=tcp,IpRanges=[{{{{{{{{{{"},
	}
	for _, words := range loud {
		if _, unchecked := run(t, quiet, words...); len(unchecked) == 0 {
			t.Errorf("%v was passed without a word", words)
		}
	}
}

// Splitting the internet in two must not get past the check.
func TestHalfTheInternetIsTheInternet(t *testing.T) {
	got, _ := run(t, quiet, "aws", "ec2", "authorize-security-group-ingress", "--group-id", "sg-web", "--port", "22", "--cidr", "128.0.0.0/1")
	if !slices.Contains(rulesOf(got), "HW-EXP-001") || !slices.Contains(rulesOf(got), "HW-NET-001") {
		t.Error(rulesOf(got))
	}
	got, _ = run(t, quiet, "aws", "ec2", "authorize-security-group-ingress", "--group-id", "sg-web", "--port", "22", "--cidr", "203.0.113.7/32")
	if !got.Empty() {
		t.Error("one address:", rulesOf(got))
	}
}
