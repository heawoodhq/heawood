package aws

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/heawoodhq/heawood/pkg/provider"
	"github.com/heawoodhq/heawood/pkg/providers/aws/inventory"
)

// cli is an AWS command line, taken apart.
type cli struct {
	service, operation string
	flags              map[string][]string
	readFile           func(string) ([]byte, error)
}

// Options that may come before the service and take no value.
var switches = []string{"--debug", "--no-verify-ssl", "--no-paginate", "--no-sign-request", "--no-cli-pager", "--cli-auto-prompt", "--no-cli-auto-prompt"}

func parseCLI(args []string) cli {
	c := cli{flags: map[string][]string{}}
	var flag string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if name, ok := strings.CutPrefix(a, "--"); ok && name != "" {
			name, value, given := strings.Cut(name, "=")
			if _, seen := c.flags[name]; !seen {
				c.flags[name] = []string{}
			}
			flag = name
			if given {
				c.flags[name] = append(c.flags[name], value)
				flag = ""
			} else if slices.Contains(switches, a) {
				flag = ""
			}
			continue
		}
		switch {
		case flag != "":
			c.flags[flag] = append(c.flags[flag], a)
			// A global option, before the command, takes only one value.
			if c.operation == "" {
				flag = ""
			}
		case c.service == "":
			c.service = a
		case c.operation == "":
			c.operation = a
		}
	}
	return c
}

func (c cli) has(flag string) bool { _, ok := c.flags[flag]; return ok }

// text returns a flag's value, reading the file it names if it names one.
func (c cli) text(flag string) (string, error) {
	values := c.flags[flag]
	if len(values) == 0 {
		return "", nil
	}
	v := values[0]
	for _, prefix := range []string{"file://", "fileb://"} {
		if path, ok := strings.CutPrefix(v, prefix); ok {
			if c.readFile == nil {
				return "", errors.New("it reads a file")
			}
			data, err := c.readFile(path)
			return string(data), err
		}
	}
	return v, nil
}

// Operations that only read.
var readPrefixes = []string{"get-", "list-", "describe-", "head-", "lookup-", "batch-get-", "search-", "filter-", "simulate-", "validate-", "estimate-"}

func (c cli) readOnly() bool {
	switch {
	case unknown(c.service) || unknown(c.operation):
		return false
	case c.service == "" || c.service == "help" || c.operation == "" || c.operation == "help" || c.has("generate-cli-skeleton"):
		return true
	case c.service == "configure" || c.service == "sso":
		return true
	case c.service == "s3":
		return c.operation == "ls" || c.operation == "presign"
	case c.service == "logs" && (c.operation == "tail" || c.operation == "start-query"):
		return true
	}
	return slices.ContainsFunc(readPrefixes, func(p string) bool { return strings.HasPrefix(c.operation, p) }) ||
		c.operation == "scan" || c.operation == "query" || c.operation == "wait"
}

// mutations are the commands whose effect can be worked out: those that most
// often open a path.
var mutations = map[string]func(*editor, cli) error{
	"ec2 authorize-security-group-ingress": authorizeIngress,
	"ec2 modify-instance-attribute":        modifyInstanceGroups,
	"ec2 modify-instance-metadata-options": modifyMetadata,
	"ec2 associate-iam-instance-profile":   associateProfile,
	"iam attach-role-policy":               attachPolicy,
	"iam attach-user-policy":               attachPolicy,
	"iam put-role-policy":                  putInlinePolicy,
	"iam put-user-policy":                  putInlinePolicy,
	"iam update-assume-role-policy":        updateTrust,
	"s3api put-bucket-policy":              putBucketPolicy,
	"s3api put-bucket-acl":                 putBucketACL,
	"s3api delete-public-access-block":     deleteAccessBlock,
	"s3control delete-public-access-block": deleteAccountAccessBlock,
	"rds modify-db-instance":               modifyDatabase,
	"lambda create-function-url-config":    createFunctionURL,
	"lambda add-permission":                addFunctionPermission,
}

// unknown reports whether a word, or a flag's value, is worked out by the shell.
func unknown(word string) bool {
	_, value, _ := strings.Cut(word, "=")
	return strings.HasPrefix(word, provider.Unknown) || strings.HasPrefix(word, "--") && strings.HasPrefix(value, provider.Unknown)
}

func forAWS(argv []string) bool {
	return len(argv) > 0 && filepath.Base(argv[0]) == "aws"
}

// Mutates implements provider.Planner.
func (Analyzer) Mutates(argv []string) bool {
	if !forAWS(argv) {
		return false
	}
	c := parseCLI(argv[1:])
	return !c.readOnly() && !c.has("dry-run")
}

// command applies an AWS command line. Commands that only read, and commands
// that are not for AWS, change nothing.
func (e *editor) command(argv []string, readFile func(string) ([]byte, error)) {
	if !forAWS(argv) {
		return
	}
	c := parseCLI(argv[1:])
	c.readFile = readFile
	if c.readOnly() {
		return
	}
	name := c.service + " " + c.operation
	apply, ok := mutations[name]
	switch {
	case !ok:
		e.skip("aws %s: not modelled", name)
	case c.has("cli-input-json") || c.has("cli-input-yaml"):
		e.skip("aws %s: its input comes from --cli-input", name)
	case c.has("dry-run"):
	case slices.ContainsFunc(argv, unknown):
		e.skip("aws %s: part of it is worked out by the shell", name)
	default:
		if err := apply(e, c); err != nil {
			e.skip("aws %s: %v", name, err)
		}
	}
}

// need returns the values of flags that must be there.
func need(c cli, flags ...string) ([]string, error) {
	out := make([]string, len(flags))
	for i, f := range flags {
		v, err := c.text(f)
		if err != nil {
			return nil, err
		}
		if v == "" {
			return nil, fmt.Errorf("no --%s", f)
		}
		out[i] = v
	}
	return out, nil
}

func (e *editor) group(c cli) (string, error) {
	id, err := c.text("group-id")
	if err != nil || id != "" {
		return id, err
	}
	name, err := c.text("group-name")
	if err != nil {
		return "", err
	}
	if g := find(e.s.Network.SecurityGroups, func(v inventory.SecurityGroup) bool { return v.Name == name }); g != nil {
		return g.ID, nil
	}
	return "", errors.New("the security group is not in the snapshot")
}

func authorizeIngress(e *editor, c cli) error {
	group, err := e.group(c)
	if err != nil {
		return err
	}
	var rules []inventory.SecurityGroupRule
	if c.has("ip-permissions") {
		var all []any
		for i := range c.flags["ip-permissions"] {
			one := cli{flags: map[string][]string{"ip-permissions": {c.flags["ip-permissions"][i]}}, readFile: c.readFile}
			text, err := one.text("ip-permissions")
			if err != nil {
				return err
			}
			v, err := structured(text)
			if err != nil {
				return err
			}
			if list, ok := v.([]any); ok {
				all = append(all, list...)
			} else {
				all = append(all, v)
			}
		}
		for _, p := range all {
			m, ok := p.(map[string]any)
			if !ok {
				return errors.New("could not read --ip-permissions")
			}
			rules = append(rules, permission(m)...)
		}
	} else {
		protocol, _ := c.text("protocol")
		port, err := c.text("port")
		if err != nil {
			return err
		}
		r := inventory.SecurityGroupRule{Protocol: protocol}
		if r.Protocol == "" {
			r.Protocol = "tcp"
		}
		if r.Protocol == "all" || r.Protocol == "-1" {
			r.Protocol = "-1"
		}
		from, to, ranged := strings.Cut(port, "-")
		if port == "-1" || port == "all" {
			from, to, ranged = "0", "65535", true
		}
		if !ranged {
			to = from
		}
		if from != "" {
			low, errLow := strconv.ParseInt(from, 10, 32)
			high, errHigh := strconv.ParseInt(to, 10, 32)
			if errLow != nil || errHigh != nil {
				return fmt.Errorf("could not read --port %q", port)
			}
			l, h := int32(low), int32(high)
			r.FromPort, r.ToPort = &l, &h
		} else if r.Protocol != "-1" {
			return errors.New("no --port")
		}
		cidr, err := c.text("cidr")
		if err != nil {
			return err
		}
		source, err := c.text("source-group")
		if err != nil {
			return err
		}
		switch {
		case strings.Contains(cidr, ":"):
			r.IPv6CIDR = cidr
		case cidr != "":
			r.CIDR = cidr
		case source != "":
			r.GroupID = source
		default:
			return errors.New("no --cidr or --source-group")
		}
		rules = append(rules, r)
	}
	if len(rules) == 0 {
		return errors.New("no source found in the rule")
	}
	if find(e.s.Network.SecurityGroups, func(v inventory.SecurityGroup) bool { return v.ID == group }) == nil {
		return fmt.Errorf("security group %q is not in the snapshot", group)
	}
	(&terraform{editor: e}).ingress("", group, rules, true)
	return nil
}

// permission turns one IpPermission into a rule for each source.
func permission(m map[string]any) []inventory.SecurityGroupRule {
	base := inventory.SecurityGroupRule{}
	base.Protocol, _ = m["IpProtocol"].(string)
	port := func(key string) *int32 {
		var n int64
		switch v := m[key].(type) {
		case float64:
			n = int64(v)
		case string:
			var err error
			if n, err = strconv.ParseInt(v, 10, 32); err != nil {
				return nil
			}
		default:
			return nil
		}
		p := int32(n)
		return &p
	}
	base.FromPort, base.ToPort = port("FromPort"), port("ToPort")
	var out []inventory.SecurityGroupRule
	each := func(list, key string, set func(*inventory.SecurityGroupRule, string)) {
		items, _ := m[list].([]any)
		for _, item := range items {
			entry, _ := item.(map[string]any)
			if v, _ := entry[key].(string); v != "" {
				r := base
				set(&r, v)
				out = append(out, r)
			}
		}
	}
	each("IpRanges", "CidrIp", func(r *inventory.SecurityGroupRule, v string) { r.CIDR = v })
	each("Ipv6Ranges", "CidrIpv6", func(r *inventory.SecurityGroupRule, v string) { r.IPv6CIDR = v })
	each("UserIdGroupPairs", "GroupId", func(r *inventory.SecurityGroupRule, v string) { r.GroupID = v })
	each("PrefixListIds", "PrefixListId", func(r *inventory.SecurityGroupRule, v string) { r.PrefixListID = v })
	return out
}

func (e *editor) instanceByFlag(c cli) (*inventory.Instance, error) {
	v, err := need(c, "instance-id")
	if err != nil {
		return nil, err
	}
	i := find(e.s.Compute.Instances, func(i inventory.Instance) bool { return i.ID == v[0] })
	if i == nil {
		return nil, fmt.Errorf("instance %q is not in the snapshot", v[0])
	}
	return i, nil
}

// haveGroups checks that the rules of every group named are known.
func (e *editor) haveGroups(ids []string) error {
	for _, id := range ids {
		if find(e.s.Network.SecurityGroups, func(g inventory.SecurityGroup) bool { return g.ID == id }) == nil {
			return fmt.Errorf("security group %q is not in the snapshot", id)
		}
	}
	return nil
}

func modifyInstanceGroups(e *editor, c cli) error {
	if !c.has("groups") {
		return errors.New("only --groups is modelled")
	}
	i, err := e.instanceByFlag(c)
	if err != nil {
		return err
	}
	if err := e.haveGroups(c.flags["groups"]); err != nil {
		return err
	}
	i.SecurityGroupIDs = c.flags["groups"]
	for n := range e.s.Network.NetworkInterfaces {
		if eni := &e.s.Network.NetworkInterfaces[n]; eni.InstanceID == i.ID {
			eni.SecurityGroupIDs = i.SecurityGroupIDs
		}
	}
	return nil
}

func modifyMetadata(e *editor, c cli) error {
	i, err := e.instanceByFlag(c)
	if err != nil {
		return err
	}
	tokens, err := c.text("http-tokens")
	if err != nil {
		return err
	}
	endpoint, _ := c.text("http-endpoint")
	switch {
	case endpoint == "disabled" || tokens == "required":
		i.IMDSv1 = false
	case tokens == "optional":
		i.IMDSv1 = true
	}
	return nil
}

func associateProfile(e *editor, c cli) error {
	i, err := e.instanceByFlag(c)
	if err != nil {
		return err
	}
	v, err := need(c, "iam-instance-profile")
	if err != nil {
		return err
	}
	spec, err := structured(v[0])
	m, _ := spec.(map[string]any)
	arn, _ := m["Arn"].(string)
	name, _ := m["Name"].(string)
	if err != nil || arn == "" && name == "" {
		return errors.New("could not read --iam-instance-profile")
	}
	if arn == "" {
		for _, r := range e.s.IAM.Roles {
			for _, p := range r.InstanceProfileARNs {
				if last(p) == name {
					arn = p
				}
			}
		}
	}
	if arn == "" {
		return fmt.Errorf("instance profile %q is not in the snapshot", name)
	}
	i.InstanceProfileARN = arn
	return nil
}

func attachPolicy(e *editor, c cli) error {
	flag := "role-name"
	if c.operation == "attach-user-policy" {
		flag = "user-name"
	}
	v, err := need(c, flag, "policy-arn")
	if err != nil {
		return err
	}
	var attached *[]string
	if flag == "role-name" {
		if r := find(e.s.IAM.Roles, func(r inventory.Role) bool { return r.Name == v[0] }); r != nil {
			attached = &r.AttachedPolicyARNs
		}
	} else if u := find(e.s.IAM.Users, func(u inventory.User) bool { return u.Name == v[0] }); u != nil {
		attached = &u.AttachedPolicyARNs
	}
	if attached == nil {
		return fmt.Errorf("%q is not in the snapshot", v[0])
	}
	(&terraform{editor: e}).attach("aws "+c.service+" "+c.operation, attached, v[1])
	return nil
}

func putInlinePolicy(e *editor, c cli) error {
	user := c.operation == "put-user-policy"
	flag := "role-name"
	if user {
		flag = "user-name"
	}
	v, err := need(c, flag, "policy-name", "policy-document")
	if err != nil {
		return err
	}
	policies := (&terraform{editor: e}).inline(user, v[0])
	if policies == nil {
		return fmt.Errorf("%q is not in the snapshot", v[0])
	}
	setInline(policies, v[1], v[2])
	return nil
}

func updateTrust(e *editor, c cli) error {
	v, err := need(c, "role-name", "policy-document")
	if err != nil {
		return err
	}
	r := find(e.s.IAM.Roles, func(r inventory.Role) bool { return r.Name == v[0] })
	if r == nil {
		return fmt.Errorf("role %q is not in the snapshot", v[0])
	}
	r.TrustPolicy = v[1]
	return nil
}

func (e *editor) bucketByFlag(c cli) (*inventory.Bucket, error) {
	v, err := need(c, "bucket")
	if err != nil {
		return nil, err
	}
	b := find(e.s.Data.Buckets, func(b inventory.Bucket) bool { return b.Name == v[0] })
	if b == nil {
		return nil, fmt.Errorf("bucket %q is not in the snapshot", v[0])
	}
	return b, nil
}

func putBucketPolicy(e *editor, c cli) error {
	b, err := e.bucketByFlag(c)
	if err != nil {
		return err
	}
	v, err := need(c, "policy")
	if err != nil {
		return err
	}
	b.Policy = v[0]
	return nil
}

func putBucketACL(e *editor, c cli) error {
	b, err := e.bucketByFlag(c)
	if err != nil {
		return err
	}
	acl, err := c.text("acl")
	if err != nil {
		return err
	}
	switch acl {
	case "public-read", "authenticated-read":
		b.PublicACL = []string{"READ"}
		return nil
	case "public-read-write":
		b.PublicACL = []string{"READ", "WRITE"}
		return nil
	case "private":
		b.PublicACL = nil
		return nil
	}
	var granted []string
	for _, permission := range []string{"read", "write", "read-acp", "write-acp", "full-control"} {
		to, err := c.text("grant-" + permission)
		if err != nil {
			return err
		}
		if strings.Contains(to, "/global/AllUsers") || strings.Contains(to, "/global/AuthenticatedUsers") {
			granted = append(granted, strings.ToUpper(strings.ReplaceAll(permission, "-", "_")))
		}
	}
	if len(granted) == 0 {
		return errors.New("only --acl and --grant-* are modelled")
	}
	b.PublicACL = granted
	return nil
}

func deleteAccessBlock(e *editor, c cli) error {
	b, err := e.bucketByFlag(c)
	if err != nil {
		return err
	}
	b.PublicAccessBlock = nil
	return nil
}

func deleteAccountAccessBlock(e *editor, c cli) error {
	e.s.Data.AccountPublicAccessBlock = &inventory.PublicAccessBlock{}
	return nil
}

func modifyDatabase(e *editor, c cli) error {
	v, err := need(c, "db-instance-identifier")
	if err != nil {
		return err
	}
	d := find(e.s.Data.Databases, func(d inventory.Database) bool { return d.ID == v[0] })
	if d == nil {
		return fmt.Errorf("database %q is not in the snapshot", v[0])
	}
	switch {
	case c.has("publicly-accessible"):
		d.PubliclyAccessible = true
	case c.has("no-publicly-accessible"):
		d.PubliclyAccessible = false
	}
	if ids := c.flags["vpc-security-group-ids"]; len(ids) > 0 {
		if err := e.haveGroups(ids); err != nil {
			return err
		}
		d.SecurityGroupIDs = ids
	}
	return nil
}

func (e *editor) functionByFlag(c cli) (*inventory.Function, error) {
	v, err := need(c, "function-name")
	if err != nil {
		return nil, err
	}
	f := find(e.s.Compute.Functions, func(f inventory.Function) bool { return f.Name == v[0] || f.ARN == v[0] })
	if f == nil {
		return nil, fmt.Errorf("function %q is not in the snapshot", v[0])
	}
	return f, nil
}

func createFunctionURL(e *editor, c cli) error {
	f, err := e.functionByFlag(c)
	if err != nil {
		return err
	}
	v, err := need(c, "auth-type")
	if err != nil {
		return err
	}
	f.URLs = append(f.URLs, inventory.FunctionURL{URL: "(new)", AuthType: v[0]})
	return nil
}

func addFunctionPermission(e *editor, c cli) error {
	f, err := e.functionByFlag(c)
	if err != nil {
		return err
	}
	v, err := need(c, "principal", "action")
	if err != nil {
		return err
	}
	a := attrs{"principal": v[0], "action": v[1]}
	for flag, key := range map[string]string{"source-arn": "source_arn", "source-account": "source_account", "principal-org-id": "principal_org_id"} {
		if a[key], err = c.text(flag); err != nil {
			return err
		}
	}
	f.Policy = addPermission(f.Policy, a)
	return nil
}
