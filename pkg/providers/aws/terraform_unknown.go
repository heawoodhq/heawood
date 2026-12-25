package aws

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
)

// A plan leaves out what is only known once it is applied. This file gives such
// values a stand-in when they name another resource in the plan, and says so
// when they can't be worked out.

// tfExpression is what the configuration says about where an attribute comes from.
type tfExpression struct {
	references []string
	// blocks has the references of each attribute of nested blocks. Some
	// blocks, such as route and ingress, have a single list in references
	// instead. Those written with dynamic are not in a plan at all.
	blocks map[string][]string
}

// of returns the references of an attribute in a nested block.
func (e tfExpression) of(key string) []string {
	if e.blocks != nil {
		return e.blocks[key]
	}
	return e.references
}

// references maps each resource's address to the expression of each attribute.
func (m tfModule) references(prefix string, into map[string]map[string]tfExpression) {
	type expression struct {
		References []string `json:"references"`
	}
	add := func(to []string, raw json.RawMessage) []string {
		var e expression
		if json.Unmarshal(raw, &e) == nil {
			for _, ref := range e.References {
				// These only tell apart the copies of one resource.
				if ref != "each.key" && ref != "count.index" && !strings.HasPrefix(ref, "path.") && !strings.HasPrefix(ref, "terraform.") {
					to = append(to, prefix+ref)
				}
			}
		}
		return to
	}
	for _, r := range m.Resources {
		byAttr := map[string]tfExpression{}
		for name, raw := range r.Expressions {
			var blocks []map[string]json.RawMessage
			if json.Unmarshal(raw, &blocks) != nil {
				byAttr[name] = tfExpression{references: add(nil, raw)}
				continue
			}
			nested := map[string][]string{}
			for _, block := range blocks {
				for key, raw := range block {
					nested[key] = add(nested[key], raw)
				}
			}
			byAttr[name] = tfExpression{blocks: nested}
		}
		into[prefix+r.Address] = byAttr
	}
	for name, call := range m.ModuleCalls {
		call.Module.references(prefix+"module."+name+".", into)
	}
}

// tfNames lists the attributes that name another resource, and the types they
// can name. Any other attribute is never given a stand-in: a policy that
// mentions a bucket's ARN is not that ARN.
var tfNames = func() map[string][]string {
	groups := []string{"aws_security_group", "aws_default_security_group"}
	subnets := []string{"aws_subnet", "aws_default_subnet"}
	policies := []string{"aws_iam_policy"}
	return map[string][]string{
		"vpc_id":                       {"aws_vpc", "aws_default_vpc"},
		"subnet_id":                    subnets,
		"subnet_ids":                   subnets,
		"route_table_id":               {"aws_route_table", "aws_default_route_table"},
		"gateway_id":                   {"aws_internet_gateway", "aws_vpn_gateway"},
		"nat_gateway_id":               {"aws_nat_gateway"},
		"security_group_id":            groups,
		"source_security_group_id":     groups,
		"referenced_security_group_id": groups,
		"vpc_security_group_ids":       groups,
		"security_group_ids":           groups,
		"security_groups":              groups,
		"role":                         {"aws_iam_role"},
		"user":                         {"aws_iam_user"},
		"iam_instance_profile":         {"aws_iam_instance_profile"},
		"policy_arn":                   policies,
		"managed_policy_arns":          policies,
		"permissions_boundary":         policies,
		"bucket":                       {"aws_s3_bucket"},
		"db_subnet_group_name":         {"aws_db_subnet_group"},
		"function_name":                {"aws_lambda_function"},
		"source_arn":                   nil, // anything can call a function
	}
}()

// tfMatters lists the attributes that decide what is exposed, for which a value
// that can't be worked out has to be reported. Policies, and the resource that
// a change is made to, are reported where they are applied.
var tfMatters = map[string][]string{
	"aws_subnet":                          {"vpc_id"},
	"aws_route_table":                     {"route", "route.cidr_block", "route.ipv6_cidr_block", "route.gateway_id", "route.nat_gateway_id"},
	"aws_route":                           {"route_table_id", "destination_cidr_block", "destination_ipv6_cidr_block", "gateway_id", "nat_gateway_id"},
	"aws_route_table_association":         {"subnet_id", "route_table_id"},
	"aws_security_group":                  {"ingress", "ingress.protocol", "ingress.from_port", "ingress.to_port", "ingress.cidr_blocks", "ingress.ipv6_cidr_blocks", "ingress.security_groups"},
	"aws_security_group_rule":             {"protocol", "from_port", "to_port", "cidr_blocks", "ipv6_cidr_blocks", "source_security_group_id"},
	"aws_vpc_security_group_ingress_rule": {"ip_protocol", "from_port", "to_port", "cidr_ipv4", "cidr_ipv6", "referenced_security_group_id"},
	"aws_iam_role":                        {"inline_policy", "inline_policy.name", "inline_policy.policy", "managed_policy_arns", "permissions_boundary"},
	"aws_iam_instance_profile":            {"role"},
	"aws_s3_bucket_public_access_block":   {"block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"},
	"aws_s3_bucket_acl":                   {"acl"},
	"aws_s3_account_public_access_block":  {"block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"},
	"aws_db_subnet_group":                 {"subnet_ids"},
	"aws_db_instance":                     {"publicly_accessible", "vpc_security_group_ids", "db_subnet_group_name"},
	"aws_instance":                        {"subnet_id", "vpc_security_group_ids", "iam_instance_profile", "associate_public_ip_address", "metadata_options", "metadata_options.http_tokens", "metadata_options.http_endpoint"},
	"aws_lambda_function":                 {"role", "vpc_config", "vpc_config.subnet_ids", "vpc_config.security_group_ids"},
	"aws_lambda_function_url":             {"authorization_type"},
	"aws_lambda_permission":               {"principal", "action"},
}

// hasUnknown reports whether any part of a value is unknown until apply.
func hasUnknown(v any) bool {
	switch v := v.(type) {
	case bool:
		return v
	case []any:
		return slices.ContainsFunc(v, hasUnknown)
	case map[string]any:
		return slices.ContainsFunc(slices.Collect(maps.Values(v)), hasUnknown)
	}
	return false
}

// fill gives stand-ins to a change's unknown attributes, and reports those that
// matter and can't be worked out.
func (t *terraform) fill(c *tfChange) {
	after := c.Change.After
	if after == nil {
		return
	}
	report := func(key string) {
		if slices.Contains(tfMatters[c.Type], key) {
			t.skip("%s: %s is not known until apply", c.Address, key)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(c.Change.AfterUnknown)) {
		unknown := c.Change.AfterUnknown[key]
		if !hasUnknown(unknown) {
			continue
		}
		// Without an expression, it is one that AWS picks.
		from, configured := t.refs[unindexed(c.Address)][key]
		if list, ok := unknown.([]any); ok && slices.ContainsFunc(list, isBlock) {
			for _, nested := range t.fillBlocks(c, key, list, from) {
				report(key + "." + nested)
			}
			continue
		}
		if !t.standIn(c, after, key, from.references) && configured {
			report(key)
		}
	}
}

func isBlock(v any) bool {
	_, ok := v.(map[string]any)
	return ok
}

// fillBlocks does the same in nested blocks, and returns the attributes that
// could not be worked out.
func (t *terraform) fillBlocks(c *tfChange, key string, unknown []any, from tfExpression) []string {
	blocks, _ := c.Change.After[key].([]any)
	unknowns := map[string][]attrs{} // the blocks in which an attribute is unknown
	for i, v := range unknown {
		u, _ := v.(map[string]any)
		if i >= len(blocks) {
			break
		}
		block, ok := blocks[i].(map[string]any)
		if !ok {
			continue
		}
		for name, v := range u {
			if hasUnknown(v) {
				unknowns[name] = append(unknowns[name], block)
			}
		}
	}
	var missing []string
	for _, name := range slices.Sorted(maps.Keys(unknowns)) {
		references := from.of(name)
		known := true
		for _, block := range unknowns[name] {
			known = t.standIn(c, block, name, references) && known
		}
		// A plan doesn't say which block a reference is from.
		if values, _ := t.values(c, name, references); !known || len(unknowns[name]) > 1 && len(values) > 1 {
			missing = append(missing, name)
		}
	}
	return missing
}

// standIn sets an unknown attribute from what it refers to, and reports whether
// that is all there is to it.
func (t *terraform) standIn(c *tfChange, into attrs, key string, references []string) bool {
	values, all := t.values(c, key, references)
	if len(values) == 0 {
		return false
	}
	if isList(key) {
		var list []any
		for _, v := range append(into.strings(key), values...) {
			list = append(list, v)
		}
		into[key] = list
		return all
	}
	into[key] = values[0]
	return len(values) == 1
}

// isList reports whether an attribute that names resources can name several.
func isList(key string) bool {
	return strings.HasSuffix(key, "_ids") || strings.HasSuffix(key, "_arns") || key == "security_groups"
}

// values are the names an attribute can have, going by its references, and
// whether all of those could be followed.
func (t *terraform) values(c *tfChange, key string, references []string) ([]string, bool) {
	types, names := tfNames[key]
	if !names {
		return nil, false
	}
	var out []string
	all := true
	for i, ref := range references {
		// a.b.id is followed by a.b, which adds nothing.
		if slices.ContainsFunc(references[:i], func(longer string) bool {
			return strings.HasPrefix(longer, ref+".") || strings.HasPrefix(longer, ref+"[")
		}) {
			continue
		}
		targets, attr := t.resolve(c, ref)
		if !isList(key) && len(targets) > 1 {
			targets = targets[:1] // copies of one resource
		}
		all = all && len(targets) > 0
		for _, target := range targets {
			id, name, arn := t.identity(*target)
			value := target.Change.After.str(attr)
			if value == "" && (types == nil || slices.Contains(types, target.Type)) {
				switch attr {
				case "arn":
					value = arn
				case "name", "bucket", "function_name":
					value = name
				case "", "id":
					value = id
				default:
					if types == nil {
						value = id
					}
				}
			}
			switch {
			case value == "":
				all = false
			case !slices.Contains(out, value):
				out = append(out, value)
			}
		}
	}
	return out, all
}

// resolve finds the planned resources that a reference names, and which
// attribute of them is meant. There are several when the reference is to a
// resource with count or for_each. The one with the same key as c is first.
func (t *terraform) resolve(c *tfChange, ref string) ([]*tfChange, string) {
	var copies []*tfChange
	var attr string
	for i := range t.changes {
		target := &t.changes[i]
		if target.Module != c.Module {
			continue // a reference can't reach into another module
		}
		// References leave out the keys of the module they are in.
		address := unindexed(target.Module) + strings.TrimPrefix(target.Address, target.Module)
		if a, ok := attributeOf(ref, address); ok {
			return []*tfChange{target}, a
		}
		if a, ok := attributeOf(unindexed(ref), unindexed(address)); ok {
			copies, attr = append(copies, target), a
		}
	}
	key := func(v *tfChange) string {
		resource := strings.TrimPrefix(v.Address, v.Module)
		return strings.TrimPrefix(resource, unindexed(resource))
	}
	if i := slices.IndexFunc(copies, func(v *tfChange) bool { return key(v) == key(c) }); i > 0 {
		copies[0], copies[i] = copies[i], copies[0]
	}
	return copies, attr
}

// attributeOf splits a reference into a resource's address and an attribute.
func attributeOf(ref, address string) (string, bool) {
	if ref == address {
		return "", true
	}
	return strings.CutPrefix(ref, address+".")
}
