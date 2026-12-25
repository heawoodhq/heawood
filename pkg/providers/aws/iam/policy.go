package iam

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Effect is what a statement does when it matches.
type Effect int

// The two effects.
const (
	Allow Effect = iota
	Deny
)

// Statement is one statement of a policy. A nil list means the element is
// absent, which differs from an empty one.
type Statement struct {
	SID          string
	Effect       Effect
	Actions      []string
	NotActions   []string
	Resources    []string
	NotResources []string
	Principal    *Principal
	NotPrincipal *Principal
	Conditions   []Condition
	// Raw is the statement as written, kept as evidence.
	Raw json.RawMessage
}

// Principal is the principal block of a trust or resource policy.
type Principal struct {
	// Wildcard is set when anyone is named.
	Wildcard bool
	values   map[string][]string // keyed by lower-case type
}

// Get returns the principals of a type: AWS, Service, Federated or CanonicalUser.
func (p *Principal) Get(kind string) []string { return p.values[strings.ToLower(kind)] }

// Condition is one operator and key of a Condition block. Conditions are not
// evaluated.
type Condition struct {
	Operator string
	Key      string
	Values   []string
}

// Conditional reports whether the statement applies only under conditions.
func (s *Statement) Conditional() bool { return len(s.Conditions) > 0 }

// MatchesAction reports whether the statement covers an action.
func (s *Statement) MatchesAction(action string) bool {
	matches := func(p string) bool { return MatchAction(p, action) }
	switch {
	case s.Actions != nil:
		return slices.ContainsFunc(s.Actions, matches)
	case s.NotActions != nil:
		return !slices.ContainsFunc(s.NotActions, matches)
	}
	return false
}

// MatchesResource reports whether the statement covers a resource. Trust
// policies name none, so a statement without one matches everything.
func (s *Statement) MatchesResource(resource string) bool {
	matches := func(p string) bool { return MatchResource(p, resource) }
	switch {
	case s.Resources != nil:
		return slices.ContainsFunc(s.Resources, matches)
	case s.NotResources != nil:
		return !slices.ContainsFunc(s.NotResources, matches)
	}
	return true
}

type object map[string]json.RawMessage

// get finds a policy element, tolerating case drift in hand-written policies.
func (o object) get(name string) json.RawMessage {
	if v, ok := o[name]; ok {
		return absentIfNull(v)
	}
	for _, key := range slices.Sorted(maps.Keys(o)) {
		if strings.EqualFold(key, name) {
			return absentIfNull(o[key])
		}
	}
	return nil
}

func absentIfNull(v json.RawMessage) json.RawMessage {
	if kind(v) == 'n' {
		return nil
	}
	return v
}

// kind is the first byte of a JSON value, or 0 if there is none.
func kind(v json.RawMessage) byte {
	v = bytes.TrimSpace(v)
	if len(v) == 0 {
		return 0
	}
	return v[0]
}

// ParsePolicy reads a decoded policy document.
func ParsePolicy(document string) ([]Statement, error) {
	raw := json.RawMessage(document)
	if kind(raw) != '{' {
		return nil, errors.New("policy document must be a JSON object")
	}
	var root object
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, fmt.Errorf("policy document is not valid JSON: %w", err)
	}
	var nodes []json.RawMessage
	switch s := root.get("Statement"); kind(s) {
	case 0:
	case '{':
		nodes = []json.RawMessage{s}
	case '[':
		if err := json.Unmarshal(s, &nodes); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("Statement must be an object or an array")
	}
	var out []Statement
	for _, n := range nodes {
		if kind(n) == 'n' {
			continue
		}
		s, err := parseStatement(n)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func parseStatement(raw json.RawMessage) (Statement, error) {
	s := Statement{Raw: raw}
	var o object
	if kind(raw) != '{' || json.Unmarshal(raw, &o) != nil {
		return s, errors.New("each statement must be a JSON object")
	}
	text := func(name string) (string, error) {
		var out string
		if v := o.get(name); v != nil {
			if err := json.Unmarshal(v, &out); err != nil {
				return "", fmt.Errorf("%s must be a string", name)
			}
		}
		return out, nil
	}
	effect, err := text("Effect")
	if err != nil {
		return s, err
	}
	if strings.EqualFold(effect, "Deny") {
		s.Effect = Deny
	}
	if s.SID, err = text("Sid"); err != nil {
		return s, err
	}
	for name, into := range map[string]*[]string{
		"Action": &s.Actions, "NotAction": &s.NotActions, "Resource": &s.Resources, "NotResource": &s.NotResources,
	} {
		if *into, err = stringList(o.get(name)); err != nil {
			return s, fmt.Errorf("%s: %w", name, err)
		}
	}
	if s.Principal, err = parsePrincipal(o.get("Principal")); err != nil {
		return s, err
	}
	if s.NotPrincipal, err = parsePrincipal(o.get("NotPrincipal")); err != nil {
		return s, err
	}
	s.Conditions, err = parseConditions(o.get("Condition"))
	return s, err
}

// stringList reads a string or an array of them. It returns nil only if the
// element is absent.
func stringList(v json.RawMessage) ([]string, error) {
	var items []json.RawMessage
	switch kind(v) {
	case 0, 'n':
		return nil, nil
	case '{':
		return nil, errors.New("expected a string or an array of strings")
	case '[':
		if err := json.Unmarshal(v, &items); err != nil {
			return nil, err
		}
	default:
		items = []json.RawMessage{v}
	}
	out := []string{}
	for _, item := range items {
		switch kind(item) {
		case '"':
			var s string
			if err := json.Unmarshal(item, &s); err != nil {
				return nil, err
			}
			out = append(out, s)
		case '{', '[', 'n':
		default: // booleans and numbers, as written
			out = append(out, string(bytes.TrimSpace(item)))
		}
	}
	return out, nil
}

func parsePrincipal(v json.RawMessage) (*Principal, error) {
	switch kind(v) {
	case 0:
		return nil, nil
	case '"':
		var s string
		if err := json.Unmarshal(v, &s); err != nil {
			return nil, err
		}
		return &Principal{Wildcard: s == "*"}, nil
	case '{':
		var o object
		if err := json.Unmarshal(v, &o); err != nil {
			return nil, err
		}
		p := &Principal{values: map[string][]string{}}
		for key, value := range o {
			list, err := stringList(value)
			if err != nil {
				return nil, fmt.Errorf("Principal %s: %w", key, err)
			}
			key = strings.ToLower(key)
			p.values[key] = list
			if key == "aws" && slices.Contains(list, "*") {
				p.Wildcard = true
			}
		}
		return p, nil
	}
	return nil, errors.New(`Principal must be "*" or an object`)
}

func parseConditions(v json.RawMessage) ([]Condition, error) {
	var operators map[string]json.RawMessage
	if kind(v) != '{' || json.Unmarshal(v, &operators) != nil {
		return nil, nil
	}
	var out []Condition
	for _, operator := range slices.Sorted(maps.Keys(operators)) {
		var keys map[string]json.RawMessage
		if kind(operators[operator]) != '{' || json.Unmarshal(operators[operator], &keys) != nil {
			continue
		}
		for _, key := range slices.Sorted(maps.Keys(keys)) {
			values, err := stringList(keys[key])
			if err != nil {
				return nil, fmt.Errorf("Condition %s %s: %w", operator, key, err)
			}
			out = append(out, Condition{Operator: operator, Key: key, Values: values})
		}
	}
	return out, nil
}

// AnyoneMay reports whether a resource policy lets anyone at all do an action.
// A statement with a condition is not counted, since it may narrow who.
func AnyoneMay(statements []Statement, action string) bool {
	return slices.ContainsFunc(statements, func(s Statement) bool {
		return s.Effect == Allow && s.Principal != nil && s.Principal.Wildcard && !s.Conditional() && s.MatchesAction(action)
	})
}
