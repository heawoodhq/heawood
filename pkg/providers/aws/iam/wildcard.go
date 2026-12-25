// Package iam reads IAM policies and answers what an identity can do. It is
// pure Go and works from an inventory, with no cloud SDK.
package iam

import (
	"strings"
	"unicode"
)

// MatchAction reports whether an action matches a pattern. '*' stands for any
// run of characters and '?' for one. Case is ignored.
func MatchAction(pattern, action string) bool { return match(pattern, action, true) }

// MatchResource is MatchAction for resource ARNs, where case matters.
func MatchResource(pattern, resource string) bool { return match(pattern, resource, false) }

func match(pattern, value string, fold bool) bool {
	if pattern == "*" {
		return true
	}
	if !strings.ContainsAny(pattern, "*?") {
		if fold {
			return strings.EqualFold(pattern, value)
		}
		return pattern == value
	}
	p, v := []rune(pattern), []rune(value)
	same := func(a, b rune) bool {
		if fold {
			return unicode.ToLower(a) == unicode.ToLower(b)
		}
		return a == b
	}
	i, j, star, mark := 0, 0, -1, 0
	for j < len(v) {
		switch {
		case i < len(p) && p[i] == '*':
			star, mark = i, j
			i++
		case i < len(p) && (p[i] == '?' || same(p[i], v[j])):
			i++
			j++
		case star >= 0:
			mark++
			i, j = star+1, mark
		default:
			return false
		}
	}
	for i < len(p) && p[i] == '*' {
		i++
	}
	return i == len(p)
}
