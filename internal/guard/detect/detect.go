// Package detect provides deterministic field classifiers for the guard rules.
package detect

import (
	"regexp"
	"sort"
	"strings"
)

var (
	emailPattern  = regexp.MustCompile(`[\p{L}\p{N}._%+\-]+@[\p{L}\p{N}.\-]+\.[\p{L}]{2,}`)
	phonePattern  = regexp.MustCompile(`(?:\+?1[\s.\-])?(?:\(\d{3}\)|\d{3})[\s.\-]\d{3}[\s.\-]\d{4}\b`)
	secretPattern = regexp.MustCompile(`\bHW_(?:TEST_)?SECRET_[A-Z0-9_]+\b`)
)

type span struct {
	kind       string
	start, end int
}

// ReplacePII replaces emails and phone numbers with scoped placeholders.
// Numbering restarts at 1 for each kind and each call, so one field is one
// numbering scope and no token map is retained.
func ReplacePII(text string) (string, bool) {
	var spans []span
	for _, loc := range emailPattern.FindAllStringIndex(text, -1) {
		spans = append(spans, span{kind: "EMAIL", start: loc[0], end: loc[1]})
	}
	for _, loc := range phonePattern.FindAllStringIndex(text, -1) {
		overlaps := false
		for _, existing := range spans {
			if loc[0] < existing.end && existing.start < loc[1] {
				overlaps = true
				break
			}
		}
		if !overlaps {
			spans = append(spans, span{kind: "PHONE", start: loc[0], end: loc[1]})
		}
	}
	if len(spans) == 0 {
		return text, false
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end < spans[j].end
	})
	counts := map[string]int{}
	var b strings.Builder
	last := 0
	for _, s := range spans {
		if s.start < last {
			continue
		}
		b.WriteString(text[last:s.start])
		counts[s.kind]++
		b.WriteString("[")
		b.WriteString(s.kind)
		b.WriteByte('_')
		b.WriteString(itoa(counts[s.kind]))
		b.WriteString("]")
		last = s.end
	}
	b.WriteString(text[last:])
	return b.String(), true
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// HasSecretMarker reports whether text contains an explicit synthetic secret
// marker.
func HasSecretMarker(text string) bool {
	return secretPattern.MatchString(text)
}

// ContainsPII walks JSON-like values and reports email or phone findings.
func ContainsPII(v any) bool {
	switch x := v.(type) {
	case string:
		_, changed := ReplacePII(x)
		return changed
	case []any:
		for _, item := range x {
			if ContainsPII(item) {
				return true
			}
		}
	case map[string]any:
		for k, item := range x {
			if _, changed := ReplacePII(k); changed {
				return true
			}
			if ContainsPII(item) {
				return true
			}
		}
	}
	return false
}

// SecretInValue walks JSON-like values and reports a synthetic secret marker.
func SecretInValue(v any) bool {
	switch x := v.(type) {
	case string:
		return HasSecretMarker(x)
	case []any:
		for _, item := range x {
			if SecretInValue(item) {
				return true
			}
		}
	case map[string]any:
		for k, item := range x {
			if HasSecretMarker(k) || SecretInValue(item) {
				return true
			}
		}
	}
	return false
}
