package aws

import (
	"encoding/json"
	"errors"
	"strings"
)

// structured reads an argument given as JSON or in the CLI's shorthand, such as
// IpProtocol=tcp,IpRanges=[{CidrIp=0.0.0.0/0}]. It returns maps, lists and
// strings, with numbers as float64 when it was JSON.
func structured(s string) (any, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[") {
		var v any
		if err := json.Unmarshal([]byte(s), &v); err == nil {
			return v, nil
		}
	}
	p := &shorthand{s: s}
	var v any
	var err error
	if strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[") {
		v, err = p.value(0)
	} else {
		v, err = p.pairs(0)
	}
	if err == nil && p.i < len(p.s) {
		err = errors.New("could not read the shorthand")
	}
	return v, err
}

type shorthand struct {
	s string
	i int
}

const maxDepth = 8

func (p *shorthand) peek() byte {
	if p.i < len(p.s) {
		return p.s[p.i]
	}
	return 0
}

// until returns the text up to any of the stop bytes.
func (p *shorthand) until(stop string) string {
	start := p.i
	for p.i < len(p.s) && !strings.ContainsRune(stop, rune(p.s[p.i])) {
		p.i++
	}
	return strings.Trim(strings.TrimSpace(p.s[start:p.i]), `"'`)
}

func (p *shorthand) pairs(depth int) (map[string]any, error) {
	out := map[string]any{}
	for {
		key := p.until("=,}]")
		if p.peek() != '=' || key == "" {
			return nil, errors.New("expected key=value")
		}
		p.i++
		v, err := p.value(depth)
		if err != nil {
			return nil, err
		}
		out[key] = v
		if p.peek() != ',' {
			return out, nil
		}
		p.i++
	}
}

func (p *shorthand) value(depth int) (any, error) {
	if depth++; depth > maxDepth {
		return nil, errors.New("nested too deeply")
	}
	switch p.peek() {
	case '{':
		p.i++
		m, err := p.pairs(depth)
		if err != nil || p.peek() != '}' {
			return nil, errors.New("unclosed {")
		}
		p.i++
		return m, nil
	case '[':
		p.i++
		list := []any{}
		for p.peek() != ']' {
			v, err := p.value(depth)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
			if p.peek() == ',' {
				p.i++
			} else if p.peek() != ']' {
				return nil, errors.New("unclosed [")
			}
		}
		p.i++
		return list, nil
	}
	return p.until(",}]"), nil
}
