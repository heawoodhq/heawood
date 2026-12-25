package reach

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
)

// Ports is a set of port numbers, held as sorted intervals that don't touch.
// The zero value is empty. Operations return a new set.
type Ports []Range

// Range is the ports From to To, inclusive.
type Range struct{ From, To int }

// AllPorts is every port.
var AllPorts = Ports{{0, 65535}}

// PortRange returns the ports from to to.
func PortRange(from, to int) Ports { return normalize(Ports{{max(from, 0), min(to, 65535)}}) }

// Contains reports whether port is in the set.
func (p Ports) Contains(port int) bool {
	return slices.ContainsFunc(p, func(r Range) bool { return r.From <= port && port <= r.To })
}

// Union returns the ports in either set.
func (p Ports) Union(o Ports) Ports { return normalize(append(slices.Clone(p), o...)) }

// Intersect returns the ports in both sets.
func (p Ports) Intersect(o Ports) Ports {
	var out Ports
	for _, a := range p {
		for _, b := range o {
			out = append(out, Range{max(a.From, b.From), min(a.To, b.To)})
		}
	}
	return normalize(out)
}

// Except returns the ports of p that aren't in o.
func (p Ports) Except(o Ports) Ports {
	out := slices.Clone(p)
	for _, b := range o {
		var next Ports
		for _, a := range out {
			if b.To < a.From || b.From > a.To {
				next = append(next, a)
				continue
			}
			next = append(next, Range{a.From, b.From - 1}, Range{b.To + 1, a.To})
		}
		out = normalize(next)
	}
	return out
}

// String gives "22", "80, 443", "8000-8100" or "all".
func (p Ports) String() string {
	if slices.Equal(p, AllPorts) {
		return "all"
	}
	parts := make([]string, len(p))
	for i, r := range p {
		parts[i] = strconv.Itoa(r.From)
		if r.To != r.From {
			parts[i] += "-" + strconv.Itoa(r.To)
		}
	}
	return strings.Join(parts, ", ")
}

// normalize sorts ranges, drops empty ones and merges those that touch. It may
// reorder its argument.
func normalize(in Ports) Ports {
	slices.SortFunc(in, func(a, b Range) int { return cmp.Compare(a.From, b.From) })
	var out Ports
	for _, r := range in {
		switch {
		case r.From > r.To:
		case len(out) > 0 && r.From <= out[len(out)-1].To+1:
			out[len(out)-1].To = max(out[len(out)-1].To, r.To)
		default:
			out = append(out, r)
		}
	}
	return out
}
