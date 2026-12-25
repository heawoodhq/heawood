package render

import (
	"cmp"
	"slices"
	"strings"

	"github.com/heawoodhq/heawood/pkg/rules"
)

var areaNames = map[string]string{
	"AGT": "AI agents", "EXP": "Internet exposure", "IAM": "Identity", "S3": "Storage",
	"NET": "Network", "EC2": "Compute", "DB": "Databases", "RP": "Resource policies",
}

// area says what part of an account a rule is about, from its ID: HW-S3-001.
func area(rule string) string {
	parts := strings.Split(rule, "-")
	if len(parts) == 3 {
		if name, ok := areaNames[parts[1]]; ok {
			return name
		}
	}
	return "Other"
}

type segment struct {
	Severity string
	N        int
}

type areaBar struct {
	Name     string
	Total    int
	Percent  float64 // of the largest area
	Segments []segment
}

// areas counts findings by area, the area with the most first, and within each
// by severity, worst first.
func areas(findings []rules.Finding) []areaBar {
	counts := map[string]map[rules.Severity]int{}
	for _, f := range findings {
		a := area(f.Rule)
		if counts[a] == nil {
			counts[a] = map[rules.Severity]int{}
		}
		counts[a][f.Severity]++
	}
	var bars []areaBar
	largest := 0
	for name, by := range counts {
		bar := areaBar{Name: name}
		for s := rules.Critical; s >= rules.Info; s-- {
			if by[s] > 0 {
				bar.Total += by[s]
				bar.Segments = append(bar.Segments, segment{s.String(), by[s]})
			}
		}
		largest = max(largest, bar.Total)
		bars = append(bars, bar)
	}
	for i := range bars {
		bars[i].Percent = 100 * float64(bars[i].Total) / float64(largest)
	}
	slices.SortFunc(bars, func(a, b areaBar) int { return cmp.Or(cmp.Compare(b.Total, a.Total), cmp.Compare(a.Name, b.Name)) })
	return bars
}
