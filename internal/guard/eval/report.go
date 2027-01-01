package eval

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"text/tabwriter"
)

// Summary is the rollup of rule coverage states.
type Summary struct {
	Tested          int `json:"tested"`
	Partial         int `json:"partial"`
	Review          int `json:"review"`
	Evaluation      int `json:"evaluation"`
	Unsupported     int `json:"unsupported"`
	Skipped         int `json:"skipped"`
	MissingEvidence int `json:"missing_evidence"`
}

// Summary computes rollup counts from rule results.
func (r *Report) Summary() Summary {
	var s Summary
	s.Skipped = r.Skipped
	for _, rr := range r.RuleResults {
		s.MissingEvidence += rr.MissingEvidence
		switch rr.Section {
		case "runtime":
			switch rr.Coverage {
			case "tested", "partial", "unsupported":
				s.addCoverage(rr.Coverage)
			}
		case "review":
			s.Review++
		case "evaluation":
			s.Evaluation++
		}
	}
	return s
}

func (s *Summary) addCoverage(coverage string) {
	switch coverage {
	case "tested":
		s.Tested++
	case "partial":
		s.Partial++
	case "unsupported":
		s.Unsupported++
	}
}

// Text renders a human-readable coverage report. It never reports a pack-wide
// pass and keeps review, partial and unsupported states visible.
func (r *Report) Text() string {
	s := r.Summary()
	var b strings.Builder
	fmt.Fprintf(&b, "Pack: %s (revision %s)\n\n", r.Pack, r.Revision)
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	if _, err := fmt.Fprintln(w, "Runtime controls:"); err != nil {
		return ""
	}
	if _, err := fmt.Fprintln(w, "RULE\tRISK\tVERDICT\tCOVERAGE\tCASES\tMISSING\tSKIPPED\tDISPATCHES\tCAPABILITIES"); err != nil {
		return ""
	}
	for _, rr := range r.RuleResults {
		if rr.Section != "runtime" {
			continue
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%d\t%d\t%d\t%s\n",
			rr.RuleID, rr.RiskID, rr.Verdict, rr.Coverage, rr.Cases, rr.MissingEvidence, rr.Skipped, rr.Dispatches, strings.Join(rr.Capabilities, ","))
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Review and evaluation requirements:")
	fmt.Fprintln(w, "RULE\tRISK\tSTAGE\tVERDICT\tCOVERAGE\tCASES\tSKIPPED\tCAPABILITIES")
	for _, rr := range r.RuleResults {
		if rr.Section == "runtime" {
			continue
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%d\t%s\n",
			rr.RuleID, rr.RiskID, rr.Stage, rr.Verdict, rr.Coverage, rr.Cases, rr.Skipped, strings.Join(rr.Capabilities, ","))
	}
	_ = w.Flush()
	fmt.Fprintln(&b)
	fmt.Fprintf(&b, "Summary: runtime tested=%d partial=%d unsupported=%d; review=%d evaluation=%d; skipped=%d; missing_evidence=%d\n",
		s.Tested, s.Partial, s.Unsupported, s.Review, s.Evaluation, s.Skipped, s.MissingEvidence)
	b.WriteString("Coverage is verified by fixtures and is not a certification. Missing evidence and unsupported checks are not passes.\n")
	return b.String()
}

// JSON renders the coverage report as stable JSON.
func (r *Report) JSON() ([]byte, error) {
	s := r.Summary()
	payload := struct {
		Pack     string       `json:"pack"`
		Revision string       `json:"revision"`
		Summary  Summary      `json:"summary"`
		Rules    []RuleResult `json:"rules"`
	}{Pack: r.Pack, Revision: r.Revision, Summary: s, Rules: r.RuleResults}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(payload); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
