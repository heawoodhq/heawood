package policy

import (
	"fmt"
	"strings"
)

//go:generate go run ../../../cmd/guardref -out ../../../website/content/docs/reference/owasp-llm-2026.mdx

// RuleReference renders the public OWASP LLM 2026 pack reference from the
// validated embedded catalogue and pinned risk metadata.
func RuleReference() ([]byte, error) {
	cat, err := EmbeddedCatalog()
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	b.WriteString("---\n")
	b.WriteString("title: OWASP LLM 2026 policy pack\n")
	b.WriteString("description: Reviewed Heawood guard rules mapped to the OWASP LLM Top 10 for 2026.\n")
	b.WriteString("---\n\n")
	b.WriteString("This reference is generated from the validated `heawood/owasp-llm-2026` catalogue.\n")
	b.WriteString("OWASP provides the risk names; the Heawood IDs, stages, decisions and limits are product choices.\n")
	b.WriteString("A mapping is not a certification or complete prevention. Missing evidence and unsupported checks\n")
	b.WriteString("are never passes.\n\n")
	b.WriteString("## Enable and validate locally\n\n")
	b.WriteString("Select the pack and the rules you require in `heawood.yaml`. Tool argument limits live on the tool entry.\n\n")
	b.WriteString("```yaml\n")
	b.WriteString("packs:\n  - id: heawood/owasp-llm-2026\n    revision: 0.1-draft\n")
	b.WriteString("required: [HW-TOOL-01, HW-PII-01]\n")
	b.WriteString("```\n\n")
	b.WriteString("```bash\n")
	b.WriteString("heawood policy validate --policy heawood.yaml\n")
	b.WriteString("heawood policy list\n")
	b.WriteString("heawood guard doctor --policy heawood.yaml --adapter stdio\n")
	b.WriteString("heawood eval --pack heawood/owasp-llm-2026 --offline\n")
	b.WriteString("```\n\n")
	b.WriteString("`heawood eval` separates runtime controls from review and evaluation requirements.\n")
	b.WriteString("Coverage states are `tested`, `partial`, `review` and `unsupported`; skipped fixtures and missing\n")
	b.WriteString("evidence remain visible. Runtime checks can stop or rewrite live actions. Review and evaluation\n")
	b.WriteString("rules only report offline findings and never authorize actions.\n\n")
	b.WriteString("Risk titles and source URLs follow the pinned OWASP LLM Applications 2026 edition.\n")
	b.WriteString("Older edition mappings stay separate: for example, LLM03 means Excessive Agency in 2026 and\n")
	b.WriteString("Supply Chain in 2025.\n\n")

	writeRuleTable := func(title string, runtime bool) {
		fmt.Fprintf(&b, "## %s\n\n", title)
		b.WriteString("| Rule | OWASP risk | Stage | Decision | Capabilities | Limitation | Fixture |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")
		for _, r := range cat.SortedRules() {
			if r.IsRuntime() != runtime {
				continue
			}
			info, _ := RiskInfoFor(r.Risk)
			limitation := r.Limitation
			if limitation == "" {
				limitation = "None recorded."
			}
			fmt.Fprintf(&b, "| `%s` | [%s %s](%s) | `%s` | `%s` | `%s` | %s | `%s` |\n",
				r.ID, info.ID, info.Title, info.URL, r.Stage, r.Decision,
				strings.Join(r.Requires, ", "), limitation, r.Test)
		}
		b.WriteString("\n")
	}
	writeRuleTable("Runtime controls", true)
	writeRuleTable("Review and evaluation requirements", false)
	return []byte(b.String()), nil
}
