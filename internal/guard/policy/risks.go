package policy

import "sort"

const owaspLLM2026Source = "https://genai.owasp.org/top-10-for-llm-applications-2026/"

// RiskInfo is the pinned edition metadata for one OWASP risk ID.
type RiskInfo struct {
	ID    string
	Title string
	URL   string
}

var owaspLLMRisks2026 = map[string]RiskInfo{
	"LLM01:2026": {"LLM01:2026", "Prompt Injection", owaspLLM2026Source},
	"LLM02:2026": {"LLM02:2026", "Sensitive Information Disclosure", owaspLLM2026Source},
	"LLM03:2026": {"LLM03:2026", "Excessive Agency", owaspLLM2026Source},
	"LLM04:2026": {"LLM04:2026", "Supply Chain", owaspLLM2026Source},
	"LLM05:2026": {"LLM05:2026", "Data and Model Poisoning", owaspLLM2026Source},
	"LLM06:2026": {"LLM06:2026", "Unbounded Consumption", owaspLLM2026Source},
	"LLM07:2026": {"LLM07:2026", "Misinformation", owaspLLM2026Source},
	"LLM08:2026": {"LLM08:2026", "Hidden Context Exposure", owaspLLM2026Source},
	"LLM09:2026": {"LLM09:2026", "Vector and Embedding Weaknesses", owaspLLM2026Source},
	"LLM10:2026": {"LLM10:2026", "Improper Output Handling", owaspLLM2026Source},
}

// RiskInfoFor returns pinned metadata for a known edition-qualified risk ID.
func RiskInfoFor(id string) (RiskInfo, bool) {
	info, ok := owaspLLMRisks2026[id]
	return info, ok
}

// LLM2026Risks returns the 2026 risk catalogue in stable ID order.
func LLM2026Risks() []RiskInfo {
	out := make([]RiskInfo, 0, len(owaspLLMRisks2026))
	for _, info := range owaspLLMRisks2026 {
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
