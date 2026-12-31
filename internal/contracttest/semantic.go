package contracttest

import (
	"sort"
	"strings"
)

func asObject(v any) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	return m, ok
}

func asArray(v any) ([]any, bool) {
	a, ok := v.([]any)
	return a, ok
}

func asString(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

// checkProtocol performs rejections that are protocol-level rather than
// schema-level before schema validation runs.
func checkProtocol(value any) *Failure {
	obj, ok := asObject(value)
	if !ok {
		return nil
	}
	if _, hasMethod := obj["method"]; hasMethod {
		if _, hasID := obj["id"]; !hasID {
			return fail(StageProtocol, "notification", nil)
		}
	}
	return nil
}

func semanticRequest(value any) *Failure {
	obj, _ := asObject(value)
	method, _ := asString(obj["method"])
	params, _ := asObject(obj["params"])
	switch method {
	case "initialize":
		if f := checkByteLimit(params, "adapter", 128); f != nil {
			return f
		}
		if f := checkByteLimit(params, "adapter_version", 128); f != nil {
			return f
		}
	case "evaluate":
		for _, key := range []string{"actor"} {
			if f := checkByteLimit(params, key, 256); f != nil {
				return f
			}
		}
		for _, key := range []string{"destination", "tool", "principal", "scope"} {
			if _, ok := params[key]; ok {
				if f := checkByteLimit(params, key, 256); f != nil {
					return f
				}
			}
		}
		if resources, ok := asArray(params["resources"]); ok {
			for _, raw := range resources {
				res, _ := asObject(raw)
				if f := checkByteLimit(res, "id", 256); f != nil {
					return f
				}
				if scopes, ok := asArray(res["allowed_scopes"]); ok {
					for _, rawScope := range scopes {
						scope, _ := asString(rawScope)
						if len(scope) > 256 {
							return fail(StageSemantic, "registry_key_too_long", nil)
						}
					}
				}
			}
		}
		if fields, ok := asArray(params["fields"]); ok {
			if f := checkFieldPaths(fields); f != nil {
				return f
			}
		}
	}
	return nil
}

func checkByteLimit(obj map[string]any, key string, limit int) *Failure {
	v, ok := asString(obj[key])
	if !ok {
		return nil
	}
	if len(v) > limit {
		code := "registry_key_too_long"
		if key == "adapter" || key == "adapter_version" {
			code = "adapter_too_long"
		}
		return fail(StageSemantic, code, nil)
	}
	return nil
}

func pointerTokens(ptr string) ([]string, bool) {
	if !strings.HasPrefix(ptr, "/") {
		return nil, false
	}
	parts := strings.Split(ptr[1:], "/")
	out := make([]string, len(parts))
	for i, p := range parts {
		var b strings.Builder
		for j := 0; j < len(p); j++ {
			if p[j] != '~' {
				b.WriteByte(p[j])
				continue
			}
			if j+1 >= len(p) {
				return nil, false
			}
			switch p[j+1] {
			case '0':
				b.WriteByte('~')
			case '1':
				b.WriteByte('/')
			default:
				return nil, false
			}
			j++
		}
		out[i] = b.String()
	}
	return out, true
}

func pointersOverlap(a, b []string) bool {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func checkFieldPaths(fields []any) *Failure {
	paths := make([][]string, 0, len(fields))
	for _, raw := range fields {
		field, _ := asObject(raw)
		p, _ := asString(field["path"])
		tokens, ok := pointerTokens(p)
		if !ok {
			return fail(StageSemantic, "invalid_field_path", nil)
		}
		paths = append(paths, tokens)
	}
	for i := 0; i < len(paths); i++ {
		for j := i + 1; j < len(paths); j++ {
			if pointersOverlap(paths[i], paths[j]) {
				return fail(StageSemantic, "overlapping_field_paths", nil)
			}
		}
	}
	return nil
}

type requestMethodResult struct {
	method string
	id     string
	params map[string]any
}

func validateReply(s *schemaSet, request, reply any) *Failure {
	req, _ := asObject(request)
	method, _ := asString(req["method"])
	id, _ := asString(req["id"])
	params, _ := asObject(req["params"])
	rep, _ := asObject(reply)

	if _, isError := rep["error"]; isError {
		if f := s.validate("rpc.schema.json", "error_reply", reply); f != nil {
			return f
		}
		if replyID, ok := asString(rep["id"]); ok && replyID != id {
			return fail(StageSemantic, "request_id_mismatch", nil)
		}
		return nil
	}

	def, ok := map[string]string{
		"initialize": "initialize_success_reply",
		"evaluate":   "evaluate_success_reply",
		"outcome":    "outcome_success_reply",
		"shutdown":   "shutdown_success_reply",
	}[method]
	if !ok {
		return fail(StageSemantic, "unknown_request_method", nil)
	}
	if f := s.validate("rpc.schema.json", def, reply); f != nil {
		return f
	}
	if replyID, _ := asString(rep["id"]); replyID != id {
		return fail(StageSemantic, "request_id_mismatch", nil)
	}
	result, _ := asObject(rep["result"])
	switch method {
	case "evaluate":
		return semanticEvaluateResult(params, result)
	case "initialize":
		if controls, ok := asArray(result["effective_controls"]); ok {
			if !isSorted(controls) {
				return fail(StageSemantic, "ids_not_sorted", nil)
			}
		}
	}
	return nil
}

func semanticEvaluateResult(params, result map[string]any) *Failure {
	reqEventID, _ := asString(params["event_id"])
	resEventID, _ := asString(result["event_id"])
	if reqEventID != resEventID {
		return fail(StageSemantic, "event_id_mismatch", nil)
	}
	if ids, ok := asArray(result["rule_ids"]); ok && !isSorted(ids) {
		return fail(StageSemantic, "ids_not_sorted", nil)
	}
	if ids, ok := asArray(result["risk_ids"]); ok && !isSorted(ids) {
		return fail(StageSemantic, "ids_not_sorted", nil)
	}
	decision, _ := asString(result["decision"])
	stage, _ := asString(params["stage"])
	switch decision {
	case "redact":
		if stage != "before_transfer" {
			return fail(StageSemantic, "decision_stage_mismatch", nil)
		}
		return checkReplacements(params, result)
	case "request_approval":
		if stage != "before_tool" {
			return fail(StageSemantic, "decision_stage_mismatch", nil)
		}
	}
	return nil
}

func checkReplacements(params, result map[string]any) *Failure {
	fields, _ := asArray(params["fields"])
	byPath := make(map[string]map[string]any, len(fields))
	for _, raw := range fields {
		field, _ := asObject(raw)
		p, _ := asString(field["path"])
		byPath[p] = field
	}
	replacements, _ := asArray(result["replacements"])
	seen := make(map[string]bool, len(replacements))
	for _, raw := range replacements {
		repl, _ := asObject(raw)
		p, _ := asString(repl["path"])
		field, supplied := byPath[p]
		if !supplied {
			return fail(StageSemantic, "replacement_path_not_supplied", nil)
		}
		if kind, _ := asString(field["kind"]); kind != "free_text" {
			return fail(StageSemantic, "replacement_path_not_free_text", nil)
		}
		if seen[p] {
			return fail(StageSemantic, "duplicate_replacement_path", nil)
		}
		seen[p] = true
	}
	return nil
}

func isSorted(values []any) bool {
	s := make([]string, len(values))
	for i, v := range values {
		s[i], _ = asString(v)
	}
	return sort.StringsAreSorted(s) && !hasAdjacentEqual(s)
}

func hasAdjacentEqual(s []string) bool {
	for i := 1; i < len(s); i++ {
		if s[i] == s[i-1] {
			return true
		}
	}
	return false
}
