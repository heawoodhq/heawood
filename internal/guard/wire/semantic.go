package wire

import (
	"sort"
	"strings"
)

// AsObject returns v as a JSON object.
func AsObject(v any) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	return m, ok
}

// AsArray returns v as a JSON array.
func AsArray(v any) ([]any, bool) {
	a, ok := v.([]any)
	return a, ok
}

// AsString returns v as a string.
func AsString(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

// CheckProtocol performs rejections that are protocol-level rather than
// schema-level before schema validation runs.
func CheckProtocol(value any) *Failure {
	obj, ok := AsObject(value)
	if !ok {
		return nil
	}
	if _, hasMethod := obj["method"]; hasMethod {
		if _, hasID := obj["id"]; !hasID {
			return Fail(StageProtocol, "notification", nil)
		}
	}
	return nil
}

// ValidateRequest runs protocol, schema and semantic request checks.
func ValidateRequest(v *Validator, value any) *Failure {
	if f := CheckProtocol(value); f != nil {
		return f
	}
	if f := v.ValidateSchema("rpc.schema.json", "request", value); f != nil {
		return f
	}
	return SemanticRequest(value)
}

// SemanticRequest checks limits and invariants the JSON Schema cannot express.
func SemanticRequest(value any) *Failure {
	obj, _ := AsObject(value)
	method, _ := AsString(obj["method"])
	params, _ := AsObject(obj["params"])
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
		if resources, ok := AsArray(params["resources"]); ok {
			for _, raw := range resources {
				res, _ := AsObject(raw)
				if f := checkByteLimit(res, "id", 256); f != nil {
					return f
				}
				if scopes, ok := AsArray(res["allowed_scopes"]); ok {
					for _, rawScope := range scopes {
						scope, _ := AsString(rawScope)
						if len(scope) > 256 {
							return Fail(StageSemantic, "registry_key_too_long", nil)
						}
					}
				}
			}
		}
		if fields, ok := AsArray(params["fields"]); ok {
			if f := checkFieldPaths(fields); f != nil {
				return f
			}
		}
	}
	return nil
}

func checkByteLimit(obj map[string]any, key string, limit int) *Failure {
	v, ok := AsString(obj[key])
	if !ok {
		return nil
	}
	if len(v) > limit {
		code := "registry_key_too_long"
		if key == "adapter" || key == "adapter_version" {
			code = "adapter_too_long"
		}
		return Fail(StageSemantic, code, nil)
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
		field, _ := AsObject(raw)
		p, _ := AsString(field["path"])
		tokens, ok := pointerTokens(p)
		if !ok {
			return Fail(StageSemantic, "invalid_field_path", nil)
		}
		paths = append(paths, tokens)
	}
	for i := 0; i < len(paths); i++ {
		for j := i + 1; j < len(paths); j++ {
			if pointersOverlap(paths[i], paths[j]) {
				return Fail(StageSemantic, "overlapping_field_paths", nil)
			}
		}
	}
	return nil
}

// ValidateReply validates one reply against its original pending request.
func (v *Validator) ValidateReply(request, reply any) *Failure {
	req, _ := AsObject(request)
	method, _ := AsString(req["method"])
	id, _ := AsString(req["id"])
	params, _ := AsObject(req["params"])
	rep, _ := AsObject(reply)

	if _, isError := rep["error"]; isError {
		if f := v.ValidateSchema("rpc.schema.json", "error_reply", reply); f != nil {
			return f
		}
		if replyID, ok := AsString(rep["id"]); ok && replyID != id {
			return Fail(StageSemantic, "request_id_mismatch", nil)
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
		return Fail(StageSemantic, "unknown_request_method", nil)
	}
	if f := v.ValidateSchema("rpc.schema.json", def, reply); f != nil {
		return f
	}
	if replyID, _ := AsString(rep["id"]); replyID != id {
		return Fail(StageSemantic, "request_id_mismatch", nil)
	}
	result, _ := AsObject(rep["result"])
	switch method {
	case "evaluate":
		return semanticEvaluateResult(params, result)
	case "initialize":
		if controls, ok := AsArray(result["effective_controls"]); ok {
			if !isSorted(controls) {
				return Fail(StageSemantic, "ids_not_sorted", nil)
			}
		}
	}
	return nil
}

// CheckErrorResponseID checks that an error reply keeps a usable request ID.
func CheckErrorResponseID(req, resp any) *Failure {
	reqObj, _ := AsObject(req)
	reqID, hasReqID := AsString(reqObj["id"])
	if !hasReqID {
		return nil
	}
	respObj, _ := AsObject(resp)
	respID, ok := AsString(respObj["id"])
	if !ok {
		return Fail(StageSemantic, "request_id_mismatch", nil)
	}
	if respID != reqID {
		return Fail(StageSemantic, "request_id_mismatch", nil)
	}
	return nil
}

func semanticEvaluateResult(params, result map[string]any) *Failure {
	reqEventID, _ := AsString(params["event_id"])
	resEventID, _ := AsString(result["event_id"])
	if reqEventID != resEventID {
		return Fail(StageSemantic, "event_id_mismatch", nil)
	}
	if ids, ok := AsArray(result["rule_ids"]); ok && !isSorted(ids) {
		return Fail(StageSemantic, "ids_not_sorted", nil)
	}
	if ids, ok := AsArray(result["risk_ids"]); ok && !isSorted(ids) {
		return Fail(StageSemantic, "ids_not_sorted", nil)
	}
	decision, _ := AsString(result["decision"])
	stage, _ := AsString(params["stage"])
	switch decision {
	case "redact":
		if stage != "before_transfer" {
			return Fail(StageSemantic, "decision_stage_mismatch", nil)
		}
		return checkReplacements(params, result)
	case "request_approval":
		if stage != "before_tool" {
			return Fail(StageSemantic, "decision_stage_mismatch", nil)
		}
	}
	return nil
}

func checkReplacements(params, result map[string]any) *Failure {
	fields, _ := AsArray(params["fields"])
	byPath := make(map[string]map[string]any, len(fields))
	for _, raw := range fields {
		field, _ := AsObject(raw)
		p, _ := AsString(field["path"])
		byPath[p] = field
	}
	replacements, _ := AsArray(result["replacements"])
	seen := make(map[string]bool, len(replacements))
	for _, raw := range replacements {
		repl, _ := AsObject(raw)
		p, _ := AsString(repl["path"])
		field, supplied := byPath[p]
		if !supplied {
			return Fail(StageSemantic, "replacement_path_not_supplied", nil)
		}
		if kind, _ := AsString(field["kind"]); kind != "free_text" {
			return Fail(StageSemantic, "replacement_path_not_free_text", nil)
		}
		if seen[p] {
			return Fail(StageSemantic, "duplicate_replacement_path", nil)
		}
		seen[p] = true
	}
	return nil
}

func isSorted(values []any) bool {
	s := make([]string, len(values))
	for i, v := range values {
		s[i], _ = AsString(v)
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
