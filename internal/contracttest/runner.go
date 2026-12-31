package contracttest

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	idPattern        = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	ruleIDPattern    = regexp.MustCompile(`^HW-[A-Z0-9]+-[0-9]{2}$`)
	reasonPattern    = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,127}$`)
	coverageValues   = map[string]bool{"checked": true, "partial": true, "unknown": true, "unsupported": true}
	decisionValues   = map[string]bool{"pass_through": true, "block": true, "redact": true, "request_approval": true}
	expectedErrorIDs = []int{-32700, -32600, -32601, -32602, -32603, -32001, -32002, -32003, -32004, -32005, -32006, -32007, -32008}
)

type positiveCase struct {
	CaseID      string `json:"case_id"`
	Description string `json:"description"`
	Request     string `json:"request"`
	Response    string `json:"response"`
}

type negativeCase struct {
	CaseID      string `json:"case_id"`
	Description string `json:"description"`
	Role        string `json:"role"`
	Input       string `json:"input"`
	Request     string `json:"request"`
	Response    string `json:"response"`
	Failure     struct {
		Stage Stage  `json:"stage"`
		Code  string `json:"code"`
	} `json:"failure"`
}

type scenarioManifest struct {
	CaseID      string           `json:"case_id"`
	Description string           `json:"description"`
	Profile     string           `json:"profile"`
	Transport   string           `json:"transport"`
	Requests    []string         `json:"requests"`
	Expected    scenarioExpected `json:"expected"`
}

type scenarioExpected struct {
	Decision       string   `json:"decision"`
	Decisions      []string `json:"decisions"`
	Coverage       string   `json:"coverage"`
	RuleIDs        []string `json:"rule_ids"`
	ReasonCode     string   `json:"reason_code"`
	ToolDispatches *int     `json:"tool_dispatches"`
}

// Report summarizes a corpus run.
type Report struct {
	Positive  int
	Negative  int
	Scenarios int
}

// Run validates schemas and every positive, negative and scenario fixture.
func Run(dir string) (*Report, error) {
	s, err := loadSchemaSet(dir)
	if err != nil {
		return nil, err
	}
	report := &Report{}
	errorCodes := map[int]bool{}

	if err := runPositive(filepath.Join(dir, "fixtures", "positive"), s, report, errorCodes); err != nil {
		return nil, err
	}
	if err := runNegative(filepath.Join(dir, "fixtures", "negative"), s, report, errorCodes); err != nil {
		return nil, err
	}
	if err := runScenarios(filepath.Join(dir, "scenarios"), s, report); err != nil {
		return nil, err
	}
	var missing []string
	for _, code := range expectedErrorIDs {
		if !errorCodes[code] {
			missing = append(missing, strconv.Itoa(code))
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("corpus does not include a valid error reply for codes: %s", strings.Join(missing, ", "))
	}
	return report, nil
}

func runPositive(root string, s *schemaSet, report *Report, errorCodes map[int]bool) error {
	dirs, err := listCaseDirs(root)
	if err != nil {
		return err
	}
	for _, dir := range dirs {
		var c positiveCase
		if err := decodeJSON(filepath.Join(dir, "case.json"), &c); err != nil {
			return fmt.Errorf("positive %s: %w", filepath.Base(dir), err)
		}
		if c.CaseID != filepath.Base(dir) {
			return fmt.Errorf("positive %s: case_id %q does not match directory", filepath.Base(dir), c.CaseID)
		}
		reqPath, err := safeJoin(dir, c.Request)
		if err != nil {
			return fmt.Errorf("positive %s: %w", c.CaseID, err)
		}
		respPath, err := safeJoin(dir, c.Response)
		if err != nil {
			return fmt.Errorf("positive %s: %w", c.CaseID, err)
		}
		reqFrames, err := readAllFrames(reqPath)
		if err != nil {
			return fmt.Errorf("positive %s request: %w", c.CaseID, err)
		}
		respFrames, err := readAllFrames(respPath)
		if err != nil {
			return fmt.Errorf("positive %s response: %w", c.CaseID, err)
		}
		if len(reqFrames) == 0 || len(reqFrames) != len(respFrames) {
			return fmt.Errorf("positive %s: request has %d frames, response has %d", c.CaseID, len(reqFrames), len(respFrames))
		}
		for i := range reqFrames {
			req, f := ParseFrame(reqFrames[i])
			if f != nil {
				return fmt.Errorf("positive %s frame %d request parse: %w", c.CaseID, i+1, f)
			}
			if f := checkProtocol(req); f != nil {
				return fmt.Errorf("positive %s frame %d request protocol: %w", c.CaseID, i+1, f)
			}
			if f := s.validate("rpc.schema.json", "request", req); f != nil {
				return fmt.Errorf("positive %s frame %d request schema: %w", c.CaseID, i+1, f)
			}
			if f := semanticRequest(req); f != nil {
				return fmt.Errorf("positive %s frame %d request semantic: %w", c.CaseID, i+1, f)
			}
			resp, f := ParseFrame(respFrames[i])
			if f != nil {
				return fmt.Errorf("positive %s frame %d response parse: %w", c.CaseID, i+1, f)
			}
			if f := validateReply(s, req, resp); f != nil {
				return fmt.Errorf("positive %s frame %d response: %w", c.CaseID, i+1, f)
			}
			collectErrorCode(resp, errorCodes)
		}
		report.Positive++
	}
	return nil
}

func runNegative(root string, s *schemaSet, report *Report, errorCodes map[int]bool) error {
	dirs, err := listCaseDirs(root)
	if err != nil {
		return err
	}
	for _, dir := range dirs {
		var c negativeCase
		if err := decodeJSON(filepath.Join(dir, "case.json"), &c); err != nil {
			return fmt.Errorf("negative %s: %w", filepath.Base(dir), err)
		}
		if c.CaseID != filepath.Base(dir) {
			return fmt.Errorf("negative %s: case_id %q does not match directory", filepath.Base(dir), c.CaseID)
		}
		if c.Failure.Stage == "" || c.Failure.Code == "" {
			return fmt.Errorf("negative %s: failure stage and code are required", c.CaseID)
		}
		inputPath, err := safeJoin(dir, c.Input)
		if err != nil {
			return fmt.Errorf("negative %s: %w", c.CaseID, err)
		}
		switch c.Role {
		case "request":
			raw, readErr := readFirstFrame(inputPath)
			var f *Failure
			if readErr != nil {
				if errors.As(readErr, &f) {
					if err := assertFailure(c, f); err != nil {
						return err
					}
					report.Negative++
					continue
				}
				return fmt.Errorf("negative %s: %w", c.CaseID, readErr)
			}
			req, pf := ParseFrame(raw)
			var got *Failure
			if pf != nil {
				got = pf
			} else if f := checkProtocol(req); f != nil {
				got = f
			} else if f := s.validate("rpc.schema.json", "request", req); f != nil {
				got = f
			} else if f := semanticRequest(req); f != nil {
				got = f
			}
			if got == nil {
				return fmt.Errorf("negative %s: input was accepted, expected %s/%s", c.CaseID, c.Failure.Stage, c.Failure.Code)
			}
			if err := assertFailure(c, got); err != nil {
				return err
			}
			if c.Response != "" {
				respPath, err := safeJoin(dir, c.Response)
				if err != nil {
					return fmt.Errorf("negative %s: %w", c.CaseID, err)
				}
				respRaw, err := readFirstFrame(respPath)
				if err != nil {
					return fmt.Errorf("negative %s response: %w", c.CaseID, err)
				}
				resp, f := ParseFrame(respRaw)
				if f != nil {
					return fmt.Errorf("negative %s response parse: %w", c.CaseID, f)
				}
				if f := s.validate("rpc.schema.json", "error_reply", resp); f != nil {
					return fmt.Errorf("negative %s response schema: %w", c.CaseID, f)
				}
				if pf == nil {
					if f := checkErrorResponseID(req, resp); f != nil {
						return fmt.Errorf("negative %s response: %w", c.CaseID, f)
					}
				}
				collectErrorCode(resp, errorCodes)
			}
		case "response":
			reqPath, err := safeJoin(dir, c.Request)
			if err != nil {
				return fmt.Errorf("negative %s: %w", c.CaseID, err)
			}
			reqRaw, err := readFirstFrame(reqPath)
			if err != nil {
				return fmt.Errorf("negative %s request: %w", c.CaseID, err)
			}
			req, f := ParseFrame(reqRaw)
			if f != nil {
				return fmt.Errorf("negative %s request parse: %w", c.CaseID, f)
			}
			if f := checkProtocol(req); f != nil {
				return fmt.Errorf("negative %s request protocol: %w", c.CaseID, f)
			}
			if f := s.validate("rpc.schema.json", "request", req); f != nil {
				return fmt.Errorf("negative %s request schema: %w", c.CaseID, f)
			}
			if f := semanticRequest(req); f != nil {
				return fmt.Errorf("negative %s request semantic: %w", c.CaseID, f)
			}
			respRaw, err := readFirstFrame(inputPath)
			if err != nil {
				if errors.As(err, &f) {
					return fmt.Errorf("negative %s: unexpected frame failure before response validation: %w", c.CaseID, f)
				}
				return fmt.Errorf("negative %s: %w", c.CaseID, err)
			}
			resp, pf := ParseFrame(respRaw)
			if pf != nil {
				return fmt.Errorf("negative %s: response frame failure %w; want %s/%s", c.CaseID, pf, c.Failure.Stage, c.Failure.Code)
			}
			if f := validateReply(s, req, resp); f != nil {
				if err := assertFailure(c, f); err != nil {
					return err
				}
			} else {
				return fmt.Errorf("negative %s: response was accepted, expected %s/%s", c.CaseID, c.Failure.Stage, c.Failure.Code)
			}
		default:
			return fmt.Errorf("negative %s: role must be request or response", c.CaseID)
		}
		report.Negative++
	}
	return nil
}

func assertFailure(c negativeCase, f *Failure) error {
	if f.Stage != c.Failure.Stage || f.Code != c.Failure.Code {
		return fmt.Errorf("negative %s: got %s/%s, want %s/%s (%v)", c.CaseID, f.Stage, f.Code, c.Failure.Stage, c.Failure.Code, f)
	}
	return nil
}

func checkErrorResponseID(req, resp any) *Failure {
	reqObj, _ := asObject(req)
	reqID, hasReqID := asString(reqObj["id"])
	if !hasReqID {
		return nil
	}
	respObj, _ := asObject(resp)
	respID, ok := asString(respObj["id"])
	if !ok {
		// A parse or invalid-request error may use null only when the request ID
		// was not usable; these fixtures keep a valid string ID in that case.
		return fail(StageSemantic, "request_id_mismatch", nil)
	}
	if respID != reqID {
		return fail(StageSemantic, "request_id_mismatch", nil)
	}
	return nil
}

func runScenarios(root string, s *schemaSet, report *Report) error {
	dirs, err := listCaseDirs(root)
	if err != nil {
		return err
	}
	for _, dir := range dirs {
		var m scenarioManifest
		if err := decodeJSON(filepath.Join(dir, "manifest.json"), &m); err != nil {
			return fmt.Errorf("scenario %s: %w", filepath.Base(dir), err)
		}
		if m.CaseID != filepath.Base(dir) {
			return fmt.Errorf("scenario %s: case_id %q does not match directory", filepath.Base(dir), m.CaseID)
		}
		if m.Profile == "" {
			return fmt.Errorf("scenario %s: profile is required", m.CaseID)
		}
		if m.Transport != "stdio" && m.Transport != "http" {
			return fmt.Errorf("scenario %s: unsupported transport %q", m.CaseID, m.Transport)
		}
		if err := validateScenarioExpected(m); err != nil {
			return fmt.Errorf("scenario %s: %w", m.CaseID, err)
		}
		if len(m.Requests) == 0 {
			return fmt.Errorf("scenario %s: requests is empty", m.CaseID)
		}
		seenIDs := map[string]bool{}
		initialized := false
		closed := false
		frameIndex := 0
		for _, rel := range m.Requests {
			path, err := safeJoin(dir, rel)
			if err != nil {
				return fmt.Errorf("scenario %s: %w", m.CaseID, err)
			}
			frames, err := readAllFrames(path)
			if err != nil {
				return fmt.Errorf("scenario %s file %s: %w", m.CaseID, rel, err)
			}
			if len(frames) == 0 {
				return fmt.Errorf("scenario %s file %s: no frames", m.CaseID, rel)
			}
			for _, raw := range frames {
				frameIndex++
				if closed {
					return fmt.Errorf("scenario %s frame %d: request after shutdown", m.CaseID, frameIndex)
				}
				req, f := ParseFrame(raw)
				if f != nil {
					return fmt.Errorf("scenario %s frame %d parse: %w", m.CaseID, frameIndex, f)
				}
				if f := checkProtocol(req); f != nil {
					return fmt.Errorf("scenario %s frame %d protocol: %w", m.CaseID, frameIndex, f)
				}
				if f := s.validate("rpc.schema.json", "request", req); f != nil {
					return fmt.Errorf("scenario %s frame %d schema: %w", m.CaseID, frameIndex, f)
				}
				if f := semanticRequest(req); f != nil {
					return fmt.Errorf("scenario %s frame %d semantic: %w", m.CaseID, frameIndex, f)
				}
				obj, _ := asObject(req)
				id, _ := asString(obj["id"])
				if seenIDs[id] {
					return fmt.Errorf("scenario %s frame %d: duplicate RPC id %q", m.CaseID, frameIndex, id)
				}
				seenIDs[id] = true
				method, _ := asString(obj["method"])
				switch method {
				case "initialize":
					if initialized {
						return fmt.Errorf("scenario %s frame %d: duplicate initialize", m.CaseID, frameIndex)
					}
					initialized = true
				default:
					if !initialized {
						return fmt.Errorf("scenario %s frame %d: %s before initialize", m.CaseID, frameIndex, method)
					}
				}
				if method == "shutdown" {
					closed = true
				}
			}
		}
		report.Scenarios++
	}
	return nil
}

func validateScenarioExpected(m scenarioManifest) error {
	e := m.Expected
	if (e.Decision == "") == (len(e.Decisions) == 0) {
		return fmt.Errorf("expected must set exactly one of decision or decisions")
	}
	if e.Decision != "" && !decisionValues[e.Decision] {
		return fmt.Errorf("unknown expected decision %q", e.Decision)
	}
	for _, d := range e.Decisions {
		if !decisionValues[d] {
			return fmt.Errorf("unknown expected decision %q", d)
		}
	}
	if !coverageValues[e.Coverage] {
		return fmt.Errorf("invalid coverage %q", e.Coverage)
	}
	last := ""
	for i, id := range e.RuleIDs {
		if !ruleIDPattern.MatchString(id) {
			return fmt.Errorf("invalid rule_id %q", id)
		}
		if i > 0 && id <= last {
			return fmt.Errorf("rule_ids must be sorted and unique")
		}
		last = id
	}
	if !reasonPattern.MatchString(e.ReasonCode) {
		return fmt.Errorf("invalid reason_code %q", e.ReasonCode)
	}
	if e.ToolDispatches == nil || *e.ToolDispatches < 0 {
		return fmt.Errorf("tool_dispatches must be a non-negative integer")
	}
	return nil
}

func collectErrorCode(reply any, codes map[int]bool) {
	obj, ok := asObject(reply)
	if !ok {
		return
	}
	errObj, ok := asObject(obj["error"])
	if !ok {
		return
	}
	var code int
	switch v := errObj["code"].(type) {
	case int64:
		code = int(v)
	case float64:
		code = int(v)
	default:
		return
	}
	codes[code] = true
}

func listCaseDirs(root string) ([]string, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var dirs []string
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		dirs = append(dirs, filepath.Join(root, e.Name()))
	}
	sort.Strings(dirs)
	return dirs, nil
}

func safeJoin(base, rel string) (string, error) {
	if rel == "" || filepath.IsAbs(rel) || strings.Contains(rel, "..") {
		return "", fmt.Errorf("invalid relative path %q", rel)
	}
	clean := filepath.Clean(rel)
	if clean == "." || strings.HasPrefix(clean, "..") {
		return "", fmt.Errorf("invalid relative path %q", rel)
	}
	return filepath.Join(base, clean), nil
}

func decodeJSON(path string, dst any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	value, f := ParseFrame(raw)
	if f != nil {
		return f
	}
	buf, err := json.Marshal(value)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(buf))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("trailing JSON in %s", path)
	}
	return nil
}

func readFirstFrame(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := bufio.NewReader(f)
	raw, err := ReadFrame(r)
	if err == io.EOF {
		return nil, fail(StageFrame, "frame_empty", nil)
	}
	return raw, err
}

func readAllFrames(path string) ([][]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := bufio.NewReader(f)
	var frames [][]byte
	for {
		raw, err := ReadFrame(r)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		frames = append(frames, raw)
	}
	return frames, nil
}
