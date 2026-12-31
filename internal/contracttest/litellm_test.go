package contracttest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

type litellmCase struct {
	CaseID      string `json:"case_id"`
	Description string `json:"description"`
	Guardrail   struct {
		Name   string         `json:"guardrail_name"`
		Params map[string]any `json:"litellm_params"`
	} `json:"guardrail"`
	Expected struct {
		ClientStatus        int      `json:"client_status"`
		ProviderDispatches  int      `json:"provider_dispatches"`
		GuardrailInputTypes []string `json:"guardrail_input_types"`
		GuardrailActions    []any    `json:"guardrail_actions"`
	} `json:"expected"`
}

type litellmExchange struct {
	Request struct {
		Method  string            `json:"method"`
		Path    string            `json:"path"`
		Headers map[string]string `json:"headers"`
		Body    map[string]any    `json:"body"`
	} `json:"request"`
	Response struct {
		Status      int    `json:"status"`
		ContentType string `json:"content_type"`
		Body        any    `json:"body"`
	} `json:"response"`
}

type litellmClientRequest struct {
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers"`
	Body    map[string]any    `json:"body"`
}

type litellmClientResponse struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    any               `json:"body"`
}

type litellmProviderRequest struct {
	Method string         `json:"method"`
	Path   string         `json:"path"`
	Body   map[string]any `json:"body"`
}

var (
	uuidPattern    = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	hexPattern     = regexp.MustCompile(`0x[0-9a-fA-F]{4,}`)
	unstableTexts  = []string{"REDACTED", "/gw/"}
	requiredFields = []string{
		"input_type",
		"litellm_call_id",
		"litellm_trace_id",
		"structured_messages",
		"images",
		"tools",
		"texts",
		"request_data",
		"request_headers",
		"litellm_version",
		"additional_provider_specific_params",
		"tool_calls",
		"model",
	}
)

func TestLiteLLMFixtures(t *testing.T) {
	root := filepath.Join("..", "..", "contracts", "http", "litellm", "v1", "fixtures")
	var caseFiles []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && d.Name() == "case.json" {
			caseFiles = append(caseFiles, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(caseFiles)
	if len(caseFiles) == 0 {
		t.Fatal("no LiteLLM fixtures found")
	}

	for _, caseFile := range caseFiles {
		dir := filepath.Dir(caseFile)
		name, err := filepath.Rel(root, dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(name, func(t *testing.T) {
			checkLiteLLMCase(t, dir)
		})
	}
}

func checkLiteLLMCase(t *testing.T, dir string) {
	t.Helper()
	var c litellmCase
	readFixtureJSON(t, filepath.Join(dir, "case.json"), &c)
	if c.CaseID != filepath.Base(dir) {
		t.Fatalf("case_id %q does not match directory %q", c.CaseID, filepath.Base(dir))
	}
	if c.Description == "" {
		t.Fatal("description is empty")
	}
	if c.Guardrail.Name == "" {
		t.Fatal("guardrail name is empty")
	}
	if c.Guardrail.Params["guardrail"] != "generic_guardrail_api" {
		t.Fatalf("guardrail type is %v", c.Guardrail.Params["guardrail"])
	}
	if c.Guardrail.Params["api_base"] != "http://heawood:8080" {
		t.Fatalf("api_base is %v", c.Guardrail.Params["api_base"])
	}

	var clientReq litellmClientRequest
	readFixtureJSON(t, filepath.Join(dir, "client_request.json"), &clientReq)
	if clientReq.Method != "POST" || clientReq.Path != "/v1/chat/completions" {
		t.Fatalf("client request is %s %s", clientReq.Method, clientReq.Path)
	}
	if clientReq.Headers["authorization"] != "Bearer placeholder-master-key" {
		t.Fatalf("client authorization is %q", clientReq.Headers["authorization"])
	}

	var clientResp litellmClientResponse
	readFixtureJSON(t, filepath.Join(dir, "client_response.json"), &clientResp)
	if clientResp.Status != c.Expected.ClientStatus {
		t.Fatalf("client status %d, expected %d", clientResp.Status, c.Expected.ClientStatus)
	}
	if clientResp.Headers["content-type"] == "" {
		t.Fatal("client response content-type is empty")
	}

	var exchanges []litellmExchange
	readFixtureJSON(t, filepath.Join(dir, "guardrail_exchanges.json"), &exchanges)
	if len(exchanges) != len(c.Expected.GuardrailInputTypes) {
		t.Fatalf("guardrail exchanges %d, expected input types %d", len(exchanges), len(c.Expected.GuardrailInputTypes))
	}
	if len(exchanges) != len(c.Expected.GuardrailActions) {
		t.Fatalf("guardrail exchanges %d, expected actions %d", len(exchanges), len(c.Expected.GuardrailActions))
	}
	for i, ex := range exchanges {
		if ex.Request.Method != "POST" || ex.Request.Path != "/beta/litellm_basic_guardrail_api" {
			t.Fatalf("exchange %d request is %s %s", i, ex.Request.Method, ex.Request.Path)
		}
		if ex.Request.Headers["content-type"] != "application/json" {
			t.Fatalf("exchange %d content-type is %q", i, ex.Request.Headers["content-type"])
		}
		if ex.Request.Headers["x-api-key"] != "placeholder-heawood-support-key" {
			t.Fatalf("exchange %d x-api-key is %q", i, ex.Request.Headers["x-api-key"])
		}
		if ex.Request.Headers["host"] != "heawood:8080" {
			t.Fatalf("exchange %d host is %q", i, ex.Request.Headers["host"])
		}
		if len(ex.Request.Body) != len(requiredFields) {
			t.Fatalf("exchange %d body has %d fields, expected %d", i, len(ex.Request.Body), len(requiredFields))
		}
		for _, field := range requiredFields {
			if _, ok := ex.Request.Body[field]; !ok {
				t.Fatalf("exchange %d missing field %q", i, field)
			}
		}
		if got, _ := ex.Request.Body["input_type"].(string); got != c.Expected.GuardrailInputTypes[i] {
			t.Fatalf("exchange %d input_type %q, expected %q", i, got, c.Expected.GuardrailInputTypes[i])
		}
		if ex.Request.Body["litellm_version"] != "1.108.36" {
			t.Fatalf("exchange %d litellm_version is %v", i, ex.Request.Body["litellm_version"])
		}
		action := any(nil)
		if body, ok := ex.Response.Body.(map[string]any); ok {
			action = body["action"]
		}
		if action != c.Expected.GuardrailActions[i] {
			t.Fatalf("exchange %d action %v, expected %v", i, action, c.Expected.GuardrailActions[i])
		}
	}

	var providers []litellmProviderRequest
	readFixtureJSON(t, filepath.Join(dir, "provider_requests.json"), &providers)
	if len(providers) != c.Expected.ProviderDispatches {
		t.Fatalf("provider dispatches %d, expected %d", len(providers), c.Expected.ProviderDispatches)
	}
	for i, p := range providers {
		if p.Method != "POST" || p.Path != "/v1/chat/completions" {
			t.Fatalf("provider request %d is %s %s", i, p.Method, p.Path)
		}
	}
}

func readFixtureJSON(t *testing.T, path string, dst any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range unstableTexts {
		if strings.Contains(string(raw), marker) {
			t.Fatalf("%s contains unstable marker %q", path, marker)
		}
	}
	if hexPattern.Match(raw) {
		t.Fatalf("%s contains a raw memory address", path)
	}
	for _, id := range uuidPattern.FindAll(raw, -1) {
		if !strings.HasPrefix(string(id), "00000000-0000-4000-8000-0000000") {
			t.Fatalf("%s contains non-fixed UUID %q", path, id)
		}
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

func TestLiteLLMFixtureCategories(t *testing.T) {
	root := filepath.Join("..", "..", "contracts", "http", "litellm", "v1", "fixtures")
	for _, family := range []string{"supported", "failures", "unsupported"} {
		entries, err := os.ReadDir(filepath.Join(root, family))
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) == 0 {
			t.Fatalf("fixture category %s is empty", family)
		}
	}
}
