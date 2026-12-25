package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDashboard(t *testing.T) {
	h := dashboard(saved(t, "agentcore-demo.json"), "127.0.0.1:7676")
	get := func(host, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://"+host+path, nil))
		return w
	}

	page := get("127.0.0.1:7676", "/")
	for _, want := range []string{"HW-AGT-102", "demo_support_agent (agent)", "What each agent can reach", "lookup_customer"} {
		if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), want) {
			t.Errorf("status %d, page lacks %q", page.Code, want)
		}
	}
	if w := get("localhost:7676", "/"); w.Code != http.StatusOK {
		t.Error("localhost:", w.Code)
	}
	if w := get("attacker.example:7676", "/"); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "demo_support_agent") {
		t.Error("another host:", w.Code)
	}
	if w := get("127.0.0.1:7676", "/state.db"); w.Code != http.StatusNotFound {
		t.Error("another path:", w.Code)
	}
}

func TestAuditHTML(t *testing.T) {
	file := filepath.Join(t.TempDir(), "report.html")
	out, code := heawood("audit", "--db", saved(t, "misconfigured.json"), "--html", file)
	if code != 0 {
		t.Fatal(code, out)
	}
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Error("mode", info.Mode())
	}
	page, _ := os.ReadFile(file)
	for _, want := range []string{"HW-EXP-010", "reaches on", `data-severity="critical"`} {
		if !strings.Contains(string(page), want) {
			t.Errorf("page lacks %q", want)
		}
	}
}
