package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestOperationsPage(t *testing.T) {
	var ready atomic.Bool
	h := Handler(&ready)
	for _, tc := range []struct {
		name  string
		ready bool
		want  string
	}{
		{"starting", false, "Not ready"},
		{"ready", true, "Ready"},
		{"draining", false, "Not ready"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ready.Store(tc.ready)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/operations", nil))
			if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/html; charset=utf-8" || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") {
				t.Fatalf("unexpected Operations response: %d", w.Code)
			}
			for _, text := range []string{"<title>ACP Operations</title>", "<strong>" + tc.want + "</strong>", `href="/livez"`, `href="/readyz"`, `href="/api/v1/meta"`, "Operations process only", "Not connected", "No task admission or execution"} {
				if !strings.Contains(w.Body.String(), text) {
					t.Errorf("missing %q", text)
				}
			}
		})
	}
	for _, path := range []string{"/operations/extra", "/api/v1/workloads"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusNotFound {
			t.Errorf("%s: got %d", path, w.Code)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/operations", nil))
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET" {
		t.Fatalf("POST: %d", w.Code)
	}
}

func TestOperationsAppearanceIsRequestLocalAndReadOnly(t *testing.T) {
	var ready atomic.Bool
	ready.Store(true)
	h := Handler(&ready)
	for _, tc := range []struct{ query, theme string }{
		{"", "system"},
		{"?theme=light", "light"},
		{"?theme=dark", "dark"},
		{"?theme=system", "system"},
		{"?theme=%3Cscript%3E", "system"},
		{"", "system"},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/operations"+tc.query, nil))
		body := w.Body.String()
		for _, want := range []string{
			`data-theme="` + tc.theme + `"`,
			`href="/operations?theme=` + tc.theme + `" aria-current="true"`,
			`href="/operations?theme=` + tc.theme + `">Refresh status`,
			`aria-label="Operations endpoints"`, `aria-label="Appearance"`,
			`<strong>Ready</strong>`, "No task admission or execution",
			"Not checked", "Not connected", "prefers-reduced-motion",
			"bin/acp-goal prepare --file docs/examples/issue-goal.example.json",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: missing %q", tc.query, want)
			}
		}
		if w.Code != http.StatusOK || strings.Contains(body, "<script") ||
			strings.Contains(body, "<form") || w.Header().Get("Set-Cookie") != "" ||
			w.Header().Get("Content-Security-Policy") != "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'" {
			t.Fatalf("%s: appearance changed security boundary", tc.query)
		}
	}
}
