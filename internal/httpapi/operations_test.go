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

func TestOperationsOfflineGoalGuide(t *testing.T) {
	var ready atomic.Bool
	h := Handler(&ready)
	for _, state := range []bool{false, true} {
		ready.Store(state)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/operations", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("status %d", w.Code)
		}
		body := w.Body.String()
		for _, want := range []string{
			"Prepare a synthetic Goal offline",
			"The local Compose stack does not include these CLI files.",
			"bin/acp-goal prepare --file docs/examples/issue-goal.example.json",
			"proposal only; no admitted RunIntent or executed Run",
			"No credentials, database, or network required",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("ready=%t: missing %q", state, want)
			}
		}
		for _, forbidden := range []string{"<form", "<script", "<button", "acp-goal submit"} {
			if strings.Contains(body, forbidden) {
				t.Errorf("ready=%t: unexpected action %q", state, forbidden)
			}
		}
		if !strings.Contains(w.Header().Get("Content-Security-Policy"), "form-action 'none'") {
			t.Error("offline guide weakened the form-action restriction")
		}
	}
}
