package runtimeinspect

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/avaargsh/agent-control-panel/internal/runintent"
)

func TestDevelopmentLifecycleReader(t *testing.T) {
	intent := pendingDispatchFixture(t)
	intent.Status = runintent.Accepted
	intent.RunID, intent.WorkflowID = testRunID, "agent-run/v1/"+testRunID
	raw := []byte("{}")
	var err error
	intent.RequestDigest, err = runintent.ExecutionInputDigest(intent, raw)
	if err != nil || intent.Validate() != nil {
		t.Fatalf("invalid fixture: %v", err)
	}
	scope := InspectRequest{TenantID: intent.TenantID, RunIntentID: intent.ID, RequestDigest: intent.RequestDigest}
	good := fmt.Sprintf(`{"status":"FOUND","tenant_id":%q,"run_intent_id":%q,"request_digest":%q,"run_id":%q,"workflow_id":%q,"created":false,"run_status":"RUNNING"}`,
		intent.TenantID, intent.ID, intent.RequestDigest, intent.RunID, intent.WorkflowID)
	known := strings.TrimSuffix(strings.Replace(good, "RUNNING", "SUCCEEDED", 1), "}") + `,"known_read_result":{"operation_id":"11111111-2222-4333-8444-555555555555","attempt_id":"11111111-2222-4333-8444-555555555556","evidence_digest":"` + strings.Repeat("a", 64) + `","value":"0.075","observed_at":"2026-12-23T12:00:00Z"}}`
	for _, tc := range []struct {
		name, body string
		want       string
		wantErr    error
	}{
		{"queued", strings.Replace(good, "RUNNING", "QUEUED", 1), "QUEUED", nil},
		{"running", good, "RUNNING", nil},
		{"succeeded", strings.Replace(good, "RUNNING", "SUCCEEDED", 1), "SUCCEEDED", nil},
		{"known success", known, "SUCCEEDED", nil},
		{"known result before success", strings.Replace(known, "SUCCEEDED", "RUNNING", 1), "", ErrInvalidResponse},
		{"malformed known value", strings.Replace(known, "0.075", "NaN", 1), "", ErrInvalidResponse},
		{"duplicate result digest", strings.Replace(known, `"value":`, `"evidence_digest":"x","value":`, 1), "", ErrInvalidResponse},

		{"failed", strings.Replace(good, "RUNNING", "FAILED", 1), "FAILED", nil},
		{"cancelled", strings.Replace(good, "RUNNING", "CANCELLED", 1), "CANCELLED", nil},
		{"unknown status", strings.Replace(good, "RUNNING", "UNKNOWN", 1), "", ErrInvalidResponse},
		{"wrong run", strings.ReplaceAll(good, testRunID, "00000000-0000-4000-8000-000000000999"), "", ErrInvalidResponse},
		{"created", strings.Replace(good, "false", "true", 1), "", ErrInvalidResponse},
		{"duplicate status", strings.Replace(good, `"run_status":"RUNNING"`, `"run_status":"RUNNING","run_status":"CANCELLED"`, 1), "", ErrInvalidResponse},
		{"uncertain absence", `{"status":"ABSENT_UNCERTAIN"}`, "", ErrUnavailable},
		{"final absence", `{"status":"NOT_FOUND_FINAL"}`, "", ErrInvalidResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &dispatchInputFixture{recoveryStoreFixture: &recoveryStoreFixture{intent: intent}, raw: raw}
			roots, serverCert, acpCert := testSPIFFECertificates(t)
			var calls atomic.Int64
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodPost || r.URL.Path != "/internal/v2/run-intents:inspect-lifecycle" ||
					r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.Header.Get("Authorization") != "" {
					t.Error("unexpected lifecycle request")
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprint(w, tc.body)
			}))
			srv.TLS = &tls.Config{
				MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
				ClientCAs: roots, Certificates: []tls.Certificate{serverCert},
			}
			srv.StartTLS()
			defer srv.Close()
			client, err := NewClient(srv.URL, "spiffe://example.org/runtime", roots, acpCert)
			if err != nil {
				t.Fatal(err)
			}
			reader, err := NewDevelopmentLifecycleReader(client, store)
			if err != nil {
				t.Fatal(err)
			}
			got, err := reader.Read(context.Background(), scope)
			if !errors.Is(err, tc.wantErr) || string(got.RunStatus) != tc.want || calls.Load() != 1 {
				t.Fatalf("lifecycle read: %+v (%v), calls=%d", got, err, calls.Load())
			}
			if tc.wantErr == nil && (got.Status != Found || got.RunID != intent.RunID || got.WorkflowID != intent.WorkflowID) {
				t.Fatalf("lifecycle observation changed accepted identity: %+v", got)
			}
			if tc.name == "known success" && (got.KnownReadResult == nil || got.KnownReadResult.Value != "0.075") {
				t.Fatal("known result unavailable")
			}
			if tc.wantErr != nil && got != (LifecycleInspection{}) {
				t.Fatalf("partial evidence on failure: %+v", got)
			}
			if store.intent != intent || len(store.events) != 0 {
				t.Fatal("lifecycle read mutated ACP state")
			}
			store.raw = []byte(`{"changed":true}`)
			if _, err := reader.Read(context.Background(), scope); err == nil || calls.Load() != 1 {
				t.Fatal("tampered persisted input reached Runtime")
			}
		})
	}
}
