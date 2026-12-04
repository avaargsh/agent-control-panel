package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

const (
	testApprovalID = "approval-123"
	testDecisionID = "decision-123"
)

func approvalDecisionReceiptForTest(status string, revoked bool, revision uint64) string {
	raw, _ := json.Marshal(struct {
		ApprovalID string `json:"approval_id"`
		Status     string `json:"status"`
		Revision   uint64 `json:"revision"`
		Revoked    bool   `json:"revoked"`
		ExpiresAt  string `json:"expires_at"`
	}{testApprovalID, status, revision, revoked, "2020-01-01T00:00:00Z"})
	return string(raw)
}

func approvalDecisionArgs(t *testing.T, handler http.Handler, outcome string) []string {
	t.Helper()
	args, _ := approvalTLSFixture(t, handler, testGuardURI, testReviewerURI)
	args[0] = "approval-decide"
	for i := 1; i+1 < len(args); i++ {
		if args[i] == "--url" {
			args[i+1] = strings.Replace(args[i+1], approvalStatusPath, approvalDecidePath, 1)
			break
		}
	}
	return append(args,
		"--approval-id", testApprovalID,
		"--decision-id", testDecisionID,
		"--outcome", outcome,
		"--expected-revision", "1",
		"--confirm", "DECIDE "+outcome+" "+testOperation+" "+testApprovalID,
	)
}

func TestDecodeApprovalDecisionReceipt(t *testing.T) {
	for _, tc := range []struct {
		name         string
		body         string
		outcome      string
		wantRevision uint64
		wantRevoked  bool
		ok           bool
	}{
		{"approved", approvalDecisionReceiptForTest("APPROVED", false, 2), "APPROVED", 2, false, true},
		{"rejected", approvalDecisionReceiptForTest("REJECTED", false, 2), "REJECTED", 2, false, true},
		{"committed then revoked", approvalDecisionReceiptForTest("APPROVED", true, 3), "APPROVED", 3, true, true},
		{"wrong approval", strings.Replace(approvalDecisionReceiptForTest("APPROVED", false, 2), testApprovalID, "other", 1), "APPROVED", 2, false, false},
		{"wrong outcome", approvalDecisionReceiptForTest("REJECTED", false, 2), "APPROVED", 2, false, false},
		{"wrong revision", approvalDecisionReceiptForTest("APPROVED", false, 1), "APPROVED", 2, false, false},
		{"revoked wrong revision", approvalDecisionReceiptForTest("APPROVED", true, 2), "APPROVED", 2, true, false},
		{"missing revoked", strings.Replace(approvalDecisionReceiptForTest("APPROVED", false, 2), `,"revoked":false`, "", 1), "APPROVED", 2, false, false},
		{"unknown field", strings.TrimSuffix(approvalDecisionReceiptForTest("APPROVED", false, 2), "}") + `, "permit":"secret"}`, "APPROVED", 2, false, false},
		{"duplicate status", strings.Replace(approvalDecisionReceiptForTest("APPROVED", false, 2), `"status":"APPROVED"`, `"status":"REJECTED","status":"APPROVED"`, 1), "APPROVED", 2, false, false},
		{"trailing value", approvalDecisionReceiptForTest("APPROVED", false, 2) + `{}`, "APPROVED", 2, false, false},
		{"invalid expiry", strings.Replace(approvalDecisionReceiptForTest("APPROVED", false, 2), "2020-01-01T00:00:00Z", "not-a-time", 1), "APPROVED", 2, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeApprovalDecisionReceipt([]byte(tc.body), testApprovalID, tc.outcome, 1)
			if tc.ok {
				if err != nil || got.ApprovalID != testApprovalID || got.Status != tc.outcome ||
					got.Revision != tc.wantRevision || got.Revoked == nil || *got.Revoked != tc.wantRevoked {
					t.Fatalf("valid decision receipt rejected or changed: %+v %v", got, err)
				}
			} else if err == nil {
				t.Fatalf("invalid decision receipt accepted: %+v", got)
			}
		})
	}
}

func TestApprovalDecideCLIRequiresExactConfirmation(t *testing.T) {
	var calls atomic.Int32
	args := approvalDecisionArgs(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		writeApprovalTestResponse(w, approvalDecisionReceiptForTest("APPROVED", false, 2))
	}), "APPROVED")
	for i := 1; i+1 < len(args); i++ {
		if args[i] == "--confirm" {
			args[i+1] = "DECIDE APPROVED another-operation approval-123"
			break
		}
	}
	var stdout, stderr bytes.Buffer
	if err := run(args, strings.NewReader(""), &stdout, &stderr); err == nil || stdout.Len() != 0 || calls.Load() != 0 {
		t.Fatalf("wrong confirmation reached Guard: err=%v calls=%d out=%q", err, calls.Load(), stdout.String())
	}
}

func TestApprovalDecideCLIRequiresStableDecisionIdentity(t *testing.T) {
	var calls atomic.Int32
	args := approvalDecisionArgs(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		writeApprovalTestResponse(w, approvalDecisionReceiptForTest("APPROVED", false, 2))
	}), "APPROVED")
	for i := 1; i+1 < len(args); i++ {
		if args[i] == "--decision-id" {
			args[i+1] = ""
			break
		}
	}
	var stdout, stderr bytes.Buffer
	if err := run(args, strings.NewReader(""), &stdout, &stderr); err == nil || stdout.Len() != 0 || calls.Load() != 0 {
		t.Fatalf("empty decision identity reached Guard: err=%v calls=%d out=%q", err, calls.Load(), stdout.String())
	}
}

func TestApprovalDecideCLIReconcilesAmbiguousCommitWithSameIdentity(t *testing.T) {
	var calls atomic.Int32
	var mu sync.Mutex
	var bodies [][]byte
	args := approvalDecisionArgs(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		if r.Method != http.MethodPost || r.URL.Path != approvalDecidePath ||
			r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" ||
			r.TLS == nil || len(r.TLS.PeerCertificates) != 1 ||
			r.TLS.PeerCertificates[0].URIs[0].String() != testReviewerURI {
			t.Error("decision crossed reviewer transport boundary")
		}
		mu.Lock()
		bodies = append(bodies, append([]byte(nil), raw...))
		mu.Unlock()
		if calls.Add(1) == 1 {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "private commit detail", http.StatusServiceUnavailable)
			return
		}
		writeApprovalTestResponse(w, approvalDecisionReceiptForTest("APPROVED", false, 2))
	}), "APPROVED")

	var firstOut, firstErr bytes.Buffer
	err := run(args, strings.NewReader(""), &firstOut, &firstErr)
	if err == nil || !strings.Contains(err.Error(), "UNKNOWN/HOLD") ||
		strings.Contains(err.Error(), "private commit detail") || firstOut.Len() != 0 || calls.Load() != 1 {
		t.Fatalf("ambiguous commit was retried or exposed: err=%v calls=%d out=%q", err, calls.Load(), firstOut.String())
	}

	var secondOut, secondErr bytes.Buffer
	if err := run(args, strings.NewReader(""), &secondOut, &secondErr); err != nil {
		t.Fatalf("same-identity reconciliation failed: %v %s", err, secondErr.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if calls.Load() != 2 || len(bodies) != 2 || !bytes.Equal(bodies[0], bodies[1]) {
		t.Fatalf("retry changed decision identity: calls=%d bodies=%q", calls.Load(), bodies)
	}
	if string(bodies[0]) != `{"operation_id":"operation-123","approval_id":"approval-123","decision_id":"decision-123","outcome":"APPROVED","expected_revision":1}` {
		t.Fatalf("unexpected canonical decision request: %s", bodies[0])
	}
	var receipt approvalDecisionReceipt
	if err := json.Unmarshal(secondOut.Bytes(), &receipt); err != nil ||
		receipt.ApprovalID != testApprovalID || receipt.Status != "APPROVED" ||
		receipt.Revision != 2 || receipt.Revoked == nil || *receipt.Revoked {
		t.Fatalf("unexpected decision receipt: %+v %v", receipt, err)
	}
}

func TestApprovalDecideCLIFailsClosedOnConflictAndUntrustedReceipt(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"conflict", http.StatusConflict, "private conflict detail", "conflict"},
		{"unknown commit", http.StatusServiceUnavailable, "private commit detail", "UNKNOWN/HOLD"},
		{"wrong approval", http.StatusOK, strings.Replace(approvalDecisionReceiptForTest("APPROVED", false, 2), testApprovalID, "other", 1), "UNKNOWN/HOLD"},
		{"wrong revision", http.StatusOK, approvalDecisionReceiptForTest("APPROVED", false, 3), "UNKNOWN/HOLD"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := approvalDecisionArgs(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.status == http.StatusOK {
					writeApprovalTestResponse(w, tc.body)
					return
				}
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}), "APPROVED")
			var stdout, stderr bytes.Buffer
			err := run(args, strings.NewReader(""), &stdout, &stderr)
			if err == nil || !strings.Contains(err.Error(), tc.want) ||
				strings.Contains(err.Error(), "private") || stdout.Len() != 0 {
				t.Fatalf("unsafe decision response accepted: err=%v out=%q", err, stdout.String())
			}
		})
	}
}
