package runtimeinspect

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/avaargsh/agent-control-panel/internal/runintent"
)

const lifecycleInspectPath = "/internal/v2/run-intents:inspect-lifecycle"

type RunStatus string

type LifecycleInspection struct {
	Inspection
	RunStatus       RunStatus
	KnownReadResult *KnownReadResult
}

// DevelopmentLifecycleReader is an opt-in, read-only adapter. It is not a
// user authorization check or a scheduler. A trusted caller must establish
// current authorization before Read; it is not wired into public routes.
type DevelopmentLifecycleReader struct {
	client *Client
	store  executionInputStore
}

func NewDevelopmentLifecycleReader(client *Client, store executionInputStore) (*DevelopmentLifecycleReader, error) {
	if client == nil || client.client == nil || client.base == "" || store == nil {
		return nil, ErrInvalidConfig
	}
	return &DevelopmentLifecycleReader{client: client, store: store}, nil
}

func (r *DevelopmentLifecycleReader) Read(ctx context.Context, scope InspectRequest) (LifecycleInspection, error) {
	if r == nil || r.client == nil || r.store == nil {
		return LifecycleInspection{}, ErrInvalidConfig
	}
	if err := scope.Validate(); err != nil {
		return LifecycleInspection{}, err
	}
	intent, err := r.store.Get(ctx, scope.TenantID, scope.RunIntentID)
	if err != nil {
		return LifecycleInspection{}, err
	}
	if intent.Validate() != nil || intent.Status != runintent.Accepted ||
		intent.TenantID != scope.TenantID || intent.ID != scope.RunIntentID || intent.RequestDigest != scope.RequestDigest ||
		!canonicalUUID.MatchString(intent.RunID) || intent.RunID == "00000000-0000-0000-0000-000000000000" {
		return LifecycleInspection{}, ErrInvalidRequest
	}
	input, err := r.store.GetExecutionInput(ctx, intent.TenantID, intent.ID)
	if err != nil {
		return LifecycleInspection{}, err
	}
	body, err := buildAcceptanceBody(intent, input)
	if err != nil {
		return LifecycleInspection{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.client.base+lifecycleInspectPath, bytes.NewReader(body))
	if err != nil {
		return LifecycleInspection{}, ErrInvalidRequest
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	res, err := r.client.client.Do(req)
	if err != nil {
		return LifecycleInspection{}, ErrUnavailable
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return LifecycleInspection{}, ErrRemoteDenied
	case http.StatusConflict:
		return LifecycleInspection{}, ErrRemoteConflict
	default:
		return LifecycleInspection{}, ErrUnavailable
	}
	if !validRuntimeJSONIdentityResponse(res) {
		return LifecycleInspection{}, ErrInvalidResponse
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > maxResponseBytes || !utf8.Valid(raw) {
		return LifecycleInspection{}, ErrInvalidResponse
	}
	fields, err := uniqueObject(raw)
	if err != nil {
		return LifecycleInspection{}, ErrInvalidResponse
	}
	if len(fields) == 1 && string(fields["status"]) == `"ABSENT_UNCERTAIN"` {
		// An accepted local Run with no remote observation is indeterminate;
		// never use it to change the intent or issue another StartRun.
		return LifecycleInspection{}, ErrUnavailable
	}
	status, ok := stringField(fields, "run_status")
	if !ok || (len(fields) != 8 && len(fields) != 9) || string(fields["created"]) != "false" {
		return LifecycleInspection{}, ErrInvalidResponse
	}
	switch status {
	case "QUEUED", "RUNNING", "SUCCEEDED", "FAILED", "CANCELLED":
	default:
		return LifecycleInspection{}, ErrInvalidResponse
	}
	var result *KnownReadResult
	if data, exists := fields["known_read_result"]; exists {
		if status != "SUCCEEDED" || len(fields) != 9 {
			return LifecycleInspection{}, ErrInvalidResponse
		}
		var e error
		result, e = parseKnownReadResult(data)
		if e != nil {
			return LifecycleInspection{}, e
		}
		delete(fields, "known_read_result")
	} else if len(fields) != 8 {
		return LifecycleInspection{}, ErrInvalidResponse
	}
	delete(fields, "run_status")
	identity, err := json.Marshal(fields)
	if err != nil {
		return LifecycleInspection{}, ErrInvalidResponse
	}
	found, err := parseInspectResponse(identity, scope)
	if err != nil || found.Status != Found || found.RunID != intent.RunID || found.WorkflowID != intent.WorkflowID {
		return LifecycleInspection{}, ErrInvalidResponse
	}
	return LifecycleInspection{Inspection: found, RunStatus: RunStatus(status), KnownReadResult: result}, nil
}

type KnownReadResult struct {
	OperationID    string    `json:"operation_id"`
	AttemptID      string    `json:"attempt_id"`
	EvidenceDigest string    `json:"evidence_digest"`
	Value          string    `json:"value"`
	ObservedAt     time.Time `json:"observed_at"`
}

var knownReadDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

func parseKnownReadResult(raw []byte) (*KnownReadResult, error) {
	fields, e := uniqueObject(raw)
	if e != nil || len(fields) != 5 {
		return nil, ErrInvalidResponse
	}
	for _, k := range []string{"operation_id", "attempt_id", "evidence_digest", "value", "observed_at"} {
		if _, ok := stringField(fields, k); !ok {
			return nil, ErrInvalidResponse
		}
	}
	var r KnownReadResult
	if json.Unmarshal(raw, &r) != nil || !canonicalUUID.MatchString(r.OperationID) || !canonicalUUID.MatchString(r.AttemptID) || r.OperationID == "00000000-0000-0000-0000-000000000000" || r.AttemptID == "00000000-0000-0000-0000-000000000000" || !knownReadDigest.MatchString(r.EvidenceDigest) || r.ObservedAt.IsZero() {
		return nil, ErrInvalidResponse
	}
	value, e := strconv.ParseFloat(r.Value, 64)
	if e != nil || math.IsNaN(value) || math.IsInf(value, 0) || value < 0 || strconv.FormatFloat(value, 'g', -1, 64) != r.Value {
		return nil, ErrInvalidResponse
	}
	return &r, nil
}
