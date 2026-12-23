package runtimeinspect

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/avaargsh/agent-control-panel/internal/admission"
	"github.com/avaargsh/agent-control-panel/internal/runintent"
	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
)

// The explicit reference-only start is separately authorized from accepting
// the Run. Neither scope is a model, MCP or protected-effect permit.
const SREStartScope = "acp:run-intent:start"
const sreReferenceStartPath = "/internal/v2/run-intents:start-sre-reference"
const MaxSREManifestBytes = 4096

type SREOperation string

const (
	SREAdmit     SREOperation = "admit-sre"
	SREAccept    SREOperation = "accept-sre"
	SREReconcile SREOperation = "reconcile-sre"
	SREStart     SREOperation = "start-sre"
	SREStatus    SREOperation = "status-sre"
)

type SREObservation struct {
	Intent          runintent.Intent
	ExecutionID     string
	RunStatus       RunStatus
	KnownReadResult *KnownReadResult
}

var sreServiceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

type sreManifest struct {
	selector runintent.Intent
	request  admission.Request
	input    []byte
}

// The developer operator supplies a fixed, typed, read-only triage request,
// not free text, credentials, a source URL or an authorization assertion.
// Runtime validates the same typed schema independently before its start.
func parseSREManifest(raw []byte) (sreManifest, error) {
	bad := sreManifest{}
	if len(raw) == 0 || len(raw) > MaxSREManifestBytes || !utf8.Valid(raw) {
		return bad, ErrInvalidRequest
	}
	f, e := uniqueObject(raw)
	if e != nil || len(f) != 7 {
		return bad, ErrInvalidRequest
	}
	values := map[string]string{}
	for _, key := range []string{"tenant_id", "project_id", "agent_id", "release_id", "session_id", "idempotency_key"} {
		v, ok := stringField(f, key)
		if !ok {
			return bad, ErrInvalidRequest
		}
		values[key] = v
	}
	children, e := uniqueObject(f["input"])
	if e != nil || len(children) != 3 {
		return bad, ErrInvalidRequest
	}
	obj, a := stringField(children, "objective")
	service, b := stringField(children, "service")
	signal, c := stringField(children, "signal")
	if !a || !b || !c || obj != "sre_incident_triage" || !sreServiceName.MatchString(service) ||
		(signal != "latency" && signal != "errors" && signal != "saturation") {
		return bad, ErrInvalidRequest
	}
	input, e := json.Marshal(struct {
		Objective string `json:"objective"`
		Service   string `json:"service"`
		Signal    string `json:"signal"`
	}{obj, service, signal})
	if e != nil {
		return bad, ErrInvalidRequest
	}
	i := runintent.Intent{ID: "validation-only", PrincipalID: "validation-only", TenantID: values["tenant_id"], ProjectID: values["project_id"],
		AgentID: values["agent_id"], ReleaseID: values["release_id"], SessionID: values["session_id"], IdempotencyKey: values["idempotency_key"], Status: runintent.Pending, Version: 1}
	digest, e := runintent.ExecutionInputDigest(i, input)
	if e != nil {
		return bad, ErrInvalidRequest
	}
	i.RequestDigest = digest
	if i.Validate() != nil {
		return bad, ErrInvalidRequest
	}
	return sreManifest{i, admission.Request{Target: admission.Target{TenantID: i.TenantID, ProjectID: i.ProjectID, AgentID: i.AgentID, ReleaseID: i.ReleaseID, SessionID: i.SessionID}, IdempotencyKey: i.IdempotencyKey, RequestDigest: digest}, input}, nil
}
func ValidateSREManifest(raw []byte) error { _, err := parseSREManifest(raw); return err }

func WithAuthorizedSRE(ctx context.Context, repo *runpg.Repository, client *Client, auth goalAuthenticator, bearer string, manifest []byte, op SREOperation, owner string, ttl time.Duration) (SREObservation, error) {
	if repo == nil || client == nil || auth == nil || strings.TrimSpace(owner) == "" || ttl <= 0 || ttl > time.Minute {
		return SREObservation{}, ErrInvalidConfig
	}
	parsed, err := parseSREManifest(manifest)
	if err != nil {
		return SREObservation{}, err
	}
	if op == SREAdmit {
		policy, err := admission.NewCatalogPolicy(repo)
		if err != nil {
			return SREObservation{}, err
		}
		service := admission.New(repo, admission.NewBearerResolver(auth, policy, bearer))
		admitted, _, err := service.AdmitWithInput(ctx, parsed.request, parsed.input)
		if err != nil {
			return SREObservation{}, err
		}
		// A second fresh token and catalog check gates disclosure, including
		// an idempotent admission receipt returned after revocation.
		id, err := auth.Authenticate(ctx, bearer)
		if err != nil {
			return SREObservation{}, err
		}
		create := false
		for _, scope := range strings.Split(id.Scope, " ") {
			create = create || scope == admission.RunIntentCreateScope
		}
		if !create || !id.ExpiresAt.After(time.Now()) {
			return SREObservation{}, admission.ErrPolicyDenied
		}
		latest, err := repo.GetCatalogIntent(ctx, admitted.TenantID, admitted.ID, runpg.CatalogClaims{Issuer: id.Issuer, Subject: id.Subject, ClientID: id.ClientID, ExpiresAt: id.ExpiresAt})
		if err != nil {
			return SREObservation{}, err
		}
		return SREObservation{Intent: latest}, nil
	}
	g := &goalAuthorization{repo: repo, auth: auth, bearer: bearer, requireStart: op == SREStart}
	claims, err := g.claims(ctx)
	if err != nil {
		return SREObservation{}, err
	}
	switch op {
	case SREAccept, SREReconcile:
		operation := AcceptGoal
		if op == SREReconcile {
			operation = ReconcileGoal
		}
		intent, err := authorizeAndAccept(ctx, g, client, parsed.selector, claims, operation, owner, ttl)
		return SREObservation{Intent: intent}, err
	case SREStart, SREStatus:
		current, err := repo.LookupCatalogGoal(ctx, parsed.selector, claims)
		if err != nil {
			return SREObservation{}, err
		}
		g.intent = current
		current, err = g.Get(ctx, current.TenantID, current.ID)
		if err != nil || current.Status != runintent.Accepted {
			return SREObservation{}, ErrNotDispatchable
		}
		raw, err := g.GetExecutionInput(ctx, current.TenantID, current.ID)
		if err != nil || !bytes.Equal(raw, parsed.input) || runintent.VerifyExecutionInput(current, raw) != nil {
			return SREObservation{}, ErrInvalidRequest
		}
		// Re-read original scope and accepted identity immediately before
		// the remote action. This is not an atomic cross-service grant.
		confirmed, err := g.Get(ctx, current.TenantID, current.ID)
		if err != nil || confirmed != current {
			return SREObservation{}, runpg.ErrCatalogDenied
		}
		var result SREObservation
		result.Intent = current
		if op == SREStart {
			result.ExecutionID, err = client.startSREReference(ctx, current, raw)
		} else {
			reader, e := NewDevelopmentLifecycleReader(client, g)
			if e != nil {
				return SREObservation{}, e
			}
			var observed LifecycleInspection
			observed, err = reader.Read(ctx, InspectRequest{TenantID: current.TenantID, RunIntentID: current.ID, RequestDigest: current.RequestDigest})
			result.RunStatus = observed.RunStatus
			result.KnownReadResult = observed.KnownReadResult
		}
		// Actual Runtime facts remain durable, but reauthorization after
		// the operation independently gates their disclosure.
		post, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		latest, readErr := g.Get(post, current.TenantID, current.ID)
		if readErr != nil || latest != current {
			return SREObservation{}, runpg.ErrCatalogDenied
		}
		return result, err
	default:
		return SREObservation{}, ErrInvalidRequest
	}
}

func (c *Client) startSREReference(ctx context.Context, intent runintent.Intent, input []byte) (string, error) {
	body, err := buildAcceptanceBody(intent, input)
	if err != nil {
		return "", ErrInvalidRequest
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+sreReferenceStartPath, bytes.NewReader(body))
	if err != nil {
		return "", ErrInvalidRequest
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	res, err := c.client.Do(req)
	if err != nil {
		return "", ErrUnavailable
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return "", ErrRemoteDenied
	case http.StatusConflict:
		return "", ErrRemoteConflict
	default:
		return "", ErrUnavailable
	}
	if !validRuntimeJSONIdentityResponse(res) {
		return "", ErrInvalidResponse
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > maxResponseBytes || !utf8.Valid(raw) {
		return "", ErrInvalidResponse
	}
	fields, err := uniqueObject(raw)
	if err != nil || len(fields) != 8 || string(fields["status"]) != `"STARTED"` || string(fields["created"]) != "false" {
		return "", ErrInvalidResponse
	}
	execution, ok := stringField(fields, "execution_id")
	if !ok || !canonicalUUID.MatchString(execution) || execution == "00000000-0000-0000-0000-000000000000" {
		return "", ErrInvalidResponse
	}
	delete(fields, "execution_id")
	fields["status"] = json.RawMessage(`"FOUND"`)
	identity, err := json.Marshal(fields)
	if err != nil {
		return "", ErrInvalidResponse
	}
	found, err := parseInspectResponse(identity, InspectRequest{TenantID: intent.TenantID, RunIntentID: intent.ID, RequestDigest: intent.RequestDigest})
	if err != nil || found.Status != Found || found.RunID != intent.RunID || found.WorkflowID != intent.WorkflowID {
		return "", ErrInvalidResponse
	}
	return execution, nil
}
