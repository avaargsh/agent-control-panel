package runtimeinspect

import (
	"context"
	"strings"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/admission"
	"github.com/avaargsh/agent-control-panel/internal/issuegoal"
	"github.com/avaargsh/agent-control-panel/internal/runintent"
	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
)

// The new scope is deliberately separate from submission/status. A token
// that can create a PENDING RunIntent is not automatically entitled to ask
// Runtime to accept it. This is a bounded development acceptance contract,
// never a protected-effect or model egress permission.
const GoalDispatchScope = "acp:run-intent:dispatch"

type goalAuthenticator interface {
	Authenticate(context.Context, string) (admission.Identity, error)
}

type goalOperation string

const (
	AcceptGoal    goalOperation = "accept"
	ReconcileGoal goalOperation = "reconcile"
)

type catalogGoalStore interface {
	reconcileStore
	LookupCatalogGoal(context.Context, runintent.Intent, runpg.CatalogClaims) (runintent.Intent, error)
	GetCatalogIntent(context.Context, string, string, runpg.CatalogClaims) (runintent.Intent, error)
	GetActiveCatalogClaim(context.Context, string, string, runpg.CatalogClaims) (runintent.Intent, error)
	CompareAndSwapCatalogClaim(context.Context, string, string, uint64, runintent.Intent, runpg.Event, runpg.CatalogClaims) (runintent.Intent, error)
}

// goalAuthorization is per invocation. The bearer stays between the local
// operator and the trusted issuer; it is never sent to Runtime, stored in the
// journal, or included in a diagnostic.
type goalAuthorization struct {
	repo         catalogGoalStore
	auth         goalAuthenticator
	bearer       string
	intent       runintent.Intent
	owned        bool
	requireStart bool
}

func (g *goalAuthorization) claims(ctx context.Context) (runpg.CatalogClaims, error) {
	id, err := g.auth.Authenticate(ctx, g.bearer)
	if err != nil {
		return runpg.CatalogClaims{}, err
	}
	if !id.ExpiresAt.After(time.Now()) {
		return runpg.CatalogClaims{}, admission.ErrUnauthenticated
	}
	create, dispatch, start := false, false, false
	for _, scope := range strings.Split(id.Scope, " ") {
		create = create || scope == admission.RunIntentCreateScope
		dispatch = dispatch || scope == GoalDispatchScope
		start = start || scope == SREStartScope
	}
	if !create || !dispatch || (g.requireStart && !start) || id.ClientID == "" {
		return runpg.CatalogClaims{}, admission.ErrPolicyDenied
	}
	return runpg.CatalogClaims{
		Issuer: id.Issuer, Subject: id.Subject, ClientID: id.ClientID, ExpiresAt: id.ExpiresAt,
	}, nil
}

func (g *goalAuthorization) Get(ctx context.Context, tenant, id string) (runintent.Intent, error) {
	if tenant != g.intent.TenantID || id != g.intent.ID {
		return runintent.Intent{}, runpg.ErrCatalogDenied
	}
	claims, err := g.claims(ctx)
	if err != nil {
		return runintent.Intent{}, err
	}
	current, err := g.repo.GetCatalogIntent(ctx, tenant, id, claims)
	if err != nil {
		return runintent.Intent{}, err
	}
	if !g.sameIdentity(current) {
		return runintent.Intent{}, runpg.ErrCatalogDenied
	}
	return current, nil
}

func (g *goalAuthorization) sameIdentity(current runintent.Intent) bool {
	i := g.intent
	return current.ID == i.ID && current.TenantID == i.TenantID && current.ProjectID == i.ProjectID &&
		current.AgentID == i.AgentID && current.ReleaseID == i.ReleaseID && current.SessionID == i.SessionID &&
		current.PrincipalID == i.PrincipalID && current.PrincipalSnapshot == i.PrincipalSnapshot &&
		current.RequestDigest == i.RequestDigest && current.IdempotencyKey == i.IdempotencyKey
}

func (g *goalAuthorization) GetExecutionInput(ctx context.Context, tenant, id string) ([]byte, error) {
	if tenant != g.intent.TenantID || id != g.intent.ID {
		return nil, runpg.ErrCatalogDenied
	}
	return g.repo.GetExecutionInput(ctx, tenant, id)
}

func (g *goalAuthorization) CompareAndSwap(ctx context.Context, tenant, id string, version uint64, next runintent.Intent, event runpg.Event) (runintent.Intent, error) {
	if tenant != g.intent.TenantID || id != g.intent.ID {
		return runintent.Intent{}, runpg.ErrCatalogDenied
	}
	if g.owned {
		// Once we committed a claim, finalize the actual/ambiguous outcome
		// even if the user was revoked mid-flight. The existing lease and
		// immutable transition CAS still apply; finalization is not a new
		// authorization.
		return g.repo.CompareAndSwap(ctx, tenant, id, version, next, event)
	}
	claims, err := g.claims(ctx)
	if err != nil {
		return runintent.Intent{}, err
	}
	stored, err := g.repo.CompareAndSwapCatalogClaim(ctx, tenant, id, version, next, event, claims)
	if err == nil && (stored.Status == runintent.Dispatching || stored.Status == runintent.Reconciling) {
		g.owned = true
	}
	return stored, err
}

func (g *goalAuthorization) verifyClaim(ctx context.Context, claimed runintent.Intent) error {
	if !g.owned {
		return ErrInvalidRequest
	}
	if !g.sameIdentity(claimed) {
		return runpg.ErrCatalogDenied
	}
	claims, err := g.claims(ctx)
	if err != nil {
		return err
	}
	current, err := g.repo.GetActiveCatalogClaim(ctx, claimed.TenantID, claimed.ID, claims)
	if err != nil {
		return err
	}
	if !claimed.LeaseExpiresAt.Equal(current.LeaseExpiresAt) {
		return ErrNotDispatchable
	}
	claimed.LeaseExpiresAt = current.LeaseExpiresAt
	if claimed != current || !current.LeaseExpiresAt.After(time.Now()) {
		return ErrNotDispatchable
	}
	return nil
}

type authorizedAcceptor struct {
	authorization *goalAuthorization
	delegate      dispatchAcceptor
}

func (a authorizedAcceptor) Accept(ctx context.Context, claimed runintent.Intent) (runintent.DispatchOutcome, error) {
	// Reauthenticate and re-read current authorization after committing the
	// claim, immediately before the outbound acceptance. A later revocation
	// can race the remote request; neither check is an execution permit.
	if err := a.authorization.verifyClaim(ctx, claimed); err != nil {
		return runintent.DispatchOutcome{}, err
	}
	return a.delegate.Accept(ctx, claimed)
}

type authorizedInspector struct {
	authorization *goalAuthorization
	delegate      boundInspector
}

func (a authorizedInspector) Inspect(context.Context, InspectRequest) (Inspection, error) {
	// New catalog-bound goals never reconcile through the weaker legacy v1.
	return Inspection{}, ErrInvalidRequest
}

func (a authorizedInspector) InspectBound(ctx context.Context, claimed runintent.Intent, input []byte) (Inspection, error) {
	if err := a.authorization.verifyClaim(ctx, claimed); err != nil {
		return Inspection{}, err
	}
	return a.delegate.InspectBound(ctx, claimed, input)
}

// WithAuthorizedGoal performs one explicit local-development acceptance or
// reconciliation of an existing admitted Goal. It cannot create a Goal,
// start a Temporal Worker, execute a model/tool or mint a Runtime identity.
// The caller must configure a trusted Runtime mTLS workload client. Default
// Goal HTTP admission remains non-dispatch and its DB role remains unmodified.
func WithAuthorizedGoal(ctx context.Context, repo *runpg.Repository, client *Client, auth goalAuthenticator, bearer string, prepared []byte, operation goalOperation, owner string, ttl time.Duration) (runintent.Intent, error) {
	if repo == nil || client == nil || auth == nil || strings.TrimSpace(owner) == "" || ttl <= 0 || ttl > time.Minute {
		return runintent.Intent{}, ErrInvalidConfig
	}
	if operation != AcceptGoal && operation != ReconcileGoal {
		return runintent.Intent{}, ErrInvalidRequest
	}
	proposal, _, _, err := issuegoal.DecodePrepared(prepared)
	if err != nil {
		return runintent.Intent{}, ErrInvalidRequest
	}
	g := &goalAuthorization{repo: repo, auth: auth, bearer: bearer}
	claims, err := g.claims(ctx)
	if err != nil {
		return runintent.Intent{}, err
	}
	selector := runintent.Intent{
		ID: "validation-only", PrincipalID: "validation-only",
		TenantID: proposal.Target.TenantID, ProjectID: proposal.Target.ProjectID,
		AgentID: proposal.Target.AgentID, ReleaseID: proposal.Target.ReleaseID,
		SessionID: proposal.Target.SessionID, IdempotencyKey: proposal.IdempotencyKey,
		RequestDigest: proposal.RequestDigest, Status: runintent.Pending, Version: 1,
	}
	return authorizeAndAccept(ctx, g, client, selector, claims, operation, owner, ttl)
}

func authorizeAndAccept(ctx context.Context, g *goalAuthorization, client *Client, selector runintent.Intent, claims runpg.CatalogClaims, operation goalOperation, owner string, ttl time.Duration) (runintent.Intent, error) {
	intent, err := g.repo.LookupCatalogGoal(ctx, selector, claims)
	if err != nil {
		return runintent.Intent{}, err
	}
	g.intent = intent
	switch operation {
	case AcceptGoal:
		acceptor, initErr := NewDevelopmentAcceptor(client, g.repo)
		if initErr != nil {
			return runintent.Intent{}, initErr
		}
		_, err = DispatchOnce(ctx, g, authorizedAcceptor{g, acceptor}, intent.TenantID, intent.ID, owner, ttl)
	case ReconcileGoal:
		_, err = ReconcileOnce(ctx, g, authorizedInspector{g, client}, intent.TenantID, intent.ID, owner, ttl)
	}
	// Recovery finalization and caller disclosure have different authority.
	// If the issuer/token was revoked, do not return even a correct receipt.
	// Use a bounded fresh context so cancellation after a committed outcome
	// doesn't prevent an authorized user from observing that outcome.
	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	current, readErr := g.Get(readCtx, intent.TenantID, intent.ID)
	if readErr != nil {
		return runintent.Intent{}, readErr
	}
	return current, err
}
