package admission

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestReviewerIssuerTransactionPreflight(t *testing.T) {
	dsn := os.Getenv("PGTEST_DSN")
	if dsn == "" {
		t.Skip("PGTEST_DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(context.Background())
	schema := fmt.Sprintf("test_reviewer_tx_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := runpg.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	for _, tenant := range []string{"tenant-a", "tenant-b"} {
		for _, stmt := range []string{
			"INSERT INTO admission_tenants VALUES ($1,true)",
			"INSERT INTO admission_projects VALUES ($1,'project-a',true,'policy-1')",
			"INSERT INTO admission_principals VALUES ($1,'https://identity.example','issuer-subject','issuer-a','issuer',true),($1,'https://identity.example','reviewer-subject','reviewer-a','reviewer',true)",
			"INSERT INTO admission_memberships VALUES ($1,'project-a','issuer-a','issuer-client','RUNNER',true),($1,'project-a','reviewer-a','review-client','VIEWER',true)",
		} {
			if _, err := pool.Exec(ctx, stmt, tenant); err != nil {
				t.Fatal(err)
			}
		}
	}
	now := time.Now().UTC()
	q := ReviewerGrantIntent{
		TenantID: "tenant-a", ProjectID: "project-a", PrincipalID: "reviewer-a",
		ClientID: "review-client", OperationID: "11111111-1111-4111-8111-111111111111",
		ActionHash: strings.Repeat("a", 64), Permission: "approval.decide",
		PolicyRevision: "policy-1", Command: "issue", ExpiresAt: now.Add(5 * time.Minute),
	}
	id := Identity{Issuer: "https://identity.example", Subject: "issuer-subject", ClientID: "issuer-client", Scope: ReviewerGrantManageScope, ExpiresAt: now.Add(10 * time.Minute)}
	a := &issuerAuthFixture{id: id}
	m := &issuerMembershipFixture{err: runpg.ErrCatalogUnavailable}
	p, err := NewReviewerIssuerPolicy(a, m, now.Add(20*time.Minute), []ReviewerIssuerEntry{{
		Issuer: id.Issuer, Subject: id.Subject, ClientID: id.ClientID, PrincipalID: "issuer-a", Intent: q,
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, mutate string
		actionErr    error
		want         error
	}{
		{"exact", "", nil, nil},
		{"issuer disabled", "UPDATE admission_principals SET enabled=false WHERE tenant_id='tenant-a' AND principal_id='issuer-a'", nil, ErrPolicyDenied},
		{"recipient disabled", "UPDATE admission_memberships SET enabled=false WHERE tenant_id='tenant-a' AND principal_id='reviewer-a'", nil, ErrPolicyDenied},
		{"recipient client missing", "DELETE FROM admission_memberships WHERE tenant_id='tenant-a' AND principal_id='reviewer-a'", nil, ErrPolicyDenied},
		{"policy revision changed", "UPDATE admission_projects SET policy_revision='policy-2' WHERE tenant_id='tenant-a'", nil, ErrPolicyDenied},
		{"action not authoritative", "", ErrPolicyDenied, ErrPolicyDenied},
		{"action unavailable", "", ErrPolicyUnavailable, ErrPolicyUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			if tc.mutate != "" {
				if _, err := tx.Exec(ctx, tc.mutate); err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			check := func(_ context.Context, actual pgx.Tx, got ReviewerGrantIntent) error {
				calls++
				if actual != tx || got != q {
					t.Fatal("action check lost exact transaction or intent")
				}
				return tc.actionErr
			}
			err = p.PreflightInTransaction(ctx, tx, schema, "token", q, check)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v want %v", err, tc.want)
			}
			if (tc.mutate != "" && calls != 0) || (tc.mutate == "" && calls != 1) {
				t.Fatalf("unexpected action checks: %d", calls)
			}
		})
	}
	t.Run("authenticated_evidence", func(t *testing.T) {
		const requestID = "99999999-9999-4999-8999-999999999999"
		for _, name := range []string{"exact", "wrong_request", "wrong_challenge", "wrong_issuer", "wrong_action", "expired", "bad_digest", "authority_error"} {
			t.Run(name, func(t *testing.T) {
				tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback(context.Background())
				calls := 0
				proof, err := p.PreflightEvidenceInTransaction(ctx, tx, schema, "token", requestID, q, func(_ context.Context, actual pgx.Tx, req ReviewerActionEvidenceRequest) (ReviewerActionEvidenceReceipt, error) {
					calls++
					if actual != tx || req.Intent != q || req.RequestID != requestID || req.IssuerPrincipal != "issuer-a" || len(req.Challenge) != 32 {
						t.Fatal("trusted action request lost exact authenticated binding")
					}
					r := ReviewerActionEvidenceReceipt{Request: req, SourceDigest: strings.Repeat("b", 64), ExpiresAt: time.Now().UTC().Add(time.Minute)}
					switch name {
					case "wrong_request":
						r.Request.RequestID = "11111111-1111-4111-8111-111111111111"
					case "wrong_challenge":
						r.Request.Challenge = strings.Repeat("c", 32)
					case "wrong_issuer":
						r.Request.IssuerPrincipal = "forged"
					case "wrong_action":
						r.Request.Intent.ActionHash = strings.Repeat("c", 64)
					case "expired":
						r.ExpiresAt = time.Now().Add(-time.Second)
					case "bad_digest":
						r.SourceDigest = "unverified"
					case "authority_error":
						return ReviewerActionEvidenceReceipt{}, ErrPolicyUnavailable
					}
					return r, nil
				})
				if name == "exact" {
					if err != nil || proof == nil {
						t.Fatalf("exact evidence rejected: %v", err)
					}
					issuer, digest := proof.AuditBinding()
					if issuer != "issuer-a" || !reviewerActionHash.MatchString(digest) {
						t.Fatal("authenticated audit binding missing")
					}
				} else if err == nil || proof != nil {
					t.Fatal("invalid action evidence escaped preflight")
				}
				if calls != 1 {
					t.Fatalf("unexpected authority calls: %d", calls)
				}
			})
		}
	})
	t.Run("short_oauth_token_caps_guard_evidence", func(t *testing.T) {
		original := a.id
		a.id.ExpiresAt = time.Now().UTC().Truncate(time.Microsecond).Add(20 * time.Second)
		defer func() { a.id = original }()
		tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(context.Background())
		requestID := "88888888-8888-4888-8888-888888888888"
		proof, err := p.PreflightEvidenceInTransaction(ctx, tx, schema, "token", requestID, q, func(_ context.Context, _ pgx.Tx, req ReviewerActionEvidenceRequest) (ReviewerActionEvidenceReceipt, error) {
			return ReviewerActionEvidenceReceipt{Request: req, SourceDigest: strings.Repeat("b", 64), ExpiresAt: time.Now().UTC().Add(45 * time.Second)}, nil
		})
		if err != nil || proof == nil {
			t.Fatalf("short OAuth token with bounded Guard evidence rejected: %v", err)
		}
		if !proof.expiresAt.Equal(a.id.ExpiresAt) {
			t.Fatalf("proof outlives shorter issuer token: got %v want %v", proof.expiresAt, a.id.ExpiresAt)
		}
		if _, err := proof.BindAuditInTransaction(ctx, tx, schema, requestID, q); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("stable_request_and_attempt_evidence", func(t *testing.T) {
		const requestID = "abababab-abab-4bab-8bab-abababababab"
		authority := func(_ context.Context, _ pgx.Tx, req ReviewerActionEvidenceRequest) (ReviewerActionEvidenceReceipt, error) {
			return ReviewerActionEvidenceReceipt{Request: req, SourceDigest: strings.Repeat("b", 64), ExpiresAt: time.Now().UTC().Add(time.Minute)}, nil
		}
		var previousRequest, previousEvidence string
		for i := 0; i < 2; i++ {
			tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
			if err != nil {
				t.Fatal(err)
			}
			proof, err := p.PreflightEvidenceInTransaction(ctx, tx, schema, "token", requestID, q, authority)
			if err != nil {
				_ = tx.Rollback(context.Background())
				t.Fatal(err)
			}
			binding, err := proof.BindAuditInTransaction(ctx, tx, schema, requestID, q)
			if err != nil || binding.IssuerPrincipal != "issuer-a" ||
				!reviewerActionHash.MatchString(binding.RequestDigest) || !reviewerActionHash.MatchString(binding.AuthorityDigest) {
				_ = tx.Rollback(context.Background())
				t.Fatalf("exact audit binding: %+v %v", binding, err)
			}
			if i > 0 && (binding.RequestDigest != previousRequest || binding.AuthorityDigest == previousEvidence) {
				_ = tx.Rollback(context.Background())
				t.Fatal("stable request identity and fresh attempt evidence not separated")
			}
			previousRequest, previousEvidence = binding.RequestDigest, binding.AuthorityDigest
			changed := q
			changed.ActionHash = strings.Repeat("c", 64)
			if _, err := proof.BindAuditInTransaction(ctx, tx, schema, requestID, changed); err == nil {
				t.Error("different intent accepted")
			}
			if _, err := proof.BindAuditInTransaction(ctx, tx, schema, "99999999-9999-4999-8999-999999999999", q); err == nil {
				t.Error("different request accepted")
			}
			if _, err := proof.BindAuditInTransaction(ctx, tx, "other_schema", requestID, q); err == nil {
				t.Error("different schema accepted")
			}
			other, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
			if err != nil {
				_ = tx.Rollback(context.Background())
				t.Fatal(err)
			}
			if _, err := proof.BindAuditInTransaction(ctx, other, schema, requestID, q); err == nil {
				t.Error("different transaction accepted")
			}
			_ = other.Rollback(context.Background())
			_ = tx.Rollback(context.Background())
			if _, err := proof.BindAuditInTransaction(ctx, tx, schema, requestID, q); err == nil {
				t.Error("closed transaction accepted")
			}
		}
	})
	// A SERIALIZABLE snapshot is not a real-time authorization fence.
	// Establish it before an independent connection commits revocation.
	// The future writer must reject this stale snapshot before Action
	// authorization, rather than merely serializing the grant before revoke.
	for _, probe := range []struct {
		name, mutate, restore string
	}{
		{"issuer", "UPDATE admission_principals SET enabled=false WHERE tenant_id='tenant-a' AND principal_id='issuer-a'", "UPDATE admission_principals SET enabled=true WHERE tenant_id='tenant-a' AND principal_id='issuer-a'"},
		{"recipient", "UPDATE admission_memberships SET enabled=false WHERE tenant_id='tenant-a' AND principal_id='reviewer-a'", "UPDATE admission_memberships SET enabled=true WHERE tenant_id='tenant-a' AND principal_id='reviewer-a'"},
		{"project", "UPDATE admission_projects SET policy_revision='policy-2' WHERE tenant_id='tenant-a'", "UPDATE admission_projects SET policy_revision='policy-1' WHERE tenant_id='tenant-a'"},
		{"tenant", "UPDATE admission_tenants SET enabled=false WHERE tenant_id='tenant-a'", "UPDATE admission_tenants SET enabled=true WHERE tenant_id='tenant-a'"},
	} {
		t.Run("committed_revocation_"+probe.name, func(t *testing.T) {
			tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			var snapshot string
			if err := tx.QueryRow(ctx, "SELECT pg_catalog.pg_current_snapshot()::text").Scan(&snapshot); err != nil || snapshot == "" {
				t.Fatalf("establish original snapshot: %v", err)
			}
			// Independent, autocommitted owner connection in the same schema.
			tag, err := pool.Exec(ctx, probe.mutate)
			if err != nil || tag.RowsAffected() != 1 {
				t.Fatalf("commit independent catalog mutation: %v", err)
			}
			defer func() {
				_ = tx.Rollback(context.Background())
				if _, err := pool.Exec(ctx, probe.restore); err != nil {
					t.Errorf("restore independent mutation: %v", err)
				}
			}()
			calls := 0
			err = p.PreflightInTransaction(ctx, tx, schema, "token", q, func(context.Context, pgx.Tx, ReviewerGrantIntent) error {
				calls++
				return nil
			})
			if (!errors.Is(err, ErrPolicyDenied) && !errors.Is(err, ErrPolicyUnavailable)) || calls != 0 {
				t.Fatalf("stale authorization crossed committed revocation: err=%v action_calls=%d", err, calls)
			}
		})
	}
	t.Run("catalog_change_waits_for_preflight_transaction", func(t *testing.T) {
		tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(context.Background())
		if err := p.PreflightInTransaction(ctx, tx, schema, "token", q, func(context.Context, pgx.Tx, ReviewerGrantIntent) error { return nil }); err != nil {
			t.Fatal(err)
		}
		other, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer other.Rollback(context.Background())
		if _, err := other.Exec(ctx, "SET LOCAL lock_timeout='200ms'"); err != nil {
			t.Fatal(err)
		}
		_, err = other.Exec(ctx, "UPDATE admission_memberships SET enabled=false WHERE tenant_id='tenant-a' AND principal_id='reviewer-a'")
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
			t.Fatalf("recipient mutation did not encounter held row lock: %v", err)
		}
		if err := other.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		tag, err := pool.Exec(ctx, "UPDATE admission_memberships SET enabled=false WHERE tenant_id='tenant-a' AND principal_id='reviewer-a'")
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("mutation after release failed: %v", err)
		}
		if _, err := pool.Exec(ctx, "UPDATE admission_memberships SET enabled=true WHERE tenant_id='tenant-a' AND principal_id='reviewer-a'"); err != nil {
			t.Fatal(err)
		}
	})
	if m.calls != 0 {
		t.Fatal("transaction preflight fell back to pool membership")
	}
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if err := p.PreflightInTransaction(ctx, tx, schema, "token", q, func(context.Context, pgx.Tx, ReviewerGrantIntent) error { return nil }); !errors.Is(err, ErrPolicyUnavailable) {
		t.Fatalf("non-serializable preflight accepted: %v", err)
	}
}
