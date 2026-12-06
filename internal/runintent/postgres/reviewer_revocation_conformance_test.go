package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// RED contract: the v15 grant row must become terminal after revocation.
// A future migration must enforce this even for direct SQL writers, not
// just through the application API. No production roles are created here.
func TestReviewerGrantRevocationConformance(t *testing.T) {
	for _, tc := range []struct {
		name, mutation string
	}{
		{"clear revocation", "UPDATE admission_reviewer_grants SET revoked_at=NULL"},
		{"rewrite revocation", "UPDATE admission_reviewer_grants SET revoked_at=revoked_at+interval '1 second'"},
		{"extend expiry", "UPDATE admission_reviewer_grants SET expires_at=expires_at+interval '1 hour'"},
		{"rewrite action", "UPDATE admission_reviewer_grants SET action_hash=repeat('b',64)"},
		{"delete history", "DELETE FROM admission_reviewer_grants"},
		{"truncate history", "TRUNCATE admission_reviewer_grants"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, pool := testRepository(t)
			ctx := context.Background()
			for _, stmt := range []string{
				"INSERT INTO admission_tenants VALUES ('review-tenant',true)",
				"INSERT INTO admission_projects VALUES ('review-tenant','project-1',true,'policy-1')",
				"INSERT INTO admission_principals VALUES ('review-tenant','https://identity.example','alice','principal-1','reviewer-1',true)",
				"INSERT INTO admission_memberships VALUES ('review-tenant','project-1','principal-1','client-1','RUNNER',true)",
				"INSERT INTO admission_reviewer_grants VALUES ('review-tenant','project-1','principal-1','client-1','11111111-1111-4111-8111-111111111111',repeat('a',64),'approval.decide','policy-1',clock_timestamp()+interval '5 minutes',NULL)",
				"UPDATE admission_reviewer_grants SET revoked_at=clock_timestamp()",
			} {
				if _, err := pool.Exec(ctx, stmt); err != nil {
					t.Fatalf("seed and revoke grant: %v", err)
				}
			}
			_, err := pool.Exec(ctx, tc.mutation)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
				t.Fatalf("terminal grant mutation was not rejected by database invariant: %v", err)
			}
		})
	}
}
