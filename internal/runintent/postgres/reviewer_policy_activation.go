package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
)

func reviewerBindingDigest(schema string, bindings []ReviewerTenantPolicyBinding) (string, error) {
	ordered := append([]ReviewerTenantPolicyBinding(nil), bindings...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Login < ordered[j].Login })
	raw, err := json.Marshal(struct {
		Schema   string
		Bindings []ReviewerTenantPolicyBinding
	}{schema, ordered})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(append([]byte("acp-reviewer-policy-v17\x00"), raw...))), nil
}

// ensureReviewerPolicyActivation is called only after the existing v1-v16
// checksum, structure and terminal-trigger checks. Both the policies and
// their activation marker must commit in the migration runner transaction.
func ensureReviewerPolicyActivation(ctx context.Context, tx pgx.Tx, applied bool, source []byte, checksum, schema string, bindings []ReviewerTenantPolicyBinding, catalogLockApplied bool) error {
	if !applied {
		var clean bool
		if err := tx.QueryRow(ctx, `
			SELECT to_regclass('reviewer_tenant_policy_activation') IS NULL
			  AND NOT EXISTS (
			    SELECT 1 FROM pg_catalog.pg_class c
			    JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
			    WHERE n.nspname=current_schema()
			      AND c.relname IN ('admission_tenants','admission_projects','admission_principals','admission_memberships','admission_reviewer_grants')
			      AND (c.relrowsecurity OR c.relforcerowsecurity OR EXISTS (SELECT 1 FROM pg_catalog.pg_policy p WHERE p.polrelid=c.oid))
			  )
		`).Scan(&clean); err != nil {
			return fmt.Errorf("%w: inspect unversioned reviewer tenant policy: %v", ErrSchemaDrift, err)
		}
		if !clean {
			// Native Goal preview already installs its own restricted v16
			// catalog profile. Only ordinary v16 replay may recognize that
			// exact profile; v17 activation must still reject it.
			if len(bindings) != 0 || verifyLegacyGoalCatalogPolicies(ctx, tx) != nil {
				return fmt.Errorf("%w: unversioned reviewer tenant policy", ErrSchemaDrift)
			}
		}
		if len(bindings) == 0 {
			return nil
		}
	}
	digest, err := reviewerBindingDigest(schema, bindings)
	if err != nil {
		return err
	}
	sql := strings.TrimSpace(string(source))
	if !strings.HasPrefix(sql, "BEGIN;") || !strings.HasSuffix(sql, "COMMIT;") {
		return ErrSchemaDrift
	}
	sql = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(sql, "BEGIN;"), "COMMIT;"))
	if !applied {
		if err := InstallReviewerTenantPolicyCandidate(ctx, tx, schema, bindings); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, sql, pgx.QueryExecModeSimpleProtocol); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO reviewer_tenant_policy_activation(singleton,binding_sha256) VALUES(true,$1)", digest); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO schema_migrations(version,name,checksum) VALUES($1,$2,$3)", reviewerPolicyMigrationVersion, reviewerPolicyMigrationName, checksum); err != nil {
			return err
		}
	}
	if err := verifyReviewerActivationMarker(ctx, tx, sql, "reviewer_tenant_policy_activation", digest); err != nil {
		return err
	}
	if catalogLockApplied {
		if err := VerifyReviewerCatalogLockCandidate(ctx, tx, schema, bindings); err != nil {
			return fmt.Errorf("%w: %v", ErrSchemaDrift, err)
		}
		return nil
	}
	if err := VerifyReviewerTenantPolicyCandidate(ctx, tx, schema, bindings); err != nil {
		return fmt.Errorf("%w: %v", ErrSchemaDrift, err)
	}
	return nil
}

// Both activation markers are owner-only, exact structural and digest receipts.
// relation is a fixed internal migration constant, never request input.
func verifyReviewerActivationMarker(ctx context.Context, tx pgx.Tx, sql, relation, digest string) error {
	expected := strings.ReplaceAll(sql, relation, "acp_expected_"+relation)
	expected = strings.ReplaceAll(expected, "CREATE TABLE ", "CREATE TEMP TABLE ")
	expected = strings.ReplaceAll(expected, "\n);", "\n) ON COMMIT DROP;")
	if _, err := tx.Exec(ctx, expected, pgx.QueryExecModeSimpleProtocol); err != nil {
		return err
	}
	if err := verifyAdmissionRelation(ctx, tx, relation, "pg_temp.acp_expected_"+relation); err != nil {
		return err
	}
	var safe bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (
		  SELECT 1 FROM pg_catalog.pg_class c
		  JOIN pg_catalog.pg_class m ON m.oid=to_regclass('schema_migrations')
		  WHERE c.oid=to_regclass($1)
		    AND c.relowner=m.relowner AND c.relnamespace=m.relnamespace
		    AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
		    AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_policy p WHERE p.polrelid=c.oid)
		    AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t WHERE t.tgrelid=c.oid)
		    AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_rewrite r WHERE r.ev_class=c.oid)
		    AND NOT EXISTS (
		      SELECT 1 FROM pg_catalog.aclexplode(coalesce(c.relacl,pg_catalog.acldefault('r',c.relowner))) a
		      WHERE a.grantee<>c.relowner
		    )
		    AND NOT EXISTS (
		      SELECT 1 FROM pg_catalog.pg_attribute ca
		      CROSS JOIN LATERAL pg_catalog.aclexplode(CASE WHEN pg_catalog.array_ndims(ca.attacl)=1 THEN ca.attacl ELSE NULL::pg_catalog.aclitem[] END) a
		      WHERE ca.attrelid=c.oid AND ca.attnum>0 AND NOT ca.attisdropped AND a.grantee<>c.relowner
		    )
		)
	`, relation).Scan(&safe); err != nil || !safe {
		return fmt.Errorf("%w: reviewer policy activation marker drift: %v", ErrSchemaDrift, err)
	}
	var stored string
	if err := tx.QueryRow(ctx, "SELECT binding_sha256 FROM "+pgx.Identifier{relation}.Sanitize()+" WHERE singleton").Scan(&stored); err != nil || stored != digest {
		return fmt.Errorf("%w: reviewer tenant binding digest mismatch: %v", ErrSchemaDrift, err)
	}
	return nil
}
