package postgres

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

func ensureReviewerAuditWriterActivation(ctx context.Context, tx pgx.Tx, applied, requested bool, source []byte, checksum, schema string, bindings []ReviewerTenantPolicyBinding) error {
	const relation = "reviewer_audit_writer_activation"
	if !applied {
		var absent bool
		if err := tx.QueryRow(ctx, "SELECT pg_catalog.to_regclass($1) IS NULL", relation).Scan(&absent); err != nil || !absent {
			return fmt.Errorf("%w: unversioned audit Writer marker: %v", ErrSchemaDrift, err)
		}
		if !requested {
			return nil
		}
	}
	if !requested {
		return ErrSchemaDrift
	}
	baseDigest, err := reviewerBindingDigest(schema, bindings)
	if err != nil {
		return err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte("acp-reviewer-audit-writer-v20\x00"+baseDigest)))
	sql := strings.TrimSpace(string(source))
	if !strings.HasPrefix(sql, "BEGIN;") || !strings.HasSuffix(sql, "COMMIT;") {
		return ErrSchemaDrift
	}
	sql = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(sql, "BEGIN;"), "COMMIT;"))
	if !applied {
		if err := InstallReviewerAuditWriterCandidate(ctx, tx, schema, bindings); err != nil {
			return fmt.Errorf("%w: audit Writer activation: %v", ErrSchemaDrift, err)
		}
		if _, err := tx.Exec(ctx, sql, pgx.QueryExecModeSimpleProtocol); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO reviewer_audit_writer_activation(singleton,binding_sha256) VALUES(true,$1)", digest); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO schema_migrations(version,name,checksum) VALUES($1,$2,$3)", reviewerAuditWriterMigrationVersion, reviewerAuditWriterMigrationName, checksum); err != nil {
			return err
		}
	}
	if err := verifyReviewerActivationMarker(ctx, tx, sql, relation, digest); err != nil {
		return err
	}
	if err := VerifyReviewerAuditWriterCandidate(ctx, tx, schema, bindings); err != nil {
		return fmt.Errorf("%w: %v", ErrSchemaDrift, err)
	}
	return nil
}
