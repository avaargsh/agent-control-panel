package postgres

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

func ensureReviewerCatalogLockActivation(ctx context.Context, tx pgx.Tx, applied, requested bool, source []byte, checksum, schema string, bindings []ReviewerTenantPolicyBinding) error {
	const relation = "reviewer_catalog_lock_activation"
	if !applied {
		var absent bool
		if err := tx.QueryRow(ctx, "SELECT to_regclass($1) IS NULL", relation).Scan(&absent); err != nil || !absent {
			return fmt.Errorf("%w: unversioned catalog lock marker: %v", ErrSchemaDrift, err)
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
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte("acp-reviewer-catalog-lock-v18\x00"+baseDigest)))
	sql := strings.TrimSpace(string(source))
	if !strings.HasPrefix(sql, "BEGIN;") || !strings.HasSuffix(sql, "COMMIT;") {
		return ErrSchemaDrift
	}
	sql = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(sql, "BEGIN;"), "COMMIT;"))
	if !applied {
		if err := InstallReviewerCatalogLockCandidate(ctx, tx, schema, bindings); err != nil {
			return fmt.Errorf("%w: catalog lock activation: %v", ErrSchemaDrift, err)
		}
		if _, err := tx.Exec(ctx, sql, pgx.QueryExecModeSimpleProtocol); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO reviewer_catalog_lock_activation(singleton,binding_sha256) VALUES(true,$1)", digest); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO schema_migrations(version,name,checksum) VALUES($1,$2,$3)", reviewerCatalogLockMigrationVersion, reviewerCatalogLockMigrationName, checksum); err != nil {
			return err
		}
	}
	if err := verifyReviewerActivationMarker(ctx, tx, sql, relation, digest); err != nil {
		return err
	}
	if err := VerifyReviewerCatalogLockCandidate(ctx, tx, schema, bindings); err != nil {
		return fmt.Errorf("%w: %v", ErrSchemaDrift, err)
	}
	return nil
}
