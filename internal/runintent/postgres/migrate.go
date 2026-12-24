package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/avaargsh/agent-control-panel/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	migrationLockID         int64 = 0x41435052554e
	initialMigrationVersion int64 = 1
	initialMigrationName          = "0001_run_intents_outbox_inbox.sql"
)

const conflictMigrationVersion int64 = 2
const conflictMigrationName = "0002_inbox_conflict_evidence.sql"

const principalSnapshotMigrationVersion int64 = 4
const principalSnapshotMigrationName = "0004_run_intent_principal_snapshot.sql"

const capabilityLockMigrationVersion int64 = 5
const capabilityLockMigrationName = "0005_run_capability_locks.sql"

const workspaceMigrationVersion int64 = 6
const workspaceMigrationName = "0006_workspace_manifest_cas.sql"

const blobStageMigrationVersion int64 = 7
const blobStageMigrationName = "0007_workspace_blob_stages.sql"

const uploadIntentMigrationVersion int64 = 8
const uploadIntentMigrationName = "0008_workspace_upload_intents.sql"

const gcClaimMigrationVersion int64 = 9
const gcClaimMigrationName = "0009_workspace_gc_claims.sql"

const executionInputMigrationVersion int64 = 10
const executionInputMigrationName = "0010_run_intent_execution_input.sql"

const admissionCatalogMigrationVersion int64 = 11
const admissionCatalogMigrationName = "0011_admission_catalog.sql"

const admissionOriginMigrationVersion int64 = 12
const admissionOriginMigrationName = "0012_run_intent_admission_origin.sql"

const optimizationAttemptMigrationVersion int64 = 13
const optimizationAttemptMigrationName = "0013_optimization_verification_attempts.sql"

const guardRunLookupMigrationVersion int64 = 14
const guardRunLookupMigrationName = "0014_guard_accepted_run_lookup.sql"

const reviewerGrantMigrationVersion int64 = 15
const reviewerGrantMigrationName = "0015_admission_reviewer_grants.sql"

const reviewerRevocationMigrationVersion int64 = 16
const reviewerRevocationMigrationName = "0016_reviewer_grant_terminal.sql"

const reviewerPolicyMigrationVersion int64 = 17
const reviewerPolicyMigrationName = "0017_reviewer_tenant_policy_activation.sql"
const reviewerCatalogLockMigrationVersion int64 = 18
const reviewerCatalogLockMigrationName = "0018_reviewer_catalog_lock_activation.sql"
const reviewerAuditMigrationVersion int64 = 19
const reviewerAuditMigrationName = "0019_reviewer_grant_audit.sql"
const reviewerAuditWriterMigrationVersion int64 = 20
const reviewerAuditWriterMigrationName = "0020_reviewer_audit_writer_activation.sql"

// DAS is independent of the optional reviewer activation chain (17–20).
// Its v21 ledger entry requires v16, not activation of reviewer privileges.
const dasEntitlementMigrationVersion int64 = 21
const dasEntitlementMigrationName = "0021_das_entitlements.sql"

var (
	ErrSchemaDrift       = errors.New("RunIntent schema migration checksum or relation drift")
	ErrUnversionedSchema = errors.New("RunIntent schema exists without migration history")
)

// Migrate applies the embedded initial schema and its checksum ledger under
// one database transaction. A session advisory lock serializes concurrent
// service starts; schema objects and migration history commit or roll back
// together. Existing unversioned schemas are never silently adopted.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	return migrate(ctx, pool, "", nil, false, false, false)
}

// MigrateWithReviewerTenantPolicies is an explicit operator-only cutover
// from a previously migrated v16 schema. It never seeds grants or roles.
// Every later migration replay must present the same trusted bindings.
func MigrateWithReviewerTenantPolicies(ctx context.Context, pool *pgxpool.Pool, schema string, bindings []ReviewerTenantPolicyBinding) error {
	if !reviewerPolicyName.MatchString(schema) || strings.HasPrefix(schema, "pg_") || schema == "information_schema" || len(bindings) == 0 || len(bindings) > 64 {
		return ErrSchemaDrift
	}
	return migrate(ctx, pool, schema, append([]ReviewerTenantPolicyBinding(nil), bindings...), false, false, false)
}

// MigrateWithReviewerCatalogLocks is a separate explicit owner-only cutover
// from existing v17. Later replay requires the same trusted binding set.
func MigrateWithReviewerCatalogLocks(ctx context.Context, pool *pgxpool.Pool, schema string, bindings []ReviewerTenantPolicyBinding) error {
	if !reviewerPolicyName.MatchString(schema) || strings.HasPrefix(schema, "pg_") || schema == "information_schema" || len(bindings) == 0 || len(bindings) > 64 {
		return ErrSchemaDrift
	}
	return migrate(ctx, pool, schema, append([]ReviewerTenantPolicyBinding(nil), bindings...), true, false, false)
}

// MigrateWithReviewerAuditLedger explicitly installs the owner-only v19
// ledger after existing v18. It never expands the serving Writer ACL.
func MigrateWithReviewerAuditLedger(ctx context.Context, pool *pgxpool.Pool, schema string, bindings []ReviewerTenantPolicyBinding) error {
	if !reviewerPolicyName.MatchString(schema) || strings.HasPrefix(schema, "pg_") || schema == "information_schema" || len(bindings) == 0 || len(bindings) > 64 {
		return ErrSchemaDrift
	}
	return migrate(ctx, pool, schema, append([]ReviewerTenantPolicyBinding(nil), bindings...), true, true, false)
}

// MigrateWithReviewerAuditWriter is an explicit maintenance cutover from
// existing v19. It installs a bounded database profile, not trusted
// issuer evidence, a serving route or a production write authorization.
func MigrateWithReviewerAuditWriter(ctx context.Context, pool *pgxpool.Pool, schema string, bindings []ReviewerTenantPolicyBinding) error {
	if !reviewerPolicyName.MatchString(schema) || strings.HasPrefix(schema, "pg_") || schema == "information_schema" || len(bindings) == 0 || len(bindings) > 64 {
		return ErrSchemaDrift
	}
	return migrate(ctx, pool, schema, append([]ReviewerTenantPolicyBinding(nil), bindings...), true, true, true)
}

func migrate(ctx context.Context, pool *pgxpool.Pool, policySchema string, bindings []ReviewerTenantPolicyBinding, catalogLock, auditLedger, auditWriter bool) error {
	if pool == nil {
		return errors.New("postgres migration pool is nil")
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire connection for migrations: %w", err)
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", migrationLockID); err != nil {
		return fmt.Errorf("lock schema migrations: %w", err)
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, _ = conn.Exec(unlockCtx, "SELECT pg_advisory_unlock($1)", migrationLockID)
	}()

	tx, err := conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin schema migration transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	if policySchema != "" {
		var schemaMatches bool
		if err := tx.QueryRow(ctx, "SELECT current_schema()=$1::name", policySchema).Scan(&schemaMatches); err != nil || !schemaMatches {
			return ErrSchemaDrift
		}
	}

	if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version BIGINT PRIMARY KEY CHECK (version > 0),
		name TEXT NOT NULL UNIQUE,
		checksum TEXT NOT NULL CHECK (checksum ~ '^[0-9a-f]{64}$'),
		applied_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
	)`); err != nil {
		return fmt.Errorf("create schema migration ledger: %w", err)
	}

	// The checksum ledger is itself durable evidence. If a privileged actor
	// replaces it with an UNLOGGED or shadow relation, a crash can erase the
	// history and make an otherwise recorded migration appear unversioned.
	var ledgerDurable bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM pg_class c
		WHERE c.oid=to_regclass('schema_migrations')
		  AND c.relkind='r' AND c.relpersistence='p'
		  AND c.relnamespace=current_schema()::regnamespace
	)`).Scan(&ledgerDurable); err != nil {
		return fmt.Errorf("verify migration ledger storage: %w", err)
	}
	if !ledgerDurable {
		return ErrSchemaDrift
	}

	// A matching set of object owners is not itself an authenticated trust
	// anchor: an out-of-band privileged actor could transfer the ledger,
	// attempt journal and trigger function together. Migrations must run as
	// the LOGIN that owns the ledger, not via SET ROLE or any untrusted
	// session; session_user is the PostgreSQL-authenticated identity.
	// A superuser could also change session authorization, so this guards
	// accidental/coordinated delegated ownership drift, not hostile DBAs.
	var migrationLoginOwnsLedger bool
	if err := tx.QueryRow(ctx, `SELECT current_user=session_user AND EXISTS (
		SELECT 1 FROM pg_class c
		JOIN pg_roles r ON r.oid=c.relowner
		WHERE c.oid=to_regclass('schema_migrations')
		  AND r.rolname=session_user
	)`).Scan(&migrationLoginOwnsLedger); err != nil {
		return fmt.Errorf("verify authenticated migration ledger owner: %w", err)
	}
	if !migrationLoginOwnsLedger {
		return ErrSchemaDrift
	}

	// Migration history belongs exclusively to its table owner. Table ACLs
	// (pg_class.relacl) and column ACLs (pg_attribute.attacl) are independent:
	// either can give PUBLIC or a named non-owner access to the checksum.
	// Inspect both before trusting migration history.
	var nonOwnerLedgerGrants bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM pg_class c,
			     LATERAL aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) acl
			WHERE c.oid=to_regclass('schema_migrations') AND acl.grantee<>c.relowner
		) OR EXISTS (
			SELECT 1 FROM pg_class c
			JOIN pg_attribute a ON a.attrelid=c.oid
			CROSS JOIN LATERAL aclexplode(a.attacl) acl
			WHERE c.oid=to_regclass('schema_migrations')
			  AND a.attnum>0 AND NOT a.attisdropped
			  AND acl.grantee<>c.relowner
		)
	`).Scan(&nonOwnerLedgerGrants); err != nil {
		return fmt.Errorf("verify migration ledger non-owner grants: %w", err)
	}
	if nonOwnerLedgerGrants {
		return ErrSchemaDrift
	}

	// Do not trust a durable ledger whose uniqueness or checksum predicate
	// has been dropped or replaced with a same-name weaker constraint.
	var ledgerKeysBound bool
	if err := tx.QueryRow(ctx, `
		WITH expected(name, kind, cols) AS (
			VALUES
			  ('schema_migrations_pkey', 'p', ARRAY['version']::text[]),
			  ('schema_migrations_name_key', 'u', ARRAY['name']::text[])
		)
		SELECT count(*)=(SELECT count(*) FROM expected)
		FROM expected e
		JOIN pg_constraint c ON c.conrelid=to_regclass('schema_migrations')
		  AND c.conname=e.name AND c.contype::text=e.kind AND c.convalidated
		WHERE (SELECT array_agg(a.attname::text ORDER BY k.ordinality)
		       FROM unnest(c.conkey) WITH ORDINALITY AS k(attnum, ordinality)
		       JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.attnum)=e.cols
	`).Scan(&ledgerKeysBound); err != nil {
		return fmt.Errorf("verify migration ledger key constraints: %w", err)
	}
	if !ledgerKeysBound {
		return ErrSchemaDrift
	}

	// Compile the reviewed CHECK predicates on this exact PostgreSQL server;
	// compare normalized pg_get_expr output, not merely constraint names.
	_, err = tx.Exec(ctx, `
		CREATE TEMP TABLE acp_expected_migration_ledger_checks (
			version BIGINT, checksum TEXT
		) ON COMMIT DROP;
		ALTER TABLE pg_temp.acp_expected_migration_ledger_checks
		  ADD CONSTRAINT schema_migrations_version_check CHECK (version > 0);
		ALTER TABLE pg_temp.acp_expected_migration_ledger_checks
		  ADD CONSTRAINT schema_migrations_checksum_check
		  CHECK (checksum ~ '^[0-9a-f]{64}$');
	`, pgx.QueryExecModeSimpleProtocol)
	if err != nil {
		return fmt.Errorf("compile expected migration ledger CHECKs: %w", err)
	}
	var ledgerChecksBound bool
	if err := tx.QueryRow(ctx, `
		SELECT count(*)=2 FROM pg_constraint actual
		JOIN pg_constraint expected ON expected.conname=actual.conname
		WHERE actual.conrelid=to_regclass('schema_migrations')
		  AND expected.conrelid=to_regclass('pg_temp.acp_expected_migration_ledger_checks')
		  AND actual.conname IN ('schema_migrations_version_check','schema_migrations_checksum_check')
		  AND actual.contype='c' AND expected.contype='c' AND actual.convalidated
		  AND pg_get_expr(actual.conbin,actual.conrelid,false)=
		      pg_get_expr(expected.conbin,expected.conrelid,false)
	`).Scan(&ledgerChecksBound); err != nil {
		return fmt.Errorf("verify migration ledger CHECK predicates: %w", err)
	}
	if !ledgerChecksBound {
		return ErrSchemaDrift
	}

	source, err := migrations.FS.ReadFile(initialMigrationName)
	if err != nil {
		return fmt.Errorf("read embedded RunIntent migration: %w", err)
	}
	checksum := fmt.Sprintf("%x", sha256.Sum256(source))
	conflictSource, err := migrations.FS.ReadFile(conflictMigrationName)
	if err != nil {
		return fmt.Errorf("read embedded Inbox conflict migration: %w", err)
	}
	conflictChecksum := fmt.Sprintf("%x", sha256.Sum256(conflictSource))
	dispositionSource, err := migrations.FS.ReadFile(dispositionMigrationName)
	if err != nil {
		return fmt.Errorf("read embedded Inbox disposition migration: %w", err)
	}
	dispositionChecksum := fmt.Sprintf("%x", sha256.Sum256(dispositionSource))
	principalSnapshotSource, err := migrations.FS.ReadFile(principalSnapshotMigrationName)
	if err != nil {
		return fmt.Errorf("read embedded principal snapshot migration: %w", err)
	}
	principalSnapshotChecksum := fmt.Sprintf("%x", sha256.Sum256(principalSnapshotSource))
	capabilityLockSource, err := migrations.FS.ReadFile(capabilityLockMigrationName)
	if err != nil {
		return fmt.Errorf("read embedded DAS lock migration: %w", err)
	}
	capabilityLockChecksum := fmt.Sprintf("%x", sha256.Sum256(capabilityLockSource))
	workspaceSource, err := migrations.FS.ReadFile(workspaceMigrationName)
	if err != nil {
		return fmt.Errorf("read embedded Workspace migration: %w", err)
	}
	workspaceChecksum := fmt.Sprintf("%x", sha256.Sum256(workspaceSource))
	blobStageSource, err := migrations.FS.ReadFile(blobStageMigrationName)
	if err != nil {
		return fmt.Errorf("read embedded blob stage migration: %w", err)
	}
	blobStageChecksum := fmt.Sprintf("%x", sha256.Sum256(blobStageSource))
	uploadIntentSource, err := migrations.FS.ReadFile(uploadIntentMigrationName)
	if err != nil {
		return fmt.Errorf("read embedded Workspace upload-intent migration: %w", err)
	}
	uploadIntentChecksum := fmt.Sprintf("%x", sha256.Sum256(uploadIntentSource))
	gcClaimSource, err := migrations.FS.ReadFile(gcClaimMigrationName)
	if err != nil {
		return fmt.Errorf("read embedded Workspace GC-claim migration: %w", err)
	}
	gcClaimChecksum := fmt.Sprintf("%x", sha256.Sum256(gcClaimSource))
	executionInputSource, err := migrations.FS.ReadFile(executionInputMigrationName)
	if err != nil {
		return fmt.Errorf("read embedded execution input migration: %w", err)
	}
	executionInputChecksum := fmt.Sprintf("%x", sha256.Sum256(executionInputSource))
	admissionCatalogSource, err := migrations.FS.ReadFile(admissionCatalogMigrationName)
	if err != nil {
		return fmt.Errorf("read embedded admission catalog migration: %w", err)
	}
	admissionCatalogChecksum := fmt.Sprintf("%x", sha256.Sum256(admissionCatalogSource))
	admissionOriginSource, err := migrations.FS.ReadFile(admissionOriginMigrationName)
	if err != nil {
		return fmt.Errorf("read embedded admission origin migration: %w", err)
	}
	admissionOriginChecksum := fmt.Sprintf("%x", sha256.Sum256(admissionOriginSource))
	optimizationAttemptSource, err := migrations.FS.ReadFile(optimizationAttemptMigrationName)
	if err != nil {
		return fmt.Errorf("read optimization verification attempt migration: %w", err)
	}
	optimizationAttemptChecksum := fmt.Sprintf("%x", sha256.Sum256(optimizationAttemptSource))
	guardRunLookupSource, err := migrations.FS.ReadFile(guardRunLookupMigrationName)
	if err != nil {
		return fmt.Errorf("read guarded Run lookup index migration: %w", err)
	}
	guardRunLookupChecksum := fmt.Sprintf("%x", sha256.Sum256(guardRunLookupSource))
	reviewerGrantSource, err := migrations.FS.ReadFile(reviewerGrantMigrationName)
	if err != nil {
		return fmt.Errorf("read reviewer grants migration: %w", err)
	}
	reviewerGrantChecksum := fmt.Sprintf("%x", sha256.Sum256(reviewerGrantSource))
	reviewerRevocationSource, err := migrations.FS.ReadFile(reviewerRevocationMigrationName)
	if err != nil {
		return fmt.Errorf("read reviewer revocation migration: %w", err)
	}
	reviewerRevocationChecksum := fmt.Sprintf("%x", sha256.Sum256(reviewerRevocationSource))
	reviewerPolicySource, err := migrations.FS.ReadFile(reviewerPolicyMigrationName)
	if err != nil {
		return fmt.Errorf("read reviewer policy migration: %w", err)
	}
	reviewerPolicyChecksum := fmt.Sprintf("%x", sha256.Sum256(reviewerPolicySource))
	reviewerCatalogLockSource, err := migrations.FS.ReadFile(reviewerCatalogLockMigrationName)
	if err != nil {
		return fmt.Errorf("read reviewer catalog lock migration: %w", err)
	}
	reviewerCatalogLockChecksum := fmt.Sprintf("%x", sha256.Sum256(reviewerCatalogLockSource))
	reviewerAuditSource, err := migrations.FS.ReadFile(reviewerAuditMigrationName)
	if err != nil {
		return fmt.Errorf("read reviewer audit migration: %w", err)
	}
	reviewerAuditChecksum := fmt.Sprintf("%x", sha256.Sum256(reviewerAuditSource))
	reviewerAuditWriterSource, err := migrations.FS.ReadFile(reviewerAuditWriterMigrationName)
	if err != nil {
		return fmt.Errorf("read reviewer audit Writer migration: %w", err)
	}
	reviewerAuditWriterChecksum := fmt.Sprintf("%x", sha256.Sum256(reviewerAuditWriterSource))
	dasEntitlementSource, err := migrations.FS.ReadFile(dasEntitlementMigrationName)
	if err != nil {
		return fmt.Errorf("read DAS entitlement migration: %w", err)
	}
	dasEntitlementChecksum := fmt.Sprintf("%x", sha256.Sum256(dasEntitlementSource))

	rows, err := tx.Query(ctx, "SELECT version, name, checksum FROM schema_migrations")
	if err != nil {
		return fmt.Errorf("read schema migration history: %w", err)
	}
	var appliedVersion, conflictApplied, dispositionApplied, principalSnapshotApplied, capabilityLockApplied, workspaceApplied, blobStageApplied, uploadIntentApplied, gcClaimApplied, executionInputApplied, admissionCatalogApplied, admissionOriginApplied, optimizationAttemptApplied, guardRunLookupApplied, reviewerGrantApplied, reviewerRevocationApplied, reviewerPolicyApplied, reviewerCatalogLockApplied, reviewerAuditApplied, reviewerAuditWriterApplied, dasEntitlementApplied bool
	for rows.Next() {
		var version int64
		var name, appliedChecksum string
		if err := rows.Scan(&version, &name, &appliedChecksum); err != nil {
			rows.Close()
			return fmt.Errorf("scan schema migration history: %w", err)
		}
		switch version {
		case initialMigrationVersion:
			if name != initialMigrationName || appliedChecksum != checksum || appliedVersion {
				rows.Close()
				return ErrSchemaDrift
			}
			appliedVersion = true
		case conflictMigrationVersion:
			if name != conflictMigrationName || appliedChecksum != conflictChecksum || conflictApplied {
				rows.Close()
				return ErrSchemaDrift
			}
			conflictApplied = true
		case dispositionMigrationVersion:
			if name != dispositionMigrationName || appliedChecksum != dispositionChecksum || dispositionApplied {
				rows.Close()
				return ErrSchemaDrift
			}
			dispositionApplied = true
		case principalSnapshotMigrationVersion:
			if name != principalSnapshotMigrationName || appliedChecksum != principalSnapshotChecksum || principalSnapshotApplied {
				rows.Close()
				return ErrSchemaDrift
			}
			principalSnapshotApplied = true
		case capabilityLockMigrationVersion:
			if name != capabilityLockMigrationName || appliedChecksum != capabilityLockChecksum || capabilityLockApplied {
				rows.Close()
				return ErrSchemaDrift
			}
			capabilityLockApplied = true
		case workspaceMigrationVersion:
			if name != workspaceMigrationName || appliedChecksum != workspaceChecksum || workspaceApplied {
				rows.Close()
				return ErrSchemaDrift
			}
			workspaceApplied = true
		case blobStageMigrationVersion:
			if name != blobStageMigrationName || appliedChecksum != blobStageChecksum || blobStageApplied {
				rows.Close()
				return ErrSchemaDrift
			}
			blobStageApplied = true
		case uploadIntentMigrationVersion:
			if name != uploadIntentMigrationName || appliedChecksum != uploadIntentChecksum || uploadIntentApplied {
				rows.Close()
				return ErrSchemaDrift
			}
			uploadIntentApplied = true
		case gcClaimMigrationVersion:
			if name != gcClaimMigrationName || appliedChecksum != gcClaimChecksum || gcClaimApplied {
				rows.Close()
				return ErrSchemaDrift
			}
			gcClaimApplied = true
		case executionInputMigrationVersion:
			if name != executionInputMigrationName || appliedChecksum != executionInputChecksum || executionInputApplied {
				rows.Close()
				return ErrSchemaDrift
			}
			executionInputApplied = true
		case admissionCatalogMigrationVersion:
			if name != admissionCatalogMigrationName || appliedChecksum != admissionCatalogChecksum || admissionCatalogApplied {
				rows.Close()
				return ErrSchemaDrift
			}
			admissionCatalogApplied = true
		case admissionOriginMigrationVersion:
			if name != admissionOriginMigrationName || appliedChecksum != admissionOriginChecksum || admissionOriginApplied {
				rows.Close()
				return ErrSchemaDrift
			}
			admissionOriginApplied = true
		case optimizationAttemptMigrationVersion:
			if name != optimizationAttemptMigrationName || appliedChecksum != optimizationAttemptChecksum || optimizationAttemptApplied {
				rows.Close()
				return ErrSchemaDrift
			}
			optimizationAttemptApplied = true
		case guardRunLookupMigrationVersion:
			if name != guardRunLookupMigrationName || appliedChecksum != guardRunLookupChecksum || guardRunLookupApplied {
				rows.Close()
				return ErrSchemaDrift
			}
			guardRunLookupApplied = true
		case reviewerGrantMigrationVersion:
			if name != reviewerGrantMigrationName || appliedChecksum != reviewerGrantChecksum || reviewerGrantApplied {
				rows.Close()
				return ErrSchemaDrift
			}
			reviewerGrantApplied = true
		case reviewerRevocationMigrationVersion:
			if name != reviewerRevocationMigrationName || appliedChecksum != reviewerRevocationChecksum || reviewerRevocationApplied {
				rows.Close()
				return ErrSchemaDrift
			}
			reviewerRevocationApplied = true
		case reviewerPolicyMigrationVersion:
			if name != reviewerPolicyMigrationName || appliedChecksum != reviewerPolicyChecksum || reviewerPolicyApplied {
				rows.Close()
				return ErrSchemaDrift
			}
			reviewerPolicyApplied = true
		case reviewerCatalogLockMigrationVersion:
			if name != reviewerCatalogLockMigrationName || appliedChecksum != reviewerCatalogLockChecksum || reviewerCatalogLockApplied {
				rows.Close()
				return ErrSchemaDrift
			}
			reviewerCatalogLockApplied = true
		case reviewerAuditMigrationVersion:
			if name != reviewerAuditMigrationName || appliedChecksum != reviewerAuditChecksum || reviewerAuditApplied {
				rows.Close()
				return ErrSchemaDrift
			}
			reviewerAuditApplied = true
		case reviewerAuditWriterMigrationVersion:
			if name != reviewerAuditWriterMigrationName || appliedChecksum != reviewerAuditWriterChecksum || reviewerAuditWriterApplied {
				rows.Close()
				return ErrSchemaDrift
			}
			reviewerAuditWriterApplied = true
		case dasEntitlementMigrationVersion:
			if name != dasEntitlementMigrationName || appliedChecksum != dasEntitlementChecksum || dasEntitlementApplied {
				rows.Close()
				return ErrSchemaDrift
			}
			dasEntitlementApplied = true
		default:
			rows.Close()
			return ErrSchemaDrift
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("iterate schema migration history: %w", err)
	}
	rows.Close()
	if conflictApplied && !appliedVersion ||
		dispositionApplied && !conflictApplied ||
		principalSnapshotApplied && !dispositionApplied ||
		capabilityLockApplied && !principalSnapshotApplied ||
		workspaceApplied && !capabilityLockApplied ||
		blobStageApplied && !workspaceApplied ||
		uploadIntentApplied && !blobStageApplied ||
		gcClaimApplied && !uploadIntentApplied ||
		executionInputApplied && !gcClaimApplied ||
		admissionCatalogApplied && !executionInputApplied ||
		admissionOriginApplied && !admissionCatalogApplied ||
		optimizationAttemptApplied && !admissionOriginApplied ||
		guardRunLookupApplied && !optimizationAttemptApplied ||
		reviewerGrantApplied && !guardRunLookupApplied ||
		reviewerRevocationApplied && !reviewerGrantApplied ||
		reviewerPolicyApplied && !reviewerRevocationApplied ||
		reviewerCatalogLockApplied && !reviewerPolicyApplied ||
		reviewerAuditApplied && !reviewerCatalogLockApplied ||
		reviewerAuditWriterApplied && !reviewerAuditApplied ||
		dasEntitlementApplied && !reviewerRevocationApplied {
		return ErrSchemaDrift
	}

	if (reviewerPolicyApplied && len(bindings) == 0) || (len(bindings) != 0 && !reviewerRevocationApplied) {
		return fmt.Errorf("%w: reviewer policy cutover requires explicit bindings and prior v16 history", ErrSchemaDrift)
	}

	if (reviewerCatalogLockApplied && !catalogLock) || (catalogLock && !reviewerPolicyApplied) {
		return fmt.Errorf("%w: catalog lock cutover requires explicit v18 entry and prior v17 history", ErrSchemaDrift)
	}
	if (reviewerAuditApplied && !auditLedger) || (auditLedger && !reviewerCatalogLockApplied) {
		return fmt.Errorf("%w: audit ledger requires explicit v19 entry and prior v18 history", ErrSchemaDrift)
	}
	if (reviewerAuditWriterApplied && !auditWriter) || (auditWriter && !reviewerAuditApplied) {
		return fmt.Errorf("%w: audit Writer requires explicit v20 entry and prior v19 history", ErrSchemaDrift)
	}
	if appliedVersion {
		if err := verifyRunIntentSchema(ctx, tx); err != nil {
			return err
		}
		if err := ensureInboxConflictMigration(ctx, tx, conflictApplied, conflictSource, conflictChecksum); err != nil {
			return err
		}
		if err := ensureInboxDLQDispositionMigration(ctx, tx, dispositionApplied, dispositionSource, dispositionChecksum); err != nil {
			return err
		}
		if err := ensureRunIntentPrincipalSnapshotMigration(ctx, tx, principalSnapshotApplied, principalSnapshotSource, principalSnapshotChecksum); err != nil {
			return err
		}
		if err := ensureRunCapabilityLockMigration(ctx, tx, capabilityLockApplied, capabilityLockSource, capabilityLockChecksum); err != nil {
			return err
		}
		if err := ensureWorkspaceMigration(ctx, tx, workspaceApplied, workspaceSource, workspaceChecksum); err != nil {
			return err
		}
		if err := ensureBlobStageMigration(ctx, tx, blobStageApplied, blobStageSource, blobStageChecksum); err != nil {
			return err
		}
		if err := ensureUploadIntentMigration(ctx, tx, uploadIntentApplied, uploadIntentSource, uploadIntentChecksum); err != nil {
			return err
		}
		if err := ensureGCClaimMigration(ctx, tx, gcClaimApplied, gcClaimSource, gcClaimChecksum); err != nil {
			return err
		}
		if err := ensureExecutionInputMigration(ctx, tx, executionInputApplied, executionInputSource, executionInputChecksum); err != nil {
			return err
		}
		if err := ensureAdmissionCatalogMigration(ctx, tx, admissionCatalogApplied, admissionCatalogSource, admissionCatalogChecksum); err != nil {
			return err
		}
		if err := ensureAdmissionOriginMigration(ctx, tx, admissionOriginApplied, admissionOriginSource, admissionOriginChecksum); err != nil {
			return err
		}
		if err := ensureOptimizationAttemptMigration(ctx, tx, optimizationAttemptApplied, optimizationAttemptSource, optimizationAttemptChecksum); err != nil {
			return err
		}
		if err := ensureGuardRunLookupMigration(ctx, tx, guardRunLookupApplied, guardRunLookupSource, guardRunLookupChecksum); err != nil {
			return err
		}
		if err := ensureReviewerGrantMigration(ctx, tx, reviewerGrantApplied, reviewerGrantSource, reviewerGrantChecksum, reviewerPolicyApplied); err != nil {
			return err
		}
		if err := ensureReviewerRevocationMigration(ctx, tx, reviewerRevocationApplied, reviewerRevocationSource, reviewerRevocationChecksum); err != nil {
			return err
		}
		if err := ensureReviewerPolicyActivation(ctx, tx, reviewerPolicyApplied, reviewerPolicySource, reviewerPolicyChecksum, policySchema, bindings, reviewerCatalogLockApplied); err != nil {
			return err
		}
		if err := ensureReviewerCatalogLockActivation(ctx, tx, reviewerCatalogLockApplied, catalogLock, reviewerCatalogLockSource, reviewerCatalogLockChecksum, policySchema, bindings); err != nil {
			return err
		}
		if err := ensureReviewerAuditLedger(ctx, tx, reviewerAuditApplied, auditLedger, reviewerAuditSource, reviewerAuditChecksum, reviewerAuditWriterApplied); err != nil {
			return err
		}
		if err := ensureReviewerAuditWriterActivation(ctx, tx, reviewerAuditWriterApplied, auditWriter, reviewerAuditWriterSource, reviewerAuditWriterChecksum, policySchema, bindings); err != nil {
			return err
		}
		if err := ensureDASEntitlementMigration(ctx, tx, dasEntitlementApplied, dasEntitlementSource, dasEntitlementChecksum); err != nil {
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return fmt.Errorf("commit schema verification: %w", err)
		}
		return nil
	}

	var anySchemaExists bool
	if err := tx.QueryRow(ctx, `SELECT
		to_regclass('run_intents') IS NOT NULL
		OR to_regclass('outbox_events') IS NOT NULL
		OR to_regclass('inbox_events') IS NOT NULL
		OR to_regclass('inbox_aggregate_claims') IS NOT NULL
		OR to_regclass('inbox_cursors') IS NOT NULL
		OR to_regclass('inbox_dlq_dispositions') IS NOT NULL
		OR to_regclass('run_capability_locks') IS NOT NULL
		OR to_regclass('research_workspaces') IS NOT NULL
		OR to_regclass('workspace_manifest_commits') IS NOT NULL
		OR to_regclass('workspace_blob_stages') IS NOT NULL
		OR to_regclass('workspace_blob_commit_refs') IS NOT NULL
		OR to_regclass('workspace_upload_intents') IS NOT NULL
		OR to_regclass('workspace_upload_observations') IS NOT NULL
		OR to_regclass('workspace_gc_claims') IS NOT NULL
		OR to_regclass('workspace_gc_observations') IS NOT NULL
		OR to_regclass('admission_tenants') IS NOT NULL
		OR to_regclass('admission_projects') IS NOT NULL
		OR to_regclass('admission_principals') IS NOT NULL
		OR to_regclass('admission_memberships') IS NOT NULL
		OR to_regclass('admission_releases') IS NOT NULL
		OR to_regclass('admission_sessions') IS NOT NULL
		OR to_regclass('optimization_verification_attempts') IS NOT NULL
		OR to_regclass('admission_reviewer_grants') IS NOT NULL
		OR to_regclass('reviewer_tenant_policy_activation') IS NOT NULL
		OR to_regclass('reviewer_catalog_lock_activation') IS NOT NULL
		OR to_regclass('reviewer_grant_audit') IS NOT NULL
		OR to_regprocedure('guard_reviewer_audit_mutation()') IS NOT NULL
		OR to_regclass('reviewer_audit_writer_activation') IS NOT NULL
		OR to_regclass('das_entitlements') IS NOT NULL
		OR to_regclass('das_entitlement_revocations') IS NOT NULL
		OR to_regprocedure('reject_das_entitlement_mutation()') IS NOT NULL
	`).Scan(&anySchemaExists); err != nil {
		return fmt.Errorf("inspect existing RunIntent schema: %w", err)
	}
	if anySchemaExists {
		return ErrUnversionedSchema
	}

	// The checked-in SQL file remains directly executable by psql in CI and
	// operator workflows. Remove only its explicit transaction wrapper because
	// this runner owns the transaction that also records the checksum.
	migrationSQL := strings.TrimSpace(string(source))
	migrationSQL = strings.TrimPrefix(migrationSQL, "BEGIN;")
	migrationSQL = strings.TrimSuffix(strings.TrimSpace(migrationSQL), "COMMIT;")
	migrationSQL = strings.TrimSpace(migrationSQL)
	if migrationSQL == "" || migrationSQL == strings.TrimSpace(string(source)) {
		return ErrSchemaDrift
	}
	if _, err := tx.Exec(ctx, migrationSQL, pgx.QueryExecModeSimpleProtocol); err != nil {
		return fmt.Errorf("apply RunIntent migration %d: %w", initialMigrationVersion, err)
	}
	if err := verifyRunIntentSchema(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx,
		"INSERT INTO schema_migrations(version,name,checksum) VALUES($1,$2,$3)",
		initialMigrationVersion, initialMigrationName, checksum,
	); err != nil {
		return fmt.Errorf("record RunIntent migration checksum: %w", err)
	}
	if err := ensureInboxConflictMigration(ctx, tx, false, conflictSource, conflictChecksum); err != nil {
		return err
	}
	if err := ensureInboxDLQDispositionMigration(ctx, tx, false, dispositionSource, dispositionChecksum); err != nil {
		return err
	}
	if err := ensureRunIntentPrincipalSnapshotMigration(ctx, tx, false, principalSnapshotSource, principalSnapshotChecksum); err != nil {
		return err
	}
	if err := ensureRunCapabilityLockMigration(ctx, tx, false, capabilityLockSource, capabilityLockChecksum); err != nil {
		return err
	}
	if err := ensureWorkspaceMigration(ctx, tx, false, workspaceSource, workspaceChecksum); err != nil {
		return err
	}
	if err := ensureBlobStageMigration(ctx, tx, false, blobStageSource, blobStageChecksum); err != nil {
		return err
	}
	if err := ensureUploadIntentMigration(ctx, tx, false, uploadIntentSource, uploadIntentChecksum); err != nil {
		return err
	}
	if err := ensureGCClaimMigration(ctx, tx, false, gcClaimSource, gcClaimChecksum); err != nil {
		return err
	}
	if err := ensureExecutionInputMigration(ctx, tx, false, executionInputSource, executionInputChecksum); err != nil {
		return err
	}
	if err := ensureAdmissionCatalogMigration(ctx, tx, false, admissionCatalogSource, admissionCatalogChecksum); err != nil {
		return err
	}
	if err := ensureAdmissionOriginMigration(ctx, tx, false, admissionOriginSource, admissionOriginChecksum); err != nil {
		return err
	}
	if err := ensureOptimizationAttemptMigration(ctx, tx, false, optimizationAttemptSource, optimizationAttemptChecksum); err != nil {
		return err
	}
	if err := ensureGuardRunLookupMigration(ctx, tx, false, guardRunLookupSource, guardRunLookupChecksum); err != nil {
		return err
	}
	if err := ensureReviewerGrantMigration(ctx, tx, false, reviewerGrantSource, reviewerGrantChecksum, false); err != nil {
		return err
	}
	if err := ensureReviewerRevocationMigration(ctx, tx, false, reviewerRevocationSource, reviewerRevocationChecksum); err != nil {
		return err
	}
	if err := ensureDASEntitlementMigration(ctx, tx, false, dasEntitlementSource, dasEntitlementChecksum); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit RunIntent schema migration: %w", err)
	}
	return nil
}

// ensureInboxConflictMigration upgrades pre-existing v1 databases without
// altering the checksum-protected v1 migration. SQL, verification and ledger
// recording share the caller's advisory-locked migration transaction.
func ensureInboxConflictMigration(ctx context.Context, tx pgx.Tx, applied bool, source []byte, checksum string) error {
	if !applied {
		sql := strings.TrimSpace(string(source))
		sql = strings.TrimPrefix(sql, "BEGIN;")
		sql = strings.TrimSuffix(strings.TrimSpace(sql), "COMMIT;")
		sql = strings.TrimSpace(sql)
		if sql == "" || sql == strings.TrimSpace(string(source)) {
			return ErrSchemaDrift
		}
		if _, err := tx.Exec(ctx, sql, pgx.QueryExecModeSimpleProtocol); err != nil {
			return fmt.Errorf("apply Inbox conflict migration v2: %w", err)
		}
		if _, err := tx.Exec(ctx,
			"INSERT INTO schema_migrations(version,name,checksum) VALUES($1,$2,$3)",
			conflictMigrationVersion, conflictMigrationName, checksum); err != nil {
			return fmt.Errorf("record Inbox conflict migration v2: %w", err)
		}
	}

	var complete bool
	if err := tx.QueryRow(ctx, `
		SELECT to_regclass('inbox_event_conflicts') IS NOT NULL
	`).Scan(&complete); err != nil {
		return fmt.Errorf("verify Inbox conflict relation: %w", err)
	}
	if !complete {
		return ErrSchemaDrift
	}
	// Names alone are not enough. The archive's uniqueness scope must include
	// the conflict digest, and the original-event FK must bind both identity
	// columns; a same-name replacement must not be silently accepted.
	var constraints int
	if err := tx.QueryRow(ctx, `
		SELECT count(*)
		FROM (
			SELECT c.conname, c.contype, c.convalidated, c.confrelid,
				(SELECT array_agg(a.attname::text ORDER BY k.ordinality)
				 FROM unnest(c.conkey) WITH ORDINALITY AS k(attnum,ordinality)
				 JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.attnum
				) AS local_columns,
				(SELECT array_agg(a.attname::text ORDER BY k.ordinality)
				 FROM unnest(c.confkey) WITH ORDINALITY AS k(attnum,ordinality)
				 JOIN pg_attribute a ON a.attrelid=c.confrelid AND a.attnum=k.attnum
				) AS referenced_columns
			FROM pg_constraint c
			WHERE c.conrelid=to_regclass('inbox_event_conflicts')
		) AS c
		WHERE c.convalidated
		  AND (
			(c.conname='inbox_event_conflicts_pkey' AND c.contype='p'
			 AND c.local_columns=ARRAY['consumer_name','event_id','conflict_sha256'])
			OR
			(c.conname='inbox_event_conflicts_original_fkey' AND c.contype='f'
			 AND c.confrelid=to_regclass('inbox_events')
			 AND c.local_columns=ARRAY['consumer_name','event_id']
			 AND c.referenced_columns=ARRAY['consumer_name','event_id'])
		  )
	`).Scan(&constraints); err != nil {
		return fmt.Errorf("verify Inbox conflict constraint bindings: %w", err)
	}
	// pg_trigger.tgtype is an event bitmap: ROW=1 BEFORE=2 DELETE=8
	// UPDATE=16 TRUNCATE=32. Reject same-name triggers wired to another
	// event, to another function, or disabled for ordinary sessions.
	var triggers int
	if err := tx.QueryRow(ctx, `
		SELECT count(*) FROM pg_trigger t
		WHERE t.tgrelid=to_regclass('inbox_event_conflicts')
		  AND NOT t.tgisinternal AND t.tgenabled='O'
		  AND t.tgfoid=to_regprocedure('reject_inbox_conflict_evidence_mutation()')
		  AND (
			(t.tgname='inbox_conflict_evidence_no_update_delete' AND t.tgtype=27)
			OR
			(t.tgname='inbox_conflict_evidence_no_truncate' AND t.tgtype=34)
		  )
	`).Scan(&triggers); err != nil {
		return fmt.Errorf("verify Inbox conflict trigger bindings: %w", err)
	}
	// A same-name CREATE OR REPLACE FUNCTION can change the trigger body
	// while preserving its OID and every pg_trigger binding. Check the
	// installed source against the immutable version-2 migration contract.
	var guardBody string
	err := tx.QueryRow(ctx, `
		SELECT p.prosrc FROM pg_proc p
		WHERE p.oid=to_regprocedure('reject_inbox_conflict_evidence_mutation()')
		  AND p.pronargs=0
		  AND p.prokind='f'
		  AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
		  AND p.prorettype='pg_catalog.trigger'::regtype
		  AND p.provolatile='v'
		  AND NOT p.prosecdef
		  AND p.proconfig IS NULL
	`).Scan(&guardBody)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrSchemaDrift
	}
	if err != nil {
		return fmt.Errorf("verify Inbox conflict trigger function: %w", err)
	}
	const expectedGuardBody = `BEGIN
    RAISE EXCEPTION 'inbox conflict evidence is append-only';
END;`
	if constraints != 2 || triggers != 2 ||
		strings.TrimSpace(guardBody) != expectedGuardBody {
		return ErrSchemaDrift
	}
	return nil
}

func verifyRunIntentSchema(ctx context.Context, tx pgx.Tx) error {
	var complete bool
	if err := tx.QueryRow(ctx, `SELECT
		to_regclass('run_intents') IS NOT NULL
		AND to_regclass('outbox_events') IS NOT NULL
		AND to_regclass('inbox_events') IS NOT NULL
		AND to_regclass('inbox_aggregate_claims') IS NOT NULL
		AND to_regclass('inbox_cursors') IS NOT NULL
	`).Scan(&complete); err != nil {
		return fmt.Errorf("verify RunIntent schema relations: %w", err)
	}
	if !complete {
		return ErrSchemaDrift
	}

	// A matching migration checksum proves which SQL was applied; it does not
	// prove that an operator has not since dropped a critical database guard.
	// Verify the constraints that enforce idempotency, lease/fence consistency,
	// state payload ownership, ordered Inbox identity and tenant-scoped claims.
	// Constraint names alone are not authority: PostgreSQL allows the same
	// CHECK name on another table, and names can be reused for a weakened
	// UNIQUE or foreign key definition. Bind each guard to the owning relation,
	// constraint type and exact ordered identity columns. Arbitrary CHECK
	// predicate-body drift needs an additional semantic guard.
	rows, err := tx.Query(ctx, `
		WITH expected (relation_name,constraint_name,kind,key_columns) AS (
			VALUES
			('run_intents','run_intents_pkey','p',ARRAY['id']::text[]),
			('run_intents','run_intents_idempotency_unique','u',ARRAY['tenant_id','principal_id','operation','idempotency_key']::text[]),
			('run_intents','run_intents_lease_consistency','c',NULL::text[]),
			('run_intents','run_intents_state_payload_consistency','c',NULL::text[]),
			('outbox_events','outbox_events_pkey','p',ARRAY['event_id']::text[]),
			('outbox_events','outbox_aggregate_version_unique','u',ARRAY['producer','tenant_id','aggregate_type','aggregate_id','aggregate_version']::text[]),
			('outbox_events','outbox_lease_consistency','c',NULL::text[]),
			('outbox_events','outbox_published_consistency','c',NULL::text[]),
			('inbox_events','inbox_events_pkey','p',ARRAY['consumer_name','event_id']::text[]),
			('inbox_events','inbox_event_tenant_identity','u',ARRAY['consumer_name','event_id','tenant_id']::text[]),
			('inbox_events','inbox_applied_consistency','c',NULL::text[]),
			('inbox_aggregate_claims','inbox_aggregate_claims_pkey','p',ARRAY['consumer_name','tenant_id','aggregate_type','aggregate_id','aggregate_version']::text[]),
			('inbox_aggregate_claims','inbox_aggregate_claims_consumer_name_event_id_key','u',ARRAY['consumer_name','event_id']::text[]),
			('inbox_aggregate_claims','inbox_aggregate_claims_consumer_name_event_id_tenant_id_fkey','f',ARRAY['consumer_name','event_id','tenant_id']::text[]),
			('inbox_cursors','inbox_cursors_pkey','p',ARRAY['consumer_name','tenant_id','aggregate_type','aggregate_id']::text[])
		)
		SELECT expected.relation_name || '.' || expected.constraint_name
		FROM expected
		WHERE NOT EXISTS (
			SELECT 1 FROM pg_constraint c
			WHERE c.conname=expected.constraint_name
			  AND c.conrelid=to_regclass(expected.relation_name)
			  AND c.contype::text=expected.kind
			  AND c.convalidated
			  AND (
				expected.key_columns IS NULL
				OR (
					SELECT array_agg(a.attname::text ORDER BY k.ordinality)
					FROM unnest(c.conkey) WITH ORDINALITY AS k(attnum,ordinality)
					JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.attnum
				)=expected.key_columns
			  )
			  AND (
				expected.kind <> 'f'
				OR (
					c.confrelid=to_regclass('inbox_events')
					AND (
						SELECT array_agg(a.attname::text ORDER BY k.ordinality)
						FROM unnest(c.confkey) WITH ORDINALITY AS k(attnum,ordinality)
						JOIN pg_attribute a ON a.attrelid=c.confrelid AND a.attnum=k.attnum
					)=ARRAY['consumer_name','event_id','tenant_id']::text[]
				)
			  )
		)
		ORDER BY expected.relation_name,expected.constraint_name
	`)
	if err != nil {
		return fmt.Errorf("verify RunIntent schema constraints: %w", err)
	}
	var missing []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return fmt.Errorf("scan missing RunIntent schema constraint: %w", err)
		}
		missing = append(missing, name)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("iterate missing RunIntent schema constraints: %w", err)
	}
	rows.Close()
	if len(missing) > 0 {
		return fmt.Errorf("%w: missing, misbound or unvalidated constraints: %s", ErrSchemaDrift, strings.Join(missing, ", "))
	}
	return verifyPinnedCheckPredicates(ctx, tx)
}

// verifyPinnedCheckPredicates compares the live v1 CHECK expressions with the
// immutable migration source, parsed by the *same PostgreSQL server*. Compiling
// the reviewed predicate on an empty temporary LIKE table avoids hard-coding
// version-dependent pg_get_expr output or altering production tables. These
// temporary objects are dropped automatically when Migrate commits.
func verifyPinnedCheckPredicates(ctx context.Context, tx pgx.Tx) error {
	source, err := migrations.FS.ReadFile(initialMigrationName)
	if err != nil {
		return fmt.Errorf("read pinned v1 CHECK contract: %w", err)
	}
	type checkGuard struct{ relation, temporary, constraint string }
	guards := []checkGuard{
		{"run_intents", "acp_expected_run_intents_checks", "run_intents_lease_consistency"},
		{"run_intents", "acp_expected_run_intents_checks", "run_intents_state_payload_consistency"},
		{"outbox_events", "acp_expected_outbox_events_checks", "outbox_lease_consistency"},
		{"outbox_events", "acp_expected_outbox_events_checks", "outbox_published_consistency"},
		{"inbox_events", "acp_expected_inbox_events_checks", "inbox_applied_consistency"},
	}
	// Relation names are an internal, fixed allowlist. Never interpolate
	// request-controlled schema names or identifiers into these DDL statements.
	created := make(map[string]bool)
	for _, guard := range guards {
		if !created[guard.temporary] {
			_, err := tx.Exec(ctx, fmt.Sprintf(
				"CREATE TEMP TABLE %s (LIKE %s) ON COMMIT DROP",
				guard.temporary, guard.relation))
			if err != nil {
				return fmt.Errorf("compile pinned CHECK table %s: %w", guard.relation, err)
			}
			created[guard.temporary] = true
		}
		predicate, err := pinnedMigrationCheckPredicate(string(source), guard.constraint)
		if err != nil {
			return fmt.Errorf("%w: pinned v1 CHECK %s: %v", ErrSchemaDrift, guard.constraint, err)
		}
		_, err = tx.Exec(ctx, fmt.Sprintf(
			"ALTER TABLE pg_temp.%s ADD CONSTRAINT %s CHECK (%s)",
			guard.temporary, guard.constraint, predicate))
		if err != nil {
			return fmt.Errorf("compile pinned CHECK %s: %w", guard.constraint, err)
		}
		var matches bool
		err = tx.QueryRow(ctx,
			`SELECT pg_get_expr(actual.conbin, actual.conrelid, false) =
			           pg_get_expr(expected.conbin, expected.conrelid, false)
			  FROM pg_constraint AS actual
			  JOIN pg_constraint AS expected ON actual.conname = expected.conname
			  WHERE actual.conrelid = to_regclass($1)
			    AND expected.conrelid = to_regclass($2)
			    AND actual.conname = $3
			    AND actual.contype = 'c' AND expected.contype = 'c'`,
			guard.relation, "pg_temp."+guard.temporary, guard.constraint,
		).Scan(&matches)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && !matches {
			return fmt.Errorf("%w: changed CHECK predicate for %s.%s",
				ErrSchemaDrift, guard.relation, guard.constraint)
		}
		if err != nil {
			return fmt.Errorf("compare pinned CHECK %s: %w", guard.constraint, err)
		}
	}
	return nil
}

// pinnedMigrationCheckPredicate extracts only named, checksum-pinned v1 CHECK
// clauses. It does not parse caller SQL and deliberately fails closed on a
// missing/duplicate clause or malformed balanced parentheses/quoted literals.
func pinnedMigrationCheckPredicate(sql, name string) (string, error) {
	marker := "CONSTRAINT " + name + " CHECK ("
	if strings.Count(sql, marker) != 1 {
		return "", ErrSchemaDrift
	}
	from := strings.Index(sql, marker) + len(marker)
	depth, quoted := 1, false
	for i := from; i < len(sql); i++ {
		switch sql[i] {
		case '\'':
			if quoted && i+1 < len(sql) && sql[i+1] == '\'' {
				i++
			} else {
				quoted = !quoted
			}
		case '(':
			if !quoted {
				depth++
			}
		case ')':
			if !quoted {
				depth--
				if depth == 0 {
					predicate := strings.TrimSpace(sql[from:i])
					if predicate == "" {
						return "", ErrSchemaDrift
					}
					return predicate, nil
				}
			}
		}
	}
	return "", ErrSchemaDrift
}
