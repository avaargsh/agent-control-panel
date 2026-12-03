BEGIN;

-- Terminal grants are retained. This is not a grant writer or a defense
-- against a hostile migration owner. Prior v15 rows are not rewritten.
CREATE FUNCTION guard_reviewer_grant_mutation() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $reviewer$
BEGIN
    IF TG_OP = 'DELETE' OR TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'reviewer grant history is immutable' USING ERRCODE = '23514';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.revoked_at IS NOT NULL OR NOT isfinite(NEW.expires_at)
           OR NEW.expires_at <= clock_timestamp() THEN
            RAISE EXCEPTION 'invalid initial reviewer grant' USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    IF OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL
       OR (to_jsonb(NEW) - 'revoked_at') IS DISTINCT FROM (to_jsonb(OLD) - 'revoked_at') THEN
        RAISE EXCEPTION 'only one terminal reviewer grant revocation is permitted' USING ERRCODE = '23514';
    END IF;
    NEW.revoked_at := clock_timestamp();
    RETURN NEW;
END;
$reviewer$;
REVOKE ALL ON FUNCTION guard_reviewer_grant_mutation() FROM PUBLIC;
CREATE TRIGGER reviewer_grant_row_guard BEFORE INSERT OR UPDATE OR DELETE
    ON admission_reviewer_grants FOR EACH ROW EXECUTE FUNCTION guard_reviewer_grant_mutation();
CREATE TRIGGER reviewer_grant_truncate_guard BEFORE TRUNCATE
    ON admission_reviewer_grants FOR EACH STATEMENT EXECUTE FUNCTION guard_reviewer_grant_mutation();
ALTER TABLE admission_reviewer_grants ENABLE ALWAYS TRIGGER reviewer_grant_row_guard;
ALTER TABLE admission_reviewer_grants ENABLE ALWAYS TRIGGER reviewer_grant_truncate_guard;

COMMIT;
