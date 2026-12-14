-- PostgreSQL 16+ schema for the independent revocation authority.
-- The application role must not receive direct DML rights on heads/events/operations.
-- Provider signing keys and client private credentials are NEVER stored in this database.
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE SCHEMA IF NOT EXISTS revocation;

CREATE TABLE IF NOT EXISTS revocation.scope_heads
(
    scope_id text PRIMARY KEY,
    sequence bigint NOT NULL CHECK (sequence >= 0),
    history_hash bytea NOT NULL CHECK (octet_length(history_hash) = 32),
    updated_at timestamptz NOT NULL
);

CREATE TABLE IF NOT EXISTS revocation.scope_revokers
(
    scope_id text NOT NULL,
    principal_id text NOT NULL,
    key_id text NOT NULL,
    active boolean NOT NULL DEFAULT true,
    valid_from timestamptz NOT NULL,
    valid_until timestamptz,
    policy_version text NOT NULL,
    PRIMARY KEY (scope_id, principal_id, key_id),
    CHECK (valid_until IS NULL OR valid_until > valid_from)
);

CREATE TABLE IF NOT EXISTS revocation.key_policies
(
    scope_id text NOT NULL,
    key_id text NOT NULL,
    required_approvals smallint NOT NULL DEFAULT 0 CHECK (required_approvals BETWEEN 0 AND 16),
    allowed_reason_codes text[] NOT NULL,
    policy_version text NOT NULL,
    active boolean NOT NULL DEFAULT true,
    PRIMARY KEY (scope_id, key_id),
    CHECK (cardinality(allowed_reason_codes) > 0)
);

CREATE TABLE IF NOT EXISTS revocation.approvals
(
    scope_id text NOT NULL,
    approval_ref text NOT NULL,
    key_id text NOT NULL,
    approver_principal text NOT NULL,
    policy_version text NOT NULL,
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_by_operation_id bytea,
    consumed_at timestamptz,
    PRIMARY KEY (scope_id, approval_ref),
    CHECK (expires_at > issued_at),
    CHECK (consumed_by_operation_id IS NULL OR octet_length(consumed_by_operation_id) = 16),
    CHECK ((consumed_by_operation_id IS NULL) = (consumed_at IS NULL))
);

CREATE TABLE IF NOT EXISTS revocation.operations
(
    scope_id text NOT NULL,
    operation_id bytea NOT NULL CHECK (octet_length(operation_id) = 16),
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    status text NOT NULL CHECK (status IN ('committed', 'denied', 'conflict')),
    principal_id text NOT NULL,
    event_id uuid,
    result_sequence bigint,
    result_history_hash bytea,
    denial_code text,
    policy_version text,
    decision_id text,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (scope_id, operation_id),
    CHECK (
        (status = 'committed' AND event_id IS NOT NULL AND result_sequence IS NOT NULL
            AND result_history_hash IS NOT NULL AND octet_length(result_history_hash) = 32
            AND denial_code IS NULL)
        OR
        (status IN ('denied', 'conflict') AND event_id IS NULL AND result_sequence IS NULL
            AND result_history_hash IS NULL)
    )
);

CREATE TABLE IF NOT EXISTS revocation.events
(
    scope_id text NOT NULL,
    sequence bigint NOT NULL CHECK (sequence > 0),
    event_id uuid NOT NULL UNIQUE,
    operation_id bytea NOT NULL CHECK (octet_length(operation_id) = 16),
    key_id text NOT NULL,
    reason_code text NOT NULL,
    principal_id text NOT NULL,
    policy_version text NOT NULL,
    decision_id text NOT NULL,
    commit_time timestamptz NOT NULL,
    event_preimage bytea NOT NULL,
    event_digest bytea NOT NULL CHECK (octet_length(event_digest) = 32),
    previous_history_hash bytea NOT NULL CHECK (octet_length(previous_history_hash) = 32),
    resulting_history_hash bytea NOT NULL CHECK (octet_length(resulting_history_hash) = 32),
    PRIMARY KEY (scope_id, sequence),
    UNIQUE (scope_id, operation_id),
    FOREIGN KEY (scope_id, operation_id)
        REFERENCES revocation.operations(scope_id, operation_id)
        DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE IF NOT EXISTS revocation.security_audit
(
    audit_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    scope_id text NOT NULL,
    operation_id bytea,
    principal_id text NOT NULL,
    action text NOT NULL,
    outcome text NOT NULL,
    detail_code text NOT NULL,
    occurred_at timestamptz NOT NULL
);

CREATE OR REPLACE FUNCTION revocation.reject_immutable_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'immutable provider history rows cannot be updated or deleted'
        USING ERRCODE = '55000';
END;
$$;

DROP TRIGGER IF EXISTS events_are_immutable ON revocation.events;
CREATE TRIGGER events_are_immutable
BEFORE UPDATE OR DELETE ON revocation.events
FOR EACH ROW EXECUTE FUNCTION revocation.reject_immutable_mutation();

DROP TRIGGER IF EXISTS operations_are_immutable ON revocation.operations;
CREATE TRIGGER operations_are_immutable
BEFORE UPDATE OR DELETE ON revocation.operations
FOR EACH ROW EXECUTE FUNCTION revocation.reject_immutable_mutation();

DROP TRIGGER IF EXISTS security_audit_is_immutable ON revocation.security_audit;
CREATE TRIGGER security_audit_is_immutable
BEFORE UPDATE OR DELETE ON revocation.security_audit
FOR EACH ROW EXECUTE FUNCTION revocation.reject_immutable_mutation();

-- One transaction per scope serializes competing operations. Request and event
-- digests are computed inside PostgreSQL from the exact canonical preimages.
-- The caller supplies provider-generated fields; no caller may invoke this function
-- directly. The deployed application role should receive EXECUTE only.
CREATE OR REPLACE FUNCTION revocation.commit_operation_v1
(
    p_provider_id text,
    p_scope_id text,
    p_operation_id bytea,
    p_request_preimage bytea,
    p_expected_sequence bigint,
    p_expected_history_hash bytea,
    p_key_id text,
    p_reason_code text,
    p_principal_id text,
    p_approval_refs text[],
    p_event_id uuid,
    p_event_sequence bigint,
    p_commit_time timestamptz,
    p_policy_version text,
    p_decision_id text,
    p_event_preimage bytea
)
RETURNS TABLE
(
    result_status text,
    result_sequence bigint,
    result_history_hash bytea,
    result_event_id uuid,
    result_denial_code text,
    replayed boolean
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, revocation, pg_temp
AS $$
DECLARE
    v_request_digest bytea;
    v_event_digest bytea;
    v_history_hash bytea;
    v_result_hash bytea;
    v_sequence bigint;
    v_existing revocation.operations%ROWTYPE;
    v_required_approvals smallint;
    v_allowed_reasons text[];
    v_policy_active boolean;
    v_current_policy_version text;
    v_approval_count integer;
    v_distinct_approvers integer;
    v_authorized boolean;
    v_denial_code text;
    v_genesis_hash bytea;
BEGIN
    IF p_provider_id IS NULL OR length(p_provider_id) = 0 OR length(p_provider_id) > 1024
       OR p_scope_id IS NULL OR length(p_scope_id) = 0 OR length(p_scope_id) > 1024
       OR p_operation_id IS NULL OR octet_length(p_operation_id) <> 16
       OR p_request_preimage IS NULL OR octet_length(p_request_preimage) = 0
       OR p_expected_sequence IS NULL
       OR p_expected_sequence < 0
       OR p_expected_sequence = 9223372036854775807
       OR p_expected_history_hash IS NULL OR octet_length(p_expected_history_hash) <> 32
       OR p_key_id IS NULL OR length(p_key_id) = 0
       OR p_reason_code IS NULL OR length(p_reason_code) = 0
       OR p_principal_id IS NULL OR length(p_principal_id) = 0
       OR p_event_id IS NULL
       OR p_event_sequence IS NULL
       OR p_event_sequence <= 0
       OR octet_length(p_request_preimage) > 65536
       OR octet_length(p_event_preimage) > 16384
       OR p_commit_time IS NULL
       OR p_policy_version IS NULL OR length(p_policy_version) = 0
       OR p_decision_id IS NULL OR length(p_decision_id) = 0
       OR p_event_preimage IS NULL OR octet_length(p_event_preimage) = 0
    THEN
        RAISE EXCEPTION 'invalid protocol-v1 provider operation arguments'
            USING ERRCODE = '22023';
    END IF;

    IF coalesce(cardinality(p_approval_refs), 0) > 64
       OR cardinality(p_approval_refs) <> (
           SELECT count(DISTINCT approval_ref)
             FROM unnest(coalesce(p_approval_refs, ARRAY[]::text[])) AS refs(approval_ref)
       )
    THEN
        RAISE EXCEPTION 'invalid or duplicate authorization references'
            USING ERRCODE = '22023';
    END IF;

    IF p_commit_time < clock_timestamp() - interval '2 minutes'
       OR p_commit_time > clock_timestamp() + interval '30 seconds'
    THEN
        RAISE EXCEPTION 'provider commit time is outside the database clock acceptance window'
            USING ERRCODE = '22023';
    END IF;

    v_request_digest := public.digest(p_request_preimage, 'sha256');
    v_event_digest := public.digest(p_event_preimage, 'sha256');

    -- Scope creation is idempotent. The first accepted request establishes genesis.
    v_genesis_hash := public.digest(
        decode('575443522d5245564f434154494f4e2d47454e455349532d563100', 'hex')
        || int4send(octet_length(convert_to(p_provider_id, 'UTF8')))
        || convert_to(p_provider_id, 'UTF8')
        || int4send(octet_length(convert_to(p_scope_id, 'UTF8')))
        || convert_to(p_scope_id, 'UTF8'),
        'sha256');

    INSERT INTO revocation.scope_heads(scope_id, sequence, history_hash, updated_at)
    VALUES (p_scope_id, 0, v_genesis_hash, clock_timestamp())
    ON CONFLICT (scope_id) DO NOTHING;

    SELECT sequence, history_hash
      INTO v_sequence, v_history_hash
      FROM revocation.scope_heads
     WHERE scope_id = p_scope_id
     FOR UPDATE;

    -- The per-scope row lock serializes operation-ID lookup and compare-and-append.
    SELECT *
      INTO v_existing
      FROM revocation.operations
     WHERE scope_id = p_scope_id AND operation_id = p_operation_id;

    IF FOUND THEN
        IF v_existing.request_digest <> v_request_digest THEN
            INSERT INTO revocation.security_audit
                (scope_id, operation_id, principal_id, action, outcome, detail_code, occurred_at)
            VALUES
                (p_scope_id, p_operation_id, p_principal_id, 'revoke-key', 'conflict',
                 'operation-id-reused-with-different-request', clock_timestamp());

            RETURN QUERY SELECT 'idempotency-conflict', NULL::bigint, NULL::bytea,
                                NULL::uuid, 'operation-id-reused-with-different-request', true;
            RETURN;
        END IF;

        RETURN QUERY SELECT v_existing.status, v_existing.result_sequence,
                            v_existing.result_history_hash, v_existing.event_id,
                            v_existing.denial_code, true;
        RETURN;
    END IF;

    IF v_sequence <> p_expected_sequence OR v_history_hash <> p_expected_history_hash THEN
        INSERT INTO revocation.operations
            (scope_id, operation_id, request_digest, status, principal_id, denial_code, created_at)
        VALUES
            (p_scope_id, p_operation_id, v_request_digest, 'conflict', p_principal_id,
             'stale-checkpoint', clock_timestamp());

        INSERT INTO revocation.security_audit
            (scope_id, operation_id, principal_id, action, outcome, detail_code, occurred_at)
        VALUES
            (p_scope_id, p_operation_id, p_principal_id, 'revoke-key', 'conflict',
             'stale-checkpoint', clock_timestamp());

        RETURN QUERY SELECT 'conflict', NULL::bigint, NULL::bytea, NULL::uuid,
                            'stale-checkpoint', false;
        RETURN;
    END IF;

    SELECT required_approvals, allowed_reason_codes, active, policy_version
      INTO v_required_approvals, v_allowed_reasons, v_policy_active, v_current_policy_version
      FROM revocation.key_policies
     WHERE scope_id = p_scope_id AND key_id = p_key_id;

    v_authorized := FOUND AND v_policy_active
        AND p_policy_version = v_current_policy_version
        AND p_reason_code = ANY(v_allowed_reasons)
        AND EXISTS (
            SELECT 1
              FROM revocation.scope_revokers grant_row
             WHERE grant_row.scope_id = p_scope_id
               AND grant_row.principal_id = p_principal_id
               AND grant_row.key_id = p_key_id
               AND grant_row.active
               AND grant_row.policy_version = v_current_policy_version
               AND grant_row.valid_from <= p_commit_time
               AND (grant_row.valid_until IS NULL OR grant_row.valid_until > p_commit_time)
        );

    IF v_authorized AND v_required_approvals > 0 THEN
        SELECT count(*), count(DISTINCT approver_principal)
          INTO v_approval_count, v_distinct_approvers
          FROM revocation.approvals
         WHERE scope_id = p_scope_id
           AND key_id = p_key_id
           AND approval_ref = ANY(coalesce(p_approval_refs, ARRAY[]::text[]))
           AND approver_principal <> p_principal_id
           AND issued_at <= p_commit_time
           AND expires_at > p_commit_time
           AND consumed_by_operation_id IS NULL
           AND policy_version = v_current_policy_version;

        v_authorized := cardinality(coalesce(p_approval_refs, ARRAY[]::text[])) = v_approval_count
            AND v_distinct_approvers >= v_required_approvals;
    ELSIF v_authorized THEN
        v_authorized := cardinality(coalesce(p_approval_refs, ARRAY[]::text[])) = 0;
    END IF;

    IF NOT v_authorized THEN
        v_denial_code := 'authorization-policy-denied';
        INSERT INTO revocation.operations
            (scope_id, operation_id, request_digest, status, principal_id, denial_code,
             policy_version, decision_id, created_at)
        VALUES
            (p_scope_id, p_operation_id, v_request_digest, 'denied', p_principal_id,
             v_denial_code, p_policy_version, p_decision_id, clock_timestamp());

        INSERT INTO revocation.security_audit
            (scope_id, operation_id, principal_id, action, outcome, detail_code, occurred_at)
        VALUES
            (p_scope_id, p_operation_id, p_principal_id, 'revoke-key', 'denied',
             v_denial_code, clock_timestamp());

        RETURN QUERY SELECT 'denied', NULL::bigint, NULL::bytea, NULL::uuid,
                            v_denial_code, false;
        RETURN;
    END IF;

    IF p_event_sequence <> v_sequence + 1 THEN
        RAISE EXCEPTION 'event sequence does not equal next scope sequence'
            USING ERRCODE = '40001';
    END IF;

    v_result_hash := public.digest(
        decode('575443522d5245564f434154494f4e2d434841494e2d563100', 'hex')
        || v_history_hash
        || v_event_digest,
        'sha256');

    INSERT INTO revocation.events
        (scope_id, sequence, event_id, operation_id, key_id, reason_code, principal_id,
         policy_version, decision_id, commit_time, event_preimage, event_digest,
         previous_history_hash, resulting_history_hash)
    VALUES
        (p_scope_id, p_event_sequence, p_event_id, p_operation_id, p_key_id, p_reason_code,
         p_principal_id, p_policy_version, p_decision_id, p_commit_time, p_event_preimage,
         v_event_digest, v_history_hash, v_result_hash);

    UPDATE revocation.scope_heads
       SET sequence = p_event_sequence,
           history_hash = v_result_hash,
           updated_at = clock_timestamp()
     WHERE scope_id = p_scope_id;

    INSERT INTO revocation.operations
        (scope_id, operation_id, request_digest, status, principal_id, event_id,
         result_sequence, result_history_hash, policy_version, decision_id, created_at)
    VALUES
        (p_scope_id, p_operation_id, v_request_digest, 'committed', p_principal_id,
         p_event_id, p_event_sequence, v_result_hash, p_policy_version, p_decision_id,
         clock_timestamp());

    UPDATE revocation.approvals
       SET consumed_by_operation_id = p_operation_id,
           consumed_at = clock_timestamp()
     WHERE scope_id = p_scope_id
       AND approval_ref = ANY(coalesce(p_approval_refs, ARRAY[]::text[]))
       AND consumed_by_operation_id IS NULL;

    INSERT INTO revocation.security_audit
        (scope_id, operation_id, principal_id, action, outcome, detail_code, occurred_at)
    VALUES
        (p_scope_id, p_operation_id, p_principal_id, 'revoke-key', 'committed',
         'authorized-revocation', clock_timestamp());

    RETURN QUERY SELECT 'committed', p_event_sequence, v_result_hash, p_event_id,
                        NULL::text, false;
END;
$$;

-- Public callers must not write authoritative rows directly. Provision a dedicated
-- non-owner runtime role and grant it only SELECT plus EXECUTE on this function.
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA revocation FROM PUBLIC;
REVOKE ALL ON FUNCTION revocation.commit_operation_v1(
    text, text, bytea, bytea, bigint, bytea, text, text, text, text[], uuid, bigint,
    timestamptz, text, text, bytea
) FROM PUBLIC;
