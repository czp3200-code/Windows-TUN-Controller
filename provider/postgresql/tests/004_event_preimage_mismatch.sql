-- Prove the database refuses a canonical event preimage that diverges from
-- the structured authoritative event columns, with no partial durable state.
CREATE OR REPLACE FUNCTION pg_temp.str_v1(value text)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
AS $$
    SELECT int4send(octet_length(convert_to(value, 'UTF8')))
        || convert_to(value, 'UTF8');
$$;

DO $$
DECLARE
    provider_id text := 'provider.test';
    v_scope_id text := 'repo:event-preimage-mismatch';
    principal_id text := 'spiffe://example.test/workload/revoker';
    operation_id bytea := decode('1234567890abcdef1234567890abcdef', 'hex');
    genesis_hash bytea;
    commit_time timestamptz;
    commit_time_ms bigint;
    mismatched_event_preimage bytea;
    row_count bigint;
BEGIN
    genesis_hash := public.digest(
        decode('575443522d5245564f434154494f4e2d47454e455349532d563100', 'hex')
        || pg_temp.str_v1(provider_id)
        || pg_temp.str_v1(v_scope_id),
        'sha256');

    INSERT INTO revocation.key_policies
        (scope_id, key_id, required_approvals, allowed_reason_codes, policy_version, active)
    VALUES (v_scope_id, 'key-canonical-expected', 0, ARRAY['compromise'], 'policy-v1', true);

    INSERT INTO revocation.scope_revokers
        (scope_id, principal_id, key_id, active, valid_from, policy_version)
    VALUES (v_scope_id, principal_id, 'key-canonical-expected', true,
            clock_timestamp() - interval '1 minute', 'policy-v1');

    commit_time := to_timestamp(
        floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint / 1000.0);
    commit_time_ms := floor(extract(epoch FROM commit_time) * 1000)::bigint;

    -- Only the key-id field is changed in the preimage. All other fields are valid.
    mismatched_event_preimage :=
        decode('575443522d5245564f434154494f4e2d4556454e542d563100', 'hex')
        || int2send(1::smallint)
        || pg_temp.str_v1(provider_id)
        || pg_temp.str_v1(v_scope_id)
        || pg_temp.str_v1(encode(operation_id, 'hex'))
        || pg_temp.str_v1('key-canonical-attacker-value')
        || pg_temp.str_v1('compromise')
        || pg_temp.str_v1(principal_id)
        || int8send(0::bigint)
        || genesis_hash
        || int8send(commit_time_ms)
        || int8send(1::bigint);

    BEGIN
        PERFORM *
          FROM revocation.commit_operation_v1(
            provider_id, v_scope_id, operation_id, decode('01', 'hex'),
            0, genesis_hash, 'key-canonical-expected', 'compromise', principal_id,
            ARRAY[]::text[], gen_random_uuid(), 1, commit_time,
            'policy-v1', 'decision-canonical-mismatch', mismatched_event_preimage);

        RAISE EXCEPTION 'mismatched event preimage was unexpectedly accepted';
    EXCEPTION WHEN SQLSTATE '22023' THEN
        NULL;
    END;

    SELECT count(*) INTO row_count FROM revocation.scope_heads WHERE scope_heads.scope_id = v_scope_id;
    IF row_count <> 0 THEN
        RAISE EXCEPTION 'event preimage mismatch left a scope head behind';
    END IF;

    SELECT count(*) INTO row_count FROM revocation.events WHERE events.scope_id = v_scope_id;
    IF row_count <> 0 THEN
        RAISE EXCEPTION 'event preimage mismatch persisted an event';
    END IF;

    SELECT count(*) INTO row_count FROM revocation.operations WHERE operations.scope_id = v_scope_id;
    IF row_count <> 0 THEN
        RAISE EXCEPTION 'event preimage mismatch persisted an operation';
    END IF;
END;
$$;
