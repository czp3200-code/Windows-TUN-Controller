-- Run after 001_revocation_provider.sql as a database test owner.
-- Exercises first commit, durable replay, operation-ID payload conflict, stale
-- checkpoint rejection, authorization denial, and immutable history protection.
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
    v_provider_id text := 'provider.test';
    v_scope_id text := 'repo:owner/name';
    v_principal_id text := 'spiffe://example.test/workload/revoker';
    v_operation_id bytea := decode('00112233445566778899aabbccddeeff', 'hex');
    v_stale_operation_id bytea := decode('ffeeddccbbaa99887766554433221100', 'hex');
    v_denied_operation_id bytea := decode('102132435465768798a9bacbdcedfe0f', 'hex');
    v_operation_text text;
    v_stale_operation_text text;
    v_denied_operation_text text;
    v_genesis_hash bytea;
    v_head_hash bytea;
    v_head_sequence bigint;
    v_request_preimage bytea;
    v_stale_request_preimage bytea;
    v_denied_request_preimage bytea;
    v_event_preimage bytea;
    v_stale_event_preimage bytea;
    v_denied_event_preimage bytea;
    v_commit_time timestamptz;
    v_commit_ms bigint;
    v_result record;
    v_replay record;
    v_idempotency_conflict record;
    v_stale_result record;
    v_denied_result record;
    v_event_id uuid;
    v_count bigint;
BEGIN
    v_operation_text := encode(v_operation_id, 'hex');
    v_stale_operation_text := encode(v_stale_operation_id, 'hex');
    v_denied_operation_text := encode(v_denied_operation_id, 'hex');

    v_genesis_hash := public.digest(
        decode('575443522d5245564f434154494f4e2d47454e455349532d563100', 'hex')
        || pg_temp.str_v1(v_provider_id)
        || pg_temp.str_v1(v_scope_id),
        'sha256');

    INSERT INTO revocation.key_policies
        (scope_id, key_id, required_approvals, allowed_reason_codes, policy_version, active)
    VALUES
        (v_scope_id, 'key-2026-a', 0, ARRAY['compromise'], 'policy-v1', true);

    INSERT INTO revocation.scope_revokers
        (scope_id, principal_id, key_id, active, valid_from, valid_until, policy_version)
    VALUES
        (v_scope_id, v_principal_id, 'key-2026-a', true,
         clock_timestamp() - interval '5 minutes', NULL, 'policy-v1');

    v_commit_time := to_timestamp(
        floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint / 1000.0);
    v_commit_ms := floor(extract(epoch FROM v_commit_time) * 1000)::bigint;

    v_request_preimage :=
        decode('575443522d5245564f434154494f4e2d524551554553542d563100', 'hex')
        || int2send(1::smallint)
        || pg_temp.str_v1(v_provider_id)
        || pg_temp.str_v1(v_scope_id)
        || pg_temp.str_v1(v_operation_text)
        || pg_temp.str_v1('key-2026-a')
        || pg_temp.str_v1('compromise')
        || int8send(0::bigint)
        || v_genesis_hash
        || pg_temp.str_v1('ffeeddccbbaa99887766554433221100')
        || int2send(0::smallint);

    v_event_preimage :=
        decode('575443522d5245564f434154494f4e2d4556454e542d563100', 'hex')
        || int2send(1::smallint)
        || pg_temp.str_v1(v_provider_id)
        || pg_temp.str_v1(v_scope_id)
        || pg_temp.str_v1(v_operation_text)
        || pg_temp.str_v1('key-2026-a')
        || pg_temp.str_v1('compromise')
        || pg_temp.str_v1(v_principal_id)
        || int8send(0::bigint)
        || v_genesis_hash
        || int8send(v_commit_ms)
        || int8send(1::bigint);

    SELECT * INTO v_result
      FROM revocation.commit_operation_v1(
        v_provider_id, v_scope_id, v_operation_id, v_request_preimage,
        0, v_genesis_hash, 'key-2026-a', 'compromise', v_principal_id,
        ARRAY[]::text[], gen_random_uuid(), 1, v_commit_time,
        'policy-v1', 'decision-1', v_event_preimage);

    IF v_result.result_status <> 'committed'
       OR v_result.result_sequence <> 1
       OR v_result.replayed
    THEN
        RAISE EXCEPTION 'initial atomic commit failed: %', row_to_json(v_result);
    END IF;

    v_event_id := v_result.result_event_id;

    SELECT * INTO v_replay
      FROM revocation.commit_operation_v1(
        v_provider_id, v_scope_id, v_operation_id, v_request_preimage,
        0, v_genesis_hash, 'key-2026-a', 'compromise', v_principal_id,
        ARRAY[]::text[], gen_random_uuid(), 1, v_commit_time,
        'policy-v1', 'decision-replay', v_event_preimage);

    IF v_replay.result_status <> 'committed'
       OR NOT v_replay.replayed
       OR v_replay.result_event_id <> v_event_id
       OR v_replay.result_history_hash <> v_result.result_history_hash
    THEN
        RAISE EXCEPTION 'same-operation replay did not return the original durable result';
    END IF;

    SELECT * INTO v_idempotency_conflict
      FROM revocation.commit_operation_v1(
        v_provider_id, v_scope_id, v_operation_id,
        v_request_preimage || decode('00', 'hex'),
        0, v_genesis_hash, 'key-2026-a', 'compromise', v_principal_id,
        ARRAY[]::text[], gen_random_uuid(), 1, v_commit_time,
        'policy-v1', 'decision-conflict', v_event_preimage);

    IF v_idempotency_conflict.result_status <> 'idempotency-conflict'
       OR NOT v_idempotency_conflict.replayed
    THEN
        RAISE EXCEPTION 'same operation ID with changed payload was not rejected';
    END IF;

    v_stale_request_preimage :=
        decode('575443522d5245564f434154494f4e2d524551554553542d563100', 'hex')
        || int2send(1::smallint)
        || pg_temp.str_v1(v_provider_id)
        || pg_temp.str_v1(v_scope_id)
        || pg_temp.str_v1(v_stale_operation_text)
        || pg_temp.str_v1('key-2026-a')
        || pg_temp.str_v1('compromise')
        || int8send(0::bigint)
        || v_genesis_hash
        || pg_temp.str_v1('00112233445566778899aabbccddeeff')
        || int2send(0::smallint);

    v_stale_event_preimage :=
        decode('575443522d5245564f434154494f4e2d4556454e542d563100', 'hex')
        || int2send(1::smallint)
        || pg_temp.str_v1(v_provider_id)
        || pg_temp.str_v1(v_scope_id)
        || pg_temp.str_v1(v_stale_operation_text)
        || pg_temp.str_v1('key-2026-a')
        || pg_temp.str_v1('compromise')
        || pg_temp.str_v1(v_principal_id)
        || int8send(0::bigint)
        || v_genesis_hash
        || int8send(v_commit_ms)
        || int8send(1::bigint);

    SELECT * INTO v_stale_result
      FROM revocation.commit_operation_v1(
        v_provider_id, v_scope_id, v_stale_operation_id, v_stale_request_preimage,
        0, v_genesis_hash, 'key-2026-a', 'compromise', v_principal_id,
        ARRAY[]::text[], gen_random_uuid(), 1, v_commit_time,
        'policy-v1', 'decision-stale', v_stale_event_preimage);

    IF v_stale_result.result_status <> 'conflict'
       OR v_stale_result.result_denial_code <> 'stale-checkpoint'
    THEN
        RAISE EXCEPTION 'stale checkpoint was not rejected';
    END IF;

    SELECT sequence, history_hash
      INTO v_head_sequence, v_head_hash
      FROM revocation.scope_heads
     WHERE scope_id = v_scope_id;

    v_denied_request_preimage :=
        decode('575443522d5245564f434154494f4e2d524551554553542d563100', 'hex')
        || int2send(1::smallint)
        || pg_temp.str_v1(v_provider_id)
        || pg_temp.str_v1(v_scope_id)
        || pg_temp.str_v1(v_denied_operation_text)
        || pg_temp.str_v1('key-without-policy')
        || pg_temp.str_v1('compromise')
        || int8send(v_head_sequence)
        || v_head_hash
        || pg_temp.str_v1('11223344556677889900aabbccddeeff')
        || int2send(0::smallint);

    v_denied_event_preimage :=
        decode('575443522d5245564f434154494f4e2d4556454e542d563100', 'hex')
        || int2send(1::smallint)
        || pg_temp.str_v1(v_provider_id)
        || pg_temp.str_v1(v_scope_id)
        || pg_temp.str_v1(v_denied_operation_text)
        || pg_temp.str_v1('key-without-policy')
        || pg_temp.str_v1('compromise')
        || pg_temp.str_v1(v_principal_id)
        || int8send(v_head_sequence)
        || v_head_hash
        || int8send(v_commit_ms)
        || int8send(v_head_sequence + 1);

    SELECT * INTO v_denied_result
      FROM revocation.commit_operation_v1(
        v_provider_id, v_scope_id, v_denied_operation_id, v_denied_request_preimage,
        v_head_sequence, v_head_hash, 'key-without-policy', 'compromise', v_principal_id,
        ARRAY[]::text[], gen_random_uuid(), v_head_sequence + 1, v_commit_time,
        'policy-v1', 'decision-denied', v_denied_event_preimage);

    IF v_denied_result.result_status <> 'denied'
       OR v_denied_result.result_denial_code <> 'authorization-policy-denied'
    THEN
        RAISE EXCEPTION 'missing authorization policy was not denied';
    END IF;

    SELECT count(*) INTO v_count
      FROM revocation.events
     WHERE scope_id = v_scope_id;
    IF v_count <> 1 THEN
        RAISE EXCEPTION 'expected exactly one committed event, found %', v_count;
    END IF;

    SELECT count(*) INTO v_count
      FROM revocation.operations
     WHERE scope_id = v_scope_id;
    IF v_count <> 3 THEN
        RAISE EXCEPTION 'expected committed + stale-conflict + denied operations, found %', v_count;
    END IF;

    SELECT count(*) INTO v_count
      FROM revocation.security_audit
     WHERE scope_id = v_scope_id;
    IF v_count <> 4 THEN
        RAISE EXCEPTION 'expected four audit records including idempotency conflict, found %', v_count;
    END IF;

    BEGIN
        UPDATE revocation.events
           SET reason_code = 'tampered'
         WHERE event_id = v_event_id;
        RAISE EXCEPTION 'immutable event update unexpectedly succeeded';
    EXCEPTION WHEN SQLSTATE '55000' THEN
        NULL;
    END;
END;
$$;


-- Simulate a process crash before the caller's transaction commits. The nested
-- exception block rolls back the function's event, operation, and scope-head
-- writes. Retrying the same operation ID must then commit exactly once. A second
-- call after commit models a lost HTTP response and must replay the durable result.
DO $$
DECLARE
    provider_id text := 'provider.test';
    v_scope_id text := 'repo:crash-recovery';
    principal_id text := 'spiffe://example.test/workload/revoker';
    operation_id bytea := decode('2233445566778899aabbccddeeff0011', 'hex');
    operation_text text := '2233445566778899aabbccddeeff0011';
    genesis_hash bytea;
    request_preimage bytea;
    event_preimage bytea;
    commit_time timestamptz;
    commit_time_ms bigint;
    attempt_result record;
    committed_result record;
    replay_result record;
    row_count bigint;
BEGIN
    genesis_hash := public.digest(
        decode('575443522d5245564f434154494f4e2d47454e455349532d563100', 'hex')
        || pg_temp.str_v1(provider_id)
        || pg_temp.str_v1(v_scope_id),
        'sha256');

    INSERT INTO revocation.key_policies
        (scope_id, key_id, required_approvals, allowed_reason_codes, policy_version, active)
    VALUES
        (v_scope_id, 'key-crash', 0, ARRAY['compromise'], 'policy-v1', true);

    INSERT INTO revocation.scope_revokers
        (scope_id, principal_id, key_id, active, valid_from, valid_until, policy_version)
    VALUES
        (v_scope_id, principal_id, 'key-crash', true,
         clock_timestamp() - interval '5 minutes', NULL, 'policy-v1');

    request_preimage :=
        decode('575443522d5245564f434154494f4e2d524551554553542d563100', 'hex')
        || int2send(1::smallint)
        || pg_temp.str_v1(provider_id)
        || pg_temp.str_v1(v_scope_id)
        || pg_temp.str_v1(operation_text)
        || pg_temp.str_v1('key-crash')
        || pg_temp.str_v1('compromise')
        || int8send(0::bigint)
        || genesis_hash
        || pg_temp.str_v1('00112233445566778899aabbccddeeff')
        || int2send(0::smallint);

    commit_time := to_timestamp(
        floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint / 1000.0);
    commit_time_ms := floor(extract(epoch FROM commit_time) * 1000)::bigint;

    event_preimage :=
        decode('575443522d5245564f434154494f4e2d4556454e542d563100', 'hex')
        || int2send(1::smallint)
        || pg_temp.str_v1(provider_id)
        || pg_temp.str_v1(v_scope_id)
        || pg_temp.str_v1(operation_text)
        || pg_temp.str_v1('key-crash')
        || pg_temp.str_v1('compromise')
        || pg_temp.str_v1(principal_id)
        || int8send(0::bigint)
        || genesis_hash
        || int8send(commit_time_ms)
        || int8send(1::bigint);

    BEGIN
        SELECT * INTO attempt_result
          FROM revocation.commit_operation_v1(
            provider_id, v_scope_id, operation_id, request_preimage,
            0, genesis_hash, 'key-crash', 'compromise', principal_id,
            ARRAY[]::text[], gen_random_uuid(), 1, commit_time,
            'policy-v1', 'decision-crash-attempt', event_preimage);

        IF attempt_result.result_status <> 'committed' THEN
            RAISE EXCEPTION 'pre-crash attempt did not reach commit point: %',
                attempt_result.result_status;
        END IF;

        RAISE EXCEPTION USING
            ERRCODE = 'ZX001',
            MESSAGE = 'simulated process termination before transaction commit';
    EXCEPTION WHEN SQLSTATE 'ZX001' THEN
        NULL;
    END;

    SELECT count(*) INTO row_count
      FROM revocation.scope_heads
     WHERE revocation.scope_heads.scope_id = v_scope_id;
    IF row_count <> 0 THEN
        RAISE EXCEPTION 'pre-commit crash left a scope head behind';
    END IF;

    SELECT count(*) INTO row_count
      FROM revocation.operations
     WHERE revocation.operations.scope_id = v_scope_id;
    IF row_count <> 0 THEN
        RAISE EXCEPTION 'pre-commit crash left an operation record behind';
    END IF;

    commit_time := to_timestamp(
        floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint / 1000.0);
    commit_time_ms := floor(extract(epoch FROM commit_time) * 1000)::bigint;

    event_preimage :=
        decode('575443522d5245564f434154494f4e2d4556454e542d563100', 'hex')
        || int2send(1::smallint)
        || pg_temp.str_v1(provider_id)
        || pg_temp.str_v1(v_scope_id)
        || pg_temp.str_v1(operation_text)
        || pg_temp.str_v1('key-crash')
        || pg_temp.str_v1('compromise')
        || pg_temp.str_v1(principal_id)
        || int8send(0::bigint)
        || genesis_hash
        || int8send(commit_time_ms)
        || int8send(1::bigint);

    SELECT * INTO committed_result
      FROM revocation.commit_operation_v1(
        provider_id, v_scope_id, operation_id, request_preimage,
        0, genesis_hash, 'key-crash', 'compromise', principal_id,
        ARRAY[]::text[], gen_random_uuid(), 1, commit_time,
        'policy-v1', 'decision-crash-retry', event_preimage);

    IF committed_result.result_status <> 'committed'
       OR committed_result.replayed
       OR committed_result.result_sequence <> 1
    THEN
        RAISE EXCEPTION 'retry after pre-commit crash did not commit once';
    END IF;

    SELECT * INTO replay_result
      FROM revocation.commit_operation_v1(
        provider_id, v_scope_id, operation_id, request_preimage,
        0, genesis_hash, 'key-crash', 'compromise', principal_id,
        ARRAY[]::text[], gen_random_uuid(), 1, commit_time,
        'policy-v1', 'decision-lost-response-replay', event_preimage);

    IF replay_result.result_status <> 'committed'
       OR NOT replay_result.replayed
       OR replay_result.result_event_id <> committed_result.result_event_id
       OR replay_result.result_history_hash <> committed_result.result_history_hash
    THEN
        RAISE EXCEPTION 'post-commit lost-response replay did not return original receipt identity';
    END IF;

    SELECT count(*) INTO row_count
      FROM revocation.events
     WHERE revocation.events.scope_id = v_scope_id;
    IF row_count <> 1 THEN
        RAISE EXCEPTION 'crash recovery produced % events instead of one', row_count;
    END IF;
END;
$$;


-- The database primitive must reject a null expected sequence before creating
-- a scope head or recording any operation.
DO $$
BEGIN
    BEGIN
        PERFORM *
          FROM revocation.commit_operation_v1(
            'provider.test',
            'repo:null-sequence',
            decode('33445566778899aabbccddeeff001122', 'hex'),
            decode('01', 'hex'),
            NULL,
            decode(repeat('00', 32), 'hex'),
            'key-null-sequence',
            'compromise',
            'spiffe://example.test/workload/revoker',
            ARRAY[]::text[],
            gen_random_uuid(),
            1,
            clock_timestamp(),
            'policy-v1',
            'decision-null-sequence',
            decode('01', 'hex'));

        RAISE EXCEPTION 'null expected sequence was unexpectedly accepted';
    EXCEPTION WHEN SQLSTATE '22023' THEN
        NULL;
    END;
END;
$$;
