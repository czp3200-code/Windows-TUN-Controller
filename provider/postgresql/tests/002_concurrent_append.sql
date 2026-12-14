-- Invoke with psql -v operation_id=<32 lowercase hex chars>.
CREATE OR REPLACE FUNCTION pg_temp.str_v1(value text)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
AS $$
    SELECT int4send(octet_length(convert_to(value, 'UTF8')))
        || convert_to(value, 'UTF8');
$$;

CREATE OR REPLACE FUNCTION pg_temp.attempt_concurrent_append(p_operation_hex text)
RETURNS text
LANGUAGE plpgsql
AS $$
DECLARE
    provider_id text := 'provider.test';
    v_scope_id text := 'repo:concurrency';
    principal_id text := 'spiffe://example.test/workload/revoker';
    operation_id bytea;
    genesis_hash bytea;
    request_preimage bytea;
    event_preimage bytea;
    commit_time timestamptz;
    commit_time_ms bigint;
    current_sequence bigint;
    result_row record;
BEGIN
    IF length(p_operation_hex) <> 32 OR p_operation_hex !~ '^[0-9a-f]{32}$' THEN
        RAISE EXCEPTION 'invalid operation ID for concurrency fixture';
    END IF;

    operation_id := decode(p_operation_hex, 'hex');

    -- Hold the same per-scope row lock while both independent sessions contend.
    SELECT sequence INTO current_sequence
      FROM revocation.scope_heads
     WHERE revocation.scope_heads.scope_id = v_scope_id
     FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'concurrency scope was not initialized';
    END IF;

    PERFORM pg_sleep(1);

    genesis_hash := public.digest(
        decode('575443522d5245564f434154494f4e2d47454e455349532d563100', 'hex')
        || pg_temp.str_v1(provider_id)
        || pg_temp.str_v1(v_scope_id),
        'sha256');

    commit_time := to_timestamp(
        floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint / 1000.0);
    commit_time_ms := floor(extract(epoch FROM commit_time) * 1000)::bigint;

    request_preimage :=
        decode('575443522d5245564f434154494f4e2d524551554553542d563100', 'hex')
        || int2send(1::smallint)
        || pg_temp.str_v1(provider_id)
        || pg_temp.str_v1(v_scope_id)
        || pg_temp.str_v1(p_operation_hex)
        || pg_temp.str_v1('key-concurrency')
        || pg_temp.str_v1('compromise')
        || int8send(0::bigint)
        || genesis_hash
        || pg_temp.str_v1(p_operation_hex)
        || int2send(0::smallint);

    event_preimage :=
        decode('575443522d5245564f434154494f4e2d4556454e542d563100', 'hex')
        || int2send(1::smallint)
        || pg_temp.str_v1(provider_id)
        || pg_temp.str_v1(v_scope_id)
        || pg_temp.str_v1(p_operation_hex)
        || pg_temp.str_v1('key-concurrency')
        || pg_temp.str_v1('compromise')
        || pg_temp.str_v1(principal_id)
        || int8send(0::bigint)
        || genesis_hash
        || int8send(commit_time_ms)
        || int8send(1::bigint);

    SELECT * INTO result_row
      FROM revocation.commit_operation_v1(
        provider_id, v_scope_id, operation_id, request_preimage,
        0, genesis_hash, 'key-concurrency', 'compromise', principal_id,
        ARRAY[]::text[], gen_random_uuid(), 1, commit_time,
        'policy-v1', 'decision-' || p_operation_hex, event_preimage);

    RETURN result_row.result_status;
END;
$$;

SELECT pg_temp.attempt_concurrent_append(:'operation_id') AS outcome;
