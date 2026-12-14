DO $$
DECLARE
 provider_id text := 'provider.test'; scope_id text := 'repo:authorization-locks';
 principal_id text := 'spiffe://example.test/workload/revoker';
 operation_id bytea := decode('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','hex');
 genesis_hash bytea; commit_time timestamptz; commit_time_ms bigint;
 event_preimage bytea; result_row record;
BEGIN
 SELECT history_hash INTO genesis_hash FROM revocation.scope_heads WHERE scope_heads.scope_id = 'repo:authorization-locks';
 commit_time := to_timestamp(floor(extract(epoch FROM clock_timestamp())*1000)::bigint/1000.0);
 commit_time_ms := floor(extract(epoch FROM commit_time)*1000)::bigint;
 event_preimage := decode('575443522d5245564f434154494f4e2d4556454e542d563100','hex')
  || int2send(1::smallint) || revocation.protocol_v1_string(provider_id)
  || revocation.protocol_v1_string(scope_id) || revocation.protocol_v1_string(encode(operation_id,'hex'))
  || revocation.protocol_v1_string('key-locks') || revocation.protocol_v1_string('compromise')
  || revocation.protocol_v1_string(principal_id) || int8send(0::bigint) || genesis_hash
  || int8send(commit_time_ms) || int8send(1::bigint);
 SELECT * INTO result_row FROM revocation.commit_operation_v1(
  provider_id,scope_id,operation_id,decode('01','hex'),0,genesis_hash,'key-locks','compromise',
  principal_id,ARRAY['approval:lock-test']::text[],gen_random_uuid(),1,commit_time,
  'policy-lock-v1','decision-lock-test',event_preimage);
 IF result_row.result_status <> 'committed' THEN RAISE EXCEPTION 'lock holder operation did not commit: %',result_row.result_status; END IF;
 RAISE NOTICE 'LOCK_HELD';
 PERFORM pg_sleep(3);
END;
$$;
