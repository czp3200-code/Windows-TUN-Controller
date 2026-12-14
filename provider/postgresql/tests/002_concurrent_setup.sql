-- Prepare one scope with two valid concurrent revocation requests.
DO $$
DECLARE
    provider_id text := 'provider.test';
    scope_id text := 'repo:concurrency';
    genesis_hash bytea;
BEGIN
    genesis_hash := public.digest(
        decode('575443522d5245564f434154494f4e2d47454e455349532d563100', 'hex')
        || int4send(octet_length(convert_to(provider_id, 'UTF8')))
        || convert_to(provider_id, 'UTF8')
        || int4send(octet_length(convert_to(scope_id, 'UTF8')))
        || convert_to(scope_id, 'UTF8'),
        'sha256');

    INSERT INTO revocation.key_policies
        (scope_id, key_id, required_approvals, allowed_reason_codes, policy_version, active)
    VALUES
        (scope_id, 'key-concurrency', 0, ARRAY['compromise'], 'policy-v1', true);

    INSERT INTO revocation.scope_revokers
        (scope_id, principal_id, key_id, active, valid_from, valid_until, policy_version)
    VALUES
        (scope_id, 'spiffe://example.test/workload/revoker', 'key-concurrency',
         true, clock_timestamp() - interval '5 minutes', NULL, 'policy-v1');

    INSERT INTO revocation.scope_heads(scope_id, sequence, history_hash, updated_at)
    VALUES (scope_id, 0, genesis_hash, clock_timestamp());
END;
$$;
