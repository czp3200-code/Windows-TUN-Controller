DO $$
DECLARE
 provider_id text := 'provider.test'; scope_id text := 'repo:authorization-locks'; genesis_hash bytea;
BEGIN
 genesis_hash := public.digest(decode('575443522d5245564f434154494f4e2d47454e455349532d563100','hex') || revocation.protocol_v1_string(provider_id) || revocation.protocol_v1_string(scope_id),'sha256');
 INSERT INTO revocation.key_policies(scope_id,key_id,required_approvals,allowed_reason_codes,policy_version,active) VALUES(scope_id,'key-locks',1,ARRAY['compromise'],'policy-lock-v1',true);
 INSERT INTO revocation.scope_revokers(scope_id,principal_id,key_id,active,valid_from,valid_until,policy_version) VALUES(scope_id,'spiffe://example.test/workload/revoker','key-locks',true,clock_timestamp()-interval '5 minutes',NULL,'policy-lock-v1');
 INSERT INTO revocation.approvals(scope_id,approval_ref,key_id,approver_principal,policy_version,issued_at,expires_at) VALUES(scope_id,'approval:lock-test','key-locks','spiffe://example.test/workload/approver','policy-lock-v1',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '5 minutes');
 INSERT INTO revocation.scope_heads(scope_id,sequence,history_hash,updated_at) VALUES(scope_id,0,genesis_hash,clock_timestamp());
END;
$$;
