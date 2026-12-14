#!/usr/bin/env bash
set -euo pipefail
export PGHOST=127.0.0.1 PGPORT=5432 PGUSER=postgres PGDATABASE=revocation_test
wait_for_lock_marker() {
  local output_file="$1"
  for _ in $(seq 1 100); do
    if grep -q LOCK_HELD "$output_file"; then return 0; fi
    if ! kill -0 "$LOCK_PID" 2>/dev/null; then cat "$output_file"; echo "lock holder exited early" >&2; return 1; fi
    sleep 0.05
  done
  cat "$output_file"; echo "timed out waiting for lock holder" >&2; return 1
}
assert_update_blocked() {
  local label="$1" lock_sql="$2" update_sql="$3"
  local output_file="/tmp/authorization-lock-\${label}.log"
  local update_file="/tmp/authorization-update-\${label}.log"
  rm -f "$output_file" "$update_file"
  psql -v ON_ERROR_STOP=1 -X -q -c "BEGIN; \${lock_sql}; SELECT 'LOCK_HELD'; SELECT pg_sleep(2); COMMIT;" >"$output_file" 2>&1 &
  LOCK_PID=$!
  wait_for_lock_marker "$output_file"
  if psql -v ON_ERROR_STOP=1 -X -c "SET lock_timeout = '300ms'; \${update_sql}" >"$update_file" 2>&1; then
    cat "$update_file"; echo "\${label}: mutation bypassed lock" >&2; wait "$LOCK_PID"; return 1
  fi
  if ! grep -q "canceling statement due to lock timeout" "$update_file"; then
    cat "$update_file"; echo "\${label}: unexpected failure reason" >&2; wait "$LOCK_PID"; return 1
  fi
  wait "$LOCK_PID"
  echo "\${label}: competing mutation correctly blocked"
}
assert_update_blocked policy "SELECT 1 FROM revocation.key_policies WHERE scope_id = 'repo:authorization-locks' AND key_id = 'key-locks' FOR SHARE" "UPDATE revocation.key_policies SET active = false WHERE scope_id = 'repo:authorization-locks' AND key_id = 'key-locks'"
assert_update_blocked grant "SELECT 1 FROM revocation.scope_revokers WHERE scope_id = 'repo:authorization-locks' AND principal_id = 'spiffe://example.test/workload/revoker' AND key_id = 'key-locks' FOR SHARE" "UPDATE revocation.scope_revokers SET active = false WHERE scope_id = 'repo:authorization-locks' AND principal_id = 'spiffe://example.test/workload/revoker' AND key_id = 'key-locks'"
assert_update_blocked approval "SELECT 1 FROM revocation.approvals WHERE scope_id = 'repo:authorization-locks' AND approval_ref = 'approval:lock-test' FOR UPDATE" "UPDATE revocation.approvals SET consumed_by_operation_id = decode('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'hex'), consumed_at = clock_timestamp() WHERE scope_id = 'repo:authorization-locks' AND approval_ref = 'approval:lock-test'"
