#!/usr/bin/env bash
set -euo pipefail
export PGHOST=127.0.0.1 PGPORT=5432 PGUSER=postgres PGDATABASE=revocation_test
output_file=/tmp/authorization-function-lock-holder.log
rm -f "$output_file"
psql -v ON_ERROR_STOP=1 -X -f provider/postgresql/tests/005_authorization_lock_holder.sql >"$output_file" 2>&1 &
LOCK_PID=$!
for _ in $(seq 1 100); do
  if grep -q LOCK_HELD "$output_file"; then break; fi
  if ! kill -0 "$LOCK_PID" 2>/dev/null; then cat "$output_file"; echo "authorization function failed before holding locks" >&2; exit 1; fi
  sleep 0.05
done
if ! grep -q LOCK_HELD "$output_file"; then cat "$output_file"; echo "timed out waiting for authorization function locks" >&2; exit 1; fi
assert_blocked() {
  local label="$1"
  local sql="$2"
  local log="/tmp/authorization-function-${label}.log"
  if psql -v ON_ERROR_STOP=1 -X -c "SET lock_timeout = '300ms'; ${sql}" >"$log" 2>&1; then
    cat "$log"; echo "${label}: mutation bypassed authorization transaction lock" >&2; wait "$LOCK_PID"; return 1
  fi
  if ! grep -q "canceling statement due to lock timeout" "$log"; then
    cat "$log"; echo "${label}: mutation failed for unexpected reason" >&2; wait "$LOCK_PID"; return 1
  fi
  echo "${label}: concurrent mutation blocked by live commit_operation_v1 transaction"
}
assert_blocked policy "UPDATE revocation.key_policies SET active = false WHERE scope_id = 'repo:authorization-locks' AND key_id = 'key-locks'"
assert_blocked grant "UPDATE revocation.scope_revokers SET active = false WHERE scope_id = 'repo:authorization-locks' AND principal_id = 'spiffe://example.test/workload/revoker' AND key_id = 'key-locks'"
assert_blocked approval "UPDATE revocation.approvals SET consumed_by_operation_id = decode('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','hex'), consumed_at = clock_timestamp() WHERE scope_id = 'repo:authorization-locks' AND approval_ref = 'approval:lock-test'"
wait "$LOCK_PID"
cat "$output_file"
