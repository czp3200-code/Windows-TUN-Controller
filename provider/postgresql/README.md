# PostgreSQL revocation authority storage

Status: transactional storage migration and SQL contract test foundation. This is not yet a deployed provider service.

## Requirements

- PostgreSQL 16 or later.
- pgcrypto installed by a database administrator.
- A dedicated non-login owner for the revocation schema and its SECURITY DEFINER commit function.
- A separate runtime role. The runtime role must not own the schema, tables, or function and must not inherit the owner role.
- A separately administered provider deployment, mTLS client identity mapping, and provider signing key held outside this database.

## Migration

Install pgcrypto and provision roles before applying the migration. Example role names below are placeholders and must be reconciled with the organization's database policy:

```sql
CREATE ROLE revocation_owner NOLOGIN;
CREATE ROLE revocation_runtime LOGIN;
CREATE ROLE revocation_policy_admin LOGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;
CREATE SCHEMA IF NOT EXISTS revocation AUTHORIZATION revocation_owner;
GRANT USAGE ON SCHEMA public TO revocation_owner;
```

Apply 001_revocation_provider.sql as revocation_owner (or a controlled migration identity that transfers ownership to it). Do not run the provider process as the schema owner.

After migration, grant the runtime role only the reads needed for checkpoint, operation, and history responses, plus execute permission on the atomic commit function:

```sql
GRANT USAGE ON SCHEMA revocation TO revocation_runtime;
GRANT SELECT ON revocation.scope_heads,
                revocation.operations,
                revocation.events
TO revocation_runtime;

GRANT EXECUTE ON FUNCTION revocation.commit_operation_v1(
    text, text, bytea, bytea, bigint, bytea, text, text, text, text[], uuid, bigint,
    timestamptz, text, text, bytea
) TO revocation_runtime;
```

Do not grant the runtime role direct INSERT, UPDATE, DELETE, or TRUNCATE on authoritative tables. Keep policy and approval provisioning under a separately authenticated administrator or approval service. The SQL function checks active key policy, revoker grant, policy version, reason code, approval expiry, approval consumption, and requester/approver separation inside the same transaction that commits the event.

## Atomic commit contract

The revocation.commit_operation_v1 function:
1. Computes the idempotency digest from the exact request preimage.
2. Computes the event digest from the exact canonical event preimage.
3. Creates the scope genesis row if absent, then locks that scope head with FOR UPDATE.
4. Resolves an existing operation ID before checking a new append. Same ID + same digest replays the durable result; same ID + different digest is an idempotency conflict.
5. Compares expected sequence and hash exactly.
6. Evaluates database-backed authorization and one-time approvals.
7. Inserts the immutable event, advances the scope head, stores the operation result, consumes approvals, and writes the audit record in one transaction.

The event row has update/delete rejection triggers. The database computes the history chain hash from the previous hash and the event digest; it does not accept a caller-supplied resulting hash.

## Critical limits

- The schema does not implement the HTTP API, mTLS certificate-to-principal mapping, provider signing, key rotation, or the .NET deployment host.
- The provider's signing key must not be stored in PostgreSQL. The production signer should be backed by a separately controlled KMS/HSM. A file-based development signer is not production custody.
- The schema's scope_heads row is not an independent anti-rollback witness. Restoring an old database backup can roll back the entire local database history. Production acceptance requires a separately administered monotonic witness or equivalent external append-only checkpoint, and restore tests that prove the provider refuses to serve a lower checkpoint.
- Approval rows require an independently authenticated provisioning path. This migration intentionally does not create an unauthenticated endpoint that accepts caller-asserted approvals.
- The migration's function is an atomic database primitive, not proof that the HTTP service is correctly authenticated or that the database host is independent of the client.

Production status remains NOT IMPLEMENTED until the provider service, external witness, secret custody, and real-host adversarial suite are deployed and verified.


## Contract tests currently run in CI

The PostgreSQL 16 contract job applies the migration and executes:

- `001_atomic_commit.sql`: first commit, same-operation replay, same operation ID with changed request digest, stale checkpoint, missing authorization policy, immutable event update rejection, null expected-sequence rejection, rollback before transaction commit followed by retry, and replay after commit to model a lost response.
- `002_concurrent_setup.sql` plus two independent `psql` sessions running `002_concurrent_append.sql`: both contenders start from the same sequence/hash. Exactly one must commit and exactly one must receive a stale-checkpoint conflict. `003_concurrent_assert.sql` checks the persisted head and event/operation counts.
- `005_authorization_lock_fixture.sql` plus `005_authorization_row_locks.sh`: independent PostgreSQL sessions prove that concurrent policy deactivation, revoker-grant deactivation, and approval consumption are blocked while their corresponding `FOR SHARE` / `FOR UPDATE` row locks are held.

The .NET test suite separately covers canonical request/event/history vectors, pinned P-256 checkpoint and receipt signatures, wrong provider/scope, altered fields, expired checkpoints, revoked signing keys, forged signatures, and an asynchronous POST timeout reported as an unknown outcome.

These tests validate the transaction primitive and client verifier. They do not establish production trust-domain independence, real mTLS identity mapping, KMS/HSM key custody, external anti-rollback protection, or a deployed HTTP provider.
