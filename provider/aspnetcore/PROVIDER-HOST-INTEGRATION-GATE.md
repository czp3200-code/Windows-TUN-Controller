# Provider Host Integration Gate: Database and Identity Preconditions

Status: engineering gate / audit findings. This document is not an implemented HTTP service and does not claim production readiness.

## Superseding validation status — 2026-12-14

This section supersedes the earlier “validation pending” paragraph and the earlier baseline reference below. Those statements describe the pre-fix state and must not be read as the current result.

- Current PR #6 head: `0db3c6b40a566bbeb0bae7577977d0f17bd1fd8b`.
- Exact-head GitHub Actions run: [49261865770](https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49261865770), completed successfully.
- Windows and Ubuntu build/test jobs passed.
- PostgreSQL 16 schema, atomicity, concurrent append, event-preimage mismatch, and authorization-row-lock tests passed.
- `005_authorization_row_locks.sh` uses independent PostgreSQL sessions and a real held transaction lock; policy, revoker-grant, and approval-row mutations are shown to block while the corresponding authorization locks are held.
- `004_event_preimage_mismatch.sql` proves a changed authoritative event field/preimage is rejected with no partial event/operation/head writes.

**Decision:** the two database prerequisites that blocked beginning Host implementation are now satisfied by current-head CI evidence. ASP.NET Core Host implementation may begin. This does **not** authorize production exposure, deployment, or certification.

The current repository still contains only this gate document under `provider/aspnetcore/`; no ASP.NET Core Host project or HTTP endpoint implementation exists yet.

## Next implementation boundary

Build a separate, minimal ASP.NET Core provider-host project. Keep it disabled by default and bind development/test execution to loopback only. Do not add a public listener, production deployment manifest, permissive certificate callback, caller-controlled principal, unauthenticated approval endpoint, or development key presented as production custody.

Implementation should be staged in this order:

1. Define host project and dependency boundaries without changing the existing Windows read-only collector or CLI behavior.
2. Implement strict protocol-v1 request/response parsing and bounded request handling.
3. Implement mandatory mTLS validation and explicit certificate-thumbprint/SAN-to-principal mapping; fail closed for missing, invalid, revoked, ambiguous, or unmapped identities.
4. Implement a dedicated non-owner PostgreSQL runtime role with parameterized Npgsql access and no direct DML on authoritative tables.
5. Implement checkpoint and operation replay reads from durable rows; preserve original immutable event/receipt fields on replay.
6. Add an `IProviderReceiptSigner` abstraction. Tests use isolated ephemeral keys only; production requires a separately managed non-exportable KMS/HSM key.
7. Add host integration tests for authentication, identity mapping, request validation, SQL status mapping, idempotency, lost-response recovery, and fail-closed behavior.

The independent monotonic witness, production KMS/HSM custody, independently authenticated approval provisioning, separate trust-domain deployment, and restore/rollback verification remain production blockers. Do not claim these are implemented by the database CI.

## Historical pre-fix findings

The remaining sections below preserve the original audit rationale and acceptance contract. Their descriptions of unlocked authorization reads and unverified event preimages refer to the earlier pre-fix baseline; the current SQL implementation and current-head CI results above supersede those descriptions where they conflict.

## 1. Decision

Do not expose `revocation.commit_operation_v1` through an ASP.NET Core endpoint until the database authorization snapshot and canonical-event binding gaps below are resolved and covered by PostgreSQL concurrency tests.

The current database function correctly serializes competing append operations through `scope_heads ... FOR UPDATE`. That lock does not, by itself, serialize policy-administrator changes to `key_policies`, `scope_revokers`, or `approvals`. The provider host must not treat a pre-read authorization decision as authoritative.

## 2. Findings to close before HTTP exposure

### P0 — Authorization rows are not locked as one commit-time decision

Current function behavior:
- Reads `key_policies` without a row lock.
- Evaluates `scope_revokers` with an `EXISTS` subquery without locking the matching grant row.
- Counts eligible `approvals` without locking the exact approval rows before consuming them.

The per-scope head lock prevents two append operations in the same scope from committing concurrently. It does not prevent a separate policy-administration transaction from changing a policy or revoker grant while the commit function is evaluating authorization.

Required correction:
1. Read the selected active key-policy row with `FOR SHARE` (or an explicitly documented stronger lock) and keep that lock until the transaction commits.
2. Lock the matching active revoker-grant row with `FOR SHARE`; the authorization decision must be based on the locked row, not an unlocked `EXISTS` snapshot.
3. Select eligible approval rows in deterministic `approval_ref` order with `FOR UPDATE` before counting them. Verify exact reference cardinality, requester/approver separation, policy version, expiry and unused status from those locked rows.
4. Consume only the exact locked approval references in the same transaction.
5. Add two-session PostgreSQL tests racing a revoke-grant/policy change against an append, and two different operations attempting to consume the same approval. Assert a serializable outcome: either the append commits under the policy snapshot it locked, or it is denied/conflicted after the policy change; no approval may be consumed twice.

A pre-read by the HTTP service is not a substitute for these locks. The SQL transaction remains the authorization linearization point.

### P0 — Canonical event bytes are not proven to match event columns

The commit function receives both structured event fields and `p_event_preimage`, then hashes the supplied preimage. The function stores structured columns alongside that digest, but does not itself prove that the preimage encodes those exact column values in protocol-v1 field order.

Required correction:
- Make the canonical event preimage a database-verifiable value. Prefer computing it inside PostgreSQL from the authoritative transaction fields using the exact protocol-v1 domain separator, U16/I64 big-endian encodings, length-prefixed ASCII strings and raw 32-byte prior hash.
- If canonical encoding remains in the trusted host, explicitly narrow the DB trust boundary and add a database-side consistency verifier before allowing the runtime role to invoke the function. Do not silently assume that two caller-supplied representations match.
- Add negative SQL tests where one field in the preimage differs from the structured argument (provider, scope, operation ID, key ID, reason, principal, prior sequence/hash, commit time or event sequence). Every mismatch must abort without writing an event, operation success, head advancement or consumed approval.

The receipt signer must sign the event digest recomputed from the authoritative committed event fields, not a host-created object that can diverge from the stored row.

### P1 — Operation replay must return the original authoritative event

The SQL function returns the original operation status, event ID, sequence and history hash for a same-digest replay. The host still needs an explicit read path that loads the original immutable event row and reconstructs the original receipt fields. It must not regenerate commit time, principal, policy version, decision ID or event ID during replay.

Add tests for:
- POST commits, response is dropped, GET operation returns byte-for-byte equivalent canonical event and receipt fields.
- Same operation ID with changed request digest returns an idempotency conflict and never a receipt.
- A denied/conflict operation remains terminal and cannot later be converted to committed by replaying the same operation ID.

## 3. ASP.NET Core host contract after the gates close

### Required endpoints

- `GET /v1/scopes/{scopeId}/checkpoint`
- `POST /v1/scopes/{scopeId}/operations`
- `GET /v1/scopes/{scopeId}/operations/{operationId}`

The host must implement the existing protocol-v1 JSON contract exactly. It must reject unknown protocol versions, duplicate JSON properties, unknown fields, invalid identifiers, oversized bodies, invalid hex, duplicate authorization references, malformed operation IDs, and path/body scope mismatch.

### mTLS identity

- Kestrel must require a client certificate on every non-health API endpoint.
- Certificate chain, validity, EKU, key usage, revocation status and configured trust roots must be checked. No permissive certificate-validation callback is allowed.
- Map a validated certificate to one immutable provider principal using an explicit, administratively provisioned mapping (certificate SHA-256 thumbprint and/or constrained SAN URI). Never use a caller-supplied `principalId`, subject display name, or arbitrary certificate CN as the authorization principal.
- Unknown, expired, revoked, ambiguous or unmapped certificates fail closed.
- Mapping changes and certificate revocation must have an explicit propagation/refresh bound and audit trail.
- Health endpoints must not disclose database state, signer state, certificate mappings or secrets.

### Database boundary

- Use a dedicated non-owner PostgreSQL runtime role.
- Grant only the exact SELECT statements required for checkpoint, operation replay and event reconstruction, plus EXECUTE on the hardened commit function.
- No direct DML rights on authoritative tables.
- Use parameterized Npgsql commands, bounded connection/command timeouts, cancellation propagation and strict mapping of SQL result statuses.
- A database exception after a commit may have an unknown outcome. The client must resolve the same operation ID; the host must never create a replacement operation or claim denial merely because the response path failed.

### Signing boundary

Define an `IProviderReceiptSigner` abstraction that signs the exact canonical checkpoint/receipt bytes using P-256 and returns fixed-width low-S P1363 signatures.

- Production implementation: non-exportable KMS/HSM-backed key, with explicit key ID, rotation overlap and revocation distribution.
- Development/test implementation: isolated ephemeral test key only; never a file-based private key presented as production custody.
- Startup must fail if the configured production signer is unavailable, has the wrong algorithm/key size, or cannot report its active key ID.
- Signing happens only after the committed event can be reconstructed from durable authoritative state. A crash after DB commit but before response must be recoverable by re-signing the same immutable receipt fields.

### Checkpoint freshness and anti-rollback

A signed database checkpoint is not independent evidence against restoration of an old database backup. Before production acceptance, each checkpoint must be compared with a separately administered monotonic witness or equivalent external append-only service. A lower sequence, same-sequence/different-hash state, missing witness response or stale witness lease must fail closed.

## 4. Host acceptance tests

Before claiming an HTTP provider implementation:
1. HTTPS only; TLS hostname and certificate validation cannot be disabled.
2. Missing, invalid, expired, revoked, wrong-EKU and unmapped client certificates are rejected.
3. Valid certificate maps to exactly one configured principal; request body cannot override it.
4. Scope/path/body mismatch and malformed/duplicate JSON properties are rejected.
5. Request and response size limits and end-to-end deadlines are enforced.
6. SQL policy/grant/approval concurrency tests prove a single commit-time authorization snapshot.
7. Event preimage mismatch tests prove DB columns and signed digest cannot diverge.
8. Commit-then-drop-response followed by operation lookup returns the original event/receipt.
9. Signer outage, witness outage, database restore rollback and key rotation/revocation all fail closed.
10. Tests run against a separately provisioned integration environment in addition to CI containers.

## 5. Current truthful status

Implemented at the recorded baseline:
- Protocol-v1 canonical request/event/checkpoint/receipt primitives.
- .NET async client and pinned-provider signature verification.
- PostgreSQL append transaction and existing concurrency/crash/idempotency contract tests.

Not implemented:
- ASP.NET Core provider host.
- mTLS validation and certificate-to-principal mapping.
- Production KMS/HSM signer.
- Independent approval provisioning service.
- External monotonic witness.
- Separate deployment and cross-trust-domain restore/rollback tests.

PR #6 must remain Draft / Open / Unmerged. Production status remains HOLD / UNKNOWN. No system network configuration is to be modified.
