# External Revocation Provider Protocol v1

Status: implementation contract proposal; NOT deployed and NOT production-certified.

This specification is the next implementation boundary for PR #6. It deliberately separates:
- the remote authority that authenticates and commits revocation events;
- the client adapter that verifies provider identity, signatures, checkpoints and receipts;
- the local JSONL journal, which is only a rebuildable cache.

A provider implementation is not accepted merely because it implements the current synchronous `IEvidenceRevocationHighWaterAnchor`. That interface is a test seam only.

## 1. Security invariants

1. Only the provider's authorization policy can authorize a revocation. A client cannot authorize itself by constructing a journal record, hash, sequence, receipt, or checkpoint.
2. Provider history is append-only. Sequence numbers are contiguous and never decrease or get reused.
3. Every event is bound to one tenant/repository scope, one key ID, one operation ID, one requesting principal, and one expected prior checkpoint.
4. The provider commits an event and its idempotency result in one durable transaction.
5. A lost response is an unknown outcome. The client resolves it by operation ID; it never guesses from the local journal.
6. The client accepts only provider-authenticated snapshots, receipts, and history pages from a pinned provider identity.
7. Local journal state is never used to advance, repair, or override provider state.
8. Provider outage, timeout, malformed data, signature failure, identity mismatch, stale version, or unresolved operation means fail closed for evidence acceptance.
9. Authentication credentials and signing keys are not stored in the journal directory, its backups, or the same local trust domain.
10. The provider's own database, signing key, authorization policy, and audit history must have independently controlled backup, access, rotation, and recovery.

## 2. Trust and deployment boundary

The provider MUST run in a separately administered trust domain from the Windows client and local journal. A provider process on the same workstation, using a key or credential readable by the same local principal, is not an independent anchor for a compromised-workstation threat model.

Required production deployment properties:
- TLS 1.2+ (TLS 1.3 preferred), strict hostname validation, no disabled certificate checks.
- Workload/client authentication using a narrowly scoped identity (prefer mTLS or short-lived workload identity); no long-lived shared bearer token embedded in the application.
- Separate provider signing key, preferably non-exportable in an HSM/KMS; signing key ID and rotation overlap are explicit.
- Durable transactional database with unique constraints and atomic compare-and-append; provider replicas must share one consistency domain.
- Append-only security audit trail and separately protected backups.
- Explicit authorization policy and operator recovery procedure.
- Rate limits, request size limits, bounded request deadlines, and health/readiness checks.

The repository currently has no selected provider account, deployment host, workload identity, HSM/KMS key, or production secret material. Therefore this document does not claim that a live provider can be deployed from repository access alone. The first concrete provider adapter must be paired with a separately provisioned service and credentials; do not substitute an in-process fake or local file for it.

## 3. Wire protocol

Base path: `/v1`. All requests and responses use UTF-8 JSON. Unknown protocol versions, duplicate JSON property names, unknown critical fields, invalid Unicode, and oversized bodies are rejected. All timestamps are UTC RFC 3339 with explicit offset. Identifiers are case-sensitive ASCII strings with documented length limits.

### 3.1 Read checkpoint

`GET /v1/scopes/{scopeId}/checkpoint`

Response fields:
- `protocolVersion`: integer, exactly 1.
- `providerId`: stable provider identity.
- `scopeId`: exact requested scope.
- `sequence`: non-negative signed 64-bit integer.
- `historyHash`: 32-byte SHA-256 digest encoded as lowercase hex.
- `checkpointId`: unique immutable checkpoint identifier.
- `issuedAtUnixMs`, `expiresAtUnixMs`: signed 64-bit UTC Unix milliseconds assigned by the provider; `expiresAtUnixMs` must be greater than `issuedAtUnixMs` and the lifetime is bounded by client policy.
- `signingKeyId`: provider signing-key identifier.
- `signature`: signature over the canonical checkpoint envelope.

The client pins the expected `providerId` and a trust root/key set out-of-band. A TLS connection or a valid signature from an untrusted key is not sufficient. Client wall-clock time is not authoritative; time validation must use a trusted time source and a configured skew bound. An expired or future-dated checkpoint is rejected.

### 3.2 Submit authorized revocation

`POST /v1/scopes/{scopeId}/operations`

Request fields:
- `protocolVersion`: exactly 1.
- `operationId`: client-generated cryptographically random 128-bit or stronger identifier, stable across all retries.
- `scopeId`: exact scope.
- `keyId`: exact key identifier to revoke.
- `reasonCode`: enumerated policy value; free-form detail is supplementary only.
- `expectedSequence` and `expectedHistoryHash`: exact prior checkpoint observed by the caller.
- `requestNonce`: fresh random nonce for audit correlation.
- `requestedAt`: advisory client timestamp only; never authorization evidence.
- `authorizationContext`: provider-defined references to approval/quorum evidence; never caller-asserted booleans such as `approved: true`.

The provider authenticates the caller and evaluates policy independently. It atomically verifies the expected sequence AND hash, verifies the operation ID has not been used with another payload, commits the canonical event, advances the checkpoint, and persists the operation result. A stale checkpoint returns a conflict without mutation. An unauthorized request returns a denial without mutation.

Success returns a signed durable receipt binding:
- provider ID, scope ID, operation ID, canonical event digest;
- prior sequence/hash and resulting sequence/hash;
- provider-assigned commitTimeUnixMs and immutable event ID;
- authorization policy/version and decision identifier;
- signing key ID and signature.

The server must not accept a client-supplied sequence, resulting hash, commit time, or receipt.

### 3.3 Resolve an uncertain operation

`GET /v1/scopes/{scopeId}/operations/{operationId}`

Results are exactly one of:
- `committed`: return the original signed receipt and event identity;
- `denied`: return an authenticated denial record;
- `not-found`: provider asserts no durable operation record exists at the read's linearization point;
- `pending`: only if the provider can prove a durable pending state and define its terminal resolution.

Same operation ID + same canonical request digest returns the original result. Same operation ID + different digest is an idempotency conflict and MUST never be interpreted as a retry. A timeout after POST is always unresolved until this endpoint or an equivalent authoritative history lookup resolves it.

### 3.4 Read authoritative history

`GET /v1/scopes/{scopeId}/history?checkpointId={id}&afterSequence={n}`

Every page is bound to one immutable checkpoint ID and includes:
- provider ID, scope ID, checkpoint ID, checkpoint sequence/hash;
- first and last sequence in the page;
- canonical events and their event hashes;
- continuation token bound to that checkpoint;
- page signature.

The provider must reject continuation tokens from another scope or checkpoint. The client verifies every event, contiguous sequence, previous hash, final checkpoint hash, provider identity, and signature before rebuilding its local mirror. If the provider cannot serve the complete history needed for recovery, the client remains fail-closed.

## 4. Canonicalization and cryptographic binding

Protocol v1 MUST NOT sign arbitrary serializer output or ordinary JSON text. It uses a versioned, domain-separated, length-prefixed binary encoding. All integers have explicit widths and byte order; all digests are raw 32-byte values.

Primitive encodings:
- `U16(n)`: exactly 2 bytes, unsigned big-endian.
- `I64(n)`: exactly 8 bytes, signed two's-complement big-endian; sequences and Unix milliseconds MUST be non-negative.
- `B32(h)`: exactly 32 raw bytes.
- `STR(s)`: NFC-normalize the string, encode as strict UTF-8, then prefix with a 4-byte unsigned big-endian byte length. Reject invalid Unicode, over-limit values, and embedded NUL. Provider/scope/key/operation/principal identifiers are ASCII-only.
- Domain separators are the exact ASCII bytes shown below, including the trailing NUL byte.

The idempotency request digest is distinct from the committed event digest because provider-assigned principal, commit time and sequence do not exist at submission time. Its v1 preimage is:

`ASCII("WTCR-REVOCATION-REQUEST-V1\\0") || U16(protocolVersion) || STR(providerId) || STR(scopeId) || STR(operationId) || STR(keyId) || STR(reasonCode) || I64(expectedSequence) || B32(expectedHistoryHash) || STR(requestNonce) || U16(authorizationReferenceCount) || STR(authorizationReference[0]) ... STR(authorizationReference[n-1])`

Authorization references are unique, ASCII identifiers sorted by their unsigned UTF-8 byte sequence. The count is limited to 64. Empty authorization references are represented by a zero count. `requestedAt` and free-form explanatory text are excluded because they are advisory and must not affect authorization. The provider derives the authenticated principal from the transport identity and records it in the committed event. The provider MUST persist this request digest with the operation ID before it can return a terminal result.

The authoritative history hash is a separate chain over committed event digests:

- Genesis: `SHA-256(ASCII("WTCR-REVOCATION-GENESIS-V1\\0") || STR(providerId) || STR(scopeId))`.
- Event N: `SHA-256(ASCII("WTCR-REVOCATION-CHAIN-V1\\0") || B32(previousHistoryHash) || B32(eventDigestN))`.

The provider's checkpoint history hash is the chain hash after its stated sequence. Sequence zero uses the genesis hash. A client recomputes this chain from verified events; it never trusts a caller-supplied history hash.

Event digest v1 is exactly:

`SHA-256(ASCII("WTCR-REVOCATION-EVENT-V1\\0") || U16(protocolVersion) || STR(providerId) || STR(scopeId) || STR(operationId) || STR(keyId) || STR(reasonCode) || STR(principalId) || I64(expectedSequence) || B32(expectedHistoryHash) || I64(providerCommitTimeUnixMsUnixMs) || I64(eventSequence))`

There are no omitted or reordered fields. The provider derives principal ID from the authenticated identity, commit time from its trusted clock, and event sequence from the authoritative transaction; the caller cannot supply or override those fields.

Checkpoint signature input is:
`ASCII("WTCR-REVOCATION-CHECKPOINT-V1\\0") || U16(protocolVersion) || STR(providerId) || STR(scopeId) || I64(sequence) || B32(historyHash) || STR(checkpointId) || I64(issuedAtUnixMs) || I64(expiresAtUnixMs) || STR(signingKeyId)`

Receipt signature input is:
`ASCII("WTCR-REVOCATION-RECEIPT-V1\\0") || U16(protocolVersion) || STR(providerId) || STR(scopeId) || STR(operationId) || B32(eventDigest) || I64(priorSequence) || B32(priorHistoryHash) || I64(resultSequence) || B32(resultHistoryHash) || STR(eventId) || I64(commitTimeUnixMs) || STR(policyVersion) || STR(decisionId) || STR(signingKeyId)`

History page signature input is:
`ASCII("WTCR-REVOCATION-HISTORY-PAGE-V1\\0") || U16(protocolVersion) || STR(providerId) || STR(scopeId) || STR(checkpointId) || I64(checkpointSequence) || B32(checkpointHash) || I64(firstSequence) || I64(lastSequence) || B32(pageContentHash) || STR(continuationTokenOrEmpty) || STR(signingKeyId)`

Use ECDSA P-256 with SHA-256 for v1. Signature encoding is fixed-width IEEE P1363 (r || s), exactly 64 bytes. Signatures MUST be normalized to low-S form; verifiers reject high-S signatures. The signature covers the exact canonical bytes above, not a JSON representation. Trust-root pinning, key rotation, key revocation, and overlap windows are separately specified; never trust a key merely because the response names it.

### Idempotency request digest test vector

| Field | Value |
|---|---|
| protocolVersion | 1 |
| providerId | `provider.test` |
| scopeId | `repo:owner/name` |
| operationId | `00112233445566778899aabbccddeeff` |
| keyId | `key-2026-a` |
| reasonCode | `compromise` |
| expectedSequence | 7 |
| expectedHistoryHash | `11` repeated 32 times |
| requestNonce | `ffeeddccbbaa99887766554433221100` |
| authorization references | `approval:abc`, `ticket:123` (canonical sorted order) |
| canonical preimage length | 237 bytes |
| expected SHA-256 | `98f3a73fa6d42dab2845cedb944edec36c8a4e85c85d535631dd5c63d1d4c098` |

### History hash test vectors

For `providerId=provider.test` and `scopeId=repo:owner/name`:

- Sequence-zero genesis hash: `64f208d1c2328fc862d1a9eda0bfabf06a313847ca5c5f3e6b56bf2f992a57be`.
- Given the event digest from the event vector above, the sequence-one history hash is `e5f035fa7d9c2c5f5b3823c318c3aaa0a9810db8eeeb8e60db2bf3f9d8813b86`.

### Event digest test vector

This vector is normative and must be implemented identically by provider and client. It tests the event digest preimage only; it is not a production key or a signed provider receipt.

| Field | Value |
|---|---|
| protocolVersion | 1 |
| providerId | `provider.test` |
| scopeId | `repo:owner/name` |
| operationId | `00112233445566778899aabbccddeeff` |
| keyId | `key-2026-a` |
| reasonCode | `compromise` |
| principalId | `spiffe://example.test/workload/revoker` |
| expectedSequence | 7 |
| expectedHistoryHash | `11` repeated 32 times |
| providerCommitTimeUnixMs | 1797249600000 |
| eventSequence | 8 |
| canonical preimage length | 225 bytes |
| expected SHA-256 | `b12f4cac201e8c86712a2f3701a0e450c1bb12ce5254e4531e7709a277918cab` |

The preimage is the concatenation of the exact primitive encodings above, beginning with the 25-byte domain separator `WTCR-REVOCATION-EVENT-V1\\0`. Implementations MUST add independent positive and negative test vectors for checkpoints, receipts, and history pages before provider integration.

## 5. Atomicity, idempotency and crash semantics

Provider transaction for a new operation:
1. Authenticate principal and scope.
2. Parse strictly and compute canonical request digest.
3. Look up operation ID under a unique constraint.
4. If found, compare request digest; return original result or idempotency conflict.
5. Lock/read authoritative scope head.
6. Compare both expected sequence and expected hash.
7. Evaluate authorization policy and any required approvals.
8. Insert immutable event, advance scope head, persist signed receipt/result and audit record in one transaction.
9. Commit before returning success.

A provider must not return a success receipt before durable commit. If signing occurs outside the database transaction, the implementation must guarantee that a committed event can always be re-signed from immutable committed fields after a crash, without creating a second event or changing its identity.

Client crash recovery:
- Before POST: submit the same operation ID and canonical request.
- After provider commit but before response: query the same operation ID.
- After receipt but before local mirror update: verify receipt, fetch authoritative history, rebuild local mirror.
- During mirror write: discard/rebuild the local mirror from one pinned provider checkpoint.
- Never generate a new operation ID merely because the previous response was lost.

## 6. Concurrency and freshness semantics

The provider compare-and-append operation is linearizable per scope. Two distinct operations with the same expected checkpoint cannot both commit. The loser receives a conflict and must re-read the authoritative checkpoint; it may retry only as a newly authorized operation with an explicit policy decision.

A checkpoint read is a point-in-time decision, not a promise that no later revocation can commit before local key use. Protocol v1 defines revocation effectiveness at the provider's linearization point. Callers that require stronger semantics than point-in-time status must use a provider-side guarded operation or a separately specified lease that prevents conflicting revocation commits for the lease duration. A timestamp-only cache or ordinary signed snapshot does not provide that guarantee.

The client adapter must use asynchronous APIs with cancellation and a hard deadline. A timeout or cancellation after submission produces an unknown outcome and triggers operation resolution; it is not interpreted as rejection or success. Do not hold the local journal's cross-process file lock across a remote network call. Provider reads and writes must have bounded retries with jitter and an overall deadline.

## 7. Authorization policy model

The provider policy must explicitly define:
- which principals may revoke which key IDs/scopes;
- whether approval/quorum is required for high-impact or production keys;
- separation between requester and approver;
- emergency revocation and recovery authority;
- credential issuance, expiry, rotation, and immediate disablement;
- audit retention and operator access;
- policy version included in every receipt.

A local application credential that can revoke every key without independent policy is not sufficient against a compromised application. Prefer workload identity plus narrowly scoped grants and separate approval for high-impact actions.

## 8. Adversarial contract test matrix

The provider implementation is not accepted until the same contract suite runs against a real separately hosted provider, not only mocks.

| Attack / fault | Required result |
|---|---|
| Local fabricated suffix with recomputed hash | Provider checkpoint unchanged; client rejects local state |
| Local journal rollback | Client rejects; rebuild only from verified provider history |
| Same sequence, different hash | Conflict/fail closed; no repair by choosing either side |
| Two concurrent distinct appends at same prior checkpoint | Exactly one commits |
| Same operation ID, same payload | Original durable receipt returned |
| Same operation ID, altered key/scope/reason/prior hash | Idempotency conflict; no mutation |
| Crash after provider commit before response | Operation lookup returns original committed receipt |
| Crash after receipt before local write | History replay rebuilds identical mirror |
| Stale expected sequence but matching hash | Rejected |
| Matching sequence but stale expected hash | Rejected |
| Forged, altered, wrong-provider or wrong-scope receipt | Signature/binding validation fails |
| Unknown signing key or revoked signing key | Fail closed |
| Expired/future-dated checkpoint | Fail closed |
| Mixed history pages from different checkpoint IDs | Rejected |
| Missing, duplicate, reordered or altered event in history | Hash/sequence verification fails |
| Provider unavailable, timeout, TLS failure, auth denial | Evidence acceptance fails closed |
| Credential revoked during retry | No unauthorized commit; unresolved operation queried safely |
| Old provider database backup restored | Monotonic recovery procedure detects rollback; no lower checkpoint is served |
| Signing key rotation during operation lookup | Old receipt verifies only under documented overlap/revocation policy |
| Oversized body, duplicate JSON fields, invalid UTF-8, unknown critical version | Request rejected before authorization/commit |

Each test records provider build/version, database transaction identity, principal, operation ID, expected and resulting checkpoint, test time, and signed provider evidence. A fake provider may be used for client unit tests but cannot satisfy this acceptance gate.

## 9. Implementation sequence and hard gates

1. Freeze this protocol and produce language-neutral test vectors for canonical event, checkpoint, receipt and history-page signatures.
2. Select and provision a separately administered provider deployment, database, identity mechanism and signing key custody.
3. Implement provider storage and API with atomic transaction and unique operation IDs.
4. Implement the .NET async client adapter and cryptographic verification; retain the current read-only anchor interface only as a test seam or remove it from production paths.
5. Run the contract suite against the deployed provider, including process-kill fault injection and concurrent clients.
6. Demonstrate restore/rollback detection for provider storage and signing-key rotation.
7. Only then connect the resolver and key-use path; document the point-in-time or stronger lease/guard semantics.

Until all gates pass: production provider status is NOT IMPLEMENTED; production certification remains HOLD / UNKNOWN.
