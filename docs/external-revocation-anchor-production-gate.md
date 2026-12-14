# External Revocation Anchor: Production Integration Gate

Status: design/audit gate only. This document does not implement or claim a production external anchor.

Baseline: `b9de6165fe6e74c91def57c7b4f5e780947f5b89`.

## Finding

The baseline implementation at `b9de6165fe6e74c91def57c7b4f5e780947f5b89` allowed a local journal ahead of the anchor to attempt promotion through compare-and-swap. CAS prevented stale concurrent writes, but did not establish that the proposed local suffix contained independently authorized revocation events.

This branch removes that recovery behavior: `ValidateSynchronizedState` now accepts only an exact local/anchor sequence-and-hash match. A local-ahead suffix is rejected and cannot promote the anchor. The read-only checkpoint interface exposes no mutation operation. A future authorized-event provider must be a separate contract that independently authenticates and authorizes each exact revocation event.

Therefore, **local-ahead is not proof of legitimate progress**. Startup and recovery validation must never promote the anchor from local journal data.

## Runtime resolver enforcement

The persistent revocation-aware key resolver now requires an independent anchor dependency and checks exact local/anchor synchronization before both `IsRevoked` and `ResolvePublicKey`. A mismatch throws and blocks key resolution; it is not treated as an ordinary non-revoked result. A regression test exercises the resolver itself with a valid local-only suffix, rather than testing only the standalone validation helper.

This closes the previous integration gap where callers could use the persistent resolver without consulting the anchor. The resolver path now obtains one journal state, holds the journal's cooperative process lock while reading the provider checkpoint, compares sequence and hash, and derives the revoked-key decision from that same in-memory state. It no longer performs a synchronization read followed by a second journal read.

This narrows the local TOCTOU window but is **not** a complete production consistency solution. The lock serializes cooperating local writers; it is not a security boundary against a privileged attacker who can replace the journal outside the lock. Nor does the current anchor interface provide a signed, leased snapshot or a provider-side read transaction. The decision is linearized at the provider checkpoint read; a revocation committed immediately afterward may not be visible to that decision. Production must define an explicit freshness/lease or serialized-use contract and test it against a real provider. Until then, this remains an isolated fail-closed component, not production certification.

## Current implementation boundary and append API

The current repository's CLI entry point does not construct or use this evidence-key resolver; the revocation store/resolver are isolated evidence-verification components and tests, not an integrated production revocation service. The local `Revoke` append method, raw `IsRevoked` query, checkpoint inspection helpers, and standalone synchronization helper are assembly-internal (the test assembly has explicit friend access). They are not public authorization or verification APIs. A public caller must not be able to treat a local JSONL append or an unanchored local-only query as an authorized revocation operation.

There is currently **no production authorized-append path**. Do not reintroduce a sequence/hash-only `TryAdvance` operation or call it after a local append: that creates a crash window and still leaves the provider unable to prove the event's authorization. A correct implementation needs a provider contract that accepts a canonical event plus stable operation ID and expected prior checkpoint, returns a durable authenticated receipt, supports lookup/replay by operation ID, and exposes authoritative history for rebuilding the local mirror. Until that contract and a real provider exist, revocation writes remain unavailable to production callers and the resolver remains an isolated fail-closed component.

## Required authority model

The external anchor is authoritative for the accepted revocation history. The local JSONL journal is a cache/materialized copy, not an authority.

A production provider must supply all of the following:

1. A state read returning a non-negative sequence, canonical journal hash, provider identity, and a verifiable version/ETag or signed checkpoint.
2. An atomic append/advance operation bound to the exact expected prior sequence AND prior hash.
3. Authorization of each proposed revocation event independent of the local journal. The provider must not accept arbitrary sequence/hash promotion from a caller that only has local journal access.
4. Idempotency for retries after a timeout or crash, with a stable operation ID and a durable result.
5. An immutable or independently protected event history sufficient to reconstruct the accepted journal after local rollback or corruption.
6. A trust boundary separate from the local journal's storage and backup/restore domain. Provider credentials must not be recoverable by restoring the journal directory.

The provider must authenticate the caller and enforce least privilege. If a compromised local process can freely invoke an unrestricted provider advance API using the same authority, the external service is not an independent trust anchor for that threat model.

## Use-time consistency and TOCTOU

A successful startup comparison is not a permanent authorization decision. The local journal can change after a checkpoint comparison, and a process-local cache can be lost on restart. Production key acceptance must therefore bind revocation status to a currently trusted checkpoint, not merely to a one-time startup check.

The production resolver must define and test the consistency boundary between:
- reading the provider checkpoint;
- reading the journal state and revoked-key set;
- resolving the public key and deciding whether to accept it.

These operations must not permit a journal replacement or stale in-memory snapshot between validation and key acceptance. If the implementation cannot maintain that boundary (including across process restart and privileged local tampering), it must fail closed. Any cached provider checkpoint needs an explicit expiry/lease and a rollback-resistant invalidation strategy; an ordinary local timestamp or cache file is not sufficient.

## Concrete provider protocol required before implementation

The current `IEvidenceRevocationHighWaterAnchor` is intentionally read-only and too small to serve as a production provider API. It exposes only a checkpoint read; it cannot represent authorization, durable operation identity, receipts, authoritative history, bounded freshness, or cancellation/timeouts. Do not treat an implementation of this interface alone as production-ready.

A production protocol should expose four distinct operations:

1. **Read checkpoint/snapshot** — return provider identity, monotonically increasing sequence, canonical history hash, version, server time, and an authenticated snapshot or lease. The lease must state its expiry and maximum staleness. The caller must verify provider identity and signature, not merely trust deserialized fields.
2. **Append authorized event** — accept a canonical event, stable operation ID, and exact expected prior sequence/hash. The provider authenticates the principal and independently evaluates authorization policy before committing. The operation must be atomic and linearizable.
3. **Resolve operation** — look up the stable operation ID after timeout, process crash, or lost response. Same ID + same canonical payload returns the original durable result; same ID + different payload is rejected as an idempotency conflict.
4. **Read authoritative history** — return verifiable event pages/checkpoints sufficient to rebuild a local mirror after rollback, corruption, or a partial local write. History pagination must be bound to a stable checkpoint so pages cannot be mixed across versions.

### Canonical event and receipt binding

At minimum, the canonical event must bind:
- protocol/schema version;
- stable operation ID;
- key identifier and revocation scope;
- controlled reason code (free-form text is supplementary, not authorization);
- requesting principal and authorization context;
- expected prior sequence and prior history hash;
- provider-assigned commit time and resulting sequence.

Canonicalization must be deterministic and versioned. The provider receipt must authenticate the exact canonical event digest, operation ID, prior checkpoint, resulting checkpoint, provider identity, and commit result. A receipt for one event must not be reusable for another event, key, scope, or checkpoint. Client-supplied timestamps and caller-authored journal hashes are not proof of authorization.

### Authorization and trust separation

The provider must decide whether the requesting principal may revoke the specified key/scope. A local process holding a general-purpose append credential that can revoke arbitrary keys does not create meaningful independence from a compromised local process. Prefer narrowly scoped identities, approval/quorum policy for high-impact revocations, credential isolation, rotation, audit logs, and an emergency deny/recovery procedure. The exact policy must be part of the threat model and independently tested.

### Freshness and use-time contract

A checkpoint read alone cannot guarantee that no revocation commits between the read and key use. The provider and verifier must choose and enforce one explicit model:
- a short-lived authenticated lease with a defined maximum revocation propagation delay; or
- a serialized provider-side authorization/use operation; or
- another formally bounded consistency mechanism with an explicit stale-state failure policy.

The verifier must reject expired, malformed, wrong-audience, wrong-provider, rolled-back, or unverifiable snapshots. Network timeout, provider unavailability, and unknown operation outcomes must fail closed for evidence acceptance. The synchronous `ReadState()` interface currently has no cancellation or bounded-time contract and is not suitable as a production remote-provider interface.

These are protocol requirements, not implemented features. A test double can validate client behavior but cannot establish provider durability, identity, authorization, isolation, or availability guarantees.

## Safe state transition

For local state L and authoritative anchor A:

- **L == A** (same sequence and hash): accept the journal as synchronized.
- **L.sequence < A.sequence**: reject the local journal as rolled back; reconstruct from the provider's authoritative event history or fail closed.
- **L.sequence == A.sequence but hashes differ**: reject as substitution/tampering; do not repair by choosing either local hash.
- **L.sequence > A.sequence**: quarantine the local suffix. Do not advance A from local data. Reconcile each event against provider-authorized append records; otherwise fail closed and rebuild from A.

A legitimate new revocation must follow an explicit authorized append protocol: authenticate the revocation request, submit its canonical event with expected prior state and idempotency key to the authoritative provider, obtain a durable provider receipt/checkpoint, and then update/rebuild the local mirror. Crash recovery queries the provider by operation ID and replays its authoritative result. It must not infer success from a locally appended record.

## Concurrency and failure semantics

- Provider compare-and-append must be atomic across clients and compare both sequence and hash.
- A stale expected sequence or hash must fail without changing provider state.
- Duplicate operation IDs with identical payloads return the original result; reuse with a different payload is rejected.
- Provider unavailability, authentication failure, malformed checkpoint, unknown provider identity, or unverifiable receipt fails closed for evidence verification and key acceptance.
- A timeout after submission is an unknown outcome, not a failed or successful revocation. Resolve it by querying the same idempotency key.
- Never roll the anchor backward, even during restore, migration, key rotation, or disaster recovery.

## Required adversarial tests before production integration

1. Fabricated local suffix: start from anchor (N,H), replace local journal with a validly recomputed (N+1,H') record, and prove startup does not advance the anchor.
2. Local suffix with a real-looking revoked key ID but no provider authorization is rejected.
3. Same sequence/different hash is rejected without provider mutation.
4. Local rollback behind the anchor is rejected and only provider history can rebuild it.
5. Concurrent append requests with the same expected (N,H): exactly one distinct event wins; the loser reloads authoritative state and retries only with explicit authorization.
6. Duplicate idempotency key/same payload is stable; same key/different payload is rejected.
7. Crash at every boundary: before provider submit, after provider commit but before response, after response but before local write, and during local replay.
8. Provider credential loss/rotation and revoked caller credentials fail closed.
9. Restoring an old local backup cannot restore provider state or credentials.
10. Provider checkpoint signature, identity, sequence, hash, and event history tampering are rejected.

## CI trigger limitation for the isolated baseline

This audit branch is based on `stage/evidence-verifier-b9-baseline`, which is intentionally pinned to the previously accepted verifier commit rather than the repository's current `main` history. The existing workflow's pull-request filter targets `main`; therefore a PR targeting this isolated baseline does not receive the normal workflow run merely by changing the workflow file in the PR head (GitHub evaluates the workflow available from the PR base).

Do not retarget this PR to `main` just to obtain CI: that would introduce 62 unrelated commits into the comparison. A separate, reviewed CI-enablement change on the base branch or a trusted manual validation path is required. Until then, this code change is unvalidated by CI.

## Protocol v1 specification

The versioned wire contract, canonical event/receipt binding, provider trust boundary, transaction and idempotency semantics, freshness model, and adversarial contract-test matrix are specified in [`external-revocation-provider-protocol-v1.md`](external-revocation-provider-protocol-v1.md). That document is an implementation contract proposal only. It does not select or deploy a provider, create credentials, or establish production guarantees. The current synchronous `ReadState()` interface remains unsuitable for a remote provider; a production client must use bounded asynchronous operations and must not hold the local journal lock over network calls.

## Acceptance boundary

This gate is complete only when a concrete provider and its threat model are selected, an implementation is integrated, credentials are isolated from the local journal domain, and the adversarial tests run against the real provider or a contract-faithful isolated test environment.

Until then:
- the in-memory high-water test double remains test-only;
- local-ahead promotion is rejected by the new validation path;
- the local hash chain remains corruption evidence, not privileged-attacker anti-rollback;
- production external anchoring remains NOT IMPLEMENTED;
- production certification remains HOLD / UNKNOWN.
