# P0-08: CI Evidence Provenance and Trust-Boundary Threat Model

**Status:** source-backed threat-model audit; no attestation implementation claimed  
**Audited ref:** `fix/reject-null-network-change-rows`  
**Audited commit:** `2a8599da1f11b6c58a0ae9ba4896aed6256bf20f`  
**Audit date:** 2026-12-13  
**Scope:** read-only inspection of `.github/workflows/audit-ci.yml`, `.github/workflows/watch-soak.yml`, the JSONL writer, and the callback/event model. No workflow was dispatched and no network configuration was changed.

## 1. Executive finding

The repository currently produces useful CI logs and downloadable artifacts, but the inspected workflow does not establish a cryptographically verifiable chain from source revision and workflow identity to each evidence file. The application-level JSONL producer is also inside the supervised application trust boundary.

GitHub-hosted workflow execution provides platform context (run ID, job, commit, runner, workflow), but the repository does not currently package that context with the evidence as a signed attestation that a separate verifier can validate. A printed SHA-256 is useful for detecting a later mismatch only when the expected digest itself is obtained through a trusted channel.

## 2. Directly observed workflow facts

### 2.1 Audit CI

The inspected `audit-ci.yml`:

- runs on pushes to `main` and pull requests targeting `main`;
- declares `contents: read`;
- uses `actions/checkout@v4`, `actions/setup-dotnet@v4`, and `ilammy/msvc-dev-cmd@v1`;
- uploads the Windows SDK ABI probe output using `actions/upload-artifact@v4`;
- prints a SHA-256 for the Windows snapshot in the job log;
- does not declare `id-token: write`;
- does not create a signed build/evidence provenance attestation in the inspected workflow.

### 2.2 Watch soak

The inspected `watch-soak.yml`:

- runs on Windows hosted runners for scheduled, manual, and selected main-branch push triggers;
- declares `contents: read`;
- uploads the watch JSONL and log with `actions/upload-artifact@v4`;
- sets artifact retention to 14 days;
- does not declare `id-token: write`;
- does not create a signed provenance attestation or a separately anchored digest manifest in the inspected workflow.

The retention setting is an availability/retention property, not an authenticity or tamper-evidence guarantee.

### 2.3 Application evidence

The application writes JSONL records from within the same process that collects the network snapshot and receives notifications. The current writer appends serialized records and flushes the stream. The event model has no cryptographic signature, authenticated external producer identity, or hash-chain checkpoint.

## 3. Threats and current coverage

| Threat | Current evidence/control | Remaining gap |
|---|---|---|
| Accidental file corruption after trusted digest capture | SHA-256 is printed for a snapshot in CI | Digest is not consistently packaged as a signed manifest bound to source/run/artifact identity |
| Artifact substitution | GitHub artifact storage and run association | Independent verifier lacks a signed statement binding artifact digest to workflow, commit, and run |
| JSONL record modification/deletion/reordering | None in application writer | No chained record hashes, signed checkpoints, or external append-only anchor |
| Producer impersonation | Event fields describe route/interface source | Source labels are self-reported by the process |
| Producer compromise / evidence fabrication | CI logs and tests can expose some defects | The monitored process controls its own event serialization; self-reported IDs are not an independent trust root |
| Replay of old evidence | Snapshot timestamps exist | No signed session nonce/sequence and verifier-side replay policy |
| Workflow supply-chain substitution | Actions referenced by version tags such as `@v4` and `@v1` | Tags are less immutable than full commit-SHA pins; no workflow dependency lock/allowlist is evidenced here |
| Omission or suppression | Callback error counter | No independent observation channel can establish that all OS events were delivered or retained |

This table describes the inspected implementation, not a claim that GitHub itself has been compromised.

## 4. Required trust architecture

Do not try to solve independence by adding more self-reported fields to the application. Those fields improve traceability but remain forgeable by a compromised producer.

A defensible architecture should separate three roles:

1. **Observed process:** emits raw observations and a local sequence. Treat all process-authored claims as untrusted input.
2. **Evidence collector / attestor:** runs outside the observed process's security boundary, receives or independently captures evidence, validates framing and schema, computes digests, and signs a manifest using a key unavailable to the observed process.
3. **Verifier / Oracle:** obtains the attestor's trust root independently, validates signatures and policy, checks artifact digests and chain continuity, and reports missing, replayed, reordered, or inconsistent evidence without trusting producer assertions.

If an external collector cannot independently observe Windows IP Helper notifications, it may attest only to receipt of bytes from the producer—not to the truth or completeness of the underlying OS event stream. That limitation must be explicit.

## 5. Proposed signed evidence envelope

The signed manifest should bind at least:

- schema and canonicalization version;
- repository identity and immutable commit SHA;
- workflow identity and immutable workflow file revision;
- workflow run ID, attempt, job identity, and runner image/OS build;
- evidence type and exact artifact path/name;
- artifact byte length and SHA-256;
- collection start/end UTC times and monotonic interval;
- producer identity as an untrusted claim;
- attestor identity, key ID, signature algorithm, and signature;
- previous manifest/checkpoint digest or an independently anchored checkpoint;
- limitations and collection errors.

The signature must cover the canonical manifest bytes. The artifact digest must be calculated over the exact bytes uploaded. A digest printed only in the same unsigned log as the artifact is not an independent integrity anchor.

For JSONL, define canonical record framing and a hash chain such as:

`H_0 = SHA256(session_header)`  
`H_n = SHA256(H_(n-1) || canonical_record_n)`

Periodically sign and externally anchor checkpoints. The verifier must detect deletion, insertion, reordering, truncation, replay, and chain forks. A hash chain without a separately protected checkpoint key does not authenticate the producer.

## 6. GitHub Actions hardening sequence

1. Pin third-party actions to reviewed full commit SHAs; keep human-readable version comments.
2. Add a provenance job with least privilege and narrowly scoped `id-token: write` only where required by the selected attestation mechanism.
3. Generate a signed attestation binding the exact evidence artifact digest to repository, commit, workflow path/revision, run ID/attempt, and builder identity.
4. Keep evidence artifact upload and attestation generation in a controlled job; avoid granting write permissions to untrusted pull-request code.
5. Verify attestations in a separate job or external verifier using a trust policy that constrains repository, workflow, ref, and builder identity.
6. Preserve a machine-readable manifest and verification result alongside the artifact; retain raw evidence under the existing privacy controls.
7. Test tampered bytes, substituted artifacts, wrong commit, wrong workflow, wrong run, expired/untrusted key, missing attestation, and replay.

Do not add broad repository write permissions or expose signing secrets to pull-request code. Prefer platform-issued short-lived identity and external keyless attestation where the threat model permits it. If a long-lived signing key is unavoidable, keep it outside the monitored runner and out of repository secrets accessible to untrusted workflows.

## 7. Acceptance criteria

- A verifier with no access to the originating workflow runner can validate the attestation and artifact digest.
- Changing one artifact byte invalidates verification.
- Substituting another run's artifact or manifest is rejected.
- A different commit, workflow revision, repository, or builder identity is rejected by policy.
- JSONL record deletion, insertion, reordering, truncation, replay, and forked chains are detected.
- A compromised producer cannot access or use the attestor's signing identity.
- The verifier distinguishes “authentic bytes received from producer” from “independently confirmed OS event.”
- Missing evidence and collector outages are reported as gaps, never interpreted as proof that no event occurred.

## 8. Current validation boundary

This document is based on source inspection only. No workflow changes, attestation generation, external collector, signature verification, or tamper-injection tests were executed. The previous successful PR #2 CI run validates its build, tests, and ABI probe; it does not validate this proposed trust architecture.

Real Windows 10/11 route/interface event acceptance remains open. WFP inventory remains `not-implemented`. No network changes were made to manufacture evidence.

## 9. Audit conclusion

The next implementation should begin with a small, independently verifiable artifact manifest and a verifier test suite—not with a claim that the application can certify itself. The first milestone is artifact-to-workflow provenance; the second is record-chain integrity; the third is an external observation boundary capable of making stronger claims about event authenticity and completeness.
