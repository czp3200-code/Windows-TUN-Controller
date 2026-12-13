# P0-07: Event Provenance and Snapshot Correlation Audit

**Status:** audit finding; implementation and real-event acceptance remain open  
**Audited ref:** `fix/reject-null-network-change-rows`  
**Audited commit:** `2a8599da1f11b6c58a0ae9ba4896aed6256bf20f`  
**Audit date:** 2026-12-13  
**Scope:** read-only source inspection of callback projection, event model, watch loop, and snapshot differ. No network configuration was changed. No claim of a naturally occurring route/interface change event is made.

## 1. Executive finding

The current implementation preserves notification signals and snapshot differences as separate evidence collections, but it does not establish an explicit, per-event relationship between them. The event record also lacks several provenance fields needed to reconstruct the callback's place in a monitor session and to distinguish the time the application observed a callback from the time an underlying network change occurred.

This is an evidence-model limitation, not proof that the callback implementation is malfunctioning. Synthetic callback tests and a no-change watch window cannot close it.

## 2. Observed implementation facts

### 2.1 Event payload has partial identity, but no event/session sequence

`NetworkChangeEvent` currently contains:

- `Source` (route/interface);
- `NotificationType` and `IsInitialNotification`;
- optional address family, interface LUID/index, route prefix and next hop;
- `ObservedAtUtc`;
- nullable `ErrorMessage`.

It does not contain a monitor-session identifier, registration identifier, monotonically increasing event sequence, callback-entry timestamp from a monotonic clock, or explicit provenance/schema version. The callback code stamps `DateTimeOffset.UtcNow` while projecting the row. This is an application observation timestamp, not a timestamp supplied by the Windows notification API and must not be represented as the exact time the network state changed.

### 2.2 Callback error evidence is reduced to a counter

Both callback handlers catch all exceptions and call `RecordCallbackError()`. The context increments an integer counter. The thrown exception type/message and callback source are not retained in an error record. Consequently, a non-zero counter tells the consumer that callback processing failed, but does not tell the consumer which callback failed or why.

### 2.3 Signals and differences are not explicitly correlated

`NetworkSnapshotDiff` contains `Signals` and `Differences` as separate lists. `NetworkSnapshotDiffer.Compare` copies the supplied signals and independently computes collection differences. It does not assign a signal to a difference, identify candidate matches, or represent ambiguity.

The current watch loop drains a batch of callbacks, applies a 250 ms debounce, collects one new snapshot, and writes one diff record. A batch can therefore contain multiple signals and multiple differences. The data model cannot prove which signal caused or corresponds to which difference.

At batch level, consumers can notice:
- signals present and no differences (signal-only);
- differences present and no signals (diff-only, possible in final snapshot processing);
- both present.

However, there is no explicit classification field, and the both-present case is not a matched result.

### 2.4 The JSONL stream is not itself tamper-evident

The watch writer serializes records and appends newline-delimited JSON. The inspected code does not chain record hashes, sign records, or bind the stream to an independently held signing identity. A separately computed artifact SHA-256 can identify a particular exported artifact, but does not by itself prove who generated its contents or that the source process was independent of the monitored process.

## 3. Evidence boundary

The current evidence supports these limited statements:

1. The application registered route and interface notification callbacks and can enqueue projected callback data.
2. The event payload preserves the notification type and available row identity fields.
3. The differ can compute snapshot collection differences and retain callback signals alongside them.
4. Callback exceptions are counted, and watch mode fails if the final callback error count is non-zero.

The current evidence does **not** support these stronger statements:

- a particular signal caused a particular snapshot difference;
- callback observation time equals the underlying OS state-change time;
- callback failures are fully diagnosable from the emitted JSONL;
- the JSONL producer identity is independently authenticated;
- the JSONL stream is tamper-evident;
- the monitored process cannot forge or suppress its own evidence;
- real route/interface changes have been observed and accepted.

## 4. Required implementation direction

Do not add a simplistic one-to-one match based only on event count or timing. Windows notifications may be coalesced, and a single state change can affect more than one snapshot collection.

A staged design is recommended:

### Stage A — Preserve event provenance

Add fields with explicitly documented semantics:

- monitor session ID, generated once per monitor start;
- event sequence, monotonically increasing within that session and assigned at callback admission;
- registration/source identity (route versus interface registration);
- notification type and initial-notification status (already present; preserve);
- application callback-observed UTC timestamp (rename or document to prevent confusion with OS event time);
- monotonic elapsed timestamp/ticks for ordering within the session;
- callback processing outcome and structured callback error records (source, exception type, safe message, sequence/session reference).

Missing native row data must remain missing. Never infer family or interface identity from a null row.

### Stage B — Make correlation explicit and conservative

Represent correlation as a separate result with:
- signal reference (session ID + event sequence);
- difference reference (kind + stable key + change type);
- relation status such as `candidate`, `matched`, `ambiguous`, or `unmatched`;
- matching basis and algorithm version;
- relevant previous/current snapshot timestamps;
- explicit reason when no safe match can be made.

A route signal may be compared against route identity fields; an interface signal may be compared against interface identity fields. Do not claim causation merely because timestamps are close. If identity is insufficient or multiple candidates exist, preserve ambiguity rather than forcing a match.

### Stage C — Separate authenticity and integrity from application metadata

A session ID, sequence, or process-reported source improves traceability but is not independent authentication. A compromised producer can fabricate those fields. Tamper evidence requires a separately protected signing key or trusted external collector, signed/anchored checkpoints, and a clear chain-of-custody process. Independence requires a trust boundary outside the supervised process; a self-reported process ID or hash is not sufficient.

Do not claim Oracle-grade independent verification until the evidence collector, identity, and integrity root are outside the monitored process's control and have been tested against forgery, replay, omission, and tampering.

## 5. Acceptance tests required before stronger claims

1. Multiple callback signals in one debounce batch retain unique, ordered sequence numbers within one session.
2. Separate monitor sessions cannot accidentally reuse an indistinguishable event identity.
3. Callback exceptions preserve structured diagnostic evidence without allowing exceptions to cross the native callback boundary.
4. Null initial rows remain non-factual and cannot be correlated to invented interface/route identities.
5. Signal-only, diff-only, uniquely matched, ambiguous, and unmatched outcomes are all represented and tested.
6. Duplicate route identities and simultaneous route/interface changes do not produce false one-to-one matches.
7. Serialization round-trips provenance and correlation fields without losing null/unknown distinctions.
8. Tampering, record deletion, reordering, replay, and producer impersonation are tested against an independently protected integrity mechanism.
9. Natural Windows 10/11 route/interface changes are observed passively, with raw evidence and hashes retained under the project's privacy controls. No configuration mutation may be performed to manufacture these events.

## 6. Current validation status

- PR #2 CI run `49100564983`: Windows and Ubuntu jobs completed successfully.
- Windows tests: 41 passed, 0 failed, 1 skipped.
- Ubuntu tests: 25 passed, 0 failed, 17 skipped.
- Windows SDK ABI probe compiled and ran successfully.
- The Windows read-only watch smoke test emitted one baseline JSONL record, with zero callback errors. No route/interface change signal was observed in that bounded window.
- WFP inventory remains `not-implemented`.
- PR #2 remains Draft and unmerged.

These results validate the current build/test and ABI checks only. They do not satisfy the real-event or independent-authenticity acceptance criteria above.

## 7. Audit conclusion

The next safe engineering task is to design and test provenance and conservative correlation as explicit data contracts before claiming event-to-state attribution. The present implementation should continue to report signals and snapshot differences independently until a defensible correlation mechanism exists. No production code was changed in this audit branch.
