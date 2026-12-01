# Iroh Rooms Threat Model

Status: Draft for Phase 2.5 Production Release Candidate.

This document covers the current CLI-first, small-room Iroh Rooms runtime and
the work required before a Production Beta label. It is not an external security
audit and does not claim production readiness by itself. It exists to make the
security posture explicit enough to drive implementation, review, and release
sign-off.

## Summary

Iroh Rooms protects a small private room by combining:

1. Local participant identity keys.
2. Per-device keys that are also iroh `EndpointId`s.
3. Signed, deterministic-CBOR room events.
4. A deterministic membership fold.
5. Connect-time authorization for peers, blobs, and live pipes.
6. Local-first storage without a central application server.

The strongest guarantees today are event authenticity, event integrity,
deterministic validation, key-bound joins, explicit pipe allowlists, verified
blob fetches, and fail-closed access checks for removed members once removal is
known.

The largest production risks are not in the event-signature core. They are:

1. Plaintext local storage.
2. No native invite revocation after ticket issue; accepted for Production
   Beta only under the bounded-risk model in
   `docs/decisions/ADR-0002-invite-revocation-bounded-ticket-risk.md`.
3. No user-reachable key rotation or forward secrecy after member removal. The
   protocol and the sync engine implement the #191 content-key rotation
   lifecycle in full — `content.encrypted` envelopes, per-epoch room keys, the
   `member.removed` rotation payload, `member.key_distribution`, and chunked
   key-history transfer — but no shipped surface authors a rotation or enables
   encrypted writes: the CLI `room remove` and `room leave` commands author
   departures without a rotation payload, there is no rotation command, and
   no production call site enables encrypted writes, so a room whose members
   only run the shipped CLI stays plaintext with no opt-in. A shipped engine
   still adopts a peer's key distribution, rotation payload, or key-history
   chunk, and pipe/file lookups can open those envelopes. Any current room
   member (a device admission accepts; removed members and provisional
   invitees are refused) running a non-shipped client can send KeyHistory
   chunks that the shipped engine adopts without binding them to an
   admin-signed distribution (engine.rs:936-938, :3291-3299), populating
   room_keys persistently. DAG key distributions are admin-gated
   (fold.rs:390). See #429. Plaintext
   confidentiality holds for v0.1: the shipped CLI seals nothing and never
   decrypts for display. Decided for v0.1 GA
   (ADR-0014 OD-1, 2026-11-15): content ships plaintext, encrypted in transit
   only, and end-to-end encryption is post-GA (v0.2).
   Revised 2026-11-19 (RB-REL-007, #343).
4. Local audit is persistent but not remote, tamper-evident, or automatically
   rotated; accepted for Production Beta in
   `docs/decisions/ADR-0003-persistent-audit-posture.md`.
5. Availability-dependent revocation propagation.
6. No independent security review yet.

Production Beta is acceptable only if these are either fixed or carried as
explicit, user-visible constraints in the release label and release notes.

## Scope

In scope:

- CLI identity, room, invite, join, message, file, pipe, and agent flows.
- `iroh-rooms-core` signed event model, membership fold, store, and sync engine.
- `iroh-rooms-net` transport admission, blob serve/fetch, and pipe runtime.
- `iroh-rooms` SDK stable and experimental facade insofar as it exposes the
  same runtime/security boundaries.
- Local filesystem state under the Iroh Rooms data directory.
- Real-network and relay-assisted peer connectivity as used by iroh.

Out of scope for this threat model:

- Desktop and mobile applications.
- Calls/WebRTC media.
- Large public rooms, public discovery, global usernames, spam prevention, and
  abuse reporting.
- Enterprise compliance controls.
- Full group E2EE ratchet, perfect forward secrecy, secure multi-device
  recovery, anonymous credentials, and metadata privacy beyond what iroh
  transport provides.

## Source References

- `PRD.v0.3.md` section 13: Security and Privacy Model.
- `PRD.v0.3.md` section 14: Availability Model.
- `docs/protocol.md`: implementer security invariants.
- `RELEASE-READINESS.md`: Developer Preview security warnings and known
  limitations.
- `PRODUCTION-READINESS.md`: Phase 2.5 production P0 gates.
- `docs/decisions/ADR-0002-invite-revocation-bounded-ticket-risk.md`:
  Production Beta invite revocation / bounded leaked-ticket decision.
- `crates/iroh-rooms-core/src/membership/access.rs`: blob and pipe access
  predicates.
- `crates/iroh-rooms-net/src/admission.rs`: transport admission gate.
- `crates/iroh-rooms-net/src/gossip.rs`: optional gossip overlay admission
  wrapper (`GossipProtocolHandler`) for the `GOSSIP_ALPN` (issue #171 / T26).
- `crates/iroh-rooms-net/src/audit.rs`: admission/blob audit surface.
- `crates/iroh-rooms-cli/src/audit.rs`: CLI stderr plus `audit.ndjson` sink.
- `crates/iroh-rooms-cli/src/pipe.rs`: pipe CLI warning and pipe audit sink.
- `docs/decisions/ADR-0003-persistent-audit-posture.md`: Production Beta
  persistent local audit retention/privacy decision.

## Security Objectives

The production-scoped product must provide these guarantees:

1. Only valid room members can author log-valid room events.
2. A peer cannot forge another participant's events.
3. Event bytes cannot be modified without detection.
4. Cross-room replay is rejected.
5. A non-member cannot connect and send room event bytes.
6. Blob fetches are served only to active room members and only for hashes
   referenced by valid `file.shared` events.
7. Blob bytes are independently verified against the claimed BLAKE3 hash before
   save.
8. A live pipe is reachable only by explicitly allowed active members.
9. Removed members lose blob and pipe capability when the removal is learned.
10. Secrets are not printed in normal CLI output, error messages, diagnostics,
    or release artifacts.
11. Users are told plainly where data is local, when peers must be online, and
    which security properties are not provided.

## Assets

| Asset | Sensitivity | Notes |
| --- | --- | --- |
| Identity secret key | Critical | Stable participant principal; compromise impersonates the user. |
| Device secret key / iroh endpoint secret | Critical | Signs events and authenticates transport endpoint. |
| Invite ticket capability secret | High | Grants ability to produce a matching `member.joined` for the bound identity until expiry/consumption rules apply. |
| `rooms.db` | High | Plaintext room event log, membership, messages, file references, pipe events, and derived sync state. |
| Blob store | High | Shared files/artifacts; currently plaintext at rest. |
| Pipe target | High | Local loopback service exposed to a specific peer. |
| Audit/diagnostic output | Medium | Security-relevant, but can also reveal peer IDs, pipe IDs, and operational metadata. |
| Room metadata | Medium | Room ID, membership graph, device IDs, event timing, relay/direct diagnostics. |
| Release artifacts | Medium | If tampered, users may run malicious binaries. |

## Trust Boundaries

| Boundary | Trusted side | Untrusted side | Enforcement |
| --- | --- | --- | --- |
| CLI process to local filesystem | Local user account | Other local users/processes | File permissions today; storage encryption not implemented. |
| Event parser | Validated canonical bytes | Arbitrary peer bytes | Strict CBOR, event ID recompute, Ed25519 verify, content validation. |
| Transport admission | Active member device IDs | Unknown or inactive endpoints | QUIC/TLS remote `EndpointId` admission before event bytes. |
| Membership fold | Validated causal event set | Out-of-order, duplicate, or malicious events | Deterministic fold, ancestor-view authorization, buffering/backfill. |
| Blob serve | Active member requesting referenced hash | Non-member, removed member, unreferenced hash | Two-gate blob ACL plus hash verification. |
| Pipe connect | Explicitly allowed active member | Non-member, inactive member, non-allowlisted member | Current snapshot access predicate, no default-all. |
| Join bootstrap | Admin-hosted open invite window | Unknown first-time invitee | Provisional admission limited to membership bootstrap. |
| Relay/network | Encrypted transport | Relays and network observers | iroh transport encryption; metadata privacy not guaranteed. |

## Adversaries

| Adversary | Capability |
| --- | --- |
| Passive network observer | Observes timing, addresses, relay/direct behavior, and metadata visible outside encrypted payloads. |
| Malicious non-member | Dials endpoints, sends malformed frames, tries to join without valid ticket, requests blobs or pipes. |
| Malicious active member | Sends malformed or abusive validly signed events, withholds events, exposes risky pipes, shares misleading file metadata. |
| Removed member | Keeps old log data, may keep authoring on a stale fork, may try to connect before learning/removal propagates. |
| Stolen-ticket holder | Possesses an invite ticket secret and attempts to join or leak it. |
| Compromised device | Holds valid device secret for a member or agent. |
| Compromised local account | Reads or modifies plaintext local files under the data directory. |
| Malicious blob provider | Serves wrong bytes, refuses service, or serves only to selected peers. |
| Malicious pipe owner | Exposes a dangerous local service to an allowed peer or misrepresents target risk. |
| Supply-chain attacker | Attempts to tamper with dependencies, build artifacts, install instructions, or release checksums. |

## Existing Controls

### Protocol And Event Integrity

- Deterministic CBOR canonicality is enforced independently of signatures.
- `event_id` is recomputed from exact signed bytes.
- Signatures verify under `device_id`, not `sender_id`.
- Device bindings connect participant identity to device key.
- `room_id` is signed and cross-room replay is rejected.
- Unknown schema versions, event types, content keys, bad signatures, and
  malformed data are rejected before storage.
- Duplicate events are idempotent.
- A bounded in-memory event-id dedup cache rejects replays of already-persisted
  ids *before* signature verification or any store work (issue #143 / #134 §22.2).
  The cache key is recomputed from `wire.signed` (never the advisory `wire.id`),
  the cache is populated only after the store proves an id is persisted, and the
  capacity (`SyncConfig::early_event_id_dedup_cache_entries`, default 4096, `0`
  disables) bounds replay-flood memory. This is a local-only performance
  guardrail; correctness still rests on the store's primary-key idempotency, and
  a bad-signature first arrival cannot poison the cache and suppress a later
  valid copy.
- Consecutive accepted events are persisted in batched `SQLite` transactions
  (`SyncConfig::store_insert_batch_size`, default 32; `1` is the supported
  disable-batching rollback knob). A failed batch is all-or-nothing and every
  affected event enters the existing bounded #119 retry path with no post-commit
  side effect applied until the insert lands (issue #143) — the insert-then-fanout
  ordering and `store_degraded` degradation signal are unchanged.
- Conformance tests cover the protocol rejection taxonomy.

### Membership And Authorization

- Room creator is the single immutable admin in current scope.
- Invites are key-bound to a named `invitee_key`.
- Joins must prove the invite capability secret.
- Invite expiry is deterministic and log-only: peers compare signed
  `join.created_at` to signed `invite.expires_at`.
- Departure is sticky; stale pre-departure invites cannot re-admit a member.
- Log validity uses ancestor-view authorization for deterministic convergence.
- Access capabilities use the current membership snapshot, so a since-removed
  member's old valid events do not grant blob or pipe access.

### Transport Admission

- QUIC/TLS-authenticated `EndpointId` is checked before accepting event bytes.
- Unknown devices, inactive identities, and fail-closed subjects are rejected.
- Join bootstrap provisional admission is limited and does not itself grant
  membership.

### Blob Plane

- Fetch authorization requires active room membership.
- The requested hash must be referenced by a valid `file.shared` event.
- Fetched bytes are independently BLAKE3-verified before save.
- Hash mismatch is a hard integrity failure.
- Output filenames are sanitized before save.

### Live Pipe Plane

- `pipe expose` requires explicit `--allow`.
- There is no default all-member exposure.
- Non-loopback targets are refused.
- `pipe.opened` records allowed members and owner.
- `pipe.closed` can close a pipe; clean exit emits `owner_exit`.
- Unauthorized pipe attempts are rejected and audited to stderr plus
  `<IROH_ROOMS_HOME>/audit.ndjson`.
- Revocation-on-learn tears down active sessions once the enforcing node learns
  of removal or pipe closure.

### CLI Secret Hygiene

- `identity show` never reads or prints secret key material.
- Invite-ticket failures redact ticket/capability secret details.
- Error taxonomy tests check secret-free output paths.
- Pipe and ticket warnings exist in Developer Preview release checks.

## Threat Matrix

Severity uses:

- Critical: can compromise identity, unauthorized room access, arbitrary local
  service exposure, or silent data corruption.
- High: can leak sensitive room data, bypass intended access, or cause durable
  trust loss.
- Medium: meaningful privacy, availability, or auditability loss.
- Low: bounded usability or diagnostic issue.

Status uses:

- Controlled: sufficient for scoped production.
- Partial: meaningful controls exist, but Production Beta needs a decision or
  improvement.
- Open: production blocker unless explicitly accepted with a narrow release
  label.

| ID | Threat | Severity | Current controls | Gap / production decision | Status |
| --- | --- | --- | --- | --- | --- |
| T01 | Forged event under another identity | Critical | Device signatures, binding, membership validation, conformance tests | Keep tests mandatory; no additional blocker | Controlled |
| T02 | Modified event bytes accepted | Critical | Event ID recompute, signature verify, canonical CBOR, strict content validation | Keep protocol fixtures stable across versions | Controlled |
| T03 | Cross-room replay | High | Signed `room_id`, room binding validation | Keep as compatibility fixture | Controlled |
| T04 | Unknown peer sends room events | High | Transport admission before event bytes | Keep admission tests in release gate | Controlled |
| T05 | Stolen invite ticket joins room | High | Key-bound invite, expiry, wrong-identity rejection | Accepted for Production Beta via ADR-0002 bounded-risk model; GA should implement native revocation or re-accept a narrow scope | Partial |
| T06 | Expired or stale invite reused | High | Expiry, sticky departure, join capability check | Keep user docs and release notes explicit: no native revocation; ask admin for a fresh invite | Controlled |
| T07 | Removed member keeps blob/pipe capability | Critical | Current-snapshot access gates, owner inactive checks, revocation-on-learn; the CLI `room remove` (admin) and `room leave` commands author the departure and push it from the pre-removal roster so the removed device also learns it (terminal delivery). After the removal is folded, that push stops admitting and forwarding to the removed device. The `room send` flush and the first `room leave` push use that same live admission, so a removal folded during either flush stops admitting and forwarding to the removed device. A later `room leave` re-delivers the stored `member.left` and does not author a second one. `agent status`, a later `room leave` retry, `pipe close`, and `file fetch` still use a fixed allowlist during their flush | Exposure is bounded by removal-event reachability: removed members lose access to new messages, files and pipes once peers see the removal; they keep what they already had (v0.1 content is plaintext, OD-1). Production notes must say this; consider always-on witness later | Partial |
| T08 | Removed member pollutes timeline after removal | Medium | Advisory `from_removed_member`; capabilities are zero | UI/listing hard segregation not complete; acceptable for beta only if disclosed | Partial |
| T09 | Repeat malicious identity has no basic blocklist | Medium | Admin can withhold invites or remove members (`room remove`, shipped in the CLI for v0.1 GA); departure is sticky, so a removed identity cannot rejoin without a fresh invite | PRD names basic blocklist; no explicit blocklist surface exists. For v0.1 GA small private rooms, admin removal plus sticky departure and invite withholding is the disposition; a blocklist is not shipped. A v2.0 stream-scoped `moderation.block` design now exists in `specs/content-and-moderation-event-schemas.md` (issue #158) as the forward blocklist design, but it is **not implemented** and is gated on the D-9 schema-evolution ADR (P-26); it does not change v1 posture. | Open |
| T10 | Compromised local account reads room data | Critical | Unix owner-only identity files; local-only storage; ADR-0001 scopes beta to trusted local machines | `rooms.db`, blobs, and `audit.ndjson` are plaintext. GA needs encryption or a narrower deployment claim | Partial |
| T11 | Local secret key leakage through CLI output | Critical | Secret-free output tests, redaction, `identity show` avoids secret file | Keep regression tests; extend bug template to request redacted logs only | Controlled |
| T12 | Malicious blob provider serves wrong file | High | Independent BLAKE3 verify; hash mismatch hard stop | Keep tests in release gate | Controlled |
| T13 | Active member fetches unreferenced blob | High | Per-hash ACL requires valid `file.shared` reference | Keep two-gate ACL tests | Controlled |
| T14 | Unauthorized peer connects to live pipe | Critical | Explicit allowlist, active-member check, owner active, no default-all, loopback target | Keep live pipe online tier release-blocking | Controlled |
| T15 | Pipe remains open after owner crash/SIGKILL | High | Clean exit emits `pipe.closed`; owner/admin can close later | SIGKILL leaves log open until explicit close. Require stale pipe cleanup policy or disclose beta limitation | Partial |
| T16 | Pipe owner exposes sensitive local service to allowed peer | High | Warning names target and allowed members; loopback-only target | Add stronger user guidance; production cannot prevent user-authorized exposure | Partial |
| T17 | Malicious peer sends malformed CBOR to crash node | High | Strict parser, malformed live tests, no-panic property tests | Keep fuzz/property coverage | Controlled |
| T18 | Withheld removal delays revocation | Critical | Admin-tip incompleteness detector and fail-closed where known; CLI `room remove` pushes the removal to every reachable member at authoring time | No guaranteed sibling completeness without availability assumption: a peer that has not seen the removal still serves the removed member until it syncs. Production claim must remain small-room/online-peer scoped | Partial |
| T19 | Relay/network metadata exposure | Medium | Encrypted transport payloads | Full metadata privacy is out of scope; disclose in production limitations | Partial |
| T20 | Local audit trail is lost, leaked, or over-trusted | High | CLI-local `audit.ndjson` plus stderr audit vocabulary for peer, blob, join-bootstrap, and pipe callbacks | Retention, redaction, and tamper-evidence limits must stay documented | Controlled |
| T21 | Release artifact tampering | Critical | `v0.1.0-rc.6` (tag `bf353b78f63b08ff5e3f425273aa3e0983167679`, release 446819408) publishes checksums, per-archive SLSA provenance, and a keyless cosign signature over `SHA256SUMS`. Verification: https://github.com/kortiene/iroh-room/issues/248#issuecomment-6912690853 and https://github.com/kortiene/iroh-room/issues/248#issuecomment-6919904237. Pin run 43835416665 with `jq -r .dsseEnvelope.payload <archive>.sigstore.json \| base64 -d \| jq -r .predicate.runDetails.metadata.invocationId`; it must print `https://github.com/kortiene/iroh-room/actions/runs/43835416665/attempts/1`. This jq read only means something after `scripts/verify-release-artifacts.sh` has verified that same bundle, because reading the payload alone does not check its signature or provenance. A digest that matches the rc.6 notes is not an ungated run 43791394134 byte. rc.1–rc.5 stay checksum-only. `WAIVER-PBETA-0004` is eligible for retirement for rc.6; retired when that sign-off is approved. Erratum 2026-11-19 (supersedes the status and the 'Stays open' text in this row; the earlier text is kept as history): current controls: keyless cosign over `SHA256SUMS`; per-archive SLSA Build L2 attestations from `release.yml` on the tag ref; the D5 tag-ref guard (a non-dry-run fails unless `github.ref` is `refs/tags/v<VER>`). Relied on, not attested: the `release` environment's required reviewer (Sekou, `kortiene`), immutable releases, and the `v*` tag ruleset `release-tags` (id 27471194). Native evidence: https://github.com/kortiene/iroh-room/actions/runs/44541017067/attempts/1 (lifecycle, attempt 1, conclusion success, workflow head `ec4bc744f9a514ab4116bf20f1cf2fbc5ce47d26`). The four evidence-class records PASS (`verify_candidate` exit 0, `candidate_verification` full via `scripts/verify-release-artifacts.sh`, cosign v3.1.4). That script exits 0 only after `cosign verify-blob` succeeds; cosign reports `Verified OK` on success. Triples: `x86_64-apple-darwin`, `aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`. The rc.6 pin and jq guidance above stay: they name signing run 43835416665, not this verification run. The rc.6 sign-off was approved on 2026-11-16, so the waiver sentence's approval condition is met and `WAIVER-PBETA-0004` is retired for rc.6. Provenance-review record: https://github.com/kortiene/iroh-room/issues/248#issuecomment-7012517535. | Controlled for signed `v0.1.0-rc.6` artifacts. Residuals: SLSA Build L2, not L3; no macOS codesign or notarization; rc.1–rc.5 stay checksum-only and are not re-signed. Ungated run 43791394134 left public attestations with the same certificate identity, for digests that match no published asset. Only the manual invocationId pin to run 43835416665 tells those attestations apart from the published rc.6 assets. That residual is closed by #424: `scripts/verify-release-artifacts.sh` exits non-zero unless every verified provenance bundle's invocationId equals the `scripts/release-run-pins.txt` pin (`v0.1.0-rc.6 43835416665 1`); rc.1–rc.5 stay checksum-only. D8 accepted no `v*` tag ruleset (https://github.com/kortiene/iroh-room/issues/237#issuecomment-6896502278). That acceptance is not the current tag residual: main `801d0a3` records ruleset `release-tags` (id 27471194). `docs/operations/release-operations.md` records a Repository admin bypass on that ruleset; a non-admin review did not re-read the bypass list from the API. Superseded prior gap, kept as history: Stays open. Close needs `RB-REL-002` (#248). `ROADMAP.md` still lists `RB-REL-001` and `RB-REL-002` `not-started`. The supported build stays unsigned rc.5 until the rc.6 sign-off is approved. The rc.6 sign-off was approved on 2026-11-16, so that prior gap no longer describes the current build. `RB-REL-001` is `partial`; item (9) of https://github.com/kortiene/iroh-room/issues/352#issuecomment-7012603384: "Verification on GitHub-hosted runners in a separate, read-only workflow counts as independent verification." `RB-REL-002` is `partial`. Neither is `complete` under the roadmap completion rules. | Controlled |
| T22 | Breaking schema or SDK changes strand users | High | Protocol docs, conformance tests, v1 compatibility fixtures, and v1 SQLite migration fixture | Preserve previous-candidate DB fixture once a Production Beta exists | Controlled for first Beta |
| T23 | Agent over-trust or implicit access | High | Agent has own identity, explicit invite, least-privileged role, normal file/pipe gates | Add agent-specific guidance for external integrators | Partial |
| T24 | Diagnostics leak secrets | High | Diagnostics are secret-free by design; tests cover seed leakage | Extend bug template and audit guidance | Partial |
| T25 | Availability misunderstood as guaranteed delivery | Medium | Docs and release notes state no cloud inbox/no guaranteed offline delivery | Beta must measure whether users understand this model | Partial |
| T26 | Unadmitted peer joins the gossip overlay and receives event bytes | High | The `gossip_overlay` feature adds a `GOSSIP_ALPN` whose `GossipProtocolHandler` consults the same `Arc<dyn Admission>` instance as the event-plane gate, closing the connection with `REJECT_CODE` at `accept()` time **before** the inner gossip handler runs (reject-before-bytes preserved); the per-room `TopicId` is derived from the public `room_id` and is a rendezvous point, not the boundary; the forwarding set stays ⊆ admitted device keys (issue #171 / #154, spec §4 D2) | The feature is default-off everywhere that ships: neither the supported CLI nor the SDK facade's `experimental` feature enables it, so shipped binaries register no `GOSSIP_ALPN` at all and this row describes no live attack surface today. The boundary is structural (verified by loopback reject tests) and applies the moment an operator opts in via `iroh-rooms-net/gossip_overlay`. Forwarding-visibility posture is unchanged vs full-mesh | Controlled |
| T27 | Removed device keeps receiving room fan-out over the gossip overlay | High | Two-layer self-standing revocation on the honest transport: (1) `GossipReconciler::reconcile` drops the local device's own mesh and blocks re-subscribe the moment the fold no longer marks self `Active` (the `desired_devices` set excludes self, so without this the reconciler's `revoked` diff could never observe self-removal); (2) the receiver task re-checks the **local** device's own admission at delivery time (`accept_delivered_frame`), dropping inbound frames while self is not `Admit` even if a mesh lingers (async topic-leave / stalled reconcile) | These close the leak for an honest-but-removed device whose transport runs the shipped code. A **malicious** removed device that patches its own transport can still subscribe to the public topic and read fan-out it can reach, and the #191 rotation lifecycle does **not** close that in any shipped configuration. The protocol and the sync engine implement rotation in full, but no shipped surface reaches it. The CLI authors non-rotating departures: `room remove` calls `iroh_rooms::room::build_member_removed` and `room leave` calls `build_member_left` (`crates/iroh-rooms-cli/src/member.rs`), and `build_member_removed` hard-codes `rotation: None`. There is still no rotation command. `iroh-rooms-net` does not construct a removal outside `#[cfg(test)]` modules. The rotation builder is `iroh_rooms::experimental::rotation::build_member_removed_with_rotation`, not the stable builder — no production call site sets `SyncConfig::encrypted_content_writes` (`sync/config.rs:146-151`), and `WantKeyHistory` is served but never emitted. Content in a CLI-operated room is therefore plaintext and a malicious removed device reads it. Rotation takes effect only for an embedder driving `SyncEngine` / the experimental SDK tier directly, and for that deployment the post-removal bytes are ciphertext under a key the removed device never receives. T18 (withheld removal) still bounds how quickly the removal itself propagates | Partial for every shipped surface — CLI-operated rooms stay plaintext because nothing triggers rotation. Controlled for the malicious-reader case only where an embedder drives the engine's rotation API; the residuals are then T28/T29/T30. Revised 2026-11-19 (RB-REL-007, #343). |
| T28 | Epoch key store is a new local secret | High | The `epoch → room_key` map is held only in memory (session) and persisted in `rooms.db` via `room_keys` table; at-rest protection is the same as the identity keys (ADR-0001 scope) | A room whose members only run the shipped CLI stores content in plaintext (OD-1) and does not author a key distribution, so that room's `room_keys` rows stay empty and a read of `rooms.db` exposes the plaintext events directly. That emptiness is not true of every shipped process: a peer-supplied `member.key_distribution`, `member.removed` rotation payload, or `KeyHistory` chunk is unwrapped and stored by the shipped engine (`engine.rs:1790`, `:3098-3105`, `:3220`, `:3283-3285`, `:933-938`). A read of `rooms.db` then includes those keys along with the history they cover. Any current room member (a device admission accepts; removed members and provisional invitees are refused) running a non-shipped client can send KeyHistory chunks that the shipped engine adopts without binding them to an admin-signed distribution (engine.rs:936-938, :3291-3299), populating room_keys persistently. DAG key distributions are admin-gated (fold.rs:390). See #429. Plaintext confidentiality holds for v0.1: the shipped CLI seals nothing and never decrypts for display. Storage encryption is a production-blocking decision (D01). Revised 2026-11-19 (RB-REL-007, #343). | Partial until storage encryption lands |
| T29 | Rotation latency / admin-offline stall | Medium | The engine *can* carry a rotation payload atomically in an admin `member.removed` (single publish), and a voluntary `member.left` folds immediately so access is revoked at once. But **no shipped surface authors either rotation payload**, and v1 fires **no** automatic rotation on the admin's next event — a shipped room has no ciphertext for that device to decrypt. An embedder who enabled encrypted writes and has not rotated still lets the departed device decrypt new content until that embedder rotates through the engine API | A removed device reads content until the removal + distribution propagates, and rotation stalls entirely if the single admin is offline. Small-room/online-peer scoping; no multi-admin or offline-rotation mechanism in v1. Revised 2026-11-19 (RB-REL-007, #343). | Partial |
| T30 | Metadata leakage (incl. length) | Medium | The envelope (`event_type`/`inner_type`, `sender_id`, `device_id`, timing, the causal DAG) stays cleartext; AEAD preserves plaintext length apart from the 16-byte tag | Shipped rooms are not AEAD-sealed: message, file, and pipe bodies are plaintext in the log (OD-1). The length residual applies only to `content.encrypted` envelopes an embedder authors: an observer then learns event existence, type, and an often-effectively-exact body size. Length-hiding padding is out of v1 scope (§12). Revised 2026-11-19 (RB-REL-007, #343). | Partial |
| T31 | Unreadable encrypted pipe.closed closes every pipe | High | Only the registry owner or the room admin counts a close. The serving gate calls `pipe_is_closed_for_owner` (`crates/iroh-rooms-net/src/pipe/gate.rs:55`), answered by `SyncEngine::pipe_is_closed_for_owner` (`crates/iroh-rooms-core/src/sync/engine.rs:1456`). `attributed_encrypted_close` (`engine.rs:1531`) and `close_sender_counts` (`engine.rs:1558`) ignore an unreadable close whose signed sender is neither that owner nor the admin; an owner's unreadable close covers only that owner's pipes. | Residual: the admin's unreadable close still closes every pipe, because the `pipe_id` is sealed (`engine.rs:1417`, `engine.rs:1547`). A reader without the epoch key cannot narrow it until the body opens. Admin-only and fail-closed. No shipped call site sets `encrypted_content_writes` (`crates/iroh-rooms-core/src/sync/config.rs:209`). Refs #429. | Controlled |
| T33 | pipe_id squatting / pipe.opened attribution | Medium | The serving gate uses only opens signed by the registry owner (`pipe_opened_for_owner` at `crates/iroh-rooms-net/src/pipe/gate.rs:59` and `crates/iroh-rooms-core/src/sync/engine.rs:1309`; owner filter `engine.rs:1367`). A raw dial that skips the connector is denied there (`raw_dial_squatter_is_denied_by_serving_gate`). Honest connectors refuse before dialing when more than one member signed a plaintext or readable-encrypted open (`Node::pipe_connect` at `crates/iroh-rooms-net/src/node.rs:1299`, CLI `crates/iroh-rooms-cli/src/pipe.rs:337`, `pipe_opened_signers_conflict` at `engine.rs:1379`). | (a) Any Active member can make a `pipe_id` impossible to connect to by squatting it, and that persists after the squatter is removed: the sibling `pipe.opened` stays in the log, so `pipe_opened_signers_conflict` stays true. The owner re-exposes under a new id. That is the cost of failing closed. (b) A connector without the epoch key can still be redirected if the owner's open is encrypted and the squatter's is plaintext: an unreadable open is not counted as a signer (`engine.rs:1394`). That is not reachable with GA settings, since no shipped call site sets `encrypted_content_writes` (`crates/iroh-rooms-core/src/sync/config.rs:209`). Refs #429. | Controlled |

## Production-Blocking Decisions

These decisions must be made before Production Beta.

### D01 Storage Encryption

Decision status: accepted for Production Beta in
`docs/decisions/ADR-0001-local-storage-posture.md`.

Production Beta is scoped to trusted local machines. `rooms.db`, blobs, and
`audit.ndjson` remain plaintext, and release notes must make that limitation
visible before install/run instructions. Production GA remains blocked unless
local storage encryption is implemented or the GA deployment model is narrowed
enough that plaintext local storage is still a deliberate, user-visible
constraint.

### D02 Invite Revocation

Decision status: accepted for Production Beta in
`docs/decisions/ADR-0002-invite-revocation-bounded-ticket-risk.md`.

Production Beta uses the bounded leaked-ticket model: tickets are key-bound,
expiry-checked, and made inert by sticky departure, but there is no native
ticket-specific revocation event. Release notes must state that a leaked ticket
remains dangerous for the bound identity until expiry or departure consumption
rules apply. Production GA should implement a minimal admin-authored
`invite.revoked` or equivalent unless the GA scope explicitly re-accepts this
narrow beta posture.

### D03 Persistent Audit

Decision status: accepted for Production Beta in
`docs/decisions/ADR-0003-persistent-audit-posture.md`.

The CLI appends local audit records to `<IROH_ROOMS_HOME>/audit.ndjson`. The
audit file is local, append-oriented, and useful for post-run incident
reconstruction, but it is not remote, tamper-evident, centrally retained,
automatically rotated, or safe to paste unredacted into public issues.

### D04 Removal Reachability

Decision status: accepted for Production Beta in ADR-0002.

Production claims must say revocation is effective once the enforcing peer
learns the removal. Stronger guarantees need an availability layer or witness
node and remain out of scope for the first beta.

### D05 Blocklist

Decision needed: decide whether per-room member removal satisfies the MVP
"basic blocklist" requirement for scoped beta, or implement an explicit local
blocklist.

Recommendation: for Production Beta, use member removal plus no implicit joins
as the scoped blocklist only if release notes state there is no global identity
blocklist or abuse-reporting system.

A v2.0 stream-scoped blocklist design (`moderation.block`, with paired
`moderation.report` / `moderation.remove`) is specified in
`specs/content-and-moderation-event-schemas.md` (issue #158) as the forward
design. It is **not implemented**, is blocked by the D-9 schema-evolution ADR
(P-26), and does not change the Production Beta posture above; it is cited here
only so the design input is traceable from this threat.

### D06 SDK Publication And Stability

Decision needed: keep the SDK unpublished and scoped to source users, or publish
the stable tier with a semver policy.

Recommendation: Production Beta can keep `publish = false` if install docs use
source builds only. Production GA should either publish the stable tier or make
the source-build constraint explicit.

## Accepted Limitations For Production Beta

These can be accepted for a narrow Production Beta if release notes and onboarding
state them plainly:

- No cloud inbox and no guaranteed offline delivery.
- Files and pipes require an online provider/owner.
- No full group E2EE ratchet or perfect forward secrecy.
- No end-to-end content encryption at v0.1 GA (ADR-0014 OD-1, decided
  2026-11-15): room content is plaintext, encrypted in transit only between
  admitted peers. The #191 rotation lifecycle is implemented in the protocol
  and the sync engine, but the shipped CLI `room remove` and `room leave`
  commands do not rotate keys, there is no rotation command, and no
  configuration path enables encrypted writes, so CLI-operated rooms carry
  plaintext content (threat-model T27). End-to-end encryption is
  post-GA (v0.2).
- No secure multi-device recovery.
- No full metadata privacy.
- Room size is capped at 5 active members in shipped builds.
- Single immutable admin.
- TCP-only pipes.
- No public room discovery.
- No enterprise compliance or abuse-reporting system.

These are not acceptable to hide behind general "beta" language. Users must see
them before relying on the system.

## Required Security Tests For Production Beta

The following tests already exist or should be added before sign-off.

Existing release-gated coverage:

- Protocol conformance and taxonomy coverage.
- Strict CBOR property/no-panic tests.
- Malformed CBOR over live connection.
- Wrong identity and corrupt ticket rejection.
- Expired invite rejection.
- Non-member event rejection.
- Blob hash mismatch hard stop.
- Blob active-member plus referenced-hash ACL.
- Unauthorized pipe rejection.
- Pipe revocation-on-learn and owner close behavior.
- Agent explicit invite and least-privileged role.
- Persistent audit sink tests for peer/blob and pipe callbacks.
- Secret-free CLI output paths.

Missing or not yet production-sufficient:

- Native invite revocation tests, if implemented for GA.
- Backup/restore tests that prove no secret material is accidentally exported.
- Previous-production-candidate database fixture for the second Beta candidate
  onward.
- Release artifact checksum/signature verification.
- Beta bug-report redaction guidance.

## Incident Response Expectations

Production Beta needs at minimum:

1. A privacy-preserving bug report template.
2. Instructions for collecting CLI output without secrets.
3. A policy for suspected ticket leak, anchored in ADR-0002 and
   `docs/operations/data-handling.md`.
4. A policy for suspected identity/device key compromise.
5. A policy for suspected malicious blob provider.
6. A policy for accidentally exposed pipe target.
7. A rollback and local data backup procedure.

Until these exist, a production release can fail operationally even if the core
protocol remains correct.

The inbound half is now in place: [`SECURITY.md`](../../SECURITY.md) defines the
private reporting channel (GitHub private vulnerability reporting), supported
versions, redaction rules for reports, and the accepted limitations that are not
treated as vulnerabilities. That answers Release Sign-Off question 10 and
supplies items 1 and 2 above for security reports specifically. The internal
response policies — items 3 through 7 — still do not exist.

## Release Sign-Off Questions

The release owner must answer these for every Production Beta candidate:

1. Did `scripts/release-readiness.sh` exit `0`?
2. Did `scripts/production-readiness.sh` exit `0`?
3. Was the threat model reviewed by someone other than the implementer?
4. Are plaintext storage risks either fixed or explicitly accepted?
5. Are invite leakage and no-revocation risks accepted under ADR-0002, or fixed
   by native revocation?
6. Is the persistent local audit posture accepted for beta?
7. Are compatibility and migration rules documented?
8. Are release artifacts checksummed or signed?
9. Are known limitations present in release notes before install/run steps?
10. Is there a support path for security and data-loss reports?

## Current Verdict

Current state: not production-ready.

The protocol, membership, blob, and pipe controls are strong enough to justify
continued Production Release Candidate work. The project should not use a
Production Beta label until the open threats above have either shipped fixes or
explicit release-owner waivers backed by user-visible limitations.

The next security work should be:

1. Decide whether per-room removal satisfies the scoped beta blocklist
   requirement, or add an explicit blocklist.
2. Preserve previous-candidate compatibility evidence once a Production Beta
   candidate exists.
3. Add release artifact checksum/signature evidence.
4. Keep ADR-0002 visible in release notes and revisit native invite revocation
   before GA.
5. Keep ADR-0003 visible in release notes and revisit retention/rotation/tamper
   evidence before GA.
