# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.10.1] — 2026-12-02

Contains breaking changes (see DECISIONS V1 of Flow 004).

### Added

- pkg/transport: `SecurityEventRateLimited` (Decision S8, EV3) — the
  Tier 2 cooldown branch of `acceptLoop` now reports the rejection it
  performs through `emitSecurityEvent` before closing the connection.
  Previously the rate limiter silently closed the connection with no
  event, so a product that escalates security conditions into scoring
  could never see that a source was hard-rejected. The event carries the
  fingerprint the peer presented: the rejection happens after the
  handshake is already complete, so the certificate is available.

- pkg/transport: `Config.StrictPeerAllowlist` opt-in field — when true,
  every `Peers` entry must have a non-empty `Fingerprint` (Decision S9 of
  Flow 004).
- pkg/transport: the accept side now enforces `StrictPeerAllowlist` in
  `runMutualChallenge` — an inbound fingerprint absent from
  `configuredPeerByFingerprint` is hard-rejected before either half of the
  challenge runs, independent of whether the peer also knows the correct
  `PairingSecret`. Emits `SecurityEventNotInAllowlist` (Decision S9 of
  Flow 004).
- pkg/transport: `Transport.AddPeer` and `Transport.RemovePeer` — add or
  remove a peer from the mesh at runtime, before, during, or after `Run`,
  without a process restart (Decisions 3, 7, 8, 10, 12, 13, S9 of Flow 004).
  See the README's new "Runtime peer management" section.

### Changed

- pkg/transport: `Config.Validate` now requires `PairingSecret` at
  `Enabled=true` regardless of `Peers`, and rejects non-hex or hex values that
  decode to fewer than 32 bytes — **breaking** (Task P7, Decision S2). A value
  that previously passed as a non-empty string now fails validation at config
  load; `GeneratePairingSecret()` produces the canonical compliant 64-character
  lowercase-hex value.
- pkg/transport: `Run` now waits for all peer goroutines to exit before returning (previously returned immediately on ctx cancellation) — a visible shutdown-latency change, not a breaking API change (Decision 2 of Flow 004). Also waits for the accept loop (and therefore every in-flight inbound handshake) to finish, adopted from a fix that landed in `dev` independently while this flow was in progress — without it, `Run` could return while an inbound connection was still writing known-nodes.
- pkg/transport: `Config.Validate` now rejects a `RateLimit` config
  with `MaxAttemptsPerWindow > 0` but a zero `Window` or
  `CooldownDuration` — previously this silently disabled both rate-
  limiting tiers (Decision H9 of Flow 004).
- pkg/transport: `New` now fails fast with an error if `KnownNodesPath`
  points at a malformed file, instead of silently running with an empty
  trust store (Decision H1 of Flow 004 — see OPERATIONS.md §5).
- pkg/transport: removed the pairing-secret ratchet mechanism; a pinned
  fingerprint no longer re-proves the pairing secret on reconnect (see
  .opencode/flows/004_2026-12-01_hot-peer-reload/DECISIONS.md, Decision S3).
  Supersedes a separate first-contact healing fix for the same mechanism
  that landed in `dev` independently while this flow was in progress
  (that mechanism no longer exists on this branch, so there is nothing
  left to heal) — considered reintroducing the ratchet as an opt-in,
  disabled-by-default knob instead, decided against it: the instability
  it would help with is a narrower case than the two-sided-commit fragility
  it reintroduces, and that fragility does not shrink just because the
  knob defaults to off.
- pkg/transport: known-nodes now writes the canonical 2-field
  `<fingerprint>|<host>` format; the legacy Flow 006 4-field format
  (`fingerprint|host|current|previous`) is read-only and transparently
  rewritten on the first Pin (Decision S4, RA7).
- pkg/transport: `SecurityCallbacks.OnSecurityEvent` now takes a
  `SecurityEvent` struct instead of `(sourceAddr string,
  SecurityEventReason)` — **breaking** (Decision S8, EV1). The struct
  carries the peer's fingerprint, which a product needs to attribute an
  event to a key rather than to an address. Every `Transport` call site
  now goes through the internal `(*Transport).emitSecurityEvent`, the
  single emission point that also recovers from a panicking
  implementation so a broken product callback cannot crash the process
  or abort the hard-reject already in progress. `KnownNodes.Pin` keeps
  its direct call — it has no `Transport` receiver; that site is
  already synchronous under `kn.mu`.
- pkg/transport: ALPN moved from `arx-core/1` to `arx-core/2` —
  **breaking** (Task P3, Decision S1). A v1 peer and a v2 peer compute
  different transcript bytes, and the mismatch is caught at the TLS layer
  before any challenge stream exists, so a half-upgraded mesh cannot
  connect at all: every node must move to v2 in the same window. Frame
  `protocol_version` stays `2` — the frame level is unaffected.

### Removed

- pkg/transport: `KnownNodes.RotatePairingSecret` (breaking) — the
  pairing-secret ratchet mechanism is removed (see Decision S3 of Flow 004).
- pkg/transport: `SecurityEventRatchetDesync` (breaking) — the ratchet
  mechanism it signalled is removed (see Decision S3 of Flow 004).
- pkg/transport: `KnownNodes.lookupRecord` (internal) — the unexported
  ratchet accessor is removed (RA7); test helpers now read
  `KnownNodes.Check` / the in-memory map directly.
- pkg/transport: `nodeRecord.PairingSecretCurrent` /
  `nodeRecord.PairingSecretPrevious` (internal) — the persisted
  pairing-secret fields are removed; the known-nodes store now carries only
  the diagnostic host (Decision S4, RA7).

### Fixed

- pkg/transport: `SendToPeer` could send on a lane that `peer.run` had just
  closed — the lane lookup and the send were not in the same `sendMu` critical
  section, so a teardown between them panicked with "send on closed channel".
  The lookup and the non-blocking enqueue are now atomic through the new
  internal `(*Peer).tryEnqueue` (HP-B3, Decision 9 of Flow 004). The `select`
  `default` branch never covered this: it only avoids blocking on a full lane,
  not a closed one.

### Security

- pkg/transport: the challenge signature and the pairing tag are computed over
  the v2 handshake transcript `T` (Decision S1 of Flow 004, Task P3) instead of
  a bare nonce. This closes three gaps the v1 design had:
  - **Reflection** — a responder answered a challenge before knowing who the
    challenger was, so an attacker could obtain an answer on one connection and
    replay it back as the answer on another. `T` binds the prover's role and both
    fingerprints, so the answer is valid only for that role and that pair of keys.
  - **Cross-session relay** — `T` includes the per-connection TLS exporter value,
    which cannot be reproduced on a different connection; a challenge answered
    through a relay node verifies only on the connection where the bytes were
    produced.
  - **Signature oracle** — `SignChallenge` accepted arbitrary 32 bytes, so a
    challenge response could be borrowed for another purpose. `T` is
    domain-separated (`"arx-core/challenge/v2"`), and the pairing tag is
    separated from it (`"arx-core/pairing/v2"`).
  The v1 tag primitive `pairingHMAC` is removed as part of this change: over a
  bare nonce it was bound to nothing, and leaving it next to `pairingTagV2` would
  have kept a second, weaker way to compute the same value.

### Changed
