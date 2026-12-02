# Sentinel Transport Protocol — v0.1.0

**Protocol surface:** closed per DECISION D29. All additions require a new flow
and a `protocol_version` bump.

---

## 1. Frame Structure (DECISION D27)

Every on-wire message is a **length-prefixed Protobuf frame**:

```
+----------------+-----------------------------------+
| 4 bytes, BE    |  N bytes                          |
| length prefix  |  marshalled Frame (protobuf)      |
+----------------+-----------------------------------+
```

- **Length prefix:** 4 bytes, big-endian (network byte order). Encodes the byte
  count of the marshalled `Frame` body only — the prefix itself is not counted.
- **Frame body:** a single Protobuf message of type `arx.transport.v1.Frame`,
  marshalled via standard protobuf encoding (`google.golang.org/protobuf/proto`).
- **Maximum frame body size:** 1 MiB (`MaxFrameSize = 1 << 20`). A length prefix
  declaring a larger body is rejected before allocation (DECISION D27 §3).

Note: `DecodeFrame` only verifies that the input is *at least* as long
as the declared frame (4-byte length prefix + N bytes). Any bytes
beyond that boundary are silently ignored, not rejected. A caller must
hand `DecodeFrame` exactly one frame's worth of bytes — concatenating
two frames into one buffer loses the second one silently rather than
producing an error.

The schema lives in `pkg/transport/proto/transport.proto`; the generated
`.pb.go` is committed to the repo so a clean checkout builds without `protoc`.

---

## 2. Message-Type Table (resolves OPEN QUESTION 1)

Eight message types across v0.1.0 and v2, grouped by their natural stream
type:

| Message | Version | Direction | Stream | Purpose | Key Fields |
|---------|---------|-----------|--------|---------|------------|
| `Heartbeat` | v0.1.0+ | telemetry (uni) | Telemetry | Periodic liveness beacon | `sender_node_id`, `monotonic_clock_ms` |
| `TelemetryBatch` | v0.1.0+ | telemetry (uni) | Telemetry | Batch of N metric samples | `sender_node_id`, `samples[]` (name, type, value) |
| `Alert` | v0.1.0 only | telemetry (uni) | Telemetry | Security event forwarding | `sender_node_id`, `rule_id`, `severity`, `payload` |
| `EventForward` | v2 | telemetry (uni) | Telemetry | Distributed NCS: opaque queue payload forward | `sender_node_id`, `queue_name`, `event_kind`, `payload` |
| `Ping` | v0.1.0+ | control (bi) | Control | Liveness probe with RTT measurement | `nonce`, `monotonic_clock_ms` |
| `Pong` | v0.1.0+ | control (bi) | Control | Ping response | `nonce`, `receiver_monotonic_clock_ms` |
| `RuleUpdate` | v0.1.0+ | control (bi) | Control | Publish a new/modified rule | `sender_node_id`, `rule_id`, `payload` |
| `RuleUpdateAck` | v0.1.0+ | control (bi) | Control | Rule application confirmation | `rule_id`, `status` (APPLIED/REJECTED), `reason` |

**Source of truth:** `pkg/transport/proto/transport.proto`. The table above is
a summary; the `.proto` file defines field numbers, types, and semantics.

**Telemetry messages** (Heartbeat, TelemetryBatch, Alert, EventForward) are
fire-and-forget, sent on unidirectional streams. The sender does not expect a
response at the transport level.

**Control messages** (Ping, Pong, RuleUpdate, RuleUpdateAck) are
request/response, sent on bidirectional streams. A Ping expects a Pong; a
RuleUpdate expects a RuleUpdateAck.

**`Alert` is v0.1.0-only** — v2 nodes never emit it (superseded by
`EventForward` for the Distributed NCS use case, §10). It remains in the
schema purely for decode-compatibility with a v1 peer mid rolling-upgrade;
see §6.

---

## 3. Handshake Sequence

The full handshake from UDP packet to established connection:

```
Client                                Server
  |                                     |
  | 1. QUIC connect (UDP, port 4097)    |
  |------------------------------------>|
  | 2. TLS 1.3 handshake               |
  |    both present self-signed Ed25519 |
  |    certs (no PKI, no expiry)        |
  |<----------------------------------->|
  | 3. TOFU fingerprint check           |
  |    (both sides, in TLS callback)    |
  |    - first contact → pin           |
  |    - match → allow                  |
  |    - mismatch → HARD REJECT + alert |
  |<----------------------------------->|
  | 4. Mutual signed challenge          |
  |    each side opens a bi stream      |
  |    and accepts one; 32-byte nonce   |
  |    → 64-byte Ed25519 signature      |
  |      over the v2 transcript T       |
  |<----------------------------------->|
  | 5. Established — frames flow on     |
  |    uni/bi streams per stream type   |
  |<----------------------------------->|
```

### Step-by-step

**Step 1 — QUIC connect.** The client initiates a QUIC connection to the
server's UDP address (default port 4097). QUIC provides multiplexed streams,
TLS 1.3 encryption, and connection migration.

**Step 2 — TLS 1.3 handshake.** Both sides present a self-signed Ed25519
certificate (DECISION D22). The cert has:
- No chain (self-signed, no parent CA).
- No expiry enforcement (`NotAfter = 9999-12-31` — a sentinel value, not a
  real expiry).
- Subject: `CN=arx-core transport` (the identity is the Ed25519 public key,
  not the CN).
- ALPN: `arx-core/2` (the version suffix marks the handshake generation; v1
  and v2 are not interchangeable — see §6).

The TLS config uses `InsecureSkipVerify: true` to bypass stdlib chain
verification (which would reject a self-signed cert). The actual security gate
is the custom `VerifyPeerCertificate` callback (Step 3).

**Step 3 — TOFU fingerprint check.** Both sides run the same callback inside
the TLS handshake:
1. Extract the peer's Ed25519 public key from the presented certificate.
2. Compute `sha256:` + hex(SHA256(pub_key)).
3. Look up the peer's host in the known-nodes store:
   - **First contact** (host not in store) → pin the fingerprint, allow.
   - **Match** (host in store, fingerprint matches) → allow.
   - **Mismatch** (host in store, fingerprint differs) → **HARD REJECT**:
     connection dropped, ERROR log emitted with both the expected (pinned)
     and presented (actual) fingerprints. No soft-warn, no accept-once, no
     override (DECISION D24).

**Step 4 — Mutual signed challenge.** After TLS completes, both sides prove
possession of the private key matching the presented cert. Each side opens a
bidirectional QUIC stream and accepts one from the peer:
1. Challenger writes a 32-byte random nonce.
2. Responder reads the nonce, signs the **transcript T** (below) with its
   Ed25519 private key, writes the 64-byte signature back, followed by the
   first-contact pairing tag over the same T.
3. Challenger rebuilds T, verifies the signature against the peer's public key
   (extracted from the TLS cert), and — on first contact — the pairing tag.

Both directions run in parallel (two goroutines). A signature verification
failure drops the connection with error code `0x01` and logs an ERROR.

#### The transcript T (Flow 004 Decision S1)

Signature and pairing tag are computed over an assembled transcript, not over
the bare nonce:

```
T = "arx-core/challenge/v2" || 0x00 ||
    role_prover (1 byte: 'c' | 's') ||
    len16(fp_prover)   || fp_prover ||
    len16(fp_verifier) || fp_verifier ||
    nonce (32) || exporter (32)

exporter = TLS ExportKeyingMaterial("arx-core challenge v2", nil, 32)
sig      = Ed25519.Sign(priv, T)
tag      = HMAC-SHA256(meshSecret, "arx-core/pairing/v2" || 0x00 || T)
```

- `role_prover` is the role of the side being verified — when a verifier checks
  a peer, it builds T with the **peer's** role, not its own.
- Both fingerprints are length-prefixed (`len16`, big-endian uint16) so the
  concatenation is unambiguous.
- `exporter` is derived from this session's TLS key schedule and is unique per
  handshake, so T cannot be reproduced on a different connection.

The reason each field is in T is the threat it closes: role and fingerprints
close reflection, the exporter closes cross-session relay, the domain strings
close the signature oracle. See §8.

The entire mutual-challenge exchange is bounded by a 10-second deadline
(`handshakeTimeout`, Decision H3 of Flow 004) — a connection that completes
TLS but never speaks the challenge protocol (or speaks it too slowly) is
closed, not left open indefinitely. The deadline is enforced by closing the
connection when it fires: `runChallengeInbound`'s `AcceptStream` is cut by the
deadline ctx, but `runChallengeOutbound`'s read is bound to the connection's
internal ctx, so the deadline goroutine closes the QUIC conn outright to abort
that read and make the deadline real.

**Step 5 — Established.** Frames flow on unidirectional (telemetry) and
bidirectional (control) streams per the stream-type convention (§6).

---

## 4. TOFU Mechanism (DECISION D24)

### Fingerprint Algorithm

```
fingerprint = "sha256:" + hex(SHA256(ed25519_public_key))
```

- SHA-256 of the raw 32-byte Ed25519 public key.
- Hex-encoded lowercase.
- Prefix `sha256:` makes the fingerprint self-describing in logs and config.
- Example: `sha256:4f8a2b3c1d9e7f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a`

### Known-Nodes File Format (canonical — 2 fields; Flow 006 4-field is legacy read-only)

Line-oriented, human-editable, **keyed by fingerprint, not host**:

```
# comments start with '#' and are ignored
# blank lines are ignored
fingerprint|host
fingerprint|host
```

- Separator: `|` (pipe), 2 fields. `host` is diagnostic (last-seen address)
  only — it never gates trust (see "Fingerprint-keyed storage" below).
- Legacy 4-field files (`fingerprint|host|pairing-secret-current|pairing-secret-previous`,
  Flow 006 Decision 3's ratchet) still Load — the two secret slots are
  ignored on read. The first Pin after upgrade rewrites the file to the
  2-field format automatically. (the ratchet mechanism itself was removed
  in Flow 004, DECISIONS S3 — this is read-compatibility for files written
  before that flow, nothing more.)
- File permissions: `0600` (owner read/write only).
- Atomic save: temp-file-then-rename pattern prevents half-written files.
- Manual editing: edit the file, save, restart the node (no live reload).
  See [OPERATIONS.md](OPERATIONS.md) for the procedure.
- **Pre-Flow-006 files are not compatible.** arx-core is pre-1.0; there is
  no automatic migration. Re-pin on next contact after upgrading.

### Fingerprint-keyed storage (Flow 006 Decision 1)

Pre-Flow-006, this store was keyed by host string, on the theory that "a
fingerprint change under a known host is impersonation." That broke down on
the accept (server) side: a QUIC dial always opens a fresh ephemeral UDP
source port, so the accepting side's host key churned on every reconnect
from the same physical peer — inbound TOFU pinning was close to
non-functional. The fingerprint IS the identity (a node's identity is its
Ed25519 public key); keying by it is both correct and stable.

One consequence: the old "TOFU mismatch, same host different fingerprint"
hard-reject is now structurally impossible (a fingerprint cannot mismatch
itself once it is the map key). That security property is superseded by two
strictly stronger mechanisms, below.

### Pairing-Secret Admission Gate (Decision S3 of Flow 004)

TOFU alone answers "is this the same key as last time," never "did anyone
authorize this key to join." `Config.PairingSecret` — one shared secret
configured identically on every node in the mesh, exchanged out-of-band by
the operator (the same trust model as a WireGuard PSK or an SSH
`authorized_keys` bootstrap) — closes that gap:

- An HMAC-SHA256 tag over the handshake nonce, using `PairingSecret`, rides
  the existing signed-challenge exchange (no new round trip).
- An unrecognised fingerprint's tag MUST match `PairingSecret` before it is
  ever pinned. A mismatch is a hard-reject, and the fingerprint is never
  recorded.
- **Scope, stated plainly:** this answers "does the caller know our mesh's
  bootstrap secret," not "is this specifically node X." It is coarser than
  per-fingerprint TOFU pinning. An operator who needs "exactly node X, not
  just any mesh member" sets `PeerConfig.Fingerprint` — checked BEFORE
  admission (see "Fingerprint Cross-Check" below), independent of the
  pairing secret.
- Required whenever `Enabled` and `len(Peers) > 0` — `Config.Validate()`
  rejects a config with peers and no `PairingSecret`.

As of Flow 004 (Decision S3), this check runs ONLY on first contact with
an unrecognised fingerprint. A fingerprint already pinned in known-nodes
reconnects without re-proving the pairing secret — TLS plus the per-session
signature check are the ongoing authentication. The ratchet mechanism that
previously re-derived a per-pair secret after every session has been
removed: it protected only against a narrow threat (an attacker with
historical-but-not-current config access) at the cost of fragile two-sided
commit state (see Flow 004 DECISIONS Decision H1/H2 for why).

### Fingerprint Cross-Check (`PeerConfig.Fingerprint`)

An operator-declared expectation of a SPECIFIC peer identity, independent
of the pairing secret. As of Decision S9 this cross-check is dial-side
only: the dialing side already has `peer.Fingerprint` from the `PeerConfig`
being dialed, and it keeps the check inside the mutual challenge, BEFORE
any pin commit — a mismatch rejects a peer who knows the mesh's
`PairingSecret` but is not the declared identity, without ever recording its
fingerprint as trusted. Empty (the default) means TOFU on first contact, per
Decision 2/3 above. The inbound/accept side no longer cross-checks by remote
host (that host-based match was unreliable — NAT/port churn) and is instead
covered by the strict allowlist mechanism, which matches by fingerprint; that
allowlist check is a later task and is not yet implemented.

---

## 5. Stream-Type Convention (resolves OPEN QUESTION 5)

Stream types are distinguished by QUIC stream ID (RFC 9000 §2.1). Bit 1 of the
stream ID determines the type:

| Bit 1 (0x02 mask) | Stream Type | Message Types |
|--------------------|-------------|---------------|
| Set (1) | **Unidirectional** — telemetry | Heartbeat, TelemetryBatch, Alert |
| Clear (0) | **Bidirectional** — control | Ping, Pong, RuleUpdate, RuleUpdateAck |

**Canonical implementation** in `pkg/transport/protocol.go`:

```go
const streamIDUniBit uint64 = 0x02

func IsTelemetryStream(id uint64) bool { return id&streamIDUniBit != 0 }
func IsControlStream(id uint64) bool   { return id&streamIDUniBit == 0 }
```

The two predicates are complementary and cover the entire QUIC stream-ID space
without overlap. Bit 0 (client- vs server-initiated) is not used for dispatch.

---

## 6. Versioning (DECISION D27 §3, D29; Flow 004)

- **Current protocol version:** `2` (Flow 004). v0.1.0 shipped `1`.
- Every `Frame` carries `protocol_version`.
- A frame with an unsupported version is **dropped** and logged at **WARN**
  (not ERROR — protocol evolution is expected). This applies symmetrically:
  a v2 node drops a v1 frame's `protocol_version` mismatch just as a v1 node
  drops a v2 frame's — both directions of a rolling upgrade degrade
  gracefully, not just the forward one.
- No version negotiation. A node that receives an unknown version simply
  drops the frame and continues.
- The `protocol_version` field is field number 1 in the `Frame` protobuf
  message and is reserved in every future version.
- **v1 → v2 (Flow 004):** `EventForward` added (§2, §10). `Alert` is retained
  in the schema for decode-compatibility but is v0.1.0-only — v2 nodes never
  emit it. No other v0.1.0 message type's wire shape changed.
- **ALPN: `arx-core/2`** (Flow 004 Task P3). The handshake generation changed
  with Decision S1 — signature and pairing tag are now computed over the
  transcript T, which a v1 peer cannot reproduce — so v1 and v2 are not
  interoperable. The mismatch is detected at the TLS layer, before any challenge
  stream exists, and the connection is rejected rather than degraded.
  **Consequence: the mesh must be upgraded in lockstep.** A half-upgraded mesh
  simply cannot connect, which is the intended failure mode: silence is safer
  than two nodes agreeing on nothing while appearing connected.
  `protocol_version` in frames stays at `2` — frame-level versioning and
  handshake-level ALPN are separate concerns and are not changed by Task P3.

---

## 7. Error Code Table

| Code | Name | Cause | Operator Action |
|------|------|-------|-----------------|
| `0x01` | Signed challenge failed | Peer presented a valid cert (TLS passed) but could not sign the nonce with the matching private key, OR (Flow 006) its pairing-secret HMAC tag matched no accepted candidate. The peer may have a corrupted identity file, a wrong/missing `PairingSecret`, or an attacker is spoofing the cert without the private key. | Investigate the peer's identity file and `PairingSecret` configuration. Check logs for `signature verification FAILED` or the pairing-secret error. |
| — (Flow 006) | Fingerprint cross-check mismatch | `PeerConfig.Fingerprint` was set (an operator-declared expectation) and the presented fingerprint does not match. Rejected BEFORE any pin. | Confirm the configured `Fingerprint` is current; if the peer legitimately rotated its identity, update the config. |
| — (frame-level) | Version mismatch | A frame with `protocol_version != 1` was received and dropped. Logged at WARN. | Confirm both peers run the same arx-core version. Expected during a rolling upgrade. |

---

## 8. Security Model

### Protects Against

| Threat | Mitigation |
|--------|------------|
| **Passive DPI** | Traffic uses QUIC + TLS 1.3 over UDP with ALPN `arx-core/2`. To a passive observer the traffic is indistinguishable from HTTP/3. Note: ALPN `arx-core/2` is distinguishable from real HTTP/3 ALPNs (`h3`, `h3-XX`) to a determined observer who inspects the TLS handshake. |
| **In-flight tampering** | QUIC + TLS 1.3 provides AEAD encryption and integrity for every packet. Tampered packets are rejected at the QUIC layer. |
| **MITM with a rotated/spoofed key** | A recognised (pinned) fingerprint is authenticated by TLS plus a per-session Ed25519 signature check on every reconnect — the signature check is never skipped, even for a known peer (Decision S3 of Flow 004). |
| **Forged-key attack** | The mutual signed challenge (DECISION D23 §4) is defence-in-depth: even if a future quic-go bug bypasses the TLS cert check, an attacker who has the cert but not the private key cannot sign the transcript. |
| **Challenge reflection (responder oracle)** | Flow 004 Decision S1 (Task P3): the response is computed over the transcript T, which binds the prover's role (`'c'` or `'s'`) and both fingerprints. A value an honest node produced while proving as the client cannot be reused as its proof as the server, so a challenge answered on one connection cannot be reflected back into that same node as the answer on another. The pre-P3 design answered a bare nonce, which is exactly what reflection needed. |
| **Cross-session relay (a malicious node B forwarding a challenge to a victim A)** | T also carries the per-connection TLS exporter value, derived from this handshake's key schedule and impossible to reproduce on a different connection. A relayed challenge/response pair verifies only on the connection where those bytes were produced, so relaying through B cannot produce a transcript A will accept. |
| **Signature oracle** | Both the signature and the pairing tag are domain-separated (`"arx-core/challenge/v2"`, `"arx-core/pairing/v2"`): a value produced for one purpose is not meaningful for another, so the challenge response cannot be borrowed as a credential in a different context. |
| **Unauthorized node joining the mesh** | Flow 006 Decision 2: an unrecognised fingerprint must prove knowledge of `Config.PairingSecret` before it is ever pinned. Closes the pre-Flow-006 gap where any node that could reach the listener and complete a self-signed-cert handshake was auto-trusted on first contact. Scope: proves "knows the mesh secret," not "is specifically node X" — see PROTOCOL.md §4's Pairing-Secret section for the narrower `PeerConfig.Fingerprint` cross-check if that stronger guarantee is needed. |
| **UDP/handshake flood (partial)** | Flow 006 Decision 4: `quic.Transport.VerifySourceAddress` forces a Retry round trip on a per-IP attempt threshold (cheap for us, costly for the flooder, no handshake crypto spent); a second per-IP completed-handshake threshold puts repeat sources in cooldown, closed immediately with no challenge/dispatch cost. See "Does NOT Protect Against" below for what this does not cover. |

### Does NOT Protect Against

| Threat | Rationale | Mitigation (operator) |
|--------|-----------|----------------------|
| **Traffic analysis** | Packet size, timing, and flow patterns are observable at the UDP layer. The transport does not pad packets or add cover traffic. | Overlay with WireGuard or a similar VPN for traffic-analysis resistance. |
| **Peer compromise after pinning** | An attacker who steals a peer's private key after the fingerprint was pinned will pass the TOFU check. The pinned fingerprint is the ground truth; the attacker's key matches it. | Follow the key rotation procedure in [OPERATIONS.md](OPERATIONS.md) to re-pin all peers after a compromise. |
| **Stolen `PairingSecret`, any config access** | Whoever reads the config sees the mesh secret — there is no rotation mechanism that narrows this (Flow 004 removed the per-peer ratchet that previously did; see DECISIONS S3 of Flow 004 for why). | Treat `PairingSecret` and the identity file with the same access-control posture; replace the mesh secret and re-pair new nodes if a compromise is suspected (already-pinned peers are unaffected, see OPERATIONS.md §1). |
| **Distributed / high-volume UDP flood** | Flow 006's two-tier rate limiting caps abuse from a SINGLE source IP; it is not a distributed-flood defense (many source IPs, each under the per-IP threshold, are unaffected) and both tiers use in-process, non-persistent counters (reset on restart, not shared across nodes). | Rate-limit UDP at the firewall/upstream DDoS mitigation for volumetric attacks. Use `iptables`/`nftables` for source-IP allowlisting where the peer set is static. |
| **Fingerprint cross-check is host-based, not a real peer roster** | `PeerConfig.Fingerprint` matching (both the admission-time cross-check and the pre-Flow-006 `crossCheckPinned`) matches by configured `Host` string against the connecting address — an R1 stub, not a proper peer state machine (see PROTOCOL.md §4). | None needed for the common case (static peer list); a future flow may formalize this. |

---

## 10. EventForward & Distributed NCS (Flow 004)

`EventForward` is the wire primitive behind **Distributed NCS**: extending
arxsentinel's in-process Named Channel Switch (a named-queue pub/sub between
pipeline sinks and sources/executors) with a network-backed queue type
(`queue.type: transport` in `pkg/executor/queue`). A sink on one node pushes
bytes into a locally-named queue; those bytes travel here, over the mesh, and
arrive at a receiver's identically-named queue on another node — the two ends
never see anything QUIC- or protobuf-shaped, only `[]byte` in and `[]byte`
out, exactly like the existing memory/bbolt/redis backends.

### queue_name routing

```proto
message EventForward {
  string sender_node_id = 1;
  uint64 monotonic_clock_ms = 2;
  string queue_name = 3;
  EventKind event_kind = 4;
  bytes payload = 5;
}
```

- **`queue_name`** is the sender's local queue name, carried verbatim. The
  receiver's `Transport.RegisterInboundQueue(name, handler)` registers a
  handler for a specific name; an incoming frame is routed to the handler
  whose registered name equals `queue_name`. This is a **flat namespace,
  operator-managed** — the transport does not validate that a name exists
  anywhere, does not reserve names, and does not translate between different
  names on either side. The sender's queue name and the receiver's inbound
  registration name **must match exactly**, or the frame is dropped (see
  [OPERATIONS.md](OPERATIONS.md) for the mismatch-diagnosis procedure).
- No queue-existence handshake: a sender can `SendToPeer` frames for a
  `queue_name` the receiver has not registered yet (or ever). Those frames
  are dropped — visibly, via a counter and a rate-limited WARN (see below),
  not silently.

### event_kind — a dispatch hint, not a transport concern

```proto
enum EventKind {
  EVENT_KIND_UNSPECIFIED = 0;
  RAW_LINE = 1;
  SCORED_EVENT = 2;
}
```

`event_kind` lets the product distinguish two payload shapes without
inspecting bytes: `RAW_LINE` for a pre-detection log line forwarded to a
remote detector chain, `SCORED_EVENT` for a post-detection `ThreatEvent`
forwarded to a remote executor. The transport never reads this field — it
exists purely so a receiving source plugin can decode `payload` correctly
without a type-sniffing heuristic. `EVENT_KIND_UNSPECIFIED` (the proto3
default) is treated as "decode as raw, best effort" by convention, not by
transport-level enforcement.

### Opaque payload (D30 Flow 003 invariant, reaffirmed)

`payload` is exactly what `TransportQueue.Push` was given and exactly what
`TransportQueue.Pop` returns — the transport never marshals, unmarshals, or
inspects it. Wire-schema ownership (what bytes actually mean) is entirely the
product's — `arxsentinel`'s `internal/threat/format` package defines the
`SCORED_EVENT` shape (`sentinelThreatLine` JSON) and a `raw-line` formatter
defines the `RAW_LINE` shape. This is the same boundary Flow 083's
RESOLVED-D invariant established for the in-process NCS path; Distributed NCS
extends the queue's reach across the network without weakening it.

### Demux via RegisterInboundQueue

```go
tr, _ := transport.New(cfg)
go tr.Run(ctx)

// Receiver side: register once per Distributed NCS queue name.
type myHandler struct{ recvCh chan []byte }
func (h *myHandler) HandleInbound(f *pb.Frame) error {
    ef := f.GetBody().(*pb.Frame_EventForward).EventForward
    h.recvCh <- ef.GetPayload()
    return nil
}
_ = tr.RegisterInboundQueue("edge-raw", &myHandler{recvCh: make(chan []byte, 1000)})

// Sender side: forward bytes to a peer's "edge-raw" queue.
_ = tr.SendToPeer(ctx, "node-b.example.net:4097", &pb.Frame{
    ProtocolVersion: transport.CurrentProtocolVersion,
    Body: &pb.Frame_EventForward{EventForward: &pb.EventForward{
        QueueName: "edge-raw",
        EventKind: pb.EventKind_RAW_LINE,
        Payload:   []byte(`{"line":"..."}`),
    }},
})
```

In practice, `arxsentinel` operators do not call `SendToPeer` /
`RegisterInboundQueue` directly — `pkg/executor/queue.TransportQueue` wraps
both behind the ordinary `queue.Queue` interface (`Push`/`Pop`), selected via
`queue.type: transport` in config, so the rest of the NCS machinery (sinks,
sources, executors) is unaware anything crossed a network.

### Unregistered-queue_name visibility (Konstantin's OQ2 decision)

An `EventForward` frame whose `queue_name` matches no registered
`InboundHandler` is an **operator misconfiguration** (sender and receiver
disagree on the queue's name) — this is deliberately **not silent**:
`Transport.UnknownQueueDrops()` exposes a per-`queue_name` counter, and a WARN
is logged at most once per name per 30 seconds. Contrast with a v1 `Alert` /
`Heartbeat` / `TelemetryBatch` frame reaching a v2 node's router, which is
silent — that is expected rolling-upgrade noise, not a misconfiguration, and
logging it at the same level would train operators to ignore the WARN that
actually matters. See [OPERATIONS.md](OPERATIONS.md) for the diagnosis
procedure.

---

## 11. References

- **Protobuf schema:** `pkg/transport/proto/transport.proto`
- **Go implementation:** `pkg/transport/protocol.go` (encode/decode, stream
  dispatch, version check), `pkg/transport/quic.go` (`SendToPeer`,
  `RegisterInboundQueue`, `UnknownQueueDrops`)
- **QUIC:** [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000)
- **TLS 1.3:** [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446)
- **Ed25519:** [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032)
- **DECISIONS:** D22 (QUIC + TLS 1.3), D23 (Ed25519 identity), D24 (TOFU),
  D27 (wire format), D29 (closed v0.1.0 surface), D30 (opaque product
  payload), Flow 004 D-1 through D-6 (EventForward, send-half, receive
  router, heartbeat, Distributed NCS queue)
