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
- ALPN: `arx-core/1` (the version suffix allows future protocol negotiation).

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
2. Responder reads the nonce, signs it with its Ed25519 private key, writes
   the 64-byte signature back.
3. Challenger verifies the signature against the peer's public key (extracted
   from the TLS cert).

Both directions run in parallel (two goroutines). A signature verification
failure drops the connection with error code `0x01` and logs an ERROR.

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

### Known-Nodes File Format (Flow 006 — breaking change from v0.6.x)

Line-oriented, human-editable, **keyed by fingerprint, not host**:

```
# comments start with '#' and are ignored
# blank lines are ignored
fingerprint|host|pairing-secret-current|pairing-secret-previous
fingerprint|host|pairing-secret-current|pairing-secret-previous
```

- Separator: `|` (pipe), 4 fields. `host` is diagnostic (last-seen address)
  only — it never gates trust (see "Fingerprint-keyed storage" below).
  `pairing-secret-current`/`-previous` are hex-encoded HKDF output (Flow 006
  Decision 3's ratchet, below) and are empty for a peer that has not
  completed a pairing round yet.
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

### Pairing-Secret Admission Gate (Flow 006 Decision 2)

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

### Pairing-Secret Ratchet (Flow 006 Decision 3)

After every successful session, both sides independently derive
`next = HKDF-SHA256(current, salt=sorted(fpA,fpB), info="arx-core/pairing-rotate/v1")`
and commit it — a leaked historical copy of the secret (old backup,
git-history leak) no longer matches the live value. **Honest scope:** this
does NOT protect against a live/current config read — an attacker with
present access to the config sees the current secret too, same as they'd
see the identity key.

Recovery window: each side accepts three candidates from the peer —
`previous` (peer one rotation behind), `current` (in sync), and
`HKDF(current)` (**we** are one rotation behind, because our own earlier
commit was lost) — a plain 2-slot lookback window fails exactly this last
case, since the side that is behind never learns the peer's advanced value
on its own. A recognised fingerprint whose tag matches none of the three is
a **ratchet-desync hard-reject** — the fingerprint-keyed replacement for the
old host-keyed TOFU mismatch signal.

First-contact recovery: on the very first session a side that commits its
ratchet seeds **both** slots — `previous = mesh PairingSecret`,
`current = HKDF(mesh)` — via `seedPairingSecret`, and the no-ratchet side
additionally accepts `HKDF(mesh)` as a candidate. This exists because an
interrupted first pairing (the connection drops between the two sides'
commits) can leave one side holding `{previous:"", current:HKDF(mesh)}` and
the other holding nothing; without this neither side could ever accept the
other's proof again. The consequence is that the mesh `PairingSecret` must be
retained in the known-nodes file (0600) until the next successful session,
because it is the value that lets a stranded first-contact peer be
recognised a second time.

An additional legacy case is when the COMMITTING side itself is left with
`{previous:"", current:HKDF(mesh)}` — its empty previous slot matches none of
the three candidates and rejects the record-less peer's mesh proof forever, so
the mutual challenge heals that empty previous slot to the mesh secret whenever
`current == HKDF(mesh)`; **BOTH** sides must run this heal, because the
record-less peer heals its own side as a first-contact seed and only with both
sides healed do the two records converge (see `pairing_first_contact_test.go`).

### Fingerprint Cross-Check (`PeerConfig.Fingerprint`)

An operator-declared expectation of a SPECIFIC peer identity, independent
of the pairing secret. Checked first, inside the mutual challenge, BEFORE
any pin or ratchet commit — a mismatch here rejects a caller who knows the
mesh's `PairingSecret` but is not the declared identity, without ever
recording its fingerprint as trusted. Empty (the default) means TOFU on
first contact, per Decision 2/3 above.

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

---

## 7. Error Code Table

| Code | Name | Cause | Operator Action |
|------|------|-------|-----------------|
| `0x01` | Signed challenge failed | Peer presented a valid cert (TLS passed) but could not sign the nonce with the matching private key, OR (Flow 006) its pairing-secret HMAC tag matched no accepted candidate. The peer may have a corrupted identity file, a wrong/missing `PairingSecret`, or an attacker is spoofing the cert without the private key. | Investigate the peer's identity file and `PairingSecret` configuration. Check logs for `signature verification FAILED` or the pairing-secret error. |
| — (Flow 006) | Fingerprint cross-check mismatch | `PeerConfig.Fingerprint` was set (an operator-declared expectation) and the presented fingerprint does not match. Rejected BEFORE any pin. | Confirm the configured `Fingerprint` is current; if the peer legitimately rotated its identity, update the config. |
| — (Flow 006) | Ratchet desync | A recognised (already-pinned) fingerprint's pairing tag matched none of the previous/current/lookahead candidates — more than a one-session gap between the two sides' ratchet state, or a genuine secret compromise. | Investigate both nodes' known-nodes files. A gap this size (not the ordinary one-session recovery, which is silent) usually means one node was offline across multiple would-be sessions, or its known-nodes file was reset/corrupted. |
| — (frame-level) | Version mismatch | A frame with `protocol_version != 1` was received and dropped. Logged at WARN. | Confirm both peers run the same arx-core version. Expected during a rolling upgrade. |

---

## 8. Security Model

### Protects Against

| Threat | Mitigation |
|--------|------------|
| **Passive DPI** | Traffic uses QUIC + TLS 1.3 over UDP with ALPN `arx-core/1`. To a passive observer the traffic is indistinguishable from HTTP/3. Note: ALPN `arx-core/1` is distinguishable from real HTTP/3 ALPNs (`h3`, `h3-XX`) to a determined observer who inspects the TLS handshake. |
| **In-flight tampering** | QUIC + TLS 1.3 provides AEAD encryption and integrity for every packet. Tampered packets are rejected at the QUIC layer. |
| **MITM with a rotated/spoofed key** | A recognised fingerprint's ratchet-desync hard-reject (Flow 006 Decision 3) drops any connection whose pairing tag matches none of the accepted candidates. |
| **Forged-key attack** | The mutual signed challenge (DECISION D23 §4) is defence-in-depth: even if a future quic-go bug bypasses the TLS cert check, an attacker who has the cert but not the private key cannot sign the nonce. |
| **Unauthorized node joining the mesh** | Flow 006 Decision 2: an unrecognised fingerprint must prove knowledge of `Config.PairingSecret` before it is ever pinned. Closes the pre-Flow-006 gap where any node that could reach the listener and complete a self-signed-cert handshake was auto-trusted on first contact. Scope: proves "knows the mesh secret," not "is specifically node X" — see PROTOCOL.md §4's Pairing-Secret section for the narrower `PeerConfig.Fingerprint` cross-check if that stronger guarantee is needed. |
| **UDP/handshake flood (partial)** | Flow 006 Decision 4: `quic.Transport.VerifySourceAddress` forces a Retry round trip on a per-IP attempt threshold (cheap for us, costly for the flooder, no handshake crypto spent); a second per-IP completed-handshake threshold puts repeat sources in cooldown, closed immediately with no challenge/dispatch cost. See "Does NOT Protect Against" below for what this does not cover. |

### Does NOT Protect Against

| Threat | Rationale | Mitigation (operator) |
|--------|-----------|----------------------|
| **Traffic analysis** | Packet size, timing, and flow patterns are observable at the UDP layer. The transport does not pad packets or add cover traffic. | Overlay with WireGuard or a similar VPN for traffic-analysis resistance. |
| **Peer compromise after pinning** | An attacker who steals a peer's private key after the fingerprint was pinned will pass the TOFU check. The pinned fingerprint is the ground truth; the attacker's key matches it. | Follow the key rotation procedure in [OPERATIONS.md](OPERATIONS.md) to re-pin all peers after a compromise. |
| **Stolen `PairingSecret`, live config access** | The Decision 3 ratchet narrows the blast radius of a STALE leaked secret (old backup, git-history leak) but does not help against an attacker with CURRENT read access to the config — they see the live secret same as the identity key. | Treat `PairingSecret` and the identity file with the same access-control posture; rotate the mesh secret and re-pair if a live compromise is suspected. |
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
