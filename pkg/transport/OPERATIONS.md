# Sentinel Transport — Operations Manual

**Audience:** operator who runs arx-core nodes with `transport.enabled: true`.

This document covers the day-2 operations: first start, adding a node to an
existing mesh, key rotation without downtime, diagnostics, and the known-nodes
file format.

---

## 1. First Start

### Identity Generation

When `transport.New` is called with `Enabled: true` and `IdentityPath` pointing
at a non-existent file, the transport generates a fresh Ed25519 private key and
writes it to the specified path with `0600` permissions (owner read/write only).
The key file is 64 bytes (raw Ed25519 private key, RFC 8032 format).

To bootstrap a node and print its fingerprint:

```go
secret, err := transport.GeneratePairingSecret()
if err != nil {
    log.Fatalf("GeneratePairingSecret: %v", err)
}

cfg := transport.Config{
    Enabled:        true,
    IdentityPath:   "/etc/arx-core/node.key",
    KnownNodesPath: "/etc/arx-core/known-nodes",
    Listen:         "0.0.0.0:4097",
    // Required at Enabled=true regardless of Peers: Validate gates admission
    // on first contact even when this node has no configured outbound peers.
    PairingSecret: secret,
}

tr, err := transport.New(cfg)
if err != nil {
    log.Fatalf("transport.New: %v", err)
}

fmt.Println(tr.Identity().Fingerprint())
// Output: sha256:4f8a2b3c1d9e7f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a
```

### Pairing-Secret Provisioning (Flow 006)

`Config.PairingSecret` is **mesh-wide** — every node in the mesh is
provisioned with the SAME value, out-of-band, before any node dials
another. It gates admission for any UNRECOGNISED fingerprint (Decision 2 in
PROTOCOL.md §4): a first-contact attempt whose HMAC tag does not match this
secret is rejected before it is ever pinned, closing the pre-Flow-006 gap
where any node that could reach the listener was auto-trusted.

1. Generate a secret once with `transport.GeneratePairingSecret()` — it returns
   64 hex characters for 32 random bytes — or with `openssl rand -hex 32`;
   treat it with the same access-control posture as an identity key.
2. Copy the SAME value into every node's `Config.PairingSecret` in the mesh.
3. `Config.Validate()` rejects `Enabled=true` when `PairingSecret` is empty,
   regardless of `Peers`, and rejects a value that is not valid hex or that
   decodes to fewer than 32 bytes — the gate cannot be silently skipped.
4. After first contact, the fingerprint is pinned and the pairing secret
   is never re-checked again for that peer (TLS plus the per-session
   Ed25519 signature authenticate every reconnect) — the `PairingSecret`
   value only matters for a NODE'S FIRST EVER contact with each peer, not
   every reconnect. Flow 004 removed the automatically-rotating per-peer
   secret ("ratchet") that an earlier version of this document described
   here; see PROTOCOL.md §4 for the current (first-contact-only) model.

**This is coarser than per-peer identity pinning.** It answers "does this
caller know our mesh's bootstrap secret," not "is this specifically node
X." Use `PeerConfig.Fingerprint` (§2, below) for the stronger per-peer
guarantee — it is checked independently, before the pairing secret's
admission decision even runs.

The fingerprint is the node's public identity. It is a `sha256:` prefix followed
by 64 lowercase hex characters (SHA-256 of the Ed25519 public key).

**Important:** the key file is a sensitive operational artefact. Protect it:
- File permissions are `0600` automatically.
- Back up the key file. Losing it forces a key rotation across all peers.
- On-disk encryption is the operator's responsibility.

**Replacing the mesh secret** (e.g. suspected compromise, routine rotation policy): generate a new `PairingSecret`, distribute it to every node, restart each node. Already-pinned peers are unaffected — the pairing secret only gates a fingerprint's FIRST contact, so replacing it does not disconnect or re-challenge any peer that is already known on either side. Only a brand-new node (or a node whose known-nodes file was reset) needs the new secret to complete its first contact.

### Fingerprint Exchange Procedure

1. **Node A** operator runs the bootstrap, copies the fingerprint.
2. **Node B** operator runs the bootstrap, copies the fingerprint.
3. Both operators exchange fingerprints over a **secure side-channel**:
   PGP-encrypted email, encrypted messaging (Signal, Matrix), or in-person.
   Do NOT exchange fingerprints over the same network the transport will use
   (that would allow a MITM to substitute their own key).
4. **Node A** operator pastes Node B's fingerprint into Node A's
   `transport.peers[]` config:
   ```go
   Peers: []transport.PeerConfig{
       {Host: "node-b.example.net:4097", Fingerprint: "sha256:bbbb..."},
   }
   ```
5. **Node B** operator pastes Node A's fingerprint into Node B's config:
   ```go
   Peers: []transport.PeerConfig{
       {Host: "node-a.example.net:4097", Fingerprint: "sha256:aaaa..."},
   }
   ```
6. Both nodes restart with `Enabled: true`.

**Fallback — TOFU on first contact:** if the network is trusted (e.g. a
dedicated VLAN or WireGuard overlay), set `Fingerprint: ""` in the peer config.
The transport will pin the fingerprint presented on the first successful
connection. Do NOT use this fallback over an untrusted network — an attacker
who lands the first connection will be pinned as the legitimate peer.

---

## 2. Adding a Node to an Existing Mesh

### Procedure

1. **Generate the new node's identity.** Start the new node with
   `Enabled: true` and a fresh `IdentityPath`. The transport generates the
   key on first start. Print the fingerprint.

2. **Share the fingerprint.** The new node's operator shares the fingerprint
   with every existing peer that should see the new node (secure side-channel).

3. **Update every existing peer's config.** Each existing peer's operator adds
   a `transport.peers[]` entry with the new node's host and fingerprint:
   ```go
   Peers: append(existingPeers, transport.PeerConfig{
       Host:        "new-node.example.net:4097",
       Fingerprint: "sha256:new_node_fingerprint...",
   })
   ```

4. **Restart every existing peer.** v0.1.0 requires a process restart for
   config changes (DECISION D25: edit + restart, no live peer-add).

5. **Configure the new node.** The new node's operator adds the existing peers
   to the new node's `transport.peers[]`.

6. **Restart the new node** with `Enabled: true`.

### Topology-Specific Notes

| Topology | Who Restarts |
|----------|-------------|
| **Hub-spoke** | Hub + the new spoke. Other spokes are unaffected (they only talk to the hub). |
| **Mesh** | Every node restarts (every node must know about the new node). |
| **Hierarchical** | Parent + new child. Siblings of the new child are unaffected. |

---

## 3. Key Rotation Without Downtime

> **Flow 006 note:** this section predates the fingerprint-keyed known-nodes
> migration and still describes the pre-existing manual Ed25519 identity
> rotation procedure below — that has NOT changed. What HAS changed: a
> presented fingerprint that doesn't match any pin is no longer an automatic
> "mismatch hard-reject" against a stale host-keyed pin — it is treated as
> an unrecognised identity and must pass the `PairingSecret` admission gate
> (§1) like any first contact. This makes rotation SIMPLER in one sense
> (the new key just needs the mesh's `PairingSecret`, not a pre-share dance
> with every peer) but the pre-share sequence below is still the safer,
> zero-downtime-guaranteed procedure and remains the recommendation.

Key rotation is the most safety-critical operation. The transport uses TOFU
with hard-reject on mismatch (DECISION D24), so a key change on one node
requires updating the pinned fingerprint on every peer BEFORE the rotating
node starts using the new key.

### Recommended Sequence (Pre-Share Variant — Zero Downtime)

This sequence minimises the window where connections are rejected. The key
insight: **update the peers' known-nodes files BEFORE the rotating node
switches to the new key.**

**Step 1 — Generate a new identity on the rotating node.**

On the node whose key is being rotated, generate a new identity at a
**different path** (do not overwrite the current key yet):

```go
// Generate a new identity (in-memory only)
newID, err := transport.Generate()
if err != nil {
    log.Fatalf("Generate: %v", err)
}

// Save to a temporary path
if err := newID.Save("/etc/arx-core/node.key.new"); err != nil {
    log.Fatalf("Save: %v", err)
}

fmt.Println("New fingerprint:", newID.Fingerprint())
```

**Step 2 — Read the new fingerprint.**

The output is a `sha256:<hex>` string. This is the fingerprint every peer
must pin.

**Step 3 — Share the new fingerprint with every peer operator.**

Use the same secure side-channel as the initial fingerprint exchange.

**Step 4 — Each peer operator updates the known-nodes file.**

On each peer, edit the known-nodes file (see §6 for the format). Find the
line matching the rotating node's host and replace the old fingerprint with
the new one:

```
# Before
rotating-node.example.net:4097|sha256:old_fingerprint...

# After
rotating-node.example.net:4097|sha256:new_fingerprint...
```

Save the file. Do NOT restart the peer yet.

**Step 5 — Each peer operator restarts their node.**

The restarted peers will have the new fingerprint pinned. When they connect
to the rotating node, the rotating node is still presenting the OLD cert
(its key file has not been swapped yet). The result: **TOFU hard-reject** —
the connection is dropped, and an ERROR is logged with both the expected
(new) and presented (old) fingerprints.

This is expected. The window between Step 5 and Step 7 is the only period
where connections fail. To minimise it, sequence the rolling restart so
peers come up just before the rotating node does, or arrange a maintenance
window.

**Step 6 — Stop the rotating node. Swap the key file.**

```bash
mv /etc/arx-core/node.key.new /etc/arx-core/node.key
```

Or update the config's `IdentityPath` to point at the new file.

**Step 7 — Restart the rotating node.**

The rotating node now presents the new cert. Peers that were restarted in
Step 5 have the new fingerprint pinned and will accept the connection.

### Trade-offs

- **Window of rejection:** between Step 5 and Step 7, peers that have the new
  pin will reject the rotating node's old cert. This is logged as a TOFU
  hard-reject (ERROR level). The window is bounded by the time it takes to
  restart the rotating node.
- **No data loss:** frames queued during the window are lost (UDP). The
  telemetry and control protocols above the transport are responsible for
  retry/recovery.
- **Rollback:** if the rotation fails (e.g. the new key is corrupted), restore
  the old key on the rotating node and re-pin the old fingerprint on all peers.
  The old key file is still intact until Step 6.

### What NOT to Do

- **Do NOT** update the rotating node's key file before updating the peers'
  known-nodes. The rotating node would restart with the new key, every peer
  would hard-reject (they still have the old pin), and the node would be
  isolated until every peer is updated.
- **Do NOT** delete the old key file until the rotation is confirmed working.
  Keep it as a rollback point.

---

## 4. Distributed NCS — `queue_name` Routing (Flow 004)

`queue.type: transport` (in `pkg/executor/queue`) forwards a named NCS
queue's bytes to a peer as an `EventForward` frame carrying that queue's name
(`queue_name`, PROTOCOL.md §10). Routing is a **flat, operator-managed
namespace**: the transport never validates that a `queue_name` exists
anywhere, reserves no names, and does not translate between differently
named queues on either side.

### The Golden Rule

**The sender's NCS queue name and the receiver's registered inbound queue
name must match exactly, character for character.** There is no fuzzy
matching, no aliasing, and no discovery mechanism — if the sender's sink
config says `name: edge-raw` and the receiver's source config says
`addr: ncs://edge-collector`, the two will never see each other's frames,
and every frame the sender pushes is silently... not silently, actually —
see below.

### Mismatch Is Visible, Not Silent

An `EventForward` frame whose `queue_name` matches no registered
`InboundHandler` on the receiver is treated as an **operator
misconfiguration**, not a transient condition:

- `Transport.UnknownQueueDrops()` returns a snapshot `map[string]int64` —
  per-`queue_name` drop counts. Poll this for metrics/health-check purposes.
- A WARN is logged at most once per `queue_name` per 30 seconds:
  ```
  inbound frame for unregistered queue "edge-collector" dropped (total 47); check queue_name match between sender and receiver
  ```
  The rate limit prevents a misconfigured sender retrying at wire speed from
  flooding the log — but the counter still tracks every single drop.

**Diagnosis procedure:**

1. `grep 'inbound frame for unregistered queue'` in the receiver's log. The
   quoted name in the message is the `queue_name` the SENDER used.
2. Compare against the receiver's own config — the `queue.type: transport`
   entries with `mode: recv` or `mode: both` list the names this node
   registers.
3. Fix the mismatch on whichever side is wrong (usually a typo) and restart
   that node (v0.1.0/v2: no live config reload, DECISION D25).

**By contrast:** a v1 legacy frame (`Heartbeat`, `TelemetryBatch`, `Alert`)
reaching a v2 node's router is dropped completely silently — no counter, no
WARN. This is expected rolling-upgrade noise (a v1 peer mid-upgrade), not a
misconfiguration, and logging it the same way as an unknown `queue_name`
would train operators to ignore the WARN that actually matters.

### Adding a New Distributed NCS Queue

Order matters: **register the inbound queue on the receiver BEFORE the
sender starts transmitting.** A frame that arrives before
`RegisterInboundQueue` has run for that name is dropped (counted, WARNed)
exactly like a permanent mismatch — the transport has no buffering or replay
for frames that arrive "too early." In practice this means: start (or
restart) the receiving node first, confirm it is listening, then start (or
restart) the sending node.

---

## 5. Diagnostics

### Reading a TOFU Hard-Reject Alert

When a peer presents a fingerprint that differs from the pinned value, the
transport logs an ERROR with both fingerprints:

```
transport: TOFU fingerprint MISMATCH (D24 hard-reject): host="10.0.0.2:4097" expected=sha256:old_fingerprint... presented=sha256:new_fingerprint...
```

- **expected (pinned):** the fingerprint stored in the known-nodes file.
- **presented:** the fingerprint from the peer's current certificate.

**If both fingerprints are legitimate** (e.g. a key rotation in progress):
follow the key rotation procedure in §3.

**If the presented fingerprint is unexpected:** investigate the peer. The peer
may have been compromised (key stolen and replaced), or an attacker may be
spoofing the peer's identity.

### Reading a Forged-Key Challenge Rejection

When TLS passes (the cert is correct or first-contact) but the peer cannot
sign the nonce with the private key matching the cert:

```
transport: server: challenge outbound: signature verification FAILED (peer does not hold the private key for the presented cert)
```

This means the peer presented a valid cert during TLS but could not prove
ownership of the corresponding private key. Possible causes:
- The peer's identity file is corrupted (key bytes do not match the cert).
- An attacker is replaying a captured cert without the private key.

**Operator action:** investigate the peer's identity file. If the file is
corrupted, restore from backup or generate a new key and re-pin on all peers.

### Node Fails to Start: Malformed Known-Nodes File

If the known-nodes file is malformed (a line without the expected `|`
separator, or a pre-Flow-006 host-first line), `transport.New` fails at
construction time instead of silently starting with an empty trust store:

```
transport: load known-nodes: malformed line 3: expected 2 or 4 '|'-separated fields (fingerprint|host[|current|previous]), got 1
```

The error is surfaced by `New` calling `KnownNodes.Load()` immediately after
construction (Decision H1 of Flow 004). A missing file is NOT an error — that
is the normal first-start case and `New` succeeds. Only a present-but-broken
file fails.

What it means: the file exists but a line does not match the canonical
`<fingerprint>|<host>` format (see §6). This happens when the file is
hand-edited incorrectly, corrupted on disk, or written in a pre-Flow-006
format that the store no longer accepts.

What to do:

1. Inspect the file (see §6 for the canonical format). Find the line the
   error names and check its `|` separators and `sha256:` prefix.
2. If the file is recoverable, fix the offending line(s) by hand and
   restart the node.
3. If the file is unrecoverable, restore it from backup and restart.
4. If the file is truly gone and no critical peer pins depend on it, delete
   it and let the node restart with a fresh, empty known-nodes — every peer
   will then re-pin on first contact (see §1 / §2).

### Log Lines to Grep

| What to look for | Log pattern | Severity |
|-----------------|-------------|----------|
| TOFU hard-reject | `transport: TOFU fingerprint MISMATCH` | ERROR |
| Signed challenge failure | `transport: signed challenge FAILED` | ERROR |
| Challenge outbound failure | `signature verification FAILED` | ERROR |
| Version mismatch (rolling upgrade) | `dropping frame: unsupported protocol_version` | WARN |
| TLS verification event | `transport: TLS verify` | ERROR (mismatch) / DEBUG (success) |
| Distributed NCS `queue_name` mismatch (§4) | `inbound frame for unregistered queue` | WARN (rate-limited 1/30s per name) |

### Known-Nodes Manual Editing

To manually edit the known-nodes file:

1. Stop the node (or accept that changes take effect on restart — v0.1.0 has
   no live reload).
2. Edit the file with a text editor. Preserve the `|` separator and the
   `sha256:` prefix. Do not strip blank lines or comment lines.
3. Save the file. The transport uses atomic save (temp+rename), so a crash
   during the transport's own write will not corrupt the file. Manual edits
   are not atomic — the operator is responsible for a clean write.
4. Restart the node.

---

## 6. Known-Nodes File Format

### Path

Configurable via `Config.KnownNodesPath`. Required when `Enabled` is `true`.
No default and no env var in v0.1.0 (the path must be explicitly supplied).

### Format (canonical — 2 fields; Flow 006 4-field is legacy read-only)

One entry per line, **keyed by fingerprint**:

```
<fingerprint>|<host>
```

- **fingerprint (the key):** the canonical `sha256:<hex>` fingerprint — the
  actual trust-relevant identity (PROTOCOL.md §4 explains why host was
  dropped as the key).
- **host:** the peer's last-seen dial address. Diagnostic only — never
  gates a trust decision; do not hand-edit this expecting it to enforce
  anything.
- **Separator:** `|` (pipe), 2 fields (`strings.SplitN(line, "|", 4)`).
- **Comments:** lines starting with `#` are ignored.
- **Blank lines:** ignored.
- **Permissions:** `0600` (owner read/write only).
- **Atomic save:** the transport writes via temp-file-then-rename. A crash
  during save leaves the old file intact.
- **Legacy 4-field files:** a pre-RA7 file with the
  `<fingerprint>|<host>|<pairing-secret-current>|<pairing-secret-previous>`
  format still Loads (the two secret slots are ignored on read). The first
  Pin after upgrade transparently rewrites the whole file in the 2-field
  format — no manual migration needed.
- **Not compatible with pre-Flow-006 host-first files.** No automatic
  migration (arx-core is pre-1.0) — delete the old file and re-pin on next
  contact.

### Example

```
# hub
sha256:4f8a2b3c1d9e7f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a|hub.example.net:4097
# spoke-1
sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789|spoke-1.example.net:4097
```

### Manual Editing Procedure

1. Open the file in a text editor.
2. Add or remove whole lines (fingerprint + host together). Each data line
   is exactly `fingerprint|host`.
3. Save the file.
4. Restart the node for changes to take effect (no live reload).

> If you open a pre-RA7 file that still has 4 fields, you can leave it as is
> — the first Pin rewrites it to the 2-field format automatically. Or edit
> each line down to `fingerprint|host` by hand.

The transport's `KnownNodes.Load()` method can re-read the file at runtime,
but SIGHUP wiring is a future-flow task (DECISION D25 forbids live
reconfiguration in v0.1.0).

---

## 7. Connection-Rate Limiting (Flow 006 Decision 4)

Off by default (`Config.RateLimit` zero value) — no behavioural change from
pre-Flow-006 versions unless explicitly configured:

```go
cfg.RateLimit = transport.RateLimitConfig{
    MaxAttemptsPerWindow: 20,              // per-source-IP cap, both tiers
    Window:               time.Minute,
    CooldownDuration:      5 * time.Minute, // Tier 2 only
}
```

- **Tier 1** (pre-handshake): a source IP over `MaxAttemptsPerWindow` within
  `Window` is forced through QUIC's Retry mechanism (RFC 9000 §8.1.2) — an
  extra round trip, no crypto cost to us.
- **Tier 2** (post-handshake): a source IP whose COMPLETED handshakes exceed
  `MaxAttemptsPerWindow` within `Window` is placed in cooldown for
  `CooldownDuration` — every connection attempt during cooldown is closed
  immediately, before any challenge or dispatch work.
- Both tiers key by source IP only (not IP:port — see PROTOCOL.md §4 on why
  the port is not a stable identity for UDP). Counters are in-process and
  reset on restart; this is not a distributed-flood defense (PROTOCOL.md §8).
- Tune `MaxAttemptsPerWindow`/`Window` to the expected legitimate reconnect
  rate for your topology — a mesh with frequent, expected reconnects (e.g.
  aggressive `Peer` redial backoff during a rolling restart) needs headroom
  above the normal churn rate, or legitimate peers will trip Tier 2's
  cooldown.
- **Pinned fingerprints are exempt from Tier 2 cooldown** (Decision S8). A
  peer already in the `known-nodes` store is not counted against the Tier 2
  threshold, so a known peer's reconnect is never closed as "source in
  cooldown". This is an intentional reduction of cost, not a security
  weakening: Tier 2 exists to protect the challenge/dispatch path from a
  source the operator has no trusted identity for, and the pin already
  proves that identity. A connection presenting a fingerprint the store has
  never seen is still limited as before — the exemption is conditional on the
  pin, not on the source address.

---

## 8. References

- **[README.md](README.md)** — quick start, configuration, topology examples.
- **[PROTOCOL.md](PROTOCOL.md)** — full protocol specification: wire format,
  handshake sequence, TOFU mechanism, stream types, error codes, security model.
