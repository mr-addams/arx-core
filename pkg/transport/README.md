# pkg/transport — Sentinel Mesh Transport

`pkg/transport` is a node-to-node network link for arx-core instances. It gives
sentinel nodes a QUIC-based transport layer for exchanging telemetry (heartbeats,
metrics, alerts) and control messages (pings, rule updates) over UDP. The
transport is **disabled by default** (DECISION D21): a node that does not
configure `transport.enabled: true` opens no ports, spawns no goroutines, and
has zero network surface.

When enabled, an arx-core node becomes a peer in a sentinel mesh. Peers are
identified by self-signed Ed25519 keys, authenticated via TOFU (Trust On First
Use) with hard-reject on fingerprint mismatch, and connected over QUIC + TLS 1.3
on UDP port 4097. The protocol surface is closed for v0.1.0 (DECISION D29).

---

## Quick Start

### Step 1 — Generate the node identity

The transport generates a fresh Ed25519 private key on first start. Write a small
Go program (or use the arxsentinel bootstrap) that constructs a `transport.Config`
and calls `transport.New`:

```go
package main

import (
    "fmt"
    "log"

    "github.com/mr-addams/arx-core/pkg/transport"
)

func main() {
    secret, err := transport.GeneratePairingSecret()
    if err != nil {
        log.Fatalf("transport.GeneratePairingSecret: %v", err)
    }

    cfg := transport.Config{
        Enabled:        true,
        IdentityPath:   "/etc/arx-core/node.key",
        KnownNodesPath: "/etc/arx-core/known-nodes",
        Listen:         "0.0.0.0:4097",
        // Required at Enabled=true regardless of Peers: the listener can accept
        // first-contact dials even when this node has no configured outbound peers.
        PairingSecret: secret,
    }

    tr, err := transport.New(cfg)
    if err != nil {
        log.Fatalf("transport.New: %v", err)
    }

    // Print the node's fingerprint — share this with your peers.
    fmt.Println("Node fingerprint:", tr.Identity().Fingerprint())
}
```

On first run, `transport.New` generates a new Ed25519 key, saves it to
`IdentityPath` with `0600` permissions, and returns a `*Transport` whose
`Identity().Fingerprint()` is the canonical `sha256:<hex>` string. The
fingerprint is the node's public identity — share it with every peer that
should talk to this node.

### Step 2 — Exchange fingerprints with a peer

Each operator runs Step 1 on their node and copies the resulting
`sha256:...` fingerprint. The two operators exchange fingerprints over a
secure side-channel (PGP, encrypted messaging, in-person). Each operator
then pastes the **other** node's fingerprint into their own node's
`transport.peers[]` configuration:

```go
cfg := transport.Config{
    Enabled:        true,
    IdentityPath:   "/etc/arx-core/node.key",
    KnownNodesPath: "/etc/arx-core/known-nodes",
    Listen:         "0.0.0.0:4097",
    // Use the same generated hex value on every node in the mesh. It is
    // required at Enabled=true regardless of whether Peers is populated.
    PairingSecret: "...",
    Peers: []transport.PeerConfig{
        {
            Host:        "peer-1.example.net:4097",
            Fingerprint: "sha256:4f8a2b3c1d9e7f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a",
        },
    },
}
```

**Alternative — TOFU on first contact:** set `Fingerprint: ""` (empty string)
in the peer config. The transport will pin the fingerprint presented on the
first successful connection. Use this only when the first connection happens
over a trusted network (DECISION D24 §5).

### Step 3 — Enable and start

Set `Enabled: true` in the config and call `tr.Run(ctx)`. Run blocks until
the context is cancelled and, once started, brings up the **full** transport
runtime: the QUIC listener, one dial/redial goroutine per configured peer,
the heartbeat sender, the send-half (`SendToPeer`), and the receive-side
router (`RegisterInboundQueue`) — everything below in this document works
only after `Run` is called.

`Run` does not return as soon as the context is cancelled: it waits for every
peer goroutine to exit before returning (Flow 004 Decision 2), so shutdown
latency is bounded by whatever step a peer is currently in —
`handshakeTimeout` / `sleepBackoff` — rather than being instantaneous. A peer
parked in a dial only exits on its own context cancellation, which is the
per-peer context `Run` creates for it.

```go
ctx, cancel := context.WithCancel(context.Background())
defer cancel()

tr, err := transport.New(cfg)
if err != nil {
    log.Fatalf("transport.New: %v", err)
}

// Run blocks until ctx is cancelled.
if err := tr.Run(ctx); err != nil {
    log.Fatalf("transport.Run: %v", err)
}
```

When `Enabled` is `false`, `Run` returns immediately — no goroutine, no
listener, no dial (proven by regression test per DECISION D21).

---

## Topology Examples

The transport does not enforce a topology shape. The operator expresses the
desired topology by listing peers in `Config.Peers`. Three common patterns:

### Hub-Spoke

The hub lists every spoke; each spoke lists only the hub.

```go
// Hub config
cfg := transport.Config{
    Enabled:        true,
    IdentityPath:   "/etc/arx-core/hub.key",
    KnownNodesPath: "/etc/arx-core/known-nodes",
    Listen:         "0.0.0.0:4097",
    Peers: []transport.PeerConfig{
        {Host: "spoke-1.example.net:4097", Fingerprint: "sha256:aaaa..."},
        {Host: "spoke-2.example.net:4097", Fingerprint: "sha256:bbbb..."},
        {Host: "spoke-3.example.net:4097", Fingerprint: "sha256:cccc..."},
    },
}

// Spoke-1 config
cfg := transport.Config{
    Enabled:        true,
    IdentityPath:   "/etc/arx-core/spoke1.key",
    KnownNodesPath: "/etc/arx-core/known-nodes",
    Listen:         "0.0.0.0:4097",
    Peers: []transport.PeerConfig{
        {Host: "hub.example.net:4097", Fingerprint: "sha256:zzzz..."},
    },
}
```

The arxsentinel product translates a YAML block like this into the Go `Config`
shown above:

```yaml
# arxsentinel product config (not arx-core)
transport:
  enabled: true
  identity: /etc/arx-core/hub.key
  known-nodes: /etc/arx-core/known-nodes
  listen: 0.0.0.0:4097
  peers:
    - host: spoke-1.example.net:4097
      fingerprint: sha256:aaaa...
```

### Mesh

Every node lists every other node. For a 3-node mesh:

```go
// Node A
cfg := transport.Config{
    Peers: []transport.PeerConfig{
        {Host: "node-b.example.net:4097", Fingerprint: "sha256:bbbb..."},
        {Host: "node-c.example.net:4097", Fingerprint: "sha256:cccc..."},
    },
}

// Node B
cfg := transport.Config{
    Peers: []transport.PeerConfig{
        {Host: "node-a.example.net:4097", Fingerprint: "sha256:aaaa..."},
        {Host: "node-c.example.net:4097", Fingerprint: "sha256:cccc..."},
    },
}

// Node C
cfg := transport.Config{
    Peers: []transport.PeerConfig{
        {Host: "node-a.example.net:4097", Fingerprint: "sha256:aaaa..."},
        {Host: "node-b.example.net:4097", Fingerprint: "sha256:bbbb..."},
    },
}
```

### Hierarchical

Parent lists children; each child lists its parent.

```go
// Parent (coordinator)
cfg := transport.Config{
    Peers: []transport.PeerConfig{
        {Host: "child-1.example.net:4097", Fingerprint: "sha256:aaaa..."},
        {Host: "child-2.example.net:4097", Fingerprint: "sha256:bbbb..."},
    },
}

// Child-1
cfg := transport.Config{
    Peers: []transport.PeerConfig{
        {Host: "parent.example.net:4097", Fingerprint: "sha256:zzzz..."},
    },
}
```

---

## Configuration Reference

The `Config` struct is the contract between the arxsentinel product config
chain and the transport package. Key fields:

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `Enabled` | `bool` | — | `false` | Master gate (DECISION D21). When false, `Run` is a no-op. |
| `IdentityPath` | `string` | when enabled | — | Path to the Ed25519 private key file. Generated on first start (DECISION D23). |
| `Listen` | `string` | when enabled | `127.0.0.1:4097` | QUIC bind address. Overridden by env `ARXSENTINEL_TRANSPORT_LISTEN`. |
| `KnownNodesPath` | `string` | when enabled | — | Path to the TOFU known-nodes file (fingerprint-keyed since Flow 006). See [OPERATIONS.md](OPERATIONS.md) for the format. |
| `Peers` | `[]PeerConfig` | — | `[]` | Config-level peer roster. Each entry has `Host` (required) and `Fingerprint` (empty = TOFU on first contact). |
| `PairingSecret` | `string` | when `Enabled=true` | — | Flow 006 mesh-wide admission secret. Required regardless of `Peers` at `Enabled=true`; must be valid hex decoding to at least 32 bytes, preferably produced by `GeneratePairingSecret()`. See [OPERATIONS.md §1](OPERATIONS.md#pairing-secret-provisioning-flow-006). |
| `StrictPeerAllowlist` | `bool` | — | `false` | Decision S9 of Flow 004. When true, every `Peers` entry must have a non-empty `Fingerprint` (Validate rejects empty ones); also gates the inbound fingerprint check in AL3. |
| `RateLimit` | `RateLimitConfig` | — | zero value (off) | Flow 006 two-tier connection-rate limiting. See [OPERATIONS.md §7](OPERATIONS.md#7-connection-rate-limiting-flow-006-decision-4). |

`MaxAttemptsPerWindow > 0` requires both `Window` and `CooldownDuration` to be set (> 0) — `Config.Validate()` rejects a config that enables rate limiting without them (Decision H9 of Flow 004).

**Precedence chain for `Listen`:** explicit `cfg.Listen` > env var
`ARXSENTINEL_TRANSPORT_LISTEN` > built-in default `127.0.0.1:4097`.

---

## Threat Model Summary

The transport protects against:
- **Passive DPI** — traffic looks like HTTP/3 (QUIC + TLS 1.3 over UDP, ALPN
  `arx-core/2`). A passive observer cannot distinguish sentinel frames from
  HTTP/3 without deeper inspection.
- **In-flight tampering** — QUIC + TLS 1.3 AEAD provides integrity and
  confidentiality for every packet.
- **MITM with a rotated/spoofed key** — a recognised (pinned) fingerprint is
  authenticated by TLS plus a per-session Ed25519 signature; pairing-secret
  re-verification is not part of this (Decision S3 of Flow 004 — see
  PROTOCOL.md §4).
- **Unauthorized node joining the mesh** — an unrecognised fingerprint must
  prove knowledge of `PairingSecret` before it is ever pinned (Decision S3
  of Flow 004) — closes the pre-Flow-006 gap where any node that could reach
  the listener was auto-trusted on first contact. With `Config.StrictPeerAllowlist`
  (Decision S9) set to true, an unlisted fingerprint is rejected outright before
  the handshake even runs, so first-contact auto-trust is opt-in rather than default.
- **UDP/handshake flood (partial)** — optional two-tier per-IP rate limiting
  (Flow 006 Decision 4): a pre-handshake Retry-forcing tier and a
  post-handshake cooldown tier. Off by default; see
  [OPERATIONS.md §7](OPERATIONS.md#7-connection-rate-limiting-flow-006-decision-4).

The transport does **NOT** protect against:
- **Traffic analysis** — packet size, timing, and flow patterns are observable.
  Operators who need traffic-analysis resistance should overlay with WireGuard
  or a similar VPN.
- **Peer compromise after pinning** — an attacker who steals a peer's private
  key after the fingerprint was pinned will pass the TOFU check. Key rotation
  (see [OPERATIONS.md](OPERATIONS.md)) is the mitigation.
- **Stolen `PairingSecret` with config access** — whoever reads the
  config sees the mesh secret, live or historical; there is no rotation
  that narrows this (Flow 004 removed the per-peer ratchet that
  previously did, at the cost of fragile two-sided commit state — see
  DECISIONS S3 of Flow 004). Treat `PairingSecret` with the same
  access-control posture as the identity key.
- **Distributed / high-volume UDP flood** — the rate limiter caps a SINGLE
  source IP; it is not a distributed-flood defense, and its counters are
  in-process (reset on restart, not shared across nodes). Rate-limit UDP at
  the firewall for volumetric attacks.

See [PROTOCOL.md](PROTOCOL.md) for the full security model.

---

## Runtime peer management (Flow 004)

`Transport.AddPeer(cfg PeerConfig) error` and `Transport.RemovePeer(host string) error`
add or remove a peer from the mesh at runtime, without restarting the
process or calling `Run` again.

- **Before `Run`**: `AddPeer`/`RemovePeer` mutate the config-level `Peers`
  list `Run` will pick up when it starts. `RemovePeer` on a host not yet
  added returns `ErrUnknownPeer`.
- **While running**: `AddPeer` validates `cfg` the same way `Config.Validate`
  validates every `Peers` entry (`Config.StrictPeerAllowlist` still applies —
  a non-empty `Fingerprint` is required when it is `true`), wires a new
  `*Peer` into the runtime roster, and starts its dial loop on a context
  derived from `Run`'s own — it is cancelled automatically if `Run`'s
  context is. `RemovePeer` cancels that peer's context and removes it from
  the roster; it does not wait for the peer's goroutine to actually exit
  (it may be mid-dial) and does not close any *inbound* connection already
  established from that peer's fingerprint — see `RemovePeer`'s doc comment
  for the exact boundary with `StrictPeerAllowlist`.
- **After `Run` returns**: both return `ErrTransportNotRunning`.
- A duplicate `Host` (exact string match, no normalization) returns
  `ErrPeerAlreadyExists` in every state.
- `SendToPeer` to a host removed via `RemovePeer` returns `ErrUnknownPeer`
  until a later `AddPeer` re-adds it.

---

## Distributed NCS (Flow 004)

Beyond the identity/TOFU/handshake plumbing above, the transport ships two
lower-level primitives that `pkg/executor/queue.TransportQueue` builds on to
give arxsentinel's Named Channel Switch a network-backed queue type
(`queue.type: transport`) — see [PROTOCOL.md §10](PROTOCOL.md#10-eventforward--distributed-ncs-flow-004)
for the full wire-level spec:

- **`Transport.SendToPeer(ctx, peerHost, frame)`** — forwards a frame to a
  configured peer over that peer's live connection. Fire-and-forget: a nil
  return means the frame was written to the wire, not that the peer
  processed it.
- **`Transport.RegisterInboundQueue(name, handler)`** — registers a handler
  for incoming `EventForward` frames whose `queue_name` matches `name`. The
  transport's receive-side router (wired into both the listener and dialer
  paths) demultiplexes by this name.

```go
// Receiver: register a handler for queue_name "edge-raw".
type printHandler struct{}
func (printHandler) HandleInbound(f *pb.Frame) error {
    ef := f.GetBody().(*pb.Frame_EventForward).EventForward
    fmt.Printf("received on %q: %s\n", ef.GetQueueName(), ef.GetPayload())
    return nil
}
_ = tr.RegisterInboundQueue("edge-raw", printHandler{})

// Sender: forward bytes to that queue on a specific peer.
_ = tr.SendToPeer(ctx, "node-b.example.net:4097", &pb.Frame{
    ProtocolVersion: transport.CurrentProtocolVersion,
    Body: &pb.Frame_EventForward{EventForward: &pb.EventForward{
        QueueName: "edge-raw",
        Payload:   []byte("hello"),
    }},
})
```

Most operators never call these directly — `queue.type: transport` in
`pkg/executor/queue`'s config wraps both behind the ordinary
`Push`/`Pop` `queue.Queue` interface, so the rest of the NCS pipeline (sinks,
sources, executors) is unaware anything crossed a network. See
`pkg/executor/queue/README.md` for the config shape.

---

## Further Reading

- **[PROTOCOL.md](PROTOCOL.md)** — full protocol specification: wire format,
  handshake sequence, TOFU mechanism, stream types, error codes, security model.
- **[OPERATIONS.md](OPERATIONS.md)** — operations manual: first start, adding a
  node, key rotation without downtime, diagnostics, known-nodes file format.
