#!/usr/bin/env bash
#
# gen-certs.sh — self-signed TLS certificate generator for the
# mqtt-aggregator demo (Task 9.10.5b, Flow 009).
#
# Purpose:
#   Creates the certificate that arx-core-app uses to sign its embedded MQTT
#   broker (see the -tls-cert/-tls-key flags in main.go, Task 9.10.5a), and
#   which is simultaneously used by demo clients as the CA:
#     - mqtt-simulator (sim-th/sim-co/sim-lux) — TLS_CA_PATH
#     - mosquitto_sub in the 4 consumer-* containers — --cafile
#     - Home Assistant — uploaded via UI (Settings → Devices & Services
#       → Add Integration → MQTT → Advanced options → Broker Certificate
#       Validation: Custom)
#
# Algorithm choice — RSA 2048, not ECDSA P-256:
#   - The Go-side test certificates from Tasks 9.9/9.10.2 use ECDSA P-256,
#     but for a shell script that the demo operator runs directly,
#     RSA 2048 is more portable (equally supported by openssl 1.0.2+,
#     libtls on Alpine, all MQTT clients, and the CA trust store in HA).
#   - For a demo fixture the TLS handshake performance difference is
#     irrelevant.
#
# Subject Alternative Names:
#   - DNS:arx-core-app  — other compose services (sim-th/co/lux,
#                          consumer-*, homeassistant) reach the
#                          broker by hostname, see mosquitto_sub
#                          -h arx-core-app in docker-compose.yml
#   - DNS:localhost     — discovery.go (one-shot paho client) and
#                          the 4 typed sinks (pkg/sink/mqtt) connect
#                          to localhost:<port> FROM INSIDE the same
#                          container the broker lives in
#   - IP:127.0.0.1      — alias for localhost in case the SAN
#                          resolver verifies by IP
#
# Validity: 10 years (demo fixture, no rotation story needed).
# Files: server.crt, server.key in the same directory as the script.
# Permissions: 644 (world-readable) — the runtime image distroless/static-debian12
# runs as uid 65532, and matching the host UID to the container is
# fragile; acceptable for a demo, not how it's done in production.
#
# Idempotency: if both files already exist — prints a message and
# exits 0 without regenerating. This matters so a repeated
# `docker compose up` doesn't invalidate what the operator already trusted
# in the browser/HA.
#
# Usage:
#   ./certs/gen-certs.sh       # generate
#   ./certs/gen-certs.sh       # re-run — no-op
#
# Verifying the result:
#   openssl x509 -in certs/server.crt -noout -text | grep -A2 "Subject Alternative Name"

set -euo pipefail

# ── File location ──────────────────────────────────────────────────────
# The script lives in examples/mqtt-aggregator/certs/, next to the Dockerfile
# and docker-compose.yml; certificates are placed in the same directory.
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &> /dev/null && pwd)"
CRT="$SCRIPT_DIR/server.crt"
KEY="$SCRIPT_DIR/server.key"

# ── Idempotency: if both files are present — exit without regenerating ──
# Regenerating on every run would break the operator's trust
# in HA/browser and cause pointless debugging of "why did the cert change again".
if [[ -f "$CRT" && -f "$KEY" ]]; then
    echo "gen-certs: $CRT and $KEY already exist, regeneration not needed."
    echo "            Remove them manually if you need a new certificate."
    exit 0
fi

# ── Certificate parameters ─────────────────────────────────────────────
# SUBJECT: /CN=localhost — for the demo this is just a marker; the real check
# is done via SAN, and subjectAltName is a mandatory extension (we don't set
# CA:TRUE here, but the leaf cert is used by clients as a trust anchor — this
# is acceptable for a self-signed demo, not how it's done in production).
SUBJECT="/CN=arx-core-app-demo"
DAYS=3650
SAN="DNS:arx-core-app,DNS:localhost,IP:127.0.0.1"

# ── Generation ──────────────────────────────────────────────────────────
# -x509: self-signed root format
# -newkey rsa:2048: generate a new RSA 2048 key
# -nodes: key WITHOUT encryption (otherwise openssl would ask for a password
#   on arx-core-app startup, and under distroless there's nowhere for an
#   interactive prompt to go)
# -keyout/-out: output paths
# -subj: subject DN
# -days: validity period
# -addext: subjectAltName — required for modern TLS clients,
#   otherwise we get "no alternative name" on connect
echo "gen-certs: generating self-signed RSA 2048 certificate ($DAYS days)..."
echo "           CN:    $SUBJECT"
echo "           SAN:   $SAN"
echo "           CRT:   $CRT"
echo "           KEY:   $KEY"

openssl req -x509 \
    -newkey rsa:2048 \
    -nodes \
    -keyout "$KEY" \
    -out "$CRT" \
    -subj "$SUBJECT" \
    -days "$DAYS" \
    -addext "subjectAltName=$SAN"

# ── File permissions ────────────────────────────────────────────────────
# 644 = rw-r--r--: both cert and key are world-readable. The distroless runtime
# arx-core-app runs as uid 65532 (nonroot), and there's no point making the
# key "secret" in the demo — it lives in a bind-mount that the operator already
# shares with the container anyway. In a production deployment
# it should be replaced with 640 + group-readable + matching UID/GID with the runtime.
chmod 644 "$CRT" "$KEY"

echo "gen-certs: done. Files created with 644 permissions (world-readable)."
echo "           For Home Assistant: point to $CRT in Broker Certificate Validation (Custom)."
