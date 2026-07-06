# syntax=docker/dockerfile:1
#
# mqtt-aggregator example — multi-stage Dockerfile.
#
# STAGE 1: builder
#   Compiles the example with the `with_mqtt_broker` build tag (the
#   embedded broker in pkg/source/mqtt requires it, Decision 5). The
#   builder image is heavy (Go toolchain + mochi-mqtt source tree) and
#   is discarded after the binary is built.
#
# STAGE 2: runtime
#   Minimal scratch-like image carrying the compiled binary and a
#   non-root user. No Go toolchain, no source tree, no build
#   dependencies — the runtime surface is a single statically-linked
#   binary.
#
# BUILD CONTEXT:
#   The docker-compose service uses `context: ../..` so the build
#   context is the arx-core root. The example's own files are at
#   examples/mqtt-aggregator/ inside that context; the rest of the
#   arx-core module is also visible (replace directive resolves to
#   ../.., no need to copy pkg/* into a separate layer).
#
# Why a custom image (not just golang:alpine): the example IS a host
# application, so it needs the build tag wired in at compile time. A
# multi-stage build also keeps the runtime image small (~20 MB) which
# matters for the docker-compose stack in T14.6 (the example is one
# of 9 containers — the others are mosquitto, mqtt-simulator, and HA).

# ─────────────────────────────────────────────────────────────
# Stage 1: builder
# ─────────────────────────────────────────────────────────────
FROM golang:1.26-alpine AS builder

WORKDIR /src

# Copy the example's go.mod first, then the arx-core root
# (replace directive points to ../..). Keeping the module files
# in their own layer maximises cache reuse — source-only changes
# do not re-trigger the dependency download.
COPY examples/mqtt-aggregator/go.mod examples/mqtt-aggregator/go.sum ./examples/mqtt-aggregator/
COPY go.mod go.sum ./

# go mod download with the example's build context so the
# with_mqtt_broker tag resolves the embedded-broker dependency
# tree (mochi-mqtt is normally behind a build tag, so plain
# `go mod download` without the tag does NOT pull it in).
WORKDIR /src/examples/mqtt-aggregator
RUN go mod download

# Now copy the source tree. The example is small, so a single
# COPY of the arx-core root is acceptable; the dependency layer
# above is already cached.
WORKDIR /src
COPY . .

# Build the binary. The with_mqtt_broker tag is REQUIRED (the
# embedded broker depends on it; without the tag, NewBroker
# returns errBrokerDisabled at runtime, Decision 5).
WORKDIR /src/examples/mqtt-aggregator
RUN CGO_ENABLED=0 GOOS=linux go build \
    -tags with_mqtt_broker \
    -trimpath \
    -ldflags="-s -w" \
    -o /out/mqtt-aggregator \
    .

# ─────────────────────────────────────────────────────────────
# Stage 2: runtime
# ─────────────────────────────────────────────────────────────
# Distroless static — no shell, no package manager, only the
# binary and CA certificates (for outbound TLS, even though the
# example does not currently use TLS — kept for future-proofing).
FROM gcr.io/distroless/static-debian12:nonroot

# Copy the binary from the builder. /app is the conventional
# location; the docker-compose service uses an absolute path
# (binary: /app/mqtt-aggregator) so a rename here requires a
# compose update.
COPY --from=builder /out/mqtt-aggregator /app/mqtt-aggregator

# Run as the pre-baked nonroot user (uid 65532). No shell is
# available, so CMD uses exec form (no string parsing).
USER nonroot:nonroot

# Default listen address — the docker-compose service overrides
# the entire command so this ENTRYPOINT is only used for ad-hoc
# runs (e.g. `docker run --rm -p 1883:1883 mqtt-aggregator`).
ENTRYPOINT ["/app/mqtt-aggregator"]
CMD ["-listen", "0.0.0.0:1883"]
