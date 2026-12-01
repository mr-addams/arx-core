# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Planned release: v0.10.1 — contains breaking changes (see DECISIONS V1 of Flow 004).

### Added

### Changed

- pkg/transport: removed the pairing-secret ratchet mechanism; a pinned
  fingerprint no longer re-proves the pairing secret on reconnect (see
  .opencode/flows/004_2026-12-01_hot-peer-reload/DECISIONS.md, Decision S3).

### Removed

- pkg/transport: `KnownNodes.RotatePairingSecret` (breaking) — the
  pairing-secret ratchet mechanism is removed (see Decision S3 of Flow 004).

### Fixed

### Security
