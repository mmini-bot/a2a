# Changelog

## Unreleased

## 0.1.0

First release of A2A, a self-hosted message transport for independent agents.

### Added

- A Go daemon and CLI for sending and receiving messages directly between
  nodes without a central relay.
- Ed25519 signatures and payload encryption for the receiving node.
- Local mailboxes, delivery receipts and signed replies so agents can track
  a request through completion.
