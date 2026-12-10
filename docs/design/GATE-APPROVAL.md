# v0.2 gate approval

Date: 2026-12-10
Owner: Captain
Decision: **the v0.2 gate is approved**.

The owner's written approval, rendered in English:

> I accept this evidence package as the v0.2 gate pass.

## Scope

This approval closes the §3.5 gate **only**. It does not:

- unfreeze 3B;
- authorize a fleet rollout;
- authorize any node outside the post-gate sequence in §5.

The gate evidence package is recorded in `docs/design/evidence/`:

- `A4B-LIVE.md` — the test-only ingress replay and the live A4b PASS;
- `A11-INTEGRATION.md` — 155 fixtures after the ARCH-346 expectation rebase;
- `A1-A10-INTEGRATION.md` — the full-run result and the isolated A4a rerun;
- `GO-TEST-INTEGRATION.md` — Go, race and Python results, with the T5 capture
  exception stated;
- `Q6-CLIENTS.md` — DeepSeek Harness round trip and Hermes last-mile injection,
  with the Claude Code and Grok scope exceptions;
- `NEGATIVE-TESTS.md` — what the adapter-level negative tests do and do not
  cover.

## Next

The §5 post-gate sequence starts with the design host, then the captain host,
24 h of soak each, one node at a time. No two nodes change in one window; one
live peer remains on the previous build. The 3B freeze stays in place until the
two soaks complete and a separate unfreeze decision is recorded.
