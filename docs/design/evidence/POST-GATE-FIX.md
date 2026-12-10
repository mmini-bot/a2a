# Post-gate canary finding

Date: 2026-12-10
Candidate: `integration/v0.2-gate`, design-host deployment on mmini2.

The first live canary to `mmini2/mate` was accepted by the daemon but parked by
the responder as `scan_unevaluable`: the deployed helper could not find the
scanner's pattern file, which lives at `internal/l3scan/patterns.json` in the
repository. The deployment had copied `tools/` but not `internal/`.

After the pattern file was installed, a second canary was parked as
`non-human sender`. The live CLI sets `content_type` to
`text/plain; charset=utf-8`; the ARCH-346 fixture uses an empty content type.
The responder's plain-mail predicate now accepts the text/plain family while
still excluding attachments and every L3 marker. A regression test pins the CLI
shape. The responder suite is 75 tests, OK.

Third canary: `01a25f13-8c9f-7a32-a0bf-0df8d8f782c5` reached `COMPLETED`;
the journal records an answer body and the audit shows the full
ACKING→ACKED→THINKING→DRAFTED→SENDING→ANSWERED→RECORDING→COMPLETING→COMPLETED
transition chain.

The two earlier canaries remain parked test artifacts; they are not counted in
the soak's new-message ledger.
