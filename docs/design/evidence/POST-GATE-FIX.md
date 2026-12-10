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

A fourth canary after the follow-up fix:
`01a25f15-c5e4-7857-a162-1cef7fed7d15`, also `COMPLETED`.

The fix also had to keep a receipt-shaped body on the ladder: a `text/plain`
message whose body starts with the receipt schema is not ordinary mail. A11
re-ran after that change: 155 PASS, 0 FAIL, 0 BLOCKED. The responder suite is
75 tests, OK.

The design-host 24-hour transport soak is now running (20 sends over 24 hours,
health sampled every five minutes). Its records are in `/Users/mmini2/a2a-soak`
on the design host; the separate silent watchdog reads them.
