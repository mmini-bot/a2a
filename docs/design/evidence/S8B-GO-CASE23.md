# S8b — A11 case 23 (Go invariants)

Case 23 is the one A11 row that is not a bench fixture. It is the Go half of the
acceptance matrix and it is run with `go test`, one test per named invariant.
All five expected results are observed, none is inferred from another.

Toolchain: `~/sdk/go/bin/go` (Go 1.27.4). The `/usr/local/go` 1.22.2 toolchain
produces binaries this host's dyld refuses (see `README.md`), so it is not used
for anything recorded here.

Run: `2026-12-06T19:16:05Z`, from the repository root.

```
$ ~/sdk/go/bin/go test -count=1 ./internal/daemon -run 'TestOrdinarySendStoresTheWireClass|TestPromotedReplyStoresTheWireClassNotTheCallersInput|TestReferenceStoresItsMarkerClass' -v
=== RUN   TestOrdinarySendStoresTheWireClass
--- PASS: TestOrdinarySendStoresTheWireClass (0.26s)
=== RUN   TestPromotedReplyStoresTheWireClassNotTheCallersInput
--- PASS: TestPromotedReplyStoresTheWireClassNotTheCallersInput (0.15s)
=== RUN   TestReferenceStoresItsMarkerClass
--- PASS: TestReferenceStoresItsMarkerClass (0.15s)
PASS
ok  	github.com/mmini-bot/a2a/internal/daemon	0.800s

$ ~/sdk/go/bin/go test -count=1 ./internal/store ./internal/opview -run 'TestOutRecordClass|TestPreMigrationRow|TestMigrationIsIdempotent|TestReceiptKindIsNeverAnInboxRow|TestInboxProjectionPublishesNoClaim' -v
=== RUN   TestOutRecordClassRoundTripsAndIsAlwaysPresent
--- PASS: TestOutRecordClassRoundTripsAndIsAlwaysPresent (0.02s)
=== RUN   TestPreMigrationRowReadsUnknownAndIsRewritten
--- PASS: TestPreMigrationRowReadsUnknownAndIsRewritten (0.02s)
=== RUN   TestMigrationIsIdempotentAcrossOpens
--- PASS: TestMigrationIsIdempotentAcrossOpens (0.02s)
PASS
ok  	github.com/mmini-bot/a2a/internal/store	0.169s
=== RUN   TestReceiptKindIsNeverAnInboxRow
--- PASS: TestReceiptKindIsNeverAnInboxRow (0.00s)
=== RUN   TestInboxProjectionPublishesNoClaim
--- PASS: TestInboxProjectionPublishesNoClaim (0.00s)
PASS
ok  	github.com/mmini-bot/a2a/internal/opview	0.111s
```

## Row by row

| Case 23 expectation | Test | Verdict |
|---|---|---|
| receipt ingest: no inbox row | `opview.TestReceiptKindIsNeverAnInboxRow` | PASS |
| status projection for a sent row: outbox advances, both class fields always present | `store.TestOutRecordClassRoundTripsAndIsAlwaysPresent` + `daemon.TestOrdinarySendStoresTheWireClass` | PASS |
| pre-migration row: `known=false` | `store.TestPreMigrationRowReadsUnknownAndIsRewritten` | PASS |
| S1-promoted reply: stored class equals the wire class | `daemon.TestPromotedReplyStoresTheWireClassNotTheCallersInput` | PASS |
| inbox projection: no claim value anywhere | `opview.TestInboxProjectionPublishesNoClaim` | PASS |
| (supporting) a reference stores its marker class; the migration is idempotent | `daemon.TestReferenceStoresItsMarkerClass`, `store.TestMigrationIsIdempotentAcrossOpens` | PASS |

The partial unique index on the parent slot is not in this package set: it is the
responder's own journal schema and is exercised by A11 case 17 on the bench.
