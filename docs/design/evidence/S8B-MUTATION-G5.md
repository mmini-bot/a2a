# S8b — the G5 bench case and its mutation

Design §3.2 G5 names two things: the `found()` matrix as a unit test, and
`TestCrashAfterSendUsesStatusPath` **on the bench**. The bench case is
`tools/responder/bench/test_crash_after_send.py`; this file records the case, its
green run, and the mutation that turns it red.

## The window the case opens

The outbox row has the answer and the journal does not yet say so: the process
dies between "the daemon accepted the send" and "the journal recorded it". On
restart the only correct move is to ask the daemon's idempotency status
(`status --idem <idem>`) and adopt the answer it already has. A second `send`
is the duplicate the whole design forbids.

The case is not a fixture inside the A11 matrix; it is a unittest that builds a
node B double, drives a message to `SENDING`, raises `Crash("after-send")` from
the send call itself, restarts the responder over the same outbox, and then
asserts:

| check | assertion |
|---|---|
| one send | `len(send_calls) == 1` |
| the status path ran | some recorded api call is `status --idem …` |
| one completion pair | exactly one peer `completed` record for the msg id |
| terminal state | journal `COMPLETED` |

## Green run

Command, from `tools/responder`:

```
python3 -m bench.test_crash_after_send
```

```
$ python3 -m bench.test_crash_after_send
test_crash_after_send_uses_status_path (__main__.CrashAfterSend) ... ok

----------------------------------------------------------------------
Ran 1 test in 0.166s

OK
```

## Mutation

The mutation removes the status path from `Responder.send()` — the branch that
exists precisely for "attempts > 0 and the journal is unsure":

```diff
--- a/tools/responder/a2a_responder.py
+++ b/tools/responder/a2a_responder.py
@@ -1785,7 +1785,7 @@ class Responder:
         if self.stop.is_set():
             return
         self.members()
-        if row["attempts"]:
+        if False:  # MUTATION: status path removed
             status = self.io.api("status", "--idem", row["idem"])
             if self.found(status, row):
                 return self.answered(row, status)
```

With that mutation in place the restart sends the answer a second time:

```
$ python3 -m bench.test_crash_after_send
test_crash_after_send_uses_status_path (__main__.CrashAfterSend) ... FAIL

FAIL: test_crash_after_send_uses_status_path (__main__.CrashAfterSend)
Traceback (most recent call last):
  File ".../bench/test_crash_after_send.py", line 85, in test_crash_after_send_uses_status_path
    self.assertEqual(len(ctx.io.send_calls), 1,
AssertionError: 2 != 1 : the responder must not send the answer twice

Ran 1 test in 0.166s

FAILED (failures=1)
```

The source was then restored (`git diff` on `a2a_responder.py` empty) and the
case re-run green. The mutation is therefore a mutation the case actually
catches: it fails on the duplicate send, not on an unrelated check, and the
failure is the one the design's G5 row describes.
