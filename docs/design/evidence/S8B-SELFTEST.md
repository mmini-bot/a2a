# S8b selftest — the bench proves its own refusals first

Command, from `tools/responder`:

```
python3 -m bench.selftest
```

Result: **16 tests, OK** (rc 0). Not an A case; this is the harness checking
that it fails closed before any fixture relies on it.

```
test_a_second_complete_says_ALREADY_COMPLETED_with_the_outcome (__main__.DoubleVocabularyTests) ... ok
test_complete_leaves_the_row_in_COMPLETED (__main__.DoubleVocabularyTests) ... ok
test_a_missing_operator_token_is_refused (__main__.GateTests) ... ok
test_a_wrong_operator_token_is_refused (__main__.GateTests) ... ok
test_the_node_token_is_not_the_operator_token (__main__.GateTests) ... ok
test_the_run_token_is_accepted (__main__.GateTests) ... ok
test_a_path_cannot_escape_the_root (__main__.PathTests) ... ok
test_a_root_that_is_not_named_arch341_is_refused (__main__.PathTests) ... ok
test_a_root_without_the_marker_is_refused (__main__.PathTests) ... ok
test_a_symlinked_root_is_refused (__main__.PathTests) ... ok
test_the_marker_is_thirty_two_bytes_mode_0600 (__main__.PathTests) ... ok
test_cut_closes_the_listener_and_restore_rebinds (__main__.RelayTests) ... ok
test_relay_forwards (__main__.RelayTests) ... ok
test_a_sink_token_does_not_cross_sinks (__main__.SealTests) ... ok
test_redaction_hides_a_bearer_and_its_file (__main__.SealTests) ... ok

----------------------------------------------------------------------
Ran 16 tests in 0.631s

OK
```

## What it covers

| Test | Refusal it pins |
|---|---|
| `PathTests.test_a_root_without_the_marker_is_refused` | a root that is not this harness's |
| `PathTests.test_a_symlinked_root_is_refused` | a symlinked run root |
| `PathTests.test_a_root_that_is_not_named_arch341_is_refused` | a root outside the design's naming |
| `PathTests.test_a_path_cannot_escape_the_root` | `..` escape |
| `PathTests.test_the_marker_is_thirty_two_bytes_mode_0600` | marker shape |
| `GateTests.test_a_missing_operator_token_is_refused` | production-binary step with no operator token |
| `GateTests.test_a_wrong_operator_token_is_refused` | wrong operator token |
| `GateTests.test_the_run_token_is_accepted` | the run's own token |
| `GateTests.test_the_node_token_is_not_the_operator_token` | a node bearer cannot unlock the gate |
| `SealTests.test_a_sink_token_does_not_cross_sinks` | run token leaking between journal/audit/log |
| `SealTests.test_redaction_hides_a_bearer_and_its_file` | a bearer on a recorded argv |
| `DoubleVocabularyTests.test_complete_leaves_the_row_in_COMPLETED` | the double speaking the daemon's inbox vocabulary |
| `DoubleVocabularyTests.test_a_second_complete_says_ALREADY_COMPLETED_with_the_outcome` | the restart sentence a second complete sees |
| `ClockTests.test_the_clock_does_not_run_backwards` | the injectable clock |
| `RelayTests.test_relay_forwards` | the cuttable relay forwards |
| `RelayTests.test_cut_closes_the_listener_and_restore_rebinds` | the relay really cuts and really restores |

The two `DoubleVocabularyTests` are new in S8b and exist because the double
answered `DONE` for a completed *inbox* row while the daemon's inbox vocabulary
is `COMPLETED` (`internal/envelope: RxCompleted`); `DONE` is the outbox word.
Two A11 cases (13 `after-daemon-complete`, 14b) failed on exactly that
difference before the double was corrected, which is the test that proved the
double wrong.
