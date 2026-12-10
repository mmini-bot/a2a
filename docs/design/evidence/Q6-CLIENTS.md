# Q6 client evidence (revised scope)

Date: 2026-12-10
Decision: `docs/design/Q6-SCOPE-CHANGE.md`.

## DeepSeek Harness — full round trip, PASS

Two live messages were delivered into the DSH adapter and answered:

- `01a25be7-7d63-7824-8155-5c1ab86aba44` — DONE, reply `DSH_ADAPTER_OK`;
- `01a25be9-6d35-7f24-8c4f-698ffbfa62d5` — DONE, reply containing the
  `msg_id` and `DSH_ADAPTER_OK`.

The adapter acknowledged, sent the reply with `--reply-to`, and completed the
inbound item. The bridge log contains the delivery line for each message.

## Hermes Agent — last-mile injection, PASS

Message `01a25bf4-58a3-7a43-ba44-6355e70b6740` was sent from `mmini2/mate` to
the captain inbox. The gateway log recorded:

```
a2a-lastmile: injected 01a25bf4-58a3-7a43-ba44-6355e70b6740 from mmini2/mate
```

The live WeCom session (`agent:mark:wecom:dm:MaXiangHui`) then replied with:

```
HERMES_MAIN_OK 01a25bf4-58a3-7a43-ba44-6355e70b6740
```

This is evidence of join-not-fork: the injected message entered the live
session, not a separate automation run. The plugin's reply path sends the
assistant text back over A2A and completes the original item.

## Claude Code — vendor pull-only boundary

No documented API can inject a turn into a running Claude Code main session.
`--resume`/`--continue` starts a new process and `--bg --resume` forks. The MCP
path is pull-only. This is recorded as an accepted scope exception, not a failed
gate item.

## Grok — downgraded

Grok's main-session injection is not available at the required reliability;
A2A transport and record visibility work. It is downgraded to asynchronous
coordination and is not required to answer in its main session.

## Codex — optional

Not declared available for this gate. Recorded as optional, not passed.
