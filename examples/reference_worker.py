#!/usr/bin/env python3
"""Reference long-running A2A worker using an agent-scoped local API bearer.

For each non-receipt inbox message it acks (claims), queues an idempotent
reply, and completes the row with outcome done. The reply idempotency key is
derived from the incoming msg_id, so a retry after a crash cannot queue a
second reply. Run with --once for a one-shot pass.
"""

import argparse
import http.client
import json
import os
import sys
import time

from localapi_agent import (
    ApiError, LocalApi, read_token, resolve_api_addr, reply_address, verify_agent,
)


def handle_message(api, msg):
    """Claim, reply, then complete one message. Returns the reply response."""
    if msg.get("kind") == "receipt":
        return None
    mid = msg["msg_id"]
    try:
        api.ack(mid)
    except ApiError as exc:
        if exc.code in ("CONFLICT", "NOT_FOUND"):
            return None
        raise
    to = reply_address(msg)
    if not to:
        raise RuntimeError(f"message {mid} has no sender to reply to")
    reply = api.send(
        to,
        "ack " + mid,
        kind="msg.reply",
        in_reply_to=mid,
        idempotency_key="reply:" + mid,
        correlation_id=msg.get("correlation_id") or None,
    )
    api.complete(mid, "done", "reply " + reply["msg_id"] + " queued")
    return reply


def process_once(api, limit=0, wait=0):
    """Process one inbox snapshot (or one long-poll hit)."""
    messages, timed_out = api.inbox(wait=wait)
    processed = 0
    errors = []
    for msg in messages:
        if msg.get("kind") == "receipt":
            continue
        if limit and processed >= limit:
            break
        try:
            if handle_message(api, msg) is not None:
                processed += 1
        except (ApiError, RuntimeError) as exc:
            errors.append(f"{msg.get('msg_id', '?')}: {exc}")
    return {"processed": processed, "errors": errors, "timed_out": timed_out}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", default=os.environ.get("A2A_DATA_DIR"))
    parser.add_argument("--api", default=None,
                        help="loopback host:port; default from A2A_API or data-dir/run/api.addr")
    parser.add_argument("--token-file", default=os.environ.get("A2A_TOKEN_FILE"),
                        help="agent-scoped bearer file")
    parser.add_argument("--wait", type=int, default=30,
                        help="long-poll seconds per inbox request (0..60)")
    parser.add_argument("--once", action="store_true",
                        help="process one inbox pass and exit")
    parser.add_argument("--limit", type=int, default=0,
                        help="stop after this many processed messages (0 = all)")
    args = parser.parse_args(argv)
    if not args.token_file:
        parser.error("--token-file or A2A_TOKEN_FILE is required")
    api = LocalApi(resolve_api_addr(args.data_dir, args.api), read_token(args.token_file))
    try:
        verify_agent(api)
        if args.once:
            result = process_once(api, limit=args.limit, wait=0)
            print(json.dumps(result, sort_keys=True))
            return 1 if result["errors"] else 0
        while True:
            try:
                result = process_once(api, limit=args.limit, wait=args.wait)
                if result["processed"] or result["errors"]:
                    print(json.dumps(result, sort_keys=True), flush=True)
            except (OSError, http.client.HTTPException, ApiError) as exc:
                print(f"worker: daemon unavailable: {exc}", file=sys.stderr, flush=True)
                time.sleep(2)
    except KeyboardInterrupt:
        return 0
    finally:
        api.close()


if __name__ == "__main__":
    raise SystemExit(main())
