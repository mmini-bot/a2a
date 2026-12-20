#!/usr/bin/env python3
"""Print tab-separated (msg_id, reply_to, kind) rows from a2a inbox --json."""
import json
import sys

obj = json.load(sys.stdin)
for msg in obj.get("messages", []):
    if msg.get("kind") == "receipt":
        continue
    to = msg.get("from", "")
    if msg.get("from_agent"):
        to = to + "/" + msg["from_agent"]
    print("\t".join([msg.get("msg_id", ""), to, msg.get("kind", "")]))
