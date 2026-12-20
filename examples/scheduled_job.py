#!/usr/bin/env python3
"""Reference one-shot A2A adapter for a cron job or systemd timer.

It performs one bounded inbox pass and exits. A scheduled run should use a
short --wait (or 0) and be guarded by a lock so a long pass does not overlap
the next tick. The processing rules are shared with reference_worker.py.
"""

import argparse
import json
import os
import sys

from localapi_agent import LocalApi, read_token, resolve_api_addr, verify_agent
from reference_worker import process_once


def run_scheduled(api, wait=0, limit=0):
    return process_once(api, limit=limit, wait=wait)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", default=os.environ.get("A2A_DATA_DIR"))
    parser.add_argument("--api", default=None)
    parser.add_argument("--token-file", default=os.environ.get("A2A_TOKEN_FILE"))
    parser.add_argument("--wait", type=int, default=0,
                        help="inbox long-poll seconds (default 0 for a timer)")
    parser.add_argument("--limit", type=int, default=0)
    args = parser.parse_args(argv)
    if not args.token_file:
        parser.error("--token-file or A2A_TOKEN_FILE is required")
    api = LocalApi(resolve_api_addr(args.data_dir, args.api), read_token(args.token_file))
    try:
        verify_agent(api)
        result = run_scheduled(api, wait=args.wait, limit=args.limit)
        print(json.dumps(result, sort_keys=True))
        return 1 if result["errors"] else 0
    except Exception as exc:
        print(f"scheduled job failed: {exc}", file=sys.stderr)
        return 1
    finally:
        api.close()


if __name__ == "__main__":
    raise SystemExit(main())
