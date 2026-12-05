import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path


def query(endpoint, token_file, route):
    token = Path(token_file).read_bytes().strip()
    if not token or any(value <= 32 or value >= 127 for value in token):
        raise ValueError("invalid token file")
    request = urllib.request.Request(endpoint.rstrip("/") + "/local/v1/" + route)
    request.add_header("Authorization", "Bearer " + token.decode("ascii"))
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with client.open(request, timeout=4) as response:
        return json.load(response)


def main():
    parser = argparse.ArgumentParser()
    for side in ("sender", "receiver"):
        parser.add_argument("--" + side, required=True)
        parser.add_argument("--" + side + "-token-file", required=True)
        parser.add_argument("--" + side + "-scope", required=True)
    args = parser.parse_args()
    identities = []
    for side in ("sender", "receiver"):
        identity = query(getattr(args, side), getattr(args, side + "_token_file"), "whoami")
        if identity["scope"] != getattr(args, side + "_scope"):
            return 1
        identities.append(identity)
    if identities[0]["kind"] != "human" or identities[1]["kind"] != "agent":
        return 1
    if identities[0]["node"] == identities[1]["node"]:
        return 1
    print("Identity preflight passed. Run the peer steps in the operations note.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError):
        sys.exit("acceptance preflight failed")
