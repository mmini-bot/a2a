#!/usr/bin/env python3
"""Small standard-library client for the A2A local API.

The client deliberately knows only the public local API endpoints used by
adapter examples. It never reads the operator token or A2A internals. The
caller supplies a bearer token file minted for one agent.
"""

import http.client
import json
import os
import urllib.parse


class ApiError(RuntimeError):
    """A non-200 answer from the local API."""

    def __init__(self, status, code, message):
        super().__init__(f"{status} {code}: {message}")
        self.status = status
        self.code = code
        self.message = message


class LocalApi:
    """Talk to one daemon's loopback local API over a keep-alive connection."""

    def __init__(self, api_addr, token, timeout=60):
        host, port = api_addr.rsplit(":", 1)
        self.host = host
        self.port = int(port)
        self.token = token.strip()
        self.timeout = timeout
        self._conn = None

    def close(self):
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def _request(self, method, path, body=None):
        headers = {"Authorization": "Bearer " + self.token}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        last_error = None
        for attempt in range(2 if method == "GET" else 1):
            try:
                if self._conn is None:
                    self._conn = http.client.HTTPConnection(
                        self.host, self.port, timeout=self.timeout
                    )
                self._conn.request(method, path, body=data, headers=headers)
                resp = self._conn.getresponse()
                raw = resp.read()
                status = resp.status
                break
            except (ConnectionError, OSError, http.client.HTTPException) as exc:
                last_error = exc
                self.close()
                if attempt == 0 and method == "GET":
                    continue
                raise
        else:
            raise last_error
        if status != 200:
            code, message = "HTTP_" + str(status), raw.decode("utf-8", "replace")[:300]
            try:
                parsed = json.loads(raw or b"{}")
                code = parsed.get("error", code)
                message = parsed.get("message", message)
            except (ValueError, AttributeError):
                pass
            raise ApiError(status, code, message)
        if not raw:
            return None
        return json.loads(raw)

    def whoami(self):
        return self._request("GET", "/local/v1/whoami")

    def inbox(self, wait=0):
        """Return (messages, timed_out). wait=0 is an immediate snapshot."""
        path = "/local/v1/inbox"
        if wait > 0:
            path += "?wait=" + str(int(wait))
        if wait > 0:
            out = self._request("GET", path)
            return out.get("messages", []), bool(out.get("timed_out"))
        return self._request("GET", path), False

    def ack(self, msg_id):
        return self._request("POST", "/local/v1/ack", {"msg_id": msg_id})

    def complete(self, msg_id, outcome, text=""):
        body = {"msg_id": msg_id, "outcome": outcome}
        if text:
            body["text"] = text
        return self._request("POST", "/local/v1/complete", body)

    def send(self, to, text, kind="msg.text", in_reply_to=None,
             idempotency_key=None, correlation_id=None):
        body = {"to": to, "kind": kind, "text": text}
        if in_reply_to:
            body["in_reply_to"] = in_reply_to
        if idempotency_key:
            body["idempotency_key"] = idempotency_key
        if correlation_id:
            body["correlation_id"] = correlation_id
        return self._request("POST", "/local/v1/send", body)

    def status(self, msg_id=None):
        path = "/local/v1/status"
        if msg_id:
            path += "?msg_id=" + urllib.parse.quote(msg_id)
        return self._request("GET", path)


def read_token(path):
    with open(path, "r", encoding="utf-8") as fh:
        token = fh.read().strip()
    if not token:
        raise ValueError(f"token file is empty: {path}")
    return token


def resolve_api_addr(data_dir=None, api=None):
    if api:
        return api
    if os.environ.get("A2A_API"):
        return os.environ["A2A_API"]
    root = data_dir or os.environ.get("A2A_DATA_DIR")
    if not root:
        raise ValueError("need --api, A2A_API, --data-dir, or A2A_DATA_DIR")
    with open(os.path.join(root, "run", "api.addr"), "r", encoding="utf-8") as fh:
        addr = fh.read().strip()
    if not addr:
        raise ValueError(f"empty local API address in {root}/run/api.addr")
    return addr


def verify_agent(api):
    """Confirm the bearer names an agent, not the operator."""
    who = api.whoami()
    if who.get("kind") != "agent" or not who.get("scope"):
        raise RuntimeError(
            "the examples require an agent-scoped bearer; whoami returned "
            + json.dumps(who, sort_keys=True)
        )
    return who


def reply_address(msg):
    """Address a reply to the sending agent when it is known, else the node."""
    node = msg.get("from", "")
    agent = msg.get("from_agent", "")
    if node and agent:
        return node + "/" + agent
    return node
