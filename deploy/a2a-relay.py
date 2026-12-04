#!/usr/bin/env python3
"""a2a-relay: 把本机 A2A 节点暴露成三个 HTTP 端点（send / inbox / ack）。

为什么需要它：A2A 只是传输层，一个 agent 运行时（比如 Grok Bot）要能用它，得有东西
把「发一条」「看收件箱」「回执」变成那个运行时会讲的语言。Grok Bot 的桥已经是一个
HTTP 服务，所以给它的最小适配就是同一种形态：三个端点、一个 Bearer token、只绑 loopback。

安全边界（重要）：
- 只绑 127.0.0.1：不主动暴露到公网。要让云端的大脑用它，必须另开隧道路由，那是一个
  需要人点头的决定，不是这个脚本能自己做的。
- token 从 /etc/a2a-relay.token 读（0600, root）。没有 token 就拒绝启动。
- 只允许三个动作，不提供「删除消息」「改名册」「签名」这类能力。
- 所有动作都以本机 A2A 节点的身份执行（sudo -n 调 a2a CLI），不代别的节点执行任何事。

端点：
  GET  /health              -> {"ok":true,"roster_seq":N}
  GET  /a2a/inbox?all=0     -> {"messages":[...]}
  POST /a2a/send            -> {"to":"<node>","text":"...","attach":"<path?>"} -> {"msg_id":"..."}
  POST /a2a/ack             -> {"msg_id":"..."} -> {"ok":true}
"""
import json
import os
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

BIN = "/usr/local/bin/a2a"
DATA = os.environ.get("A2A_DATA_DIR", "/var/lib/a2a")
TOKEN_FILE = os.environ.get("A2A_RELAY_TOKEN_FILE", "/etc/a2a-relay.token")
BIND = os.environ.get("A2A_RELAY_BIND", "127.0.0.1:8713")
TIMEOUT = 60


def run(args, timeout=TIMEOUT):
    argv = ["sudo", "-n", BIN] + args + ["--data-dir", DATA]
    p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def token():
    try:
        with open(TOKEN_FILE, "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


class Handler(BaseHTTPRequestHandler):
    server_version = "a2a-relay/1"

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def _reply(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _auth(self):
        want = token()
        got = (self.headers.get("Authorization") or "").removeprefix("Bearer ").strip()
        if not want or got != want:
            self._reply(401, {"error": "unauthorized"})
            return False
        return True

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/health":
            rc, out, _ = run(["health", "--json"], timeout=20)
            seq = None
            try:
                seq = json.loads(out).get("roster_seq")
            except Exception:
                pass
            self._reply(200, {"ok": rc == 0, "roster_seq": seq})
            return
        if u.path == "/a2a/inbox":
            if not self._auth():
                return
            q = parse_qs(u.query)
            args = ["inbox", "--json"]
            if q.get("all", ["0"])[0] not in ("", "0", "false"):
                args.append("--all")
            rc, out, err = run(args)
            if rc != 0:
                self._reply(502, {"error": err.strip()[:500] or "inbox failed"})
                return
            try:
                msgs = json.loads(out or "[]")
            except Exception:
                self._reply(502, {"error": "unreadable inbox output"})
                return
            self._reply(200, {"messages": msgs})
            return
        self._reply(404, {"error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            self._reply(400, {"error": "invalid json"})
            return
        if not self._auth():
            return
        if path == "/a2a/send":
            to = str(body.get("to") or "").strip()
            text = str(body.get("text") or "")
            attach = str(body.get("attach") or "").strip()
            if not to or (not text.strip() and not attach):
                self._reply(400, {"error": "to and text (or attach) are required"})
                return
            args = ["send", "--to", to, "--text", text]
            if attach:
                args += ["--attach", attach]
            rc, out, err = run(args)
            if rc != 0:
                self._reply(502, {"error": (err or out).strip()[:500]})
                return
            self._reply(200, {"msg_id": out.strip().splitlines()[-1] if out.strip() else ""})
            return
        if path == "/a2a/ack":
            mid = str(body.get("msg_id") or "").strip()
            if not mid:
                self._reply(400, {"error": "msg_id is required"})
                return
            rc, out, err = run(["ack", mid])
            if rc != 0:
                self._reply(502, {"error": (err or out).strip()[:500]})
                return
            self._reply(200, {"ok": True})
            return
        self._reply(404, {"error": "not found"})


if __name__ == "__main__":
    if not token():
        sys.exit("a2a-relay: no token in %s; refusing to start without one" % TOKEN_FILE)
    host, _, port = BIND.partition(":")
    srv = ThreadingHTTPServer((host, int(port or 8713)), Handler)
    srv.serve_forever()
