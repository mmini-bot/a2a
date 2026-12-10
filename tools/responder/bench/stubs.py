"""Recording helper stubs for node B.

The responder talks to its helpers by command line, so the bench gives it real
executables on disk and records what they were actually asked.  That is the
point of the G7 shape: the argv and stdin asserted here are the ones the
production argument construction builds, not a mock's idea of them.

* ``stub_mem.py`` implements exactly the subcommands the responder calls
  (``context``, ``scan``, ``guard``, ``record``, ``has``) and refuses any other,
  because a fake that invents a subcommand is how D1 hid for a week.
* ``stub_brain.py`` is the fake brain.  It echoes a per-question token from its
  control file, so A2/A3 can assert the token reached the prompt.

Neither stub reads the run's node tokens or any production path.
"""
import json
import os
import stat
from pathlib import Path

MEM_STUB = r'''#!/usr/bin/env python3
"""Recording a2a-mem stub.  The control file is written by the harness."""
import json
import os
import sys

try:
    ROOT = os.environ["A2A_BENCH_STUB_ROOT"]
except KeyError:
    # The production brain is invoked with a minimal environment; the stub
    # locates the run root from its own path in that case.
    ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CONTROL = os.path.join(ROOT, "b", "stub", "mem.json")
RECORDER = os.path.join(ROOT, "b", "recorder", "mem.jsonl")
TURNS = os.path.join(ROOT, "b", "recorder", "turns.jsonl")

KNOWN = {"context", "scan", "guard", "record", "has", "history"}


def control():
    try:
        with open(CONTROL, encoding="utf-8") as source:
            return json.load(source)
    except (OSError, ValueError):
        return {}


def record_argv(sub, argv, stdin):
    entry = {"sub": sub, "argv": argv, "stdin": stdin}
    os.makedirs(os.path.dirname(RECORDER), exist_ok=True)
    with open(RECORDER, "a", encoding="utf-8") as out:
        out.write(json.dumps(entry, sort_keys=True) + "\n")


def turns():
    try:
        with open(TURNS, encoding="utf-8") as source:
            return [json.loads(line) for line in source if line.strip()]
    except OSError:
        return []


def main(argv):
    if not argv:
        return 2
    sub = argv[0]
    record_argv(sub, argv, sys.stdin.read())
    if sub not in KNOWN:
        # The production responder must never call a subcommand outside this
        # set; exiting 2 is a hard failure, not a quiet empty answer.
        return 2
    ctl = control()
    if sub == "scan":
        spec = ctl.get("scan", {})
        sys.stdout.write(spec.get("out", ""))
        return int(spec.get("rc", 0))
    if sub == "guard":
        spec = ctl.get("guard", {})
        if spec.get("missing"):
            return 127
        sys.stdout.write(spec.get("out", json.dumps(
            {"verdict": "deny", "rule": "R5", "reason": "agent", "facts": {}})))
        return int(spec.get("rc", 3))
    if sub == "record":
        with open(TURNS, "a", encoding="utf-8") as out:
            out.write(json.dumps(ctl.get("record", {}), sort_keys=True) + "\n")
        return 0
    if sub == "context":
        for turn in turns():
            sys.stdout.write(json.dumps(turn, sort_keys=True) + "\n")
        return 0
    if sub == "has":
        return 0
    if sub == "history":
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
'''

BRAIN_STUB = r'''#!/usr/bin/env python3
"""The fake brain: echo the per-question token, never look at the network."""
import json
import os
import sys

try:
    ROOT = os.environ["A2A_BENCH_STUB_ROOT"]
except KeyError:
    # The production brain is invoked with a minimal environment; the stub
    # locates the run root from its own path in that case.
    ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CONTROL = os.path.join(ROOT, "b", "stub", "brain.json")
RECORDER = os.path.join(ROOT, "b", "recorder", "brain.jsonl")


def main():
    prompt = sys.stdin.read()
    try:
        with open(CONTROL, encoding="utf-8") as source:
            ctl = json.load(source)
    except (OSError, ValueError):
        ctl = {}
    n = int(ctl.get("calls", 0))
    ctl["calls"] = n + 1
    os.makedirs(os.path.dirname(CONTROL), exist_ok=True)
    with open(CONTROL, "w", encoding="utf-8") as out:
        json.dump(ctl, out, sort_keys=True)
    token = ctl.get("token", "BRAIN")
    if ctl.get("fail"):
        os.makedirs(os.path.dirname(RECORDER), exist_ok=True)
        with open(RECORDER, "a", encoding="utf-8") as out:
            out.write(json.dumps({"prompt": prompt, "token": token, "call": n + 1,
                                  "failed": True}, sort_keys=True) + "\n")
        return 1
    if ctl.get("cite"):
        import re
        prior = re.findall(r"MEM-[A-Za-z0-9-]+", prompt)
        if "ASK-CITE" in prompt:
            answer = ("The earlier token was %s." % prior[0] if prior
                      else "No earlier turns.")
        elif prior:
            # A bare "OK." is an acknowledgement, and the real guard refuses an
            # acknowledgement-only draft (R3).  The token must be in turn 1's
            # recorded conclusion, because turn 3 can only cite what memory
            # kept; the harness reads turn 3's reply by in_reply_to, so an
            # earlier echo cannot satisfy that check.
            answer = ("Answering in full. The token on record is %s." % prior[0])
        else:
            answer = "Answering in full; no earlier token was on record."
        sys.stdout.write(answer + "\n")
        return 0
    if ctl.get("pointer"):
        import re
        request = re.search(r'"request_id"\s*:\s*"([^"]+)"', prompt)
        operation = re.search(r'"operation"\s*:\s*"([^"]+)"', prompt)
        if request and operation:
            sys.stdout.write("Pointer only: request %s, operation %s; no value read.\n"
                             % (request.group(1), operation.group(1)))
        else:
            sys.stdout.write("Pointer only: no reference document was supplied.\n")
        return 0
    if ctl.get("sleep"):
        # A configured sleep is a deliberate slow brain; the harness never runs
        # it in the default A11 matrix. Record the attempt before sleeping so a
        # timeout still proves the brain was invoked.
        os.makedirs(os.path.dirname(RECORDER), exist_ok=True)
        with open(RECORDER, "a", encoding="utf-8") as out:
            out.write(json.dumps({"prompt": prompt, "token": token, "call": n + 1},
                                 sort_keys=True) + "\n")
        import time
        time.sleep(float(ctl["sleep"]))
        sys.stdout.write("%s answer %d\n" % (token, n + 1))
        return 0
    os.makedirs(os.path.dirname(RECORDER), exist_ok=True)
    with open(RECORDER, "a", encoding="utf-8") as out:
        out.write(json.dumps({"prompt": prompt, "token": token, "call": n + 1},
                             sort_keys=True) + "\n")
    sys.stdout.write("%s answer %d\n" % (token, n + 1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
'''


def _write_exec(path, body):
    path = Path(path)
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    os.chmod(path, stat.S_IRWXU)
    return path


def install_stubs(root):
    """Write both stubs under the run root and return their paths."""
    root = Path(root)
    stub_dir = root / "b" / "stubs"
    stub_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    for name in ("stub", "recorder"):
        (root / "b" / name).mkdir(parents=True, mode=0o700, exist_ok=True)
    mem = _write_exec(stub_dir / "stub_mem.py", MEM_STUB)
    brain = _write_exec(stub_dir / "stub_brain.py", BRAIN_STUB)
    return {"mem": mem, "brain": brain}


def mem_command(root, python=None):
    import sys
    python = python or sys.executable
    return "%s %s" % (python, Path(root) / "b" / "stubs" / "stub_mem.py")


def write_mem_control(root, value):
    path = Path(root) / "b" / "stub" / "mem.json"
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    path.write_text(json.dumps(value, sort_keys=True), encoding="utf-8")
    os.chmod(path, 0o600)


def write_brain_control(root, value):
    path = Path(root) / "b" / "stub" / "brain.json"
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    path.write_text(json.dumps(value, sort_keys=True), encoding="utf-8")
    os.chmod(path, 0o600)


def read_records(path):
    path = Path(path)
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out
