#!/usr/bin/env python3
"""Batch thirty-three red evidence: one rule reverted at a time, plus the new
tests run against the pre-change tree.

Two kinds of evidence, both written under batch33/:

  pre/*.txt            the new tests on the tree as it was before this batch:
                       they do not build, because the package that asks the
                       platform question did not exist;
  itemN-red.txt        one rule put back the way it was, and the test that
                       describes it failing - failing loudly if it passes;
  itemN-green.txt      the same test on the real tree.

A revert is a literal string replacement. If the pattern no longer occurs, that
is a hard failure of this script (the tree moved under it), never a skip.
"""

import os
import re
import shutil
import subprocess
import sys

from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent

HERE = os.path.dirname(os.path.abspath(__file__))
MOD = os.path.dirname(HERE)                 # .../a2a-design/a2a
OUT = os.path.join(os.path.dirname(MOD), "batch33")
PRE = os.path.join(OUT, "pre-change")
GOCACHE = str(ROOT / ".gocache")
# The copied trees are scratch: keep them outside the batch directory, which
# holds only the logs and the artifact.
TREES = "/tmp/a2a-red33"

# A copy of the tree without the per-batch directories and the caches. The
# ignore is by directory, never by name pattern: "batch[0-9]*" would also drop
# every batch33_test.go, and then every red would report "no tests to run".
def ignore_evidence(dirname, names):
    out = []
    for n in names:
        full = os.path.join(dirname, n)
        if n == ".gocache" or n.endswith(".pcap") or (n.startswith("BATCH-") and n.endswith(".md")):
            out.append(n)
        elif os.path.isdir(full) and re.fullmatch(r"batch[0-9]+[a-z]?", n):
            out.append(n)
    return out
PRE_CHANGED = [
    "internal/agenttok/agenttok.go",
    "internal/identity/identity.go",
    "internal/identity/agentkeys.go",
    "internal/enckeys/enckeys.go",
    "internal/doctor/doctor.go",
]


def run(cmd, cwd, env=None):
    e = dict(os.environ, GOCACHE=GOCACHE)
    if env:
        e.update(env)
    p = subprocess.run(cmd, cwd=cwd, env=e, shell=isinstance(cmd, str),
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return p.returncode, p.stdout


def copy_tree(dest):
    if os.path.exists(dest):
        shutil.rmtree(dest)
    shutil.copytree(MOD, dest, ignore=ignore_evidence)


def replace_one(tree, rel, old, new):
    path = os.path.join(tree, rel)
    with open(path) as f:
        s = f.read()
    n = s.count(old)
    if n != 1:
        raise SystemExit("revert pattern occurs %d times in %s (want 1): the tree moved under the script" % (n, rel))
    with open(path, "w") as f:
        f.write(s.replace(old, new))


def write(name, text):
    path = os.path.join(OUT, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    print("wrote", os.path.relpath(path, os.path.dirname(MOD)))


def main():
    os.makedirs(OUT, exist_ok=True)
    failures = []

    # ---- pre-change tree: the same new tests, against the call sites as they
    # were. The helper package is new code and stays, so the tests compile; what
    # is old is everything that asks the question, and doctor has no row at all.
    pre = os.path.join(TREES, "pre")
    copy_tree(pre)
    for rel in PRE_CHANGED:
        shutil.copyfile(os.path.join(PRE, rel), os.path.join(pre, rel))
    pcode, pout = run(["go", "test", "./internal/agenttok", "-run", "TestStart", "-count=1"], pre)
    write("pre/agenttok-on-old-call-sites.txt",
          "command: go test ./internal/agenttok -run TestStart (pre-change call sites)\n"
          "exit: %d (want non-zero)\n\n%s" % (pcode, pout))
    if pcode == 0:
        failures.append("the new agenttok tests passed against the pre-change call sites")

    pcode2, pout2 = run(["go", "test", "./internal/doctor", "-run", "TestSecretFiles", "-count=1"], pre)
    write("pre/doctor-on-old-tree.txt",
          "command: go test ./internal/doctor -run TestSecretFiles (pre-change tree)\n"
          "exit: %d (want non-zero: checkSecretFiles did not exist)\n\n%s" % (pcode2, pout2))
    if pcode2 == 0:
        failures.append("the pre-change doctor already had the secret_files check")

    # The old tree's own token tests still pass: the Unix rule is unchanged.
    pcode3, pout3 = run(["go", "test", "./internal/agenttok", "-run", "TestOperatorToken", "-count=1"], pre)
    write("pre/old-token-tests.txt",
          "command: go test ./internal/agenttok -run TestOperatorToken (pre-change call sites)\n"
          "exit: %d (want zero: the Unix rule is not what this batch changes)\n\n%s" % (pcode3, pout3))
    if pcode3 != 0:
        failures.append("the pre-change tree's own token tests did not pass")

    # ---- one rule at a time, on the current tree --------------------------
    items = [
        ("item1-red.txt", "the apply failure is ignored again", "secretfile.Write returns nil and leaves the file",
         [("internal/secretfile/secretfile.go",
           "if err := protect(path, perm, kind); err != nil {",
           "if err := protect(path, perm, kind); false && err != nil {")],
         ["go", "test", "./internal/secretfile", "-run", "TestATokenWhoseACLCannotBeAppliedIsNotWritten", "-count=1"]),
        ("item2-red.txt", "an unreadable ACL falls back to an assumed pass", "the platform's refusal is replaced by a claim",
         [("internal/secretfile/secretfile.go",
           'if errors.Is(err, ErrNoAnswer) {\n\t\treturn "", &Unavailable{Path: path, Kind: kind, Op: "read", Platform: p.Name, Err: err}\n\t}',
           'if errors.Is(err, ErrNoAnswer) {\n\t\treturn "assumed protected; the mode was not read", nil\n\t}')],
         ["go", "test", "./internal/agenttok", "-run", "TestStartRefusesWhenTheTokenACLCannotBeRead", "-count=1"]),
        ("item3-red.txt", "the ACL rule accepts every trustee", "Users with write access passes",
         [("internal/secretfile/aclpolicy.go", "if len(outsiders) > 0 {", "if false && len(outsiders) > 0 {")],
         ["go", "test", "./internal/secretfile", "-run", "TestACLVerdictNamesEveryoneOutsideTheAllowedTrustees", "-count=1"]),
        ("item4-red.txt", "doctor has no failing row for a writable secret", "a 0666 token is not a FAIL",
         [("internal/doctor/doctor.go",
           'case len(problems) > 0:\n\t\trep.add(name, Fail, "%s", strings.Join(problems, "; "))',
           'case false:\n\t\trep.add(name, Fail, "%s", strings.Join(problems, "; "))')],
         ["go", "test", "./internal/doctor", "-run", "TestSecretFilesCheckFailsOnAWorldWritableToken", "-count=1"]),
        ("item5-red.txt", "the call-site rule reports nothing", "a new 0600 writer is not caught",
         [("internal/secretfile/callsites_test.go",
           "\t\t\tif allowed {\n\t\t\t\tcontinue\n\t\t\t}", "\t\t\tif allowed || true {\n\t\t\t\tcontinue\n\t\t\t}")],
         ["go", "test", "./internal/secretfile", "-run",
          "TestTheCallSiteRuleCatchesANewSecretWriter|TestEverySecretFileGoesThroughThisPackage", "-count=1"]),
    ]

    for name, what, effect, edits, cmd in items:
        tree = os.path.join(TREES, name.replace("-red.txt", ""))
        copy_tree(tree)
        for rel, old, new in edits:
            replace_one(tree, rel, old, new)
        code, out = run(cmd, tree)
        write(name, "revert: %s\neffect: %s\ncommand: %s\nexit: %d (want non-zero)\n\n%s"
              % (what, effect, " ".join(cmd), code, out))
        if code == 0:
            failures.append("%s: the test passed with the rule reverted (%s)" % (name, what))

        gcode, gout = run(cmd, MOD)
        green = name.replace("-red.txt", "-green.txt")
        write(green, "command: %s (real tree)\nexit: %d (want zero)\n\n%s" % (" ".join(cmd), gcode, gout))
        if gcode != 0:
            failures.append("%s: the test did not pass on the real tree" % green)

    if failures:
        print("\nFAILURES:")
        for f in failures:
            print(" -", f)
        return 1
    print("\nall reds are red and all greens are green")
    return 0


if __name__ == "__main__":
    sys.exit(main())
