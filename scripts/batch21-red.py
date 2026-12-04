#!/usr/bin/env python3
"""Batch twenty-one red evidence.

For each finding: copy the current tree, revert exactly that rule (nothing
else), run that finding's test, and keep the output. A finding whose test still
passes with its rule removed is not proved, and this script exits non-zero.
"""
import os, re, shutil, subprocess, sys

from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent

SRC = str(ROOT / "a2a")
WORK = "/tmp/red21"
LOGS = str(ROOT / "batch21")
GOCACHE = str(ROOT / ".gocache")
ROSTER = "internal/roster/roster.go"


def edit(root, rel, old, new, count=1):
    p = os.path.join(root, rel)
    s = open(p).read()
    if s.count(old) != count:
        raise SystemExit("pattern %r appears %d times in %s, want %d" % (old[:70], s.count(old), rel, count))
    open(p, "w").write(s.replace(old, new))


def drop_func(rel, root, header, body_start):
    """Empty a function by inserting a return right after its first statement."""
    edit(root, rel, body_start, body_start + "\n\treturn", count=1)


# ---- item 1: a v1 document may carry an epoch and a recovery flag ----
def item1(root):
    edit(root, ROSTER,
         "\t\tif r.Epoch != 0 || r.Recovery {\n\t\t\treturn nil, fmt.Errorf(\"roster seq %d is a v1 roster",
         "\t\tif false {\n\t\t\treturn nil, fmt.Errorf(\"roster seq %d is a v1 roster")


# ---- item 2: the quorum counts labels, not key material ----
def item2(root):
    edit(root, ROSTER,
         "if other, dup := under[keyText(pub)]; dup {",
         "if other, dup := under[keyText(pub)]; dup && false {")
    edit(root, ROSTER,
         "\t\tif len(under) < 2 {",
         "\t\tif len(under) < 0 {")


# ---- item 3: a fresh node takes a document at any sequence ----
def item3(root):
    edit(root, ROSTER,
         "func (s *Store) bootstrapProblemLocked(cand *Roster) error {\n\twant := s.bootstrapSeqValue()",
         "func (s *Store) bootstrapProblemLocked(cand *Roster) error {\n\treturn nil\n\twant := s.bootstrapSeqValue()")


# ---- item 4: a signature-valid current.json is the current roster ----
def item4(root):
    edit(root, ROSTER,
         "func (s *Store) checkInstalled(raw []byte, r *Roster) error {\n\th := mustHash(raw)",
         "func (s *Store) checkInstalled(raw []byte, r *Roster) error {\n\treturn nil\n\th := mustHash(raw)")


# ---- item 5: legality against the held document, and an unverified base ----
OLD_LEGALITY = '''	if cand.Seq <= 1 {
		if s.cur != nil && s.cur.Seq == cand.Seq {
			return checkTransition(s.cur, cand)
		}
		return checkTransition(nil, cand)
	}
	base, braw, err := s.versionAtLocked(cand.Seq - 1)
	if err != nil {
		return fmt.Errorf("roster seq %d: the version it claims as its predecessor (seq %d) cannot be authenticated here (%v); refused, and no fork is recorded for it",
			cand.Seq, cand.Seq-1, err)
	}
	if bh := mustHash(braw); bh != cand.Prev {
		return fmt.Errorf("roster seq %d: it names %s as its predecessor, and the version this node holds at seq %d is %s; it is not a version of this chain, so it is refused and no fork is recorded for it",
			cand.Seq, orNone(cand.Prev), cand.Seq-1, bh)
	}
	return checkTransition(base, cand)'''

NEW_LEGALITY = '''	base := s.cur
	if s.cur == nil || cand.Seq < s.cur.Seq {
		base = nil
		if cand.Seq > 1 {
			if b, err := os.ReadFile(s.histPath(cand.Seq - 1)); err == nil {
				if r, err := Parse(b); err == nil {
					base = r
				}
			}
		}
	}
	if base == nil {
		if cand.Seq > 1 {
			return fmt.Errorf("roster seq %d: the version it would supersede (seq %d) is not in this node's history, so it cannot be shown to be a legal successor; refused, and no fork is recorded for it", cand.Seq, cand.Seq-1)
		}
		return nil
	}
	return checkTransition(base, cand)'''


def item5(root):
    edit(root, ROSTER, OLD_LEGALITY, NEW_LEGALITY)


# ---- item 6: held means "the copy in history", and the paths differ ----
def item6(root):
    edit(root, ROSTER,
         "func (s *Store) heldLocked(seq uint64) ([]byte, bool) {\n\tif s.cur != nil && seq == s.cur.Seq {\n\t\treturn s.raw, true\n\t}",
         "func (s *Store) heldLocked(seq uint64) ([]byte, bool) {")


# ---- item 7: the marker keeps two hashes and no competitor ----
def item7(root):
    edit(root, ROSTER,
         "\t\tCompetitorSeq:  cand.Seq,\n\t\tCompetitorHash: h,\n\t\tCompetitor:     append([]byte(nil), raw...),\n",
         "")


# ---- item 8: a resolution clears a marker and explains a break on its hash alone ----
def item8(root):
    edit(root, ROSTER,
         "\t\tif r.ResolutionHash != h {\n\t\t\tcontinue\n\t\t}\n\t\tswitch {",
         "\t\tif r.ResolutionHash != h {\n\t\t\tcontinue\n\t\t}\n\t\treturn true, \"\"\n\t\tswitch {")
    edit(root, ROSTER,
         "\t\trr, err := Parse(b)\n\t\tif err != nil || rr.Epoch != r.Epoch || rr.Prev != expect {",
         "\t\trr, err := Parse(b)\n\t\tif err != nil {")


# ---- item 9: a baseline is authoritative on the install's word ----
def item9(root):
    p = os.path.join(root, ROSTER)
    s = open(p).read()
    start = s.index("\tback, rerr := os.ReadFile(s.histPath(bl.Seq))")
    end = s.index("\tbl.InstalledHash, bl.ReadbackHash = h2, readback\n")
    open(p, "w").write(s[:start] + s[end + len("\tbl.InstalledHash, bl.ReadbackHash = h2, readback\n"):])


# ---- item 10: the rotation decision is made once, before the fetch ----
def item10(root):
    edit(root, ROSTER,
         "\t// fetch; the window it measures may have run out since. It is re-evaluated\n\t// here, under the lock that publishes (batch twenty-one, item 10), so a\n\t// document cannot be published on a decision that is no longer true.\n\tif err := candidateSignerProblem(cand, s.kr); err != nil {\n\t\treturn false, err\n\t}\n",
         "")


# ---- item 11: only the version that becomes current is accounted for ----
def item11(root):
    edit(root, ROSTER,
         "\trecs, err := s.rotationRecordsLocked(versions)",
         "\trecs, err := s.rotationRecordsLocked(versions[len(versions)-1:])")


# ---- item 12: the retirement is written after the publication ----
def item12(root):
    edit(root, ROSTER,
         "\tundoRot, err := s.writeRotationsLocked(recs)\n\tif err != nil {\n\t\treturn err\n\t}\n\tvar created []string",
         "\tundoRot := func() {}\n\tvar created []string")


# ---- item 13a: a start time in the future is read as no time passed ----
def item13a(root):
    edit(root, ROSTER,
         "\t\t\tif kr.RotationStart.After(now) {",
         "\t\t\tif false {")


# ---- item 13b: an unrecordable pin state is skipped ----
def item13b(root):
    edit(root, ROSTER,
         "\t\t\t\tif len(next) != ed25519.PublicKeySize || len(cur) != ed25519.PublicKeySize {\n\t\t\t\t\treturn nil, fmt.Errorf(\"roster seq %d is signed by the declared successor of %q, and this node cannot record that retirement (%s pins incomplete); refusing to publish a rotation that would not be written down\", cand.Seq, id, id)\n\t\t\t\t}",
         "\t\t\t\tif len(next) != ed25519.PublicKeySize || len(cur) != ed25519.PublicKeySize {\n\t\t\t\t\tcontinue\n\t\t\t\t}")


ITEMS = [
    (1, "TestAV1RosterCarryingAnEpochIsRefused", [item1]),
    (2, "TestAQuorumOfLabelsIsNotAQuorumOfKeys", [item2]),
    (3, "TestAFreshNodeRefusesAnArbitraryChainPosition", [item3]),
    (4, "TestACurrentFileThatWasNeverInstalledIsRefused", [item4]),
    (5, "TestForkLegalityComparesAgainstTheBaseTheCandidateNames", [item5]),
    (6, "TestTheDocumentThisNodeHoldsIsNotAForkOnEitherPath", [item6]),
    (7, "TestTheForkMarkerCarriesTheCompetitor", [item7]),
    (8, "TestAResolutionClearsOnlyTheForkItResolves|TestAResolutionExplainsOnlyTheBreakItEnds", [item8]),
    (9, "TestABaselineIsAuthoritativeOnlyAfterTheReadback", [item9]),
    (10, "TestTheRotationWindowIsMeasuredAgainAtCommit", [item10]),
    (11, "TestACatchUpAccountsForTheRotationItPassesThrough", [item11]),
    (12, "TestAPublicationWhoseRetirementCannotBeWrittenDoesNotHappen", [item12]),
    (13, "TestAFutureRotationStartIsNotAnExtension|TestARotationThatCannotBeRecordedIsRefused", [item13a, item13b]),
]


def main():
    os.makedirs(LOGS, exist_ok=True)
    failures = []
    for num, test, reverts in ITEMS:
        root = os.path.join(WORK, "item%d" % num)
        shutil.rmtree(root, ignore_errors=True)
        shutil.copytree(SRC, root, ignore=shutil.ignore_patterns(".gocache"))
        for rev in reverts:
            rev(root)
        env = dict(os.environ, GOCACHE=GOCACHE)
        out = subprocess.run(
            ["go", "test", "./internal/roster/", "-count=1", "-run", "^(" + test + ")$", "-v"],
            cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        log = os.path.join(LOGS, "item%d-red.txt" % num)
        open(log, "w").write(out.stdout)
        # A red is a failing run; a passing run means the rule was not needed.
        if out.returncode == 0:
            failures.append((num, "still passes with its rule reverted"))
            print("item %2d: RED NOT SHOWN (test still passes)" % num)
        elif "cannot use" in out.stdout or "build failed" in out.stdout or "[build failed]" in out.stdout:
            failures.append((num, "does not compile after the revert"))
            print("item %2d: REVERT BROKE THE BUILD" % num)
        else:
            print("item %2d: red (%s)" % (num, test))
    if failures:
        print("\nFAILED:", failures)
        return 1
    print("\nall thirteen reds shown")
    return 0


if __name__ == "__main__":
    sys.exit(main())
