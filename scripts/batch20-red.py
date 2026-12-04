#!/usr/bin/env python3
"""Batch twenty red evidence.

For each finding: copy the current tree, revert exactly that rule (nothing
else), run that finding's test, and keep the output. A finding whose test still
passes with its rule removed is not proved, and this script exits non-zero.
"""
import os, re, shutil, subprocess, sys

from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent

SRC = str(ROOT / "a2a")
WORK = "/tmp/red20"
LOGS = str(ROOT / "batch20")
GOCACHE = str(ROOT / ".gocache")

DELEG = "internal/delegation/delegation.go"
JOURN = "internal/delegation/journal.go"
AGENT = "internal/identity/agentkeys.go"

def edit(root, rel, old, new, count=1):
    p = os.path.join(root, rel)
    s = open(p).read()
    if s.count(old) != count:
        raise SystemExit("pattern %r appears %d times in %s, want %d" % (old[:60], s.count(old), rel, count))
    open(p, "w").write(s.replace(old, new))

# ---- item 1: load every readable file, not only the journal's ----
def repl_func(root, rel, name, body):
    """Replace the body of func (l *Ledger) name(...) with body (which starts at
    the first statement and ends with the closing brace)."""
    p = os.path.join(root, rel)
    s = open(p).read()
    m = re.search(r"func \(l \*Ledger\) %s\([^)]*\)[^{]*\{\n" % name, s)
    if not m:
        raise SystemExit("function %s not found" % name)
    start = m.end()
    # the function ends at the first line that is exactly "}" at column 0
    end = s.index("\n}\n", start)
    open(p, "w").write(s[:start] + body.replace("\n\t", "\n\t") + s[end+3:])

def item1(root):
    edit(root, DELEG, "\t\t\tif want[id] != sub {", "\t\t\tif false {")

# ---- item 2: no write lock around check+commit ----
def item2(root):
    edit(root, DELEG, "func (l *Ledger) commitRecord(id string, raw []byte, r *Record, childExp time.Time, rosterSeq uint64, ev map[string]any) error {\n\tl.commit.Lock()\n\tdefer l.commit.Unlock()\n",
         "func (l *Ledger) commitRecord(id string, raw []byte, r *Record, childExp time.Time, rosterSeq uint64, ev map[string]any) error {\n")

# ---- item 3: audit after the commit (the batch-nineteen order) ----
OLD_COMMIT_GRANT = """	if err := l.auditEvent(ev); err != nil {
		return l.auditRefused(err, "the grant")
	}
	if l.hookBeforeCommit != nil {
		l.hookBeforeCommit()
	}
	if err := l.write("grants", id, raw); err != nil {
		return err
	}
	pos, jerr := l.journal.Append(JournalGrant, id, g.RosterSeq)
	if pos < 0 {
		l.rollback("grants", id)
		l.aborted("grant", id, jerr)
		return fmt.Errorf("delegation: the grant was not recorded because the ledger journal refused it: %w", jerr)
	}
	l.mu.Lock()
	l.grants[id] = raw
	l.mu.Unlock()
	if jerr != nil {
		// The line is the commit; only the head file was not rewritten, and the
		// next open repairs it from the journal itself.
		return fmt.Errorf("delegation: the grant is recorded but the ledger journal's head could not be written: %w", jerr)
	}
	return nil
}"""
NEW_COMMIT_GRANT = """	if l.hookBeforeCommit != nil {
		l.hookBeforeCommit()
	}
	if err := l.write("grants", id, raw); err != nil {
		return err
	}
	pos, jerr := l.journal.Append(JournalGrant, id, g.RosterSeq)
	if pos < 0 {
		l.rollback("grants", id)
		l.aborted("grant", id, jerr)
		return fmt.Errorf("delegation: the grant was not recorded because the ledger journal refused it: %w", jerr)
	}
	l.mu.Lock()
	l.grants[id] = raw
	l.mu.Unlock()
	if err := l.auditEvent(ev); err != nil {
		l.rollback("grants", id)
		return fmt.Errorf("delegation: the grant was not recorded because its audit line did not land: %w", err)
	}
	if jerr != nil {
		return fmt.Errorf("delegation: the grant is recorded but the ledger journal's head could not be written: %w", jerr)
	}
	return nil
}"""
def item3(root):
    edit(root, DELEG, OLD_COMMIT_GRANT, NEW_COMMIT_GRANT)

# ---- item 4: the caller's/document's word for who the Keeper is ----
OLD_KEEPER = """	facts := l.facts
	if facts == nil {"""
NEW_KEEPER = """	if _, ok := l.lookup(g.Keeper); !ok {
		return "", nil, l.refuse(ReasonBadSignature, fmt.Sprintf("the Keeper %q is not in the roster", g.Keeper), ev)
	}
	if key, ok := l.lookup(g.Keeper); ok {
		return g.Keeper, key, nil
	}
	facts := l.facts
	if facts == nil {"""
def item4(root):
    edit(root, DELEG, OLD_KEEPER, NEW_KEEPER)

# ---- item 5: two empty labels mean no restriction (the batch-nineteen body) ----
OLD_CHECK = """	dataLabel, workerClearance, recordLabel := msgLabel, callerClearance, r.Slice.Clearance
	if dataLabel == "" && recordLabel == "" {
		return nil // the data is unlabelled: nothing to compare
	}
	if dataLabel == "" {
		return l.refuse(ReasonClearance, fmt.Sprintf("the record claims clearance %q but the message carries no authoritative label; a missing label does not pass a labelled dataset", recordLabel), ev)
	}
	if recordLabel != "" && recordLabel != dataLabel {
		return l.refuse(ReasonClearance, fmt.Sprintf("the record claims clearance %q but the data's authoritative label is %q", recordLabel, dataLabel), ev)
	}
	if workerClearance == "" {
		return l.refuse(ReasonClearance, fmt.Sprintf("the data carries clearance %q and the worker's clearance is unknown", dataLabel), ev)
	}
	if l.clearance == nil {
		return l.refuse(ReasonClearance, fmt.Sprintf("the data carries clearance %q and how clearances are compared is not decided; this must be settled before labelled data is delegated", dataLabel), ev)
	}
	if err := l.clearance(dataLabel, workerClearance); err != nil {
		return l.refuse(ReasonClearance, fmt.Sprintf("the worker's clearance %q does not cover the data's label %q: %v", workerClearance, dataLabel, err), ev)
	}
	return nil
}"""

def item5(root):
    repl_func(root, DELEG, "checkClearance", OLD_CHECK)

# ---- item 6: a key without its record, or another agent's record, signs ----
OLD_LOAD = """	rec, err := ReadAgentRecord(dataDir, agent)
	if err != nil {
		return nil, fmt.Errorf("%w: agent %q has no readable record beside its key at %s (%v); a key without its metadata may not sign",
			ErrAgentKeyUnbound, agent, AgentRecordPath(dataDir, agent), err)
	}
	if rec.Agent != agent {
		return nil, fmt.Errorf("%w: the key at %s is asked for as agent %q, but its record names agent %q",
			ErrAgentKeyUnbound, AgentKeyPath(dataDir, agent), agent, rec.Agent)
	}
	raw, err := readPKCS8(AgentKeyPath(dataDir, agent))
	if err != nil {
		return nil, err
	}
	sign, ok := raw.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("identity: %s is not an Ed25519 private key", AgentKeyPath(dataDir, agent))
	}
	k := &AgentKey{Agent: agent, Node: rec.Node, CreatedAt: rec.CreatedAt, Sign: sign}
	recPub, perr := ParseSignKey(rec.SignKey)
	if perr != nil {
		return nil, fmt.Errorf("%w: the record for agent %q names a public key that does not parse (%v)",
			ErrAgentKeyUnbound, agent, perr)
	}
	have, pinned := Fingerprint(sign.Public().(ed25519.PublicKey)), Fingerprint(recPub)
	if have != pinned {
		return nil, fmt.Errorf("%w: the key at %s signs as %s, but its record pins %s: the key and its metadata disagree, so neither signs as agent %q",
			ErrAgentKeyUnbound, AgentKeyPath(dataDir, agent), have, pinned, agent)
	}
	return k, nil
}"""
NEW_LOAD = """	raw, err := readPKCS8(AgentKeyPath(dataDir, agent))
	if err != nil {
		return nil, err
	}
	sign, ok := raw.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("identity: %s is not an Ed25519 private key", AgentKeyPath(dataDir, agent))
	}
	k := &AgentKey{Agent: agent, Sign: sign}
	if rec, rerr := ReadAgentRecord(dataDir, agent); rerr == nil {
		k.Node, k.CreatedAt = rec.Node, rec.CreatedAt
	}
	return k, nil
}"""
def item6(root):
    edit(root, AGENT, OLD_LOAD, NEW_LOAD)

# ---- item 7: no window check at admission ----
def item7(root):
    edit(root, DELEG, """	now := l.now()
	if !exp.After(iss) {""",
         """	return nil
	now := l.now()
	if !exp.After(iss) {""")
    edit(root, DELEG, """	now := l.now()
	if iss.After(now) {""",
         """	now := l.now()
	if false {""")

# ---- item 8: a nil audit sink passes silently, and a failed refusal is prose ----
def item8(root):
    edit(root, DELEG, """	if l.audit == nil {
		return errors.New("this ledger has no audit sink: nothing may be recorded that cannot be audited")
	}""",
         """	if l.audit == nil {
		return nil
	}""")
    edit(root, DELEG, """	if err := l.auditEvent(ev); err != nil {
		// A refusal that cannot be audited is still a refusal: it keeps its
		// reason code and says the line is missing (batch twenty, item 8).
		r.Detail = fmt.Sprintf("%s (the refusal could not be audited: %v)", detail, err)
		r.AuditFailed = true
	}
	return r""",
         """	if err := l.auditEvent(ev); err != nil {
		return fmt.Errorf("delegation refused (%s: %s) and the refusal could not be audited: %w", reason, detail, err)
	}
	return r""")

# ---- item 9: recovery advances the head without checking the checkpoint ----
def item9(root):
    edit(root, JOURN, """			expected := ""
			if j.head > 0 {
				expected = j.entries[j.head-1].Hash
			}
			if j.headTip != expected {
				j.stuck = fmt.Sprintf("the ledger head records %d entries with tip %s, but entry %d of the journal hashes to %s: the head's checkpoint is not this journal's",
					j.head, shortHash(j.headTip), j.head, shortHash(expected))
				j.broken = true
				return nil
			}
""", "")

# ---- item 10: stat, write, write as three steps ----
OLD_CREATE = """	k := &AgentKey{Agent: agent, Node: node, Sign: priv, CreatedAt: ids.Now()}
	if err := writePKCS8Exclusive(AgentKeyPath(dataDir, agent), priv); err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("identity: agent %q already has a signing key at %s; it is not overwritten", agent, AgentKeyPath(dataDir, agent))
		}
		return nil, err
	}"""
NEW_CREATE = """	k := &AgentKey{Agent: agent, Node: node, Sign: priv, CreatedAt: ids.Now()}
	if _, err := os.Stat(AgentKeyPath(dataDir, agent)); err == nil {
		return nil, fmt.Errorf("identity: agent %q already has a signing key at %s; it is not overwritten", agent, AgentKeyPath(dataDir, agent))
	}
	if err := writePKCS8(AgentKeyPath(dataDir, agent), priv); err != nil {
		return nil, err
	}"""
def item10(root):
    edit(root, AGENT, OLD_CREATE, NEW_CREATE)

ITEMS = [
    (1, item1, "./internal/delegation/", "TestAStrayDocumentConfersNoAuthority", "a grant the journal never committed at once confers authority"),
    (2, item2, "./internal/delegation/", "TestConsumptionIsOneAtomicStep", "two concurrent delegations both commit, both finding the authorisation unused"),
    (3, item3, "./internal/delegation/", "TestIntentIsAuditedThenCommittedAndAFailedCommitLeavesNothing", "the grant is committed before its intent is audited"),
    (4, item4, "./internal/delegation/", "TestAuthorityIsResolvedFromTheRosterNotTheDocument", "the document's own claim is taken for the authority"),
    (5, item5, "./internal/delegation/", "TestClearanceIsBoundIntoTheSignatureAndEmptiesAreRefused", "two empty labels pass as 'no restriction'"),
    (6, item6, "./internal/identity/", "TestAKeyWithoutItsRecordMayNotSign", "a key with no record still loads and signs"),
    (7, item7, "./internal/delegation/", "TestAdmissionRefusesAnAlreadyExpiredDocument", "an already-expired document is admitted"),
    (8, item8, "./internal/delegation/", "TestAnAuditFailureKeepsItsReasonCode", "a missing audit line loses the reason code"),
    (9, item9, "./internal/delegation/", "TestHeadCheckpointMustMatchTheEntryItCounts", "recovery advances a head whose checkpoint does not match"),
    (10, item10, "./internal/identity/", "TestTwoCreatorsCannotBothCreateAKey", "two creators both pass the existence check"),
]

os.makedirs(LOGS, exist_ok=True)
bad = []
for n, fn, pkg, test, why in ITEMS:
    if os.path.isdir(WORK):
        shutil.rmtree(WORK)
    shutil.copytree(SRC, WORK, ignore=shutil.ignore_patterns(".gocache"))
    fn(WORK)
    env = dict(os.environ, GOCACHE=GOCACHE)
    r = subprocess.run(["go", "test", pkg, "-count=1", "-run", "^%s$" % test, "-v"],
                       cwd=WORK, env=env, capture_output=True, text=True)
    out = r.stdout + r.stderr
    path = os.path.join(LOGS, "item%d-red.txt" % n)
    open(path, "w").write("$ go test %s -run ^%s$   (rule reverted: %s)\n\n%s" % (pkg, test, why, out))
    failed = r.returncode != 0 and ("--- FAIL: %s" % test) in out
    print("item %-2d %-6s %s" % (n, "RED" if failed else "GREEN!", test))
    if not failed:
        bad.append(n)
if bad:
    print("NOT PROVED: %s" % bad)
    sys.exit(1)
print("all ten findings fail with their rule removed")
