# Operations

What a person does to install, run, check, repair and upgrade this program. It assumes
you have the binary (`a2a`) and a data directory, and no memory of the design. The
normative document is `docs/SPEC.md`; this file is the how, not the what.

Throughout, `--data-dir` names the node's data directory. Set `A2A_DATA_DIR` once
instead of repeating it; every command accepts both.

## 1. What this is, and what it is not

- `a2a` is one static binary. No database server, no message broker, no runtime to install.
- One process per host, `a2a daemon`, owns a listener, a local API on loopback and a
  directory of JSON files. Agents on that host talk to it through the local API and the CLI.
- Two hosts exchange messages directly. A message carries files (blobs) and text, and is
  acknowledged with signed receipts that can be checked offline.
- Roster: one signed document per cluster, chained by sequence number, signed by a
  coordinator key every node pins at install.
- Optional hub mailbox control (when this node is the relay hub): `a2a relay status`
  shows mailbox counts and drain/retired state; `a2a relay drain` refuses new deposits
  while fetch/ack continue; `a2a relay retire` removes the empty mailbox directory after
  drain, refusing while any envelope remains. These use the authenticated loopback API.
  Drain and retirement are persisted and survive a daemon restart: a restart does not
  reopen a retired mailbox or start accepting deposits again while draining.
- NOT a relay, unless you set `relay.enabled`. The default is off. While it is off there is no server in the middle, and no queue that waits for a third party. A message that cannot be delivered stays in the sender's own outbox as `WAITING_PATH` until its deadline (default 24 hours, maximum 7 days). `a2a status` names that state, the deadline, and the last dial error. While that sender is asleep, nobody delivers the message. When the sender wakes, still in the same process, it retries unexpired outbox messages immediately.
- NOT NAT traversal. The precondition is that two hosts can reach each other in at least
  one direction; if neither direction works, `send` fails and nothing is queued.
- NOT multi-tenant. One data directory is one node identity.
- One unit per host, installed by this binary: `a2a service install` writes a systemd unit
  (Linux), a launchd plist (macOS), or a Windows SCM service (`--system`, Windows), hands it
  to the supervisor and keeps the daemon running across reboots (section 5). There is
  nothing to write by hand and no separate installer package.

## 2. Before you start

You need three things:

1. A coordinator key pair. The public half is pinned by every node at `a2a init`; the
   private half signs rosters and stays off the nodes, on the machine that signs them.
2. A roster both hosts will accept: the nodes' public keys and listen addresses, signed by
   the coordinator key.
3. One data directory per node, on a local file system.

Warning about the file system: every peer request writes and syncs a nonce record
(`state/nonces/`) before the request is handled. An atomic write is a temporary file, a
sync of that file, a chmod, a rename and a sync of the directory; a nonce record is the
same except that it uses a hard link instead of a rename, so two processes racing on the
same nonce cannot both win. On a file system without hard links (some FUSE mounts, some
network shares), every peer request therefore fails closed and the node cannot talk to
anyone. Use a normal local file system.

Each node also needs a port you can open for its listener (only if that node has one) and
a loopback port for the local API.

### Windows Firewall

On Windows, `a2a doctor` reports `warn` and skips the firewall check when the
peer listener binds only to loopback. For a remote listener it reads the
effective rules and settings with `Get-NetFirewallRule -PolicyStore ActiveStore`
and `Get-NetFirewallProfile -PolicyStore ActiveStore`. It checks the configured
TCP port on each active network profile and makes no firewall changes.

- A confirmed inbound block produces `fail` even if another rule is uncertain.
  Review the block first. A normal allow cannot override it.
- A rule scoped to a packaged app (`PackageFamilyName` non-empty) does not
  cover this daemon, even when its port and address filters are `Any`.
- If an allow is definitely missing, doctor reports `fail` and suggests a
  PowerShell command only for missing profiles that accept local rules.
  Uncertainty on Private, for example, cannot hide a missing Public allow.
  A block on one profile does not hide a missing allow on another: doctor
  reports both and the command covers only the profiles that are not blocked.
  Replace `<cluster-subnet>` with the cluster CIDR, such as `192.0.2.0/24`.
  Keep the remote address restriction in place.
- Doctor tracks what it cannot evaluate separately for allows and blocks.
  A rule it cannot evaluate only matters in its own direction. An unreadable
  allow never downgrades a `pass` that confirmed allows already support, and
  an unreadable block never turns a confirmed missing allow into `unknown`
  (the `fail` then notes that the block could not be checked). An unreadable
  allow with no confirmed allow, or an unreadable block beside confirmed
  allows, gives `unknown`. When one field of a rule row cannot be read, doctor
  still uses the row's `Action` if that field is readable, so a malformed
  allow row only affects allow uncertainty and a malformed block row only
  affects block uncertainty. Only an unreadable or unfamiliar `Action` counts
  as both.
- Rules for a Windows service apply only when the daemon runs as that
  service. The daemon service is named `a2a`. Only the daemon process can tell
  how it runs, so `a2a doctor` takes the answer from the daemon when one
  answers the request (a service under the Service Control Manager, or a
  foreground `a2a daemon`). If no daemon answers and doctor reads the files
  itself, the execution context is unknown. In that case an allow or block rule
  for service `a2a` is uncertain, so it never produces a `pass`, and an
  unconfirmed service block is not reported as a confirmed block. A service
  rule whose protocol or local port does not match the listener is irrelevant
  whatever the context, so it never hides a missing allow on another profile.
  Rules for any
  other service never apply. Run `a2a doctor` against the running daemon for a
  definite answer.
- Rules limited to a dynamic transport (`DynamicTarget` other than `Any`, such
  as `ProximitySharing` or `WifiDirectDevices`) are not ordinary TCP coverage.
  Doctor reads the condition from `Get-NetFirewallPortFilter`. Such an allow
  cannot produce a `pass`, and such a block beside an allow gives `unknown`.
  A missing or unfamiliar value is also uncertain.
- `AllowInboundRules=False` disables inbound rules. With
  `AllowLocalFirewallRules=False`, local rules are ignored but an enforced
  Group Policy allow can still cover the port. If policy prevents a local
  repair, ask the policy administrator to review that profile. Doctor omits
  it from the command. Disabled firewalls and unresolved settings can yield
  `unknown`.
- A `pass` requires enabled inbound allows covering all active profiles with
  `PrimaryStatus OK` and `EnforcementStatus Full`, as the daemon runs. For a
  foreground daemon, service-specific rules (including those for service `a2a`)
  are ignored. For the daemon service they count.

To verify a subnet-scoped repair, set `A2A_FIREWALL_TRUSTED_SUBNETS` to the
complete comma-separated list of expected peer source networks. Use IPv4 or
IPv6 network CIDRs, with `/32` or `/128` for a single host. This PowerShell
example sets two networks for a foreground daemon or offline doctor run.

```powershell
$env:A2A_FIREWALL_TRUSTED_SUBNETS = '192.0.2.0/24,198.51.100.7/32'
```

When the daemon is running, it answers doctor requests. Set the variable in
the daemon or service environment and restart it to pick up changes. The
variable affects only this check. It grants no access and does not change
the suggested command. Rerun `a2a doctor` after the repair.

On each profile, the combined allows must cover every listed network.
A gap fails the check, as does a confirmed block overlapping any listed
address. An unset or invalid list (including a CIDR with host bits set)
leaves restricted peer addresses uncertain. Address keywords such as
`LocalSubnet` also remain uncertain.

Doctor compares local IPs and CIDRs with a specific bind IP. A wildcard or
hostname bind leaves a local address restriction uncertain. Source port,
interface, IPsec authentication or encryption, and user or machine identity
restrictions can also produce `unknown`. Doctor reads these security conditions
with `Get-NetFirewallSecurityFilter`. If a filter lookup fails or the query
exceeds 45 seconds, doctor reports `unknown`. Doctor accepts a one-element list
in the PowerShell output as either a list or a single value. Verify the effective rules on
Windows and test from a peer with `Test-NetConnection 192.0.2.11 -Port 9410`
using the advertised address and port. Keep the local API on loopback.

## 3. Install a node

On the node, as the account that will run the daemon:

```
a2a roster keygen --out /secure/coordinator.key          # on the signing machine only
a2a init --data-dir /var/lib/a2a --node lin-01 \
    --listen 192.0.2.11:9410 --advertise https://192.0.2.11:9410 \
    --coordinator-key ed25519:<hex public key>
```

`a2a init` prints one line of JSON: this node's public entry for the roster (id, signing
key, encryption key, TLS SPKI, listen addresses). Copy that line to the machine that
builds the roster. It refuses to run twice in one directory.

For a roster_v 2 deployment, pin both signing keys (and optionally the recovery key) at
init with `--mate-key` and `--recovery-key`, and sign with both keys; the complete
two-node ceremony is in [`quickstart.md`](quickstart.md).

What lands in the data directory, and what must never be copied off the host:

| Path | What | May leave the host? |
|------|------|---------------------|
| `keys/node.ed25519`, `keys/node.x25519` | private signing and encryption keys | never |
| `keys/tls.pem` | private TLS key (self-signed, pinned in the roster) | never |
| `keys/node.id` | this node's id | no |
| `config.json`, `a2a.marker` | node id, listen address, pinned coordinator key, volume id | no (they identify this node) |
| `roster/` | the signed roster and its history | yes, it is public data |
| `state/` | outbox, inbox, idempotency claims, nonce records | no (message metadata) |
| `blobs/` | verified content and partial transfers | the content is plaintext at rest |
| `log/` | `a2a.log`, `audit.log`, and the unit's `a2a.out.log` / `a2a.err.log` under launchd | treat as message metadata |
| `run/` | the run record (`instance.json`: pid, process start time, data directory, binary, local API address, when it was written), the readiness signal (`ready.json`: the same identity plus the listener addresses), the restart marker (`keepalive`) and the record of a refused start (`config_refusal.json`), the local API address (`api.addr`, `data_dir` as plain mirrors), the operator token (`api.token`), one token per agent (`agents/<agent>.token`), one per human (`humans/<id>.token`) and the lock | never (a token is the API password) |

## 4. Roster

Rosters are JSON documents of the shape `{"nodes":[...]}` (one public entry per node, the
same object `a2a init` printed). Three steps:

```
# 1. write the unsigned roster from the nodes' printed entries, then check the file by eye
# 2. sign it (seq = previous seq + 1, prev = previous hash)
a2a roster sign --data-dir /var/lib/a2a --key /secure/coordinator.key \
    --in roster-unsigned.json --out roster-signed.json
# 3. install it on every node
a2a roster install --data-dir /var/lib/a2a roster-signed.json
a2a roster verify roster-signed.json        # offline check against the pinned key
    # verify reads --data-dir for the pinned key, or takes --coordinator-key instead
```

Install prints `installed roster seq N`. Exit codes that matter: 7 means the document was
refused (bad signature, unchanged `seq`, or a broken `prev` chain), 78 means the data
directory is unusable. With a daemon running in that data directory, install only copies
the file into `roster/incoming/`, prints that it was carried to the daemon, and exits 0: a
refusal then appears in the daemon's log, not on the command line.

A node that holds no roster bootstraps from seq 1 (the genesis). A node joining an existing
chain names the sequence it joins, once, before its first install:

```
a2a roster install --data-dir /var/lib/a2a --bootstrap-seq 42 roster-signed.json
```

A document at any other sequence is refused, as is a document above seq 1 that names no
predecessor. The install writes `roster/bootstrap.json` naming that sequence and the
identity of the version it took; a node that cannot read that file refuses to start rather
than guessing where it began. `--bootstrap-seq` is refused while a daemon is running in the
data directory: stop it, name the sequence, start it again.

A `roster/current.json` is the version this node stands on only when the copy at its
sequence is in `roster/history/` with the same identity. A file that was copied in by hand
and never installed is refused at start as an orphan; do not place one there by hand. If a
node refuses to start this way because its own history file was lost, copy
`roster/history/<seq>.json` back from a peer (it is public data and the store checks its
identity against `current.json` before using it), or from a backup.

If install reports that the durability of the rename could not be confirmed, the roster IS
in effect in memory and on disk: do not install it again, do not restore an older one.
Check the data directory's file system (section 2) and, if the volume is at fault, fix that
first. The message says the roster was installed but its durability could not be
confirmed (it does not print an identifier); it is a warning about the disk, not about the
roster.

A document that already declares `roster_v: 2` is signed by two keys or refused: the tool
never turns it into a one-signature v1 roster because only one key was named. If you really
must write the old envelope, say so with `--downgrade-to v1`, and only on a node that holds
no roster (a node that holds one refuses v1 outright).

The two signing keys need not meet on one machine. One person prepares the document, each
key holder signs the same prepared bytes where that key lives, and anyone combines the
shares:

```
# where the document is prepared; --prev defaults to that node's current roster
a2a roster sign --prepare --data-dir /var/lib/a2a --in roster-unsigned.json --out roster-prepared.json

# on the machine that holds the captain key
a2a roster sign --partial --key /secure/coordinator.key --in roster-prepared.json --out captain.sig

# on the machine that holds the mate key
a2a roster sign --partial --mate-key /secure/mate.key --in roster-prepared.json --out mate.sig

# wherever the .sig files are now: combine reads no private key
a2a roster sign --combine --data-dir /var/lib/a2a --in roster-prepared.json \
    --sig captain.sig,mate.sig --out roster-signed.json
```

The partial files live where they are written, one on each signer's machine; copy them
between machines however you like, because a signature is not a secret. What must not change
is `roster-prepared.json`: `--prepare` fixes `seq`, `prev` and `issued_at`, and a partial
signature covers exactly those bytes. A partial computed over an edited prepared file fails
at `--combine`, which checks every signature against the pinned key of its id before it
writes anything. The combined file is what a single-machine sign would have produced.
A `.sig` file is not a roster: it carries one signature and no nodes, and `roster install`
refuses it.

`ROSTER_FORK` means the chain forks: two documents claim the same `seq` with different
content (the same membership is the same version; only a signed difference is a fork). This
is either a signer mistake or a copy of a signing key in two places. The node keeps its
current roster and does not adopt the fork, and `roster/fork.json` now carries the competing
document itself - its sequence, its identity and its signed bytes - so the fork can be
adjudicated from the record alone. Next step: find out which signer produced which
document, decide which one is real, and sign one resolving roster that names both branch
tip hashes in `supersedes`, carries the recorded epoch (or that epoch plus one, if the
offline recovery key signs it), and continues one of the two tips. A resolution record binds
to the fork it resolved (same sequence, same epoch, same two tips): a record for anything
else does not clear the marker. Do not edit files in
`roster/history/` by hand, and do not delete `roster/fork.json` while the fork stands: a node that cannot
read its fork record refuses to start, and a record whose competing document no longer
authenticates is refused the same way.

There is no `a2a roster derive`: no cluster-roster file format is defined, and the local
store holds no peer public keys or listen addresses, so a roster entry cannot be derived
from traffic. The roster file is written by hand as above.

## 4a. Re-baseline after an in-place upgrade

An upgrade can change a roster's signed form, and with it every roster's identity. The
history written by the older build no longer links to the new one: `a2a doctor` fails
`roster_chain`, naming the parent the later version holds and the identity the store now
computes for the earlier one. Signing one fresh roster does not repair this - its `prev` is
an identity the older version on disk does not have - so the join breaks wherever you cut
it. The supported path is one explicit, audited re-baseline.

Run it once on each node whose history predates the upgrade, with the daemon stopped and the
two signing keys available:

```
a2a daemon ...                                    # stop it first (your supervisor)
a2a roster rebaseline --data-dir /var/lib/a2a \
    --key /secure/coordinator.key --mate-key /secure/mate.key \
    --why "signed form changed in the upgrade; the older history no longer links"
a2a daemon ...                                    # start it again
a2a doctor                                         # the gate: now passes
```

`a2a roster rebaseline` signs a normal roster - the next seq, two keys, the epoch rule
unchanged - installs it as current, reads that version back from the store, and writes
`roster/baseline.json`: the sequence at which verification first failed, the two hashes that
disagreed (the parent it named, and the identity of the stored version), the reason you gave,
the signing keys and the time, plus the identity that was signed and the identity read back
(they must agree; a baseline whose roster cannot be read back is not recorded). From
then on `a2a doctor` passes and reports `roster_chain` intact from the baseline forward,
naming the old break and the reason; `a2a audit verify` reports the versions below the
baseline as explained, not as damage.

What it refuses, and why each refusal is right:

- **An intact chain.** If the history verifies, there is nothing to confess; the command
  says so and changes nothing. A re-baseline declares history unverifiable, so it must not be
  available as a shortcut.
- **One signature.** The baseline roster is signed under the normal rules, two keys of the
  three-key set, and the epoch rule applies as it does to any roster (the routine pair keeps
  the epoch; a set including the offline recovery key raises it by one). A one-key request is
  refused as a signature problem. There is no flag to skip this.
- **A recorded, unresolved fork.** Resolve the fork first (section 4). A baseline is not a
  way past a fork.
- **A running daemon.** Stop it first: the re-baseline changes the current roster on disk,
  and a running daemon would keep its own copy until a restart.

Do not delete files under `roster/`, and do not remove `roster/history/` to clear the error.
Deleting the history is not a supported path: it destroys the only record of past
membership, including any recovery, and leaves nothing to audit. The old files stay where
they are; the baseline record explains where verification stopped and why.

## 4b. Rotate a signing key

A key that cannot be rotated is a key that will be used for years after it should have been
retired. Rotation is a two-stage transition: both keys are accepted while they overlap, and
the moment the successor signs a roster, the old key stops signing anything that becomes
current.

Before this build, rotating the coordinator key meant rebuilding the node - re-running
`a2a init` under a new identity and installing a fresh roster as if the host were new. Any
older note that says so is wrong. A node now keeps its data directory and its identity; only
the signature on the roster changes, and the history below the rotation still verifies: a
rotation is not a re-baseline.

1. Pin the successors on every node. Stop the daemon and edit `config.json`:

```
"coordinator_key_next": "ed25519:<new captain public key>",
"key_rotation_start": "2026-11-30T20:00:00Z",
```

   (`mate_key_next` and `recovery_key_next` work the same way; one start covers all of them.)
   `key_rotation_start` is when the pins were made, RFC 3339, the same value on every node.
   If it is missing, the node treats the window as already run out and refuses rosters under
   the old key, so a typo lands on the safe side. A value that cannot be parsed is a refused
   start (exit 78).

2. Sign one normal roster with the successor key. The captain and mate keys are usually on
   different machines, so this is the two-step flow of section 4: one signature is made with
   the successor's private key, the other with the key that is not rotating - the mate key
   when the captain key rotates, the captain key when the mate key rotates.

```
a2a roster sign --prepare --data-dir /var/lib/a2a --in roster-unsigned.json --out roster-prepared.json
a2a roster sign --partial --key /secure/coordinator-next.key --in roster-prepared.json --out captain.sig
a2a roster sign --partial --mate-key /secure/mate.key --in roster-prepared.json --out mate.sig
a2a roster sign --combine --data-dir /var/lib/a2a --in roster-prepared.json \
    --sig captain.sig,mate.sig --out roster-signed.json
```

   The epoch rule is unchanged: a routine roster carries the epoch the fleet already holds. A
   rotation is not a recovery and raises nothing.

3. Install it everywhere, then confirm that each node recorded the retirement:

```
a2a roster install --data-dir /var/lib/a2a roster-signed.json
cat /var/lib/a2a/roster/rotation.json
# {"rotations":[{"key_id":"captain","retired":"ed25519:...","successor":"ed25519:...",
#                "seq":7,"at":"2026-11-30T20:04:12Z"}]}
```

### If the key has leaked

Rotation above assumes you still control the old key and can let it retire quietly. A leak
is the opposite: someone else can sign rosters that look exactly as valid as yours. Treat
it as an incident, not maintenance, and note that nothing in the protocol can revoke a
signature after the fact — the defence is that every node checks the chain, and a rogue
roster has to displace the real one on every node before it does anything.

1. **Contain the key first.** Move the private key off any host the attacker may hold,
   and stop the daemon on that host (`sudo launchctl bootout system/org.a2a.daemon` or
   `sudo systemctl stop a2a`). An attacker who has the key file and the data directory
   can also read the store, so assume the payloads on that host are disclosed.

2. **Count what could have been signed.** Every roster carries `seq`, `prev` and a
   signing timestamp. Anything you did not authorise appears as a `seq` you did not
   increment, or as a fork. `a2a health` reports `roster_fork`; `a2a roster show
   --data-dir <dir>` prints the chain as the daemon holds it. Compare against the seq you
   last installed deliberately.

3. **Re-anchor with the key you still control.** You need one signature from a key the
   attacker does not have. That is either the Mate key (the normal two-signature flow), or
   the recovery key if the Mate key is also suspect:

```
# Failover signing is the documented escape hatch when the Captain key cannot be trusted.
a2a roster sign --in roster-unsigned.json --out signed.json \
  --key /secure/coordinator-next.key --mate-key /secure/mate.key \
  --failover --reason "captain key compromised 2026-12-13" \
  --captain-last-seen 2026-12-13T08:00:00Z
```

   Run the Mate's daemon and use direct signing with a nonempty reason. The daemon
   must report the Captain as `SILENT` and have witnessed a contact or successful
   dial. At least 30 minutes must have passed since the latest contact, successful
   dial or inbound mail. Neither `--captain-last-seen` nor the deprecated
   `--unverified-contact` overrides this check. The active host cannot sign its own
   failover. The partial signing ceremony refuses documents with a failover note.

4. **Install the new chain on every node in the same window.** A node that keeps the old
   roster is a node the attacker can still speak to. Then verify:
   `cat <data-dir>/roster/rotation.json` shows the retirement, `a2a health` shows
   `roster_fork: false` and the new `roster_seq`, and `a2a audit verify` reports zero
   failures on every host.

5. **Assume anything the old key signed is suspect.** Re-check every human or agent
   approval that landed after the earliest possible compromise time (approvals are signed
   by their own keys, but a rogue roster can re-map which key is authoritative). Rotate the
   agent tokens issued in that window too — `a2a agent token` mints a bearer that the old
   roster vouched for.

There is no single root key independent of the coordinator, which is a deliberate trade:
one key to protect, one ceremony to run. The cost is that "the coordinator key leaked" has
no cheaper answer than the incident above. If you need to remove that single point, the
supported path today is the Mate key held on a different host by a different person, which
is what step 3 relies on.

   The record names the retired key, the successor, the first sequence the successor signed
   and the time. From that sequence on the old key signs nothing that becomes current, while
   it still verifies the stored history at and below the rotation. The record is written
   **before** the roster becomes current: an install that cannot write it publishes nothing
   and leaves the old key in force, so check `rotation.json` after the install. A record that
   cannot be read is a refused start. A catch-up that passes through a rotation records it at
   the sequence where it happened, and a run that lets the retired key sign above its own
   rotation is refused.

The window is **24 hours** from `key_rotation_start` and it fails closed: a roster signed
under the old key is accepted until then and refused after that, including when the start
time cannot be read, and including when the start time is in the future (clock skew is not an
extension - fix the clock or the config). The window is measured again at the moment the
roster is published, not only when it arrived. If you miss the window, the successor key
still works, so finish the rotation rather than reverting the pins. Once every node holds the successor-signed roster,
make the successor `coordinator_key` and remove `coordinator_key_next`; the retirement
record, not the config, is what decides which key may sign new rosters.

A successor that is still pinned more than **24 hours** after `key_rotation_start` is a
refused start (exit 78): the daemon will not run with a rotation nobody finished, and the
message names the key and how long it has been pending. That is the same fail-closed clock
the old key's signatures run against, applied to the node itself.

## 4c. The ceremony self-test

The roster ceremony - generate keys, prepare one document, sign it with two keys on two
machines, combine, install everywhere, rotate - is a sequence an operator repeats on real
machines, and a sequence is only repeatable if a machine can run it. One command performs
the whole thing on loopback with throwaway data directories and prints one line of evidence
per step:

```
a2a selftest --ceremony --data-dir /var/lib/a2a
```

```
PASS keys-and-nodes       3 key sets generated (captain, mate, recovery); 3 nodes initialised ...
PASS two-machine-signing  prepared seq 1 with no parent in the ceremony's own workspace ...
PASS install-and-agree    roster seq 1 epoch 0 signed by captain+mate installed identically ...
PASS partial-refused      a partial signature offered as a roster is refused by name ...
PASS daemons-and-traffic  6 messages and 6 files across 3 nodes: every one arrived with a matching sha256
PASS rotate-captain       captain rotated to the successor on all three nodes (seq 2) ...
PASS serve-after-rotation all three nodes restarted on roster seq 2 and doctor passes on each ...
verdict: PASS in 21.4 s under binary <version>; the ceremony's own roster sha256:...; it ran beside deployment roster sha256:... (record: /var/lib/a2a/state/selftest.json)
evidence: this record is evidence for binary <version> until 2026-12-08T...; the deployment is an observation, not part of the claim
```

The ceremony's children get an **allow-listed environment** (`PATH`, `HOME`, `TMPDIR`), never a
copy of the operator's shell. The ceremony exists to prove a loopback-only boundary, and an
inherited variable would let a test fault arm a real outbound dial: the ceremony would then
pass while traffic left the machine. `A2A_FAULT_THIRD_PARTY` and friends are not inherited;
neither is `A2A_DATA_DIR`, which is why every signing subcommand names its data directory
explicitly.

The daemons it starts are stopped with `a2a stop` - the local API's own stop - on every
platform, never with a signal. Windows has no SIGTERM, so the old signal-based stop could not
be delivered there at all and every run ended in a forced kill, which the ceremony correctly
reported as a failure: the one piece of evidence we require was impossible to produce on a
platform we ship to. A stop that is not orderly is still a finding, and the ceremony has no
escalation on any platform: a daemon that cannot be asked, or that does not go, is reported
with its own words and the run fails.

The ceremony is **hermetic**: it generates its own keys and its own roster and starts that
roster's chain at seq 1 on every run, on every machine, in its own work directory. It never
signs on top of, and never installs into, the deployment's roster - a self-test whose result
changes because of what a machine did before is not evidence - and it writes nothing outside
its work directory except the record. Every subcommand it runs names its own data directory,
so the host's default data directory (a live daemon's registration, a unit record, the OS
path) cannot change the experiment. `serve-after-rotation` verifies the rotation inside the
same workspace: the rotated fleet is started from scratch and must serve traffic.

It needs no root and no packet capture, and finishes in well under two minutes, so it can be
run before and after every deployment. It fails at the first step that does not hold and
exits non-zero; `--keep` leaves the work directory for inspection, `--json` prints the report.
`--work DIR` is honoured by creating the run's own directory *inside* DIR: the directory you
name is never deleted, and the run's is removed only after every daemon it started has exited.

The last two steps are the ones that make the rotation mean something: after the successor
roster is installed on all three nodes they are started again, `a2a doctor` must pass on each,
and one message must travel in each direction between every pair. A rotation that verifies on
paper while a node cannot start is a rotation the operator would ship.

The verdict is written to `state/selftest.json` and answers one question: did this build prove itself? The record names the binary's version and expires after seven days. It also carries two hashes, and neither is a condition of the verdict:

- `roster_hash` is **the ceremony's own roster** - the chain the experiment built for
  itself. It is shown as evidence that the experiment was its own, and it is never compared
  with the deployment's: the ceremony is hermetic and builds fresh keys, so that comparison
  could never succeed on a node that has a roster.
- `deployment_roster_at_run` is what the ceremony saw **around** it: the hash of the roster
  the receiving data directory held when the run started, or `none` if it held none. It is an
  observation, so an operator can read "this build passed on 2026-12-04 while the deployment
  was at `sha256:7e03…`". A record whose observation no longer matches the node still passes
  for the build.

`a2a doctor` reports this as `ceremony_selftest`: **pass** for a fresh pass of this build,
naming the age, the ceremony's own roster and the observation; **warn** when there is no
record, when the record names another build (naming both), or when a pass carries no expiry
or has expired (it says `no valid self-test` and to run the ceremony again); and **fail**
only for a recorded failure of this build, because that is the last thing the operator told
this node to check. A failure is evidence whether or not its seven days have passed: expiry
takes the value out of a pass, it does not turn a recorded failure into an unknown.

The node's own roster is a **separate** check, `deployment_roster`: it compares the roster
the daemon loaded (recorded in `state/start.json`, and kept in step when a roster is
installed while it runs) with the roster file on disk. They differ only when the node is
serving a document that is no longer installed - a real, fixable defect - and doctor then
**fails**, naming both hashes and telling the operator to restart. A node that has not
joined a chain has nothing to compare and passes with
`no roster installed (the node has not joined a chain)`. One line that compared the
ceremony's own roster with the deployment's could never pass on a node with a roster; two
lines answer both questions honestly.

## 4d. One signing key per agent

A host used to sign for every agent it runs with one key. That is why a compromised tenant
process on a shared host could ask for a signature as another agent and get one that looks
legitimate. An agent can now have its own signing key, held beside the host key, and a peer
accepts, for that agent's traffic, only the key the signed roster pins.

Enrol one agent (the agent must already be in this node's roster `agents` list; the daemon
refuses otherwise, and refuses to replace an existing key):

    a2a agent keygen --agent claude

It prints the key id, when it was made, and the pin to sign into a roster:

    pin it in a signed roster as: "agent_keys": {"claude": "ed25519:..."}

Until that roster is installed on both ends, peers still accept the host key for the agent:
the key exists but is not yet the authority. `a2a agent list` shows `PINNED no` in that state,
and `a2a doctor` warns (`agent_keys`) naming the agent - a pin the host cannot honour, or a key
the roster does not pin, is never silent.

**Turning the fallback off.** By default an agent with no key of its own is still signed by the
host key, so a host that has not enrolled its agents keeps working. Set `require_agent_keys` in
`config.json` to refuse that instead; the send fails with a sentence naming
`a2a agent keygen --agent <id>`, and `a2a doctor` fails while any agent is still on the host key.
Do this after every agent is enrolled and pinned, or you will stop traffic you meant to keep.

**Revoking one agent.** Remove it from that node's `agents` list in a signed roster. From the
roster that carries the change, its key is refused (`unknown_agent`) and the other agents on
the same host are untouched. Delete `keys/agent-<agent>.ed25519` afterwards if you also want
the private key gone.

The host's own traffic (receipts, and the `operator` credential) is signed by the host key and
is not governed by the agent scope.

## 5. Run it

### 5.1 Install the service

A daemon that only runs while someone watches it is not a service: a reboot ends it, and so
does anything that ends the session that started it. Install the unit once:

```
sudo a2a service install --system --data-dir /var/lib/a2a
```

`--system` writes a **system** unit - a systemd system unit on Linux, a LaunchDaemon on
macOS - which starts at boot, so one `sudo` is needed. It runs as **root** on both, and on
macOS that is not a convenience but the only working shape: a launchd job gets no Local
Network permission prompt, so a user-identity daemon can never dial a peer (section 5.2).
What that means for who owns what, and why the operator's CLI still works, is section 5.4 -
read it before changing the account. Without `--system` the unit belongs to your account and
starts at login: a systemd user unit on Linux, a LaunchAgent on macOS. An install without
root is refused before anything is written, with a message that says to use `sudo`. The file
lands here:

| Platform | Default (user) | `--system` |
|---|---|---|
| Linux | `~/.config/systemd/user/a2a.service` | `/etc/systemd/system/a2a.service` |
| macOS | `~/Library/LaunchAgents/org.a2a.daemon.plist` | `/Library/LaunchDaemons/org.a2a.daemon.plist` |
| Windows | none - a Windows service is machine-wide | the SCM service `a2a`; its definition is `%ProgramData%\a2a\a2a.service` |

Beside the unit, install writes `<unit>.json` - the data directory it installed for, the
binary, the time and whether it is the user or the system unit. That record is what a later
command invoked without `--data-dir` reads when the daemon is not running; uninstall removes it
with the unit (section 6).

The Linux unit carries `Restart=on-failure`, `RestartSec=10` and
`RestartPreventExitStatus=78`, so a configuration error is not restarted in a loop; the
launchd unit carries `RunAtLoad`, `ThrottleInterval` 10, and a `KeepAlive` that follows a
**restart marker** rather than an exit status: `<data-dir>/run/keepalive`.

The marker is the daemon's own statement that the unit should be running. The daemon writes
it at every start that gets both listeners up, `service install` writes it before the first
bootstrap, and the daemon removes it when it stops on purpose:

- a requested stop (exit 0) removes it, so stopping the daemon (`a2a stop` or the
  platform supervisor's stop command; there is no `a2a service stop`) is not a restart loop;
- a **configuration refusal (exit 78) removes it**, so a broken unit stays stopped instead of
  becoming a throttled crash loop nobody reads. It also records the reason in
  `<data-dir>/run/config_refusal.json`, which `service status` prints;
- a crash or a kill leaves it, so the supervisor starts the daemon again.

`KeepAlive` cannot follow the exit status instead: launchd has no per-exit-status list, so
`SuccessfulExit` false restarts 78 like any other crash. The marker is how a status the daemon
can classify becomes a decision the supervisor obeys. The daemon also writes its output to
`log/a2a.out.log` and `log/a2a.err.log` in the data directory.

**On Windows the supervisor is the Service Control Manager, and there is no unit file it
reads.** `a2a service install --system --data-dir C:\a2a\data` creates a service named
`a2a` with start type automatic (it starts at boot), the image path
`"<exe>" daemon --data-dir "<dir>" --service`, a description, and recovery actions that
restart it 5 seconds after each of the first three failures, with the failure count reset
after 24 hours. There is no per-user form and `--system` is required: a Windows service runs
as LocalSystem. The install writes `%ProgramData%\a2a\a2a.service` - a readable definition
of what it asked the SCM for - and the same `<definition>.json` registration the other
platforms write, so a command with no `--data-dir` finds the node the same way (section 6).
Install then reads the service back and fails unless it is running, with start type automatic,
from the installed binary, on the installed data directory.

The refusal rule needs a different mechanism here, and the reason is the SCM: it has no
`RestartPreventExitStatus`, and its recovery actions cannot be told to skip one exit code.
So a configuration refusal is reported as a **clean stop with a service-specific exit code
78** - recovery actions do not run for a service that reports `SERVICE_STOPPED`, only for one
that terminates without reporting - and before exiting the daemon **disables the service**, so
a start after the refusal fails at once instead of refusing again. The record
`<data-dir>/run/config_refusal.json` gains the code and what was done
(`"loop": "the service was disabled, so it will not start again until it is enabled"`),
`a2a service status` prints
`stopped after configuration refusal: <reason> (service exit code 78; the service was
disabled ...)`, and the same sentence is written to the Windows Event Log under the source
`a2a`. After fixing the configuration, enable the service again (`sc config a2a start= auto`
from an administrator prompt) and start it; a fresh `a2a service install` for the same data
directory is accepted and starts it for you.

A crash is the opposite case: the daemon does not report a stop, the process ends, the SCM
sees an unexpected termination and its recovery actions restart it - for the first three
failures within 24 hours; beyond its list the SCM repeats the last action, which is another
restart.

`a2a service status` on Windows asks the SCM for the state and the pid, then compares three
statements: the command line the SCM holds, the definition file, and the executable the
running process actually is. A service that is `RUNNING` with a data directory other than the
installed one is a failure that names both. `a2a service uninstall` asks the daemon to stop
through its local API first, waits for the SCM to report it stopped, and escalates to a kill
only as a **recorded finding** when the daemon refuses to go - the same orderly stop every
platform now has, rather than a supervisor timeout. It then deletes
it, removes the definition and the registration, and leaves the data directory alone. The
daemon's output goes to `log\a2a.out.log` and `log\a2a.err.log` in the data directory, as on
the other platforms, and `a2a daemon --service` is the form the service runs (`a2a daemon`
without it stays the console form a person uses to debug a node, and never touches the SCM).

These Windows paths are exercised against a **fake** Service Control Manager in the test
suite, not a real one: the build host has no SCM. The transitions, the refusal's disable and
exit code, and the status readback are asserted there; a real Windows node is the operator's
test (batch thirty's report says so in the same words).

**Every write on Windows reports `journal-only`, and that is not an error.** Windows has no
call that flushes a directory, so a file's rename cannot be proven to survive a crash even
though the bytes are on disk. `a2a init`, a roster install, a service install and every other
writing command work there; each write says which promise it got (`full` or `journal-only`)
instead of failing, and the records that must survive a crash rest on the per-peer journal
(section 6). `a2a health` and `a2a doctor` report the promise once for the whole node.

The install is refused if another unit for the same data directory already exists - two units
for one daemon end with two daemons fighting over one lock - and it names the file it found.
It parses the units it reads, so a unit this build wrote with a quoted path (a space) or a
doubled `%` is recognised as naming the same data directory.

Install is not finished when the supervisor accepts `enable`: it reads back what is running
and fails when that is not the configuration that was asked for. Three things must match, and
the failure names the one that did not:

1. the unit file in effect - systemd must report a `FragmentPath` equal to the file just
   written (an empty `FragmentPath` is a failure, not a pass), and launchd must report the
   program it holds;
2. a PID - `launchctl print` returning no `pid =` line means the job is loaded and nothing
   runs, which is a failed start, not a loaded one;
3. the process that PID is - asked directly, the way the run record is checked: it must still
   be the same process after the inspection (its start time does not move, so a recycled PID
   fails), its executable must be the installed binary, and its `--data-dir` must be the
   installed directory. `ExecStart` describes the unit file; it does not describe the process.

A staged install whose fake supervisor names a PID that is not a process on this host skips
step 3 (there is nothing to ask); a PID that does exist is always inspected.

Then ask the service how it is:

```
a2a service status --data-dir /var/lib/a2a
```

```
unit: installed /Library/LaunchDaemons/org.a2a.daemon.plist (LaunchDaemon, --system)
loaded: yes, pid 4121
process: /usr/local/bin/a2a --data-dir /var/lib/a2a
reachable: yes, peer lin-01 (evidence 12s old)
```

It prints whether the unit is installed, at which path, whether it is loaded, its PID, what
the process itself says it is running, and whether at least one peer is reachable right now;
it exits non-zero if any of those is wrong, so a deploy script may gate on it. The process
line is read from the process, not from the supervisor: a PID is not evidence about which
binary or data directory is running, and a process that is not the one the unit starts is
reported as a mismatch and is never healthy. If this account cannot read the daemon's runtime
files (`run/api.addr`, `run/api.token`), status says so - the service may be running and
cannot be verified from here - instead of reporting that no peer has been reachable.

Two processes are two answers. Status reads the supervisor's PID and the local API's answer
separately, so a replacement daemon in the same data directory can answer while the supervised
PID exits; every local API response carries the answering process's pid (`A2A-Pid`) and start
time (`A2A-Started`), and status requires both to match the supervised process. A daemon that
predates the headers cannot be compared; that is reported as unknown evidence, not as a pass.

A unit that stopped because its configuration was refused says so, with the reason the daemon
recorded:

```
loaded: yes, no process (stopped after configuration refusal)
reachable: no: stopped after configuration refusal: no roster installed (a2a roster install <file>)
```

The same unit that was merely stopped (a requested stop) still prints "the service is not
running". The distinction is `run/config_refusal.json`, written by the daemon before it exits
78 and cleared by the next start that gets both listeners up.

It looks in **both** places - your LaunchAgent and the system LaunchDaemon (on Linux, the
user and the system unit) - and names the one it found, with `--system` in the label when it
is the system unit. A node installed with `sudo a2a service install --system` therefore
answers a plain `a2a service status`; you do not have to remember which flag you used. `running` is deliberately not the same as `healthy`: a
process that is up and has not reached a peer since it started prints
`reachable: no: no peer has been reachable since the last start` and exits non-zero.

`a2a service uninstall [--system]` stops the unit that is installed and removes it - the
one it finds, not the one its flags would install, so the flag you forgot is not a missing
service. Every step is reported: a stop, a removal, a reload or a supervisor that still holds
the unit after the file is gone makes uninstall exit non-zero and say which step failed,
because an uninstall that prints success over a running daemon is worse than one that fails
loudly. When **two** units exist for this node (a user one and a system one) it refuses and
names both: it will not guess which one to delete, because deleting the wrong one leaves the
other starting the daemon at the next boot. `--system` (or its absence) then names the one to
remove. It does not touch the data directory: the keys, the roster and the messages are the
node, not the unit.

### 5.2 macOS: the Local Network permission

On macOS, a process started by launchd cannot reach other machines on the local network
until the "Local Network" privacy permission is granted to it, and a command-line binary
started by launchd never gets the prompt. There are two faces of the same wall:

- **Nothing dials.** The dial fails outright, on every peer, while the same binary started
  from a terminal connects at once:

  ```
  dial tcp <peer>: connect: no route to host
  ```

- **Only the other side dials.** The peers reach this node (its listener accepts their
  connections) and this node never reaches any of them: every peer sits at `THEY_DIAL` in
  `a2a peers`, traffic still flows in one direction, and it looks like a routing problem
  rather than a permission one. That is what a daemon running as the **user** sees: the
  wall applies to the user-identity process, not to the launchd daemon.

`a2a service status` says the process is up but no peer has been reachable since it started
in either case.

Therefore, on a node: **use `--system`, and let it run as root.** The LaunchDaemon is the
documented answer, because it is the form that works without a human clicking Allow on a
dialog that never appears. Running the daemon as the account that installed it (what batch
seventeen tried) puts the wall back: the files come out owned by that account, but the
daemon can no longer dial, and a cluster where nobody can dial is worse than one where the
CLI is awkward. **Do not "fix" the ownership problem by running the daemon as the user** -
the CLI asks the daemon instead (section 5.4), and root stays.

The plain LaunchAgent install still works for a workstation, and it prints a warning naming
this exact failure and this exact fix. The daemon also logs one line at start-up when every
peer's first probe fails, saying that this is the signature of the permission problem; look
for `every peer failed its first probe` in `log/a2a.log`.

### 5.3 Foreground

For a first test, or to watch one exchange, run it in the foreground:

```
a2a daemon --data-dir /var/lib/a2a
```

- Foreground, logging JSON lines to stderr and to `log/a2a.log` at the same time.
- Binds the local API and the peer listener **first**, and only then writes what says this
  start succeeded: `state/start.json`, `run/instance.json`, `run/ready.json` and the restart
  marker, then serves. A bind failure on either listener leaves the previous start's records
  where they were, and leaves no run files behind: evidence belongs to the process that is
  running, not to a launch that never served.
- `run/instance.json` is the run record: the pid, the process start time, the data directory,
  the binary, the API address and when the record was written, written atomically and
  replaced on every start. `run/` is created if it is missing (a data directory restored from
  a backup has no `run/`).
- `run/ready.json` is the readiness signal: the same identity (pid, process start time), the
  local API address and the peer listener's address. It exists only while both listeners are
  bound and serving, and it is removed first on a clean stop. Nothing should call a daemon
  "started" from `GET /peers` alone - the local API answers while the peer listener may still
  be binding; the readiness file is published after both binds. A record that cannot be written is one warning naming the path
  and the error - the daemon keeps serving, and `a2a doctor` shows `stale_run_record` as
  unknown, not as a clean node.
  `run/api.addr` and `run/data_dir` remain as plain mirrors for scripts written against an
  earlier release; they carry no process identity. The token file is 0640, owned by the
  account that runs the daemon, so agents on that host run as members of the same group.
- A secret file must be protected from other local users, and *which* answer proves it depends
  on the platform. On Unix it is the mode: group or other with write access refuses the start.
  On Windows an ordinary file's mode is 0666 for everyone and `chmod` does not map to an access
  control list, so a mode check there could only ever say "writable by everyone" - the answer is
  the file's ACL instead: the owner, `SYSTEM` and `Administrators`, and nobody else, may hold
  write access. It is applied through the Windows API when the file is written, so a failure is
  an error the node reports, not a string parsed out of `icacls`. The same question is asked of
  every secret a node writes: `run/api.token`, `run/agents/<agent>.token`, the host and agent
  keys under `keys/`, `keys/tls.pem` and the retained encryption keys under `state/enc-keys/`.
  A new file whose ACL cannot be applied is not left on disk; an existing token whose ACL
  cannot be read is a refused start - `the token file's access control list could not be
  applied (Windows), so this node will not start`. Nothing falls back to the mode (which on
  Windows would pass a lie) and nothing assumes a protection it could not verify.
- `a2a doctor` asks the same question as its `secret_files` check: `FAIL` when any of those
  files is writable by another user, and `PASS` with the platform's own evidence - the mode on
  Unix, the trustee list on Windows (`owner, SYSTEM and Administrators only`).
- One token is one agent. `run/api.token` is the human operator's (`operator`);
  `run/agents/<agent>.token` belongs to that one agent. A request that would act as another
  agent - send as it, acknowledge its message, complete it - is refused with `AGENT_SCOPE`.
  The one exception is reading, and it is audited: the operator may read any local queue
  (`a2a inbox --agent <name>` with `run/api.token`, or as root), and every such read appends
  one `privileged_read` line to `log/audit.log` naming the reader and the queue's owner.
  Do not copy an agent's token file to look at its queue: the audit trail would then say the
  agent read it, and that is the lie the exception exists to avoid.
- A bearer names exactly one principal (docs/design/principals.md). Mint one with
  `a2a agent token --scope human:<id>` (written to `run/humans/<id>.token`) or
  `a2a agent token --scope agent:<node>/<name>` (written to
  `run/agents/<name>.token`), both mode 0600. The command refuses a principal the
  installed, verified roster does not name and prints the list `a2a roster agents
  --json` does name; the secret is written to the file and never printed. A running
  daemon loads its bearers at start-up, so restart the service after minting.
  `a2a send` names its sender: with no `--token-file`, `--from-agent <id>` is
  required and selects that agent's or human's bearer under `run/agents` or
  `run/humans`. A scoped bearer still derives `from_agent`; a disagreeing
  `--from-agent` is refused with `AGENT_SCOPE`, and the legacy `operator` bearer
  is not a fallback for an unnamed send.
  Inline text above 8 KiB is refused with `TOO_LARGE` unless the sender passes
  `--allow-long-text`: route long payloads through an attachment (`--attach` or
  `attach_data` with a short text), because a last-mile consumer may truncate
  long text while its receipt still says processed (ARCH-383).
- `a2a health` prints `rotation_pending` while a key rotation has not reached the signed
  roster: the key id the roster still names, when that key was retired (the rotation's start)
  and the deadline 24 hours later. Inside that window the node starts with a warning;
  24 hours after the rotation began, the next start refuses (exit 78). The fix is the same in
  both cases: sign a roster that names the key the node holds as current and install it
  (section 4). Nothing has to be restarted to see the change; the state is refreshed when a
  roster is installed.
- Refuses to start if `config.json` or `a2a.marker` is missing or the volume id changed:
  that is `DATA_DIR_LOST` (exit 78). It never re-creates an empty store. Do not start a
  fresh directory in its place; restore one (section 8).
- On start-up it loads the nonce records before the listener accepts anything. The time
  grows with the number of records in `state/nonces/`; no measurement of that time is
  recorded here.

Is it healthy?

```
a2a peers                 # one row per peer: mode, verdict, evidence age, pending, endpoints, reason
a2a health                # exit 0 if a peer has observed this node within 3 probe intervals
a2a stop                  # ask the running daemon to perform its orderly stop
```

`a2a stop` asks the running daemon to perform its orderly stop through the local API and waits,
bounded, for it to be gone. It prints one line -
`asked the daemon (pid 1234) to stop; it exited after 120 ms` - and it never escalates to a
kill: a daemon that does not go is reported, with its pid, and left for the operator to look
at (`--wait` bounds the wait, default 10 s). `--no-wait` returns as soon as the daemon has
accepted the request, for a caller that owns its own bound: `a2a selftest` uses it because it
waits on the child it started, and it has to tell "the daemon could not be asked" apart from
"the daemon was asked and did not go" - two failures with different fixes. This is the stop
path every other caller uses,
because a signal is not a channel every platform has: Windows has no SIGTERM, so a stop that
worked on Linux and macOS had no way to be asked for there.

The one command that answers "did this pair work": `a2a peers` showing `DUPLEX` for that
peer (both sides can dial each other). `I_DIAL` / `THEY_DIAL` means one direction works,
which is a working configuration: the side that can dial carries the traffic.

### 5.4 Who runs the daemon, who owns the files

This is the rule that keeps a root daemon and an ordinary operator account working on one
machine, and every deployment depends on it.

**The daemon runs as root on macOS, and a system unit runs as root on Linux.** On macOS
that is the answer, not a default someone forgot to change: launchd gives a job no way to be
granted the Local Network permission except by running in the system domain as root, and the
user-identity form cannot dial (section 5.2). Until the platform gives a daemon that
permission without a human click, root is correct. Do not change it to make the file
ownership look nicer - see the last paragraph.

**The daemon owns the data directory.** Every file under it - `state/`, `roster/`, `keys/`,
`blobs/`, `log/` - is written by the daemon and belongs to the account the daemon runs as.
Do not `chown` it to the operator, and do not run the operator's commands as root to read it.

**The operator's CLI does not read those files.** Every read-only command asks the running
daemon over the loopback API, with the bearer token in `run/api.token`:

| Command | Endpoint | Answers |
|---|---|---|
| `a2a peers`, `reach`, `fleet`, `health` | `GET /local/v1/peers`, `/reach/<peer>`, `/health` | pair mode, evidence, liveness, queue/retry counters |
| `a2a cleanup` | `POST /local/v1/cleanup` | run one queue cleanup pass now (operator only) |
| `a2a blob gc [--apply]` | `POST /local/v1/blob/gc` | dry-run/delete unreferenced blobs older than 24 h (operator only) |
| `a2a inbox`, `status` | `GET /local/v1/inbox`, `/status` | queues |
| `a2a keys retained` | `GET /local/v1/keys` | retained keys and queued ciphertext |
| `a2a delegation show <id>` | `GET /local/v1/delegation/<id>` | the verified chain |
| `a2a roster show` | `GET /local/v1/roster` | the installed document, byte for byte, with the result of verifying it |
| `a2a doctor` | `GET /local/v1/doctor` | every check, read and dialled by the daemon |
| `a2a stop` | `POST /local/v1/stop` | the daemon's orderly stop, answered 202 before it begins |

The last five answer only the operator bearer (`run/api.token`); a bearer scoped to one agent
is refused with `AGENT_SCOPE`, because these are the node's whole inventory, not one agent's
queue. That is why a root-run daemon is fully usable by the operator's account: the permission
wall is gone by design, not by chown.

`a2a roster show` prints the stored bytes only after verifying them against the keys this node
pins: the line `verified: seq N epoch M signers=... hash=...` goes to stderr, the document to
stdout (so it can still be piped), and a document that does not verify is not printed as the
roster at all - the command says why and exits non-zero (`--json` carries `verified`,
`seq`, `epoch`, `signers`, `hash` and `verify_error`).

**`run/` is the operator's door, and only `run/`.** When the daemon runs as root and the data
directory belongs to another account, the daemon hands `run/` - the directory, `run/instance.json`,
`run/api.addr`, `run/data_dir`, `run/api.token` and `run/daemon.lock` - to that account at
start-up, and logs one line saying so. Those files are the run record, the loopback address,
the operator's own bearer, and the lock that says a daemon is running; without them the
operator cannot reach the node it owns. Nothing
else moves: the data stays root's, which is what makes the CLI ask the daemon.

**Without a daemon the CLI reads the files, and says so.** Each command prints one `note:`
line on stderr naming why it read the files instead (`the daemon did not answer this question
(no usable daemon (...))`, and which directory answered), or one sentence and exit 6 when this
account cannot read the files either. A daemon that predates an endpoint is caught the same way
and named as such: restart the service after installing a new build. A refusal, or an answer,
from the daemon is never overridden by a file read: the running process is the authority.

**With `--json`, stdout is one JSON document and nothing else.** Every human sentence - the
resolved-instance line, the fallback note, a warning - is written to stderr, so a script can
parse stdout without stripping lines out of it. A command that has no document to print (an
error, or no installed instance at all) leaves stdout empty and carries the outcome in its exit
code.

The rule in one sentence: **the daemon owns the files, the operator asks the daemon** - and if
you find yourself chowning `state/` so a command works, the command is calling the wrong door.

## Repository topology and mirroring

Two repositories, one source of truth.

| Repository | Role |
|---|---|
| [github.com/mmini-bot/a2a](https://github.com/mmini-bot/a2a) | **Canonical.** Every commit, tag and release lands here first. |
| [gitee.com/mmini/a2a](https://gitee.com/mmini/a2a) | **Read-only mirror.** Kept current by Gitee's own pull-mirror integration. |

How the mirror runs:

- One mirror rule on Gitee pulls **GitHub -> Gitee**. Gitee creates the GitHub
  webhook that fires it, so no one has to press a button after a push.
- Gitee's shortest interval is about five minutes. A commit is not visible on
  Gitee the moment it lands on GitHub.
- Branches and tags travel; a GitHub Release is not re-created on Gitee.

What operators must not do:

- **Do not `git push gitee`.** Push to GitHub and let the mirror pull. A second
  writer turns a mirror into a fork, and Gitee's own documentation warns that
  bidirectional mirroring can lose commits.
- **Do not commit through the Gitee web UI.** If something is wrong on Gitee, fix
  it in the canonical repository and let the mirror re-pull.
- **Do not put the mirror's credential in the repository.** The mirror authenticates
  to GitHub with a fine-grained token scoped to this one repository (`Contents` and
  `Webhooks`, read/write). It lives in the operators' credential custody — never in
  a commit, an issue, a ticket or a chat log.

When the mirror falls behind:

1. Gitee -> the repository -> the settings entry in the top menu bar (the gear
   icon; this console may be rendered in Chinese) -> the mirror row in the left
   sidebar. That row is the mirror-management page. Confirm the rule still
   exists, is enabled, and read its last-sync time.
2. A rule that exists but never syncs is almost always an expired or revoked
   token. Issue a new one scoped as above and paste it into the rule.
3. Verify the repair from outside, without trusting the web UI:

```sh
git ls-remote https://github.com/mmini-bot/a2a refs/heads/main
git ls-remote https://gitee.com/mmini/a2a refs/heads/main
# both lines must report the same commit
```

## 6. Everyday checks

- `a2a health` and `a2a doctor` report this node's durability, the promise its records have:
  `full` where the platform can sync a directory, `journal-only` where it cannot (Windows), in
  which case doctor says `a crash may undo the last rename; the bytes are on disk` - the write
  landed, and the platform cannot prove the rename survives. Doctor's
  `durability` line is a **warning** on a journal-only platform and never a failure: it is a
  property of the operating system, and a check that can never pass is a check people learn to
  ignore. No command fails because a directory cannot be synced.
- `a2a status` -- delivery state of everything you sent; `--json` for scripts. Every
  read-only command above is answered by the running daemon; with no daemon it reads the
  files and prints one `note:` line saying that this is what it did (section 5.4).
- `a2a inbox` -- what is waiting for a local agent; `--all` includes taken and expired.
  `--stale` is the other question: only the messages that have been unacknowledged longer than
  the backlog threshold, oldest first, with the sender, the kind and when each became readable.
  Delivered and never read otherwise looks exactly like never delivered.
  `--wait <duration>` is a long poll: the command blocks until a matching message exists or the
  duration elapses, then prints the same list it would have printed at once. With messages already
  present it returns immediately, so the common case pays no latency; with none it costs one
  connection instead of a re-read every tick. The daemon caps the wait at 60s regardless of the
  value asked for; `--json` answers (only when `--wait` was used) as `{"messages": [...],
  "timed_out": bool}`, because an empty array alone cannot say whether nothing arrived or nothing
  matched.
- `a2a inbox --stale` and `a2a doctor`'s `inbox_backlog` check are the same set. The threshold
  defaults to half the message lifetime (12h with the default 24h `--deadline`) and is set per
  node in `config.json` as `inbox_backlog_warn` ("2h" for a node that is asked continuously,
  "24h" for a pure worker). The check is a **warning, never a failure**: doctor's exit code is
  the deployment gate, and a legal overnight queue must not fail an install. `a2a peers` ends
  with one line carrying the same count and the age of the oldest (`backlog: none` when there
  is nothing), so a script does not have to parse the table.
- A command invoked without `--data-dir` describes the instance that is there, in this order:
  the running daemon's own record (`run/instance.json`, written at startup), then the
  registration `service install` leaves beside the unit (`service.json`), then the unit's own
  arguments, then the OS default path. It says which one it used in one line (`using the
  running instance at ...`), and `no installed instance found` - one line, exit 6 - when
  there is no node at all, instead of a page of failures about an empty directory.
  `--data-dir` still wins; a directory that is not the installed one is used and the
  disagreement is stated.

  **A run record is evidence only while the run is alive.** The record is believed when all
  three hold: the pid it names exists, that pid is the process the record names (it started at
  the recorded time, so a recycled pid does not pass), and the local API address it names
  accepts a connection. When any of them fails the command falls back to the registration and
  prints one line naming what was stale - `stale run record from pid 4726 started
  2026-12-01T19:36Z at /var/lib/a2a; no such process` - so a crash three hours ago cannot be
  read as a healthy node. `a2a doctor` reports the same fact as the `stale_run_record` check:
  a **warning**, never a failure, because a crashed daemon is already visible in the other
  checks and this row is the explanation. When the daemon could not write the record at all,
  the row is **unknown** and says so, naming the path and the error - "no record" would
  describe a directory with no daemon. Nothing on a read path deletes the record: the
  daemon's next start replaces it, and its absence after a clean stop is the evidence that
  the stop was clean.
- `a2a audit verify --data-dir DIR` -- offline check of every receipt against the roster
  history. Last line: `node=... messages=... receipts_verified=... failures=...`. A
  `FAIL` row names the message and the problem. A line starting `ROSTER` is a history
  version the audit could not authenticate (bad signature, broken chain, unreadable file);
  keys from such a version are not used, so receipts signed with them do not verify.
- `a2a peers` -- one row per peer. The `REFUSED` column counts requests that peer had refused
  over its per-sender budget since the daemon started (`-` when none); the time of the last one
  is in `a2a peers --json` as `quota_last_refused`. A growing count means the peer is being
  throttled - slow it down, or raise the roster's `limits` - and it is not the same thing as a
  peer that cannot be reached, which shows in `VERDICT` and `ENDPOINTS`. The audit trail gets at
  most one `quota_refused` line per sender per minute, saying how many were refused since the
  previous line, so refusals are visible without giving a sender a disk-filling lever.
- `a2a keys retained` -- every encryption key this node can still decrypt with, the date
  each stops being usable, and any queued ciphertext riding on a key with fewer than seven
  days of life left. `--json` for scripts. A `FLAG` line names the message to open or the
  sender to ask for a resend; a key marked `USABLE NO` is a record whose key file is gone.
  Ciphertext that cannot be read here is never dropped from the view: a row whose envelope
  will not parse, or which is sealed to a key this node does not hold, is listed with a
  `PROBLEM` and a `FLAG ... NEEDS ATTENTION` line, and counted in `needs_attention`.
- `a2a delegation show <message-id>` -- the chain a message's data moved under: requester,
  grant, every hop (who handed what slice to whom, and whether that hop allowed the worker
  to persist it) and the worker. Every signature is checked before anything is printed, and
  checked against the roster the grant was issued under - the one that applied at the time,
  not today's, so a delegator who has since left the roster is not reported as a bad
  signature. The line `verified against roster seq N` says which roster that was. A missing
  or unverifiable link is named and no partial chain is shown.
- `a2a delegation ledger` -- whether the delegation ledger's order is intact: the number of
  committed entries, the tip hash, and one line: `ledger intact: N entries, tip sha256:...`
  or `ledger DOES NOT VERIFY: ...` (exit 1). Three failures are named, and they are not the
  same thing: **truncated** (the head records more entries than the log holds: the tail is
  gone, which is not a legitimate end of file), **broken** (an entry does not hash, its `prev`
  is not the line before it, or it names a document that is not there), and an **interrupted
  append** (a partial last line a crash cut short; it never committed and is dropped). A
  truncated or broken ledger refuses new grants and records with `ledger_unverifiable` until
  an operator has looked; it does not paper over the hole. A document under `grants/` or
  `records/` that no journal entry names is reported in the same sentence as a **stray
  document**: it is not authority, it is not loaded, and it should be removed deliberately
  (`ledger intact: 3 entries, tip sha256:... (1 stray document on disk, not named by the
  journal, conferring no authority: grants/<id>.json)`). A head whose tip is not the hash of
  the entry it counts is reported as broken and is not advanced, so the checkpoint that
  proves it survives.
- `a2a agent list` -- one row per agent this host could speak as: whether it has a signing key
  of its own (`KEY`), since when (`SINCE`), whether that key is pinned in the signed roster
  (`PINNED`), and whether it is still on the host key (`HOST KEY`). The last line names how
  many agents are still on the host key. `--json` for scripts.
- Logs: `log/a2a.log` (daemon: JSON per line, `msg` field names the event) and
  `log/audit.log`. For one message: `a2a audit trace <msg_id>`.

Three stuck states, and what each means:

| What you see | What it means |
|---|---|
| `BLOB_WAITING` with an age and a reason | The envelope is accepted but the file has not arrived. The reason names the side that must move it ("this node cannot dial a..., so a must push it"). Nothing is lost; it returns to `ACCEPTED` when bytes move, and the sender retries with backoff. |
| `ACCEPTED` and never `AVAILABLE`/`TAKEN` | No agent on that host took it. At the deadline it becomes `UNPROCESSED` and the sender gets a receipt saying so. |
| A peer's request refused with `A2A-Auth: nonce replayed` | The nonce was already accepted (a duplicate, or a clock problem, or a restored old data directory). It is not a message state: the request is refused before anything is stored. |

## 6a. L1 and L2 payload destination rule

Data classes L1 and L2 are declared by the sender (`data_class` on the send
request). Unlabeled traffic (empty `data_class`) is not classified and is not
subject to this rule. A declared L1 or L2 message that is not effective-L3 may
be sent only to a peer whose roster entry has at least one listen endpoint and
whose every listen endpoint host is a literal IP in one of these ranges:

- loopback (IPv4 127/8, IPv6 ::1);
- IPv4 RFC1918 (10/8, 172.16/12, 192.168/16);
- IPv4 or IPv6 link-local unicast (169.254/16, fe80::/10);
- IPv6 unique local (fc00::/7);
- CGNAT/overlay (100.64.0.0/10).

Public IPv4 or IPv6 addresses, unspecified addresses, multicast addresses,
hostnames (including `localhost`), malformed or unparseable URLs, mixed
local/public endpoint lists, and nodes with no listen endpoints are refused.
The refusal is `L1L2_PUBLIC_PATH_FORBIDDEN` (HTTP 422); nothing is queued and
the audit log records `l1l2_public_path_forbidden` with reason `public_path`.
During a broadcast a refused peer is skipped and listed in the response, and
other peers continue to receive the message. L3 messages, including a
marker-typed message or a reply in an L3 thread, follow the L3 rules instead.

## 7. When something is wrong

The stable error identifiers, machine-readable outputs and recovery steps for each
condition are collected in [`diagnostics.md`](diagnostics.md).

- **`doctor` says `endpoints` FAIL / WARN.** The severity follows one question: has this node
  ever reached that peer from here? FAIL means it has - a successful dial is on record, or an
  endpoint answered before - and now it does not: that is a regression, and someone must look.
  WARN means it never has, and the row says so (`never reachable from this node; if it dials
  us, that is the designed path (mode I_DIAL / THEY_DIAL)`). A node behind a NAT whose peers
  dial it can never dial them back, and that is a working configuration - an endpoint check
  that fails forever on a healthy node is a check nobody reads. Either way every unreachable
  endpoint is listed, and an endpoint that answers with a certificate the roster does not pin
  is always a FAIL.
- **A peer never reaches DUPLEX.** `a2a reach <peer>` shows the last dial result and how
  old it is. If the peer advertises several endpoints, one bad endpoint is skipped on its
  own backoff and does not block a good one. Check, in order: the roster's listen address
  for that peer, the firewall on that side, `a2a peers` on the other host.
- **A message stays BLOB_WAITING.** Read the reason in `a2a status`: it says which side
  must move the blob and why it has not. If it says the receiver cannot dial and the sender
  never pushes, check the sender's log for `blob push` lines; a refused chunk appears as
  `chunk N: plaintext length ... does not match the expected length ...` and the transfer
  fails on purpose. Nothing needs repairing: the partial is kept and the transfer retries
  from the last committed chunk.
- **`send` exits 3.** Two cases, and only two: neither side declares a listen address
  (`UNROUTABLE`), or you passed `--require-path` and no path is currently measured. Without
  `--require-path` an unreachable peer is not an error: the message is queued as
  `WAITING_PATH` and sent when a path appears. In the exit-3 case nothing was queued.
- **The audit reports a failed row.** The `FAIL` line names the message and the problem
  (usually a receipt signature that does not verify against any authenticated roster
  version). Keep the data directory as it is; the row is evidence.
- **The audit reports a roster problem (`ROSTER` line).** A file in `roster/history/` is
  not a version the coordinator signed, or does not chain to the current one. It is
  ignored, not deleted. Move it out of the directory if you are sure it is foreign, then
  run the audit again.
- **The daemon refuses to start on replay state.** The `state/nonces/` directory cannot be
  read. A single corrupt record does not stop start-up: it is skipped and reported. An
  unreadable directory does stop it, rather than starting with replay protection switched
  off. Move the directory aside (accepting that a request seen in the last 30 minutes could
  be replayed) and start again; it recreates the directory.
- **A request is refused as a replay but you believe it is new.** Compare clocks on both
  hosts (the tolerance is 15 minutes) and check whether the data directory was restored
  from a backup taken while the request was in flight. A record lives for 30 minutes from
  its first acceptance.

Exit codes: 0 ok, 1 a check failed or found a problem (a failed audit row, a health check
that no peer has observed this node), 2 usage, 3 unroutable, 4 unknown peer, 5 disk low,
6 no daemon running, 7 rejected, 78 configuration error (do not restart it in a loop),
10 not implemented.

## 8. Backup and restore

Keep in backups:

- `keys/` (losing them changes the node's identity: the roster must be re-signed)
- `config.json`, `a2a.marker`
- `roster/`, `state/`, `blobs/sha256/`

May be discarded (rebuilt, re-fetched or re-negotiated):

- `blobs/partial/` (deleting a partial also deletes the `.part.json` that holds its
  committed offset, so the transfer then restarts from zero)
- `state/nonces/` (see the replay window in section 7)
- `run/` (recreated at start-up)
- `roster/incoming/` (carriage scratch space)
- `log/` (unless you need it for an investigation)

The one rule: never restore a data directory under a different node id. The id, the keys
and the roster entry are one identity; a restored directory with another id signs
envelopes and receipts no peer will accept, and its stored messages belong to the old id.

## 9. Upgrade

What changes with this build, before you replace a binary:

- `state/nonces/` exists from the moment the daemon starts in this build (it is created at
  start-up). It did not exist before; nothing needs creating, but back it up afterwards.
- Every authenticated peer request now costs one file write and two syncs on Linux (the
  file, then its directory); on Windows it is one sync, because a directory cannot be
  synced there. The first record after start-up also syncs any parent directory it had to
  create. This is the price of replay protection that survives a restart. If your data
  directory is on a slow or network volume, peer traffic gets slower; move the directory.
- Receipts and rosters that are not in a canonical shape the current rules accept will no
  longer verify: a document that repeats a key, contains invalid UTF-8, is not one value,
  or carries a number that is not exactly representable (for example `0.1`) is refused. If
  `a2a audit verify` starts reporting failures after an upgrade, look at the receipt's
  canonical form before assuming tampering.
- A data directory on a file system without hard links stops serving peer requests.
- One token is one agent, and the start-up check enforces it: a token file that names an agent
  the roster does not give this node is a refused start (exit 78), not a warning. Creating a
  token file is part of adding an agent to the roster (`agents` in the node's entry), not a
  step to be done afterwards. Reading another agent's queue now needs the operator token and
  is audited; copying the agent's token file is not the way any more.
- `a2a peers` gained the `REFUSED` column (quota refusals per sender since start) and
  `a2a health` gained `rotation_pending` (a key rotation that has not reached the roster, with
  its 24-hour deadline). Both are additions; nothing an existing script reads has moved.
- New commands: `a2a keys retained`, `a2a delegation show <message-id>` and `a2a doctor`.
  The envelope gained the optional signed field `delegation` (absent is the non-dispatch
  path, so old envelopes still verify). `a2a send --delegation <record-id>` refuses a record
  the ledger does not hold.
- A roster from this build may carry `supersedes` (the two branch tip hashes that end a
  recorded fork). A node that has seen a fork now refuses every roster that does not name
  both tips at the recorded epoch - including one that simply continues its own branch.
  Resolving a fork archives the tip the node held under `roster/superseded/` and records the
  resolution in `roster/fork-resolved.json`; `a2a audit verify` reports the jump as explained.
- On a successful start the daemon writes `state/start.json` (version, time, pid, roster
  seq and the hash of the roster it loaded). `a2a doctor` compares the binary you are running
  against it: a mismatch is a failed check, which is what catches "installed one binary, still
  running another". It also reports `deployment_roster` from the same file: the daemon's roster
  against the roster on disk, failed when the node is serving one nobody installed any more.
  A record written by an older build names no roster hash, so that check says it is unknown
  until the daemon is restarted with this build.
- A node that holds no roster refuses a v1 roster. If you still run the single-signature
  envelope and need to add a host, sign a v2 roster for the fleet first: a fresh node is
  installed with two signatures, never one.
- A roster's identity is now the hash of the canonical document without its signatures
  (`prev`, fork tips and resolutions all use it). Rosters signed by an older build have a
  different identity, so a chain from before the upgrade does not link to a chain from
  after it, and `a2a doctor` fails `roster_chain`, printing the parent the later version
  names and the identity the store computed for the earlier one. Signing one fresh roster
  does not repair this on its own: its `prev` is an identity the older version on disk does
  not have, so the join still breaks. The supported fix is one `a2a roster rebaseline`
  (section 4a), with the reason recorded. Do not delete files under `roster/` to make the
  error go away: deleting the history is not a supported path - it destroys the only record
  of past membership, including any recovery, and leaves nothing to audit.
- `a2a doctor` now fails where the daemon refuses to start: an encryption key retired more
  than 24 hours ago while the roster still names it, and a local bearer token scoped to an
  agent the roster does not give this node. It warns, in the same words as the daemon, while
  a rotation is still inside its window. With no start
  recorded the check is `unknown`, and the message says to restart the daemon once with this
  binary to record one - an `unknown` is not a pass.

Order of work: stop the daemon, replace the binary, start it, then run `a2a doctor` first -
it is the gate. With the unit installed, restart it the supervisor's way instead of by hand:
`sudo systemctl restart a2a` on Linux, or on macOS
`sudo launchctl kickstart -k system/org.a2a.daemon`. On Windows the service is
machine-wide: from an administrator prompt use `sc stop a2a` then `sc start a2a` (the
`--system` install is required). Then `a2a service status` must say
`reachable: yes` again. If `roster_chain` fails because the signed form changed (it prints both
hashes), stop the daemon again and run one `a2a roster rebaseline` with the reason recorded
(section 4a), then start the daemon and re-run `a2a doctor`; it must pass before you leave
the build running. A build that fails `doctor` for any other reason should not be left
running. Then run
`a2a audit verify` and `a2a peers` once. The wire format is unchanged, so the two ends may run different
builds while you go round; no test covers a mixed pair, so upgrade one end at a time and
watch `a2a peers` before moving to the next.

## 10. Running the acceptance suite

The suite builds its own binary, signs a fresh roster and runs two daemons on loopback. It
needs no configuration; skip T5 because it needs a packet capture:

```
cd <module root>
go test ./test/acceptance -count=1 -skip '^TestT5NoThirdParty$'
```

T5 needs packets, and cannot capture them itself: it reads the file named by `A2A_PCAP`.
Run it the way the test prints when the variable is unset:

```
# 1. Root shell. Capture all TCP and UDP on loopback and leave it running:
sudo tcpdump -i lo -n -U -s 0 -Z root -w /tmp/a2a-t5.pcap 'tcp or udp'
# 2. Build user, second shell. Clean run; must PASS:
cd <module root> && A2A_PCAP=/tmp/a2a-t5.pcap go test ./test/acceptance -run 'T5' -count=1 -v
# 3. Negative control; must FAIL and name the observer 4-tuple:
cd <module root> && A2A_PCAP=/tmp/a2a-t5.pcap A2A_FAULT_THIRD_PARTY=1 go test ./test/acceptance -run 'T5' -count=1 -v
# 4. Root shell: press Ctrl-C to stop tcpdump, then remove the capture:
sudo rm -f /tmp/a2a-t5.pcap
```

The capture file must be readable by the account that runs the test.

## 11. Not built yet

These are still missing, and they are named here so nobody hunts for a flag that does not
exist.

- **A Windows service's own message table.** The Event Log source is registered against the
  system's `EventCreate.exe` message file, so a refusal's text appears as written; there is no
  `a2a.mc` message table that would give the entry a numbered message of its own.
- **A rotation command.** Retained keys are listed (`a2a keys retained`) and a rotation in
  progress is reported (`a2a health` -> `rotation_pending`, with its 24-hour deadline), but
  there is no `a2a key rotate`: retiring a key is still done by the operator who holds the
  keys, and the roster update that follows is an ordinary roster change.
- **A CLI that writes grants and transit records.** The daemon accepts them
  (`POST /local/v1/delegation/grant`, `POST /local/v1/delegation/record`) and enforces every
  rule on them, but `a2a` has no command that builds and signs one: the Keeper's tooling
  signs the grant, and the node records it. `a2a delegation ledger` reads the result.
- **A clearance policy in the daemon.** The ledger refuses every delegation with
  `clearance_undecided` until a comparison function is installed, and `daemon.Run` installs
  none: the policy is a decision nobody has taken yet (batch twenty, item 5). Until it is,
  a transit offered to a running daemon is refused, which is the fail-closed answer rather
  than a guess.
- **A dedicated Keeper field in the A2A roster.** The signed roster carries no `keeper`
  field; the ledger reads the node whose `role` is `keeper` in the sequence the authorisation
  names. A cluster whose Keeper is designated some other way must say so, and that mapping is
  one constant in `internal/daemon/delegationapi.go`.
- **Roster signing with `agent_keys` from the CLI.** `a2a roster sign` signs whatever document
  it is given, `agent_keys` included, but nothing offers to add a pin for you: enroll the key
  with `a2a agent keygen`, then put its public key into that node's `agent_keys` in the
  document you sign.
