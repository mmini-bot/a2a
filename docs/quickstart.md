# Quickstart: two nodes, one message and a reply

This is the canonical Linux quickstart for A2A. It uses only two hosts, neutral labels
(**Node A**, **Node B**, **Agent A**, **Agent B**) and no relay, hub, external queue or
account service.

The exercise takes about 15 minutes. Every command has an expected result; if something
differs, follow the failure link and do not skip to the next step.

## Prerequisites

- Two Linux hosts running systemd, with TCP port `9410` reachable between them and the
  local API kept on loopback.
- A non-root login account (called `ops` below) with passwordless `sudo`.
- `curl`, `sha256sum` and `python3` installed on both hosts.
- Time roughly synchronized (NTP enabled). Peers reject badly skewed requests.

A relay is not used. Leave `relay.enabled` unset; every message below goes directly from
one node to the other.

## 1. Download and verify the binary on each node

Do this on both Node A and Node B as `ops`. The example uses `v0.3.1`; if those
release assets are not published yet, use the newest published release tag instead.

```sh
VERSION=v0.3.1
curl -fLO "https://github.com/mmini-bot/a2a/releases/download/$VERSION/a2a-linux-amd64"
curl -fLO "https://github.com/mmini-bot/a2a/releases/download/$VERSION/a2a-linux-amd64.sha256"
digest="$(tr -d '\r\n' < a2a-linux-amd64.sha256)"
printf '%s  %s\n' "$digest" a2a-linux-amd64 | sha256sum -c -
sudo install -m 0755 a2a-linux-amd64 /usr/local/bin/a2a
a2a version
```

Expected:

- The published `.sha256` file contains the bare digest; the formatted
  `sha256sum -c -` check prints `a2a-linux-amd64: OK`.
- `a2a version` prints the version and commit and exits 0.

If the checksum fails or the release has no matching asset, stop. The scripted installer
and the release checksum policy are described in
[`operations.md`](operations.md#3-install-a-node).

## 2. Create signing keys on Node A

In production the signing keys belong on a separate offline machine. For this two-host
exercise, create them on Node A and never copy the private files to Node B.

```sh
mkdir -p "$HOME/a2a-signing"
chmod 700 "$HOME/a2a-signing"

a2a roster keygen --out "$HOME/a2a-signing/coordinator.key" --json > "$HOME/a2a-signing/coordinator.pub"
a2a roster keygen --out "$HOME/a2a-signing/mate.key"        --json > "$HOME/a2a-signing/mate.pub"
a2a roster keygen --out "$HOME/a2a-signing/recovery.key"    --json > "$HOME/a2a-signing/recovery.pub"

cat "$HOME/a2a-signing/coordinator.pub" "$HOME/a2a-signing/mate.pub" "$HOME/a2a-signing/recovery.pub"
```

Each `.pub` file contains one line like `ed25519:<hex>`. Those three public strings are
pinned by both nodes. The three private `.key` files are secrets: never put them in git,
chat, tickets or the data directory.

If the key files already exist, `roster keygen` refuses to overwrite them; that is the
intended safety stop.

## 3. Initialize the two node identities

Run the matching command on each host, using its own node id and IP address. Replace the
three `ed25519:...` values with the public strings from step 2.

On **Node A** (substitute its address for `192.0.2.10`):

```sh
sudo a2a init \
  --data-dir /var/lib/a2a \
  --node node-a \
  --listen 192.0.2.10:9410 \
  --advertise https://192.0.2.10:9410 \
  --coordinator-key ed25519:<COORDINATOR_PUBLIC> \
  --mate-key ed25519:<MATE_PUBLIC> \
  --recovery-key ed25519:<RECOVERY_PUBLIC> \
  --json | tee "$HOME/node-a.json"
```

On **Node B** (substitute its address for `192.0.2.11`):

```sh
sudo a2a init \
  --data-dir /var/lib/a2a \
  --node node-b \
  --listen 192.0.2.11:9410 \
  --advertise https://192.0.2.11:9410 \
  --coordinator-key ed25519:<COORDINATOR_PUBLIC> \
  --mate-key ed25519:<MATE_PUBLIC> \
  --recovery-key ed25519:<RECOVERY_PUBLIC> \
  --json | tee "$HOME/node-b.json"
```

Each prints one JSON object with `id`, `sign_key`, `enc_key`, `tls_spki` and `listen`.
Those objects are the public node entries used in the roster. Neither node starts a
daemon yet.

If `a2a init` refuses because the directory is already initialized, stop and use a fresh
data directory or remove the old test node; do not delete `a2a.marker` from a node you
intend to keep. See [`operations.md`](operations.md#3-install-a-node).

## 4. Build, sign and install the first roster

Copy Node B's public entry file to Node A (only the public JSON file):

```sh
scp "$HOME/node-b.json" ops@node-a:/home/ops/node-b.json
```

On **Node A**, add the agent identity each node hosts and build the unsigned roster:

```sh
python3 - <<'PY'
import json, os

home = os.path.expanduser("~/")
a = json.load(open(home + "node-a.json"))
b = json.load(open(home + "node-b.json"))
a["agents"] = ["agent-a"]
b["agents"] = ["agent-b"]
with open("roster-unsigned.json", "w") as f:
    json.dump({"nodes": [a, b]}, f, indent=2)
    f.write("\n")
PY
```

Sign it with both the coordinator and mate keys, then verify it:

```sh
sudo a2a roster sign \
  --data-dir /var/lib/a2a \
  --key "$HOME/a2a-signing/coordinator.key" \
  --mate-key "$HOME/a2a-signing/mate.key" \
  --in roster-unsigned.json \
  --out roster-signed.json

sudo a2a roster verify --data-dir /var/lib/a2a roster-signed.json
```

Expected output includes:

```text
signed seq=1 epoch=0 recovery=false signers=captain,mate prev= -> roster-signed.json
OK seq=1 roster_v=2 epoch=0 signers=captain,mate nodes=2 hash=sha256:...
```

(`captain` and `mate` are the two protocol signer labels; the private keys stay on the
signing machine.)

Copy only the signed roster to Node B, then install it on both nodes:

```sh
# on Node A (pulling from A to B, or copy the public JSON file by any safe means)
scp roster-signed.json ops@node-b:/home/ops/roster-signed.json

# on Node A
sudo a2a roster install --data-dir /var/lib/a2a roster-signed.json

# on Node B
sudo a2a roster install --data-dir /var/lib/a2a /home/ops/roster-signed.json
```

Both must print `installed roster seq 1`. A signature error exits 7; an unusable data
directory exits 78. Do not continue until both installs succeed. Roster history, chain
checks and key rotation are in [`operations.md`](operations.md#4-roster).

## 5. Mint the two agent tokens

Each agent gets a bearer bound to its roster identity. The token file is written by the
daemon's owner and is a secret; never print its contents.

On **Node A**:

```sh
sudo a2a agent token --data-dir /var/lib/a2a --scope agent:node-a/agent-a
```

On **Node B**:

```sh
sudo a2a agent token --data-dir /var/lib/a2a --scope agent:node-b/agent-b
```

Expected on each: `principal: agent:<node>/<agent>` and a line naming the token path
under `/var/lib/a2a/run/agents/`. The command exits non-zero if the roster does not name
that agent. Per-agent signing keys are an optional later step; see
[`operations.md`](operations.md#4d-one-signing-key-per-agent).

## 6. Start the services and check health

On **both** nodes:

```sh
sudo a2a service install --system --data-dir /var/lib/a2a
sleep 3   # local API files can take a few seconds to appear after install
sudo a2a service status
sudo a2a doctor --data-dir /var/lib/a2a
```

Expected:

- `service install` prints `unit: installed /etc/systemd/system/a2a.service` and
  `loaded: yes`.
- `a2a service status` reports the service active and the local API loopback address.
  If it exits before the local API files exist, wait a few seconds and retry.
- `doctor` prints `PASS` for `config`, `pinned_keys`, `node_identity`, `bearer_scope`,
  `secret_files`, `roster_chain`, `endpoints`, `durability`, `store_index` and
  `deployment_roster`.

On a fresh exercise, two `WARN` lines are expected and are not failures:

- `ceremony_selftest` — no self-test has been recorded yet; run
  `a2a selftest --ceremony` before production deployment if you want it recorded.
- `agent_keys` — the roster names an agent but does not pin a separate per-agent signing
  key, so the host key signs for it. This exercise uses that simpler mode.

On each node run:

```sh
sudo a2a peers --data-dir /var/lib/a2a
```

After the first exchange in the next step, the peer should show `MODE DUPLEX` (or
`I_DIAL`) and `VERDICT UP`; before any contact it may show `I_DIAL SILENT` and evidence
age `-1s`. That is normal until the first message. Doctor's `endpoints` check must
already be `PASS` on both nodes.

If doctor fails, use [`operations.md`](operations.md#7-when-something-is-wrong) and fix
the named check before sending.

## 7. Send a message from Agent A to Agent B

On **Node A**:

```sh
sudo a2a send \
  --data-dir /var/lib/a2a \
  --from-agent agent-a \
  --to node-b/agent-b \
  --text "hello from Agent A" \
  --json
```

The command accepts the message and prints JSON with `msg_id`, `state: "QUEUED"` and a
`deadline`. Initial `QUEUED` is normal: the daemon delivers in the background. Re-check
the sender state until it is `ACCEPTED`:

```sh
sudo a2a status --data-dir /var/lib/a2a <MSG_ID> --json
```

Expected when accepted:

```text
"state": "ACCEPTED"
"receipt_stages": ["accepted"]
```

If it stays `QUEUED` or becomes `WAITING_PATH`, the sender cannot reach the receiver; use
[`operations.md`](operations.md#7-when-something-is-wrong). A short offline test is in
step 9.

## 8. Inspect the mailbox, acknowledge, reply, and verify receipts

On **Node B**, list Agent B's mailbox using Agent B's bearer:

```sh
sudo a2a inbox \
  --data-dir /var/lib/a2a \
  --token-file /var/lib/a2a/run/agents/agent-b.token \
  --json
```

Expected: one row with `msg_id` equal to `<MSG_ID>`, `from: "node-a"`,
`from_agent: "agent-a"`, `to_agent: "agent-b"`, `state: "AVAILABLE"` and the text.

Acknowledge receipt and record the outcome:

```sh
sudo a2a ack --data-dir /var/lib/a2a \
  --token-file /var/lib/a2a/run/agents/agent-b.token <MSG_ID>

sudo a2a complete --data-dir /var/lib/a2a \
  --token-file /var/lib/a2a/run/agents/agent-b.token \
  --outcome done --text "received by Agent B" <MSG_ID>
```

On **Node A**, check the sender evidence:

```sh
sudo a2a status --data-dir /var/lib/a2a <MSG_ID> --json
```

Expected: `"state": "DONE"`, `"outcome": "done"`, and
`"receipt_stages": ["accepted", "processed", "outcome"]`. Receipt delivery is
asynchronous; allow a few seconds between `ack`/`complete` and the final status.

Now return a signed reply from Agent B to Agent A. On **Node B**:

```sh
sudo a2a send \
  --data-dir /var/lib/a2a \
  --from-agent agent-b \
  --to node-a/agent-a \
  --text "reply from Agent B" \
  --json
```

On **Node A**, read it with Agent A's token, then acknowledge and complete it:

```sh
sudo a2a inbox --data-dir /var/lib/a2a \
  --token-file /var/lib/a2a/run/agents/agent-a.token --json

sudo a2a ack --data-dir /var/lib/a2a \
  --token-file /var/lib/a2a/run/agents/agent-a.token <REPLY_MSG_ID>

sudo a2a complete --data-dir /var/lib/a2a \
  --token-file /var/lib/a2a/run/agents/agent-a.token \
  --outcome done --text "reply received" <REPLY_MSG_ID>
```

Check the reply's sender state on **Node B**:

```sh
sudo a2a status --data-dir /var/lib/a2a <REPLY_MSG_ID> --json
```

Expected: the same `DONE` state and `accepted,processed,outcome` stages. At this point
`sudo a2a peers` on both nodes should show `VERDICT UP`.

## 9. Stop one node, queue a message, and recover

Stop **Node B**:

```sh
sudo systemctl stop a2a
```

On **Node A**, send another message with a ten-minute deadline:

```sh
sudo a2a send \
  --data-dir /var/lib/a2a \
  --from-agent agent-a \
  --to node-b/agent-b \
  --text "queued while Node B was down" \
  --deadline 10m --json
```

While Node B is stopped, `a2a status --data-dir /var/lib/a2a <MSG_ID> --json` on Node A
shows `"state": "QUEUED"` and no receipt stages. The message is in Node A's durable
outbox; it has not been accepted by anyone.

Start Node B again:

```sh
sudo systemctl start a2a
```

Re-check the sender status on Node A every few seconds. Retry backoff can take up to
about 30 seconds in this exercise. Expected: `"state": "ACCEPTED"` and `"attempts": 2`;
then Node B can inspect, ack and complete the message as in step 8. If the deadline
expires while Node B is down, the sender records `FAILED_UNDELIVERED` with no delivery
receipts, and the message is not silently reported as delivered. Recovery rules and
deadline behavior are in [`operations.md`](operations.md#7-when-something-is-wrong).

## 10. Clean up the exercise

On **both** nodes:

```sh
sudo a2a service uninstall --system
sudo rm -rf /var/lib/a2a
```

On **Node A**, also remove the signing keys if they were created only for this exercise:

```sh
rm -rf "$HOME/a2a-signing" roster-unsigned.json roster-signed.json node-a.json
```

On **Node B**:

```sh
rm -f "$HOME/node-b.json" "$HOME/roster-signed.json"
```

Remove any firewall rule opened for port `9410`, and remove the release binary and
checksum files if they are no longer needed. Never leave private signing keys or bearer
tokens in a temporary directory.

## Where to go next

- Full command reference and recovery: [`operations.md`](operations.md)
- Normative protocol: [`SPEC.md`](SPEC.md)
- Threat model and security posture: [`threat-model.md`](threat-model.md)
- Why this shape: [`ROADMAP.md`](ROADMAP.md)
