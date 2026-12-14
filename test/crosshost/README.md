# Cross-host smoke

`smoke.sh` runs two real daemons on two different machines and sends real messages
between them, in both directions.

## Why this is not in CI

The automated acceptance suite (`test/acceptance`) runs two daemons on one host over
loopback. Loopback has no MTU limit worth the name, no packet loss, no reordering and
no real TLS handshake cost. So every "end to end" claim that suite supports is a claim
about systems on one machine talking to each other.

Cross-host testing cannot ride on a hosted CI runner: the runner has no route to a
private fleet, and a self-hosted runner that did would have to hold ssh keys to
production nodes. So this script runs where the fleet is, against hosts an operator
names.

## Running it

On a machine that can ssh to two hosts that both run an answering `a2a` daemon:

```sh
test/crosshost/smoke.sh hostA hostB            # 5 messages each way
test/crosshost/smoke.sh hostA hostB 20         # more samples
SSH_OPTS="-i ~/.ssh/fleet" test/crosshost/smoke.sh hostA hostB
A2A_BIN=/opt/a2a/a2a test/crosshost/smoke.sh hostA hostB
```

What it does, in order:

1. Both daemons answer `a2a peers`, and each side lists the other as `UP`.
2. Reports the version at each end and warns when they differ. Two builds are two
   programs, not one protocol.
3. Measures clock skew by reading both clocks in parallel and keeping the smallest
   difference across five samples. A sequential read adds the difference between two
   ssh round trips to the answer: that reported 158 ms between hosts whose NTP
   offsets differed by 13 ms.
4. Sends N messages each way and reports `p50` and `max` of created-to-accepted
   latency, read from the sender's own outbox so the ssh round trip is not in the
   number. A negative latency is reported as unusable timing, not as a fast message.
5. Fails if any message was not accepted.

Exit code is non-zero when a precondition fails or a direction delivers nothing.

## Fault injection

This script deliberately does **not** change any network. Fault injection on a host
that is also doing production work is an operator decision, not a test step, so it is
done by hand:

```sh
# On hostA, toward hostB's address, add 200 ms of one-way delay:
sudo tc qdisc add dev "$IFACE" root handle 1: prio bands 4
sudo tc qdisc add dev "$IFACE" parent 1:4 handle 40: netem delay 200ms
sudo tc filter add dev "$IFACE" protocol ip parent 1:0 prio 4 u32 \
     match ip dst "$HOST_B_ADDR"/32 flowid 1:4

# Remove it:
sudo tc qdisc del dev "$IFACE" root
sudo tc qdisc replace dev "$IFACE" root fq_codel
```

Rules that keep this from taking the fleet down:

- **One host at a time.** Bend the network from A to B; never both directions at
  once. The other direction is the path you use to get back in and to repair it.
- **Filter by host, not by whole interface.** A `prio` band with a `u32` match on the
  destination address leaves other peers, and your ssh connection, alone.
- **Always restore.** `tc qdisc del ... root` then `replace root fq_codel` (or
  whatever the interface had). Do not leave a netem qdisc behind on a production host.
- **Then run `smoke.sh`** and expect higher `p50`, possibly failed deliveries while
  the cut is in place, and 100% `QUEUED` rather than lost when the peer is cut off.

What the fault-injection run showed, recorded here because it is the reason the
scenario exists: 200 ms of delay produced 688 ms of create-to-accept; 20% loss was
absorbed by TCP retransmission (delivered, 286 ms); a 100% cut left all messages
`QUEUED` and none lost, and they were delivered once the cut was removed.
