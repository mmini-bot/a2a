#!/usr/bin/env python3
"""Cross-host benchmark driver for a running multi-node A2A roster.

Run on the sender node. It talks to the sender's local API over loopback and
measures serial text delivery and S5 queue/drain against peers in the roster.
The driver is intentionally small and uses only the Python standard library;
it is not the acceptance harness (that harness is loopback-only).

Examples:
  python3 bench_multihost.py --scenario s1 --s1-rounds 200
  python3 bench_multihost.py --scenario s2 --s2-per-peer 50
  python3 bench_multihost.py --scenario s5-send --s5-count 200
  python3 bench_multihost.py --scenario s5-drain
"""
import argparse, http.client, json, statistics, time, sys, math, os

parser = argparse.ArgumentParser()
parser.add_argument('--scenario', default='s1,s2')
parser.add_argument('--s1-rounds', type=int, default=200)
parser.add_argument('--s1-peer', default='a2a-bench-02')
parser.add_argument('--s2-per-peer', type=int, default=50)
parser.add_argument('--peers', default='a2a-bench-02,a2a-bench-03,a2a-bench-04,a2a-bench-05,a2a-bench-06,a2a-bench-07,a2a-bench-08,a2a-bench-09,a2a-bench-10')
parser.add_argument('--s5-peer', default='a2a-bench-02')
parser.add_argument('--s5-count', type=int, default=200)
args = parser.parse_args()

api = open(os.path.expanduser('~/a2a-data/run/api.addr')).read().strip()
token = open(os.path.expanduser('~/a2a-data/run/api.token')).read().strip()
host, port = api.rsplit(':', 1); port = int(port)
conn = http.client.HTTPConnection(host, port, timeout=60)

def request(method, path, body=None):
    hdr = {'Authorization': 'Bearer ' + token}
    data = None
    if body is not None:
        data = json.dumps(body).encode(); hdr['Content-Type'] = 'application/json'
    for attempt in range(5):
        try:
            conn.request(method, path, body=data, headers=hdr)
            resp = conn.getresponse(); raw = resp.read()
            if resp.status != 200:
                raise RuntimeError(f'HTTP {resp.status}: {raw[:200]!r}')
            return json.loads(raw or b'{}')
        except Exception:
            if attempt == 4: raise
            conn.close(); time.sleep(0.05)

def send(to, text):
    r = request('POST', '/local/v1/send', {'to': to, 'kind': 'msg.text', 'text': text})
    return r['msg_id']

def state(mid):
    rows = request('GET', '/local/v1/status?msg_id=' + mid)
    return rows[0]['state'] if rows else 'ABSENT'

def wait_accepted(mid, timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        st = state(mid)
        if st in ('ACCEPTED','PROCESSED','DONE'):
            return st
        time.sleep(0.002)
    raise TimeoutError(f'{mid} still {state(mid)}')

def pct(xs, p):
    if not xs: return 0.0
    xs = sorted(xs); idx = min(len(xs)-1, max(0, math.ceil(p*len(xs))-1)); return xs[idx]

def fmt_ms(sec): return f'{sec*1000:.1f} ms'

def run_s1():
    text = 'x' * 1024
    # message id warmup
    mid = send(args.s1_peer, text); wait_accepted(mid)
    samples = []
    t0all = time.time()
    for i in range(args.s1_rounds):
        t0 = time.time()
        mid = send(args.s1_peer, text)
        wait_accepted(mid)
        samples.append(time.time() - t0)
    elapsed = time.time() - t0all
    print('### S1 cross-host serial round trip')
    print(f'peer={args.s1_peer} messages={args.s1_rounds} elapsed={elapsed:.3f}s throughput={args.s1_rounds/elapsed:.1f} msg/s')
    print(f'p50={fmt_ms(pct(samples,.50))} p95={fmt_ms(pct(samples,.95))} p99={fmt_ms(pct(samples,.99))} max={fmt_ms(max(samples))}')
    print(f'mean={fmt_ms(sum(samples)/len(samples))}')
    print()

def run_s2():
    peers = [p.strip() for p in args.peers.split(',') if p.strip()]
    text = 'z' * 1024
    print('### S2 cross-host direct messages vs peer count')
    print('peers messages elapsed throughput p50 p95 p99')
    for n in (2, 5, 9):
        subset = peers[:n]
        # warmup one message to each peer
        for p in subset:
            mid = send(p, text); wait_accepted(mid)
        samples = []
        t0all = time.time()
        for i in range(args.s2_per_peer):
            for p in subset:
                t0 = time.time()
                mid = send(p, text); wait_accepted(mid)
                samples.append(time.time() - t0)
        elapsed = time.time() - t0all
        print(f'{n} {len(samples)} {elapsed:.3f}s {len(samples)/elapsed:.1f} msg/s '
              f'{fmt_ms(pct(samples,.50))} {fmt_ms(pct(samples,.95))} {fmt_ms(pct(samples,.99))}')
    print()

def run_s5_send():
    text = 'q' * 1024
    mid = send(args.s5_peer, text)
    # allow the daemon to mark the path waited/failed once before bulk queue
    time.sleep(0.2)
    ids = []
    t0 = time.time()
    for i in range(args.s5_count):
        ids.append(send(args.s5_peer, text))
    elapsed = time.time() - t0
    open(os.path.expanduser('~/s5_ids.json'), 'w').write(json.dumps(ids))
    print(f'### S5 queue while peer down: peer={args.s5_peer} count={args.s5_count} elapsed={elapsed:.3f}s rate={args.s5_count/elapsed:.1f} msg/s')
    print(f'first_status={state(ids[0])} last_status={state(ids[-1])}')
    print()

def run_s5_drain():
    ids = json.loads(open(os.path.expanduser('~/s5_ids.json')).read())
    t0 = time.time()
    pending = set(ids)
    deadline = time.time() + 300
    while pending and time.time() < deadline:
        rows = request('GET', '/local/v1/status')
        for r in rows:
            if r.get('msg_id') in pending and r.get('state') in ('ACCEPTED','PROCESSED','DONE'):
                pending.discard(r['msg_id'])
        if pending:
            time.sleep(0.05)
    elapsed = time.time() - t0
    print(f'### S5 drain after peer return: count={len(ids)} elapsed={elapsed:.3f}s rate={len(ids)/elapsed:.1f} msg/s remaining={len(pending)}')
    print()

scenarios = [s.strip() for s in args.scenario.split(',') if s.strip()]
if 's1' in scenarios: run_s1()
if 's2' in scenarios: run_s2()
if 's5-send' in scenarios: run_s5_send()
if 's5-drain' in scenarios: run_s5_drain()
