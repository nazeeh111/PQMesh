"""Python 3.11+. Synthetic design screen. See PLAN.md and README.md."""
import csv
from functools import lru_cache
from itertools import product
import json
from math import ceil
from pathlib import Path
from random import Random
from statistics import mean
import sys

BASE = (224, 1200, 2, 0, 0)
GRID = list(product([96, 224, 416], [400, 1200], [2, 6], [0, 1], [0, 1]))
MODES = ['first', 'warm', 'miss', 'recovery']
TRAIN = [(1, 60, 12288, 1), (3, 160, 10240, 2)]
TEST = [(h, w, a, k) for h, w, (a, k) in product(
    [2, 4], [80, 200], [(11264, 1.25), (13312, 2.5)])]
CAP = 30000
OUT = Path(__file__).resolve().parents[1] / 'results'
FIELDS = 'ok ms udp retry peak kem sign verify parse setup_ms setup_bytes rejected'.split()


@lru_cache(None)
def flights(size):
    def pieces(n, overhead):
        return [min(n - i, size) + overhead for i in range(0, n, size)]
    auth = pieces(1344, 34) + pieces(2424, 34) + pieces(32, 34)
    sh = pieces(1140, 25)
    return ([pieces(1280, 25), pieces(90, 25), pieces(1320, 25),
             sh + [46, 45] + auth, auth], len(sh))


def channel(seed, hops, period):
    rng = Random(seed)
    return (rng.randrange(period),
            [(rng.randbytes(CAP), rng.randbytes(CAP // 500)) for _ in range(hops)])


def run(policy, env, trace, mode):
    size, rto, window, overlap, retain = policy
    hops, period, arena, scale = env
    phase, paths = trace
    series, hello = flights(size)
    t = sent = retry = kem = sign = verify = parse = setup = pins = rejected = peak = 0

    def result(ok):
        return (ok, t if ok else CAP, sent, retry, peak, kem, sign, verify, parse,
                setup, pins, rejected)

    def transmit(length):
        nonlocal t, sent
        if t >= CAP:
            return False
        sent += length
        success = True
        for samples, bursts in paths:
            for _ in range(ceil(length / 80)):
                if t >= CAP:
                    return False
                # 1/256 residual erasure per frame, rising to 16/256 in bad blocks.
                if samples[t] < (16 if bursts[t // 500] < 24 else 1):
                    success = False
                t += 4
        return success and t < CAP

    for interrupted in ([True, False] if mode == 'recovery' else [False]):
        cached = retain and (mode == 'warm' or interrupted)
        if mode in ('first', 'miss') or (mode == 'recovery' and not interrupted):
            delay = {'first': 500, 'miss': 350, 'recovery': 700}[mode]
            setup += delay
            pins += 2 * (1334 + 32)
            t += delay

        # Worst endpoint reservation, including simultaneous staging and parsing.
        demand = (2048 + 4963 + window * (size + 34) + 1334 * retain
                  + 1536 * (overlap and not cached))
        if demand > arena:
            rejected = 1
            return result(0)
        peak = max(peak, demand)
        kem += 1
        t += ceil(12 * scale)
        if overlap and not cached:
            parse += 2
            ready = t + ceil(24 * scale)

        for i, flight in enumerate(series):
            received = set()
            accepted = False
            attempt = 0
            while True:
                if attempt:
                    t += rto * 2 ** (attempt - 1)
                    if t >= CAP:
                        return result(0)
                    retry += 1
                for j, length in enumerate(flight):
                    if j % window == 0:
                        t += (phase - t) % period
                    delivered = transmit(length)
                    if t >= CAP:
                        return result(0)
                    if delivered and (i != 3 or j < hello or len(received) >= hello):
                        received.add(j)
                    if interrupted and i == 3 and j + 1 == len(flight) // 2:
                        break
                if interrupted and i == 3:
                    break
                if len(received) == len(flight):
                    if i != 4:
                        break
                    # Server accepts once. Final flight retry elicits a fresh ACK
                    # only on receipt of another valid Finished record.
                    new_accept = not accepted
                    if new_accept:
                        verify += 1
                        t += ceil(18 * scale)
                        accepted = True
                    if new_accept or delivered:
                        t += (phase - t) % period
                        if transmit(40):
                            return result(1)
                attempt += 1
            if i == 2:
                kem += 1
                sign += 1
                t += ceil(45 * scale)
            if i == 3 and not interrupted:
                if not cached:
                    if overlap:
                        t = max(t, ready)
                    else:
                        parse += 2
                        t += ceil(48 * scale)
                kem += 1
                verify += 1
                sign += 1
                t += ceil(65 * scale)
            if interrupted and i == 3:
                break
    raise AssertionError('unreachable')


def train():
    scores = {p: [0, 0] for p in GRID}
    for env in TRAIN:
        for seed in range(1, 21):
            trace = channel(seed, *env[:2])
            for p in GRID:
                for m in MODES:
                    row = run(p, env, trace, m)
                    scores[p][0] += row[1]
                    scores[p][1] += row[2]
    def best(domain):
        return min(domain, key=lambda p: (*scores[p], p))
    independent = tuple(best([p for p in GRID if p[:i]+p[i+1:] == BASE[:i]+BASE[i+1:]])[i]
                        for i in range(5))
    joint = best(GRID)
    # Exploratory comparator. Change one coordinate at a time, retaining
    # earlier choices. Strictly improving (time,bytes,policy) ensures termination.
    greedy = BASE
    while True:
        previous = greedy
        for i in range(5):
            greedy = best([p for p in GRID if p[:i]+p[i+1:] == greedy[:i]+greedy[i+1:]])
        if previous == greedy:
            break
    return {'G': greedy, 'B': BASE, 'I': independent, 'J': joint,
            **{'restore_' + key: joint[:i] + (independent[i],) + joint[i+1:]
               for i, key in enumerate(['size', 'timer', 'queue', 'overlap', 'retain'])}}


def quantile(values, p):
    return sorted(values)[ceil(p * len(values))-1] if values else None


def summary(rows):
    times = [r[1] for r in rows if r[0]]
    return dict(n=len(rows), completed=len(times),
                **{f'p{x}': quantile(times, x / 100) for x in [50, 95, 99]},
                max_peak=max(r[4] for r in rows),
                **{key: round(mean(col), 6) for key, col in zip(FIELDS, zip(*rows))})


def effects(groups):
    i, j, delta = map(sum, zip(*groups))
    return 1 - j / i, delta / (4 * len(groups))


def evaluate(policies):
    rows = {k: [] for k in policies}
    blocks = []
    with (OUT / 'sim.csv').open('w', newline='') as f:
        write = csv.writer(f, lineterminator='\n').writerow
        write(['cell', 'seed', 'policy', 'mode', *FIELDS])
        for cell, env in enumerate(TEST):
            block = []
            for index in range(1, 97):
                seed = 910000 + cell * 1000 + index
                trace = channel(seed, *env[:2])
                trials = {p: [run(p, env, trace, m) for m in MODES]
                          for p in set(policies.values())}
                for label, p in policies.items():
                    rows[label].extend(trials[p])
                    for mode, row in zip(MODES, trials[p]):
                        write([cell, seed, label, mode, *row])
                left, right = [trials[policies[k]] for k in 'IJ']
                block.append((sum(r[1] for r in left), sum(r[1] for r in right),
                              sum(b[0]-a[0] for a,b in zip(left, right))))
            blocks.append(block)
    rng = Random(8467)
    observed = effects([x for b in blocks for x in b])
    boot = [effects([rng.choice(b) for b in blocks for _ in b]) for _ in range(2000)]
    ci = [[quantile(v, q) for q in [.025, .975]] for v in zip(*boot)]
    stats = {k: {'all': summary(v), **{m: summary(v[i::4]) for i,m in enumerate(MODES)}}
             for k,v in rows.items()}
    win = (ci[0][0] >= .05 and ci[1][0] >= 0 and
           all(stats['J'][m]['completed'] >= stats['I'][m]['completed'] for m in MODES))
    report = dict(policies=policies, cells=TEST, effects=observed, ci=ci, win=win, stats=stats)
    (OUT / 'sim.json').write_text(json.dumps(report, indent=2) + '\n')
    print(observed, ci, win)


if __name__ == '__main__':
    selected = train()
    print(selected)
    if sys.argv[1:] == ['--held-out']:
        evaluate(selected)
