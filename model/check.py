"""Exhaustive finite-state test of an idealized single-slot DTLS policy."""
from collections import Counter, deque
from typing import NamedTuple
from obligations import binding_cases, fragment_cases

if not __debug__:
    raise SystemExit("Run without -O. Assertions are the safety checks.")


# A serial's low bit records interruption and its high bit records rotation.
# Neither transition clears a bit, so each serial is fresh within a trace.
class State(NamedTuple):
    c: int = 0
    s: int = 0
    cookie: int = -1         # server attempt selected by the client
    challenge: int = -1      # client attempt challenged by the server
    hello: bool = False      # client processed ServerHello
    busy: bool = False       # server did its expensive KEM + signing step
    left: int = 0            # bits 1 proof, 2 Finished, 4 ack
    right: int = 0           # bits 1 proof, 2 Finished, 4 app delivered
    wire: frozenset = frozenset({('CH', 0, -1)})


def reset(x, role, bit, mutant):
    if role == 'client':
        c = x.c | bit
        return x._replace(c=c, cookie=-1, hello=False, left=0,
                          wire=x.wire | {('CH', c, -1)})
    return x._replace(s=x.s | bit, challenge=-1, busy=False,
                      right=x.right if mutant == 'retain' else 0)


def deliver(x, msg, mutant):
    kind, c, s = msg
    pair = (c, s)
    if kind == 'CH' and x.challenge == -1:
        return x._replace(challenge=c, wire=x.wire | {('HRR', c, x.s)})
    if kind == 'HRR' and x.cookie == -1:
        # A stale opaque cookie can stall a fresh client. Its CH2 cannot
        # pass the server check, so omit that undeliverable CH2.
        if c != x.c:
            return x._replace(cookie=-2)
        return x._replace(cookie=s, wire=x.wire | {('CH2', c, s)})
    if kind == 'CH2' and (not x.busy or mutant == 'redo') and c == x.challenge:
        if s == x.s or mutant == 'cookie':
            assert not x.busy, 'repeated expensive work'
            return x._replace(busy=True, wire=x.wire |
                              {(k, c, x.s) for k in ('SH', 'SP', 'SF')})
    if kind == 'SH' and x.cookie >= 0 and not x.hello:
        if pair == (x.c, x.cookie):
            return x._replace(hello=True)
    if kind in ('SP', 'SF') and x.hello and pair == (x.c, x.cookie):
        bits = x.left | (1 if kind == 'SP' else 2)
        if bits == 3 and x.left != 3:
            if c >> 1 != s >> 1 and mutant != 'pin':
                return x
            return x._replace(left=bits, wire=x.wire |
                              {('CP', c, s), ('CF', c, s)})
        return x._replace(left=bits)
    if kind in ('CP', 'CF') and x.busy:
        if pair == (x.challenge, x.s) or mutant == 'context':
            bits = x.right | (1 if kind == 'CP' else 2)
            if bits == 3 and x.right != 3:
                if c >> 1 != x.s >> 1:
                    return x
                return x._replace(right=bits, wire=x.wire |
                                  {('ACK', x.challenge, x.s)})
            return x._replace(right=bits)
    if kind == 'ACK' and x.left == 3 and pair == (x.c, x.cookie):
        return x._replace(left=7, wire=x.wire | {('DATA', c, s)})
    if kind == 'DATA' and pair == (x.challenge, x.s):
        if x.right == 3 or (x.right == 7 and mutant == 'replay'):
            assert x.right != 7, "duplicate delivery"
            return x._replace(right=7)
    return x


def check(x):
    def sent(k, c, s):
        return (k, c, s) in x.wire

    if x.busy:
        assert sent('CH2', x.challenge, x.s), "work without live cookie"
    # Independent ghost evidence: which attempts actually emitted a proof?
    for bits, c, s, side in ((x.left, x.c, x.cookie, 'S'),
                             (x.right, x.challenge, x.s, 'C')):
        if bits & 1:
            assert sent(side+'P', c, s), "stale proof"
        if bits & 2:
            assert sent(side+'F', c, s), "stale Finished"
        if bits >= 3:
            assert c >> 1 == s >> 1, "wrong pinned generation"
            assert sent('CH2', c, s) and sent('SH', c, s)
    if x.left == 7:
        assert sent('ACK', x.c, x.cookie)
    if x.right == 7:
        assert sent('DATA', x.challenge, x.s)
    if x.left >= 3 and x.right >= 3:
        # Both local authentications need not belong to one exchange:
        # when either nonce links them, both nonces must agree.
        assert (x.c == x.challenge) == (x.s == x.cookie)


def successors(x, mutant):
    for role, serial in [('client', x.c), ('server', x.s)]:
        for bit, event in [(1, 'interrupt'), (2, 'rotate')]:
            if not serial & bit:
                yield role + '-' + event, reset(x, role, bit, mutant)
    # Persistent network. Arbitrarily delay or replay any emission.
    for msg in sorted(x.wire):
        y = deliver(x, msg, mutant)
        if y != x:
            yield msg[0], y


def restart_witness(x):
    """Both restart into a stable generation with timely fresh delivery."""
    y = reset(reset(x, 'client', 1, None), 'server', 1, None)
    # Two reordered proof pieces arrive before SH and must be sent again.
    for k in 'CH HRR CH2 SP SF SH SF SP CF CP ACK DATA'.split():
        event = (k, y.c, -1 if k == 'CH' else y.s)
        assert event in y.wire
        y = deliver(y, event, None)
        check(y)
    assert y.left == y.right == 7


def explore(mutant=None):
    initial = State()
    queue = deque([initial])
    seen = {initial}
    counts = Counter()
    while queue:
        x = queue.popleft()
        check(x)
        if not mutant and x.c == x.s and not x.c & 1:
            restart_witness(x)
            counts['witnesses'] += 1
        if x.right == 7:
            counts['delivered'] += 1
            if x.c == x.s == 3 and x.challenge == x.c and x.cookie == x.s:
                counts['recovered'] += 1
        for event, y in successors(x, mutant):
            counts['edges'] += 1
            if y not in seen:
                seen.add(y)
                queue.append(y)
    assert counts['recovered'] > 0
    return len(seen), dict(counts)


if __name__ == '__main__':
    print('binding cases:', binding_cases(), 'merge cases:', fragment_cases())
    print('reachable states and totals:', *explore())
    faults = {'cookie': 'work without live cookie', 'pin': 'wrong pinned generation',
              'context': 'stale Finished', 'retain': 'stale Finished',
              'replay': 'duplicate delivery', 'redo': 'repeated expensive work'}
    for mutation, reason in faults.items():
        try:
            explore(mutation)
        except AssertionError as failure:
            assert str(failure) == reason, failure
            print(mutation, 'caught:', failure)
        else:
            raise RuntimeError('undetected mutation: ' + mutation)
