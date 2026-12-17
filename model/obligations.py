"""Small independent submodels of transcript binding and overlap handling."""
from itertools import product


def binding_cases():
    # A 1 denotes a substitution, e.g. an old but genuine proof of a
    # different transcript. Tuple equality models ideal hashes and tags.
    cases = 0
    for receiver, generation in product(('client', 'server'), range(2)):
        peer = 'client' if receiver == 'server' else 'server'
        expected_key = (peer, generation, 0)
        for flags in product(range(2), repeat=11):
            (stale, foreign, wrong_role, wrong_epoch, old_random, suite,
             altered_ext, stale_cv, bad_path, stale_fin, old_cache) = flags
            key = (peer, generation ^ stale, foreign)
            signed_by = receiver if wrong_role else peer
            path = (generation ^ wrong_epoch, old_random, suite, altered_ext, key)
            cv = (signed_by, key, path if not stale_cv else 'old path')
            finished = (('old path' if bad_path else path), cv,
                        'old secret' if stale_fin else 'live secret')
            cache = (peer, generation ^ old_cache, key)
            ok = (key == expected_key and cache == (peer, generation, expected_key)
                  and path[0] == generation and path[2] == 0
                  and cv == (peer, key, (generation, 0, 0, 0, key))
                  and finished == (path, cv, 'live secret'))
            # A stale cache entry cannot be *used*. Fresh parsing may
            # independently succeed after that miss.
            assert ok == (not any(flags)), (receiver, generation, flags)
            cases += 1
    return cases


def merge(state, start, fragment):
    if start < 0 or not fragment or start + len(fragment) > len(state):
        return None
    result = list(state)
    for i, value in enumerate(fragment, start):
        if state[i] is not None and state[i] != value:
            return None
        result[i] = value
    return tuple(result)


def fragment_cases():
    # All partial states for a three-byte message, binary alphabet.
    cases = 0
    for state in product((None, 0, 1), repeat=3):
        for start, size in product(range(-1, 5), range(5)):
            for part in product((0, 1), repeat=size):
                new = merge(state, start, part)
                mapping = dict(enumerate(part, start))
                old = {i: b for i, b in enumerate(state) if b is not None}
                allowed = (mapping and mapping.keys() <= {0, 1, 2}
                           and old | mapping == mapping | old)
                if allowed:
                    union = old | mapping
                    assert new == tuple(union.get(i) for i in range(3))
                    assert (None not in new) == (len(union) == 3)
                    assert merge(new, start, part) == new
                else:
                    assert new is None
                cases += 1
    return cases
