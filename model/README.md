# Bounded state checks

Run `python3 -B model/check.py` from the repository root with Python 3.10+
and assertions enabled. The checker needs only the standard library.

## What is explored

One client and one server each have one active slot, one optional interruption
with a fresh start, and one optional independent rotation with a fresh start.
The two serial bits uniquely name a local attempt along any trace. Their high
bit names the provisioned generation. A reset forgets all local progress.
Historical messages remain available to the network indefinitely.

Breadth-first search tries every previously emitted logical message at every
state. Omission models loss, arbitrary selection models reordering, and
repeated selection models replay or retransmission. Unchanged states are
elided. This grants the network more opportunities to deliver legitimate
messages than a bounded timer would. A stale challenge can stall the client.
No scheduler is required to deliver anything.

The flow is CH, HRR, CH2, SH, SP and SF, CP and CF, ACK, DATA. Each P bundles
the credentials and signed proof with preceding extensions for that flight.
F is Finished. The two pieces can arrive in either order. The model buffers
authenticated pieces only after key establishment. ACK represents a protected
epoch-3 acknowledgment of the live client's Finished. DATA represents one
protected client record with one sequence number.

The checks require a live cookie before the expensive server step and at
most one such step per server attempt. Accepted pieces must have matching
emission evidence for both nonces. Authentication requires both pieces,
a matching generation and consistent local exchange bindings. An ACK must
have server acceptance evidence. DATA can be delivered at most once.
A peer that has yet to learn of revocation may still complete an old
exchange locally. There is no instantaneous distributed revocation guarantee.

## Results and limits

The fixed point has 13,235 states and 25,122 state-changing transitions.
580 states record delivery and 315 of these follow both rotations and both
interruptions in the live pair. Counts describe states, not probabilities.
For each of 168 states where generations agree and neither restart was used,
the checker exhibits a successful paired restart. This schedule delays stale
traffic, loses both server proof pieces before SH and delivers their retries
in reverse order. It assumes sufficient time, retries and stable credentials.
It proves existence of a schedule within this bound. Persistent loss, stale
traffic occupying the slot or exhausted budgets can prevent progress.

Six fault injections must trip designated assertions. They bypass the cookie,
pin or context check, keep stale pieces, accept duplicate data or redo the
expensive server step. An undetected fault fails the run.

Two separate finite checks in `obligations.py` cover 8,192 combinations of
role, generation and eleven symbolic binding substitutions, plus 5,022
fragment insertions across all partial three-byte states over a binary
alphabet. The merge oracle requires consistent overlaps, valid bounds,
complete coverage and idempotent duplicates. A conflicting overlap rejects
the insertion. Stale parsed credentials must miss before any reparse.

These are specifications independent of the JavaScript. They assume fresh
nonces, ideal authenticated encryption, hashes and signatures, unique pins
and serialized non-rollback provisioning. The graph permits cross-generation
challenges even where ALPN validation would fail earlier. It abstracts away
malformed wire input, arbitrary new attacker sessions, numeric record handling,
timing, memory allocation, compromise and erasure. The separate small checks
are not composed into that graph. No cryptographic proof or implementation
refinement is implied.
