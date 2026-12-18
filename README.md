# PQMesh

**Experimental post-quantum DTLS for sleepy IPv6 links** · v0.1.0

What happens when a sensor sleeps halfway through a signed handshake and wakes up with a new identity? PQMesh lets you drop fragments, replace both credentials, replay the old traffic and check what each endpoint actually accepts.

The host library uses ephemeral ML-KEM-768, mutual ML-DSA-44 and pinned raw public keys. It targets UDP over OpenThread. **Research use only.** This paired profile has limited DTLS interoperability. Hardware fit, radio behavior, energy and production security are unverified.

## Replay a rotation

Use Node.js 24.14.0 with OpenSSL 3.5.5 and Python 3.14 for the model and simulations. No package downloads are needed.

    git clone https://github.com/nazeeh111/PQMesh.git
    cd PQMesh
    node demo.mjs
    node --test test/*.test.mjs
    python3 -B model/check.py
    python3 -B bench/test_sim.py

The demo asserts that both old handles close, both replacement endpoints reach connected with equal transcript hashes, and a replayed application sample delivers once. It also verifies a protected receipt. A fresh run generates disposable keys. Expect three deliberate drops, 162 delivered datagrams and 36,488 payload bytes including replays. Use --capture to write capture.jsonl or --udp for an optional IPv6 loopback test. The released [payload trace](results/capture.jsonl) and [run summary](results/replay.json) are from the in-process transport. The host denied loopback binding. The recorded 63,744 KiB process peak includes both endpoints, Node and capture buffers.

## Use a slot

~~~js
import { identity, pin, slot } from './endpoint.mjs'
import { drive } from './driver.mjs'

const device = identity()
const gateway = identity()
const owner = slot('client', {
  privateKey: device.privateKey,
  peerPin: pin(gateway.publicKey),
  generation: 1
})
const client = owner.start({ fragment: 416, cache: false })
const pump = drive(client, 0, { window: 6, rto: 400 })
const firstBatch = pump.wake(0)
~~~

Send each buffer as one datagram to the connected peer. Supply received buffers to pump.receive(now, buffer) and submit pump.wake(now) batches on send opportunities, with a monotonic millisecond clock. The server uses the opposite pin and role. Only a returned data buffer is application input. Call client.protect(buffer) after confirmation. Deliver the result of client.shutdown() to send a protected close. Call owner.rotate with a new authorized record and create a new exchange and driver. See [provisioning, deadlines and limits](docs/profile.md) before integration. The [demo](demo.mjs) uses the lower-level interface to control the exact fault schedule.

## Does joint tuning help?

Across 3,072 simulated attempts per policy, joint search completed 3,069 versus 1,918 for settings combined independently. The latter exceeded the arena on 1,152 attempts. **Sequential tuning found exactly the same configuration as joint search.** The actionable finding is to recheck total memory after each choice. These times and budgets are synthetic.

|Evidence|Start here|
|---|---|
|Experiment|[Frozen plan](bench/PLAN.md) · [methods, controls and results](bench/README.md) · [trials](results/sim.csv)|
|Protocol|[Profile and wolfSSL comparison](docs/profile.md) · [review findings](docs/review.md) · [hardware procedure](docs/hardware.md)|
|Correctness|[13,235-state model](model/README.md) · [fault sweep](test/drop.test.mjs) · [synthetic vector](test/vector.json)|
|Paper|[PDF](paper/main.pdf) · [LaTeX](paper/main.tex) · compile twice with pdflatex main.tex in paper/|

Cite the paper at the permanent Zenodo DOI [https://doi.org/10.5281/zenodo.25341089](https://doi.org/10.5281/zenodo.25341089), with software metadata in [CITATION.cff](CITATION.cff).

The [independent Python calculation](test/vector.py) covers the synthetic key schedule. The record vector is a host regression fixture. No live secrets are distributed. [MIT license](LICENSE).
