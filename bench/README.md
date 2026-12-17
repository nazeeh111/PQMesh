# Design screen for a constrained port

Run from the repository root with Python 3.14.7, standard library only.

```sh
python3 bench/test_sim.py
python3 bench/sim.py                 # training only
python3 bench/sim.py --held-out      # overwrites results/sim.csv and sim.json
python3 bench/explore.py             # adds sim-fallback.csv and sim-fallback.json
```

[Plan](PLAN.md) was committed before the test runs. Only the plan, not a code hash, was preregistered. The exploratory controls G and F were added after seeing the training choices. G searches one coordinate at a time in declaration order until convergence, retaining preceding changes. F checks the I configuration before admission and falls back to two queued packets for any exchange that would exceed the arena. F uses the rejected indicator, a deterministic function of policy, arena and prior state, never observed loss. F always starts from the beginning. Re-running the main experiment adds G to the report without changing the original policies or thresholds.

## Simulation boundary

This is a discrete-time workload approximation, independent of the endpoint code. All alternatives use the same mandatory transcript work on successful fresh sessions. The simulator counts operations and tracks delivered fragment indices. It neither executes cryptography nor demonstrates protocol correctness. It assumes authenticated record handling, fresh record numbers on retransmission and reliable rotation notification. A hardware implementation would have to show it can satisfy these assumptions and storage budgets.

* The modeled flights contain message bodies of (1280), (90), (1320), (1140,12,11,1344,2424,32), (1344,2424,32) bytes and a single 40-byte ACK datagram. These approximations were fixed before host encoder measurements. The host reported 1290, 84, 1328, 1142, 29, 11, 1343, 2424 and 32 bytes respectively through server Finished. Each fragment consumes one UDP payload with 25 bytes of clear or 34 bytes of protected overhead. No coalescing. A flight can span multiple wake periods. Before each batch of up to the queue depth, wait until the next poll instant (inclusive) of a common periodic schedule with uniform random phase. Once started, a batch keeps the link awake to completion.
* Every UDP payload consumes one 4 ms slot per 80 bytes or fraction thereof at each serial hop. Even a failed datagram occupies its reserved slots. Each hop has independent random bytes indexed by absolute millisecond. Erasure occurs if the slot's byte is below one, or below 16 during a bad interval. An independent byte below 24 makes a 500 ms block bad. This is residual loss after hypothetical link retries. The model excludes actual 6LoWPAN headers, routing churn, contention and parent queue dynamics. A physical capture cannot be inferred from this model.
* Retry a whole incomplete flight with exponential backoff after transmission finishes. Retain received fragment indices, dropping protected server data until all ServerHello fragments arrive. A lost ACK causes a repeated final flight and another ACK on receipt of Finished. This idealizes sender knowledge of failure and omits simultaneous timers and partial ACKs. Recovery starts warm, interrupts after half the first server authentication flight, discards all progress and provisions a fresh generation. A timeout can prevent reaching the interruption.
* Modeled time in ms before applying the work multiplier is 12 for client KEM key generation, 45 for server encapsulation and signing, 65 for client decapsulation, verification and signing, 18 for server verification. Uncached parsing takes 24 per side. Overlap schedules both local parses at first transmission. Synchronous mode serializes both at the server-flight boundary. Caching means both peers can reuse parsed pins when warm. A setup includes two 1334-byte public keys with 32 bytes of metadata each, delivered out of band, at fixed costs of 500 ms initially, 350 ms on miss and 700 ms on rotation. Key manufacture, control-channel losses, parser validation implementation costs and cache population in a previous session are outside the timed window. These assumed values support sensitivity experiments only.
* Per-endpoint arena reservation in bytes equals 2048 bookkeeping + 4963 maximum flight body + queue depth times (fragment body limit + 34) + 1334 if retaining a parsed pin + 1536 for overlapped cold parsing. This assumes shared or in-place flight storage. All policies get the same per-cell budget. Reject before allocating if over budget. This is a hypothetical peak reservation excluding stack, crypto workspace, runtime, OS and radio buffers. It is **not** measured peak RAM or evidence that an MCU can execute the host library. Equal cryptographic assumptions and budgets do not imply equal feasibility.

## Reading the data

CSV rows identify fixed cell, trace, policy and mode. `ok` requires final ACK delivery. `ms` is capped elapsed time. `udp` includes retry and ACK UDP payload bytes submitted. `retry` counts retried flights. `peak` counts reserved bytes, zero on initial rejection. `kem` counts key generation, encapsulation and decapsulation together. `sign`, `verify` and `parse` count started work at both endpoints. `setup_ms` is included in elapsed time and `setup_bytes` is separate from UDP. A failed trial with `rejected=0` is a timeout. JSON reports means over all trials plus successful latency quantiles and maximum peak. `effects` and `ci` give relative reduction in capped time then absolute change in completion probability. Negative changes indicate harm. Experimental restoration rows identical to J are intentional when the corresponding I coordinate already matched.

This screen compares pin parsing, queue, timer and fragmentation policies within one synthetic model. A result against a configuration that cannot fit is evidence for checking joint resource constraints, not a transport speed record. Always inspect the feasible controls, conditional completion distributions and raw failure reasons. No wall-clock or energy figures are inferred.

## Observations

Each row summarizes 3072 trials. Capped elapsed time is in seconds, including failed attempts. The final three latency columns condition on success.

|Policy|Complete|Arena rejects|Timeouts|Capped mean|p50|p95|p99|Mean UDP bytes|Max reserved bytes|
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
|B|2881|0|191|15.824|14.454|26.445|29.082|27492|7527|
|I|1918|1152|2|16.213|7.001|15.914|22.304|16622|12581|
|J|3069|0|3|8.154|7.193|16.113|22.178|25615|9711|
|G|3069|0|3|8.154|7.193|16.113|22.178|25615|9711|
|F|3063|0|9|8.622|7.869|16.534|22.564|25601|12581|

The registered rule passes. The paired 95% intervals are 49.08–50.34% less capped time and 37.34–37.57 percentage points higher completion for J versus I. The main difference is predictable before any packet loss. The combined settings in I reserve 12581 bytes when parsing cold, so a very large fraction of its attempts cannot run. I and J choose the same packet size, queue depth and timer. J also disables overlap and retention. Its 9711-byte reservation fits every training and test arena. The much lower mean traffic of I includes trials rejected before first transmission.

A simple sequential tuner G finds exactly the J tuple. Even starting from J, enabling overlap alone or retention alone reduces capped mean time to 8.029 or 8.120 seconds respectively while sacrificing one completion. These are exploratory observations. This test supports checking the composed resource cost. It does not establish an advantage for exhaustive search over sequential tuning, for caching, or for a specific device implementation.
