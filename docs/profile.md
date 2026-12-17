# Experimental profile 1

## Scope and sources

One client and one server already authorized for each other, one connected UDP/IPv6 tuple per attempt, unicast over a Thread network. The library implements a narrow host experiment. It has no commissioning authority or radio driver. The motivating [CASE study](https://arxiv.org/abs/2610.13026) concerns a different protocol. There is no Matter session compatibility.

Use [RFC 9147](https://www.rfc-editor.org/rfc/rfc9147.html) for DTLS and [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846.html) for TLS 1.3, which replaces RFC 8446. Key exchange follows [draft-ietf-tls-mlkem-11](https://datatracker.ietf.org/doc/html/draft-ietf-tls-mlkem-11), signatures [draft-ietf-tls-mldsa-06](https://datatracker.ietf.org/doc/html/draft-ietf-tls-mldsa-06). These draft encodings can change. [RFC 10024](https://datatracker.ietf.org/doc/rfc10024/) specifies distinct hybrid groups. This profile deliberately tests pure ML-KEM and offers no independent classical hedge.

Checked 2026-12-16 against [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). The planning notes of 2025-11-17 and 2026-07-31 respectively flag one issue and several minor issues. The linked [203](https://csrc.nist.gov/files/pubs/fips/203/final/docs/fips-203-potential-updates.xlsx) and [204](https://csrc.nist.gov/files/pubs/fips/204/final/docs/fips-204-potential-updates.xlsx) spreadsheets could not be retrieved in this environment. Review each row against the chosen provider, rerun official validation vectors and record the disposition before considering deployment. No claim of FIPS validation, full errata coverage, or audited provider behavior. The host delegates the primitives to [Node crypto](https://nodejs.org/api/crypto.html) with OpenSSL. The saved run used Node 24.14.0 and OpenSSL 3.5.5. Synthetic schedule vectors are regression fixtures only.

## Provisioning and lifetime

* Use isolated administrative channels. Generate unique device signing keys locally, prove possession, and check both public fingerprints through an authenticated inventory. Persist an atomic record binding local key handle, role, expected remote role and device, exact remote DER SPKI, permitted service and network, expiry and unsigned 32-bit generation. Never share keys between identities or roles. Raw keys have no name, chain, automatic expiry or revocation. Thread membership cannot authorize a peer.
* Require an authorized, rollback-resistant monotone update before calling rotate. Quiesce sends and discard queued input and output, including outstanding callbacks. Install fresh keys and each other's new pins and generation, retire the old keys, recreate the connected transport and restart. On revocation close immediately even without a replacement. Fail closed if persistent state is missing, torn or expired. Never wrap a generation. The owner must enforce this across reboots and slot replacement and must prevent unbounded slot creation.
* Each valid start retires the previous attempt. An attempted higher generation closes the old attempt even if material is invalid. A failed replacement leaves the slot disabled until repaired above the last accepted generation. Equal or older generation requests are rejected before changing live state. A temporary mismatch sacrifices availability. Revocation is local until each party receives the change.
* At most one parsed public pin is cached per slot. Validation during provisioning and any parsing on a miss are local work. A cache hit never skips a certificate, signature, key check or Finished. No resumption, ticket, PSK, early data, migration, connection ID, KeyUpdate or post-handshake authentication.

## Wire image

All integers big-endian. One record per datagram. The only offer is DTLS 1.3 (FEFC), TLS_AES_128_GCM_SHA256 (1301), ML-KEM-768 (0201, 1184-byte raw public key and 1088-byte ciphertext) and pure ML-DSA-44 (0904, empty primitive context, 2420-byte signature). The [raw public keys](https://www.rfc-editor.org/rfc/rfc7250.html) have 1334-byte SPKIs with [id-ML-DSA-44](https://www.rfc-editor.org/rfc/rfc9881.html), absent parameters and 1312 key bytes. The reference encoder fixes every length and extension order. Unknown, alternative or reordered encodings cannot complete.

|Sender|Message sequence|Body bytes|Details|
|---|---|---:|---|
|Client|0|1290|ClientHello, empty session and legacy cookie. Extensions 43, 10, 13, 19, 20, 16, 51|
|Server|0|84|HelloRetryRequest, 43 and 44 with 32 fresh random cookie bytes|
|Client|1|1328|Identical first hello plus 44|
|Server|1|1142|ServerHello, 43 and 51|
|Server|2,3|29,11|EncryptedExtensions selects both raw key types (2) and ALPN. CertificateRequest carries 13|
|Server|4,5,6|1343,2424,32|Certificate, CertificateVerify, Finished|
|Client|2,3,4|1343,2424,32|Certificate, CertificateVerify, Finished|
|Server|record only|18|ACK naming the epoch 2 client Finished record|

ALPN is six ASCII bytes pqm/1/ followed by four binary generation bytes. It is visible on the wire. Epoch 0 uses FEFD legacy version. Epochs 2 and 3 use the unified header, 16-bit masked record number and explicit length. AES-ECB masks the number using the first 16 ciphertext bytes. The unmasked header is AAD. XOR the padded record number alone into the static IV. Retries reuse logical signed bytes, always under fresh record numbers. Complete messages enter the TLS transcript without fragment fields. The retry replaces the initial hello with message_hash. HKDF uses the dtls13 prefix without a space. CertificateVerify uses the TLS role context. Application keys derive through server Finished. The public binding is the final transcript hash and is not a secret exporter.

## Bounds and interoperability

The connected transport binds the stateful cookie to its source. One initial slot, up to 1024 received datagrams total, 1058 bytes each, nine emissions per flight, up to 32768 sends per epoch. The driver uses a 30 s lifetime by default including data, checked on calls. Schedule a separate hard close if calls stop. Admit only a fixed inventory of slots, rate-limit starts globally and per peer and enforce the deadline even during sleep. Cookie validation precedes server encapsulation and signing. A reachable stranger can still elicit one of each per admitted attempt. Each peer verifies at most one signature. Deadline or budget exhaustion can deny service. A stale plaintext hello or challenge can poison an attempt. Start over with fresh randomness after draining queues.

Reassembly stores at most one fixed-length body plus byte map per expected sequence. Each direction's encrypted authentication bodies total at most 3839 bytes before maps. A complete outgoing flight and its encoded datagrams can coexist. The driver limits batch size, not full flight allocation. These bounds exclude JS, crypto and network overhead. No MCU fit is implied.

Both peers must use this paired profile. A generic ACK can signal buffering before authentication. Only this server's delayed, single-record final ACK has the stronger meaning used here. No cumulative or partial ACK processing. A delayed ACK is retried when a freshly protected duplicate Finished arrives. No coalescing, inner padding, alternate headers or split client Finished. The host handles protected closure but silently aborts many invalid handshakes instead of generating all required alerts, including illegal_parameter. This is incomplete standards coverage. See [the security arguments](../paper/main.pdf) and [review](review.md).

## Matched alternative

For wolfSSL v5.9.4-stable at 3c5eead44904df64e6a5a1f4ebdce377d35a849a run the following from the root with a separate upstream tree.

    git clone --depth 1 --branch v5.9.4-stable https://github.com/wolfSSL/wolfssl.git ../wolfssl
    python3 bench/wolf.py ../wolfssl

The [configuration](https://github.com/wolfSSL/wolfssl/blob/3c5eead44904df64e6a5a1f4ebdce377d35a849a/configure.ac) exposes DTLS 1.3, RPK, standalone ML-KEM and ML-DSA switches. The [ALPN path](https://github.com/wolfSSL/wolfssl/blob/3c5eead44904df64e6a5a1f4ebdce377d35a849a/src/tls.c#L1853-L1901) computes six bytes with ordinary C string semantics for generations 1 and 2. Both require ten. Truncating would lose generation binding. This checks pinned source files, not every API or build. No runtime win is claimed. A future matched adapter must demonstrate byte-safe generation binding, strict peer pins, the same confirmation semantics, memory ceilings, prior knowledge and fault traces before timing.
