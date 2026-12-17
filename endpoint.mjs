import {
  createHash,
  createPublicKey,
  randomBytes,
  generateKeyPairSync,
  sign,
  verify,
  encapsulate,
  decapsulate,
} from "node:crypto";
import * as w from "./wire.mjs";
const { cat, u, same, check } = w;
const der = (k) => k.export({ format: "der", type: "spki" });
const kemPrefix = w.hex("308204b2300b0609608648016503040402038204a100");
export const identity = () => generateKeyPairSync("ml-dsa-44");
export const pin = (key) => der(key);

// One admitted, connected UDP tuple per slot. The owner serializes rotation,
// timer service and datagram submission on the same event loop.
export function slot(role, credential) {
  check(["client", "server"].includes(role));
  let cred,
    active,
    peer,
    highWater = -1;
  function parsePin(bytes) {
    const key = createPublicKey({ key: bytes, format: "der", type: "spki" });
    check(key.asymmetricKeyType === "ml-dsa-44");
    same(der(key), bytes);
    return key;
  }
  function rotate({ privateKey, peerPin, generation }) {
    check(
      Number.isInteger(generation) &&
        generation >= 0 &&
        generation <= 0xffffffff,
    );
    check(generation > highWater);
    active?.close();
    cred = peer = undefined;
    check(
      privateKey.type === "private" &&
        privateKey.asymmetricKeyType === "ml-dsa-44",
    );
    const local = der(createPublicKey(privateKey));
    check(
      Buffer.isBuffer(peerPin) &&
        peerPin.length === 1334 &&
        !local.equals(peerPin),
    );
    parsePin(peerPin);
    highWater = generation;
    cred = { privateKey, local, remote: Buffer.from(peerPin), generation };
  }
  rotate(credential);
  return Object.freeze({
    rotate,
    start({ fragment = 224, cache = true } = {}) {
      check(Number.isInteger(fragment) && fragment >= 96 && fragment <= 1024);
      active?.close();
      if (!cache) peer = undefined;
      check(cred);
      if (!peer) peer = parsePin(cred.remote);
      const exchange = run(role, cred, peer, fragment);
      if (!cache) peer = undefined;
      active = exchange;
      return exchange;
    },
  });
}
const auth = [
  [11, 1343],
  [15, 2424],
  [20, 32],
];
// Sequence numbers are per sender. CH2 and SH are both message 1.
const incoming = {
  server: [[1, 1290], [1, 1328], ...auth],
  client: [[2, 84], [2, 1142], [8, 29], [13, 11], ...auth],
};
function run(role, cred, peer, fragment) {
  const client = role === "client",
    other = client ? "server" : "client";
  const g = cred.generation;
  const plan = incoming[role];
  let state = "handshake",
    flight = [],
    seq = 0,
    expected = 0,
    tries = 0,
    budget = 1024;
  let tx = {},
    rx = {},
    ephemeral,
    root,
    random,
    ek,
    cookie,
    first,
    finalRecord;
  let transcript = createHash("sha256");
  const digest = () => transcript.copy().digest();
  const seen = new Set(),
    parts = new Map(),
    finished = new Set(),
    count = [0, 0, 0, 0];
  const work = { keygen: 0, encap: 0, decap: 0, sign: 0, verify: 0 };
  function close(reason = "closed") {
    state = reason === "failed" ? "failed" : "closed";
    tx = rx = ephemeral = root = cred = peer = transcript = undefined;
    flight = [];
    parts.clear();
    seen.clear();
    finished.clear();
  }
  function append(t, b) {
    transcript.update(w.msg(t, b));
  }
  function send(t, b) {
    append(t, b);
    flight.push({ t, b, seq: seq++, epoch: t <= 2 ? 0 : 2 });
  }
  function packet(epoch, t, b) {
    if (count[epoch] >= 32768) {
      close("failed");
      throw Error("record limit");
    }
    return w.seal(tx[epoch], epoch, count[epoch]++, t, b);
  }
  function emit() {
    if (!flight.length) return [];
    if (++tries > 9) {
      close("failed");
      return [];
    }
    const packets = [];
    for (const { t, b, seq, epoch } of flight) {
      for (let off = 0; off < b.length; off += fragment) {
        const body = b.subarray(off, off + fragment);
        const fragmentData = cat(
          u(t, 1),
          u(b.length, 3),
          u(seq),
          u(off, 3),
          w.vec(body, 3),
        );
        if (t === 20 && client) finished.add(count[2]);
        packets.push(packet(epoch, 22, fragmentData));
      }
    }
    return packets;
  }
  function schedule(epoch, secret) {
    const label = epoch === 2 ? " hs traffic" : " ap traffic";
    tx[epoch] = w.keys(secret, role[0] + label, digest());
    rx[epoch] = w.keys(secret, other[0] + label, digest());
  }
  function shared(ss) {
    const hs = w.handshake(ss);
    ss.fill(0);
    schedule(2, hs);
    root = w.master(hs);
    hs.fill(0);
  }
  function application() {
    schedule(3, root);
    root.fill(0);
    root = undefined;
  }
  function authenticate() {
    send(11, w.cert(cred.local));
    work.sign++;
    send(15, w.proof(sign(null, w.cv(role, digest()), cred.privateKey)));
    send(20, w.mac(tx[2].finished, digest()));
  }
  function nextFlight() {
    flight = [];
    tries = 0;
  }
  function consume(i, t, b) {
    if (i === 0) {
      if (client) {
        cookie = b.subarray(-32);
        same(b, w.retry(cookie));
        append(2, b);
        nextFlight();
        send(1, w.clientHello(random, ek, g, cookie));
      } else {
        random = b.subarray(2, 34);
        ek = b.subarray(-1184);
        same(b, w.clientHello(random, ek, g));
        first = w.hash(w.msg(1, b));
        append(254, first);
        cookie = randomBytes(32);
        send(2, w.retry(cookie));
      }
      return;
    }
    if (i === 1) {
      nextFlight();
      if (client) {
        check(
          !b.subarray(2, 34).equals(w.retry(Buffer.alloc(32)).subarray(2, 34)),
        );
        const ct = b.subarray(-1088);
        same(b, w.serverHello(b.subarray(2, 34), ct));
        append(2, b);
        work.decap++;
        shared(decapsulate(ephemeral, ct));
        ephemeral = undefined;
        // Keep CH2 available for timeout until the server flight is complete.
        flight.push({
          t: 1,
          b: w.clientHello(random, ek, g, cookie),
          seq: 1,
          epoch: 0,
        });
      } else {
        same(b, w.clientHello(random, ek, g, cookie));
        append(1, b);
        work.encap++;
        const kem = encapsulate(
          createPublicKey({
            key: cat(kemPrefix, ek),
            format: "der",
            type: "spki",
          }),
        );
        send(2, w.serverHello(randomBytes(32), kem.ciphertext));
        shared(kem.sharedKey);
        send(8, w.extensions(g));
        send(13, w.request);
        authenticate();
        application();
      }
      return;
    }
    if (t === 8) same(b, w.extensions(g));
    if (t === 13) same(b, w.request);
    if (t === 11) same(b, w.cert(cred.remote));
    if (t === 15) {
      const signature = b.subarray(4);
      same(b, w.proof(signature));
      work.verify++;
      check(verify(null, w.cv(other, digest()), peer, signature));
    }
    if (t === 20) same(b, w.mac(rx[2].finished, digest()));
    append(t, b);
    if (t === 20) {
      nextFlight();
      if (client) {
        application();
        authenticate();
        state = "confirming";
      } else state = "connected";
    }
  }
  function response() {
    if (count[3] >= 32768) {
      close("failed");
      return [];
    }
    return [packet(3, 26, w.ack(finalRecord))];
  }
  function receive(buf) {
    const out = { packets: [] };
    if (!transcript) return out;
    if (--budget < 0) {
      close("failed");
      return out;
    }
    if (!Buffer.isBuffer(buf) || buf.length > 1058) return out;
    let rec;
    try {
      rec = w.open(rx, buf);
    } catch {
      return out;
    }
    const { epoch, n, type, data: b } = rec;
    if (epoch) {
      const id = epoch * 65536 + n;
      if (seen.has(id)) return out;
      seen.add(id);
    }
    if (epoch && type === 21) {
      close(b.equals(w.hex("0100")) ? "closed" : "failed");
      return out;
    }
    if (epoch === 3) {
      if (type === 23 && state === "connected" && b.length <= 1024)
        out.data = Buffer.from(b);
      if (type === 26 && state === "confirming" && b.length === 18) {
        const last = b.readUInt16BE(16);
        if (finished.has(last) && b.equals(w.ack(last))) {
          nextFlight();
          state = "connected";
        }
      }
      return out;
    }
    if (type !== 22 || b.length <= 12) return out;
    const t = b[0],
      i = b.readUInt16BE(4),
      off = b.readUIntBE(6, 3),
      body = b.subarray(12);
    const length = plan[i]?.[1];
    if (
      plan[i]?.[0] !== t ||
      length !== b.readUIntBE(1, 3) ||
      epoch !== (i < 2 ? 0 : 2) ||
      off + body.length > length ||
      body.length !== b.readUIntBE(9, 3)
    )
      return out;
    if (i < expected) {
      if (
        !client &&
        state === "connected" &&
        t === 20 &&
        off === 0 &&
        body.length === 32 &&
        body.equals(lastFinished)
      ) {
        finalRecord = n;
        out.packets = response();
      }
      return out;
    }
    if (i < 2 && i !== expected) return out;
    try {
      if (!parts.has(i))
        parts.set(i, {
          b: Buffer.alloc(length),
          used: Buffer.alloc(length),
          left: length,
        });
      const p = parts.get(i);
      for (let j = 0; j < body.length; j++) {
        const pos = off + j;
        if (p.used[pos]) check(p.b[pos] === body[j]);
        else {
          p.used[pos] = 1;
          p.b[pos] = body[j];
          p.left--;
        }
      }
      if (!client && t === 20) {
        check(body.length === 32);
        finalRecord = n;
        lastFinished = p.b;
      }
      const before = seq;
      while (parts.get(expected)?.left === 0) {
        const i = expected++;
        const part = parts.get(i);
        parts.delete(i);
        consume(i, plan[i][0], part.b);
      }
      if (!client && state === "connected") out.packets = response();
      else if (seq !== before) out.packets = emit();
    } catch {
      close("failed");
    }
    return out;
  }
  let lastFinished;
  if (client) {
    random = randomBytes(32);
    const pair = generateKeyPairSync("ml-kem-768");
    work.keygen++;
    ephemeral = pair.privateKey;
    ek = der(pair.publicKey).subarray(kemPrefix.length);
    const ch = w.clientHello(random, ek, g);
    first = w.hash(w.msg(1, ch));
    append(254, first);
    flight.push({ t: 1, b: ch, seq: seq++, epoch: 0 });
  }
  return Object.freeze({
    receive,
    close,
    transmit: emit,
    get status() {
      return state;
    },
    get metrics() {
      return { ...work };
    },
    get binding() {
      return state === "connected" ? digest().toString("hex") : null;
    },
    shutdown() {
      check(state === "connected");
      const alert = packet(3, 21, w.hex("0100"));
      close();
      return alert;
    },
    protect(data) {
      check(
        state === "connected" && Buffer.isBuffer(data) && data.length <= 1024,
      );
      return packet(3, 23, data);
    },
  });
}
