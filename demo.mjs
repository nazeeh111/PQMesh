// In-process or UDP6 loopback fault replay. The harness controls both clocks and both
// credentials. The transport is recorded with every delivered payload.
import { createSocket } from "node:dgram";
import { once } from "node:events";
import { writeFileSync } from "node:fs";
import assert from "node:assert/strict";
import { slot, pin, identity } from "./endpoint.mjs";

function credentials(generation) {
  const [a, b] = [identity(), identity()];
  return [
    { ...a, peerPin: pin(b.publicKey), generation },
    { ...b, peerPin: pin(a.publicKey), generation },
  ];
}
const [a, b] = credentials(1);
const C = slot("client", a),
  S = slot("server", b);
const network = process.argv.includes("--udp");
const transport = network ? "udp6" : "memory";
const udp = network ? [createSocket("udp6"), createSocket("udp6")] : [];
const capture = [],
  events = [];
const deadline = setTimeout(() => {
  throw Error("UDP harness timeout");
}, 30000);
let sent = 0,
  bytes = 0,
  drops = 0;
async function deliver(dir, target, packets, label, drop = -1) {
  const replies = [],
    received = [];
  for (const [i, p] of packets.entries()) {
    if (i === drop) {
      drops++;
      continue;
    }
    let data = Buffer.from(p);
    if (network) {
      const next = once(udp[1 - dir], "message");
      udp[dir].send(p);
      data = (await next)[0];
    }
    assert.deepEqual(data, p);
    bytes += data.length;
    sent++;
    if (process.argv.includes("--capture"))
      capture.push({
        transport,
        label,
        from: dir ? "server" : "client",
        payload: data.toString("hex"),
      });
    const result = target.receive(data);
    replies.push(...result.packets);
    if (result.data) received.push(result.data.toString());
  }
  return { replies, received };
}
async function flight(dir, target, p, label, drop) {
  return (await deliver(dir, target, p, label, drop)).replies;
}
async function hello(c, s, label) {
  const retry = await flight(0, s, c.transmit(), label);
  const second = await flight(1, c, retry, label);
  return flight(0, s, second, label);
}
try {
  for (const u of udp) {
    u.bind(0, "::1");
    await once(u, "listening");
  }
  for (const [i, u] of udp.entries()) {
    u.connect(udp[1 - i].address().port, "::1");
    await once(u, "connect");
  }
  const oldC = C.start(),
    oldS = S.start();
  const old = await hello(oldC, oldS, "g1");
  assert.equal(
    (await flight(1, oldC, old, "partial", old.length - 2)).length,
    0,
  );
  assert.equal(oldC.status, "handshake");
  const [a2, b2] = credentials(2);
  C.rotate(a2);
  S.rotate(b2);
  assert.deepEqual([oldC.status, oldS.status], ["closed", "closed"]);
  assert.deepEqual(oldS.transmit(), []);
  assert.throws(() => oldC.protect(Buffer.from("obsolete")));
  events.push("g1 interrupted and both closed");
  const c = C.start(),
    s = S.start();
  const current = await hello(c, s, "g2");
  const encrypted = old.filter((p) => p[0] !== 22);
  const cut = current.findIndex((p) => p[0] !== 22);
  await flight(1, c, current.slice(0, cut), "new SH");
  assert.deepEqual(await flight(1, c, encrypted, "late g1"), []);
  assert.equal(c.binding, null);
  assert.deepEqual(
    await flight(1, c, current.slice(cut).reverse(), "reorder", 2),
    [],
  );
  const last = await flight(1, c, s.transmit(), "timeout");
  assert.equal(c.status, "confirming");
  const ack = await flight(0, s, last, "client auth");
  assert.equal(ack.length, 1);
  await flight(1, c, ack, "ack loss", 0);
  const again = await flight(0, s, c.transmit(), "repeat client auth");
  await flight(1, c, again, "confirm");
  assert.equal(c.status, "connected");
  assert.equal(s.status, "connected");
  assert.equal(c.binding, s.binding);
  const sample = c.protect(Buffer.from("humidity=41"));
  assert.deepEqual(
    (await deliver(0, s, [sample, sample], "sample and replay")).received,
    ["humidity=41"],
  );
  assert.deepEqual(
    (await deliver(1, c, [s.protect(Buffer.from("received"))], "receipt"))
      .received,
    ["received"],
  );
  events.push(
    "g2 mutually confirmed",
    "one sample delivered",
    "receipt verified",
  );
  if (capture.length)
    writeFileSync(
      "capture.jsonl",
      capture.map((x) => JSON.stringify(x)).join("\n") + "\n",
    );
  console.log(
    JSON.stringify({
      transport,
      events,
      client: c.status,
      server: s.status,
      sent,
      bytes,
      drops,
      work: [oldC, oldS, c, s].map((x) => x.metrics),
      node: process.version,
      openssl: process.versions.openssl,
      processMaxRSSKiB: process.resourceUsage().maxRSS,
    }),
  );
} finally {
  clearTimeout(deadline);
  for (const u of udp) u.close();
}
