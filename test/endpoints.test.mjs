import test from "node:test";
import assert from "node:assert/strict";
import { identity, slot, pin } from "../endpoint.mjs";
import * as w from "../wire.mjs";
import { readFileSync } from "node:fs";
const a = identity(),
  b = identity();
const cred = (local, remote, generation = 7) => ({
  ...local,
  peerPin: pin(remote.publicKey),
  generation,
});
function pair(fragment = 224, remote = b, g = 7) {
  return [
    slot("client", cred(a, remote)).start({ fragment }),
    slot("server", cred(b, a, g)).start({ fragment }),
  ];
}
const pass = (peer, flight) => flight.flatMap((b) => peer.receive(b).packets);
function serverFlight(c, s) {
  return pass(s, pass(c, pass(s, c.transmit())));
}
function confirm(c, s) {
  const f = serverFlight(c, s);
  assert.throws(() => c.protect(Buffer.alloc(1)));
  const last = pass(c, f);
  assert.equal(c.status, "confirming");
  assert.throws(() => c.protect(Buffer.alloc(1)));
  pass(c, pass(s, last.reverse()));
  assert.equal(c.status, "connected");
  assert.equal(s.status, "connected");
  assert.equal(c.binding, s.binding);
}
test("fragment boundaries, simultaneous identities, replay and forgery", () => {
  for (const n of [96, 224, 416, 1024]) {
    const [c, s] = pair(n);
    confirm(c, s);
    const p = c.protect(Buffer.from("one"));
    const q = Buffer.from(p);
    q[q.length - 1] ^= 1;
    assert.equal(s.receive(q).data, undefined);
    assert.equal(s.receive(p).data.toString(), "one");
    assert.equal(s.receive(p).data, undefined);
    const [c2, s2] = pair(n);
    confirm(c2, s2);
    assert.notEqual(c.binding, c2.binding);
    assert.equal(s2.receive(p).data, undefined);
  }
});
test("pin mismatch and negotiated generation mismatch fail closed", () => {
  const [c, s] = pair(224, identity());
  pass(c, serverFlight(c, s));
  assert.equal(c.status, "failed");
  assert.equal(c.metrics.sign, 0);
  const [x, y] = pair(224, b, 8);
  pass(y, x.transmit());
  assert.equal(y.status, "failed");
  assert.equal(y.metrics.encap, 0);
  const z = slot("server", cred(b, identity())).start();
  const k = pair()[0];
  pass(z, pass(k, serverFlight(k, z)));
  assert.equal(z.status, "failed");
});
test("cookie alteration blocks early KEM and signing", () => {
  const [c, s] = pair();
  const ch = pass(c, pass(s, c.transmit()));
  ch.at(-1)[ch.at(-1).length - 1] ^= 1;
  pass(s, ch);
  assert.equal(s.status, "failed");
  assert.deepEqual(s.metrics, {
    keygen: 0,
    encap: 0,
    decap: 0,
    sign: 0,
    verify: 0,
  });
});
test("changed clear ServerHello cannot authorize data", () => {
  const [c, s] = pair();
  const f = serverFlight(c, s);
  f[0][27] ^= 1;
  assert.deepEqual(pass(c, f), []);
  assert.equal(c.binding, null);
  assert.equal(c.metrics.sign, 0);
});
test("retransmission reseals without redoing public-key work", () => {
  const [c, s] = pair();
  const f = serverFlight(c, s);
  const again = s.transmit();
  assert.notDeepEqual(f.at(-1), again.at(-1));
  pass(c, f.slice(1));
  const tail = pass(c, again);
  pass(s, tail);
  pass(c, pass(s, c.transmit()));
  assert.equal(c.status, "connected");
  assert.equal(c.metrics.verify, 1);
  assert.equal(s.metrics.verify, 1);
  assert.equal(s.metrics.sign, 1);
  assert.equal(c.metrics.decap, 1);
});
test("failed provisioning cannot unlock rollback or stale cache", () => {
  const owner = slot("client", cred(a, b)),
    c = owner.start();
  const s = pair()[1];
  confirm(c, s);
  assert.throws(() =>
    owner.rotate({ ...cred(a, b, 8), peerPin: Buffer.alloc(1334) }),
  );
  assert.equal(c.status, "closed");
  assert.throws(() => owner.start());
  assert.throws(() => owner.rotate(cred(a, b, 6)));
  owner.rotate(cred(a, b, 8));
  const d = owner.start(),
    e = owner.start({ cache: false });
  assert.equal(d.status, "closed");
  confirm(e, pair(224, b, 8)[1]);
  assert.throws(() => owner.rotate(cred(a, b, 8)));
});
test("duplicates, conflict, flood and retry limits", () => {
  const [c, s] = pair();
  const [p] = c.transmit();
  pass(s, [p, p]);
  const bad = Buffer.from(p);
  bad[30] ^= 1;
  pass(s, [bad]);
  assert.equal(s.status, "failed");
  const [x, y] = pair();
  for (let i = 0; i < 1025; i++) y.receive(Buffer.alloc(0));
  assert.equal(y.status, "failed");
  for (let i = 0; i < 10; i++) x.transmit();
  assert.equal(x.status, "failed");
});
test("synthetic known-answer schedule and protected record", () => {
  const vector = JSON.parse(
    readFileSync(new URL("./vector.json", import.meta.url)),
  );
  const secret = w.handshake(w.hex(vector.input));
  const k = w.keys(secret, "c hs traffic", w.hex(vector.digest));
  assert.equal(secret.toString("hex"), vector.handshake);
  assert.equal(k.key.toString("hex"), vector.key);
  const p = w.seal(k, 2, 513, 22, Buffer.from("example"));
  assert.equal(p.toString("hex"), vector.record);
  assert.equal(w.open({ 2: k }, p).data.toString(), "example");
});
test("second HRR random rejected before decapsulation", () => {
  const [c, s] = pair();
  const f = serverFlight(c, s);
  w.retry(Buffer.alloc(32)).copy(f[0], 27, 2, 34);
  pass(c, f);
  assert.equal(c.status, "failed");
  assert.equal(c.metrics.decap, 0);
});
test("protected closure rejects delayed application data", () => {
  const [c, s] = pair();
  confirm(c, s);
  const late = c.protect(Buffer.from("delayed"));
  s.receive(c.shutdown());
  assert.equal(s.status, "closed");
  assert.equal(s.receive(late).data, undefined);
});
test("fresh Finished retry at exhausted ACK counter terminates cleanly", () => {
  const [c, s] = pair();
  pass(s, pass(c, serverFlight(c, s)));
  for (let i = 1; i < 32768; i++) s.protect(Buffer.alloc(1));
  assert.deepEqual(pass(s, c.transmit()), []);
  assert.equal(s.status, "failed");
  assert.throws(() => s.protect(Buffer.alloc(1)));
});
test("bad encoding never enters cache or resets generation", () => {
  const owner = slot("server", cred(b, a));
  assert.throws(() =>
    owner.rotate({ ...cred(b, a, 8), peerPin: Buffer.alloc(1334, 255) }),
  );
  for (let i = 0; i < 2; i++) assert.throws(() => owner.start());
  for (const g of [6, 7]) assert.throws(() => owner.rotate(cred(b, a, g)));
  owner.rotate(cred(b, a, 8));
});

import { drive } from "../driver.mjs";
test("sleep polls, timed losses, bounded batch, closed queue and deadline", () => {
  const [c, s] = pair(416);
  const left = drive(c, 0),
    right = drive(s, 0);
  let count = 0;
  for (let t = 0; t < 30000 && c.status !== "connected"; t += 80) {
    for (const [src, dst] of [
      [left, right],
      [right, left],
    ]) {
      const packets = src.wake(t);
      assert.ok(packets.length <= 6);
      for (const p of packets)
        if (![2, 19, 43].includes(++count)) dst.receive(t, p);
    }
  }
  assert.equal(c.status, "connected");
  assert.equal(s.binding, c.binding);
  assert.deepEqual(left.wake(30000), []);
  assert.equal(c.status, "closed");
  const [x] = pair();
  const pump = drive(x, 0);
  x.close();
  assert.deepEqual(pump.wake(1), []);
});
