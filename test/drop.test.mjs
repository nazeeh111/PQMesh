import { test } from "node:test";
import assert from "node:assert/strict";
import { identity, pin, slot } from "../endpoint.mjs";
import { drive } from "../driver.mjs";

test("each individual datagram lost once, fresh exchanges with warm pins", () => {
  const a = identity(),
    b = identity();
  const C = slot("client", { ...a, peerPin: pin(b.publicKey), generation: 1 });
  const S = slot("server", { ...b, peerPin: pin(a.publicKey), generation: 1 });
  let total = 0;
  for (let drop = 0; drop <= total; drop++) {
    const c = C.start(),
      s = S.start();
    const l = drive(c, 0),
      r = drive(s, 0);
    let sent = 0;
    for (let t = 0; t < 30000 && c.status !== "connected"; t += 80) {
      for (const [x, y] of [
        [l, r],
        [r, l],
      ]) {
        for (const b of x.wake(t)) if (++sent !== drop) y.receive(t, b);
      }
    }
    if (drop === 0) total = sent;
    assert.equal(c.status, "connected", "loss at " + drop);
    assert.equal(s.status, "connected");
    assert.equal(c.binding, s.binding);
    assert.equal(c.metrics.sign, 1);
    assert.equal(s.metrics.sign, 1);
  }
  assert.equal(total, 58);
});
