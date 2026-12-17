// Optional poll-driven owner. One instance per exchange on a connected tuple.
// now is monotonic milliseconds. Call wake only at an actual send opportunity.
export function drive(
  exchange,
  now,
  { window = 6, rto = 400, lifetime = 30000 } = {},
) {
  if (
    !Number.isSafeInteger(now) ||
    !Number.isInteger(window) ||
    window < 1 ||
    window > 64 ||
    !Number.isSafeInteger(rto) ||
    rto < 1 ||
    !Number.isSafeInteger(lifetime) ||
    lifetime < 1
  )
    throw RangeError("invalid schedule");
  const end = now + lifetime;
  let previous = now,
    queue = exchange.transmit(),
    due = Infinity,
    delay = rto;
  function live(t) {
    if (!Number.isSafeInteger(t) || t < previous) throw RangeError("clock");
    previous = t;
    if (t >= end) exchange.close();
    if (["failed", "closed"].includes(exchange.status)) {
      queue = [];
      return false;
    }
    return true;
  }
  return Object.freeze({
    receive(t, b) {
      if (!live(t)) return;
      const wasConfirming = exchange.status === "confirming";
      const { packets, data } = exchange.receive(b);
      if (!live(t)) return;
      if (
        packets.length ||
        (exchange.status === "connected" && wasConfirming)
      ) {
        queue = packets;
        due = Infinity;
        delay = rto;
      }
      return data;
    },
    wake(t) {
      if (!live(t)) return [];
      if (t >= due) {
        queue = exchange.transmit();
        delay = Math.min(delay * 2, lifetime);
        due = Infinity;
      }
      if (!queue.length) return [];
      const batch = queue.splice(0, window);
      if (!queue.length && exchange.status !== "connected") due = t + delay;
      return batch;
    },
  });
}
