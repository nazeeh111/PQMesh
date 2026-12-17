// Fixed-profile TLS handshake encodings and DTLS 1.3 record protection.
import {
  createHash,
  createHmac,
  createCipheriv,
  createDecipheriv,
  timingSafeEqual,
} from "node:crypto";
export const cat = (...xs) => Buffer.concat(xs);
export const hex = (x) => Buffer.from(x, "hex");
export const u = (x, n = 2) => {
  const b = Buffer.alloc(n);
  b.writeUIntBE(x, 0, n);
  return b;
};
export const vec = (x, n = 2) => cat(u(x.length, n), x);
export const msg = (t, x) => cat(u(t, 1), vec(x, 3));
export const hash = (x) => createHash("sha256").update(x).digest();
export const mac = (key, x) => createHmac("sha256", key).update(x).digest();
export function check(ok) {
  if (!ok) throw Error("invalid profile message");
}
export const same = (a, b) =>
  check(a.length === b.length && timingSafeEqual(a, b));
const empty = Buffer.alloc(0),
  zero = Buffer.alloc(32);
// All expansions are at most one SHA-256 block.
export function expand(secret, label, context = empty, n = 32) {
  check(n <= 32);
  const info = cat(
    u(n),
    vec(Buffer.from("dtls13" + label), 1),
    vec(context, 1),
  );
  return mac(secret, cat(info, u(1, 1))).subarray(0, n);
}
const derive = (secret) => expand(secret, "derived", hash(empty));
export const handshake = (ss) => mac(derive(mac(zero, zero)), ss);
export const master = (hs) => mac(derive(hs), zero);
export function keys(secret, label, digest) {
  const s = expand(secret, label, digest);
  return {
    key: expand(s, "key", empty, 16),
    iv: expand(s, "iv", empty, 12),
    sn: expand(s, "sn", empty, 16),
    finished: expand(s, "finished"),
  };
}
function mask(header, k, body) {
  const m = createCipheriv("aes-128-ecb", k.sn, null).update(
    body.subarray(0, 16),
  );
  header[1] ^= m[0];
  header[2] ^= m[1];
}
function nonce(k, n) {
  const iv = Buffer.from(k.iv);
  iv[10] ^= n >> 8;
  iv[11] ^= n & 255;
  return iv;
}
export function seal(k, epoch, n, type, data) {
  check(n < 32768);
  if (!epoch) return cat(hex("16fefd0000"), u(n, 6), vec(data));
  const header = cat(u(0x2c | epoch, 1), u(n), u(data.length + 17));
  const a = createCipheriv("aes-128-gcm", k.key, nonce(k, n));
  a.setAAD(header);
  const body = cat(a.update(cat(data, u(type, 1))), a.final(), a.getAuthTag());
  mask(header, k, body);
  return cat(header, body);
}
export function open(rx, b) {
  if (b[0] === 22) {
    same(b.subarray(0, 5), hex("16fefd0000"));
    check(b.readUInt16BE(11) === b.length - 13);
    return { epoch: 0, type: 22, data: b.subarray(13) };
  }
  const epoch = b[0] & 3,
    k = rx[epoch];
  check(
    k &&
      b[0] === (0x2c | epoch) &&
      b.length >= 22 &&
      b.readUInt16BE(3) === b.length - 5,
  );
  const header = Buffer.from(b.subarray(0, 5));
  mask(header, k, b.subarray(5));
  const n = header.readUInt16BE(1);
  check(n < 32768);
  const a = createDecipheriv("aes-128-gcm", k.key, nonce(k, n));
  a.setAAD(header);
  a.setAuthTag(b.subarray(-16));
  const inner = cat(a.update(b.subarray(5, -16)), a.final());
  return { epoch, n, type: inner.at(-1), data: inner.subarray(0, -1) };
}

const ext = (id, x) => cat(u(id), vec(x));
const versions = hex("fefc"),
  group = u(513),
  sig = u(0x904),
  suite = u(0x1301);
const algorithms = ext(13, vec(sig));
const cookie = (x) => ext(44, vec(x));
const alpn = (g) => ext(16, vec(vec(cat(Buffer.from("pqm/1/"), u(g, 4)), 1)));
const share = (x) => cat(group, vec(x));
export function clientHello(random, ek, g, c) {
  return cat(
    hex("fefd"),
    random,
    hex("0000"),
    vec(suite),
    hex("0100"),
    vec(
      cat(
        ext(43, vec(versions, 1)),
        ext(10, vec(group)),
        algorithms,
        ext(19, hex("0102")),
        ext(20, hex("0102")),
        alpn(g),
        ext(51, vec(share(ek))),
        c ? cookie(c) : empty,
      ),
    ),
  );
}
const server = (random, extension) =>
  cat(
    hex("fefd"),
    random,
    hex("00"),
    suite,
    hex("00"),
    vec(cat(ext(43, versions), extension)),
  );
export const retry = (c) =>
  server(
    hex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"),
    cookie(c),
  );
export const serverHello = (r, ct) => server(r, ext(51, share(ct)));
export const extensions = (g) =>
  vec(cat(ext(19, hex("02")), ext(20, hex("02")), alpn(g)));
export const request = cat(hex("00"), vec(algorithms));
export const cert = (der) => cat(hex("00"), vec(cat(vec(der, 3), u(0)), 3));
export const proof = (s) => cat(sig, vec(s));
export const cv = (role, h) =>
  cat(
    Buffer.alloc(64, 32),
    Buffer.from("TLS 1.3, " + role + " CertificateVerify\0"),
    h,
  );
export const ack = (n) =>
  vec(cat(Buffer.alloc(7), hex("02"), Buffer.alloc(6), u(n)));
