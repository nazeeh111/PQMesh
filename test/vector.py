"""Separate stdlib calculation for the public all-counter input. No live keys."""
from hashlib import sha256
import hmac, json

def extract(salt, data):
    return hmac.digest(salt, data, 'sha256')

def label(s, name, ctx, size=32):
    name = b'dtls13' + name
    info = bytes([0, size, len(name)]) + name + bytes([len(ctx)]) + ctx
    return extract(s, info + b'\x01')[:size]

z = bytes(32)
ss = bytes(range(32))
h = sha256(b'example transcript').digest()
hs = extract(label(extract(z,z), b'derived', sha256(b'').digest()), ss)
k = label(label(hs,b'c hs traffic',h), b'key', b'',16)
print(json.dumps(dict(input=ss.hex(),digest=h.hex(),handshake=hs.hex(),key=k.hex())))
