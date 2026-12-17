"""Check the default ALPN serializer against two pinned upstream files."""
import hashlib
from pathlib import Path
import sys

root = Path(sys.argv[1])
for name, digest in {
    'src/tls.c':'a2b913d3ebb85da6e5146f2ef75498f73a46e80d8b1f37cee9554c54effffe6c',
    'configure.ac':'9d431bb47afdc956d70e96ed76b0955a830d92d9d3d3a03d883a1693e6cc3394'
}.items():
    if hashlib.sha256((root/name).read_bytes()).hexdigest() != digest:
        raise SystemExit('unexpected upstream bytes in ' + name)
config = (root/'configure.ac').read_text()
for flag in ('dtls13','rpk','mlkem','tls-mlkem-standalone','mldsa'):
    assert '--enable-' + flag in config
lines = (root/'src/tls.c').read_text().splitlines()
for line in (1853,1873,1900):
    assert 'XSTRLEN(alpn->protocol_name)' in lines[line-1]
for generation in (1,2):
    name = b'pqm/1/' + generation.to_bytes(4,'big')
    print('generation', generation, 'wire length', len(name),
          'C string length', len(name.split(bytes(1))[0]))
print('Exclude stock serializer for these generations. Source inspection only.')
