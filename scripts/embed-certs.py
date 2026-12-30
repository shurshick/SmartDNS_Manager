import pathlib
import re
import ssl
import sys

source = pathlib.Path(sys.argv[1]).read_bytes()
symbol = sys.argv[3] if len(sys.argv) > 3 else 'smartdns_trust_bundle'
if symbol == 'smartdns_trust_bundle':
    # Preserve the complete pinned CA set. Fail the build on a partial bundle.
    blocks = re.findall(rb'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', source, re.S)
    if not blocks or len(blocks) != source.count(b'-----BEGIN CERTIFICATE-----') or len(blocks) != source.count(b'-----END CERTIFICATE-----'):
        raise ValueError('Incomplete root certificate bundle')
    roots = [ssl.PEM_cert_to_DER_cert(block.decode('ascii')) for block in blocks]
    if not all(roots):
        raise ValueError('Empty root certificate')
    source = b''.join(roots)
lines = [
    "#include <stddef.h>",
    f"const unsigned char {symbol}[] = {{",
]
for offset in range(0, len(source), 20):
    lines.append("    " + ",".join(str(value) for value in source[offset:offset+20]) + ",")
lines += ["};", f"const size_t {symbol}_size = {len(source)};"]
pathlib.Path(sys.argv[2]).write_text("\n".join(lines) + "\n", encoding="ascii")
