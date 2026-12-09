#!/usr/bin/env python3
"""Writes crates/oxi-ssl-x509/src/name/objects.rs: the short and long name
OpenSSL gives each object identifier it knows, which `-nameopt sname` and
`lname` print for an attribute type, sorted by DER contents octets for a
binary search.

The list comes from `openssl list -objects` (`SN = LN, OID`, or `SN = OID`
when the two names are one). That listing prints a few identifiers wrong
(ten DSTU curves end in a dot) and lists one identifier twice, so every
identifier is then printed as an attribute type by `openssl x509 -noout
-subject -nameopt sep_multiline,sname` and `lname`, and the names printed
there are the ones kept. The certificates are built here with a junk
signature, which `x509 -subject` never checks.

    scripts/x509-object-names.py /path/to/openssl
"""

import base64
import os
import re
import subprocess
import sys
import tempfile

OUT = os.path.join(os.path.dirname(__file__), '..', 'crates', 'oxi-ssl-x509', 'src', 'name', 'objects.rs')
# The listing's ten DSTU curves, `1.2.804.2.1.1.1.1.3.1.1.2.` with the
# last arc lost, and dstu4145be, `1.2.804.2.1.1.1.1.3.1.1.1.` likewise.
DSTU = ['1.2.804.2.1.1.1.1.3.1.1.2.%d' % i for i in range(10)] + ['1.2.804.2.1.1.1.1.3.1.1.1.1']


def der_length(n):
    if n < 0x80:
        return bytes([n])
    octets = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(octets)]) + octets


def tlv(tag, body):
    return bytes([tag]) + der_length(len(body)) + body


def oid_contents(text):
    arcs = [int(arc) for arc in text.split('.')]
    out = bytearray()
    for value in [arcs[0] * 40 + arcs[1]] + arcs[2:]:
        septets = [value & 0x7f]
        value >>= 7
        while value:
            septets.append(0x80 | (value & 0x7f))
            value >>= 7
        out += bytes(reversed(septets))
    return bytes(out)


def certificate(oids):
    """A certificate whose subject has one RDN per identifier."""
    name = tlv(0x30, b''.join(
        tlv(0x31, tlv(0x30, tlv(6, oid_contents(oid)) + tlv(0x0c, b'v'))) for oid in oids))
    algorithm = tlv(0x30, tlv(6, oid_contents('1.3.101.112')))
    key = tlv(0x30, algorithm + tlv(3, b'\x00' + bytes(32)))
    validity = tlv(0x30, tlv(0x17, b'260101000000Z') * 2)
    tbs = tlv(0x30, tlv(0xa0, tlv(2, b'\x02')) + tlv(2, b'\x01') + algorithm + name
              + validity + name + key)
    der = tlv(0x30, tbs + algorithm + tlv(3, b'\x00' + bytes(64)))
    return (b'-----BEGIN CERTIFICATE-----\n' + base64.encodebytes(der)
            + b'-----END CERTIFICATE-----\n')


def listed(oracle):
    """Each identifier the listing names, and the names it gives each."""
    env = dict(os.environ, OPENSSL_CONF='/dev/null')
    text = subprocess.run([oracle, 'list', '-objects'], stdin=subprocess.DEVNULL,
                          capture_output=True, env=env, check=True).stdout.decode()
    oids = {oid: set() for oid in DSTU}
    for line in text.splitlines():
        if not line or line.startswith('#'):
            continue
        short, rest = line.split(' = ', 1)
        long, oid = rest.rsplit(', ', 1) if ', ' in rest else (short, rest)
        if re.fullmatch(r'[0-9]+(\.[0-9]+)+', oid):
            oids.setdefault(oid, set()).update([short, long])
    return oids


def printed(oracle, oids):
    """Each identifier's printed short and long name, or None when it prints
    as dotted text."""
    env = dict(os.environ, OPENSSL_CONF='/dev/null')
    names = {}
    for start in range(0, len(oids), 200):
        chunk = oids[start:start + 200]
        with tempfile.NamedTemporaryFile(suffix='.pem') as handle:
            handle.write(certificate(chunk))
            handle.flush()
            columns = []
            for form in ('sname', 'lname'):
                out = subprocess.run(
                    [oracle, 'x509', '-noout', '-subject', '-nameopt', 'sep_multiline,' + form,
                     '-in', handle.name],
                    stdin=subprocess.DEVNULL, capture_output=True, env=env, check=True).stdout
                lines = out.decode().split('\n')[1:-1]
                assert len(lines) == len(chunk), (form, len(lines), len(chunk))
                columns.append([line[4:-2] for line in lines])
        for oid, short, long in zip(chunk, *columns):
            if (short, long) != (oid, oid):
                names[oid] = (short, long)
    return names


def main():
    oracle = sys.argv[1]
    given = listed(oracle)
    names = printed(oracle, sorted(given))
    rows = sorted((oid_contents(oid), oid, short, long) for oid, (short, long) in names.items())
    # A name the listing gives an identifier that prints under other names,
    # as `identified-organization` for 1.3 (`ORG`), which a name lookup
    # (`-policy`) still takes.
    aliases = sorted((alias, oid_contents(oid), oid) for oid in names
                     for alias in given[oid] - set(names[oid]))
    with open(OUT, 'w') as out:
        out.write('//! The short and long name of each object identifier OpenSSL 4.1.1 knows,\n')
        out.write('//! by DER contents octets. Generated by `scripts/x509-object-names.py` from\n')
        out.write('//! `openssl list -objects` and checked against what `-nameopt sname` and\n')
        out.write('//! `lname` print, with the other names the listing gives; do not edit.\n\n')
        out.write('/// `(contents octets, short name, long name)`, sorted by contents octets.\n')
        out.write('#[rustfmt::skip]\n')
        out.write('pub(super) static OBJECTS: [(&[u8], &str, &str); %d] = [\n' % len(rows))
        for contents, oid, short, long in rows:
            octets = ', '.join('0x%02x' % octet for octet in contents)
            quoted = [name.replace('\\', '\\\\').replace('"', '\\"') for name in (short, long)]
            out.write('    (&[%s], "%s", "%s"), // %s\n' % (octets, quoted[0], quoted[1], oid))
        out.write('];\n\n')
        out.write('/// `(name, contents octets)`: the other names `openssl list -objects`\n')
        out.write('/// gives an identifier above, which name lookups take.\n')
        out.write('#[rustfmt::skip]\n')
        out.write('pub(super) static ALIASES: [(&str, &[u8]); %d] = [\n' % len(aliases))
        for alias, contents, oid in aliases:
            octets = ', '.join('0x%02x' % octet for octet in contents)
            out.write('    ("%s", &[%s]), // %s\n' % (alias.replace('"', '\\"'), octets, oid))
        out.write('];\n')


if __name__ == '__main__':
    main()
