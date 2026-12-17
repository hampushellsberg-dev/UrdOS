#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# -----------------------------------------------------------------------------
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
#
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
# -----------------------------------------------------------------------------

"""UrdOS: the vectors of tests/test_scp81.c (tests/vectors/scp81_vectors.inc), written by implementations that are not the card's.

- DNS (GP Amendment B v1.2 clause 3.10.4, RFC 1035 clause 4.1): every query and answer is made
  by dnspython (dns.message), names compressed as it compresses them; the card's query builder
  is held to dnspython's query octets, and its answer reader to the addresses dnspython puts
  in. The value of AAAA (28) is dnspython's dns.rdatatype.AAAA: RFC 3596 is not in the library.
- HTTP (clause 3.4.2, RFC 2616): every response of the table is read by Python's http.client (a socket that hands it the
  octets): its status, its body (Content-Length or chunked) and the values of the headers the card reads are written
  beside the octets, and the C test holds the card's reading to them.
- The Key Check Values of a PSK TLS key (clauses 3.9.1 and 3.9.2): '10' by hashlib's SHA-1, '11' by hashlib's SHA-256
  and the AES of Python's cryptography (GPCS v2.4 clause B.8: 16 octets '01' enciphered).

Usage:
    scp81_vectors.py [tests/vectors/scp81_vectors.inc]
    scp81_vectors.py --check tests/vectors/scp81_vectors.inc     (exit 1 when the file is not what is written)
"""

from __future__ import annotations

import hashlib
import http.client
import io
import pathlib
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

try:
    import dns.flags
    import dns.message
    import dns.name
    import dns.rcode
    import dns.rdataclass
    import dns.rdatatype
    import dns.rrset
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
except ImportError as missing:  # pragma: no cover - a Python without the references: the test is skipped
    print("scp81_vectors: no %s in this Python (the pyscard venv has dnspython and cryptography)" % missing.name)
    sys.exit(77)

RAS = "ras.example.test."
EDGE = "edge.example.test."


def qname(text: str) -> bytes:
    return dns.name.from_text(text).to_wire()


def query(qid: int, qtype: int, name: str = RAS) -> bytes:
    q = dns.message.make_query(name, qtype)
    q.id = qid
    return q.to_wire()


def answer(qid: int, qtype: int, records, rcode=0, tc=False, name: str = RAS) -> bytes:
    q = dns.message.make_query(name, qtype)
    q.id = qid
    r = dns.message.make_response(q)
    r.set_rcode(rcode)
    if tc:
        r.flags |= dns.flags.TC
    # One RRset per record, so that the records go out in this order (an RRset of several is a set, its order Python's).
    for owner, rtype, values in records:
        for v in values:
            r.answer.append(dns.rrset.from_text(owner, 300, "IN", rtype, v))
    return r.to_wire()


def addresses(records, qtype: int, name: str = RAS) -> bytes:
    """The addresses the card is to take, in its form: '21' and 4 octets, '57' and 16, after the CNAME chain."""
    want = dns.name.from_text(name)
    out = b""
    for _ in range(5):
        follow = None
        for owner, rtype, values in records:
            if dns.name.from_text(owner) != want:
                continue
            if rtype == "CNAME" and follow is None:
                follow = dns.name.from_text(values[0])
        if follow is None:
            break
        want = follow
    seen = []
    for owner, rtype, values in records:
        if dns.name.from_text(owner) != want and dns.name.from_text(owner) != dns.name.from_text(name):
            continue
        if rtype == "A" and qtype == dns.rdatatype.A:
            for v in values:
                b = bytes([0x21]) + bytes(int(x) for x in v.split("."))
                if b not in seen:
                    seen.append(b)
        if rtype == "AAAA" and qtype == dns.rdatatype.AAAA:
            import ipaddress

            for v in values:
                b = bytes([0x57]) + ipaddress.IPv6Address(v).packed
                if b not in seen:
                    seen.append(b)
    return b"".join(seen[:4])


def dns_rows():
    A = int(dns.rdatatype.A)
    AAAA = int(dns.rdatatype.AAAA)
    assert AAAA == 28 and A == 1
    queries = [
        ("aaaa", 0x1234, AAAA, query(0x1234, AAAA)),
        ("a", 0x1235, A, query(0x1235, A)),
    ]
    cases = []
    two_a = [(RAS, "A", ["192.0.2.10", "192.0.2.11"])]
    cases.append(("two_a", 0x1235, A, answer(0x1235, A, two_a), "ANSWERED", addresses(two_a, A)))
    one_aaaa = [(RAS, "AAAA", ["2001:db8::10"])]
    cases.append(("one_aaaa", 0x1234, AAAA, answer(0x1234, AAAA, one_aaaa), "ANSWERED", addresses(one_aaaa, AAAA)))
    chain = [(RAS, "CNAME", [EDGE]), (EDGE, "A", ["192.0.2.20"])]
    cases.append(("cname", 0x1235, A, answer(0x1235, A, chain), "ANSWERED", addresses(chain, A)))
    cases.append(("empty", 0x1234, AAAA, answer(0x1234, AAAA, []), "ANSWERED", b""))
    cases.append(("nxdomain", 0x1235, A, answer(0x1235, A, [], rcode=dns.rcode.NXDOMAIN), "ANSWERED", b""))
    cases.append(("servfail", 0x1235, A, answer(0x1235, A, [], rcode=dns.rcode.SERVFAIL), "ERROR", b""))
    cases.append(("truncated", 0x1235, A, answer(0x1235, A, two_a, tc=True), "ERROR", b""))
    cases.append(("other_id", 0x1236, A, answer(0x1235, A, two_a), "MISMATCH", b""))
    other_name = [("other.example.test.", "A", ["192.0.2.30"])]
    cases.append(("other_name", 0x1235, A, answer(0x1235, A, other_name, name="other.example.test."), "MISMATCH", b""))
    # An answer of another type in the answer section: nothing of it is taken.
    mixed = [(RAS, "AAAA", ["2001:db8::11"])]
    cases.append(("mixed", 0x1235, A, answer(0x1235, A, mixed), "ANSWERED", b""))
    return queries, cases


HTTP_PROTOCOL = "globalplatform-remote-admin/1.0"
RAM = "application/vnd.globalplatform.card-content-mgt;version=1.0"
ETSI = "application/vnd.etsi.scp.command-data;version=1.0"


def crlf(lines):
    return ("\r\n".join(lines) + "\r\n\r\n").encode()


def http_rows():
    body = bytes.fromhex("AA0A220880CA006600")
    rows = [
        # GP Amendment B v1.2 Annex A.1, the second message, with a body of a script.
        ("annex_a1", crlf(["HTTP/1.1 200 OK", "X-Admin-Protocol: " + HTTP_PROTOCOL, "X-Admin-Next-URI: /server/adminagent?cmd=2",
                           "Content-Type: " + RAM, "Content-Length: %d" % len(body)]) + body),
        # Annex A.1, the last message.
        ("annex_a1_end", crlf(["HTTP/1.1 204 No Content", "X-Admin-Protocol: " + HTTP_PROTOCOL])),
        # Annex A.2: a targeted application.
        ("annex_a2", crlf(["HTTP/1.1 200 OK", "X-Admin-Protocol: " + HTTP_PROTOCOL, "X-Admin-Next-URI: /server/adminagent?cmd=2",
                           "Content-Type: " + RAM, "X-Admin-Targeted-Application: //aid/A000000018/0001",
                           "Content-Length: %d" % len(body)]) + body),
        # Chunked, headers in another case, an unknown header, the SCWS-Next-URI form.
        ("chunked", b"HTTP/1.1 200 OK\r\nx-admin-protocol: " + HTTP_PROTOCOL.encode() + b"\r\nX-Unknown: anything\r\n"
                    b"content-type: " + RAM.encode() + b"\r\nTransfer-Encoding: chunked\r\nSCWS-Next-URI: /n\r\n\r\n"
                    b"4\r\n" + body[:4] + b"\r\n5;ext=1\r\n" + body[4:] + b"\r\n0\r\nTrailer: x\r\n\r\n"),
        # TS 102 225 v19 clause 8: an RFM string, white space around the parameter.
        ("etsi", crlf(["HTTP/1.1 200 OK", "X-Admin-Protocol: " + HTTP_PROTOCOL, "X-Admin-Next-URI: /rfm/2",
                       "Content-Type: application/vnd.etsi.scp.command-data; version=1.0",
                       "X-Admin-Targeted-Application: //aid/A000000559/1010FFFFFFFF8900000100",
                       "Content-Length: %d" % len(body)]) + body),
        # A string with no next URI: processed, answered with nothing, the session closed.
        ("last_string", crlf(["HTTP/1.1 200 OK", "X-Admin-Protocol: " + HTTP_PROTOCOL, "Content-Type: " + RAM,
                              "Content-Length: %d" % len(body)]) + body),
        # An error status.
        ("error", crlf(["HTTP/1.1 400 Bad Request", "X-Admin-Protocol: " + HTTP_PROTOCOL, "Content-Length: 0"])),
        # Another content type.
        ("other_type", crlf(["HTTP/1.1 200 OK", "X-Admin-Protocol: " + HTTP_PROTOCOL, "X-Admin-Next-URI: /x",
                             "Content-Type: text/html", "Content-Length: 3"]) + b"abc"),
        # No X-Admin-Protocol.
        ("no_protocol", crlf(["HTTP/1.1 204 No Content"])),
    ]
    out = []
    for name, raw in rows:
        class Sock:
            def __init__(self, data):
                self.data = data

            def makefile(self, mode, *args, **kwargs):
                return io.BytesIO(self.data)

        resp = http.client.HTTPResponse(Sock(raw))
        resp.begin()
        got = resp.read()
        nxt = resp.getheader("X-Admin-Next-URI") or resp.getheader("SCWS-Next-URI")
        target = resp.getheader("X-Admin-Targeted-Application")
        ctype = (resp.getheader("Content-Type") or "").replace(" ", "")
        content = "NONE" if not resp.getheader("Content-Type") else ("RAM" if ctype == RAM else ("ETSI" if ctype == ETSI else "OTHER"))
        protocol = (resp.getheader("X-Admin-Protocol") or "").lower() == HTTP_PROTOCOL
        out.append((name, raw, resp.status, got, nxt, target, content, protocol))
    return out


def kcv_rows():
    # The PSK of PE-SecurityDomain-MNO-SD-5 (TCA test specification v3.4 clause 6.14.10.5, page 272), and one of 16 octets.
    keys = [
        ("mno_sd_5", bytes.fromhex("F0C0FAAC0EF1364A3E5EB4229CF797A3752CD0C8277844576B3E05D505A03F21")),
        ("sixteen", bytes(range(0x40, 0x50))),
    ]
    out = []
    for name, key in keys:
        out.append((name + "_10", 0x10, key, hashlib.sha1(key).digest()[:3]))
        tmp = hashlib.sha256(key).digest()[:16]
        enc = Cipher(algorithms.AES(tmp), modes.ECB()).encryptor()
        out.append((name + "_11", 0x11, key, (enc.update(bytes([1] * 16)) + enc.finalize())[:3]))
    return out


def c_hex(b: bytes) -> str:
    return '"' + b.hex().upper() + '"'


def c_text(s) -> str:
    if s is None:
        return "NULL"
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def render() -> str:
    queries, answers = dns_rows()
    lines = [
        C_HEADER + "/* UrdOS tests: written by tools/vectors/scp81_vectors.py (dnspython, http.client, hashlib, cryptography). Do not edit. */",
        "",
        "/* X(name, id, qtype, query): dnspython's query of RAS_FQDN. */",
        '#define SCP81_RAS_FQDN_QNAME ' + c_hex(qname(RAS)),
        "#define SCP81_DNS_QUERY_ROWS(X) \\",
    ]
    for name, qid, qtype, wire in queries:
        lines.append("    X(%s, 0x%04Xu, %du, %s) \\" % (name, qid, qtype, c_hex(wire)))
    lines.append("")
    lines.append("/* X(name, id, qtype, answer, result, addresses): dnspython's answer and the addresses the card takes from it. */")
    lines.append("#define SCP81_DNS_ANSWER_ROWS(X) \\")
    for name, qid, qtype, wire, result, addrs in answers:
        lines.append("    X(%s, 0x%04Xu, %du, %s, URDOS_SCP81_DNS_%s, %s) \\" % (name, qid, qtype, c_hex(wire), result, c_hex(addrs)))
    lines.append("")
    lines.append("/* X(name, octets, status, body, next, target, content, protocol): what http.client reads of each response. */")
    lines.append("#define SCP81_HTTP_ROWS(X) \\")
    for name, raw, status, body, nxt, target, content, protocol in http_rows():
        lines.append("    X(%s, %s, %du, %s, %s, %s, URDOS_SCP81_CONTENT_%s, %s) \\" % (
            name, c_hex(raw), status, c_hex(body), c_text(nxt), c_text(target), content, "true" if protocol else "false"))
    lines.append("")
    lines.append("/* X(name, algorithm, key, kcv) */")
    lines.append("#define SCP81_KCV_ROWS(X) \\")
    for name, alg, key, kcv in kcv_rows():
        lines.append("    X(%s, 0x%02Xu, %s, %s) \\" % (name, alg, c_hex(key), c_hex(kcv)))
    lines.append("")
    return "\n".join(lines) + "\n"


def main(argv) -> int:
    text = render()
    if len(argv) >= 2 and argv[0] == "--check":
        have = pathlib.Path(argv[1]).read_text()
        if have != text:
            print("scp81_vectors: %s is not what the references write" % argv[1])
            return 1
        print("scp81_vectors: the file is what dnspython, http.client, hashlib and cryptography write")
        return 0
    out = pathlib.Path(argv[0]) if argv else pathlib.Path(__file__).resolve().parents[2] / "tests" / "vectors" / "scp81_vectors.inc"
    out.write_text(text)
    print("wrote", out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
