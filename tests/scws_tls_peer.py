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

"""UrdOS test: the card's TLS layer (core/src/sc484_tls.c) at the versions of OMA SCWS V1.2.1 against OpenSSL.

OMA-TS-Smartcard_Web_Server-V1_2_1-20130913-A clause 12.1 (page 29): the card administration agent "SHALL implement [HTTP
over TLS] on top of [TLS 1.0] using [PSK-TLS]", SHOULD on TLS 1.1, MAY on TLS 1.2; the local HTTPS server SHOULD use
public key and MAY PSK-TLS. The cipher suites of clauses 12.1.1.1 and 12.1.2.1 (3DES excluded: X7). The peer is not ours:
Python's ssl (OpenSSL), held to one version at a time at security level 0, with its PSK callbacks (RFC 4279) and an RSA
certificate made here with cryptography.

Runs, at each of TLS 1.0, 1.1 and 1.2:
  server   the card as server (versions 1.0 to 1.2, every suite of both tables) against OpenSSL as client offering one
           suite: the version and suite agreed on both ends, the same master secret (OpenSSL's key log), application data
           both ways in several records (TLS 1.0's chained IV), close_notify answered.
  client   the card as client (the agent's configuration: 1.0 to 1.2, the PSK suites, MFL 2^10) against OpenSSL as server
           offering one PSK suite: the version the server chose taken (RFC 5246 Appendix E.1), data both ways.
And: OpenSSL as a server of every version and suite: TLS 1.2 and the agent's first suite agreed; OpenSSL as a server of
TLS 1.3 only: the card's handshake fails on the server's protocol_version (70); the card as a client of 1.1 and 1.2
against a TLS 1.0 server: the card sends protocol_version; a session resumed in TLS 1.0 and in TLS 1.2.

Usage: scws_tls_peer.py <urdos-scws-tls-card> Exits 77 (skipped) when this
OpenSSL cannot speak TLS 1.0 or cryptography is missing. The TLS 1.0 and 1.1
cases run only with URDOS_SCWS_TLS_LEGACY=1 (meson -Dscws_tls_legacy=true);
by default those versions are checked to be refused.
"""
from __future__ import annotations

import datetime
import pathlib
import os
import ssl
import subprocess
import sys
import tempfile
import warnings

warnings.simplefilter("ignore", DeprecationWarning)
try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
except ImportError:  # pragma: no cover
    print("cryptography is not installed: skipped")
    sys.exit(77)
if not hasattr(ssl.SSLContext, "set_psk_client_callback"):
    print("Python before 3.13 has no pre-shared keys in its ssl module: skipped")
    sys.exit(77)

failures: list[str] = []
passed: list[str] = []

IDENTITY = b"agent.example.test"
KEY = bytes(range(0x40, 0x60))
VERSIONS = {1: ("TLSv1", ssl.TLSVersion.TLSv1), 2: ("TLSv1.1", ssl.TLSVersion.TLSv1_1), 3: ("TLSv1.2", ssl.TLSVersion.TLSv1_2)}
# The SCWS's versions. TLS 1.0 and 1.1 only in a build with meson's scws_tls_legacy (meson passes
# it here); in the default build the card's server and agent configurations are TLS 1.2 alone.
LEGACY = os.environ.get("URDOS_SCWS_TLS_LEGACY") == "1"
LOW = 1 if LEGACY else 3
SCWS_VERSIONS = (1, 2, 3) if LEGACY else (3,)
# The suites of clauses 12.1.1.1 and 12.1.2.1 the card builds: the layer's bit, the code point, OpenSSL's name, PSK or not,
# and the versions OpenSSL offers it in (RFC 5246's TLS_RSA_WITH_AES_128_CBC_SHA256 is a TLS 1.2 suite).
SUITES = [
    (0x01, 0x008C, "PSK-AES128-CBC-SHA", True, (1, 2, 3)),
    (0x10, 0x002C, "PSK-NULL-SHA", True, (1, 2, 3)),
    (0x20, 0x00AE, "PSK-AES128-CBC-SHA256", True, (3,)),
    (0x40, 0x00B0, "PSK-NULL-SHA256", True, (3,)),
    (0x02, 0x002F, "AES128-SHA", False, (1, 2, 3)),
    (0x80, 0x003C, "AES128-SHA256", False, (3,)),
]
SERVER_SUITES = 0xF3
AGENT_SUITES = 0x71


def check(condition: bool, what: str) -> bool:
    (passed if condition else failures).append(what)
    if not condition:
        print("FAILED", what)
    return condition


class Card:
    def __init__(self, binary: str) -> None:
        self.p = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def line(self, text: str) -> str:
        assert self.p.stdin is not None and self.p.stdout is not None
        self.p.stdin.write(text + "\n")
        self.p.stdin.flush()
        return self.p.stdout.readline().strip()

    def out(self) -> bytes:
        r = self.line("out")
        return b"" if r == "-" else bytes.fromhex(r)

    def state(self) -> list[str]:
        return self.line("state").split()


def context(server: bool, low: ssl.TLSVersion, high: ssl.TLSVersion, ciphers: str, keylog: pathlib.Path) -> ssl.SSLContext:
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    if not server:
        c.check_hostname = False
        c.verify_mode = ssl.CERT_NONE
    c.minimum_version = low
    c.maximum_version = high
    c.set_ciphers(ciphers + ":@SECLEVEL=0")
    c.keylog_filename = str(keylog)
    c.options |= ssl.OP_NO_TICKET
    return c


def pump(card: Card, obj: ssl.SSLObject, incoming: ssl.MemoryBIO, outgoing: ssl.MemoryBIO, first: bytes = b"") -> tuple[bool, str]:
    """The handshake between OpenSSL and the card over memory: what one writes the other reads."""
    if first:
        incoming.write(first)
    for _ in range(40):
        try:
            obj.do_handshake()
            done = True
        except ssl.SSLWantReadError:
            done = False
        except ssl.SSLError as e:
            data = outgoing.read()
            if data:
                card.line("in " + data.hex())
            return False, str(e)
        data = outgoing.read()
        if data:
            r = card.line("in " + data.hex())
            if r != "ok":
                return False, "card " + r
        back = card.out()
        if back:
            incoming.write(back)
        if done and not outgoing.pending and not back:
            return True, ""
    return False, "no end"


def master_of(keylog: pathlib.Path) -> bytes | None:
    last = None
    if keylog.exists():
        for line in keylog.read_text().splitlines():
            parts = line.split()
            if len(parts) == 3 and parts[0] == "CLIENT_RANDOM":
                last = bytes.fromhex(parts[2])
    return last


def data_both_ways(card: Card, obj: ssl.SSLObject, incoming: ssl.MemoryBIO, outgoing: ssl.MemoryBIO, name: str) -> None:
    # Three records each way: TLS 1.0 chains each record's IV to the last ciphertext block before (RFC 2246 6.2.3.2).
    sent = b""
    for i in range(3):
        piece = b"GET /index.xhtml HTTP/1.1\r\n"[: 20 + i]
        obj.write(piece)
        sent += piece
    check(card.line("in " + outgoing.read().hex()) == "ok" and card.line("recv") == sent.hex(), f"{name}: three records to the card")
    for i in range(3):
        check(card.line("send " + bytes([0x30 + i] * (5 + i)).hex()) == "ok", f"{name}: the card sends record {i}")
    incoming.write(card.out())
    got = b""
    for _ in range(3):
        try:
            got += obj.read(100)
        except ssl.SSLWantReadError:
            break
    check(got == b"00000" + b"111111" + b"2222222", f"{name}: three records from the card")


def as_server(card: Card, work: pathlib.Path, version: int, bit: int, code: int, cipher: str, psk: bool,
              resume_too: bool = False) -> None:
    vname, v = VERSIONS[version]
    name = f"card server {vname} {cipher}"
    keylog = work / f"s-{version}-{code:04x}.keys"
    check(card.line(f"server {SERVER_SUITES:x} {LOW} 3") == "ok", f"{name}: the card's server session")
    c = context(False, v, v, cipher, keylog)
    if psk:
        c.set_psk_client_callback(lambda hint: (IDENTITY.decode(), KEY))
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = c.wrap_bio(incoming, outgoing, server_side=False)
    ok, why = pump(card, obj, incoming, outgoing)
    if not check(ok, f"{name}: handshake ({why})"):
        return
    st = card.state()
    check(obj.version() == vname and obj.cipher()[0] == cipher and st[0] == "1" and int(st[1], 16) == code and st[5] == str(version),
          f"{name}: {vname} and {cipher} agreed on both ends")
    check(bytes.fromhex(card.line("master")) == master_of(keylog), f"{name}: the same master secret on both ends")
    data_both_ways(card, obj, incoming, outgoing, name)
    session = obj.session
    try:
        obj.unwrap()
    except ssl.SSLWantReadError:
        pass
    check(card.line("in " + outgoing.read().hex()) == "ok", f"{name}: close_notify taken")
    back = card.out()
    check(back[:1] == b"\x15" and card.state()[0] == "2", f"{name}: the card's close_notify, closed")
    if resume_too:
        check(card.line(f"resume {SERVER_SUITES:x} {LOW} 3") == "ok", f"{name}: a server session that can resume")
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        obj = c.wrap_bio(incoming, outgoing, server_side=False, session=session)
        ok, why = pump(card, obj, incoming, outgoing)
        st = card.state()
        check(ok and obj.session_reused and st[3] == "1" and st[5] == str(version), f"{name}: the session resumed in {vname} ({why})")


def as_client(card: Card, work: pathlib.Path, low: ssl.TLSVersion, high: ssl.TLSVersion, ciphers: str, card_low: int = LOW,
              card_high: int = 3, client_order: bool = False) -> tuple[bool, str, ssl.SSLObject, ssl.MemoryBIO, ssl.MemoryBIO]:
    c = context(True, low, high, ciphers, work / f"c-{low.name}-{high.name}.keys")
    if client_order:
        # Python's server context prefers its own order (OP_CIPHER_SERVER_PREFERENCE): the card's order instead.
        c.options &= ~ssl.OP_CIPHER_SERVER_PREFERENCE
    c.set_psk_server_callback(lambda identity: KEY if identity == IDENTITY.decode() else b"", None)
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = c.wrap_bio(incoming, outgoing, server_side=True)
    # The agent's configuration (core/src/scp81_tls_scws.c): the PSK suites, 1.0 to 1.2, a Maximum Fragment Length of 2^10.
    r = card.line(f"client {AGENT_SUITES:x} {card_low} {card_high} {IDENTITY.hex()} {KEY.hex()} 2")
    ok, why = pump(card, obj, incoming, outgoing, card.out()) if r == "ok" else (False, "client " + r)
    return ok, why, obj, incoming, outgoing


def main() -> int:
    work = pathlib.Path(tempfile.mkdtemp(prefix="urdos-scws-tls-"))
    probe = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        probe.minimum_version = ssl.TLSVersion.TLSv1
        probe.maximum_version = ssl.TLSVersion.TLSv1
        probe.set_ciphers("PSK-AES128-CBC-SHA:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        print("this OpenSSL has no TLS 1.0: skipped")
        return 77
    card = Card(sys.argv[1])
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "scws.example.test")])
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=365)).sign(key, hashes.SHA256()))
    n = key.private_numbers()
    half = (n.public_numbers.n.bit_length() + 15) // 16

    def h(v: int) -> str:
        return v.to_bytes(half, "big").hex()

    check(card.line(" ".join(["rsa", cert.public_bytes(serialization.Encoding.DER).hex(), h(n.p), h(n.q), h(n.iqmp), h(n.dmp1),
                              h(n.dmq1)])) == "ok", "the card's RSA credential")
    check(card.line(f"psk {IDENTITY.hex()} {KEY.hex()}") == "ok", "the PSK of the agent's identity")
    for version in SCWS_VERSIONS:
        for bit, code, cipher, psk, versions in SUITES:
            if version in versions:
                as_server(card, work, version, bit, code, cipher, psk, resume_too=(code == 0x008C and version in (1, 3)))
    # The card as the agent: one OpenSSL server per version and PSK suite.
    for version in SCWS_VERSIONS:
        vname, v = VERSIONS[version]
        for bit, code, cipher, psk, versions in SUITES:
            if not psk or version not in versions:
                continue
            name = f"card client {vname} {cipher}"
            ok, why, obj, incoming, outgoing = as_client(card, work, v, v, cipher)
            if not check(ok, f"{name}: handshake ({why})"):
                continue
            st = card.state()
            check(obj.version() == vname and st[0] == "1" and int(st[1], 16) == code and st[5] == str(version) and st[2] == "1024",
                  f"{name}: {vname}, {cipher} and the 2^10 fragment agreed")
            data_both_ways_client(card, obj, incoming, outgoing, name)
    # R3 (clause 12.1.3): "If the client does not negotiate, the SCWS SHALL accept TLS fragment length with the predefined
    # length of 16 KB": a server with the big buffer takes OpenSSL's records of 16384 octets in every version.
    for version in SCWS_VERSIONS:
        vname, v = VERSIONS[version]
        name = f"card server {vname} records of 2^14"
        check(card.line(f"server {SERVER_SUITES:x} {LOW} 3 big") == "ok", f"{name}: the card's server session with the big buffer")
        c = context(False, v, v, "PSK-AES128-CBC-SHA", work / f"big-{version}.keys")
        c.set_psk_client_callback(lambda hint: (IDENTITY.decode(), KEY))
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        obj = c.wrap_bio(incoming, outgoing, server_side=False)
        ok, why = pump(card, obj, incoming, outgoing)
        if not check(ok, f"{name}: handshake ({why})"):
            continue
        payload = bytes((i * 13 + version) & 0xFF for i in range(16384))
        obj.write(payload)
        data = outgoing.read()
        # A record of 16384 octets of plaintext (no Maximum Fragment Length asked by OpenSSL's client); in TLS 1.0 OpenSSL
        # sends an empty record before it (its CBC countermeasure), so the longest record is the one looked at.
        lengths, at = [], 0
        while at + 5 <= len(data):
            lengths.append(int.from_bytes(data[at + 3:at + 5], "big"))
            at += 5 + lengths[-1]
        check(max(lengths, default=0) > 16384, f"{name}: OpenSSL sends a record of 2^14 ({lengths})")
        r = card.line("in " + data.hex())
        check(r == "ok" and card.line("recv") == payload.hex(), f"{name}: the card takes it whole ({r})")
    # A client of OpenSSL's defaults (up to TLS 1.3, its default key shares and suites; asked for by name, since Python's
    # own default list leaves the RSA key exchange out in some builds): the card's server answers in 1.2
    # with TLS_RSA_WITH_AES_128_CBC_SHA256, the ClientHello (over 1500 octets with a post-quantum key share) read whole.
    check(card.line(f"server {SERVER_SUITES:x} {LOW} 3 big") == "ok", "default client: the card's server session")
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    c.set_ciphers("DEFAULT")
    c.keylog_filename = str(work / "default.keys")
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = c.wrap_bio(incoming, outgoing, server_side=False)
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    hello = outgoing.read()
    r = card.line("in " + hello.hex())
    st_ok, why = pump(card, obj, incoming, outgoing) if r == "ok" else (False, "ClientHello refused: " + r)
    st = card.state()
    long_enough = len(hello) > 1500 or ssl.OPENSSL_VERSION_INFO < (3, 5)  # the post-quantum key share came with 3.5
    check(long_enough and st_ok and obj.version() == "TLSv1.2" and st[1] == "003c",
          f"default client: ClientHello of {len(hello)} octets, TLS 1.2 and 003C agreed ({why}; {st})")
    # Every version and PSK suite on the server: TLS 1.2 and the agent's first suite, TLS_PSK_WITH_AES_128_CBC_SHA256.
    ok, why, obj, incoming, outgoing = as_client(card, work, ssl.TLSVersion.TLSv1 if LEGACY else ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_2,
                                                 "PSK-AES128-CBC-SHA:PSK-NULL-SHA:PSK-AES128-CBC-SHA256:PSK-NULL-SHA256", client_order=True)
    st = card.state()
    check(ok and obj.version() == "TLSv1.2" and st[1] == "00ae", f"the agent against a server of every version: TLS 1.2, 00AE ({why})")
    # A server of TLS 1.3 alone answers the agent's 1.2 ClientHello with protocol_version (70).
    ok, why, obj, incoming, outgoing = as_client(card, work, ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_3, "PSK-AES128-CBC-SHA")
    st = card.state()
    check(not ok and st[0] == "3" and st[4] == "70", f"a TLS 1.3 server: the card fails on protocol_version ({why}; state {st})")
    # A card client of 1.1 and 1.2 (1.2 alone in the default build) against a TLS 1.0 server: the card's own protocol_version.
    ok, why, obj, incoming, outgoing = as_client(card, work, ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1, "PSK-AES128-CBC-SHA",
                                                 2 if LEGACY else 3, 3)
    st = card.state()
    check(not ok and st[0] == "3" and st[4] == "70", f"a TLS 1.0 server to the card's agent: the card sends protocol_version ({why}; {st})")
    if not LEGACY:
        # The agent's configuration against a TLS 1.1 server, and OpenSSL clients of 1.0 and 1.1 against the
        # card's server configuration: each refused with protocol_version, the card's or OpenSSL's alert of it.
        ok, why, obj, incoming, outgoing = as_client(card, work, ssl.TLSVersion.TLSv1_1, ssl.TLSVersion.TLSv1_1, "PSK-AES128-CBC-SHA")
        st = card.state()
        check(not ok and st[0] == "3" and st[4] == "70", f"a TLS 1.1 server to the card's agent: protocol_version ({why}; {st})")
        for version in (1, 2):
            vname, v = VERSIONS[version]
            check(card.line(f"server {SERVER_SUITES:x} {LOW} 3") == "ok", f"{vname} client: the card's server session")
            c = context(False, v, v, "PSK-AES128-CBC-SHA", work / f"old-{version}.keys")
            c.set_psk_client_callback(lambda hint: (IDENTITY.decode(), KEY))
            incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
            obj = c.wrap_bio(incoming, outgoing, server_side=False)
            ok, why = pump(card, obj, incoming, outgoing)
            st = card.state()
            check(not ok and st[0] == "3" and st[4] == "70", f"a {vname} client to the card's server: refused with protocol_version ({why}; {st})")
        # TLS 1.0 is not built: a configuration that names it does not start.
        check(card.line(f"server {SERVER_SUITES:x} 1 3") != "ok", "a server configuration of TLS 1.0 refused by the layer")
    assert card.p.stdin is not None
    card.p.stdin.close()
    card.p.wait(timeout=30)
    print(f"SCWS TLS against {ssl.OPENSSL_VERSION}: {len(passed)} checks, {len(failures)} failed")
    return 1 if failures else 0


def data_both_ways_client(card: Card, obj: ssl.SSLObject, incoming: ssl.MemoryBIO, outgoing: ssl.MemoryBIO, name: str) -> None:
    for i in range(3):
        check(card.line("send " + bytes([0x41 + i] * (7 + i)).hex()) == "ok", f"{name}: the card sends record {i}")
    incoming.write(card.out())
    got = b""
    for _ in range(3):
        try:
            got += obj.read(100)
        except ssl.SSLWantReadError:
            break
    check(got == b"A" * 7 + b"B" * 8 + b"C" * 9, f"{name}: OpenSSL reads three records")
    obj.write(b"HTTP/1.1 204 No Content\r\n\r\n")
    check(card.line("in " + outgoing.read().hex()) == "ok" and card.line("recv") == b"HTTP/1.1 204 No Content\r\n\r\n".hex(),
          f"{name}: the card reads the server's record")


if __name__ == "__main__":
    sys.exit(main())
