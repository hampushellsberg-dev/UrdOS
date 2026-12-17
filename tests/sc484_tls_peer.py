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

"""UrdOS test: the card's TLS 1.1 (core/src/sc484_tls.c) against OpenSSL through Python's ssl, set to TLS 1.1.

TS 102 484 v11.2 clause 6.2 wants RFC 4346 ("intentional, even though the RFC is obsolete") and the four suites of
clause 6.2.2. The peer is not ours: Python's ssl (OpenSSL) in TLS 1.1 only, at security level 0, with its PSK callbacks
(RFC 4279) and an RSA certificate made here with cryptography. Each suite with the card as server; PSK and DHE_PSK with
the card as client; resumption of a session (clause 6.5); application data both ways; close_notify; the Ks_Local_Ref
PSK identity of clause 6.2.1; the master secret of both ends (OpenSSL's key log) and MS of clause 7.2 from it; refusals:
a weak key on the plain PSK suite, an unknown identity.

What OpenSSL will not send: a TLS 1.1 client of this file's own (OwnClient, RFC 4346 on cryptography's HMAC,
AES and RSA) that can pad a record wrongly, spoil its MAC or its Finished, and encrypt a PKCS #1 block that is not one. It
is first held to OpenSSL as server: a handshake and data both ways for TLS_PSK_ and TLS_RSA_WITH_AES_128_CBC_SHA, and
then every bad input goes to OpenSSL and to the card, whose answers must be the same: bad_record_mac (20) for a padding
or a MAC that fails, decrypt_error (51) for a Finished that does not verify, and for a premaster that does not decrypt
or carries another version no alert at all at the ClientKeyExchange and bad_record_mac at the client's Finished, the
answer to a well-formed premaster that is simply another one (RFC 5246 clause 7.4.7.1: "MUST NOT generate an alert").

Usage: sc484_tls_peer.py <urdos-sc484-tls-card>
Exits 77 (skipped) when this OpenSSL cannot speak TLS 1.1 or cryptography is missing.
"""
from __future__ import annotations

import datetime
import os
import pathlib
import ssl
import subprocess
import sys
import tempfile
import warnings

warnings.simplefilter("ignore", DeprecationWarning)
try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, hmac, serialization
    from cryptography.hazmat.primitives.asymmetric import dh, rsa
    from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.x509.oid import NameOID
except ImportError:  # pragma: no cover
    print("cryptography is not installed: skipped")
    sys.exit(77)
if not hasattr(ssl.SSLContext, "set_psk_client_callback"):
    print("Python before 3.13 has no pre-shared keys in its ssl module: skipped")
    sys.exit(77)

failures: list[str] = []
passed: list[str] = []

# TS 102 484 v11.2 clause 6.2.1: "The PSK Identity defined in IETF RFC 4279 [4] shall be set to the value of Ks_Local_Ref"
# (Terminal_ID || Terminal_appli_ID || UICC_ID || UICC_appli_ID). Python's ssl takes and gives an identity as text, so
# the labels here are printable test values (the binary Ks_Local_Ref of the reference image is tests/test_sc484.c's).
KS_LOCAL_REF = b"350010101234567" + b"relay.example.test" + b"8988201234567890123" + b"uicc.app"
STRONG = bytes(range(0x40, 0x50))
WEAK_ID = b"weak.example.test"
WEAK = b"123456"
SUITES = {"PSK": (0x01, "PSK-AES128-CBC-SHA"), "RSA": (0x02, "AES128-SHA"), "RSA_PSK": (0x04, "RSA-PSK-AES128-CBC-SHA"),
          "DHE_PSK": (0x08, "DHE-PSK-AES128-CBC-SHA")}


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


def context(server: bool, cipher: str, keylog: pathlib.Path) -> ssl.SSLContext:
    """OpenSSL at TLS 1.1 exactly (RFC 4346, version {3, 2})."""
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    if not server:
        c.check_hostname = False
        c.verify_mode = ssl.CERT_NONE
    c.minimum_version = ssl.TLSVersion.TLSv1_1
    c.maximum_version = ssl.TLSVersion.TLSv1_1
    c.set_ciphers(cipher + ":@SECLEVEL=0")
    c.keylog_filename = str(keylog)
    c.options |= ssl.OP_NO_TICKET
    return c


def pump(card: Card, obj: ssl.SSLObject, incoming: ssl.MemoryBIO, outgoing: ssl.MemoryBIO) -> tuple[bool, str]:
    """The handshake between OpenSSL and the card over memory: what one writes the other reads."""
    for _ in range(40):
        try:
            obj.do_handshake()
            done = True
        except ssl.SSLWantReadError:
            done = False
        except ssl.SSLError as e:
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


def master_of(keylog: pathlib.Path, client_random: bytes | None = None) -> bytes | None:
    for line in keylog.read_text().splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[0] == "CLIENT_RANDOM":
            last = bytes.fromhex(parts[2])
    return last if keylog.exists() and keylog.read_text() else None


def server_run(card: Card, name: str, keylog: pathlib.Path, identity: bytes, key: bytes, session: ssl.SSLSession | None = None,
               resume: bool = False, reuse: ssl.SSLContext | None = None) -> tuple[ssl.SSLSession | None, ssl.SSLContext | None]:
    bit, cipher = SUITES[name]
    check(card.line(("resume " if resume else "server ") + f"{bit | 0x0f:x}") == "ok", f"{name}: the card's server session")
    c = reuse if reuse is not None else context(False, cipher, keylog)
    c.set_psk_client_callback(lambda hint: (identity.decode(), key))
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = c.wrap_bio(incoming, outgoing, server_side=False, session=session)
    ok, why = pump(card, obj, incoming, outgoing)
    if not check(ok, f"{name}: TLS 1.1 handshake with the card as server ({why})"):
        return None, None
    state = card.line("state").split()
    check(obj.version() == "TLSv1.1" and obj.cipher()[0] == cipher and state[0] == "1", f"{name}: TLSv1.1 and {cipher} agreed, the card open")
    if resume:
        check(obj.session_reused and state[3] == "1", f"{name}: the session resumed (RFC 4346 clause 7.3, TS 102 484 v11.2 clause 6.5)")
    m = card.line("master")
    check(bytes.fromhex(m) == master_of(keylog), f"{name}: the same master secret on both ends")
    # Application data both ways (clause 6.4, the record protocol).
    obj.write(b"\x00\xa4\x00\x04\x02\x3f\x00")
    check(card.line("in " + outgoing.read().hex()) == "ok" and card.line("recv") == "00a40004023f00", f"{name}: data to the card")
    check(card.line("send 62179000") == "ok", f"{name}: the card sends")
    incoming.write(card.out())
    check(obj.read(100) == bytes.fromhex("62179000"), f"{name}: data from the card")
    # TS 102 484 v11.2 clause 7.2: MS = HMAC-SHA-256(MS_TLS, Ks_Local_Ref || MSA_ID), held to cryptography's HMAC.
    msa_id = bytes(range(16))
    h = hmac.HMAC(bytes.fromhex(m), hashes.SHA256())
    h.update(KS_LOCAL_REF + msa_id)
    check(card.line(f"ms {KS_LOCAL_REF.hex()} {msa_id.hex()}") == h.finalize().hex(), f"{name}: MS of clause 7.2 from MS_TLS")
    session_out = obj.session
    # close_notify (clause 7.2.1): the card answers with its own.
    try:
        obj.unwrap()
    except ssl.SSLWantReadError:
        pass
    check(card.line("in " + outgoing.read().hex()) == "ok", f"{name}: close_notify taken")
    back = card.out()
    check(back[:1] == b"\x15" and card.line("state").split()[0] == "2", f"{name}: the card's close_notify, closed")
    return session_out, c


def client_run(card: Card, name: str, keylog: pathlib.Path, dh_file: pathlib.Path) -> None:
    bit, cipher = SUITES[name]
    c = context(True, cipher, keylog)
    c.set_psk_server_callback(lambda identity: STRONG if identity == KS_LOCAL_REF.decode() else b"", None)
    if name == "DHE_PSK":
        c.load_dh_params(str(dh_file))
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = c.wrap_bio(incoming, outgoing, server_side=True)
    # The card asks for a Maximum Fragment Length of 2^10 (RFC 6066): OpenSSL's records would be 2^14 otherwise.
    check(card.line(f"client {bit:x} {KS_LOCAL_REF.hex()} {STRONG.hex()} 2") == "ok", f"{name}: the card's client session")
    incoming.write(card.out())
    ok = False
    for _ in range(20):
        try:
            obj.do_handshake()
            ok = True
        except ssl.SSLWantReadError:
            pass
        except ssl.SSLError as e:
            check(False, f"{name}: the card as client ({e})")
            return
        data = outgoing.read()
        if data:
            r = card.line("in " + data.hex())
            if not check(r == "ok", f"{name}: the card takes the server's flight ({r})"):
                return
        back = card.out()
        if back:
            incoming.write(back)
        if ok and not back and not data:
            break
    state = card.line("state").split()
    check(ok and state[0] == "1" and obj.version() == "TLSv1.1", f"{name}: TLS 1.1 handshake with the card as client")
    check(bytes.fromhex(card.line("master")) == master_of(keylog), f"{name}: the same master secret (card as client)")
    check(card.line("send 0102") == "ok", f"{name}: the card sends as client")
    incoming.write(card.out())
    check(obj.read(10) == b"\x01\x02", f"{name}: OpenSSL reads it")


# ---- a TLS 1.1 client of our own, for the inputs OpenSSL will not make ----

SHA1, MD5 = hashes.SHA1(), hashes.MD5()


def mac_of(algorithm: hashes.HashAlgorithm, key: bytes, data: bytes) -> bytes:
    m = hmac.HMAC(key, algorithm)
    m.update(data)
    return m.finalize()


def digest(algorithm: hashes.HashAlgorithm, data: bytes) -> bytes:
    d = hashes.Hash(algorithm)
    d.update(data)
    return d.finalize()


def p_hash(algorithm: hashes.HashAlgorithm, secret: bytes, seed: bytes, n: int) -> bytes:
    out, a = b"", seed
    while len(out) < n:
        a = mac_of(algorithm, secret, a)
        out += mac_of(algorithm, secret, a + seed)
    return out[:n]


def prf(secret: bytes, label: bytes, seed: bytes, n: int) -> bytes:
    """RFC 4346 clause 5: P_MD5(S1, label + seed) XOR P_SHA-1(S2, label + seed), S1 and S2 of ceil(L_S / 2) octets."""
    half = (len(secret) + 1) // 2
    x = p_hash(MD5, secret[:half], label + seed, n)
    y = p_hash(SHA1, secret[len(secret) - half:], label + seed, n)
    return bytes(i ^ j for i, j in zip(x, y))


def u16(v: int) -> bytes:
    return v.to_bytes(2, "big")


class CardEnd:
    """The card as server, over its line protocol."""
    name = "the card"

    def __init__(self, card: Card) -> None:
        self.card = card
        self.failed: int | None = None
        check(card.line("server f") == "ok", "own client: the card's server session")

    def feed(self, data: bytes) -> bytes:
        r = self.card.line("in " + data.hex())
        if r.startswith("fail"):
            self.failed = int(r.split()[1])
        return self.card.out()

    def send(self, data: bytes) -> bytes:
        return self.card.out() if self.card.line("send " + data.hex()) == "ok" else b""

    def received(self) -> bytes:
        r = self.card.line("recv")
        return b"" if r == "-" else bytes.fromhex(r)


class OpenSslEnd:
    """OpenSSL as server (Python's ssl over memory), at TLS 1.1."""
    name = "OpenSSL"

    def __init__(self, ctx: ssl.SSLContext) -> None:
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.obj = ctx.wrap_bio(self.incoming, self.outgoing, server_side=True)
        self.failed: str | None = None
        self.open = False
        self.data = b""

    def feed(self, data: bytes) -> bytes:
        self.incoming.write(data)
        try:
            if not self.open:
                self.obj.do_handshake()
                self.open = True
            while True:
                chunk = self.obj.read(4096)
                if not chunk:
                    break
                self.data += chunk
        except ssl.SSLWantReadError:
            pass
        except ssl.SSLError as e:
            self.failed = str(e)
        return self.outgoing.read()

    def send(self, data: bytes) -> bytes:
        self.obj.write(data)
        return self.outgoing.read()

    def received(self) -> bytes:
        data, self.data = self.data, b""
        return data


class OwnClient:
    """RFC 4346 as client, one suite, no extensions but the ones asked: what it sends can be spoiled on purpose."""

    def __init__(self, suite: int, identity: bytes = b"", psk: bytes = b"", offer: bytes = b"\x03\x02", scsv: bool = True,
                 ri_extension: bool = False) -> None:
        self.suite, self.identity, self.psk, self.offer = suite, identity, psk, offer
        self.scsv, self.ri_extension = scsv, ri_extension
        self.hs = b""
        self.buffer = b""
        self.write: tuple[bytes, bytes, int] | None = None
        self.read: tuple[bytes, bytes, int] | None = None
        self.pending_read: tuple[bytes, bytes, int] | None = None
        self.alerts: list[tuple[int, int]] = []
        self.data: list[bytes] = []
        self.extensions: dict[int, bytes] = {}
        self.server_public: rsa.RSAPublicKey | None = None
        self.hello_done = False
        self.server_finished: bool | None = None
        self.master = b""
        self.client_random = self.server_random = b""

    def message(self, kind: int, body: bytes) -> bytes:
        m = bytes([kind]) + len(body).to_bytes(3, "big") + body
        self.hs += m
        return m

    def record(self, kind: int, payload: bytes, pad_extra: int = 0, bad_pad_at: int | None = None, pad_length: int | None = None,
               bad_mac: bool = False) -> bytes:
        if self.write is None:
            return bytes([kind, 3, 2]) + u16(len(payload)) + payload
        mac_key, key, seq = self.write
        mac = mac_of(SHA1, mac_key, seq.to_bytes(8, "big") + bytes([kind, 3, 2]) + u16(len(payload)) + payload)
        if bad_mac:
            mac = bytes([mac[0] ^ 0x01]) + mac[1:]
        n = (-(len(payload) + 20 + 1)) % 16 + pad_extra
        padding = bytearray([n] * (n + 1))
        if bad_pad_at is not None:
            padding[bad_pad_at] ^= 0x01
        if pad_length is not None:
            padding[-1] = pad_length
        # Clause 6.2.3.2 (2)(b)-style with R as the IV: the receiver decrypts the whole and drops the first block.
        iv = os.urandom(16)
        e = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        body = iv + e.update(payload + mac + bytes(padding)) + e.finalize()
        self.write = (mac_key, key, seq + 1)
        return bytes([kind, 3, 2]) + u16(len(body)) + body

    def hello(self) -> bytes:
        self.client_random = os.urandom(32)
        suites = u16(self.suite) + (b"\x00\xff" if self.scsv else b"")
        body = self.offer + self.client_random + b"\x00" + u16(len(suites)) + suites + b"\x01\x00"
        if self.ri_extension:
            ext = b"\xff\x01\x00\x01\x00"
            body += u16(len(ext)) + ext
        return self.record(22, self.message(1, body))

    def unprotect(self, kind: int, fragment: bytes) -> bytes:
        assert self.read is not None
        mac_key, key, seq = self.read
        d = Cipher(algorithms.AES(key), modes.CBC(fragment[:16])).decryptor()
        plain = d.update(fragment[16:]) + d.finalize()
        pad = plain[-1]
        content, mac = plain[:-(pad + 1) - 20], plain[-(pad + 1) - 20:-(pad + 1)]
        if mac != mac_of(SHA1, mac_key, seq.to_bytes(8, "big") + bytes([kind, 3, 2]) + u16(len(content)) + content):
            raise ValueError("the server's record does not verify")
        self.read = (mac_key, key, seq + 1)
        return content

    def take(self, data: bytes) -> None:
        at = 0
        while at + 5 <= len(data):
            kind, n = data[at], int.from_bytes(data[at + 3:at + 5], "big")
            fragment = data[at + 5:at + 5 + n]
            at += 5 + n
            if self.read is not None:
                fragment = self.unprotect(kind, fragment)
            if kind == 20:
                self.read = self.pending_read
            elif kind == 21:
                self.alerts.append((fragment[0], fragment[1]))
            elif kind == 23:
                self.data.append(fragment)
            elif kind == 22:
                self.buffer += fragment
                while len(self.buffer) >= 4 and len(self.buffer) >= 4 + int.from_bytes(self.buffer[1:4], "big"):
                    size = 4 + int.from_bytes(self.buffer[1:4], "big")
                    m, self.buffer = self.buffer[:size], self.buffer[size:]
                    self.handshake(m)

    def handshake(self, m: bytes) -> None:
        kind, body = m[0], m[4:]
        if kind == 20:
            expected = prf(self.master, b"server finished", digest(MD5, self.hs) + digest(SHA1, self.hs), 12)
            self.server_finished = body == expected
        elif kind == 2:
            self.server_random = body[2:34]
            sid = body[34]
            p = 35 + sid + 3
            if p < len(body):
                p += 2
                while p + 4 <= len(body):
                    t, n = int.from_bytes(body[p:p + 2], "big"), int.from_bytes(body[p + 2:p + 4], "big")
                    self.extensions[t] = body[p + 4:p + 4 + n]
                    p += 4 + n
        elif kind == 11:
            first = int.from_bytes(body[3:6], "big")
            self.server_public = x509.load_der_x509_certificate(body[6:6 + first]).public_key()  # type: ignore[assignment]
        elif kind == 14:
            self.hello_done = True
        self.hs += m

    def key_exchange(self, premaster: bytes, encrypted: bytes = b"") -> bytes:
        """The ClientKeyExchange body of the suite and the keys from `premaster`, what this client takes the secret to be."""
        if self.suite == 0x008C:
            body = u16(len(self.identity)) + self.identity
        elif self.suite == 0x002F:
            body = u16(len(encrypted)) + encrypted
        else:
            body = u16(len(self.identity)) + self.identity + u16(len(encrypted)) + encrypted
        self.master = prf(premaster, b"master secret", self.client_random + self.server_random, 48)
        block = prf(self.master, b"key expansion", self.server_random + self.client_random, 72)
        self.keys = (block[0:20], block[40:56]), (block[20:40], block[56:72])
        return self.record(22, self.message(16, body))

    def finished(self, spoil: bool = False, **bad: object) -> bytes:
        out = bytes([20, 3, 2, 0, 1, 1])
        (cmac, ckey), (smac, skey) = self.keys
        self.write, self.pending_read = (cmac, ckey, 0), (smac, skey, 0)
        verify = prf(self.master, b"client finished", digest(MD5, self.hs) + digest(SHA1, self.hs), 12)
        if spoil:
            verify = bytes([verify[0] ^ 0x80]) + verify[1:]
        return out + self.record(22, self.message(20, verify), **bad)  # type: ignore[arg-type]

    def psk_premaster(self) -> bytes:
        return u16(len(self.psk)) + bytes(len(self.psk)) + u16(len(self.psk)) + self.psk


def block_of(k: int, message: bytes, first: int = 0x00, second: int = 0x02, separator: bool = True) -> bytes:
    """An encryption block of RFC 8017 clause 7.2.1 (EM = 0x00 || 0x02 || PS || 0x00 || M), or one spoiled as asked."""
    ps_len = k - 3 - len(message) if separator else k - 2
    ps = bytes((b % 255) + 1 for b in os.urandom(ps_len))
    return bytes([first, second]) + ps + (b"\x00" + message if separator else b"")


def raw_rsa(public: rsa.RSAPublicKey, em: bytes) -> bytes:
    n = public.public_numbers()
    return pow(int.from_bytes(em, "big"), n.e, n.n).to_bytes((n.n.bit_length() + 7) // 8, "big")


def handshake_to(end: CardEnd | OpenSslEnd, client: OwnClient) -> bool:
    client.take(end.feed(client.hello()))
    return client.hello_done


def own_client(card: Card, work: pathlib.Path, key: rsa.RSAPrivateKey, cert: x509.Certificate) -> None:
    (work / "card.key").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                      serialization.NoEncryption()))
    (work / "card.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    def openssl(cipher: str) -> OpenSslEnd:
        c = context(True, cipher, work / "own.keys")
        c.set_psk_server_callback(lambda identity: STRONG if identity == KS_LOCAL_REF.decode() else b"", None)
        c.load_cert_chain(str(work / "card.crt"), str(work / "card.key"))
        return OpenSslEnd(c)

    def ends(cipher: str) -> list[CardEnd | OpenSslEnd]:
        return [openssl(cipher), CardEnd(card)]

    def psk_session(end: CardEnd | OpenSslEnd, **hello: object) -> OwnClient | None:
        client = OwnClient(0x008C, KS_LOCAL_REF, STRONG, **hello)  # type: ignore[arg-type]
        if not handshake_to(end, client):
            return None
        client.take(end.feed(client.key_exchange(client.psk_premaster()) + client.finished()))
        return client if client.server_finished else None

    # The client held to OpenSSL first, then to the card: a handshake, data both ways (TLS_PSK_ and TLS_RSA_).
    for end in ends("PSK-AES128-CBC-SHA"):
        client = psk_session(end)
        if check(client is not None, f"own client: TLS_PSK handshake with {end.name}"):
            assert client is not None
            end.feed(client.record(23, b"\x80\xf2\x00\x00"))
            check(end.received() == b"\x80\xf2\x00\x00", f"own client: data to {end.name}")
            client.take(end.send(b"\x90\x00"))
            check(client.data == [b"\x90\x00"], f"own client: data from {end.name}")
    for end in ends("AES128-SHA"):
        client = OwnClient(0x002F)
        if check(handshake_to(end, client) and client.server_public is not None, f"own client: TLS_RSA hello with {end.name}"):
            pre = b"\x03\x02" + os.urandom(46)
            assert client.server_public is not None
            enc = client.server_public.encrypt(pre, rsa_padding.PKCS1v15())
            client.take(end.feed(client.key_exchange(pre, enc) + client.finished()))
            check(client.server_finished is True, f"own client: TLS_RSA handshake with {end.name} (cryptography's PKCS #1 v1.5)")

    # RFC 4346 clause 6.2.3.2: a record whose padding or MAC fails is bad_record_mac, both alike; the longest padding taken.
    # RFC 6066 / clause 6.2.1: a plaintext over the fragment is record_overflow (the card's 512 of TS 102 484 clause 6.4).
    # Payloads of 12 octets take 15 of padding; of 11, none (the padding length octet alone, which a case may make 255: "assume a
    # zero-length pad and then compute the MAC" then finds the MAC right, and the record must still be refused).
    cases: list[tuple[str, dict[str, object], int | None, int]] = [
        ("a padding octet that is not the padding length (the first of 31)", {"pad_extra": 16, "bad_pad_at": 0}, 20, 12),
        ("a padding octet that is not the padding length (the last)", {"pad_extra": 16, "bad_pad_at": -2}, 20, 12),
        ("a padding length longer than the record", {"pad_length": 255}, 20, 12),
        ("a padding length longer than the record, the MAC right for no padding", {"pad_length": 255}, 20, 11),
        ("a MAC that fails, the padding right", {"bad_mac": True}, 20, 12),
        ("the longest padding (255 octets), right", {"pad_extra": 240}, None, 12),
        ("no padding, right", {}, None, 11),
    ]
    for what, bad, alert, size in cases:
        for end in ends("PSK-AES128-CBC-SHA"):
            client = psk_session(end)
            if not check(client is not None, f"record: a session with {end.name} for {what}"):
                continue
            assert client is not None
            payload = (b"\x00\xb0\x00\x00\x0c" + bytes(7))[:size]
            client.take(end.feed(client.record(23, payload, **bad)))  # type: ignore[arg-type]
            if alert is None:
                check(end.received() == payload and not client.alerts, f"record: {what}: taken by {end.name}")
            else:
                check(client.alerts == [(2, alert)] and end.failed is not None, f"record: {what}: alert {alert} from {end.name} "
                      f"({client.alerts}, {end.failed})")
    end = CardEnd(card)
    client = psk_session(end)
    if check(client is not None, "record: a session for a plaintext over the fragment"):
        assert client is not None
        client.take(end.feed(client.record(23, bytes(513))))
        check(client.alerts == [(2, 22)] and end.failed == 22, f"record: 513 octets over the card's 512: record_overflow ({client.alerts})")

    # Clause 7.4.9: a Finished that does not verify, under the right keys, is decrypt_error; its record padded wrongly, bad_record_mac.
    for what, spoil, bad, alert in (("a Finished that does not verify", True, {}, 51),
                                    ("a Finished record padded wrongly", False, {"pad_extra": 16, "bad_pad_at": 3}, 20)):
        for end in ends("PSK-AES128-CBC-SHA"):
            client = OwnClient(0x008C, KS_LOCAL_REF, STRONG)
            if not check(handshake_to(end, client), f"finished: a hello with {end.name}"):
                continue
            client.take(end.feed(client.key_exchange(client.psk_premaster()) + client.finished(spoil, **bad)))
            check(client.alerts == [(2, alert)] and client.server_finished is None, f"finished: {what}: alert {alert} from {end.name} "
                  f"({client.alerts})")

    # RFC 5746 clause 3.6: the SCSV alone sets secure_renegotiation; the ServerHello then has an empty renegotiation_info.
    for scsv, ri in ((True, False), (False, True), (False, False)):
        for end in ends("PSK-AES128-CBC-SHA"):
            client = OwnClient(0x008C, KS_LOCAL_REF, STRONG, scsv=scsv, ri_extension=ri)
            handshake_to(end, client)
            want = b"\x00" if (scsv or ri) else None
            check(client.extensions.get(0xFF01) == want, f"RFC 5746: SCSV {scsv}, extension {ri}: renegotiation_info "
                  f"{want!r} from {end.name} ({client.extensions})")

    # RFC 4346 clause 7.4.7.1 with RFC 5246's: no alert at the ClientKeyExchange, whatever its block; the client's Finished
    # then fails as with a well-formed premaster that is another one. `belief` is the premaster the client takes keys from:
    # the one a card would use that skipped the check the case is about (where the library leaves zeros, the zeros).
    def premaster_case(name: str, suite: int, cipher: str, make, offer: bytes = b"\x03\x02", succeeds: bool = False,
                       openssl_too: bool = True) -> None:
        for end in (ends(cipher) if openssl_too else [CardEnd(card)]):
            client = OwnClient(suite, KS_LOCAL_REF, STRONG, offer=offer)
            if not check(handshake_to(end, client) and client.server_public is not None, f"premaster: {name}: a hello with {end.name}"):
                continue
            assert client.server_public is not None
            k = (client.server_public.key_size + 7) // 8
            encrypted, rsa_secret = make(client.server_public, k)
            premaster = rsa_secret if suite == 0x002F else u16(48) + rsa_secret + u16(len(STRONG)) + STRONG
            cke = client.key_exchange(premaster, encrypted)
            if isinstance(end, CardEnd):
                quiet = end.feed(cke)
                check(quiet == b"" and end.failed is None, f"premaster: {name}: no alert from the card at the ClientKeyExchange")
                back = end.feed(client.finished())
            else:
                back = end.feed(cke + client.finished())
            client.take(back)
            if succeeds:
                check(client.server_finished is True and not client.alerts, f"premaster: {name}: the handshake with {end.name} ends open")
            else:
                check(client.alerts == [(2, 20)] and client.server_finished is None,
                      f"premaster: {name}: bad_record_mac from {end.name} at the client's Finished ({client.alerts})")

    def proper(version: bytes = b"\x03\x02"):
        def make(public, k):
            secret = version + os.urandom(46)
            return raw_rsa(public, block_of(k, secret)), secret
        return make

    def another(public, k):
        return raw_rsa(public, block_of(k, b"\x03\x02" + os.urandom(46))), b"\x03\x02" + os.urandom(46)

    def spoiled(first: int = 0x00, second: int = 0x02, length: int = 48, separator: bool = True, zeros: bool = False):
        def make(public, k):
            message = b"\x03\x02" + os.urandom(length - 2)
            em = block_of(k, message, first, second, separator)
            if zeros:
                belief = b"\x03\x02" + bytes(46)
            elif length == 47:
                belief = b"\x03\x02" + message[2:] + b"\x00"
            else:
                belief = b"\x03\x02" + em[-46:]
            return raw_rsa(public, em), belief
        return make

    # The EncryptedPreMasterSecret's own length "preceded by two length bytes" (clause 7.4.7.1) that does not hold: a message that
    # does not decode (decode_error, 50), told before any decryption, by both.
    for end in ends("AES128-SHA"):
        client = OwnClient(0x002F)
        if check(handshake_to(end, client) and client.server_public is not None, f"premaster: a hello with {end.name} (vector length)"):
            assert client.server_public is not None
            enc = client.server_public.encrypt(b"\x03\x02" + os.urandom(46), rsa_padding.PKCS1v15())
            client.take(end.feed(client.record(22, client.message(16, u16(len(enc) + 1) + enc))))
            check(client.alerts == [(2, 50)], f"premaster: a vector length one more than its octets: decode_error from {end.name} "
                  f"({client.alerts})")
    for suite, cipher, label in ((0x002F, "AES128-SHA", "TLS_RSA"), (0x0094, "RSA-PSK-AES128-CBC-SHA", "TLS_RSA_PSK")):
        premaster_case(f"{label}, a well-formed block (our own encoding)", suite, cipher, proper(), succeeds=True)
        premaster_case(f"{label}, a well-formed block of another premaster", suite, cipher, another)
        premaster_case(f"{label}, the first octet '01'", suite, cipher, spoiled(first=0x01))
        premaster_case(f"{label}, the first octet '01', keys from zeros", suite, cipher, spoiled(first=0x01, zeros=True))
        premaster_case(f"{label}, block type 1", suite, cipher, spoiled(second=0x01))
        premaster_case(f"{label}, no separator", suite, cipher, spoiled(separator=False))
        premaster_case(f"{label}, a message of 47 octets", suite, cipher, spoiled(length=47))
        premaster_case(f"{label}, a message of 49 octets, keys from zeros", suite, cipher, spoiled(length=49, zeros=True))
        # "The version number in the PreMasterSecret MUST be the version offered by the client in the ClientHello".
        premaster_case(f"{label}, the premaster's version {{3, 1}}", suite, cipher, proper(b"\x03\x01"))
        premaster_case(f"{label}, {{3, 3}} offered, {{3, 3}} in the premaster", suite, cipher, proper(b"\x03\x03"), offer=b"\x03\x03",
                       succeeds=True)
        premaster_case(f"{label}, {{3, 3}} offered, the negotiated {{3, 2}} in the premaster", suite, cipher, proper(b"\x03\x02"),
                       offer=b"\x03\x03")
        # A ciphertext of the modulus itself (c >= n) and one octet short: refused by RFC 8017 step 1 and 2b; no alert from the card
        # (OpenSSL answers a wrong length with decrypt_error at once: not held to it).
        premaster_case(f"{label}, the ciphertext n", suite, cipher,
                       lambda public, k: (public.public_numbers().n.to_bytes(k, "big"), b"\x03\x02" + bytes(46)), openssl_too=False)
        premaster_case(f"{label}, a ciphertext one octet short", suite, cipher,
                       lambda public, k: (raw_rsa(public, block_of(k, b"\x03\x02" + bytes(46)))[1:], b"\x03\x02" + bytes(46)),
                       openssl_too=False)


def main() -> int:
    work = pathlib.Path(tempfile.mkdtemp(prefix="urdos-tls11-"))
    probe = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        probe.minimum_version = ssl.TLSVersion.TLSv1_1
        probe.maximum_version = ssl.TLSVersion.TLSv1_1
        probe.set_ciphers("PSK-AES128-CBC-SHA:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        print("this OpenSSL has no TLS 1.1: skipped")
        return 77
    card = Card(sys.argv[1])
    # The RSA credential: a self-signed certificate ("The UICC may present a self-signed certificate", clause 6.2.2).
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "uicc.example.test")])
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=365)).sign(key, hashes.SHA256()))
    n = key.private_numbers()

    half = (n.public_numbers.n.bit_length() + 15) // 16

    def h(v: int) -> str:
        return v.to_bytes(half, "big").hex()

    # The CRT key of the card's one RSA (urdos/crypto.h): p, q, q^-1 mod p, d mod (p - 1), d mod (q - 1), half the modulus each.
    check(card.line(" ".join(["rsa", cert.public_bytes(serialization.Encoding.DER).hex(), h(n.p), h(n.q), h(n.iqmp), h(n.dmp1),
                              h(n.dmq1)])) == "ok", "the card's RSA credential")
    check(card.line(f"psk {KS_LOCAL_REF.hex()} {STRONG.hex()} 0") == "ok", "the strong key, its identity Ks_Local_Ref")
    check(card.line(f"psk {WEAK_ID.hex()} {WEAK.hex()} 1") == "ok", "a weak key")
    for suite in ("PSK", "RSA", "RSA_PSK", "DHE_PSK"):
        keylog = work / f"{suite}.keys"
        identity = WEAK_ID if suite == "DHE_PSK" else KS_LOCAL_REF
        secret = WEAK if suite == "DHE_PSK" else STRONG
        session, used = server_run(card, suite, keylog, identity, secret)
        if suite == "PSK" and session is not None:
            server_run(card, "PSK", keylog, identity, secret, session=session, resume=True, reuse=used)
    # "TLS_RSA_PSK_WITH_AES_128_CBC_SHA or TLS_DHE_PSK_WITH_AES_128_CBC_SHA shall be used when WeakKey=1": a weak key on
    # TLS_PSK is refused (insufficient_security, 71), an identity the card does not know with unknown_psk_identity (115).
    for identity, secret, alert, what in ((WEAK_ID, WEAK, "71", "a weak key on TLS_PSK"), (b"nobody.example.test", STRONG, "115", "an unknown identity")):
        card.line("server f")
        c = context(False, "PSK-AES128-CBC-SHA", work / "refused.keys")
        c.set_psk_client_callback(lambda hint, i=identity, s=secret: (i.decode(), s))
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        obj = c.wrap_bio(incoming, outgoing, server_side=False)
        ok, why = pump(card, obj, incoming, outgoing)
        check(not ok and card.line("state").split()[4] == alert, f"refused: {what} (alert {alert}; {why})")
    # The card as client (clause 6.2.0: "Both the terminal or the UICC shall be able to initiate a TLS secure channel").
    group = dh.DHParameterNumbers(int.from_bytes(bytes.fromhex(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
        "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
        "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"), "big"), 2)
    dh_file = work / "dh.pem"
    dh_file.write_bytes(group.parameters().parameter_bytes(serialization.Encoding.PEM, serialization.ParameterFormat.PKCS3))
    for suite in ("PSK", "DHE_PSK"):
        client_run(card, suite, work / f"client-{suite}.keys", dh_file)
    own_client(card, work, key, cert)
    assert card.p.stdin is not None
    card.p.stdin.close()
    card.p.wait(timeout=30)
    print(f"TLS 1.1 against {ssl.OPENSSL_VERSION}: {len(passed)} checks, {len(failures)} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
