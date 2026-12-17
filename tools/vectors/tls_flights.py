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

# UrdOS tools: the IPAe's TLS client (core/src/tls_client.c) against TLS servers on the loopback, and the flights the unit
# tests replay (tests/vectors/tls_flights.inc).
#
#   tls_flights.py write <urdos-tls-probe> <out.inc>    run every scenario, write the flights
#   tls_flights.py check <urdos-tls-probe> <in.inc>     run them again: the flights have to be the ones in the file
#   tls_flights.py live  <urdos-tls-probe>              the client against OpenSSL's s_server and Python's ssl, and
#                                                       OpenSSL's s_client and Python's ssl against the scripted server
#
# The scripted server is a TLS 1.2 server of this file's own (RFC 5246 clauses 6 and 7, RFC 5289, RFC 8422, RFC 6066
# clauses 3 and 4, RFC 7627, RFC 5746), on Python's cryptography: the key exchange, the signatures, the PRF, AES-GCM. It
# is deterministic (fixed randoms and keys, deterministic ECDSA, RFC 6979), so that a scenario is the same octets at
# every run, and it can be told to break each rule the client has to notice. OpenSSL's s_client and Python's ssl connect
# to it in "live", so that the flights the tests replay are flights other clients take. The certificates are made here,
# deterministically, under names of example.test; they protect nothing.
#
# Run with a Python that has cryptography (the pyscard venv): PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm.
import datetime
import hashlib
import hmac
import json
import os
import pathlib
import shutil
import socket
import ssl
import struct
import subprocess
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)
import tempfile
import threading

SKIP = 77


def find_python():
    """Deterministic ECDSA from cryptography (44 and later), or this script again under a Python that has it, or 77."""
    try:
        import inspect

        from cryptography import x509 as probe_x509
        if "ecdsa_deterministic" in inspect.signature(probe_x509.CertificateBuilder.sign).parameters:
            return
    except Exception:
        pass
    other = os.environ.get("URDOS_PYSIM_PYTHON") or "/nonexistent/URDOS_PYSIM_PYTHON"
    if os.environ.get("URDOS_TLS_FLIGHTS_NESTED") or not os.access(other, os.X_OK):
        print("skipped: no Python with cryptography 44 or later (URDOS_PYSIM_PYTHON)")
        sys.exit(SKIP)
    environment = dict(os.environ, URDOS_TLS_FLIGHTS_NESTED="1", PCSCLITE_CSOCK_NAME="/nonexistent/pcscd.comm")
    sys.exit(subprocess.run([other, "-I", str(pathlib.Path(__file__).resolve()), *sys.argv[1:]], env=environment).returncode)


if __name__ == "__main__":
    find_python()
    # The live checks are in the file beside this one; -I leaves the script's own directory off the path.
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

HOST = "eim.example.test"
REQUEST = "POST /gsma/rsp2/asn1 HTTP/1.1\\nHost: eim.example.test\\n\\n"

# RFC 5246 clause 6.2.1 and 7.4, RFC 8422 clause 5.1.1, RFC 7027, RFC 5289 clause 3, RFC 6066, RFC 7627, RFC 5746.
REC_CCS, REC_ALERT, REC_HS, REC_APP = 20, 21, 22, 23
HS_HELLO_REQUEST, HS_CLIENT_HELLO, HS_SERVER_HELLO = 0, 1, 2
HS_CERTIFICATE, HS_SKE, HS_CERT_REQUEST, HS_SHD, HS_CKE, HS_FINISHED = 11, 12, 13, 14, 16, 20
EXT_SNI, EXT_MFL, EXT_GROUPS, EXT_POINTS, EXT_SIGALGS, EXT_EMS, EXT_TICKET, EXT_RENEGO = 0, 1, 10, 11, 13, 23, 35, 0xFF01
SUITE_128, SUITE_256 = 0xC02B, 0xC02C
GROUP_P256, GROUP_BP256 = 23, 26
CURVES = {GROUP_P256: ec.SECP256R1(), GROUP_BP256: ec.BrainpoolP256R1(), 24: ec.SECP384R1()}

PROBE_ENV = dict(os.environ, PCSCLITE_CSOCK_NAME="/nonexistent/pcscd.comm")


def scalar(label, curve):
    order = {"secp256r1": 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
             "brainpoolP256r1": 0xA9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7,
             "secp384r1": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973}
    n = order[curve.name]
    return ec.derive_private_key(int.from_bytes(hashlib.sha512(label.encode()).digest(), "big") % (n - 1) + 1, curve)


def pki_unavailable() -> str:
    """Why make_pki cannot run in this Python ('' when it can): it signs deterministically, which Python's cryptography
    offers from the version whose CertificateBuilder.sign takes ecdsa_deterministic."""
    import inspect
    if "ecdsa_deterministic" not in inspect.signature(x509.CertificateBuilder.sign).parameters:
        return f"Python's cryptography {__import__('cryptography').__version__} signs certificates without ecdsa_deterministic"
    return ""


def make_pki():
    """Deterministic test certificates: a root, an intermediate and a leaf on P-256, a root and a leaf on brainpoolP256r1."""
    start, end = datetime.datetime(2026, 1, 1), datetime.datetime(2036, 1, 1)

    def name(cn):
        return x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "XX"), x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    def cert(subject, key, issuer, issuer_key, serial, ca, leaf_host=None, strange=False):
        b = (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer)).public_key(key.public_key())
             .serial_number(serial).not_valid_before(start).not_valid_after(end))
        if ca:
            b = b.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            b = b.add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        else:
            b = b.add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
            b = b.add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(leaf_host)]), critical=False)
        if strange:
            # A critical extension under an OID of the ITU-T X.667 UUID arc, which nobody processes (RFC 5280 clause 4.2).
            b = b.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("2.25.1"), b"\x05\x00"), critical=True)
        b = b.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        return b.sign(issuer_key, hashes.SHA256(), ecdsa_deterministic=True)

    pki = {}
    for curve, tag in ((ec.SECP256R1(), "p256"), (ec.BrainpoolP256R1(), "bp256")):
        root_key = scalar("root " + tag, curve)
        root = cert("Test eIM TLS Root " + tag, root_key, "Test eIM TLS Root " + tag, root_key, 1, True)
        sub_key = scalar("sub " + tag, curve)
        sub = cert("Test eIM TLS Sub " + tag, sub_key, "Test eIM TLS Root " + tag, root_key, 2, True)
        leaf_key = scalar("leaf " + tag, curve)
        leaf = cert(HOST, leaf_key, "Test eIM TLS Sub " + tag, sub_key, 3, False, HOST)
        strange = cert(HOST, leaf_key, "Test eIM TLS Sub " + tag, sub_key, 4, False, HOST, strange=True)
        pki[tag] = {"root": root, "sub": sub, "leaf": leaf, "leaf_key": leaf_key, "root_key": root_key, "strange": strange}
    return pki


def p_hash(digest, secret, seed, length):
    out, a = b"", seed
    while len(out) < length:
        a = hmac.new(secret, a, digest).digest()
        out += hmac.new(secret, a + seed, digest).digest()
    return out[:length]


def prf(digest, secret, label, seed, length):
    """RFC 5246 clause 5: PRF(secret, label, seed) = P_<hash>(secret, label + seed)."""
    return p_hash(digest, secret, label + seed, length)


def u16(v):
    return struct.pack(">H", v)


def u24(v):
    return struct.pack(">I", v)[1:]


def handshake(kind, body):
    return bytes([kind]) + u24(len(body)) + body


def record(kind, body, version=0x0303):
    return bytes([kind]) + u16(version) + u16(len(body)) + body


class Peer:
    """One connection of the scripted server. `mode` holds the switches of a scenario."""

    def __init__(self, conn, pki, mode):
        self.conn, self.pki, self.mode = conn, pki, mode
        self.report = {"received_alerts": [], "app": b"", "events": []}
        self.inbuf = b""
        self.transcript = b""
        self.read_key = self.write_key = None
        self.read_seq = self.write_seq = 0

    # ---- record layer ----
    def recv_record(self):
        while len(self.inbuf) < 5:
            chunk = self.conn.recv(65536)
            if not chunk:
                return None
            self.inbuf += chunk
        length = struct.unpack(">H", self.inbuf[3:5])[0]
        while len(self.inbuf) < 5 + length:
            chunk = self.conn.recv(65536)
            if not chunk:
                return None
            self.inbuf += chunk
        kind, body = self.inbuf[0], self.inbuf[5:5 + length]
        self.inbuf = self.inbuf[5 + length:]
        if self.read_key is not None and kind != REC_CCS:
            body = self.open_record(kind, body)
        if kind == REC_ALERT:
            self.report["received_alerts"].append([body[0], body[1]] if len(body) == 2 else ["?", body.hex()])
        return kind, body

    def seal(self, kind, plain):
        key, salt = self.write_key
        explicit = struct.pack(">Q", self.write_seq)
        aad = explicit + bytes([kind]) + u16(0x0303) + u16(len(plain))
        sealed = explicit + AESGCM(key).encrypt(salt + explicit, plain, aad)
        self.write_seq += 1
        return sealed

    def open_record(self, kind, body):
        key, salt = self.read_key
        explicit, ciphered = body[:8], body[8:]
        aad = struct.pack(">Q", self.read_seq) + bytes([kind]) + u16(0x0303) + u16(len(ciphered) - 16)
        self.read_seq += 1
        return AESGCM(key).decrypt(salt + explicit, ciphered, aad)

    def send(self, data):
        self.conn.sendall(data)

    def send_protected(self, kind, plain, size=None):
        out = b""
        step = min(size or 1024, getattr(self, "fragment", 16384))
        if self.mode.get("mfl_ignored"):
            step = size or 16384
        for i in range(0, max(len(plain), 1), step):
            out += record(kind, self.seal(kind, plain[i:i + step]))
        self.send(out)

    # ---- the handshake ----
    def run(self):
        m = self.mode
        got = self.recv_record()
        if got is None or got[0] != REC_HS or got[1][0] != HS_CLIENT_HELLO:
            self.report["events"].append("no ClientHello")
            return self.report
        hello = got[1]
        self.transcript += hello
        self.parse_client_hello(hello[4:])
        if "first" in m:
            # A record before anything else: an alert (fatal or warning), or octets of a scenario.
            self.send(bytes.fromhex(m["first"]))
            if m.get("first_only"):
                self.drain()
                return self.report
        tag = "bp256" if m.get("curve") == "bp256" else "p256"
        pki = self.pki[tag]
        group = GROUP_BP256 if tag == "bp256" else GROUP_P256
        if group not in self.offered_groups and m.get("ske_group") is None:
            # RFC 8422 clause 5.1: no curve both sides have, no ECC suite: handshake_failure.
            self.send(record(REC_ALERT, b"\x02\x28"))
            self.report["events"].append("group %d not offered" % group)
            return self.report
        if m.get("ske_group") is not None:
            group = m["ske_group"]
        suite = m.get("suite", SUITE_128)
        self.digest = hashlib.sha384 if suite == SUITE_256 else hashlib.sha256
        self.key_len = 32 if suite == SUITE_256 else 16
        self.server_random = hashlib.sha256(("server random " + json.dumps(m, sort_keys=True)).encode()).digest()
        if m.get("downgrade"):
            # RFC 8446 clause 4.1.3: a TLS 1.3 server that answers 1.2 ends its random with "DOWNGRD"
            # 01; a client that offered 1.3 aborts with illegal_parameter (tests/test_tls13_live.py).
            self.server_random = self.server_random[:24] + b"DOWNGRD\x01"
        ems = self.offered_ems and not m.get("no_ems")
        self.report["ems"] = ems
        self.report["mfl"] = self.offered_mfl if not m.get("no_mfl") else None
        # RFC 6066 clause 4: once agreed, no record longer than the length (2^(8 + code)); a scenario may break it.
        self.fragment = 1 << (8 + self.offered_mfl) if self.report["mfl"] and not m.get("mfl_ignored") else 16384
        # ServerHello (RFC 5246 clause 7.4.1.3).
        ext = b""
        if self.offered_renego and not m.get("no_renego"):
            # RFC 5746 clause 3.4: an empty renegotiated_connection; a scenario may send one that is not.
            ext += u16(EXT_RENEGO) + (u16(2) + b"\x01\x00" if m.get("renego_bad") else u16(1) + b"\x00")
        if self.offered_mfl is not None and not m.get("no_mfl"):
            ext += u16(EXT_MFL) + u16(1) + bytes([m.get("mfl_answer", self.offered_mfl)])
        if ems:
            ext += u16(EXT_EMS) + u16(0)
        ext += u16(EXT_POINTS) + u16(2) + b"\x01\x00"
        if m.get("ext_unoffered"):
            ext += u16(EXT_TICKET) + u16(0)
        body = (u16(m.get("hello_version", 0x0303)) + self.server_random + b"\x00" + u16(suite)
                + bytes([m.get("compression", 0)]) + u16(len(ext)) + ext)
        if m.get("truncate_hello"):
            body = body[:m["truncate_hello"]]
        server_hello = handshake(HS_SERVER_HELLO, body)
        chain = [pki["strange"] if m.get("strange_leaf") else pki["leaf"]]
        if m.get("chain"):
            chain += [pki["sub"], pki["root"]]
        ders = [c.public_bytes(serialization.Encoding.DER) for c in chain]
        if m.get("cert_garbage"):
            ders = [b"\x30\x03\x02\x01\x05"]
        cert_list = b"".join(u24(len(d)) + d for d in ders)
        if m.get("cert_empty"):
            cert_list = b""
        certificate = handshake(HS_CERTIFICATE, u24(len(cert_list)) + cert_list)
        # ServerKeyExchange (RFC 8422 clause 5.4): named curve, the point, the signature over both randoms and them.
        self.ecdhe = scalar("server ecdhe " + json.dumps(m, sort_keys=True), CURVES[group])
        point = self.ecdhe.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        params = b"\x03" + u16(group) + bytes([len(point)]) + point
        ske_hash = hashes.SHA384() if m.get("ske_sha384") else hashes.SHA256()
        signature = pki["leaf_key"].sign(self.client_random + self.server_random + params,
                                          ec.ECDSA(ske_hash, deterministic_signing=True))
        if m.get("ske_bad_signature"):
            signature = signature[:-1] + bytes([signature[-1] ^ 0x01])
        # SignatureAndHashAlgorithm (RFC 5246 clause 7.4.1.4.1): sha256 (4) or sha384 (5) with ecdsa (3).
        ske = handshake(HS_SKE, params + (b"\x05\x03" if m.get("ske_sha384") else b"\x04\x03") + u16(len(signature)) + signature)
        shd = handshake(HS_SHD, b"")
        messages = [server_hello, certificate, ske, shd]
        if m.get("no_certificate"):
            messages = [server_hello, ske, shd]
        if m.get("shd_early"):
            messages = [server_hello, shd]
        if m.get("cert_request"):
            # A CertificateRequest (clause 7.4.4): ecdsa_sign, ecdsa with sha256, no authorities.
            messages.insert(3, handshake(HS_CERT_REQUEST, b"\x01\x40" + u16(2) + b"\x04\x03" + u16(0)))
        flight = b"".join(messages)
        for msg in messages:
            self.transcript += msg
        if m.get("stop_after"):
            flight = b"".join(messages[:m["stop_after"]])
        frag = m.get("fragment")
        out = b""
        if frag:
            for i in range(0, len(flight), frag):
                out += record(REC_HS, flight[i:i + frag], m.get("record_version", 0x0303))
        elif m.get("record_type") is not None:
            out = record(m["record_type"], flight)
        elif m.get("record_length") is not None:
            out = bytes([REC_HS]) + u16(0x0303) + u16(m["record_length"]) + flight
        else:
            sent = messages[:m["stop_after"]] if m.get("stop_after") else messages
            out = b""
            for msg in sent:
                for i in range(0, len(msg), self.fragment):
                    out += record(REC_HS, msg[i:i + self.fragment], m.get("record_version", 0x0303))
        if m.get("close_in_handshake"):
            out = out[:len(record(REC_HS, server_hello))] + record(REC_ALERT, b"\x01\x00")
        self.send(out)
        if m.get("stop_after") or m.get("close_in_handshake") or m.get("no_certificate") or m.get("shd_early"):
            self.drain()
            return self.report
        # The client's flight: ClientKeyExchange, ChangeCipherSpec, Finished (or an alert).
        got = self.recv_record()
        if got is None:
            return self.report
        if got[0] == REC_HS and m.get("cert_request") and got[1][0] == HS_CERTIFICATE:
            self.transcript += got[1]
            self.report["events"].append("empty Certificate")
            got = self.recv_record()
        if got is None or got[0] != REC_HS or got[1][0] != HS_CKE:
            self.drain()
            return self.report
        cke = got[1]
        self.transcript += cke
        client_point = ec.EllipticCurvePublicKey.from_encoded_point(CURVES[group], cke[5:5 + cke[4]])
        pms = self.ecdhe.exchange(ec.ECDH(), client_point)
        if ems:
            master = prf(self.digest, pms, b"extended master secret", self.digest(self.transcript).digest(), 48)
        else:
            master = prf(self.digest, pms, b"master secret", self.client_random + self.server_random, 48)
        block = prf(self.digest, master, b"key expansion", self.server_random + self.client_random, 2 * self.key_len + 8)
        k = self.key_len
        client_key, server_key = block[:k], block[k:2 * k]
        client_salt, server_salt = block[2 * k:2 * k + 4], block[2 * k + 4:2 * k + 8]
        got = self.recv_record()
        if got is None or got[0] != REC_CCS:
            self.drain()
            return self.report
        self.read_key = (client_key, client_salt)
        got = self.recv_record()
        expected = prf(self.digest, master, b"client finished", self.digest(self.transcript).digest(), 12)
        if got is None or got[0] != REC_HS or got[1] != handshake(HS_FINISHED, expected):
            self.report["events"].append("client Finished wrong")
            return self.report
        self.transcript += got[1]
        self.report["events"].append("client Finished verified")
        verify = prf(self.digest, master, b"server finished", self.digest(self.transcript).digest(), 12)
        if m.get("bad_verify_data"):
            verify = bytes([verify[0] ^ 0x01]) + verify[1:]
        self.write_key = (server_key, server_salt)
        finished = record(REC_HS, self.seal(REC_HS, handshake(HS_FINISHED, verify)))
        if m.get("bad_finished_mac"):
            finished = finished[:-1] + bytes([finished[-1] ^ 0x01])
        self.send(record(REC_CCS, b"\x01") + finished)
        if m.get("bad_verify_data") or m.get("bad_finished_mac"):
            self.drain()
            return self.report
        if m.get("alert_after_finished") is not None:
            self.send_protected(REC_ALERT, bytes([2, m["alert_after_finished"]]))
            self.drain()
            return self.report
        # The application data: the client's request, the answer, a close.
        got = self.recv_record()
        if got is None or got[0] != REC_APP:
            self.drain()
            return self.report
        self.report["app"] = got[1]
        if m.get("hello_request"):
            self.send_protected(REC_HS, handshake(HS_HELLO_REQUEST, b""))
        answer_len = m.get("answer", 300)
        answer = (b"HTTP/1.1 200 OK\r\nContent-Type: application/x-gsma-rsp-asn1\r\nContent-Length: %d\r\n\r\n" % answer_len
                  + bytes((i * 7 + 3) & 0xFF for i in range(answer_len)))
        if m.get("oversized"):
            self.send(record(REC_APP, self.seal(REC_APP, answer + bytes(m["oversized"]))))
            self.drain()
            return self.report
        self.send_protected(REC_APP, answer, m.get("answer_record"))
        if not m.get("no_close"):
            self.send_protected(REC_ALERT, b"\x01\x00")
        self.drain()
        return self.report

    def drain(self):
        """What the client sends after the scenario's last flight, until it closes (alerts are kept in the report)."""
        self.conn.settimeout(2.0)
        try:
            while self.recv_record() is not None:
                pass
        except (OSError, ValueError, Exception) as e:  # an alert under keys the scenario broke is kept as it is
            self.report["events"].append("drain: " + type(e).__name__)

    def parse_client_hello(self, body):
        self.client_random = body[2:34]
        at = 34
        sid = body[at]
        at += 1 + sid
        n = struct.unpack(">H", body[at:at + 2])[0]
        suites = [struct.unpack(">H", body[at + 2 + i:at + 4 + i])[0] for i in range(0, n, 2)]
        at += 2 + n
        at += 1 + body[at]
        exts = {}
        if at < len(body):
            end = at + 2 + struct.unpack(">H", body[at:at + 2])[0]
            at += 2
            while at < end:
                kind, length = struct.unpack(">HH", body[at:at + 4])
                exts[kind] = body[at + 4:at + 4 + length]
                at += 4 + length
        self.offered_mfl = exts[EXT_MFL][0] if EXT_MFL in exts else None
        groups = exts.get(EXT_GROUPS, b"\x00\x00")[2:]
        self.offered_groups = [struct.unpack(">H", groups[i:i + 2])[0] for i in range(0, len(groups) - 1, 2)]
        self.offered_ems = EXT_EMS in exts
        self.offered_renego = 0x00FF in suites or EXT_RENEGO in exts
        self.report["offered"] = {
            "version": body[0:2].hex(), "suites": ["%04x" % s for s in suites],
            "extensions": sorted(exts), "sni": exts.get(EXT_SNI, b"")[5:].decode("ascii", "replace"),
            "groups": exts.get(EXT_GROUPS, b"").hex(), "sigalgs": exts.get(EXT_SIGALGS, b"").hex(),
            "mfl": self.offered_mfl, "ems": self.offered_ems, "session_id": sid,
        }


def serve_once(pki, mode, ready, box):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    box["port"] = s.getsockname()[1]
    ready.set()
    s.settimeout(20)
    try:
        conn, _ = s.accept()
    except OSError:
        box["report"] = {"events": ["no connection"]}
        return
    try:
        box["report"] = Peer(conn, pki, mode).run()
    except Exception as e:  # a scenario that breaks the server's own reading is reported, never hidden
        box["report"] = {"events": ["server: %s %s" % (type(e).__name__, e)]}
    finally:
        conn.close()
        s.close()


def run_probe(probe, pki, scenario, workdir):
    mode = scenario["mode"]
    ready, box = threading.Event(), {}
    t = threading.Thread(target=serve_once, args=(pki, mode, ready, box))
    t.start()
    ready.wait()
    log = os.path.join(workdir, scenario["name"] + ".log")
    trust = os.path.join(workdir, "trust.der")
    tag = "bp256" if mode.get("curve") == "bp256" else "p256"
    kind = scenario.get("policy")
    other = "p256" if tag == "bp256" else "bp256"
    if kind == "ca":
        anchor = pki[tag]["root"].public_bytes(serialization.Encoding.DER)
    elif kind == "key":
        anchor = pki[tag]["leaf"].public_key().public_bytes(serialization.Encoding.DER,
                                                           serialization.PublicFormat.SubjectPublicKeyInfo)
    elif kind == "cert" and scenario.get("pin_other"):
        anchor = pki[other]["leaf"].public_bytes(serialization.Encoding.DER)
    else:
        anchor = pki[tag]["leaf"].public_bytes(serialization.Encoding.DER)
    scenario["trust"] = anchor
    with open(trust, "wb") as f:
        f.write(anchor)
    args = [probe, str(box["port"]), HOST, trust, "--seed", str(scenario.get("seed", 1)), "--log", log,
            "--request", REQUEST]
    if scenario.get("refuse") is not None:
        args += ["--refuse", str(scenario["refuse"])]
    if scenario.get("close"):
        args += ["--close"]
    if kind:
        args += ["--policy", kind]
    p = subprocess.run(args, capture_output=True, env=PROBE_ENV, timeout=60)
    t.join(30)
    result = {}
    for line in p.stderr.decode().splitlines():
        if line.startswith("result "):
            result = dict(kv.split("=", 1) for kv in line.split()[1:])
    client, server = b"", b""
    with open(log) as f:
        for line in f:
            side, data = line.split()
            if side == "C":
                client += bytes.fromhex(data)
            else:
                server += bytes.fromhex(data)
    return result, box.get("report", {}), client, server


def alert_record(level, description):
    return record(REC_ALERT, bytes([level, description])).hex()


# RFC 5246 clause 7.2 and RFC 6066 clause 9: the descriptions, and one that is no row.
DESCRIPTIONS = [0, 10, 20, 21, 22, 30, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 60, 70, 71, 80, 86, 90, 100, 109, 110,
                111, 112, 113, 114, 115, 116, 120, 200]


def scenarios():
    s = [
        {"name": "p256_128", "mode": {}},
        {"name": "p256_256_chain", "mode": {"suite": SUITE_256, "chain": True}},
        {"name": "bp256_128", "mode": {"curve": "bp256"}},
        {"name": "bp256_256", "mode": {"curve": "bp256", "suite": SUITE_256, "chain": True}},
        {"name": "legacy_server", "mode": {"no_mfl": True, "no_ems": True, "answer": 3900, "answer_record": 4096}},
        {"name": "mfl_ignored", "mode": {"mfl_ignored": True, "answer": 1500, "answer_record": 2000}},
        {"name": "overflow", "mode": {"no_mfl": True, "oversized": 400, "answer": 3900}},
        {"name": "fragmented", "mode": {"fragment": 61, "chain": True}},
        {"name": "client_close", "mode": {"no_close": True}, "close": True},
        {"name": "hello_request", "mode": {"hello_request": True}},
        {"name": "cert_request", "mode": {"cert_request": True}},
        {"name": "alert_after_finished", "mode": {"alert_after_finished": 80}},
        {"name": "bad_finished_mac", "mode": {"bad_finished_mac": True}},
        {"name": "bad_verify_data", "mode": {"bad_verify_data": True}},
        {"name": "close_in_handshake", "mode": {"close_in_handshake": True}},
        {"name": "hello_version_tls11", "mode": {"hello_version": 0x0302}},
        {"name": "hello_version_tls13", "mode": {"hello_version": 0x0304}},
        {"name": "suite_not_offered", "mode": {"suite": 0xC02F}},
        {"name": "compression", "mode": {"compression": 1}},
        {"name": "extension_not_offered", "mode": {"ext_unoffered": True}},
        {"name": "mfl_differs", "mode": {"mfl_answer": 4}},
        {"name": "hello_truncated", "mode": {"truncate_hello": 30}},
        {"name": "ske_bad_signature", "mode": {"ske_bad_signature": True}},
        {"name": "ske_group_not_offered", "mode": {"ske_group": 24}},
        {"name": "no_certificate", "mode": {"no_certificate": True}},
        {"name": "done_too_early", "mode": {"shd_early": True}},
        {"name": "certificate_garbage", "mode": {"cert_garbage": True}},
        {"name": "certificate_empty", "mode": {"cert_empty": True}},
        {"name": "record_type_unknown", "mode": {"record_type": 25}},
        {"name": "record_version_bad", "mode": {"record_version": 0x0400}},
        {"name": "record_too_long", "mode": {"record_length": 5000, "stop_after": 1}},
        {"name": "no_renegotiation_info", "mode": {"no_renego": True}},
        {"name": "renegotiation_info_not_empty", "mode": {"renego_bad": True}},
        {"name": "ske_sha384", "mode": {"ske_sha384": True}},
    ]
    s += [
        {"name": "policy_ca_p256", "mode": {"chain": True}, "policy": "ca"},
        {"name": "policy_ca_bp256_256", "mode": {"curve": "bp256", "chain": True, "suite": SUITE_256}, "policy": "ca"},
        {"name": "policy_key_p256", "mode": {}, "policy": "key"},
        {"name": "policy_cert_bp256", "mode": {"curve": "bp256"}, "policy": "cert"},
        {"name": "policy_ca_leaf_only", "mode": {}, "policy": "ca"},
        {"name": "policy_cert_other", "mode": {}, "policy": "cert", "pin_other": True},
        {"name": "critical_unknown", "mode": {"strange_leaf": True, "chain": True}, "policy": "ca"},
    ]
    for alert in (42, 43, 45, 48, 80):
        s.append({"name": "refused_%d" % alert, "mode": {}, "refuse": alert})
    for d in DESCRIPTIONS:
        s.append({"name": "fatal_%d" % d, "mode": {"first": alert_record(2, d), "first_only": True}})
    for d in DESCRIPTIONS:
        if d != 0:
            s.append({"name": "warning_%d" % d, "mode": {"first": alert_record(1, d)}})
    s.append({"name": "seed_2", "mode": {}, "seed": 2})
    return s


def c_bytes(data):
    return ", ".join("0x%02x" % b for b in data) if data else "0"


POLICY_KINDS = {None: 0, "key": 1, "cert": 2, "ca": 3}


def write_inc(rows, path):
    lines = [C_HEADER + "/* Generated by tools/vectors/tls_flights.py write: do not edit. The scripted server's flights for the",
             " * client of core/src/tls_client.c, recorded through urdos-tls-probe (tests/tls_probe.c): what the server sent,",
             " * what the client sent, the anchor or pin, and the outcome the probe printed. */",
             'static const char TLS_FLIGHT_REQUEST[] = "%s";' % REQUEST.replace("\\n", "\\r\\n")]
    for i, r in enumerate(rows):
        lines.append("static const uint8_t tls_flight_%d_server[] = { %s };" % (i, c_bytes(r["server"])))
        lines.append("static const uint8_t tls_flight_%d_client[] = { %s };" % (i, c_bytes(r["client"])))
        lines.append("static const uint8_t tls_flight_%d_trust[] = { %s };" % (i, c_bytes(r["trust"])))
    lines.append("static const tls_flight TLS_FLIGHTS[] = {")
    for i, r in enumerate(rows):
        res = r["result"]
        # What the scripted server read of the client's alerts, deciphered where they were protected: the first one.
        alerts = [a for a in r["report"].get("received_alerts", []) if isinstance(a[0], int)]
        first = alerts[0] if alerts else [-1, -1]
        lines.append('    { "%s", %d, %d, %d, %d, %d, %d, %d, %d, %d, %d, %d, %d, tls_flight_%d_server, %du, tls_flight_%d_client, %du, '
                     'tls_flight_%d_trust, %du },' % (
                         r["name"], r.get("seed", 1), r["refuse"] if r.get("refuse") is not None else -1,
                         1 if r.get("close") else 0, POLICY_KINDS[r.get("policy")], int(res["state"]), int(res["reason"]),
                         int(res["alert"]), int(res["app"]), int(res.get("mfl", "0")), first[0], first[1], len(alerts),
                         i, len(r["server"]), i, len(r["client"]), i, len(r["trust"])))
    lines.append("};")
    lines.append("#define TLS_FLIGHT_COUNT %du" % len(rows))
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def record_all(probe):
    pki = make_pki()
    work = tempfile.mkdtemp(prefix="tls-flights-")
    rows = []
    try:
        for sc in scenarios():
            result, report, client, server = run_probe(probe, pki, sc, work)
            row = dict(sc, result=result, report=report, client=client, server=server)
            rows.append(row)
    finally:
        shutil.rmtree(work)
    return pki, rows


def summary(rows):
    for r in rows:
        res = r["result"]
        rep = r["report"]
        print("%-24s state=%s reason=%s alert=%s suite=%s steps=%s paused=%s app=%s | server: alerts=%s ems=%s mfl=%s %s" % (
            r["name"], res.get("state"), res.get("reason"), res.get("alert"), res.get("suite"), res.get("steps"),
            res.get("paused"), res.get("app"), rep.get("received_alerts"), rep.get("ems"), rep.get("mfl"),
            ";".join(rep.get("events", []))))


def main():
    if len(sys.argv) < 3:
        print(__doc__ or "usage: tls_flights.py write|check|live <probe> [inc]")
        return 2
    cmd, probe = sys.argv[1], sys.argv[2]
    if cmd in ("write", "check"):
        pki, rows = record_all(probe)
        summary(rows)
        if cmd == "write":
            write_inc(rows, sys.argv[3])
            return 0
        fd, tmp = tempfile.mkstemp(suffix=".inc")
        os.close(fd)
        write_inc(rows, tmp)
        same = open(tmp).read() == open(sys.argv[3]).read()
        os.unlink(tmp)
        print("flights %s the file" % ("equal" if same else "DIFFER FROM"))
        return 0 if same else 1
    if cmd == "live":
        import tls_live
        return tls_live.main(probe, make_pki(), Peer, serve_once)
    return 2


if __name__ == "__main__":
    sys.exit(main())
