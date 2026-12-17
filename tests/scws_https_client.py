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

"""UrdOS tests: the SCWS's local server (OMA SCWS V1.2.1 clause 8.1: HTTP on 3516, HTTP over TLS on 4116) for
clients that are not ours: Python's http.client over Python's ssl (OpenSSL), through tests/scws_https_probe.c, the
tests' card behind a terminal in UICC Server Mode that binds each listening channel to a TCP socket of the loopback.

The device certificate is made here with cryptography to the WAP profile as the card holds it (CertProf V1.1 clause
5.4: a serial of at most 20 octets, issuer and subject, rsaEncryption, keyUsage with keyEncipherment, extKeyUsage
with id-kp-serverAuth; signed sha256WithRSAEncryption) and checked by the client (CERT_REQUIRED against it).

Cases: a GET at TLS 1.0, 1.1 and 1.2 for the largest page the test store takes (its body streamed from
the store in records of 256 octets), the response parsed by http.client; session resumption (clause
12.1.4) at TLS 1.2 and 1.0 (session_reused); a page under a protection set of https (clause 14.1.6.2):
200 over HTTPS, 301 to port 4116 over HTTP; an HTTP request and an HTTPS one at once (clause 8.1: both
channels open), both answered; clients that go early (after the handshake with close_notify,
mid-ClientHello, at once), the server answering the next; the local PSK suites (clause 12.1: "MAY
implement ... [PSK-TLS]") at TLS 1.2 and 1.0. Exits 77 (skipped) when cryptography is missing or
OpenSSL cannot speak TLS 1.0. The TLS 1.0 and 1.1 cases run only with URDOS_SCWS_TLS_LEGACY=1 (meson
-Dscws_tls_legacy=true); by default those versions are checked to be refused.
"""
from __future__ import annotations

import datetime
import http.client
import pathlib
import socket
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import warnings

warnings.simplefilter("ignore", DeprecationWarning)
try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
except ImportError:  # pragma: no cover
    print("cryptography is not installed: skipped")
    sys.exit(77)
if not hasattr(ssl.SSLContext, "set_psk_client_callback"):
    print("Python before 3.13 has no pre-shared keys in its ssl module: skipped")
    sys.exit(77)

failures: list[str] = []
passed: list[str] = []
IDENTITY = "local1"
KEY = bytes(range(0x30, 0x50))
VERSIONS = {"1.0": ssl.TLSVersion.TLSv1, "1.1": ssl.TLSVersion.TLSv1_1, "1.2": ssl.TLSVersion.TLSv1_2}
# TLS 1.0 and 1.1 only in a build with meson's scws_tls_legacy (meson passes it here); in
# the default build the card takes TLS 1.2 alone and a client of 1.0 or 1.1 is refused.
LEGACY = os.environ.get("URDOS_SCWS_TLS_LEGACY") == "1"
OLD = "1.1" if LEGACY else "1.2"
OLDEST = "1.0" if LEGACY else "1.2"


def check(ok: bool, what: str) -> None:
    (passed if ok else failures).append(what)
    if not ok:
        print("FAILED:", what, flush=True)


def page(n: int) -> bytes:
    return bytes(ord("a") + i % 26 for i in range(n))


class Probe:
    def __init__(self, exe: str, cred: str) -> None:
        self.p = subprocess.Popen([exe, cred, IDENTITY, KEY.hex()], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        line = self.p.stdout.readline().split()
        if len(line) != 4 or line[0] != "ports":
            raise RuntimeError(f"probe did not listen: {line}")
        self.http, self.https, self.page_len = int(line[1]), int(line[2]), int(line[3])

    def stats(self) -> dict[str, int]:
        self.p.stdin.write("stats\n")
        self.p.stdin.flush()
        out = {}
        for kv in self.p.stdout.readline().split():
            k, _, v = kv.partition("=")
            out[k] = int(v)
        return out

    def end(self) -> int:
        try:
            self.p.stdin.write("quit\n")
            self.p.stdin.flush()
            print(self.p.stdout.readline().strip())
        except BrokenPipeError:
            pass
        return self.p.wait(timeout=30)


def client_context(version: str, ciphers: str, ca: bytes | None) -> ssl.SSLContext:
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname = False
    if ca is None:
        c.verify_mode = ssl.CERT_NONE
    else:
        c.verify_mode = ssl.CERT_REQUIRED
        c.load_verify_locations(cadata=ca)
    c.minimum_version = VERSIONS[version]
    c.maximum_version = VERSIONS[version]
    c.set_ciphers(ciphers + ":@SECLEVEL=0")
    c.options |= ssl.OP_NO_TICKET
    return c


def https_get(port: int, ctx: ssl.SSLContext, path: str, session=None) -> tuple[int, bytes, bool, object, str]:
    raw = socket.create_connection(("127.0.0.1", port), timeout=60)
    s = ctx.wrap_socket(raw, session=session)
    sess = s.session
    reused = s.session_reused
    cipher = s.cipher()[0]
    s.sendall(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode())
    r = http.client.HTTPResponse(s)
    r.begin()
    body = r.read()
    # The card's close_notify after the response (clause 9.5.2: no persistent connection); read so that it counts.
    try:
        tail = s.recv(16)
        check(tail == b"", f"nothing after the response on {path} ({cipher})")
    except (ssl.SSLError, OSError):
        pass
    s.close()
    return r.status, body, reused, sess, cipher


def http_get(port: int, path: str) -> tuple[int, bytes, str]:
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    c.request("GET", path)
    r = c.getresponse()
    body = r.read()
    loc = r.getheader("Location") or ""
    c.close()
    return r.status, body, loc


def make_credential(work: pathlib.Path) -> tuple[pathlib.Path, bytes]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "scws.example.test")])
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(0x1234567890ABCDEF).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=True,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
                                         encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(key, hashes.SHA256()))
    der = cert.public_bytes(serialization.Encoding.DER)
    n = key.private_numbers()

    def h(v: int) -> str:
        return v.to_bytes(128, "big").hex()

    f = work / "credential.txt"
    f.write_text(" ".join([der.hex(), h(n.p), h(n.q), h(n.iqmp), h(n.dmp1), h(n.dmq1)]) + "\n")
    return f, der


def main() -> int:
    exe = sys.argv[1]
    probe_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        probe_ssl.minimum_version = ssl.TLSVersion.TLSv1
    except (ValueError, ssl.SSLError):
        print("this OpenSSL has no TLS 1.0: skipped")
        return 77
    with tempfile.TemporaryDirectory() as d:
        work = pathlib.Path(d)
        cred, der = make_credential(work)
        check(len(der) <= 1094, f"the certificate fits URDOS_SCWS_CERT_MAX ({len(der)} octets)")
        pr = Probe(exe, str(cred))
        try:
            run_cases(pr, der)
        finally:
            rc = pr.end()
        check(rc == 0, f"the probe ended with 0 ({rc})")
    print(f"SCWS local HTTPS against {ssl.OPENSSL_VERSION} (a page of {pr.page_len} octets): {len(passed) + len(failures)} checks, "
          f"{len(failures)} failed")
    return 1 if failures else 0


def run_cases(pr: Probe, der: bytes) -> None:
    big = page(pr.page_len)
    check(pr.page_len >= 600, f"a page of {pr.page_len} octets in the card's store")
    st = pr.stats()
    check(st["verdict"] == 0, f"the certificate held to the profile and the key (verdict {st['verdict']})")
    # A GET at each version, the server's certificate checked by the client.
    rsa_ciphers = {"1.0": "AES128-SHA", "1.1": "AES128-SHA", "1.2": "AES128-SHA256:AES128-SHA"}
    for v in (("1.0", "1.1") if not LEGACY else ()):
        try:
            got = https_get(pr.https, client_context(v, rsa_ciphers[v], der), "/index.html")
            check(False, f"a client of TLS {v} refused (answered {got[0]})")
        except ssl.SSLError as e:
            check("PROTOCOL_VERSION" in str(e).upper() or "VERSION" in str(e).upper(), f"a client of TLS {v} refused: {e}")
        except OSError as e:
            check(False, f"a client of TLS {v} refused by an alert, not a closed socket: {e}")
    for v in (("1.0", "1.1", "1.2") if LEGACY else ("1.2",)):
        status, body, _, _, cipher = https_get(pr.https, client_context(v, rsa_ciphers[v], der), "/index.html")
        check(status == 200 and body == big, f"GET /index.html over HTTPS {v} ({cipher}): {status}, {len(body)} octets")
        if v == "1.2":
            check(cipher == "AES128-SHA256", f"TLS 1.2 chooses TLS_RSA_WITH_AES_128_CBC_SHA256 ({cipher})")
    # Session resumption at 1.2 and 1.0.
    for v in (("1.2", "1.0") if LEGACY else ("1.2",)):
        ctx = client_context(v, rsa_ciphers[v], der)
        before = pr.stats()["resumed"]
        status, _, reused, sess, _ = https_get(pr.https, ctx, "/bank/a.html")
        check(status == 200 and not reused, f"a full handshake at {v}")
        status, body, reused, _, _ = https_get(pr.https, ctx, "/bank/a.html", session=sess)
        check(status == 200 and reused and body == page(100), f"the session resumed at {v} ({status}, reused {reused})")
        check(pr.stats()["resumed"] == before + 1, f"the card counts the resumed connection at {v}")
    # The protection set of https: 301 to port 4116 over HTTP.
    status, _, loc = http_get(pr.http, "/bank/a.html")
    check(status == 301 and loc.startswith("https://127.0.0.1:4116/bank/a.html"), f"GET /bank/a.html over HTTP: {status} {loc}")
    status, body, _ = http_get(pr.http, "/index.html")
    check(status == 200 and body == big, f"GET /index.html over HTTP: {status}")
    # HTTP and HTTPS at once: the HTTP request half sent, an HTTPS GET started, the HTTP request finished.
    plain = socket.create_connection(("127.0.0.1", pr.http), timeout=60)
    plain.sendall(b"GET /index.html HTTP/1.1\r\nHost: x\r\n")
    time.sleep(0.3)
    result: dict[str, object] = {}

    def secured() -> None:
        try:
            result["https"] = https_get(pr.https, client_context("1.2", rsa_ciphers["1.2"], der), "/index.html")
        except (ssl.SSLError, OSError) as e:
            result["https"] = e

    https_before = pr.stats()["https"]
    t = threading.Thread(target=secured)
    t.start()
    time.sleep(0.5)
    st = pr.stats()
    check(st["busy"] == 1 and st["https"] == https_before, f"the HTTPS request waits while the HTTP one has the buffers ({st})")
    plain.sendall(b"\r\n")
    r = http.client.HTTPResponse(plain)
    r.begin()
    body = r.read()
    plain.close()
    check(r.status == 200 and body == big, f"the HTTP request beside an HTTPS one: {r.status}")
    t.join(timeout=120)
    got = result.get("https")
    check(isinstance(got, tuple) and got[0] == 200 and got[1] == big, f"the HTTPS request beside an HTTP one: {got if not isinstance(got, tuple) else got[0]}")
    # Clients that go early; each time the next client is answered.
    s = client_context("1.2", rsa_ciphers["1.2"], der).wrap_socket(socket.create_connection(("127.0.0.1", pr.https), timeout=60))
    try:
        s.unwrap().close()
    except (ssl.SSLError, OSError):
        s.close()
    status, _, _, _, _ = https_get(pr.https, client_context("1.2", rsa_ciphers["1.2"], der), "/bank/a.html")
    check(status == 200, f"answered after a client that closed after its handshake: {status}")
    raw = socket.create_connection(("127.0.0.1", pr.https), timeout=60)
    raw.sendall(bytes.fromhex("160301002D0100002903010000"))
    time.sleep(0.3)
    raw.close()
    status, _, _, _, _ = https_get(pr.https, client_context(OLD, rsa_ciphers[OLD], der), "/bank/a.html")
    check(status == 200, f"answered after a client that went in its ClientHello: {status}")
    socket.create_connection(("127.0.0.1", pr.https), timeout=60).close()
    time.sleep(0.3)
    status, _, _, _, _ = https_get(pr.https, client_context(OLDEST, rsa_ciphers[OLDEST], der), "/bank/a.html")
    check(status == 200, f"answered after a client that went at once: {status}")
    # The local PSK suites, no certificate asked for.
    for v, ciphers in (("1.2", "PSK-AES128-CBC-SHA256:PSK-AES128-CBC-SHA"),) + ((("1.0", "PSK-AES128-CBC-SHA"),) if LEGACY else ()):
        ctx = client_context(v, ciphers, None)
        ctx.set_psk_client_callback(lambda hint: (IDENTITY, KEY))
        status, body, _, _, cipher = https_get(pr.https, ctx, "/index.html")
        check(status == 200 and body == big and cipher.startswith("PSK"), f"GET over the PSK suites at {v} ({cipher}): {status}")
    st = pr.stats()
    check(st["busy"] == 0 and st["checks_failed"] == 0, f"the card's buffers free at the end ({st})")


if __name__ == "__main__":
    sys.exit(main())
