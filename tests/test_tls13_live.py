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

"""TLS 1.3 of the IPAe's TLS client (SGP.32 v1.3 clause 2.6.3.2: TLS 1.3 MAY, with TLS_AES_128_GCM_SHA256 and
TLS_AES_256_GCM_SHA384 SHALL for it) against servers that are not ours: OpenSSL's s_server for each suite, Python's
ssl for the card's certificate policy under 1.3 and for a 1.2-only server; and the scripted server of tools/vectors/
tls_flights.py for the downgrade sentinel of RFC 8446 clause 4.1.3, which no stock server sends on purpose.

  suite 1301 / 1302  s_server -tls1_3 -ciphersuites <one>: the session opens with that suite at 0x0304, the answer read
  s_server unbounded s_server -www, whose page is one record of a length that follows the work directory (the command
                     line on the page holds the certificate paths): the relay in front of it reads the record's length,
                     and the outcome is held to that length as the sweep holds it
  record sweep       Python's ssl writing one record of a length the test chose, on both sides of the client's
                     record_size_limit: the client advertises MBEDTLS_SSL_IN_CONTENT_LEN, 4096 (RFC
                     8449, not in the library), and RFC 8446 clause 5.4 has a reduced limit apply "to
                     the full plaintext, including the content type and padding": a TLSInnerPlaintext
                     of up to 4096 octets (a ciphertext of up to 4112 with the 16-octet tag of both
                     suites offered) opens and carries every octet; one longer is record_overflow(22)
                     (clause 6.2: a record that decrypted beyond "some other negotiated limit"),
                     reason RESOURCES (4), nothing of it taken, never decode_error
  policy ca          Python's ssl, TLS 1.3 only, the chain to the test root: accepted by the policy, opened
  policy other root  the same with another root as the anchor: unknown_ca(48), which Python's ssl reads
  1.2 only server    Python's ssl, TLS 1.2 only, the client offering 1.3: 0x0303, sliced as above
  downgrade          the scripted 1.2 server whose random ends DOWNGRD 01: the client offering 1.3 aborts with
                     illegal_parameter(47); the client offering 1.2 alone goes on (the 01 value is 1.3's, clause 4.1.3)

Prints the probe's figures (steps, the longest step in thread time, the arena's peak) of each session.

    test_tls13_live.py <urdos-tls-probe> <work dir>     (exit 77: skipped without cryptography or openssl)
"""
from __future__ import annotations

import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools" / "vectors"))
try:
    import tls_flights  # noqa: E402  (the scripted server and the deterministic PKI)
    import tls_live  # noqa: E402
except ImportError as e:
    print("skipped: %s" % e)
    sys.exit(77)

HOST = tls_flights.HOST
ENV = dict(os.environ, PCSCLITE_CSOCK_NAME="/nonexistent/pcscd.comm")
REQUEST = "GET / HTTP/1.0\\n\\n"
# The content lengths of the sweep: TLSCiphertext.length = content + 1 + TAG, so
# 4110 to 4122 on both sides of 4112, the last that fits; and two far off, the
# second the longest content a record may carry (RFC 8446 clause 5.1, 2^14).
SWEEP = (100, *range(4093, 4106), 16384)


def result_of(stderr: bytes) -> dict[str, str]:
    for line in stderr.decode().splitlines():
        if line.startswith("result "):
            return dict(kv.split("=", 1) for kv in line.split()[1:])
    return {}


def figures(r: dict[str, str]) -> str:
    return " ".join(f"{k}={r.get(k)}" for k in ("state", "reason", "alert", "library", "version", "suite", "steps", "paused", "longest_ns",
                                                  "arena_peak", "app"))


# The record layer's numbers the outcome is held to (RFC 8446 clauses 5.1, 5.2 and 5.4).
RECORD_HEADER = 5
LIMIT = 4096        # the client's record_size_limit: MBEDTLS_SSL_IN_CONTENT_LEN (core/crypto/urdos_mbedtls_config.h)
TAG = 16            # the AEAD expansion of TLS_AES_128_GCM_SHA256 and TLS_AES_256_GCM_SHA384, the suites offered
APPLICATION_DATA = 23


def records_of(stream: bytes) -> list[tuple[int, int]]:
    """The (type, length) of every whole record in a server's octets."""
    out, at = [], 0
    while at + RECORD_HEADER <= len(stream):
        n = (stream[at + 3] << 8) | stream[at + 4]
        out.append((stream[at], n))
        at += RECORD_HEADER + n
    return out


def fits(ciphertext_len: int) -> bool:
    """Whether a protected TLS 1.3 record of this TLSCiphertext.length is within the client's limit: its TLSInnerPlaintext
    (the ciphertext less the tag) is the length the limit holds (RFC 8446 clause 5.4)."""
    return ciphertext_len - TAG <= LIMIT


def relay(listen: socket.socket, server_port: int, box: dict) -> None:
    """One connection from the probe to the server, both ways unchanged; what the server sent is kept whole."""
    try:
        c, _ = listen.accept()
    except OSError as e:
        box["error"] = str(e)
        return
    s = None
    for _ in range(200):
        try:
            s = socket.create_connection(("127.0.0.1", server_port), timeout=30)
            break
        except OSError:
            threading.Event().wait(0.05)
    if s is None:
        box["error"] = "the server never listened"
        c.close()
        return

    def upward():
        try:
            while True:
                b = c.recv(65536)
                if not b:
                    break
                s.sendall(b)
            s.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    th = threading.Thread(target=upward, daemon=True)
    th.start()
    down = bytearray()
    try:
        while True:
            b = s.recv(65536)
            if not b:
                break
            down += b
            c.sendall(b)
    except OSError:
        pass
    th.join(30)
    c.close()
    s.close()
    box["records"] = records_of(bytes(down))


def against_s_server(probe, openssl, files, suite_name, extra=()):
    port = tls_live.free_port()
    server = subprocess.Popen([openssl, "s_server", "-accept", "127.0.0.1:%d" % port, "-cert", files["leaf"], "-key", files["key"],
                               "-cert_chain", files["chain"], "-tls1_3", "-ciphersuites", suite_name, "-groups", "P-256", "-www",
                               "-naccept", "1", *extra], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=ENV)
    listen = socket.socket()
    listen.bind(("127.0.0.1", 0))
    listen.listen(1)
    listen.settimeout(60)
    box: dict = {}
    th = threading.Thread(target=relay, args=(listen, port, box))
    th.start()
    try:
        p = subprocess.run([probe, str(listen.getsockname()[1]), HOST, files["der"], "--tls13", "--request", REQUEST],
                           capture_output=True, env=ENV, timeout=60)
    finally:
        th.join(60)
        listen.close()
        try:
            server.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
            server.communicate()
    return result_of(p.stderr), p.stdout, box.get("records", [])


def against_sized(probe, files, size: int):
    """Python's ssl, TLS 1.3 alone and no tickets, answering the request with one write of `size` octets (one record:
    OpenSSL holds no record to the client's record_size_limit). Its octets go out through a memory BIO, so the server's
    records are read as they leave; then the client's close_notify (the probe closes once the answer came) or the alert
    it sent instead."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.num_tickets = 0
    ctx.load_cert_chain(files["chain"], files["key"])
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    s.settimeout(30)
    port = s.getsockname()[1]
    box: dict = {"records": []}

    def serve():
        try:
            conn, _ = s.accept()
        except OSError as e:
            box["error"] = str(e)
            s.close()
            return
        conn.settimeout(30)
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        obj = ctx.wrap_bio(incoming, outgoing, server_side=True)
        sent = bytearray()

        def flush():
            data = outgoing.read()
            if data:
                sent.extend(data)
                conn.sendall(data)

        def more():
            data = conn.recv(65536)
            if not data:
                incoming.write_eof()
                return False
            incoming.write(data)
            return True

        def until(op):
            while True:
                try:
                    return op()
                except ssl.SSLWantReadError:
                    flush()
                    if not more():
                        raise ConnectionError("the client closed")

        try:
            until(obj.do_handshake)
            flush()
            box["version"] = obj.version()
            box["request"] = until(lambda: obj.read(4096))
            obj.write(b"x" * size)
            flush()
            # The probe closes once the answer came (--close): its close_notify (a read of nothing), or the alert of a
            # record it refused (an SSLError).
            while until(lambda: obj.read(65536)):
                pass
            box["client_closed"] = True
            until(obj.unwrap)
            flush()
        except ssl.SSLError as e:
            box["ssl_error"] = e.reason or str(e)
            flush()
        except (OSError, ConnectionError) as e:
            box["error"] = "%s %s" % (type(e).__name__, e)
        finally:
            box["records"] = records_of(bytes(sent))
            conn.close()
            s.close()

    th = threading.Thread(target=serve)
    th.start()
    p = subprocess.run([probe, str(port), HOST, files["der"], "--tls13", "--request", REQUEST, "--close"], capture_output=True,
                       env=ENV, timeout=60)
    th.join(30)
    return result_of(p.stderr), p.stdout, box


def held_to_limit(what: str, r: dict, out: bytes, ciphertext_len: int, carried: int) -> list[str]:
    """The outcome a protected record of this length must have: opened with every octet, or record_overflow with
    reason RESOURCES and nothing taken. `carried` is the octets of application data the record holds."""
    if r.get("version") != "0304" or r.get("suite") not in ("1301", "1302"):
        return [f"{what}: not a TLS 1.3 session with a suite whose tag is {TAG} octets"]
    if fits(ciphertext_len):
        if r.get("state") != "5" or int(r.get("app", "-1")) != carried or len(out) != carried:
            return [f"{what}: a record of {ciphertext_len} (TLSInnerPlaintext {ciphertext_len - TAG}) is within the limit "
                    f"{LIMIT} and was not taken whole"]
        return []
    if r.get("state") != "6" or r.get("reason") != "4" or r.get("alert") != "22" or r.get("app") != "0":
        return [f"{what}: a record of {ciphertext_len} (TLSInnerPlaintext {ciphertext_len - TAG}) is beyond the limit "
                f"{LIMIT} and was not refused with record_overflow (reason RESOURCES, nothing taken)"]
    return []


def against_python(probe, files, trust, versions, extra):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version, ctx.maximum_version = versions
    ctx.load_cert_chain(files["chain"], files["key"])
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    s.settimeout(30)
    port = s.getsockname()[1]
    box: dict = {}

    def serve():
        try:
            conn, _ = s.accept()
        except OSError as e:
            box["error"] = str(e)
            return
        try:
            t = ctx.wrap_socket(conn, server_side=True)
            box["version"] = t.version()
            box["request"] = t.recv(4096)
            t.sendall(b"HTTP/1.0 200 ok\r\n\r\nanswer")
            t.unwrap()
        except ssl.SSLError as e:
            box["ssl_error"] = e.reason or str(e)
        except OSError as e:
            box["error"] = "%s %s" % (type(e).__name__, e)
        finally:
            conn.close()
            s.close()

    th = threading.Thread(target=serve)
    th.start()
    p = subprocess.run([probe, str(port), HOST, trust, "--request", REQUEST, *extra], capture_output=True, env=ENV, timeout=60)
    th.join(30)
    return result_of(p.stderr), box


def against_scripted(probe, pki, mode, extra, work):
    ready, box = threading.Event(), {}
    t = threading.Thread(target=tls_flights.serve_once, args=(pki, mode, ready, box))
    t.start()
    ready.wait()
    trust = os.path.join(work, "pin.der")
    with open(trust, "wb") as f:
        f.write(pki["p256"]["leaf"].public_bytes(tls_flights.serialization.Encoding.DER))
    p = subprocess.run([probe, str(box["port"]), HOST, trust, "--request", tls_flights.REQUEST, *extra], capture_output=True,
                       env=ENV, timeout=60)
    t.join(30)
    return result_of(p.stderr), box.get("report", {})


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    openssl = shutil.which("openssl")
    if openssl is None:
        print("skipped: no openssl")
        return 77
    if b"LibreSSL" in subprocess.run([openssl, "version"], capture_output=True, check=False).stdout:
        print("skipped: openssl is LibreSSL, whose s_server and s_client lack options asked for here")
        return 77
    probe = argv[1]
    Path(argv[2]).mkdir(parents=True, exist_ok=True)
    problems = []
    why = tls_flights.pki_unavailable()
    if why:
        print(f"skipped: test_tls13_live: {why}")
        return 77
    pki = tls_flights.make_pki()
    with tempfile.TemporaryDirectory(dir=argv[2]) as work:
        files = tls_live.pem_files(pki, "p256", work)
        other = tls_live.pem_files(tls_flights.make_pki(), "bp256", work)   # another root: the brainpool one
        root_der = os.path.join(work, "root.der")
        with open(root_der, "wb") as f:
            f.write(pki["p256"]["root"].public_bytes(tls_flights.serialization.Encoding.DER))
        other_der = os.path.join(work, "other_root.der")
        with open(other_der, "wb") as f:
            f.write(pki["bp256"]["root"].public_bytes(tls_flights.serialization.Encoding.DER))
        del other

        # s_server's -www page is one record of some 4 kilobytes whose length follows the work directory (the command line
        # on the page holds the certificate paths), and this s_server does not hold its records to the client's
        # record_size_limit: the outcome is held to the length the relay read, as the sweep below holds it.
        r, out, records = against_s_server(probe, openssl, files, "TLS_AES_128_GCM_SHA256")
        longest = max((n for t, n in records if t == APPLICATION_DATA), default=0)
        print(f"s_server, records unbounded: record {longest}: {figures(r)}")
        if longest == 0:
            problems.append("s_server, records unbounded: the relay read no protected record of the server's")
        else:
            # The page is that one record: its content, less the inner content type, is every octet the client may take.
            problems += held_to_limit("s_server, records unbounded", r, out, longest, longest - TAG - 1)
            if fits(longest) and b"200 ok" not in out:
                problems.append("s_server, records unbounded: the page did not come")
        # The sweep: one record of each length around the limit, the length chosen by the test.
        for carried in SWEEP:
            r, out, box = against_sized(probe, files, carried)
            protected = [n for t, n in box["records"] if t == APPLICATION_DATA]
            ciphertext_len = carried + 1 + TAG
            print(f"record of {ciphertext_len} (content {carried}): {figures(r)}; server {box.get('ssl_error') or box.get('error') or 'ok'}")
            if ciphertext_len not in protected:
                problems.append(f"record of {ciphertext_len}: the server did not send it as one record ({protected})")
                continue
            problems += held_to_limit(f"record of {ciphertext_len}", r, out, ciphertext_len, carried)
            if fits(ciphertext_len) and not box.get("client_closed"):
                problems.append(f"record of {ciphertext_len}: the client did not close the session it took the record in")
            if not fits(ciphertext_len) and box.get("ssl_error") != "TLSV1_ALERT_RECORD_OVERFLOW":
                problems.append(f"record of {ciphertext_len}: Python's ssl did not read record_overflow ({box.get('ssl_error')})")
        for code, name in (("1301", "TLS_AES_128_GCM_SHA256"), ("1302", "TLS_AES_256_GCM_SHA384")):
            r, out, records = against_s_server(probe, openssl, files, name, ("-max_send_frag", "1024"))
            print(f"suite {code}: {figures(r)}")
            if r.get("version") != "0304" or r.get("suite") != code or r.get("state") != "5" or b"200 ok" not in out:
                problems.append(f"suite {code}: not a TLS 1.3 session with {name} that carried the answer")

        r, box = against_python(probe, files, root_der, (ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_3), ["--tls13", "--policy", "ca"])
        print(f"policy ca: {figures(r)}; server {({k: v for k, v in box.items() if k != 'request'})}")
        if r.get("version") != "0304" or r.get("state") != "5" or int(r.get("app", "0")) == 0 or box.get("version") != "TLSv1.3":
            problems.append("policy ca: the 1.3 session under the policy did not open")

        r, box = against_python(probe, files, other_der, (ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_3), ["--tls13", "--policy", "ca"])
        print(f"policy other root: {figures(r)}; server {box}")
        if r.get("state") != "6" or r.get("reason") != "1" or r.get("alert") != "48" or box.get("ssl_error") != "TLSV1_ALERT_UNKNOWN_CA":
            problems.append("policy other root: not refused with unknown_ca as Python's ssl reads it")

        r, box = against_python(probe, files, root_der, (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_2), ["--policy", "ca"])
        print(f"policy ca, 1.2 alone (for the figures): {figures(r)}")
        if r.get("version") != "0303" or r.get("state") != "5":
            problems.append("policy ca, 1.2 alone: the session did not open")
        r, box = against_python(probe, files, files["der"], (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_2), ["--tls13"])
        print(f"1.2 only server: {figures(r)}; server {({k: v for k, v in box.items() if k != 'request'})}")
        if r.get("version") != "0303" or r.get("state") != "5" or box.get("version") != "TLSv1.2" or int(r.get("paused", "0")) == 0:
            problems.append("1.2 only server: the client offering 1.3 did not settle on a sliced 1.2 session")

        r, report = against_scripted(probe, pki, {"downgrade": True}, ["--tls13"], work)
        print(f"downgrade, 1.3 offered: {figures(r)}; server read {report.get('received_alerts')}")
        if r.get("state") != "6" or r.get("alert") != "47" or [2, 47] not in report.get("received_alerts", []):
            problems.append("downgrade: the client offering 1.3 did not abort with illegal_parameter")
        r, report = against_scripted(probe, pki, {"downgrade": True}, [], work)
        print(f"downgrade, 1.2 alone: {figures(r)}")
        if r.get("state") != "5" or int(r.get("app", "0")) == 0:
            problems.append("downgrade: the client offering 1.2 alone refused the 01 value, which is 1.3's")
    for p in problems:
        print("PROBLEM " + p)
    print("TLS 1.3 of the IPAe's client: %d sessions, %d problems" % (9 + len(SWEEP), len(problems)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
