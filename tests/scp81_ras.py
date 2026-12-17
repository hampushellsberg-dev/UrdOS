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

"""UrdOS tests: a Remote Administration Server of GP Amendment B v1.2 that is not the card's, for tests/scp81_probe.c.

TLS is Python's ssl (OpenSSL) as a TLS 1.2 server with the PSK key exchange of RFC 4279 (ssl.SSLContext
set_psk_server_callback, Python 3.13): the suites of Table 3-2 for TLS 1.2, TLS_PSK_WITH_AES_128_CBC_SHA256 and
TLS_PSK_WITH_NULL_SHA256 (OpenSSL's PSK-AES128-CBC-SHA256 and PSK-NULL-SHA256), the PSK and identity of
PE-SecurityDomain-MNO-SD-5 (TCA test specification v3.4 clause 6.14.10.5, page 272). HTTP is read by Python's own
parser (http.client.parse_headers) and every request is held to clause 3.4.1: the request line, Host, X-Admin-Protocol,
X-Admin-From, no optional header and no body in the first request, Content-Type, Content-Length and X-Admin-Script-Status
with a response string. The program of each run is a list of responses of clause 3.4.2.

Runs (each a probe against a fresh server):
  nominal      a RAM string (GET DATA '66' of the MNO-SD), then an RFM string targeted at the profile's RFM instance by
               its AID with TS 102 225 v19's content type, then the final 204; AES_128_CBC_SHA256 agreed.
  null         the same with the NULL suite only (the security level of clause 3.3.3.1 without ciphering).
  wrong_psk    a server with another PSK: the handshake fails, the session ends with no retry ("a failure of the
               underlying TLS session shall always be considered a fatal error", clause 3.3.1.1).
  chunked      the RAS answers with the chunked transfer coding.
  tls13        a TLS 1.3 server in PSK mode (psk_ke: OpenSSL's SSL_OP_ALLOW_NO_DHE_KEX) and a domain whose
               "i" is '0C': TLS_AES_128_GCM_SHA256 agreed (Table 3-2's TLS 1.3 row; OpenSSL's default TLS 1.3 suites do not
               have CCM, which the ClientHello offers too), the nominal program.
  both_vs_12   the domain's "i" '0C' against the TLS 1.2 server: 1.2 agreed (the ClientHello of the highest version,
               clause 3.2.1, and the server's choice taken).
  only13_vs_12 the domain's "i" '08' against the TLS 1.2 server: "If a TLS "ServerHello" handshake message requests the
               usage of a TLS version not supported by the Security Domain ... the implementation shall abort".

Usage: scp81_ras.py <urdos-scp81-probe>    (exit 0: every run as expected; 77: no PSK in this Python's ssl)
"""

from __future__ import annotations

import http.client
import io
import socket
import ssl
import subprocess
import sys
import threading

PSK = bytes.fromhex("F0C0FAAC0EF1364A3E5EB4229CF797A3752CD0C8277844576B3E05D505A03F21")
IDENTITY = "PSKID1"
AGENT = "//se-id/eid/00636856000000000000000000000777;//aa-id/aid/A000000018/434D08090A0B0C000000"
PROTOCOL = "globalplatform-remote-admin/1.0"
RAM = "application/vnd.globalplatform.card-content-mgt;version=1.0"
RAM_RESPONSE = "application/vnd.globalplatform.card-content-mgt-response;version=1.0"
ETSI = "application/vnd.etsi.scp.command-data;version=1.0"
ETSI_RESPONSE = "application/vnd.etsi.scp.response-data;version=1.0"
# The RFM instance of the MF in the tests' reference image (tests/support.c, TEST_IMAGE_RFM), as the probe writes it.
RFM_AID_TEXT = None


class Failure(Exception):
    pass


def read_request(f):
    line = f.readline()
    if not line:
        return None
    method, uri, version = line.decode("ascii").rstrip("\r\n").split(" ")
    headers = http.client.parse_headers(f)
    body = b""
    if headers.get("Content-Length") is not None:
        body = f.read(int(headers["Content-Length"]))
    return method, uri, version, headers, body


def response(status: str, headers, body: bytes = b"", chunked: bool = False) -> bytes:
    lines = ["HTTP/1.1 " + status, "X-Admin-Protocol: " + PROTOCOL] + headers
    if body and chunked:
        lines.append("Transfer-Encoding: chunked")
        half = len(body) // 2
        data = b"%x\r\n%s\r\n%x;x=1\r\n%s\r\n0\r\n\r\n" % (half, body[:half], len(body) - half, body[half:])
        return ("\r\n".join(lines) + "\r\n\r\n").encode() + data
    if body:
        lines.append("Content-Length: %d" % len(body))
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


def check_first(req, uri):
    method, got_uri, version, headers, body = req
    if (method, got_uri, version) != ("POST", uri, "HTTP/1.1"):
        raise Failure("request line %r" % ((method, got_uri, version),))
    if headers.get("Host") != "localhost" or headers.get("X-Admin-Protocol") != PROTOCOL or headers.get("X-Admin-From") != AGENT:
        raise Failure("headers %r" % (dict(headers),))
    # "The first POST request of a new Administration Session shall not contain any optional header field and no body."
    if set(k.lower() for k in headers.keys()) != {"host", "x-admin-protocol", "x-admin-from"} or body:
        raise Failure("the first request has more: %r %r" % (dict(headers), body))


def check_answer(req, uri, ctype):
    method, got_uri, version, headers, body = req
    if (method, got_uri) != ("POST", uri):
        raise Failure("request line %r" % ((method, got_uri),))
    if headers.get("X-Admin-Script-Status") != "ok" or headers.get("Content-Type") != ctype:
        raise Failure("status or type %r" % (dict(headers),))
    if int(headers.get("Content-Length", "-1")) != len(body):
        raise Failure("length")
    return body


def serve(conn, run, results):
    f = conn.makefile("rb")
    try:
        req = read_request(f)
        check_first(req, "/gsma/adminagent")
        get_data = bytes.fromhex("AA07 2205 80CA006600".replace(" ", ""))
        conn.sendall(response("200 OK", ["X-Admin-Next-URI: /gsma/adminagent?cmd=2", "Content-Type: " + RAM], get_data,
                              chunked=(run == "chunked")))
        req = read_request(f)
        body = check_answer(req, "/gsma/adminagent?cmd=2", RAM_RESPONSE)
        # Table 5.10: 'AB' L, '80 01 01', the R-APDU '23' of GET DATA: '66' and its value, then '90 00'.
        if not (body[0] == 0xAB and body[2:5] == b"\x80\x01\x01" and body[5] == 0x23 and body[-2:] == b"\x90\x00"):
            raise Failure("RAM response string %s" % body.hex())
        inner = body[7:-2] if body[6] < 0x80 else body[8:-2]
        if inner[0] != 0x66:
            raise Failure("GET DATA '66': %s" % body.hex())
        select_mf = bytes.fromhex("AA09220700A4000C023F00")
        conn.sendall(response("200 OK", ["X-Admin-Next-URI: /gsma/adminagent?cmd=3", "Content-Type: " + ETSI,
                                         "X-Admin-Targeted-Application: " + RFM_AID_TEXT], select_mf))
        req = read_request(f)
        body = check_answer(req, "/gsma/adminagent?cmd=3", ETSI_RESPONSE)
        if body != bytes.fromhex("AB07800101 23029000".replace(" ", "")):
            raise Failure("RFM response string %s" % body.hex())
        conn.sendall(response("204 No Content", []))
        results.append("ok")
    except Failure as e:
        results.append("FAIL " + str(e))
    except (ssl.SSLError, OSError, ValueError, TypeError, IndexError) as e:
        results.append("broken " + repr(e))
    finally:
        try:
            conn.close()
        except OSError:
            pass


# OpenSSL's SSL_OP_ALLOW_NO_DHE_KEX (ssl.h: SSL_OP_BIT(10)), which Python's ssl does not name: psk_ke in TLS 1.3.
OP_ALLOW_NO_DHE_KEX = 1 << 10


def server(run, psk, ciphers, tls13=False):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if tls13:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.options |= OP_ALLOW_NO_DHE_KEX
    else:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers(ciphers)

    def callback(identity):
        return psk if identity == IDENTITY else b""

    ctx.set_psk_server_callback(callback, identity_hint=None)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    results = []
    state = {"cipher": None, "version": None}

    def accept():
        listener.settimeout(60)
        try:
            raw, _ = listener.accept()
        except OSError:
            results.append("no connection")
            return
        try:
            conn = ctx.wrap_socket(raw, server_side=True)
            state["cipher"] = conn.cipher()
            state["version"] = conn.version()
        except (ssl.SSLError, OSError) as e:
            results.append("handshake " + type(e).__name__)
            raw.close()
            return
        serve(conn, run, results)

    t = threading.Thread(target=accept, daemon=True)
    t.start()
    return listener, t, results, state


def probe(path, port, identity=IDENTITY, i=None):
    args = [path, str(port), identity] + (["8100", i] if i is not None else [])
    p = subprocess.run(args, capture_output=True, text=True, timeout=300)
    fields = dict(kv.split("=", 1) for kv in p.stdout.split() if "=" in kv)
    return p.returncode, fields, p.stdout + p.stderr


def main(argv):
    global RFM_AID_TEXT
    if not hasattr(ssl.SSLContext, "set_psk_server_callback"):
        print("scp81_ras: this Python's ssl has no PSK (3.13 or later)")
        return 77
    path = argv[0]
    # The AID of the reference image's RFM instance of the MF, as tests/support.c makes it ('A0 00 00 05 59 10 10 ...').
    RFM_AID_TEXT = subprocess.run([path, "aid"], capture_output=True, text=True, timeout=60).stdout.strip()
    if not RFM_AID_TEXT.startswith("//aid/"):
        print("scp81_ras: the probe gives no AID of the RFM instance")
        return 1
    failures = 0
    # run, PSK, ciphers (TLS 1.2), exit code, suite, the domain's "i" (None: '04'), a TLS 1.3 server, the version agreed.
    runs = [
        ("nominal", PSK, "PSK-AES128-CBC-SHA256:PSK-NULL-SHA256:@SECLEVEL=0", 0, "00AE", None, False, "TLSv1.2"),
        ("null", PSK, "PSK-NULL-SHA256:@SECLEVEL=0", 0, "00B0", None, False, "TLSv1.2"),
        ("chunked", PSK, "PSK-AES128-CBC-SHA256", 0, "00AE", None, False, "TLSv1.2"),
        ("wrong_psk", bytes(32), "PSK-AES128-CBC-SHA256", 1, None, None, False, None),
        ("tls13", PSK, None, 0, "1301", "0C", True, "TLSv1.3"),
        ("both_vs_12", PSK, "PSK-AES128-CBC-SHA256:PSK-NULL-SHA256:@SECLEVEL=0", 0, "00AE", "0C", False, "TLSv1.2"),
        ("only13_vs_12", PSK, "PSK-AES128-CBC-SHA256", 1, None, "08", False, None),
    ]
    for run, psk, ciphers, code, suite, i, tls13, version in runs:
        listener, t, results, state = server(run, psk, ciphers, tls13)
        port = listener.getsockname()[1]
        rc, fields, text = probe(path, port, i=i)
        t.join(timeout=30)
        listener.close()
        ok = rc == code
        if suite is None:
            # The end of clause 3.3.1.1: URDOS_SCP81_END_SECURITY (2), no string, one request at most none.
            ok = ok and fields.get("end") == "2" and fields.get("strings") == "0" and fields.get("requests") == "0"
        else:
            ok = ok and results == ["ok"] and fields.get("end") == "1" and fields.get("strings") == "2" \
                and fields.get("requests") == "3" and fields.get("suite") == suite
            # The RAS IP and port of '84' (127.0.0.1:8001), whatever the loopback port of the run.
            ok = ok and fields.get("address") == "217F000001" and fields.get("port") == "8001"
            # Table 3-1: the version the domain's "i" and the server agree on.
            ok = ok and state["version"] == version
        print("scp81 live %-10s %s probe=%s server=%s cipher=%s" % (run, "ok" if ok else "FAILED", text.strip(), results,
                                                                      (state["cipher"], state["version"])))
        if not ok:
            failures += 1
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
