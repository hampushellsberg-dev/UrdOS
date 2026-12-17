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

"""UrdOS tests: a remote administration server of OMA SCWS
V1.2.1 that is not the card's, for tests/scws_agent_probe.c.

OMA-TS-Smartcard_Web_Server-V1_2_1-20130913-A clause 12.1 (page 29): "A SCWS remote administration server
acting as an HTTPS server SHALL implement [HTTP over TLS] on top of [TLS 1.0] using [PSK-TLS]", and the card
administration agent, as client, SHALL (SCWS-AC-019-M), SHOULD on TLS 1.1, MAY on TLS 1.2. TLS is Python's
ssl (OpenSSL) as a server held to one version at security level 0 with the PSK key exchange of RFC 4279
(set_psk_server_callback), the PSK and identity of PE-SecurityDomain-MNO-SD-5 (TCA test specification v3.4
clause 6.14.10.5). HTTP is read by Python's own parser (http.client.parse_headers). The program is clause
14.3.2.7.2's: a PUT of a page in an application/vnd.oma-scws-http-request body with a next URI, the agent's
application/vnd.oma-scws-http-response with the SCWS's "201 Created"; a GET of the page with no next URI,
answered with the page to the last URI (clause 14.3.2.6.1); the final "204 No Content" (EXAMPLE 5, page 60).

Runs (each a probe against a fresh server):
  tls10, tls10_null, tls11, tls12, tls12_null256   the program over that version and suite
  wrong_psk    a TLS 1.0 server with another PSK: the session ends at TLS, no request, no retry ("If the TLS session
               establishment fails for security/authorisation reason the administration session SHALL be immediately
               discarded", clause 14.3.2.8)
  tls13_only   a server of TLS 1.3 alone: protocol_version, the session ends at TLS

Usage: scws_agent_ras.py <urdos-scws-agent-probe>   (exit 0: every run as expected; 77: no PSK in this Python's ssl)
The TLS 1.0 and 1.1 cases run only with URDOS_SCWS_TLS_LEGACY=1 (meson
-Dscws_tls_legacy=true); by default those versions are checked to be refused.
"""

from __future__ import annotations

import http.client
import os
import socket
import ssl
import subprocess
import sys
import threading
import warnings

warnings.simplefilter("ignore", DeprecationWarning)

PSK = bytes.fromhex("F0C0FAAC0EF1364A3E5EB4229CF797A3752CD0C8277844576B3E05D505A03F21")
IDENTITY = "PSKID1"
AGENT_PROTOCOL = "oma-scws-admin-agent/1.1.1"
SERVER_PROTOCOL = "oma-scws-remote-admin/1.1.1"
REQUEST_TYPE = "application/vnd.oma-scws-http-request"
RESPONSE_TYPE = "application/vnd.oma-scws-http-response"
PAGE = b"<html>Hello</html>"
PUT = b"PUT /index.xhtml HTTP/1.1\r\nHost: anything\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n%s" % (len(PAGE), PAGE)
GET = b"GET /index.xhtml HTTP/1.1\r\nHost: anything\r\n\r\n"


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


def response(status: str, headers, body: bytes = b"") -> bytes:
    lines = ["HTTP/1.1 " + status, "X-Admin-Protocol: " + SERVER_PROTOCOL] + headers
    if body:
        lines.append("Content-Length: %d" % len(body))
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


def answer(req, uri):
    method, got_uri, version, headers, body = req
    if (method, got_uri, version) != ("POST", uri, "HTTP/1.1"):
        raise Failure("request line %r" % ((method, got_uri, version),))
    if headers.get("X-Admin-Protocol") != AGENT_PROTOCOL or headers.get("Content-Type") != RESPONSE_TYPE:
        raise Failure("headers %r" % (dict(headers),))
    return body


def serve(conn, results):
    f = conn.makefile("rb")
    try:
        req = read_request(f)
        method, uri, version, headers, body = req
        # Clause 14.3.2.6.1: the first POST to the Administration URI, the agent's protocol, no body.
        if (method, uri) != ("POST", "/gsma/adminagent") or headers.get("X-Admin-Protocol") != AGENT_PROTOCOL or body:
            raise Failure("first request %r %r" % ((method, uri), dict(headers)))
        conn.sendall(response("200 OK", ["X-Admin-Next-URI: /gsma/adminagent?cmd=2", "Content-Type: " + REQUEST_TYPE], PUT))
        body = answer(read_request(f), "/gsma/adminagent?cmd=2")
        if not body.startswith(b"HTTP/1.1 201 Created\r\n"):
            raise Failure("the SCWS's answer to the PUT %r" % body[:60])
        conn.sendall(response("200 OK", ["Content-Type: " + REQUEST_TYPE], GET))
        body = answer(read_request(f), "/gsma/adminagent?cmd=2")
        if not body.startswith(b"HTTP/1.1 200 OK\r\n") or not body.endswith(b"\r\n\r\n" + PAGE):
            raise Failure("the SCWS's answer to the GET %r" % body[:80])
        conn.sendall(response("204 No Content", []))
        results.append("ok")
    except Failure as e:
        results.append("FAIL " + str(e))
    except (ssl.SSLError, OSError, ValueError, TypeError, IndexError, AttributeError) as e:
        results.append("broken " + repr(e))
    finally:
        try:
            conn.close()
        except OSError:
            pass


def server(psk, version, ciphers):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = version
    ctx.maximum_version = version
    if ciphers is not None:
        ctx.set_ciphers(ciphers + ":@SECLEVEL=0")
    # Python's server context prefers its own order (OP_CIPHER_SERVER_PREFERENCE): the agent's order decides instead.
    ctx.options &= ~ssl.OP_CIPHER_SERVER_PREFERENCE
    ctx.set_psk_server_callback(lambda identity: psk if identity == IDENTITY else b"", identity_hint=None)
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
        serve(conn, results)

    t = threading.Thread(target=accept, daemon=True)
    t.start()
    return listener, t, results, state


def probe(path, port):
    p = subprocess.run([path, str(port), IDENTITY], capture_output=True, text=True, timeout=300)
    fields = dict(kv.split("=", 1) for kv in p.stdout.split() if "=" in kv)
    return p.returncode, fields, p.stdout + p.stderr


def main(argv):
    if not hasattr(ssl.SSLContext, "set_psk_server_callback"):
        print("scws_agent_ras: this Python's ssl has no PSK (3.13 or later)")
        return 77
    path = argv[0]
    v = ssl.TLSVersion
    # run, PSK, version, ciphers, exit code, suite, the version's minor number.
    runs = [
        ("tls10", PSK, v.TLSv1, "PSK-AES128-CBC-SHA", 0, "008C", "1"),
        ("tls10_null", PSK, v.TLSv1, "PSK-NULL-SHA", 0, "002C", "1"),
        ("tls11", PSK, v.TLSv1_1, "PSK-AES128-CBC-SHA:PSK-NULL-SHA", 0, "008C", "2"),
        ("tls12", PSK, v.TLSv1_2, "PSK-AES128-CBC-SHA:PSK-NULL-SHA:PSK-AES128-CBC-SHA256:PSK-NULL-SHA256", 0, "00AE", "3"),
        ("tls12_null256", PSK, v.TLSv1_2, "PSK-NULL-SHA256", 0, "00B0", "3"),
        ("wrong_psk", bytes(32), v.TLSv1, "PSK-AES128-CBC-SHA", 1, None, None),
        ("tls13_only", PSK, v.TLSv1_3, None, 1, None, None),
    ]
    # TLS 1.0 and 1.1 only in a build with meson's scws_tls_legacy (meson passes it here). In the default
    # build the agent takes TLS 1.2 alone: a server of 1.0 or of 1.1 ends the session at TLS, no request.
    if os.environ.get("URDOS_SCWS_TLS_LEGACY") != "1":
        runs = [
            ("tls10_refused", PSK, v.TLSv1, "PSK-AES128-CBC-SHA", 1, None, None),
            ("tls11_refused", PSK, v.TLSv1_1, "PSK-AES128-CBC-SHA:PSK-NULL-SHA", 1, None, None),
            runs[3],
            runs[4],
            ("wrong_psk", bytes(32), v.TLSv1_2, "PSK-AES128-CBC-SHA256", 1, None, None),
            runs[6],
        ]
    failures = 0
    for run, psk, version, ciphers, code, suite, minor in runs:
        listener, t, results, state = server(psk, version, ciphers)
        port = listener.getsockname()[1]
        rc, fields, text = probe(path, port)
        t.join(timeout=30)
        listener.close()
        ok = rc == code
        if suite is None:
            # URDOS_SCP81_END_SECURITY (2): discarded at TLS, no request sent, no string.
            ok = ok and fields.get("end") == "2" and fields.get("requests") == "0" and fields.get("strings") == "0"
        else:
            ok = ok and results == ["ok"] and fields.get("end") == "1" and fields.get("suite") == suite \
                and fields.get("version") == minor and fields.get("requests") == "3" and fields.get("page") == str(len(PAGE))
        print("scws agent %-14s %s probe=%s server=%s tls=%s" % (run, "ok" if ok else "FAILED", text.strip(), results,
                                                                  (state["cipher"], state["version"])))
        if not ok:
            failures += 1
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
