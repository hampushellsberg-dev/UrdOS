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

"""The revocation check on the wire (A107; SGP.32 v1.3 clause 2.7.3): the IPAe's TLS client (urdos-tls-probe with the
card's policy and CRLs, tests/tls_probe.c) against Python's ssl as the eIM's TLS server, which is the outside reference.

A PKI made here with `cryptography` (a root, an intermediate, a good and a revoked leaf; the CRLs of both CAs, made by
tools/vectors/tls_crl.py's crl()); the keys live in a folder of this run and go with it. Cases:

  revoked:      the server presents the revoked leaf: the client ends the handshake with a fatal certificate_revoked(44),
                and Python's ssl reads that alert (SSLV3_ALERT_CERTIFICATE_REVOKED);
  good:         the good leaf under the same CRLs: the session opens, the request arrives, the answer is read;
  without_crls: the revoked leaf with no CRLs held: the session opens (revocation not checked).

    test_tls_crl_live.py <urdos-tls-probe> <work dir>     (exit 77: skipped without cryptography)
"""
from __future__ import annotations

import importlib.util
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
except ImportError:
    print("cryptography is not there: skipped")
    sys.exit(77)

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("urdos_tls_crl_vectors", ROOT / "tools/vectors/tls_crl.py")
crlfx = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(crlfx)
fx = crlfx.fx
HOST = fx.HOST
REQUEST = "POST /gsma/rsp2/asn1 HTTP/1.1\\nHost: %s\\n\\n" % HOST
ENV = dict(os.environ, PCSCLITE_CSOCK_NAME="/nonexistent/pcscd.comm")


def pki(work: Path) -> dict[str, Path]:
    root_key, inter_key, leaf_key, revoked_key = fx.p256(), fx.p256(), fx.p256(), fx.p256()
    root_name, inter_name = fx.name("Example CRL Root"), fx.name("Example CRL Intermediate")
    host = [x509.DNSName(HOST)]
    root = fx.make(root_name, root_key, root_name, root_key, ca=True, usage="ca")
    inter = fx.make(inter_name, inter_key, root_name, root_key, ca=0, usage="ca")
    leaf = fx.make(fx.name(HOST), leaf_key, inter_name, inter_key, ca=False, purposes=fx.SERVER, san=host)
    revoked = fx.make(fx.name(HOST), revoked_key, inter_name, inter_key, ca=False, purposes=fx.SERVER, san=host)
    serial = x509.load_der_x509_certificate(revoked).serial_number
    crls = crlfx.crl(root_name, root_key, [0x7F0001]) + crlfx.crl(inter_name, inter_key, [0x7F0002, serial])
    files = {"root": work / "root.der", "crls": work / "crls.der"}
    files["root"].write_bytes(root)
    files["crls"].write_bytes(crls)
    for label, der, key in (("good", leaf, leaf_key), ("revoked", revoked, revoked_key)):
        chain = work / f"{label}_chain.pem"
        pem = x509.load_der_x509_certificate(der).public_bytes(serialization.Encoding.PEM)
        chain.write_bytes(pem + x509.load_der_x509_certificate(inter).public_bytes(serialization.Encoding.PEM))
        private = work / f"{label}.key"
        private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
        files[label + "_chain"], files[label + "_key"] = chain, private
    return files


def run(probe: str, files: dict[str, Path], leaf: str, with_crls: bool) -> tuple[dict[str, str], dict]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(files[leaf + "_chain"]), str(files[leaf + "_key"]))
    ctx.set_ciphers("ECDHE-ECDSA-AES128-GCM-SHA256")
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
            box["error"] = "no connection: %s" % e
            return
        try:
            t = ctx.wrap_socket(conn, server_side=True)
            box["request"] = t.recv(4096)
            t.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabcd")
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
    args = [probe, str(port), HOST, str(files["root"]), "--policy", "ca", "--request", REQUEST]
    if with_crls:
        args += ["--crl", str(files["crls"])]
    p = subprocess.run(args, capture_output=True, env=ENV, timeout=60)
    th.join(30)
    result = {}
    for line in p.stderr.decode().splitlines():
        if line.startswith("result "):
            result = dict(kv.split("=", 1) for kv in line.split()[1:])
    return result, box


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    work_root = Path(argv[2])
    work_root.mkdir(parents=True, exist_ok=True)
    problems = []
    with tempfile.TemporaryDirectory(dir=work_root) as scratch:
        files = pki(Path(scratch))
        # urdos_tls_state: 5 OPEN, 6 FAILED; urdos_tls_reason 1 POLICY.
        result, box = run(argv[1], files, "revoked", True)
        print("revoked: client %s; server %s" % (" ".join(f"{k}={result.get(k)}" for k in ("state", "reason", "alert", "rule", "arena_peak")), box))
        if result.get("state") != "6" or result.get("reason") != "1" or result.get("alert") != "44":
            problems.append("revoked: the client did not end with certificate_revoked from the policy")
        if box.get("ssl_error") != "SSLV3_ALERT_CERTIFICATE_REVOKED":
            problems.append("revoked: Python's ssl did not read certificate_revoked (%s)" % box)
        for label, leaf, with_crls in (("good", "good", True), ("without_crls", "revoked", False)):
            result, box = run(argv[1], files, leaf, with_crls)
            print("%s: client %s; server %s" % (label, " ".join(f"{k}={result.get(k)}" for k in ("state", "reason", "alert", "app", "arena_peak")),
                                                 {k: v for k, v in box.items() if k != "request"}))
            if "error" in box or "ssl_error" in box or int(result.get("app", "0")) == 0:
                problems.append(f"{label}: the session did not carry the answer")
            if not box.get("request", b"").startswith(b"POST /gsma/rsp2/asn1 HTTP/1.1\r\n"):
                problems.append(f"{label}: the request did not arrive")
    for p in problems:
        print("PROBLEM " + p)
    print("the revocation check on the wire: 3 cases, %d problems" % len(problems))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
