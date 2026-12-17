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

# UrdOS tools: the outside references of the IPAe's TLS client (tools/vectors/tls_flights.py live).
#
# 1. The client (urdos-tls-probe) against OpenSSL's s_server and against Python's ssl as servers, on
#    both curves and both suites of SGP.32 v1.3 clause 2.6.3.2: the session has to open, carry a request
#    and its answer, and close; s_server's trace has to show the card's ClientHello (the two suites, the
#    two groups, ecdsa with sha256, the server name, max_fragment_length 2^10, extended_master_secret).
# 2. OpenSSL's s_client and Python's ssl as clients against the scripted server of tls_flights.py, for the scenarios the
#    unit tests replay that end in an open session: the scripted server's flights have to be ones those clients take,
#    certificate path verified to the test root, the same suite, the extended master secret and fragment length agreed.
#
# Prints one line a check and exits 1 when one fails, 77 (skipped) without an openssl program.
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading

from cryptography.hazmat.primitives import serialization

HOST = "eim.example.test"
ENV = dict(os.environ, PCSCLITE_CSOCK_NAME="/nonexistent/pcscd.comm")
SUITE_NAMES = {0xC02B: "ECDHE-ECDSA-AES128-GCM-SHA256", 0xC02C: "ECDHE-ECDSA-AES256-GCM-SHA384"}


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def pem_files(pki, tag, work):
    leaf = os.path.join(work, tag + "_leaf.pem")
    key = os.path.join(work, tag + "_leaf.key")
    chain = os.path.join(work, tag + "_chain.pem")
    root = os.path.join(work, tag + "_root.pem")
    der = os.path.join(work, tag + "_leaf.der")
    with open(leaf, "wb") as f:
        f.write(pki[tag]["leaf"].public_bytes(serialization.Encoding.PEM))
    with open(chain, "wb") as f:
        f.write(pki[tag]["leaf"].public_bytes(serialization.Encoding.PEM) + pki[tag]["sub"].public_bytes(serialization.Encoding.PEM))
    with open(root, "wb") as f:
        f.write(pki[tag]["root"].public_bytes(serialization.Encoding.PEM))
    with open(der, "wb") as f:
        f.write(pki[tag]["leaf"].public_bytes(serialization.Encoding.DER))
    with open(key, "wb") as f:
        f.write(pki[tag]["leaf_key"].private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                    serialization.NoEncryption()))
    anchors = os.path.join(work, tag + "_anchors.pem")
    with open(anchors, "wb") as f:
        f.write(pki[tag]["root"].public_bytes(serialization.Encoding.PEM) + pki[tag]["sub"].public_bytes(serialization.Encoding.PEM))
    return {"leaf": leaf, "key": key, "chain": chain, "root": root, "der": der, "anchors": anchors}


def probe_result(stderr):
    for line in stderr.decode().splitlines():
        if line.startswith("result "):
            return dict(kv.split("=", 1) for kv in line.split()[1:])
    return {}


class Checks:
    def __init__(self):
        self.failed = 0
        self.count = 0

    def check(self, ok, what):
        self.count += 1
        if not ok:
            self.failed += 1
        print("%s %s" % ("ok  " if ok else "FAIL", what))


def client_against_s_server(probe, openssl, files, tag, suite, c):
    port = free_port()
    group = "brainpoolP256r1" if tag == "bp256" else "P-256"
    server = subprocess.Popen([openssl, "s_server", "-accept", "127.0.0.1:%d" % port, "-cert", files["leaf"], "-key", files["key"],
                               "-tls1_2", "-cipher", SUITE_NAMES[suite], "-groups", group, "-www", "-naccept", "1", "-trace"],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=ENV)
    try:
        # Until s_server listens, the probe's connect is refused (which takes none of its one accept): tried again.
        for _ in range(100):
            p = subprocess.run([probe, str(port), HOST, files["der"], "--request", "GET / HTTP/1.0\\n\\n"], capture_output=True,
                               env=ENV, timeout=60)
            if b"connect" not in p.stderr:
                break
            threading.Event().wait(0.05)
    finally:
        try:
            out, _ = server.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
            out, _ = server.communicate()
    r = probe_result(p.stderr)
    trace = out.decode(errors="replace")
    name = "client vs s_server %s %s" % (tag, SUITE_NAMES[suite])
    c.check(r.get("state") in ("5",) and int(r.get("app", "0")) > 0 and b"HTTP/1.0 200 ok" in p.stdout,
            "%s: opened, answer read, closed (%s)" % (name, " ".join("%s=%s" % kv for kv in sorted(r.items()))))
    c.check(r.get("suite") == "%04x" % suite, "%s: suite %04x" % (name, suite))
    c.check(r.get("mfl") == "1" and "max_fragment_length := 2^10" in trace.split("ServerHello")[1].split("Certificate")[0],
            "%s: the fragment length 2^10 taken by the server, and seen so by the client" % name)
    for needle in ("{0xC0, 0x2B} TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "{0xC0, 0x2C} TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
                   "secp256r1 (P-256) (23)", "brainpoolP256r1 (26)", "ecdsa_secp256r1_sha256 (0x0403)",
                   "max_fragment_length := 2^10 (1024 bytes) (2)", "extension_type=extended_master_secret(23)",
                   "extension_type=server_name(0)", "session_id (len=0)"):
        c.check(needle in trace.split("ServerHello")[0], "%s: ClientHello has %s" % (name, needle))
    c.check("cipher_suites (len=6)" in trace and "signature_algorithms(13), length=4" in trace,
            "%s: two suites and the SCSV, one signature algorithm" % name)


def client_against_python(probe, files, tag, suite, c):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(files["leaf"], files["key"])
    ctx.set_ciphers(SUITE_NAMES[suite])
    ctx.set_ecdh_curve("brainpoolP256r1" if tag == "bp256" else "prime256v1")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    port = s.getsockname()[1]
    box = {}

    def serve():
        conn, _ = s.accept()
        try:
            t = ctx.wrap_socket(conn, server_side=True)
            box["cipher"] = t.cipher()
            box["sni"] = getattr(t, "server_hostname", None)
            request = t.recv(4096)
            box["request"] = request
            t.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2000\r\n\r\n" + bytes(range(256)) * 7 + bytes(208))
            t.unwrap()
        except Exception as e:  # reported below as a failed check
            box["error"] = "%s %s" % (type(e).__name__, e)
        finally:
            conn.close()
            s.close()

    th = threading.Thread(target=serve)
    th.start()
    p = subprocess.run([probe, str(port), HOST, files["der"], "--request", "POST /gsma/rsp2/asn1 HTTP/1.1\\nHost: %s\\n\\n" % HOST],
                       capture_output=True, env=ENV, timeout=60)
    th.join(30)
    r = probe_result(p.stderr)
    name = "client vs Python ssl %s %s" % (tag, SUITE_NAMES[suite])
    c.check("error" not in box and r.get("state") == "5" and int(r.get("app", "0")) == len(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2000\r\n\r\n") + 2000, "%s: opened, 2000 octets read, closed (%s %s)" % (
        name, " ".join("%s=%s" % kv for kv in sorted(r.items())), box.get("error", "")))
    c.check(box.get("cipher", ("",))[0] == SUITE_NAMES[suite], "%s: the server agreed %s" % (name, box.get("cipher")))
    c.check(box.get("request", b"").startswith(b"POST /gsma/rsp2/asn1 HTTP/1.1\r\n"), "%s: the request arrived" % name)
    c.check(r.get("mfl") == "1", "%s: the fragment length taken by the server, as the client saw it (a ServerHello with a session id)" % name)


def others_against_scripted(openssl, pki, Peer, serve_once, files, c):
    import tls_flights
    scenarios = {s["name"]: s for s in tls_flights.scenarios()}
    for name in ("p256_128", "p256_256_chain", "bp256_128", "bp256_256", "fragmented", "legacy_server", "hello_request"):
        mode = scenarios[name]["mode"]
        tag = "bp256" if mode.get("curve") == "bp256" else "p256"
        suite = mode.get("suite", 0xC02B)
        # OpenSSL's s_client, the path verified to the test root, the fragment length offered as the card does.
        ready, box = threading.Event(), {}
        t = threading.Thread(target=serve_once, args=(pki, mode, ready, box))
        t.start()
        ready.wait()
        args = [openssl, "s_client", "-connect", "127.0.0.1:%d" % box["port"], "-tls1_2", "-servername", HOST,
                "-CAfile", files[tag]["root"], "-verify_return_error", "-verify_hostname", HOST, "-ign_eof",
                "-groups", "brainpoolP256r1:P-256" if tag == "bp256" else "P-256"]
        if not mode.get("no_mfl"):
            args += ["-maxfraglen", "1024"]
        if not mode.get("chain"):
            # The scripted server sends the leaf alone unless the scenario sends the chain: the intermediate is trusted
            # beside the root here (s_client takes no file of untrusted certificates).
            args[args.index("-CAfile") + 1] = files[tag]["anchors"]
        p = subprocess.run(args, input=b"POST /gsma/rsp2/asn1 HTTP/1.1\r\nHost: eim.example.test\r\n\r\n", capture_output=True,
                           env=ENV, timeout=60)
        t.join(30)
        out = p.stdout.decode(errors="replace") + p.stderr.decode(errors="replace")
        rep = box.get("report", {})
        what = "s_client vs scripted %s" % name
        c.check("Verify return code: 0 (ok)" in out, "%s: path verified to the test root" % what)
        c.check(("Cipher is %s" % SUITE_NAMES[suite]) in out, "%s: suite %s" % (what, SUITE_NAMES[suite]))
        c.check(("Extended master secret: %s" % ("no" if mode.get("no_ems") else "yes")) in out, "%s: extended master secret" % what)
        c.check((rep.get("mfl") is None) if mode.get("no_mfl") else (rep.get("mfl") == 2),
                "%s: fragment length 2^10 asked and %s" % (what, "not answered" if mode.get("no_mfl") else "agreed"))
        c.check("client Finished verified" in rep.get("events", []) and b"HTTP/1.1 200 OK" in p.stdout,
                "%s: Finished both ways, the answer read (%s)" % (what, ";".join(rep.get("events", []))))
        # Python's ssl as the client.
        ready, box = threading.Event(), {}
        t = threading.Thread(target=serve_once, args=(pki, mode, ready, box))
        t.start()
        ready.wait()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_verify_locations(files[tag]["root"])
        if tag == "bp256":
            # Python's ssl offers no brainpool group by default; the scripted server refuses a curve not offered.
            ctx.set_ecdh_curve("brainpoolP256r1")
        error = ""
        answer = b""
        try:
            with socket.create_connection(("127.0.0.1", box["port"]), timeout=10) as raw:
                if not mode.get("chain"):
                    # Python's ssl takes no untrusted intermediates from a file: the scenario's leaf alone cannot be verified
                    # to the root, so this half of the check needs the chain sent.
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                with ctx.wrap_socket(raw, server_hostname=HOST) as tls:
                    cipher = tls.cipher()[0]
                    tls.sendall(b"POST /gsma/rsp2/asn1 HTTP/1.1\r\nHost: eim.example.test\r\n\r\n")
                    while True:
                        chunk = tls.recv(4096)
                        if not chunk:
                            break
                        answer += chunk
        except (ssl.SSLError, OSError) as e:
            error = "%s %s" % (type(e).__name__, e)
            cipher = ""
        t.join(30)
        what = "Python ssl vs scripted %s" % name
        c.check(not error and cipher == SUITE_NAMES[suite] and answer.startswith(b"HTTP/1.1 200 OK"),
                "%s: opened%s, %s, %d octets read %s" % (what, " and verified" if mode.get("chain") else "", cipher, len(answer), error))


def main(probe, pki, Peer, serve_once):
    openssl = shutil.which("openssl")
    if openssl is None:
        print("skipped: no openssl program")
        return 77
    if b"LibreSSL" in subprocess.run([openssl, "version"], capture_output=True, check=False).stdout:
        print("skipped: openssl is LibreSSL, whose s_server and s_client lack options asked for here")
        return 77
    work = tempfile.mkdtemp(prefix="tls-live-")
    c = Checks()
    try:
        files = {tag: pem_files(pki, tag, work) for tag in ("p256", "bp256")}
        for tag in ("p256", "bp256"):
            for suite in (0xC02B, 0xC02C):
                client_against_s_server(probe, openssl, files[tag], tag, suite, c)
                client_against_python(probe, files[tag], tag, suite, c)
        others_against_scripted(openssl, pki, Peer, serve_once, files, c)
    finally:
        shutil.rmtree(work)
    print("tls live: %d checks, %d failed" % (c.count, c.failed))
    return 1 if c.failed else 0
