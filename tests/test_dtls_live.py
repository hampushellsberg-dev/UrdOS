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

"""DTLS 1.2 of the IPAe's TLS client (A45 and A75's ipaRetrieveCoaps; SGP.32 v1.3 clause 3.1.2.2:
"the DTLS requirements defined in section 2.6.3.2 SHALL apply") over UDP on the loopback, against
OpenSSL's s_server -dtls1_2 (a server that is not ours) and against tests/dtls_peer.py (a DTLS
server written from RFC 6347 for these cases, bent one step at a time):

  s_server c02b / c02c / -listen   opened with the suite at DTLS 1.2, the answer read (OpenSSL's own cookie exchange)
  cookie                           RFC 6347 4.2.1: the HelloVerifyRequest answered, the parameters unchanged, the Finished
                                   hash without the first ClientHello and the HelloVerifyRequest (both Finished verify)
  second cookie                    4.2.1: "Clients SHOULD handle this by sending a new ClientHello with a cookie"
  no cookie, MTU 400               the server's flight in records of a small MTU, several datagrams
  fragments, reordered             4.2.3: messages in fragments of 90 octets, the datagrams of the flight in reverse order
  doubled datagrams                4.1.2.6 and 4.2.2: every datagram twice: replays and old messages dropped
  invalid records                  4.1.2.7: unknown type, length past the datagram, another version, epoch 1 without keys:
                                   each dropped silently, the handshake goes on
  forged record                    4.1.2.7: an epoch-1 record with a wrong tag after the handshake: dropped, the answer read
  flight 2 lost / final lost       4.2.4: the client's timer runs out and it sends its last flight again; the server's
                                   flight follows; one expiry each
  mute server                      4.2.4.1: 1, 2, 4, 8, 16, 32 s, then 60 s and the end: TIMEOUT, 7 expiries, no alert
                                   (the probe's poll runs a hundredth of the timer)
  Connection ID                    RFC 9146: the server's CID of 4 octets taken, the client's protected records of type
                                   tls12_cid(25) with the additional data of clause 5.3 (the peer verifies them)
  server alert                     handshake_failure(40) after the ClientHello: reason ALERT, 40
  server Finished wrong            the client refuses with decrypt_error(51), which the server reads (RFC 5246 7.4.9)
  policy ca / other root           the card's certificate policy on the DTLS chain: accepted; another root: unknown_ca(48),
                                   which the server reads

Session resumption (SGP.32 v1.3 clause 3.1.2.2: "IPA SHOULD implement both" RFC 5246's session identifiers and RFC
5077's tickets; the probe's --keep and --offer over urdos_tls_keep and urdos_tls_offer), two associations each:

  s_server resumed (session ID / ticket)   OpenSSL's session cache (-no_ticket), then its tickets: the second association
                                   is the abbreviated handshake (RFC 5246 7.3), no Certificate checked again
  resumed by session ID / ticket   the same against dtls_peer's cache and its tickets (RFC 5077 3.3, 3.4)
  ticket and Connection ID         a resumed association with the server's CID (RFC 9146)
  ticket of 600 octets             with no bound of the caller's (the probe's): longer than URDOS_TLS_KEPT_MAX, not kept
  session refused / unknown        the server answers a full handshake: the client takes it, nothing resumed
  extended master secret flipped   RFC 7627 5.3: the abbreviated ServerHello without the extension the session had:
                                   the client aborts with handshake_failure(40)
  abbreviated Finished wrong       the server's Finished of the abbreviated handshake: decrypt_error(51)
  kept: ...                        a kept form bent (its mark, endpoint, suite, version, length): no session offered

    test_dtls_live.py <urdos-tls-probe> <work dir>     (exit 77: skipped without cryptography or openssl)
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools" / "vectors"))
sys.path.insert(0, str(ROOT / "tests"))
try:
    import dtls_peer  # noqa: E402
    import tls_flights  # noqa: E402
    import tls_live  # noqa: E402
except ImportError as e:
    print("skipped: %s" % e)
    sys.exit(77)

HOST = tls_flights.HOST
ENV = dict(os.environ, PCSCLITE_CSOCK_NAME="/nonexistent/pcscd.comm")


def result_of(stderr: bytes) -> dict[str, str]:
    got: dict[str, str] = {}
    for line in stderr.decode().splitlines():
        # The probe's result line, and its line of session resumption (offered, resumed, kept, arena_open).
        if line.startswith("result ") or line.startswith("resumption "):
            got.update(kv.split("=", 1) for kv in line.split()[1:])
    return got


def figures(r):
    return " ".join(f"{k}={r.get(k)}" for k in ("state", "reason", "alert", "suite", "steps", "paused", "longest_ns", "arena_peak",
                                                  "expiries", "datagrams_out", "datagrams_in", "cid", "cid_out", "offered", "resumed",
                                                  "kept", "arena_open"))


def free_udp_port():
    s = dtls_peer.make_socket()
    port = s.getsockname()[1]
    s.close()
    return port


def against_peer(probe, pki, files, extra=(), trust=None, **opts):
    sock = dtls_peer.make_socket()
    srv = dtls_peer.DtlsServer(sock, pki, app=lambda s, b: [b"answer:" + b], **opts)
    t = threading.Thread(target=srv.serve, kwargs=dict(timeout=8))
    t.start()
    p = subprocess.run([probe, str(sock.getsockname()[1]), HOST, trust or files["der"], "--dtls", "--request", "hello",
                        "--close", *extra], capture_output=True, env=ENV, timeout=240)
    t.join(30)
    sock.close()
    return result_of(p.stderr), p.stdout, srv


def resumed_against_s_server(probe, openssl, files, work, tickets):
    """Two associations with one `openssl s_server -dtls1_2` (its session cache, and its tickets unless
    -no_ticket): the first keeps its session (urdos_tls_keep), the second offers it (urdos_tls_offer)."""
    port = free_udp_port()
    args = [openssl, "s_server", "-dtls1_2", "-accept", "127.0.0.1:%d" % port, "-cert", files["leaf"], "-key", files["key"],
            "-cert_chain", files["chain"], "-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256", "-naccept", "2"]
    if not tickets:
        args.append("-no_ticket")
    server = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=ENV)
    kept = str(work / ("kept-s_server-%s" % ("ticket" if tickets else "id")))
    results = []
    done = threading.Event()

    def feed():
        # A line of the server's for each association (s_server reads its input while a connection is open).
        while not done.wait(1.0):
            try:
                server.stdin.write(b"answer-of-s_server\n")
                server.stdin.flush()
            except (OSError, ValueError):  # the server has ended
                return

    threading.Thread(target=feed, daemon=True).start()
    try:
        time.sleep(0.5)
        for options in ((("--tickets",) if tickets else ()) + ("--keep", kept), ("--offer", kept)):
            p = subprocess.run([probe, str(port), HOST, files["der"], "--dtls", "--request", "hello-s_server\\n", "--close",
                                *options], capture_output=True, env=ENV, timeout=60)
            results.append(result_of(p.stderr))
    finally:
        done.set()
        try:
            out, _ = server.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
            out, _ = server.communicate()
    return results, out


def against_s_server(probe, openssl, files, cipher, listen=False):
    port = free_udp_port()
    args = [openssl, "s_server", "-dtls1_2", "-accept", "127.0.0.1:%d" % port, "-cert", files["leaf"], "-key", files["key"],
            "-cert_chain", files["chain"], "-cipher", cipher, "-naccept", "1"]
    if listen:
        args.append("-listen")
    server = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=ENV)

    def feed():
        time.sleep(1.5)
        try:
            server.stdin.write(b"answer-of-s_server\n")
            server.stdin.flush()
        except (OSError, ValueError):  # the server has ended
            pass

    threading.Thread(target=feed, daemon=True).start()
    time.sleep(0.5)
    p = subprocess.run([probe, str(port), HOST, files["der"], "--dtls", "--request", "hello-s_server\\n", "--close"],
                       capture_output=True, env=ENV, timeout=60)
    try:
        out, _ = server.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        server.kill()
        out, _ = server.communicate()
    return result_of(p.stderr), p.stdout, out


def own_client_opens(openssl, files, cipher):
    """The control of a -listen case that failed: OpenSSL's own client against the same server, asking for
    the maximum fragment length the card asks for (RFC 6066 clause 4). True when it opens."""
    port = free_udp_port()
    server = subprocess.Popen([openssl, "s_server", "-dtls1_2", "-accept", "127.0.0.1:%d" % port, "-cert", files["leaf"], "-key", files["key"],
                               "-cert_chain", files["chain"], "-cipher", cipher, "-naccept", "1", "-listen"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=ENV)
    time.sleep(0.5)
    client = subprocess.Popen([openssl, "s_client", "-dtls1_2", "-maxfraglen", "512", "-connect", "127.0.0.1:%d" % port], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=ENV)
    time.sleep(1.5)
    outs = []
    for p in (client, server):
        try:
            outs.append(p.communicate(timeout=3)[0])
        except subprocess.TimeoutExpired:
            p.kill()
            outs.append(p.communicate()[0])
    return ("Cipher is " + cipher).encode() in outs[0]


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    openssl = shutil.which("openssl")
    if openssl is None:
        print("skipped: no openssl")
        return 77
    probe = argv[1]
    work = Path(argv[2])
    work.mkdir(parents=True, exist_ok=True)
    why = tls_flights.pki_unavailable()
    if why:
        print(f"skipped: test_dtls_live: {why}")
        return 77
    pki = tls_flights.make_pki()
    files = tls_live.pem_files(pki, "p256", str(work))
    problems: list[str] = []
    n = 0

    def expect(name, cond, r, extra=""):
        print("%-24s %s %s" % (name, "held" if cond else "PROBLEM", figures(r) + extra))
        if not cond:
            problems.append(name)

    for cipher, suite in (("ECDHE-ECDSA-AES128-GCM-SHA256", "c02b"), ("ECDHE-ECDSA-AES256-GCM-SHA384", "c02c")):
        for listen in (False, True):
            r, out, log = against_s_server(probe, openssl, files, cipher, listen)
            n += 1
            held = (r.get("state") == "5" and r.get("suite") == suite and r.get("version") == "0303" and r.get("datagram") == "1"
                    and out.startswith(b"answer-of-s_server") and b"hello-s_server" in log)
            if listen and not held and r.get("alert") == "80" and not own_client_opens(openssl, files, cipher):
                # The server's own internal_error, and to its own client too: OpenSSL 3.0.2 agrees to the maximum fragment length
                # and then writes a longer record after -listen ("exceeds max fragment size"). Nothing about the card.
                # The cookie exchange is held by the peer's cases below.
                print("s_server %s -listen    not looked at: this openssl does not open to its own client either" % suite)
                continue
            expect("s_server %s%s" % (suite, " -listen" if listen else ""), held, r)

    def peer_case(name, check, extra=(), trust=None, **opts):
        nonlocal n
        n += 1
        r, out, srv = against_peer(probe, pki, files, extra, trust, **opts)
        ok = check(r, out, srv) and not srv.problems
        expect(name, ok, r, " log=%s%s" % (srv.log, " problems=%s" % srv.problems if srv.problems else ""))

    opened = lambda r, out, srv: r.get("state") == "5" and out == b"answer:hello" and srv.app_in == [b"hello"]  # noqa: E731
    peer_case("cookie", lambda r, o, s: opened(r, o, s) and s.cookies_sent == 1 and s.alert == b"\x01\x00")
    peer_case("second cookie", lambda r, o, s: opened(r, o, s) and s.cookies_sent == 2, second_cookie=True)
    peer_case("no cookie, MTU 400", lambda r, o, s: opened(r, o, s) and s.cookies_sent == 0 and int(r["datagrams_in"]) >= 3,
              cookie=False, mtu=400)
    peer_case("fragments, reordered", opened, reorder=True, fragment=90)
    peer_case("doubled datagrams", opened, duplicate=True)
    peer_case("invalid records", lambda r, o, s: opened(r, o, s) and r.get("alert") == "0", garbage=True)
    peer_case("forged record", opened, forged=True)
    peer_case("flight 2 lost", lambda r, o, s: opened(r, o, s) and r.get("expiries") == "1" and s.peer_resent == 1,
              drop_flights=(1,))
    peer_case("final flight lost", lambda r, o, s: opened(r, o, s) and r.get("expiries") == "1" and s.peer_resent == 1,
              drop_flights=(2,))
    peer_case("mute server", lambda r, o, s: r.get("state") == "6" and r.get("reason") == "8" and r.get("expiries") == "7"
              and r.get("datagrams_out") == "8" and s.peer_resent == 6 and s.alert is None, extra=("--fast-timer",), mute=True)
    peer_case("Connection ID", lambda r, o, s: opened(r, o, s) and r.get("cid") == "1" and r.get("cid_out") == "4"
              and s.cid_records >= 3, cid=b"\x0c\x1d\x2e\x3f")
    peer_case("server alert", lambda r, o, s: r.get("state") == "6" and r.get("reason") == "2" and r.get("alert") == "40",
              alert_after_hello=40)
    peer_case("server Finished wrong", lambda r, o, s: r.get("state") == "6" and r.get("reason") == "3" and s.alert == b"\x02\x33",
              corrupt_finished=True)
    root = str(work / "p256_root.der")
    with open(root, "wb") as f:
        f.write(pki["p256"]["root"].public_bytes(tls_flights.serialization.Encoding.DER))
    peer_case("policy ca", lambda r, o, s: opened(r, o, s) and r.get("calls") == "0", extra=("--policy", "ca"), trust=root)
    stranger = str(work / "bp256_root.der")
    with open(stranger, "wb") as f:
        f.write(pki["bp256"]["root"].public_bytes(tls_flights.serialization.Encoding.DER))
    peer_case("policy other root", lambda r, o, s: r.get("state") == "6" and r.get("reason") == "1" and r.get("alert") == "48"
              and s.alert == b"\x02\x30", extra=("--policy", "ca"), trust=stranger)
    # Session resumption (SGP.32 v1.3 clause 3.1.2.2; RFC 5246 clause 7.3, RFC 5077, RFC 7627 clause 5.3).
    for tickets in (False, True):
        (first, second), log = resumed_against_s_server(probe, openssl, files, work, tickets)
        n += 1
        expect("s_server resumed (%s)" % ("ticket" if tickets else "session ID"),
               first.get("state") == "5" and first.get("resumed") == "0" and int(first.get("kept", "0")) > 0
               and second.get("state") == "5" and second.get("offered") == "1" and second.get("resumed") == "1"
               and log.count(b"hello-s_server") == 2, second, " first=%s" % figures(first))

    def resumed_case(name, check, kept_opts=None, extra=(), first_kept=True, **opts):
        """Two associations with servers sharing `cache` and `tickets`; the second offers what the first kept."""
        nonlocal n
        n += 1
        kept = str(work / ("kept-" + name.replace(" ", "-")))
        if os.path.exists(kept):
            os.remove(kept)
        r1, out1, srv1 = against_peer(probe, pki, files, ("--keep", kept, *extra), **(kept_opts or opts))
        r2, out2, srv2 = against_peer(probe, pki, files, ("--offer", kept, "--keep", kept + ".2"), **opts)
        ok = (r1.get("state") == "5" and out1 == b"answer:hello" and (int(r1.get("kept", "0")) > 0) == first_kept
              and check(r2, out2, srv2)
              and not srv1.problems and not srv2.problems)
        expect(name, ok, r2, " first=[%s] log=%s%s" % (figures(r1), srv2.log,
                                                       " problems=%s" % (srv1.problems + srv2.problems) if not ok else ""))

    resumed = lambda r, o, s: (r.get("state") == "5" and r.get("offered") == "1" and r.get("resumed") == "1"  # noqa: E731
                               and o == b"answer:hello" and s.resumed and s.app_in == [b"hello"])
    resumed_case("resumed by session ID", lambda r, o, s: resumed(r, o, s) and "abbreviated handshake (session ID)" in s.log
                 and int(r.get("kept", "0")) > 0, cache={})
    resumed_case("resumed by ticket", lambda r, o, s: resumed(r, o, s) and "abbreviated handshake (ticket)" in s.log
                 and s.offered_ticket != b"", extra=("--tickets",), tickets={})
    resumed_case("ticket and Connection ID", lambda r, o, s: resumed(r, o, s) and r.get("cid") == "1" and s.cid_records >= 2,
                 extra=("--tickets",), tickets={}, cid=b"\x0c\x1d\x2e\x3f")
    resumed_case("ticket of 600 octets", lambda r, o, s: r.get("state") == "5" and r.get("offered") == "0"
                 and r.get("resumed") == "0" and not s.resumed, extra=("--tickets",), first_kept=False, tickets={}, cache={},
                 ticket_len=600)
    resumed_case("session refused", lambda r, o, s: r.get("state") == "5" and r.get("offered") == "1" and r.get("resumed") == "0"
                 and o == b"answer:hello" and not s.resumed, cache={}, resume=False)
    resumed_case("session unknown", lambda r, o, s: r.get("state") == "5" and r.get("resumed") == "0" and not s.resumed,
                 kept_opts=dict(cache={}), cache={})
    resumed_case("extended master secret flipped", lambda r, o, s: r.get("state") == "6" and r.get("reason") == "3"
                 and r.get("alert") == "40" and s.alert == b"\x02\x28", cache={}, flip_ems=True)
    resumed_case("abbreviated Finished wrong", lambda r, o, s: r.get("state") == "6" and r.get("reason") == "3"
                 and s.alert == b"\x02\x33", cache={}, resume_finished_wrong=True)
    # A kept form bent (core/src/tls_client.c urdos_tls_offer; the library's serialisation after the client's own octet:
    # 5 octets of the library's header, then the version, the endpoint and the suite): the client offers no session.
    with open(work / "kept-resumed-by-session-ID", "rb") as f:
        good = f.read()
    bent = {"a mark the client does not set": bytes([good[0] | 0x02]) + good[1:],
            "the server's endpoint": good[:7] + b"\x01" + good[8:],
            "a suite the client does not offer": good[:8] + b"\xc0\xac" + good[10:],
            "TLS 1.3": good[:6] + b"\x04" + good[7:],
            "one octet": good[:1], "cut short": good[:40]}
    if not (len(good) > 40 and good[6] == 0x03 and good[7] == 0x00 and good[8:10] in (b"\xc0\x2b", b"\xc0\x2c")):
        problems.append("kept form")
        print("kept form                PROBLEM %s" % good[:12].hex())
    for what, octets in bent.items():
        n += 1
        path = work / "kept-bent"
        with open(path, "wb") as f:
            f.write(octets)
        r, out, srv = against_peer(probe, pki, files, ("--offer", str(path)), cache={})
        expect("kept: " + what, r.get("state") == "5" and r.get("offered") == "0" and r.get("resumed") == "0"
               and srv.offered_session == b"" and out == b"answer:hello" and not srv.problems, r)
    print("DTLS 1.2 of the IPAe's client on the wire: %d cases, %d problems" % (n, len(problems)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
