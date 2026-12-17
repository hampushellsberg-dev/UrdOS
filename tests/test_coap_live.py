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

"""ESipa over CoAP over DTLS on the loopback (A45, A75 ipaRetrieveCoaps; SGP.32 v1.3 clause
6.2): the IPAe's CoAP client (core/src/coap.c) in the probe (tests/tls_probe.c --dtls --coap)
against tests/coap_peer.py behind tests/dtls_peer.py, which hold every request to SGP.32 v1.3
clause 6.2, RFC 7252, RFC 7959 and RFC 9175 (see their docstrings) and report what breaks them:

  piggybacked       a request of 100 octets, a response of 50 in the ACK
  blocks and Echo   1300 octets up in Block1 (the server asks 256 after the first 512: the block number scaled), 2500
                    down in Block2 of 1024, a 4.01 with Echo first; twice on one session: the Echo kept, 15 requests
  separate          the same with an empty ACK and Confirmable responses, each acknowledged by the client
  ACK lost          the separate response comes without its empty ACK: taken all the same
  request lost      the first request dropped once: sent again after the timer (RFC 7252 4.2), the same Message ID
  no answer         every request dropped: 4 retransmissions, then the end (MAX_RETRANSMIT, clause 4.8)
  large             3000 octets up, 6000 down
  error code        a 4.04: the exchange ends with that code

    test_coap_live.py <urdos-tls-probe> <work dir>     (exit 77: skipped without cryptography)
"""
from __future__ import annotations

import os
import subprocess
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools" / "vectors"))
sys.path.insert(0, str(ROOT / "tests"))
try:
    import coap_peer  # noqa: E402
    import dtls_peer  # noqa: E402
    import tls_flights  # noqa: E402
    import tls_live  # noqa: E402
except ImportError as e:
    print("skipped: %s" % e)
    sys.exit(77)

ENV = dict(os.environ, PCSCLITE_CSOCK_NAME="/nonexistent/pcscd.comm")


def lines_of(stderr: bytes) -> dict[str, str]:
    out = {}
    for line in stderr.decode().splitlines():
        if line.startswith("result ") or line.startswith("coap "):
            out.update(kv.split("=", 1) for kv in line.split()[1:])
    return out


def run(probe, pki, files, work, size, rsize, exchanges=1, status=coap_peer.code(2, 4), extra=(), **copts):
    body = bytes((i * 7) & 255 for i in range(size))
    resp = bytes((i * 13 + 1) & 255 for i in range(rsize))
    path = work / ("body_%d" % size)
    path.write_bytes(body)
    sock = dtls_peer.make_socket()
    port = sock.getsockname()[1]
    coap = coap_peer.CoapServer(lambda b: (status, resp) if b == body else (coap_peer.code(4, 0), b"not the body"), port=port,
                                **copts)
    srv = dtls_peer.DtlsServer(sock, pki, app=coap)
    t = threading.Thread(target=srv.serve, kwargs=dict(timeout=40))
    t.start()
    p = subprocess.run([probe, str(port), tls_flights.HOST, files["der"], "--dtls", "--coap", str(path), str(port), str(exchanges),
                        *extra], capture_output=True, env=ENV, timeout=240)
    t.join(60)
    sock.close()
    return lines_of(p.stderr), p.stdout == resp * exchanges, coap, srv


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    probe = argv[1]
    work = Path(argv[2])
    work.mkdir(parents=True, exist_ok=True)
    why = tls_flights.pki_unavailable()
    if why:
        print(f"skipped: test_coap_live: {why}")
        return 77
    pki = tls_flights.make_pki()
    files = tls_live.pem_files(pki, "p256", str(work))
    problems: list[str] = []
    cases = [
        ("piggybacked", dict(size=100, rsize=50),
         lambda r, ok, c: ok and r.get("codes", "").startswith("44,") and c.requests == 1 and r.get("sent") == "1"),
        ("blocks and Echo", dict(size=1300, rsize=2500, exchanges=2, echo=True, block1_szx=4),
         lambda r, ok, c: ok and r.get("codes") == "44,44,00,00" and c.requests == 15 and c.log == ["4.01 with Echo"]),
        ("separate", dict(size=1300, rsize=2500, separate=True),
         lambda r, ok, c: ok and r.get("failed") == "-1" and c.acks_in == c.requests),
        ("ACK lost", dict(size=100, rsize=50, separate=True, lose_ack=True),
         lambda r, ok, c: ok and c.acks_in == 1),
        ("request lost", dict(size=100, rsize=50, drop_first=1, extra=("--fast-timer",)),
         lambda r, ok, c: ok and r.get("expiries") == "1" and r.get("sent") == "2" and c.requests == 1),
        ("no answer", dict(size=100, rsize=50, drop_first=99, extra=("--fast-timer",)),
         lambda r, ok, c: r.get("failed") == "1" and r.get("expiries") == "5" and r.get("sent") == "5"),
        ("large", dict(size=3000, rsize=6000),
         lambda r, ok, c: ok and c.requests == 6 + 5 and r.get("failed") == "-1"),
        ("error code", dict(size=100, rsize=20, status=coap_peer.code(4, 4)),
         lambda r, ok, c: ok and r.get("codes", "").startswith("84,")),
    ]
    for name, args, check in cases:
        r, ok, coap, srv = run(probe, pki, files, work, **args)
        good = check(r, ok, coap) and not coap.problems and not srv.problems and r.get("state") == "5"
        print("%-16s %s state=%s codes=%s sent=%s expiries=%s requests=%d acks=%d%s" % (
            name, "held" if good else "PROBLEM", r.get("state"), r.get("codes"), r.get("sent"), r.get("expiries"), coap.requests,
            coap.acks_in, "" if good else " log=%s problems=%s %s" % (coap.log, coap.problems, srv.problems)))
        if not good:
            problems.append(name)
    print("ESipa over CoAP over DTLS on the wire: %d cases, %d problems" % (len(cases), len(problems)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
