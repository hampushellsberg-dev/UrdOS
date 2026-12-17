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

"""UrdOS test: C23's direct profile download through the IPAe, end to end (GSMA SGP.32 v1.3 clause 3.2.3.1).

urdos-host built with the meson option ipae and -DURDOS_ESIPA_DIRECT=true, on the card image of tests/sgp33_lib.py, is driven
by the device of tests/test_ipae_download.py (its proactive commands, timers, channels and DNS), with two servers behind it,
all Python and none of them the card's code:

- the eIM of tests/test_ipae_download.py (Python's ssl, ESipa by asn1tools on the SGP.32 v1.3 module), whose entry does not
  indicate indirectProfileDownload: it hands out one ProfileDownloadTriggerRequest and takes the ProfileDownloadTriggerResult
  of step 13 (clause 2.11.2.3) by ESipa.HandleNotification;
- the SM-DP+ (RspServer below): a TLS server of Python's ssl with TLS 1.2 and the one suite SGP.22 v2.7 clause 2.6.6 has an
  RSP client support, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, presenting a CERT.DP.TLS made for this test under the
  SGP.26 Variant O test CI (its test key; Table 14's extensions, the SM-DP+'s FQDN and OID), the HTTP head of SGP.22 v2.7
  clause 6.6.1 and clause 6.2's fields held, ES9+ in the ASN.1 binding (RemoteProfileProvisioningRequest / Response 'A2')
  read and written by asn1tools on pySim's SGP.22 module, the S_SM-DP+ of tests/sgp33_download.py (the SGP.26 keys,
  pySim's BSP) behind it.

Each case: the trigger, the eIM's session, the SM-DP+'s session at once (TLS under the card's CI keys, InitiateAuthentication,
the SM-DP+ OID check of step 5, the IPA's own ctxParams1 and Profile Metadata check, AuthenticateClient, GetBoundProfilePackage,
the package installed, ES9+.HandleNotification), then the eIM's session with the result.

Usage: test_ipae_direct.py <urdos-mkimage> <urdos-host built with -Dipae=true -Dc_args=-DURDOS_ESIPA_DIRECT=true> <work dir> [case ...]
        (exit 77: skipped, the SGP.26 certificates, the library or a Python module are not on this machine)
"""

from __future__ import annotations

import datetime
import http.client
import importlib.util
import io
import os
import pathlib
import ssl
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools"))

import sgp33_lib  # noqa: E402

SKIP = 77


def load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


dl = load("urdos_test_ipae_download", ROOT / "tests/test_ipae_download.py")
DP_ADDRESS = dl.DP_ADDRESS
DP_IP = bytes([192, 0, 2, 5])
EIM_TX = dl.EIM_TX
MATCHING_ID = dl.MATCHING_ID
DP_OID = "2.999.10"  # the registeredID of the SGP.26 Variant O CERT.DPauth.ECDSA (tests/sgp33_download.py Pki)
# A106: the Root SM-DS of the card image (tests/sgp33_lib.py TEST_ROOT_DS_ADDRESS), its address on the test network.
DS_ADDRESS = sgp33_lib.TEST_ROOT_DS_ADDRESS
DS_IP = bytes([192, 0, 2, 6])
DS_OID = "2.999.15"

CASES = {
    # Option (a): an Activation Code with the SM-DP+ OID; the profile installs, the result goes to both.
    "direct-ac": {"trigger": {"profileDownloadData": ("activationCode", f"1${DP_ADDRESS}${MATCHING_ID}${DP_OID}"), "eimTransactionId": EIM_TX},
                  "matching": MATCHING_ID, "result": "installed"},
    # Option (a) without the OID: nothing to compare (step 5 "if the IPA has acquired it").
    "direct-ac-no-oid": {"trigger": {"profileDownloadData": ("activationCode", f"1${DP_ADDRESS}${MATCHING_ID}")},
                         "matching": MATCHING_ID, "result": "installed"},
    # Step 5: "If the comparison fails, the procedure SHALL stop": no AuthenticateClient, the error result to the eIM.
    "direct-oid-mismatch": {"trigger": {"profileDownloadData": ("activationCode", f"1${DP_ADDRESS}${MATCHING_ID}$2.999.11"),
                                        "eimTransactionId": EIM_TX}, "result": "error", "stops_at": "initiateAuthenticationRequest"},
    # A Confirmation Code required: data the IoT Device does not have (step 3): invalidPackageFormat at once, no SM-DP+.
    "direct-cc-required": {"trigger": {"profileDownloadData": ("activationCode", f"1${DP_ADDRESS}${MATCHING_ID}$$1"), "eimTransactionId": EIM_TX},
                           "result": "invalid"},
    # The SM-DP+'s TLS certificate for another name: the IPAe refuses the handshake; the error result to the eIM.
    "direct-tls-name": {"trigger": {"profileDownloadData": ("activationCode", f"1${DP_ADDRESS}${MATCHING_ID}"), "eimTransactionId": EIM_TX},
                        "tls_host": "other.example.com", "result": "error", "stops_at": None},
    # The Profile Metadata refused by the IPA's own check (step 10): pprNotAllowed, ES9+.CancelSession, the error result.
    # A106 (clause 3.9.2.1, SGP.22 clause 3.6.2 case (a)): contactSmds without an address, the Root SM-DS of the card; its one
    # Event Record names the SM-DP+, whose session carries the EventID as MatchingID; the profile installs.
    "direct-smds": {"trigger": {"profileDownloadData": ("contactSmds", {}), "eimTransactionId": EIM_TX},
                    "events": [("EVT-0001", DP_ADDRESS)], "matching": "EVT-0001", "result": "installed", "smds": True},
    # No Event Record: the result to the eIM, no SM-DP+.
    "direct-smds-none": {"trigger": {"profileDownloadData": ("contactSmds", {"smdsAddress": DS_ADDRESS}), "eimTransactionId": EIM_TX},
                         "events": [], "result": "error", "smds": True, "stops_at": None},
    # The SM-DP+ answers the Other Notification with an error: the record stays, and the failed session is no
    # failed poll (urdos_ipae_target.side_trip): the eIM's poll timer is the full interval, not the retry's.
    "direct-notify-fail": {"trigger": {"profileDownloadData": ("activationCode", f"1${DP_ADDRESS}${MATCHING_ID}"), "eimTransactionId": EIM_TX},
                           "matching": MATCHING_ID, "result": "installed", "notify_status": 500},
    # The Other Notification stays (the SM-DP+ refuses it), then the eIM's next poll fails (HTTP 500): no
    # SM-DP+ session follows the failed poll, and the poll timer is the retry's
    # (URDOS_IPAE_RETRY_SECONDS), not the interval (SGP.32 v1.3 clause 3.7 step 2a: Notifications go out
    # after a session with the eIM; clause 3.3.1 step 10: a failed transfer counts towards the rollback).
    "direct-notify-poll-fail": {"trigger": {"profileDownloadData": ("activationCode", f"1${DP_ADDRESS}${MATCHING_ID}"), "eimTransactionId": EIM_TX},
                                "matching": MATCHING_ID, "result": "installed", "notify_status": 500, "poll_fails": True},
    # The profile's notificationAddress carries a port of 0 (UrdOS reads host[:port]): the Other
    # Notification is passed over, never owed, so no eIM sessions run back to back; it stays.
    "direct-notify-port0": {"trigger": {"profileDownloadData": ("activationCode", f"1${DP_ADDRESS}${MATCHING_ID}"), "eimTransactionId": EIM_TX},
                            "matching": MATCHING_ID, "result": "installed", "notify_address": DP_ADDRESS + ":0", "most": 2000},
    # The same with a port beyond 65535.
    "direct-notify-port-big": {"trigger": {"profileDownloadData": ("activationCode", f"1${DP_ADDRESS}${MATCHING_ID}"), "eimTransactionId": EIM_TX},
                               "matching": MATCHING_ID, "result": "installed", "notify_address": DP_ADDRESS + ":70000", "most": 2000},
    "direct-ppr2": {"trigger": {"profileDownloadData": ("activationCode", f"1${DP_ADDRESS}${MATCHING_ID}"), "eimTransactionId": EIM_TX},
                    "metadata": "WITH_PPR2", "rat": b"", "result": "error", "cancel": 3, "matching": MATCHING_ID},
}


def case_metadata(script: dict) -> bytes:
    """The StoreMetadataRequest of the case: #METADATA_<kind> of tests/sgp33_download.py, or #METADATA_OP_PROF1
    with its notificationAddress replaced by the case's "notify_address" (SGP.22 v2.7 clause 3.5, page 114: the
    sending "may be hampered by ... misconfiguration of the recipients address in the Profile Metadata")."""
    module = dl.sgp33_download
    if "notify_address" not in script:
        return module.metadata(script.get("metadata", "OP_PROF1"))
    value = module.metadata_value("OP_PROF1")
    value["notificationConfigurationInfo"] = [dict(entry, notificationAddress=script["notify_address"])
                                              for entry in value["notificationConfigurationInfo"]]
    der = module.v27().encode("StoreMetadataRequest", value)
    if module.v27().decode("StoreMetadataRequest", der)["notificationConfigurationInfo"][0]["notificationAddress"] != script["notify_address"]:
        raise RuntimeError("the case's notificationAddress lost in the encoding")
    return der


def dp_tls_material(work: pathlib.Path, host: str, role: str = "2.23.146.1.2.1.3", oid: str = DP_OID, stem: str = "dp_tls"):
    """A CERT.DP.TLS (SGP.22 v2.7 Table 14) under the SGP.26 Variant O test CI (NIST), for this test only, and its key; with
    role id-rspRole-ds-tls and the SM-DS's OID a CERT.DS.TLS (clause 4.5.2.1.0.7)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

    v = sgp33_lib.VARIANT
    ci_cert = x509.load_der_x509_certificate((v / "CI/CERT_CI_SIG_NIST.der").read_bytes())
    ci_key = serialization.load_pem_private_key((v / "CI/SK_CI_SIG_NIST.pem").read_bytes(), password=None)
    key = ec.generate_private_key(ec.SECP256R1())
    utc = datetime.timezone.utc
    subject = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ACME"), x509.NameAttribute(NameOID.COMMON_NAME, host)])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(ci_cert.subject).public_key(key.public_key())
            .serial_number(0x7E57).not_valid_before(datetime.datetime(2026, 1, 1, tzinfo=utc))
            .not_valid_after(datetime.datetime(2036, 1, 1, tzinfo=utc))
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(
                ci_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False,
                                         key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False),
                           critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]), critical=True)
            .add_extension(x509.CertificatePolicies([x509.PolicyInformation(ObjectIdentifier(role), None)]), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host), x509.RegisteredID(ObjectIdentifier(oid))]), critical=False)
            .sign(ci_key, hashes.SHA256()))
    chain = work / f"{stem}.pem"
    key_file = work / f"{stem}_key.pem"
    chain.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return str(chain), str(key_file)


class RspServer:
    """The SM-DP+: ES9+ in the ASN.1 binding over TLS (SGP.22 v2.7 clauses 2.6.6, 6.2 and 6.6), every request held to it."""

    host = DP_ADDRESS

    def __init__(self, rsp, smdp, tls_files, problems: list[str], script: dict, imei: str) -> None:
        self.rsp, self.smdp, self.problems, self.script, self.imei = rsp, smdp, problems, script, imei
        self.auth_cert, self.auth_key = smdp.pki.dpauth, smdp.pki.dpauth_key
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = self.context.maximum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(tls_files[0], tls_files[1])
        # SGP.22 v2.7 clause 2.6.6: "RSP Clients SHALL support the cipher suite (1)": the server offers that one alone.
        self.context.set_ciphers("ECDHE-ECDSA-AES128-GCM-SHA256")
        self.tls = None
        self.stream = b""
        self.log: list[str] = []
        self.pir = None
        self.cancel = None
        self.handshakes = 0
        self.tls_errors: list[str] = []
        # The Other Notifications the IPA delivered directly (SGP.32 v1.3 clause 3.7 step 2a), in order.
        self.others: list[dict] = []

    def closed(self) -> None:
        self.tls = None
        self.stream = b""

    def received(self, data: bytes) -> bytes:
        if self.tls is None:
            self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
            self.tls = self.context.wrap_bio(self.incoming, self.outgoing, server_side=True)
            self.handshaken = False
            self.handshakes += 1
        self.incoming.write(data)
        try:
            if not self.handshaken:
                self.tls.do_handshake()
                self.handshaken = True
            while True:
                try:
                    chunk = self.tls.read(16384)
                except ssl.SSLWantReadError:
                    break
                if not chunk:
                    break
                self.stream += chunk
                self.serve()
        except ssl.SSLWantReadError:
            pass
        except ssl.SSLZeroReturnError:
            try:
                self.tls.unwrap()
            except ssl.SSLError:
                pass
        except ssl.SSLError as error:
            self.tls_errors.append(str(error.reason))
        return self.outgoing.read()

    def serve(self) -> None:
        while True:
            end = self.stream.find(b"\r\n\r\n")
            if end < 0:
                return
            head = self.stream[:end + 4]
            fields = http.client.parse_headers(io.BytesIO(head.split(b"\r\n", 1)[1]))
            length = int(fields["Content-Length"])
            if len(self.stream) < end + 4 + length:
                return
            body = self.stream[end + 4:end + 4 + length]
            self.stream = self.stream[end + 4 + length:]
            # SGP.22 v2.7 clause 6.6.1 (the request line, Host, the generic path) and clause 6.2 (User-Agent of an LPA in the
            # eUICC, X-Admin-Protocol of the LPA's SGP.22 version, the ASN.1 binding's Content-Type).
            if not head.startswith(b"POST /gsma/rsp2/asn1 HTTP/1.1\r\n") or fields["Host"] != self.host or \
                    fields["User-Agent"] != "gsma-rsp-lpae" or fields["X-Admin-Protocol"] != "gsma/rsp/v2.7.0" or \
                    fields["Content-Type"] != "application/x-gsma-rsp-asn1":
                self.problems.append(f"SM-DP+: a request head that is not SGP.22 clause 6.6.1's: {head!r}")
            status, answer = self.es9(body)
            if status == 204:
                text = b"HTTP/1.1 204 No Content\r\nX-Admin-Protocol: gsma/rsp/v2.7.0\r\n\r\n"
            elif status != 200:
                text = f"HTTP/1.1 {status} Error\r\nX-Admin-Protocol: gsma/rsp/v2.7.0\r\nContent-Length: 0\r\n\r\n".encode()
            else:
                text = (f"HTTP/1.1 200 OK\r\nX-Admin-Protocol: gsma/rsp/v2.7.0\r\nContent-Type: application/x-gsma-rsp-asn1\r\n"
                        f"Content-Length: {len(answer)}\r\n\r\n").encode() + answer
            self.tls.write(text)

    def encode(self, kind: str, value) -> bytes:
        return self.rsp.encode("RemoteProfileProvisioningResponse", (kind, value))

    def es9(self, body: bytes) -> tuple[int, bytes]:
        try:
            kind, value = self.rsp.decode("RemoteProfileProvisioningRequest", body)
        except Exception as error:  # noqa: BLE001
            self.problems.append(f"SM-DP+: a request that is no RemoteProfileProvisioningRequest: {body[:24].hex()} ({error})")
            return 200, b""
        # The request is held to asn1tools' writing, but AuthenticateClient: pySim's module has a later SGP.22 version's
        # AuthenticateServerResponse (euiccSigned1's members), so its writing of the eUICC's own octets differs; those are
        # held by the signature over them instead (euiccSignature1, below).
        if kind != "authenticateClientRequest" and self.rsp.encode("RemoteProfileProvisioningRequest", (kind, value)) != body:
            self.problems.append(f"{self.host}: {kind} not DER as asn1tools writes it")
        self.log.append(kind)
        return getattr(self, "on_" + kind)(value, body)

    def on_initiateAuthenticationRequest(self, value, body):
        smdp = self.smdp
        if value["smdpAddress"] != self.host:
            self.problems.append(f"InitiateAuthentication: smdpAddress {value['smdpAddress']!r}, not {self.host!r}")
        if smdp.pki.ci_id not in value["euiccInfo1"].get("euiccCiPKIdListForSigning", []):
            self.problems.append("InitiateAuthentication: euiccInfo1 without the CI")
        smdp.transaction_id = smdp.random(16)
        signed1 = {"transactionId": smdp.transaction_id, "euiccChallenge": value["euiccChallenge"], "serverAddress": self.host,
                   "serverChallenge": smdp.random(16)}
        self.signed1 = signed1
        signature = dl.sgp33_download.sign(self.auth_key, self.rsp.encode("ServerSigned1", signed1))
        ok = {"transactionId": smdp.transaction_id, "serverSigned1": signed1, "serverSignature1": signature,
              "euiccCiPKIdToBeUsed": smdp.pki.ci_id, "serverCertificate": self.rsp.decode("Certificate", self.auth_cert)}
        return 200, self.encode("initiateAuthenticationResponse", ("initiateAuthenticationOk", ok))

    def on_authenticateClientRequest(self, value, body):
        from pySim.utils import swap_nibbles

        smdp = self.smdp
        if value["transactionId"] != smdp.transaction_id:
            self.problems.append("AuthenticateClient: not the TransactionID")
        kind, ok = value["authenticateServerResponse"]
        if kind != "authenticateResponseOk":
            self.problems.append(f"AuthenticateClient: {kind}")
            return 200, self.encode("authenticateClientResponseEs9", ("authenticateClientError", 127))
        members = dl.children(dl.inner(dl.inner(body)))
        # AuthenticateClientRequest ::= [59] SEQUENCE { transactionId [0], authenticateServerResponse [56], useMatchingIdForAcr
        # NULL OPTIONAL } (SGP.22 v2.7 clause 6.6.2.2): the first two, in 'A2'.
        if body[:1] != b"\xA2" or [t for t, _w in members] != [0x80, 0xBF38]:
            self.problems.append(f"AuthenticateClient: members {[hex(t) for t, _w in members]}")
        response = [w for t, w in members if t == 0xBF38][0]
        if not dl.sgp33_download.verifies(smdp.euicc_key, ok["euiccSignature1"], sgp33_lib.first_inner(sgp33_lib.first_inner(response))):
            self.problems.append("AuthenticateClient: euiccSignature1 does not verify with CERT.EUICC.ECDSA")
        # Step 5: the IPA's own ctxParams1, the MatchingID the Activation Code Token.
        want = {"deviceInfo": {"tac": bytes.fromhex(swap_nibbles(self.imei[:8])), "deviceCapabilities": {}}}
        if self.script.get("matching") is not None:
            want["matchingId"] = self.script["matching"]
        e1 = ok["euiccSigned1"]
        if e1.get("serverChallenge") != self.signed1["serverChallenge"] or e1.get("ctxParams1") != ("ctxParamsForCommonAuthentication", want):
            self.problems.append(f"AuthenticateClient: ctxParams1 {e1.get('ctxParams1')} is not the IPA's {want}")
        smdp.euicc_signature1 = ok["euiccSignature1"]
        signed2 = {"transactionId": smdp.transaction_id, "ccRequiredFlag": False}
        signed2_der = self.rsp.encode("SmdpSigned2", signed2)
        smdp.smdp_signature2_tlv = dl.tlv(0x5F37, dl.sgp33_download.sign(smdp.pki.dppb_key, signed2_der + dl.tlv(0x5F37, smdp.euicc_signature1)))
        # AuthenticateClientOk of SGP.22 v2.7 clause 6.6.2.2 (page 253): transactionId [0], profileMetaData [37], smdpSigned2,
        # smdpSignature2 '5F37', smdpCertificate; written here by hand, pySim's module having a later version's member list.
        meta = dl.sgp33_download.metadata(self.script.get("metadata", "OP_PROF1"))
        ok2 = (dl.tlv(0x80, smdp.transaction_id) + meta + signed2_der + smdp.smdp_signature2_tlv + smdp.pki.dppb)
        return 200, dl.tlv(0xA2, dl.tlv(0xBF3B, dl.tlv(0xA0, ok2)))

    def on_getBoundProfilePackageRequest(self, value, body):
        smdp = self.smdp
        kind, ok = value["prepareDownloadResponse"]
        if value["transactionId"] != smdp.transaction_id or kind != "downloadResponseOk":
            self.problems.append(f"GetBoundProfilePackage: {kind}")
            return 200, self.encode("getBoundProfilePackageResponse", ("getBoundProfilePackageError", 127))
        response = [w for t, w in dl.children(dl.inner(dl.inner(body))) if t == 0xBF21][0]
        signed = sgp33_lib.first_inner(sgp33_lib.first_inner(response))
        if not dl.sgp33_download.verifies(smdp.euicc_key, ok["euiccSignature2"], signed + smdp.smdp_signature2_tlv):
            self.problems.append("GetBoundProfilePackage: euiccSignature2 does not verify")
        smdp.euicc_otpk = ok["euiccSigned2"]["euiccOtpk"]
        bpp = smdp.generate_bpp(init_sc="PROF1", meta=case_metadata(self.script),
                                upp_der=dl.sgp33_download.upp(1))
        answer = dl.tlv(0xA2, dl.tlv(0xBF3A, dl.tlv(0xA0, dl.tlv(0x80, smdp.transaction_id) + bpp.whole)))
        self.rsp.decode("RemoteProfileProvisioningResponse", answer)
        return 200, answer

    def on_handleNotification(self, value, body):
        # HandleNotification ::= [61] SEQUENCE { pendingNotification } (clause 6.6.2.4): 'A2' 'BF3D' 'A0' then the result.
        whole = dl.inner(dl.inner(dl.inner(body)))
        kind, _note = value["pendingNotification"]
        if kind == "otherSignedNotification":
            # An Other Notification of a profile whose notificationAddress is this SM-DP+, on a session of
            # its own after the eIM's (SGP.22 v2.7 clause 3.5: one by one, lowest sequence number first).
            meta = _note["tbsOtherNotification"]
            if meta.get("notificationAddress") != DP_ADDRESS:
                self.problems.append(f"SM-DP+ HandleNotification for {meta.get('notificationAddress')!r}")
            if self.others and meta["seqNumber"] <= self.others[-1]["seqNumber"]:
                self.problems.append("SM-DP+ HandleNotification: not lowest sequence number first")
            self.others.append(meta)
            if self.script.get("notify_status"):
                # The SM-DP+ does not take it (an error status): the Notification stays on the eUICC.
                return self.script["notify_status"], b""
        elif kind != "profileInstallationResult":
            self.problems.append(f"SM-DP+ HandleNotification: {kind}")
        else:
            problems, info = self.smdp.check_pir(whole, "PIR", ("success",), iccid=dl.sgp33_download.ANY)
            self.problems.extend(problems)
            self.pir = whole
        return 204, b""

    def on_cancelSessionRequestEs9(self, value, body):
        self.cancel = value
        kind, ok = value["cancelSessionResponse"]
        if kind != "cancelSessionResponseOk":
            self.problems.append(f"SM-DP+ CancelSession: {kind}")
        return 200, self.encode("cancelSessionResponseEs9", ("cancelSessionOk", {}))


class SmdsServer(RspServer):
    """A106: the Root SM-DS, ES11 in the ASN.1 binding (SGP.22 v2.7 clauses 6.6.2.6 and 6.6.2.7), CERT.DSauth.ECDSA of SGP.26."""

    host = DS_ADDRESS

    def __init__(self, rsp, smdp, tls_files, problems: list[str], script: dict, imei: str) -> None:
        super().__init__(rsp, smdp, tls_files, problems, script, imei)
        from cryptography.hazmat.primitives import serialization

        v = sgp33_lib.VARIANT
        self.auth_cert = (v / "SM-DS/SM_DSauth/CERT_S_SM_DSauth_VARO_SIG_NIST.der").read_bytes()
        self.auth_key = serialization.load_pem_private_key((v / "SM-DS/SM_DSauth/SK_S_SM_DSauth_SIG_NIST.pem").read_bytes(), None)
        self.context.set_ciphers("ECDHE-ECDSA-AES128-GCM-SHA256")

    def on_authenticateClientRequest(self, value, body):
        from pySim.utils import swap_nibbles

        smdp = self.smdp
        kind, ok = value["authenticateServerResponse"]
        if value["transactionId"] != smdp.transaction_id or kind != "authenticateResponseOk":
            self.problems.append(f"ES11.AuthenticateClient: {kind}")
            return 200, self.encode("authenticateClientResponseEs11", ("authenticateClientError", 127))
        response = [w for t, w in dl.children(dl.inner(dl.inner(body))) if t == 0xBF38][0]
        if not dl.sgp33_download.verifies(smdp.euicc_key, ok["euiccSignature1"], sgp33_lib.first_inner(sgp33_lib.first_inner(response))):
            self.problems.append("ES11.AuthenticateClient: euiccSignature1 does not verify with CERT.EUICC.ECDSA")
        # SGP.22 v2.7 clause 3.6.2 step 1, case (a): "the MatchingID SHALL be missing".
        want = {"deviceInfo": {"tac": bytes.fromhex(swap_nibbles(self.imei[:8])), "deviceCapabilities": {}}}
        if ok["euiccSigned1"].get("ctxParams1") != ("ctxParamsForCommonAuthentication", want):
            self.problems.append(f"ES11.AuthenticateClient: ctxParams1 {ok['euiccSigned1'].get('ctxParams1')} is not {want}")
        entries = [{"eventId": e, "rspServerAddress": a} for e, a in self.script.get("events", [])]
        return 200, self.encode("authenticateClientResponseEs11", ("authenticateClientOk", {"transactionId": smdp.transaction_id,
                                                                                          "eventEntries": entries}))


class FailingEim(dl.Eim):
    """The eIM of tests/test_ipae_download.py that, once `failing` is set, answers
    every request with HTTP 500 (the IPAe ends the session as failed) and is done."""

    failing = False
    failed = 0

    def serve(self) -> None:
        if not self.failing:
            return super().serve()
        end = self.stream.find(b"\r\n\r\n")
        if end < 0:
            return None
        self.stream = b""
        self.failed += 1
        self.done = True
        self.tls.write(b"HTTP/1.1 500 Internal Server Error\r\nX-Admin-Protocol: gsma/rsp/v1.3.0\r\nContent-Length: 0\r\n\r\n")
        return None


class Router:
    """What the device's TCP channel reaches, by the address it was opened to: the eIM's or the SM-DP+'s."""

    def __init__(self, eim, dp, ds) -> None:
        self.eim, self.dp, self.ds, self.device = eim, dp, ds, None
        self.bpp = None
        self.times: dict[str, int] = {}

    def target(self):
        channel = self.device.channels.get(1)
        if channel is not None and channel.address == DS_IP:
            return self.ds
        return self.dp if channel is not None and channel.address == DP_IP else self.eim

    def received(self, data: bytes) -> bytes:
        out = self.target().received(data)
        # The device's clock when the trigger went out and when the result came: no timer may run in between (the next
        # part of the download starts at once, urdos_ipae_esipa.hop_owed).
        if self.eim.served_trigger and "trigger" not in self.times:
            self.times["trigger"] = self.device.now
        if self.eim.pdtr is not None and "result" not in self.times:
            self.times["result"] = self.device.now
        return out

    def closed(self) -> None:
        self.eim.closed()
        self.dp.closed()
        self.ds.closed()

    @property
    def done(self) -> bool:
        return self.eim.done and (self.eim.pdtr is not None or self.eim.result_expected is False)


class Opened(dict):
    """The device's channels, each opening noted (protocol, address, port) for the case's trace."""

    def __init__(self, trace: list[str]) -> None:
        super().__init__()
        self.trace = trace

    def __setitem__(self, key, channel) -> None:
        self.trace.append(f"open {channel.protocol} {'.'.join(str(b) for b in channel.address)}:{channel.port}")
        super().__setitem__(key, channel)


class DirectDevice(dl.Device):
    def __init__(self, *args) -> None:
        super().__init__(*args)
        self.trace: list[str] = []
        self.channels = Opened(self.trace)

    def fetch(self) -> None:
        # Each TIMER MANAGEMENT of the poll's timer (identifier 1; the watchdog is 2) in the trace, then the
        # command handled by tests/test_ipae_download.py's terminal, its FETCH answered once with what was fetched.
        card = self.card
        command, sw = card._raw(bytes([0x80, 0x12, 0x00, 0x00, self.sw & 0xFF]))
        if sw == 0x9000 and command and command[0] == 0xD0:
            _tag, start, length, _end = dl.read_tlv(command)
            objects = dl.comprehension(command[start:start + length])
            if objects[0x01][1] == 0x27 and objects.get(0x24, b"\x00")[:1] == b"\x01":
                if objects[0x01][2] == 0 and 0x25 in objects:
                    # Timer value (TS 102 223 v18.3 clause 8.38): hours, minutes, seconds, each in semi-octets swapped.
                    semi = lambda b: (b & 0x0F) * 10 + (b >> 4)  # noqa: E731
                    v = objects[0x25]
                    self.trace.append(f"timer1 start {semi(v[0]) * 3600 + semi(v[1]) * 60 + semi(v[2])}")
                else:
                    self.trace.append("timer1 stop")

        def once(_apdu: bytes):
            del card._raw
            return command, sw

        card._raw = once
        super().fetch()

    def dns(self, query: bytes) -> bytes:
        import dns.message

        q = dns.message.from_wire(query)
        name = q.question[0].name.to_text().rstrip(".")
        self.trace.append(f"dns {name}")
        address = {DP_ADDRESS: "192.0.2.5", DS_ADDRESS: "192.0.2.6"}.get(name, "192.0.2.4")
        # The answer to the question asked (ipae_reference.response answers the eIM's question alone).
        import dns.rrset

        r = dns.message.make_response(q)
        r.answer.append(dns.rrset.from_text(name + ".", 300, "IN", "A", address))
        return r.to_wire()


def run_case(name: str, case: dict, mkimage: str, host: str, work: pathlib.Path, asn1, rsp, ref) -> list[str]:
    problems: list[str] = []
    flash, identity = sgp33_lib.card_image(mkimage, work, **({"rat": case["rat"]} if "rat" in case else {}))
    ipad = sgp33_lib.Ipad(host, flash)
    card = ipad.card
    try:
        smdp = dl.sgp33_download.Smdp(ipad, identity, curve="NIST", seed=f"ipae direct {name}")
        tls_files, tls_spki = dl.tls_material(work)
        for label, apdu in (("TERMINAL CAPABILITY", dl.CAPABILITY_IPAD), ("TERMINAL PROFILE", dl.PROFILE)):
            _d, sw = card.send(apdu)
            if label == "TERMINAL PROFILE" and sw >> 8 == 0x91:
                sw = dl.os_event_list(card, ref, sw)
            if sw != 0x9000:
                return [f"{label} answered {sw:04X}"]
        problems += ipad.open_channel_and_select_isdr()
        # An eIM that does not indicate indirectProfileDownload: the IPA runs the download itself (clause 3.2.3.1).
        _d, sw = ipad.store_data_script(dl.add_initial_eim(asn1, tls_spki, smdp.pki.ci_id, False))
        if sw != 0x9000:
            return problems + [f"AddInitialEim answered {sw:04X}"]
        eim = FailingEim(asn1, rsp, smdp, tls_files, case["trigger"], problems, case)
        eim.imei = ref.IMEI
        eim.result_expected = case["result"] != "invalid"
        dp = RspServer(rsp, smdp, dp_tls_material(work, case.get("tls_host", DP_ADDRESS)), problems, case, ref.IMEI)
        ds = SmdsServer(rsp, smdp, dp_tls_material(work, DS_ADDRESS, "2.23.146.1.2.1.6", DS_OID, "ds_tls"), problems, case, ref.IMEI)
        router = Router(eim, dp, ds)
        device = DirectDevice(card, ref, router, [])
        router.device = device
        activation = asn1.encode("IpaeActivationRequest", {"ipaeOption": (b"\x80", 1)})
        raw, sw = card._raw(bytes([ipad.cla(0x80), 0xE2, 0x91, 0x00, len(activation)]) + activation)
        if sw >> 8 == 0x61:
            raw, sw = card._raw(bytes([ipad.cla(0x00), 0xC0, 0x00, 0x00, sw & 0xFF]))
        device.sw = sw
        steps = device.run(case.get("most", 20000))
        eim_sessions = sum(1 for t in device.trace if t == "open tcp 192.0.2.4:443")
        problems += judge(name, case, eim, dp, ipad, rsp, smdp)
        if case.get("notify_status") and device.timers.get(1, 0) - device.now < 3000:
            # The poll timer is the eIM attempt's interval (3600 s): the refused Notification's session is no poll, it arms no
            # timer and counts no failure (a failed poll's timer would be 60 s).
            problems.append(f"{name}: after the refused Notification the poll timer is {device.timers.get(1, 0) - device.now} s")
        problems += judge_timers(name, case, device, dp)
        if case.get("notify_address") and eim_sessions > 3:
            # The trigger's session, the result's, the last poll's: no more.
            problems.append(f"{name}: {eim_sessions} eIM sessions for an Other Notification out of reach ({steps} steps): back to back")
        if case.get("poll_fails"):
            # Known defect 1: the next poll fails; no SM-DP+ session after it, and the timer is the retry's.
            others, opens = len(dp.others), len(device.trace)
            eim.failing, eim.done = True, False
            more = device.run(2000)
            steps += more
            after = device.trace[opens:]
            if eim.failed != 1:
                problems.append(f"{name}: the failing poll was not made ({eim.failed} answered 500): {after}")
            if len(dp.others) != others or any(t == "open tcp 192.0.2.5:443" for t in after):
                problems.append(f"{name}: an SM-DP+ session after the failed poll (clause 3.7 needs a session with the eIM): {after}")
            # The last TIMER MANAGEMENT of timer 1 after the failed poll is the retry's (URDOS_IPAE_RETRY_SECONDS, 60 s), not
            # the interval an SM-DP+ session's ARM would put in its place (the device's clock moves when a timer fires, so the
            # value is read from the command).
            starts = [t for t in after if t.startswith("timer1 start")]
            if not starts or starts[-1] != "timer1 start 60":
                problems.append(f"{name}: after the failed poll the timer is {starts[-1:] or None}, not the retry's 60 s: {after}")
        if case.get("smds") and ds.log[:2] != ["initiateAuthenticationRequest", "authenticateClientRequest"]:
            problems.append(f"{name}: the SM-DS's session was {ds.log}")
        if not case.get("smds") and ds.handshakes:
            problems.append(f"{name}: the SM-DS was contacted")
        if case["result"] != "invalid" and router.times.get("result") != router.times.get("trigger"):
            problems.append(f"{name}: a timer ran between the trigger and the result: {router.times}")
        print(f"  {name}: {steps} steps; eIM {eim.log}; SM-DS {ds.log}; SM-DP+ {dp.log}")
        if os.environ.get("URDOS_IPAE_DIRECT_TRACE") or problems:
            print(f"    trace: {device.trace}")
            print(f"    commands: {' '.join(f'{k:02X}' for k in device.commands)}")
            print(f"    tls errors: SM-DP+ {dp.tls_errors} SM-DS {ds.tls_errors}; result {eim.pdtr}")
    finally:
        card.close()
    return problems


def judge_timers(name, case, device, dp) -> list[str]:
    """The SM-DP+'s session for the Other Notifications is no poll: between the eIM's last
    session and it no TIMER MANAGEMENT (the poll's timer runs as the eIM's attempt armed it)."""
    if not dp.others:
        return []
    trace = device.trace
    dp_opens = [k for k, t in enumerate(trace) if t == "open tcp 192.0.2.5:443"]
    eim_opens = [k for k, t in enumerate(trace) if t == "open tcp 192.0.2.4:443" and k < dp_opens[-1]]
    if not eim_opens:
        return [f"{name}: no eIM session before the Notification's SM-DP+ session: {trace}"]
    between = [t for t in trace[eim_opens[-1]:dp_opens[-1]] if t.startswith("timer")]
    if between:
        return [f"{name}: the Notification's SM-DP+ session armed the poll's timer again ({between}): {trace[eim_opens[-1]:dp_opens[-1] + 1]}"]
    return []


def judge(name, case, eim, dp, ipad, rsp, smdp) -> list[str]:
    problems: list[str] = []
    result = case["result"]
    if result == "invalid":
        # Step 3: invalidPackageFormat to the eIM (EimPackageResult's error), no SM-DP+ contacted.
        if dp.handshakes != 0:
            problems.append(f"{name}: the SM-DP+ was contacted ({dp.log})")
        if "provideEimPackageResult" not in eim.log:
            problems.append(f"{name}: no eIM Package Result for the refused trigger ({eim.log})")
        return problems
    if eim.pdtr is None:
        return problems + [f"{name}: no ProfileDownloadTriggerResult to the eIM (step 13): eIM {eim.log}, SM-DP+ {dp.log}"]
    kind, value = eim.pdtr["eimPackageResult"]
    data = value.get("profileDownloadTriggerResultData", (None, None)) if kind == "profileDownloadTriggerResult" else (None, None)
    if value.get("eimTransactionId") != case["trigger"].get("eimTransactionId"):
        problems.append(f"{name}: the result's eimTransactionId is not the trigger's (clause 2.11.2.3)")
    if result == "installed":
        if dp.log[:4] != ["initiateAuthenticationRequest", "authenticateClientRequest", "getBoundProfilePackageRequest", "handleNotification"]:
            problems.append(f"{name}: the SM-DP+'s session was {dp.log}")
        # SGP.32 v1.3 clause 3.7 step 2a: the profile's install Notification (its metadata names this SM-DP+ for every
        # operation, tests/sgp33_download.py notif_all) goes to the SM-DP+ after the eIM's result, never to the eIM.
        if case.get("notify_address"):
            if dp.others or dp.log[4:]:
                problems.append(f"{name}: the SM-DP+ was asked for an Other Notification out of reach: {dp.log[4:]}")
        elif case.get("notify_status"):
            if len(dp.others) != 1:
                problems.append(f"{name}: {len(dp.others)} Other Notifications tried at the SM-DP+ that refuses them, not one")
        elif dp.log[4:] != ["handleNotification"] * len(dp.others) or not dp.others:
            problems.append(f"{name}: the Other Notifications to the SM-DP+: {dp.log[4:]}, {dp.others}")
        elif dp.others[0]["profileManagementOperation"][0][:1] != b"\x80":
            problems.append(f"{name}: the first Other Notification is not notificationInstall: {dp.others[0]}")
        if any(note[:1] == b"\x30" for note in eim.notifications):
            problems.append(f"{name}: the eIM got an Other Notification (it goes to the SM-DP+, clause 3.7 step 2a)")
        if data[0] != "profileInstallationResult" or dp.pir is None:
            problems.append(f"{name}: the result is {data[0]}, the SM-DP+'s notification {dp.pir is not None}")
        else:
            whole = rsp.encode("ProfileInstallationResult", data[1])
            if whole != dp.pir:
                problems.append(f"{name}: the eIM's Profile Installation Result is not the one the SM-DP+ got")
        data_, sw = ipad.store_data_script(rsp.encode("ProfileInfoListRequest", {"searchCriteria": ("iccid", dl.sgp33_download.ICCID_OP_PROF1)}))
        kind_, profiles = rsp.decode("ProfileInfoListResponse", data_) if sw == 0x9000 else (None, [])
        if kind_ != "profileInfoListOk" or len(profiles) != 1:
            problems.append(f"{name}: GetProfilesInfo after the download: {kind_} {profiles}")
        data_, sw = ipad.store_data_script(rsp.encode("RetrieveNotificationsListRequest", {}))
        kind_, records = rsp.decode("RetrieveNotificationsListResponse", data_) if sw == 0x9000 else (None, None)
        if kind_ == "notificationList" and any(r[0] == "profileInstallationResult" for r in records):
            problems.append(f"{name}: the Profile Installation Result's record is left after the eIM's 204")
        left = kind_ == "notificationList" and any(r[0] == "otherSignedNotification" for r in records)
        kept = bool(case.get("notify_status") or case.get("notify_address"))
        if left != kept:
            problems.append(f"{name}: an Other Notification's record left {left}, refused or out of reach {kept} (clause 3.7 step 3)")
        # The result went to the eIM once, in the ProfileDownloadTriggerResult: a record left behind would go again as a
        # pending Notification of the eIM's next request (and its 204 would hide that it was left).
        if eim.pir is not None:
            problems.append(f"{name}: the eIM got the Profile Installation Result again: {eim.log}")
        return problems
    # An error: profileDownloadError undefinedError (clause 2.11.2.3), no profile, and where the clause cancels, ES9+.CancelSession.
    if data[0] != "profileDownloadError" or data[1].get("profileDownloadErrorReason") != 127:
        problems.append(f"{name}: the result is {data}")
    if case.get("stops_at") is not None and dp.log != [case["stops_at"]]:
        problems.append(f"{name}: the SM-DP+'s session was {dp.log}, not stopped after {case['stops_at']}")
    if case.get("stops_at", "x") is None and dp.log:
        problems.append(f"{name}: requests reached the SM-DP+ over a refused TLS session: {dp.log}")
    if case.get("tls_host") and (not dp.tls_errors or dp.handshakes == 0):
        problems.append(f"{name}: the SM-DP+'s TLS for another name was not refused by the IPAe ({dp.handshakes} handshakes)")
    if "cancel" in case:
        reason = dp.cancel["cancelSessionResponse"][1]["euiccCancelSessionSigned"]["reason"] if dp.cancel else None
        if reason != case["cancel"]:
            problems.append(f"{name}: ES9+.CancelSession reason {reason}, not {case['cancel']}")
        if eim.cancel is not None:
            problems.append(f"{name}: the SM-DP+'s cancellation went to the eIM too: {eim.log}")
    if dp.pir is not None:
        problems.append(f"{name}: a Profile Installation Result where none was made")
    return problems


def main(argv: list[str]) -> int:
    if len(argv) < 4:
        print(__doc__)
        return 2
    mkimage, host, work = argv[1], argv[2], pathlib.Path(argv[3])
    names = argv[4:] or list(CASES)
    try:
        import sgp33_download as module  # noqa: PLC0415
        dl.sgp33_download = module
        codec = load("urdos_eim_codec_vectors", ROOT / "tools/vectors/eim_codec.py")
        sgp32 = dl.LIBRARY / "_assets/SGP.32-v1.3/SGP.32-v1.3.asn1"
        if not sgp32.exists() or not dl.PYSIM_RSP.exists():
            raise sgp33_lib.Unavailable("the SGP.32 v1.3 module or pySim's rsp folder")
        asn1, _parsed = codec.load(dl.PYSIM_RSP, sgp32)
        rsp = module.rsp()
        ref = load("urdos_ipae_reference", ROOT / "tests/ipae_reference.py")
    except (sgp33_lib.Unavailable, ImportError) as missing:
        print(f"skipped: {missing}")
        return SKIP
    work.mkdir(parents=True, exist_ok=True)
    total = 0
    for name in names:
        with tempfile.TemporaryDirectory(dir=work) as scratch:
            problems = run_case(name, CASES[name], mkimage, host, pathlib.Path(scratch), asn1, rsp, ref)
        for problem in problems:
            print("PROBLEM", problem)
        print(f"{name}: {'held' if not problems else 'FAILED'}")
        total += len(problems)
    print(f"the direct download through the IPAe: {len(names)} cases, {total} problems")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
