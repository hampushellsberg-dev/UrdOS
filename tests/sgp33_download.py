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

"""UrdOS: a simulated S_SM-DP+ for the SGP.33-1 v1.2 download cases (tests/test_sgp33_download.py).

It takes the card through the Common Mutual Authentication (AuthenticateServer), PrepareDownload and the Bound Profile
Package (LoadBoundProfilePackage) as SGP.23 v1.14 has them, with the SGP.26 Variant O keys of either curve, and builds
the profile packages of SGP.23 v1.14 Annex E with pySim's SAIP module. SGP.33-1 v1.2 clause 4.2 (page 25): the S_LPAd
of SGP.23 is played by the S_IPAd (tests/sgp33_lib.py's Ipad, with TERMINAL_CAPABILITY_IPAd).

Everything the card is held to comes from the documents or is computed here: the session keys (pySim's BSP, SGP.22
v2.7 clause 2.6.4 and Annex G), the signatures the card makes (verified with the public key of the card's certificate
over the octets the card sent, never over a re-encoding), the expected answers (encoded from SGP.23 v1.14 Annex D's
values with the tree's ASN.1 module of SGP.22 v2.7, tools/vectors/es10_profile_v27.asn, or pySim's).

The API, in the order a case uses it:

    smdp = Smdp(ipad, identity, curve="NIST", seed="...")   # "BRP" for brainpoolP256r1; seed makes every choice repeatable
    problems = common_initial_state(ipad)                     # SGP.33-1 v1.2 Annex G.1.1 and G.1.6 through the card's functions
    problems += smdp.mutual_authentication()                  # #GET_EUICC_INFO1, #GET_EUICC_CHALLENGE, #AUTHENTICATE_SMDP
    data, sw = smdp.prepare_download("NO_CC")                 # #PREP_DOWNLOAD_<kind> of Annex D.3.1
    problems += smdp.check_prepare_ok(data, sw, step)         # #R_PREP_DOWNLOAD_NO_CC (cc=True: _WITH_CC); check_prepare_error
    bpp = smdp.generate_bpp(init_sc="PROF1", conf="PROF1", meta=metadata("OP_PROF1"), ppk=None, upp_der=upp(1), override=None)
    out = smdp.script(bpp.seg_a1)                             # MTD_STORE_DATA_SCRIPT over one segment array
    problems += expect_no_data(out, step)                     # or: pir, more = expect_data_last(out, step) / expect_data_one
    more, info = smdp.check_pir(pir, step, ("success",), iccid=ICCID_OP_PROF1)   # info: seqNumber, aid

Every random value (transaction identifiers, challenges, one-time keys, PPKs) is drawn from the seed and the S_SM-DP+'s
ECDSA signatures are deterministic (RFC 6979), so a run with the same card answers sends the same commands: the replay
of tests/test_sgp33_download.py feeds recorded answers back.
"""
from __future__ import annotations

import hashlib
import pathlib
import random
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import sgp33_lib  # noqa: E402

ROOT = sgp33_lib.ROOT
V27_MODULE = ROOT / "tools/vectors/es10_profile_v27.asn"
import os  # noqa: E402

# SGP.23 Annex H's icons, beside the SGP.26 certificates in the same checkout (or where URDOS_SGP23_ICONS says).
ICONS = pathlib.Path(os.environ.get("URDOS_SGP23_ICONS", sgp33_lib.SGP26.parents[min(2, len(sgp33_lib.SGP26.parents) - 1)] / "docs/tel-docs/converted/_assets/SGP.23-v1.16/AnnexH_Icons"))

# ---- SGP.23 v1.14 Annex A.1 (pages 660 to 673) ------------------------------------------------------------------
TEST_DP_ADDRESS1 = "testsmdpplus1.example.com"
HOST_ID = bytes.fromhex("47534D4120534D2D5858")  # 'GSMA SM-XX'
KEY_TYPE = 0x88
KEY_LENGTH = 0x10
INVALID_KEY_TYPE = 0x80
# The key type of the profiles' SCP80 keys: Annex E's '80' (DES) and the AES the tests load instead (profile_elements).
ANNEX_KEY_TYPE, SCP80_KEY_TYPE = 0x80, 0x88
REMOTE_OP_ID_INSTALL = 1
INVALID_REMOTE_OP_ID = 8
S_SM_DP_OID = "2.999.10"
ICCID_OP_PROF1 = bytes.fromhex("989209012143658709F5")
ICCID_OP_PROF2 = bytes.fromhex("989209013254769810F9")
ICCID_OP_PROF9 = bytes.fromhex("989209012143658776F5")
IMSI_OP_PROF1 = bytes.fromhex("082999181132547698")
IMSI_OP_PROF2 = bytes.fromhex("082999281132547697")
IMSI_OP_PROF9 = bytes.fromhex("082999984365870921")
MCC_MNC1 = bytes.fromhex("92F918")
MCC_MNC2 = bytes.fromhex("92F928")
MCC_MNC9 = bytes.fromhex("92F998")
MCC_MNC_WILDCARD = bytes.fromhex("92F9EE")
GID1 = bytes.fromhex("47534D41")
GID2 = bytes.fromhex("525350FF")
EF_UST1 = bytes.fromhex("0A2E148CE73204000000000000")  # services 17 and 18 not available
EF_UST2 = bytes.fromhex("0A2E178CE73204000000000000")  # services 17 and 18 available
SP_NAME1 = "SP Name 1"
SP_NAME9 = "SP Name 9"
NAME_OP_PROF1 = "Operational Profile Name 1"
NAME_OP_PROF9 = "Operational Profile Name 9"
PO1_PIN1 = bytes.fromhex("32343638FFFFFFFF")
CONFIRMATION_CODE1 = b"0102030405"
MNO_SCP80_AUTH_KEY = bytes.fromhex("112233445566778899AABBCCDDEEFF10")
MNO_SCP80_DATA_ENC_KEY = bytes.fromhex("99AABBCCDDEEFF101122334455667788")
MNO_SCP80_ENC_KEY = bytes.fromhex("66778899AABBCCDD11223344 55EEFF10".replace(" ", ""))
SSD_AID = bytes.fromhex("A00000055910100102736456616C7565")
USIM_AID = bytes.fromhex("A0000000871002FF33FF018900000100")
PPK_ENC_INV_SIZE = bytes.fromhex("0102030405060708090A0B0C0D0E0F100D0E0F100D0E0F10")
PPK_INIT_MAC_INV_SIZE = bytes.fromhex("050A040B030C020D010E000F090108020901080209010802")
PPK_MAC_INV_SIZE = bytes.fromhex("010E000F0901080205 0A040B030C020D030C020D030C020D".replace(" ", ""))
UNKNOWN_BPP_SEGMENT = bytes.fromhex("C9050102030405")
# '0x01 02 03...77' and '...78': dpProprietaryData of 128 and of 129 octets with dpOid #S_SM_DP+_OID.
ADDITIONAL_SMDP_DATA_MAX_LENGTH = bytes(range(1, 0x78))
ADDITIONAL_SMDP_DATA_EXCEEDED_MAX = bytes(range(1, 0x79))
# VendorSpecificExtension: vendorOid 2.999.16 / 2.999.17, vendorSpecificData 'C1020304' / '02020202'.
VENDOR_SPECIFIC_EXTENSION1 = ("2.999.16", bytes.fromhex("C1020304"))
VENDOR_SPECIFIC_EXTENSION2 = ("2.999.17", bytes.fromhex("02020202"))
# Annex B (page 684): the ISD-P AID range, the last octet '00' (SGP.02).
ISD_P_AID_LOW = bytes.fromhex("A0000005591010FFFFFFFF8900001000")
ISD_P_AID_HIGH = bytes.fromhex("A0000005591010FFFFFFFF8900FFFF00")
# Annex A.1: #SIMA_RESULT_OK EUICCResponse ::= { peStatus { {status ok} } }
SIMA_RESULT_OK = {"peStatus": [{"status": 0}]}

ALL_EVENTS = (bytes([0xF0]), 4)  # NotificationEvent {notificationInstall, notificationEnable, notificationDisable, notificationDelete}
INSTALL_EVENT = (bytes([0x80]), 1)
PPR1 = (bytes([0x40]), 2)
PPR2 = (bytes([0x20]), 3)
PPR1_PPR2 = (bytes([0x60]), 3)

ABSENT = object()
ANY = object()
# tests/test_sgp33_download.py --probe-conf-empty: #CONF_ISDP_PROF1 sent as #CONF_ISDP_EMPTY (a look past a card defect, no verdict).
PROBE_CONF_EMPTY = False


def icon(name: str) -> bytes:
    """An icon of SGP.23 Annex H (SGP.23_AnnexH_Icons.zip, the copy beside v1.16 in the library: v1.14 names the same files)."""
    path = ICONS / name
    if not path.exists():
        raise sgp33_lib.Unavailable(f"the SGP.23 Annex H icon {path} is not there")
    return path.read_bytes()


# ---- the keys and certificates: SGP.26 Variant O (SGP.23 v1.14 Annex A.2, pages 673 to 678) --------------------------

class Pki:
    """The S_SM-DP+'s certificates and keys on one curve, and the CI's, with the two invalid certificates SGP.26 leaves to
    be made (#CERT_S_SM_DPpb_INV_SIGN, #CERT_S_SM_DPpb_INV_CURVE)."""

    def __init__(self, curve: str) -> None:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        v = sgp33_lib.VARIANT
        self.curve_name = curve
        self.curve = ec.SECP256R1() if curve == "NIST" else ec.BrainpoolP256R1()
        tag = "NIST" if curve == "NIST" else "BRP"

        def key(path: str):
            return serialization.load_pem_private_key((v / path).read_bytes(), None)

        self.ci_cert = x509.load_der_x509_certificate((v / f"CI/CERT_CI_SIG_{tag}.der").read_bytes())
        self.ci_id = self.ci_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
        self.ci_key = key(f"CI/SK_CI_SIG_{tag}.pem")
        self.dpauth = (v / f"SM-DP+/SM_DPauth/CERT_S_SM_DPauth_VARO_SIG_{tag}.der").read_bytes()
        self.dpauth_key = key(f"SM-DP+/SM_DPauth/SK_S_SM_DPauth_SIG_{tag}.pem")
        self.dppb = (v / f"SM-DP+/SM_DPpb/CERT_S_SM_DPpb_VARO_SIG_{tag}.der").read_bytes()
        self.dppb_key = key(f"SM-DP+/SM_DPpb/SK_S_SM_DPpb_SIG_{tag}.pem")
        self.dp2pb = (v / f"SM-DP+/SM_DPpb/CERT_S_SM_DP2pb_VARO_SIG_{tag}.der").read_bytes()
        self.dp2pb_key = key(f"SM-DP+/SM_DPpb/SK_S_SM_DP2pb_SIG_{tag}.pem")
        self.dppb_inv_sign = invalid_signature(self.dppb)
        self.dppb_inv_curve = other_curve(self.dppb, self.ci_cert, self.ci_key)


def invalid_signature(der: bytes) -> bytes:
    """#CERT_S_SM_DPpb_INV_SIGN: the certificate with the last octet of its signature's S changed, every tag and length
    as they were ("not generated with the #SK_CI_ECDSA but with the same tag and length as a valid signature")."""
    # Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue BIT STRING }: the BIT STRING is
    # last, its content '00' and the DER of Ecdsa-Sig-Value, whose S is last: its last octet is the certificate's last.
    inner(der)
    out = bytearray(der)
    out[-1] ^= 0x01
    return bytes(out)


def other_curve(template: bytes, ci_cert, ci_key) -> bytes:
    """#CERT_S_SM_DPpb_INV_CURVE: the CERT.DPpb of Variant O with its key on secp256k1 (none of NIST P-256,
    brainpoolP256r1, FRP256V1), every extension kept, signed by the CI with its own key: a valid certificate whose curve
    the eUICC does not support."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    base = x509.load_der_x509_certificate(template)
    key = ec.derive_private_key(0x1D0C4F1E5A7B3C2D, ec.SECP256K1())
    builder = (x509.CertificateBuilder().subject_name(base.subject).issuer_name(base.issuer).public_key(key.public_key())
               .serial_number(base.serial_number + 1).not_valid_before(base.not_valid_before_utc).not_valid_after(base.not_valid_after_utc))
    for extension in base.extensions:
        if isinstance(extension.value, x509.SubjectKeyIdentifier):
            builder = builder.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), extension.critical)
        else:
            builder = builder.add_extension(extension.value, extension.critical)
    from cryptography.hazmat.primitives.serialization import Encoding

    return builder.sign(ci_key, hashes.SHA256(), ecdsa_deterministic=True).public_bytes(Encoding.DER)


# ---- signatures (SGP.22 v2.7 clause 2.6.7.2: R || S, 64 octets) -------------------------------------------------

def sign(key, data: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    r, s = decode_dss_signature(key.sign(data, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verifies(public_key, signature: bytes, data: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    if len(signature) != 64:
        return False
    try:
        public_key.verify(encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")), data,
                          ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True


# ---- TLV --------------------------------------------------------------------------------------------------------

def tlv(tag: int, value: bytes) -> bytes:
    from osmocom.tlv import bertlv_encode_len, bertlv_encode_tag

    return bertlv_encode_tag(tag) + bertlv_encode_len(len(value)) + value


def head(tag: int, length: int) -> bytes:
    """The tag and length fields of a TLV whose value is `length` octets."""
    from osmocom.tlv import bertlv_encode_len, bertlv_encode_tag

    return bertlv_encode_tag(tag) + bertlv_encode_len(length)


def children(value: bytes) -> list[tuple[int, bytes]]:
    """The TLVs one after the other in a value: (tag, whole TLV)."""
    from osmocom.tlv import bertlv_parse_len, bertlv_parse_tag_raw

    out = []
    rest = value
    while rest:
        tag, after_tag = bertlv_parse_tag_raw(rest)
        length, after_len = bertlv_parse_len(after_tag)
        size = len(rest) - len(after_len) + length
        if length > len(after_len):
            raise ValueError("a length beyond the data")
        out.append((tag, rest[:size]))
        rest = rest[size:]
    return out


def inner(whole: bytes) -> bytes:
    """The value of a TLV, which has to be exactly the octets given."""
    from osmocom.tlv import bertlv_parse_len, bertlv_parse_tag_raw

    _, after_tag = bertlv_parse_tag_raw(whole)
    length, after_len = bertlv_parse_len(after_tag)
    if length != len(after_len):
        raise ValueError("not one TLV")
    return after_len


# ---- ASN.1 ------------------------------------------------------------------------------------------------------

_V27 = None


def v27():
    """The tree's transcription of SGP.22 v2.7's types (tools/vectors/es10_profile_v27.asn): ProfileInfo with
    serviceSpecificDataStoredInEuicc, which pySim's module lacks."""
    global _V27
    if _V27 is None:
        import asn1tools
        import pySim.esim

        folder = pathlib.Path(pySim.esim.__file__).parent / "asn1" / "rsp"
        _V27 = asn1tools.compile_files([str(V27_MODULE), str(folder / "PKIX1Explicit88.asn"), str(folder / "PKIX1Implicit88.asn")], "der")
    return _V27


def rsp():
    from pySim.esim import rsp as module

    return module.asn1


def open_type(value: bytes) -> bytes:
    """vendorSpecificData [1] OPENTYPE.&Type: a tag on an open type is explicit (ITU-T X.680 clause 31.2.7 c), and
    asn1tools, given ANY there, writes the value with no tag at all (tools/vectors/es10_profile.py does the same)."""
    return tlv(0xA1, value)


def vendor(extension: tuple[str, bytes]) -> list[dict]:
    return [{"vendorOid": extension[0], "vendorSpecificData": open_type(extension[1])}]


# ---- SGP.23 v1.14 Annex D.1.1 (pages 729 to 746): the ES8+ requests ---------------------------------------------

def conf_isdp(kind: str) -> bytes:
    """#CONF_ISDP_EMPTY, #CONF_ISDP_PROF1, #CONF_ISDP_MAX_LENGTH (dpProprietaryData of 128 octets), #CONF_ISDP_SIZE_EXCEEDED
    (129): DpProprietaryData ::= SEQUENCE { dpOid OBJECT IDENTIFIER, additionalSmdpData OCTET STRING OPTIONAL } as the
    annex has it for the size, in the module's AUTOMATIC TAGS ('80', '81')."""
    if kind == "EMPTY":
        return tlv(0xBF24, b"")
    oid = tlv(0x80, bytes.fromhex("88370A"))  # 2.999.10
    extra = {"PROF1": b"", "MAX_LENGTH": tlv(0x81, ADDITIONAL_SMDP_DATA_MAX_LENGTH), "SIZE_EXCEEDED": tlv(0x81, ADDITIONAL_SMDP_DATA_EXCEEDED_MAX)}[kind]
    data = tlv(0xB8, oid + extra)
    expected = {"PROF1": None, "MAX_LENGTH": 128, "SIZE_EXCEEDED": 129}[kind]
    if expected is not None and len(data) != expected:
        raise RuntimeError(f"dpProprietaryData of {len(data)} octets for {kind}, not {expected}")
    return tlv(0xBF24, data)


def metadata_value(kind: str) -> dict:
    """The StoreMetadataRequest values of Annex D.1.1 (#METADATA_...)."""
    notif_all = [{"profileManagementOperation": ALL_EVENTS, "notificationAddress": TEST_DP_ADDRESS1}]
    base = {"iccid": ICCID_OP_PROF1, "serviceProviderName": SP_NAME1, "profileName": NAME_OP_PROF1}
    png = {"iconType": 1, "icon": icon("profile_O1.png")}
    if kind == "OP_PROF1":
        return {**base, **png, "profileClass": 2, "notificationConfigurationInfo": notif_all, "profileOwner": {"mccMnc": MCC_MNC1}}
    if kind == "FULL":
        return {**metadata_value("OP_PROF1"), "profilePolicyRules": PPR1}
    if kind == "WITH_JPG":
        return {**base, "iconType": 0, "icon": icon("ICON_JPG.jpg")}
    if kind == "NO_CLASS":
        return {**base, "notificationConfigurationInfo": notif_all}
    if kind == "WITH_PPR2":
        return {**base, "profileOwner": {"mccMnc": MCC_MNC1}, "profilePolicyRules": PPR2}
    if kind == "WITH_PPR1_PPR2":
        return {**base, "profileOwner": {"mccMnc": MCC_MNC1}, "profilePolicyRules": PPR1_PPR2}
    if kind == "PPR_NO_OWNER":
        return {**base, "profilePolicyRules": PPR2}
    if kind == "WILDCARD":
        return {**base, "profileOwner": {"mccMnc": MCC_MNC_WILDCARD}, "profilePolicyRules": PPR2}
    if kind == "WITHOUT_ICON":
        return {**base, "iconType": 0}
    if kind == "ICCID_MISMATCH":
        return {**base, "iccid": ICCID_OP_PROF2}
    if kind == "MCCMNC_MISMATCH":
        return {**base, "profileOwner": {"mccMnc": MCC_MNC2}, "profilePolicyRules": PPR2}
    if kind == "OP_PROF9":
        return {"iccid": ICCID_OP_PROF9, "serviceProviderName": SP_NAME9, "profileName": NAME_OP_PROF9,
                "profileOwner": {"mccMnc": MCC_MNC9, "gid1": GID1, "gid2": GID2}, "profilePolicyRules": PPR2}
    if kind == "OP1_GID1GID2_PRESENT":
        return {**base, "profileOwner": {"mccMnc": MCC_MNC1, "gid1": GID1, "gid2": GID2}, "profilePolicyRules": PPR2}
    if kind == "OP9_GID1GID2_MISSING":
        return {"iccid": ICCID_OP_PROF9, "serviceProviderName": SP_NAME9, "profileName": NAME_OP_PROF9, "profileOwner": {"mccMnc": MCC_MNC9}}
    if kind == "SERVICE_SPECIFIC_STORED":
        return {**metadata_value("FULL"), "serviceSpecificDataStoredInEuicc": vendor(VENDOR_SPECIFIC_EXTENSION1)}
    if kind == "SERVICE_SPECIFIC_NOT_STORED":
        return {**metadata_value("FULL"), "serviceSpecificDataNotStoredInEuicc": vendor(VENDOR_SPECIFIC_EXTENSION2)}
    if kind == "SERVICE_SPECIFIC_STORED_AND_NOT_STORED":
        return {**metadata_value("FULL"), "serviceSpecificDataStoredInEuicc": vendor(VENDOR_SPECIFIC_EXTENSION1),
                "serviceSpecificDataNotStoredInEuicc": vendor(VENDOR_SPECIFIC_EXTENSION2)}
    raise KeyError(kind)


def metadata(kind: str) -> bytes:
    """#METADATA_<kind> encoded with the tree's SGP.22 v2.7 module, decoded again and held to what went in (asn1tools
    drops a member its schema does not have). profileClass operational is written when the annex writes it (the type
    has DEFAULT operational in v2.7; the annex's #METADATA_NO_CLASS is the value without it)."""
    value = metadata_value(kind)
    der = v27().encode("StoreMetadataRequest", value)
    back = v27().decode("StoreMetadataRequest", der)
    for key in value:
        if key not in back:
            raise RuntimeError(f"#METADATA_{kind}: {key} lost in the encoding")
    if "profileClass" in value and not any(t == 0x95 for t, _ in children(inner(der))):
        raise RuntimeError(f"#METADATA_{kind}: profileClass not written")
    return der


def replace_keys(ppk_enc: bytes, ppk_mac: bytes, initial_mcv: bytes) -> bytes:
    """#REPLACE_S_KEYS_REQ: ReplaceSessionKeysRequest ::= [38] SEQUENCE { initialMacChainingValue, ppkEnc, ppkCmac }."""
    return tlv(0xBF26, tlv(0x80, initial_mcv) + tlv(0x81, ppk_enc) + tlv(0x82, ppk_mac))


# ---- SGP.23 v1.14 Annex E (pages 858 to 871): the profiles ------------------------------------------------------

ID_MF = "2.23.143.1.2.1"
ID_USIM = "2.23.143.1.2.4"
ID_OPT_USIM = "2.23.143.1.2.5"


def _fd(**members) -> tuple:
    return ("fileDescriptor", {k: bytes.fromhex(v) for k, v in members.items()})


def _fill(hex_text: str) -> tuple:
    return ("fillFileContent", bytes.fromhex(hex_text))


def profile_elements(number: int = 1, header_iccid: bytes | None = None, key_type: int | None = None) -> list[tuple[str, dict]]:
    """PROFILE_OPERATIONAL1 or 9 (SGP.23 v1.14 Annex E, pages 868 and 871): GENERIC_PROFILE_STRUCTURE (pages 858 to 868) with
    the profile's own changes, as pySim's SAIP values."""
    if number not in (1, 9):
        raise KeyError(number)
    iccid = ICCID_OP_PROF1 if number == 1 else ICCID_OP_PROF9
    imsi = IMSI_OP_PROF1 if number == 1 else IMSI_OP_PROF9
    swapped = header_iccid if header_iccid is not None else iccid
    # "the iccid field SHALL be set to #ICCID_OP_PROF<n> in the ProfileHeader element, in non-swapped format"
    plain = bytes(((b & 0x0F) << 4) | (b >> 4) for b in swapped)
    header = ("header", {"major-version": 2, "minor-version": 3, "profileType": "GSMA Profile Package", "iccid": plain,
                         "eUICC-Mandatory-services": {"usim": None, "milenage": None}, "eUICC-Mandatory-GFSTEList": [ID_MF, ID_USIM]})
    arr = [_fd(fileDescriptor="42210025", lcsi="05", efFileSize="022B"),
           _fill("8001019000800102A406830101950108800158A40683010A950108"), ("fillFileOffset", 10),
           _fill("800101A40683010195010880015AA40683010A950108"), ("fillFileOffset", 15),
           _fill("80015BA40683010A950108"), ("fillFileOffset", 26),
           _fill("800101900080015A9700"), ("fillFileOffset", 27),
           _fill("800103A406830101950108800158A40683010A950108"), ("fillFileOffset", 15),
           _fill("800111A40683010195010880014AA40683010A950108"), ("fillFileOffset", 15),
           _fill("800103A406830101950108800158A40683010A950108840132A406830101950108"), ("fillFileOffset", 4),
           _fill("800101A406830101950108800102A406830181950108800158A40683010A950108"), ("fillFileOffset", 4),
           _fill("800101900080011AA406830101950108800140A40683010A950108"), ("fillFileOffset", 10),
           _fill("800101900080015AA40683010A950108"), ("fillFileOffset", 21),
           _fill("8001019000800118A40683010A9501088001429700"), ("fillFileOffset", 16),
           _fill("800101A40683010195010880015A9700"), ("fillFileOffset", 21),
           _fill("800113A406830101950108800148A40683010A950108"), ("fillFileOffset", 15),
           _fill("80015EA40683010A950108"), ("fillFileOffset", 26),
           _fill("8001019000800102A010A406830101950108A406830102950108800158A40683010A950108")]
    mf = ("mf", {"mf-header": {"mandated": None, "identification": 1}, "templateID": ID_MF,
                 "mf": [_fd(pinStatusTemplateDO="01020A")],
                 "ef-pl": [_fd(securityAttributesReferenced="0F")],
                 "ef-iccid": [("fillFileContent", iccid)],
                 "ef-dir": [_fd(fileDescriptor="42210026", efFileSize="98"), _fill("61184F10A0000000871002FF33FF01890000010050045553494D")],
                 "ef-arr": arr})
    puk = ("pukCodes", {"puk-Header": {"mandated": None, "identification": 2}, "pukCodes": [
        {"keyReference": 1, "pukValue": bytes.fromhex("3030303030303030"), "maxNumOfAttemps-retryNumLeft": 153},
        {"keyReference": 2, "pukValue": bytes.fromhex("3132333435363738")},
        {"keyReference": 129, "pukValue": bytes.fromhex("3932393435363738"), "maxNumOfAttemps-retryNumLeft": 136}]})
    # PROFILE_OPERATIONAL1: "the pinAttributes of pinAppl1 ... SHALL be set to 6"; PROFILE_OPERATIONAL9: "the pinAppl1 ...
    # SHALL be enabled and has the value #PO1_PIN1", written pinAttributes 1 as the annex writes an enabled PIN.
    pin1 = ({"keyReference": 1, "pinValue": bytes.fromhex("31323334FFFFFFFF"), "unblockingPINReference": 1, "pinAttributes": 6} if number == 1
            else {"keyReference": 1, "pinValue": PO1_PIN1, "unblockingPINReference": 1, "pinAttributes": 1})
    pin = ("pinCodes", {"pin-Header": {"mandated": None, "identification": 3}, "pinCodes": ("pinconfig", [
        pin1, {"keyReference": 2, "pinValue": bytes.fromhex("30303030FFFFFFFF"), "unblockingPINReference": 2},
        {"keyReference": 10, "pinValue": bytes.fromhex("35363738FFFFFFFF"), "pinAttributes": 1}])})
    usim = ("usim", {"usim-header": {"mandated": None, "identification": 4}, "templateID": ID_USIM,
                     "adf-usim": [_fd(fileID="7FF1", dfName=USIM_AID.hex(), pinStatusTemplateDO="01810A")],
                     "ef-imsi": [("fillFileContent", imsi)],
                     "ef-arr": [_fd(linkPath="2F06")],
                     "ef-ust": [("fillFileContent", EF_UST1 if number == 1 else EF_UST2)],
                     "ef-spn": [_fill("0247534D41206555494343FFFFFFFFFFFF")],
                     "ef-est": [_fill("00")],
                     "ef-acc": [_fill("0040")],
                     "ef-ecc": [_fill("19F1FF01")]})
    opt_usim = ("opt-usim", {"optusim-header": {"mandated": None, "identification": 15}, "templateID": ID_OPT_USIM,
                             "ef-gid1": [_fd(efFileSize="04"), ("fillFileContent", GID1)],
                             "ef-gid2": [_fd(efFileSize="04"), ("fillFileContent", GID2)]})
    usim_pin = ("pinCodes", {"pin-Header": {"mandated": None, "identification": 5}, "pinCodes": ("pinconfig", [
        {"keyReference": 129, "pinValue": bytes.fromhex("39323338FFFFFFFF"), "unblockingPINReference": 129, "pinAttributes": 1,
         "maxNumOfAttemps-retryNumLeft": 34}])})
    aka = ("akaParameter", {"aka-header": {"mandated": None, "identification": 6}, "algoConfiguration": ("algoParameter", {
        "algorithmID": 1, "algorithmOptions": bytes.fromhex("01"), "key": bytes.fromhex("000102030405060708090A0B0C0D0E0F"),
        "opc": bytes.fromhex("0102030405060708090A0B0C0D0E0F00"), "authCounterMax": bytes.fromhex("010203")})})

    # The generic structure gives the SCP80 keys of both domains as "keyType '80'H", commented "DES mode
    # implicitly known (as an example)" (SGP.23 v1.14 Annex E, pages 862 to 864). The card takes a DES
    # key as triple DES, but the SSD's key 1122334455667788 1122334455667788 is single DES, which it
    # refuses, so the profiles are built with the same values as AES ('88'), one deviation of the test
    # profiles recorded in tests/conformance/sgp33_v1.2_verdicts.tsv. key_type=ANNEX_KEY_TYPE builds the
    # annex's own octets, which tests/test_rsp_triple_des.py holds the card to refuse at the SSD.
    scp80_type = SCP80_KEY_TYPE if key_type is None else key_type

    def des(usage: str, ident: str, value: bytes) -> dict:
        return {"keyUsageQualifier": bytes.fromhex(usage), "keyIdentifier": bytes.fromhex(ident), "keyVersionNumber": bytes.fromhex("01"),
                "keyComponents": [{"keyType": bytes([scp80_type]), "keyData": value}]}

    # PROFILE_OPERATIONAL1 and 9: applicationPrivileges '82DC00', C9 '810280008201F08701F0', no Token Verification and
    # Receipt Generation keys; the SCP80 keys of the MNO-SD are #MNO_SCP80_ENC_KEY, _AUTH_KEY and _DATA_ENC_KEY in
    # PROFILE_OPERATIONAL1 (PROFILE_OPERATIONAL9 keeps the generic values).
    keys = ((MNO_SCP80_ENC_KEY, MNO_SCP80_AUTH_KEY, MNO_SCP80_DATA_ENC_KEY) if number == 1 else (bytes.fromhex("112233445566778899AABBCCDDEEFF10"),) * 3)
    mno_sd = ("securityDomain", {"sd-Header": {"mandated": None, "identification": 7}, "instance": {
        "applicationLoadPackageAID": bytes.fromhex("A0000001515350"), "classAID": bytes.fromhex("A000000151535041"),
        "instanceAID": bytes.fromhex("A000000151000000"), "applicationPrivileges": bytes.fromhex("82DC00"), "lifeCycleState": bytes.fromhex("0F"),
        "applicationSpecificParametersC9": bytes.fromhex("810280008201F08701F0"),
        "applicationParameters": {"uiccToolkitApplicationSpecificParametersField": bytes.fromhex("0100000100000002011203B2010000")}},
        "keyList": [des("38", "01", keys[0]), des("34", "02", keys[1]), des("C8", "03", keys[2])]})
    ssd_key = bytes.fromhex("11223344556677881122334455667788")
    ssd = ("securityDomain", {"sd-Header": {"mandated": None, "identification": 8}, "instance": {
        "applicationLoadPackageAID": bytes.fromhex("A0000001515350"), "classAID": bytes.fromhex("A000000151535041"),
        "instanceAID": SSD_AID, "applicationPrivileges": bytes.fromhex("808000"), "lifeCycleState": bytes.fromhex("0F"),
        "applicationSpecificParametersC9": bytes.fromhex("810280008201F0"),
        "applicationParameters": {"uiccToolkitApplicationSpecificParametersField": bytes.fromhex("01000001000000020112036C756500")}},
        "keyList": [des("38", "01", ssd_key), des("34", "02", ssd_key), des("C8", "03", ssd_key)]})
    rfm_uicc = ("rfm", {"rfm-header": {"identification": 11}, "instanceAID": bytes.fromhex("A00000055910100001"),
                        "tarList": [bytes.fromhex("B00000")], "minimumSecurityLevel": bytes.fromhex("12"),
                        "uiccAccessDomain": bytes.fromhex("00"), "uiccAdminAccessDomain": bytes.fromhex("00")})
    rfm_usim = ("rfm", {"rfm-header": {"identification": 12}, "instanceAID": bytes.fromhex("A00000055910100002"),
                        "tarList": [bytes.fromhex("B00020")], "minimumSecurityLevel": bytes.fromhex("12"),
                        "uiccAccessDomain": bytes.fromhex("00"), "uiccAdminAccessDomain": bytes.fromhex("00"),
                        "adfRFMAccess": {"adfAID": USIM_AID, "adfAccessDomain": bytes.fromhex("02000100"),
                                         "adfAdminAccessDomain": bytes.fromhex("02000100")}})
    end = ("end", {"end-header": {"mandated": None, "identification": 99}})
    elements = [header, mf, puk, pin, usim]
    if number == 9:
        elements.append(opt_usim)  # "inserted right after PE_USIM"
    return elements + [usim_pin, aka, mno_sd, ssd, rfm_uicc, rfm_usim, end]


def upp(number: int = 1, header_iccid: bytes | None = None, key_type: int | None = None) -> bytes:
    """#UPP_OP_PROF1 / #UPP_OP_PROF9: the profile elements in DER, each decoded again by pySim and held to its encoding."""
    from pySim.esim import saip

    out = b""
    for element in profile_elements(number, header_iccid, key_type):
        der = saip.asn1.encode("ProfileElement", element)
        back = saip.asn1.decode("ProfileElement", der)
        # The module's DEFAULT of sqnInit is an OCTET STRING where the type is a SEQUENCE OF: asn1tools puts it in on
        # decoding and cannot encode it again (pySim's own _fixup_sqnInit does the same as this).
        if back[0] == "akaParameter" and back[1].get("sqnInit") == "0x000000000000":
            del back[1]["sqnInit"]
        if saip.asn1.encode("ProfileElement", back) != der:
            raise RuntimeError(f"the {element[0]} element does not read back")
        out += der
    return out


# ---- the S_SM-DP+ -----------------------------------------------------------------------------------------------

class Bpp:
    """What MTD_GENERATE_BPP made: the package, its segment arrays (SGP.23 v1.14 Annex B #BPP_SEG_*), and the keys."""

    def __init__(self) -> None:
        self.whole = b""
        self.seg_init: list[bytes] = []
        self.seg_a0: list[bytes] = []
        self.seg_a1: list[bytes] = []
        self.seg_a2: list[bytes] = []
        self.seg_a3: list[bytes] = []
        self.s_enc = self.s_mac = self.s_init_mac = b""
        self.transaction_id = b""


class Smdp:
    """The S_SM-DP+ (with the S_IPAd in front of the card): one RSP session per mutual_authentication()."""

    def __init__(self, ipad, identity: pathlib.Path, curve: str = "NIST", seed: str = "", address: str = TEST_DP_ADDRESS1) -> None:
        from cryptography import x509

        self.ipad = ipad
        self.identity = identity
        self.pki = Pki(curve)
        self.rng = random.Random(f"{seed}/{curve}")
        self.address = address
        self.eid = (identity / "eid").read_bytes()
        tag = "nist" if curve == "NIST" else "brp"
        self.euicc_cert = (identity / f"cert_euicc_{tag}.der").read_bytes()
        self.eum_cert = (identity / f"cert_eum_{tag}.der").read_bytes()
        self.euicc_key = x509.load_der_x509_certificate(self.euicc_cert).public_key()
        self.transaction_id = b""
        self.euicc_signature1 = b""
        self.smdp_signature2_tlv = b""
        self.euicc_otpk = b""

    # Random values, all from the seed.
    def random(self, n: int) -> bytes:
        return bytes(self.rng.getrandbits(8) for _ in range(n))

    def one_time_key(self):
        from cryptography.hazmat.primitives.asymmetric import ec

        order = {"NIST": 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
                 "BRP": 0xA9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7}[self.pki.curve_name]
        return ec.derive_private_key(1 + int.from_bytes(self.random(40), "big") % (order - 1), self.pki.curve)

    def send(self, data: bytes) -> tuple[bytes, int]:
        return self.ipad.store_data(data)

    # ---- the Common Mutual Authentication procedure --------------------------------------------------------------

    def mutual_authentication(self, step: str = "IC") -> list[str]:
        """#GET_EUICC_INFO1 (#R_EUICC_INFO1 holding the chosen CI for verification and for signing), #GET_EUICC_CHALLENGE
        (#R_CHALLENGE), #AUTHENTICATE_SMDP (#R_AUTHENTICATE_SMDP, <EUICC_SIGNATURE1> verified with #PK_EUICC_ECDSA)."""
        problems = []
        module = rsp()
        ci = self.pki.ci_id
        data, sw = self.send(module.encode("GetEuiccInfo1Request", {}))
        info1 = module.decode("EUICCInfo1", data) if sw == 0x9000 else {}
        if sw != 0x9000 or ci not in info1.get("euiccCiPKIdListForVerification", []) or ci not in info1.get("euiccCiPKIdListForSigning", []):
            problems.append(f"{step} #GET_EUICC_INFO1: SW {sw:04X}, the {self.pki.curve_name} CI {ci.hex().upper()} not in both lists")
        challenge, more = self.get_challenge(f"{step} #GET_EUICC_CHALLENGE")
        problems += more
        if not challenge:
            return problems
        self.transaction_id = self.random(16)
        signed1 = {"transactionId": self.transaction_id, "euiccChallenge": challenge, "serverAddress": self.address,
                   "serverChallenge": self.random(16)}
        ctx = ("ctxParamsForCommonAuthentication", {"deviceInfo": {"tac": bytes(4), "deviceCapabilities": {
            "gsmSupportedRelease": bytes.fromhex("050000"), "utranSupportedRelease": bytes.fromhex("080000"),
            "cdma2000onexSupportedRelease": bytes.fromhex("010000"), "cdma2000hrpdSupportedRelease": bytes.fromhex("010000"),
            "cdma2000ehrpdSupportedRelease": bytes.fromhex("020000"), "eutranSupportedRelease": bytes.fromhex("020000"),
            "contactlessSupportedRelease": bytes.fromhex("090000"), "rspCrlSupportedVersion": bytes.fromhex("020700")}}})
        request = module.encode("AuthenticateServerRequest", {
            "serverSigned1": signed1, "serverSignature1": sign(self.pki.dpauth_key, module.encode("ServerSigned1", signed1)),
            "euiccCiPKIdToBeUsed": ci, "serverCertificate": module.decode("Certificate", self.pki.dpauth), "ctxParams1": ctx})
        data, sw = self.ipad.store_data_script(request)
        if sw != 0x9000:
            return problems + [f"{step} #AUTHENTICATE_SMDP: SW {sw:04X}"]
        try:
            kind, ok = module.decode("AuthenticateServerResponse", data)
        except Exception as error:  # noqa: BLE001  (the card's octets do not read as the type)
            return problems + [f"{step} #AUTHENTICATE_SMDP: {data[:24].hex().upper()} does not read: {type(error).__name__}"]
        if kind != "authenticateResponseOk":
            return problems + [f"{step} #AUTHENTICATE_SMDP: {kind} {ok}"]
        signed_octets = sgp33_lib.first_inner(sgp33_lib.first_inner(data))
        e1 = ok["euiccSigned1"]
        for member in ("transactionId", "serverAddress", "serverChallenge"):
            if e1.get(member) != signed1[member]:
                problems.append(f"{step} #R_AUTHENTICATE_SMDP: euiccSigned1's {member} is not the request's")
        if not verifies(self.euicc_key, ok["euiccSignature1"], signed_octets):
            problems.append(f"{step} #R_AUTHENTICATE_SMDP: <EUICC_SIGNATURE1> does not verify with #PK_EUICC_ECDSA ({self.pki.curve_name})")
        if module.encode("Certificate", ok["euiccCertificate"]) != self.euicc_cert or module.encode("Certificate", ok["eumCertificate"]) != self.eum_cert:
            problems.append(f"{step} #R_AUTHENTICATE_SMDP: not the card's {self.pki.curve_name} #CERT_EUICC_ECDSA and #CERT_EUM_ECDSA")
        self.euicc_signature1 = ok["euiccSignature1"]
        return problems

    def get_challenge(self, step: str) -> tuple[bytes, list[str]]:
        """#GET_EUICC_CHALLENGE: #R_CHALLENGE, GetEuiccChallengeResponse { euiccChallenge <EUICC_CHALLENGE> } (16 octets)."""
        module = rsp()
        data, sw = self.send(module.encode("GetEuiccChallengeRequest", {}))
        if sw != 0x9000:
            return b"", [f"{step}: SW {sw:04X}"]
        try:
            challenge = module.decode("GetEuiccChallengeResponse", data)["euiccChallenge"]
        except Exception:  # noqa: BLE001
            return b"", [f"{step}: {data.hex().upper()} is not #R_CHALLENGE"]
        if len(challenge) != 16 or module.encode("GetEuiccChallengeResponse", {"euiccChallenge": challenge}) != data:
            return b"", [f"{step}: {data.hex().upper()} is not #R_CHALLENGE with 16 octets"]
        return challenge, []

    # ---- PrepareDownload -----------------------------------------------------------------------------------------

    def hashed_cc(self, code: bytes = CONFIRMATION_CODE1) -> bytes:
        """MTD_GENERATE_HASHED_CC: SHA-256 of (SHA-256 of the Confirmation Code, then the Transaction ID)."""
        return hashlib.sha256(hashlib.sha256(code).digest() + self.transaction_id).digest()

    def prepare_request(self, kind: str) -> bytes:
        """#PREP_DOWNLOAD_<kind> of Annex D.3.1 (pages 805 to 808): NO_CC, WITH_CC, RETRY_CC, INVALID_CC, INV_CERT,
        CERT_SMDP2, INV_SIGN, INV_TRANS_ID, NO_AUTH, INV_CURVE, INV_OID."""
        pki = self.pki
        cert, key, txid, cc_flag, cc, bpp_otpk, random_sign = pki.dppb, pki.dppb_key, self.transaction_id, False, None, None, False
        if kind == "WITH_CC":
            cc_flag, cc = True, self.hashed_cc()
        elif kind == "RETRY_CC":
            cc_flag, cc = True, self.hashed_cc()
            bpp_otpk = self.one_time_key().public_key().public_bytes(*_uncompressed())
        elif kind == "INVALID_CC":
            cc_flag = True
        elif kind == "INV_CERT":
            cert = pki.dppb_inv_sign
        elif kind == "CERT_SMDP2":
            cert, key = pki.dp2pb, pki.dp2pb_key
        elif kind == "INV_SIGN":
            random_sign = True
        elif kind == "INV_TRANS_ID":
            txid = bytes(b ^ 0xFF for b in self.transaction_id) if self.transaction_id else self.random(16)
        elif kind == "NO_AUTH":
            txid = self.transaction_id or self.random(16)
            random_sign = True
        elif kind == "INV_CURVE":
            cert, random_sign = pki.dppb_inv_curve, True
        elif kind == "INV_OID":
            cert, key = pki.dpauth, pki.dpauth_key
        elif kind != "NO_CC":
            raise KeyError(kind)
        signed2 = tlv(0x80, txid) + tlv(0x01, b"\xFF" if cc_flag else b"\x00") + (tlv(0x5F49, bpp_otpk) if bpp_otpk else b"")
        signed2 = tlv(0x30, signed2)
        signature = self.random(64) if random_sign else sign(key, signed2 + tlv(0x5F37, self.euicc_signature1))
        self.smdp_signature2_tlv = tlv(0x5F37, signature)
        self.sent_bpp_otpk = bpp_otpk
        self.sent_transaction_id = txid
        body = signed2 + self.smdp_signature2_tlv + (tlv(0x04, cc) if cc is not None else b"") + cert
        request = tlv(0xBF21, body)
        # pySim's module reads it as the type (the octets are what is sent).
        rsp().decode("PrepareDownloadRequest", request)
        return request

    def prepare_download(self, kind: str = "NO_CC") -> tuple[bytes, int]:
        return self.ipad.store_data_script(self.prepare_request(kind))

    def check_prepare_ok(self, data: bytes, sw: int, step: str, cc: bool = False) -> list[str]:
        """#R_PREP_DOWNLOAD_NO_CC / #R_PREP_DOWNLOAD_WITH_CC (Annex D.3.2, pages 831 and 832): downloadResponseOk with
        euiccSigned2 { transactionId <S_TRANSACTION_ID>, euiccOtpk <OTPK_EUICC_ECKA> [, hashCc <S_HASHED_CC>] } and
        <EUICC_SIGNATURE2> verified with #PK_EUICC_ECDSA over euiccSigned2 and smdpSignature2 (Annex B, page 683)."""
        from cryptography.hazmat.primitives.asymmetric import ec

        if sw != 0x9000:
            return [f"{step}: SW {sw:04X}"]
        try:
            kind, value = rsp().decode("PrepareDownloadResponse", data)
        except Exception:  # noqa: BLE001
            return [f"{step}: {data[:24].hex().upper()} is not a PrepareDownloadResponse"]
        if kind != "downloadResponseOk":
            return [f"{step}: {kind} {value}"]
        problems = []
        signed = sgp33_lib.first_inner(sgp33_lib.first_inner(data))
        members = [t for t, _ in children(inner(signed))]
        want = [0x80, 0x5F49] + ([0x04] if cc else [])
        if members != want:
            problems.append(f"{step}: euiccSigned2 holds {[hex(t) for t in members]}, not {[hex(t) for t in want]}")
        e2 = value["euiccSigned2"]
        if e2.get("transactionId") != self.transaction_id:
            problems.append(f"{step}: the <S_TRANSACTION_ID> in euiccSigned2 is not the request's")
        if cc and e2.get("hashCc") != self.hashed_cc():
            problems.append(f"{step}: the <S_HASHED_CC> in euiccSigned2 is not the request's")
        if not cc and "hashCc" in e2:
            problems.append(f"{step}: euiccSigned2 holds a hashCc where #R_PREP_DOWNLOAD_NO_CC has none")
        otpk = e2.get("euiccOtpk", b"")
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(self.pki.curve, otpk)
        except Exception:  # noqa: BLE001  (not a point of the curve)
            problems.append(f"{step}: <OTPK_EUICC_ECKA> {otpk[:8].hex().upper()}... is not a point of {self.pki.curve_name}")
        if not verifies(self.euicc_key, value.get("euiccSignature2", b""), signed + self.smdp_signature2_tlv):
            problems.append(f"{step}: <EUICC_SIGNATURE2> does not verify with #PK_EUICC_ECDSA over euiccSigned2 and smdpSignature2")
        rest = inner(sgp33_lib.first_inner(data))[len(signed):]
        if rest != tlv(0x5F37, value.get("euiccSignature2", b"")):
            problems.append(f"{step}: downloadResponseOk holds more than euiccSigned2 and euiccSignature2")
        self.euicc_otpk = otpk
        return problems

    def check_prepare_error(self, data: bytes, sw: int, step: str, code: str, check_txid: bool = True) -> list[str]:
        """#R_PREP_DOWN... (Annex D.3.2, page 831): downloadResponseError { transactionId, downloadErrorCode }."""
        if sw != 0x9000:
            return [f"{step}: SW {sw:04X}"]
        try:
            kind, value = rsp().decode("PrepareDownloadResponse", data)
        except Exception:  # noqa: BLE001
            return [f"{step}: {data[:24].hex().upper()} is not a PrepareDownloadResponse"]
        codes = {"invalidCertificate": 1, "invalidSignature": 2, "unsupportedCurve": 3, "noSessionContext": 4, "invalidTransactionId": 5}
        problems = []
        if kind != "downloadResponseError" or value.get("downloadErrorCode") not in (codes[code], code):
            problems.append(f"{step}: {kind} {value}, not downloadResponseError {code}({codes[code]})")
        elif check_txid and value.get("transactionId") != self.sent_transaction_id:
            problems.append(f"{step}: the response's transactionId is not the request's <S_TRANSACTION_ID>")
        if kind == "downloadResponseError" and rsp().encode("PrepareDownloadResponse", (kind, value)) != data:
            problems.append(f"{step}: the response holds more than transactionId and downloadErrorCode")
        return problems

    # ---- MTD_GENERATE_BPP ----------------------------------------------------------------------------------------

    def init_sc(self, kind: str, euicc_otpk: bytes, smdp_otpk: bytes) -> bytes:
        """#S_INIT_SC_PROF1, #INIT_SC_INVALID_OP_ID, #INIT_SC_INVALID_SIGN, #INIT_SC_INVALID_TRANS_ID, #INIT_SC_INVALID_CRT
        (Annex D.1.1); <S_SM_DP+_SIGN> over remoteOpId, transactionId, controlRefTemplate, smdpOtpk and euiccOtpk as sent
        (Annex B, page 687), made with #SK_S_SM_DPpb_ECDSA (random octets of the same length for INVALID_SIGN)."""
        op = INVALID_REMOTE_OP_ID if kind == "INVALID_OP_ID" else REMOTE_OP_ID_INSTALL
        txid = bytes(b ^ 0xFF for b in self.transaction_id) if kind == "INVALID_TRANS_ID" else self.transaction_id
        key_type = INVALID_KEY_TYPE if kind == "INVALID_CRT" else KEY_TYPE
        signed = (tlv(0x82, bytes([op])) + tlv(0x80, txid) + tlv(0xA6, tlv(0x80, bytes([key_type])) + tlv(0x81, bytes([KEY_LENGTH])) + tlv(0x84, HOST_ID))
                  + tlv(0x5F49, smdp_otpk))
        signature = self.random(64) if kind == "INVALID_SIGN" else sign(self.pki.dppb_key, signed + tlv(0x5F49, euicc_otpk))
        request = tlv(0xBF23, signed + tlv(0x5F37, signature))
        rsp().decode("InitialiseSecureChannelRequest", request)
        return request

    def generate_bpp(self, init_sc: str = "PROF1", conf: str = "PROF1", meta: bytes | None = None, ppk: str | None = None,
                     upp_der: bytes | None = None, override: str | None = None) -> Bpp:
        """MTD_GENERATE_BPP (SGP.23 v1.14 Annex C, page 698): the metadata in '88' segments of at most 1008 octets, the UPP in
        '86' segments of at most 1007 (1020 with tag, length, padding and MAC: SGP.22 v2.7 clause 2.5.3); S-ENC, S-MAC
        and the initial MAC chaining value from the shared secret of <OT_SK_S_SM_DP+_ECKA> and <OTPK_EUICC_ECKA> and
        SharedInfo #KEY_TYPE, #KEY_LENGTH, <L> #HOST_ID, <L> #EID1 (pySim's KDF, SGP.22 v2.7 Annex G).

        ppk: None, "REQ" (#REPLACE_S_KEYS_REQ with random PPKs), "INV_SIZE" (#REPLACE_S_KEYS_REQ_INV_SIZE, the UPP then
        protected with the session keys, as 4.2.6.2.1 #01 overrides it). override, for 4.2.7.2.1: "S_MAC_CHAIN" (#03),
        "S_MAC" (#04), "S_ENC" (#05) in place of the PPK one."""
        from cryptography.hazmat.primitives.asymmetric import ec
        from pySim.esim.bsp import BspInstance

        if PROBE_CONF_EMPTY and conf == "PROF1":
            conf = "EMPTY"
        bpp = Bpp()
        own = self.one_time_key()
        smdp_otpk = own.public_key().public_bytes(*_uncompressed())
        euicc_point = ec.EllipticCurvePublicKey.from_encoded_point(self.pki.curve, self.euicc_otpk)
        shared = own.exchange(ec.ECDH(), euicc_point)
        session = BspInstance.from_kdf(shared, KEY_TYPE, KEY_LENGTH, HOST_ID, self.eid)
        session.max_payload_size = 1007
        bpp.s_enc, bpp.s_mac, bpp.s_init_mac = session.c_algo.s_enc, session.m_algo.s_mac, session.m_algo.mac_chain
        bpp.transaction_id = self.transaction_id
        initialise = self.init_sc(init_sc, self.euicc_otpk, smdp_otpk)
        a0 = [session.encrypt_and_mac_one(0x87, conf_isdp(conf))]
        meta = meta if meta is not None else metadata("OP_PROF1")
        session.max_payload_size = 1008
        a1 = [session.mac_only_one(0x88, meta[i:i + 1008]) for i in range(0, len(meta), 1008)]
        session.max_payload_size = 1007
        a2 = []
        protection = session
        if ppk == "REQ":
            ppk_enc, ppk_mac, ppk_init = self.random(16), self.random(16), self.random(16)
            a2 = [session.encrypt_and_mac_one(0x87, replace_keys(ppk_enc, ppk_mac, ppk_init))]
            enc, mac, chain = ppk_enc, ppk_mac, ppk_init
            if override == "S_MAC_CHAIN":
                chain = session.m_algo.mac_chain
            elif override == "S_MAC":
                mac = session.m_algo.s_mac
            elif override == "S_ENC":
                enc = session.c_algo.s_enc
            elif override is not None:
                raise KeyError(override)
            protection = BspInstance(enc, mac, chain)
            protection.max_payload_size = 1007
        elif ppk == "INV_SIZE":
            a2 = [session.encrypt_and_mac_one(0x87, replace_keys(PPK_ENC_INV_SIZE, PPK_MAC_INV_SIZE, PPK_INIT_MAC_INV_SIZE))]
        elif ppk is not None:
            raise KeyError(ppk)
        data = upp_der if upp_der is not None else upp(1)
        a3 = [protection.encrypt_and_mac_one(0x86, data[i:i + 1007]) for i in range(0, len(data), 1007)]
        for segment in a0 + a1 + a2 + a3:
            if len(segment) > 1020:
                raise RuntimeError(f"a segment of {len(segment)} octets")
        sequences = tlv(0xA0, b"".join(a0)) + tlv(0xA1, b"".join(a1)) + (tlv(0xA2, b"".join(a2)) if a2 else b"") + tlv(0xA3, b"".join(a3))
        body = initialise + sequences
        bpp.whole = tlv(0xBF36, body)
        # SGP.22 v2.7 clause 2.5.5: the segments.
        bpp.seg_init = [head(0xBF36, len(body)) + initialise]
        bpp.seg_a0 = [head(0xA0, len(b"".join(a0))) + a0[0]]
        bpp.seg_a1 = [head(0xA1, len(b"".join(a1)))] + a1
        bpp.seg_a2 = [head(0xA2, len(b"".join(a2))) + a2[0]] if a2 else []
        bpp.seg_a3 = [head(0xA3, len(b"".join(a3)))] + a3
        if b"".join(bpp.seg_init + bpp.seg_a0 + bpp.seg_a1 + bpp.seg_a2 + bpp.seg_a3) != bpp.whole:
            raise RuntimeError("the segments are not the package")
        return bpp

    # ---- MTD_STORE_DATA_SCRIPT over a segment array ----------------------------------------------------------------

    def script(self, elements: list[bytes], stop_before_last: bool = False) -> list[tuple[bytes, bytes, int]]:
        """MTD_STORE_DATA_SCRIPT (Annex C, page 703) over each element of the array: blocks of 255 octets, P1 '11' then
        '91' for an element's last block, P2 the block number from 0 for each element (SGP.22 v2.7 clause 2.5.5: "At the
        beginning of each segment the block number ... SHALL be reset"), Le '00'. Every command's (command, data, SW);
        it stops after an answer with data or other than '9000' (the S_IPAd goes no further), or before the very last
        command when stop_before_last."""
        commands = []
        for element in elements:
            blocks = [element[i:i + 255] for i in range(0, len(element), 255)]
            for number, block in enumerate(blocks):
                p1 = 0x91 if number == len(blocks) - 1 else 0x11
                commands.append(bytes([self.ipad.cla(0x80), 0xE2, p1, number, len(block)]) + block + b"\x00")
        if stop_before_last:
            commands = commands[:-1]
        out = []
        for command in commands:
            data, sw = self.ipad.card.send(command)
            out.append((command, data, sw))
            if data or sw != 0x9000:
                break
        out.append(("total", len(commands)))  # type: ignore[arg-type]
        return out

    # ---- the Profile Installation Result ---------------------------------------------------------------------------

    def check_pir(self, pir: bytes, step: str, final: tuple, iccid=ANY, txid: bool = True) -> tuple[list[str], dict]:
        """A ProfileInstallationResult (SGP.22 v2.7 clause 2.5.6) held to the #R_PIR_... of Annex D.3.2 (pages 822 to 831):
        transactionId <S_TRANSACTION_ID> (unless txid is False), notificationMetadata { seqNumber, profileManagementOperation
        {notificationInstall}, notificationAddress #TEST_DP_ADDRESS1 [, iccid] }, smdpOid #S_SM_DP+_OID, the finalResult,
        and <EUICC_SIGN_PIR> verified with #PK_EUICC_ECDSA over the profileInstallationResultData TLV as sent.

        final: ("success",) for successResult { aid <ISD_P_AID> in its range, simaResponse #SIMA_RESULT_OK }, or
        ("error", bppCommandId, {errorReason, ...}). iccid: the value, ABSENT, or ANY (the annex writes '...')."""
        from pySim.esim import saip

        problems = []
        module = rsp()
        try:
            result = module.decode("ProfileInstallationResult", pir)
        except Exception as error:  # noqa: BLE001
            return [f"{step}: {pir[:24].hex().upper()} is not a ProfileInstallationResult ({type(error).__name__})"], {}
        try:
            data_tlv = sgp33_lib.first_inner(pir)
            parts = children(inner(pir))
        except Exception:  # noqa: BLE001
            return [f"{step}: the Profile Installation Result's TLVs do not read"], {}
        if [t for t, _ in parts] != [0xBF27, 0x5F37] or parts[0][1] != data_tlv:
            problems.append(f"{step}: the Profile Installation Result is not profileInstallationResultData and euiccSignPIR")
        if not verifies(self.euicc_key, result.get("euiccSignPIR", b""), data_tlv):
            problems.append(f"{step}: <EUICC_SIGN_PIR> does not verify with #PK_EUICC_ECDSA ({self.pki.curve_name})")
        data = result["profileInstallationResultData"]
        if txid and data.get("transactionId") != self.transaction_id:
            problems.append(f"{step}: the transactionId is not <S_TRANSACTION_ID>")
        meta = data.get("notificationMetadata", {})
        if not isinstance(meta.get("seqNumber"), int):
            problems.append(f"{step}: no seqNumber")
        if meta.get("profileManagementOperation") != INSTALL_EVENT:
            problems.append(f"{step}: profileManagementOperation {meta.get('profileManagementOperation')}, not {{notificationInstall}}")
        if meta.get("notificationAddress") != self.address:
            problems.append(f"{step}: notificationAddress {meta.get('notificationAddress')!r}, not #TEST_DP_ADDRESS1")
        if iccid is ABSENT and "iccid" in meta:
            problems.append(f"{step}: the notificationMetadata holds an iccid where the annex has none")
        elif iccid is not ANY and iccid is not ABSENT and meta.get("iccid") != iccid:
            problems.append(f"{step}: notificationMetadata's iccid {meta['iccid'].hex().upper() if 'iccid' in meta else 'absent'}, not {iccid.hex().upper()}")
        elif iccid is ANY and "iccid" in meta and meta["iccid"] not in (ICCID_OP_PROF1, ICCID_OP_PROF2, ICCID_OP_PROF9):
            problems.append(f"{step}: iccid {meta['iccid'].hex().upper()} is none the case sent")
        if data.get("smdpOid") != S_SM_DP_OID:
            problems.append(f"{step}: smdpOid {data.get('smdpOid')}, not #S_SM_DP+_OID {S_SM_DP_OID}")
        kind, value = data.get("finalResult", (None, {}))
        info = {"seqNumber": meta.get("seqNumber")}
        if final[0] == "success":
            if kind != "successResult":
                problems.append(f"{step}: {kind} {value}, not successResult")
            else:
                aid = value.get("aid", b"")
                info["aid"] = aid
                if not (len(aid) == 16 and aid[:13] == ISD_P_AID_LOW[:13] and ISD_P_AID_LOW <= aid <= ISD_P_AID_HIGH and aid[15] == 0):
                    problems.append(f"{step}: <ISD_P_AID> {aid.hex().upper()} not in the range of SGP.02")
                try:
                    sima = saip.asn1.decode("EUICCResponse", value.get("simaResponse", b""))
                except Exception:  # noqa: BLE001
                    sima = None
                if sima != SIMA_RESULT_OK or saip.asn1.encode("EUICCResponse", SIMA_RESULT_OK) != value.get("simaResponse"):
                    problems.append(f"{step}: simaResponse {value.get('simaResponse', b'').hex().upper()} ({sima}), not #SIMA_RESULT_OK")
        else:
            commands = {"initialiseSecureChannel": 0, "configureISDP": 1, "storeMetadata": 2, "storeMetadata2": 3, "replaceSessionKeys": 4,
                        "loadProfileElements": 5}
            # ErrorReason whole, as tools/vectors/es10_profile_v27.asn (SGP.22 v2.7 clause 2.5.6) has it.
            reasons = {"incorrectInputValues": 1, "invalidSignature": 2, "invalidTransactionId": 3, "unsupportedCrtValues": 4,
                       "unsupportedRemoteOperationType": 5, "unsupportedProfileClass": 6, "scp03tStructureError": 7,
                       "scp03tSecurityError": 8, "installFailedDueToIccidAlreadyExistsOnEuicc": 9,
                       "installFailedDueToInsufficientMemoryForProfile": 10, "installFailedDueToInterruption": 11,
                       "installFailedDueToPEProcessingError": 12, "installFailedDueToDataMismatch": 13,
                       "testProfileInstallFailedDueToInvalidNaaKey": 14, "pprNotAllowed": 15,
                       "installFailedDueToInsufficientMinimumSecurityLevel": 31,
                       "installFailedDueToServerAddressAbsentInEuiccAllowList": 32, "installFailedDueToUnknownError": 127}
            if kind != "errorResult":
                problems.append(f"{step}: {kind}, not errorResult")
            else:
                if value.get("bppCommandId") not in (commands[final[1]], final[1]):
                    problems.append(f"{step}: bppCommandId {value.get('bppCommandId')}, not {final[1]}")
                if value.get("errorReason") not in [reasons[r] for r in final[2]] + list(final[2]):
                    problems.append(f"{step}: errorReason {value.get('errorReason')}, not {' or '.join(final[2])}")
        return problems, info

    # ---- ES10b reads ----------------------------------------------------------------------------------------------

    def profile_info(self, iccid: bytes, tags: bytes | None = None) -> tuple[bytes, int]:
        """MTD_GET_PROFILE_INFO(iccid, NO_PARAM), or #GET_... with a tagList."""
        request = {"searchCriteria": ("iccid", iccid)}
        if tags is not None:
            request["tagList"] = tags
        return self.send(rsp().encode("ProfileInfoListRequest", request))


def _uncompressed():
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    return Encoding.X962, PublicFormat.UncompressedPoint


# ---- the steps' expectations -------------------------------------------------------------------------------------

def answers_of(out) -> tuple[list[tuple[bytes, bytes, int]], int]:
    return [a for a in out if a[0] != "total"], [a for a in out if a[0] == "total"][0][1]


def describe(data: bytes) -> str:
    """An answer for a problem's text: a Profile Installation Result by its finalResult, other data by its first octets."""
    try:
        result = rsp().decode("ProfileInstallationResult", data)["profileInstallationResultData"]
        kind, value = result["finalResult"]
        return f"a Profile Installation Result {kind} {dict(value)}"
    except Exception:  # noqa: BLE001
        return data[:16].hex().upper()


def expect_no_data(out, step: str) -> list[str]:
    """"SW=0x9000 without response data for all STORE DATA commands"."""
    answers, total = answers_of(out)
    for number, (_, data, sw) in enumerate(answers, start=1):
        if sw != 0x9000 or data:
            return [f"{step}: STORE DATA {number} of {total} answered {sw:04X} with {describe(data)}"]
    return []


def expect_data_last(out, step: str) -> tuple[bytes, list[str]]:
    """"SW=0x9000 without response data for all STORE DATA commands except the last one; SW=0x9000 with the response
    data ... for the last STORE DATA command": the last answer's data."""
    answers, total = answers_of(out)
    for number, (_, data, sw) in enumerate(answers, start=1):
        last = number == total
        if sw != 0x9000 or bool(data) != last:
            return b"", [f"{step}: STORE DATA {number} of {total} answered {sw:04X} with {describe(data) if data else 'no data'}"]
    if len(answers) != total:
        return b"", [f"{step}: {len(answers)} of {total} STORE DATA commands answered"]
    return answers[-1][1], []


def expect_data_one(out, step: str) -> tuple[bytes, list[str]]:
    """"SW=0x9000 with the response data ... for one of the STORE DATA commands": every answer before it '9000' alone."""
    answers, total = answers_of(out)
    for number, (_, data, sw) in enumerate(answers, start=1):
        if sw != 0x9000:
            return b"", [f"{step}: STORE DATA {number} of {total} answered {sw:04X}"]
        if data:
            return data, []
    return b"", [f"{step}: none of the {total} STORE DATA commands answered with data"]


def expect_sw(out, step: str, wanted: tuple[int, ...]) -> list[str]:
    """An SW of the list for the script (its last command answered); no data."""
    answers, total = answers_of(out)
    _, data, sw = answers[-1]
    if sw not in wanted or data:
        return [f"{step}: SW {sw:04X} with {len(data)} octets, not {' or '.join(f'{w:04X}' for w in wanted)}"]
    return []


def empty_list(data: bytes, sw: int, step: str) -> list[str]:
    """resp ProfileInfoListResponse ::= profileInfoListOk :{} with SW '9000': 'BF2D 02 A0 00'."""
    if sw != 0x9000 or data != bytes.fromhex("BF2D02A000"):
        return [f"{step}: SW {sw:04X} {data[:24].hex().upper()}, not profileInfoListOk {{}}"]
    return []


def one_profile(data: bytes, sw: int, step: str) -> tuple[dict, bytes, list[str]]:
    """A profileInfoListOk with one ProfileInfo: its decoded value (tree's v2.7 module) and its octets."""
    if sw != 0x9000:
        return {}, b"", [f"{step}: SW {sw:04X}"]
    try:
        kind, value = v27().decode("ProfileInfoListResponse", data)
        items = children(inner(inner(data)))
    except Exception:  # noqa: BLE001
        return {}, b"", [f"{step}: {data[:24].hex().upper()} does not read as ProfileInfoListResponse"]
    if kind != "profileInfoListOk" or len(value) != 1 or len(items) != 1:
        return {}, b"", [f"{step}: {kind} with {len(value) if isinstance(value, list) else value}, not one ProfileInfo"]
    return value[0], items[0][1], []


# ---- the initial states -------------------------------------------------------------------------------------------

def common_initial_state(ipad, step: str = "G.1") -> list[str]:
    """SGP.33-1 v1.2 Annex G.1.1 (page 191) and its clean-up procedure G.1.6 (page 192), with the card's own functions:
    PROC_EUICC_INITIALIZATION_SEQUENCE and PROC_OPEN_LOGICAL_CHANNEL_AND_SELECT_ISDR; eUICC Memory Reset (SGP.32 v1.3
    clause 5.9.5, 'BF64': every profile deleted, the default SM-DP+ address reset); the pending Notifications retrieved
    and removed; the card initialised again (the reset's REFRESH), then held to "does not contain any Profile" and "the
    Pending Notifications List is empty"."""
    problems = ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()
    # resetOptions: deleteOperationalProfiles(0), deleteFieldLoadedTestProfiles(1), resetDefaultSmdpAddress(2),
    # deletePreLoadedTestProfiles(3), deleteProvisioningProfiles(4).
    data, sw = ipad.store_data(bytes.fromhex("BF64048202 03F8".replace(" ", "")))
    if sw >> 8 not in (0x90, 0x91) or data[:3] != bytes.fromhex("BF6403") or data[-1] not in (0, 1):
        problems.append(f"{step}: eUICC Memory Reset answered {sw:04X} {data.hex().upper()}")
    problems += ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()
    module = rsp()
    for _ in range(8):
        data, sw = ipad.store_data(module.encode("RetrieveNotificationsListRequest", {}))
        try:
            kind, items = module.decode("RetrieveNotificationsListResponse", data)
        except Exception:  # noqa: BLE001
            problems.append(f"{step}: RetrieveNotificationsList answered {sw:04X} {data[:24].hex().upper()}")
            break
        if kind != "notificationList" or not items:
            break
        for item in items:
            choice, value = item
            if choice == "profileInstallationResult":
                number = value["profileInstallationResultData"]["notificationMetadata"]["seqNumber"]
            else:
                number = value["tbsOtherNotification"]["seqNumber"]
            ipad.store_data(module.encode("NotificationSentRequest", {"seqNumber": number}))
    data, sw = ipad.store_data(bytes.fromhex("BF2D00"))
    problems += empty_list(data, sw, f"{step} (no Profile)")
    data, sw = ipad.store_data(module.encode("RetrieveNotificationsListRequest", {}))
    if sw != 0x9000 or data != bytes.fromhex("BF2B02A000"):
        problems.append(f"{step}: the Pending Notifications List is not empty: {data[:24].hex().upper()}")
    return problems


def rat_allows_pprs(ipad) -> bool:
    """SGP.33-1 v1.2 Annex G.1.4: the RAT holds #PPRS_ALLOWED (PPR1 and PPR2 for every operator). GetRAT (SGP.32 v1.3
    clause 5.9.13): a table with any PPAR is taken as one, an empty table as none."""
    data, sw = ipad.store_data(bytes.fromhex("BF4300"))
    try:
        rules = rsp().decode("GetRatResponse", data)["rat"]
    except Exception:  # noqa: BLE001
        return False
    return sw == 0x9000 and bool(rules)


# ---- PROFILE_OPERATIONAL2, 3 and 4 (SGP.23 v1.14 Annex E pages 868 to 870, their metadata of Annex D.1.1) ----------
# Annex A.1 (pages 663 to 672): the values of the three profiles beside the ones above.
ICCID_OP_PROF3 = bytes.fromhex("989209014365870921F5")
ICCID_OP_PROF4 = bytes.fromhex("989209015476981032F9")
IMSI_OP_PROF3 = bytes.fromhex("082999281132547696")
IMSI_OP_PROF4 = bytes.fromhex("082999484365870921")
MCC_MNC4 = bytes.fromhex("92F948")
TEST_DP_ADDRESS2 = "testsmdpplus2.example.com"
TEST_DP_ADDRESS4 = "testsmdpplus4.example.com"
OPERATIONAL = {
    2: {"iccid": ICCID_OP_PROF2, "imsi": IMSI_OP_PROF2, "sp": "SP Name 2", "name": "Operational Profile Name 2", "icon": "profile_O2.png"},
    3: {"iccid": ICCID_OP_PROF3, "imsi": IMSI_OP_PROF3, "sp": "SP Name 3", "name": "Operational Profile Name 3", "icon": "profile_O3.png"},
    4: {"iccid": ICCID_OP_PROF4, "imsi": IMSI_OP_PROF4, "sp": "SP Name 4", "name": "Operational Profile Name 4", "icon": "profile_O4.png"},
}


def operational_elements(number: int) -> list[tuple[str, dict]]:
    """PROFILE_OPERATIONAL2, 3 or 4 (SGP.23 v1.14 Annex E, pages 868 to 870): GENERIC_PROFILE_STRUCTURE (pages 858 to 868)
    with the ICCID in the ProfileHeader (non-swapped) and in EF.ICCID, the IMSI in EF.IMSI, pinAttributes 6 for pinAppl1,
    #EF_UST1, the MNO-SD's privileges '82DC00', C9 '810280008201F08701F0' and no Token Verification or Receipt Generation
    key. Those are PROFILE_OPERATIONAL1's own changes but for the SCP80 keys of its MNO-SD, which the three profiles keep at
    the generic values (page 863: '112233445566778899AABBCCDDEEFF10' for the three keys): the elements of
    profile_elements(1) with those four values put back."""
    import copy

    if number not in OPERATIONAL:
        raise KeyError(number)
    values = OPERATIONAL[number]
    elements = copy.deepcopy(profile_elements(1, header_iccid=values["iccid"]))
    generic = bytes.fromhex("112233445566778899AABBCCDDEEFF10")
    seen = set()
    for kind, body in elements:
        if kind == "mf":
            body["ef-iccid"] = [("fillFileContent", values["iccid"])]
            seen.add("ef-iccid")
        elif kind == "usim":
            body["ef-imsi"] = [("fillFileContent", values["imsi"])]
            seen.add("ef-imsi")
        elif kind == "securityDomain" and body["sd-Header"]["identification"] == 7:
            for key in body["keyList"]:
                key["keyComponents"][0]["keyData"] = generic
            seen.add("mno-sd")
    if seen != {"ef-iccid", "ef-imsi", "mno-sd"}:
        raise RuntimeError(f"PROFILE_OPERATIONAL{number}: {seen} of the three changes made")
    return elements


def operational_upp(number: int) -> bytes:
    """#UPP_OP_PROF2 / _3 / _4: operational_elements in DER, each element decoded again by pySim and held to its
    encoding (as upp() does)."""
    from pySim.esim import saip

    out = b""
    for element in operational_elements(number):
        der = saip.asn1.encode("ProfileElement", element)
        back = saip.asn1.decode("ProfileElement", der)
        if back[0] == "akaParameter" and back[1].get("sqnInit") == "0x000000000000":
            del back[1]["sqnInit"]
        if saip.asn1.encode("ProfileElement", back) != der:
            raise RuntimeError(f"the {element[0]} element of PROFILE_OPERATIONAL{number} does not read back")
        out += der
    return out


def operational_metadata_value(number: int) -> dict:
    """#METADATA_OP_PROF2 (page 735), #METADATA_OP_PROF3 (page 737: no notificationConfigurationInfo, profileOwner
    #MCC_MNC2, ppr2), #METADATA_OP_PROF4 (page 738: all four events to #TEST_DP_ADDRESS4, profileOwner #MCC_MNC4, ppr1)."""
    values = OPERATIONAL[number]
    base = {"iccid": values["iccid"], "serviceProviderName": values["sp"], "profileName": values["name"], "iconType": 1,
            "icon": icon(values["icon"]), "profileClass": 2}
    if number == 2:
        return {**base, "notificationConfigurationInfo": [{"profileManagementOperation": ALL_EVENTS, "notificationAddress": TEST_DP_ADDRESS2}],
                "profileOwner": {"mccMnc": MCC_MNC2}}
    if number == 3:
        return {**base, "profileOwner": {"mccMnc": MCC_MNC2}, "profilePolicyRules": PPR2}
    return {**base, "notificationConfigurationInfo": [{"profileManagementOperation": ALL_EVENTS, "notificationAddress": TEST_DP_ADDRESS4}],
            "profileOwner": {"mccMnc": MCC_MNC4}, "profilePolicyRules": PPR1}


def operational_metadata(number: int) -> bytes:
    """#METADATA_OP_PROF<number> encoded with the tree's SGP.22 v2.7 module, decoded again and held to what went in, the
    profileClass written (as metadata() does)."""
    value = operational_metadata_value(number)
    der = v27().encode("StoreMetadataRequest", value)
    back = v27().decode("StoreMetadataRequest", der)
    for key in value:
        if key not in back:
            raise RuntimeError(f"#METADATA_OP_PROF{number}: {key} lost in the encoding")
    if not any(t == 0x95 for t, _ in children(inner(der))):
        raise RuntimeError(f"#METADATA_OP_PROF{number}: profileClass not written")
    return der


def install(ipad, identity: pathlib.Path, number: int, seed: str, conf: str = "PROF1", step: str = "initial condition") -> tuple[bytes, list[str]]:
    """PROFILE_OPERATIONAL<number> (1 to 4) installed through the card's functions, on a card whose communication is
    initialised with the ISD-R selected: the Common Mutual Authentication with the NIST keys, #PREP_DOWNLOAD_NO_CC, the
    Bound Profile Package of the profile's UPP and metadata (#METADATA_OP_PROF1 for 1) with #CONF_ISDP_<conf>, every
    segment but the last answered '9000' alone, the last one a Profile Installation Result with a successResult for the
    profile's ICCID (Smdp.check_pir). The ISD-P AID of the result, and what did not hold (no AID then)."""
    iccid = ICCID_OP_PROF1 if number == 1 else OPERATIONAL[number]["iccid"]
    smdp = Smdp(ipad, identity, "NIST", seed=seed)
    problems = smdp.mutual_authentication(f"{step} (PROFILE_OPERATIONAL{number})")
    if problems:
        return b"", problems
    data, sw = smdp.prepare_download("NO_CC")
    problems = smdp.check_prepare_ok(data, sw, f"{step} (PROFILE_OPERATIONAL{number}) #PREP_DOWNLOAD_NO_CC")
    if problems:
        return b"", problems
    if number == 1:
        bpp = smdp.generate_bpp(conf=conf, meta=metadata("OP_PROF1"), upp_der=upp(1))
    else:
        bpp = smdp.generate_bpp(conf=conf, meta=operational_metadata(number), upp_der=operational_upp(number))
    for name in ("seg_init", "seg_a0", "seg_a1"):
        problems = expect_no_data(smdp.script(getattr(bpp, name)), f"{step} (PROFILE_OPERATIONAL{number}) <BPP_SEG_{name[4:].upper()}>")
        if problems:
            return b"", problems
    pir, problems = expect_data_last(smdp.script(bpp.seg_a3), f"{step} (PROFILE_OPERATIONAL{number}) <BPP_SEG_A3>")
    if problems:
        return b"", problems
    problems, info = smdp.check_pir(pir, f"{step} (PROFILE_OPERATIONAL{number}) PIR", ("success",), iccid=iccid)
    return (info.get("aid", b"") if not problems else b""), problems


# ---- the second S_SM-DP+ and PROFILE_OPERATIONAL2 (tests/test_sgp33_notify.py) ---------------------------------------

# SGP.23 v1.14 Annex A.1: #TEST_DP_ADDRESS2 and #SP_NAME2 (page 672), #NAME_OP_PROF2 (page 665), #S_SM_DP+_OID2 (page 671).
# #TEST_DP_ADDRESS2 is defined above (PROFILE_OPERATIONAL2 to 4).
SP_NAME2 = "SP Name 2"
NAME_OP_PROF2 = "Operational Profile Name 2"
S_SM_DP_OID2 = "2.999.12"


def second_smdp(ipad, identity: pathlib.Path, curve: str = "NIST", seed: str = "") -> Smdp:
    """The S_SM-DP+ of the second SM-DP+ (SGP.33-1 v1.2 clause 4.2.15.2.1 #05, page 43): #TEST_DP_ADDRESS2 as its address,
    #CERT_S_SM_DP2auth_ECDSA in AuthenticateServer and #CERT_S_SM_DP2pb_ECDSA in PrepareDownload and the BPP, with their
    keys (SGP.26 Variant O's SM-DP+2 pair, whose subjectAltName registeredID is 2.999.12, #S_SM_DP+_OID2)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    smdp = Smdp(ipad, identity, curve, seed=seed, address=TEST_DP_ADDRESS2)
    tag = "NIST" if curve == "NIST" else "BRP"
    folder = sgp33_lib.VARIANT / "SM-DP+"
    pki = smdp.pki
    pki.dpauth = (folder / f"SM_DPauth/CERT_S_SM_DP2auth_VARO_SIG_{tag}.der").read_bytes()
    pki.dpauth_key = serialization.load_pem_private_key((folder / f"SM_DPauth/SK_S_SM_DP2auth_SIG_{tag}.pem").read_bytes(), None)
    pki.dppb, pki.dppb_key = pki.dp2pb, pki.dp2pb_key
    for der in (pki.dpauth, pki.dppb):
        names = x509.load_der_x509_certificate(der).extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        if [oid.dotted_string for oid in names.get_values_for_type(x509.RegisteredID)] != [S_SM_DP_OID2]:
            raise RuntimeError("an SM-DP+2 certificate without #S_SM_DP+_OID2 in its subjectAltName")
    return smdp


def metadata_no_install(number: int) -> bytes:
    """#METADATA_OP_PROF1_NO_INSTALL / #METADATA_OP_PROF2_NO_INSTALL (SGP.23 v1.14 Annex D.1.1, page 736): the profile's
    iccid, serviceProviderName, profileName, iconType png with #ICON_OP_PROF<n>, profileClass operational, one
    notificationConfigurationInfo { {notificationEnable, notificationDisable, notificationDelete}, #TEST_DP_ADDRESS<n> }
    and profileOwner { mccMnc #MCC_MNC<n> }; encoded and held as metadata() holds its values."""
    if number not in (1, 2):
        raise KeyError(number)
    value = {"iccid": ICCID_OP_PROF1 if number == 1 else ICCID_OP_PROF2, "serviceProviderName": SP_NAME1 if number == 1 else SP_NAME2,
             "profileName": NAME_OP_PROF1 if number == 1 else NAME_OP_PROF2, "iconType": 1,
             "icon": icon("profile_O1.png" if number == 1 else "profile_O2.png"), "profileClass": 2,
             "notificationConfigurationInfo": [{"profileManagementOperation": (bytes([0x70]), 4),
                                                "notificationAddress": TEST_DP_ADDRESS1 if number == 1 else TEST_DP_ADDRESS2}],
             "profileOwner": {"mccMnc": MCC_MNC1 if number == 1 else MCC_MNC2}}
    der = v27().encode("StoreMetadataRequest", value)
    if v27().decode("StoreMetadataRequest", der) != value or not any(t == 0x95 for t, _ in children(inner(der))):
        raise RuntimeError(f"#METADATA_OP_PROF{number}_NO_INSTALL does not read back as written")
    return der


def profile_elements_op2() -> list[tuple[str, dict]]:
    """PROFILE_OPERATIONAL2 (SGP.23 v1.14 Annex E, pages 868 and 869): GENERIC_PROFILE_STRUCTURE with #ICCID_OP_PROF2 in
    the ProfileHeader (non-swapped) and EF ICCID, #IMSI_OP_PROF2 in EF IMSI, pinAppl1's pinAttributes 6, #EF_UST1,
    applicationPrivileges '82DC00', C9 '810280008201F08701F0' and no Token Verification or Receipt Generation key in the
    MNO-SD: profile_elements(1) with those values, the MNO-SD's SCP80 keys the generic structure's (PROFILE_OPERATIONAL2
    has no bullet for #MNO_SCP80_*)."""
    import copy

    elements = copy.deepcopy(profile_elements(1, header_iccid=ICCID_OP_PROF2))
    generic_key = bytes.fromhex("112233445566778899AABBCCDDEEFF10")
    for kind, value in elements:
        if kind == "mf":
            value["ef-iccid"] = [("fillFileContent", ICCID_OP_PROF2)]
        elif kind == "usim":
            value["ef-imsi"] = [("fillFileContent", IMSI_OP_PROF2)]
        elif kind == "securityDomain" and value["sd-Header"]["identification"] == 7:
            for key in value["keyList"]:
                key["keyComponents"][0]["keyData"] = generic_key
    return elements


def upp_op2() -> bytes:
    """#UPP_OP_PROF2: profile_elements_op2() in DER, each element decoded again by pySim and held to its encoding."""
    from pySim.esim import saip

    out = b""
    for element in profile_elements_op2():
        der = saip.asn1.encode("ProfileElement", element)
        back = saip.asn1.decode("ProfileElement", der)
        if back[0] == "akaParameter" and back[1].get("sqnInit") == "0x000000000000":
            del back[1]["sqnInit"]
        if saip.asn1.encode("ProfileElement", back) != der:
            raise RuntimeError(f"the {element[0]} element does not read back")
        out += der
    return out
