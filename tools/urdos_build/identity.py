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

"""urdos-build: the eUICC's identity, from the user's EUM and CI certificates, as the files of an identity folder.

The tool carries no EUM or CI certificate and no key of any kind: each build names them. Form "make": the user's EUM
certificate and key per curve; the tool makes the eUICC's key pair and CERT.EUICC.ECDSA with tools/euicc_identity.py
(SGP.22 v2.7 clause 4.5.2.1.0.2, Table 11, Variant O) under an EID within the EUM certificate's name constraints.
Form "import": the user's own eUICC certificate and key per curve, held to its EUM and to one another. Form "card"
(register page UX-93): the EID made as for "make" and the EUM certificate per curve, no eUICC key and no eUICC
certificate; the card makes its key pair and gives out a request (`urdos_build.py card-request`), and the EUM's
certificate of it goes back (`card-install`). The ECASD's EUM key set (`identity.ecasd`) is the file `ecasd_keys`.
The folder's files are those ports/host/slot.c host_slot_identity takes (tools/identity_pack.py documents them).
"""
from __future__ import annotations

import pathlib
import sys
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from . import keys as keymod
from .config import Checker
from .plan import C_EID, C_EUM, Plan, load_certificate

TOOLS = pathlib.Path(__file__).resolve().parent.parent
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
import euicc_identity  # noqa: E402
import identity_pack  # noqa: E402

CURVES = {"nist": "secp256r1", "brp": "brainpoolP256r1"}


def eid_for(eum: x509.Certificate, iin: str | None, number: int) -> tuple[str | None, str]:
    """An EID whose digits 1 to 8 are an IIN of the EUM certificate's name constraints (SGP.22 v2.7 clause 4.5.2.1.0.3),
    platform and additional digits as euicc_identity.py makes them (SGP.02 v4.2 clause 2.2.2)."""
    iins = [i for _org, i in euicc_identity.permitted(eum) if i]
    if not iins:
        return None, "the EUM certificate has no name constraint with an IIN (serialNumber) for the EID"
    if iin is None:
        iin = iins[0]
    elif not any(iin.startswith(i) or i.startswith(iin) for i in iins):
        return None, f"the IIN {iin} is outside the EUM certificate's name constraints ({', '.join(iins)})"
    body = (iin + "0" * 8)[:8] + euicc_identity.PLATFORM + euicc_identity.ADDITIONAL + f"{number:012d}"
    eid = body + euicc_identity.check_digits(body)
    if not any(eid.startswith(i) for i in iins):
        return None, f"the EID {eid} is outside the EUM certificate's name constraints"
    return eid, ""


def folder(c: Checker, plan: Plan) -> dict[str, bytes]:
    """The identity folder's files, or {} with refusals in `c`. Private scalars are among them: the caller writes them 0600."""
    ident = plan.identity
    out: dict[str, bytes] = {}
    eids: set[str] = set()
    for curve, files in ident.get("curves", {}).items():
        where = f"identity.{curve}"
        if any(v is None for k, v in files.items() if not k.endswith("passphrase_file")):
            continue  # already refused: a file that is not there
        try:
            eum = load_certificate(files["eum_cert"])
        except ValueError:
            c.refuse(f"{where}.eum_cert", "is no X.509 certificate", C_EUM)
            continue
        if eum.public_key().curve.name != CURVES[curve]:  # type: ignore[union-attr]
            c.refuse(f"{where}.eum_cert", f"is a certificate on {eum.public_key().curve.name}, not {CURVES[curve]}", C_EUM)  # type: ignore[union-attr]
            continue
        if ident["form"] == "card":
            if ident.get("number") is None:
                continue
            eid, why = eid_for(eum, ident.get("iin"), ident["number"])
            if eid is None:
                c.refuse("identity.number" if ident.get("iin") is None else "identity.iin", why, C_EID)
                continue
            eids.add(eid)
            out[f"cert_eum_{curve}.der"] = eum.public_bytes(serialization.Encoding.DER)
            continue
        if ident["form"] == "make":
            try:
                eum_key = keymod.load(files["eum_key"], CURVES[curve], keymod.passphrase(files.get("eum_key_passphrase_file")))
            except keymod.KeyProblem as error:
                c.refuse(f"{where}.eum_key", str(error), C_EUM)
                continue
            if not keymod.matches(eum_key, eum):
                c.refuse(f"{where}.eum_key", "is not the key of the EUM certificate", C_EUM)
                continue
            if ident.get("number") is None:
                continue
            eid, why = eid_for(eum, ident.get("iin"), ident["number"])
            if eid is None:
                c.refuse("identity.number" if ident.get("iin") is None else "identity.iin", why, C_EID)
                continue
            key, cert = euicc_identity.make(eum, eum_key, eid, curve)
        else:
            try:
                cert = load_certificate(files["euicc_cert"])
                key = keymod.load(files["euicc_key"], CURVES[curve], keymod.passphrase(files.get("euicc_key_passphrase_file")))
            except (ValueError, keymod.KeyProblem) as error:
                c.refuse(f"{where}.euicc_cert", str(error) or "is no X.509 certificate", "SGP.22 v2.7 clause 4.5.2.1.0.2")
                continue
            if not keymod.matches(key, cert):
                c.refuse(f"{where}.euicc_key", "is not the key of the eUICC certificate", "SGP.22 v2.7 clause 4.5.2.1.0.2")
                continue
        problems = euicc_identity.problems(cert, eum)
        if problems:
            c.refuse(f"{where}.euicc_cert" if ident["form"] == "import" else where,
                     "CERT.EUICC.ECDSA does not hold: " + "; ".join(problems), "SGP.22 v2.7 clause 4.5.2.1.0.2, Table 11")
            continue
        eids.add(identity_pack.eid_of(cert))
        out[f"cert_euicc_{curve}.der"] = cert.public_bytes(serialization.Encoding.DER)
        out[f"cert_eum_{curve}.der"] = eum.public_bytes(serialization.Encoding.DER)
        out[f"sk_euicc_{curve}"] = keymod.scalar(key)
    if len(eids) > 1:
        c.refuse("identity", "the curves' certificates name different EIDs", C_EID)
        return {}
    if not eids:
        return {}
    out["eid"] = bytes.fromhex(eids.pop())
    records = b""
    info = b""
    for i, ci in enumerate(plan.ci):
        try:
            records += identity_pack.ci_record(ci)
            # A321, A344: what the card keeps of each CI beside its key (core/include/urdos/ci_info.h).
            info += euicc_identity.ci_info(ci)
        except (ValueError, x509.ExtensionNotFound) as error:
            c.refuse(f"identity.ci[{i}]", str(error), "SGP.22 v2.7 clause 2.4.2; urdos/platform.h CI_KEYS, urdos/ci_info.h")
    out["ci_keys"] = records
    if records:
        out["ci_info"] = bytes([1]) + info
    if "ecasd_keys" in ident:
        out["ecasd_keys"] = ident["ecasd_keys"]
    return out


def summary(files: dict[str, Any]) -> list[str]:
    """What may be shown of an identity: the EID, each certificate's subject and fingerprint; never a private scalar."""
    lines = [f"EID {files['eid'].hex().upper()}"] if "eid" in files else []
    for name in sorted(files):
        if name.endswith(".der") and name.startswith("cert_"):
            cert = x509.load_der_x509_certificate(files[name])
            lines.append(f"{name}: {cert.subject.rfc4514_string()}, sha256 {cert.fingerprint(hashes.SHA256()).hex().upper()}")
    if "ci_keys" in files:
        lines.append(f"CI keys: {len(files['ci_keys']) // 87}")
    if "ecasd_keys" in files:
        lines.append(f"ECASD EUM key set: version {files['ecasd_keys'][1]:02X}, AES-{8 * files['ecasd_keys'][2]}")
    if not any(name.startswith("sk_euicc_") for name in files) and "eid" in files:
        lines.append("eUICC key pairs: none in the image; the card makes them (register page UX-93, urdos_build.py card-request)")
    return lines
