---
title: "Getting started"
---
<!--
SPDX-License-Identifier: GPL-3.0-or-later

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
-->

# Your own certificates and development kit

UrdOS ships no certificate, no private key of the GSMA's test PKI and no Java Card development kit. Each comes from its
publisher, under its publisher's terms, and stays a file of yours outside the checkout. The tools read it from the path
you name, and copy nothing of it into the source.

| What | Needed for | Where you name it |
|---|---|---|
| A certificate chain: CI, EUM and, if you have one, eUICC | a card that answers an SM-DP+ or an eIM | the image builder, `[identity]` |
| The SGP.26 test certificates | the tests that act as an SM-DP+ or an eIM | `URDOS_SGP26_CERTS` |
| A Java Card development kit | applets made by the kit's converter; not used by UrdOS 1.0.0 | `URDOS_JC_KIT`, read by the applet runtime's build |

The default build and its unit tests need none of them. A test whose files are not there is skipped and says so.

## Certificates for a card

The card trusts the CI certificates it is made with, and shows a server CERT.EUM.ECDSA and CERT.EUICC.ECDSA
(SGP.22 v2.7 clause 2.4.2). The server has to trust the same CI. Start the [image builder](../configuration/urdos-build.md)
and open "EID and certificates":

    tools/urdos_build.py gui card.toml

Choose how the card gets its key, SK.EUICC.ECDSA:

| In the window | `identity.form` | You bring, for each curve |
|---|---|---|
| Generated, signed with SK.EUM.ECDSA | `make` | CERT.EUM.ECDSA and SK.EUM.ECDSA |
| Imported | `import` | CERT.EUM.ECDSA, CERT.EUICC.ECDSA and SK.EUICC.ECDSA |
| Key pair generated on the card (PKCS#10) | `card` | CERT.EUM.ECDSA and an ECASD key set; the EUM certifies the card's request |

and one to four CERT.CI.ECDSA in each case. The same as text, for a chain on NIST P-256:

    [identity]
    form = "make"
    number = 1                          # EID digits 19 to 30
    ci = ["certs/CERT_CI.der"]

    [identity.nist]
    eum_cert = "certs/CERT_EUM.der"
    eum_key = "certs/SK_EUM.pem"
    # eum_key_passphrase_file = "certs/passphrase.txt"

`[identity.brp]` is the same for brainpoolP256r1, beside the first or alone. Certificates and keys are PEM or DER.

The builder refuses, at the field concerned:

- a file that is no certificate or no elliptic-curve key, or one on another curve than its table's;
- a private key that is not the certificate's;
- an EID outside the name constraints of CERT.EUM.ECDSA;
- an imported CERT.EUICC.ECDSA that does not hold to SGP.22 v2.7 clause 4.5.2.1.0.2, Table 11, or was not signed by that EUM;
- a CERT.CI.ECDSA without exactly one registeredID in its subjectAltName.

It does not hold the EUM's certificate to the CIs you list. A card made with a CI that did not sign its EUM builds, and a
server refuses it. Check the chain first, with both files as PEM:

    openssl verify -CAfile CERT_CI.pem CERT_EUM.pem

`manifest.txt` names the EID and each certificate with its SHA-256, and no key.

!!! warning "Production keys"
    A Pico 2 is no secure IC ([limitations](../limitations/board-and-os-update.md)). Use test material on it. An EUM's
    production key belongs in its HSM: with `card`, the card makes its key pair and the EUM's key is never a file here.

## The SGP.26 test certificates

The GSMA publishes SGP.26, the RSP test certificates, with the files themselves. Unpack them anywhere outside the checkout and
name the folder that holds `Valid Test Cases`:

    export URDOS_SGP26_CERTS=/path/to/SGP.26_test_Certs

UrdOS reads these below it:

    Valid Test Cases/Variant O/CI/CERT_CI_SIG_NIST.der        and _BRP
    Valid Test Cases/Variant O/EUM/CERT_EUM_SIG_NIST.der      and _BRP
    Valid Test Cases/Variant O/EUM/SK_EUM_SIG_NIST.pem        and _BRP
    Valid Test Cases/Variant O/eUICC/                         the imported identity's test

Run `meson setup` and `meson test` with the variable set, and the tests that were skipped run. For a card of your own, name
the same CI and EUM files in the builder. They are test keys that everyone has: a card made with them proves nothing
about who made it.

## The Java Card development kit

**UrdOS 1.0.0 needs no kit and uses none.** It installs no applet, and a profile package that carries one is refused.

Applets come with VefrRT, the applet runtime, which is a project of its own and is built into a later UrdOS release. Its
build gives the card the platform's packages (`java.lang`, `javacard.framework` and seven more) in one of two ways:

- by default under UrdOS's own numbering, for applets made with UrdOS's own converter, and without a kit;
- under the kit's numbering, so that applets made by the kit's converter link, as those in profile packages are. The build
  reads the numbering from the export files of a kit you bring:

        export URDOS_JC_TABLES=kit
        export URDOS_JC_KIT=/path/to/your/java-card-kit

You download the kit from its publisher and accept its licence yourself. Nothing of it is in UrdOS's source or
releases. Whether a card built from it may be passed on is a question for that licence, not for UrdOS's. The register page
[UD-25](../register/ud-25-own-numbering-of-the-resident-api.md) has the two numberings and what a card refuses.
