---
title: "UX-39: The PKCS#15 directory around the ARF, and a profile package's access rule applications"
state: built
rows: [A389, A417, A599, A600, A601, A602, A603, A604, A605, A606]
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

# UX-39: The PKCS#15 directory around the ARF, and a profile package's access rule applications

**Kind**: extension and deviation.
(5) and (6); 226. **Clauses**: PKCS #15 v1.1 clauses 5.4.1, 5.6, 5.8.2, 6.1.5, 6.1.15, 6.7.1 and Annex A; GPD_SPE_013
v1.1.0.10 ("SEAC") clauses 2.1, 5.1, 7.1.1, 7.1.2, 7.3, 7.4; OMA LightweightM2M Core V1.2.2 Appendix G.3.3; TCA eUICC
Profile Package v3.4.1 clause 8.7.

## What it is

SEAC stores the Access Rule Files "in a PKCS#15 file structure" (clause 7.1) and leaves PKCS#15 itself to PKCS #15 v1.1.
Where the two documents meet, the card and the image tools read them as follows.

- The ODF is the file EF DIR's record names in its DDO. A DIRRecord ('61') with the PKCS#15 AID may carry a DDO ('73',
  PKCS #15 clause 5.4.1: `DDO ::= SEQUENCE { oid, odfPath Path OPTIONAL, tokenInfoPath [0], unusedPath [1] }`). Its
  odfPath names the ODF, from the PKCS#15 directory or, when it starts with `3F00`, from the MF (clause 6.1.5: "an
  absolute or relative path"). Without an odfPath the ODF is `5031` (clause 5.6 Table 1, "by default"). A PKCS#15
  application found by its AID (SEAC clause 7.1.2, Step 1) is read without EF DIR, so its ODF is `5031`.
- A DDO that does not parse, or an odfPath that leads to no transparent EF, denies the whole SE: GET DATA [All] and
  [Specific] answer `69 85`. EF DIR references the PKCS#15 structure, so this is none of the cases clause 7.3 counts as
  "no access rules", and its "all other cases" are parsing errors.
- An entry erased as PKCS #15 clause 5.8.2 erases it is read over in the ODF and in a DODF: its tag replaced by `00` and
  its length kept. The ODF and the DODFs are PKCS#15's own directory files (clauses 6.2 and 6.7.1). In the ACMF, the ACRF
  and the ACCF, which are SEAC's structures (clauses 7.1.4 to 7.1.6), a `00` tag is content that is invalid (clause 7.4).
  SEAC clause 7.1.1 allows `FF` as padding, and only `FF`.
- Octets in the ODF that are neither an entry nor `FF` to the end deny the whole SE (clause 7.3), for example a single
  `00` left where a three-octet entry was overwritten with zeros. In a DODF the same octets after the access control
  oidDO deny the whole SE. Before that oidDO they leave no valid DODF that names it, so the ARF gives no rules (clause 7.3).
- A Path with index and length names a segment of a transparent EF (clause 6.1.5: the offset and the length). The card
  reads ACMF, ACRF and ACCF from such segments. A segment past the file's end cannot be read (clause 7.4). A Path with
  only one of the two does not parse. `tools/seac_arf.py` writes index and length in 0 to 65535 only.
- `tools/lwm2m_pkcs15.py` writes a DODF entry's CommonDataObjectAttributes with applicationName or applicationOID, and
  refuses to write it with neither. LwM2M G.3.3 lets both be omitted; PKCS #15 clause 6.1.15 requires one of them
  (`WITH COMPONENTS {..., applicationName PRESENT} | WITH COMPONENTS {..., applicationOID PRESENT}`), and the file is a
  PKCS #15 file. This narrows LwM2M.
- `tools/upp2prov.py` maps the access rule applications of a profile package to the image script. Each ApplicationInstance
  of a PE-Application whose instance AID is the ARA-M's (`A00000015141434C00`, SEAC clause 2.1) becomes `ara kind=m`. An
  instance of the ARA's load file `A00000015141434C` with another instance AID becomes `ara kind=c`, because SEAC gives an
  ARA-C no AID of its own. Its domain is extraditeSecurityDomainAID's, or the MNO-SD, and it has to be
  PERSONALIZED (clause 8.7.3). Its privileges are those of the element: one octet is byte 1, with bytes 2 and 3 zero. The
  Security Domain privilege is refused. Its life cycle state is INSTALLED or SELECTABLE, LOCKED or not.
- Each processData string of such an instance is one STORE DATA (SEAC Table 5-1, CLA `80`, P1 BER-TLV and last block)
  carrying one whole Command-Store-REF-AR-DO (Table 5-2). It becomes an `ararule` line. Every other command type of
  Table 5-1, a rule in Block-DOs and a rule that runs over several commands are refused, never dropped. A load block of
  the ARA's load file is refused, because the card's ARA-M and ARA-C are its own. Any other application stays out of
  the script and is named in the tool's report.
- The ARA-M always reads the enabled profile's ARF ([UX-31](ux-31-seac-card-side.md)): the image script has no
  keyword for it and the tool writes none.

## Why

PKCS #15 is the document SEAC and LwM2M name for these files, and where either says less than PKCS #15, PKCS #15's text
decides. Where SEAC says something PKCS #15 does not, such as `FF` alone as padding and the parsing errors of clauses 7.3
and 7.4, SEAC decides for its own files. A package's ARA is carried over so that a profile brings its access rules with
it, as SGP.22 v3.1 Annex C.5 has them held per profile.

## How it is built

`core/src/ara_arf.c`: `ddo_parse`, `find_pkcs15` (the DIRRecord's `51` and `73`), `resolve_from` and `resolve`, and in
`urdos_ara_arf_walk` the ODF by the DDO and the ODF that does not parse. `tools/lwm2m_pkcs15.py` `dodf`,
`tools/seac_arf.py` `path`, and `tools/upp2prov.py` `application_element`, `ara_instance`, `ara_rule`.
<!-- core/src/ara_arf.c:268 ddo_parse --> <!-- tools/upp2prov.py:1481 application_element -->

## How it is configured

Nothing in `urdos-build`. A profile's files and package carry it: the EF DIR record and its DDO, the ODF and DODF
entries, the Paths, and the PE-Application of the ARA-M or an ARA-C.

## How it is operated

A device reads the ARF through the ARA-M's GET DATA; a profile package goes through `tools/upp2prov.py` and
`urdos-mkimage`.

## What it changes on the card, and what it never touches

The card reads the PKCS#15 directory and writes nothing to it. The tool writes `ara` and `ararule` lines; it adds no
file to the profile.

## Limits

The card's own package interpreter makes the same ARAs of a PE-Application as `tools/upp2prov.py`, from the resident load file
([UX-31](ux-31-seac-card-side.md)). EF(TokenInfo), which PKCS #15 clause 5.5.8 calls mandatory, is in neither SEAC's Annex C trees nor LwM2M's
G.1 tree; the card does not need one to read the ARF, and no tool writes one. When several PKCS#15 applications are in EF DIR, the card reads
the first one; PKCS #15 clause 5.7.1 tells them apart by the oid of their DDOs, which the card does not compare.

LwM2M Core V1.2.2 G.3.1 describes the DIRRecord's DDO as "OID & associated DODF path". A DDO is written only as PKCS #15
clause 5.4.1 has it, an oid and an odfPath that names the ODF, never a DODF; the DODF is reached through the ODF.
`tools/lwm2m_pkcs15.py` `dir_record` writes the DDO it is given in that form, and the LwM2M files it makes carry none.
<!-- tools/lwm2m_pkcs15.py:77 dir_record -->

## Tests

`tests/test_pkcs15_asn1.py` decodes, with asn1tools and a module written from PKCS #15 v1.1 Annex A and TC1 alone, what
`tools/lwm2m_pkcs15.py` and `tools/seac_arf.py` write and every printed file of SEAC's Annex C. C.4's three ACCFs whose
printed lengths are wrong (A535) are the only ones it refuses. It also holds clause 6.1.15, Path's both-or-neither and
the ranges of index and length. `tests/test_lwm2m_pkcs15.py` reads the LwM2M files with a DDO and CommonDataObjectAttributes as
PKCS #15 has them. `tests/test_ara.c` `test_arf_pkcs15`: the ODF at `5155` by a relative and an absolute odfPath, a
DDO of the oid alone and of tokenInfoPath alone, a DDO that does not parse and an odfPath to nothing (`69 85`), erased
entries in the ODF and a DODF read over, a single `00` in the ODF and after the oidDO (`69 85`) and before it (no
rules), an erased Condition in an ACCF (its targets denied), ACCFs as segments of one file with the exact end, one octet
past it and a segment that cuts a Condition, a Path with an index and no length (`69 85`), and the access control oidDO
twice in one DODF (`69 85`, SEAC page 77). `tests/test_upp_ara.py`:
a TS.48 package rewritten with pySim with an ARA-M and an ARA-C and their rules, through `tools/upp2prov.py`,
`urdos-mkimage` and `urdos-host` (GET DATA [All] and [Specific]), and the same package through the card's interpreter
(`urdos-mkimage --package`) with the same answers, the ARF read with no keyword, an application that is no ARA, a rule
the card refuses in `urdos-mkimage`, an ARA whose domain is not PERSONALIZED, and twenty-four refusals of the tool,
which the card's interpreter also refuses, each by its reason.
