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

# The conformance tables of UrdOS: readings and notes

`ts_102230-2.tsv` has one row per test procedure of clause 6 of the document (150), with the test
that transcribes it or the reason there is none; `tools/conformance.py` holds the table to the
tests it names. This file says how the procedures were read where they leave room, and where the
document is at odds with ETSI TS 102 221 v18.4 or with itself. A step the card failed was never
bent: what the procedures found in the card is in the last section.

## How the procedures are run

- At the level of the APDU, under T = 0. The procedure bytes ('61 xx', '6C xx') are followed as
  the transport layer of a terminal follows them; the character layer is the board's.
- "PIN" is the level 1 key reference (clause 4.5.3), PIN 1 of the image. The image keeps PIN 1
  disabled, so a procedure that expects '69 82' before VERIFY PIN first enables it and resets;
  that is the start state, not a step. PIN2 is key reference '81' of the USIM.
- "An error code appropriate to the command": the test asserts the status word the card gives,
  and every answer is held against Table 10.16 of TS 102 221 by the test harness.
- A file the image does not have is replaced by the nearest file it has, named in the comment of
  the test. Files added to the image for the procedures: EF_TRANS_1 '6F0A', a linear fixed EF
  '6F04' and EF_CYCLIC '6F0D' (clauses 6.9.1.3 to 6.9.1.6), '6F44' (clause 6.7.6), '6F4E'
  (clauses 6.9.1.14 and 6.9.1.15), EF_ICI '6F80' and three files of the ISIM (clause 6.6.3.2).
- Not in this build, so not run: T = 1, the universal PIN, access rules by security environment,
  MANAGE LSI. The BER-TLV structure EFs of clause 6.9.2 run on EF_BER-TLV_1 '6FF1' and
  EF_BER-TLV_2 '6FF2' of the test image in the USIM (`tests/test_conf_bertlv.c`);
  a first block of RETRIEVE DATA is case 4 over T = 0, so its part comes with
  GET RESPONSE.

## Where the document is at odds with itself

| Clause, step | What it says | How it is read here |
|---|---|---|
| 6.6.8.4.2 | Initial condition: the MF and the application not shareable, which is the condition of 6.6.8.5. With it step 2 cannot open a channel (TS 102 221 clause 8.7; steps 2 and 3 of 6.6.8.5 say so) | Run on the shareable image |
| 6.6.5.1 step 11, 6.6.5.2 step 3 | "a file is defined in Table 9"; the document has no Table 9 | The mapping table of 6.6.5.1 step 17 and 6.6.5.2 step 4 |
| 6.6.6.1.2.1 | Selection by partial DF name "shall not be tested", then procedures 1 and 3 test it with "last" | Read as excluding next, previous and first; both procedures run |
| 6.6.3.2.4 steps 3 and 13 | Verifies PIN, then updates a cyclic EF; the generic EF_CYCLIC of 4.5.2.2.5 gives UPDATE to PIN2 | Run on EF_ICI, whose UPDATE is with PIN |
| 6.6.6.3.7 step 10 | "activated in step 3"; the application is activated in step 4 | Step 4 |
| 6.6.3.2.3 steps 7 and 8 | "the response data in step 4"; step 4 is the command | Step 5 |
| 6.6.6.1.1 step 9, 6.6.7.3 step 4, 6.6.6.4 step 10 | "the AID of the UICC", "returned by the USIM" | The name of the chosen application |
| 6.7.2.3, 6.7.5.4 (NOTE) and Table 4.2a | The NOTE is for cards without the universal PIN; the table gives both procedures only to cards that have it | Their steps without the bullet for key reference '11' run in the tests of 6.7.2.5 and 6.7.5.6 |
| 6.7.5.6, 6.7.6.5 and Table 4.2a | Given to cards with the universal PIN only; no step uses it | Both run |
| 6.8.3.1.3 steps 19, 21, 23 | Names '63 CX' "security status not satisfied" | '63 CX' is "verification failed, X retries remaining" (TS 102 221 Table 10.9); the card answers '63 CX' |
| 6.8.3.1.1 and 6.8.2.3 | RQ10_0204 "is not tested", and is listed at four steps of 6.8.2.3 | Those steps expect '90 00' and get it |
| 6.9.1.1.3 steps 13 and 15 | "Only '90 00'", and tag '83' of an FCP, in the same step | Both: P2 = '0C', then P2 = '04' |
| 6.9.1.1.3 step 17 | The FCP of an ADF "in order given in Table 11.4", which is an EF's | Table 11.3 |
| 4.5.4 against 6.9.1.5.5 step 4 and 6.9.1.6.5 step 4 | With no EF selected the length sent is 1; one byte is no record | Both the literal length (answered '61 xx', and '67 00') and the record length are run |
| 6.9.1.3.3 step 13 | Selects EF_AD, which 6.9.1.3.1 does not list | EF_IMSI |
| 6.9.1.11.3 step 11 | The PIN status byte "shall be '80'" | The bit of key reference '01' is checked: the byte is a bitmap over the key references listed (TS 102 221 clause 9.5.2), 'F0' on this image |
| 6.9.1.13.6 | Procedure 4 has no reset and no initial conditions, and presumes the PIN value and a full UNBLOCK PIN counter | Run from the start state of the other procedures |
| 6.11.4 | "Steps 1) to 2) shall be repeated" for the other files; the steps that select and check are 4 and 5 | Steps 4 and 5 |
| 6.11.2, 6.11.4 step 5 | "The table for the file in the test execution clause"; there is none | TS 102 221 Tables 13.1, 13.3, 13.4, 13.5 and Annex H.1 |
| 6.9.2.1.5 step 11 | Retransmit gives "the same as in step 7)", the answer to the first block | Step 9, the answer to the block before ("same data as in the previous command", TS 102 221 clause 11.3.1.2) |
| 6.9.2.2.3 step 26 | The first block of '88' as '88 82 02 0E 01 02 FA FB', four octets where steps 28 and 30 bring the rest of 526 | '01 02 .. FA FB', as step 16 writes 'A2' |
| 6.9.2.3.6 step 8 | Its condition reads '83' from "the FCP returned in step 5)", a step of SET DATA commands | The FCP of step 6, read in step 7 |
| 6.9.2.4.4 step 44 | '81 2A 01 02 ...' for the object written as '84 1E' with thirty octets in steps 24 to 41 | '84 1E' and those thirty octets |
| 6.9.2.4.6 step 12 | '5C 03' followed by four tags | '5C 04' |
| RQ columns | Several steps cite requirements of other commands (RQ11_0324 of SET DATA at READ RECORD, RQ11_0126 of UPDATE BINARY at READ BINARY, RQ07_0320 of T = 1) | Noted; the steps are run as written |

## Where the document is at odds with TS 102 221 v18.4

| Clause | The document | TS 102 221 v18.4 |
|---|---|---|
| 6.6.2 (RQ08_0102), 6.11.2 | EF.DIR, EF.PL and EF.ICCID are the mandatory files under the MF | Clause 8.1 and Table 13.8 add EF.UMPC. The image has it, and the image builder refuses an image without it |
| 6.6.5.1 step 17, 6.6.5.2 step 4 | DF4 is DF_PHONEBOOK, without saying which | Only a DF_PHONEBOOK of the application fits Figure 8.4; DF '5F3B' of the USIM stands in |
| 6.6.5.2, Table 8.2 "any" | Paths from the MF that pass the current DF are selected | Clause 8.4.2 says the terminal shall not use the identifier of the current DF; its own Table 8.2 says "any". The card selects them |
| 6.6.5.1 steps 4 and 10 | "If a TLV DO with tag '83' is present" for an ADF | Optional in Table 11.3; this card leaves it out, the ADF is told by tag '84' |

## What the procedures found in the card

- STATUS as a header alone (`80 F2 00 0C`, case 1 of TS 102 221 Table 10.2) was answered '67 00'.
  Clause 11.1.2.2 gives its Le as "empty, '00', or maximum length"; with P2 = '0C' no data comes
  back. Fixed: the form that returns nothing takes a header alone (clause 6.8.2.3 steps 8 and 9).
- The reference image of the unit tests gave EF.DIR, EF.ICCID, EF.PL and EF.ARR under the MF no
  DEACTIVATE and ACTIVATE for ADM, which Tables 13.1, 13.3, 13.4 and 13.5 of TS 102 221 give
  them, and had no EF.UMPC. Data of the test image, not code; corrected (clause 6.11.4 step 5).
- Selection by partial DF name with "last" found the application of an earlier card session only
  while the card's RAM lived. It is on the storage now and is found after a loss of power
  (TS 102 221 clause 8.5.1.2; no procedure tests it across a power loss).
- The 13 procedures of clause 6.9.2 ran as transcribed the first time; writing them found a
  defect beside them: an RFU P2 of RETRIEVE DATA (b8 b7 '11') was read with its fifth byte as
  Le and answered '67 00'; it is '6A 86' since.
- No other step of the 95 procedures run (86 transcribed, 9 in part) differs from the document.

## TS 31.122 v18.6

`ts_31122.tsv` has one row per row of Table B.1 (24 under 13 test cases: 23 test procedures,
and 7.3.2.2, which has none), with the test that transcribes it or the reason there is none; `tools/conformance.py` holds it to the tests
it names, as it does `ts_102230-2.tsv`.

- The options of Table A.1 this card has: O_T0, O_MULTI_APP (USIM and ISIM), O_SINGLE_VER,
  O_LOG_CHANS and O_LOG_CHANS_34, O_SHAREABLE, O_NON_SHAREABLE, O_GET_CHALLENGE, O_BER_TLV_FILES,
  O_GET_IDENTITY_SUCI_CONTEXT and O_NON_IMSI_SUPI. Not: O_GET_IDENTITY_SUCI_5G_NSWO_CONTEXT (not in
  this build), (F, D) = (512, 64), O_NON-REMOVABLE_UICC; O_LOW_IMPEDANCE is the board's.
- Single verification is a reading, not a sentence of the document. TS 102 221 v18.4 clause 9.5.1
  has a single verification capable UICC use key reference '01' as PIN and '81' as PIN2, and the
  applications of a multi-verification card share no key reference but '11'. The GSMA profile's
  USIM and ISIM share '01', and the build has no universal PIN, which TS 31.122 clause 4.2 has
  enabled on a multi-verification card. So 7.2 and 8.3 procedure 1 (C016) do not apply and 8.3
  procedure 2 (C017) does; 7.2.4 has no procedure for a single verification capable card.
- The test card of clause 4.5 (PIN '00000000', PIN2 '11111111', the fixed contents of eight EFs):
  the procedures that apply read none of those contents. They run on the test images, with PIN 1
  of the image for the clause's PIN, enabled first because clause 4.2 has it enabled.
- 7.1 procedure 1 holds the files to "the tables for each EF in TS 31.102 [3], clause 4", which
  `tools/ts31102_files.py` reads whole from the library into `tools/data/ts31102_files.tsv`: 239 EF
  headings (the lettered 4.2.104a, EF ePDGIdEm '6FF5', among them; its check holds the rows to the
  EF headings of the document's table of contents, one each), 229 with a table, 5 by reference to TS 31.103 v19 clause 4 (IMSConfigData '6FF8',
  XCAPConfigData '6FFC', MuDMiDConfigData '6FFE', AC_GBAUAPI '6F0A', IMSDCI '6F0B'), and 5
  headings of the TELECOM level without a table. The 18 EFs with an identifier '4FXX' are named by
  other files, not selected by a fixed identifier, and are not held to the table.
- The SFI rules of 7.1 procedure 1 cover a value, 'YY' and no SFI. The tables of TS 31.102 also
  write 'Optional', for which TS 31.122 has no rule: TS 31.102 v19.5 clause 4 says "the file may
  support an SFI", so '88' absent, of one octet, or empty are all the table's, unless Annex H
  (normative, "SFI values assigned in the present document", read whole: 110 rows in 12 lists, the
  table's last column) assigns the EF a value: then an SFI the file supports is that one, and '88'
  absent (the SFI of the identifier's five low bits, TS 102 221 v18.4 clause 11.1.1.4.8) has to be it
  too. Four EFs are 'Optional' in clause 4 and fixed in Annex H: EF ACM '1C' (with H.1's NOTE, "When
  used the value '1C' shall be used"), EF V2XP_PC5 '06', EF V2XP_Uu '07', EF URSP '0B'. EF Pseudo
  (4.4.5.1, "SFI : '01'", page 167) was read as no SFI until the reader took a space before the colon.
- Access conditions are read through '8B' and EF ARR, searched as TS 102 221 v18.4 clause 9.2.7
  has it (the EF's DF, then upwards to an ADF or the MF), with the key references of Table 9.3 and
  the access mode bits of Annex F Table F.1. "PIN/PIN2 (fixed during administrative management)"
  is one of the two, fixed by the issuer.
- What the profile has otherwise is a row of `ts31122_profile_differences.tsv`, read in the
  profile's script and in the package: EF ACM, ICT and OCT updated with PIN or PIN2 (an 'A0' OR
  template in record 11 of the USIM's EF ARR), and the SFI '17' on the EF ARR of DF TELECOM, for
  which clause 4.5.5 gives none.
- 7.1 procedure 2 is for R99 to Rel-5 (Table B.1); this card is of Rel-18.
- 7.1 procedure 4 runs on the GSMA profile with its SUPI made a NAI by `tests/nai_profile.py`.
  Without that change the profile keeps EF IMSI and the MNC length of EF AD, which TS 31.102
  v19.5 clauses 4.2.2 ("this file shall not be available") and 4.2.18 (the length "shall be set to
  0") rule out with service 130; the tool removes and clears them.
- "The command shall be aborted" (7.3.1 step h, step h of each procedure of 7.3.3) gives no status
  word: the tests hold the one the card gives ('69 85'), and the test harness holds every answer to
  the status words TS 31.102 v19.5 clause 7.3.2 allows for AUTHENTICATE and GET IDENTITY.
- GET IDENTITY: the card computes the SUCI, and so draws its ephemeral key, before the answer is
  held to Le; a command answered '6C xx' has drawn a key. Step j of procedures 1 and 2, held to a
  known answer, is sent with the length of that answer.
- 8.2.1 procedure 1: TS 31.101 v19 clause 5.1 sends the speed enhancement to clause 6A.3.2, which
  says a card "shall support the transmission factor (F,D)=(512,32)"; the ATR offers TA1 '95'
  (512, 16). PPS is the board's character layer.
- 8.2.2: the ATR's TA3 'C6' after TD2 '1F' (T = 15) gives the classes '06', B and C. The procedure
  reads the indicator and powers the card at no class.
- 8.2.3 is conditional ("If the returned FCP contains the Proprietary Information object (Tag
  'A5') and [it] contains the Minimum application clock frequency object (Tag '82')"), and the
  object is optional for an ADF (TS 102 221 v18.4 clause 11.1.1.4.6.0, C3). The USIM's FCP on the
  images of the GSMA test profile has no 'A5', so the step holds nothing there, which the test's
  summary says.
- 7.3.2.2 has no procedure: "CR1 shall not be tested" (7.3.2.2.3, its NOTE).
- A misprint in TS 31.102 v19.5: EF EXT4 (clause 4.2.45) has "DEACTIVE" for DEACTIVATE.

## TCA test specification v3.4

`tca_v3.4.tsv` has one row per test case of Table 2 (177), derived by `tests/test_tca_table.py` from
the tables `tools/tca_test_spec.py` reads out of the library (`tools/data/tca_v3.4_*.tsv`: Table 1,
Table 2 with the titles of the cases, Table 3, and the element lists of every case) and from the
card's answer to each option of Table 1 (`tca_v3.4_card_options.tsv`). The test holds every answer
to the switch of the build it names, or to a test that shows the behaviour, and the table to what
the derivation gives.

- The columns: the card implements version 3.4.1 of the format and takes packages of version 2
  (O_PP_V2: `test_versions` in `tests/test_pkg_frame.c`), so a case applies when the 3.4.1 column
  or the column "3.x with O_PP_V2" gives M or O (clause 6.3.2).
- Loading: clause 6.10 loads a package "using the respective standard procedures supported by the
  eUICC (e.g. [GS RPT], or [GS SGP22], or [GS SGP32])", and 6.11 enables it the same way. A case
  run through the card's own interpreter alone is loaded by another way and so holds at most in part.
  Every case that applies therefore needs RSP (the parts are PARTS of `tools/conformance.py`); a
  package with PE-SecurityDomain needs the security domains as well, one with PE-RFM OTA and those,
  one with PE-Application the applet runtime.
- A case is not applicable only when it is N/A both with the card's answers and with the options
  a build can add or the document mandates taken as built (the last column of the answers: the
  applet runtime's option, O_JAVACARD; O_SD_PROCESSDATA and O_ETSI_DAP, which Note 3 of Table 1
  makes mandatory from v3.2, are answered Y with their tests). A case that applies only once one
  of them is built is pending, and its row says on which part. The counts are the table's.
- The profile headers come in a Consumer and an M2M form. Clause 6.14.1: "When testing
  implementations according to [GS SGP22] the Profile Headers defined in this Section SHALL not
  contain the connectivityParameters data object"; this card is built for SGP.22 and SGP.32, so
  its cases take the Consumer form.
- The tag list '5C' and the tag 'CF' of O_SUPPORT_TAG_5C and O_SUPPORT_TAG_CF are those of
  GlobalPlatform's GET STATUS (8.2.7.9 step 4, sent to the SSD over SCP80), not the tag list of
  RETRIEVE DATA, which the card has.
- The test profile's personalisation (clause 6.14) carries an IMSI of a real network: the tests
  read the elements from the library when they run and never copy them, or print them, into the
  tree.

Where the document is at odds with itself or with its suite:

- Six conditions write THEM for THEN (C027, C065, C078, C079, C080, C081), and four glue SUPPORTED
  to the option (C029 "O_USIM_SUPPORTED"; C068, C069 and C083 "O_GBA_ISIM_SUPPORTED"). The test
  reads each as what it stands for, by name, and fails when one is no longer there.
- Table 1 prints the mnemonic of item 64 over two lines, "O_GP_AMENDMENT_B_D" and "NS SUPPORTED";
  the conditions write "O_GP_AMENDMENT_B_DNS SUPPORTED".
- 8.2.4.21 and 8.2.4.22 name "MF-by-Template-10", which has no file; the clause they cite,
  6.14.2.1.13, defines PE-MF-by-Template-10, which the suite has.
- 8.2.3.38 and 8.2.3.43 name PE-OPT-USIM-by-Template-10-v4 (clause 6.14.5.2.17): the clause defines
  it, and the suite ships no file for it (it has 9-v2 and 11-v4).
- 8.2.12.9 names PE-SAIP-by-Template-6 (clause 6.14.5.6.6): clause 6.14.5.6 defines
  PE-SAIP-by-Template-1 to -5 and nothing under 6.14.5.6.6, and the suite has no such file.
- The heading of 8.2.5.4 is printed without its number: its title stands above "8.2.5.4.1. Test
  execution".
- 8.2.9.1 gives a list for a package of version 2 only; Table 2 has it N/A for 3.4.1 and for
  O_PP_V2 alike.
- 8.2.3.27 gives a list of version 2 only, as Table 2 has it (N/A for 3.4.1, C063 for O_PP_V2) and
  as clause 6.14 says of PE-5GS-by-Template-1, made with the module of version 2.3.1.
- Clause 8.2 has three VOID headings that Table 2 leaves out (8.2.3.8, 8.2.6.6, 8.2.6.7), and Table
  2 has no case under 8.2.10.

## The labels of the tables (row A110)

A case is "not applicable" only for the document's own reasons: VOID, FFS, no procedure, an earlier release, N/A or
X in the document's own table, or a condition on a behaviour the card chose (a case for a card without what this one
has: NOT O_BER_TLV, NOT O_USIM, NOT O_E_CATBUSY_EN_DIS_REFRESH). A case that applies once an option the card
answers N is built is "open: <rows>", the rows of design/coverage.tsv that build it (A3 to A65 for the options, C1,
C2, C3, C10, C12 for the procedures of TS 102 230-2 and TS 31.122); one that needs an option or feature under an
exclusion is "excluded: Xn" (contactless X1: the SWP procedures of MANAGE LSI, O_CONTACTLESS and its kinds; CDMA X4;
DES X7). tools/conformance.py holds each named row to the sheet (it exists; an open one is no exclusion, an excluded
one is an X row) and each table's header to its counts. The generators (tests/test_tca_table.py,
test_sgp33_table.py, test_ts103481_table.py) derive the labels from the sheet's option rows; the tables of TS 102
230-2 and TS 31.122 are written by hand.

## The toolkit conformance specifications (row A111)

ETSI TS 102 384 V17.0.0 and 3GPP TS 31.124 V18.7.0 test a terminal. `tools/cat_conformance.py` reads each whole from
the library: Table A.1 (the terminal's options), the applicability table and its conditions, every case of clause
27.22 with its expected sequences and the codings it prints, into `tools/data/<doc>_*.tsv`, and the sequences the card
can play the UICC side of into `tests/data/<doc>_sequences.inc`; `tests/test_conf_cat.c` plays them with the card as
the UICC and the test as the terminal, and `tests/test_cat_table.py` derives `<doc>.tsv`, one row per sequence.

- The card numbers its commands (TS 102 223 v18.3 clause 6.5.1: each command of a card session has its own); the
  documents number every command of a sequence 1. The FETCH is compared but for that octet, and each TERMINAL
  RESPONSE is sent with the card's number (clause 6.8: the terminal answers with the command's).
- PROACTIVE COMMAND PENDING after PROACTIVE UICC SESSION ENDED has no command of the terminal's in the sequence to be
  the answer of; the replay sends STATUS there, as a terminal's poll would.
- A value the document leaves to the terminal ("xx", as the timer's value of TIMER EXPIRATION) is sent as '00'.
- A sequence whose coding the reader did not find, whose step it does not model (a UICC acknowledgement with data,
  an HCI event, a file update), or whose command the card cannot issue is "open: A111" with the reason. Among them
  four of TS 102 384 whose command is 256 octets: the card's proactive slot holds 255 (URDOS_PROACTIVE_MAX,
  core/include/urdos/toolkit.h), where TS 102 223 v18.3 clause 6.4.9 (NOTE, page 49) gives a proactive command 256.
- The applicability table and the cases' text are two readings of the same sequences; `tools/data/<doc>_differences.tsv`
  lists the pairs the reader finds in one only (22 of TS 102 384, 227 of TS 31.124), most of them rows of the
  applicability table the reader does not split.
- Findings (`<doc>_findings.tsv`): TS 102 384 prints ENVELOPE: EVENT DOWNLOAD USER ACTIVITY 1.1.1 as 'D6 0A' with
  seven octets after it (page 515), which the card answers '67 00'; its PROVIDE LOCAL INFORMATION 1.8 answers with
  the ESN 'C6', a tag TS 101 220 v19 reserves for 3GPP2, which the card does not know (CDMA, X4).

ETSI TS 102 268 V7.3.0 and 3GPP TS 31.213 V19 run their cases through test applets: `tools/api_conformance.py` reads
their test areas, `tests/test_api_table.py` derives `ts102268_v7.3.tsv` and `ts31213_v19.tsv`, each area pending on the
part that has its package (the applet runtime: uicc.access, uicc.toolkit and the CAT runtime environment, listed in
`ts102268_access.tsv` and `ts102268_toolkit.tsv`; the applet API: the others).
