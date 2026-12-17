---
title: "The image script"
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

# The image script

`urdos-mkimage` makes a card image from a provisioning script. The script is text, one operation per line. The
card's own code writes the image: the tool runs the core's creation functions and nothing else writes the format.
`tools/urdos_build.py` makes a script for you, and `tools/upp2prov.py` makes one from a profile package with pySim;
this page is for writing or reading one by hand.

<!-- ports/host/provision.c:22  * The script is text, one operation per line (header comment) -->

## The tool

    urdos-mkimage <script> <image>
    urdos-mkimage [--slots <2..64>] --flash <page>:<erase unit>:<units>[:clear][:legacy] <script> <flash file> [<identity folder>]
    urdos-mkimage --package <profile package> <image>
    urdos-mkimage --list <image>
    urdos-mkimage --packages <flash file>
    urdos-mkimage --platform <flash file>
    urdos-mkimage --faults <flash file>
    urdos-mkimage --rules <image>

<!-- ports/host/mkimage.c:575 usage: urdos-mkimage <provisioning script> (usage text) -->

The first form writes the profile's file system alone, in memory, and saves the bytes in use to `<image>`;
`urdos-host --image` loads it. The second form writes a store in a flash file, with a platform on it and the script's
card as the profile of slot 0; `urdos-host --flash` runs it. The geometry is three decimal numbers in bytes, for
example `256:4096:64`. `:clear` writes the store without the workstation's test cipher, for the Pico 2, which reads its
store in clear until it is sealed. `:legacy` makes the store in the format version before 3.

<!-- ports/host/mkimage.c:281 (argc == 5 || argc == 6) && strcmp(argv[1], "--flash") the flash form; ports/host/mkimage.c:293 bool clear = fields == 4 clear and legacy; ports/host/mkimage.c:298 a geometry is <page> the geometry message -->
<!-- ports/host/mkimage.c:284 :clear" writes the store without the workstation (comment; ":legacy" is the format before version 3 of urdos/store.h) -->

`--slots` gives the number of profile slots of the platform. It has to come before `--flash`. The default is 16 and the
largest is 64.

<!-- ports/host/mkimage.c:251 strcmp(argv[1], "--slots") == 0 --slots; ports/host/slot.h:38 #define HOST_PLATFORM_SLOTS_DEFAULT; ports/host/slot.h:39 #define HOST_PLATFORM_SLOTS_MAX -->

The optional last argument of the flash form is an identity folder: the files that make the eUICC (its EID, its
certificates, the CI keys, the default SM-DP+ address and so on). `urdos-build` makes the folder, and
[Platform items](../reference/platform-items.md) names the file that fills each item. The tool runs in this order:
the script, then the identity, then the IPAe's settings and the initial eIM configuration of the identity folder, then
the ISD-A's and ISD-R's key, store, SEMS and package lines, then the enabling of the profile.

<!-- ports/host/mkimage.c:309 rc = (place == NULL) ? -1 : host_provision the script; ports/host/mkimage.c:310 host_slot_identity(&g_slot, argv[5]) the identity; ports/host/mkimage.c:315 host_slot_ipae(&g_slot, argv[5]) the IPAe's settings and the initial eIM; ports/host/mkimage.c:320 host_provision_isda(argv[3] the ISD-A and ISD-R lines; ports/host/mkimage.c:323 host_slot_enable(&g_slot, &g_fs) the enabling -->

The other forms read what is already made. `--package` runs a profile package through the card's own interpreter and
writes an image only for a package that installs. `--list` prints every file, PIN, PUK and object of an image, one line
each. `--packages` prints the Java Card packages of a flash file. `--platform` prints the platform's pages, its file
system and each slot's record. `--faults` prints the life-cycle state and the count of countermeasure faults. `--rules`
prints, per file, what the access rule asks for READ, UPDATE, DEACTIVATE and ACTIVATE.

<!-- ports/host/mkimage.c:24  * urdos-mkimage --package <profile package> <image> to ports/host/mkimage.c:51  * urdos-mkimage --rules <image> (header comment of each form) -->

## The language

The first line is `urdos-provision 1` and the last is `end`. A script without the header is refused, and so is one
that ends without `end`. Each other line is one operation: a word, at most one bare argument, then `key=value` fields
separated by spaces or tabs. The bare argument has to come before the first field. A line that starts with `#` is a
comment; a `#` later in a line is no comment. A line has at most 24 fields. A field no operation reads is refused with
"field '...' is not known here", so a misspelled field never passes. A line that does not end in a newline within the
buffer is refused as too long.

<!-- ports/host/provision.c:2209 strcmp(op, "urdos-provision") != 0 the header line; ports/host/provision.c:1891 static bool split_line the line reader; ports/host/provision.c:118 #define MAX_FIELDS 24 fields; ports/host/provision.c:282 static bool all_used the unknown-field refusal; ports/host/provision.c:1900 fail(c, "line too long"); ports/host/provision.c:2269 end_seen = true the end line -->

Numbers are of two kinds. A decimal number is written in digits (`max=3`, `size=10`, `records=10`). Everything named
a file identifier, a record number, a key reference, a life cycle status or any byte is hexadecimal, two digits to the
byte and no prefix. A file identifier is four digits.

<!-- ports/host/provision.c:230 static bool parse_number decimal; ports/host/provision.c:368 parse_hex_value(fid_text, 2u, &value) a file identifier, two bytes of hex -->

A path is a chain of identifiers from the MF, separated by `/`: `3F00/7F10/6F3B`. An ADF has no identifier on the
card. Inside a script it is named by the temporary identifier its `adf` line gave it, which is the identifier a profile
package uses for it (TCA eUICC Profile Package v3.4.1 clause 8.3.2).

<!-- ports/host/provision.c:295 static urdos_node resolve the path; ports/host/provision.c:67  * a script it is named by the temporary one its profile package uses (TCA v3.4.1 clause 8.3.2, header comment) -->

A script runs top to bottom, so a file comes after its parent, a PIN after the directory it belongs to, and a key after
the domain it belongs to. When the last line is read the tool checks the whole card, and one failure stops the image.
The checks are these. Every file's access rule record exists in the EF.ARR it names. Every key reference a directory
lists has a PIN there or above. Every PIN's unblocking code exists there or above. EF.DIR (2F00), EF.PL (2F05),
EF.ICCID (2FE2) and EF.UMPC (2F08) are under the MF (TS 102 221 v18.4 clause 8.1). EF.UMPC is a transparent file of at
least three bytes (clause 13.6). The BER-TLV files hold data objects, each tag once (clause 11.3.0). The script has a
`seed` line.

<!-- ports/host/provision.c:1785 static void verify the final check; ports/host/provision.c:1831 mandatory[] = { { 0x2F00u the mandatory files; ports/host/provision.c:1848 is not a transparent file with the three bytes of clause 13.6; ports/host/provision.c:1861 urdos_bertlv_files_check(c->fs) != URDOS_BERTLV_OK; ports/host/provision.c:1882 names the unblocking code; ports/host/provision.c:1824 the script has no 'seed value= -->

## Files and directories

### `mf`, `df`, `adf`

    mf   arr=2F06:01 lcs=05 pins=010A0B shareable=1
    df   7F10 in=3F00 arr=2F06:01 lcs=05 pins=81010A0B shareable=1
    adf  7FD0 name=A0000000871002FF49FF0589 arr=2F06:01 lcs=05 pins=81010A0B shareable=1

<!-- ports/host/provision.c:26 mf   arr=2F06:01 lcs=05 (header comment example); ports/host/provision.c:418 static void op_directory -->

| Field | Meaning |
|---|---|
| `arr=<fid>:<record>` | the EF.ARR and the record that holds the file's access rule. The record is not zero. Required. |
| `lcs=<byte>` | the life cycle status integer. Required. |
| `pins=<references>` | the key references the directory lists, hexadecimal, one byte each, at most 8. Required. |
| `shareable=0` or `1` | default 1. |
| `in=<path>` | `df` only: the parent directory. Required for a `df`. |
| `name=<1 to 16 bytes>` | `adf` only: the DF name (the AID). Required. |

<!-- ports/host/provision.c:354 static bool common arr, lcs, shareable; ports/host/provision.c:426 const char *pins = field(f, "pins"); ports/host/provision.c:450 field(f, "name"); ports/host/provision.c:468 spec.parent = resolve(c, field(f, "in")); core/include/urdos/fs.h:95 #define URDOS_PIN_REFS_MAX; core/include/urdos/fs.h:89 #define URDOS_DF_NAME_MAX -->

`df` and `adf` take the file identifier as the bare argument. The ADF's is temporary and local to the script. The
parent of an ADF is the MF, and a script has at most 16 ADFs. Two ADFs may not use one temporary identifier.

<!-- ports/host/provision.c:117 #define MAX_ADFS; ports/host/provision.c:462 more than %u ADFs; ports/host/provision.c:488 the temporary identifier %04lX is used twice -->

### `ef`, `link`

    ef   2FE2 in=3F00 type=tr size=10 sfi=2 arr=2F06:03 lcs=05 special=40 shareable=1 data=9800...
    ef   6F3B in=3F00/7FD0 type=lf reclen=28 records=10 sfi=fid arr=6F06:05 lcs=05 special=00 shareable=1 data=...
    link 6F3B in=3F00/7F10 to=3F00/7FD0/6F3B sfi=none arr=2F06:0D lcs=05

<!-- ports/host/provision.c:29 ef   2FE2 in=3F00 type=tr (header comment example); ports/host/provision.c:499 static void op_ef -->

Both take the file identifier as the bare argument, `arr`, `lcs`, `shareable` as above, and these:

| Field | Meaning |
|---|---|
| `in=<path>` | the parent directory. Required. |
| `sfi=fid`, `none` or `1` to `30` | the short file identifier: taken from the file identifier, none, or the number. Required. |
| `type=tr`, `lf`, `cy` or `bt` | `ef` only: transparent, linear fixed, cyclic or BER-TLV. Required. |
| `size=<bytes>` | `tr` and `bt`: decimal, 1 to 65,535 for `tr`. A `bt` takes 0 when it has `max`. |
| `reclen=<bytes>`, `records=<count>` | `lf` and `cy`: decimal, record length 1 to 255 (1 to 254 for `cy`), records 1 to 254. |
| `max=<bytes>` | `bt` only: the maximum file size. A `bt` with neither a size nor a maximum holds nothing and is refused. |
| `special=<byte>` | `ef` only: the special file information. Required. |
| `data=<hex>` | `ef` only, optional: the content, written from offset 0. A file that does not fit is refused. |
| `to=<path>` | `link` only: the EF to link to. The target has to exist and be an EF; the link takes its kind. |

<!-- ports/host/provision.c:395 static bool sfi_field; core/include/urdos/fs.h:87 #define URDOS_SFI_MIN; core/include/urdos/fs.h:88 #define URDOS_SFI_MAX; ports/host/provision.c:604 const char *type = field(f, "type") type, special and data; ports/host/provision.c:614 parse_number(field(f, "size"), MAX_BODY, &value) || value == 0u size of tr; ports/host/provision.c:621 parse_number(field(f, "reclen"); ports/host/provision.c:626 parse_number(field(f, "records"); core/include/urdos/fs.h:91 #define URDOS_RECORDS_MAX; core/include/urdos/fs.h:92 #define URDOS_RECORD_LENGTH_MAX; core/include/urdos/fs.h:93 #define URDOS_CYCLIC_RECORD_LENGTH_MAX; core/src/fs.c:1100 URDOS_CYCLIC_RECORD_LENGTH_MAX : URDOS_RECORD_LENGTH_MAX; ports/host/provision.c:643 field(f, "max") != NULL; ports/host/provision.c:597 spec.link = resolve(c, field(f, "to")); ports/host/provision.c:651 a BER-TLV EF with neither a reserved nor a maximum -->

### `dflink`

    dflink 7FA1 in=3F00 to=3F00/7F11 arr=2F06:0D lcs=05

<!-- ports/host/provision.c:503 static void op_dflink; ports/host/provision.c:548 static void op_pinshare; tools/upp2prov.py:1077 def df_link -->

A DF link (TCA v3.4.1 clause 8.3.5, "Create DF Link"): a DF of its own file identifier, access rule and life cycle
status in `in`, that names the DF `to`. The file identifier is the bare argument; `arr` and `lcs` are as above. What the
link shows of itself beyond those is the named DF's: its file descriptor (and with it `shareable`, which the line
therefore does not take), its PIN status template and its local PINs, and the files beneath it. A path through a link
in a later line reaches the files of the DF it names. The target has to exist and be a DF: not the MF, not an ADF, not
an EF. A link is no file of its own beneath it and counts among the script's links.

### `pinshare`

    pinshare in=3F00/7FE0 from=3F00/7FF1

The directory `in` has no local PINs of its own and uses those of the DF or ADF `from` (TCA v3.4.1 clause 8.5.1,
pinCodes `filePath`: "PIN can be either defined in the current context or shared with another DF/ADF"). Both have to
exist and differ, and `in` may not have PINs of its own already.

## PINs, PUKs and authentication

### `pin`, `puk`

    puk  01 in=3F00 max=10 left=10 value=3131313131313131
    pin  01 in=3F00 enabled=0 change=1 statechange=1 max=3 left=3 puk=01 value=31313131FFFFFFFF

<!-- ports/host/provision.c:38 puk  01 in=3F00 max=10 left=10 (header comment example); ports/host/provision.c:690 static void op_secret -->

The bare argument is the key reference, one byte. `in=<path>` is the directory the PIN belongs to. `max` and `left` are
the attempts the PIN allows and has left, in decimal: `max` 1 to 15, `left` 0 to `max`. `value` is 8 bytes, hexadecimal, and every test value
here is a test value and nothing else. A `pin` also takes `enabled`, `change` and `statechange`, each `0` or `1`, and
`puk=<key reference>` or `puk=none`. A PIN that names a PUK needs that PUK to exist in the same directory or above.

<!-- ports/host/provision.c:704 pin.context = resolve(c, field(f, "in")); ports/host/provision.c:709 parse_number(field(f, "max"), 15u; ports/host/provision.c:714 parse_number(field(f, "left"), 15u; core/src/fs.c:1635 pin->tries_max == 0u || pin->tries_max > 15u || pin->tries_left > pin->tries_max; ports/host/provision.c:721 value=<8 bytes in hex> is missing; ports/host/provision.c:728 { "enabled", URDOS_PIN_ENABLED }; ports/host/provision.c:743 puk=<key reference>|none is missing; ports/host/provision.c:1882 names the unblocking code %02X, which does not exist -->

### `aka`

    aka  in=3F00/7FD0 algorithm=3 options=02 key=<16 bytes in hex>
    aka  in=3F00/7FD0 algorithm=1 options=00 key=<16 bytes> opc=<16 bytes> [r= c= sqn_options= delta= age= sqn_init=]
    aka  in=3F00/7FD0 algorithm=2 options=01 key=<16 or 32 bytes> opc=<TOPc, 32 bytes> [keccak= sqn_options= delta= age= sqn_init=]
    aka  in=3F00/7FB0 map=3F00/7FD0 options=06 [sqn_options= delta= age= sqn_init=]

<!-- ports/host/provision.c:40 aka  in=3F00/7FD0 algorithm=3 (header comment examples); ports/host/provision.c:844 static void op_aka(; ports/host/provision.c:770 static void op_aka_mapping -->

The authentication parameters of an application (TCA v3.4.1 clause 8.4.2). `in` names the ADF, and it has to be an ADF.
`algorithm` is the algorithm identifier: 1 Milenage, 2 Tuak, 3 the USIM test algorithm. `options` is the
algorithmOptions byte.

<!-- ports/host/provision.c:861 in=<path>: no application is there; ports/host/provision.c:869 parse_number(field(f, "algorithm"), 255u; ports/host/provision.c:874 options=<algorithmOptions, one byte in hex>; ports/host/provision.c:883 if (algorithm == URDOS_AKA_MILENAGE); ports/host/provision.c:944 if (algorithm == URDOS_AKA_TUAK); core/include/urdos/aka.h:110 #define URDOS_AKA_MILENAGE; core/include/urdos/aka.h:153 #define URDOS_AKA_TUAK -->

For Milenage the key is 16 bytes and `opc` is 16 bytes. The defaults, taken from TCA v3.4.1 clause 8.4.2, are `r`
`4000204060`, the five constants `c`, `sqn_options` `02`, and `delta` and `age` `000010000000`. `sqn_init` is 32 numbers
of 6 bytes, zero when absent. The card refuses rotations of 128 or more, two pairs of constants that are the same,
sqnOptions with reserved bits set, and a delta, age limit or sequence number over 43 bits.

<!-- ports/host/provision.c:895 { "r", 32u, 5u, "4000204060" } the Milenage defaults (TCA v3.4.1 clause 8.4.2); ports/host/provision.c:907 Milenage has a key of 16 bytes; ports/host/provision.c:936 Milenage takes rotations below 128 -->

For Tuak the key is 16 or 32 bytes and `opc` is the 32 bytes of TOPc. `keccak` is the number of iterations, default
`01`. `sqn_options`, `delta`, `age` and `sqn_init` have the same defaults. The options are `00`, `01` or `02`
(TS 33.102 clause 6.3.7 as the card cites it).

<!-- ports/host/provision.c:956 { "keccak", URDOS_AKA_TUAK_AT_ITERATIONS, 1u, "01" }; ports/host/provision.c:966 Tuak has a key of 128 or 256 bits; ports/host/provision.c:997 Tuak is run with MACs of 64 bits (3GPP TS 33.102 clause 6.3.7) -->

For the test algorithm the key is 16 bytes and no other field is read.

<!-- ports/host/provision.c:1013 the algorithms are Milenage (algorithm=1), Tuak (algorithm=2) -->

With `map=<path>` the parameters are those of another application (TCA v3.4.1 clause 8.4.2, mappingParameter): the
source has to be an ADF whose parameters stand above this line. `options` is the mappingOptions byte: 00, 02, 04 or 06.
The fields `sqn_options`, `delta`, `age` and `sqn_init` may be given only where the mapping options leave the rules and
start values to the application itself.

<!-- ports/host/provision.c:864 text = field(f, "map"); ports/host/provision.c:805 cannot be given: with mappingOptions; ports/host/provision.c:832 a mapping takes mappingOptions 00, 02, 04 or 06 -->

### `authmax`

    authmax max=<3 bytes in hex>

The profile's limit on AUTHENTICATE commands (TCA v3.4.1 clause 8.4.2, authCounterMax). A profile has one.

<!-- ports/host/provision.c:1022 static void op_authmax; ports/host/provision.c:1039 a profile has one limit at most -->

### `ssimeap`

    ssimeap in=<the SSIM's ADF> kdfs=<the KDFs, one octet each, in hex> [name=<networkName in hex>]

An SSIM's EAP-AKA' parameters (TS 31.105 v19.2 clause 7.2). `in` names an SSIM application (RID `A000000087`,
application code `100C`). `kdfs` holds at least one octet. Without `name` the parameters have no network name. An SSIM
has one set.

<!-- ports/host/provision.c:1050 static void op_ssimeap; ports/host/provision.c:1070 no SSIM is there (RID; ports/host/provision.c:1076 ssimeap kdfs=<1 to %u octets in hex>; ports/host/provision.c:1099 an SSIM has one set of parameters -->

## Security domains and remote file management

These lines make the profile's domains (urdos/sd.h). A domain has an index, 0 to 15, and the MNO-SD is index 0.

<!-- ports/host/provision.c:1133 sd index= aid= privileges= lcs=: a security domain of the profile; core/include/urdos/sd.h:38 #define URDOS_SD_MAX -->

### `sd`

    sd   index=0 aid=A000000151000000 privileges=82DC00 lcs=0F
    sd   index=1 aid=<AID> privileges=<3 bytes> lcs=<byte> assoc=<index> msl=<2 bytes> tars=<3n bytes>

| Field | Meaning |
|---|---|
| `index=<0 to 15>` | the domain's number. Decimal. Required. |
| `aid=<5 to 16 bytes>` | the AID. Required. |
| `privileges=<3 bytes>` | held to what the card's own installer takes (`urdos_privileges_check`): Security Domain and Trusted Path on every domain, nothing the eUICC forbids. Required. |
| `lcs=<byte>` | the life cycle state. Required. |
| `assoc=<index>` | the domain it is associated with. |
| `msl=<2 bytes>` | its minimum security level. |
| `tars=<3n bytes>` | its TARs, three bytes each, at most 4. |

<!-- ports/host/provision.c:1134 static void op_sd; ports/host/provision.c:1143 const char *assoc = field(f, "assoc"); ports/host/provision.c:1176 urdos_privileges_check((index == 0u); core/include/urdos/sd.h:36 #define URDOS_SD_AID_MAX; core/include/urdos/sd.h:230 #define URDOS_SD_MSL_MAX; core/include/urdos/sd.h:231 #define URDOS_SD_TARS -->

### `key`

    key  sd=0 version=02 id=01 type=88 mac=08 data=<the key in hex> [counter=<5 bytes in hex>] [access=<1 byte>]
    key  sd=0 version=70 id=01 type=<type>[,<type>...] data=<component>[,<component>...] [usage=<1 or 2 bytes>] [access=<1 byte>]

A key of a domain's key set. The domain has to exist above this line. The first form is a key of a set: `version` and
`id` are bytes, `type` is the key type byte, `mac` the MAC length, `data` the key. `counter` is 5 bytes and sets the
set's initial counter. `access` is the keyAccess byte, `00`, `01`, `02` or `FF`; it cannot be given for an SCP80 key
(versions `01` to `0F`), whose keyAccess the card ignores. A key given twice is refused.

<!-- ports/host/provision.c:1311 static void op_key(; ports/host/provision.c:1339 key sd= version= id= type= mac= data= [counter=<5 bytes>] is missing; ports/host/provision.c:1350 is no keyAccess the card keeps with this key; core/include/urdos/sd.h:47 #define URDOS_SD_SCP80_FIRST; ports/host/provision.c:1373 "given twice" -->

The second form is a key record, for the key versions the card keeps as records: SCP11 `18` to `1F`, SCP81 `40` to `4F`,
and `70` to `7F` except `74` (GP CIC v2.1 Table 4-2). It has no `mac` and no `counter`. `type` and `data` are lists of
the same length, separated by commas; a record has at most 5 components, and its components take at most 660 octets
together. `usage` is the keyUsageQualifier, one or two bytes; `access` is the keyAccess, `00` when absent (TCA
v3.4.1 clause 8.6.3).

<!-- ports/host/provision.c:1242 key sd= version= id= type=<t> (the record versions, in the comment); ports/host/provision.c:1248 static void op_key_record; core/include/urdos/sd.h:471 #define URDOS_SD_COMPONENTS_MAX; core/include/urdos/sd.h:475 #define URDOS_SD_VALUES_MAX -->

### `store`

    store sd=0 dgis=<hex>
    store sd=0 tlvs=<hex>

One write of a domain's Data Store: DGIs as an sdPersoData or a STORE DATA of DGI format (`dgis`), or BER-TLV objects
(`tlvs`). Give one of the two. The value is at most 261 octets, the size of one STORE DATA data field. The card refuses
a write whose identifier is taken, that does not read, that names an object the domain makes itself, that is not
supported, that has no room, or when the storage fails.

<!-- ports/host/provision.c:1383 static void op_store; ports/host/provision.c:1386 uint8_t data[261]; ports/host/provision.c:1394 static const char *const why[] -->

### `rfm`

    rfm  index=0 aid=A00000055910100002 sd=0 tars=B00140[,<TAR>...] msl=02 uicc=00 admin=00
         [adf=A0000000871002FF49FF0589 adfaccess=00 adfadmin=00]

An RFM instance (TCA v3.4.1 clause 8.8). `index` is 0 to 15 and `sd` is the domain it is a receiver of, which has to exist
above this line. `aid` is the instance's AID, 5 bytes or more. `tars` is `none` or up to 4 TARs of 3 bytes separated by commas. `msl` is a
byte. `uicc` and `admin` are access domains (TS 102 226 v19 clause 8.2.1.3.2.5) as the card accepts them. `adf` is the
ADF the instance reaches; with it, `adfaccess` and `adfadmin` are required, and an ADF of that name has to exist.

<!-- ports/host/provision.c:1429 static void op_rfm; core/include/urdos/sd.h:73 #define URDOS_RFM_MAX; core/include/urdos/sd.h:74 #define URDOS_RFM_TARS; ports/host/provision.c:1121 static bool domain_field; ports/host/provision.c:1120 An access domain (TS 102 226 v19 clause 8.2.1.3.2.5) -->

## Access rule applications

    ara     kind=m|c aid=<AID> sd=<n> [lc=07] [privileges=000000] [pages=<1 to 8>]
    ararule aid=<AID of the ARA> rule=<REF-AR-DO in hex>

An `ara` line makes an access rule application of the profile (GPD_SPE_013 v1.1.0.10 clause 2): the ARA-M (`kind=m`,
AID `A00000015141434C00`, one at most) or an ARA-C (`kind=c`), associated with the domain `sd`, which has to exist above
this line. `aid` is 5 to 16 bytes, `lc` the life cycle state (default `07`), `privileges` 3 bytes and `pages` the pages
of rules it has room for (default 4). An `ararule` line stores one rule in an ARA an `ara` line made, as STORE DATA
(Command-Store-REF-AR-DO) stores it, by the same function the card runs; a REF-AR-DO is at most 512 bytes. A rule the card
refuses refuses the image ([UX-31](../register/ux-31-seac-card-side.md), [UX-39](../register/ux-39-pkcs15-directory-and-package-aras.md)).

<!-- ports/host/provision.c:1429 static void op_ara; ports/host/provision.c:1548 static void op_ararule; core/include/urdos/ara.h:70 #define URDOS_ARA_AID_MIN; core/include/urdos/ara.h:74 #define URDOS_ARA_PAGES_MAX; core/include/urdos/ara.h:75 #define URDOS_ARA_PAGES_DEFAULT; core/include/urdos/ara.h:77 #define URDOS_ARA_RULE_MAX; core/include/urdos/ara.h:93 #define URDOS_ARA_SELECTABLE -->

## The card's seed and packages

### `seed`

    seed value=<32 bytes in hex>

What the card's random numbers start from (urdos/random.h). A script needs one: without it the card makes no random
numbers. 32 times the same byte is refused as a placeholder someone forgot. On a platform the seed goes to the
platform's own record.

<!-- ports/host/provision.c:1587 static void op_seed; ports/host/provision.c:1604 32 times the same byte is no seed; ports/host/provision.c:1824 the card needs a seed for its random numbers -->

### `application`

    application scws_local|usat_interpreter|ecat

The card is made for this optional toolkit application: the SCWS local server, the USAT Interpreter or the eCAT client.
Each is a build option ([UX-66](../register/ux-66-optional-applications-off-in-the-release.md)), and a script that names
one the `urdos-mkimage` build does not carry is refused, so that no image is made for a card that would not run it. The
line writes nothing. Another name is refused.

<!-- ports/host/provision.c op_application -->

### `loadfile`

    loadfile file=<load file> owner=profile|isda [sd=<the associated domain's AID>]

A Java Card package, linked by the card's own linker into the registry of loaded packages of its owner. `file` is a load file in the
compact form the card's loader reads: the toolchain's converter `urt_convert` (`toolchain/`) writes one, `<name>.lf`,
from a package's class files. It is empty or too large when it is 0 octets or the linker's image limit or more. The line works only
with `--flash`. `owner=profile` puts the package into the profile's package area, which the first such line makes; `owner=isda` puts it
into the ISD-A's, which the identity makes together with the ISD-A's key set, so those lines are linked after the identity. A package
is associated with the profile's MNO-SD, or with the domain `sd` names. The ISD-A's lines have the ISD-A as their domain.

<!-- ports/host/provision.c:1702 static void op_loadfile; ports/host/provision.c:1730 a package is written to the platform: make the image with --flash; ports/host/provision.c:1751 is empty or above %u octets; ports/host/provision.c:1665 static bool associated_domain; ports/host/provision.c:1760 urdos_platform_area_create(c->platform, owner, URDOS_AREA_PACKAGE -->

## Lines of the ISD-A and the ISD-R

A `key` or `store` line with `owner=isda`, and a `key` line with `owner=isdr`, are read in the first pass and applied
after the identity has made the domain, in the same run. They need `--flash` and an identity folder. Their `sd` is `0`.
`owner=isda` takes the same fields as the lines above. Any other owner is refused. The SEMS Application's lines, `semscert
owner=isda` and `sems owner=isda`, are read and applied the same way ([UX-34](../register/ux-34-sems-card-choices.md)).

<!-- ports/host/provision.c:2233 the only owner of a key or store line is isda; ports/host/provision.c:2510 int host_provision_isda; ports/host/provision.c:2380 key owner=isdr: the ISD-R is sd=0; ports/host/provision.c:2217 if (strcmp(op, "sems") == 0 || strcmp(op, "semscert") == 0) -->

The ISD-R key lines are an UrdOS extension: SGP.22 and SGP.32 give the ISD-R no key set. Each is held to a narrower
range before the line is stored: SCP80 versions `01` to `0F` and SCP03 `30` to `3F`, with key ids `01` to `03`, type
`88` and `mac` `04` or `08`; a `counter` only on SCP80, an `access` only on SCP03; SCP81 versions `40` to `4F` as key
records with no `mac`, `counter`, `access` or `usage`. No key of the ISD-R takes `usage`. A script with no such line
makes no ISD-R record.

<!-- ports/host/provision.c:2321 static const char *isdr_line_refused; ports/host/provision.c:2379 static void op_isdr_key; ports/host/provision.c:62 a key of the ISD-R (header comment) -->

A factory reset keeps at most four ISD-A key sets and two ISD-R key sets, and the tool refuses an image with more
(urdos/osupdate.h `URDOS_OSU_ISDA_SETS_MAX` and `URDOS_OSU_ISDR_SETS_MAX`).

<!-- tools/urdos_build/plan.py:73 ISDA_SETS_MAX = 4; tools/urdos_build/plan.py:74 ISDR_SETS_MAX = 2 with the comment naming urdos/osupdate.h URDOS_OSU_ISDA_SETS_MAX and URDOS_OSU_ISDR_SETS_MAX -->

## What the script does not set

Many settings are not in the script but in the identity folder or in the image's other parts: see
[Platform items](../reference/platform-items.md) for what the identity folder holds, and the [configuration
overview](index.md) for the other places.
