---
title: "urdos-build: the image builder"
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

# urdos-build: the image builder

This page is the reference of the image builder's configuration. Every key of the configuration, with what it accepts, is listed in
[the generated key reference](../reference/urdos-build-keys.md); [Configuration](index.md) says where each kind of
setting lives.

urdos-build turns one configuration file into what a card needs to start: the store image, the signed OS image and, for the
Pico 2, the board file. It also makes the signed orders the boot code takes over the OS's life and shows what any of these
files holds. The tool writes files into a folder the user names and stops. It never talks to a board: no picotool, no
probe, no copy to a drive. The user copies `board.uf2` to the board's BOOTSEL drive.

The tool carries no key and no certificate of any kind, test ones included. Every build names the EUM certificate (and the
EUM's key when the tool signs the eUICC certificate), the CI certificates and the OS keys as files the user supplies.
Within this project only test material is used (SGP.26 test certificates, test EIDs, names under example.test).

## Surfaces

One core (tools/urdos_build/api.py) has five surfaces: the commands below, the interactive shell, `--cmd` and `--stdin`
as YggdraSIM's shells take them (its guides/CLI_AND_PIPING_GUIDE.md), `--json` output with stable exit codes, and a GUI
builder of its own. Each gives the same answers, since each calls the same functions.

| Exit code | Meaning |
|---|---|
| 0 | done |
| 1 | refused: the configuration, an order or a file; the answer lists each refusal with its place and clause |
| 2 | usage: a missing argument, an unknown command, a shell line that does not parse |
| 3 | failed: a tool or the file system (urdos-mkimage missing, a folder that cannot be written) |

## Commands

    tools/urdos_build.py [--json] check <config.toml> [--isdr-keys-card-pending]
    tools/urdos_build.py [--json] build <config.toml> --out <empty folder> [--mkimage build/host/urdos-mkimage] [--dry-run] [--isdr-keys-card-pending]
    tools/urdos_build.py keygen <private.pem> [--passphrase-file <file>]
    tools/urdos_build.py boot-keys --operational <pem> [--root <pem>] [--operational-passphrase-file F] [--root-passphrase-file F] --out <boot-keys.h>
                         [--operational-ml <pem> [--root-ml <pem>]]
    tools/urdos_build.py order (delete|terminate|rotate|update|update-retain|reflash) --key <pem> --running <image> --rollback N --out <file> ...
                         [--ml-key <pem>] [--new-ml-key <pem>]
    tools/urdos_build.py inspect <file>
    tools/urdos_build.py card-request <store.flash> --config <config.toml> --curve nist|brp --out <request.der> [--host <urdos-host>]
    tools/urdos_build.py card-install <store.flash> --config <config.toml> --cert <cert.der> [--cert ...] [--eum-cert <der> ...] [--host <urdos-host>]
    tools/urdos_build.py gui [<config.toml>] [--port N] [--no-window] [--mkimage <path>]

With `--json` a command writes one JSON object to standard output: `command`, `ok`, `exit`, `refusals` (each with
`where`, `what`, `clause`, `kind`) and what the command made (`files`, `manifest`, `board`, `lines`, ...). Without it,
a check's refusals go to standard output and any other command's to standard error.

## The shell

`tools/urdos_build.py` with no command is the interactive shell (prompt `urdos-build>` on a terminal). The same commands
run without a prompt:

    tools/urdos_build.py --cmd "USE card.toml; SET os.rollback 2; CHECK; BUILD --out out/card-1; EXIT"
    tools/urdos_build.py --json --stdin < build-script.txt

`--cmd` takes commands separated by `;`, `--stdin` one per line; blank lines and lines starting with `#` are skipped;
`EXIT` ends the script. A script runs in order and stops at the first command whose exit code is not 0, with that code
(the interactive shell goes on). Commands, case not significant:

| Command | What it does |
|---|---|
| `USE <config.toml>` | reads a configuration; CHECK and BUILD use it with the edits made since |
| `NEW <config.toml>` | starts from the example; nothing is written until SAVE |
| `SHOW [<key>]` | the configuration as TOML, or one value; keys are dotted, list items numbered (`isd_a.keys.0.key_access`) |
| `SET <key> <value>` | a TOML value (`true`, `12`, `"text"`, `["ppr1"]`); a word that is no TOML value is taken as text |
| `UNSET <key>` | removes a value |
| `SAVE [<config.toml>]` | writes the configuration through tools/urdos_build/tomlw.py; comments of the file read are not kept |
| `CHECK`, `BUILD`, `INSPECT`, `KEYGEN`, `BOOT-KEYS`, `ORDER` | the commands above, with the same arguments; CHECK and BUILD without a file take the configuration in use |
| `JSON ON` / `JSON OFF` | JSON Lines or text |
| `HELP`, `EXIT` | |

## The GUI

`tools/urdos_build.py gui [card.toml]` opens a window with the look of YggdraSIM's GUI Command Center. The
configuration is filled in as fields; nobody has to write TOML. Without a file it starts a new card.

![The image builder after a build: the configuration's sections on the left, the fields of one section in the middle, and on the right the files written and the manifest](../assets/images/urdos-build-build.png)

| Part of the window | What it does |
|---|---|
| Top bar | the file open, the target and the OS version it names, the server's state, the theme (Nord or 1oT, light or dark; the system's by default) |
| Configuration | the sections, from the target and the Profile to the Security Domains; a yellow number counts what is still to fill in, a red one what is refused |
| File | Import, Save (Ctrl+S), Save as, New and Example; Browse at a field opens the system's file dialog |
| Fields | the settings of the section under the names the standards give them (`eimSupportedProtocol`, `pprIds`, `keyVersionNumber`), each with its range and what the card has when it is left empty; Undo takes the last change back |
| Text | the same configuration as TOML in an editor |
| Check | holds every setting to its clause and writes nothing (Ctrl+Enter); the tick box is `--isdr-keys-card-pending` |
| Build | writes the card's files into an empty folder, or nothing with Dry run |
| Inspect | shows what an image, an order, a board file or a store holds |
| Result | the answer: each refusal with its clause, or the files and the manifest |
| Messages | one line for each command run |

The core's check runs after every change, so a field says at once when it is required or when its value cannot be. Check
lists all of it with the clauses, and a click on a refusal goes to its field (or its line, in the Text view):

![A check with two refused settings: each is listed with its clause and marked at its field](../assets/images/urdos-build-refused.png)

Fields that depend on another appear with it: the card's own certificate and key when the identity is imported, the boot
code for a Pico 2. A setting that has a value in the file is always shown, so that nothing is hidden that would be
refused. Key sets are added whole, with the next free version, and key values are covered until Show is pressed:

![The security domain's keys, one of them open](../assets/images/urdos-build-keys.png)

The fields and the text are one file. A field changes its own setting in the text and leaves the rest, comments included;
an emptied field takes the key out. When the file has a form the window cannot edit in place (a dotted key, a text over
several lines), it is written anew without its comments, the window says so, and Undo brings it back. While the text is
no TOML, the fields wait and the window names the line.

### A configuration kept for the next card

A configuration is a TOML file, and the same one serves the window, the shell, the command line and the library. Save as
writes it under a name of its own, Import takes it into the builder again, and "Save the configuration with the image"
puts a copy, `card.toml`, into the folder of the build. For the next card it is imported, given its individual
identification number, and built.

The files a configuration names are found from its own folder. Saved to another folder, it names the same files from
there; the certificates, keys and payloads themselves are not copied. A typed name never writes over a file that is not
the one open, and the window asks before it leaves changes that are not saved. A configuration holds the key values of
`[[isd_a.keys]]` and the ECASD's key set as they are, so a new file is readable by its owner alone; keep it as the
keys are kept.

In a browser, without the window, Import picks a file through the browser, which gives its text and not its folder: its
relative paths start from the folder the builder works in, and the page says which. Open and Save take a typed path.

Inspect reads a file back and shows its fields, never a key:

![Inspect on a signed OS image, in the light theme](../assets/images/urdos-build-inspect.png)

The pictures show test values alone: an SGP.26 EID and test certificates, and names under example.test.

It works as YggdraSIM's GUI Command Center does: a local server serves one page and a JSON
API, shown in a pywebview window (`--no-window`, or no pywebview: the address is printed for a browser). The server is
Python's standard library alone, bound to 127.0.0.1; every `/api/` request needs the launch's bearer token, which the
page gets from its address's fragment; a Host other than the loopback's is refused; the page's CSP allows its own script
alone. The GUI never writes a board file: a Pico 2 build through it makes and checks the board file in memory and shows
its size and digest; the command line's `build` writes `board.uf2`.

API routes (JSON in and out, as the command line's `--json`): `GET /api/health`, `GET /api/example`, `GET /api/form`
(the fields, `tools/urdos_build/form.py`), `POST /api/read` `{text}` (what it says), `POST /api/edit` `{text, where, value}`
or `{text, where, remove}` (one setting changed), `POST /api/pick` `{kind, path, relative}` (the window's file dialog),
`POST /api/open` `{path}`, `POST /api/save` `{path, text, from, replace}` (a `.toml` name; text that is no TOML is not saved;
`from`: the file whose folder the text's paths start from, when it is saved under another name), `POST /api/format`
`{text}`, `POST /api/check` `{text, path, isdr_keys_card_pending}`, `POST /api/build` `{text, path, out, dry_run,
isdr_keys_card_pending, keep_config}`, `POST /api/inspect` `{path}`.

## Library API

For UrdOS's module in YggdraSIM and any other program, `tools/urdos_build/api.py` (with `tools` on `sys.path`: `from
urdos_build import api`). It prints nothing, reads no standard input and talks to no board; every function returns a
dictionary that `json.dumps` takes, with `ok`, `exit` (`api.EXIT_OK`, `EXIT_REFUSED`, `EXIT_USAGE`, `EXIT_FAILED`) and
`refusals`. `api.API_VERSION` is 1.

| Function | Answer |
|---|---|
| `check(config, *, base=None, isdr_keys_card_pending=False)` | `target`, `isd_r_keys` |
| `build(config, out, *, base=None, mkimage=None, dry_run=False, isdr_keys_card_pending=False, write_board=False)` | `files`, `manifest`, `board` (`octets`, `sha256`, `written`), `isdr_report`, `uf2_set` |
| `inspect(path)` | `kind`, `lines` |
| `keygen(path, *, passphrase_file=None)` | `public_point`, `fingerprint` (never the key) |
| `boot_keys(out, operational, *, operational_index=0, root=None, root_index=1, operational_passphrase_file=None, root_passphrase_file=None, operational_ml=None, root_ml=None)` | `path`, `indexes`, and `pq_path` when the ML-DSA files are given |
| `order(kind, *, key, running, out, rollback, key_index=0, passphrase_file=None, eid=None, installs=None, payload=None, version=None, rotation=None, new_key=None, new_passphrase_file=None, ml_key=None, new_ml_key=None)` | `path`, `lines` |
| `card_request(store, config, curve, out, *, host=None, base=None)` | `path`, `subject`, `public_key_sha256` |
| `card_install(store, config, certificates, *, eum=None, host=None, base=None)` | `curves` |
| `example()` | the example's text |

`config` is a `pathlib.Path` (a TOML file; its paths are taken from its folder), a `str` of TOML text or a `dict` as
`tomllib` reads one (paths from `base`, else the working folder). `write_board=True` writes `out/board.uf2`; a caller
other than the command line leaves it False.

A first Pico 2 build goes: `keygen` for both tiers, `boot-keys` for the boot code's header, the build of the boot code with it, then `build`.
`check` reads the configuration and prints every refusal; it writes nothing. `build --dry-run` also reads the keys and certificates, makes the
eUICC identity in memory and stops before the first file. A build with any refusal writes nothing. A refusal names the place in the file, what is
wrong and the clause it is held to. Its `kind` is "refused" (the specification or the card's own check forbids the value) or "not built" (the
specification allows the value and the image has no place for it). A value is never accepted and dropped.

## What a build writes

| File | What it is |
|---|---|
| `store.flash` | the store image, written by the card's own code (`urdos-mkimage --flash`), mode 0600: it holds the eUICC's private keys |
| `os-image.urdos` | the signed OS image of the first install (urdos/osupdate.h), which binds the operational key |
| `boot-keys.h` | the boot code's trusted keys as public points, the form of ports/pico2/osboot_keys.h, with the root key's index as OSBOOT_ROOT_KEYS, for the build of the boot code |
| `boot-keys-pq.h` | with the tiers' ML-DSA key files only: their sets and the SHA-256 of their public keys, and the root's ML-DSA public key whole, the form of ports/pico2/osboot_keys_pq.h, for a boot code built with URDOS_OSBOOT_HYBRID |
| `manifest.txt` | what the build holds: key fingerprints, the EID, certificate subjects and fingerprints, the image's fields; never a key value |
| `board.uf2` | Pico 2 only: the boot code, slot 0 with the image, slot 1 erased, the store and its life-cycle unit (tools/uf2.py) |
| `firmware.region` | workstation only: the OS update region `urdos-host --flash store.flash --firmware firmware.region` takes |

The flash layout: boot area 64 KB, slots of 0x138000 at 0x010000 and 0x148000 (a payload of at most 1,273,856 octets), the
store's 383 sectors from 0x280000 and the life-cycle unit in the flash's last sector. It is one table,
tools/urdos_build/layout.py.

The private keys and the provisioning script live only in a working folder of mode 0700 that the build removes when it
ends. A key the tool makes is written once, mode 0600, to a file that did not exist, encrypted when a passphrase file is
given. Signatures are deterministic (RFC 6979), so the same keys and inputs give the same image.

## The configuration

`docs/urdos-build.example.toml` is a whole example of test values. Relative paths are taken from the configuration's
folder.

### `format`, `[board]`, `[os]`

`format = 1`. `board.target` is `pico2` or `workstation`. `board.applications` lists the optional toolkit applications the card is made
for, by the names of their build options (`scws_local`, `usat_interpreter`, `ecat`; empty by default): the Pico 2's release firmware
carries none of them, so a Pico 2 build that names one is refused as not built; a workstation build hands each to `urdos-mkimage` as an
`application` line, which refuses one its build does not carry
([UX-66](../register/ux-66-optional-applications-off-in-the-release.md)). `[os]`: `version` (euiccFirmwareVer, three numbers 0 to 255),
`sgp22` (INFOOS3), `rollback` (the floor carried by every image), `impact` (`none`, `temporary`, `permanent`; SGP.21 v3.1 Table 40
INFOOS4), `reboots` (INFOOS5), `payload` (the firmware as it lies in a slot, the user's build, at most a slot's payload) and, for the
Pico 2, `boot_elf` (the boot code's ELF, built with `boot-keys.h`). A build is refused before it writes anything when the boot code
does not hold the operational key's public point. The check finds the point anywhere in the boot code's octets, not at its index in the
table. `sgp22` is declared, not held to the build's feature table.

### `[os.keys]`

Two tiers: `operational` signs images and orders; `root`, kept offline, signs rotations and recovery. Each is a PEM file
with an optional `<tier>_passphrase_file` and an `<tier>_index` (0 to 3) among the boot code's keys; the two indexes
differ. `make = true` makes a key that is not there yet, on the workstation only: on the Pico 2 the keys come first
(`keygen`, `boot-keys`), since the boot code is built with them. `boot_keys` lists the public points (hex, '04' X Y) the
boot code was built with; the operational key has to be at its index.

Format 2: `operational_ml` and `root_ml` name each tier's ML-DSA key file (both or neither; test keys from `os_image.py
ml-keygen --test`; the example has the two lines commented). The first image is then of format 2, `boot-keys-pq.h` is
written beside `boot-keys.h`, and a Pico 2 build is refused before it writes anything when the boot code's ELF lacks the
operational key's ML-DSA set and hash, the root's, or the root's ML-DSA public key (a boot code built with
URDOS_OSBOOT_HYBRID and that header). On the command line, `boot-keys --operational-ml F --root-ml F` writes the same
`boot-keys-pq.h` beside `--out` (its stem and `-pq`), and `order ... --ml-key F` (a rotation also `--new-ml-key F`) makes
an order of format 2; the GUI has a field for each file.

### `[identity]`

How to bring a chain of your own is a guide: [your own certificates](../getting-started/your-own-material.md).

`form = "make"`: per curve (`[identity.nist]`, `[identity.brp]`) the EUM's `eum_cert` and `eum_key`; the tool makes the
eUICC's key pair and CERT.EUICC.ECDSA (SGP.22 v2.7 clause 4.5.2.1.0.2, Table 11) under an EID whose first 8 digits are an
IIN of the EUM certificate's name constraints (`iin` picks one), with `number` as digits 19 to 30. `form = "import"`: per
curve `eum_cert`, `euicc_cert` and `euicc_key`, held to Table 11 and to one another. `ci` lists one to four CI
certificates the card trusts (SGP.22 v2.7 clause 2.4.2).

`form = "card"` (register page [UX-93](../register/ux-93-identity-born-on-the-card.md)): the EID as for `make`, per curve
only `eum_cert`; the image holds no eUICC key and no eUICC certificate, and its ECASD is SELECTABLE. The card makes each key
pair itself: `card-request` drives the workstation card of the build's `store.flash` through `urdos-host` and writes its
PKCS#10 request (DER), checked with OpenSSL; the EUM certifies the request's key; `card-install` sends the certificates back
in one sequence, which the card holds to the key it made and to its EID, and which ends its personalisation. A request asked
again before the certificate is over the same key; after it, the card makes no request.

`[identity.ecasd]`: the ECASD's EUM key set (urdos/ecasd.h), required with `form = "card"`, allowed with the others:
`key_version` (`30` to `3F`, default `30`), `enc`, `mac` and `dek`, AES keys of 16, 24 or 32 octets, one length for the
three. It is the image's `ecasd_keys` file, and the key set `card-request` and `card-install` open their session with.

Besides each CI's key the image holds a record of the CI (platform item `CI_INFO`, 86 octets a CI after a format octet):
the certificate's serial number, the CI's registered OID and the SHA-256 of its subject. The builder reads them from the
CI certificate and refuses, at `identity.ci[n]`, a certificate whose serial number is longer than 20 octets, that has not
exactly one registeredID in its subjectAltName, or whose OID takes more than 32 octets once encoded. The image tool
refuses an identity whose `ci_info` is not format 1 with one record for each CI key.

### `[isd_r]`

The ISD-R's domain parameters (AID, privileges, life cycle, install parameters) are fixed by SGP.22 v2.7 clause 2.4.3 and
are refused when given. The values the specifications leave to the issuer or EUM:

| Key | Held to |
|---|---|
| `default_smdp_address` | an FQDN (SGP.22 v2.7 clauses 5.7.3, 5.7.4); also the one a memory reset puts back |
| `root_smds_address` | an FQDN, required (clause 5.7.3: rootDsAddress is not OPTIONAL); `identity_pack.py` and the image tool both refuse an identity with eUICC certificates and no Root SM-DS address |
| `sas_accreditation_number` | text of 0 to 64 characters in at most 64 octets of UTF-8 (clause 5.7.8); absent or empty by default, and the card answers EUICCInfo2's sasAcreditationNumber empty, a deviation ([UD-34](../register/ud-34-sas-accreditation-number.md)); a maker who holds an accreditation sets it here |
| `rat` | in DER as urdos/rat.h checks it (named bits without trailing zero bits, X.690 clause 11.2.2): a list of PPARs: `pprs` (ppr1, ppr2), `operators` (`mcc_mnc` with 'E' wildcards, `gid1`, `gid2`), `consent_required` (clause 2.9.2.1); an empty list forbids every PPR; absent, the card's default of SGP.33-1 v1.2 Annex G.1.4 |
| `lower_time_reference` | YYYYMMDDHHMMSS (SGP.22 v3.1 clause 4.6.3.1) |
| `fault_limit` | 0 to 65535 (65535 never) |
| `eim_inject_port` | 0 to 65535 (SGP.32 v1.3 clause 3.1.1.2) |
| `eim_tls_crls` | CRL files, 1024 octets together (SGP.32 v1.3 clause 2.7.3) |
| `key_dek_policy` | `enforced` or `not enforced` (GP Amendment D v1.1.2 clause 6.1) |

`mep_mode` and `notifications` are the ISD-R's MEP mode and notification handling. `ipae` under `[isd_r]` is refused:
the IPAe's settings are the section `[ipae]` below; [UX-18](../register/ux-18-ipae-settings-in-the-image.md) and [the
generated key reference](../reference/urdos-build-keys.md) hold the same keys.

#### `[[isd_r.eim]]`: the initial eIM configuration

Each table is one eIM, written as SGP.32 v1.3's EimConfigurationData (clause 2.11.1.1) in one AddInitialEimRequest
'BF57' (clause 5.9.4). urdos-mkimage makes it on the card with AddInitialEim's own code and checks
(core/src/eim_config.c `urdos_eim_add_initial_made`), so an image holds exactly what the function would have stored, and
refuses the image with AddInitialEim's result code otherwise.

| Key | Held to |
|---|---|
| `eim_id` | text of 1 to 128 octets (SGP.32 v1.3 clause 4.3), required |
| `eim_fqdn` | an FQDN |
| `eim_id_type` | `oid`, `fqdn` or `proprietary` (EimIdType) |
| `counter_value` | 0 to 8388607, required (clause 5.9.4) |
| `association_token` | true: the card assigns one ("set to -1", clause 5.9.4) |
| `public_key` | a file: a SubjectPublicKeyInfo or a Certificate, PEM or DER, required (eimPublicKeyData) |
| `tls_trust` | a file: the same, for trustedPublicKeyDataTls |
| `protocols` | a list of `retrieve_https`, `retrieve_coaps`, `inject_https`, `inject_coaps`, `proprietary` (EimSupportedProtocol) |
| `euicc_ci_pkid` | hex, the Subject Key Identifier of a CI of `[identity]` |
| `indirect_profile_download` | true: the NULL is present |
| `ipae_polls` | default true: the IPAe polls this eIM, so `eim_fqdn`, `tls_trust` and a retrieve protocol are required; false for an eIM an IPAd reaches |

### `[ipae]`

The IPAe's settings as the card is made with them: platform item '7069' (IPAE_SETTINGS_INITIAL), a record of 19 octets
urdos-mkimage checks with the card's own decoder (urdos/ipae_settings.h). The card reads '7068' (the settings a signed
ipaeSetSettings wrote) first, then '7069', then its defaults; a factory reset forgets '7068' and keeps '7069'. A key left
out is the default.

| Key | Range | Default | What |
|---|---|---|---|
| `first_seconds` | 1 to 86400 | 30 | the first attempt after a CAT session starts |
| `poll_seconds` | 1 to 86400 | 3600 | the poll interval |
| `retry_seconds` | 1 to 86400, not above `poll_seconds` | 60 | the first wait after a failed attempt (doubled per failure up to the interval) |
| `wait_seconds` | 1 to 86400 | 30 | the watchdog of each wait for data |
| `lost_poll_seconds` | 1 to 86400, not above `poll_seconds` | 60 | the poll while the service is limited or lost |
| `rollback_after` | 0 to 255 | 5 | attempts in a row that did not reach the eIM, while a granted rollback waits, before the Profile Rollback (0 never) |
| `loss_attempts` | 0 to 255 | 5 | failed attempts while the network is lost (limited service, no service, a Network Rejection) before the rollback or fallback (0 never) |
| `loss_rollback` | true or false | true | at `loss_attempts`, roll back when a rollback is armed |
| `loss_fallback` | true or false | true | else, fall back when the fallback is allowed |
| `mcc_poll` | true or false | true | a mobile country code not seen last starts an attempt |

The seconds are TS 102 223 v18.3 clause 6.4.21's timer range (one second to 24 hours); SGP.32 v1.3 names no interval.

#### `[[isd_r.keys]]`: an extension ([UX-12](../register/ux-12-isd-r-key-sets.md))

SGP.22 and SGP.32 give the ISD-R no key set: an image without `[[isd_r.keys]]` is SGP.32's keyless ISD-R. With the
section, an image selects ISD-R key sets, an UrdOS extension beyond both: SCP80, SCP81 and SCP03 sets, each key set in
the fields of a PE-SecurityDomain's KeyObject and held to the same rules as the ISD-A's below (another key version is
refused). The keys are to let the card accept secured sessions to the ISD-R for the administration the ISD-A offers;
the ISD-R's AID, privileges, life cycle and install parameters stay fixed. urdos-mkimage
stores them in the ISD-R's record on the platform's file system; the builder does not read them back from the card,
so a build with the section is refused unless `--isdr-keys-card-pending` (the tick box beside the GUI's Check, the API's
`isdr_keys_card_pending`) says that this is known; then the keys are checked, written to urdos-mkimage as lines
`key owner=isdr sd=0 ...`, which it holds to its ranges and stores, and the manifest and the answer say so
(`isdr_report`). A key of the ISD-R carries no keyUsageQualifier, and a key's components take at most 660 octets
together (urdos/sd.h URDOS_SD_VALUES_MAX), as for every domain. A factory reset keeps at most two ISD-R key sets
(platform item '7055', urdos/osupdate.h URDOS_OSU_ISDR_SETS_MAX): the builder refuses a plan with more, at `isd_r.keys`,
before the image tool is run; the image tool refuses it too, and nothing is cut. A set is a distinct key version of SCP80
('01' to '0F'), the DAP ('11') or SCP03 ('30' to '3F'); two keys of one version are one set.

### `[isd_a]` and domain keys

The ISD-A is this card's own domain and is set as any security domain: `aid` (5 to 16 octets, none of the eUICC's own),
`privileges` (three octets, held by the card to what an ISD-A may hold), `life_cycle` (`selectable` or `personalized`) and
`[[isd_a.keys]]`. A key is written as a PE-SecurityDomain's KeyObject (TCA eUICC Profile Package v3.4.1 clause 8.6.3):
`key_version`, `key_identifier`, `key_usage_qualifier`, `key_access`, `counter` and `components` with `type`, `data`,
`mac_length`. It is held to the key versions and identifiers of GP CIC v2.1 Tables 4-1 and 4-2, the key types of GPCS
v2.3.1 Table 11-16 and the access conditions of Table 11-19; keyAccess and keyUsageQualifier are refused for SCP80 and
SCP81 keys (the card would ignore them), macLength for anything but an SCP80 KID. The keys reach the image through the
card's own code, the functions a profile's PE-SecurityDomain takes (ports/host/provision.c, lines of owner=isda). A
factory reset keeps at most four ISD-A key sets (platform item FACTORY_ISDA, urdos/osupdate.h URDOS_OSU_ISDA_SETS_MAX):
the builder refuses a plan with more, at `isd_a.keys`, before the image tool is run, and the image tool refuses it too; nothing is cut. A set is counted as for the ISD-R: a distinct key version of SCP80, the DAP or SCP03.

### `[profile]`, `[store]`

`store.profile_slots`: the platform's profile slots, set per image, default 16. The builder passes it to `urdos-mkimage
--slots`, which takes 2 to 64, and the manifest records the count.
<!-- ports/host/slot.h:38 HOST_PLATFORM_SLOTS_DEFAULT; ports/host/slot.h:39 HOST_PLATFORM_SLOTS_MAX -->

`profile.package` (a profile package, through tools/upp2prov.py and pySim) or `profile.script` (a provisioning script):
the profile the card starts with, enabled. `store.seed_file`: 32 octets for the card's seed, for a reproducible store
image; without it the seed is drawn at random. The SCP81 polling applet is the profile owner's: it comes in the profile
package, and urdos-build adds none to an image.

### `[hpsim]`: an extension ([UX-29](../register/ux-29-hpsim-poll-interval.md))

`hpsim.poll_interval`: the seconds between the HPSIM's polls (TS 31.104 v19 clause 8.5), 0 to 4294967295, written as the
platform item `HPSIM_POLL_INTERVAL` (`706C`) in four octets. Without the table or the key the image has no item, and the
HPSIM registers once (clause 8.3) and does not poll again; 0 says the same. The table takes no other key, and the manifest
records the interval.
<!-- tools/urdos_build/plan.py:648 read_hpsim; ports/host/slot.c:335 hpsim_poll_interval -->

## Orders

`order` makes, from the image the card runs: `update` (ends in a factory reset), `update-retain` (keeps the profiles),
`reflash` (the running version and rollback version again) and `delete` (names the card's EID, the running image and the
installation), `terminate` (the same order under its own flag, the card TERMINATED for good) and `rotate` (signed by the
root key at its `--key-index`, with `--rotation` and `--new-key`, the new operational key). The format of all of them is
the repository file `docs/os-orders.md`.
