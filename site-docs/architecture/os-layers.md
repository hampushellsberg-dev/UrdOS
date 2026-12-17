---
title: "OS layers"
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

# OS layers

The layers from the contact up. Every file named here is under `core/src` unless a path says otherwise; its public
header has the same name under `core/include/urdos`. The port below the transport is on [Hardware](hardware.md); the
store, the RAM and the build switches are on [Internals](internals.md).

## Who calls whom

```mermaid
flowchart TB
    PORT["Port: contacts, vpcd, USB link"]
    T0["iso_t0.c / iso_t1.c / link.c"]
    APDU["card.c urdos_card_apdu, dispatch"]
    CLA["cla.c, cmd_channel.c"]
    TBL["commands.c: the command table<br/>Table 10.5, TS 102 222, STORE DATA"]
    DOM["domain.c, sd_*.c: GlobalPlatform"]
    APP["subprojects/urdos-rt: the selected applet"]
    ISDR["isdr.c: STORE DATA, ES10"]
    ECASD["ecasd.c"]
    TERM["terminal.c: TERMINAL PROFILE, ENVELOPE"]
    OTA["ota.c: SMS-PP, SCP80"]
    RFM["rfm.c: RFM and RAM"]
    TK["toolkit.c, proactive.c"]
    BIP["bip.c, cattp*.c"]
    S81["scp81*.c"]
    IPAE["ipae.c, esipa*.c, tls_client.c"]
    EIM["eim_package.c, psmo.c"]
    RSP["es10_*.c, rsp_session.c, bsp.c, pkg_*.c"]
    JC["subprojects/urdos-rt: the interpreter and the resident packages"]
    PER["platform.c, slice.c, tx.c, store.c"]
    CR["crypto_*.c, milenage.c, tuak.c, Mbed TLS"]
    PORT --> T0 --> APDU
    APDU --> CLA
    APDU --> TBL
    APDU --> DOM
    APDU --> APP
    TBL -- "STORE DATA" --> ISDR
    DOM --> ECASD
    TBL --> TERM
    TERM --> OTA --> RFM
    TERM --> TK
    APDU -- "after each command" --> TK
    TK --> BIP
    TK --> S81
    TK --> IPAE
    S81 --> RFM
    IPAE -- "ES10 in process" --> ISDR
    ISDR --> RSP
    ISDR --> EIM
    APP --> JC
    RFM --> TBL
    TBL --> PER
    RSP --> PER
    JC --> PER
    CR -.- RSP
    CR -.- OTA
    CR -.- DOM
```

`urdos_card_apdu` takes one command APDU and returns its answer. Its `dispatch` checks the length against the four
cases of TS 102 221 v18.4 Table 10.2, decodes the class byte, refuses a channel that is not open, and then hands the
command to one of three places: a security domain's commands when a domain is selected, the selected Java Card applet,
or the card's command table. That table holds TS 102 221 Table 10.5, the six further commands of TS 102 222 and
GlobalPlatform's STORE DATA, which carries ES10 to the ISD-R. After the command the toolkit runtime looks at
what its applications want and sets `91 XX` when a proactive command is waiting. An RFM or RAM script runs the same
command handlers through `urdos_cmd_impls` as the terminal's commands do.
<!-- core/src/card.c:2014 urdos_card_apdu; core/src/card.c:993 dispatch; core/include/urdos/ins.h:91 URDOS_INS_TABLE_GP; core/src/card.c:1204 urdos_ecasd_store_data; core/src/card.c:1531 urdos_toolkit_after_command; core/src/rfm.c:752 urdos_cmd_impls -->

## Transport

| File | What |
|---|---|
| `atr.c` | the ATR built from the feature table (`urdos_atr_build_offer`), and PPS |
| `iso_t0.c` | T=0: the ATR first, procedure bytes, the four cases, `61 XX` and `6C XX` |
| `iso_t1.c` | T=1 blocks, chaining, and the R-APDU with its data and status in one ([UX-26](../register/ux-26-t1-internal-get-response.md)) |
| `link.c` | the USB link's frames ([UX-01](../register/ux-01-usb-link.md)) |
| `resp.c`, `cmd_get_response.c` | GET RESPONSE: an answer longer than 256 octets is made again on demand, window by window |
| `cla.c` | the class byte: channel and secure messaging (TS 102 221 v18.4 Tables 10.3 to 10.4b) |
<!-- core/src/atr.c:114 urdos_atr_build_offer; core/src/iso_t0.c:53 urdos_t0_atr_first; core/src/iso_t1.c:64 urdos_t1_start; core/src/link.c:66 urdos_link_encode; core/src/cmd_get_response.c:22 urdos_cmd_get_response; core/src/cla.c:22 urdos_cla_decode -->

The transports (T=1, the virtual reader, the USB link) carry an APDU of extended length whole: up to 32,767 octets of
data and a two-octet Le, as JCRE 3.1 clause 9.4.4.1 allows. The card's own commands and those of its applets stay
short, with Lc and Le of one octet (TS 102 221 v18.4 clauses 10.1.4 and 10.1.6), and the card answers `67 00` to an
extended one: its ATR declares no extended length, so its applets get none
([UX-90](../register/ux-90-no-extended-length.md)).
<!-- core/include/urdos/card.h:78 extended length; core/include/urdos/card.h:84 URDOS_EXT_DATA_MAX -->

The workstation's ATR offers TA1 `95` (F=512, D=16) ([UD-02](../register/ud-02-transmission-factor.md)); the board's offers TA1 `11`
with T=0 alone, and with its build switch `PICO2_T1_OFFER` TA1 `95` with T=1 beside T=0, its contacts then running the block layer of
`iso_t1.c` after a PPS to T=1. What the ATR says, byte by byte, is on [Power-up and reset](../operation/power-up.md).
<!-- core/src/features.c:27 ta1; ports/pico2/board.h PICO2_TA1 -->

## The dispatcher and Table 10.5

`commands.c` holds the implemented rows of Table 10.5 in `urdos_cmd_impls`, one handler and the use of P3 per row. The
rows are the X-macro `URDOS_INS_TABLE` in `ins.h`: 32 commands on 33 rows, since AUTHENTICATE has the instruction codes
`88` and `89`. Beside them the table has the six further commands of TS 102 222 (`URDOS_INS_TABLE_TS102222`) and
GlobalPlatform's STORE DATA and INITIALIZE UPDATE (`URDOS_INS_TABLE_GP`). A row without a handler is an instruction the
build does not support and is answered `6D 00`; such a row
has its reason in `urdos_cmd_absent`. Two rows have one: EXCHANGE CAPABILITIES (the card is no SSP) and
MANAGE LSI (`cmd_lsi.c` serves it only where the card is one LSE of an LSE base, `urdos-host --lsi`).
<!-- core/src/commands.c:36 urdos_cmd_impls; core/include/urdos/ins.h:34 32 commands on 33 rows; core/include/urdos/ins.h:78 URDOS_INS_TABLE_TS102222; core/src/commands.c:34 '6D 00'; core/src/commands.c:115 urdos_cmd_absent; core/src/commands.c:116 URDOS_CMD_EXCHANGE_CAPABILITIES; core/src/commands.c:117 URDOS_CMD_MANAGE_LSI -->

Every answer of the card is held against Table 10.16 (`sw_by_command.h`) by the tests: a handler that returns a status
word outside its command's column fails every test that reaches it. Status words by command are on
[Status words](../operation/status-words.md).
<!-- core/include/urdos/sw_by_command.h:33 URDOS_SW_BY_COMMAND -->

## Logical channels and selection

The card has the basic channel and 19 more (Tables 10.3 and 10.4a number them 0 to 19). MANAGE CHANNEL opens and closes
them; each channel has its own current directory, file, application and record. A handler that makes a file current
first asks `urdos_exclusive_elsewhere` whether another channel holds it exclusively (TS 102 221 v18.4 clause 8.8).
<!-- core/include/urdos/card.h:89 URDOS_CHANNELS_MAX; core/src/cmd_channel.c:103 urdos_cmd_manage_channel; core/src/cmd_channel.c:75 urdos_exclusive_elsewhere -->

| File | What |
|---|---|
| `cmd_channel.c` | MANAGE CHANNEL, the channels' state, `urdos_exclusive_elsewhere` |
| `cmd_select.c` | SELECT by file identifier, path, AID and partial AID; the FCP returned |
| `cmd_lsi.c` | MANAGE LSI and the LSE base (clause 7.5) |
| `cmd_status.c` | STATUS |
<!-- core/src/cmd_select.c:406 urdos_cmd_select; core/src/cmd_lsi.c:41 urdos_lsi_init; core/src/cmd_status.c:29 urdos_cmd_status -->

## The file system and the applications

The file system of TS 102 221 lives on a slice of the store (see [Internals](internals.md#the-store)). A profile's
files are made by the card's own interpreter of the profile package format, the same code for an image the workstation
makes and for a profile downloaded into the eUICC.

| File | What |
|---|---|
| `fs.c` | the tree, links, creation, deletion and resizing, compaction |
| `files.c`, `fcp.c` | file control parameters and the FCP template |
| `bertlv.c`, `cmd_data.c` | BER-TLV files, RETRIEVE DATA and SET DATA |
| `cmd_read.c`, `cmd_update.c`, `cmd_search.c`, `cmd_increase.c` | READ, UPDATE, SEARCH RECORD, INCREASE |
| `cmd_admin.c` | CREATE FILE, DELETE FILE, RESIZE FILE (TS 102 222) |
| `cmd_lifecycle.c`, `cmd_terminate.c`, `cmd_suspend.c` | ACTIVATE and DEACTIVATE FILE, TERMINATE, SUSPEND UICC |
| `pkg_install.c`, `pkg_files.c`, `pkg_app.c`, `pkg_sd.c`, `pkg_secrets.c` | the profile package interpreter |
| `services.c` | the service tables EF.UST and EF.IST settled against what the build has |
<!-- core/src/cmd_admin.c:435 urdos_cmd_create_file; core/src/cmd_data.c:540 urdos_cmd_retrieve_data; core/src/cmd_read.c:28 urdos_cmd_read_binary; core/src/cmd_suspend.c:293 urdos_cmd_suspend_uicc; core/src/pkg_install.c:178 urdos_pkg_give_up; core/src/services.c:238 urdos_services_settle -->

The applications are the USIM and the ISIM as a profile brings them, with the HPSIM (`hpsim.c`) and the SSIM
(`ssim.c`). There is no CSIM: the interpreter refuses its elements as not supported (CDMA is left out).
<!-- core/src/pkg_install.c:120 no CSIM; core/src/pkg_install.c:124 ELEMENT_CSIM -->

## Security: PINs and access rules

| File | What |
|---|---|
| `pin.c` | VERIFY, CHANGE, DISABLE, ENABLE and UNBLOCK PIN; the PINs verified in this card session |
| `se.c` | the security environment and the universal PIN; the access check of a command on a file |
| `access.c` | access rules referenced by EF.ARR |
<!-- core/src/pin.c:102 urdos_cmd_verify_pin; core/src/pin.c:259 urdos_cmd_unblock_pin; core/src/se.c:200 urdos_se_access_check; core/src/access.c:22 urdos_access_arr -->

## The network access algorithms

| File | What |
|---|---|
| `cmd_authenticate.c`, `aka.c`, `sqn.c` | AUTHENTICATE in its contexts, 3G, 4G and 5G AKA, the sequence numbers |
| `milenage.c` | Milenage (TS 35.206) |
| `tuak.c`, `keccak.c` | Tuak (TS 35.231) |
| `suci.c`, `ecies.c`, `cmd_identity.c` | the SUCI with Profiles A and B (TS 33.501 Annex C), GET IDENTITY, the NAI forms |
| `suci_hybrid.c` | the hybrid scheme `0xC`, X25519 with ML-KEM-768 ([UX-14](../register/ux-14-hybrid-suci.md)) |
| `eap.c`, `eap_aka.c`, `gba.c`, `lke.c` | EAP-AKA', GBA_U, local key establishment |
<!-- core/src/cmd_authenticate.c:605 urdos_cmd_authenticate; core/src/milenage.c:211 urdos_milenage_f1; core/src/tuak.c:124 urdos_tuak_f1; core/src/suci.c:342 urdos_suci_header; core/src/cmd_identity.c:496 urdos_cmd_get_identity; core/src/suci_hybrid.c:43 urdos_suci_hybrid_conceal -->

Each algorithm is held to its specification's test sets and to a second implementation in `tests/`
([Testing](testing.md#second-implementations)).

## The toolkit runtime

| File | What |
|---|---|
| `terminal.c` | TERMINAL CAPABILITY, TERMINAL PROFILE, ENVELOPE and where each ENVELOPE goes |
| `toolkit.c` | the toolkit applications, the event list, timers, location information, REFRESH |
| `proactive.c` | the proactive session: FETCH and TERMINAL RESPONSE |
| `cat.c`, `ctlv.c` | the COMPREHENSION-TLV codec and its tables |
| `bip.c` | BIP: OPEN, SEND, RECEIVE, CLOSE CHANNEL, channel status, UICC server mode |
| `cattp.c`, `cattp_link.c`, `cattp_ota.c` | CAT_TP, the BIP agent and PUSH (TS 102 226 v19 clause 9) |
<!-- core/src/terminal.c:133 urdos_cmd_terminal_profile; core/src/terminal.c:150 urdos_cmd_envelope; core/src/toolkit.c:2779 urdos_toolkit_take_envelope; core/src/proactive.c:219 urdos_cmd_fetch; core/src/proactive.c:318 urdos_cmd_terminal_response; core/src/bip.c:65 urdos_cat_open_channel; core/src/cattp_link.c:1086 urdos_bip_agent_application -->

A toolkit application is a set of hooks the runtime calls after commands, on events and on timers. Which applications a
card runs is the port's list `urdos_toolkit_applications`; the core's own default is an empty list. Both ports list the
IPAe, the BIP agent and SCP81's application by default, `urdos-host` the USAT Interpreter as well, and the board's
`URDOS_EVERY_OPTION` lists eight applications for its size and stack only. The SCWS local server, the USAT Interpreter and
the eCAT client are build options, off in the release: a port lists them and gives them their RAM only with their option
([UX-66](../register/ux-66-optional-applications-off-in-the-release.md)).
<!-- core/src/toolkit.c:77 urdos_toolkit_applications; ports/host/main.c:683 host_applications; ports/pico2/main.c:97 board_applications; ports/pico2/main.c:129 every_application -->

The IPAe is inactive for a card session whose TERMINAL CAPABILITY declares IPAd support, and active otherwise. The card
owns the toolkit session: after TERMINAL PROFILE it issues what its active applications ask (the IPAe's SET UP EVENT
LIST, its timers, PROVIDE LOCAL INFORMATION, the channels) without waiting for the terminal, and a terminal that
declares IPAd support leaves the IPAe inactive, so that the card issues only what other active applications ask
([UX-17](../register/ux-17-ipae-default-and-toolkit-session.md)). The card's first SET UP EVENT LIST always asks Data
available and Channel status, whichever applications are active, and each event goes to the owner of its channel
([UX-27](../register/ux-27-bip-agent-and-event-list.md)). The toolkit session is on [The toolkit
session](../operation/toolkit-session.md).

## OTA and remote management

| File | What |
|---|---|
| `ota.c` | SMS-PP download and SCP80 secured packets (TS 102 225), concatenated SMS, the PoR, cell broadcast and USSD |
| `ota_counter.c` | the counters per security domain, key version and TAR ([UD-03](../register/ud-03-ota-counters-per-tar.md)) |
| `rfm.c` | RFM and RAM scripts (TS 102 226), compact and expanded formats, access domains |
| `scp81.c`, `scp81_http.c`, `scp81_tls.c`, `scp81_dns.c` | the HTTP Administration Session of GP Amendment B over BIP and TLS-PSK: the session engine, the domain's service |
| `sc484.c`, `sc484_data.c`, `sc484_tls.c`, `ecat.c` | the secure channel of TS 102 484, TRANSACT DATA, eCAT |
<!-- core/src/ota.c:1794 urdos_ota_sms_pp; core/src/rfm.c:1830 urdos_rfm_run; core/src/rfm.c:1638 urdos_rfm_receiver_find; core/src/scp81.c:2986 urdos_scp81_application; core/src/rfm.c:1857 urdos_rfm_run_https -->

An SMS-PP download comes in an ENVELOPE. `ota.c` unwraps the secured packet, checks the counter and finds the receiver
by its TAR: an RFM or RAM instance of the profile, a security domain, or an applet. SCP81 runs the same RFM and RAM
scripts over HTTP. The RAS polling is an applet in the profile's MNO-SD: the applet holds the timer and the settings
and asks for the session, and the OS runs the session as the domain's service, with the domain's keys, the BIP and
TLS-PSK layers, DNS, the retries and the APDU strings. The OS lends the applet the services it calls on through
internal API calls, and nothing of the polling is resident in it ([UX-23](../register/ux-23-scp81-agent-applet.md),
[UX-28](../register/ux-28-applet-scaffolding.md)).

## GlobalPlatform

| File | What |
|---|---|
| `domain.c` | security domains as applications: SELECT, INITIALIZE UPDATE, the domain's command table |
| `sd.c`, `sd_cmd.c`, `sd_key.c`, `sd_perso.c` | key sets, PUT KEY, STORE DATA personalisation |
| `sd_install.c`, `sd_load.c`, `sd_delete.c`, `sd_status.c`, `sd_privilege.c` | INSTALL, LOAD, DELETE, GET STATUS, privileges |
| `scp03.c` | SCP03 (Amendment D), with R-MAC |
| `scp11.c`, `sd_scp11.c`, `scp11c.c`, `scp11c_tx.c` | SCP11 a, b and c (Amendment F) |
| `casd.c`, `dap.c`, `token.c` | the CASD (Amendment A), DAP verification, Delegated Management tokens and receipts |
<!-- core/src/domain.c:619 urdos_cmd_initialize_update; core/src/domain.c:841 urdos_cmd_domain; core/src/sd_cmd.c:740 urdos_sd_put_key; core/src/scp03.c:459 urdos_scp03_unwrap; core/src/scp11.c:152 urdos_scp11_open; core/src/casd.c:1120 urdos_cmd_initialize_security -->

The card has no single DES and no SCP02; triple DES serves the secured packets' key sets and the DES DAPs alone, as backward compatibility with TS 102 225 before v18.1.0 ([UX-38](../register/ux-38-triple-des-backward-compatibility.md)). The domains are the ISD-R, the ECASD, each profile's ISD-P with its MNO-SD, and the ISD-A, the card's own domain outside every profile
([UX-03](../register/ux-03-isd-a.md)). The ISD-R's optional key sets are [UX-12](../register/ux-12-isd-r-key-sets.md).

## The eUICC

| File | What |
|---|---|
| `isdr.c` | the ISD-R: SELECT, STORE DATA and the ES10 functions by tag (`urdos_isdr_function`) |
| `ecasd.c` | the ECASD, its certificates and the EUM key set |
| `es10_info.c`, `es10_rsp.c`, `es10_profile.c`, `es10_v3.c` | EUICCInfo1 and 2, the download functions, profile management, SGP.22 v3 beside v2.7 |
| `rsp_session.c`, `rsp_pki.c`, `bsp.c` | the RSP session, certificates and chains, the bound profile package |
| `notify.c`, `metadata.c` | Notifications, profile metadata |
| `eim_package.c`, `eim_codec.c`, `eim_config.c` | SGP.32's eUICC Packages: verification, counters, eCO |
| `psmo.c` | the PSMOs, rollback, fallback, immediate enable |
| `ipae.c`, `ipae_activation.c`, `ipae_state.c` | the IPAe: its state, its polling of the eIM, its activation |
| `esipa.c`, `esipa_*.c`, `tls_client.c`, `tls_policy.c`, `coap.c` | ESipa, TLS 1.2 and 1.3, DTLS and CoAP, all over BIP |
<!-- core/src/isdr.c:203 urdos_isdr_select; core/src/isdr.c:2179 urdos_cmd_store_data; core/src/isdr.c:1907 urdos_isdr_function; core/src/ecasd.c:1000 urdos_ecasd_store_data; core/src/eim_package.c:654 urdos_eim_load_package; core/src/psmo.c:883 urdos_psmo_execute; core/src/ipae.c:2752 urdos_ipae_application; core/src/esipa.c:1528 urdos_isdr_function -->

The terminal reaches the ES10 functions with STORE DATA to the ISD-R. The IPAe reaches the same functions in process,
through `urdos_isdr_function`, when it acts for the eIM. The eUICC's defaults are on
[The eUICC's defaults](../operation/euicc-defaults.md), the UrdOS alternatives inside SGP.32's eUICC Package on
[eIM integration](../eim-integration/index.md).

## The Java Card runtime

The runtime is the meson subproject `subprojects/urdos-rt`; its parts are:

| Part | What |
|---|---|
| the loader | the components of a load file, its imports, constant pool, classes and methods, the Descriptor |
| the bytecode check | run at load |
| the interpreter | values, frames, instructions, objects, calls and exceptions |
| objects and memory | transient arrays, object deletion, transactions, the store's transaction |
| the firewall | contexts, shareable interfaces, faults and the lock-up |
| the applet life | commands, the APDU object, selection and channels, reset, installation and the registry, deletion, the toolkit, personalisation |
| the Java Card API | the core and extension classes, security and cryptography |
| the ETSI and GlobalPlatform packages | uicc.access and its files, uicc.suspendresume, uicc.toolkit.test, the uicc.usim packages, org.globalplatform and its upgrade |
| the interface to UrdOS | load files through it, the tables of the resident packages |

A load file comes in by LOAD to a security domain or as a PE-Application of a profile package. Its octets are kept in
the owner's package area while the load is under way, and the last LOAD hands them to the runtime, which reads, checks
and links them before the load file is on the card. The runtime runs on the workstation card with a flash file and on
the Pico 2 ([Internals](internals.md#java-card-memory)). A package that carries an applet is installed whatever
profile is enabled: its instance is made inside its ISD-P in the download's transaction, and what it registers takes
effect only while the profile is enabled.

The runtime joins the build as the meson subproject `subprojects/urdos-rt`, behind `core/include/urdos/applet_rt.h` alone: what UrdOS
gives it and takes back is on [Build options](../configuration/build-options.md#the-applet-runtime).
<!-- meson.build:461 rt = subproject('urdos-rt' -->
The toolchain that makes an applet's load file on the workstation is C11 programs in the folder `toolchain/`, built by the same meson build for the
workstation beside that runtime, never for an MCU: [Build options](../configuration/build-options.md#the-toolchain).
<!-- meson.build:1169 if rt_kind == 'subproject' and fs.is_file('toolchain/meson.build') -->

## The OS update and the card's life

| File | What |
|---|---|
| `ports/pico2/osboot.c` | the boot code: checks a signed image before it runs it |
| `osupdate_boot.c` | the record, the slots, the trial start and its confirmation |
| `osupdate.c` | the image's signature check (ECDSA P-256, with ML-DSA beside it in a hybrid build) |
| `osupdate_load.c`, `osupdate_life.c` | the OS update application and the orders, the factory reset |
| `lifecycle.c` | the life-cycle unit and TERMINATED ([UX-05](../register/ux-05-fault-count-and-termination.md)) |
<!-- ports/pico2/osboot.c:95 urdos_osu_boot; core/src/osupdate_boot.c:881 urdos_osu_boot; core/src/osupdate_boot.c:1059 urdos_osu_confirm; core/src/osupdate.c:307 urdos_osu_check; core/src/osupdate_load.c:68 urdos_osu_attach; core/src/osupdate_life.c:460 urdos_osu_factory_reset; core/src/lifecycle.c:85 urdos_lc_terminated -->

The OS update is in a build only on request: the board's `URDOS_OS_UPDATE`, the workstation's `--firmware <region>`.
Its extensions are [UX-06](../register/ux-06-os-update.md), [UX-07](../register/ux-07-os-orders-and-factory-reset.md),
[UX-11](../register/ux-11-two-tier-os-keys.md) and [UX-13](../register/ux-13-ml-dsa-os-images.md).
<!-- ports/pico2/CMakeLists.txt:155 URDOS_OS_UPDATE -->

## Limits

The card's commands and its applets' take no APDU of extended length ([UX-90](../register/ux-90-no-extended-length.md)). There is no CSIM and no SCP02. MANAGE LSI and EXCHANGE
CAPABILITIES have no handler in a plain card. The hybrid SUCI scheme and the post-quantum signatures are off by default
behind the feature table. The limits per area are in the Limitations section.

## Tests

`tests/test_tables.c` compares Table 10.5 and the other specification tables the code uses with a second
transcription, row by row. Every answer the tests see is held to Table 10.16. Each layer has its suites:
`tests/test_iso_t0.c`, `tests/test_iso_t1.c` and `tests/test_t0_wrapped.c` for the transport; `tests/test_channels.c`
and `tests/test_fs.c` for channels and files; `tests/test_aka*.c`, `tests/test_milenage.c`, `tests/test_tuak.c`,
`tests/test_suci.c` and `tests/test_suci_hybrid.c` for the algorithms; `tests/test_toolkit.c`, `tests/test_proactive.c`
and `tests/test_bip*.c` for the toolkit; `tests/test_ota*.c`, `tests/test_rfm*.c` and `tests/test_scp81.c` for OTA;
`tests/test_sd*.c`, `tests/test_scp03.c` and `tests/test_scp11.c` for GlobalPlatform; `tests/test_isdr*.c`,
`tests/test_es10*.c`, `tests/test_eim*.c` and `tests/test_ipae*` for the eUICC; the runtime's own suites in `subprojects/urdos-rt/tests`, by package and requirement, for the Java
Card runtime; `tests/test_osupdate*.c` and `tests/test_lifecycle.c` for the OS's life. How they run is on
[Testing](testing.md).
