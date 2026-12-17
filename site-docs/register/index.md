---
title: "Extensions and deviations"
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

# Extensions and deviations

This register lists every behaviour of UrdOS that no standard defines (an extension, `UX-nn`) and every place where
UrdOS departs from what a standard says (a deviation, `UD-nn`). It is the centre of this site. A change that builds or
alters such a behaviour updates its page in the same change.

The register holds 67 extensions and 37 deviations. What the card does not do at all is on the [limitations](../limitations/index.md) pages; the limits of what it does are in [known limits](../limitations/known-limits.md). How far each entry is built is on the [implementation status](../conformance/implementation-status.md) page.

A deviation is listed only where a clause says "shall", or a conformance table marks a feature mandatory, and the card
does otherwise; the clause or the requirement is quoted on its page. Choices the standards leave open, such as a
status word where a clause names none, are listed as extensions. Excluded features (what the card does not build at
all) are not listed here: they are rows of the coverage sheet, `design/coverage.tsv`.

Every page has the same sections, so that an integrator can act on one page alone: what it is; why (the decision and its
reasons); how it is built (build switches and their defaults, per port); how it is configured (urdos-build's keys,
ranges and defaults); how it is operated (commands, packages, events, who may use them); what it changes on the card and
what it never touches; limits; tests (path and test name). The front matter of a page holds its state (`built`, `in
part` or `not built`, as the code of the tree holds the page) and the coverage rows that hold it.

Ids are permanent. A new entry takes the next free number of its kind.

| Id | Title | Standards and clauses |
|---|---|---|
| [UX-01](ux-01-usb-link.md) | The USB link between urdos-host and the board | none (a transport of UrdOS's own); the reader side is the vpcd protocol |
| [UX-02](ux-02-store-cipher-and-sealing.md) | The store's pages ciphered and tagged, and the board's sealing | none for the store; SGP.25 v2.1 for what sealing answers to |
| [UX-03](ux-03-isd-a.md) | The ISD-A, the card's own security domain | GPCS v2.3.1 and v2.4 as for any security domain; no document defines the ISD-A |
| [UX-04](ux-04-ipae-timers.md) | The IPAe polls on its own timers, never on STATUS | SGP.32 v1.3 clauses 3.3.1, 3.3.2, Annex A.2 Table 30; TS 102 223 v18.3 clause 6.4.21 |
| [UX-05](ux-05-fault-count-and-termination.md) | Fault count and termination of the card | GPCS v2.4 clause 5.1.1.5 (TERMINATED, irreversible); TS 102 221 v18.4 clause 10.2.1.5.0 ('6E00') |
| [UX-06](ux-06-os-update.md) | Signed OS images, the OS update application and the trial start | SGP.22 v2.7 clause 2.4.13; SGP.21 v3.1 clause 4.15 Tables 39 and 40; SGP.25 v2.1 Annex A |
| [UX-07](ux-07-os-orders-and-factory-reset.md) | OS orders: update, keep profiles, reflash, delete, terminate; the factory reset | none (UrdOS's own orders); SGP.22 v2.7 clause 2.4.13 |
| [UX-08](ux-08-ras-polling.md) | The OS's HTTP administration service for the polling applet (SCP81) | GP Amendment B v1.2 clauses 3.7 (the permission), 3.8.3, 3.12 |
| [UX-09](ux-09-elf-upgrade.md) | ELF Upgrade off by default, and taken only over SCP03 | GP Amendment H v1.1 clauses 3.5 and 4.1.1 |
| [UX-10](ux-10-urdos-build.md) | urdos-build, the image builder | each value held to its own clause (SGP.22, SGP.32, GPCS, TCA Profile Package) |
| [UX-11](ux-11-two-tier-os-keys.md) | Two-tier OS keys and their rotation | none (UrdOS's own) |
| [UX-12](ux-12-isd-r-key-sets.md) | Key sets of the ISD-R | SGP.22 v2.7 clause 2.4.3; SGP.02 v4.3 clause 2.2.3, Annex C Table 233; SGP.02 v4.2 Annex H |
| [UX-13](ux-13-ml-dsa-os-images.md) | ML-DSA beside ECDSA on OS images | FIPS 204; outside the card's standards |
| [UX-14](ux-14-hybrid-suci.md) | The hybrid SUCI protection scheme 0xC | TS 33.501 v19.7 Annex C.1 (0xC to 0xF reserved for proprietary schemes), clause 6.12.2; FIPS 203; RFC 7748 |
| [UX-15](ux-15-store-format-3.md) | Store format 3: a 64-bit page checksum | none (the store's own format) |
| [UX-16](ux-16-entropy-6f00.md) | A failed entropy test answers '6F00' | NIST SP 800-90B clauses 4.3 and 4.4; SP 800-90A r1 clause 11.3; TS 102 221 v18.4 Table 10.16 |
| [UX-17](ux-17-ipae-default-and-toolkit-session.md) | The IPAe on by default, and the card owning the toolkit session | SGP.32 v1.3 clause 3.8.4; TS 102 223 v18.3; TS 102 221 v18.4 clause 14.6.1; TS 31.102 v19.5 clause 4.2.8 |
| [UX-18](ux-18-ipae-settings-in-the-image.md) | The IPAe's settings and the initial eIM in the image | SGP.32 v1.3 (each setting held to it) |
| [UX-19](ux-19-poll-now.md) | "Poll now": an unsigned command from the terminal | SGP.22 v2.7 clause 5.7.2 (STORE DATA to the ISD-R, ES10 transport) |
| [UX-20](ux-20-euicc-package-alternatives.md) | UrdOS alternatives in SGP.32's eUICC Package | SGP.32 v1.3 clause 5.9 (eUICC Package, EXTENSIBILITY IMPLIED, pages 15, 33, 203, 204) |
| [UX-21](ux-21-network-loss-trigger.md) | Network loss, attempts, and the Fallback or Rollback trigger | SGP.32 v1.3 clauses 5.9.16, 5.9.20, 5.9.21; TS 102 223 v18.3 (SET UP EVENT LIST, PROVIDE LOCAL INFORMATION) |
| [UX-22](ux-22-mcc-change-poll.md) | A new mobile country code starts an eIM poll | TS 102 223 v18.3 (PROVIDE LOCAL INFORMATION, location information); TS 24.008 v19.5 clause 10.5.1.3; SGP.32 v1.3 clauses 3.8.5, 5.14.5 |
| [UX-23](ux-23-scp81-agent-applet.md) | The SCP81 agent as an applet in the profile | GP Amendment B v1.2 clauses 3.2 and 3.7 |
| [UX-24](ux-24-terminal-response-6f00.md) | A TERMINAL RESPONSE the card does not understand answers '6F00' | TS 102 223 v18.3 clauses 6.8.1, 6.10; TS 102 221 v18.4 Table 10.16 |
| [UX-25](ux-25-proactive-patience.md) | A fetched proactive command is dropped after 32 other commands | TS 102 223 v18.3 clause 6.8.0 |
| [UX-26](ux-26-t1-internal-get-response.md) | T=1: the card resolves '61 XX' and '6C XX' itself | TS 102 221 v18.4 clauses 7.3.1.1.4, 7.3.1.1.5, 7.3.2, Annex C C.1.7; TS 102 230-2 v17.5 clause 6.9.1.7.6 |
| [UX-27](ux-27-bip-agent-and-event-list.md) | The BIP agent in every default build, and the session events asked after TERMINAL PROFILE | TS 102 226 v19 clause 9.2; TS 102 223 v18.3 clause 6.4.16 |
| [UX-28](ux-28-applet-scaffolding.md) | The services the polling applet calls on: the OS lends them, the applet is the profile owner's | GP Amendment B v1.2 clauses 3.2, 3.7, 3.8.3; GPCS v2.4 Annex A.1; GP Java Card API 1.7 |
| [UX-29](ux-29-hpsim-poll-interval.md) | The HPSIM's poll interval, an item of the image | TS 31.104 v19 clauses 8.3, 8.5 |
| [UX-30](ux-30-pe-application-without-processdata.md) | An application without processData, given a processData string, answers feature-not-supported | TCA eUICC Profile Package v3.4.1 clauses 8.7.3 (page 62) and 8.11 (pages 65 to 67); GPCS v2.4 Annex A.1.11 |
| [UX-31](ux-31-seac-card-side.md) | Secure Element Access Control: what the card holds, answers and refuses | GPD_SPE_013 v1.1.0.10 clauses 2.2, 2.3, 4.1, 4.4, 5.1, 7.1 to 7.4; GPCS v2.4 Table 11-84; CIC v2.1 clause 5.8.8; TCA v3.4.1 clauses 8.7.1, 8.7.3, 8.11 |
| [UX-32](ux-32-file-updates-and-memory-monitoring.md) | The CAT runtime's file update events and its memory reliability monitoring | TS 102 241 v18.1 clauses 6.2, 6.7.2, 11.4.3.2; TS 31.130 v19.2.0 clause 6.2 |
| [UX-33](ux-33-upgrade-api-elements.md) | The Upgrade API's Elements, and the objects an ELF Upgrade Session keeps | GP Amendment H v1.1 clauses 3.2.2, 3.2.4, Annex A.1.1 to A.1.3, A.2.3, A.2.6; the javadoc of org.globalplatform.upgrade 1.1 |
| [UX-34](ux-34-sems-card-choices.md) | The SEMS Application's provisioning, and its readings where GP Amendment I is silent | GP Amendment I v1.2 clauses 4.5.1, 4.6.1, 4.6.2, 4.14, 5.1.4, 5.1.5, 6.1, 6.2, 7.11, Figure B-3 |
| [UX-35](ux-35-masked-aes-and-keccak.md) | Masked AES and Keccak for the long-term keys, on by default | SGP.25 v2.1 clause 6.1.6 (FPT_EMS.1.1/Base); FIPS 197 clauses 5.1 to 5.3; SP 800-38A clause 6.2; SP 800-38B clauses 6.1, 6.2; TS 35.206 v19; TS 35.231 v19 Annex C |
| [UX-36](ux-36-scp82-on-bip.md) | SCP82 on the terminal's UDP channel and timers, and the card's readings where Amendment M is silent | GP Amendment M v1.0 clauses 3.2.1 to 3.4, 3.7, Annex A; GP Amendment B v1.2 clauses 3.3.4, 3.4.2; TS 102 223 v18.3 clause 6.4.30; RFC 6347, 7252, 7959, 9175 |
| [UX-37](ux-37-sems-virtual-io.md) | The SEMS Application's virtual I/O: what it answers where GP Amendment I is silent | GP Amendment I v1.2 clauses 4.7.1.1, 4.7.1.2, 4.10, 6.2.6.1, 6.2.6.2, 7.3 to 7.10, Table 6-7 |
| [UX-38](ux-38-triple-des-backward-compatibility.md) | Triple DES for SCP80 and the DAPs, backward compatibility with TS 102 225 before v18.1.0 | TS 102 225 v18.0.0 clauses 5.1.2, 5.1.3.1, Annex A.2; TS 102 226 v12.0.0 clauses 8.2.1.3.2.2.3, 8.2.1.3.2.5.3, 8.2.1.5; GPCS v2.4 clauses B.1.2.2, B.8, C.3; NIST SP 800-67 Rev. 2; TS 103 481 v16.6 Annex C.1 |
| [UX-39](ux-39-pkcs15-directory-and-package-aras.md) | The PKCS#15 directory around the ARF, and a profile package's access rule applications | PKCS #15 v1.1 clauses 5.4.1, 5.6, 5.8.2, 6.1.5, 6.1.15; GPD_SPE_013 v1.1.0.10 clauses 2.1, 5.1, 7.1.1, 7.1.2, 7.3, 7.4; LwM2M Core V1.2.2 G.3.3; TCA v3.4.1 clause 8.7 |
| [UX-41](ux-41-scp11-s16-follows-scp03.md) | A domain has one secure messaging mode: SCP11 takes S16 from the SCP03 "i" | GP Amendment F v1.4 Table 4-1; GP Amendment D v1.2 Table 5-1; CIC v2.1 Table 3-4 |
| [UX-43](ux-43-coap-injection.md) | eIM Package Injection over CoAP: the IPAe opens the association and serves the eIM's requests | SGP.32 v1.3 clauses 3.1.1.2, 3.1.2.2, 4.1, 5.14.4, 6.2; TS 102 223 v18.3 clause 8.59; RFC 7252, 7959, 9175 |
| [UX-44](ux-44-sems-keys-binding-elf-update.md) | SEMS keys, binding and ELF updates by a script: the readings where GP Amendment I is silent | GP Amendment I v1.2 clauses 4.8.2.2, 4.8.2.3, 6.2.1, 7.4.2, 7.7, 7.12 to 7.14, 7.17 to 7.20, Annex A.1, Table 6-12; GP Amendment A v1.2 Table 3-20; GPCS v2.4 B.3.2.1, B.3.2.2, Table 11-16; GP Amendment H v1.1 |
| [UX-46](ux-46-ed25519-in-the-eim-tls.md) | Ed25519 in the eIM's TLS: the card reads it, the handshake refuses it | SGP.32 v1.3 clause 2.6.3.2; RFC 8410 clauses 3 to 6; RFC 8032 clauses 5.1.3, 5.1.7; RFC 8446 clauses 4.2.3, 4.4.2.2, 4.4.3 |
| [UX-47](ux-47-get-status-deprecated-format.md) | GET STATUS in the deprecated response format of GPCS v2.2.1 | CIC v2.1 clause 5.6.2.2; GPCS v2.2.1 clauses 11.4.2.2, 11.4.2.3, 11.4.3.1, Tables 11-33, 11-35, 11-37 |
| [UX-48](ux-48-dtls-session-resumption.md) | The IPAe resumes its DTLS session with an eIM: one session, a day, a ticket that fits a datagram | SGP.32 v1.3 clause 3.1.2.2; RFC 5246 clauses 7.2.2, 7.3, F.1.4; RFC 5077 clauses 3.2 to 3.4; RFC 6347 clause 4.2.1; RFC 7627 clause 5.3 |
| [UX-49](ux-49-formatted-and-linked-messages.md) | Formatted and linked messages for toolkit applets: the card's choices | TS 31.130 v19.2.0 clauses 6.1.1, 6.2, Table 2; TS 102 241 v18.1 clause 6.1.1; TS 31.115 v19.0.0 clauses 4.3, 5, 6, Annex A; TS 31.111 v19.4 clause 7.1.1.1; TS 102 225 v19 clause 5.1 |
| [UX-50](ux-50-sems-supplementary-domains.md) | Supplementary Security Domains made by a SEMS script under the ISD-A | GP Amendment I v1.2 clauses 7.9, 7.10, 7.12 to 7.14; GPCS v2.4 clauses 5.3.2, 6.6, 11.2, 11.4, 11.5, Tables 11-36, 11-55; CIC v2.1 clause 3.3.2; UICC Configuration v2.0 clause 3.1.1 |
| [UX-51](ux-51-file-administration-open-points.md) | CREATE FILE, RESIZE FILE and DELETE FILE where TS 102 222 leaves the card's answer open | TS 102 222 v17.1 clauses 6.2, 6.3.1, 6.4.1 NOTE 2, Tables 3, 4 and 17; TS 101 220 v19 Table 7.1; ITU-T X.690 (02/2021) clause 8.1.2.4 |
| [UX-52](ux-52-cattp-retries-setting.md) | The BIP agent's maximum of CAT_TP retries, a build setting, and the identification data whole | TS 102 127 V15.0.0 clauses 5.3.2.4, 5.4.3.1, 5.5; TS 102 226 v19 clauses 9.2.2, 9.2.4 |
| [UX-56](ux-56-usat-interpreter-in-the-toolkit-runtime.md) | The USAT Interpreter in the toolkit runtime: its reset, menu entries, events and commands | TS 31.114 v8.0.0 clauses 5.3.1, 5.3.1.1.8, 5.4.1.3, 5.4.1.4, 6.1.1, 6.1.2.3 to 6.1.2.6; TS 31.113 v8.0.0 clauses 4.2.3, 4.4, 8.7; TS 101 220 v19 TAR allocation; TS 102 223 v18.3 clauses 5.2, 6.6.7, 6.6.16, 7.2; TS 102 241 v18.1 clause 6.7.1.1; TS 102 221 v18.4 Table 10.8 |
| [UX-57](ux-57-power-bench-command.md) | The power bench command, a build option for a bench on the reader's VCC | TS 102 221 v18.4 clauses 7.2.2.3, 10.1.1, Tables 7.1, 7.2, 10.3, 10.4a; GPCS v2.4 clause 11.1.4, Tables 11-11, 11-12 |
| [UX-66](ux-66-optional-applications-off-in-the-release.md) | The SCWS local server, the USAT Interpreter and the eCAT client: build options, off in the release | OMA SCWS v1.2.1 clause 12.1; TS 31.114 v8.0.0 clause 5.3.1; TS 102 223 v18.3 clauses 7.5.20, 7.9 |
| [UX-64](ux-64-sc484-crc32-checksum-and-ecat-padding.md) | The 8-octet checksum with CRC 32, and the padding of an Encrypted TLV list | TS 102 484 v11.2 clauses 7.3, 10.1.1, 10.2.1; TS 102 225 v19 clauses 5.1, 5.1.2, 5.1.3.2; TS 102 223 v18.3 clause 8.99 |
| [UX-65](ux-65-gba-ks-kept-until-the-next-bootstrapping.md) | The GBA_U key Ks is kept until the next bootstrapping; the ME judges its lifetime | TS 33.220 v19.1 clauses 4.4.11, 5.3.2; TS 31.102 v19.5 clause 4.2.79 |
| [UX-70](ux-70-get-data-menu-and-card-resources.md) | GET DATA 'FF 1F' and 'FF 20' of TS 123 048 at a security domain | TS 123 048 v5.9.0 clauses A.1.1.2, A.1.1.2.1, A.1.1.2.2; TS 102 226 v19 clauses 8.2.1.0, 8.2.1.7.0 |
| [UX-90](ux-90-no-extended-length.md) | The card declares no extended length, so its applets get none | JCRE 3.1 clauses 9.8, 9.4.4; TS 102 221 v18.4 Table 10.1, Annex D; GPCS v2.4 Table 11-82 |
| [UX-58](ux-58-status-words-left-to-the-card.md) | Status words where the tables leave the answer to the card | TS 102 221 v18.4 clauses 3.4, 10.2.2 (Table 10.16), 11.1.5.2, 11.1.18.1; TS 31.102 v19.5 clauses 7.1.2, 7.5.1; TS 31.122 v18.6 clause 8.1.1.2 |
| [UX-59](ux-59-select-open-answers.md) | SELECT where TS 102 221 clauses 8.4 and 8.5 leave the answer open | TS 102 221 v18.4 clauses 8.4.1, 8.4.2, 8.5.1.2, 11.1.1 |
| [UX-60](ux-60-es10-checks-and-gate.md) | ES10 STORE DATA: the order of the checks, its P1, and ListNotification beside an IPAd | SGP.22 v2.7 clauses 5.7.2 (Table 48), 5.7.16 to 5.7.18; SGP.32 v1.3 clauses 2.11.1.2, 3.8.2 |
| [UX-61](ux-61-get-data-ff20-and-d3.md) | GET DATA at the edge of its lists: 'FF1F' and 'FF20' refused, 'D3' answered | TS 102 226 v19 clause 8.2.1.7.0; GPCS v2.4 clause 11.3.2.1 |
| [UX-62](ux-62-eim-channel-dns-servers.md) | The eIM's channel: the DNS servers asked of the terminal, and kept for one card session | TS 102 223 v18.3 clauses 6.6.27.2, 6.8.31, 8.104; RFC 2818 section 3.1 |
| [UX-63](ux-63-pestatus-offset-on-abort.md) | The offset in PEStatus when an installation stops | TCA eUICC Profile Package v3.4.1 clause 8.11 |
| [UX-91](ux-91-device-change-encrypted-data.md) | The encrypted Device Change data: what its plaintext is, and the Delete Notification made last | SGP.22 v3.1 clauses 2.6.4.2, 2.6.4.4, 3.11.1, 5.5.1, 5.7.26, 5.7.27 |
| [UX-92](ux-92-self-test.md) | The card's self-test, known answers on its own CPU | FIPS 197 Appendix B; SP 800-38A F.2.5; RFC 4493 section 4; RFC 6234 section 8.5; FIPS 202; RFC 4231 section 4.3; TS 33.501 v19.7 C.4.3, C.4.4; RFC 8152 C.2.1, C.7; RFC 8032 section 7.1; FIPS 203; FIPS 204; TS 35.208 v19 clause 4.3; TS 35.233 v19 clause 6; SP 800-90A r1 clauses 11.3, 11.4; SP 800-90B clauses 4.3, 4.4.1 |
| [UX-93](ux-93-identity-born-on-the-card.md) | The identity born on the card: a key pair made in personalisation and a certificate request | SGP.22 v3.1 clauses 2.4.2, 4.5.2.1.0.2 (Table 11); SGP.32 v1.3 clause 2.4.2; GPCS v2.4 clauses 5.3.2.2, 5.3.2.3, 11.11; RFC 2986 clauses 4.1, 4.2; no standard defines the command or the state it is taken in |
| [UX-94](ux-94-df-links-of-a-profile-package.md) | DF links and shared PINs of a profile package: what a link names, and the PIN context | TCA eUICC Profile Package v3.4.1 clauses 8.2.1, 8.2.2, 8.3.5 (page 46), 8.5.1 (pages 52, 53); TCA test specification v3.4 cases 8.2.3.9, 8.2.3.40 |
| [UX-95](ux-95-multiple-enabled-profiles.md) | Multiple Enabled Profiles on an IoT eUICC: two eSIM Ports, MEP-B of SGP.22 v3.1 | SGP.22 v3.1 clauses 2.12, 3.3.2, 3.4.1.1, 3.4.3, 3.7.3, 3.7.3.1, 3.7.3.2, 5.7.15 to 5.7.17; SGP.32 v1.3 clauses 3.4.1 to 3.4.3; TS 102 221 v18.4 clauses 8.10, 9.6 |
| [UX-97](ux-97-packages-of-the-field.md) | What the card takes of a profile package beyond the format's rules | TCA eUICC Profile Package v3.4.1 clauses 8.2.1, 8.4.2, 8.6.3, 8.7.3, 8.11 |
| [UD-01](ud-01-board-electrical.md) | The board's electrical description: no clock stop, class B alone | TS 102 221 v18.4 clauses 6.2.0 and 6.6 (page 38) |
| [UD-02](ud-02-transmission-factor.md) | The transmission factor (512,32) is not offered by default | TS 31.101 v19 clause 6A.3.2; TS 102 221 v18.4 clause 6.3.2 |
| [UD-03](ud-03-ota-counters-per-tar.md) | OTA counters per security domain, key version and TAR | TS 102 225 v19 clause 5.1.4 and Annex A.1; TS 102 226 v19 clause 6.1 |
| [UD-04](ud-04-scws-tls-12.md) | The Smartcard Web Server's agent runs TLS 1.2 alone | OMA SCWS v1.2.1 clause 12.1.1.1 and Appendix B.1 (SCWS-AC-019-M); RFC 8996 |
| [UD-05](ud-05-rsp-one-session.md) | One RSP session at a time: the terminal's and the IPAe's hold each other | SGP.22 v2.7 clauses 5.7.7, 3.1.5, 5.7.2; SGP.22 v3.1 clause 3.1.5; SGP.32 v1.3 clause 3.8.4 |
| [UD-06](ud-06-upgrade-api-answers.md) | The Upgrade API's answers where its texts give none, or two | GP Amendment H v1.1 Annex A.1.1, A.1.3; the javadoc of org.globalplatform.upgrade 1.1 |
| [UD-07](ud-07-sems-pull-key-scp03.md) | The SEMS Application makes SCP03 key sets alone, and bounds a script's certificate chain | GP Amendment I v1.2 clauses 4.5.2, 4.5.2.1, 6.2.5.1, 7.11 Table 7-19; GP Amendment A v1.2 clause 3.5.2 |
| [UD-09](ud-09-scp82-handshake-timeout-and-params.md) | SCP82: a DTLS handshake no server answers is a connection failure, and a response without SCP82-Params is read | GP Amendment B v1.2 clauses 3.3.1.1, 3.3.1.2; GP Amendment M v1.0 clauses 3.4, 3.5, Annex A.1, A.2 |
| [UD-10](ud-10-sems-targets.md) | No applet is a Target on the SEMS virtual I/O | GP Amendment I v1.2 clauses 4.7.1.2, 7.3.2 |
| [UD-11](ud-11-triple-des-counter-and-cc.md) | Triple DES packets ask for a counter and a CC of 8; PUT KEY reads '82' as DES | TS 102 225 v18.0.0 clauses 5.1.2, 5.1.3.1, Table 1; GPCS v2.4 Table 11-16; TS 103 481 v16.6 Annex C.1 |
| [UD-13](ud-13-mbms-security-context.md) | The MBMS security context: replay held by the card, the answers its clauses leave open | TS 31.102 v19.5 clauses 7.1.1.6 to 7.1.1.10, 7.1.2.5; TS 33.246 v19.0.0 clauses 6.4, 6.5, Annex E; RFC 3830; RFC 4563 |
| [UD-15](ud-15-coap-injection-direct-trigger.md) | Over CoAP injection a direct profile download trigger is answered undefinedError | SGP.32 v1.3 clauses 5.14.4, 5.14.6, 3.2.3.1, 4.2 |
| [UD-16](ud-16-sems-key-types-and-listener.md) | SEMS key commands without SCP02, scenario #3 in AES, and no OnUpgradeListener check | GP Amendment I v1.2 clauses 7.7.2, 7.12 Tables 7-24 and 7-30, 7.14 Tables 7-32 and 7-33; GP Amendment A v1.2 Table 3-17; GP Amendment H v1.1 |
| [UD-17](ud-17-elf-module-aid-uniqueness.md) | A new ELF version under another AID may carry the old version's module AIDs | GPCS v2.3 clause 6.5.1.1; GP Amendment H v1.1 clause 3.2.4.1 NOTE, Annex B.5 |
| [UD-20](ud-20-concealed-supi-msin-order.md) | The TCA test specification's Concealed SUPI MSIN order | TCA test specification v3.4 8.2.12.10, .11, .13, .14 step 8 (pages 641, 642, 645, 646); TS 31.102 v19.5 clause 7.5.1.2 NOTE 2; TS 33.501 v19.7 Annex C.3.1; TS 24.501 v19.7 Figure 9.11.3.4.3a |
| [UD-21](ud-21-notifications-past-the-body.md) | A list of Notifications longer than the ISD-R's response goes in part, the oldest first | SGP.32 v1.3 clauses 3.3.1 steps 9, 10, 17; 5.14.4; SGP.22 v2.7 clause 5.7.10 |
| [UD-22](ud-22-ota-messages-not-linked-or-answered.md) | No Response Packet in a SEND USSD, and stored short messages of other protocols not linked | TS 31.115 v19.0.0 clause 6.4; TS 31.130 v19.2.0 clause 6.2 |
| [UD-23](ud-23-sems-domain-privileges.md) | A Security Domain a SEMS script makes: no Authorized or Delegated Management, Card Reset or interface parameters; the card's key versions | GP Amendment I v1.2 clauses 7.9.2, 7.14.2 Table 7-32; GPCS v2.4 Table 6-1; UICC Configuration v2.0 clause 3.1.1 |
| [UD-24](ud-24-build-without-applet-runtime.md) | A build without the applet runtime: no Java Card entry in the Card Recognition Data, no load file, no applet | UICC Configuration v2.0 clause 3.2.1 Table 3-3; CIC v2.1 clauses 3.2.2, 5.6.2.3, 5.8.4.1, 5.8.4.2; GPCS v2.4 Tables H-1, 11-10; TCA eUICC Profile Package v2.3.1 clause 8.11; SGP.22 v2.7 Table 4b |
| [UD-25](ud-25-own-numbering-of-the-resident-api.md) | The resident Java Card packages carry UrdOS's own AIDs and tokens; load files of other toolchains link only on a compat build | Java Card VM Specification 3.1 clauses 4.2, 4.3, 4.4, 4.5; ISO/IEC 7816-5; TCA eUICC Profile Package v2.3.1 clause 8.11 |
| [UD-27](ud-27-cattp-figures-and-text.md) | CAT_TP where the figures of TS 102 127 and its text disagree | TS 102 127 V15.0.0 clauses 5.3.1.0, 5.3.1.3.5, 5.3.1.5, 5.4.0, 5.6.6, Figures 12, 26, 29, 34, 36 |
| [UD-30](ud-30-lsi-nad-offered-under-t1.md) | Under T=1 the configuration of LSIs offers the NAD, also to a terminal that asked without the LSI options | TS 102 230-2 v17.5 clauses 6.9.1.19.3, 6.9.1.19.10 to 6.9.1.19.14; TS 102 221 v18.4 clauses 11.1.25.2, 7.2.3.2.1.1, 7.2.3.4.2 |
| [UD-31](ud-31-push-answered-only-by-its-page.md) | A pushed page is answered only by what it submits, under the linked Pull TAR | TS 31.114 v8.0.0 clauses 5.3.1.1.13, 5.3.1.3, 5.3.2.4; TS 31.112 v8.0.0 clause 6.2 |
| [UD-32](ud-32-board-supply-current.md) | The board is powered from USB and declares more than 10 mA | TS 102 221 v18.4 clauses 5.2.1, 6.2.2, 6.2.3, 11.1.1.4.6.2, 13.6, Tables 6.3, 13.8 |
| [UD-33](ud-33-atr-before-the-store.md) | The board answers a cold reset with its description's ATR, before its store is mounted | TS 102 230-1 v17.3 clauses 5.1.5.6.1.6, 6.5.4.2; TS 102 221 v18.4 clauses 6.3, 6.4, 7.2.2.1, 7.2.2.3.1; TS 102 222 v17.1 clause 6.9.1; TS 102 484 v11.2 clause 9.1 |
| [UD-35](ud-35-lwm2m-smartcard-end-point.md) | The LwM2M end-point at TAR 'B2 02 03': silent on a security error, and its command interface | TS 102 225 v19 clause 4.1; LwM2M Transport V1.2.2 clauses 5.3.2, 5.3.2.1.2, 5.3.2.1.3; LwM2M Core V1.2.2 Appendices E.1, H; GPCS v2.4 Tables 11-27, 11-89; TS 102 221 v18.4 Table 10.16 |
| [UD-36](ud-36-terminated-answers-6e00.md) | A TERMINATED card answers '6E 00', not GlobalPlatform's '6D00' | GP CIC v2.1 clauses 5.3.2 to 5.14.2; GPCS v2.4 clause 5.1.1.5; TS 102 221 v18.4 clause 10.2.1.5.0, Table 10.16 |
| [UD-40](ud-40-abort-and-update-in-one-command.md) | A command that aborts a SET DATA transfer and updates another EF raises two file update events | TS 102 241 v18.1 clause 6.2; TS 102 221 v18.4 clause 11.3.0 |
| [UD-34](ud-34-sas-accreditation-number.md) | sasAcreditationNumber is empty on a card made without an accreditation number | SGP.22 v2.7 clause 5.7.8 |
| [UD-41](ud-41-cumulative-delete-without-logical-deletion.md) | Cumulative Delete refuses a hierarchy whose load file another hierarchy imports | GPCS v2.4 clauses 9.5.4, 9.5.4.1, 11.4.2.1; CIC v2.1 clause 5.6.2.1 |
| [UD-42](ud-42-load-file-provider-not-kept.md) | A load file's Application Provider Identifier is read and not kept | GPCS v2.4 clause 9.3.5, Table 11-48; CIC v2.1 clause 5.8.3.4 |
| [UD-43](ud-43-no-scp80-securechannel-for-applets.md) | An applet personalized through an SCP '80' secured packet gets no SCP '80' SecureChannel | UICC Configuration v2.0 clause 3.1.2.1.4; GP Java Card API 1.7; GPCS v2.4 clause 11.11.1, Annex A.1.11 |
| [UD-44](ud-44-imsi-update-not-held.md) | A remote update of EF IMSI or EF SUPI_NAI is written at once, not held for the 3G session's end | TS 31.111 v19.4 clauses 6.4.7.1, 6.4.7.7; TS 31.102 v19.5 clause 5.1.2.1 |
| [UD-45](ud-45-service-table-warnings-off.md) | A service the build lacks is cleared from EF UST and EF IST without a feature-not-supported warning | TCA eUICC Profile Package v3.4.1 clauses 8.3.5, 8.3.4.4.1, 8.3.4.5.1, 8.11 |
| [UD-46](ud-46-isd-initial-privileges.md) | The profile's Issuer Security Domain does not hold UICC Configuration's initial privileges | UICC Configuration v2.0 clause 3.2, Table 3-2; GPCS v2.4 Table 6-2; SGP.02 v4.3 Annex C Table 233 |
| [UD-47](ud-47-ci-keys-without-ci-info.md) | The image tool takes CI keys without their certificate's information, for the recorded download's card | SGP.22 v2.7 and v3.1 clause 2.4.2 |
| [UD-48](ud-48-refused-memory-reset.md) | A memory reset the storage refuses stays pending until a later change or the next start | SGP.22 v2.7 and v3.1 clause 5.7.19; SGP.32 v1.3 clause 5.9.5 |
