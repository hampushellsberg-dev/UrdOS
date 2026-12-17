---
title: "urdos-host flags"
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

# urdos-host flags

`urdos-host` is the card as a process on the workstation. It is the card behind a virtual PC/SC reader, a stand-in for
the board on a pseudo terminal, or a line-driven test card. The arguments are positional: each option is looked for
at the place the previous ones leave, so they have to come in the order below. A wrong order gives the usage text and
exit code 2.

<!-- ports/host/main.c:605     "usage: urdos-host (--image <file> | --flash <file> [--firmware <region>]) the usage text; ports/host/main.c:728 int at = 3; the position counter -->

    urdos-host (--image <file> | --flash <file> [--firmware <region>]) [--log <file>] [--noise <file>] [--t1] [--lsi]
               (--vpcd [host[:port]] [--stay] | --stdin | --serve-link [<name>] | --self-test [last])
    urdos-host --link <device> (--vpcd [host[:port]] [--stay] | --stdin | --self-test [last])

<!-- ports/host/main.c:605 "usage: urdos-host (--image <file>; ports/host/main.c:606 "       urdos-host --link <device> -->

## The card

| Argument | Meaning |
|---|---|
| `--image <file>` | a card image from `urdos-mkimage <script> <image>`. It is loaded into memory. What the card writes stays in the process over resets and power cycles and is gone when the process ends. |
| `--flash <file>` | a store in a flash file from `urdos-mkimage --flash`: a platform with the script's card as the enabled profile of slot 0. What the card writes is in the file after every operation. |
| `--firmware <region>` | right after `--flash <file>` only. The eUICC OS update region of the store (`firmware.region` from `urdos-build` for the workstation target). At start the boot code's decision is taken and the factory reset an update owes is done before the store is mounted; the update application and `osUpdateSupport` are attached. A start that cannot finish is refused. With `--image` or `--link` the option is a usage error. |
| `--link <device>` | the card is on a board at the end of the USB link (`docs/usb-link.md`), a serial device, and not in this process. The mode has to follow at once; `--log`, `--noise`, `--t1`, `--lsi` and `--jc-every-native` are not read in this form. |

<!-- ports/host/main.c:723 if (argc >= 3 && (strcmp(argv[1], "--image") == 0 --image, --flash and --link; ports/host/main.c:654 if (argc > at + 1 && strcmp(argv[at], "--firmware") == 0) --firmware; ports/host/main.c:46 urdos-host --flash <file> --firmware <region> ... the header comment; ports/host/main.c:759 if (flash && g_flash.terminated) a terminated store -->

A flash file whose life-cycle unit says TERMINATED starts no store. The card answers the ATR and `6E00` to every
command.

<!-- ports/host/main.c:759 if (flash && g_flash.terminated) -->

## Options of the card

These come after the card and before the mode, in this order. Each is optional.

| Argument | Meaning |
|---|---|
| `--log <file>` | writes every power event and every command with its answer to the file, one per line, in the form `--stdin` reads: `on`, `off`, `reset`, and `<command> <answer>`. |
| `--noise <file>` | the card's noise source is the first 32 bytes of the file, read for each draw, in place of the operating system's source. A file that cannot give the bytes asked for gives no noise. |
| `--t1` | the ATR offers T=1 and the reader runs it. Every answer is the R-APDU of TS 102 221 v18.4 clause 7.3.2, its data with its status, with no `61 XX` or `6C XX`. |
| `--lsi` | the card is the one LSE of the LSE base (TS 102 221 v18.4 clauses 7.5 and 11.1.25): MANAGE LSI works and the ATR says so. |
| `--jc-every-native` | for tests, in a build with the applet runtime: a LOAD links every row of the resident API as built. It is accepted and is not in the usage text. |

<!-- ports/host/main.c:852 strcmp(argv[at], "--log") == 0; ports/host/main.c:852 strcmp(argv[at], "--noise") == 0; ports/host/main.c:586 static bool os_noise reads the file for each draw and refuses a short read; ports/host/main.c:866 strcmp(argv[at], "--t1") == 0; ports/host/main.c:872 strcmp(argv[at], "--lsi") == 0; ports/host/main.c:879 strcmp(argv[at], "--jc-every-native") == 0 -->

Without `--noise` the card draws from the operating system's noise through the entropy source of `urdos/entropy.h`.
The source runs a start-up test at every power-on and reset and refuses to give output when a test fails. In that case
the card answers `6F00` to a command that needs a random number.

<!-- ports/host/main.c:654 static const urdos_entropy_claim g_entropy_claim; ports/host/main.c:901 A claim the entropy source refuses leaves it unable to give output; ports/host/main.c:71  * Random numbers: the card's seed is in the image or the flash file -->

## The mode

Exactly one of these ends the line.

| Mode | Meaning |
|---|---|
| `--vpcd [host[:port]]` | connects to a virtual PC/SC reader and is its card. The default is `127.0.0.1` port `35963`. The driver's protocol is a 16-bit big-endian length and that many bytes; a one-byte message is a control (0 power off, 1 power on, 2 reset, 4 send the ATR) and anything longer is a command APDU. |
| `--vpcd ... --stay` | `--stay` has to be the last argument. When the reader goes away, for example because the PC/SC service ended and took its virtual reader along, the process waits and connects again, like a card left in its reader. SIGINT and SIGTERM end it. |
| `--stdin` | reads one line at a time from standard input. |
| `--self-test [last]` | runs the card's self-test ([UX-92](../register/ux-92-self-test.md)), on the card in this process or, after `--link`, on the board's, and prints each test on a line (its number, result, time in microseconds and name) and a summary; `last` prints the last report without a run. Ends with 0 when no test failed, 1 at a failed test or an answer that is no report, 3 when the link is lost. |
| `--serve-link [<name>]` | plays the board: the card answers the USB link on a pseudo terminal. The terminal's name is printed as `urdos-host: link on <pty>`, and with `<name>` a symbolic link of that name is made to it. Needs `--image` or `--flash`. |

<!-- ports/host/main.c:129 #define VPCD_DEFAULT_HOST; ports/host/main.c:130 #define VPCD_DEFAULT_PORT; ports/host/main.c:453 static int connect_vpcd; ports/host/main.c:79  * The vpcd protocol as its driver speaks it; ports/host/main.c:718 bool stay = argc > 1 && strcmp(argv[argc - 1], "--stay") == 0; ports/host/main.c:939 catch_stop();; ports/host/link.c:196 printf("urdos-host: link on %s\n", name);; ports/host/link.c:193 symlink(name, alias); ports/host/main.c:894 image != NULL && argc > at && strcmp(argv[at], "--serve-link") == 0 -->

### The `--stdin` language

A line is one of these. Blank lines and lines that start with `#` are skipped.

| Line | Effect |
|---|---|
| `on`, `off`, `reset` | power on, power off, reset. |
| `atr` | prints the ATR as hexadecimal. |
| hexadecimal digits | a command APDU; spaces are skipped. The answer is printed as hexadecimal on one line. |

A line that is not hexadecimal is answered `?`. A command longer than a short APDU that is not an extended-length form
is answered `6700`. When the link to a board is lost, the line is answered `!link` and the program ends with exit
code 3.

<!-- ports/host/main.c:495 static int serve_stdin; ports/host/main.c:508 line[0] == '\0' || line[0] == '#'; ports/host/main.c:521 strcmp(line, "atr") == 0; ports/host/main.c:543 printf("?\n");; ports/host/main.c:548 printf("6700\n");; ports/host/main.c:515 printf("!link\n"); -->

## Exit codes

| Code | Meaning |
|---|---|
| 0 | the session ended: `--stdin` read to its end, `--serve-link` was stopped, `--vpcd` ended normally, or `--stay` was stopped. |
| 1 | a start failed: the file does not open or is no card image of this version, the log cannot be written, no reader answers without `--stay`, or the link was not found without `--stay`. |
| 2 | usage: an argument was out of order or missing. |
| 3 | the link to the card on a board was lost: in `--stdin` mode, or in `--vpcd` mode without `--stay`. |
| 4 | `--serve-link` on a TERMINATED card: the board it plays gives no ATR and answers nothing. |

<!-- ports/host/main.c:1050 fputs(USAGE, stderr); returns 2; ports/host/main.c:948 urdos-host: can not connect to the virtual reader returns 1; ports/host/main.c:978 urdos-host: the link to the card on %s is lost returns 3; ports/host/main.c:990 return (stay || rc >= 0) ? 0 : 1; ports/host/main.c:944 HOST_LINK_TERMINATED returns 4; ports/host/link.c:177 the card is TERMINATED -->

## The toolkit applications of the build

The applications the card runs are fixed by the build and not by a flag. The default list is the IPAe, the USAT
Interpreter, SCP81's application and the BIP agent, in that order, with the interpreter's receiver of the TAR range
'B2 00 00' to 'B2 00 FF' ([UX-17](../register/ux-17-ipae-default-and-toolkit-session.md),
[UX-27](../register/ux-27-bip-agent-and-event-list.md), [UX-56](../register/ux-56-usat-interpreter-in-the-toolkit-runtime.md)); `-Dipae=false`
leaves out the IPAe alone. A build with the option `bip_echo` lists the echo test application and then SCP81 instead, and
no range receiver. The options `ipae` and `bip_echo` cannot be given together. See [Build options](build-options.md).

<!-- ports/host/main.c:683 host_applications[]; ports/host/main.c:689 host_range_receivers[]; ports/host/main.c:691 host_echo_applications[]; meson.build:503 the options bip_echo and ipae each give urdos-host its list -->

## What is not a flag

The settings of the card itself are in the image, set by `urdos-mkimage` and `urdos-build`: see the [configuration
overview](index.md). The card's behaviour at run time is on [Run-time settings](runtime-settings.md). `urdos-host` has
no configuration file and reads one environment variable, `URDOS_LINK_WAIT_FACTOR` (1 to 16, default 1), which
lengthens every wait on the USB link; only the tests that load packages through the link set it.

<!-- ports/host/link.c:62 getenv("URDOS_LINK_WAIT_FACTOR"); tests/board_link.py:47 os.environ.setdefault("URDOS_LINK_WAIT_FACTOR" the tests that set it; no other getenv under ports/host/ -->
