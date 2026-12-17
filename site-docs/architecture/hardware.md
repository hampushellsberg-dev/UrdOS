---
title: "Hardware"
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

# Hardware

The card runs in two places with the same core: as a process on a workstation, and as the firmware of a Raspberry Pi
Pico 2. The Bus Pirate 6 and the SIMtrace2 are not places for the card; the Bus Pirate 6's header `ports/buspirate6/board.h` is
kept as read, and no build uses it. The SIMtrace2 stays the rig's card emulation board with its own firmware.

```mermaid
flowchart LR
    subgraph WS["Workstation"]
        TOOLS["PC/SC tools,<br/>YggdraSIM"]
        PCSC["PC/SC service<br/>with the vpcd driver"]
        HOST["urdos-host"]
        FILE[("flash file")]
    end
    subgraph RIG["The rig"]
        MODEM["modem"]
        CARDEM["card emulation board<br/>(its own firmware)"]
        BRIDGE["HIL bridge"]
    end
    subgraph BOARD["Pico 2"]
        FW["UrdOS firmware"]
        FL[("4 MB flash")]
    end
    READER["PC/SC reader"]
    TOOLS --> PCSC
    MODEM --> CARDEM --> BRIDGE --> PCSC
    PCSC -- "vpcd protocol" --> HOST
    HOST --> FILE
    HOST -- "USB link" --> FW
    READER -- "ISO 7816 contacts, paddle" --> FW
    FW --> FL
```

## The workstation card

`urdos-host` (`ports/host/main.c`) is the card as a process. It connects to the `vsmartcard-vpcd` driver, by default at
`127.0.0.1:35963`, and is the card in the reader the driver names "Virtual PCD 00 00". It can also read commands from
standard input (`--stdin`). The vpcd protocol carries power on, power off, reset, an ATR request and whole APDUs; there
is no character layer and no PPS on this route.
<!-- ports/host/main.c:130 VPCD_DEFAULT_PORT; ports/host/main.c:81 The vpcd protocol -->

The card's storage is either an image (`--image`, a UICC with one profile and no eUICC platform, kept in memory) or a
flash file (`--flash`). A flash file is a NOR flash in a file: a header line that gives the geometry, then the flash
byte for byte. Every program and every erase goes to the file at once, so a process that is killed leaves what a board
leaves after a power cut between two operations. The host takes a flash file of up to 3 MB.
<!-- ports/host/flash.h:22 starts with a line; ports/host/flash.h:38 HOST_FLASH_MAX -->

On a flash file the store's pages are ciphered and tagged under a test key written in the source, unless the file was
made with `:clear` in its geometry ([UX-02](../register/ux-02-store-cipher-and-sealing.md)). A flash file in the board's
geometry, `256:4096:383`, is the board's whole store.
<!-- ports/host/flash.h:65 clear; tools/check.sh:436 geometry -->

The card's random numbers start from a seed kept in the storage. The noise mixed into each card session's seed comes
from the operating system's random source, read through the entropy source's health tests, or with `--noise <file>`
from that file instead, for a run that has to be repeatable ([Internals](internals.md#random-numbers)).
<!-- ports/host/main.c:567 g_noise_path; ports/host/main.c:860 --noise -->

The applet runtime gets its place (the runtime, and a heap and a package area for the ISD-A and for the enabled
profile, 256 units each) on a flash file; a card on an image has no applets.
<!-- ports/host/main.c:142 applet_rt_give; ports/host/main.c:924 applet_rt_give() -->

The workstation's flags are on [The workstation card](../getting-started/workstation-card.md).

## The Pico 2

The board is a Raspberry Pi Pico 2 with an RP2350A, 4 MB of flash executed in place and 532,480 octets of RAM. The
firmware runs on one of the chip's two Arm Cortex-M33 cores. It is built with the Pico SDK and CMake (`ports/pico2/`) and
links the core from the meson cross build `build/m33`.
<!-- ports/pico2/board.h:35 PICO2_FLASH_SIZE; ports/pico2/board.h:64 PICO2_RAM_SIZE; ports/pico2/main.c:222 Core 1 never runs here; budget.json pico2 ram -->

Putting firmware on the board is the owner's step: they hold BOOTSEL while plugging it in and copy the board file to
the drive it shows. The project builds the firmware as an ELF for its sizes and its stack, and the gate fails if a file
for a board comes out of that step ([The Pico 2](../getting-started/pico2.md)).
<!-- tools/check.sh:703 find build/$dir -maxdepth 1 uf2 -->

The release firmware runs without the Cortex-M33's Security Extension, on a board powered from USB. The firmware that
uses the Security Extension (TrustZone) is an addition to the release: the keys, the store's cipher, the crypto library
and the random seed are in its secure world, the rest of the card OS in the non-secure world, and its bench is measured
again on it. That board starts with an empty store and takes its profile through its own installer, so that a profile's
K and OPc are wrapped before they reach the flash and never lie there in clear. Neither firmware uses signed boot or the
one-time programmable memory.

### Flash

| Range | What |
|---|---|
| `0x000000` to `0x00FFFF` | the boot area of 64 KB: the boot code of an OS update build (48 KB), its two records and the carry |
| `0x010000` | slot 0, `0x138000` octets: a 4 KB header sector and 1,273,856 octets of payload |
| `0x148000` | slot 1, the same size |
| `0x280000` | the store, 383 sectors of 4,096 octets |
| `0x3FF000` | the life-cycle unit, the flash's last sector |

A default build's firmware sits at the flash's start, where the bootrom starts it, and is held by its linker script to
a slot's payload. The life-cycle unit is the flash's last sector.
<!-- ports/pico2/board.h:48 PICO2_FIRMWARE_SIZE; ports/pico2/board.h:58 PICO2_STORE_SIZE; ports/pico2/board.h:61 _Static_assert 383; ports/pico2/board.h:60 _Static_assert life-cycle unit; ports/pico2/osboot.h:23 the boot code; ports/pico2/CMakeLists.txt:172 pico_add_linker_script_override_path -->

### RAM, stack and the board's limits

`budget.json` holds the board's physical limits; the core has no ceiling of its own. The gate holds every firmware
build to them with `tools/size_report.py` and `tools/stack_depth.py`:

- a firmware fits one OS slot's payload, 1,273,856 octets, and the boot code fits 49,152;
- at least 65,536 of the 532,480 octets of RAM stay free for buffers, after the static RAM, the stack and every fixed
  arena;
- the deepest call chain, the toolkit interpreter and the Java Card VM included, is at most two thirds of the stack;
- the store takes the TS.48 test profile at least eight times over, and a download of a profile runs at its peak RAM
  within the spare of the third item.

The figures a build reaches against these limits are on [The Pico 2 in figures](../reference/board-figures.md); the
limits are on [Budget](../reference/budget.md).
<!-- budget.json pico2 slot_payload boot_code ram ram_spare_min stack_factor; tests/test_store_fill.py:51 COPIES_MIN -->

The stack is set to 33 KB explicitly (`URDOS_PICO2_STACK`), and the hardware limit register MSPLIM is written at its bottom before
`main` in every build, so that a push below the stack faults instead of overwriting RAM. `tools/stack_depth.py --msplim` checks
that each ELF writes it. The boot code has an 8 KB stack under the same rule.
<!-- ports/pico2/CMakeLists.txt:123 URDOS_PICO2_STACK; ports/pico2/CMakeLists.txt:136 PICO_USE_STACK_GUARDS; ports/pico2/CMakeLists.txt:197 URDOS_PICO2_BOOT_STACK -->

The platform keeps a quarter of the store's pages and a set number of profile slots, 16 unless the image says
otherwise. The store on the board is in clear until the board is sealed
([UX-02](../register/ux-02-store-cipher-and-sealing.md)). A board without a store or a platform runs a card
without files, which answers every file command `6F00`.
<!-- ports/pico2/main.c:269 No cipher until the board is sealed; ports/pico2/main.c:542 card without files -->

### The Java Card runtime on the board

The Pico 2 firmware gives the card the Java Card runtime's memory: the runtime's state and, for the ISD-A and for the
enabled profile, a package area and a heap, each a slice of the platform with its table in RAM. Applets run on the
board as they do on the workstation. The profile's SCP81 polling applet, which asks the OS for a session, is one of
them ([OS layers](os-layers.md#ota-and-remote-management)). The RAM the runtime takes is inside the 65,536-octet spare of
the budget above. The memory is described on [Internals](internals.md#java-card-memory).
<!-- the board's Java Card memory -->

### The contacts

The firmware drives the card's contacts through the paddle: I/O is on GP4, CLK on GP1 and RST on GP2, each through
1 kOhm. The board takes its power from USB. The reader's VCC on C1 reaches the board's VSYS through a Schottky diode
(1N5819), but the board is not run from it alone. The firmware does not see VCC. GP1, GP2 and GP4 take
5 V only while the chip's I/O supply is 3.3 V, which it is not while the reader's supply rises, so class A is not claimed
until it is measured on the reader's supply. The board declares the current it draws
([UD-32](../register/ud-32-board-supply-current.md)). The wiring is the repository file
`hardware/urdos-pico-card-wiring-mermaid.md`.
<!-- ports/pico2/contact.h:20 the paddle; ports/pico2/contact.c:45 PIN_IO; ports/pico2/contact.c:46 PIN_CLK; ports/pico2/contact.c:47 PIN_RST -->

The board declares class B alone, with clock stop not supported and TA1 `11` with T=0 alone (TA1 `95` and T=1 beside T=0 with
its build switch `PICO2_T1_OFFER`), as the ATR it gives in a PC/SC reader declares. `pico2_features` in `ports/pico2/board.h`
holds that declaration, and a test holds `pico2_features`. `board.h` also writes the pins of a front end with level
translators (RST GP18, I/O GP19, CLK GP20 and GP21, VCC sense on GP26); the firmware does not use them. The board's departure
from clause 6.6 (class B without clock stop) is [UD-01](../register/ud-01-board-electrical.md).
<!-- ports/pico2/board.h:93 PICO2_PIN_RST; ports/pico2/board.h:170 pico2_features -->

A reader that starts the card at class C (1.8 V) puts a high on I/O below the pins' input threshold of 2 V. The card
checks that the reader's pull-up is seen on I/O before it sends the ATR: 20 looks 5 us apart. If I/O is low it stays
mute, and a terminal that follows TS 102 221 v18.4 clause 6.2.0 tries again at the next class.
<!-- ports/pico2/start.c:134 I/O low: mute; ports/pico2/contact.h:23 class C below VIH -->

### Clock and reset

The reader's clock on GP1 is counted by PWM slice 0, whose B input that pin is. The contacts are armed right after the
SDK's start: RST's rising edge is enabled and then RST's level is read, so that an RST the reader raised before the
firmware ran counts as a rise. Before each ATR the clock is counted over a fresh window of 1 ms, so that the 16-bit count
never wraps, and a frequency of 0.5 to 10 MHz is taken as a reader's clock; outside that range the card reports "RST, no
CLK" and waits for RST to fall.
<!-- ports/pico2/contact.c:145 on_rst; ports/pico2/contact.c:549 pwm_gpio_to_slice_num; ports/pico2/start.h:66 PICO2_CLK_MIN_HZ; ports/pico2/start.h:62 PICO2_CLOCK_WINDOW_US -->

The character frame is done by three PIO state machines on the I/O pin: T=0's receiver, which signals a parity error
on the line at 10.625 etu, T=1's receiver, which never drives the line and leaves the parity to the CPU, and one sender.
Their clock divider is set from the measured reader clock so that eight PIO cycles make one elementary time unit; after
a PPS the divider is set again for the new speed. With the switch the board offers TA1 `95`: a PPS may ask (512,8) or (512,16), the
pairs of TS 102 221 v18.4 clause 6.3.2, and one that asks another pair is answered without PPS1
([UD-02](../register/ud-02-transmission-factor.md)).
<!-- ports/pico2/contact.c CYCLES_PER_ETU; ports/pico2/contact.c set_speed; ports/pico2/board.h PICO2_TA1; ports/pico2/contact.pio t1_rx -->

With the switch the ATR offers T=0 first and T=1 second (TD2 `B1`, IFSC 254, BWI 4, CWI 5), so T=1 begins after a PPS that selects it
(TS 102 221 v18.4 clause 7.2.3.0). Each character then goes to the core's block layer (`urdos_t1_take`) with its
parity flag, and the card's block goes out after BGT, 22 etu after the leading edge of the terminal's last character
(clause 7.2.3.1.5): T=1's receiver gives a character 10.5 etu after its edge, and the card waits 13 etu more. The
card's characters follow 13 etu apart, inside CWT (43 etu); a parity error is answered by an R-block, never repeated or
signalled on the line. A block begun and left without a character for CWT and one etu is invalid and answered by its
R-block (clause 7.2.3.1.3). A command that runs half of BWT gets one S(WTX request) from the timer's interrupt, with a
multiplier that gives it 120 s (clause 7.2.3.1.6); its block waits for the terminal's S(WTX response). The display is
drawn between blocks only where the receiver's FIFO of eight characters covers the time of a page at the speed in force.
<!-- ports/pico2/t1_port.h pico2_t1; ports/pico2/contact.c t1_session; ports/pico2/contact.c null_tick -->

On the reader's supply every activation is a cold start of the board. The ATR goes out before the store is mounted,
built from `pico2_features`, because the mount takes longer than the 40,000 clock cycles a terminal waits for the ATR.
The store's page reads serve the contacts between them: a PPS is answered at once, a command header that comes whole
is held with NULL procedure bytes until the card runs it, and after a PPS to T=1 the first block is kept for the card. Once the card is started every ATR is the card's own, cold or
warm; the cases where the two differ are [UD-33](../register/ud-33-atr-before-the-store.md).
<!-- ports/pico2/start.c:189 urdos_t0_atr_first -->

A session lasts while RST stays high. RST rising again during a session is a warm reset: the session ends and the next
one starts with the ATR. No clock for 10 ms with RST low is a deactivation, and the card is powered off. While a command
runs longer than 100 ms, a timer sends the NULL procedure byte `60` every 50 ms so that the terminal's work waiting time
does not run out. The main loop looks at the contacts every millisecond, and after a page of the display has gone out
(129 octets on its bus, about 3 ms); RST's rise is taken by an interrupt, and the clock is counted over a fresh window
before each ATR, as above.
<!-- ports/pico2/contact.c:279 live; ports/pico2/contact.c:669 urdos_contact_deactivated; ports/pico2/contact.c:56 NULL_PERIOD_MS; ports/pico2/contact.c:57 NULL_AFTER_US; ports/pico2/main.c:776 getchar_timeout_us; ports/pico2/oled.c:32 A page is 129 octets -->

What the board does from power-up is in [Power-up and reset](../operation/power-up.md).

### The wiring

The paddle is an ID-1 card on a flat cable that a reader or a modem takes like any card. Its contacts meet the board on a
breadboard, with no level translator: I/O, CLK and RST reach the RP2350's fault-tolerant pins through 1 kOhm each, and I/O
is driven open-drain, pulled low or let go to the reader's pull-up. The board takes its supply from USB, whose VBUS
reaches VSYS through the board's own Schottky diode. The reader's C1 reaches VSYS through a 1N5819 Schottky diode, so that
the higher of the two supplies the board, which is USB while the cable is in (Pico 2 datasheet, section 5.5). The board's
regulator makes the 3.3 V of the RP2350, its I/O and the display from a VSYS of 1.8 V to 5.5 V. The release board is of
the RP2350's stepping A3 or A4, read from the chip's marking.
<!-- ports/pico2/contact.h:20 the paddle; ports/pico2/contact.pio:20 open-drain -->

| Contact | Signal | Pico 2 | Through |
|---|---|---|---|
| C1 | VCC | VSYS, pin 39 | a 1N5819 Schottky diode, its anode on C1 |
| C2 | RST | GP2, pin 4 | 1 kOhm |
| C3 | CLK | GP1, pin 2 | 1 kOhm |
| C5 | GND | GND, pin 3 | |
| C6 | VPP | | not connected |
| C7 | I/O | GP4, pin 6 | 1 kOhm |
<!-- ports/pico2/contact.c:45 PIN_IO; ports/pico2/contact.c:46 PIN_CLK; ports/pico2/contact.c:47 PIN_RST -->

```mermaid
flowchart LR
    subgraph RD["Reader, through the paddle"]
        C1["C1 VCC"]
        C2["C2 RST"]
        C3["C3 CLK"]
        C7["C7 I/O"]
        C5["C5 GND"]
    end
    subgraph PICO["Pico 2"]
        VSYS["VSYS, pin 39"]
        GP2["GP2, pin 4"]
        GP1["GP1, pin 2"]
        GP4["GP4, pin 6"]
        GND["GND, pin 3"]
        REG["buck-boost regulator"]
        V33["3V3, pin 36"]
        GP6["GP6, pin 9: SDA"]
        GP7["GP7, pin 10: SCL"]
    end
    C1 -- "1N5819" --> VSYS
    USB["USB VBUS, a development route"] -- "the board's own Schottky diode" --> VSYS
    C2 -- "1 kOhm" --- GP2
    C3 -- "1 kOhm" --- GP1
    C7 -- "1 kOhm" --- GP4
    C5 --- GND
    VSYS --> REG --> V33
    V33 --> OLED["display: SSD1306 on I2C1"]
    GP6 --- OLED
    GP7 --- OLED
```

### The display

A display of 128 by 64 pixels with an SSD1306 controller is on I2C1 at 400 kHz: SDA on GP6 (pin 9), SCL on GP7 (pin
10), supplied from the board's 3V3 (pin 36). The firmware looks for it at the addresses `3C` and `3D` and runs without
it. It shows the board's events (the store mounted or not, the ATR with the reader's clock, a PPS, why a session ended,
power on and off) and the last seven commands by name with their status words. Of a command's data it shows only a file
identifier, an ES10 tag or the TAR of a secured packet, never a PIN, a key or a packet's content. A page goes to the
display between commands, never while a character is due, and the card's answer never waits for it.
<!-- ports/pico2/oled.c:28 OLED_I2C; ports/pico2/oled.c:29 OLED_SDA; ports/pico2/oled.c:30 OLED_SCL; ports/pico2/oled.c:31 OLED_BAUD; ports/pico2/oled.c:66 addresses; ports/pico2/display_text.h:24 Nothing secret is shown; ports/pico2/display_text.h:36 URDOS_DISPLAY_LINES -->

### The USB link

The board can also be the card at the end of a USB link. `urdos-host --vpcd --link <device>` stays the virtual reader's
card and forwards the four things vpcd asks of a card (power on, power off, reset, an APDU) to the board over USB CDC.
Frames start with `A5`, carry a type, a sequence number and a length, and end with a CRC-16/CCITT-FALSE. A frame's
payload is at most a command APDU of extended length, 32,776 octets. The host waits 1 s for HELLO, 2 s for a power
event and 5 s for an APDU, and never makes up an answer when the link is lost. The board's link code is the core's
(`core/src/link.c`), the same that `--serve-link` runs on the workstation. A contact session blocks the loop, and the
USB link waits meanwhile. The frame format is the repository file `docs/usb-link.md`, and the extension is
[UX-01](../register/ux-01-usb-link.md).
<!-- core/include/urdos/link.h:36 URDOS_LINK_PAYLOAD_MAX; core/include/urdos/card.h:85 URDOS_EXT_COMMAND_MAX; ports/host/link.h:37 HOST_LINK_HELLO_MS; core/src/link.c:168 urdos_link_answer; ports/pico2/main.c:808 urdos_link_answer -->

The board's USB serial resets it into its boot loader when a host selects 1200 baud (the Pico SDK's default). That is
kept; nothing of UrdOS selects 1200 baud.
<!-- ports/host/os.h:44 1200 -->

### The rig

The rig is a modem, a card emulation board in its own firmware, and YggdraSIM's HIL bridge, which turns the card
emulation into the PC/SC virtual reader. The workstation card and the board, over the USB link or in a PC/SC reader
through the paddle, answer the modem there as they answer any terminal. A live session drives the rig's boards and the
modem through their own firmware and flashes nothing. It runs only in a session the owner starts; the bridge is started
without the modem's AT port, so that it sends the modem nothing by itself, and the modem's radio is off while it holds a
card with a test identity.

The attended sessions on the board (the paddle on the reader's power alone, the current, the painted stack, the modem
through the paddle, a soak without a reset) are the owner's ([Testing](testing.md#attended-sessions-on-the-board)).

## Limits

- The board needs USB power in a reader. On C1 alone a cold start draws more than a reader may allow while the board's
  capacitors charge, and the ATR comes too late or not at all ([UD-32](../register/ud-32-board-supply-current.md)).
- The board offers class B alone and does not support clock stop; a reader that starts the card at class C finds it
  mute ([UD-01](../register/ud-01-board-electrical.md)).
- The board's ISO 7816 layer runs T=0 at F=372, D=1; (F,D)=(512,32) is not offered
  ([UD-02](../register/ud-02-transmission-factor.md)).
- A board before sealing keeps its store in clear, and the workstation's store key is a test key written in the source;
  neither protects anything.
- The RP2350's TRNG feeds the entropy source with a claim chosen below what such a source is expected to give
  ([Internals](internals.md#random-numbers)).
- Physical tamper resistance and emissions are outside UrdOS; the RP2350's own security is used once the board is
  sealed. The physical and electrical characteristics of TS 102 221 clauses 4, 5 and 6.2.2 that a development board
  cannot meet, and inter-chip USB, are excluded.

## Tests

The flash file: `tests/test_host_flash.c`. The display's text: `tests/test_display_text.c`. The USB link:
`tests/test_link.c` (frames, the CRC, the receiver) and
`tests/test_link.py` (a board that fails in each phase of an exchange); `tools/check.sh` runs the replay and the
identity test through the link with a second `urdos-host` playing the board. The virtual reader: `tests/test_endpoint.py`
and `tests/test_t1_vpcd.py`. The board's store layout: `tests/test_store_board.c` and `tests/test_store_fill.py`. Each
Pico 2 build is held to `budget.json` and to the stack gate by `tools/check.sh`. `pico2_features` is held by a test
of its own.
<!-- a test holds pico2_features -->

## Workstation and board compared

The differences in behaviour are on [Workstation and board compared](../operation/workstation-and-board.md). In
short: the workstation has T=1 with `--t1`, a ciphered store and the operating system's noise; the board has T=0 and
T=1 on its contacts, a clear store before sealing, and the RP2350's TRNG as its noise source. Both run the Java Card runtime.
