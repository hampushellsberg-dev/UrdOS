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

# UrdOS on the Raspberry Pi Pico 2: the card at the end of the USB link (docs/usb-link.md).
# Built for its sizes only: no UF2, no picotool, nothing flashed. tools/check.sh configures
# it with the recipe of that decision; the core and its crypto library are the ones the meson
# cross build for the Cortex-M33 made (build/m33), the same objects the size probe measures.
cmake_minimum_required(VERSION 3.13)
include($ENV{PICO_SDK_PATH}/external/pico_sdk_import.cmake)
project(urdos_pico2 C ASM)
# UrdOS is C only: an empty C++ options target keeps the SDK's new/delete file out, which needs a
# C++ library this machine does not have for the target.
add_library(pico_cxx_options_headers INTERFACE)
target_include_directories(pico_cxx_options_headers SYSTEM INTERFACE $ENV{PICO_SDK_PATH}/src/rp2_common/pico_cxx_options/include)
target_compile_definitions(pico_cxx_options_headers INTERFACE PICO_CXX_ENABLE_EXCEPTIONS=0)
add_library(pico_cxx_options INTERFACE)
target_link_libraries(pico_cxx_options INTERFACE pico_cxx_options_headers)
pico_sdk_init()

set(URDOS_ROOT ${CMAKE_CURRENT_LIST_DIR}/../..)
set(URDOS_M33_BUILD ${URDOS_ROOT}/build/m33 CACHE PATH "the meson cross build of UrdOS for the Cortex-M33")
# First-order masking of the long-term AES keys and of Tuak's Keccak is on in the firmware as in the workstation's
# build. The core is compiled by the meson cross build, so its option `masking` decides (URDOS_CRYPTO_MASKING);
# this option says what the firmware is meant to have, and the configure stops when the cross build was set up
# otherwise (meson configure build/m33 -Dmasking=...), so no firmware is built with the other one.
option(URDOS_MASKING "first-order masks for the long-term AES keys (the cross build's meson option masking)" ON)
if (EXISTS ${URDOS_M33_BUILD}/meson-info/intro-buildoptions.json)
  file(READ ${URDOS_M33_BUILD}/meson-info/intro-buildoptions.json URDOS_M33_OPTIONS)
  # meson writes the file indented, one key a line: the space between the two keys is any whitespace.
  string(REGEX MATCH "\"name\": \"masking\",[ \t\r\n]*\"value\": (true|false)" URDOS_M33_MASKING_FOUND "${URDOS_M33_OPTIONS}")
  if (NOT URDOS_M33_MASKING_FOUND)
    message(FATAL_ERROR "the cross build ${URDOS_M33_BUILD} has no option masking: set it up again from this tree")
  endif()
  if ((URDOS_MASKING AND NOT CMAKE_MATCH_1 STREQUAL "true") OR (NOT URDOS_MASKING AND NOT CMAKE_MATCH_1 STREQUAL "false"))
    message(FATAL_ERROR "URDOS_MASKING is ${URDOS_MASKING} but the cross build ${URDOS_M33_BUILD} has masking=${CMAKE_MATCH_1}")
  endif()
endif()
# The applet runtime behind core/include/urdos/applet_rt.h, in the core as the cross build's option
# applet_runtime has it; this option says what the firmware is meant to have, and the configure
# stops when the cross build was set up otherwise (meson configure build/m33 -Dapplet_runtime=...).
option(URDOS_APPLET_RUNTIME "the applet runtime (the cross build's meson option applet_runtime)" OFF)
if (EXISTS ${URDOS_M33_BUILD}/meson-info/intro-buildoptions.json)
  string(REGEX MATCH "\"name\": \"applet_runtime\",[ \t\r\n]*\"value\": (true|false)" URDOS_M33_RUNTIME_FOUND "${URDOS_M33_OPTIONS}")
  if (NOT URDOS_M33_RUNTIME_FOUND)
    message(FATAL_ERROR "the cross build ${URDOS_M33_BUILD} has no option applet_runtime: set it up again from this tree")
  endif()
  if ((URDOS_APPLET_RUNTIME AND NOT CMAKE_MATCH_1 STREQUAL "true") OR (NOT URDOS_APPLET_RUNTIME AND NOT CMAKE_MATCH_1 STREQUAL "false"))
    message(FATAL_ERROR "URDOS_APPLET_RUNTIME is ${URDOS_APPLET_RUNTIME} but the cross build ${URDOS_M33_BUILD} has applet_runtime=${CMAKE_MATCH_1}")
  endif()
endif()
# Register page UX-57: the power bench, a proprietary command for an unattended bench on the reader's VCC,
# against a cross build with the meson option bench_power (the configure stops when the two differ). Never a release build:
# tools/check.sh builds it apart (build/pico2-bench on build/m33-bench) and refuses its symbols in every other. Its scratch
# area is in the second firmware slot (board.h), which the OS update stages images in: not with URDOS_OS_UPDATE.
option(URDOS_BENCH_POWER "the power bench's command, VSYS and C1 sampled and a load on both cores (never a release build)" OFF)
if (EXISTS ${URDOS_M33_BUILD}/meson-info/intro-buildoptions.json)
  string(REGEX MATCH "\"name\": \"bench_power\",[ \t\r\n]*\"value\": (true|false)" URDOS_M33_BENCH_FOUND "${URDOS_M33_OPTIONS}")
  if (NOT URDOS_M33_BENCH_FOUND)
    message(FATAL_ERROR "the cross build ${URDOS_M33_BUILD} has no option bench_power: set it up again from this tree")
  endif()
  if ((URDOS_BENCH_POWER AND NOT CMAKE_MATCH_1 STREQUAL "true") OR (NOT URDOS_BENCH_POWER AND NOT CMAKE_MATCH_1 STREQUAL "false"))
    message(FATAL_ERROR "URDOS_BENCH_POWER is ${URDOS_BENCH_POWER} but the cross build ${URDOS_M33_BUILD} has bench_power=${CMAKE_MATCH_1}")
  endif()
endif()
# The release build, the cross build's meson option pico2_release mirrored as the masking option is: no stdio
# over USB (so no USB link), no display, the waits asleep (__wfi), the contacts' code in RAM (contact.c and, in
# the core, iso_t0.c under URDOS_RAM_INTERFACE). The configure stops when the cross build was set up otherwise.
option(URDOS_RELEASE "the release build (the cross build's meson option pico2_release)" OFF)
if (EXISTS ${URDOS_M33_BUILD}/meson-info/intro-buildoptions.json)
  string(REGEX MATCH "\"name\": \"pico2_release\",[ \t\r\n]*\"value\": (true|false)" URDOS_M33_RELEASE_FOUND "${URDOS_M33_OPTIONS}")
  if (NOT URDOS_M33_RELEASE_FOUND)
    message(FATAL_ERROR "the cross build ${URDOS_M33_BUILD} has no option pico2_release: set it up again from this tree")
  endif()
  if ((URDOS_RELEASE AND NOT CMAKE_MATCH_1 STREQUAL "true") OR (NOT URDOS_RELEASE AND NOT CMAKE_MATCH_1 STREQUAL "false"))
    message(FATAL_ERROR "URDOS_RELEASE is ${URDOS_RELEASE} but the cross build ${URDOS_M33_BUILD} has pico2_release=${CMAKE_MATCH_1}")
  endif()
endif()
add_executable(urdos_pico2 main.c display_text.c oled.c contact.c start.c t1_port.c)
target_compile_definitions(urdos_pico2 PRIVATE URDOS_PICO2_RELEASE=$<BOOL:${URDOS_RELEASE}>)
# The release offers TA1 '11' with T=0 alone; the switch gives TA1 '95' with T=1 (board.h
# PICO2_T1_OFFER), the offer the HIL session and the bench run, the default once they have.
option(URDOS_PICO2_T1_OFFER "TA1 '95' and T=1 on the contacts (board.h PICO2_T1_OFFER)" OFF)
target_compile_definitions(urdos_pico2 PRIVATE PICO2_T1_OFFER=$<BOOL:${URDOS_PICO2_T1_OFFER}>)
# The crystal's start-up delay at 1 ms, "sufficient for the Hardware design with RP2350" (RP2350 datasheet
# release 9, page 508, clause 8.2.4), not the SDK's six (hardware_xosc/include/hardware/xosc.h): on the
# terminal's supply every activation is a cold start of the board inside the reader's window for the ATR.
# The SDK's xosc.c is built with the firmware's definitions.
target_compile_definitions(urdos_pico2 PRIVATE PICO_XOSC_STARTUP_DELAY_MULTIPLIER=1)
# The character frame of T=0 and T=1 on the contacts (contact.pio: 16, 9 and 7 of the PIO block's 32 instructions), assembled by the SDK's pioasm.
pico_generate_pio_header(urdos_pico2 ${CMAKE_CURRENT_LIST_DIR}/contact.pio)
target_include_directories(urdos_pico2 PRIVATE ${CMAKE_CURRENT_LIST_DIR} ${URDOS_ROOT}/core/include)
if (URDOS_APPLET_RUNTIME)
  target_compile_definitions(urdos_pico2 PRIVATE URDOS_APPLET_RUNTIME=1)
else()
  target_compile_definitions(urdos_pico2 PRIVATE URDOS_APPLET_RUNTIME=0)
endif()
# RSA, SHA-1 and constant_time.c are in libraries of their own (meson.build, crypto_rsa_vendor), and constant_time.c
# serves the crypto library's bignum too: the four in one group, so the order of the archives does not matter.
target_link_libraries(urdos_pico2 -Wl,--start-group ${URDOS_M33_BUILD}/liburdos-core.a ${URDOS_M33_BUILD}/liburdos-crypto-rsa.a
    ${URDOS_M33_BUILD}/liburdos-crypto-rsa-vendor.a ${URDOS_M33_BUILD}/liburdos-crypto.a -Wl,--end-group
    pico_stdlib pico_flash pico_rand hardware_flash hardware_i2c hardware_pio hardware_pwm)
target_link_options(urdos_pico2 PRIVATE -Wl,-Map=urdos_pico2.map)
# The stack set explicitly, at least 1.5 times the deepest chain tools/stack_depth.py measures
# (tools/check.sh fails the build past two thirds of it). The SDK keeps core 0's stack at the
# top of SCRATCH_Y (4 KB by default, crt0.S's .stack spacer of PICO_STACK_SIZE in .stack_dummy,
# MSPLIM at its bottom); the RAM, SCRATCH_X and SCRATCH_Y are laid out again here so that
# SCRATCH_Y is the stack's size and the three still fill the RP2350's 520 KB from 0x20000000
# (pico-sdk default_locations.ld: RAM 512 KB, SCRATCH_X and SCRATCH_Y 4 KB each). 33 KB: while
# the board starts every store read serves the contacts (ports/pico2/main.c flash_read), and
# the stack tool, which cannot tell the start from a session, hangs that path under every chain
# that ends in a read; 32 KB left the every-option build 47 octets past two thirds.
set(URDOS_PICO2_STACK 0x8400 CACHE STRING "the firmware's stack, octets")
math(EXPR URDOS_PICO2_RAM_LENGTH "0x81000 - ${URDOS_PICO2_STACK}" OUTPUT_FORMAT HEXADECIMAL)
math(EXPR URDOS_PICO2_SCRATCH_X "0x20000000 + ${URDOS_PICO2_RAM_LENGTH}" OUTPUT_FORMAT HEXADECIMAL)
math(EXPR URDOS_PICO2_SCRATCH_Y "${URDOS_PICO2_SCRATCH_X} + 0x1000" OUTPUT_FORMAT HEXADECIMAL)
pico_set_linker_script_var(urdos_pico2 RAM_LENGTH ${URDOS_PICO2_RAM_LENGTH})
pico_set_linker_script_var(urdos_pico2 SCRATCH_X_ORIGIN ${URDOS_PICO2_SCRATCH_X})
pico_set_linker_script_var(urdos_pico2 SCRATCH_Y_ORIGIN ${URDOS_PICO2_SCRATCH_Y})
pico_set_linker_script_var(urdos_pico2 SCRATCH_Y_LENGTH ${URDOS_PICO2_STACK})
target_compile_definitions(urdos_pico2 PRIVATE PICO_STACK_SIZE=${URDOS_PICO2_STACK})
# The stack's limit in hardware. crt0.S sets MSPLIM to 0; with PICO_USE_STACK_GUARDS the runtime's init
# (pico_clib_interface, runtime_init_per_core_install_stack_guard) writes __StackBottom, rounded up to 32 octets,
# into MSPLIM before main, so that a push below the stack faults (UsageFault STKOF) instead of overwriting the
# RAM below it. tools/stack_depth.py --msplim checks that the ELF writes it (tools/check.sh, every Pico 2 build).
target_compile_definitions(urdos_pico2 PRIVATE PICO_USE_STACK_GUARDS=1)
# The call graph of every frame of the firmware, the port's and the SDK's (.ci files beside the objects), for the stack gate.
target_compile_options(urdos_pico2 PRIVATE -fcallgraph-info=su)
# The build with every option on, every toolkit application of the core listed (main.c), with the
# IPAe and the OS update; held to a slot's payload and to the stack gate like the default build.
option(URDOS_EVERY_OPTION "every toolkit application of the core, the IPAe and the OS update in one build" OFF)
if (URDOS_EVERY_OPTION)
  set(URDOS_IPAE ON CACHE BOOL "" FORCE)
  set(URDOS_OS_UPDATE ON CACHE BOOL "" FORCE)
endif()
target_compile_definitions(urdos_pico2 PRIVATE URDOS_EVERY_OPTION=$<BOOL:${URDOS_EVERY_OPTION}>)
# The SCWS local server, the USAT Interpreter and the eCAT client, each a build option: on with
# URDOS_EVERY_OPTION in a development build, off in the release (URDOS_RELEASE, with or without
# URDOS_EVERY_OPTION) unless named. Listed in main.c's every_application and given their RAM (app_ram.c) only
# with their option; without it the firmware carries none of that RAM. Only in the list of URDOS_EVERY_OPTION.
if (URDOS_EVERY_OPTION AND NOT URDOS_RELEASE)
  set(urdos_optional_apps ON)
else()
  set(urdos_optional_apps OFF)
endif()
option(URDOS_SCWS_LOCAL "the SCWS local server and its RAM" ${urdos_optional_apps})
option(URDOS_USAT_INTERPRETER "the USAT Interpreter, its receiver and its RAM" ${urdos_optional_apps})
option(URDOS_ECAT "the eCAT client and its RAM" ${urdos_optional_apps})
if ((URDOS_SCWS_LOCAL OR URDOS_USAT_INTERPRETER OR URDOS_ECAT) AND NOT URDOS_EVERY_OPTION)
  message(FATAL_ERROR "URDOS_SCWS_LOCAL, URDOS_USAT_INTERPRETER and URDOS_ECAT are in URDOS_EVERY_OPTION's list only")
endif()
target_sources(urdos_pico2 PRIVATE ${CMAKE_CURRENT_LIST_DIR}/app_ram.c)
target_compile_definitions(urdos_pico2 PRIVATE URDOS_SCWS_LOCAL=$<BOOL:${URDOS_SCWS_LOCAL}>
  URDOS_USAT_INTERPRETER=$<BOOL:${URDOS_USAT_INTERPRETER}> URDOS_ECAT=$<BOOL:${URDOS_ECAT}>)
# The IPAe with its ESipa client in the image; in the default image
# (replaced); -DURDOS_IPAE=OFF builds a firmware without it.
option(URDOS_IPAE "the IPAe with its ESipa client among the card's toolkit applications" ON)
target_compile_definitions(urdos_pico2 PRIVATE URDOS_IPAE=$<BOOL:${URDOS_IPAE}>)
# The eUICC OS Update (osboot.h): the boot code as an executable of its own at the flash's
# start, the firmware linked once at the XIP window's second pane, where the boot code maps
# whichever slot it starts. Off by default: the default image keeps its place at the flash's
# start (the application's code is in the core either way). Built as ELFs for sizes only.
option(URDOS_OS_UPDATE "the boot code that checks the image, and the firmware in the exec slot of the OS update region" OFF)
target_compile_definitions(urdos_pico2 PRIVATE URDOS_OS_UPDATE=$<BOOL:${URDOS_OS_UPDATE}>)
if (URDOS_BENCH_POWER AND (URDOS_OS_UPDATE OR URDOS_EVERY_OPTION))
  message(FATAL_ERROR "URDOS_BENCH_POWER erases a scratch area in the second firmware slot: not with URDOS_OS_UPDATE or URDOS_EVERY_OPTION")
endif()
target_compile_definitions(urdos_pico2 PRIVATE URDOS_BENCH_POWER=$<BOOL:${URDOS_BENCH_POWER}>)
# Register page UX-92: the card's self-test at the start, after the loopback self-test and under
# its condition (USB's VBUS, RST low, no clock), timed, its outcome on the display. Off by
# default: the self-test is then reached by the link's SELF_TEST and the bench's P2 '03' alone.
option(URDOS_SELFTEST_START "the card's known-answer self-test at the start, on USB power with no reader" OFF)
if (URDOS_SELFTEST_START AND URDOS_RELEASE)
  message(FATAL_ERROR "URDOS_SELFTEST_START is not for a release build (register page UX-92): the release has no display and no link")
endif()
target_compile_definitions(urdos_pico2 PRIVATE URDOS_SELFTEST_START=$<BOOL:${URDOS_SELFTEST_START}>)
if (URDOS_BENCH_POWER)
  target_sources(urdos_pico2 PRIVATE bench.c)
  target_link_libraries(urdos_pico2 pico_multicore hardware_adc hardware_dma)
  # Core 1 runs on the stack bench.c gives it (PICO2_BENCH_CORE1_STACK): the SDK reserves none of its own in SCRATCH_X,
  # whose 4 KB its default (PICO_STACK_SIZE, the 32 KB of core 0 here) would overflow.
  target_compile_definitions(urdos_pico2 PRIVATE PICO_CORE1_STACK_SIZE=0)
  # The crypto library's arena (core/src/crypto_random.c) under a spin lock while both cores sign (bench.c).
  target_link_options(urdos_pico2 PRIVATE -Wl,--wrap=mbedtls_calloc -Wl,--wrap=mbedtls_free)
endif()
if (NOT URDOS_OS_UPDATE)
  # The default build's firmware at the flash's start, held by the linker to a slot's payload (default/).
  pico_add_linker_script_override_path(urdos_pico2 ${CMAKE_CURRENT_LIST_DIR}/default FILES pico_flash_region.ld)
endif()
if (URDOS_OS_UPDATE)
  target_sources(urdos_pico2 PRIVATE osupdate_region.c)
  target_link_libraries(urdos_pico2 hardware_watchdog)
  pico_add_linker_script_override_path(urdos_pico2 ${CMAKE_CURRENT_LIST_DIR}/osupdate/firmware FILES pico_flash_region.ld)
  add_executable(urdos_pico2_osboot osboot.c osupdate_region.c)
  target_include_directories(urdos_pico2_osboot PRIVATE ${CMAKE_CURRENT_LIST_DIR} ${URDOS_ROOT}/core/include)
  target_link_libraries(urdos_pico2_osboot -Wl,--start-group ${URDOS_M33_BUILD}/liburdos-core.a ${URDOS_M33_BUILD}/liburdos-crypto-rsa.a
      ${URDOS_M33_BUILD}/liburdos-crypto-rsa-vendor.a ${URDOS_M33_BUILD}/liburdos-crypto.a -Wl,--end-group
      pico_stdlib pico_flash hardware_flash hardware_sync hardware_watchdog hardware_xip_cache)
  pico_add_linker_script_override_path(urdos_pico2_osboot ${CMAKE_CURRENT_LIST_DIR}/osupdate/boot FILES pico_flash_region.ld)
  target_link_options(urdos_pico2_osboot PRIVATE -Wl,-Map=urdos_pico2_osboot.map)
  # The boot code's stack limited in hardware too, and its call graph for the stack gate. Its stack is set as
  # the firmware's: the signature check's deepest chain takes 2,632 octets (urdos_osu_check,
  # mbedtls_ecdsa_verify; tools/stack_depth.py), more than the SDK's 2 KB, which it would overrun into SCRATCH_Y
  # below .stack_dummy unseen and so meet MSPLIM. 8 KB, the same layout of RAM, SCRATCH_X and SCRATCH_Y.
  set(URDOS_PICO2_BOOT_STACK 0x2000 CACHE STRING "the boot code's stack, octets")
  math(EXPR URDOS_PICO2_BOOT_RAM_LENGTH "0x81000 - ${URDOS_PICO2_BOOT_STACK}" OUTPUT_FORMAT HEXADECIMAL)
  math(EXPR URDOS_PICO2_BOOT_SCRATCH_X "0x20000000 + ${URDOS_PICO2_BOOT_RAM_LENGTH}" OUTPUT_FORMAT HEXADECIMAL)
  math(EXPR URDOS_PICO2_BOOT_SCRATCH_Y "${URDOS_PICO2_BOOT_SCRATCH_X} + 0x1000" OUTPUT_FORMAT HEXADECIMAL)
  pico_set_linker_script_var(urdos_pico2_osboot RAM_LENGTH ${URDOS_PICO2_BOOT_RAM_LENGTH})
  pico_set_linker_script_var(urdos_pico2_osboot SCRATCH_X_ORIGIN ${URDOS_PICO2_BOOT_SCRATCH_X})
  pico_set_linker_script_var(urdos_pico2_osboot SCRATCH_Y_ORIGIN ${URDOS_PICO2_BOOT_SCRATCH_Y})
  pico_set_linker_script_var(urdos_pico2_osboot SCRATCH_Y_LENGTH ${URDOS_PICO2_BOOT_STACK})
  target_compile_definitions(urdos_pico2_osboot PRIVATE PICO_STACK_SIZE=${URDOS_PICO2_BOOT_STACK} PICO_USE_STACK_GUARDS=1)
  target_compile_options(urdos_pico2_osboot PRIVATE -fcallgraph-info=su)
  # A boot code that holds ML-DSA keys beside its P-256 ones (osboot_keys_pq.h, test keys)
  # and takes images of format 2 alone; off by default, where the boot code links no ML-DSA.
  option(URDOS_OSBOOT_HYBRID "the boot code verifies ECDSA and ML-DSA both (format 2, osboot_keys_pq.h)" OFF)
  target_compile_definitions(urdos_pico2_osboot PRIVATE OSBOOT_HYBRID=$<BOOL:${URDOS_OSBOOT_HYBRID}>)
  target_compile_definitions(urdos_pico2 PRIVATE OSBOOT_HYBRID=$<BOOL:${URDOS_OSBOOT_HYBRID}>)
  pico_enable_stdio_usb(urdos_pico2_osboot 0)
  pico_enable_stdio_uart(urdos_pico2_osboot 0)
endif()
if (URDOS_RELEASE)
  pico_enable_stdio_usb(urdos_pico2 0)
else()
  pico_enable_stdio_usb(urdos_pico2 1)
endif()
pico_enable_stdio_uart(urdos_pico2 0)
