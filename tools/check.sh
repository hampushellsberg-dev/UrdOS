#!/bin/sh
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

# UrdOS: everything that has to pass before a change is done.
#   1. workstation build and tests, with the fuzz target's own generator
#   2. the same under the address and undefined-behaviour sanitizers
#   3. the recorded bring-up replayed on an image of the GSMA test profile, and a polling
#      terminal's recorded BIP echo against the echo variant of urdos-host (meson option bip_echo)
#   4. the MCU cross builds: the Cortex-M33 of the Pico 2 against the budget, the
#      Cortex-M3 of the SAM3S4B reported only; sizes only, nothing is flashed
#   5. the Pico 2 firmware on the Pico SDK, an ELF for its sizes: no UF2, no picotool, nothing flashed
# Usage: tools/check.sh    (from anywhere; build directories live under build/)
set -e
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

step() { printf '\n== %s\n' "$1"; }

# What the gate reads beside the tree is named by the environment alone, with no default: URDOS_SPEC_LIBRARY (the
# specification library; the meson option urdos_spec_library is empty by default and its tests read the same variable),
# URDOS_PACKAGE_SAMPLES (more profile packages), URDOS_PYSIM_PYTHON (the Python with pySim; else python3 on the PATH),
# URDOS_PYSIM, URDOS_PYSIM_CHECKOUT and URDOS_SGP26_CERTS (pySim's ASN.1 modules, its checkout, the SGP.26 test
# certificates), URDOS_PQ_VECTORS (NIST's ACVP vectors of ML-KEM and ML-DSA), URDOS_TEST_IDENTITY (an eUICC test identity
# for the RSP vectors), YGGDRASIM_CHECKOUT and YGGDRASIM_PYTHON (the citation checker), YGGDRASIM_TREE (YggdraSIM for its
# plugin's test), PICO_SDK_PATH and URDOS_PICO_TOOLS (the Pico SDK and its cmake and ninja). A step or test whose variable
# is not set is skipped and says so.
for v in URDOS_SPEC_LIBRARY URDOS_PACKAGE_SAMPLES URDOS_PYSIM URDOS_PYSIM_CHECKOUT URDOS_SGP26_CERTS URDOS_PQ_VECTORS \
         URDOS_TEST_IDENTITY YGGDRASIM_CHECKOUT YGGDRASIM_TREE PICO_SDK_PATH URDOS_PICO_TOOLS; do
  eval "set_=\${$v:-}"
  [ -n "$set_" ] || echo "note: $v is not set; the steps that need it are skipped"
done

# The part of this gate that the applet runtime of
# subprojects/urdos-rt brings in its own check.sh, read here when that file is in the tree. It gives rt_stack
# (it runs the Pico 2 stack command it is given with the items of an applet's turn added, each starting at
# main) and rt_ram (the static RAM of the runtime's archive it is given, NM and SIZE from the environment;
# status 0 met, 1 not met, 2 the archive unreadable). Both only report: a status other than 0 prints a line
# and the gate goes on; the gated stack run and the budget stay the verdict. URDOS_APPLET_RT_WORK and
# URDOS_APPLET_RT_REST stay unset: being set is how rt_ram learns that a build has a work room, and the work
# room is not taken. Without the file both do nothing more than run what they are given.
rt_stack() { "$@"; }
rt_ram() { :; }
if [ -f subprojects/urdos-rt/check.sh ]; then
  . subprojects/urdos-rt/check.sh
fi
unset URDOS_APPLET_RT_WORK URDOS_APPLET_RT_REST

# UrdOS 1.0.0 ships without the applet runtime (the card installs no applet), so every workstation build of
# this gate is configured with the meson option applet_runtime off, as the release and the cross builds are; a
# build folder keeps the options it was set up with, so each configure line below names the option. Run with
# URDOS_GATE_APPLET_RUNTIME=true, the same gate holds the runtime of subprojects/urdos-rt (a report for the
# runtime's own release, not UrdOS 1.0.0's verdict). build/nort below stays the build that names the stub.
GATE_RT=${URDOS_GATE_APPLET_RUNTIME:-false}
case "$GATE_RT" in
  true|false) echo "the workstation builds of this gate: applet_runtime=$GATE_RT" ;;
  *) echo "URDOS_GATE_APPLET_RUNTIME is true or false, not '$GATE_RT'"; exit 1 ;;
esac

# Builds one build directory. A build that fails prints its errors and ends the script; its whole
# output is in build/<dir>-compile.log either way.
build() {
  if ! meson compile -C "build/$1" >"build/$1-compile.log" 2>&1; then
    grep -E "error|FAILED" "build/$1-compile.log" | head -20
    echo "BUILD FAILED (build/$1)"
    exit 1
  fi
  # meson.build, at add_global_arguments: the two warnings a build with the runtime does not take as
  # errors are let through in the two frozen test files that raise them, and fail the build anywhere else.
  if grep -E 'warning: .*\[-W(format-truncation|stringop-overflow)=\]' "build/$1-compile.log" \
      | grep -vE '^(\.\./)+subprojects/urdos-rt/tests/(D11-H/test_gp_rows\.c|D2c-D/d2cd_lf\.c):[0-9]+:[0-9]+: warning: '; then
    echo "BUILD FAILED (build/$1): a warning that only the two frozen test files of the runtime may raise"
    exit 1
  fi
}

# Runs the tests of one build directory. The verdict is meson's own exit status, never a
# pipeline's: a failing run prints its log and ends the script.
run_tests() {
  log="build/$1-tests.log"
  if meson test -C "build/$1" --print-errorlogs >"$log" 2>&1; then
    grep -E '^(Ok|Fail|Timeout):' "$log"
  else
    cat "$log"
    echo "TESTS FAILED (build/$1)"
    exit 1
  fi
}

step "licence headers"
# Every file the project wrote carries the licence header (tools/license_header.py puts it in, FILE... for new files); a
# file in scope without it, or a suffix the tool has no decision for, fails the gate. The tool and the mover of file:line
# citations (tools/shift_citations.py, for rows written against sources without the header) held to their own tests.
mkdir -p build
python3 tools/license_header.py --check >build/license.log 2>&1 || { cat build/license.log; echo "A FILE LACKS THE LICENCE HEADER"; exit 1; }
tail -n 1 build/license.log
python3 tests/test_license_header.py; python3 tests/test_license_header_dual.py
python3 tests/test_shift_citations.py

if [ -f tools/check_repo_hygiene.py ]; then
step "publication hygiene: maker names, attribution, keys, identifiers, personal paths (tools/check_repo_hygiene.py)"
# What a release would track (the files .gitignore leaves) held to the hygiene rules: a maker name, an assistant
# credited as author or a token fails always; a key, an identifier outside the test sets, a personal path or address and
# a missing licence header fail above tools/repo_hygiene_baseline.json, which only shrinks (--write-baseline); history
# markers, domains and addresses are counted. URDOS_MAKER_REGISTER and URDOS_MAKER_HASHES name the maker lists outside
# the tree; without them the maker rule is not looked at and the step says so. The checker and its lists held to their
# own tests.
python3 tools/check_repo_hygiene.py --quiet --tsv build/hygiene.tsv >build/hygiene.log 2>&1 \
  || { cat build/hygiene.log; echo "A HYGIENE RULE FAILS (build/hygiene.tsv has every hit)"; exit 1; }
grep -E '^(maker names|violations|the baseline can shrink)' build/hygiene.log
python3 tests/test_repo_hygiene.py
fi
# A git wrap in subprojects/ (VefrRT's) pins a release tag or a commit; head
# or no revision only while the option applet_runtime is off by default.
python3 tests/test_wrap_pin.py
python3 tools/wrap_pin.py || { echo "A WRAP IS NOT PINNED"; exit 1; }

step "workstation build and tests"
[ -d build/host ] || meson setup build/host -Dapplet_runtime=$GATE_RT >/dev/null
# A build folder keeps the options it was set up with, not a changed default: the default
# build carries the IPAe, and a build/host set up with an older default has ipae false.
meson configure build/host -Dapplet_runtime=$GATE_RT -Dipae=true >/dev/null
# The same for masking, on by default (row A424): every build folder of this gate is configured with
# it, so one set up with an older default does not keep masking=false (the Pico 2 configure stops on
# a cross build whose masking is not its URDOS_MASKING). The power bench (register page UX-57) is
# off in every build of this gate but its own (build/bench, build/m33-bench, build/pico2-bench),
# each configured so, and the step of the bench below holds their outputs to it.
meson configure build/host -Dapplet_runtime=$GATE_RT -Dmasking=true -Dbench_power=false >/dev/null
build host
run_tests host

step "the build without the applet runtime (meson option applet_runtime false)"
# UrdOS builds and passes with the stub behind core/include/urdos/applet_rt.h instead of the runtime: the build, the suites
# the seam touches (URDOS_TEST_ONLY=s1: the stub's refusals and its fault count, the Card Recognition Data without '65' and
# '66'), GET STATUS of an ISD-A without a registry, and the seam's own check, also on planted misses. The whole of both is run by hand before a merge (meson test -C build/nort).
[ -d build/nort ] || meson setup build/nort -Dapplet_runtime=false >/dev/null
# Configured every time, as build/host is above: a build/nort set up earlier with other values is not tested as it is.
meson configure build/nort -Dapplet_runtime=false -Dipae=true -Dmasking=true -Dbench_power=false >/dev/null
build nort
URDOS_TEST_ONLY=s1 build/nort/urdos-tests >build/nort-s1.log 2>&1 || { grep -E "FAILED" build/nort-s1.log | head -20; echo "TESTS FAILED (build/nort, s1)"; exit 1; }
tail -n 1 build/nort-s1.log
meson test -C build/nort --print-errorlogs isd-a "applet runtime seam" "applet runtime seam planted" >build/nort-tests.log 2>&1 || { cat build/nort-tests.log; echo "TESTS FAILED (build/nort)"; exit 1; }
grep -E '^(Ok|Fail|Timeout):' build/nort-tests.log

step "the power bench (meson option bench_power, register page UX-57)"
# The bench's own workstation build: its suite with the command through the card and over T = 0 (URDOS_TEST_ONLY=bench;
# the default build above ran the same suite without the option, where the class is answered '6E 00'), and urdos-host
# with the bench. No release build has a symbol of it: the default and the other workstation builds' urdos-host and
# card library here, the cross builds' libraries and the Pico 2 firmwares in their steps below.
[ -d build/bench ] || meson setup build/bench -Dapplet_runtime=$GATE_RT -Dbench_power=true >/dev/null
meson configure build/bench -Dapplet_runtime=$GATE_RT -Dbench_power=true -Dipae=true -Dmasking=true >/dev/null
meson compile -C build/bench urdos-tests urdos-host >build/bench-compile.log 2>&1 || { grep -E "error|FAILED" build/bench-compile.log | head -20; echo "BUILD FAILED (build/bench)"; exit 1; }
URDOS_TEST_ONLY=bench build/bench/urdos-tests >build/bench-tests.log 2>&1 || { grep -E "FAILED" build/bench-tests.log | head -20; echo "TESTS FAILED (build/bench, bench)"; exit 1; }
tail -n 1 build/bench-tests.log
nm build/bench/urdos-host | grep -q " T urdos_bench_apdu$" || { echo "THE BENCH BUILD'S urdos-host HAS NO BENCH"; exit 1; }
# bench_off <file>...: none of them has a symbol of the bench (the core's urdos_bench_*, the ports' host_bench_* and pico2_bench_*).
bench_off() {
  for f in "$@"; do
    if [ -f "$f" ] && ${NM:-nm} "$f" 2>/dev/null | grep -E " (urdos_bench_|host_bench_|pico2_bench_)" >/dev/null; then
      echo "THE RELEASE BUILD $f HAS THE POWER BENCH IN IT"
      exit 1
    fi
  done
}
bench_off build/host/urdos-host build/host/liburdos-core.a build/nort/urdos-host build/nort/liburdos-core.a
for d in host nort; do
  python3 -c 'import json,sys; o={x["name"]:x["value"] for x in json.load(open(sys.argv[1]))}; sys.exit(o.get("bench_power") is not False)' "build/$d/meson-info/intro-buildoptions.json" \
    || { echo "build/$d IS NOT CONFIGURED WITH bench_power=false"; exit 1; }
done
echo "the bench is in build/bench and in no release build of the workstation"

step "the build without the optional applications (meson options scws_local, usat_interpreter, ecat; register page UX-66)"
# The three off, as in the release. The refusals of each without its RAM from the card's start and
# the suites that need one skipped and named (URDOS_TEST_ONLY=ram2), urdos-mkimage built without
# them, and an urdos-host that neither lists the interpreter nor gives any of the three its RAM.
[ -d build/noapps ] || meson setup build/noapps -Dapplet_runtime=$GATE_RT -Dscws_local=false -Dusat_interpreter=false -Decat=false >/dev/null
meson configure build/noapps -Dapplet_runtime=$GATE_RT -Dscws_local=false -Dusat_interpreter=false -Decat=false -Dipae=true -Dmasking=true >/dev/null
meson compile -C build/noapps urdos-tests urdos-host urdos-mkimage >build/noapps-compile.log 2>&1 || { grep -E "error|FAILED" build/noapps-compile.log | head -20; echo "BUILD FAILED (build/noapps)"; exit 1; }
URDOS_TEST_ONLY=ram2 build/noapps/urdos-tests >build/noapps-tests.log 2>&1 || { grep -E "FAILED" build/noapps-tests.log | head -20; echo "TESTS FAILED (build/noapps, ram2)"; exit 1; }
grep -q "5 skipped without their build option" build/noapps-tests.log || { echo "THE BUILD WITHOUT THE OPTIONAL APPLICATIONS RAN THEIR SUITES"; exit 1; }
tail -n 1 build/noapps-tests.log
for symbol in urdos_ui_application urdos_ui_receiver g_scws_local g_ui g_ecat; do
  if nm build/noapps/urdos-host | grep " $symbol\$" >/dev/null; then
    echo "THE urdos-host WITHOUT THE OPTIONAL APPLICATIONS HAS $symbol"
    exit 1
  fi
done
echo "the build without the optional applications refuses each, skips their suites, and its urdos-host carries none of their RAM"

step "second implementations of Milenage, Tuak, the random number generator, ECIES, the AES modes and the secured packets"
# Its own cipher against the documents' test sets, and the vectors the unit tests include are the ones it makes.
python3 tests/milenage_reference.py tests/data/milenage_custom.inc
# The same for Tuak: its permutation against Python's SHA-3, its vectors those the unit tests include.
python3 tests/tuak_reference.py tests/data/tuak_custom.inc
# And for the random number generator: clause 10.1.2 of NIST SP 800-90A on Python's own HMAC.
python3 tests/drbg_reference.py tests/data/hmac_drbg_custom.inc
# The concealment of the subscription identifier on another library: both sides held to the four
# sets of 3GPP TS 33.501 Annex C.4, and its vectors those the unit tests include.
python3 tests/ecies_reference.py --annex tests/data/ecies_ts33501.inc
python3 tests/ecies_reference.py tests/data/ecies_custom.inc
python3 tests/suci_reference.py tests/data/suci_custom.inc
python3 tests/suci_reference.py --nai tests/data/suci_nai_custom.inc
# The AES modes of the secured packet: CBC and CMAC on an AES of its own, held to SP 800-38A Appendix F.2,
# RFC 4493 section 4 and, where installed, Python's cryptography; its vectors those the unit tests include.
python3 tests/aes_modes_reference.py tests/data/aes_modes_custom.inc
# The secured packets of SMS-PP: command and response packets built on those AES modes and CRCs held to TS 102 225
# v19 Annex B, the packet of YggdraSIM's OTA shell rebuilt from its settings, and the cases tests/test_ota.c runs.
python3 tests/ota_reference.py tests/data/ota_vectors.inc

step "the profile package format: its tables and real packages"
# The tables the package interpreter reads by are generated: from the format's own ASN.1 module,
# and from the templates read out of the document's pages. What is in the tree has to be what the
# generator writes, and every member of the module of version 2.3.1 has to stand under the same
# tag in the module of version 3.4.1.
python3 tools/saip_gen.py check
# The reference pages of site-docs/ are what the tables of the tree make; the page of the Pico 2's
# figures waits for the cross builds below, and its own test runs with the other Python tests.
python3 tools/gen_docs.py --check --skip-figures
python3 tests/test_gen_docs.py
# The services of EF.UST and EF.IST the card clears: the generated C and the switches
# of the feature table held to the table, and with the library the table to its pages.
python3 tools/uicc_services.py check-generated
LIBRARY=${URDOS_SPEC_LIBRARY:-/nonexistent/URDOS_SPEC_LIBRARY}
SAIP_PAGES="$LIBRARY/Profile_interoperability_technical_specification_V3.4.1/pages"
SAIP_PAGES_OLD="$LIBRARY/eUICC_Profile_Package_Interoperable_Format_Technical_Specification_v2.3.1/pages"
SAIP_PDF="$LIBRARY/../Profile interoperability technical specification_V3.4.1.pdf"
SAIP_PDF_OLD="$LIBRARY/../eUICC_Profile_Package_Interoperable_Format_Technical_Specification_v2.3.1.pdf"
if [ -d "$SAIP_PAGES" ] && [ -d "$SAIP_PAGES_OLD" ]; then
  # The two module files and the list of template identifiers against the documents' pages, and
  # the status table of clause 8.11 against the cells the library's text has for each row.
  python3 tools/saip_gen.py module "$SAIP_PAGES" "$SAIP_PAGES_OLD"
  python3 tests/saip_status_table.py "$SAIP_PAGES" core/include/urdos/package.h
  # No row of a template's table lost on the way from the page: the rows against the library's
  # text of the same pages, which comes from another conversion of the document.
  python3 tools/saip_annex_a.py census tools/data/saip_templates.tsv "$SAIP_PAGES"
  python3 tools/saip_annex_a.py census tools/data/saip_templates_2.3.1.tsv "$SAIP_PAGES_OLD"
else
  echo "skipped: the specification library is not at $LIBRARY"
fi
if [ -d "$LIBRARY/ts_131102v19.5/pages" ] && [ -d "$LIBRARY/ts_131103v19/pages" ]; then
  python3 tools/uicc_services.py check "$LIBRARY/ts_131102v19.5/pages" "$LIBRARY/ts_131103v19/pages"
else
  echo "skipped: TS 31.102 v19.5 or TS 31.103 v19 is not in the library at $LIBRARY"
fi
if [ -f "$SAIP_PDF" ] && [ -f "$SAIP_PDF_OLD" ] && command -v pdftocairo >/dev/null; then
  # The templates of Annex A, read again from both versions of the document by their table rules.
  python3 tools/saip_annex_a.py check 3.4.1 "$SAIP_PDF" tools/data/saip_templates.tsv
  python3 tools/saip_annex_a.py check 2.3.1 "$SAIP_PDF_OLD" tools/data/saip_templates_2.3.1.tsv
else
  echo "skipped: the documents of the format are not beside the library"
fi
# Real packages through the card's reader and installation, whole and in pieces, against a
# reading of the test's own (and pySim's, where this Python has it).
PACKAGES=$(find "$LIBRARY/_assets/TS.48-v7.1/eSIM_GTP_SAIP2.3" "${URDOS_PACKAGE_SAMPLES:-/nonexistent/URDOS_PACKAGE_SAMPLES}" -maxdepth 1 \( -name '*.rename2der' -o -name 'TS48v*.der' \) 2>/dev/null | sort | tr '\n' '\t')
if [ -n "$PACKAGES" ]; then
  (IFS=$(printf '\t'); python3 tests/test_packages.py build/host/urdos-pkgdump $PACKAGES)
  # And installed by the card itself: the image has to be the one the workstation path makes.
  PYSIM_PYTHON=${URDOS_PYSIM_PYTHON:-$(command -v python3)}
  if [ -x "$PYSIM_PYTHON" ] && "$PYSIM_PYTHON" -c "import pySim.esim.saip" 2>/dev/null; then
    mkdir -p build/image
    (IFS=$(printf '\t'); "$PYSIM_PYTHON" tests/test_package_install.py build/host/urdos-mkimage build/host/urdos-pkgstore tools/upp2prov.py build/image/package-install $PACKAGES) | tail -1
    # The card's template tables, read from the documents, against the ones pySim has typed in: every
    # difference has to be one that was looked at on the page.
    "$PYSIM_PYTHON" tests/test_templates_pysim.py
    # The TCA checker's model of generic file management against clause 8.3.5's own example.
    "$PYSIM_PYTHON" tools/tca_check.py --self-test
    # TS 33.501 v19.7 C.4's data sets and the test specification's SUCI keys (page 228), decrypted apart from the card.
    "$PYSIM_PYTHON" tools/tca_suci.py --self-test
    # The SCP80 handler's secured packets against the packet YggdraSIM's OTA shell made and tests/ota_reference.py.
    "$PYSIM_PYTHON" tools/tca_scp80.py --self-test
    # TCA packages built from the test suite, through both routes: the same image (needs the YggdraSIM checkout's
    # value-notation parser; it says when it is skipped).
    "$PYSIM_PYTHON" tests/test_tca_routes.py build/host/urdos-mkimage tools/upp2prov.py build/image/tca-routes || [ $? -eq 77 ]
    # Every TCA test case that applies now, step by step on the card offline, each count held to its record
    # (tests/conformance/tca_v3.4_verdicts.tsv, which carries the RSP verdicts as well).
    "$PYSIM_PYTHON" tests/test_tca_cases.py build/image/tca-cases || [ $? -eq 77 ]
  else
    echo "skipped: the installation against the workstation path needs pySim"
  fi
else
  echo "skipped: no profile package files on this machine"
fi

step "conformance tables (TS 102 230-2 v17.5 clause 6, TS 31.122 v18.6 Table B.1, TCA test specification v3.4 Table 2, TS 103 481 v16.6 Table 4.2 a))"
# Every test procedure of each document has a row: the test that transcribes it, or why there is none.
python3 tools/conformance.py tests/conformance/ts_102230-2.tsv tests
python3 tools/conformance.py tests/conformance/ts_31122.tsv tests
python3 tools/conformance.py tests/conformance/tca_v3.4.tsv tests
# Each test case's verdict, from the tables and the card's options, the options held to the build's switches.
python3 tests/test_tca_table.py
# The record is not written while a run that applies has no count line.
python3 tests/test_tca_cases.py --self-test
# SGP.33-1 v1.2 Table 5: the card's options and each row's verdict.
python3 tests/test_sgp33_table.py
python3 tools/conformance.py tests/conformance/sgp33_v1.2.tsv tests
# The labels' own checks on plants (row A110); the toolkit and API conformance specifications' tables (row A111): each
# sequence's verdict from the readings and the findings, tests/test_conf_cat.c playing them in the unit suite.
python3 tools/conformance.py --self-test
python3 tools/cat_conformance.py self-test
python3 tests/test_cat_table.py
python3 tools/conformance.py tests/conformance/ts102384_v17.tsv tests
python3 tools/conformance.py tests/conformance/ts31124_v18.7.tsv tests
python3 tests/test_api_table.py
python3 tools/conformance.py tests/conformance/ts102268_v7.3.tsv tests
python3 tools/conformance.py tests/conformance/ts31213_v19.tsv tests
if [ -d "$LIBRARY/ts_102384v17/pages" ] && [ -d "$LIBRARY/ts_131124v18.7/pages" ] && [ -d "$LIBRARY/ts_102268v7.3/pages" ] && [ -d "$LIBRARY/ts_131213v19/pages" ]; then
  python3 tools/cat_conformance.py check ts102384 "$LIBRARY/ts_102384v17/pages"
  python3 tools/cat_conformance.py check ts31124 "$LIBRARY/ts_131124v18.7/pages"
  python3 tools/api_conformance.py check ts102268 "$LIBRARY/ts_102268v7.3/pages"
  python3 tools/api_conformance.py check ts31213 "$LIBRARY/ts_131213v19/pages"
else
  echo "skipped: TS 102 384 v17, TS 31.124 v18.7, TS 102 268 v7.3 or TS 31.213 v19 is not in the library"
fi
# The tables of the format's test specification, and the element lists of its cases, read again from the library.
TCA_PAGES="$LIBRARY/Profile_interoperability_test_specification_V3.4/pages"
TCA_ELEMENTS="$LIBRARY/_assets/Profile_interoperability_test_specification_V3.4/ProfileElements_v3.4/ProfileElements_v3.4"
if [ -d "$TCA_PAGES" ] && [ -d "$TCA_ELEMENTS" ]; then
  python3 tools/tca_test_spec.py check "$TCA_PAGES" "$TCA_ELEMENTS"
  # Every test procedure of clause 8.2, step by step, and every step of the cases that apply given to a family.
  python3 tools/tca_procedures.py check "$TCA_PAGES"
  python3 tools/tca_steps.py check v3
  python3 tools/tca_steps.py check v2
else
  echo "skipped: the format's test specification is not in the library"
fi
# SGP.33-1 v1.2 Tables 4 to 6 read again from the document's text layer (the library's pages lose 23 of Table 5's
# cases; the transcription is from the rendered pages). 77: no pdftotext or no document.
python3 tools/sgp33_spec.py check "$LIBRARY/../SGP.33-1-v1.2.pdf" "$LIBRARY/../SGP.23-v1.14.pdf" || [ $? -eq 77 ]
# The record of the SGP.33-1 sequences (tests/conformance/sgp33_v1.2_sequences.tsv) held to the sequence lists of the
# document's case sections: every sequence a performed row's scope takes recorded, no other, the VOID and FFS ones NOT
# APPLICABLE. 77: the library lacks the document.
python3 tests/test_sgp33_sequences.py
python3 tools/sgp33_sequences.py check "$LIBRARY/SGP.33-1-v1.2/SGP.33-1-v1.2.md" || [ $? -eq 77 ]
# TS 103 481 v16.6 (Remote APDU and Remote File Management): each case's applicability from Tables 4.2 a) and b) and the
# card's answers to Table 4.1, the answers held to their tests and to the TCA table; the tables read again from the library.
python3 tests/test_ts103481_table.py
TS103481_PAGES="$LIBRARY/ts_103481v16.6/pages"
if [ -d "$TS103481_PAGES" ]; then
  python3 tools/ts103481_spec.py check "$TS103481_PAGES"
else
  echo "skipped: TS 103 481 v16.6 is not in the library"
fi
# The tables of the card application toolkit: the test's C rows are what the files give, and with the
# library the files are what the pages of TS 102 223 v18.3, TS 31.111 v19.4 and TS 101 220 v19 give.
python3 tools/cat_tables.py check-inc
if [ -d "$LIBRARY/ts_102223v18.3/pages" ] && [ -d "$LIBRARY/ts_101220v19/pages" ] && [ -d "$LIBRARY/ts_131111v19.4/pages" ]; then
  python3 tools/cat_tables.py check "$LIBRARY"
else
  echo "skipped: TS 102 223 v18.3, TS 31.111 v19.4 or TS 101 220 v19 is not in the library"
fi
# The code tables of the secured packets: the test's C rows are what the files give, and with the library the files are
# what TS 102 225 v19 Table 5, TS 31.115 v19 clause 7 and TS 102 226 v19 clause 8.2.1.3.2.4.1 give.
python3 tools/ota_tables.py check-inc
if [ -d "$LIBRARY/ts_102225v19/pages" ] && [ -d "$LIBRARY/ts_131115v19/pages" ] && [ -d "$LIBRARY/ts_102226v19/pages" ]; then
  python3 tools/ota_tables.py check "$LIBRARY"
else
  echo "skipped: TS 102 225 v19, TS 31.115 v19 or TS 102 226 v19 is not in the library"
fi
# The files of a USIM, as the tables of TS 31.102 v19.5 clause 4 give them, read again from the library.
if [ -d "$LIBRARY/ts_131102v19.5/pages" ] && [ -d "$LIBRARY/ts_131103v19/pages" ]; then
  python3 tools/ts31102_files.py check "$LIBRARY/ts_131102v19.5/pages" "$LIBRARY/ts_131103v19/pages"
  python3 tools/ts31102_files.py self-test "$LIBRARY/ts_131102v19.5/pages" "$LIBRARY/ts_131103v19/pages"
else
  echo "skipped: TS 31.102 v19.5 and TS 31.103 v19 are not in the library"
fi

step "sanitizers (address, undefined behaviour)"
[ -d build/asan ] || meson setup build/asan -Dapplet_runtime=$GATE_RT -Db_sanitize=address,undefined -Db_lundef=false >/dev/null
meson configure build/asan -Dapplet_runtime=$GATE_RT -Dmasking=true -Dbench_power=false >/dev/null
build asan
run_tests asan

step "bring-up replay on the TS.48 image"
# The recorded bring-up of a terminal (tests/replay/bringup.skel) against the card on an image of
# the GSMA test profile. The profile comes from the specification library and is read with pySim;
# without them this step is skipped and says so.
PYSIM_PYTHON=${URDOS_PYSIM_PYTHON:-$(command -v python3)}
PACKAGE="$LIBRARY/_assets/TS.48-v7.1/eSIM_GTP_SAIP2.3/TS48 V7.0 eSIM_GTP_SAIP2.3_NoBERTLV_NoRAMRFM.rename2der"
TS48_IMAGE=0
if [ -f "$PACKAGE" ] && [ -x "$PYSIM_PYTHON" ] && "$PYSIM_PYTHON" -c "import pySim.esim.saip" 2>/dev/null; then
  TS48_IMAGE=1
  mkdir -p build/image
  # Without the files of GBA and MBMS this card lacks: its optional ISIM is mandated and would be aborted.
  python3 tests/saip_edit.py "$PACKAGE" build/image/ts48-edited.der --without-os-files >/dev/null
  PACKAGE=build/image/ts48-edited.der
  "$PYSIM_PYTHON" tools/upp2prov.py "$PACKAGE" build/image/ts48.prov 2>build/image/upp2prov.log || { cat build/image/upp2prov.log; exit 1; }
  build/host/urdos-mkimage build/image/ts48.prov build/image/ts48.img
  python3 tests/replay/replay.py build/host/urdos-host build/image/ts48.img tests/replay/bringup.skel tests/replay/exceptions.tsv \
    build/image/ts48.prov tests/replay/expected.tsv >build/image/replay.log 2>&1 || { cat build/image/replay.log; echo "REPLAY FAILED"; exit 1; }
  grep -E '^(total|replay:|note:|[0-9]+ (rows|files))' build/image/replay.log
  # The concealed identity of the profile's USIM, held against what the profile's own files say it has to be.
  python3 tests/test_profile_identity.py build/host/urdos-host build/image/ts48.img build/image/ts48.prov
  # The same with the SUPI a NAI (service 130), which the profile of TS.48 does not have: a network
  # specific identifier, which reads the Routing Indicator and the schemes, and a Global Cable Identifier, which does not.
  python3 tests/nai_profile.py build/image/ts48.prov build/image/ts48-nsi.prov 80 user17@example.com
  python3 tests/nai_profile.py build/image/ts48.prov build/image/ts48-gci.prov 82 00-00-5E-00-53-00@operator.com
  for form in nsi gci; do
    build/host/urdos-mkimage build/image/ts48-$form.prov build/image/ts48-$form.img
    python3 tests/test_profile_identity.py build/host/urdos-host build/image/ts48-$form.img build/image/ts48-$form.prov
  done
  # TS 31.122 v18.6, the procedures that need a whole profile: clause 7.1 against the tables of TS 31.102
  # v19.5 clause 4 on the GSMA test profile, with and without BER-TLV files, and with its SUPI a NAI for
  # procedure 4; every difference of the profile from the tables is a row of the differences file.
  BERTLV="$LIBRARY/_assets/TS.48-v7.1/eSIM_GTP_SAIP2.3/TS48 V7.0 eSIM_GTP_SAIP2.3_BERTLV_SUCI_NoRAMRFM.rename2der"
  python3 tests/saip_edit.py "$BERTLV" build/image/ts48-bertlv-edited.der --without-os-files >/dev/null
  BERTLV=build/image/ts48-bertlv-edited.der
  "$PYSIM_PYTHON" tools/upp2prov.py "$BERTLV" build/image/ts48-bertlv.prov 2>build/image/upp2prov-bertlv.log || { cat build/image/upp2prov-bertlv.log; exit 1; }
  build/host/urdos-mkimage build/image/ts48-bertlv.prov build/image/ts48-bertlv.img
  python3 tests/test_conf_31122.py build/host/urdos-host tools/data/ts31102_files.tsv tests/conformance/ts31122_profile_differences.tsv \
    build/image/ts48.img build/image/ts48.prov build/image/ts48-bertlv.img build/image/ts48-bertlv.prov \
    --nai build/image/ts48-nsi.img build/image/ts48-nsi.prov
  # Both again with the card on the other end of the link (docs/usb-link.md): a second urdos-host plays
  # the board on a pseudo terminal, a fresh one for each, as a fresh process has the image for each above.
  for what in replay identity; do
    build/host/urdos-host --image build/image/ts48.img --serve-link build/image/board >build/image/board.log 2>&1 &
    board=$!
    tries=0
    while [ ! -e build/image/board ] && [ $tries -lt 50 ]; do sleep 0.1; tries=$((tries + 1)); done
    if [ "$what" = replay ]; then
      python3 tests/replay/replay.py build/host/urdos-host link:build/image/board tests/replay/bringup.skel tests/replay/exceptions.tsv \
        build/image/ts48.prov tests/replay/expected.tsv >build/image/replay-link.log 2>&1 || { cat build/image/replay-link.log; kill $board 2>/dev/null; echo "REPLAY THROUGH THE LINK FAILED"; exit 1; }
      echo "through the link: $(grep -E '^replay:' build/image/replay-link.log)"
    else
      python3 tests/test_profile_identity.py build/host/urdos-host link:build/image/board build/image/ts48.prov >build/image/identity-link.log 2>&1 || { cat build/image/identity-link.log; kill $board 2>/dev/null; echo "IDENTITY THROUGH THE LINK FAILED"; exit 1; }
      echo "through the link: $(cat build/image/identity-link.log)"
    fi
    kill $board 2>/dev/null || true
    wait $board || true
  done
  # The same package with its AKA element rewritten to Milenage and to Tuak: through the tool, the image builder and the card.
  "$PYSIM_PYTHON" tests/test_upp_aka.py "$PACKAGE" build/host/urdos-mkimage build/host/urdos-host build/image/upp-aka \
    >build/image/upp-aka.log 2>&1 || { cat build/image/upp-aka.log; echo "PROFILE PACKAGE TO CARD FAILED"; exit 1; }
  tail -n 1 build/image/upp-aka.log
  # The package's PIN attributes, a DF link and PINs shared, by both routes.
  "$PYSIM_PYTHON" tests/test_upp_pins.py "$PACKAGE" build/host/urdos-mkimage build/host/urdos-host build/image/upp-pins \
    >build/image/upp-pins.log 2>&1 || { cat build/image/upp-pins.log; echo "PIN ATTRIBUTES AND DF LINKS OF A PACKAGE FAILED"; exit 1; }
  tail -n 1 build/image/upp-pins.log
  # A package with a security domain and RFM, rewritten in 35 ways: the card and the workstation path take or refuse each alike.
  WITH_RFM="$LIBRARY/_assets/TS.48-v7.1/eSIM_GTP_SAIP2.3/TS48 V7.0 eSIM_GTP_SAIP2.3_NoBERTLV.rename2der"
  "$PYSIM_PYTHON" tests/test_upp_sd.py "$WITH_RFM" build/host/urdos-mkimage build/image/upp-sd \
    >build/image/upp-sd.log 2>&1 || { cat build/image/upp-sd.log; echo "SECURITY DOMAINS THROUGH BOTH ROUTES FAILED"; exit 1; }
  tail -n 1 build/image/upp-sd.log
  # The package's access rule applications (PE-Application) through the workstation path.
  "$PYSIM_PYTHON" tests/test_upp_ara.py build/host/urdos-mkimage build/host/urdos-host build/image/upp-ara \
    >build/image/upp-ara.log 2>&1 || { cat build/image/upp-ara.log; echo "ACCESS RULE APPLICATIONS OF A PACKAGE FAILED"; exit 1; }
  tail -n 1 build/image/upp-ara.log
  # SCP03 sessions with the profile's security domains on the card, pySim as the host.
  "$PYSIM_PYTHON" tests/test_domain_scp03.py build/host/urdos-mkimage build/host/urdos-host build/image/domain-scp03 \
    >build/image/domain-scp03.log 2>&1 || { cat build/image/domain-scp03.log; echo "SCP03 WITH THE SECURITY DOMAINS FAILED"; exit 1; }
  tail -n 1 build/image/domain-scp03.log
  # SCP11a, b and c with the MNO-SD and an SSD, Python's cryptography and pySim as the OCE.
  "$PYSIM_PYTHON" tests/test_scp11.py build/host/urdos-mkimage build/host/urdos-host build/image/scp11 \
    >build/image/scp11.log 2>&1 || { cat build/image/scp11.log; echo "SCP11 WITH THE SECURITY DOMAINS FAILED"; exit 1; }
  tail -n 1 build/image/scp11.log
  # Its copy installed by the card, and secured packets to its RFM instances: the OTA shell's two envelopes, counters, keys, MSL.
  "$PYSIM_PYTHON" tests/test_upp_rfm.py "$WITH_RFM" build/host/urdos-mkimage build/host/urdos-host build/image/upp-rfm \
    >build/image/upp-rfm.log 2>&1 || { cat build/image/upp-rfm.log; echo "SECURED PACKETS TO THE RFM INSTANCES FAILED"; exit 1; }
  tail -n 1 build/image/upp-rfm.log
  # The same card on the store, in a flash file of each geometry: the same totals. The last is
  # the whole store of the Pico 2: 383 sectors of 4096 (ports/pico2/board.h PICO2_STORE_SIZE).
  for geometry in 256:256:1024 256:4096:64 256:4096:383; do
    flash="build/image/ts48-${geometry##*:}.flash"
    build/host/urdos-mkimage --flash "$geometry" build/image/ts48.prov "$flash" 2>build/image/mkflash.log || { cat build/image/mkflash.log; exit 1; }
    python3 tests/replay/replay.py build/host/urdos-host "$flash" tests/replay/bringup.skel tests/replay/exceptions.tsv \
      build/image/ts48.prov tests/replay/expected.tsv >build/image/replay-flash.log 2>&1 || { cat build/image/replay-flash.log; echo "REPLAY ON THE STORE FAILED ($geometry)"; exit 1; }
    echo "on the store, flash $geometry: $(grep -E '^replay:' build/image/replay-flash.log)"
    echo "  $(grep -E '^urdos-host: flash:' build/image/replay-flash.log | sed 's/^urdos-host: //')"
    python3 tests/test_profile_identity.py build/host/urdos-host "$flash" build/image/ts48.prov >build/image/identity-flash.log 2>&1 || { cat build/image/identity-flash.log; echo "IDENTITY ON THE STORE FAILED ($geometry)"; exit 1; }
  done
  # UX-95: two profiles made from TS.48 with identifiers of their own, one enabled on each eSIM Port of
  # urdos-host --mep, AUTHENTICATE on each with its profile's key (77: a build without the option mep).
  rm -rf build/image/mep-two
  python3 tests/test_mep_two_profiles.py build/host/urdos-mkimage build/host/urdos-host build/image/mep-two build/image/ts48.prov \
    >build/image/mep-two.log 2>&1 || [ $? -eq 77 ] || { cat build/image/mep-two.log; echo "TWO ENABLED PROFILES FAILED"; exit 1; }
  tail -n 1 build/image/mep-two.log
else
  echo "skipped: the TS.48 package or a Python with pySim is not on this machine"
fi

step "the eUICC: the vector files against their scripts, the ISD-R on an image with an identity, the citations"
# The vector files of the codecs, the BSP and the RSP certificates are made again from the standards' modules and
# compared (tools/vectors/check.py); the workstation card on a flash image with the test identity is asked what a
# terminal asks an eUICC first (tests/test_euicc_image.py), and a recorded download is replayed (tests/test_download_replay.py). Both say so when what they need is not on the machine.
if [ -x "$PYSIM_PYTHON" ]; then
  "$PYSIM_PYTHON" tools/vectors/check.py build/vectors-check || { echo "A VECTOR FILE IS NOT WHAT ITS SCRIPT WRITES"; exit 1; }
  "$PYSIM_PYTHON" tests/test_euicc_image.py build/host/urdos-mkimage build/host/urdos-host build/euicc-image \
    || { echo "THE EUICC ON AN IMAGE FAILED"; exit 1; }
  # The SGP.33-1 v1.2 test cases, every sequence held to its recorded outcome (the cases of test_sgp33_cases.py,
  # _auth.py, _isdr.py and _download.py, tests/conformance/sgp33_v1.2_sequences.tsv; 77 without the certificates). A
  # sequence that changes its outcome in either direction fails the gate until the record is written again and read.
  rm -rf build/sgp33-record
  "$PYSIM_PYTHON" tests/test_sgp33_record.py build/host/urdos-mkimage build/host/urdos-host build/sgp33-record || [ $? -eq 77 ]
  # The one-time key's draws; a Test Profile's keys (SGP.22 v2.7 clauses 5.5.5 and 2.4.5.3); PPR1 with
  # an Operational Profile installed and the RAT the image tool takes (clauses 2.9.3.1 and 5.7.8).
  "$PYSIM_PYTHON" tests/test_rsp_ot_draws.py build/host/urdos-mkimage build/host/urdos-host build/rsp-ot-draws || [ $? -eq 77 ]
  rm -rf build/rsp-test-profile build/rsp-policy
  "$PYSIM_PYTHON" tests/test_rsp_test_profile.py build/host/urdos-mkimage build/host/urdos-host build/rsp-test-profile || [ $? -eq 77 ]
  "$PYSIM_PYTHON" tests/test_rsp_policy.py build/host/urdos-mkimage build/host/urdos-host build/rsp-policy || [ $? -eq 77 ]
  # A profile's DES keys taken as triple DES, and a single DES
  # key refused with nothing left, by RSP and by the image tool.
  rm -rf build/rsp-des
  "$PYSIM_PYTHON" tests/test_rsp_triple_des.py build/host/urdos-mkimage build/host/urdos-host build/rsp-des \
    "$LIBRARY/_assets/TS.48-v7.1/eSIM_GTP_SAIP2.3/TS48 V7.0 eSIM_GTP_SAIP2.3_NoBERTLV.rename2der" || [ $? -eq 77 ]
  # Copies of TS.48 downloaded onto the Pico 2's store until the card
  # refuses one; at least 8, the count and what ended it printed.
  rm -rf build/store-fill
  # Its count is kept in build/store-fill.log for tools/gen_docs.py's page of the board's figures.
  "$PYSIM_PYTHON" tests/test_store_fill.py build/host/urdos-mkimage build/host/urdos-host build/store-fill \
    "$LIBRARY/_assets/TS.48-v7.1/eSIM_GTP_SAIP2.3/TS48 V7.0 eSIM_GTP_SAIP2.3_NoBERTLV_NoRAMRFM.rename2der" \
    >build/store-fill.log 2>&1 || [ $? -eq 77 ] || { cat build/store-fill.log; echo "THE STORE'S FILL FAILED"; exit 1; }
  cat build/store-fill.log
  # The ISD-A: selection, SCP03 at every level, its registry and data, PUT KEY, the rows it refuses, isolation
  # from the profile both ways, two sessions at once, its key sets through a reset and an eUICCMemoryReset.
  rm -rf build/isd-a
  "$PYSIM_PYTHON" tests/test_isd_a.py build/host/urdos-mkimage build/host/urdos-host build/isd-a \
    || [ $? -eq 77 ] || { echo "THE ISD-A FAILED"; exit 1; }
  # The RAT a card is made with: Annex G.1.4's without a file, none with an empty one, a given one kept.
  rm -rf build/rat-default
  "$PYSIM_PYTHON" tests/test_rat_default.py build/host/urdos-mkimage build/host/urdos-host build/rat-default \
    || [ $? -eq 77 ] || { echo "THE RAT A CARD IS MADE WITH IS NOT AS DECIDED"; exit 1; }
  # A response longer than the ISD-R's buffer, piece by piece through GET RESPONSE, and the rest dropped.
  rm -rf build/rsp-long-answer
  "$PYSIM_PYTHON" tests/test_rsp_long_answer.py build/host/urdos-mkimage build/host/urdos-host build/rsp-long-answer || [ $? -eq 77 ]
  # G7 (SGP.32 v1.3) through urdos-host: the eIM configuration, the PSMOs and the IPA's functions, LoadEuiccPackage's
  # checks, and a whole package end to end (AddInitialEim, a package signed outside, the signed result, the counter,
  # the kept result retrieved, a replay refused, ProfileRollback), a list item that is no whole value.
  for g7 in eim_config_host psmo_host sgp33_eim_package eim_end_to_end eim_damaged_item; do
    rm -rf "build/$g7"
    "$PYSIM_PYTHON" "tests/test_$g7.py" build/host/urdos-mkimage build/host/urdos-host "build/$g7" || [ $? -eq 77 ] || { echo "eIM TEST $g7 FAILED"; exit 1; }
  done
  # The negative suite: wrong eUICC Packages, and the behaviours other eUICCs were
  # measured with, each held not to happen; and no domain of a profile reaching the
  # ISD-R's ES10 functions. And the EUM's SAS accreditation number in EUICCInfo2.
  for g in negative_packages negative_card domain_isolation sas_number; do
    rm -rf "build/$g"
    "$PYSIM_PYTHON" "tests/test_$g.py" build/host/urdos-mkimage build/host/urdos-host "build/$g" || [ $? -eq 77 ] || { echo "NEGATIVE SUITE TEST $g FAILED"; exit 1; }
  done
  # A profile download from YggdraSIM's local SM-DP+, recorded on the virtual reader, replayed
  # octet for octet. The recording's card had no IPAe (its ISD-R's 'E1' and EUICCInfo2 say
  # so), so the replay's card is the build without it, -Dipae=false, since the IPAe is in the
  # default build, and with EUICCInfo2's declarations as the recording's card made them, since
  # the default build declares the rest: build/recorded, until the download is recorded again.
  [ -d build/noipae ] || meson setup build/noipae -Dapplet_runtime=$GATE_RT -Dipae=false >/dev/null
  meson configure build/noipae -Dapplet_runtime=$GATE_RT -Dmasking=true -Dbench_power=false >/dev/null
  build noipae
  [ -d build/recorded ] || meson setup build/recorded -Dapplet_runtime=$GATE_RT -Dipae=false -Deuiccinfo2_uicc_capability_bits=false \
    -Deuiccinfo2_more_claims=false >/dev/null
  meson configure build/recorded -Dapplet_runtime=$GATE_RT -Dmasking=true -Dc_args=-DURDOS_FIRMWARE_VERSION=0u,0u,1u >/dev/null
  build recorded
  "$PYSIM_PYTHON" tests/test_download_replay.py build/host/urdos-mkimage build/recorded/urdos-host build/download-replay \
    || { echo "THE DOWNLOAD REPLAY FAILED"; exit 1; }
  # The IPAe in an image (in the default build): the default card sets ipaeSupported, answers
  # IpaeActivationRequest ok and owns the toolkit session after TERMINAL PROFILE when the terminal declares no
  # IPAd; held against a build without it, -Dipae=false (tests/test_ipae_image.py, SGP.32 v1.3 clause 3.8.4).
  rm -rf build/image/ipae-image
  "$PYSIM_PYTHON" tests/test_ipae_image.py build/host/urdos-mkimage build/host/urdos-host build/noipae/urdos-host build/image/ipae-image \
    || [ $? -eq 77 ] || { echo "THE IPAE IN AN IMAGE FAILED"; exit 1; }
  # The UrdOS alternatives of the eUICC Package, the module asn1/urdos-sgp32-extensions.asn
  # by asn1tools, the card's answers through LoadEuiccPackage on the default build and on
  # the build without the IPAe, held to tests/data/urdos_ext_vectors.json.
  rm -rf build/image/urdos-ext
  "$PYSIM_PYTHON" tests/test_urdos_ext.py build/host/urdos-mkimage build/host/urdos-host build/image/urdos-ext build/noipae/urdos-host \
    || [ $? -eq 77 ] || { echo "THE URDOS EXTENSIONS FAILED"; exit 1; }
  # The indirect profile download end to end through the IPAe of the default build, 34 cases.
  rm -rf build/image/ipae-download
  "$PYSIM_PYTHON" tests/test_ipae_download.py build/host/urdos-mkimage build/host/urdos-host build/image/ipae-download \
    || [ $? -eq 77 ] || { echo "THE INDIRECT DOWNLOAD THROUGH THE IPAE FAILED"; exit 1; }
  # The IPAe's rows A361, A364, A365 and A377 end to end: the eIM at an eimIdTypeFqdn eimId, the TLS retry
  # without server_name (SGP.32 v1.3 clause 2.6.5), notifyStateChange with deviceChange and rPLMN, the
  # longer COMPREHENSION-TLV objects, the immediate enabling and the IPA and eUICC data items, 14 cases.
  rm -rf build/image/ipae-w20
  "$PYSIM_PYTHON" tests/test_ipae_w20.py build/host/urdos-mkimage build/host/urdos-host build/image/ipae-w20 \
    || [ $? -eq 77 ] || { echo "THE IPAE'S WAVE 20 ROWS FAILED"; exit 1; }
  # A404 ipaInjectCoaps: eIM Package Injection over CoAP with DTLS end to end, the IPAe the
  # DTLS client and the CoAP server of the eIM's ESipa.TransferEimPackage calls, ten cases: the
  # Notifications with the results (five cases) and the DTLS session resumed (nine), 24 cases.
  rm -rf build/image/ipae-coap-inject
  "$PYSIM_PYTHON" tests/test_ipae_coap_inject.py build/host/urdos-mkimage build/host/urdos-host build/image/ipae-coap-inject \
    || [ $? -eq 77 ] || { echo "THE CoAP INJECTION THROUGH THE IPAE FAILED"; exit 1; }
  # The IPAe's retrieval over CoAP with DTLS, the eIM Package Injection over
  # HTTPS and the direct download, end to end; the two last answer the OS's own
  # SET UP EVENT LIST after TERMINAL PROFILE as tests/test_ipae_download.py does.
  rm -rf build/image/ipae-coaps
  "$PYSIM_PYTHON" tests/test_ipae_coaps.py build/host/urdos-mkimage build/host/urdos-host build/image/ipae-coaps \
    || [ $? -eq 77 ] || { echo "THE RETRIEVAL OVER CoAP THROUGH THE IPAE FAILED"; exit 1; }
  rm -rf build/image/ipae-inject
  "$PYSIM_PYTHON" tests/test_ipae_inject.py build/host/urdos-mkimage build/host/urdos-host build/image/ipae-inject \
    || [ $? -eq 77 ] || { echo "THE HTTPS INJECTION THROUGH THE IPAE FAILED"; exit 1; }
  rm -rf build/image/ipae-direct
  "$PYSIM_PYTHON" tests/test_ipae_direct.py build/host/urdos-mkimage build/host/urdos-host build/image/ipae-direct \
    || [ $? -eq 77 ] || { echo "THE DIRECT DOWNLOAD THROUGH THE IPAE FAILED"; exit 1; }
  # One RSP session at a time, the terminal's (an LPAd's, an IPAd's) against the IPAe's own: whole
  # downloads of each beside the other, the one that began second held until the first has ended.
  rm -rf build/image/rsp-one-session
  "$PYSIM_PYTHON" tests/test_rsp_one_session.py build/host/urdos-mkimage build/host/urdos-host build/image/rsp-one-session \
    || [ $? -eq 77 ] || { echo "ONE RSP SESSION AT A TIME FAILED"; exit 1; }
else
  echo "skipped: no Python with pySim and cryptography at $PYSIM_PYTHON"
fi
# Every clause a source cites is one the library has (tools/citations.sh; the checker is the YggdraSIM checkout's,
# which is read and not written).
if [ -f "${YGGDRASIM_CHECKOUT:-/nonexistent}/${URDOS_CITATION_CHECKER:-nonexistent}" ]; then
  PYTHONDONTWRITEBYTECODE=1 sh tools/citations.sh >build/citations.log 2>&1 || { grep -B1 '^!' build/citations.log; grep -A3 'THE CITATION CHECKER' build/citations.log; echo "A CITATION DOES NOT RESOLVE, OR THE CHECKER DID NOT RUN"; exit 1; }
  echo "citations: $(grep -c 'citations,' build/citations.log) files with citations, none unresolved"
else
  echo "skipped: the citation checker is not on this machine"
fi

step "the BIP echo: a polling terminal's recorded echo against the echo variant"
# urdos-host with the test application of ports/host/echo.c (meson option bip_echo), held answer by answer
# to the exchange a polling terminal had with it (tests/replay/echo_poll.trace), on the image the step above
# made. The echo has its own list of toolkit applications, so its variant is built without the IPAe.
[ -d build/echo ] || meson setup build/echo -Dapplet_runtime=$GATE_RT -Dbip_echo=true -Dipae=false >/dev/null
meson configure build/echo -Dapplet_runtime=$GATE_RT -Dmasking=true -Dbench_power=false >/dev/null
build echo
# The switch decides: the default urdos-host has no symbol of the echo, the echo variant has them.
if nm build/host/urdos-host | grep urdos_echo >/dev/null; then
  echo "THE DEFAULT urdos-host HAS THE ECHO TEST APPLICATION IN IT"
  exit 1
fi
if ! nm build/echo/urdos-host | grep urdos_echo >/dev/null; then
  echo "THE ECHO VARIANT OF urdos-host HAS NO ECHO"
  exit 1
fi
echo "the echo is in the variant built with bip_echo and in no other urdos-host"
bench_off build/echo/urdos-host build/asan/urdos-host build/noipae/urdos-host
# The default urdos-host lists the USAT Interpreter after the IPAe and before SCP81, and its receiver
# (ports/host/main.c host_applications, host_range_receivers). Not personalised, the interpreter changes no answer of
# the TS.48 image, so no replay sees it missing, and its symbols are linked without the list as well: the two lists
# are read out of the executable (each pointer a relative relocation whose addend is the address of what it names).
python3 - build/host/urdos-host <<'LISTS' || { echo "THE DEFAULT urdos-host DOES NOT LIST THE USAT INTERPRETER AS DECISION 189 (4a) SAYS"; exit 1; }
import subprocess, sys
exe = sys.argv[1]
syms = {}
names = {}
for line in subprocess.run(["nm", "-S", exe], capture_output=True, text=True, check=True).stdout.splitlines():
    f = line.split()
    if len(f) == 4:
        syms[f[3]] = (int(f[0], 16), int(f[1], 16))
        names[int(f[0], 16)] = f[3]
relocs = {}
for line in subprocess.run(["readelf", "-rW", exe], capture_output=True, text=True, check=True).stdout.splitlines():
    f = line.split()
    if len(f) == 4 and f[2] == "R_X86_64_RELATIVE":
        relocs[int(f[0], 16)] = int(f[3], 16)
def members(array):
    at, size = syms.get(array, (0, 0))
    return [names.get(relocs[a], "?") for a in range(at, at + size, 8) if a in relocs]
apps = members("host_applications")
ranges = members("host_range_receivers")
print("urdos-host: applications " + ", ".join(apps) + "; range receivers " + ", ".join(ranges))
want = ["urdos_ipae_application", "urdos_ui_application", "urdos_scp81_application"]
sys.exit(0 if any(apps[i:i + 3] == want for i in range(len(apps))) and ranges == ["urdos_ui_receiver"] else 1)
LISTS
if [ "$TS48_IMAGE" = 1 ]; then
  # A card that stops answering would leave the replay waiting for a line: a time limit ends it.
  timeout 120 python3 tests/replay/echo_replay.py build/echo/urdos-host build/image/ts48.img tests/replay/echo_poll.trace \
    || { echo "ECHO REPLAY FAILED"; exit 1; }
else
  echo "skipped: the replay, no TS.48 image in this run (the step above was skipped)"
fi

step "MCU cross builds against the budget"
[ -d build/m3 ] || meson setup build/m3 --cross-file cross/cortex-m3.ini >/dev/null
meson configure build/m3 -Dmasking=true -Dbench_power=false >/dev/null
build m3
python3 tools/size_report.py build/m3 sam3s4b
[ -d build/m33 ] || meson setup build/m33 --cross-file cross/cortex-m33.ini >/dev/null
meson configure build/m33 -Dmasking=true -Db_staticpic=false -Dbench_power=false >/dev/null
build m33
python3 tools/size_report.py build/m33 pico2
# A213: the applet runtime's static RAM in the Pico 2's cross build, by the runtime's rt_ram, a report. The
# archive is the static library of the subproject urdos-rt in build/m33, found by meson's introspection.
if [ -f subprojects/urdos-rt/check.sh ]; then
  if ! rt_archive=$(meson introspect build/m33 --targets | python3 -c '
import json, sys
print(" ".join(f for t in json.load(sys.stdin) if t.get("subproject") == "urdos-rt" and t.get("type") == "static library"
               for f in t.get("filename", [])))'); then
    echo "RT RAM (report only): meson could not list the targets of build/m33"
  else
    case "$rt_archive" in
      "") echo "RT RAM (report only): build/m33 has no static library of the subproject urdos-rt" ;;
      *" "*) echo "RT RAM (report only): build/m33 has more than one static library of the subproject urdos-rt: $rt_archive" ;;
      *) rt_status=0
         NM=arm-none-eabi-nm SIZE=arm-none-eabi-size rt_ram "$rt_archive" || rt_status=$?
         [ "$rt_status" -eq 0 ] || echo "RT RAM (report only): status $rt_status, $rt_archive" ;;
    esac
  fi
fi
# The core of the Pico 2's release build, its option pico2_release on (the interface's
# code in RAM, URDOS_RAM_INTERFACE); its firmware is built below against it.
[ -d build/m33-release ] || meson setup build/m33-release --cross-file cross/cortex-m33.ini >/dev/null
meson configure build/m33-release -Dmasking=true -Dpico2_release=true -Db_staticpic=false -Dbench_power=false >/dev/null
build m33-release
python3 tools/size_report.py build/m33-release pico2
NM=arm-none-eabi-nm bench_off build/m3/liburdos-core.a build/m33/liburdos-core.a build/m33-release/liburdos-core.a
# UX-57: the bench's own cross build, for the Pico 2's bench firmware below (never a release).
[ -d build/m33-bench ] || meson setup build/m33-bench --cross-file cross/cortex-m33.ini -Dbench_power=true >/dev/null
meson configure build/m33-bench -Dbench_power=true -Dmasking=true -Db_staticpic=false >/dev/null
build m33-bench
arm-none-eabi-nm build/m33-bench/liburdos-core.a | grep -q " T urdos_bench_apdu$" || { echo "THE BENCH CROSS BUILD HAS NO BENCH"; exit 1; }

step "the Pico 2 firmware, ELFs for their sizes and their stack"
# The recipe. Without the SDK or its tools the step is skipped and says so. Each build is held to a slot's
# payload and to the RAM with 64 KB spare (tools/size_report.py), and its deepest chain to two thirds of its
# stack (tools/stack_depth.py over the .ci files of the core and of the firmware, every call through a
# pointer followed into its targets by tools/data/stack_targets.tsv; a call without a row fails the step).
SDK=${PICO_SDK_PATH:-/nonexistent/PICO_SDK_PATH}
PICO_TOOLS=${URDOS_PICO_TOOLS:-/nonexistent/URDOS_PICO_TOOLS}
# The .ci files of the card's library. With the runtime of subprojects/urdos-rt the library is
# UrdOS's own objects (liburdos-core-base.a.p) and the subproject's, put into liburdos-core.a
# whole, which the Pico 2 firmware links; the stack gate reads all three folders where they are.
# M33: the cross build a firmware links (build/m33, or build/m33-release for the release build).
m33_card_ci() {
  M33_CARD_CI=$M33/liburdos-core.a.p
  for d in $M33/liburdos-core-base.a.p $M33/subprojects/urdos-rt; do
    if [ -d "$d" ]; then M33_CARD_CI="$M33_CARD_CI $d"; fi
  done
}
M33=build/m33
m33_card_ci
# UX-57: a second table of pointer targets for the stack gate (the bench firmware's).
PICO2_ALSO=
# pico2_build <build dir> <what> [CMake options]: configure once, build, refuse any file a board could be written with.
pico2_build() {
  dir=$1; what=$2; shift 2
  m33_card_ci
  # A CMake cache keeps the options it was configured with, not a changed default (build/pico2-osu
  # kept URDOS_IPAE=OFF): the options are stamped, and a folder whose stamp differs is made again. The
  # stack's default is stamped too (URDOS_PICO2_STACK is a cache variable, and 0x8000 became 0x8400).
  stamp="options: $* ipae-default-on $(grep -o 'set(URDOS_PICO2_STACK 0x[0-9A-Fa-f]*' ports/pico2/CMakeLists.txt)"
  if [ -f "build/$dir/build.ninja" ] && [ "$(cat "build/$dir.options" 2>/dev/null)" != "$stamp" ]; then
    rm -rf "build/$dir"
  fi
  if [ ! -f "build/$dir/build.ninja" ]; then
    CFLAGS=--specs=picolibc.specs ASMFLAGS=--specs=picolibc.specs PICO_SDK_PATH="$SDK" "$PICO_TOOLS/cmake" -S ports/pico2 -B "build/$dir" -G Ninja \
      -DCMAKE_MAKE_PROGRAM="$PICO_TOOLS/ninja" -DPICO_BOARD=pico2 -DPICO_PLATFORM=rp2350-arm-s -DPICO_NO_PICOTOOL=1 -DPICO_NO_UF2=1 \
      -DPICO_CLIB=picolibc "$@" >"build/$dir-configure.log" 2>&1 || { cat "build/$dir-configure.log"; echo "PICO 2 $what CONFIGURE FAILED"; exit 1; }
    echo "$stamp" > "build/$dir.options"
  fi
  # The same environment as the configure: a change of CMakeLists.txt makes the build run CMake again, which reads the SDK
  # from PICO_SDK_PATH.
  CFLAGS=--specs=picolibc.specs ASMFLAGS=--specs=picolibc.specs PICO_SDK_PATH="$SDK" "$PICO_TOOLS/cmake" --build "build/$dir" >"build/$dir-build.log" 2>&1 || { cat "build/$dir-build.log"; echo "PICO 2 $what BUILD FAILED"; exit 1; }
  # Nothing a board can be written with may come out of this step: no image of the firmware beside its ELF
  # (CMake's compiler probes and the SDK's boot stage 2 blob are .bin files deeper down), and no picotool anywhere.
  if [ -n "$(find "build/$dir" -maxdepth 1 \( -name '*.uf2' -o -name '*.bin' -o -name '*.hex' \) -print)$(find "build/$dir" -name 'picotool*' -print)" ]; then
    echo "THE PICO 2 $what BUILD MADE A FILE TO FLASH"
    exit 1
  fi
  python3 tools/size_report.py --firmware "build/$dir/urdos_pico2.elf" "build/$dir/urdos_pico2.map" pico2 || { echo "PICO 2 $what OVER BUDGET"; exit 1; }
  python3 tools/stack_depth.py --gate $PICO2_ALSO --elf "build/$dir/urdos_pico2.elf" $M33_CARD_CI $M33/liburdos-crypto.a.p \
    $M33/liburdos-crypto-rsa.a.p $M33/liburdos-crypto-rsa-vendor.a.p "build/$dir/CMakeFiles/urdos_pico2.dir" -- \
    main >"build/$dir-stack.log" 2>&1 \
    || { cat "build/$dir-stack.log"; echo "PICO 2 $what STACK GATE FAILED"; exit 1; }
  grep -E '^(the deepest item|the stack:|.*MSPLIM written by)' "build/$dir-stack.log"
  # The same command once more, without --gate, through the runtime's rt_stack, a report: the lines of
  # the items it added are printed and a status other than 0 is named; the gated run above stays the verdict.
  if [ -f subprojects/urdos-rt/check.sh ]; then
    rt_status=0
    rt_stack python3 tools/stack_depth.py $PICO2_ALSO --elf "build/$dir/urdos_pico2.elf" $M33_CARD_CI $M33/liburdos-crypto.a.p \
      $M33/liburdos-crypto-rsa.a.p $M33/liburdos-crypto-rsa-vendor.a.p "build/$dir/CMakeFiles/urdos_pico2.dir" -- \
      main >"build/$dir-rtstack.log" 2>&1 || rt_status=$?
    grep -E ': [0-9]+ octets$' "build/$dir-rtstack.log" | grep -v '^main: ' | sed 's/^/RT STACK item: /' || true
    [ "$rt_status" -eq 0 ] || echo "RT STACK (report only): status $rt_status for $what, build/$dir-rtstack.log"
  fi
}
if [ -f "$SDK/external/pico_sdk_import.cmake" ] && [ -x "$PICO_TOOLS/cmake" ] && [ -x "$PICO_TOOLS/ninja" ]; then
  # A build directory configured with an older default keeps URDOS_IPAE=OFF in its cache: configured again.
  if grep -qs '^URDOS_IPAE:BOOL=OFF' build/pico2/CMakeCache.txt; then rm -rf build/pico2; fi
  pico2_build pico2 "DEFAULT"
  # The echo is a test application of the host port: no symbol of it in the firmware.
  if arm-none-eabi-nm build/pico2/urdos_pico2.elf | grep -i echo >/dev/null; then
    echo "THE PICO 2 FIRMWARE HAS THE ECHO TEST APPLICATION IN IT"
    exit 1
  fi
  echo "the firmware has no symbol of the echo test application"
  # The default firmware has the IPAe; the same firmware without it (-DURDOS_IPAE=OFF).
  arm-none-eabi-nm build/pico2/urdos_pico2.elf | grep " urdos_ipae_application\$" >/dev/null || { echo "THE DEFAULT PICO 2 FIRMWARE LACKS THE IPAE"; exit 1; }
  pico2_build pico2-noipae "NO IPAE" -DURDOS_IPAE=OFF
  if arm-none-eabi-nm build/pico2-noipae/urdos_pico2.elf | grep " urdos_ipae_application\$" >/dev/null; then
    echo "THE PICO 2 FIRMWARE BUILT WITHOUT THE IPAE HAS IT"
    exit 1
  fi
  # The OS update build (the boot code and the firmware for a slot), its boot code held to 48 KB.
  pico2_build pico2-osu "OSU" -DURDOS_OS_UPDATE=ON
  python3 tools/size_report.py --boot build/pico2-osu/urdos_pico2_osboot.elf pico2 || { echo "PICO 2 BOOT CODE OVER BUDGET"; exit 1; }
  # The boot code's stack held to the same gate as the firmware's, MSPLIM among it.
  python3 tools/stack_depth.py --gate --elf build/pico2-osu/urdos_pico2_osboot.elf $M33_CARD_CI build/m33/liburdos-crypto.a.p \
    build/m33/liburdos-crypto-rsa.a.p build/m33/liburdos-crypto-rsa-vendor.a.p build/pico2-osu/CMakeFiles/urdos_pico2_osboot.dir -- main \
    >build/pico2-osboot-stack.log 2>&1 || { cat build/pico2-osboot-stack.log; echo "PICO 2 BOOT CODE STACK GATE FAILED"; exit 1; }
  grep -E '^(the deepest item|the stack:|.*MSPLIM written by)' build/pico2-osboot-stack.log
  # Every option on (every toolkit application of the core, the IPAe, the OS update), and each
  # listed in it; with them the board's switch, TA1 '95' and T=1 (board.h PICO2_T1_OFFER).
  pico2_build pico2-every "EVERY OPTION" -DURDOS_EVERY_OPTION=ON -DURDOS_PICO2_T1_OFFER=ON
  for symbol in urdos_ipae_application urdos_ui_application urdos_scws_application urdos_hpsim_application urdos_scp81_application \
      urdos_ecat_application urdos_usat_pairing_application urdos_bip_agent_application urdos_lwm2m_keyset_ours osboot_flash; do
    arm-none-eabi-nm build/pico2-every/urdos_pico2.elf | grep " $symbol\$" >/dev/null || { echo "THE EVERY-OPTION BUILD LACKS $symbol"; exit 1; }
  done
  echo "the every-option build links every toolkit application of the core, the LwM2M bootstrap and the OS update"
  # And the RAM the port gives the three optional applications (ports/pico2/app_ram.c).
  for symbol in g_scws_local g_ui g_ecat pico2_give_applications; do
    arm-none-eabi-nm build/pico2-every/urdos_pico2.elf | grep " $symbol\$" >/dev/null || { echo "THE EVERY-OPTION BUILD LACKS $symbol"; exit 1; }
  done
  # Register page UX-57: no release firmware has the bench; the bench's own firmware (an ELF, never flashed
  # by this gate) on its own cross build, held to the budget and the stack gate like the others, with the table of its
  # own pointers (tools/data/stack_targets_bench.tsv), and core 1's chain (the load's signatures) to two thirds of the
  # stack bench.h gives it.
  NM=arm-none-eabi-nm bench_off build/pico2/urdos_pico2.elf build/pico2-noipae/urdos_pico2.elf build/pico2-osu/urdos_pico2.elf \
    build/pico2-osu/urdos_pico2_osboot.elf build/pico2-every/urdos_pico2.elf
  M33=build/m33-bench
  PICO2_ALSO="--also tools/data/stack_targets_bench.tsv"
  # Its folder quoted: tools/gen_docs.py lists the board's figures of the release builds, the pico2_build calls whose
  # folder is not quoted, and leaves this one out.
  pico2_build "pico2-bench" "BENCH" -DURDOS_BENCH_POWER=ON -DURDOS_M33_BUILD="$PWD/build/m33-bench"
  M33=build/m33
  m33_card_ci
  PICO2_ALSO=
  arm-none-eabi-nm build/pico2-bench/urdos_pico2.elf | grep -q " T pico2_bench_core1$" || { echo "THE PICO 2 BENCH BUILD HAS NO BENCH"; exit 1; }
  core1_stack=$(sed -n 's/^#define PICO2_BENCH_CORE1_STACK \(0x[0-9A-Fa-f]*\)u$/\1/p' ports/pico2/bench.h)
  python3 tools/stack_depth.py --also tools/data/stack_targets_bench.tsv --elf build/pico2-bench/urdos_pico2.elf $(M33=build/m33-bench; m33_card_ci; echo "$M33_CARD_CI") \
    build/m33-bench/liburdos-crypto.a.p build/m33-bench/liburdos-crypto-rsa.a.p build/m33-bench/liburdos-crypto-rsa-vendor.a.p \
    build/pico2-bench/CMakeFiles/urdos_pico2.dir -- pico2_bench_core1 >build/pico2-bench-core1.log 2>&1 \
    || { cat build/pico2-bench-core1.log; echo "PICO 2 BENCH CORE 1 STACK FAILED"; exit 1; }
  # The chain with the deepest interrupt handler on top: core 1 takes the SDK's lockout interrupt on its own stack (the
  # handlers of core 0 counted too, a bound from above).
  core1_depth=$(sed -n 's/^the deepest item pico2_bench_core1: [0-9]* octets, with the deepest handler on top \([0-9]*\)$/\1/p' build/pico2-bench-core1.log)
  if [ -z "$core1_depth" ] || [ $((core1_depth * 3)) -gt $((core1_stack * 2)) ] || grep -q "without a row in the table ([1-9]" build/pico2-bench-core1.log; then
    cat build/pico2-bench-core1.log; echo "PICO 2 BENCH CORE 1 STACK GATE FAILED ($core1_depth of $((core1_stack)) octets)"; exit 1
  fi
  # Both cores sign: every call of the crypto library's allocator goes through the spin lock of bench.c (the link's --wrap),
  # so the only caller of mbedtls_calloc and mbedtls_free themselves is its wrapper.
  arm-none-eabi-objdump -d --no-show-raw-insn build/pico2-bench/urdos_pico2.elf | python3 -c '
import re, sys
fn, bad, seen = "", [], {"mbedtls_calloc": 0, "mbedtls_free": 0}
for line in sys.stdin:
    m = re.match(r"^[0-9a-f]+ <([^>]+)>:", line)
    if m:
        fn = m.group(1)
        continue
    m = re.search(r"\sb(?:l|\.w|)\s+[0-9a-f]+ <(mbedtls_calloc|mbedtls_free)>", line)
    if m:
        seen[m.group(1)] += 1
        if fn != "__wrap_" + m.group(1):
            bad.append(fn + " -> " + m.group(1))
sys.exit("THE BENCH FIRMWARE CALLS THE ALLOCATOR PAST ITS LOCK: " + ", ".join(bad) if bad or 0 in seen.values() else 0)
' || exit 1
  echo "core 1 of the bench firmware: $core1_depth octets of $((core1_stack)), the allocator only behind its lock, no release firmware has the bench"
  # The release build, against the cross build with pico2_release on: no stdio over
  # USB, no display, WFI in its waits, the contacts' code and the core's T=0 in RAM.
  M33=build/m33-release
  pico2_build pico2-release "RELEASE" -DURDOS_RELEASE=ON "-DURDOS_M33_BUILD=$PWD/build/m33-release"
  M33=build/m33
  m33_card_ci
  NM=arm-none-eabi-nm bench_off build/pico2-release/urdos_pico2.elf
  if arm-none-eabi-nm build/pico2-release/urdos_pico2.elf | grep -E " (stdio_usb_init|urdos_oled_start)\$" >/dev/null; then
    echo "THE PICO 2 RELEASE BUILD HAS STDIO OVER USB OR THE DISPLAY"
    exit 1
  fi
  for symbol in urdos_t0_take urdos_t0_take_offer urdos_t0_held pico2_link_poll pico2_link_rose; do
    arm-none-eabi-nm -S build/pico2-release/urdos_pico2.elf | grep -E "^2[0-9a-f]{7} .* $symbol\$" >/dev/null \
      || { echo "THE PICO 2 RELEASE BUILD RUNS $symbol FROM FLASH"; exit 1; }
  done
  echo "the release build has no stdio over USB and no display, and runs the contacts' code from RAM"
  # The SCWS local server, the USAT Interpreter and the eCAT client are off in the
  # release: no application of them listed and none of their RAM (ports/pico2/app_ram.c).
  for symbol in urdos_ui_application urdos_ui_receiver urdos_scws_application urdos_ecat_application g_scws_local g_ui g_ecat; do
    if arm-none-eabi-nm build/pico2-release/urdos_pico2.elf | grep " $symbol\$" >/dev/null; then
      echo "THE PICO 2 RELEASE BUILD HAS $symbol"
      exit 1
    fi
  done
  echo "the release build carries neither the SCWS local server, the USAT Interpreter nor the eCAT client, nor their RAM"
  # The board's figures page against what these builds measured (it says "not checked" where a build is missing).
  python3 tools/gen_docs.py --check || { echo "THE PAGE OF THE BOARD'S FIGURES IS OUT OF DATE: run tools/gen_docs.py"; exit 1; }
else
  echo "skipped: the Pico SDK or its tools are not at $SDK, $PICO_TOOLS"
fi
