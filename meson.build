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

project('urdos', 'c',
  version: '1.0.0',
  meson_version: '>=0.60.0',
  default_options: ['c_std=c11', 'warning_level=3', 'werror=true', 'buildtype=debugoptimized'])

cc = meson.get_compiler('c')
if host_machine.system() == 'windows'
  # Programs that stand alone, with the stack a Linux process has (the suites keep whole cards on it).
  add_project_link_arguments('-static', '-Wl,--stack,8388608', language: 'c')
endif
# The C arguments of UrdOS's own files are gathered in urdos_c_args and given to the project
# in one call below the option applet_runtime; the applet runtime of subprojects/urdos-rt,
# which project arguments do not reach, takes the same list through the dependency urdos-seam.
urdos_c_args = []
urdos_c_args += cc.get_supported_arguments([
  '-Wconversion', '-Wshadow', '-Wstrict-prototypes', '-Wmissing-prototypes', '-Wcast-qual',
  '-Wundef', '-Wdouble-promotion', '-Wformat=2', '-Wvla', '-fno-common',
])
# EUICCInfo2's four further uiccCapability bits, declared by default; the replay's build turns them off to answer
# as the recorded download's card (core/src/isdr.c capability_declared); core and tests see the same switch.
urdos_c_args += '-DURDOS_EUICCINFO2_UICC_CAPABILITY_BITS=' + (get_option('euiccinfo2_uicc_capability_bits') ? '1' : '0')
# GP Amendment H v1.1, the ELF Upgrade Process; off by default.
urdos_c_args += '-DURDOS_ELF_UPGRADE=' + (get_option('elf_upgrade') ? '1' : '0')
# Its code (urdos/elf_upgrade.h URDOS_HAS_ELF_UPGRADE): in the workstation's builds, whose tests
# switch it on, and in a cross build only with the option, so the board spends no RAM on its buffers.
urdos_c_args += '-DURDOS_HAS_ELF_UPGRADE=' + ((get_option('elf_upgrade') or not meson.is_cross_build()) ? '1' : '0')
# The further claims of EUICCInfo2 beyond the recorded download's card, declared by default the same way
# (core/src/isdr.c URDOS_EUICCINFO2_MORE_CLAIMS).
urdos_c_args += '-DURDOS_EUICCINFO2_MORE_CLAIMS=' + (get_option('euiccinfo2_more_claims') ? '1' : '0')
# TLS 1.0 and 1.1 for the SCWS only with this option (off by default). SGP.25
# v2.1 FPT_EMS.1: AUTHENTICATE runs Milenage and Tuak under first-order masks.
urdos_c_args += '-DURDOS_CRYPTO_MASKING=' + (get_option('masking') ? '1' : '0')
# The Pico 2's release build keeps the character layer of T=0 in RAM (core/src/iso_t0.c).
urdos_c_args += '-DURDOS_RAM_INTERFACE=' + (get_option('pico2_release') ? '1' : '0')
urdos_c_args += '-DURDOS_SCWS_TLS_LEGACY=' + (get_option('scws_tls_legacy') ? '1' : '0')
# The hybrid SUCI scheme's code (urdos/features.h URDOS_HAS_SUCI_HYBRID):
# auto is on for the workstation's builds and off for the cross builds.
urdos_c_args += '-DURDOS_HAS_SUCI_HYBRID=' + ((get_option('suci_hybrid') == 'true' or
  (get_option('suci_hybrid') == 'auto' and not meson.is_cross_build())) ? '1' : '0')
# Register page UX-95: Multiple Enabled Profiles, two eSIM Ports for Enabled Profiles (urdos/mep.h
# URDOS_MEP_ENABLED_MAX): auto is on for the workstation's builds and off for the cross builds.
urdos_c_args += '-DURDOS_MEP_ENABLED_MAX=' + ((get_option('mep') == 'true' or
  (get_option('mep') == 'auto' and not meson.is_cross_build())) ? '2u' : '1u')
# The SCWS local server, the USAT Interpreter and the eCAT client are build options, off in the release
# (urdos/features.h URDOS_HAS_SCWS_LOCAL, URDOS_HAS_USAT_INTERPRETER, URDOS_HAS_ECAT). The core's code is the same
# either way; the workstation's urdos-host lists the interpreter and gives each its RAM only with its option,
# urdos-mkimage refuses a script that asks for one the build does not carry, and the tests that need one are skipped and
# named without it. The Pico 2 chooses with its own CMake options (ports/pico2/CMakeLists.txt), which do not read these.
urdos_c_args += '-DURDOS_HAS_SCWS_LOCAL=' + (get_option('scws_local') ? '1' : '0')
urdos_c_args += '-DURDOS_HAS_USAT_INTERPRETER=' + (get_option('usat_interpreter') ? '1' : '0')
urdos_c_args += '-DURDOS_HAS_ECAT=' + (get_option('ecat') ? '1' : '0')
# TS 102 127 V15.0.0 clause 5.3.2.4: the BIP agent's maximum of CAT_TP retries
# (urdos/bip.h URDOS_BIP_CATTP_RETRIES); core, tests and the Pico 2's core library see the same value.
urdos_c_args += '-DURDOS_BIP_CATTP_RETRIES=' + get_option('cattp_retries').to_string() + 'u'
# Register page UX-57: the power bench command, in a build with the option alone (off in every release build;
# tools/check.sh holds it off there). Its logic (core/src/bench_power.c) is in the card's library only with the option; the
# unit tests build the file themselves in every build, so that the default build's tests and the mutation runner reach it.
bench_power = get_option('bench_power')
urdos_c_args += '-DURDOS_BENCH_POWER=' + (bench_power ? '1' : '0')

core_inc = include_directories('core/include')
core_src = files(
  'core/src/access.c',
  'core/src/aka.c',
  'core/src/atr.c',
  'core/src/bertlv.c',
  'core/src/bip.c',
  # CAT_TP (TS 102 127), the BIP channels and bearers, PUSH.
  'core/src/cattp.c',
  'core/src/cattp_link.c',
  'core/src/cattp_ota.c',
  'core/src/card.c',
  # The IPAe, its activation apart from its chain.
  'core/src/ipae.c',
  'core/src/ipae_activation.c',
  'core/src/ipae_state.c',
  # The IPAe's settings, the UrdOS eUICC Package alternatives, poll now.
  'core/src/ipae_settings.c',
  'core/src/ipae_ext.c',
  # ESipa, the HTTP binding and the client behind the
  # IPAe's contract.
  'core/src/esipa.c',
  'core/src/esipa_download.c',
  'core/src/esipa_compact.c',
  # A75 ipaInjectHttps: the HTTP server side of eIM Package Injection.
  'core/src/esipa_inject.c',
  'core/src/esipa_own.c',
  'core/src/esipa_direct.c',
  'core/src/esipa_http.c',
  # A45, A75 ipaRetrieveCoaps: the CoAP binding's client (SGP.32 v1.3 clause 6.2).
  'core/src/coap.c',
  # A404 ipaInjectCoaps: the CoAP server of eIM Package Injection over CoAP (SGP.32 v1.3 clauses 3.1.1.2, 6.2).
  'core/src/coap_server.c',
  'core/src/usim_toolkit.c',
  'core/src/lifecycle.c',
  'core/src/cat.c',
  'core/src/cla.c',
  'core/src/cmd_authenticate.c',
  # The contexts and the odd instruction's chaining of AUTHENTICATE, GBA_U.
  'core/src/aka_chain.c',
  'core/src/gba.c',
  'core/src/lke.c',
  # The MBMS security context of a USIM (TS 33.246 v19.0.0) and the MIKEY it reads (RFC 3830, RFC 4563).
  'core/src/mikey.c',
  'core/src/mbms.c',
  'core/src/usat_pairing.c',
  'core/src/cmd_challenge.c',
  'core/src/cmd_data.c',
  'core/src/cmd_channel.c',
  'core/src/cmd_get_response.c',
  'core/src/cmd_identity.c',
  'core/src/cmd_increase.c',
  'core/src/cmd_lifecycle.c',
  'core/src/cmd_admin.c',
  'core/src/cmd_suspend.c',
  'core/src/cmd_terminate.c',
  'core/src/test_config.c',
  'core/src/cmd_read.c',
  'core/src/cmd_search.c',
  'core/src/cmd_select.c',
  'core/src/cmd_status.c',
  'core/src/cmd_update.c',
  'core/src/file_events.c',
  'core/src/commands.c',
  'core/src/crypto_aes.c',
  # Triple DES for SCP80 and the DAPs of a DES key (urdos/tdea.h).
  'core/src/crypto_des.c',
  'core/src/ctlv.c',
  'core/src/crypto_ecdh.c',
  # Ed25519 verification and RFC 8410's certificate reading; first-order masking of AES and Keccak.
  'core/src/crypto_ed25519.c', 'core/src/crypto_mask.c', 'core/src/crypto_keccak_masked.c',
  'core/src/crypto_hash.c',
  'core/src/crypto_random.c',
  # The entropy source of NIST SP 800-90B, its health tests and conditioner.
  'core/src/entropy.c',
  # Register page UX-92: the card's self-test, known answers on its own CPU.
  'core/src/selftest.c',
  'core/src/ecies.c',
  'core/src/fcp.c',
  'core/src/features.c',
  'core/src/services.c',
  'core/src/link.c',
  'core/src/iso_t0.c',
  # T = 1 and the LSE base (TS 102 221 v18.4 clauses 7.2.3, 7.3.2, 7.5 and 11.1.25).
  'core/src/iso_t1.c',
  'core/src/cmd_lsi.c',
  'core/src/files.c',
  'core/src/fs.c',
  'core/src/tx.c',
  'core/src/slice.c',
  'core/src/platform.c',
  # The octets of a profile's and the ISD-A's package and heap areas
  'core/src/area.c',
  'core/src/rsp_session.c', 'core/src/isdr.c', 'core/src/rat.c',
  'core/src/der_out.c',
  # A profile's metadata and the notifications
  'core/src/metadata.c',
  'core/src/notify.c',
  # A profile's connectivity parameters; Remote Profile Management
  'core/src/connectivity.c', 'core/src/rpm.c',
  # ES6 UpdateMetadata through the MNO-SD
  'core/src/sd_metadata.c',
  'core/src/bsp.c',
  'core/src/crypto_same.c',
  'core/src/es10_info.c',
  'core/src/es10_profile.c',
  'core/src/es10_rsp.c',
  'core/src/eim_codec.c',
  # The eIM configuration and the eCOs, LoadEuiccPackage, the PSMOs and the IPA's own functions.
  'core/src/eim_config.c',
  'core/src/eim_package.c',
  'core/src/psmo.c',
  # The Emergency Mechanism (SGP.32 v1.3 clauses 5.9.22, 5.9.23).
  'core/src/emergency.c',
  # The LPAe's activation and declaration (SGP.22 v2.7 clause 5.7.1).
  'core/src/lpae.c',
  # The decisions of Multiple Enabled Profiles (SGP.22 v3.1 clauses 2.12, 3.4.1.1, 5.7.16).
  'core/src/mep.c',
  # Enterprise Profiles and the LPAe using E4E (SGP.22 v3.1 clauses 2.4a.1.7, 5.5.3, 5.11.3).
  'core/src/enterprise.c',
  'core/src/e4e.c',
  'core/src/keccak.c',
  # SHAKE and SHA-3, ML-DSA's verification, ML-KEM's encapsulation (urdos/pq.h).
  'core/src/pq_shake.c', 'core/src/mldsa.c', 'core/src/mlkem.c', 'core/src/suci_hybrid.c',
  'core/src/milenage.c',
  'core/src/ota.c',
  'core/src/ota_counter.c',
  # The card's part of OMA LightweightM2M (A119).
  'core/src/lwm2m.c', 'core/src/lwm2m_boot.c',
  # Secure Element Access Control, the ARA-M, the ARA-Cs and the ARF (urdos/ara.h).
  'core/src/ara.c', 'core/src/ara_do.c', 'core/src/ara_store.c', 'core/src/ara_arf.c', 'core/src/ara_install.c',
  # The USAT Interpreter (TS 31.114, TS 31.113).
  'core/src/usat_tlv.c',
  'core/src/usat_store.c',
  'core/src/usat_admin.c',
  'core/src/usat_page.c',
  'core/src/usat_vars.c',
  'core/src/usat_machine.c',
  'core/src/usat_plugin.c',
  'core/src/sd.c',
  'core/src/pkg_sd.c',
  'core/src/rfm.c',
  # SCP81 (GP Amendment B v1.2), its HTTP, DNS and (a stand-in) PSK TLS.
  'core/src/scp81.c', 'core/src/scp81_http.c', 'core/src/scp81_dns.c', 'core/src/scp81_tls.c', 'core/src/scp81_tls_scws.c',
  # SCP82 (GP Amendment M v1.0), the parameters, the URI and the CoAP layer of the session.
  'core/src/scp82.c', 'core/src/scp82_session.c',
  # The periodic polling of the domains' RAS.
  'core/src/ras_poll.c',
  # OMA's Smartcard Web Server (sheet A117).
  'core/src/scws.c', 'core/src/scws_http.c', 'core/src/scws_agent.c', 'core/src/scws_card.c',
  'core/src/scws_local.c', 'core/src/scws_https.c', 'core/src/scws_cert.c', 'core/src/scws_report.c',
  # The SCP03 library.
  'core/src/scp03.c',
  'core/src/domain.c',
  # PUT KEY and GET DATA of a profile's security domain.
  'core/src/sd_cmd.c',
  # GET STATUS and SET STATUS of a profile's security domain.
  'core/src/sd_status.c',
  # The privileges of a security domain (urdos/privilege.h).
  'core/src/sd_privilege.c',
  'core/src/rsp_pki.c',
  # SGP.22 v3.1 beside v2.7, the CRLs and the v3.1 ES10 messages.
  'core/src/ci_info.c',
  'core/src/crl.c',
  'core/src/es10_v3.c',
  'core/src/store_cipher.c',
  'core/src/pin.c',
  # The security environment and the universal PIN (TS 102 221 v18.4 clause 9.3).
  'core/src/se.c',
  'core/src/pkg_build.c',
  'core/src/pkg_der.c',
  'core/src/pkg_files.c',
  'core/src/pkg_install.c',
  'core/src/pkg_app.c',
  # The SSIM with EAP-AKA' (TS 31.105 v19.2, RFC 9048).
  'core/src/ssim.c',
  # The HPSIM of TS 31.104 v19.0.0 (urdos/hpsim.h).
  'core/src/hpsim.c',
  # SHA-1 and what the EAP methods need of it (urdos/crypto_sha1.h).
  'core/src/crypto_sha1.c',
  # The UICC EAP client of TS 102 310 v9.1 and EAP-AKA / EAP-AKA' (urdos/eap.h).
  'core/src/eap.c',
  'core/src/eap_aka.c',
  'core/src/pkg_secrets.c',
  'core/src/proactive.c',
  'core/src/resp.c',
  'core/src/sqn.c',
  'core/src/store.c',
  'core/src/suci.c',
  'core/src/terminal.c',
  'core/src/toolkit.c',
  'core/src/toolkit_standin.c',
  'core/src/tuak.c',
  # The eUICC OS Update (urdos/osupdate.h): the image's check, the boot code's part, the loader.
  'core/src/osupdate.c',
  'core/src/osupdate_boot.c',
  'core/src/osupdate_load.c',
  # The OS's life under the boot code.
  'core/src/osupdate_life.c',
  # The TLS certificate policy library.
  'core/src/tls_policy.c',
  # The IPAe's TLS client.
  'core/src/tls_client.c',
  'core/src/sd_load.c',
  # The card's fault count (register UX-05), UrdOS's own in every build, with the applet runtime or without.
  'core/src/fault_count.c',
  # The signatures of secure content management (DAP, tokens; GPCS v2.4 Annex C).
  'core/src/dap.c',
  'core/src/token.c',
  'core/src/sd_chain.c',
  'core/src/scp11.c',
  'core/src/sd_scp11.c',
  'core/src/scp11c.c',
  'core/src/scp11c_tx.c',
  'core/src/casd.c',
  # The SEMS Application of GP Amendment I v1.2 (urdos/sems.h).
  'core/src/sems.c',
  'core/src/sems_cert.c',
  'core/src/sems_cmd.c',
  'core/src/sems_script.c',
  # The virtual I/O and the SEMS commands of Card Content Management.
  'core/src/sems_vio.c',
  'core/src/sems_ccm.c',
  # The SEMS commands of keys and binding, and those of the ELF Upgrade.
  'core/src/sems_keys.c',
  'core/src/sems_elf.c',
  # Key sets of the ISD-R, an UrdOS extension.
  'core/src/sd_isdr.c',
  'core/src/ecasd.c',
  'core/src/sd_install.c',
  'core/src/sd_delete.c',
  # MANAGE ELF UPGRADE and the ELF Upgrade Session (GP Amendment H v1.1).
  'core/src/elf_upgrade.c', 'core/src/elf_upgrade_run.c',
  # RSA and ECC keys of the domains; the keys and DGIs of STORE DATA and PUT KEY.
  'core/src/sd_key.c',
  'core/src/sd_perso.c',
  # The secure channel of TS 102 484 v11.2, MANAGE SECURE CHANNEL and TRANSACT DATA.
  'core/src/sc484.c',
  'core/src/sc484_data.c',
  'core/src/sc484_tls.c',
  # And eCAT, the encapsulated CAT of TS 102 223 v18.3 with the eCAT secure channel of TS 102 484 v11.2 clause 12.
  'core/src/ecat.c',
)
# The applet runtime behind urdos/applet_rt.h, built when the option applet_runtime says so (off by
# default since UrdOS 1.0.0); off, the stub core/src/applet_rt_none.c stands behind the header instead.
applet_runtime = get_option('applet_runtime')
urdos_c_args += '-DURDOS_APPLET_RUNTIME=' + (applet_runtime ? '1' : '0')
add_project_arguments(urdos_c_args, language: 'c')
# The runtime is a meson subproject in subprojects/urdos-rt, a folder that holds a meson.build. rt_kind says what
# stands behind the header: 'subproject' or 'stub'; exactly one of the two is linked. With the option on, a tree
# without the folder is an error, and so is a folder without its meson.build.
fs = import('fs')
rt_kind = 'stub'
if applet_runtime
  if not fs.is_file('subprojects/urdos-rt/meson.build')
    if fs.is_dir('subprojects/urdos-rt')
      error('the option applet_runtime is on and subprojects/urdos-rt holds no meson.build: give the runtime its build file or take the folder out')
    endif
    error('the option applet_runtime is on and subprojects/urdos-rt/meson.build is not in this tree: use -Dapplet_runtime=false')
  endif
  rt_kind = 'subproject'
endif
# Two warnings of GCC's flow analysis at -O2 fire in two test files of the applet runtime:
# a table test of org.globalplatform (-Wformat-truncation=) and the load file maker of its
# verifier tests (-Wstringop-overflow=). The two warnings are not errors in a build with
# the runtime. Meson lets the top project reach a subproject's compiler lines only by global
# arguments, given before the first target, so UrdOS's own files get them too; tools/check.sh's
# build() fails on either warning in any other file, UrdOS's own and the runtime's library
# included, so nothing else is let through. -Werror itself stays on every file.
if rt_kind == 'subproject'
  add_global_arguments('-Wno-error=format-truncation', '-Wno-error=stringop-overflow', language: 'c')
endif
if bench_power
  core_src += files('core/src/bench_power.c')
endif
if rt_kind == 'stub'
  core_src += files('core/src/applet_rt_none.c')
endif
message('applet runtime: ' + rt_kind)
# The pinned crypto library (vendor/README.md): only the files named here, with what
# core/crypto/urdos_mbedtls_config.h switches on. Its own library, so that the size report keeps
# it apart from the card's code.
crypto_inc = include_directories('core/crypto', 'vendor/mbedtls-3.6.8/include')
crypto_args = ['-DMBEDTLS_CONFIG_FILE="urdos_mbedtls_config.h"']
# Under the sanitizers the library allocates from the C library, where an overrun and a leak can
# be seen; in every other build from the card's fixed arena (core/src/crypto_random.c).
if get_option('b_sanitize') != 'none'
  crypto_args += ['-DURDOS_CRYPTO_LIBC_HEAP']
endif
crypto = static_library('urdos-crypto',
  'vendor/mbedtls-3.6.8/library/aes.c',
  # The DEA of triple DES (core/crypto/urdos_mbedtls_config.h MBEDTLS_DES_C).
  'vendor/mbedtls-3.6.8/library/des.c',
  'vendor/mbedtls-3.6.8/library/asn1parse.c',
  'vendor/mbedtls-3.6.8/library/asn1write.c',
  'vendor/mbedtls-3.6.8/library/bignum.c',
  'vendor/mbedtls-3.6.8/library/bignum_core.c',
  # constant_time.c is built with the RSA library, whose PKCS#1 v1.5 needs two more of its functions.
  'vendor/mbedtls-3.6.8/library/ecdh.c',
  'vendor/mbedtls-3.6.8/library/ecdsa.c',
  'vendor/mbedtls-3.6.8/library/ecp.c',
  'vendor/mbedtls-3.6.8/library/ecp_curves.c',
  'vendor/mbedtls-3.6.8/library/hmac_drbg.c',
  'vendor/mbedtls-3.6.8/library/md.c',
  'vendor/mbedtls-3.6.8/library/memory_buffer_alloc.c',
  'vendor/mbedtls-3.6.8/library/oid.c',
  'vendor/mbedtls-3.6.8/library/pk.c',
  'vendor/mbedtls-3.6.8/library/pk_ecc.c',
  'vendor/mbedtls-3.6.8/library/pk_wrap.c',
  'vendor/mbedtls-3.6.8/library/pkparse.c',
  'vendor/mbedtls-3.6.8/library/platform.c',
  'vendor/mbedtls-3.6.8/library/platform_util.c',
  'vendor/mbedtls-3.6.8/library/sha256.c',
  'vendor/mbedtls-3.6.8/library/x509.c',
  'vendor/mbedtls-3.6.8/library/x509_crt.c',
  # A107: the CRLs of the eIM's TLS CA (core/crypto/urdos_mbedtls_config.h).
  'vendor/mbedtls-3.6.8/library/x509_crl.c',
  # The IPAe's TLS client (core/src/tls_client.c), TLS 1.2 with the two GCM suites.
  'vendor/mbedtls-3.6.8/library/block_cipher.c',
  'vendor/mbedtls-3.6.8/library/cipher.c',
  'vendor/mbedtls-3.6.8/library/cipher_wrap.c',
  'vendor/mbedtls-3.6.8/library/gcm.c',
  'vendor/mbedtls-3.6.8/library/sha512.c',
  'vendor/mbedtls-3.6.8/library/ssl_ciphersuites.c',
  'vendor/mbedtls-3.6.8/library/ssl_client.c',
  'vendor/mbedtls-3.6.8/library/ssl_msg.c',
  'vendor/mbedtls-3.6.8/library/ssl_tls.c',
  'vendor/mbedtls-3.6.8/library/ssl_tls12_client.c',
  # TLS 1.3 and the PSA crypto core it needs (core/crypto/urdos_mbedtls_config.h).
  'vendor/mbedtls-3.6.8/library/ssl_tls13_client.c',
  'vendor/mbedtls-3.6.8/library/ssl_tls13_generic.c',
  'vendor/mbedtls-3.6.8/library/ssl_tls13_keys.c',
  'vendor/mbedtls-3.6.8/library/hkdf.c',
  'vendor/mbedtls-3.6.8/library/psa_crypto.c',
  'vendor/mbedtls-3.6.8/library/psa_crypto_aead.c',
  'vendor/mbedtls-3.6.8/library/psa_crypto_cipher.c',
  'vendor/mbedtls-3.6.8/library/psa_crypto_client.c',
  'vendor/mbedtls-3.6.8/library/psa_crypto_driver_wrappers_no_static.c',
  'vendor/mbedtls-3.6.8/library/psa_crypto_ecp.c',
  'vendor/mbedtls-3.6.8/library/psa_crypto_hash.c',
  'vendor/mbedtls-3.6.8/library/psa_crypto_mac.c',
  # No RSA is built: the PSA core's asymmetric encryption entry points, which answer "not supported" without it.
  'vendor/mbedtls-3.6.8/library/psa_crypto_rsa.c',
  'vendor/mbedtls-3.6.8/library/psa_crypto_slot_management.c',
  'vendor/mbedtls-3.6.8/library/psa_util.c',
  # CCM for SCP81's TLS_AES_128_CCM_SHA256 (GP Amendment B v1.2 Table 3-2, TLS 1.3 in PSK mode).
  'vendor/mbedtls-3.6.8/library/ccm.c',
  # (sha1.c, for SCP81's Key Check Value, is urdos-crypto-rsa-vendor's.)
  include_directories: [crypto_inc, include_directories('vendor/mbedtls-3.6.8/library')],
  c_args: crypto_args + ['-w'])
# RSA and SHA-1 in a library of their own, with the configuration's URDOS_MBEDTLS_RSA
# (core/crypto/urdos_mbedtls_config.h): the rest of the crypto library is built without
# them. MD5 with them, for the TLS 1.1 of TS 102 484 v11.2 (core/src/sc484_tls.c),
# whose RSA is this library's too. The build's one sha1.c is this library's.
crypto_rsa_args = crypto_args + ['-DURDOS_MBEDTLS_RSA']
crypto_rsa_vendor = static_library('urdos-crypto-rsa-vendor',
  'vendor/mbedtls-3.6.8/library/rsa.c',
  'vendor/mbedtls-3.6.8/library/rsa_alt_helpers.c',
  'vendor/mbedtls-3.6.8/library/sha1.c',
  'vendor/mbedtls-3.6.8/library/md5.c',
  'vendor/mbedtls-3.6.8/library/constant_time.c',
  include_directories: [crypto_inc, include_directories('vendor/mbedtls-3.6.8/library')],
  c_args: crypto_rsa_args + ['-w'])
# core/src/crypto_ext.c (urdos/crypto_ext.h) reaches RSA and SHA-1, so it is built here with them.
crypto_rsa = static_library('urdos-crypto-rsa', 'core/src/crypto_rsa.c', 'core/src/crypto_ext.c', include_directories: [core_inc, crypto_inc], c_args: crypto_rsa_args,
  link_with: [crypto_rsa_vendor, crypto])
if rt_kind == 'subproject'
  # The runtime of subprojects/urdos-rt. Meson keeps a subproject inside its folder and gives it
  # none of this project's arguments, so UrdOS declares what it gives before it calls subproject():
  #   urdos-seam  the headers of UrdOS (core/include, core/src for internal.h) and of the crypto library, with UrdOS's own C
  #               arguments (urdos_c_args, crypto_args) and A213's URDOS_APPLET_RT_WORK and _REST (options applet_rt_*);
  #               nothing to link: the runtime's calls into UrdOS are resolved where the card is linked (applet_rt.h's list);
  #   urdos-test  the workstation's build only: urdos-seam with the folders of UrdOS's test support (tests/, ports/host/)
  #               and its library linked: the card fixture of tests/support.h (fresh, run, run_hex, ...), the flash model,
  #               the counters of tests/check.h (tests/rt_support.c), and UrdOS without its runtime (urdos-core-base).
  # It takes back one variable, urdos_rt_lib: a static library that holds the whole runtime. Its objects are put into
  # urdos-core whole, so every program that links the card (urdos-host, the tests, the cross probes, the Pico 2 firmware
  # through build/m33/liburdos-core.a) links the runtime with it. The subproject's own tests are its test() calls, built
  # against urdos-test, and meson test of this project runs them with the rest (named urdos-rt:...).
  core_base = static_library('urdos-core-base', core_src, include_directories: [core_inc, crypto_inc], c_args: crypto_args,
    link_with: [crypto, crypto_rsa])
  rt_seam = declare_dependency(include_directories: [core_inc, include_directories('core/src'), crypto_inc],
    compile_args: urdos_c_args + crypto_args + ['-DURDOS_APPLET_RT_WORK=@0@'.format(get_option('applet_rt_work')), '-DURDOS_APPLET_RT_REST=@0@'.format(get_option('applet_rt_rest'))])
  meson.override_dependency('urdos-seam', rt_seam)
  if not meson.is_cross_build()
    rt_test_inc = [core_inc, include_directories('core/src'), include_directories('ports/host'), include_directories('tests')]
    rt_test_support = static_library('urdos-test-support', 'tests/support.c', 'tests/rt_support.c', 'tests/flash_model.c',
      'ports/host/echo.c', 'ports/host/store_cipher.c',
      include_directories: rt_test_inc)
    meson.override_dependency('urdos-test', declare_dependency(include_directories: rt_test_inc, dependencies: rt_seam,
      link_with: [rt_test_support, core_base]))
  endif
  rt = subproject('urdos-rt', default_options: ['c_std=c11', 'warning_level=3', 'werror=true'])
  rt_lib = rt.get_variable('urdos_rt_lib')
  core = static_library('urdos-core', link_whole: [core_base, rt_lib], link_with: [crypto, crypto_rsa])
else
  core = static_library('urdos-core', core_src, include_directories: [core_inc, crypto_inc], c_args: crypto_args, link_with: [crypto, crypto_rsa])
endif

if meson.is_cross_build()
  # The MCU build: the core linked into a probe, for sizes only. Nothing here is flashed.
  # For the RP2350 the probe takes the board's own constants (ports/pico2/board.h); there
  # is no board code. The board is the Raspberry Pi Pico 2; the Bus Pirate 6's header
  # (ports/buspirate6/) is kept as it was read and is not built. The IPAe's TLS client
  # with the card's policy, for its share of the image; nothing here is flashed.
  executable('urdos-tls-size.elf', 'ports/cross/tls_size.c',
    link_with: core,
    include_directories: [core_inc],
    link_args: ['-Wl,-Map=urdos-tls-size.map'])
  if host_machine.cpu() == 'cortex-m33'
    executable('urdos-probe.elf', 'ports/cross/probe.c',
      link_with: core,
      include_directories: [core_inc, include_directories('ports/pico2')],
      c_args: ['-DURDOS_BOARD'],
      link_args: ['-Wl,-Map=urdos-probe.map'])
  else
    # The SAM3S4B is report_only in budget.json: with the crypto arena of 24576 and the IPAe's
    # state its 48 KB of RAM overflow, which the linker prints; the probe is kept so that the size
    # report measures it and says so, as a board that is reported only never fails the build.
    executable('urdos-probe.elf', 'ports/cross/probe.c',
      link_with: core,
      include_directories: [core_inc],
      link_args: ['-Wl,-Map=urdos-probe.map', '-Wl,--noinhibit-exec'])
  endif
else
  host_inc = include_directories('ports/host')
  # The BIP echo, a test application of the host port (ports/host/echo.h): in urdos-host only with the
  # option, in the test program always, in the board build never.
  bip_echo = get_option('bip_echo')
  # The IPAe with ESipa in urdos-host; its own list of applications, so not with the echo.
  ipae = get_option('ipae')
  if ipae and bip_echo
    error('the options bip_echo and ipae each give urdos-host its list of toolkit applications: choose one')
  endif
  # What the operating system gives the host port (ports/host/os.h): one file for POSIX, one for Windows.
  host_windows = host_machine.system() == 'windows'
  host_os = files(host_windows ? 'ports/host/os_windows.c' : 'ports/host/os.c')
  host_os_libs = host_windows ? [cc.find_library('ws2_32'), cc.find_library('bcrypt')] : []
  host_src = ['ports/host/main.c', 'ports/host/storage.c', 'ports/host/flash.c', 'ports/host/slot.c', 'ports/host/store_cipher.c', 'ports/host/link.c', 'ports/host/osu_host.c', host_os]
  if bip_echo
    host_src += 'ports/host/echo.c'
  endif
  if bench_power
    host_src += 'ports/host/bench.c'
  endif
  urdos_host = executable('urdos-host', host_src,
    dependencies: host_os_libs,
    link_with: core,
    c_args: ['-DURDOS_BIP_ECHO=' + (bip_echo ? '1' : '0'), '-DURDOS_IPAE=' + (ipae ? '1' : '0')],
    include_directories: [core_inc, host_inc])
  # The host's boot code of format 2 (ports/host/osu_host.c under OSBOOT_HYBRID: the Pico 2's test keys
  # with their ML-DSA halves, ports/pico2/osboot_keys_pq.h), a second urdos-host that only the tests run.
  urdos_host_hybrid = executable('urdos-host-hybrid', host_src,
    dependencies: host_os_libs,
    link_with: core,
    c_args: ['-DURDOS_BIP_ECHO=' + (bip_echo ? '1' : '0'), '-DURDOS_IPAE=' + (ipae ? '1' : '0'), '-DOSBOOT_HYBRID=1'],
    include_directories: [core_inc, host_inc])
  urdos_mkimage = executable('urdos-mkimage',
    'ports/host/mkimage.c', 'ports/host/provision.c', 'ports/host/package.c', host_os, 'ports/host/storage.c', 'ports/host/flash.c', 'ports/host/slot.c', 'ports/host/store_cipher.c', 'ports/host/slot_ipae.c',
    dependencies: host_os_libs,
    link_with: core,
    include_directories: [core_inc, host_inc])
  # urdos-mkimage as a build without the three optional applications makes it, for the tests of its refusal of
  # a script line `application` (tests/test_urdos_build.py); its own provision.c, the rest the same objects.
  urdos_mkimage_bare = executable('urdos-mkimage-bare',
    'ports/host/mkimage.c', 'ports/host/provision.c', 'ports/host/package.c', host_os, 'ports/host/storage.c', 'ports/host/flash.c', 'ports/host/slot.c', 'ports/host/store_cipher.c', 'ports/host/slot_ipae.c',
    c_args: ['-UURDOS_HAS_SCWS_LOCAL', '-DURDOS_HAS_SCWS_LOCAL=0', '-UURDOS_HAS_USAT_INTERPRETER', '-DURDOS_HAS_USAT_INTERPRETER=0',
             '-UURDOS_HAS_ECAT', '-DURDOS_HAS_ECAT=0'],
    dependencies: host_os_libs,
    link_with: core,
    include_directories: [core_inc, host_inc])

  # The unit suites of UrdOS that need an applet runtime (tests/test_main.c RUNTIME_SUITE). They take the runtime's
  # test load files (tests/rt_fixture.h), in the source files rt_fixture_src names, and tests/vectors/dap.inc and dm.inc,
  # made from one of them. It names none yet, so the suites are skipped and named (URDOS_TEST_RT_FIXTURE 0).
  rt_fixture_src = []
  unit_rt_src = []
  if rt_fixture_src.length() > 0
    unit_rt_src = rt_fixture_src + files(
      # INSTALL [for load] and LOAD, and the profile's PE-Application.
      'tests/test_sd_load.c',
      # The virtual I/O and the SEMS commands of Card Content Management.
      'tests/test_sems_ccm.c', 'tests/test_sems_k47.c',
      # INSTALL [for install] and the domains' and applets' installation (tests/test_sd_install.c).
      'tests/test_sd_install.c',
      # GP Amendment H v1.1, MANAGE ELF UPGRADE and the session's phases.
      'tests/test_elf_upgrade.c',
    )
  endif
  # The vector files that hold SGP.26 test material and the suites that read them. The SGP.26 test certificates and keys
  # are GSMA's: neither they nor anything made from them (the test identity's certificates, these vector files, the
  # recorded download) is part of the source, and the tree keeps them only on the machine that made them (.gitignore).
  # Where tests/vectors holds them all they are used as kept; where it holds none, this build makes them into its own
  # folder sgp26/ (tools/vectors/sgp26_vectors.py, from URDOS_SGP26_CERTS, URDOS_PYSIM_CHECKOUT and URDOS_SPEC_LIBRARY)
  # and the suites include them from there; where that cannot be done, the suites are left out of urdos-tests and named
  # as skipped by tests/test_main.c (URDOS_TEST_SGP26 0), and this message says which input was missing.
  sgp26_python = find_program('python3')
  sgp26_names = run_command(sgp26_python, files('tools/vectors/sgp26_vectors.py'), 'names', check: true).stdout().strip().split('\n')
  sgp26_kept = []
  foreach name : sgp26_names
    if fs.is_file('tests/vectors' / name)
      sgp26_kept += name
    endif
  endforeach
  sgp26_args = ['-DURDOS_TEST_SGP26=1']
  if sgp26_kept.length() == sgp26_names.length()
    message('The SGP.26 vector files: kept in tests/vectors')
  elif sgp26_kept.length() != 0
    error('tests/vectors holds ' + ', '.join(sgp26_kept) + ' of the files tools/vectors/sgp26_vectors.py makes, not all of them: keep all or none')
  else
    sgp26_made = run_command(sgp26_python, files('tools/vectors/sgp26_vectors.py'), 'make', meson.current_build_dir() / 'sgp26', check: false)
    if sgp26_made.returncode() == 0
      message('The SGP.26 vector files: made at build time in ' + meson.current_build_dir() / 'sgp26')
      sgp26_args += '-I' + (meson.current_build_dir() / 'sgp26')
    else
      sgp26_args = ['-DURDOS_TEST_SGP26=0']
      message('The SGP.26 vector files are not kept here and were not made (' + sgp26_made.stdout().strip().replace('\n', ' ') + '): the suites that read them are skipped')
    endif
  endif
  unit_sgp26_src = []
  if sgp26_args[0] == '-DURDOS_TEST_SGP26=1'
    unit_sgp26_src = files(
      # A profile's metadata and the notifications, on the platform with the
      # test identity (tests/notify_support.c), which the suites of ES10c, the
      # ISD-R's claims, eIM packages, emergency profiles and PSMOs also take.
      'tests/test_metadata.c', 'tests/test_notify.c', 'tests/notify_support.c',
      'tests/test_es10c.c', 'tests/test_isdr_claims.c', 'tests/test_eim_package.c', 'tests/test_emergency.c', 'tests/test_psmo.c',
      # The RSP certificates and signatures, SGP.22 v2.7 and v3.1; ES10's information.
      'tests/test_rsp_pki.c', 'tests/test_rsp_v3.c', 'tests/test_es10_info.c',
      # A74: the compact forms of ESipa (SGP.32 v1.3 clause 5.14), on tools/vectors/esipa_compact.py.
      # The IPAe's own ctxParams1 and Profile Metadata check (core/src/esipa_own.c).
      'tests/test_esipa_compact.c', 'tests/test_esipa_own.c',
      # The indirect download's codec and cutter against tools/vectors/esipa_download.py;
      # ESipa end to end on the scripted terminal (tests/test_esipa.c runs it).
      'tests/test_esipa_download.c', 'tests/test_esipa_e2e.c',
      # C23: the Activation Code, the SM-DP+ OID (core/src/esipa_direct.c).
      'tests/test_esipa_direct.c',
      # The TLS certificate policy library: its path cases, review and CI rows.
      'tests/test_tls_policy.c', 'tests/test_tls_policy_review.c', 'tests/test_tls_policy_ci.c',
    )
  endif
  # GCC's bounds warnings depend on what it inlines, so on its version and system: GCC 11 and the Windows build of GCC 15
  # report test helpers (a length octet, then that many octets) that the sanitizers hold to their buffers. Shown, and not
  # an error, in the tests alone.
  unit_bounds = meson.get_compiler('c').get_supported_arguments('-Wno-error=array-bounds', '-Wno-error=stringop-overflow', '-Wno-error=stringop-overread')
  unit = executable('urdos-tests',
    'tests/test_main.c', unit_rt_src, unit_sgp26_src, 'tests/test_applet_rt.c', 'tests/support.c', 'tests/test_tables.c', 'tests/test_fs.c', 'tests/test_slice.c', 'tests/test_platform.c', 'tests/test_areas.c', 'tests/test_areas_card.c', 'tests/test_der_out.c', 'tests/test_rat.c', 'tests/test_es10_profile.c', 'tests/test_es10_rsp.c', 'tests/test_eim_codec.c', 'tests/test_eim_config.c', 'tests/test_lpae.c', 'tests/test_mep.c', 'tests/test_mep_ports.c', 'tests/test_enterprise.c', 'tests/test_e4e.c', 'tests/test_profiles_v3.c', 'tests/test_es10_family.c', 'tests/test_place.c', 'tests/test_isdr.c', 'tests/test_bsp.c', 'tests/test_card.c',
    'tests/test_files.c', 'tests/test_security.c', 'tests/test_terminal.c', 'tests/test_ctlv.c', 'tests/test_cat_tables.c', 'tests/test_proactive.c', 'tests/test_toolkit.c', 'tests/test_cat_runtime.c', 'tests/test_usat_runtime.c', 'tests/test_conf_cat.c', 'tests/test_bip.c', 'tests/test_bip_channels.c', 'tests/test_aes_modes.c',
    'tests/test_ota.c', 'tests/test_lwm2m.c', 'tests/test_wipe.c', 'tests/test_aka.c', 'tests/test_lifecycle.c', 'tests/test_channels.c', 'tests/test_conf_commands.c',
    'tests/test_conf_security.c', 'tests/test_conf_pins.c', 'tests/test_conf_atr.c', 'tests/test_milenage.c', 'tests/test_sqn.c', 'tests/test_aka_milenage.c', 'tests/test_tuak.c', 'tests/test_aka_tuak.c', 'tests/test_aka_mapping.c', 'tests/test_random.c', 'tests/test_challenge.c', 'tests/test_ecies.c', 'tests/test_suci.c', 'tests/test_identity.c', 'tests/test_bertlv.c', 'tests/test_conf_bertlv.c', 'tests/test_pkg_der.c', 'tests/test_pkg_frame.c', 'tests/test_pkg_files.c', 'tests/test_pkg_sd.c', 'tests/test_pkg_t20.c', 'tests/test_ssim.c', 'tests/test_crypto_sha1.c', 'tests/test_eap.c', 'tests/test_sd.c', 'tests/test_rfm.c', 'tests/test_ota_counter.c', 'tests/test_ts103481_622.c', 'tests/test_ts103481_64.c', 'tests/test_admin.c', 'tests/test_admin19.c', 'tests/pkg_text.c', 'tests/test_link.c',
  # The USAT Interpreter (TS 31.114, TS 31.113).
    'tests/test_ota.c', 'tests/test_usat_interp.c', 'tests/test_usat_admin.c', 'tests/test_usat_machine.c', 'tests/test_wipe.c', 'tests/test_aka.c', 'tests/test_lifecycle.c', 'tests/test_channels.c', 'tests/test_conf_commands.c',
    'tests/test_conf_security.c', 'tests/test_conf_pins.c', 'tests/test_conf_atr.c', 'tests/test_milenage.c', 'tests/test_sqn.c', 'tests/test_aka_milenage.c', 'tests/test_tuak.c', 'tests/test_aka_tuak.c', 'tests/test_aka_mapping.c', 'tests/test_random.c', 'tests/test_challenge.c', 'tests/test_ecies.c', 'tests/test_suci.c', 'tests/test_identity.c', 'tests/test_bertlv.c', 'tests/test_conf_bertlv.c', 'tests/test_pkg_der.c', 'tests/test_pkg_frame.c', 'tests/test_pkg_files.c', 'tests/test_pkg_sd.c', 'tests/test_pkg_t20.c', 'tests/test_ssim.c', 'tests/test_crypto_sha1.c', 'tests/test_eap.c', 'tests/test_sd.c', 'tests/test_rfm.c', 'tests/test_ota_counter.c', 'tests/test_ts103481_622.c', 'tests/test_ts103481_64.c', 'tests/test_admin.c', 'tests/test_admin19.c', 'tests/pkg_text.c', 'tests/test_link.c',
    'tests/test_conf_files.c', 'tests/test_conf_usim.c',
    # Ed25519 (RFC 8032, RFC 8410) and the masked AES and Keccak.
    'tests/test_ed25519.c', 'tests/test_mask.c', 'tests/test_mask_users.c', 'tests/test_tls_ed25519.c',
    # Triple DES (NIST SP 800-20 and SP 800-67 Rev. 2), SCP80 and the DAPs with it, S16.
    'tests/test_tdea.c',
    'tests/test_scp03_s16.c',
    # The authentication contexts and the service tables (tests/naa_image.c is their image).
    'tests/naa_image.c', 'tests/test_service_rules.c', 'tests/test_auth_contexts.c', 'tests/test_conf_nswo.c',
    # AUTS with f5* and f5** (TS 35.249), EF eAKA.
    'tests/test_aka_resync.c', 'tests/test_lke.c', 'tests/test_usat_pairing.c',
    # MIKEY and the MBMS security context.
    'tests/test_mbms.c',
    # The HPSIM (TS 31.104 v19.0.0).
    'tests/test_hpsim.c',
    # The HPSIM's poll interval item; the Pico 2's description and its silence (113, 78).
    'tests/test_hpsim_interval.c', 'tests/test_pico2_board.c',
    # UX-57: the power bench command's logic in every build (core/src/bench_power.c, which the card's library
    # holds only with the option bench_power), its scratch area against the board's memory map, and through the card with it.
    'tests/test_bench_power.c', bench_power ? [] : files('core/src/bench_power.c'),
    # The Pico 2's start on a model of the contacts; its start.c is pure code of the board's port.
    'tests/test_pico2_start.c', 'ports/pico2/start.c',
    # T = 1 on the Pico 2's contacts, the port's times and decisions (pure code) on a model of the line.
    'tests/test_pico2_t1.c', 'ports/pico2/t1_port.c',
    # The entropy source (NIST SP 800-90B) and the generator's health test (SP 800-90A r1 clause 11.3).
    'tests/test_entropy.c', 'tests/test_blinding.c',
    # UX-92: the card's self-test, its planted wrong vectors, link and bench.
    'tests/test_selftest.c',
    # The SCP03 library.
    'tests/test_scp03.c',
    'tests/test_domain.c',
    # PUT KEY and GET DATA of a profile's security domain.
    'tests/test_sd_cmd.c',
    # A security domain's data and keys.
    'tests/test_sd_perso.c', 'tests/test_ara.c', 'tests/test_ara_resident.c',
    # GET STATUS and SET STATUS.
    'tests/test_sd_status.c',
    # The privileges of a security domain.
    'tests/test_privileges.c',
    # The TLS certificate policy library.
    'tests/test_tls_policy_matrix.c',
    # A107: the policy's revocation check, on the CRLs of tools/vectors/tls_crl.py.
    'tests/test_tls_crl.c',
    # The IPAe's TLS client, on the recorded flights of tools/vectors/tls_flights.py.
    'tests/test_tls_client.c', 'tests/tls_replay.c',
    # A45, A75: DTLS 1.2 of the client, its ClientHello, cookie and retransmission timer.
    'tests/test_dtls_client.c',
    # The CoAP client (RFC 7252, RFC 7959, RFC 9175; SGP.32 v1.3 clause 6.2).
    'tests/test_coap.c',
    # A404: the CoAP server of eIM Package Injection (RFC 7252, RFC 7959, RFC 9175; SGP.32 v1.3 clause 6.2).
    'tests/test_coap_server.c',
    # A404: the ESipa seam of CoAP injection and the power cut through the package it delivers.
    'tests/test_esipa_coap_inject.c',
    # A404: session resumption of the IPAe's DTLS client, the calls it refuses and its ClientHello.
    'tests/test_tls_resume.c',
    # A75: ESipa.TransferEimPackage, the IPA's side, on tools/vectors/esipa_inject.py.
    'tests/test_esipa_inject.c',
    # ES6 UpdateMetadata through the MNO-SD
    'tests/test_sd_metadata.c',
    # The ISD-R's claims and defects, connectivity parameters, RPM
    'tests/test_connectivity.c', 'tests/test_rpm.c',
    'tests/test_store.c', 'tests/flash_model.c', 'tests/test_card_store.c', 'tests/test_host_flash.c', 'ports/host/flash.c', 'ports/host/store_cipher.c',
    'ports/host/echo.c',
    # The Pico 2's display text: pure code of the board's port, tested here.
    'tests/test_display_text.c', 'ports/pico2/display_text.c',
    'tests/test_iso_t0.c',
    # A domain's SCP03 session over T = 0, through a logical channel and an LSI.
    'tests/test_t0_wrapped.c',
    # The T = 1 block layer, the LSE base, and the procedures of TS 102 230-2 v17.5 they make runnable.
    'tests/test_iso_t1.c', 'tests/t1_terminal.c', 'tests/test_lsi.c', 'tests/test_conf_t1.c',
    # The IPAe on a scripted terminal, with a TLS stand-in that passes octets through (a test double only).
    'tests/test_ipae.c', 'tests/ipae_terminal.c', 'tests/ipae_tls_standin.c',
    # The IPAe's settings, the last MCC, the UrdOS alternatives' codec.
    'tests/test_ipae_settings.c',
    # ESipa, its binding and codec against tools/vectors/esipa.py, and end to end on the scripted terminal.
    'tests/test_esipa.c',
    # The negative suite over the IPAe, against tests/negative_reference.py.
    'tests/test_negative_ipae.c',
    # The IPAe's state changes and GetEimPackage's members against tools/vectors/ipae_w20.py.
    'tests/test_ipae_w20.c',
    # The card's TERMINATED state and its wipe (tests/test_terminate.c).
    'tests/test_terminate.c',
    # urdos/crypto_ext.h against outside implementations.
    'tests/test_crypto_ext.c',
    # INSTALL [for load] and LOAD, and the profile's PE-Application.
    'tests/test_scp11.c',
    'tests/test_casd.c',
    # The SEMS Application of GP Amendment I v1.2.
    'tests/test_sems.c',
    # The ISD-R's record and key sets on the platform.
    'tests/test_isdr_keys.c',
    'tests/test_ecasd.c',
    # The universal PIN, the security environment, the access conditions of TS 102 221 v18.4 clause 9.
    'tests/test_se.c',
    # Script chaining and the other rows of rfm.c; SCP81 on a scripted terminal.
    'tests/test_rfm_rows.c', 'tests/test_scp81.c', 'tests/scp81_terminal.c',
    # SCP82, GP Amendment M v1.0, on the scripted terminal with UDP datagrams.
    'tests/test_scp82.c',
    # The rows of the OTA cluster.
    'tests/test_ota_gaps.c',
    # The RAS polling.
    'tests/test_ras_poll.c',
    # The secure channel of TS 102 484 v11.2.
    'tests/test_sc484.c', 'tests/test_ecat.c', 'tests/test_sc484_tls.c',
    # The eUICC OS Update.
    'tests/test_osupdate.c',
    # The post-quantum part and its test signer.
    'tests/test_pq.c', 'tests/mldsa_sign.c', 'tests/test_osupdate_pq.c', 'tests/test_suci_hybrid.c',
    # The Smartcard Web Server.
    'tests/test_scws.c', 'tests/test_scws_local.c', 'tests/test_scws_tls.c', 'tests/test_scws_https.c', 'tests/test_app_ram.c',
    link_with: core,
    c_args: ['-DURDOS_TEST_RT_FIXTURE=' + (rt_fixture_src.length() > 0 ? '1' : '0')] + sgp26_args + unit_bounds,
    dependencies: host_os_libs,
    include_directories: [core_inc, host_inc, include_directories('core/src'), include_directories('ports/pico2')])
  # Under the sanitizers the run takes 774 s, past 900 s
  # beside three other builds, and 859 s run alone at a load
  # of 3 (3,973,468 checks). The limit catches a hang, so it
  # stands well clear of a slow run: 2400 s.
  #
  #
  test('core', unit, timeout: 2400)
  if host_windows
    # The programs below drive sockets, pseudo terminals and signals of a Unix system: on Windows the build is the
    # programs, the unit suite and the builder's tests, and tools/release/smoke.py runs the programs from outside.
    test('urdos build form', find_program('python3'), args: [files('tests/test_urdos_build_form.py')], timeout: 120)
    test('release notes', find_program('python3'), args: [files('tests/test_release_notes.py')], timeout: 60)
    subdir_done()
  endif

  # The fuzz target with its own generator: a short run on every build, a longer one under the sanitizers.
  fuzz = executable('urdos-fuzz', 'tests/fuzz_apdu.c', 'tests/support.c', 'tests/flash_model.c', 'ports/host/echo.c',
    'ports/host/store_cipher.c',
    link_with: core,
    include_directories: [core_inc, host_inc, include_directories('core/src')])
  # 75 s on this machine; under the sanitizers 230 s by itself and 323 s beside other work. 1200 s: under
  # the sanitizers the ciphered and tagged workstation store (design row C25) takes 12 minutes alone (739
  # s of CPU); the board keeps its store in clear and pays none of it. The whole run took 1200 s of CPU in
  # the evening, at the 3.0 GHz cap of the machine's power schedule, and met the limit; the same 20000
  # scripts run now as four parts side by side (tests/fuzz_apdu.c --range), each with the limit of 1200 s,
  # and tests/test_fuzz_parts.py holds the parts to the whole run's scripts. A part starts at a multiple
  # of 16, where the whole run takes a new card for its RFM sessions: 5008, 4992, 5008 and 4992 scripts.
  fuzz_count = 20000
  fuzz_bounds = [0, 5008, 10000, 15008, 20000]
  fuzz_parts = []
  foreach fuzz_i : [0, 1, 2, 3]
    fuzz_first = fuzz_bounds[fuzz_i].to_string()
    fuzz_last = fuzz_bounds[fuzz_i + 1].to_string()
    fuzz_parts += [fuzz_first, fuzz_last]
    test('fuzz ' + fuzz_first + '-' + fuzz_last, fuzz, args: [fuzz_count.to_string(), '--range', fuzz_first, fuzz_last], timeout: 1200)
  endforeach
  test('fuzz parts', find_program('python3'), args: [files('tests/test_fuzz_parts.py'), fuzz, fuzz_count.to_string()] + fuzz_parts, timeout: 600)


  # What the reader and the installation make of a package file; tests/test_packages.py holds it to a reading of its own.
  pkgdump = executable('urdos-pkgdump', 'tests/pkg_dump.c',
    link_with: core,
    include_directories: [core_inc])
  # A card on a profile package, for a script to talk to (tests/test_eap.py).
  pkgcard = executable('urdos-pkgcard', 'tests/pkg_card.c',
    link_with: core,
    include_directories: [core_inc, include_directories('core/src')])

  # A package installed on the store, refused late or with the power cut at every operation of the flash. The flash
  # model is built with room for a whole profile.
  pkgstore = executable('urdos-pkgstore', 'tests/pkg_store.c', 'tests/flash_model.c',
    link_with: core,
    c_args: ['-DFLASH_MODEL_BYTES=131072u'],
    include_directories: [core_inc])

  # The store's power-cut suite on the Pico 2's own store (ports/pico2/board.h), a window across
  # the flash's end cut at every operation; the flash model built with room for its 1.5 MB.
  store_board = executable('urdos-store-board', 'tests/test_store_board.c', 'tests/flash_model.c',
    link_with: core,
    c_args: ['-DFLASH_MODEL_BYTES=1572864u'],
    include_directories: [core_inc, include_directories('ports/pico2')])
  test('store board', store_board, timeout: 1200)
  # No page is lost by a refused load, on the platform layer alone.
  leak1 = executable('urdos-leak1', 'tests/test_leak1.c', 'tests/flash_model.c',
    link_with: core,
    include_directories: [core_inc])
  test('leak1', leak1, timeout: 300)
  # Three compactions cut at every flash operation and refused while powered,
  # on the store's three geometries and pages of 256 in erase units of one page. The model's
  # erase counts are per 128 octets: built larger for the 2100 erase units of 32 octets.
  leak1_cuts = executable('urdos-leak1-cuts', 'tests/test_leak1_cuts.c', 'tests/flash_model.c',
    link_with: core,
    c_args: ['-DFLASH_MODEL_BYTES=270336u'],
    include_directories: [core_inc])
  test('leak1 cuts', leak1_cuts, timeout: 1200)

  python = find_program('python3')
  # The specification library and the further profile packages (meson_options.txt): an empty option is passed empty, and
  # the test takes URDOS_SPEC_LIBRARY or URDOS_PACKAGE_SAMPLES of its run instead (tests/spec_library.py).
  spec_library = get_option('urdos_spec_library') == '' ? '' : import('fs').expanduser(get_option('urdos_spec_library'))
  spec_ts48 = spec_library == '' ? '' : spec_library / '_assets' / 'TS.48-v7.1' / 'eSIM_GTP_SAIP2.3'
  package_samples = get_option('urdos_package_samples') == '' ? '' : import('fs').expanduser(get_option('urdos_package_samples'))
  # OS update images signed by Python's cryptography, checked by the card's code and its boot code.
  osu_tool = executable('urdos-osu-tool', 'tests/osu_tool.c', 'tests/flash_model.c', link_with: core, include_directories: [core_inc])
  test('os image', python, args: [files('tests/test_os_image.py'), osu_tool, meson.current_build_dir() / 'os-image'],
    env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm'], timeout: 120)
  # Real packages installed by the card itself, against the workstation path (the specification library has them;
  # without it, or without pySim, the test counts as skipped).
  test('package-install', python,
    args: [files('tests/test_package_install.py'), urdos_mkimage, pkgstore, files('tools/upp2prov.py'),
           meson.current_build_dir() / 'package-install',
           spec_ts48, package_samples],
    # 18 of the 22 packages install with triple DES keys, each through
    # its power-cut loop (4431 cuts): 410 s on build/host and 535 s on
    # build/asan alone, the ASan run past 600 s at a load of 6: 1500 s.
    timeout: 1500)
  # IoT Minimal Profile, PE-EAP, PE-SSIM, PE-NonStandard and every warning, packages encoded by
  # pySim and asn1tools, installed by the card, with power cuts on the store (skipped without
  # pySim). The UICC EAP client of TS 102 310 v9.1 with EAP-AKA and EAP-AKA' against a server of
  # Python's hashlib, hmac and cryptography, on a profile pySim encodes (exit 77 without them).
  test('eap', python, args: [files('tests/test_eap.py'), pkgcard, urdos_mkimage, files('tools/upp2prov.py'), meson.current_build_dir() / 'eap'],
    env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm'], timeout: 300)
  test('package t20', python,
    args: [files('tests/test_pkg_t20.py'), pkgdump, pkgstore, meson.current_build_dir() / 'package-t20', urdos_mkimage,
           files('tools/upp2prov.py')],
    timeout: 900)
  # TS 31.122 v18.6 on the card with a profile, on images the test makes itself from the GSMA test profile, so
  # that the fault runner runs the profile procedures too (skipped without the packages or without pySim).
  test('ts31122 profile', python,
    args: [files('tests/conf_31122_images.py'), urdos_host, urdos_mkimage, files('tools/upp2prov.py'),
           spec_ts48,
           meson.current_build_dir() / 'ts31122'],
    timeout: 300)
  # The verdict of each test case of the format's own test specification, from its tables and the card's options,
  # which the test holds to the switches of the build (core/src/pkg_build.c, core/include/urdos/features.h).
  test('tca table', python, args: [files('tests/test_tca_table.py')], timeout: 30)
  # Release rules: no option defaults to a home path, the paths of the library come from the option or the environment
  # (tests/spec_library.py), no option carries a tag of the work that made it, no shipping file names a home folder.
  test('options and paths', python, args: [files('tests/test_options_and_paths.py'), meson.current_source_dir()], timeout: 120)
  # The multi-verification card's FCPs and EF.ARR records through pySim's own decoders (skipped without pySim).
  se_card = executable('urdos-se-card', 'tests/se_card.c', 'tests/support.c', 'tests/flash_model.c', 'ports/host/echo.c',
    'ports/host/store_cipher.c',
    link_with: core,
    include_directories: [core_inc, host_inc, include_directories('core/src')])
  test('se pysim', python, args: [files('tests/test_se_pysim.py'), se_card], timeout: 120)
  # GBA_U's second implementation, and the ISIM's GBA_U on urdos-host read back with pySim. The second
  # implementation of Ed25519 (RFC 8032's own illustration, cofactored) held to the cryptography package, and the
  # vectors of RFC 8032 clause 7.1, RFC 8410 clause 10 and FIPS 197 Appendices A and B read from the library.
  test('ed25519 reference', python, args: [files('tests/ed25519_reference.py'), spec_library,
       meson.current_source_dir() / 'tests' / 'data'], timeout: 300)
  test('aes fips197 vectors', python, args: [files('tests/aes_fips197_vectors.py'), spec_library,
       files('tests/data/aes_fips197.inc')], timeout: 120)
  # SP 800-38A Appendix F.2's six CBC examples read from the library, held to the cryptography package.
  test('aes sp800-38a vectors', python, args: [files('tests/aes_sp800_38a_vectors.py'), spec_library,
       files('tests/data/aes_cbc_sp800_38a.inc')], timeout: 120)
  # NIST SP 800-20 Appendix A and SP 800-67 Rev. 2 clause 3.3.2 read from the library, the second TDEA (tables
  # read from SP 800-67 Rev. 2) held to them and to cryptography and pycryptodome (tests/data/tdea_vectors.inc).
  test('tdea vectors', python, args: [files('tests/tdea_vectors.py'), spec_library,
       files('tests/data/tdea_vectors.inc')], timeout: 600)
  test('gba reference', python, args: [files('tests/gba_reference.py'), files('tests/data/gba_custom.inc')], timeout: 60)
  test('resync reference', python, args: [files('tests/resync_reference.py'), files('tests/data/resync_custom.inc')], timeout: 120)
  # The second implementation of ML-KEM and ML-DSA held to NIST's ACVP vectors and OpenSSL.
  test('pq reference', python, args: [files('tests/test_pq_reference.py')], timeout: 600)
  test('suci sidf', python, args: [files('tests/suci_sidf.py'), files('tests/data/suci_hybrid.inc')], timeout: 300)
  test('lke reference', python, args: [files('tests/lke_reference.py'), files('tests/data/lke_custom.inc')], timeout: 60)
  # MIKEY and the MBMS messages a second time (Python's hmac, hashlib and the cryptography package's AES).
  test('mbms reference', python, args: [files('tests/mbms_reference.py'), files('tests/data/mbms_custom.inc')], timeout: 60)
  # The HPSIM's challenges by the second Milenage, and its two tables against the library's pages.
  test('hpsim reference', python, args: [files('tests/hpsim_reference.py'), files('tests/data/hpsim_custom.inc')], timeout: 60)
  test('hpsim tables', python, args: [files('tests/hpsim_tables.py'), spec_library,
                                      files('core/include/urdos/hpsim.h'), files('tests/support.c')], timeout: 30)
  test('isim sw table', python, args: [files('tests/isim_sw_table.py'), spec_library, files('tests/support.c')], timeout: 30)
  test('gba host', python,
    args: [files('tests/test_gba_host.py'), urdos_host, urdos_mkimage, files('tools/upp2prov.py'),
           spec_ts48,
           meson.current_build_dir() / 'gba-host'],
    timeout: 300)
  # C29: the procedure tables of design/procedures/ held to the code and to the recorded SGP.33-1 runs.
  test('procedures', python, args: [files('tests/test_procedures.py')], timeout: 300)
  # docs/entropy-source.md answers every documentation requirement of NIST SP 800-90B clauses 3.2 and 4.3.
  test('entropy doc', python, args: [files('tests/test_entropy_doc.py'), files('docs/entropy-source.md')], timeout: 60)
  # tools/uf2.py's board layout, held in memory (no UF2 made).
  test('uf2 layout', python, args: [files('tests/test_uf2.py')], timeout: 120)
  # urdos-build, every refusal by its clause, a whole build of the example held to urdos-mkimage
  # --platform and os_image.py's check, the board file in memory only; 77 without the SGP.26 certificates.
  test('urdos build', python, args: [files('tests/test_urdos_build.py'), urdos_mkimage, urdos_host, meson.current_build_dir() / 'urdos-build'],
       timeout: 600, depends: urdos_mkimage_bare,
       env: ['URDOS_BUILD_APPLICATIONS=' + ','.join((get_option('scws_local') ? ['scws_local'] : []) +
             (get_option('usat_interpreter') ? ['usat_interpreter'] : []) + (get_option('ecat') ? ['ecat'] : []))])
  # UX-93: the identity born on the card, end to end through urdos-build and urdos-host; the
  # requests verified by OpenSSL, a test PKI made at each run (no GSMA key or certificate).
  test('card identity', python, args: [files('tests/test_card_identity.py'), urdos_mkimage, urdos_host, meson.current_build_dir() / 'card-identity'],
       timeout: 600)
# urdos-build's surfaces (library API, --json, --cmd, --stdin, the GUI's backend) and ISD-R keys.
test('urdos build surfaces', python, args: [files('tests/test_urdos_build_surfaces.py'), urdos_mkimage, urdos_host, meson.current_build_dir() / 'urdos-build-surfaces'],
       timeout: 600)
# The YggdraSIM plugin. Part 1, the card's life through the plugin; part 2, the plugin inside YggdraSIM
# ($YGGDRASIM_TREE with the plugin's hook, else 77) with one SCP03 shell session. The vpcd and usb modes
# on the real things are integrations/yggdrasim/tests/test_live_modes.py, not registered (marked).
test('yggdrasim plugin', python, args: [files('integrations/yggdrasim/tests/test_plugin.py'), urdos_mkimage, urdos_host,
     meson.current_build_dir() / 'yggdrasim-plugin', 'card'], env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm'], timeout: 1800)
test('yggdrasim plugin in yggdrasim', python, args: [files('integrations/yggdrasim/tests/test_plugin.py'), urdos_mkimage, urdos_host,
     meson.current_build_dir() / 'yggdrasim-plugin-ygg', 'yggdrasim'], env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm'], timeout: 1800)
  # SHA-1, HMAC over pieces and RFC 4187's PRF, the vectors made again from hashlib and hmac. The encrypted Device
  # Change data of SGP.22 v3.1 clause 5.7.27 (tests/test_rsp_v3.c): its vectors made again by pySim's server side
  # and the text model of tools/vectors/bsp.py, each request read by asn1tools (exit 77 without pySim).
  test('dc vectors', python, args: [files('tools/vectors/dc_encrypted.py'), '--check', meson.current_source_dir() / 'tests' / 'vectors' / 'dc_encrypted.inc'],
       timeout: 120)
  test('sha1 vectors', python, args: [files('tools/vectors/crypto_sha1.py'), '--check', meson.current_source_dir() / 'tests' / 'vectors' / 'crypto_sha1.inc'],
    timeout: 60)
  test('ts103481 table', python, args: [files('tests/test_ts103481_table.py')], timeout: 30)
  # The writers of the OTA counters, by a scan of the sources.
  test('ota counter writers', python, args: [files('tests/test_ota_counter_writers.py')], timeout: 30)
  # No switch of the RAS polling but the domains' own setting, by a scan of the sources.
  test('ras poll switches', python, args: [files('tests/test_ras_poll_switches.py')], timeout: 30)
  # The LwM2M UICC Application's packets made again by tests/lwm2m_reference.py, held to its vectors.
  test('lwm2m vectors', python, args: [files('tests/lwm2m_reference.py'), meson.current_source_dir() / 'tests' / 'data' / 'lwm2m_vectors.inc'],
    timeout: 60)
  # The PKCS#15 files of Core V1.2.2 Appendix G (tools/lwm2m_pkcs15.py) decoded by asn1tools (77 without it).
  test('lwm2m pkcs15', python, args: [files('tests/test_lwm2m_pkcs15.py')], timeout: 60)
  # The PKCS#15 files of tools/lwm2m_pkcs15.py and tools/seac_arf.py and SEAC's Annex C decoded
  # under PKCS #15 v1.1's own ASN.1 by asn1tools (77 without it or without the library).
  test('pkcs15 asn1', python, args: [files('tests/test_pkcs15_asn1.py')], timeout: 120)
  # SCP81 against a RAS that is not ours (Python's ssl with OpenSSL's PSK suites, Python's HTTP parser),
  # and the SCP81 vectors made again by dnspython, http.client, hashlib and cryptography (77 without them).
  scp81_probe = executable('urdos-scp81-probe', 'tests/scp81_probe.c', 'tests/scp81_terminal.c', 'tests/support.c',
    'tests/flash_model.c', 'tests/test_tables.c', 'ports/host/flash.c', 'ports/host/store_cipher.c', 'ports/host/echo.c',
    link_with: core,
    include_directories: [core_inc, host_inc, include_directories('core/src'), include_directories('tests')])
  test('scp81 live', python, args: [files('tests/scp81_ras.py'), scp81_probe],
    env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm'], timeout: 600)
  # SCP82 (GP Amendment M v1.0) against a RAS that is not ours: DTLS 1.2 with the PSK of RFC 4279 on Python's
  # cryptography, a CoAP codec of its own, and OpenSSL's s_server for the handshake (77 without cryptography).
  scp82_probe = executable('urdos-scp82-probe', 'tests/scp82_probe.c', 'tests/scp81_terminal.c', 'tests/support.c',
    'tests/flash_model.c', 'tests/test_tables.c', 'ports/host/flash.c', 'ports/host/store_cipher.c', 'ports/host/echo.c',
    link_with: core,
    include_directories: [core_inc, host_inc, include_directories('core/src'), include_directories('tests')])
  # The build's applet_runtime given, since GET DATA '66' is shorter without the runtime (UD-24).
  test('scp82 live', python, args: [files('tests/scp82_ras.py'), scp82_probe],
    env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm', 'URDOS_APPLET_RUNTIME=' + (applet_runtime ? '1' : '0')], timeout: 600)
  # SEMS_PULL_KEY's response and the key set it wrote, checked as Figure 4-8's off-card entity does (cryptography).
  test('sems reference', python, args: [files('tests/sems_reference.py'), unit],
    env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm'], timeout: 600)
  test('scp81 vectors', python, args: [files('tools/vectors/scp81_vectors.py'), '--check', meson.current_source_dir() / 'tests' / 'vectors' / 'scp81_vectors.inc'],
    env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm'], timeout: 60)
  # SCP03 with pySim as the host. The secure channel alone as a card on the standard input;
  # pySim's own unit test vectors replayed, and sessions at every key length, every "i" and every
  # security level (skipped without a Python that has pySim; the script looks for one itself).
  scp03_card = executable('urdos-scp03-card', 'tests/scp03_card.c',
    link_with: core,
    include_directories: [core_inc])
  # The card's CAT_TP engine held to TS 102 127's state tables by a peer of the tests' own.
  cattp_drive = executable('urdos-cattp-drive', 'tests/cattp_drive.c',
    link_with: core,
    include_directories: [core_inc])
  test('cattp peer', python, args: [files('tests/cattp_peer.py'), cattp_drive], timeout: 120)
  # The secure channel of TS 102 484 v11.2 against a terminal endpoint of our own in Python
  # (cryptography); the card is the reference image on a line protocol (skipped without cryptography).
  sc484_card = executable('urdos-sc484-card', 'tests/sc484_card.c', 'tests/support.c', 'tests/flash_model.c', 'ports/host/echo.c',
    'ports/host/store_cipher.c',
    link_with: core,
    include_directories: [core_inc, host_inc, include_directories('core/src')])
  # And its TLS 1.1 against Python's ssl (OpenSSL) set to TLS 1.1 (skipped where that OpenSSL has no TLS 1.1).
  sc484_tls_card = executable('urdos-sc484-tls-card', 'tests/sc484_tls_card.c',
    link_with: core,
    include_directories: [core_inc])
  test('sc484 tls', python, args: [files('tests/sc484_tls_peer.py'), sc484_tls_card], timeout: 300)
  # The same layer at the versions of OMA SCWS V1.2.1 clause 12.1 (TLS 1.0, 1.1, 1.2) against Python's ssl.
  scws_tls_card = executable('urdos-scws-tls-card', 'tests/scws_tls_card.c',
    link_with: core,
    include_directories: [core_inc])
  test('scws tls', python, args: [files('tests/scws_tls_peer.py'), scws_tls_card], timeout: 300,
    env: ['URDOS_SCWS_TLS_LEGACY=' + (get_option('scws_tls_legacy') ? '1' : '0')])
  # The SCWS's card administration agent over SCP81 with that TLS against Python's ssl at TLS 1.0, 1.1, 1.2.
  scws_agent_probe = executable('urdos-scws-agent-probe', 'tests/scws_agent_probe.c', 'tests/scp81_terminal.c', 'tests/support.c',
    'tests/flash_model.c', 'tests/test_tables.c', 'ports/host/flash.c', 'ports/host/store_cipher.c', 'ports/host/echo.c',
    link_with: core,
    include_directories: [core_inc, host_inc, include_directories('core/src'), include_directories('tests')])
  test('scws agent live', python, args: [files('tests/scws_agent_ras.py'), scws_agent_probe],
    env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm', 'URDOS_SCWS_TLS_LEGACY=' + (get_option('scws_tls_legacy') ? '1' : '0')], timeout: 600)
  # The local server, HTTP and HTTPS through a terminal in UICC Server Mode, against Python's http.client and ssl.
  scws_https_probe = executable('urdos-scws-https-probe', 'tests/scws_https_probe.c', 'tests/support.c',
    'tests/flash_model.c', 'tests/test_tables.c', 'ports/host/flash.c', 'ports/host/store_cipher.c', 'ports/host/echo.c',
    link_with: core,
    include_directories: [core_inc, host_inc, include_directories('core/src'), include_directories('tests')])
  # Only in a build with the local server (meson option scws_local).
  if get_option('scws_local')
    test('scws https live', python, args: [files('tests/scws_https_client.py'), scws_https_probe],
      env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm', 'URDOS_SCWS_TLS_LEGACY=' + (get_option('scws_tls_legacy') ? '1' : '0')], timeout: 600)
  endif
  test('sc484 terminal', python, args: [files('tests/sc484_terminal.py'), sc484_card, files('tests/test_sc484.c')], timeout: 120,
    env: ['URDOS_ECAT=' + (get_option('ecat') ? '1' : '0')])
  test('scp03 host', python,
    args: [files('tools/vectors/scp03_pysim.py'), scp03_card, files('tests/vectors/scp03_pysim.inc')],
    timeout: 300)
  # A42: pySim in S16 mode (GP Amendment D v1.2) against the test card, and tests/vectors/scp03_s16.inc.
  test('scp03 s16 host', python,
    args: [files('tools/vectors/scp03_s16.py'), scp03_card, files('tests/vectors/scp03_s16.inc')],
    env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm'], timeout: 300)
  # The IPAe's TLS client against servers on the loopback that are not ours (OpenSSL's s_server, Python's ssl)
  # and the scripted server of tools/vectors/tls_flights.py, which writes the flights the unit tests replay.
  tls_probe = executable('urdos-tls-probe', 'tests/tls_probe.c',
    link_with: core,
    include_directories: [core_inc])
  # Every cut of the server's octets, for each recorded flight that opens a session (tests/tls_cuts.c).
  tls_cuts = executable('urdos-tls-cuts', 'tests/tls_cuts.c', 'tests/tls_replay.c',
    link_with: core,
    include_directories: [core_inc, include_directories('tests')])
  test('tls cuts', tls_cuts, timeout: 900)
  # The flights the unit tests replay, recorded again: they have to be the ones in the file (skipped without cryptography).
  test('tls flights', python,
    args: [files('tools/vectors/tls_flights.py'), 'check', tls_probe, files('tests/vectors/tls_flights.inc')],
    env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm'],
    timeout: 600)
  # A107: the policy's CRLs on the wire, the probe against Python's ssl (certificate_revoked read by it).
  test('tls crl live', python,
    args: [files('tests/test_tls_crl_live.py'), tls_probe, meson.current_build_dir() / 'tls-crl-live'],
    env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm'],
    timeout: 120)
  # TLS 1.3 against s_server and Python's ssl, the downgrade sentinel against the scripted server.
  test('tls13 live', python,
    args: [files('tests/test_tls13_live.py'), tls_probe, meson.current_build_dir() / 'tls13-live'],
    env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm'],
    timeout: 300)
  # A45, A75: DTLS 1.2 against s_server -dtls1_2 and tests/dtls_peer.py (RFC 6347, RFC 9146).
  test('dtls live', python,
    args: [files('tests/test_dtls_live.py'), tls_probe, meson.current_build_dir() / 'dtls-live'],
    env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm'],
    timeout: 300)
  # A45, A75: ESipa over CoAP (core/src/coap.c) over DTLS against tests/coap_peer.py.
  test('coap live', python,
    args: [files('tests/test_coap_live.py'), tls_probe, meson.current_build_dir() / 'coap-live'],
    env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm'],
    timeout: 300)
  # The outside references: OpenSSL's s_server and s_client, Python's ssl, both ways (skipped without openssl).
  test('tls live', python,
    args: [files('tools/vectors/tls_flights.py'), 'live', tls_probe],
    env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm'],
    timeout: 600)
  test('image', python,
    args: [files('tests/test_image.py'), urdos_mkimage, urdos_host, meson.current_source_dir() / 'tests' / 'data'],
    timeout: 60)
  # Design row C25: the store's tag and its keys against their second implementation, and every page of a flash file held to it.
  test('store tags', python,
    args: [files('tests/store_tag_reference.py'), meson.current_source_dir() / 'tests' / 'data' / 'store_tag.inc'],
    timeout: 60)
  # SEAC's Annex C read from the library and held to tests/data/seac_arf.inc (77 without the library); the ARF
  # and the ARA-M through urdos-mkimage and urdos-host --t1, against tests/test_seac.py's own reader and encoder.
  test('seac arf vectors', python, args: [files('tools/seac_arf.py'), '--compare', meson.current_source_dir() / 'tests' / 'data' / 'seac_arf.inc'],
    timeout: 60)
  test('seac through the image', python,
    args: [files('tests/test_seac.py'), urdos_mkimage, urdos_host, meson.current_source_dir() / 'tests' / 'data',
           meson.current_build_dir() / 'seac'],
    env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm'], timeout: 300)
  # urdos-host --firmware, the OS update's region beside the store.
  test('host firmware', python,
    args: [files('tests/test_host_firmware.py'), urdos_mkimage, urdos_host, meson.current_source_dir() / 'tests' / 'data',
           meson.current_build_dir() / 'host-firmware', urdos_host_hybrid],
    timeout: 300)
  test('store tags on a flash', python,
    args: [files('tests/test_store_tags.py'), urdos_mkimage, urdos_host, meson.current_source_dir() / 'tests' / 'data'],
    timeout: 120)
  test('endpoint', python,
    args: [files('tests/test_endpoint.py'), urdos_host, urdos_mkimage, meson.current_source_dir() / 'tests' / 'data'],
    timeout: 30)
  # T = 1, the LSIs and extended length through the virtual reader, with pySim's transport layer.
  test('t1 vpcd', python,
    args: [files('tests/test_t1_vpcd.py'), urdos_host, urdos_mkimage, meson.current_source_dir() / 'tests' / 'data'],
    env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm'],
    timeout: 60)
  # The link of docs/usb-link.md: the same reader session with the card in a second process that plays the board,
  # and the host's end against a board played here that fails in each phase of an exchange.
  test('endpoint through the link', python,
    args: [files('tests/test_endpoint.py'), urdos_host, urdos_mkimage, meson.current_source_dir() / 'tests' / 'data', '--through-link'],
    timeout: 30)
  # The IPA's own functions of SGP.32 v1.3 through urdos-host, each answer held to asn1tools (skipped without
  # asn1tools, pySim's module or the SGP.26 certificates; tools/check.sh would run it with the pySim Python).
  test('psmo host', python,
    args: [files('tests/test_psmo_host.py'), urdos_mkimage, urdos_host, meson.current_build_dir() / 'psmo-host'],
    timeout: 120)
  # D9 (a): the SEMS Application's credentials from the image's script.
  test('sems provision', python,
    args: [files('tests/test_sems_provision.py'), urdos_mkimage, urdos_host, meson.current_build_dir() / 'sems-provision'],
    env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm'], timeout: 120)
  # The ISD-A and SCP03 with the profile's security domains through pySim, as tools/check.sh
  # runs them, here too so that a meson run reaches them (the planted faults' rows
  # name test_isd_a and test_domain_scp03). Exit 77 without pySim or the SGP.26 certificates.
  test('isd-a', python,
    args: [files('tests/test_isd_a.py'), urdos_mkimage, urdos_host, meson.current_build_dir() / 'isd-a'],
    env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm', 'TMPDIR=' + meson.current_build_dir()], timeout: 600)
  # The ISD-R's key sets, SCP03 and SCP80 with them, the ES10 side unchanged.
  test('isdr keys', python,
    args: [files('tests/test_isdr_keys.py'), urdos_mkimage, urdos_host, meson.current_build_dir() / 'isdr-keys'],
    env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm', 'TMPDIR=' + meson.current_build_dir()], timeout: 600)
  test('domain scp03', python,
    args: [files('tests/test_domain_scp03.py'), urdos_mkimage, urdos_host, meson.current_build_dir() / 'domain-scp03'],
    env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm', 'TMPDIR=' + meson.current_build_dir()], timeout: 600)
  # A domain's data and keys
  # through pySim over SCP03: '67', '66', the FCI, PUT KEY, STORE DATA's DGIs, '7F0D' and an RSA
  # key, each answer read by pySim's GlobalPlatform code (exit 77 without pySim). The
  # build's applet_runtime given: without the runtime the '66' has no Card/Chip Details (UD-24).
  test('sd perso', python,
    args: [files('tests/test_sd_pysim.py'), urdos_mkimage, urdos_host, meson.current_build_dir() / 'sd-perso'],
    env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm', 'TMPDIR=' + meson.current_build_dir(),
          'URDOS_APPLET_RUNTIME=' + (applet_runtime ? '1' : '0')], timeout: 300)
  # A102: SCP11b with the MNO-SD, Python's cryptography and pySim as the off-card entity.
  test('scp11', python,
    args: [files('tests/test_scp11.py'), urdos_mkimage, urdos_host, meson.current_build_dir() / 'scp11'],
    env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm', 'TMPDIR=' + meson.current_build_dir()], timeout: 300)
  # A package's ARA-M and ARA-C (PE-Application) through tools/upp2prov.py,
  # urdos-mkimage and urdos-host (77 without pySim or the library's TS.48 package).
  test('upp ara', python,
    args: [files('tests/test_upp_ara.py'), urdos_mkimage, urdos_host, meson.current_build_dir() / 'upp-ara'],
    env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm', 'TMPDIR=' + meson.current_build_dir()], timeout: 600)
  # A package's PIN attributes, a DF link and shared PINs, by the workstation path
  # and the card's own interpreter (77 without pySim or the library's TS.48 package).
  test('upp pins', python,
    args: [files('tests/test_upp_pins.py'), spec_ts48 == '' ? '' : spec_ts48 / 'TS48 V7.0 eSIM_GTP_SAIP2.3_NoBERTLV_NoRAMRFM.rename2der',
           urdos_mkimage, urdos_host, meson.current_build_dir() / 'upp-pins'],
    env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm', 'TMPDIR=' + meson.current_build_dir()], timeout: 900)
  test('link', python,
    args: [files('tests/test_link.py'), urdos_host, urdos_mkimage, meson.current_source_dir() / 'tests' / 'data'],
    timeout: 60)
  # UX-92: the self-test against verifiers that lie (tests/test_selftest_liars.c, each verifier wrapped), its
  # vectors against their script (tools/vectors/selftest.py), and urdos-host --self-test on the workstation's card,
  # over the link to a second urdos-host and from a board that reports failures (tests/test_selftest_host.py).
  if host_machine.system() != 'darwin'  # Apple's linker has no --wrap
    selftest_liars = executable('urdos-selftest-liars', 'tests/test_selftest_liars.c',
      link_with: core,
      include_directories: [core_inc],
      link_args: ['-Wl,--wrap=urdos_ec_verify', '-Wl,--wrap=urdos_ed25519_verify', '-Wl,--wrap=urdos_mldsa_verify',
                  '-Wl,--wrap=urdos_mlkem_encaps', '-Wl,--wrap=urdos_aes_set_key', '-Wl,--wrap=urdos_aes_cbc',
                  '-Wl,--wrap=urdos_random_self_test', '-Wl,--wrap=urdos_entropy_start'])
    test('selftest liars', selftest_liars, timeout: 300)
  endif
  test('selftest vectors', python, args: [files('tools/vectors/selftest.py'), '--check'], timeout: 60)
  test('selftest host', python,
    args: [files('tests/test_selftest_host.py'), urdos_host, urdos_mkimage, meson.current_source_dir() / 'tests' / 'data'],
    timeout: 300)
  # A TERMINATED card on the workstation's model of the board gives no
  # ATR (tests/test_board_silent.py).
  test('board silent', python,
    args: [files('tests/test_board_silent.py'), urdos_host, urdos_mkimage, meson.current_source_dir() / 'tests' / 'data',
           meson.current_build_dir() / 'board-silent'],
    timeout: 120)
  # tools/stack_depth.py's chained items (an applet's turn on the Pico 2's deepest chain).
  test('stack depth', python, args: [files('tests/test_stack_depth.py')], timeout: 60)
  # The table of the targets of calls through a pointer
  # (tools/stack_targets.py's reading of the dumps, the rows it makes).
  test('stack targets', python, args: [files('tests/test_stack_targets.py')], timeout: 60)
  # UrdOS reaches the applet runtime through core/include/urdos/applet_rt.h only. The card's
  # library given, so that exactly one implementation is held to be linked; with the runtime of
  # subprojects/urdos-rt also its library and UrdOS's own (the card's and the crypto library's),
  # so that its calls are read from what it compiled; the whole runtime, without --partial.
  seam_args = [files('tools/applet_rt_seam.py'), meson.current_source_dir(), '--card-lib', core]
  if rt_kind == 'subproject'
    seam_args += ['--runtime-lib', rt_lib, '--urdos-lib', core_base, '--urdos-lib', crypto, '--urdos-lib', crypto_rsa]
  endif
  test('applet runtime seam', python, args: seam_args, timeout: 300)
  # The seam's check on a tree of its own, with a miss of each kind planted.
  test('applet runtime seam planted', python, args: [files('tests/test_applet_rt_seam.py')], timeout: 120)
  # What tools/size_report.py counts as the card's library and as the runtime on a map the test writes.
  test('size report parts', python, args: [files('tests/test_size_report.py')], timeout: 30)
  # The runtime as a subproject, in a copy of the tree with the dummy runtime of
  # tests/fixtures/urdos-rt-dummy, its faults planted (tests/test_rt_subproject.py). The copy builds the card and the unit
  # program once (about ten minutes at two jobs), so the test runs in the plain build with the runtime on only, and the
  # copy, which leaves the script out, does not run it again.
  if get_option('b_sanitize') == 'none' and applet_runtime and fs.is_file('tests/test_rt_subproject.py')
    test('applet runtime subproject', python,
      args: [files('tests/test_rt_subproject.py'), meson.current_source_dir(), meson.current_build_dir() / 'rt-subproject'],
      env: ['PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm'], timeout: 2400)
  endif
  # The package interpreter under packages that are nearly right, whole and in
  # pieces (tests/fuzz_package.c). It needs no applet runtime.
  fuzz_package = executable('urdos-fuzz-package', 'tests/fuzz_package.c', 'tests/pkg_text.c',
    link_with: core,
    include_directories: [core_inc])
  test('fuzz-package', fuzz_package, args: ['20000'], timeout: 300)
  # The applet toolchain: its C11 programs and their tests, in a workstation build whose runtime is the
  # subproject, whose shared model of the toolchain they build against; never in a cross build and never
  # with the runtime off. A package joins by its folder toolchain/<ID>/, its tests by toolchain/tests/<ID>/
  # and <ID>-unit/ (toolchain/meson.build). With no package there, nothing is compiled.
  if rt_kind == 'subproject' and fs.is_file('toolchain/meson.build')
    subdir('toolchain')
  endif
  # The store's first public format, version 3, frozen as byte images on the three geometries of the
  # power-cut suite (tests/data/store-v3, made by tools/store_v3_images.py through `urdos-store-v3
  # --make`, never by the gate): every build mounts and reads them, and writes on them with a cut at each
  # flash operation. The flash model is built large enough that it counts the erases of each of the 5,483
  # erase units of the largest image (tests/flash_model.h FLASH_MODEL_UNITS, a unit for every 128 octets).
  store_v3 = executable('urdos-store-v3', 'tests/test_store_v3.c', 'tests/flash_model.c',
    'ports/host/provision.c', 'ports/host/package.c', host_os, 'ports/host/storage.c', 'ports/host/flash.c', 'ports/host/slot.c', 'ports/host/store_cipher.c',
    'ports/host/slot_ipae.c',
    dependencies: host_os_libs,
    link_with: core,
    c_args: ['-DFLASH_MODEL_BYTES=704512u'],
    include_directories: [core_inc, host_inc])
  test('store v3 frozen', store_v3, args: [meson.current_source_dir() / 'tests' / 'data' / 'store-v3'], timeout: 1200)
endif

# The applet runtime's work room, the option applet_rt_work, is at
# least 36864 octets (32767 + 4096); only the subproject's runtime
# reads it, through urdos-seam above. Refused in every build, so
# that a figure below the floor is never configured for later.
if get_option('applet_rt_work') < 36864
  error('the option applet_rt_work is ' + get_option('applet_rt_work').to_string() + ' octets; the applet runtime\'s work room is at least 36864')
endif
if not meson.is_cross_build()
  # The fields of urdos-build's window against the keys the reader takes, and the change of one setting in a file.
  test('urdos build form', python, args: [files('tests/test_urdos_build_form.py')], timeout: 120)
  # The notes a release page takes from its tag, and the workflow that publishes it (docs/releasing.md).
  test('release notes', python, args: [files('tests/test_release_notes.py')], timeout: 60)
endif
