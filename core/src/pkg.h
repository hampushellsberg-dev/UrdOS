/* SPDX-License-Identifier: GPL-3.0-or-later
 * -----------------------------------------------------------------------------
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 *
 * Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
 * -------------------------------------------------------------------------- */

/* UrdOS: what the parts of the package interpreter share (core/src/pkg_*.c). */
#ifndef URDOS_PKG_H
#define URDOS_PKG_H

#include "urdos/package.h"

/* ---- pkg_install.c ---- */

/* The installation ends here with this status. Always URDOS_DER_STOP. */
urdos_der_verdict urdos_pkg_give_up(urdos_install *install, uint16_t status);
/*
 * A status for the element at hand, by the table of clause 8.11. True when the installation
 * goes on; the rest of the element is then passed over.
 */
bool urdos_pkg_answer(urdos_install *install, uint16_t status);
/* A warning that leaves the element as it is: one file of it was not made. */
void urdos_pkg_warn(urdos_install *install, uint16_t status);
/*
 * A status with its additional-information, by the table of clause 8.11, about a part of the element: true when the
 * installation goes on, with the rest of the element still read and made (no passing over it).
 */
bool urdos_pkg_answer_part(urdos_install *install, uint16_t status, uint8_t additional);

/* ---- pkg_files.c: the elements that make files ---- */

/* Whether an element is carried by a template (clause 8.3.4). */
bool urdos_pkg_template_element(uint8_t element);
void urdos_pkg_files_begin(urdos_install *install);
/* An element's body begins (its header is read). */
void urdos_pkg_files_element(urdos_install *install);
urdos_der_verdict urdos_pkg_template_event(urdos_install *install, const urdos_der_event *event);
urdos_der_verdict urdos_pkg_template_ends(urdos_install *install);
urdos_der_verdict urdos_pkg_generic_event(urdos_install *install, const urdos_der_event *event);
urdos_der_verdict urdos_pkg_generic_ends(urdos_install *install);
/* A path of file identifiers from the MF as an element gives one (an application by its temporary identifier); NONE when nothing is there. */
urdos_node urdos_pkg_resolve(urdos_install *install, const uint8_t *path, uint8_t len);
/*
 * An IoT Minimal Profile's MF as its template has it, made for PUK and PIN codes that come before PE-IoT (TCA
 * v3.4.1 clauses 8.5.1 and 8.5.2), and the PIN context set to it. False when the installation has ended.
 */
bool urdos_pkg_iot_mf(urdos_install *install);

/* ---- pkg_secrets.c: PIN codes, PUK codes, the parameters of an authentication algorithm ---- */

void urdos_pkg_secrets_begin(urdos_install *install);
void urdos_pkg_secrets_element(urdos_install *install);
urdos_der_verdict urdos_pkg_pin_event(urdos_install *install, const urdos_der_event *event);
urdos_der_verdict urdos_pkg_pin_ends(urdos_install *install);
urdos_der_verdict urdos_pkg_puk_event(urdos_install *install, const urdos_der_event *event);
urdos_der_verdict urdos_pkg_puk_ends(urdos_install *install);
urdos_der_verdict urdos_pkg_aka_event(urdos_install *install, const urdos_der_event *event);
urdos_der_verdict urdos_pkg_aka_ends(urdos_install *install);
/*
 * A directory was made: every global PIN its PIN status template names has to be there
 * (clause 8.11, pin-code-missing), unless the element is the one that makes the MF; a local PIN
 * it names may come with the PIN codes that follow. False when the installation has ended.
 */
bool urdos_pkg_directory_made(urdos_install *install, urdos_node directory);
/* The package ends: no directory may be left with a PIN it names and nobody gave. False when the installation has ended. */
bool urdos_pkg_pins_complete(urdos_install *install);
/*
 * An IoT Minimal Profile ends: the default PIN1 of the MF and of the ADF USIM, and ADM1 at random and blocked,
 * where the package gave none (TCA v3.4.1 clause 8.5.1, page 53). False when the installation has ended.
 */
bool urdos_pkg_iot_codes(urdos_install *install);

/* ---- pkg_sd.c: the security domains with their key sets, the RFM instances ---- */

void urdos_pkg_sd_begin(urdos_install *install);
void urdos_pkg_sd_element(urdos_install *install);
urdos_der_verdict urdos_pkg_sd_event(urdos_install *install, const urdos_der_event *event);
urdos_der_verdict urdos_pkg_sd_ends(urdos_install *install);
urdos_der_verdict urdos_pkg_rfm_event(urdos_install *install, const urdos_der_event *event);
urdos_der_verdict urdos_pkg_rfm_ends(urdos_install *install);

/* ---- pkg_app.c: PE-Application ---- */

void urdos_pkg_app_begin(urdos_install *install);
/* The element's body begins (its header is read): false when the installation has ended. */
bool urdos_pkg_app_element(urdos_install *install);
urdos_der_verdict urdos_pkg_app_event(urdos_install *install, const urdos_der_event *event);
urdos_der_verdict urdos_pkg_app_ends(urdos_install *install);

#endif
