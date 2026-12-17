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

/* UrdOS tests: the vectors of tests/test_e4e.c. Written by tools/vectors/enterprise.py from pySim's SGP.22 v3 module; not edited by hand. */

typedef struct { const char *name; unsigned function; const char *hex; } vec_e4e_request;
static const vec_e4e_request VEC_E4E_REQUESTS[] = {
    { "START_DOWNLOAD", 0u, "E422A020801E3124736D64702E6578616D706C652E74657374244D41544348494E472D31" },
    { "START_DOWNLOAD_EMPTY", 0u, "E404A0028000" },
    { "CONFIRM_DOWNLOAD", 1u, "E410A10E8000810431323334820435363738" },
    { "CONFIRM_DOWNLOAD_BARE", 1u, "E402A100" },
    { "LIST_PROFILES", 2u, "E4028200" },
    { "ENABLE_PROFILE_2", 3u, "E40EA30C5A0A988802214365870931F1" },
    { "ENABLE_PROFILE_1", 3u, "E40EA30C5A0A988802214365870921F3" },
    { "ENABLE_PROFILE_NONE", 3u, "E40EA30C5A0A98880221436587090000" },
    { "DISABLE_PROFILE_1", 4u, "E40EA40C5A0A988802214365870921F3" },
    { "DISABLE_PROFILE_2", 4u, "E40EA40C5A0A988802214365870931F1" },
    { "DELETE_PROFILE_2", 5u, "E40EA50C5A0A988802214365870931F1" },
    { "DELETE_PROFILE_1", 5u, "E414A5125A0A988802214365870921F3810431323334" },
    { "EUICC_MEM_RESET", 6u, "E402A600" },
    { "EUICC_MEM_RESET_PIN", 6u, "E40CA60A80083132333435363738" },
    { "CHANGE_CONFIRMATION_PIN", 7u, "E40B8709313233343B35363738" },
    { "SET_RPM_ALLOW", 8u, "E4038801FF" },
    { "POLL_RPM_PACKAGE", 9u, "E40EA90C5A0A988802214365870921F3" },
    { "POLL_RPM_PACKAGE_ALL", 9u, "E402A900" },
    { "CONFIRM_RPM_PACKAGE", 10u, "E402AA00" },
    { "CANCEL_SESSION", 11u, "E4028B00" },
};
static const unsigned VEC_E4E_REQUESTS_COUNT = 20u;

typedef struct { unsigned result; unsigned response; const char *hex; } vec_e4e_response;
static const vec_e4e_response VEC_E4E_RESPONSES[] = {
    { 0u, 255u, "E403800100" },
    { 1u, 255u, "E403800101" },
    { 2u, 255u, "E403800102" },
    { 3u, 255u, "E403800103" },
    { 4u, 255u, "E403800104" },
    { 5u, 255u, "E403800105" },
    { 6u, 255u, "E403800106" },
    { 7u, 255u, "E403800107" },
    { 8u, 255u, "E403800108" },
    { 9u, 255u, "E403800109" },
    { 10u, 255u, "E40380010A" },
    { 11u, 255u, "E40380010B" },
    { 12u, 255u, "E40380010C" },
    { 13u, 255u, "E40380010D" },
    { 127u, 255u, "E40380017F" },
    { 0u, 3u, "E407800100A102A300" },
    { 0u, 3u, "E452800100A14DA34B30335A0A988802214365870921F39F70010191104578616D706C652050726F7669646572920F4578616D706C652050726F66696C6530145A0A988802214365870931F19F70010091009200" },
};
static const unsigned VEC_E4E_RESPONSES_COUNT = 17u;

/* E4EResultCode as the module names it, in its order of values. */
static const unsigned VEC_E4E_RESULT_CODES[] = {
    0u, 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 11u, 12u, 13u, 127u,
};
static const unsigned VEC_E4E_RESULT_CODES_COUNT = 15u;
