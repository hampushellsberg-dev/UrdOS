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

/* Written by tools/vectors/entropy_cutoffs.py; do not edit. NIST SP 800-90B (January 2018) clauses 4.4.1 and 4.4.2. */
#define ENTROPY_TABLE_2_READ \
    X(1024u, 200u, 941u) \
    X(1024u, 400u, 840u) \
    X(1024u, 600u, 748u) \
    X(1024u, 800u, 664u) \
    X(1024u, 1000u, 589u) \
    X(512u, 500u, 410u) \
    X(512u, 1000u, 311u) \
    X(512u, 2000u, 177u) \
    X(512u, 4000u, 62u) \
    X(512u, 8000u, 13u) \

#define ENTROPY_RCT_EXAMPLES_READ \
    X(2000u, 20u, 11u) \
    X(8000u, 40u, 6u) \

/* window, H in thousandths of a bit, alpha_log2, the Adaptive Proportion cutoff, the Repetition Count cutoff */
#define ENTROPY_GRID \
    X(1024u, 50u, 20u, 1014u, 401u) \
    X(1024u, 50u, 21u, 1015u, 421u) \
    X(1024u, 50u, 30u, 1019u, 601u) \
    X(1024u, 50u, 40u, 1022u, 801u) \
    X(1024u, 50u, 41u, 1022u, 821u) \
    X(1024u, 50u, 43u, 1023u, 861u) \
    X(1024u, 50u, 44u, 1023u, 881u) \
    X(1024u, 100u, 20u, 991u, 201u) \
    X(1024u, 100u, 21u, 992u, 211u) \
    X(1024u, 100u, 30u, 999u, 301u) \
    X(1024u, 100u, 40u, 1005u, 401u) \
    X(1024u, 100u, 41u, 1005u, 411u) \
    X(1024u, 100u, 43u, 1006u, 431u) \
    X(1024u, 100u, 44u, 1007u, 441u) \
    X(1024u, 137u, 20u, 973u, 147u) \
    X(1024u, 137u, 21u, 974u, 155u) \
    X(1024u, 137u, 30u, 982u, 220u) \
    X(1024u, 137u, 40u, 990u, 293u) \
    X(1024u, 137u, 41u, 990u, 301u) \
    X(1024u, 137u, 43u, 992u, 315u) \
    X(1024u, 137u, 44u, 992u, 323u) \
    X(1024u, 250u, 20u, 915u, 81u) \
    X(1024u, 250u, 21u, 917u, 85u) \
    X(1024u, 250u, 30u, 928u, 121u) \
    X(1024u, 250u, 40u, 938u, 161u) \
    X(1024u, 250u, 41u, 939u, 165u) \
    X(1024u, 250u, 43u, 941u, 173u) \
    X(1024u, 250u, 44u, 942u, 177u) \
    X(1024u, 500u, 20u, 793u, 41u) \
    X(1024u, 500u, 21u, 795u, 43u) \
    X(1024u, 500u, 30u, 810u, 61u) \
    X(1024u, 500u, 40u, 824u, 81u) \
    X(1024u, 500u, 41u, 825u, 83u) \
    X(1024u, 500u, 43u, 828u, 87u) \
    X(1024u, 500u, 44u, 829u, 89u) \
    X(1024u, 999u, 20u, 589u, 22u) \
    X(1024u, 999u, 21u, 592u, 23u) \
    X(1024u, 999u, 30u, 609u, 32u) \
    X(1024u, 999u, 40u, 626u, 42u) \
    X(1024u, 999u, 41u, 627u, 43u) \
    X(1024u, 999u, 43u, 630u, 45u) \
    X(1024u, 999u, 44u, 632u, 46u) \
    X(1024u, 1000u, 20u, 589u, 21u) \
    X(1024u, 1000u, 21u, 591u, 22u) \
    X(1024u, 1000u, 30u, 609u, 31u) \
    X(1024u, 1000u, 40u, 625u, 41u) \
    X(1024u, 1000u, 41u, 627u, 42u) \
    X(1024u, 1000u, 43u, 630u, 44u) \
    X(1024u, 1000u, 44u, 631u, 45u) \
    X(512u, 50u, 20u, 511u, 401u) \
    X(512u, 50u, 21u, 511u, 421u) \
    X(512u, 50u, 30u, 513u, 601u) \
    X(512u, 50u, 40u, 513u, 801u) \
    X(512u, 50u, 41u, 513u, 821u) \
    X(512u, 50u, 43u, 513u, 861u) \
    X(512u, 50u, 44u, 513u, 881u) \
    X(512u, 100u, 20u, 502u, 201u) \
    X(512u, 100u, 21u, 503u, 211u) \
    X(512u, 100u, 30u, 507u, 301u) \
    X(512u, 100u, 40u, 510u, 401u) \
    X(512u, 100u, 41u, 510u, 411u) \
    X(512u, 100u, 43u, 511u, 431u) \
    X(512u, 100u, 44u, 511u, 441u) \
    X(512u, 137u, 20u, 494u, 147u) \
    X(512u, 137u, 21u, 495u, 155u) \
    X(512u, 137u, 30u, 500u, 220u) \
    X(512u, 137u, 40u, 505u, 293u) \
    X(512u, 137u, 41u, 505u, 301u) \
    X(512u, 137u, 43u, 506u, 315u) \
    X(512u, 137u, 44u, 506u, 323u) \
    X(512u, 250u, 20u, 468u, 81u) \
    X(512u, 250u, 21u, 469u, 85u) \
    X(512u, 250u, 30u, 477u, 121u) \
    X(512u, 250u, 40u, 483u, 161u) \
    X(512u, 250u, 41u, 484u, 165u) \
    X(512u, 250u, 43u, 485u, 173u) \
    X(512u, 250u, 44u, 486u, 177u) \
    X(512u, 500u, 20u, 410u, 41u) \
    X(512u, 500u, 21u, 412u, 43u) \
    X(512u, 500u, 30u, 422u, 61u) \
    X(512u, 500u, 40u, 432u, 81u) \
    X(512u, 500u, 41u, 432u, 83u) \
    X(512u, 500u, 43u, 434u, 87u) \
    X(512u, 500u, 44u, 435u, 89u) \
    X(512u, 999u, 20u, 311u, 22u) \
    X(512u, 999u, 21u, 312u, 23u) \
    X(512u, 999u, 30u, 325u, 32u) \
    X(512u, 999u, 40u, 336u, 42u) \
    X(512u, 999u, 41u, 337u, 43u) \
    X(512u, 999u, 43u, 339u, 45u) \
    X(512u, 999u, 44u, 340u, 46u) \
    X(512u, 1000u, 20u, 311u, 21u) \
    X(512u, 1000u, 21u, 312u, 22u) \
    X(512u, 1000u, 30u, 325u, 31u) \
    X(512u, 1000u, 40u, 336u, 41u) \
    X(512u, 1000u, 41u, 337u, 42u) \
    X(512u, 1000u, 43u, 339u, 44u) \
    X(512u, 1000u, 44u, 340u, 45u) \
    X(512u, 1001u, 20u, 311u, 21u) \
    X(512u, 1001u, 21u, 312u, 22u) \
    X(512u, 1001u, 30u, 324u, 31u) \
    X(512u, 1001u, 40u, 336u, 41u) \
    X(512u, 1001u, 41u, 337u, 42u) \
    X(512u, 1001u, 43u, 339u, 44u) \
    X(512u, 1001u, 44u, 340u, 45u) \
    X(512u, 1500u, 20u, 234u, 15u) \
    X(512u, 1500u, 21u, 236u, 15u) \
    X(512u, 1500u, 30u, 248u, 21u) \
    X(512u, 1500u, 40u, 260u, 28u) \
    X(512u, 1500u, 41u, 261u, 29u) \
    X(512u, 1500u, 43u, 263u, 30u) \
    X(512u, 1500u, 44u, 264u, 31u) \
    X(512u, 2000u, 20u, 177u, 11u) \
    X(512u, 2000u, 21u, 179u, 12u) \
    X(512u, 2000u, 30u, 190u, 16u) \
    X(512u, 2000u, 40u, 201u, 21u) \
    X(512u, 2000u, 41u, 203u, 22u) \
    X(512u, 2000u, 43u, 205u, 23u) \
    X(512u, 2000u, 44u, 206u, 23u) \
    X(512u, 3333u, 20u, 87u, 8u) \
    X(512u, 3333u, 21u, 88u, 8u) \
    X(512u, 3333u, 30u, 97u, 11u) \
    X(512u, 3333u, 40u, 105u, 14u) \
    X(512u, 3333u, 41u, 106u, 14u) \
    X(512u, 3333u, 43u, 108u, 14u) \
    X(512u, 3333u, 44u, 108u, 15u) \
    X(512u, 4000u, 20u, 62u, 6u) \
    X(512u, 4000u, 21u, 63u, 7u) \
    X(512u, 4000u, 30u, 71u, 9u) \
    X(512u, 4000u, 40u, 78u, 11u) \
    X(512u, 4000u, 41u, 79u, 12u) \
    X(512u, 4000u, 43u, 80u, 12u) \
    X(512u, 4000u, 44u, 81u, 12u) \
    X(512u, 6000u, 20u, 25u, 5u) \
    X(512u, 6000u, 21u, 26u, 5u) \
    X(512u, 6000u, 30u, 31u, 6u) \
    X(512u, 6000u, 40u, 35u, 8u) \
    X(512u, 6000u, 41u, 36u, 8u) \
    X(512u, 6000u, 43u, 37u, 9u) \
    X(512u, 6000u, 44u, 37u, 9u) \
    X(512u, 7000u, 20u, 18u, 4u) \
    X(512u, 7000u, 21u, 18u, 4u) \
    X(512u, 7000u, 30u, 22u, 6u) \
    X(512u, 7000u, 40u, 26u, 7u) \
    X(512u, 7000u, 41u, 26u, 7u) \
    X(512u, 7000u, 43u, 27u, 8u) \
    X(512u, 7000u, 44u, 27u, 8u) \
    X(512u, 7500u, 20u, 15u, 4u) \
    X(512u, 7500u, 21u, 15u, 4u) \
    X(512u, 7500u, 30u, 19u, 5u) \
    X(512u, 7500u, 40u, 22u, 7u) \
    X(512u, 7500u, 41u, 22u, 7u) \
    X(512u, 7500u, 43u, 23u, 7u) \
    X(512u, 7500u, 44u, 23u, 7u) \
    X(512u, 8000u, 20u, 13u, 4u) \
    X(512u, 8000u, 21u, 13u, 4u) \
    X(512u, 8000u, 30u, 16u, 5u) \
    X(512u, 8000u, 40u, 19u, 6u) \
    X(512u, 8000u, 41u, 20u, 7u) \
    X(512u, 8000u, 43u, 20u, 7u) \
    X(512u, 8000u, 44u, 20u, 7u) \

#define ENTROPY_GRID_ROWS 161u
