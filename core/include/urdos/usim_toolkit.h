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

/*
 * UrdOS: the (U)SAT Framework of 3GPP TS 31.130 v19.2.0 clauses 6.1.1 to 6.7 beside
 * the CAT runtime of TS 102 241 v18.1 (core/src/toolkit.c, core/src/usim_toolkit.c).
 */
#ifndef URDOS_USIM_TOOLKIT_H
#define URDOS_USIM_TOOLKIT_H

#include <stdbool.h>
#include <stdint.h>


struct urdos_card;

/*
 * Whether an ENVELOPE's message is "formatted according to TS 31.115" (TS 31.130 v19.2.0 clause 6.2) and so the
 * OTA's: an SMS-PP download ('D1') whose SMS-DELIVER has TP-PID '7F' and a user data header with the CPI ('70') or a
 * concatenation element (TS 31.115 v19 clause 4.2; a later segment carries no CPI); a Cell Broadcast download ('D2')
 * of a Message Identifier '1080' to '109F' (clause 5.2); a USSD download ('D9') of DCS '96' whose PFI says formatted
 * (Annex A). Any other tag: false. A237: also a page of a Cell Broadcast message of several pages of another Message
 * Identifier, which the OTA's slot links for the applets of EVENT_UNFORMATTED_SMS_CB (core/src/ota.c).
 */
bool urdos_usat_formatted(uint8_t tag, const uint8_t *value, uint16_t len);

/*
 * A formatted message whose security the OTA verified (TS 31.130 v19.2.0 clause 6.2: EVENT_FORMATTED_SMS_PP_ENV,
 * _SMS_PP_UPD, _SMS_CB, _USSD): the applet registered with `tar` triggered, the envelope `value` (its BTAG `tag`, data
 * deciphered) in its USATEnvelopeHandler; what it posted (clause 6.5) into `out`, at most `cap`. URDOS_TK_NOT_TAKEN when no
 * applet has the TAR registered to the event; else the status word the trigger gave ('93 00' for REPLY_BUSY, or the
 * '6F XX' of clause 6.1.1 for EVENT_FORMATTED_SMS_PP_ENV).
 */
uint16_t urdos_usat_trigger_tar(struct urdos_card *card, int16_t event, const uint8_t tar[3], uint8_t tag, const uint8_t *value,
                                uint16_t len, uint8_t *out, uint16_t cap, uint16_t *out_len);

/*
 * The applet a formatted message to `tar` triggers for `event` (the first selectable entry with the
 * TAR and the event, as urdos_usat_trigger_tar finds it), before the OTA opens the packet: its
 * Minimum Security Level as installed (TS 102 226 v19 clause 8.2.1.3.2.4; `msl` of 4 octets of room)
 * and the AID of its associated security domain (urdos_tk_applets.associated; `aid` of 16), whose
 * SCP80 key sets and counters open it. False for no such applet, or one whose domain is not known.
 */
bool urdos_usat_tar_applet(struct urdos_card *card, int16_t event, const uint8_t tar[3], uint8_t *msl, uint8_t *msl_len, uint8_t *aid,
                           uint8_t *aid_len);

/*
 * TS 31.130 v19.2.0 clause 6.2: whether a selectable applet is registered to `event`; the
 * OTA's slot keeps an unformatted concatenated message only then (core/src/ota.c linkable).
 */
bool urdos_usat_registered(struct urdos_card *card, int16_t event);

/*
 * An unformatted message the OTA's slot linked whole (EVENT_UNFORMATTED_SMS_PP_ENV, _SMS_PP_UPD,
 * _SMS_CB), its list `value` with the BTAG `tag`, to every applet registered to `event`; what the first
 * posted (clause 6.5, the EnvelopeResponseHandler of Table 2) into `out`, at most `cap`. The status
 * word: '93 00' when the one applet replied busy where Table 2 allows it, the posted one, else '90 00'.
 */
uint16_t urdos_usat_raise_linked(struct urdos_card *card, int16_t event, uint8_t tag, const uint8_t *value, uint16_t len, uint8_t *out,
                                 uint16_t cap, uint16_t *out_len);

#endif
