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
 * UrdOS: a DER reader that takes its input in pieces (urdos/package.h). It holds a stack of the
 * constructed values it is inside, with what each has left, and one buffer for a short
 * primitive value; a long one is handed on in the pieces it arrives in.
 *
 * What it refuses is what ITU-T X.690 (02/2021) does not let a DER encoder write: a length in
 * the indefinite form or not in the fewest octets (clause 10.1), a tag number in the long form
 * that the short form holds, or with a leading zero group (clause 8.1.2.4.2 c). And what no
 * reader can follow: a value that ends after the value it is in.
 */
#include "urdos/package.h"

#include <string.h>

enum { AT_TAG = 0, IN_TAG, AT_LENGTH, IN_LENGTH, IN_VALUE, IN_PASS };

/* The identifier octets hold the tag number in groups of seven bits; three groups are 21 bits. */
#define TAG_GROUPS_MAX 3u
#define LENGTH_OCTETS_MAX 4u

void urdos_der_begin(urdos_der *der)
{
    memset(der, 0, sizeof(*der));
    der->state = AT_TAG;
}

bool urdos_der_between(const urdos_der *der)
{
    return der->error == URDOS_DER_FINE && der->depth == 0u && der->state == AT_TAG;
}

bool urdos_der_unsigned(const uint8_t *value, uint32_t size, uint32_t max, uint32_t *out)
{
    uint32_t number = 0;

    /* Five octets hold 32 bits behind the zero that keeps the number from being negative. */
    if (size == 0u || size > 5u || (value[0] & 0x80u) != 0u) {
        return false;
    }
    /* X.690 clause 8.3.2: the first nine bits are not all zero. */
    if (size > 1u && value[0] == 0x00u && (value[1] & 0x80u) == 0u) {
        return false;
    }
    if (size == 5u && value[0] != 0x00u) {
        return false;
    }
    for (uint32_t i = 0; i < size; i++) {
        number = (number << 8) | value[i];
    }
    if (number > max) {
        return false;
    }
    *out = number;
    return true;
}

static bool fail(urdos_der *der, urdos_der_error error)
{
    der->error = (uint8_t)error;
    return false;
}

/* One octet of a tag or of a length: it belongs to the value the reader is inside. */
static bool header_octet(urdos_der *der)
{
    der->element_at++;
    if (der->depth > 0u) {
        if (der->open[der->depth - 1u].left == 0u) {
            return fail(der, URDOS_DER_OVERRUN);
        }
        der->open[der->depth - 1u].left--;
    }
    return true;
}

static bool tell(urdos_der *der, urdos_der_sink *sink, void *context, const urdos_der_event *event, urdos_der_verdict *verdict)
{
    *verdict = sink(context, event);
    if (*verdict == URDOS_DER_STOP) {
        return fail(der, URDOS_DER_STOPPED);
    }
    return true;
}

/* A value has ended: so has every value it was the last part of. */
static bool close_ended(urdos_der *der, urdos_der_sink *sink, void *context)
{
    while (der->depth > 0u && der->open[der->depth - 1u].left == 0u) {
        urdos_der_event event = { .kind = URDOS_DER_LEAVE, .depth = der->depth, .tag = der->open[der->depth - 1u].tag,
                                  .offset = der->open[der->depth - 1u].at };
        urdos_der_verdict verdict;

        der->depth--;
        if (!tell(der, sink, context, &event, &verdict)) {
            return false;
        }
    }
    der->state = AT_TAG;
    return true;
}

/* Tag and length are read. */
static bool header_done(urdos_der *der, urdos_der_sink *sink, void *context)
{
    urdos_der_event event = { .depth = (uint8_t)(der->depth + 1u), .tag = der->tag, .length = der->length, .offset = der->value_at };
    urdos_der_verdict verdict;

    if (der->depth > 0u) {
        if (der->length > der->open[der->depth - 1u].left) {
            return fail(der, URDOS_DER_OVERRUN);
        }
        der->open[der->depth - 1u].left -= der->length;
    }
    der->done = 0;
    if (URDOS_DER_IS_CONSTRUCTED(der->tag)) {
        event.kind = URDOS_DER_ENTER;
        if (!tell(der, sink, context, &event, &verdict)) {
            return false;
        }
        if (verdict == URDOS_DER_SKIP) {
            der->state = IN_PASS;
            return (der->length != 0u) ? true : close_ended(der, sink, context);
        }
        if (der->depth == URDOS_DER_DEPTH) {
            return fail(der, URDOS_DER_TOO_DEEP);
        }
        der->open[der->depth].tag = der->tag;
        der->open[der->depth].left = der->length;
        der->open[der->depth].at = der->value_at;
        der->depth++;
        return close_ended(der, sink, context);
    }
    if (der->length == 0u) {
        event.kind = URDOS_DER_VALUE;
        event.data = der->whole;
        if (!tell(der, sink, context, &event, &verdict)) {
            return false;
        }
        return close_ended(der, sink, context);
    }
    der->state = IN_VALUE;
    return true;
}

bool urdos_der_feed(urdos_der *der, const uint8_t *data, size_t len, urdos_der_sink *sink, void *context)
{
    size_t at = 0;

    if (der->error != URDOS_DER_FINE) {
        return false;
    }
    while (at < len) {
        uint8_t octet = data[at];

        if (der->state == IN_VALUE || der->state == IN_PASS) {
            uint32_t rest = der->length - der->done;
            uint32_t take = (len - at < rest) ? (uint32_t)(len - at) : rest;
            bool ends = take == rest;

            if (der->state == IN_VALUE) {
                urdos_der_event event = { .depth = (uint8_t)(der->depth + 1u), .tag = der->tag, .length = der->length,
                                          .offset = der->value_at };
                urdos_der_verdict verdict;

                if (der->length <= URDOS_DER_WHOLE) {
                    memcpy(&der->whole[der->done], &data[at], take);
                    if (ends) {
                        event.kind = URDOS_DER_VALUE;
                        event.data = der->whole;
                        event.size = der->length;
                        event.last = true;
                    }
                } else {
                    event.kind = URDOS_DER_PIECE;
                    event.data = &data[at];
                    event.size = take;
                    event.at = der->done;
                    event.last = ends;
                }
                der->done += take;
                der->element_at += take;
                at += take;
                if (event.kind != 0u && !tell(der, sink, context, &event, &verdict)) {
                    return false;
                }
            } else {
                der->done += take;
                der->element_at += take;
                at += take;
            }
            if (ends && !close_ended(der, sink, context)) {
                return false;
            }
            continue;
        }
        at++;
        if (der->state == AT_TAG) {
            if (der->depth == 0u) {
                der->element_at = 0;
            }
            der->value_at = der->element_at;
            if (!header_octet(der)) {
                return false;
            }
            der->form = (uint8_t)(octet & 0xE0u);
            der->number = octet & 0x1Fu;
            der->octets = 0;
            der->state = (der->number == 0x1Fu) ? IN_TAG : AT_LENGTH;
            if (der->state == IN_TAG) {
                der->number = 0;
            }
        } else if (der->state == IN_TAG) {
            if (!header_octet(der)) {
                return false;
            }
            if ((der->octets == 0u && (octet & 0x7Fu) == 0u) || der->octets == TAG_GROUPS_MAX) {
                return fail(der, URDOS_DER_BAD_TAG);
            }
            der->number = (der->number << 7) | (octet & 0x7Fu);
            der->octets++;
            if ((octet & 0x80u) == 0u) {
                if (der->number < 0x1Fu) {
                    return fail(der, URDOS_DER_BAD_TAG);
                }
                der->state = AT_LENGTH;
            }
        } else if (der->state == AT_LENGTH) {
            if (!header_octet(der)) {
                return false;
            }
            der->tag = URDOS_DER_TAG(der->form, der->number);
            if (octet < 0x80u) {
                der->length = octet;
                if (!header_done(der, sink, context)) {
                    return false;
                }
            } else {
                der->octets = (uint8_t)(octet & 0x7Fu);
                if (der->octets == 0u || der->octets > LENGTH_OCTETS_MAX) {
                    return fail(der, URDOS_DER_BAD_LENGTH);
                }
                der->length = 0;
                der->first = true;
                der->state = IN_LENGTH;
            }
        } else {
            if (!header_octet(der)) {
                return false;
            }
            if (der->first && octet == 0x00u) {
                return fail(der, URDOS_DER_BAD_LENGTH);
            }
            der->first = false;
            der->length = (der->length << 8) | octet;
            der->octets--;
            if (der->octets == 0u) {
                if (der->length < 0x80u) {
                    return fail(der, URDOS_DER_BAD_LENGTH);
                }
                if (!header_done(der, sink, context)) {
                    return false;
                }
            }
        }
    }
    return true;
}
