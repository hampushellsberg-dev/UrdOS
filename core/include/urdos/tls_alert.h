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
 * UrdOS: the alerts of the IPAe's TLS client (core/src/tls_client.c): the AlertDescription of RFC 5246 clause 7.2 with the
 * four RFC 6066 clause 9 adds, whole, and what the client does with each.
 *
 * Received, every description is treated alike by its level: a fatal alert ends the session (FAILED, reason ALERT, the
 * description kept, RFC 5246 clause 7.2.2); a warning close_notify ends it as clause 7.2.1 has it (an answer of the
 * client's own, then CLOSED; before the handshake is done a close is no session: FAILED, reason ALERT, description 0);
 * any other warning is passed over, as clause 7.2.2 allows ("generally the connection can continue normally"), and the
 * session goes on. Sent: the column says who sends it, and the text when; a row the client never sends says why.
 */
#ifndef URDOS_TLS_ALERT_H
#define URDOS_TLS_ALERT_H

#include <stdbool.h>
#include <stdint.h>

/* Who sends a description. */
typedef enum {
    URDOS_TLS_SENT_NEVER = 0, /* the client never sends it */
    URDOS_TLS_SENT_LIBRARY,   /* the crypto library's TLS client, at the fault the text names */
    URDOS_TLS_SENT_CLIENT,    /* core/src/tls_client.c itself */
    URDOS_TLS_SENT_POLICY     /* core/src/tls_client.c, the alert of the certificate policy's verdict */
} urdos_tls_sender;

/*
 * X(name, value, sender, when): RFC 5246 clause 7.2 (25 rows), RFC 6066 clause 9 (4 rows) and
 * the five RFC 8446 clause 6 adds as the client offers TLS 1.3, in the order of the enum.
 */
#define URDOS_TLS_ALERT_ROWS(X)                                                                                         \
    X(CLOSE_NOTIFY, 0u, URDOS_TLS_SENT_CLIENT, "urdos_tls_close, and the answer to the server's (clause 7.2.1)")       \
    X(UNEXPECTED_MESSAGE, 10u, URDOS_TLS_SENT_LIBRARY, "a handshake message out of its order, a record of no type")    \
    X(BAD_RECORD_MAC, 20u, URDOS_TLS_SENT_LIBRARY, "a protected record that does not verify")                          \
    X(DECRYPTION_FAILED_RESERVED, 21u, URDOS_TLS_SENT_NEVER, "MUST NOT be sent (clause 7.2.2)")                        \
    X(RECORD_OVERFLOW, 22u, URDOS_TLS_SENT_CLIENT, "a record longer than the input buffer (RFC 6066 clause 4)")         \
    X(DECOMPRESSION_FAILURE, 30u, URDOS_TLS_SENT_NEVER, "no compression is offered, only null")                        \
    X(HANDSHAKE_FAILURE, 40u, URDOS_TLS_SENT_LIBRARY, "a ServerHello whose suite, extension or secure renegotiation does not fit") \
    X(NO_CERTIFICATE_RESERVED, 41u, URDOS_TLS_SENT_NEVER, "SSLv3 only; MUST NOT be sent")                              \
    X(BAD_CERTIFICATE, 42u, URDOS_TLS_SENT_POLICY, "the policy's verdict; a Certificate message the library cannot read") \
    X(UNSUPPORTED_CERTIFICATE, 43u, URDOS_TLS_SENT_POLICY, "the policy's verdict")                                     \
    X(CERTIFICATE_REVOKED, 44u, URDOS_TLS_SENT_POLICY, "the policy's verdict: a certificate on its issuer's CRL (A107)") \
    X(CERTIFICATE_EXPIRED, 45u, URDOS_TLS_SENT_POLICY, "the policy's verdict")                                         \
    X(CERTIFICATE_UNKNOWN, 46u, URDOS_TLS_SENT_NEVER, "every verdict of the policy has an alert of its own")            \
    X(ILLEGAL_PARAMETER, 47u, URDOS_TLS_SENT_LIBRARY, "a ServerHello or ServerKeyExchange field the client did not offer") \
    X(UNKNOWN_CA, 48u, URDOS_TLS_SENT_POLICY, "the policy's verdict")                                                  \
    X(ACCESS_DENIED, 49u, URDOS_TLS_SENT_NEVER, "no access control beyond the certificate policy")                     \
    X(DECODE_ERROR, 50u, URDOS_TLS_SENT_LIBRARY, "a handshake message or record header that does not decode")          \
    X(DECRYPT_ERROR, 51u, URDOS_TLS_SENT_LIBRARY, "the ServerKeyExchange's signature, the server's Finished")           \
    X(EXPORT_RESTRICTION_RESERVED, 60u, URDOS_TLS_SENT_NEVER, "MUST NOT be sent")                                      \
    X(PROTOCOL_VERSION, 70u, URDOS_TLS_SENT_LIBRARY, "a server version other than TLS 1.2, or 1.3 when it is offered")   \
    X(INSUFFICIENT_SECURITY, 71u, URDOS_TLS_SENT_NEVER, "a server's choice is refused as not offered, never as weak")  \
    X(INTERNAL_ERROR, 80u, URDOS_TLS_SENT_CLIENT, "no memory, no random numbers, a chain the policy could not look at") \
    X(INAPPROPRIATE_FALLBACK, 86u, URDOS_TLS_SENT_NEVER, "a server's answer to a fallback the client never signals")   \
    X(USER_CANCELED, 90u, URDOS_TLS_SENT_NEVER, "the IPAe ends a session with close_notify")                           \
    X(NO_RENEGOTIATION, 100u, URDOS_TLS_SENT_LIBRARY, "a warning, to a HelloRequest: the client never renegotiates")   \
    X(MISSING_EXTENSION, 109u, URDOS_TLS_SENT_NEVER, "TLS 1.3: the library names a missing extension by another alert") \
    X(UNSUPPORTED_EXTENSION, 110u, URDOS_TLS_SENT_LIBRARY, "a ServerHello extension the client did not offer")         \
    X(CERTIFICATE_UNOBTAINABLE, 111u, URDOS_TLS_SENT_NEVER, "no client certificate URLs (RFC 6066 clause 5)")          \
    X(UNRECOGNIZED_NAME, 112u, URDOS_TLS_SENT_NEVER, "a server's alert (RFC 6066 clause 3)")                           \
    X(BAD_CERTIFICATE_STATUS_RESPONSE, 113u, URDOS_TLS_SENT_NEVER, "no certificate status is asked for (RFC 6066 clause 8)") \
    X(BAD_CERTIFICATE_HASH_VALUE, 114u, URDOS_TLS_SENT_NEVER, "no client certificate URLs (RFC 6066 clause 5)")         \
    X(UNKNOWN_PSK_IDENTITY, 115u, URDOS_TLS_SENT_NEVER, "a server's: no PSK is offered (RFC 8446 clause 6.2)")         \
    X(CERTIFICATE_REQUIRED, 116u, URDOS_TLS_SENT_NEVER, "a server's: the client has no certificate (RFC 8446 clause 6.2)") \
    X(NO_APPLICATION_PROTOCOL, 120u, URDOS_TLS_SENT_NEVER, "a server's: no ALPN is offered (RFC 8446 clause 6.2)")

typedef enum {
#define X(name, value, sender, when) URDOS_TLS_AD_##name = (value),
    URDOS_TLS_ALERT_ROWS(X)
#undef X
} urdos_tls_alert_description;

/*
 * What urdos_tls_why gives for no alert, and for an alert the library sent under the record protection, whose description
 * the client does not see (the library ciphers the record in place); neither is a description of the table.
 */
#define URDOS_TLS_ALERT_NONE 255u
#define URDOS_TLS_ALERT_PROTECTED 254u

/* The alert levels (RFC 5246 clause 7.2). */
#define URDOS_TLS_ALERT_WARNING 1u
#define URDOS_TLS_ALERT_FATAL 2u

/* Whether `value` is a row of the table, and who sends it (URDOS_TLS_SENT_NEVER for a value that is no row). */
bool urdos_tls_alert_known(uint8_t value);
urdos_tls_sender urdos_tls_alert_sender(uint8_t value);

#endif
