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
 * UrdOS: PROCESS SCRIPT COMMAND and the secured SEMS script (GP Amendment I v1.2, "Amd
 * I", clauses 4.6.1 to 4.6.3, 4.14, 5.1 and 6.2, Figures 4-2 to 4-6 and B-3, Tables 5-1
 * to 5-4 and 6-5 to 6-8, pages 41-46, 59, 61-63, 66-70 and 117; rows A447 and A450).
 *
 * One script at a time on the card (the authentication state is the card's, clause 4.6.2.1): its certificate chain, then
 * the Authentication Frame, which gives the key K by ECDH with SK.CA-SEMS.ENC and the KDF of clause 4.6.3.5, K gives K1,
 * and every secured command i is held to the hash Hi the one before it carried before it is deciphered with Ki:
 *
 *   frame:     ePK.SP.ENC || E[K, K1] || H1 || signature over the three
 *   command i: CTi || Hi+1, CTi = AES-CBC[Ki, Ki+1 || SEMS command i], Hi = SHA-256(CTi || Hi+1)
 *   the last:  CTn || a 32-byte random array (P1 b8 set)
 *
 * That is Figure 4-2 and Table 5-3 ("Hn = SHA-256(E[Kn, Kn+1 || SEMS commandn] || Hn+1)"); clause 6.2.5.2 writes the
 * first hash as "SHA-256 (E[K, K1 || first SEMS command] || H2)" and page 62 names the first command "command2": the
 * figure and the table are taken (row A546).
 *
 * The data field of a command is told apart by what the session expects (Figure B-3 sends the certificate
 * as '7F21', the frame as '41', a secured command bare): while a session is open a data field whose
 * SHA-256 is the expected hash is the next secured command, anything else is read by its tag.
 */
#include <string.h>

#include "internal.h"
#include "sems_card.h"
#include "urdos/bertlv.h"
#include "urdos/crypto.h"
#include "urdos/der_out.h"
#include "urdos/package.h"
#include "urdos/rsp_pki.h"
#include "urdos/sems.h"
#include "urdos/wipe.h"

#define P1_MORE 0x01u   /* Table 6-6 b1: "More bytes available (same command / chaining)" */
#define P1_LAST 0x80u   /* b8: "Last command" */
#define P1_RFU 0x7Eu
#define TAG_FRAME URDOS_DER_TAG(0x60u, 0x00u)     /* '60' Authentication Frame (Table 5-1) */
#define TAG_FRAME_BODY URDOS_DER_TAG(0x40u, 0x01u) /* '41' */
#define TAG_SEQUENCE URDOS_DER_TAG(0x20u, 0x10u)  /* '30' (Table 5-2) */
#define TAG_INTEGER URDOS_DER_TAG(0x00u, 0x02u)   /* '02' */
#define FRAME_MIN 183u   /* Table 5-1: '41' of 183 to 185 */
#define FRAME_MAX 185u
#define AT_KEY 65u       /* ePK.SP.ENC (65 bytes) || E[K, K1] (16 bytes) || H1 (32 bytes) || Signature */
#define AT_HASH 81u
#define AT_SIGNATURE 113u
#define RESPONSE_CERT 0x7Fu

/* Table 6-7: '61' with '43' (the tag executed) and '44' (the SW, or the response and the SW). */
static void respond(urdos_response *resp, const uint8_t *tag, size_t tag_len, const uint8_t *data, size_t data_len, urdos_sw sw)
{
    uint8_t *b = resp->buf;
    size_t inner = 2u + tag_len + (data_len + 2u < 0x80u ? 2u : 3u) + data_len + 2u;
    size_t n = 0u;

    b[n++] = 0x61u;
    if (inner >= 0x80u) {
        b[n++] = 0x81u;
    }
    b[n++] = (uint8_t)inner;
    b[n++] = 0x43u;
    b[n++] = (uint8_t)tag_len;
    memcpy(&b[n], tag, tag_len);
    n += tag_len;
    b[n++] = 0x44u;
    if (data_len + 2u >= 0x80u) {
        b[n++] = 0x81u;
    }
    b[n++] = (uint8_t)(data_len + 2u);
    if (data_len != 0u) {
        memmove(&b[n], data, data_len);
        n += data_len;
    }
    b[n++] = (uint8_t)(sw >> 8);
    b[n++] = (uint8_t)sw;
    resp->len = (uint16_t)n;
}

/* ---- the certificate (clause 6.2.5.1) ---- */

static urdos_sw certificate(urdos_card *card, const uint8_t *data, size_t len, urdos_response *resp)
{
    static const uint8_t TAG[2] = { 0x7Fu, 0x21u };
    urdos_sems_ram *s = &card->sems;
    urdos_sems_credentials c;
    urdos_sems_cert cert;
    urdos_sems_cert_verdict v;
    uint8_t state = 0u;
    uint8_t associated = 0u;
    bool child = s->previous == (uint8_t)URDOS_SEMS_PREVIOUS_CERT;
    bool root = s->previous == (uint8_t)URDOS_SEMS_PREVIOUS_DEVICE_ID;

    /* "The SEMS Application shall reset the authentication state (e.g. clear session keys and chaining data)". */
    s->open = false;
    urdos_wipe(s->key, sizeof(s->key));
    urdos_wipe(s->hash, sizeof(s->hash));
    /* "SW '6985' shall be returned if the previously processed APDU is neither a STORE DATA command containing tag '4F' nor ... the parent CERT.SP.AUT". */
    if (!child && !root) {
        urdos_sems_session_end(card);
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (root) {
        urdos_sems_session_end(card);
    }
    v = urdos_sems_cert_read(data, len, &cert);
    if (v == URDOS_SEMS_CERT_OK && !urdos_sems_credentials_read(urdos_sems_fs(card), &state, &associated, &c)) {
        v = URDOS_SEMS_CERT_NOT_CHECKED;
    }
    if (v == URDOS_SEMS_CERT_OK && root) {
        /* "Tag '42' data field ... does not match the CA-SEMS identifier"; "Tag '45' ... the CA-SEMS signature verification key identifier". */
        if (!urdos_same_octets(cert.ca_id, c.ca_id, URDOS_SEMS_CA_ID_LEN)) {
            v = URDOS_SEMS_CERT_CA_ID;
        } else if (!urdos_same_octets(cert.key_id, c.key_id, URDOS_SEMS_KEY_ID_LEN)) {
            v = URDOS_SEMS_CERT_KEY_ID;
        } else {
            v = urdos_sems_cert_verify(&cert, urdos_sems_curve(c.aut_curve), c.aut_public);
        }
    } else if (v == URDOS_SEMS_CERT_OK) {
        /* Clause 4.5.2.1: "Tag '42' of a child certificate shall match tag '5F20' of its parent certificate"; its '5F37' by the parent's '7F49'. */
        if (!urdos_same_octets(cert.ca_id, s->holder, URDOS_SEMS_HOLDER_LEN)) {
            v = URDOS_SEMS_CERT_CA_ID;
        } else if (s->chain >= URDOS_SEMS_CHAIN_MAX) {
            v = URDOS_SEMS_CERT_ORDER;
        } else {
            v = urdos_sems_cert_verify(&cert, s->curve, s->point);
        }
    }
    urdos_wipe(&c, sizeof(c));
    /* A '53' the card keeps for the chain: three of them, of URDOS_SEMS_RIGHTS_MAX octets at most. */
    if (v == URDOS_SEMS_CERT_OK && cert.permissions != NULL && (s->rights_count >= URDOS_SEMS_CHAIN_MAX || cert.permissions_len > URDOS_SEMS_RIGHTS_MAX)) {
        v = URDOS_SEMS_CERT_PERMISSIONS;
    }
    if (v != URDOS_SEMS_CERT_OK) {
        /* Clause 4.6.2.1: "A failed verification of a CERT.SP.AUT certificate" ends the session. */
        urdos_sems_session_end(card);
        s->previous = (uint8_t)URDOS_SEMS_PREVIOUS_NONE;
        return urdos_sems_cert_sw(v);
    }
    if (cert.permissions != NULL) {
        memcpy(s->rights[s->rights_count], cert.permissions, cert.permissions_len);
        s->rights_len[s->rights_count] = (uint16_t)cert.permissions_len;
        s->rights_count++;
    }
    s->curve = urdos_sems_curve(cert.curve_reference);
    memcpy(s->point, cert.point, URDOS_SEMS_POINT_LEN);
    memcpy(s->holder, cert.holder, URDOS_SEMS_HOLDER_LEN);
    s->chain++;
    s->previous = (uint8_t)URDOS_SEMS_PREVIOUS_CERT;
    respond(resp, TAG, sizeof(TAG), NULL, 0u, URDOS_SW_OK);
    return URDOS_SW_OK;
}

/* ---- the Authentication Frame (clause 6.2.5.2) ---- */

/* Table 5-2: '30' of 68 to 70 with two '02' of 32 or 33 octets (33: a leading '00'), as r || s of 64 octets. */
static bool signature_read(const uint8_t *data, size_t len, uint8_t rs[URDOS_SEMS_SIGNATURE_LEN])
{
    urdos_der_item seq;
    urdos_der_item part;
    size_t at = 0u;
    size_t in = 0u;
    unsigned k;

    if (urdos_der_in_next(data, len, &at, &seq) != URDOS_DER_IN_ITEM || seq.tag != TAG_SEQUENCE || at != len || seq.length < 68u || seq.length > 70u) {
        return false;
    }
    for (k = 0u; k < 2u; k++) {
        if (urdos_der_in_next(seq.value, seq.length, &in, &part) != URDOS_DER_IN_ITEM || part.tag != TAG_INTEGER ||
            (part.length != 32u && part.length != 33u) || (part.length == 33u && part.value[0] != 0x00u)) {
            return false;
        }
        memcpy(&rs[32u * k], &part.value[part.length - 32u], 32u);
    }
    return in == seq.length;
}

static urdos_sw frame(urdos_card *card, const uint8_t *data, size_t len, urdos_response *resp)
{
    static const uint8_t TAG[1] = { 0x60u };
    urdos_sems_ram *s = &card->sems;
    urdos_sems_credentials c;
    urdos_der_item item;
    urdos_rsp_public_key key;
    const uint8_t *v;
    uint32_t v_len;
    size_t at = 0u;
    uint8_t rs[URDOS_SEMS_SIGNATURE_LEN];
    uint8_t mine[URDOS_RSP_PUBLIC_LEN];
    uint8_t shared[URDOS_RSP_PRIVATE_LEN];
    uint8_t k[URDOS_SEMS_AES_LEN];
    uint8_t state = 0u;
    uint8_t associated = 0u;
    urdos_rsp_verdict verdict;
    urdos_key_check check;
    urdos_sw sw = URDOS_SW_OK;

    /* "If the previously processed command is not a successfully processed PROCESS SCRIPT COMMAND ... CERT.SP.AUT, then SW '6985'". */
    if (s->previous != (uint8_t)URDOS_SEMS_PREVIOUS_CERT) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    s->previous = (uint8_t)URDOS_SEMS_PREVIOUS_NONE;
    /* Clause 4.5.2.1 (page 35): "Tag '53' shall appear at least once in the certificate chain" ('6985' here). */
    if (s->rights_count == 0u) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* "If the length of the Authentication Frame is incorrect, then SW '6700'": the '41' (Figure B-3), or it in '60' (Table 5-1). */
    if (urdos_der_in_next(data, len, &at, &item) != URDOS_DER_IN_ITEM || at != len) {
        return URDOS_SW_WRONG_LENGTH;
    }
    if (item.tag == TAG_FRAME) {
        size_t in = 0u;
        urdos_der_item body;

        if (urdos_der_in_next(item.value, item.length, &in, &body) != URDOS_DER_IN_ITEM || in != item.length) {
            return URDOS_SW_WRONG_LENGTH;
        }
        item = body;
    }
    if (item.tag != TAG_FRAME_BODY) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    v = item.value;
    v_len = item.length;
    if (v_len < FRAME_MIN || v_len > FRAME_MAX) {
        return URDOS_SW_WRONG_LENGTH;
    }
    /* "If the format of the Authentication Frame is incorrect (e.g. wrong format of signature, ... missing leading '04'), then SW '6985'". */
    if (v[0] != 0x04u || !signature_read(&v[AT_SIGNATURE], v_len - AT_SIGNATURE, rs)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* "verify the signature of the Authentication Frame, with the PK.SP.AUT": "computed on ePK.SP.ENC || E[K, K1] || H1". */
    key.curve = s->curve;
    memcpy(key.point, s->point, URDOS_SEMS_POINT_LEN);
    verdict = urdos_rsp_signature_verify(&key, v, AT_SIGNATURE, NULL, 0u, rs, sizeof(rs));
    if (verdict != URDOS_RSP_OK) {
        return verdict == URDOS_RSP_NOT_CHECKED ? URDOS_SW_TECHNICAL_PROBLEM : URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    if (!urdos_sems_credentials_read(urdos_sems_fs(card), &state, &associated, &c)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* Clause 4.6.2 step 2.b: ECDH (SP 800-56A) of ePK.SP.ENC and SK.CA-SEMS.ENC, the KDF of clause 4.6.3.5, K1 deciphered with K. */
    check = urdos_ecc_public_check(c.enc_curve, v, URDOS_SEMS_POINT_LEN);
    if (check != URDOS_KEY_USABLE) {
        sw = check == URDOS_KEY_NOT_CHECKED ? URDOS_SW_TECHNICAL_PROBLEM : URDOS_SW_CONDITIONS_NOT_SATISFIED;
    } else if (!urdos_rsp_ecka((urdos_rsp_curve)urdos_sems_curve(c.enc_curve), c.enc_private, v, URDOS_SEMS_POINT_LEN, urdos_isdr_blind, card,
                               mine, shared) ||
               !urdos_sems_kdf(shared, sizeof(shared), k) || !urdos_aes_cbc(k, sizeof(k), true, &v[AT_KEY], URDOS_SEMS_AES_LEN, s->key)) {
        sw = URDOS_SW_TECHNICAL_PROBLEM;
    }
    urdos_wipe(&c, sizeof(c));
    urdos_wipe(shared, sizeof(shared));
    urdos_wipe(k, sizeof(k));
    if (sw != URDOS_SW_OK) {
        urdos_wipe(s->key, sizeof(s->key));
        return sw;
    }
    /*
     * Clause 7.5.1: the Application of a PERSO block a script left unfinished "shall be deleted upon the next
     * PROCESS SCRIPT COMMAND APDU command containing an Authentication Frame", once the frame is the script's own.
     */
    if (!urdos_sems_perso_recover(card)) {
        urdos_wipe(s->key, sizeof(s->key));
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    /* "The SEMS Application shall set the authentication state"; H1, the hash of the first secured command. */
    memcpy(s->hash, &v[AT_HASH], URDOS_SEMS_HASH_LEN);
    s->open = true;
    s->bound_elsewhere = false;
    s->previous = (uint8_t)URDOS_SEMS_PREVIOUS_FRAME;
    respond(resp, TAG, sizeof(TAG), NULL, 0u, URDOS_SW_OK);
    return URDOS_SW_OK;
}

/* ---- a secured SEMS command (clause 6.2.5.3) ---- */

/* Whether the data field is the secured command the session expects: its SHA-256 the hash the one before carried. */
static bool expected(urdos_card *card, const uint8_t *data, size_t len, bool *checked)
{
    uint8_t digest[URDOS_SHA256_LEN];
    bool same;

    *checked = urdos_sha256(data, len, digest);
    same = *checked && urdos_same_octets(digest, card->sems.hash, URDOS_SEMS_HASH_LEN);
    urdos_wipe(digest, sizeof(digest));
    return same;
}

static urdos_sw secured(urdos_card *card, const uint8_t *data, size_t len, urdos_response *resp, bool *failed)
{
    static const uint8_t TAG[1] = { 0x40u };
    urdos_sems_ram *s = &card->sems;
    uint8_t plain[URDOS_SEMS_CIPHERTEXT_MAX];
    uint8_t out[URDOS_SEMS_GET_DATA_CHUNK + 16u];
    size_t ct_len = len - URDOS_SEMS_HASH_LEN;
    size_t body;
    size_t out_len = 0u;
    uint32_t value = 0u;
    size_t head;
    urdos_sw target_sw = 0u;
    urdos_sw sw;

    /* Table 5-3 and clause 5.1.1: a ciphertext of whole blocks, the next key and a command of two octets at least, 208 at most. */
    if (ct_len < 2u * URDOS_SEMS_AES_LEN || ct_len > URDOS_SEMS_CIPHERTEXT_MAX || (ct_len % URDOS_SEMS_AES_LEN) != 0u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Clause 4.6.2 step 3.c: "Decrypt the AES key Ki concatenated with the SEMS command using ... CBC mode with the former stored AES key Ki-1". */
    if (!urdos_aes_cbc(s->key, URDOS_SEMS_AES_LEN, true, data, ct_len, plain)) {
        urdos_wipe(plain, sizeof(plain));
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* The chain moves on: the next key, the next hash ("Retrieve the AES key ... for the next consecutive operation round"). */
    memcpy(s->key, plain, URDOS_SEMS_AES_LEN);
    memcpy(s->hash, &data[ct_len], URDOS_SEMS_HASH_LEN);
    s->previous = (uint8_t)URDOS_SEMS_PREVIOUS_COMMAND;
    body = ct_len - URDOS_SEMS_AES_LEN;
    /*
     * The command: one TLV of Table 7-2 (a tag of one octet, a length in its shortest form), the rest of its last block
     * filler ("AES-CBC ... with Initial Vector equal to 0 and no padding" leaves it to the sender).
     */
    head = urdos_bertlv_length_parse(&plain[URDOS_SEMS_AES_LEN + 1u], body - 1u, &value);
    /* Clause 5.1.1's 192 octets of command follow from the 208 of ciphertext checked above. */
    if (head == 0u || 1u + head + value > body || body - (1u + head + value) >= URDOS_SEMS_AES_LEN) {
        urdos_wipe(plain, sizeof(plain));
        return URDOS_SW_INCORRECT_DATA;
    }
    sw = urdos_sems_execute(card, &plain[URDOS_SEMS_AES_LEN], 1u + head + value, out, sizeof(out), &out_len, &target_sw);
    urdos_wipe(plain, sizeof(plain));
    /*
     * Clause 6.2.6.2: an SW "the result of the execution of the SEMS Application only (e.g. precondition
     * check) ... sent directly as an SW"; Table 7-1: '9000' and '6310' let the script go on. "Each SW
     * resulting from the processing of the forwarded APDU is ... wrapped in the SEMS response (tag
     * '44')"; the PROCESS SCRIPT COMMAND's own '9000', '6310' for a RAPDU the Target chained (clause
     * 6.2.6.1). A Target's refusal is the command's failure for the status of clause 4.14 (`failed`).
     */
    if (sw == URDOS_SW_OK && target_sw != 0u) {
        respond(resp, TAG, sizeof(TAG), out, out_len, target_sw);
        *failed = target_sw != URDOS_SW_OK && (target_sw & 0xFF00u) != 0x6300u;
        sw = target_sw == URDOS_SEMS_SW_FORWARD ? URDOS_SEMS_SW_FORWARD : URDOS_SW_OK;
    } else if (sw == URDOS_SW_OK || sw == URDOS_SEMS_SW_FORWARD) {
        respond(resp, TAG, sizeof(TAG), out, out_len, sw);
    }
    urdos_wipe(out, sizeof(out));
    return sw;
}

/* The whole data field of a PROCESS SCRIPT COMMAND, its kind told apart. */
static urdos_sw dispatch(urdos_card *card, const uint8_t *data, size_t len, urdos_response *resp, bool *failed)
{
    urdos_sems_ram *s = &card->sems;
    bool checked = true;

    if (s->open && len > URDOS_SEMS_HASH_LEN && expected(card, data, len, &checked)) {
        return secured(card, data, len, resp, failed);
    }
    if (!checked) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (len >= 2u && data[0] == 0x7Fu && data[1] == 0x21u) {
        return certificate(card, data, len, resp);
    }
    if (len >= 1u && (data[0] == 0x41u || data[0] == 0x60u) && !s->open) {
        return frame(card, data, len, resp);
    }
    if (s->open) {
        /* Clause 4.6.2.1: "A failed verification of the integrity of a secured SEMS command" ends the session. */
        urdos_sems_session_end(card);
        s->previous = (uint8_t)URDOS_SEMS_PREVIOUS_NONE;
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    /* Clause 6.2.5.3: "The most recent successfully executed APDU command shall be either ... Authentication Frame or a secured SEMS command". */
    s->previous = (uint8_t)URDOS_SEMS_PREVIOUS_NONE;
    return URDOS_SW_CONDITIONS_NOT_SATISFIED;
}

urdos_sw urdos_sems_process_script(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_sems_ram *s = &card->sems;
    uint8_t state = 0u;
    const uint8_t *data = cmd->data;
    size_t len = cmd->data_len;
    bool failed = false;
    urdos_sw sw;

    /* Clause 6.2.2: "The SEMS Application state shall be PERSONALIZED". */
    if (!urdos_sems_present(urdos_sems_fs(card), &state, NULL) || state != URDOS_SEMS_PERSONALIZED) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* Table 6-5: P2 '00'; Table 6-6 names b1 and b8 of P1 alone. */
    if (cmd->p2 != 0x00u || (cmd->p1 & P1_RFU) != 0u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (data == NULL || len == 0u) {
        return URDOS_SW_WRONG_LENGTH;
    }
    /* Figure B-3 note 1: "All commands transferring certificate data except the last one shall set P1 to '01'". */
    if ((cmd->p1 & P1_MORE) != 0u || s->in_len != 0u) {
        if ((size_t)s->in_len + len > sizeof(s->in)) {
            s->in_len = 0u;
            return URDOS_SW_INCORRECT_DATA;
        }
        memcpy(&s->in[s->in_len], data, len);
        s->in_len = (uint16_t)(s->in_len + len);
        if ((cmd->p1 & P1_MORE) != 0u) {
            return URDOS_SW_OK;
        }
        data = s->in;
        len = s->in_len;
    }
    /* Clause 4.14: "The script execution status is set on receipt of the first PROCESS SCRIPT COMMAND APDU". */
    if (!urdos_sems_status_put(card, 0x01u)) {
        s->in_len = 0u;
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    sw = dispatch(card, data, len, resp, &failed);
    s->in_len = 0u;
    /*
     * Clause 4.6.2.1: "PROCESS SCRIPT COMMAND APDU ... with P1 = '80'" ends the session. Clause 4.14: the status "shall be
     * reset" on "an SW other than '9000' or '63XX'" and when "[P1 = Last Block] completes" (reset is '00').
     */
    if ((cmd->p1 & P1_LAST) != 0u) {
        urdos_sems_session_end(card);
        s->previous = (uint8_t)URDOS_SEMS_PREVIOUS_NONE;
    }
    if (((cmd->p1 & P1_LAST) != 0u || failed || (sw != URDOS_SW_OK && (sw & 0xFF00u) != 0x6300u)) && !urdos_sems_status_put(card, 0x00u)) {
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    return sw;
}
