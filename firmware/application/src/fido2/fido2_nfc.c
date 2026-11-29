/*
 * fido2_nfc.c
 *
 * NFC transport for the FIDO2 authenticator: ISO14443-4 T=CL frames carrying
 * ISO7816-4 APDUs. SELECT addresses the FIDO AID; CLA 80 INS 10 carries a
 * CTAP2 command; CLA 00 INS 01/02/03 carries U2F. The CTAP payload is handed
 * to f2_core_dispatch() from the mode tick, never from the NFCT ISR.
 */
#include "fido2/fido2_nfc.h"
#include "fido2/fido2_core.h"
#include "fido2/fido2_transport.h"
#include "fido2/fido2_types.h"

#include "nfc_14a.h"
#include "nfc_14a_4.h"
#include "tag_emulation.h"

#include "bsp/bsp_time.h"

#include "nrf.h"   /* __DMB */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if CONFIG_STANDALONE_FIDO2
/* Dedicated trace ring-free buffer: the Nordic log pool is flooded by data_frame
 * debug logs, so these records survive until a host dump command reads them. */
static uint8_t s_trace[F2_NFC_TRACE_CAP];
static size_t  s_trace_len;

void f2_nfc_trace(const char *tag, const uint8_t *data, size_t len) {
    size_t taglen = (tag != NULL) ? strlen(tag) : 0u;
    if (taglen > 31u) taglen = 31u;
    if (data == NULL) len = 0u;
    if (len > 255u) len = 255u;

    size_t rec = 4u + 1u + taglen + 2u + len;
    if (rec > sizeof(s_trace) - s_trace_len) return;   /* drop, never wrap mid-record */

    uint8_t *p = &s_trace[s_trace_len];
    uint32_t ms = bsp_timer_now_ms();
    p[0] = (uint8_t)(ms & 0xFFu);
    p[1] = (uint8_t)((ms >> 8) & 0xFFu);
    p[2] = (uint8_t)((ms >> 16) & 0xFFu);
    p[3] = (uint8_t)((ms >> 24) & 0xFFu);
    p[4] = (uint8_t)taglen;
    if (taglen != 0u) memcpy(&p[5], tag, taglen);
    p += 5u + taglen;
    p[0] = (uint8_t)(len & 0xFFu);
    p[1] = (uint8_t)((len >> 8) & 0xFFu);
    p += 2u;
    if (len != 0u) memcpy(p, data, len);
    s_trace_len += rec;
}

size_t f2_nfc_trace_dump(uint8_t *out, size_t cap) {
    size_t n = (s_trace_len < cap) ? s_trace_len : cap;
    if (out != NULL && n != 0u) memcpy(out, s_trace, n);
    s_trace_len = 0u;
    return n;
}

/* REJECT reason codes: 1 CTAP2 P1/P2, 2 chain overflow, 3 bad total,
 * 4 malformed APDU, 5 SELECT AID, 6 GETRESPONSE P1/P2, 7 GETRESPONSE no
 * pending, 8 unknown INS. Second byte is SW1. */
static void trace_reject(uint8_t reason, uint8_t sw1) {
    uint8_t d[2] = { reason, sw1 };
    f2_nfc_trace("REJECT", d, sizeof(d));
}
#endif /* CONFIG_STANDALONE_FIDO2 */

#define F2_NFC_REQ_MAX  1024u
#define F2_NFC_RESP_MAX 768u    /* full CTAP/U2F response, incl. 554-byte DER cert */
#define F2_NFC_FDT_MAX  0xFFFFFUL

/* AID A0000006472F0001 (FIDO Alliance, U2F/NFC) */
static const uint8_t s_aid[] = {
    0xA0, 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01
};
/* U2F_V2 version answer. CTAP2 readers accept this too. */
static const uint8_t s_version_resp[] = {
    0x55, 0x32, 0x46, 0x5F, 0x56, 0x32, 0x90, 0x00
};

/* iOS/WebKit probes DESFire before sending the FIDO SELECT. Native frames
 * carry their status in byte 0; wrapped frames need a 91xx status word. */
static const uint8_t s_native_more[] = {
    0xAF, 0x04, 0x01, 0x01, 0x01, 0x00, 0x18, 0x05
};
static const uint8_t s_native_final[] = {
    0x00, 0x04, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6,
    0x00, 0x00, 0x00, 0x00, 0x24, 0x04, 0x26
};
static const uint8_t s_wrapped_full[] = {
    0x04, 0x01, 0x01, 0x01, 0x00, 0x18, 0x05,
    0x04, 0x01, 0x01, 0x01, 0x00, 0x18, 0x05,
    0x04, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6,
    0x00, 0x00, 0x00, 0x00, 0x24, 0x04, 0x26
};
static const uint8_t s_wrapped_part1[] = {
    0x04, 0x01, 0x01, 0x01, 0x00, 0x18, 0x05
};
static const uint8_t s_wrapped_part3[] = {
    0x04, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6,
    0x00, 0x00, 0x00, 0x00, 0x24, 0x04, 0x26
};

/* Our own T=CL state: nfc_tag_14a_4_* helpers operate on the state pointer we
 * pass them, so this transport does not touch the slot's 14A-4 session. */
static nfc_tag_14a_4_tcl_state_t s_tcl;

static uint8_t s_desfire_probe_step;   /* native 60/AF and wrapped 90 AF phase */

static uint8_t  s_req[F2_NFC_REQ_MAX];   /* CTAP chaining + core-pending request */
static size_t   s_req_len;
static bool     s_req_chaining;
static bool     s_core_pending;           /* core asked for a user gesture */
static bool     s_core_pending_ctap2;
static volatile bool s_status_pending;    /* core pushed a CTAP status byte */
static uint8_t  s_status_byte;

/* NFC has no keepalive channel: the NFCT ISR holds the reader with S(WTX). */
static void f2_nfc_keepalive(uint8_t status)
{
    (void)status;
}

/* Core timeout / CANCEL pushes a bare CTAP status; stage it as the response
 * APDU so f2_nfc_poll() emits it with SW 9000. */
static void f2_nfc_core_send(const uint8_t *data, size_t len)
{
    s_core_pending = false;
    s_status_byte = (data != NULL && len != 0u) ? data[0] : (uint8_t)FIDO2_ST_OTHER;
    s_status_pending = true;
}

static const fido2_transport_api_t m_fido2_nfc_transport = {
    .id        = FIDO2_TRANSPORT_NFC,
    .send      = f2_nfc_core_send,
    .keepalive = f2_nfc_keepalive,
};

/* Full response APDU. The 260-byte s_tcl.m_resp_buf stays the T=CL chunk
 * buffer; stage_chunk() feeds it from here. U2F REGISTER carries a 554-byte
 * DER certificate, so this must be larger than one APDU. */
static uint8_t  s_resp_full[F2_NFC_RESP_MAX] __attribute__((aligned(4)));
static uint16_t s_resp_full_len;
static uint16_t s_resp_sent;                     /* bytes already handed out */
static bool     s_getresp_pending;
static bool     s_selected;                      /* explicit FIDO AID SELECT seen */
static bool     s_extended_resp;                 /* request used extended APDU encoding */

static volatile bool s_apdu_pending;             /* ISR -> tick handoff */
static volatile bool s_installed;
static volatile bool s_field_presence;           /* field entry, gate not granted yet */

static nfc_tag_14a_handler_t s_handler;

/* ------------------------------------------------------------------------- */
/* APDU parsing                                                              */
/* ------------------------------------------------------------------------- */

typedef struct {
    uint8_t        cla, ins, p1, p2;
    const uint8_t *data;
    uint16_t       len;
    bool           extended;
} f2_apdu_t;

static bool parse_apdu(const uint8_t *a, uint16_t n, f2_apdu_t *out) {
    /* Native DESFire probes are 1-byte frames (60 / AF), not ISO7816 APDUs. */
    if (n == 0u) return false;
    out->extended = false;
    if (n < 4u) {
        out->cla = 0u;
        out->ins = a[0];
        out->p1  = (n > 1u) ? a[1] : 0u;
        out->p2  = (n > 2u) ? a[2] : 0u;
        out->data = NULL;
        out->len  = 0u;
        return true;
    }
    out->cla = a[0];
    out->ins = a[1];
    out->p1  = a[2];
    out->p2  = a[3];
    out->data = NULL;
    out->len  = 0;

    if (n == 5) return true;              /* case 2: Le only (VERSION etc.) */
    if (n < 5) return true;               /* case 1: no data, no Le */

    if (a[4] == 0) {
        /* 7-byte 00 LL LL with nonzero LL LL and no data is extended Le-only. */
        if (n == 7 && (a[5] != 0 || a[6] != 0)) return true;
        /* Extended Lc: 00 LL LL. Le-only extended APDUs have LL LL = 00 00. */
        if (n < 7) return true;
        out->extended = true;
        uint16_t ext = ((uint16_t)a[5] << 8) | a[6];
        if ((uint32_t)n < 7u + (uint32_t)ext) return false;
        out->data = &a[7];
        out->len  = ext;
        return true;
    }

    if (n < (uint16_t)(5u + a[4])) return false;
    out->data = &a[5];
    out->len  = a[4];
    return true;
}

/* ------------------------------------------------------------------------- */
/* Response staging                                                          */
/* ------------------------------------------------------------------------- */

static void respond_sw(uint8_t sw1, uint8_t sw2) {
    s_resp_full[0] = sw1;
    s_resp_full[1] = sw2;
    s_resp_full_len = 2;
}

static void stage_full(const uint8_t *d, uint16_t n) {
    if (n > sizeof(s_resp_full)) {
        n = sizeof(s_resp_full);
    }
    memcpy(s_resp_full, d, n);
    s_resp_full_len = n;
}

/* Wrapped DESFire answers: data bytes followed by the 91xx status word,
 * appended inside s_resp_full the same way CTAP2 appends its 9000. */
static void stage_wrapped(const uint8_t *d, uint16_t n, uint8_t sw1, uint8_t sw2) {
    if ((uint32_t)n + 2u > sizeof(s_resp_full)) return;
    stage_full(d, n);
    s_resp_full[n++] = sw1;
    s_resp_full[n++] = sw2;
    s_resp_full_len = n;
}

/* Largest I-block payload we allow, derived from the reader's FSD as
 * advertised in RATS. nfc_tag_14a_get_reader_fsd() is 0 before RATS. */
static uint16_t resp_frag(void) {
    uint16_t fsd = nfc_tag_14a_get_reader_fsd();
    if (fsd < 8 || fsd > NFC_14A_4_MAX_APDU) fsd = 32;
    uint16_t frag = fsd - 4;   /* FSD minus PCB + optional CID + two CRC bytes */
    if (frag < 4) frag = 4;
    if (frag > NFC_14A_4_MAX_APDU) frag = NFC_14A_4_MAX_APDU;
    return frag;
}

/* Copy one APDU-level chunk into the T=CL response buffer and send it.
 * s_resp_full is a complete response APDU (it already ends in SW 9000 on
 * success). For a long response the last two bytes of each intermediate
 * chunk are replaced by SW 61XX; those two payload bytes are re-sent in the
 * next chunk, hence s_resp_sent advances by n-2. The T=CL chaining fields
 * are staged too, so a chunk larger than one I-block is split by
 * nfc_tag_14a_4_base_respond() automatically. */
static void stage_chunk(uint16_t off) {
    if (s_resp_full_len == 0 || off >= s_resp_full_len) {
        respond_sw(0x6F, 0x00);
        off = 0;
    }

    if (s_extended_resp && s_resp_full_len <= (uint16_t)sizeof(s_tcl.m_resp_buf)) {
        /* Extended-length request: one APDU response carried by T=CL I-block
         * chaining, with no APDU-level 61XX. s_tcl.m_resp_buf is only 260
         * bytes; longer responses fall through to the 61XX path below. */
        memcpy(s_tcl.m_resp_buf, s_resp_full, s_resp_full_len);
        s_tcl.m_resp_len = s_resp_full_len;
        s_tcl.m_tx_off      = 0;
        s_tcl.m_tx_frag     = resp_frag();
        s_tcl.m_tx_chaining = true;
        s_tcl.m_response_ready = true;
        s_getresp_pending = false;
        s_resp_sent = s_resp_full_len;
        nfc_tag_14a_set_frame_delay_max(F2_NFC_FDT_MAX);
        nfc_tag_14a_4_base_respond(&s_tcl);
        return;
    }

    uint16_t frag = resp_frag();
    uint16_t cap  = frag;   /* SW is already part of s_resp_full */
    if (cap > NFC_14A_4_MAX_APDU) cap = NFC_14A_4_MAX_APDU;

    uint16_t remain = (uint16_t)(s_resp_full_len - off);
    uint16_t n = (remain < cap) ? remain : cap;
    if (n < 2) n = (remain < 2) ? remain : 2;
    if (n > sizeof(s_tcl.m_resp_buf)) n = (uint16_t)sizeof(s_tcl.m_resp_buf);

    memcpy(s_tcl.m_resp_buf, &s_resp_full[off], n);
    bool more = ((uint32_t)off + n < s_resp_full_len);
    if (more) {
        /* SW 61 <bytes still unread after this chunk, including the two
         * bytes overwritten by the SW itself>. SW2 is one byte, so clamp:
         * the reader keeps issuing GET RESPONSE until it sees 9000. */
        uint16_t left = (uint16_t)(s_resp_full_len - off - n + 2u);
        if (left > 255u) left = 255u;
        s_tcl.m_resp_buf[n - 2] = 0x61;
        s_tcl.m_resp_buf[n - 1] = (uint8_t)left;
    }
    s_tcl.m_resp_len = n;

    s_tcl.m_tx_off      = 0;
    s_tcl.m_tx_frag     = frag;
    s_tcl.m_tx_chaining = true;   /* base_respond clears it after the last block */
    s_tcl.m_response_ready = true;

    s_resp_sent       = (uint16_t)(off + (more ? n - 2u : n));
    s_getresp_pending = more;


    /* [FSD][frag][off LE][n][more][SW1][SW2] */
    uint8_t chunk[8] = {
        (uint8_t)nfc_tag_14a_get_reader_fsd(), (uint8_t)frag,
        (uint8_t)(off & 0xFFu), (uint8_t)(off >> 8),
        (uint8_t)n, more ? 1u : 0u,
        (n >= 2u) ? s_tcl.m_resp_buf[n - 2u] : 0u,
        (n >= 2u) ? s_tcl.m_resp_buf[n - 1u] : 0u
    };
    f2_nfc_trace("CHUNK", chunk, sizeof(chunk));

    nfc_tag_14a_set_frame_delay_max(F2_NFC_FDT_MAX);
    nfc_tag_14a_4_base_respond(&s_tcl);
}

/* ------------------------------------------------------------------------- */
/* Core dispatch                                                             */
/* ------------------------------------------------------------------------- */

static void dispatch_core(const uint8_t *req, size_t req_len, bool ctap2) {
    /* Keep a retryable copy: the core may return F2_CORE_PENDING until a user
     * gesture arrives, then we must re-send the very same request. */
    if (req != s_req) {
        if (req_len > sizeof(s_req)) {
            respond_sw(0x6A, 0x80);
            return;
        }
        memcpy(s_req, req, req_len);
    }
    s_req_len = req_len;

    fido2_request_t ctx;
    ctx.transport    = FIDO2_TRANSPORT_NFC;   /* NFC tap satisfies the UP gate */
    ctx.uv_requested = false;                /* never auto-grant UV */

    size_t out_len = 0;
    uint8_t st = f2_core_dispatch(s_req, req_len, &ctx,
                                  ctap2 ? &s_resp_full[1] : s_resp_full,
                                  ctap2 ? sizeof(s_resp_full) - 3 : sizeof(s_resp_full),
                                  &out_len);

    uint8_t st_byte = (uint8_t)st;
    f2_nfc_trace("CTAPST", &st_byte, 1u);

    if (st == F2_CORE_PENDING) {
        f2_nfc_trace("PENDING", NULL, 0u);
        s_core_pending = true;
        s_core_pending_ctap2 = ctap2;
        return;   /* s_req/s_req_len stay intact for the retry */
    }
    s_core_pending = false;

    if (ctap2) {
        if (out_len > sizeof(s_resp_full) - 3) {
            out_len = sizeof(s_resp_full) - 3;
        }
        s_resp_full[0] = st;                 /* CTAP status byte */
        uint16_t n = (uint16_t)out_len + 1;
        s_resp_full[n++] = 0x90;
        s_resp_full[n++] = 0x00;
        s_resp_full_len = n;
        f2_nfc_trace("CTAPRESP", s_resp_full, n < 64u ? n : 64u);
        return;
    }

    /* U2F: the core returns the complete response including SW 9000. */
    if (out_len < 2 || out_len > sizeof(s_resp_full)) {
        if (req_len >= 2 && req[1] == 0x03) {
            stage_full(s_version_resp, sizeof(s_version_resp));
        } else {
            respond_sw(0x6A, 0x80);
        }
        return;
    }
    s_resp_full_len = (uint16_t)out_len;
    f2_nfc_trace("CTAPRESP", s_resp_full, out_len < 64u ? out_len : 64u);
}

static void handle_ctap2(const f2_apdu_t *ap, bool chained) {
    s_extended_resp = ap->extended;
    f2_nfc_trace("CTAPREQ", ap->data, ap->len < 64u ? (size_t)ap->len : 64u);
    /* P1 bit 7 = "client supports GETRESPONSE"; the other bits are RFU. */
    if ((ap->p1 & 0x7Fu) != 0x00u || ap->p2 != 0x00u) {
        trace_reject(1u, 0x6Au);
        s_req_len = 0;
        s_req_chaining = false;
        respond_sw(0x6A, 0x80);
        return;
    }

    if (ap->len != 0u && ap->data[0] == 0x11u) {   /* CTAP CANCEL */
        s_req_len = 0;
        s_req_chaining = false;
        s_core_pending = false;
        f2_core_cancel_request();
        /* Reply to the CANCEL APDU with CTAP status 0x2D + SW 9000. A gated
         * request may have pushed its own 0x2D via the transport; that is the
         * same status, so drop the duplicate and emit one answer. */
        s_status_pending = false;
        s_resp_full[0] = (uint8_t)FIDO2_ST_KEEPALIVE_CANCEL;
        s_resp_full[1] = 0x90;
        s_resp_full[2] = 0x00;
        s_resp_full_len = 3;
        return;
    }

    if (chained) {
        if ((size_t)ap->len > F2_NFC_REQ_MAX - s_req_len) {
            trace_reject(2u, 0x6Au);
            s_req_len = 0;
            s_req_chaining = false;
            respond_sw(0x6A, 0x80);
            return;
        }
        if (ap->len) memcpy(&s_req[s_req_len], ap->data, ap->len);
        s_req_len += ap->len;
        s_req_chaining = true;
        respond_sw(0x90, 0x00);   /* acknowledge the fragment */
        return;
    }

    size_t total = s_req_len + (size_t)ap->len;
    if (total == 0 || total > F2_NFC_REQ_MAX) {
        trace_reject(3u, 0x6Au);
        s_req_len = 0;
        s_req_chaining = false;
        respond_sw(0x6A, 0x80);
        return;
    }
    if (s_req_chaining && s_req_len) {
        memcpy(&s_req[s_req_len], ap->data, ap->len);
    } else {
        memcpy(s_req, ap->data, ap->len);
    }
    s_req_len = total;
    s_req_chaining = false;

    dispatch_core(s_req, s_req_len, true);
    if (!s_core_pending) s_req_len = 0;
}

/* ------------------------------------------------------------------------- */
/* NFCT callbacks (ISR context)                                              */
/* ------------------------------------------------------------------------- */

static void f2_nfc_cb_reset(void) {
    nfc_tag_14a_4_reset_state(&s_tcl);
    s_desfire_probe_step = 0u;
    s_tcl.m_resp_len = 0;
    s_req_len = 0;
    s_req_chaining = false;
    s_core_pending = false;
    s_getresp_pending = false;
    s_resp_full_len = 0;
    s_resp_sent = 0;
    s_apdu_pending = false;
    s_status_pending = false;
    s_selected = false;
    s_extended_resp = false;
}

static void f2_nfc_cb_field(bool present) {
    uint8_t field_byte = present ? 1u : 0u;
    f2_nfc_trace("FIELD", &field_byte, 1u);
    /* Both field entry and leave start a fresh applet session. */
    s_selected = false;
    s_extended_resp = false;
    s_desfire_probe_step = 0u;   /* both entry and leave start a fresh probe */
    if (present) {
        s_field_presence = true;   /* one tap -> one UP grant in poll() */
    } else {
        s_field_presence = false;
        s_req_len = 0;
        s_req_chaining = false;
        s_core_pending = false;
        s_getresp_pending = false;
        s_status_pending = false;
        s_resp_full_len = 0;
    }
}

static void f2_nfc_cb_state(uint8_t *data, uint16_t szBits) {
    /* Diagnostic: log before any filter so we can tell whether the handler
     * is invoked at all. Up to 8 raw bytes plus szBits (low byte). */
    uint8_t cb_state[9];
    size_t cb_state_len = 0u;
    if (data != NULL) {
        size_t n = ((szBits / 8u) < 8u) ? (size_t)(szBits / 8u) : 8u;
        memcpy(cb_state, data, n);
        cb_state_len = n;
    }
    cb_state[cb_state_len++] = (uint8_t)szBits;
    f2_nfc_trace("CBSTATE", cb_state, cb_state_len);

    if (!s_installed) return;
    if ((szBits & 7u) != 0u || szBits < 24u) return;

    /* cb_state receives BITS; the 14A-4 engine works in BYTES. */
    uint16_t szBytes = szBits / 8u;

    f2_nfc_trace("FRAME", data, szBytes < 32u ? szBytes : 32u);

    /* DESELECT ends the T=CL session. Let base_handler echo it (and reset its
     * own state), then reset ours too. */
    if ((data[0] & 0xF7u) == 0xC2u) {
        (void)nfc_tag_14a_4_base_handler(&s_tcl, data, szBytes);
        f2_nfc_cb_reset();
        return;
    }

    if (!nfc_tag_14a_4_base_handler(&s_tcl, data, szBytes)) {
        return;
    }

    /* base_handler leaves the trailing 2 CRC bytes in m_apdu_len. */
    if (s_tcl.m_apdu_len >= 2) {
        s_tcl.m_apdu_len -= 2;
    } else {
        s_tcl.m_apdu_len = 0;
    }
    s_tcl.m_resp_len = 0;
    s_tcl.m_response_ready = false;

    __DMB();
    s_apdu_pending = true;
    __DMB();

    /* No response staged yet: emit S(WTX) so the reader waits for the tick. */
    nfc_tag_14a_4_base_respond(&s_tcl);
}

/* ------------------------------------------------------------------------- */
/* Public API                                                                */
/* ------------------------------------------------------------------------- */

void f2_nfc_init(void) {
    s_req_len = 0;
    s_req_chaining = false;
    s_core_pending = false;
    s_resp_full_len = 0;
    s_resp_sent = 0;
    s_getresp_pending = false;
    s_field_presence = false;
    s_apdu_pending = false;
    s_status_pending = false;
    s_installed = false;
    nfc_tag_14a_4_reset_state(&s_tcl);
    f2_transport_register(&m_fido2_nfc_transport);

    s_handler.cb_reset    = f2_nfc_cb_reset;
    s_handler.cb_field    = f2_nfc_cb_field;
    s_handler.cb_state    = f2_nfc_cb_state;
    s_handler.get_coll_res = nfc_tag_14a_4_get_coll_res;

    f2_nfc_trace("INIT", NULL, 0u);
}

void f2_nfc_reinstall_handler(void) {
    if (s_installed) {
        nfc_tag_14a_set_handler(&s_handler);
    }
}

void f2_nfc_set_armed(bool armed) {
    uint8_t arm_byte = armed ? 1u : 0u;
    f2_nfc_trace("ARM", &arm_byte, 1u);

    if (armed) {
        s_req_len = 0;
        s_req_chaining = false;
        s_core_pending = false;
        s_resp_full_len = 0;
        s_resp_sent = 0;
        s_getresp_pending = false;
        s_apdu_pending = false;
        s_status_pending = false;
        nfc_tag_14a_4_reset_state(&s_tcl);

        /* Force ISO14443-4 SAK bit 6 (0x20) in the active slot's RAM buffer so
         * readers send RATS/SELECT instead of stopping after REQA. RAM only. */
        tag_data_buffer_t *buf = get_buffer_by_tag_type(TAG_TYPE_HF14A_4);
        if (buf != NULL && buf->length >= sizeof(nfc_tag_14a_4_information_t)) {
            nfc_tag_14a_4_information_t *info = (nfc_tag_14a_4_information_t *)buf->buffer;
            uint8_t sak = 0x20u;
            info->res_coll.sak[0] = sak;
            f2_nfc_trace("SAKSET", &sak, 1u);

            /* Same RAM-only treatment for the ATS: an empty ATS makes nfc_14a.c
             * NAK RATS, so iOS stops before any FIDO2 APDU is exchanged. */
            static const uint8_t fido_ats[] = {
                0x05, 0x78, 0x91, 0xE8, 0x00
            };
            info->res_coll.ats.length = sizeof(fido_ats);
            memcpy(info->res_coll.ats.data, fido_ats, sizeof(fido_ats));
            f2_nfc_trace("ATSSET", fido_ats, (uint8_t)sizeof(fido_ats));
        } else {
            f2_nfc_trace("SAKFAIL", NULL, 0u);
        }

        __DMB();
        s_installed = true;
        __DMB();
        nfc_tag_14a_set_handler(&s_handler);
        f2_nfc_trace("HANDLER", NULL, 0u);
    } else {
        __DMB();
        s_installed = false;
        __DMB();
        s_apdu_pending = false;
        s_getresp_pending = false;
        s_status_pending = false;
        s_req_len = 0;
        s_req_chaining = false;
        s_core_pending = false;

        /* Hand the field back to the slot's normal 14A-4 handler. No FDS
         * writes: data_loadcb only rebinds to the existing slot buffer. */
        nfc_tag_14a_4_reset_handler();
        f2_nfc_trace("UNARM", NULL, 0u);
        tag_data_buffer_t *buf = get_buffer_by_tag_type(TAG_TYPE_HF14A_4);
        if (buf != NULL) {
            nfc_tag_14a_4_data_loadcb(TAG_TYPE_HF14A_4, buf);
        }
    }
}

bool f2_nfc_available(void) {
    return s_installed;
}

void f2_nfc_poll(void) {
    static bool s_last_installed = false;
    if (s_installed != s_last_installed) {
        s_last_installed = s_installed;
        uint8_t poll_byte = s_installed ? 1u : 0u;
        f2_nfc_trace("POLL", &poll_byte, 1u);
    }
    if (!s_installed) return;

    /* Field entry is user presence. A tap grants UP+UV once per tap, matching
     * the physical-button behavior; the first gated command consumes it. WebKit
     * sends options.uv=true on nearly every ceremony, so NFC must grant UV too. */
    if (s_field_presence) {
        s_field_presence = false;
        (void)f2_core_grant(FIDO2_GATE_UP);
        (void)f2_core_grant(FIDO2_GATE_UV);
    }

    /* A core timeout/CANCEL status replaces any held request. */
    if (s_status_pending) {
        s_status_pending = false;
        s_req_len = 0;
        s_req_chaining = false;
        s_resp_full[0] = s_status_byte;
        s_resp_full[1] = 0x90;
        s_resp_full[2] = 0x00;
        s_resp_full_len = 3;
        stage_chunk(0);
        return;
    }

    /* A request the core deferred on a gate is retried verbatim on later
     * ticks. The reader is held off with S(WTX) until a response exists. */
    if (s_core_pending) {
        f2_nfc_trace("RETRY", NULL, 0u);
        dispatch_core(s_req, s_req_len, s_core_pending_ctap2);
        if (s_core_pending) return;
        s_req_len = 0;
        stage_chunk(0);
        return;
    }

    if (!s_apdu_pending) return;
    __DMB();
    s_apdu_pending = false;
    __DMB();

    /* Snapshot the APDU before the slow dispatch; an ISR may overwrite the
     * shared T=CL buffer while the core is signing. */
    uint8_t apdu[NFC_14A_4_MAX_APDU];
    uint16_t len = s_tcl.m_apdu_len;
    if (len > sizeof(apdu)) len = sizeof(apdu);
    memcpy(apdu, s_tcl.m_apdu_buf, len);
    f2_nfc_trace("APDU", apdu, len);

    f2_apdu_t a;
    uint16_t off = 0;
    if (len == 0 || !parse_apdu(apdu, len, &a)) {
        trace_reject(4u, 0x6Au);
        respond_sw(0x6A, 0x80);
    } else if (a.cla == 0x00 && a.ins == 0x60 && a.len == 0) {
        /* Native GET_VERSION: one-byte APDU, iOS sends this before FIDO SELECT. */
        f2_nfc_trace("PROBE", &a.ins, 1u);
        s_desfire_probe_step = 1u;
        stage_full(s_native_more, sizeof(s_native_more));
    } else if (a.cla == 0x00 && a.ins == 0xAF && a.len == 0) {
        /* Native ADDITIONAL_FRAME: second frame carries the UID. */
        f2_nfc_trace("PROBE", &a.ins, 1u);
        if (s_desfire_probe_step >= 2u) {
            s_desfire_probe_step = 0u;
            stage_full(s_native_final, sizeof(s_native_final));
        } else {
            s_desfire_probe_step++;
            stage_full(s_native_more, sizeof(s_native_more));
        }
    } else if (a.cla == 0x90 && a.ins == 0x60) {
        /* Wrapped GET_VERSION: full version + UID in one answer. */
        f2_nfc_trace("PROBE", &a.ins, 1u);
        s_desfire_probe_step = 0u;
        stage_wrapped(s_wrapped_full, sizeof(s_wrapped_full), 0x91u, 0x00u);
    } else if (a.cla == 0x90 && a.ins == 0xAF) {
        /* Wrapped ADDITIONAL_FRAME: version first, then the UID. */
        f2_nfc_trace("PROBE", &a.ins, 1u);
        if (s_desfire_probe_step != 0u) {
            s_desfire_probe_step = 0u;
            stage_wrapped(s_wrapped_part3, sizeof(s_wrapped_part3), 0x91u, 0x00u);
        } else {
            s_desfire_probe_step = 1u;
            stage_wrapped(s_wrapped_part1, sizeof(s_wrapped_part1), 0x91u, 0xAFu);
        }
    } else if (a.cla == 0x00 && a.ins == 0xA4) {
        f2_nfc_trace("BRANCH", apdu, 4u);
        /* SELECT by AID (P1=04). Non-FIDO AIDs (e.g. Type 4 NDEF) get 6A82. */
        if (a.p1 != 0x04 || a.data == NULL ||
                a.len != sizeof(s_aid) || memcmp(a.data, s_aid, sizeof(s_aid)) != 0) {
            trace_reject(5u, 0x6Au);
            respond_sw(0x6A, 0x82);
        } else {
            s_selected = true;
            s_extended_resp = false;
            stage_full(s_version_resp, sizeof(s_version_resp));
        }
    } else if (a.cla == 0x80 && a.ins == 0x12 && a.p1 == 0x01u && a.p2 == 0x00u) {
        /* NFCCTAP_CONTROL END_CTAP_MSG: deselect until the next SELECT. */
        f2_nfc_trace("BRANCH", apdu, 4u);
        s_selected = false;
        s_req_len = 0;
        s_req_chaining = false;
        s_core_pending = false;
        s_getresp_pending = false;
        s_status_pending = false;
        s_resp_full_len = 0;
        s_resp_sent = 0;
        s_extended_resp = false;
        respond_sw(0x90, 0x00);
    } else if (!s_selected &&
               ((a.cla == 0x80 && (a.ins == 0x10 || a.ins == 0x11)) ||
                (a.cla == 0x00 && (a.ins == 0x01 || a.ins == 0x02 || a.ins == 0x03)))) {
        /* CTAP/U2F commands require an explicit FIDO applet SELECT. */
        f2_nfc_trace("BRANCH", apdu, 4u);
        respond_sw(0x6A, 0x82);
    } else if (a.cla == 0x80 && a.ins == 0x10) {
        f2_nfc_trace("BRANCH", apdu, 4u);
        handle_ctap2(&a, false);
    } else if (a.cla == 0x90 && a.ins == 0x10) {
        f2_nfc_trace("BRANCH", apdu, 4u);
        handle_ctap2(&a, true);   /* CLA chaining bit: collect fragments */
    } else if ((a.cla == 0x80 || a.cla == 0x00) && (a.ins == 0x11 || a.ins == 0xC0)) {
        f2_nfc_trace("BRANCH", apdu, 4u);
        if (a.p1 != 0x00u || a.p2 != 0x00u) {
            trace_reject(6u, 0x6Au);
            respond_sw(0x6A, 0x80);
        } else if (s_getresp_pending) {
            off = s_resp_sent;
        } else {
            trace_reject(7u, 0x6Du);
            respond_sw(0x6D, 0x00);
        }
    } else if (a.cla == 0x00 && (a.ins == 0x01 || a.ins == 0x02 || a.ins == 0x03)) {
        f2_nfc_trace("BRANCH", apdu, 4u);
        s_extended_resp = a.extended;
        dispatch_core(apdu, len, false);   /* raw U2F APDU, core appends SW */
    } else {
        f2_nfc_trace("BRANCH", apdu, 4u);
        trace_reject(8u, 0x6Du);
        respond_sw(0x6D, 0x00);            /* unknown INS */
    }

    if (s_status_pending) return;   /* core pushed a status; emit it next tick */
    stage_chunk(off);
}
