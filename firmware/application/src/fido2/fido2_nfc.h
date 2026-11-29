/* NFC (ISO14443-4 / ISO7816 APDU) CTAP transport for the FIDO2 standalone mode.
 * Plain C11; no SDK headers needed by includers. */
#ifndef FIDO2_NFC_H
#define FIDO2_NFC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Dedicated ISR-safe trace buffer, independent of the Nordic log pool. */
#define F2_NFC_TRACE_CAP 1024u

/* Append one record: [u32 timestamp_ms LE][u8 taglen][tag][u16 datalen LE][data].
   Safe from ISR and main context; drops the record if it does not fit. */
void f2_nfc_trace(const char *tag, const uint8_t *data, size_t len);
/* Copy out the whole buffer and reset it. Returns bytes written. */
size_t f2_nfc_trace_dump(uint8_t *out, size_t cap);

/* Call once at mode initialisation (resets transport state only). */
void f2_nfc_init(void);

/* Install/remove the NFCT handler. set_armed(true) owns the 14A handler until
 * set_armed(false) restores the slot's normal 14A-4 handler. */
void f2_nfc_set_armed(bool armed);

/* Re-install our NFCT handler if we still own the slot. Call from the field
 * detect path: another module may have overwritten the handler after arming. */
void f2_nfc_reinstall_handler(void);

/* Call from the standalone mode tick: moves a completed APDU out of the ISR,
 * dispatches it to the core and stages the response for transmission. */
void f2_nfc_poll(void);

/* True while this transport owns the NFCT handler. */
bool f2_nfc_available(void);

#endif /* FIDO2_NFC_H */
