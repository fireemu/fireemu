#ifndef FEMU_WS_H
#define FEMU_WS_H

/* The WebSocket protocol (RFC 6455) as a server speaks it, after the HTTP upgrade: the opening handshake key,
 * client frame decoding, server frame encoding, and message reassembly. No extensions or subprotocols are
 * negotiated, so any reserved bit is a protocol error. Mirrors the reference
 * `crates/fireemu-adapter-database/src/websocket.rs` (`accept_key`, `decode`, `encode`, `Assembler`,
 * `close_message`), including the order in which violations are reported. No I/O: the callers own the buffers. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_slice.h"
#include "pal.h"

#define FEMU_WS_OP_CONTINUATION 0x0U
#define FEMU_WS_OP_TEXT         0x1U
#define FEMU_WS_OP_BINARY       0x2U
#define FEMU_WS_OP_CLOSE        0x8U
#define FEMU_WS_OP_PING         0x9U
#define FEMU_WS_OP_PONG         0xAU

/* The longest server frame header: two bytes and a 64-bit length. */
#define FEMU_WS_MAX_SERVER_HEADER 10U
/* `base64(sha1(key + GUID))`: 28 characters and a terminating NUL. */
#define FEMU_WS_ACCEPT_KEY_CHARS 28U

/* The close codes this server sends (reference `CloseCode`). */
#define FEMU_WS_CLOSE_NORMAL       1000U
#define FEMU_WS_CLOSE_PROTOCOL     1002U
#define FEMU_WS_CLOSE_INVALID_DATA 1007U
#define FEMU_WS_CLOSE_TOO_BIG      1009U

typedef enum {
  FEMU_WS_OK = 0,
  FEMU_WS_NEED_MORE = 1,            /* the buffer does not yet hold a whole frame */
  FEMU_WS_ERR_RESERVED_BITS = 2,    /* RSV1-3 set without a negotiated extension */
  FEMU_WS_ERR_UNKNOWN_OPCODE = 3,   /* an opcode RFC 6455 does not define */
  FEMU_WS_ERR_UNMASKED = 4,         /* a client frame without a mask */
  FEMU_WS_ERR_BAD_CONTROL = 5,      /* a control frame that is fragmented or longer than 125 bytes */
  FEMU_WS_ERR_TOO_BIG = 6,          /* a frame or message longer than the limit */
  FEMU_WS_ERR_UNEXPECTED_CONTINUATION = 7, /* a continuation with no message to continue */
  FEMU_WS_ERR_EXPECTED_CONTINUATION = 8,   /* a new data frame while a fragmented message is open */
  FEMU_WS_ERR_INVALID_UTF8 = 9,     /* a text message, or a close reason, that is not UTF-8 */
  FEMU_WS_ERR_BAD_CLOSE = 10,       /* a close payload of one byte, or a code no endpoint may send */
  FEMU_WS_ERR_OOM = 11              /* the reassembly buffer could not grow */
} femu_ws_status_t;

typedef struct {
  bool fin;
  uint8_t opcode;
  uint64_t payload_len;
  uint8_t mask[4];
  size_t header_len; /* bytes before the payload, the masking key included */
} femu_ws_frame_hdr_t;

typedef struct {
  bool fin;
  uint8_t opcode;
  femu_slice_t payload; /* unmasked, in place in the caller's buffer */
  size_t consumed;      /* bytes of the buffer the frame used */
} femu_ws_frame_t;

/* The `Sec-WebSocket-Accept` value for a `Sec-WebSocket-Key` (surrounding blanks trimmed, as the reference's
 * `key.trim()`), written as 28 characters and a NUL. False when the reference has no key: its `HeaderValue::to_str`
 * refuses a value with a byte other than a tab or visible ASCII and a space (and then answers 400), or when memory
 * for a long key runs out. */
bool femu_ws_accept_key(femu_slice_t key, char out[FEMU_WS_ACCEPT_KEY_CHARS + 1U]);

/* Decodes the header of the frame at the start of `buf`. `FEMU_WS_NEED_MORE` until the header and masking key are
 * in; payloads longer than `max_payload` are refused before their bytes arrive. */
femu_ws_status_t femu_ws_decode_header(femu_slice_t buf, uint64_t max_payload, femu_ws_frame_hdr_t *out);

/* Decodes a whole frame at the start of `buf` and unmasks its payload in place. `FEMU_WS_NEED_MORE` until the
 * payload is in; on any other status nothing is modified. */
femu_ws_status_t femu_ws_decode_frame(uint8_t *buf, size_t len, uint64_t max_payload, femu_ws_frame_t *out);

/* The close code to answer a violation with (reference `ProtocolError::close_code`): 1009 for a message too big
 * (or one that could not be buffered), 1007 for invalid UTF-8, 1002 for any other violation. */
uint16_t femu_ws_close_code_for(femu_ws_status_t status)
  _ensures(return == ((status == 6 || status == 11) ? 1009 : (status == 9 ? 1007 : 1002)));

/* --- C-with-PAL verified kernels --- */

/* XORs `len` bytes with the four-byte masking key, starting at key offset 0 (RFC 6455 section 5.3). */
void femu_ws_unmask(_array uint8_t *buf, size_t len, _array const uint8_t *mask)
  _requires(buf._length == len && mask._length == 4)
  _ensures(buf._length == len)
  _ensures(_forall(size_t k, k < len ==> buf[k] == (uint8_t)((uint32_t)_old(buf[k]) ^ (uint32_t)mask[k % 4])));

/* Writes the header of one final, unmasked server frame (reference `encode`: the shortest length form) and returns
 * its length: 2 for payloads up to 125 bytes, 4 up to 65535, 10 beyond. `out` holds at least 10 bytes. */
size_t femu_ws_encode_header(_array uint8_t *out, size_t out_len, uint8_t opcode, uint64_t payload_len)
  _requires(out._length == out_len && out_len >= 10)
  _ensures(return == 2 || return == 4 || return == 10)
  _ensures(payload_len <= 125 ==> return == 2)
  _ensures(payload_len > 125 && payload_len <= 65535 ==> return == 4)
  _ensures(payload_len > 65535 ==> return == 10);

/* --- Message reassembly (reference `Assembler`) --- */

typedef enum {
  FEMU_WS_MSG_NONE = 0, /* a fragment of a message still open */
  FEMU_WS_MSG_TEXT,
  FEMU_WS_MSG_BINARY,
  FEMU_WS_MSG_PING,
  FEMU_WS_MSG_PONG,
  FEMU_WS_MSG_CLOSE
} femu_ws_msg_kind_t;

typedef struct {
  femu_ws_msg_kind_t kind;
  femu_slice_t payload;   /* valid until the next push; for a close, the whole close payload */
  bool has_close_code;    /* a close that named a code */
  uint16_t close_code;
} femu_ws_message_t;

typedef struct {
  size_t max_message;
  bool open;
  uint8_t open_opcode;
  uint8_t *buf;
  size_t len;
  size_t cap;
} femu_ws_assembler_t;

void femu_ws_assembler_init(femu_ws_assembler_t *a, size_t max_message);
void femu_ws_assembler_destroy(femu_ws_assembler_t *a);

/* Takes the next decoded frame; `out->kind` is not `FEMU_WS_MSG_NONE` once a message or control frame is
 * complete. Control frames pass through between the fragments of a message. A violation leaves the assembler
 * unusable (the connection ends). */
femu_ws_status_t femu_ws_assembler_push(femu_ws_assembler_t *a,
                                        bool fin,
                                        uint8_t opcode,
                                        femu_slice_t payload,
                                        femu_ws_message_t *out);

#endif
