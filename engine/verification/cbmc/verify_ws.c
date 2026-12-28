/* WebSocket frames (native/wire/femu_ws.c): what the PAL contracts of `femu_ws_unmask_scalar` and `femu_ws_encode_header`
 * leave to tests (the bytes they write), and memory safety of the frame decoder (the header decoder extracted from
 * FemuWsSpec.fst plus the C that unmasks the payload) over every input up to the bound. */
#define FEMU_SCALAR_SCANS 1

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#undef memcpy
#undef memmove
#undef memset

#include "../../native/base/femu_utf8.c"
#include "../../native/wire/generated/FemuWsSpec.c"
#include "../../native/wire/femu_ws.c"

uint8_t nondet_u8(void);
uint64_t nondet_u64(void);
size_t nondet_size(void);

#define WS_MAX_BUF 16U

/* Harness 1: unmasking XORs each byte with the key byte at its position (and twice restores the bytes); the server
 * header is FIN + opcode, no mask bit, and the length in the shortest of the three encodings, big-endian. */
void proof_ws_unmask_and_encode(void) {
  uint8_t buf[WS_MAX_BUF], orig[WS_MAX_BUF], mask[4];
  size_t len = nondet_size();
  __CPROVER_assume(len <= WS_MAX_BUF);
  for (size_t i = 0U; i < WS_MAX_BUF; i++) {
    buf[i] = nondet_u8();
    orig[i] = buf[i];
  }
  for (size_t i = 0U; i < 4U; i++) mask[i] = nondet_u8();
  femu_ws_unmask(buf, len, mask);
  for (size_t i = 0U; i < WS_MAX_BUF; i++) {
    if (i < len) {
      assert(buf[i] == (uint8_t)(orig[i] ^ mask[i % 4U]));
    } else {
      assert(buf[i] == orig[i]);
    }
  }
  femu_ws_unmask(buf, len, mask);
  for (size_t i = 0U; i < WS_MAX_BUF; i++) assert(buf[i] == orig[i]);

  uint8_t hdr[FEMU_WS_MAX_SERVER_HEADER];
  uint8_t opcode = nondet_u8();
  uint64_t plen = nondet_u64();
  size_t hn = femu_ws_encode_header(hdr, sizeof(hdr), opcode, plen);
  assert(hdr[0] == (uint8_t)(0x80U | (opcode & 0x0FU)));
  assert((hdr[1] & 0x80U) == 0U);
  uint64_t got;
  if (plen <= 125U) {
    assert(hn == 2U);
    got = hdr[1];
  } else if (plen <= 65535U) {
    assert(hn == 4U && hdr[1] == 126U);
    got = ((uint64_t)hdr[2] << 8U) | hdr[3];
  } else {
    assert(hn == 10U && hdr[1] == 127U);
    got = 0U;
    for (size_t k = 2U; k < 10U; k++) got = (got << 8U) | hdr[k];
  }
  assert(got == plen);
}

/* Harness 2: decoding any bytes up to the bound stays in bounds; a decoded frame is masked, within the limit, its
 * payload ends where the frame does, and control frames are final and short. */
void proof_ws_decode_frame(void) {
  uint8_t buf[WS_MAX_BUF];
  for (size_t i = 0U; i < WS_MAX_BUF; i++) buf[i] = nondet_u8();
  size_t len = nondet_size();
  __CPROVER_assume(len <= WS_MAX_BUF);
  uint64_t max = nondet_u64();
  uint8_t *heap = (uint8_t *)malloc(len);
  __CPROVER_assume(heap != NULL);
  memcpy(heap, buf, len);
  femu_ws_frame_t f;
  femu_ws_status_t st = femu_ws_decode_frame(heap, len, max, &f);
  assert(st <= FEMU_WS_ERR_TOO_BIG);
  if (st == FEMU_WS_OK) {
    assert(len >= 2U && (buf[1] & 0x80U) != 0U && (buf[0] & 0x70U) == 0U);
    assert(f.consumed <= len && f.consumed >= 6U);
    assert((uint64_t)f.payload.len <= max);
    assert(f.payload.ptr + f.payload.len == heap + f.consumed);
    assert(f.opcode == (buf[0] & 0x0FU) && f.fin == ((buf[0] & 0x80U) != 0U));
    if (f.opcode >= 8U) assert(f.fin && f.payload.len <= 125U);
    size_t hl = f.consumed - f.payload.len;
    assert(hl == 6U || hl == 8U || hl == 14U);
    for (size_t i = 0U; i < f.payload.len; i++) assert(f.payload.ptr[i] == (uint8_t)(buf[hl + i] ^ buf[hl - 4U + i % 4U]));
  } else if (st == FEMU_WS_NEED_MORE) {
    for (size_t i = 0U; i < len; i++) assert(heap[i] == buf[i]); /* nothing unmasked until the frame is whole */
  }
  free(heap);
}
