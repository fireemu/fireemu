#include "femu_ws.h"

/* --- C-with-PAL verified kernels --- */

void femu_ws_unmask(_array uint8_t *buf, size_t len, _array const uint8_t *mask)
  _requires(buf._length == len && mask._length == 4)
  _ensures(buf._length == len)
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && buf._length == len && mask._length == 4)
  {
    buf[i] = (uint8_t)(buf[i] ^ mask[i % 4U]);
    i = i + 1U;
  }
}

size_t femu_ws_encode_header(_array uint8_t *out, size_t out_len, uint8_t opcode, uint64_t payload_len)
  _requires(out._length == out_len && out_len >= 10)
  _ensures(return == 2 || return == 4 || return == 10)
  _ensures(payload_len <= 125 ==> return == 2)
  _ensures(payload_len > 125 && payload_len <= 65535 ==> return == 4)
  _ensures(payload_len > 65535 ==> return == 10)
{
  (void)out_len;
  out[0] = (uint8_t)(0x80U | (opcode & 0x0FU));
  if (payload_len <= 125U) {
    out[1] = (uint8_t)payload_len;
    return 2U;
  }
  if (payload_len <= 65535U) {
    out[1] = 126U;
    out[2] = (uint8_t)(payload_len >> 8U);
    out[3] = (uint8_t)payload_len;
    return 4U;
  }
  out[1] = 127U;
  out[2] = (uint8_t)(payload_len >> 56U);
  out[3] = (uint8_t)(payload_len >> 48U);
  out[4] = (uint8_t)(payload_len >> 40U);
  out[5] = (uint8_t)(payload_len >> 32U);
  out[6] = (uint8_t)(payload_len >> 24U);
  out[7] = (uint8_t)(payload_len >> 16U);
  out[8] = (uint8_t)(payload_len >> 8U);
  out[9] = (uint8_t)payload_len;
  return 10U;
}

#ifndef C2PULSE

#include <stdlib.h>
#include <string.h>

#include "FemuWsSpec.h"
#include "femu_crypto.h"

static const char k_ws_guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

bool femu_ws_accept_key(femu_slice_t key, char out[FEMU_WS_ACCEPT_KEY_CHARS + 1U]) {
  out[0] = '\0';
  for (size_t i = 0U; i < key.len; i++) {
    uint8_t b = key.ptr[i];
    if (b == 0x7FU || (b < 0x20U && b != '\t') || b >= 0x80U) return false; /* `HeaderValue::to_str` */
  }
  size_t lo = 0U, hi = key.len;
  /* `str::trim` on what `to_str` lets through: only spaces and tabs are white space there. */
  while (lo < hi && (key.ptr[lo] == ' ' || key.ptr[lo] == '\t')) lo++;
  while (hi > lo && (key.ptr[hi - 1U] == ' ' || key.ptr[hi - 1U] == '\t')) hi--;
  size_t klen = hi - lo;
  size_t total = klen + sizeof(k_ws_guid) - 1U;
  uint8_t small[64U + sizeof(k_ws_guid)];
  uint8_t *joined = small;
  if (klen > 64U) {
    joined = (uint8_t *)malloc(total); /* the request head bounds the key */
    if (joined == NULL) return false;
  }
  if (klen > 0U) memcpy(joined, key.ptr + lo, klen);
  memcpy(joined + klen, k_ws_guid, sizeof(k_ws_guid) - 1U);
  uint8_t digest[FEMU_SHA1_DIGEST_BYTES];
  femu_sha1(femu_slice_from_bytes(joined, total), digest);
  if (joined != small) free(joined);
  /* Standard base64 with padding: 20 bytes are 6 full groups and one group of two bytes. */
  static const char k_b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t o = 0U;
  for (size_t i = 0U; i + 2U < FEMU_SHA1_DIGEST_BYTES; i += 3U) {
    uint32_t v = ((uint32_t)digest[i] << 16U) | ((uint32_t)digest[i + 1U] << 8U) | (uint32_t)digest[i + 2U];
    out[o++] = k_b64[(v >> 18U) & 63U];
    out[o++] = k_b64[(v >> 12U) & 63U];
    out[o++] = k_b64[(v >> 6U) & 63U];
    out[o++] = k_b64[v & 63U];
  }
  uint32_t v = ((uint32_t)digest[18] << 16U) | ((uint32_t)digest[19] << 8U);
  out[o++] = k_b64[(v >> 18U) & 63U];
  out[o++] = k_b64[(v >> 12U) & 63U];
  out[o++] = k_b64[(v >> 6U) & 63U];
  out[o++] = '=';
  out[o] = '\0';
  return true;
}

femu_ws_status_t femu_ws_decode_header(femu_slice_t buf, uint64_t max_payload, femu_ws_frame_hdr_t *out) {
  memset(out, 0, sizeof(*out));
  /* The verified decoder indexes with 32-bit offsets; a header never needs more than 14 bytes. */
  uint32_t limit = buf.len > 14U ? 14U : (uint32_t)buf.len;
  uint8_t fin = 0U, opcode = 0U;
  uint64_t plen = 0ULL;
  uint32_t mask = 0U, next = 0U;
  uint8_t st = FemuWsSpec_ws_read_frame_header((uint8_t *)buf.ptr, limit, 0U, limit, max_payload, &fin, &opcode,
                                               &plen, &mask, &next);
  if (st != 0U) return (femu_ws_status_t)st;
  out->fin = fin != 0U;
  out->opcode = opcode;
  out->payload_len = plen;
  out->mask[0] = (uint8_t)(mask >> 24U);
  out->mask[1] = (uint8_t)(mask >> 16U);
  out->mask[2] = (uint8_t)(mask >> 8U);
  out->mask[3] = (uint8_t)mask;
  out->header_len = (size_t)next;
  return FEMU_WS_OK;
}

femu_ws_status_t femu_ws_decode_frame(uint8_t *buf, size_t len, uint64_t max_payload, femu_ws_frame_t *out) {
  memset(out, 0, sizeof(*out));
  femu_ws_frame_hdr_t h;
  femu_ws_status_t st = femu_ws_decode_header(femu_slice_from_bytes(buf, len), max_payload, &h);
  if (st != FEMU_WS_OK) return st;
  /* `at + length` overflowing is the reference's TooBig; with `max_payload` bounded by memory it cannot happen. */
  if (h.payload_len > (uint64_t)(SIZE_MAX - h.header_len)) return FEMU_WS_ERR_TOO_BIG;
  size_t end = h.header_len + (size_t)h.payload_len;
  if (len < end) return FEMU_WS_NEED_MORE;
  femu_ws_unmask(buf + h.header_len, (size_t)h.payload_len, h.mask);
  out->fin = h.fin;
  out->opcode = h.opcode;
  out->payload = femu_slice_from_bytes(buf + h.header_len, (size_t)h.payload_len);
  out->consumed = end;
  return FEMU_WS_OK;
}

uint16_t femu_ws_close_code_for(femu_ws_status_t status) {
  if (status == FEMU_WS_ERR_TOO_BIG || status == FEMU_WS_ERR_OOM) return FEMU_WS_CLOSE_TOO_BIG;
  if (status == FEMU_WS_ERR_INVALID_UTF8) return FEMU_WS_CLOSE_INVALID_DATA;
  return FEMU_WS_CLOSE_PROTOCOL;
}

void femu_ws_assembler_init(femu_ws_assembler_t *a, size_t max_message) {
  memset(a, 0, sizeof(*a));
  a->max_message = max_message;
}

void femu_ws_assembler_destroy(femu_ws_assembler_t *a) {
  free(a->buf);
  memset(a, 0, sizeof(*a));
}

/* Reads a close payload (RFC 6455 sections 5.5.1 and 7.4): empty, or a code an endpoint may send followed by a
 * UTF-8 reason. */
static femu_ws_status_t close_message(femu_slice_t payload, femu_ws_message_t *out) {
  out->kind = FEMU_WS_MSG_CLOSE;
  out->payload = payload;
  if (payload.len == 0U) return FEMU_WS_OK;
  if (payload.len == 1U) return FEMU_WS_ERR_BAD_CLOSE;
  uint16_t code = (uint16_t)(((uint16_t)payload.ptr[0] << 8U) | payload.ptr[1]);
  if (!FemuWsSpec_ws_close_code_sendable(code)) return FEMU_WS_ERR_BAD_CLOSE;
  if (!femu_utf8_validate(payload.ptr + 2U, payload.len - 2U)) return FEMU_WS_ERR_INVALID_UTF8;
  out->has_close_code = true;
  out->close_code = code;
  return FEMU_WS_OK;
}

static bool assembler_append(femu_ws_assembler_t *a, femu_slice_t payload) {
  if (payload.len == 0U) return true;
  size_t need = a->len + payload.len;
  if (need > a->cap) {
    size_t ncap = a->cap < 256U ? 256U : a->cap;
    while (ncap < need) ncap = ncap > SIZE_MAX / 2U ? need : ncap * 2U;
    if (ncap > a->max_message) ncap = a->max_message;
    uint8_t *nb = (uint8_t *)realloc(a->buf, ncap);
    if (nb == NULL) return false;
    a->buf = nb;
    a->cap = ncap;
  }
  memcpy(a->buf + a->len, payload.ptr, payload.len);
  a->len = need;
  return true;
}

femu_ws_status_t femu_ws_assembler_push(femu_ws_assembler_t *a,
                                        bool fin,
                                        uint8_t opcode,
                                        femu_slice_t payload,
                                        femu_ws_message_t *out) {
  memset(out, 0, sizeof(*out));
  out->kind = FEMU_WS_MSG_NONE;
  if (opcode == FEMU_WS_OP_PING) {
    out->kind = FEMU_WS_MSG_PING;
    out->payload = payload;
    return FEMU_WS_OK;
  }
  if (opcode == FEMU_WS_OP_PONG) {
    out->kind = FEMU_WS_MSG_PONG;
    return FEMU_WS_OK;
  }
  if (opcode == FEMU_WS_OP_CLOSE) return close_message(payload, out);
  femu_slice_t whole;
  uint8_t kind_op;
  if (opcode == FEMU_WS_OP_CONTINUATION) {
    if (!a->open) return FEMU_WS_ERR_UNEXPECTED_CONTINUATION;
    /* The reference appends and then compares; refusing first keeps the buffer within the limit. */
    if (payload.len > a->max_message - a->len) return FEMU_WS_ERR_TOO_BIG;
    if (!assembler_append(a, payload)) return FEMU_WS_ERR_OOM;
    if (!fin) return FEMU_WS_OK;
    whole = femu_slice_from_bytes(a->buf, a->len);
    kind_op = a->open_opcode;
  } else if (opcode == FEMU_WS_OP_TEXT || opcode == FEMU_WS_OP_BINARY) {
    if (a->open) return FEMU_WS_ERR_EXPECTED_CONTINUATION;
    if (payload.len > a->max_message) return FEMU_WS_ERR_TOO_BIG;
    if (!fin) {
      a->open = true;
      a->open_opcode = opcode;
      a->len = 0U;
      if (!assembler_append(a, payload)) return FEMU_WS_ERR_OOM;
      return FEMU_WS_OK;
    }
    whole = payload; /* a whole message in one frame is not copied */
    kind_op = opcode;
  } else {
    return FEMU_WS_ERR_UNKNOWN_OPCODE;
  }
  a->open = false;
  a->len = 0U;
  if (kind_op == FEMU_WS_OP_BINARY) {
    out->kind = FEMU_WS_MSG_BINARY;
    out->payload = whole;
    return FEMU_WS_OK;
  }
  if (!femu_utf8_validate(whole.ptr, whole.len)) return FEMU_WS_ERR_INVALID_UTF8;
  out->kind = FEMU_WS_MSG_TEXT;
  out->payload = whole;
  return FEMU_WS_OK;
}

#endif /* !C2PULSE */
