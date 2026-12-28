#include "femu_simd_scan.h"
#include "femu_ws.h"

/* --- C-with-PAL verified kernels --- */

_include_pulse(FemuWsMask,
  let rem4 (i: FStar.SizeT.t) : Lemma (FStar.SizeT.v (FStar.SizeT.rem i 4sz) = FStar.SizeT.v i % 4) =
    FStar.Math.Lemmas.euclidean_division_definition (FStar.SizeT.v i) 4
  (* The exclusive or of two bytes is a byte. *)
  let xor_byte (a b: FStar.UInt8.t)
    : Lemma (FStar.UInt32.v (FStar.UInt32.logxor (FStar.Int.Cast.uint8_to_uint32 a) (FStar.Int.Cast.uint8_to_uint32 b)) < 256) =
    let x = FStar.UInt32.v (FStar.Int.Cast.uint8_to_uint32 a) in
    let y = FStar.UInt32.v (FStar.Int.Cast.uint8_to_uint32 b) in
    FStar.UInt.shift_right_logxor_lemma #32 x y 8;
    FStar.UInt.shift_right_value_lemma #32 x 8;
    FStar.UInt.shift_right_value_lemma #32 y 8;
    FStar.UInt.shift_right_value_lemma #32 (FStar.UInt.logxor #32 x y) 8;
    assert_norm (pow2 8 = 256);
    FStar.UInt.logxor_self #32 0
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#if defined(FEMU_SIMD_BACKEND_NEON) || defined(FEMU_SIMD_BACKEND_SSE2)
static inline uint32_t ws_mask_word(const uint8_t *mask) {
  uint32_t m4;
  memcpy(&m4, mask, 4U);
  return m4;
}
#endif

static void femu_ws_unmask_scalar(_array uint8_t *buf, size_t len, _array const uint8_t *mask)
  _requires(buf._length == len && mask._length == 4)
  _ensures(buf._length == len)
  _ensures(_forall(size_t k, k < len ==> buf[k] == (uint8_t)((uint32_t)_old(buf[k]) ^ (uint32_t)mask[k % 4])))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && buf._length == len && mask._length == 4)
    _invariant(_forall(size_t k, k < i ==> buf[k] == (uint8_t)((uint32_t)_old(buf[k]) ^ (uint32_t)mask[k % 4])))
    _invariant(_forall(size_t k, (k >= i && k < len) ==> buf[k] == _old(buf[k])))
    _decreases(len - i)
  {
    size_t m = i % 4U;
    _ghost_stmt(FemuWsMask.rem4 $(i));
    uint8_t byte = buf[i];
    uint8_t key = mask[m];
    _ghost_stmt(FemuWsMask.xor_byte $(byte) $(key));
    buf[i] = (uint8_t)((uint32_t)byte ^ (uint32_t)key);
    i = i + 1U;
  }
}

void femu_ws_unmask(uint8_t *buf, size_t len, const uint8_t *mask) {
  size_t i = 0U;
#if defined(FEMU_SIMD_BACKEND_NEON) || defined(FEMU_SIMD_BACKEND_SSE2)
  /* An overlapping key can change during the scalar loop. */
  if (len >= 16U && ((uintptr_t)(buf + len) <= (uintptr_t)mask || (uintptr_t)(mask + 4U) <= (uintptr_t)buf)) {
    uint32_t m4 = ws_mask_word(mask);
#if defined(FEMU_SIMD_BACKEND_NEON)
    uint8x16_t key = vreinterpretq_u8_u32(vdupq_n_u32(m4));
    while (len - i >= 32U) {
      vst1q_u8(buf + i, veorq_u8(vld1q_u8(buf + i), key));
      vst1q_u8(buf + i + 16U, veorq_u8(vld1q_u8(buf + i + 16U), key));
      i += 32U;
    }
    if (len - i >= 16U) {
      vst1q_u8(buf + i, veorq_u8(vld1q_u8(buf + i), key));
      i += 16U;
    }
#else
    __m128i key = _mm_set1_epi32((int)m4);
    while (len - i >= 32U) {
      __m128i_u *p = (__m128i_u *)(buf + i);
      _mm_storeu_si128(p, _mm_xor_si128(_mm_loadu_si128(p), key));
      __m128i_u *q = (__m128i_u *)(buf + i + 16U);
      _mm_storeu_si128(q, _mm_xor_si128(_mm_loadu_si128(q), key));
      i += 32U;
    }
    if (len - i >= 16U) {
      __m128i_u *p = (__m128i_u *)(buf + i);
      _mm_storeu_si128(p, _mm_xor_si128(_mm_loadu_si128(p), key));
      i += 16U;
    }
#endif
  }
#endif
  if (i < len) femu_ws_unmask_scalar(buf + i, len - i, mask);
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

/* The close code to answer a violation with: 1009 for a message too big (or one that could not be buffered), 1007
 * for invalid UTF-8, 1002 for any other violation. */
uint16_t femu_ws_close_code_for(femu_ws_status_t status) {
  if (status == FEMU_WS_ERR_TOO_BIG || status == FEMU_WS_ERR_OOM) return FEMU_WS_CLOSE_TOO_BIG;
  if (status == FEMU_WS_ERR_INVALID_UTF8) return FEMU_WS_CLOSE_INVALID_DATA;
  return FEMU_WS_CLOSE_PROTOCOL;
}

/* A byte `HeaderValue::to_str` lets through: visible ASCII, space or tab. */
#define FEMU_WS_KEY_BYTE(b) ((b) != 127 && ((b) >= 32 || (b) == 9) && (b) < 128)
#define FEMU_WS_BLANK(b) ((b) == 32 || (b) == 9)

/* Whether every byte of a `Sec-WebSocket-Key` value is one `HeaderValue::to_str` accepts. */
static bool ws_key_bytes_ok(_array const uint8_t *p, size_t n)
  _requires(n <= p._length)
  _ensures(return == _forall(size_t j, j < n ==> FEMU_WS_KEY_BYTE(p[j])))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= p._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_WS_KEY_BYTE(p[j])))
    _decreases(n - i)
  {
    if (!FEMU_WS_KEY_BYTE(p[i])) return false;
    i = i + 1U;
  }
  return true;
}

/* The first byte from `lo` that is not a space or tab (or `n`): where `str::trim` starts. */
static size_t ws_trim_start(_array const uint8_t *p, size_t n)
  _requires(n <= p._length)
  _ensures(return <= n)
  _ensures(_forall(size_t j, j < return ==> FEMU_WS_BLANK(p[j])))
  _ensures(return < n ==> !FEMU_WS_BLANK(p[return]))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= p._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_WS_BLANK(p[j])))
    _decreases(n - i)
  {
    if (!FEMU_WS_BLANK(p[i])) return i;
    i = i + 1U;
  }
  return i;
}

/* Where `str::trim` ends: after the last byte before `n` and from `lo` that is not a space or tab (or `lo`). */
static size_t ws_trim_end(_array const uint8_t *p, size_t lo, size_t n)
  _requires(lo <= n && n <= p._length)
  _ensures(lo <= return && return <= n)
  _ensures(_forall(size_t j, (return <= j && j < n) ==> FEMU_WS_BLANK(p[j])))
  _ensures(return > lo ==> !FEMU_WS_BLANK(p[return - 1]))
{
  size_t e = n;
  while (e > lo)
    _invariant(lo <= e && e <= n && n <= p._length)
    _invariant(_forall(size_t j, (e <= j && j < n) ==> FEMU_WS_BLANK(p[j])))
    _decreases(e)
  {
    if (!FEMU_WS_BLANK(p[e - 1U])) return e;
    e = e - 1U;
  }
  return e;
}

/* Where a frame whose header is `header_len` bytes and whose payload is `payload_len` bytes ends in a buffer of `len`
 * bytes: 0 and `*end` when it is all there, 1 when more is needed, 6 when the end passes `limit` (`SIZE_MAX`). */
static uint32_t ws_frame_end(size_t header_len, uint64_t payload_len, size_t len, size_t limit, _out size_t *end)
  _requires(header_len <= limit)
  _ensures(return == 0 || return == 1 || return == 6)
  _ensures((return == 6) == ((_specint)payload_len > (_specint)limit - (_specint)header_len))
  _ensures(return == 0 ==> ((_specint)*end == (_specint)header_len + (_specint)payload_len && *end <= len))
  _ensures(return == 1 ==> (_specint)header_len + (_specint)payload_len > (_specint)len)
{
  *end = 0U;
  uint64_t room = (uint64_t)(limit - header_len);
  if (payload_len > room) return 6U;
  size_t e = header_len + (size_t)payload_len;
  if (len < e) return 1U;
  *end = e;
  return 0U;
}

/* Whether a data frame may go on (RFC 6455 section 5.4): 0 when it may, 7 for a continuation with no open message,
 * 8 for a new message while one is open, 6 when the message would pass `max_message`, 3 for any other opcode. */
static uint32_t ws_data_frame_status(uint8_t opcode, bool open, size_t payload_len, size_t max_message, size_t len)
  _requires(len <= max_message)
  _ensures(return == (opcode == 0 ? (!open ? 7 : (payload_len > max_message - len ? 6 : 0))
                                  : ((opcode == 1 || opcode == 2) ? (open ? 8 : (payload_len > max_message ? 6 : 0)) : 3)))
{
  if (opcode == FEMU_WS_OP_CONTINUATION) {
    if (!open) return 7U;
    if (payload_len > max_message - len) return 6U;
    return 0U;
  }
  if (opcode != FEMU_WS_OP_TEXT && opcode != FEMU_WS_OP_BINARY) return 3U;
  if (open) return 8U;
  if (payload_len > max_message) return 6U;
  return 0U;
}

/* What an admitted frame does to the message being assembled: 1 answer a ping, 2 note a pong, 3 read a close, 4 add to
 * the open message and wait, 5 add to it and deliver it, 6 open a message with this part and wait, 7 deliver this frame
 * alone, without a copy. */
static uint32_t ws_frame_action(uint8_t opcode, bool fin)
  _ensures(return == (opcode == 9 ? 1 : opcode == 10 ? 2 : opcode == 8 ? 3 : opcode == 0 ? (fin ? 5 : 4) : (fin ? 7 : 6)))
{
  if (opcode == FEMU_WS_OP_PING) return 1U;
  if (opcode == FEMU_WS_OP_PONG) return 2U;
  if (opcode == FEMU_WS_OP_CLOSE) return 3U;
  if (opcode == FEMU_WS_OP_CONTINUATION) return fin ? 5U : 4U;
  return fin ? 7U : 6U;
}

_include_pulse(FemuWsGrow,
  (* A buffer grows from `c` by doubling until it holds `need`; past half of `limit` it takes `need` itself. *)
  let rec grown (c: nat) (need: nat) (limit: nat) : Tot nat (decreases (if c >= need || c = 0 then 0 else need - c)) =
    if c >= need || c = 0 then c
    else if c > limit / 2 then need
    else grown (c * 2) need limit
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The capacity to grow a reassembly buffer of `cap` bytes to for `need` bytes: doubling from at least 256, at most
 * `max_message`; `limit` is `SIZE_MAX`. */
static size_t ws_grow_cap(size_t cap, size_t need, size_t max_message, size_t limit)
  _requires(cap < need && need <= max_message && max_message <= limit)
  _ensures(need <= return && return <= max_message)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) ==
             (let g = FemuWsGrow.grown (if SizeT.v $(cap) < 256 then 256 else SizeT.v $(cap)) (SizeT.v $(need)) (SizeT.v $(limit)) in
              if g > SizeT.v $(max_message) then SizeT.v $(max_message) else g)))
{
  size_t ncap = cap < 256U ? 256U : cap;
  while (ncap < need)
    _invariant(ncap > 0)
    _invariant((_Bool)_inline_pulse(FemuWsGrow.grown (SizeT.v $(ncap)) (SizeT.v $(need)) (SizeT.v $(limit)) ==
                                    FemuWsGrow.grown (if SizeT.v $(cap) < 256 then 256 else SizeT.v $(cap)) (SizeT.v $(need)) (SizeT.v $(limit))))
    _decreases(need - ncap)
  {
    ncap = ncap > limit / 2U ? need : ncap * 2U;
  }
  return ncap > max_message ? max_message : ncap;
}

#ifndef C2PULSE

#include <stdlib.h>
#include <string.h>

#include "FemuWsSpec.h"
#include "femu_crypto.h"

static const char k_ws_guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

bool femu_ws_accept_key(femu_slice_t key, char out[FEMU_WS_ACCEPT_KEY_CHARS + 1U]) {
  out[0] = '\0';
  if (!ws_key_bytes_ok(key.ptr, key.len)) return false; /* `HeaderValue::to_str` */
  /* `str::trim` on what `to_str` lets through: only spaces and tabs are white space there. */
  size_t lo = ws_trim_start(key.ptr, key.len);
  size_t hi = ws_trim_end(key.ptr, lo, key.len);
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
  size_t end = 0U;
  uint32_t fit = ws_frame_end(h.header_len, h.payload_len, len, SIZE_MAX, &end);
  if (fit != 0U) return (femu_ws_status_t)fit;
  femu_ws_unmask(buf + h.header_len, (size_t)h.payload_len, h.mask);
  out->fin = h.fin;
  out->opcode = h.opcode;
  out->payload = femu_slice_from_bytes(buf + h.header_len, (size_t)h.payload_len);
  out->consumed = end;
  return FEMU_WS_OK;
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
    size_t ncap = ws_grow_cap(a->cap, need, a->max_message, SIZE_MAX);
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
  const uint32_t action = ws_frame_action(opcode, fin);
  if (action <= 3U) {
    if (action == 3U) return close_message(payload, out);
    out->kind = action == 1U ? FEMU_WS_MSG_PING : FEMU_WS_MSG_PONG;
    if (action == 1U) out->payload = payload;
    return FEMU_WS_OK;
  }
  /* The reference appends and then compares; refusing first keeps the buffer within the limit. */
  uint32_t data = ws_data_frame_status(opcode, a->open, payload.len, a->max_message, a->len);
  if (data != 0U) return (femu_ws_status_t)data;
  if (action == 6U) {
    a->open = true;
    a->open_opcode = opcode;
    a->len = 0U;
  }
  if (action != 7U && !assembler_append(a, payload)) return FEMU_WS_ERR_OOM;
  if (action == 4U || action == 6U) return FEMU_WS_OK;
  const uint8_t kind = action == 5U ? a->open_opcode : opcode;
  const femu_slice_t whole = action == 5U ? femu_slice_from_bytes(a->buf, a->len) : payload;
  a->open = false;
  a->len = 0U;
  if (kind != FEMU_WS_OP_BINARY && !femu_utf8_validate(whole.ptr, whole.len)) return FEMU_WS_ERR_INVALID_UTF8;
  out->kind = kind == FEMU_WS_OP_BINARY ? FEMU_WS_MSG_BINARY : FEMU_WS_MSG_TEXT;
  out->payload = whole;
  return FEMU_WS_OK;
}

#endif /* !C2PULSE */
