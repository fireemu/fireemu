#ifndef FEMU_WIRE_EMIT_H
#define FEMU_WIRE_EMIT_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Decisions and byte writers of the HTTP/1.1, HTTP/2 and gRPC response encoders, and the HPACK field decoder's steps. */

/* Whether a response may be sent on this stream: a nonzero 31-bit id that the client opened (odd). */
static inline bool wire_reply_stream_ok(uint32_t stream_id)
  _ensures(return == (stream_id <= 2147483647 && stream_id % 2 == 1))
{
  return stream_id <= 2147483647U && stream_id % 2U == 1U;
}

/* What to do about Content-Length: 0 write it, 1 leave it out, 2 refuse, because the status allows no body and there
 * is one (RFC 9110 sections 6.4.1 and 8.6). */
static inline uint32_t wire_length_rule(uint32_t status, bool has_body)
  _ensures(return == ((status < 200 || status == 204 || status == 304) ? (has_body ? 2 : 1) : 0))
{
  if (status >= 200U && status != 204U && status != 304U) return 0U;
  return has_body ? 2U : 1U;
}

#define WIRE_STATUS_INDEX(s) ((s) == 200 ? 136 : (s) == 204 ? 137 : (s) == 206 ? 138 : (s) == 304 ? 139 : \
                              (s) == 400 ? 140 : (s) == 404 ? 141 : (s) == 500 ? 142 : 0)

/* The static table's one-byte field for a status, or 0 when there is none (RFC 7541 appendix A, entries 8 to 14). */
static inline uint8_t wire_status_index(uint32_t status)
  _ensures(return == WIRE_STATUS_INDEX(status))
{
  if (status == 200U) return 136U;
  if (status == 204U) return 137U;
  if (status == 206U) return 138U;
  if (status == 304U) return 139U;
  if (status == 400U) return 140U;
  if (status == 404U) return 141U;
  return status == 500U ? 142U : 0U;
}

/* Write `:status`: the static table's entry in one byte when `indexed` and there is one, else a literal of static
 * name 8 and three digits in five bytes. */
static inline size_t wire_status_field(_array uint8_t *dst, uint32_t status, bool indexed)
  _requires(dst._length >= 5 && status >= 100 && status <= 999)
  _ensures(return == ((indexed && WIRE_STATUS_INDEX(status) != 0) ? 1 : 5))
  _ensures(return == 1 ==> dst[0] == WIRE_STATUS_INDEX(status))
  _ensures(return == 5 ==> (dst[0] == 8 && dst[1] == 3 && dst[2] == 48 + status / 100 &&
                            dst[3] == 48 + status / 10 % 10 && dst[4] == 48 + status % 10))
  _ensures(_forall(size_t k, (k >= return && k < dst._length) ==> dst[k] == _old(dst[k])))
{
  uint8_t entry = wire_status_index(status);
  if (indexed && entry != 0U) {
    dst[0] = entry;
    return 1U;
  }
  dst[0] = 8U;
  dst[1] = 3U;
  dst[2] = (uint8_t)(48U + status / 100U);
  dst[3] = (uint8_t)(48U + status / 10U % 10U);
  dst[4] = (uint8_t)(48U + status % 10U);
  return 5U;
}

/* Copy a field name with its ASCII letters in lower case, as HTTP/2 sends it. */
static inline void wire_lower_copy(_array uint8_t *dst, _array const uint8_t *src, size_t n)
  _requires(n <= dst._length && n <= src._length)
  _ensures(_forall(size_t k, k < n ==> dst[k] == ((src[k] >= 65 && src[k] <= 90) ? src[k] + 32 : src[k])))
  _ensures(_forall(size_t k, (k >= n && k < dst._length) ==> dst[k] == _old(dst[k])))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= dst._length && n <= src._length)
    _invariant(_forall(size_t k, k < i ==> dst[k] == ((src[k] >= 65 && src[k] <= 90) ? src[k] + 32 : src[k])))
    _invariant(_forall(size_t k, (k >= i && k < dst._length) ==> dst[k] == _old(dst[k])))
    _decreases(n - i)
  {
    uint8_t c = src[i];
    dst[i] = (c >= 65U && c <= 90U) ? (uint8_t)(c + 32U) : c;
    i = i + 1U;
  }
}

/* The payload bytes a header frame may carry: what the peer takes, at least 16384 (RFC 9113 section 6.5.2), and here
 * at most 65536. */
static inline uint32_t wire_fragment_limit(uint32_t peer_max_frame_size)
  _ensures(return == (peer_max_frame_size < 16384 ? 16384 : (peer_max_frame_size > 65536 ? 65536 : peer_max_frame_size)))
{
  if (peer_max_frame_size < 16384U) return 16384U;
  return peer_max_frame_size > 65536U ? 65536U : peer_max_frame_size;
}

/* The bytes a field block of `block` bytes takes in frames of at most `limit` payload bytes, nine header bytes each. */
static inline uint64_t wire_fragmented_size(uint64_t block, uint32_t limit)
  _requires(block >= 1 && block <= 1152921504606846976 && limit >= 16384 && limit <= 65536)
  _ensures((_specint)return == (_specint)block + 9 * (((_specint)block - 1) / (limit == 0 ? 1 : (_specint)limit) + 1))
{
  return block + 9U * ((block - 1U) / limit + 1U);
}

/* The payload length and flags of the next frame of a field block with `rest` bytes to go: END_STREAM (1) only on the
 * first frame, when no body follows, and END_HEADERS (4) on the last. */
static inline uint32_t wire_fragment(uint64_t rest, uint32_t limit, bool first, bool no_body, _out uint8_t *flags)
  _ensures(return == (rest > limit ? limit : rest))
  _ensures(*flags == ((first && no_body) ? 1 : 0) + (rest <= limit ? 4 : 0))
{
  uint8_t f = (first && no_body) ? 1U : 0U;
  if (rest > limit) {
    *flags = f;
    return limit;
  }
  *flags = (uint8_t)(f + 4U);
  return (uint32_t)rest;
}

/* The bytes to reserve for a unary gRPC reply, or 0 when the message does not fit one DATA frame of 16384 bytes.
 * `fields` is femu_grpc_unary_metadata_cap with the metadata added; plain trailers of an open response take 96 bytes
 * and the message, and a body its frame, its prefix and 96 bytes for the first HEADERS. */
static inline uint32_t wire_grpc_reply_room(uint32_t fields, uint32_t message, bool bare_trailers, bool has_body, uint64_t body)
  _requires(fields <= 16384 && message <= 16000)
  _ensures(return == ((has_body && body > 16379) ? 0 : (bare_trailers ? 96 + message : fields) + (has_body ? 110 + body : 0)))
{
  if (has_body && body > 16379U) return 0U;
  uint32_t room = bare_trailers ? 96U + message : fields;
  return has_body ? room + 110U + (uint32_t)body : room;
}

/* What an HPACK field representation asks for, from its kind `op` (hpack_opcode), whether its integer `value` was read,
 * and whether a field came before it: 0 refuse, 1 the field at index `value`, 2 a table size of `value`, 3 a literal
 * whose name follows, 4 a literal whose name is at index `value`. A size update may only start a block and may not pass
 * the size the settings allow (RFC 7541 sections 4.2 and 6.3). */
static inline uint32_t wire_hpack_step(uint32_t op, bool read, uint32_t value, bool seen_field, uint32_t max_table)
  _ensures(return == (!read ? 0 : op == 0 ? 1 : op == 1 ? ((seen_field || value > max_table) ? 0 : 2) : value == 0 ? 3 : 4))
{
  if (!read) return 0U;
  if (op == 0U) return 1U;
  if (op == 1U) return (seen_field || value > max_table) ? 0U : 2U;
  return value == 0U ? 3U : 4U;
}

#define WIRE_PCT_ESCAPED(b, tonic) ((tonic) ? ((b) < 33 || (b) > 126 || (b) == 34 || (b) == 35 || (b) == 37 || (b) == 60 || \
                                               (b) == 62 || (b) == 63 || (b) == 96 || (b) == 123 || (b) == 125) \
                                            : ((b) < 32 || (b) > 126 || (b) == 37))

/* Whether a byte of grpc-message is percent-encoded: by the gRPC rule, or by tonic's wider one. */
static inline bool wire_pct_escaped(uint8_t b, bool tonic)
  _ensures(return == WIRE_PCT_ESCAPED(b, tonic))
{
  if (b < 32U || b > 126U || b == 37U) return true;
  return tonic && (b == 32U || b == 34U || b == 35U || b == 60U || b == 62U || b == 63U || b == 96U || b == 123U || b == 125U);
}

_include_pulse(FemuWirePct,
  module S = FStar.Seq
  let byte (s: S.seq FStar.UInt8.t) (i: nat) : nat = if i < S.length s then FStar.UInt8.v (S.index s i) else 0
  (* `t` is 1 for the rule of tonic and 0 for the rule of gRPC. *)
  let esc (b: nat) (t: nat) : nat =
    if b < 32 || b > 126 || b = 37 then 1
    else if t = 1 && (b = 32 || b = 34 || b = 35 || b = 60 || b = 62 || b = 63 || b = 96 || b = 123 || b = 125) then 1 else 0
  let hex (v: nat) : nat = if v < 10 then 48 + v else 55 + v
  let width (b t: nat) : nat = 1 + 2 * esc b t
  (* Byte j of the encoding of b. *)
  let ch (b t j: nat) : nat = if esc b t = 0 then b else if j = 0 then 37 else if j = 1 then hex (b / 16) else hex (b % 16)
  (* RFC 9113 forbids a space at either end of the field value. *)
  let mode (s: S.seq FStar.UInt8.t) (t n i: nat) : nat =
    if byte s i = 32 && (i = 0 || i + 1 = n) then 1 else t
  (* The length of the first `i` bytes encoded. *)
  [@@"opaque_to_smt"]
  let rec plen (s: S.seq FStar.UInt8.t) (t n: nat) (i: nat) : nat = if i = 0 then 0 else plen s t n (i - 1) + width (byte s (i - 1)) (mode s t n (i - 1))
  (* Byte `k` of the first `i` bytes encoded. *)
  [@@"opaque_to_smt"]
  let rec out (s: S.seq FStar.UInt8.t) (t n: nat) (i: nat) (k: nat) : nat =
    if i = 0 then 0
    else let p = plen s t n (i - 1) in
         if k < p then out s t n (i - 1) k else ch (byte s (i - 1)) (mode s t n (i - 1)) (k - p)
  let start (s: S.seq FStar.UInt8.t) (t n: nat) : Lemma (plen s t n 0 = 0) = reveal_opaque (`%plen) (plen s t n 0)
  let next (s: S.seq FStar.UInt8.t) (t n: nat) (i: nat)
    : Lemma (plen s t n (i + 1) = plen s t n i + width (byte s i) (mode s t n i)
             /\ (forall (k: FStar.SizeT.t). FStar.SizeT.v k < plen s t n i ==> out s t n (i + 1) (FStar.SizeT.v k) = out s t n i (FStar.SizeT.v k))
             /\ (forall (k: FStar.SizeT.t). FStar.SizeT.v k >= plen s t n i ==>
                  out s t n (i + 1) (FStar.SizeT.v k) = ch (byte s i) (mode s t n i) (FStar.SizeT.v k - plen s t n i))) =
    reveal_opaque (`%plen) (plen s t n (i + 1));
    let one (k: FStar.SizeT.t) : Lemma (out s t n (i + 1) (FStar.SizeT.v k) =
        (if FStar.SizeT.v k < plen s t n i then out s t n i (FStar.SizeT.v k) else ch (byte s i) (mode s t n i) (FStar.SizeT.v k - plen s t n i))) =
      reveal_opaque (`%out) (out s t n (i + 1) (FStar.SizeT.v k)) in
    FStar.Classical.forall_intro one
  let rec mono (s: S.seq FStar.UInt8.t) (t n: nat) (i j: nat) : Lemma (requires i <= j) (ensures plen s t n i <= plen s t n j) (decreases j) =
    if i < j then (mono s t n i (j - 1); next s t n (j - 1))
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* Write the encoding of one byte at `pos` and return its length, 1 or 3. */
static inline uint32_t wire_pct_put(_array uint8_t *dst, uint32_t pos, uint8_t b, bool tonic)
  _requires(pos <= 3221225472 && pos < dst._length && (WIRE_PCT_ESCAPED(b, tonic) ==> dst._length - pos >= 3))
  _ensures(dst._length == _old(dst._length))
  _ensures((_Bool)_inline_pulse(UInt32.v $(return) = FemuWirePct.width (UInt8.v $(b)) (if $(tonic) then 1 else 0)))
  _ensures(_forall(size_t k, (k >= pos && k - pos < return) ==>
                   (_Bool)_inline_pulse(UInt8.v $(dst[k]) = FemuWirePct.ch (UInt8.v $(b)) (if $(tonic) then 1 else 0) (if SizeT.v $(k) >= UInt32.v $(pos) then SizeT.v $(k) - UInt32.v $(pos) else 0))))
  _ensures(_forall(size_t k, (k < dst._length && (k < pos || k - pos >= return)) ==> dst[k] == _old(dst[k])))
{
  if (!wire_pct_escaped(b, tonic)) {
    dst[pos] = b;
    return 1U;
  }
  uint8_t hi = (uint8_t)(b / 16U);
  uint8_t lo = (uint8_t)(b % 16U);
  dst[pos] = 37U;
  dst[pos + 1U] = (uint8_t)(hi < 10U ? 48U + hi : 55U + hi);
  dst[pos + 2U] = (uint8_t)(lo < 10U ? 48U + lo : 55U + lo);
  return 3U;
}

/* The length of a grpc-message once percent-encoded, as FemuWirePct.plen. */
static inline uint32_t wire_pct_len(_array const uint8_t *s, uint32_t n, bool tonic)
  _requires(n <= s._length && n <= 1073741824)
  _ensures((_Bool)_inline_pulse(UInt32.v $(return) = FemuWirePct.plen (reveal val_s) (if $(tonic) then 1 else 0) (UInt32.v $(n)) (UInt32.v $(n))))
  _ensures(n <= return && return <= 3 * n)
{
  uint32_t len = 0U;
  uint32_t i = 0U;
  _ghost_stmt(FemuWirePct.start (reveal val_s) (if $(tonic) then 1 else 0) (UInt32.v $(n)));
  while (i < n)
    _invariant(i <= n && n <= s._length && n <= 1073741824 && i <= len && len <= 3 * i)
    _invariant((_Bool)_inline_pulse(UInt32.v $(len) = FemuWirePct.plen (reveal val_s) (if $(tonic) then 1 else 0) (UInt32.v $(n)) (UInt32.v $(i))))
    _decreases(n - i)
  {
    _ghost_stmt(FemuWirePct.next (reveal val_s) (if $(tonic) then 1 else 0) (UInt32.v $(n)) (UInt32.v $(i)));
    len = len + (wire_pct_escaped(s[i], tonic || (s[i] == 32U && (i == 0U || i + 1U == n))) ? 3U : 1U);
    i = i + 1U;
  }
  return len;
}

/* Write a grpc-message percent-encoded with upper-case digits, as FemuWirePct.out, into the `cap` bytes that
 * wire_pct_len gives. */
static inline uint32_t wire_pct_write(_array uint8_t *dst, uint32_t cap, _array const uint8_t *s, uint32_t n, bool tonic)
  _requires(n <= s._length && n <= 1073741824 && cap <= dst._length)
  _requires((_Bool)_inline_pulse(UInt32.v $(cap) = FemuWirePct.plen (reveal val_s) (if $(tonic) then 1 else 0) (UInt32.v $(n)) (UInt32.v $(n))))
  _ensures(return == cap)
  _ensures(_forall(size_t k, k < cap ==>
                   (_Bool)_inline_pulse(UInt8.v $(dst[k]) = FemuWirePct.out (reveal val_s) (if $(tonic) then 1 else 0) (UInt32.v $(n)) (UInt32.v $(n)) (SizeT.v $(k)))))
  _ensures(_forall(size_t k, (k >= cap && k < dst._length) ==> dst[k] == _old(dst[k])))
{
  (void)cap; /* only the proof uses it */
  uint32_t pos = 0U;
  uint32_t i = 0U;
  _ghost_stmt(FemuWirePct.start (reveal val_s) (if $(tonic) then 1 else 0) (UInt32.v $(n)));
  while (i < n)
    _invariant(i <= n && n <= s._length && n <= 1073741824 && pos <= 3 * i && pos <= cap && cap <= dst._length)
    _invariant((_Bool)_inline_pulse(UInt32.v $(pos) = FemuWirePct.plen (reveal val_s) (if $(tonic) then 1 else 0) (UInt32.v $(n)) (UInt32.v $(i))))
    _invariant(_forall(size_t k, k < pos ==>
                   (_Bool)_inline_pulse(UInt8.v $(dst[k]) = FemuWirePct.out (reveal val_s) (if $(tonic) then 1 else 0) (UInt32.v $(n)) (UInt32.v $(i)) (SizeT.v $(k)))))
    _invariant(_forall(size_t k, (k >= cap && k < dst._length) ==> dst[k] == _old(dst[k])))
    _decreases(n - i)
  {
    _ghost_stmt(FemuWirePct.next (reveal val_s) (if $(tonic) then 1 else 0) (UInt32.v $(n)) (UInt32.v $(i)));
    _ghost_stmt(FemuWirePct.mono (reveal val_s) (if $(tonic) then 1 else 0) (UInt32.v $(n)) (UInt32.v $(i) + 1) (UInt32.v $(n)));
    pos = pos + wire_pct_put(dst, pos, s[i], tonic || (s[i] == 32U && (i == 0U || i + 1U == n)));
    i = i + 1U;
  }
  return pos;
}

#undef WIRE_PCT_ESCAPED
#undef WIRE_STATUS_INDEX
#endif
