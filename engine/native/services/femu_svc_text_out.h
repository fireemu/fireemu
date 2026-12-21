#ifndef FEMU_SVC_TEXT_OUT_H
#define FEMU_SVC_TEXT_OUT_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"

/* Text written into a caller's buffer: base64url without padding, lowercase hex, terminated copies. */

_include_pulse(FemuSvcTextOut,
  let url_char (v: nat) : nat =
    if v < 26 then 65 + v else if v < 52 then 71 + v else if v < 62 then v - 4 else if v = 62 then 45 else 95

  (* Byte i of the first n, 0 after them. *)
  let at (s: Seq.seq FStar.UInt8.t) (n: nat) (i: nat) : nat =
    if i < n && i < Seq.length s then FStar.UInt8.v (Seq.index s i) else 0

  (* Character k stands for bits 6k to 6k+5. *)
  let first (k: nat) : nat = (k / 4) * 3 + (if k % 4 = 0 then 0 else k % 4 - 1)

  let pick (r: nat) (hi lo: nat) : nat =
    if r = 0 then hi / 4 else if r = 1 then (hi % 4) * 16 + lo / 16
    else if r = 2 then (hi % 16) * 4 + lo / 64 else hi % 64

  [@@"opaque_to_smt"]
  let sextet (s: Seq.seq FStar.UInt8.t) (n: nat) (k: nat) : nat = pick (k % 4) (at s n (first k)) (at s n (first k + 1))

  let sextet_of (s: Seq.seq FStar.UInt8.t) (n k: nat) (hi lo: nat)
    : Lemma (requires hi == at s n (first k) /\ lo == at s n (first k + 1))
            (ensures sextet s n k == pick (k % 4) hi lo /\ sextet s n k < 64) =
    reveal_opaque (`%sextet) (sextet s n k)

  (* How many characters n bytes take. *)
  [@@"opaque_to_smt"]
  let len (n: nat) : nat = n / 3 * 4 + (if n % 3 = 0 then 0 else n % 3 + 1)

  let len_is (n: nat)
    : Lemma (ensures len n == n / 3 * 4 + (if n % 3 = 0 then 0 else n % 3 + 1) /\ len n == (8 * n + 5) / 6) =
    reveal_opaque (`%len) len

  let first_lt (n k: nat)
    : Lemma (requires k < len n)
            (ensures first k < n /\ first k == k / 4 * 3 + (if k % 4 = 0 then 0 else k % 4 - 1)) =
    reveal_opaque (`%len) len
)

#define FEMU_SVC_URL_CHAR(v) ((_specint)_inline_pulse(FemuSvcTextOut.url_char $((_specint)(v))))
#define FEMU_SVC_SEXTET(s, n, k) \
  ((_specint)_inline_pulse(FemuSvcTextOut.sextet (reveal val_##s) $((_specint)(n)) $((_specint)(k))))
/* The length of `n` bytes as base64url: `(8 * n + 5) / 6`, all whole groups of six bits and the rest. */
#define FEMU_SVC_URL_LEN(n) ((_specint)_inline_pulse(FemuSvcTextOut.len $((_specint)(n))))
#define FEMU_SVC_PICK(r, hi, lo) \
  ((_specint)_inline_pulse(FemuSvcTextOut.pick $((_specint)(r)) $((_specint)(hi)) $((_specint)(lo))))
#define FEMU_SVC_HEX(digit) ((digit) < 10 ? 48 + (_specint)(digit) : 87 + (_specint)(digit))

/* The base64url character of six bits. */
static inline uint8_t femu_svc_url_char(uint32_t v)
  _requires(v < 64)
  _ensures((_specint)return == FEMU_SVC_URL_CHAR(v))
{
  if (v < 26U) return (uint8_t)(65U + v);
  if (v < 52U) return (uint8_t)(71U + v);
  if (v < 62U) return (uint8_t)(v - 4U);
  return v == 62U ? 45U : 95U;
}

/* The six bits that character `r` of a group of four takes from its byte `hi` and the next one `lo`. */
static inline uint32_t femu_svc_sextet(size_t r, uint32_t hi, uint32_t lo)
  _requires(r < 4 && hi < 256 && lo < 256)
  _ensures((_specint)return == FEMU_SVC_PICK(r, hi, lo) && return < 64)
{
  if (r == 0U) return hi / 4U;
  if (r == 1U) return (hi % 4U) * 16U + lo / 16U;
  if (r == 2U) return (hi % 16U) * 4U + lo / 64U;
  return hi % 64U;
}

/* Writes the `n` bytes of `raw` as base64url without padding and returns the number of characters. */
static inline size_t femu_svc_base64url(_array const uint8_t *raw, size_t n, _array uint8_t *out)
  _requires(n <= raw._length && FEMU_SVC_URL_LEN(n) <= (_specint)out._length)
  _ensures(out._length == _old(out._length))
  _ensures((_specint)return == FEMU_SVC_URL_LEN(n))
  _ensures(_forall(size_t j, j < return ==> (_specint)out[j] == FEMU_SVC_URL_CHAR(FEMU_SVC_SEXTET(raw, n, j))))
  _ensures(_forall(size_t j, (return <= j && j < out._length) ==> out[j] == _old(out[j])))
{
  _ghost_stmt(FemuSvcTextOut.len_is (SizeT.v $(n)));
  size_t count = n / 3U * 4U + (n % 3U == 0U ? 0U : n % 3U + 1U);
  size_t k = 0U;
  while (k < count)
    _invariant(k <= count && (_specint)count == FEMU_SVC_URL_LEN(n))
    _invariant(n <= raw._length && count <= out._length && out._length == _old(out._length))
    _invariant(_forall(size_t j, j < k ==> (_specint)out[j] == FEMU_SVC_URL_CHAR(FEMU_SVC_SEXTET(raw, n, j))))
    _invariant(_forall(size_t j, (k <= j && j < out._length) ==> out[j] == _old(out[j])))
    _decreases(count - k)
  {
    _ghost_stmt(FemuSvcTextOut.first_lt (SizeT.v $(n)) (SizeT.v $(k)));
    size_t r = k % 4U;
    size_t i = k / 4U * 3U + (r == 0U ? 0U : r - 1U);
    uint32_t hi = raw[i];
    uint32_t lo = 0U;
    if (n - i > 1U) lo = raw[i + 1U];
    _ghost_stmt(FemuSvcTextOut.sextet_of (reveal val_raw) (SizeT.v $(n)) (SizeT.v $(k)) (UInt32.v $(hi)) (UInt32.v $(lo)));
    uint32_t six = femu_svc_sextet(r, hi, lo);
    out[k] = femu_svc_url_char(six);
    k++;
  }
  return count;
}

/* The lowercase hex digit of a nibble. */
static inline uint8_t femu_svc_hex_char(uint8_t nibble)
  _requires(nibble < 16)
  _ensures((_specint)return == FEMU_SVC_HEX(nibble))
{
  return nibble < 10U ? (uint8_t)(48U + nibble) : (uint8_t)(87U + nibble);
}

/* Writes the `n` bytes of `raw` as lowercase hex, high nibble first. */
static inline void femu_svc_hex(_array const uint8_t *raw, size_t n, _array uint8_t *out)
  _requires(n <= raw._length && 2 * (_specint)n <= (_specint)out._length)
  _ensures(out._length == _old(out._length))
  _ensures(_forall(size_t j, j < n ==> ((_specint)out[2 * j] == FEMU_SVC_HEX(raw[j] / 16) &&
                                        (_specint)out[2 * j + 1] == FEMU_SVC_HEX(raw[j] % 16))))
  _ensures(_forall(size_t j, (2 * (_specint)n <= (_specint)j && j < out._length) ==> out[j] == _old(out[j])))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= raw._length && 2 * (_specint)n <= (_specint)out._length && out._length == _old(out._length))
    _invariant(_forall(size_t j, j < i ==> ((_specint)out[2 * j] == FEMU_SVC_HEX(raw[j] / 16) &&
                                            (_specint)out[2 * j + 1] == FEMU_SVC_HEX(raw[j] % 16))))
    _invariant(_forall(size_t j, (2 * (_specint)i <= (_specint)j && j < out._length) ==> out[j] == _old(out[j])))
    _decreases(n - i)
  {
    uint8_t c = raw[i];
    out[2U * i] = femu_svc_hex_char((uint8_t)(c / 16U));
    out[2U * i + 1U] = femu_svc_hex_char((uint8_t)(c % 16U));
    i++;
  }
}

/* Copies the `len` bytes of `src` and a terminating zero into a buffer of `cap` bytes; false, with nothing written,
 * when they do not fit. */
static inline bool femu_svc_copy_text(_array uint8_t *dst, size_t cap, _array const uint8_t *src, size_t len)
  _requires(cap <= dst._length && len <= src._length)
  _ensures(dst._length == _old(dst._length))
  _ensures(return == (len < cap))
  _ensures(return ==> (dst[len] == 0 && _forall(size_t j, j < len ==> dst[j] == src[j])))
  _ensures(_forall(size_t j, (j < dst._length && (!return || j > len)) ==> dst[j] == _old(dst[j])))
{
  if (len >= cap) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len < cap && cap <= dst._length && len <= src._length && dst._length == _old(dst._length))
    _invariant(_forall(size_t j, j < i ==> dst[j] == src[j]))
    _invariant(_forall(size_t j, (i <= j && j < dst._length) ==> dst[j] == _old(dst[j])))
    _decreases(len - i)
  {
    dst[i] = src[i];
    i++;
  }
  dst[len] = 0U;
  return true;
}

/* Copies `len` bytes with the ASCII capitals made small. */
static inline void femu_svc_lower_copy(_array const uint8_t *s, size_t len, _array uint8_t *out)
  _requires(len <= s._length && len <= out._length)
  _ensures(out._length == _old(out._length))
  _ensures(_forall(size_t j, j < len ==> (_specint)out[j] == FEMU_SVC_LOWER(s[j])))
  _ensures(_forall(size_t j, (len <= j && j < out._length) ==> out[j] == _old(out[j])))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length && len <= out._length && out._length == _old(out._length))
    _invariant(_forall(size_t j, j < i ==> (_specint)out[j] == FEMU_SVC_LOWER(s[j])))
    _invariant(_forall(size_t j, (i <= j && j < out._length) ==> out[j] == _old(out[j])))
    _decreases(len - i)
  {
    out[i] = femu_svc_lower(s[i]);
    i++;
  }
}

#endif
