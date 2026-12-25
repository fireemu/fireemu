#ifndef FEMU_EVENTARC_TOKEN_H
#define FEMU_EVENTARC_TOKEN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* The value of a base64url letter (RFC 4648 section 5), or -1. */
static inline int32_t femu_ea_b64url_val(uint8_t c)
  _ensures((c >= 65 && c <= 90) ==> return == c - 65)
  _ensures((c >= 97 && c <= 122) ==> return == c - 97 + 26)
  _ensures((c >= 48 && c <= 57) ==> return == c - 48 + 52)
  _ensures(c == 45 ==> return == 62)
  _ensures(c == 95 ==> return == 63)
  _ensures(!((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 45 || c == 95) ==>
           return == -1)
{
  if (c >= 65U && c <= 90U) return (int32_t)c - 65;
  if (c >= 97U && c <= 122U) return (int32_t)c - 97 + 26;
  if (c >= 48U && c <= 57U) return (int32_t)c - 48 + 52;
  if (c == 45U) return 62;
  if (c == 95U) return 63;
  return -1;
}

/* The base64url letter of a six-bit value: the inverse of femu_ea_b64url_val. */
static inline uint8_t femu_ea_b64url_char(uint32_t v)
  _requires(v < 64)
  _ensures(v < 26 ==> return == 65 + v)
  _ensures((v >= 26 && v < 52) ==> return == 97 + v - 26)
  _ensures((v >= 52 && v < 62) ==> return == 48 + v - 52)
  _ensures(v == 62 ==> return == 45)
  _ensures(v == 63 ==> return == 95)
{
  if (v < 26U) return (uint8_t)(65U + v);
  if (v < 52U) return (uint8_t)(97U + (v - 26U));
  if (v < 62U) return (uint8_t)(48U + (v - 52U));
  if (v == 62U) return 45U;
  return 95U;
}

/* --- Base64url groups of a page token --- */

/* The base64 digit `j` (0 to 3, the first the highest) of a 24-bit group. */
static inline uint8_t femu_ea_b64_digit(uint32_t group, uint32_t j)
  _requires(group < 16777216 && j < 4)
  _ensures(return == (j == 0 ? group / 262144 : j == 1 ? group / 4096 % 64 : j == 2 ? group / 64 % 64 : group % 64))
  _ensures(return < 64)
{
  if (j == 0U) return (uint8_t)(group / 262144U);
  if (j == 1U) return (uint8_t)(group / 4096U % 64U);
  if (j == 2U) return (uint8_t)(group / 64U % 64U);
  return (uint8_t)(group % 64U);
}

/* The byte `j` (0 to 2, the first the highest) of a 24-bit group. */
static inline uint8_t femu_ea_b64_byte(uint32_t group, uint32_t j)
  _requires(group < 16777216 && j < 3)
  _ensures(return == (j == 0 ? group / 65536 : j == 1 ? group / 256 % 256 : group % 256))
{
  if (j == 0U) return (uint8_t)(group / 65536U);
  if (j == 1U) return (uint8_t)(group / 256U % 256U);
  return (uint8_t)(group % 256U);
}

/* A page token uses unpadded base64url. An incomplete group is extended with zero bits on the right. */
_include_pulse(EaToken,
  let value (c: int) : int =
    if 65 <= c && c <= 90 then c - 65
    else if 97 <= c && c <= 122 then c - 97 + 26
    else if 48 <= c && c <= 57 then c - 48 + 52
    else if c = 45 then 62 else if c = 95 then 63 else -1

  let letter (v: int) : int =
    if v < 26 then 65 + v else if v < 52 then 97 + v - 26 else if v < 62 then 48 + v - 52 else if v = 62 then 45 else 95

  let read (s: Seq.seq FStar.UInt8.t) (n i: nat) : int =
    if i < n && i < Seq.length s then FStar.UInt8.v (Seq.index s i) else 0

  let packed (s: Seq.seq FStar.UInt8.t) (n i: nat) : int =
    65536 * read s n i + 256 * read s n (i + 1) + read s n (i + 2)

  let digit (s: Seq.seq FStar.UInt8.t) (n i: nat) : int =
    if i < n && i < Seq.length s then value (FStar.UInt8.v (Seq.index s i)) else 0

  let decoded (s: Seq.seq FStar.UInt8.t) (n i: nat) : int =
    let a = digit s n i in
    let b = digit s n (i + 1) in
    let c = digit s n (i + 2) in
    let d = digit s n (i + 3) in
    if a < 0 || b < 0 || c < 0 || d < 0 then -1 else 262144 * a + 4096 * b + 64 * c + d

  let encoded_at (s: Seq.seq FStar.UInt8.t) (n k: nat) : int =
    let v = packed s n (k / 4 * 3) in
    let j = k % 4 in
    letter (if j = 0 then v / 262144 else if j = 1 then v / 4096 % 64 else if j = 2 then v / 64 % 64 else v % 64)

  let decoded_at (s: Seq.seq FStar.UInt8.t) (n k: nat) : int =
    let v = decoded s n (k / 3 * 4) in
    let j = k % 3 in
    if j = 0 then v / 65536 else if j = 1 then v / 256 % 256 else v % 256
)

#define FEMU_EA_PACKED(i) ((_specint)_inline_pulse(EaToken.packed (reveal val_s) (SizeT.v $(n)) (SizeT.v $(i))))
#define FEMU_EA_DECODED(i) ((_specint)_inline_pulse(EaToken.decoded (reveal val_s) (SizeT.v $(n)) (SizeT.v $(i))))
#define FEMU_EA_INPUT_DIGIT(i) ((_specint)_inline_pulse(EaToken.digit (reveal val_s) (SizeT.v $(n)) (SizeT.v $(i))))

/* Up to three bytes starting at i, with the first byte occupying bits 16 to 23. */
static inline uint32_t femu_ea_token_pack(_array const uint8_t *s, size_t n, size_t i)
  _requires(i < n && n <= s._length)
  _ensures(return < 16777216 && return == FEMU_EA_PACKED(i))
{
  uint32_t v = (uint32_t)s[i] * 65536U;
  if (n - i > 1U) v += (uint32_t)s[i + 1U] * 256U;
  if (n - i > 2U) v += (uint32_t)s[i + 2U];
  return v;
}

/* Read two to four URL digits, leaving absent low digits zero. An invalid digit anywhere in the group returns -1. */
static inline int32_t femu_ea_token_read(_array const uint8_t *s, size_t n, size_t i)
  _requires(i <= n && n - i >= 2 && n <= s._length)
  _ensures(return >= -1 && return < 16777216 && return == FEMU_EA_DECODED(i))
  _ensures((return >= 0) == _forall(size_t k, (i <= k && k < n && k - i < 4) ==> FEMU_EA_INPUT_DIGIT(k) >= 0))
{
  int32_t a = femu_ea_b64url_val(s[i]);
  if (a < 0) return -1;
  int32_t b = femu_ea_b64url_val(s[i + 1U]);
  if (b < 0) return -1;
  int32_t v = a * 262144 + b * 4096;
  if (n - i > 2U) {
    int32_t c = femu_ea_b64url_val(s[i + 2U]);
    if (c < 0) return -1;
    v += c * 64;
  }
  if (n - i > 3U) {
    int32_t d = femu_ea_b64url_val(s[i + 3U]);
    if (d < 0) return -1;
    v += d;
  }
  return v;
}

/* A token message comes from the fixed 1100-byte wire buffer. Preserve the old writer's prefix on insufficient capacity. */
#define FEMU_EA_ENCODED_AT(k) ((_specint)_inline_pulse(EaToken.encoded_at (reveal val_s) (SizeT.v $(n)) (SizeT.v $(k))))
#define FEMU_EA_DECODED_AT(k) ((_specint)_inline_pulse(EaToken.decoded_at (reveal val_s) (SizeT.v $(n)) (SizeT.v $(k))))

static inline bool femu_ea_token_encode(_array const uint8_t *s, size_t n, _array uint8_t *out, size_t cap)
  _requires(n <= s._length && n <= 1100 && cap <= out._length)
  _ensures(out._length == _old(out._length))
  _ensures(return == (cap > (4 * n + 2) / 3))
  _ensures(return ==> out[(4 * n + 2) / 3] == 0)
  _ensures(_forall(size_t k, (k < (4 * n + 2) / 3 && k + 1 < cap) ==> out[k] == FEMU_EA_ENCODED_AT(k)))
{
  if (cap == 0U) return false;
  size_t width = (4U * n + 2U) / 3U;
  size_t w = 0U;
  while (w < width)
    _invariant(n <= s._length && n <= 1100 && width == (4 * n + 2) / 3)
    _invariant(w <= width && w < cap && cap <= out._length && out._length == _old(out._length))
    _invariant(w == width || w % 4 == 0)
    _invariant(_forall(size_t k, k < w ==> out[k] == FEMU_EA_ENCODED_AT(k)))
    _decreases(width - w)
  {
    size_t start = w;
    uint32_t acc = femu_ea_token_pack(s, n, start / 4U * 3U);
    while (w < width && w - start < 4U)
      _invariant(n <= s._length && n <= 1100 && width == (4 * n + 2) / 3)
      _invariant(start % 4 == 0 && start < width && start <= w && w - start <= 4)
      _invariant(w <= width && w < cap && cap <= out._length && out._length == _old(out._length))
      _invariant(acc < 16777216)
      _invariant((_Bool)_inline_pulse(UInt32.v $(acc) == EaToken.packed (reveal val_s) (SizeT.v $(n)) (SizeT.v $(start) / 4 * 3)))
      _invariant(_forall(size_t k, k < w ==> out[k] == FEMU_EA_ENCODED_AT(k)))
      _decreases(width - w)
    {
      if (w + 1U >= cap) return false;
      _assert(w / 4 == start / 4 && w % 4 == w - start);
      uint8_t digit = femu_ea_b64_digit(acc, (uint32_t)(w - start));
      out[w] = femu_ea_b64url_char(digit);
      _assert(out[w] == FEMU_EA_ENCODED_AT(w));
      w++;
    }
  }
  out[w] = 0U;
  return true;
}

/* Decode the non-padding prefix. Zero denotes a malformed or empty token, or an output buffer too small for it. */
static inline size_t femu_ea_token_decode(_array const uint8_t *s, size_t n, _array uint8_t *out, size_t cap)
  _requires(n <= s._length && cap <= out._length)
  _ensures(out._length == _old(out._length))
  _ensures(return <= cap)
  _ensures((return > 0) == (n > 0 && n <= 2048 && n % 4 != 1 && 3 * n / 4 <= cap &&
                            _forall(size_t k, k < n ==> FEMU_EA_INPUT_DIGIT(k) >= 0)))
  _ensures(return > 0 ==> return == 3 * n / 4)
  _ensures(_forall(size_t k, k < return ==> out[k] == FEMU_EA_DECODED_AT(k)))
{
  if (n == 0U || n > 2048U || n % 4U == 1U) return 0U;
  size_t width = 3U * n / 4U;
  if (width > cap) return 0U;
  size_t w = 0U;
  while (w < width)
    _invariant(n > 0 && n <= 2048 && n % 4 != 1 && n <= s._length && width == 3 * n / 4)
    _invariant(w <= width && width <= cap && cap <= out._length && out._length == _old(out._length))
    _invariant(w == width || w % 3 == 0)
    _invariant(_forall(size_t k, (k < n && k / 4 < (w + 2) / 3) ==> FEMU_EA_INPUT_DIGIT(k) >= 0))
    _invariant(_forall(size_t k, k < w ==> out[k] == FEMU_EA_DECODED_AT(k)))
    _decreases(width - w)
  {
    size_t start = w;
    size_t input = start / 3U * 4U;
    int32_t acc = femu_ea_token_read(s, n, input);
    if (acc < 0) return 0U;
    _assert(_forall(size_t k, (k < n && k / 4 <= start / 3) ==> FEMU_EA_INPUT_DIGIT(k) >= 0));
    while (w < width && w - start < 3U)
      _invariant(n > 0 && n <= 2048 && n % 4 != 1 && n <= s._length && width == 3 * n / 4)
      _invariant(start % 3 == 0 && start < width && start <= w && w - start <= 3)
      _invariant(w <= width && width <= cap && cap <= out._length && out._length == _old(out._length))
      _invariant(input == start / 3 * 4 && acc >= 0 && acc < 16777216 && acc == FEMU_EA_DECODED(input))
      _invariant(_forall(size_t k, (k < n && k / 4 <= start / 3) ==> FEMU_EA_INPUT_DIGIT(k) >= 0))
      _invariant(_forall(size_t k, k < w ==> out[k] == FEMU_EA_DECODED_AT(k)))
      _decreases(width - w)
    {
      _assert(w / 3 == start / 3 && w % 3 == w - start);
      out[w] = femu_ea_b64_byte((uint32_t)acc, (uint32_t)(w - start));
      _assert(out[w] == FEMU_EA_DECODED_AT(w));
      w++;
    }
  }
  return w;
}

#endif
