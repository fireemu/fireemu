#ifndef FEMU_AUTH_OIDC_ENCODE_H
#define FEMU_AUTH_OIDC_ENCODE_H

#include <stdint.h>
#include <stddef.h>
#include "pal.h"

/* Unpadded base64url alphabet for the continuation handle. The final group has two source bytes and three output digits. */
_include_pulse(FemuOidcEncode,
  let digit (v: int) : int =
    if v < 26 then 65 + v else if v < 52 then 71 + v else if v < 62 then v - 4 else if v = 62 then 45 else 95

  let symbol (s: Seq.seq FStar.UInt8.t) (k: nat) : int =
    if k >= 43 || Seq.length s <> 32 then 0 else
    let i = 3 * (k / 4) in
    let a = FStar.UInt8.v (Seq.index s i) in
    let b = FStar.UInt8.v (Seq.index s (i + 1)) in
    let c = if i + 2 < 32 then FStar.UInt8.v (Seq.index s (i + 2)) else 0 in
    digit (if k % 4 = 0 then a / 4
           else if k % 4 = 1 then (a % 4) * 16 + b / 16
           else if k % 4 = 2 then (b % 16) * 4 + c / 64
           else c % 64)
)

#define FEMU_OIDC_DIGIT(v) ((_specint)_inline_pulse(FemuOidcEncode.digit $((_specint)(v))))
#define FEMU_OIDC_SYMBOL(s, i) ((_specint)_inline_pulse(FemuOidcEncode.symbol (reveal val_##s) $((_specint)(i))))

static inline uint8_t femu_oidc_digit(uint32_t value)
  _requires(value < 64)
  _ensures(return == FEMU_OIDC_DIGIT(value))
{
  if (value < 26U) return (uint8_t)(value + 65U);
  if (value < 52U) return (uint8_t)(value + 71U);
  if (value < 62U) return (uint8_t)(value - 4U);
  if (value == 62U) return 45U;
  return 95U;
}

/* The final missing source byte is zero, so the final alphabet index has two low zero bits. */
static inline uint8_t femu_oidc_symbol(_array const uint8_t *src, size_t k)
  _requires(src._length == 32 && k < 43)
  _ensures(return == FEMU_OIDC_SYMBOL(src, k))
{
  size_t first = 3U * (k / 4U);
  uint32_t a = src[first];
  if (k % 4U == 0U) return femu_oidc_digit(a / 4U);
  uint32_t b = src[first + 1U];
  if (k % 4U == 1U) return femu_oidc_digit((a % 4U) * 16U + b / 16U);
  uint32_t c = first + 2U < 32U ? src[first + 2U] : 0U;
  if (k % 4U == 2U) return femu_oidc_digit((b % 16U) * 4U + c / 64U);
  return femu_oidc_digit(c % 64U);
}

/* The prefix, 43 digits and a NUL occupy exactly 50 bytes. */
#define FEMU_OIDC_HANDLE_BYTES 49U
static inline void femu_oidc_handle(_array const uint8_t *src, _array uint8_t *dst)
  _requires(src._length == 32 && dst._length >= 50)
  _ensures(dst._length == _old(dst._length) && dst[49] == 0)
  _ensures(dst[0] == 112 && dst[1] == 105 && dst[2] == 100 && dst[3] == 112 && dst[4] == 49 && dst[5] == 45)
  _ensures(_forall(size_t k, k < 43 ==> dst[6 + k] == FEMU_OIDC_SYMBOL(src, k)))
  _ensures(_forall(size_t k, (k >= 50 && k < dst._length) ==> dst[k] == _old(dst[k])))
{
  dst[0] = 112U;
  dst[1] = 105U;
  dst[2] = 100U;
  dst[3] = 112U;
  dst[4] = 49U;
  dst[5] = 45U;
  size_t i = 0U;
  /* A four-digit group lets the optimizer fold the offsets and share the source loads. */
#if defined(__clang__)
#pragma clang loop unroll_count(4)
#elif defined(__GNUC__) && __GNUC__ >= 8
#pragma GCC unroll 4
#endif
  while (i < 43U)
    _invariant(i <= 43 && src._length == 32 && dst._length == _old(dst._length) && dst._length >= 50)
    _invariant(dst[0] == 112 && dst[1] == 105 && dst[2] == 100 && dst[3] == 112 && dst[4] == 49 && dst[5] == 45)
    _invariant(_forall(size_t j, j < i ==> dst[6 + j] == FEMU_OIDC_SYMBOL(src, j)))
    _invariant(_forall(size_t k, (k >= 50 && k < dst._length) ==> dst[k] == _old(dst[k])))
    _decreases(43 - i)
  {
    dst[6U + i] = femu_oidc_symbol(src, i);
    i++;
  }
  dst[49] = 0U;
}

#endif
