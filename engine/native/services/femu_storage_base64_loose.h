#ifndef FEMU_STORAGE_BASE64_LOOSE_H
#define FEMU_STORAGE_BASE64_LOOSE_H
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Base64 in either alphabet and without required padding, as page tokens and declared hashes are read
 * (femu_storage.c): the text ends at the first `=`, and leftover bits are dropped. */

_include_pulse(FemuStorageBase64Loose,
  (* The 6 bits of a character, 64 for none. *)
  let bits (c: nat) : nat =
    if c >= 65 && c <= 90 then c - 65 else if c >= 97 && c <= 122 then c - 71
    else if c >= 48 && c <= 57 then c + 4 else if c = 43 || c = 45 then 62
    else if c = 47 || c = 95 then 63 else 64

  let at (s: Seq.seq FStar.UInt8.t) (i: nat) : nat = if i < Seq.length s then bits (FStar.UInt8.v (Seq.index s i)) else 64

  (* Byte j holds bits 8j to 8j+7 of the 6-bit groups. *)
  let byte (s: Seq.seq FStar.UInt8.t) (j: nat) : nat =
    let i = j + j / 3 in
    if j % 3 = 0 then at s i * 4 + at s (i + 1) / 16
    else if j % 3 = 1 then (at s i % 16) * 16 + at s (i + 1) / 4
    else (at s i % 4) * 64 + at s (i + 1)

  let byte_of (s: Seq.seq FStar.UInt8.t) (j: nat) (hi lo: nat)
    : Lemma (requires j + j / 3 + 1 < Seq.length s /\ hi == bits (FStar.UInt8.v (Seq.index s (j + j / 3)))
                      /\ lo == bits (FStar.UInt8.v (Seq.index s (j + j / 3 + 1))) /\ hi < 64 /\ lo < 64)
            (ensures byte s j == (if j % 3 = 0 then hi * 4 + lo / 16 else if j % 3 = 1 then (hi % 16) * 16 + lo / 4
                                  else (hi % 4) * 64 + lo) /\ byte s j < 256) = ()
)

#define FEMU_STORAGE_LOOSE_BITS(c) ((_specint)_inline_pulse(FemuStorageBase64Loose.bits $((_specint)(c))))
#define FEMU_STORAGE_LOOSE_AT(s, i) ((_specint)_inline_pulse(FemuStorageBase64Loose.at (reveal val_##s) $((_specint)(i))))
#define FEMU_STORAGE_LOOSE_BYTE(s, j) ((_specint)_inline_pulse(FemuStorageBase64Loose.byte (reveal val_##s) $((_specint)(j))))

/* The 6 bits that a character of either alphabet stands for, 64 for any other character. */
static inline uint8_t femu_storage_loose_bits(uint8_t c)
  _ensures((_specint)return == FEMU_STORAGE_LOOSE_BITS(c) && return <= 64)
{
  if (c >= 65U && c <= 90U) return (uint8_t)(c - 65U);
  if (c >= 97U && c <= 122U) return (uint8_t)(c - 71U);
  if (c >= 48U && c <= 57U) return (uint8_t)(c + 4U);
  if (c == 43U || c == 45U) return 62U;
  if (c == 47U || c == 95U) return 63U;
  return 64U;
}

/* The first character of neither alphabet, or `len`. */
static inline size_t femu_storage_loose_end(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return <= len && (return < len ==> FEMU_STORAGE_LOOSE_AT(s, return) == 64))
  _ensures(_forall(size_t j, j < return ==> FEMU_STORAGE_LOOSE_AT(s, j) < 64))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_STORAGE_LOOSE_AT(s, j) < 64))
    _decreases(len - i)
  {
    if (femu_storage_loose_bits(s[i]) == 64U) return i;
    i++;
  }
  return len;
}

/* Writes the whole bytes that the `n` characters of `s` hold and returns their count, `6 * n / 8`. */
static inline size_t femu_storage_loose_decode(_array const uint8_t *s, size_t n, _array uint8_t *out)
  _requires(n <= s._length && n <= out._length)
  _requires(_forall(size_t j, j < n ==> FEMU_STORAGE_LOOSE_AT(s, j) < 64))
  _ensures(out._length == _old(out._length))
  _ensures((_specint)return == 6 * (_specint)n / 8)
  _ensures(_forall(size_t j, j < return ==> (_specint)out[j] == FEMU_STORAGE_LOOSE_BYTE(s, j)))
  _ensures(_forall(size_t j, (return <= j && j < out._length) ==> out[j] == _old(out[j])))
{
  size_t count = n - n / 4U - (n % 4U != 0U ? 1U : 0U);
  size_t j = 0U;
  while (j < count)
    _invariant(j <= count && (_specint)count == 6 * (_specint)n / 8 && n <= s._length && n <= out._length)
    _invariant(out._length == _old(out._length))
    _invariant(_forall(size_t k, k < n ==> FEMU_STORAGE_LOOSE_AT(s, k) < 64))
    _invariant(_forall(size_t k, k < j ==> (_specint)out[k] == FEMU_STORAGE_LOOSE_BYTE(s, k)))
    _invariant(_forall(size_t k, (j <= k && k < out._length) ==> out[k] == _old(out[k])))
    _decreases(count - j)
  {
    size_t i = j + j / 3U;
    uint32_t hi = femu_storage_loose_bits(s[i]);
    uint32_t lo = femu_storage_loose_bits(s[i + 1U]);
    _ghost_stmt(FemuStorageBase64Loose.byte_of (reveal val_s) (SizeT.v $(j)) (UInt32.v $(hi)) (UInt32.v $(lo)));
    size_t r = j % 3U;
    out[j] = (uint8_t)(r == 0U ? hi * 4U + lo / 16U : r == 1U ? (hi % 16U) * 16U + lo / 4U : (hi % 4U) * 64U + lo);
    j++;
  }
  return count;
}

#endif
