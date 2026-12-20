#ifndef FEMU_STORAGE_VARINT_H
#define FEMU_STORAGE_VARINT_H
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The protobuf varint (LEB128) of Storage's etags (femu_storage_production.c, femu_storage_versions.c). */

_include_pulse(FemuStorageVarint,
  let dig (v: nat) (j: int) : nat = if j < 0 then v else v / pow2 (7 * j)

  let dig_step (v: nat) (j: nat) : Lemma (ensures dig v (j + 1) == dig v j / 128) =
    FStar.Math.Lemmas.pow2_plus (7 * j) 7;
    FStar.Math.Lemmas.division_multiplication_lemma v (pow2 (7 * j)) (pow2 7)

  let dig_bound (v: nat) (j: nat)
    : Lemma (requires v < pow2 64 /\ dig v j >= 128) (ensures 7 * j <= 56) =
    if 7 * j <= 56 then ()
    else if 7 * j <= 64 then FStar.Math.Lemmas.lemma_div_lt_nat v 64 (7 * j)
    else begin
      FStar.Math.Lemmas.pow2_lt_compat (7 * j) 64;
      FStar.Math.Lemmas.small_div v (pow2 (7 * j))
    end
)

#define FEMU_STORAGE_DIG(v, j) (_specint)_inline_pulse(FemuStorageVarint.dig $((_specint)(v)) $((_specint)(j)))

/* Writes the varint of `value` at `at` and returns where it ends (1 to 10 bytes): seven bits per byte from the low end,
 * the high bit set on every byte but the last, as few bytes as hold the value. */
static inline size_t femu_storage_varint_put(uint64_t value, _array uint8_t *out, size_t at)
  _requires((_specint)at + 10 <= (_specint)out._length)
  _ensures(out._length == _old(out._length))
  _ensures(at < return && (_specint)return <= (_specint)at + 10)
  _ensures(_forall(size_t k, (at <= k && k + 1 < return) ==>
                   ((_specint)out[k] == FEMU_STORAGE_DIG(value, k - at) % 128 + 128 && FEMU_STORAGE_DIG(value, k - at) >= 128)))
  _ensures((_specint)out[return - 1] == FEMU_STORAGE_DIG(value, return - 1 - at) &&
           FEMU_STORAGE_DIG(value, return - 1 - at) < 128)
{
  uint64_t rest = value;
  size_t i = at;
  while (rest >= 128U)
    _invariant(at <= i && (_specint)i + 1 <= (_specint)at + 10 && (_specint)at + 10 <= (_specint)out._length)
    _invariant(out._length == _old(out._length))
    _invariant((_specint)rest == FEMU_STORAGE_DIG(value, i - at))
    _invariant(_forall(size_t k, (at <= k && k < i) ==>
                       ((_specint)out[k] == FEMU_STORAGE_DIG(value, k - at) % 128 + 128 && FEMU_STORAGE_DIG(value, k - at) >= 128)))
    _decreases(rest)
  {
    _ghost_stmt(FemuStorageVarint.dig_step (UInt64.v $(value)) (SizeT.v $(i) - SizeT.v $(at)));
    _ghost_stmt(FemuStorageVarint.dig_bound (UInt64.v $(value)) (SizeT.v $(i) - SizeT.v $(at)));
    out[i] = (uint8_t)(rest % 128U + 128U);
    rest = rest / 128U;
    i++;
  }
  out[i] = (uint8_t)rest;
  return i + 1U;
}

#endif
