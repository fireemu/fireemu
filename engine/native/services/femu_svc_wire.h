#ifndef FEMU_SVC_WIRE_H
#define FEMU_SVC_WIRE_H

#include <stddef.h>
#include <stdint.h>
#include "pal.h"

_include_pulse(SvcVarint,
  let rec remaining (v: nat) (i: nat) : Tot nat (decreases i) =
    if i = 0 then v else remaining v (i - 1) / 128
)

#define FEMU_SVC_VARINT(number, i) ((_specint)_inline_pulse(SvcVarint.remaining (UInt64.v $(number)) $((_specint)(i))))
#define FEMU_SVC_VARINT_BOUND(i) ((i) == 0 ? 18446744073709551615 : (i) == 1 ? 144115188075855871 : \
                                   (i) == 2 ? 1125899906842623 : (i) == 3 ? 8796093022207 : \
                                   (i) == 4 ? 68719476735 : (i) == 5 ? 536870911 : (i) == 6 ? 4194303 : \
                                   (i) == 7 ? 32767 : (i) == 8 ? 255 : 1)

/* Emit low groups of seven bits until the current group has no successor. */
static inline size_t put_varint(_array uint8_t *out, uint64_t value)
  _requires(out._length >= 10)
  _ensures(return >= 1 && return <= 10)
  _ensures(_forall(size_t j, j < return - 1 ==> (_specint)out[j] == 128 + FEMU_SVC_VARINT(value, j) % 128))
  _ensures((_specint)out[return - 1] == FEMU_SVC_VARINT(value, return - 1) && out[return - 1] < 128)
  _ensures(return > 1 ==> out[return - 1] > 0)
  _ensures(_forall(size_t j, (return <= j && j < out._length) ==> out[j] == _old(out[j])))
{
  size_t n = 0U;
  uint64_t rest = value;
  while (rest >= 128U)
    _invariant(n < 10 && out._length >= 10 && out._length == _old(out._length))
    _invariant((_specint)rest == FEMU_SVC_VARINT(value, n))
    _invariant((_specint)rest <= FEMU_SVC_VARINT_BOUND(n) && (n == 0 || rest > 0))
    _invariant(_forall(size_t j, j < n ==> (_specint)out[j] == 128 + FEMU_SVC_VARINT(value, j) % 128))
    _invariant(_forall(size_t j, (n <= j && j < out._length) ==> out[j] == _old(out[j])))
    _decreases(10 - n)
  {
    out[n] = (uint8_t)(128U + rest % 128U);
    rest /= 128U;
    n++;
  }
  out[n] = (uint8_t)rest;
  return n + 1U;
}

/* A completed header or leaf is written backwards while its surrounding frames keep their original offsets. */
static inline void fs_reverse_tail(_array uint8_t *bytes, size_t start, size_t length)
  _requires(start <= length && length <= bytes._length)
  _ensures(_forall(size_t j, (start <= j && j < length) ==> bytes[j] == _old(bytes[start + (length - 1 - j)])))
  _ensures(_forall(size_t j, (j < start || (length <= j && j < bytes._length)) ==> bytes[j] == _old(bytes[j])))
{
  size_t lo = start;
  size_t hi = length;
  while (hi - lo > 1U)
    _invariant(start <= lo && lo <= hi && hi <= length && length <= bytes._length)
    _invariant(bytes._length == _old(bytes._length) && lo - start == length - hi)
    _invariant(_forall(size_t j, ((start <= j && j < lo) || (hi <= j && j < length)) ==>
                           bytes[j] == _old(bytes[start + (length - 1 - j)])))
    _invariant(_forall(size_t j, (j < start || (lo <= j && j < hi) || (length <= j && j < bytes._length)) ==>
                           bytes[j] == _old(bytes[j])))
    _decreases(hi - lo)
  {
    hi--;
    uint8_t saved = bytes[lo];
    bytes[lo] = bytes[hi];
    bytes[hi] = saved;
    lo++;
  }
}

#endif
