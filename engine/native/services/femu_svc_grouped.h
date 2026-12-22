#ifndef FEMU_SVC_GROUPED_H
#define FEMU_SVC_GROUPED_H

#include <stddef.h>
#include <stdint.h>
#include "pal.h"

_include_pulse(SvcGrouped,
  let rec remaining (v: nat) (i: nat) : Tot nat (decreases i) =
    if i = 0 then v else remaining v (i - 1) / 10
)

#define FEMU_SVC_DEC_REST(number, i) ((_specint)_inline_pulse(SvcGrouped.remaining (UInt64.v $(number)) $((_specint)(i))))
#define FEMU_SVC_DEC_BOUND(i) ((i) == 0 ? 18446744073709551615 : (i) == 1 ? 1844674407370955161 : \
                                (i) == 2 ? 184467440737095516 : (i) == 3 ? 18446744073709551 : \
                                (i) == 4 ? 1844674407370955 : (i) == 5 ? 184467440737095 : \
                                (i) == 6 ? 18446744073709 : (i) == 7 ? 1844674407370 : \
                                (i) == 8 ? 184467440737 : (i) == 9 ? 18446744073 : \
                                (i) == 10 ? 1844674407 : (i) == 11 ? 184467440 : \
                                (i) == 12 ? 18446744 : (i) == 13 ? 1844674 : \
                                (i) == 14 ? 184467 : (i) == 15 ? 18446 : (i) == 16 ? 1844 : \
                                (i) == 17 ? 184 : (i) == 18 ? 18 : 1)

/* The highest occupied decimal position, including the one digit for zero. */
static inline size_t femu_svc_grouped_digits(uint64_t value)
  _ensures(1 <= return && return <= 20)
  _ensures(FEMU_SVC_DEC_REST(value, return - 1) < 10)
  _ensures(return > 1 ==> FEMU_SVC_DEC_REST(value, return - 1) > 0)
{
  size_t i = 0U;
  uint64_t rest = value;
  while (rest >= 10U)
    _invariant(i < 20 && (i == 0 || rest > 0))
    _invariant((_specint)rest == FEMU_SVC_DEC_REST(value, i))
    _invariant((_specint)rest <= FEMU_SVC_DEC_BOUND(i))
    _decreases(20 - i)
  {
    rest /= 10U;
    i++;
  }
  return i + 1U;
}

/* One comma after each full group of three digits counted from the right, with no leading comma or leading zero. */
static inline size_t fs_format_grouped(uint64_t value, _array uint8_t *out)
  _requires(out._length >= 27)
  _ensures(1 <= return && return <= 26 && out[return] == 0)
  _ensures(return % 4 != 0 && (return == 1 || out[0] != 48))
  _ensures(_forall(size_t j, j < return ==> (_specint)out[return - 1 - j] ==
                         (j % 4 == 3 ? 44 : 48 + FEMU_SVC_DEC_REST(value, j - j / 4) % 10)))
  _ensures(_forall(size_t j, (return < j && j < out._length) ==> out[j] == _old(out[j])))
{
  size_t digits = femu_svc_grouped_digits(value);
  size_t width = digits + (digits - 1U) / 3U;
  out[width] = 0U;
  size_t i = 0U;
  uint64_t rest = value;
  while (i < width)
    _invariant(1 <= digits && digits <= 20 && width == digits + (digits - 1) / 3)
    _invariant(i <= width && width <= 26 && out._length >= 27 && out._length == _old(out._length))
    _invariant(out[width] == 0)
    _invariant((_specint)rest == FEMU_SVC_DEC_REST(value, i - i / 4))
    _invariant(_forall(size_t j, j < i ==> (_specint)out[width - 1 - j] ==
                              (j % 4 == 3 ? 44 : 48 + FEMU_SVC_DEC_REST(value, j - j / 4) % 10)))
    _invariant(_forall(size_t j, (width < j && j < out._length) ==> out[j] == _old(out[j])))
    _decreases(width - i)
  {
    if (i % 4U == 3U) {
      out[width - 1U - i] = 44U;
    } else {
      out[width - 1U - i] = (uint8_t)(48U + rest % 10U);
      rest /= 10U;
    }
    i++;
  }
  return width;
}

#endif
