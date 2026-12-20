#ifndef FEMU_RTBDATA_INTEGER_H
#define FEMU_RTBDATA_INTEGER_H

#include "femu_rtbdata_tree_values.h"

_include_pulse(RtbdataSigned,
  let magnitude (x: int) : nat = if x < 0 then -x else x
  let unsigned_index (x: int) (i: nat) : nat = if x < 0 && i > 0 then i - 1 else i
);

/* Move one unit into the unsigned result before taking the magnitude of INT64_MIN. */
static inline uint64_t rtbdata_integer_magnitude(int64_t value)
  _ensures((_specint)return == (value < 0 ? -(_specint)value : (_specint)value))
  _ensures(return <= 9223372036854775808)
{
  if (value >= 0) return (uint64_t)value;
  return (uint64_t)(-(value + 1)) + 1U;
}

/* Render a signed integer with the shortest unsigned decimal digits after an optional minus sign. */
static inline size_t rtbdata_integer_text(int64_t value, _array uint8_t *out)
  _requires(out._length >= 22)
  _ensures(out._length == _old(out._length) && return >= 1 && return <= 21 && out[return] == 0)
  _ensures(value < 0 ==> (return >= 2 && out[0] == 45))
  _ensures((_Bool)_inline_pulse(RtbdataSigned.magnitude (Int64.v $(value)) <
                                RtdbTreeDigits.pow10 (RtbdataSigned.unsigned_index (Int64.v $(value)) (SizeT.v $(return)))))
  _ensures((_Bool)_inline_pulse(let width = RtbdataSigned.unsigned_index (Int64.v $(value)) (SizeT.v $(return)) in
                                width = 1 || (width > 1 && RtdbTreeDigits.pow10 (width - 1) <= RtbdataSigned.magnitude (Int64.v $(value)))))
  _ensures(_forall(size_t j, (j < return && (j > 0 || value >= 0)) ==>
                   (_specint)out[j] == 48 + (_specint)_inline_pulse(RtdbTreeDigits.digit (RtbdataSigned.magnitude (Int64.v $(value)))
                     (RtbdataSigned.unsigned_index (Int64.v $(value)) (SizeT.v $(return)))
                     (RtbdataSigned.unsigned_index (Int64.v $(value)) (SizeT.v $(j))))))
  _ensures(_forall(size_t j, (return < j && j < out._length) ==> out[j] == _old(out[j])))
{
  uint64_t magnitude = rtbdata_integer_magnitude(value);
  if (value < 0) {
    out[0] = 45U;
    size_t n = 1U + tree_index_key(magnitude, out + 1U);
    out[n] = 0U;
    return n;
  } else {
    size_t n = tree_index_key(magnitude, out);
    out[n] = 0U;
    return n;
  }
}

#endif
