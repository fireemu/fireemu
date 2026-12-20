#ifndef FEMU_RTBDATA_FORMAT_H
#define FEMU_RTBDATA_FORMAT_H

#include "femu_rtdb_hash.h"

/* Keep the original doubling schedule. A successful growth takes the first doubled capacity that holds the entire append. */
static inline size_t rtbdata_format_reserve(size_t used, size_t extra, size_t cap, size_t maximum, _out size_t *end)
  _requires(used <= cap && cap > 0 && cap <= maximum)
  _ensures(return == cap ==> ((_specint)used + extra <= cap && *end == (_specint)used + extra))
  _ensures((_specint)used + extra <= cap ==> return == cap)
  _ensures(return != 0 ==> (cap <= return && return <= maximum && *end == (_specint)used + extra && *end <= return))
  _ensures(return > cap ==> return / 2 < *end)
  _ensures(return == 0 ==> (*end == used && (_specint)used + extra > maximum / 2))
{
  *end = used;
  size_t space = cap;
  while (extra > space - used)
    _invariant(*end == used && used <= cap && cap > 0 && cap <= space && space <= maximum)
    _invariant(space == cap || ((_specint)used + extra > cap && space / 2 < (_specint)used + extra))
    _decreases(maximum - space)
  {
    if (space > maximum / 2U) return 0U;
    space += space;
  }
  *end = used + extra;
  return space;
}

typedef enum {
  RTB_FORMAT_LEAF,
  RTB_FORMAT_ABORT,
  RTB_FORMAT_FIRST,
  RTB_FORMAT_MORE
} rtbdata_format_step_t;

/* Descendants reuse the scratch key. On return resume from the last successfully copied key, never from that scratch buffer. */
static inline rtbdata_format_step_t rtbdata_format_next(bool parent, femu_rtdb_err_t err, size_t count, size_t capacity,
                                                       _out size_t *previous)
  _requires(count <= capacity)
  _ensures(return == (!parent ? RTB_FORMAT_LEAF : (err != FEMU_RTDB_OK ? RTB_FORMAT_ABORT :
                      (count == 0 ? RTB_FORMAT_FIRST : RTB_FORMAT_MORE))))
  _ensures(return == RTB_FORMAT_MORE ==> (*previous + 1 == count && *previous < capacity))
  _ensures(return != RTB_FORMAT_MORE ==> *previous == 0)
{
  *previous = 0U;
  (void)capacity;
  if (!parent) return RTB_FORMAT_LEAF;
  if (err != FEMU_RTDB_OK) return RTB_FORMAT_ABORT;
  if (count == 0U) return RTB_FORMAT_FIRST;
  *previous = count - 1U;
  return RTB_FORMAT_MORE;
}

_include_pulse(RtbdataHexDigits,
  let rec quotient (value n: nat) : nat = if n = 0 then value else quotient value (n - 1) / 16
  let division_step (value n: nat) : Lemma (quotient value (n + 1) == quotient value n / 16) = ()
  let digit (value j: nat) : nat =
    if j >= 16 then 0 else
    let nibble = quotient value (15 - j) % 16 in
    if nibble < 10 then 48 + nibble else 87 + nibble
);

/* Sixteen lowercase hex digits, with leading zeroes and the most significant digit first. */
static inline void rtbdata_number_hex(uint64_t bits, _array uint8_t *hex)
  _requires(hex._length == 16)
  _ensures(hex._length == 16)
  _ensures(_forall(size_t j, j < 16 ==>
                   (_specint)hex[j] == (_specint)_inline_pulse(RtbdataHexDigits.digit (UInt64.v $(bits)) (SizeT.v $(j)))))
{
  uint64_t rest = bits;
  size_t i = 16U;
  while (i > 0U)
    _invariant(hex._length == 16 && i <= 16)
    _invariant((_Bool)_inline_pulse(UInt64.v $(rest) == RtbdataHexDigits.quotient (UInt64.v $(bits)) (16 - SizeT.v $(i))))
    _invariant(_forall(size_t j, (i <= j && j < 16) ==>
                       (_specint)hex[j] == (_specint)_inline_pulse(RtbdataHexDigits.digit (UInt64.v $(bits)) (SizeT.v $(j)))))
    _decreases(i)
  {
    _ghost_stmt(RtbdataHexDigits.division_step (UInt64.v $(bits)) (16 - SizeT.v $(i)));
    hex[i - 1U] = femu_rtdb_hash_hex_char((uint8_t)(rest % 16U));
    rest = rest / 16U;
    i--;
  }
}

#endif
