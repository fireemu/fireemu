#ifndef FEMU_AUTHCFG_QUOTA_TIME_H
#define FEMU_AUTHCFG_QUOTA_TIME_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A signed 128-bit decimal accumulator can take another digit through floor((2^127 - 1) / 10), with final digit at most 7 on equality. */
static inline bool femu_authcfg_seconds_room(uint64_t hi, uint64_t lo, uint32_t digit)
  _ensures(return == (digit <= 9 && (hi < 922337203685477580 ||
                      (hi == 922337203685477580 && (lo < 14757395258967641292 ||
                       (lo == 14757395258967641292 && digit <= 7))))))
{
  if (digit > 9U || hi > 922337203685477580ULL) return false;
  if (hi < 922337203685477580ULL) return true;
  if (lo != 14757395258967641292ULL) return lo < 14757395258967641292ULL;
  return digit <= 7U;
}

_include_pulse(FemuAuthcfgFraction,
  let rec padded (s: Seq.seq FStar.UInt8.t) (lo hi n: nat) : Tot int (decreases n) =
    if n = 0 then 0
    else padded s lo hi (n - 1) * 10 +
         (if lo + n <= hi && hi <= Seq.length s then FStar.UInt8.v (Seq.index s (lo + n - 1)) - 48 else 0)
)

#define FEMU_AUTHCFG_FRACTION(n) ((_specint)_inline_pulse(FemuAuthcfgFraction.padded (reveal val_s) $((_specint)lo) $((_specint)hi) $((_specint)(n))))

/* Right-pad the fraction to nine decimal digits. The duration scanner already validated the bytes. */
static inline uint32_t femu_authcfg_fraction(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length && hi - lo <= 9)
  _requires(_forall(size_t k, (lo <= k && k < hi) ==> (s[k] >= 48 && s[k] <= 57)))
  _ensures((_specint)return == FEMU_AUTHCFG_FRACTION(9) && return < 1000000000)
{
  uint32_t value = 0U;
  size_t i = 0U;
  while (i < 9U)
    _invariant(i <= 9 && lo <= hi && hi <= s._length && hi - lo <= 9)
    _invariant(_forall(size_t k, (lo <= k && k < hi) ==> (s[k] >= 48 && s[k] <= 57)))
    _invariant((_specint)value == FEMU_AUTHCFG_FRACTION(i))
    _invariant(i == 0 ==> value == 0)
    _invariant(i <= 1 ==> value < 10)
    _invariant(i <= 2 ==> value < 100)
    _invariant(i <= 3 ==> value < 1000)
    _invariant(i <= 4 ==> value < 10000)
    _invariant(i <= 5 ==> value < 100000)
    _invariant(i <= 6 ==> value < 1000000)
    _invariant(i <= 7 ==> value < 10000000)
    _invariant(i <= 8 ==> value < 100000000)
    _invariant(value < 1000000000)
    _decreases(9 - i)
  {
    uint32_t digit = 0U;
    if (i < hi - lo) digit = (uint32_t)s[lo + i] - 48U;
    value = value * 10U + digit;
    i++;
  }
  return value;
}

#undef FEMU_AUTHCFG_FRACTION

/* A nonnegative duration can overflow a signed timestamp only at its upper end. */
static inline bool femu_authcfg_period_fits(int64_t start_hi, uint64_t start_lo, int64_t duration_hi, uint64_t duration_lo)
  _ensures(return == (duration_hi >= 0 && (((_specint)start_hi + (_specint)duration_hi < 9223372036854775807) ||
                      (((_specint)start_hi + (_specint)duration_hi == 9223372036854775807) &&
                       (_specint)start_lo + (_specint)duration_lo <= 18446744073709551615))))
{
  if (duration_hi < 0) return false;
  if (start_hi < 0) return true;
  int64_t room = INT64_MAX - start_hi;
  if (duration_hi != room) return duration_hi < room;
  return duration_lo <= UINT64_MAX - start_lo;
}

/* C division truncates toward zero. A negative remainder borrows one second from the quotient. */
static inline bool femu_authcfg_subsecond(int64_t remainder, _out uint32_t *nanos)
  _requires(-1000000000 < remainder && remainder < 1000000000)
  _ensures(return == (remainder < 0) && *nanos < 1000000000)
  _ensures((_specint)*nanos == (_specint)remainder + (return ? 1000000000 : 0))
{
  if (remainder < 0) {
    *nanos = (uint32_t)(remainder + 1000000000);
    return true;
  }
  *nanos = (uint32_t)remainder;
  return false;
}

/* The internal split timestamp outranks the public spelling only when both fields were stored intact. */
typedef enum { FEMU_AUTHCFG_START_TEXT = 0, FEMU_AUTHCFG_START_SPLIT, FEMU_AUTHCFG_START_INVALID } femu_authcfg_start_t;

static inline femu_authcfg_start_t femu_authcfg_start_source(bool required, bool seconds, bool nanos, int64_t subsecond)
  _ensures(return == (seconds && nanos && subsecond >= 0 && subsecond < 1000000000 ? 1 : (required ? 2 : 0)))
{
  if (seconds && nanos && subsecond >= 0 && subsecond < 1000000000) return FEMU_AUTHCFG_START_SPLIT;
  return required ? FEMU_AUTHCFG_START_INVALID : FEMU_AUTHCFG_START_TEXT;
}

/* Restore the order of decimal digits produced by successive divisions of the native 128-bit value. */
static inline void femu_authcfg_seconds_text(_array uint8_t *dst, _array const uint8_t *digits, size_t count)
  _requires(count <= dst._length && count <= digits._length)
  _ensures(dst._length == _old(dst._length))
  _ensures(_forall(size_t k, k < count ==> dst[k] == digits[count - k - 1]))
  _ensures(_forall(size_t k, (count <= k && k < dst._length) ==> dst[k] == _old(dst[k])))
{
  size_t i = 0U;
  while (i < count)
    _invariant(i <= count && count <= dst._length && count <= digits._length && dst._length == _old(dst._length))
    _invariant(_forall(size_t k, k < i ==> dst[k] == digits[count - k - 1]))
    _invariant(_forall(size_t k, (i <= k && k < dst._length) ==> dst[k] == _old(dst[k])))
    _decreases(count - i)
  {
    dst[i] = digits[count - i - 1U];
    i++;
  }
}

#endif
