#ifndef FEMU_RC_PERCENT_H
#define FEMU_RC_PERCENT_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "pal.h"

/* Evaluation rejects an integer above 100 immediately. Syntax validation first checks representability. */
static inline bool femu_rc_whole(uint64_t previous, uint8_t digit, bool strict, _out uint64_t *whole)
  _requires(digit <= 9)
  _ensures(return == (strict ? previous <= 1844674407369 : 10 * (_specint)previous + digit <= 100))
  _ensures((_specint)*whole == (return ? 10 * (_specint)previous + digit : (_specint)previous))
{
  *whole = previous;
  if (previous > UINT64_MAX / 10000000ULL - 1ULL) return false;
  uint64_t value = previous * 10ULL + digit;
  if (!strict && value > 100ULL) return false;
  *whole = value;
  return true;
}

/* The first six fractional digits contribute to the fixed-point value. Additional digits have weight zero. */
static inline uint64_t femu_rc_fraction(uint64_t previous, uint64_t scale, uint8_t digit, _out uint64_t *weight)
  _requires(digit <= 9 && (_specint)previous + scale <= 1000000)
  _ensures((_specint)*weight == (_specint)scale / 10)
  _ensures((_specint)return == (_specint)previous + ((_specint)scale / 10) * digit)
  _ensures((_specint)return + *weight <= 1000000)
{
  uint64_t step = scale / 10ULL;
  *weight = step;
  return previous + step * digit;
}

static inline bool femu_rc_scaled(uint64_t whole, uint64_t fraction, _out uint64_t *out)
  _ensures(return == ((_specint)whole * 1000000 + fraction <= 18446744073709551615))
  _ensures((_specint)*out == (return ? (_specint)whole * 1000000 + fraction : 0))
{
  *out = 0ULL;
  if (whole > (UINT64_MAX - fraction) / 1000000ULL) return false;
  *out = whole * 1000000ULL + fraction;
  return true;
}

/* The wire protocol treats the supplied byte string as a big-endian integer modulo one hundred million. */
_include_pulse(FemuRcBucket,
  let rec bucket (s: Seq.seq FStar.UInt8.t) (hi: nat) : Tot int (decreases hi) =
    if hi = 0 || hi > Seq.length s then 0
    else (256 * bucket s (hi - 1) + FStar.UInt8.v (Seq.index s (hi - 1))) % 100000000
)
#define FEMU_RC_BUCKET(s, n) ((_specint)_inline_pulse(FemuRcBucket.bucket (reveal val_##s) $((_specint)(n))))

static inline uint64_t femu_rc_rollout(_array const uint8_t *bytes, size_t len)
  _requires(len <= bytes._length)
  _ensures(return < 100000000 && (_specint)return == FEMU_RC_BUCKET(bytes, len))
{
  size_t i = 0U;
  uint64_t value = 0ULL;
  while (i < len)
    _invariant(i <= len && len <= bytes._length && value < 100000000)
    _invariant((_specint)value == FEMU_RC_BUCKET(bytes, i))
    _decreases(len - i)
  {
    value = (value * 256ULL + bytes[i]) % 100000000ULL;
    i++;
  }
  return value;
}

/* A lower bound is exclusive and requires a seed. An upper bound is inclusive. */
static inline bool femu_rc_rollout_match(uint64_t point, bool seeded, bool lower, uint64_t lo, bool upper, uint64_t hi)
  _ensures(return == ((lower || upper) && (!lower || (seeded && point > lo)) && (!upper || point <= hi)))
{
  if (lower && (!seeded || point <= lo)) return false;
  if (upper && point > hi) return false;
  return lower || upper;
}

enum { RC_PERCENT_OK, RC_PERCENT_NEGATIVE, RC_PERCENT_RANGE, RC_PERCENT_PRECISION };

#endif
