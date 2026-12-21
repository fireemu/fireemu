#ifndef FEMU_TOML_NUMBER_H
#define FEMU_TOML_NUMBER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* One sentinel is outside every TOML radix. */
static inline uint32_t femu_toml_digit(uint8_t ch)
  _ensures(return <= 16U)
  _ensures(48U <= ch && ch <= 57U ==> return == (_specint)ch - 48)
  _ensures(65U <= ch && ch <= 70U ==> return == (_specint)ch - 55)
  _ensures(97U <= ch && ch <= 102U ==> return == (_specint)ch - 87)
  _ensures((return == 16U) == ((ch < 48U || ch > 57U) && (ch < 65U || ch > 70U) && (ch < 97U || ch > 102U)))
{
  if (ch >= 48U && ch <= 57U) return (uint32_t)ch - 48U;
  if (ch >= 65U && ch <= 70U) return (uint32_t)ch - 55U;
  if (ch >= 97U && ch <= 102U) return (uint32_t)ch - 87U;
  return 16U;
}

/* Leave an invalid separator at the cursor for the source diagnostic. */
static inline size_t femu_toml_digits_end(_array const uint8_t *s, size_t len, size_t start, uint32_t radix)
  _requires(s._length == len && start <= len && radix <= 16U)
  _ensures(start <= return && return <= len)
{
  size_t i = start;
  size_t end = start;
  while (i < len)
    _invariant(s._length == len && start <= end && end <= i && i <= len)
  {
    uint8_t ch = s[i];
    if (femu_toml_digit(ch) < radix) {
      end = i + 1U;
    } else if (ch != 95U || i == start || i != end) {
      return end;
    }
    i = i + 1U;
  }
  return end;
}

static inline bool femu_toml_append(uint64_t value, uint32_t radix, uint32_t digit, _out uint64_t *next)
  _requires((radix == 2U || radix == 8U || radix == 10U || radix == 16U) && digit < radix)
  _ensures(return == ((_specint)value * (_specint)radix + (_specint)digit <= 18446744073709551615))
  _ensures((_specint)*next == (return ? (_specint)value * (_specint)radix + (_specint)digit : (_specint)value))
{
  if (value > (18446744073709551615ULL - (uint64_t)digit) / (uint64_t)radix) {
    *next = value;
    return false;
  }
  *next = value * (uint64_t)radix + (uint64_t)digit;
  return true;
}

#endif
