#ifndef FEMU_JSON_ATTRIBUTES_H
#define FEMU_JSON_ATTRIBUTES_H

#include "femu_json.h"

/* The attributes codec uses Rust's debug notation for finite doubles. */
static inline bool femu_attributes_fixed_fraction(bool attributes, int64_t decimal_point)
  _ensures(attributes ==> return == (decimal_point > -4 && decimal_point <= 0))
  _ensures(!attributes ==> return == (decimal_point > -5 && decimal_point <= 0))
{
  if (decimal_point > 0) return false;
  if (attributes) return decimal_point > -4;
  return decimal_point > -5;
}

/* Only a fractional last place can give two equally near decimals that both read back as the same binary64 value. */
static inline bool femu_attributes_tie_candidate(bool attributes, int64_t exponent, uint8_t digit)
  _ensures(return == (attributes && exponent < 0 && digit == 50))
{
  return attributes && exponent < 0 && digit == '2';
}

#ifndef C2PULSE
femu_json_err_t femu_json_write_attributes(const femu_json_val_t *val, femu_arena_t *arena, femu_slice_t *out_json);
#endif

#endif
