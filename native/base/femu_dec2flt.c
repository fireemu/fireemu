/* The glue of the proved kernels in femu_dec2flt_scan.h: the tables, the scratch for the slow path, and the bit
 * pattern copied into the float. */
#include "femu_dec2flt.h"

#include <string.h>

#include "femu_dec2flt_scan.h"
#include "femu_dec2flt_table.inc"

_Static_assert(sizeof(double) == sizeof(uint64_t) && sizeof(float) == sizeof(uint32_t),
               "femu_dec2flt copies binary64 and binary32 bit patterns");

bool femu_parse_f64(const uint8_t *s, size_t n, double *out) {
  uint8_t dig[FEMU_DEC2FLT_DIGITS]; /* The slow path clears it first. */
  uint64_t bits = 0U;
  if (!femu_dec2flt_bits(s, n, 0U, femu_dec2flt_p5_hi, femu_dec2flt_p5_lo, dig, &bits)) return false;
  memcpy(out, &bits, sizeof *out);
  return true;
}

bool femu_parse_f32(const uint8_t *s, size_t n, float *out) {
  uint8_t dig[FEMU_DEC2FLT_DIGITS]; /* The slow path clears it first. */
  uint64_t bits = 0U;
  if (!femu_dec2flt_bits(s, n, 1U, femu_dec2flt_p5_hi, femu_dec2flt_p5_lo, dig, &bits)) return false;
  uint32_t low = (uint32_t)bits; /* The kernel keeps a binary32 in the low 32 bits. */
  memcpy(out, &low, sizeof *out);
  return true;
}
