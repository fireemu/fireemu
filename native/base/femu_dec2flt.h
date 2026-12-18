#ifndef FEMU_DEC2FLT_H
#define FEMU_DEC2FLT_H
/* Decimal text to float, correctly rounded, as Rust's `str::parse::<f64>` / `str::parse::<f32>` read exactly the
 * bytes s[0..n): an optional sign, then "inf", "infinity" or "nan" in any case, or digits with an optional point and
 * at least one digit, then an optional exponent `[eE][+-]?digits`. No whitespace, no hex, no locale. False for any
 * other text, and *out is then left alone. Linear in n; never aborts. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

bool femu_parse_f64(const uint8_t *s, size_t n, double *out);
bool femu_parse_f32(const uint8_t *s, size_t n, float *out);

#endif
