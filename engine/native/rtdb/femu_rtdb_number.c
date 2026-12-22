#include "femu_rtdb_number.h"

#include <float.h>
#include <math.h>
#include <string.h>

femu_rtdb_number_t femu_rtdb_number_int(int64_t value) {
  femu_rtdb_number_t n;
  n.is_double = false;
  n.i = value;
  n.d = 0.0;
  return n;
}

bool femu_rtdb_number_from_f64(double value, femu_rtdb_number_t *out) {
  if (!isfinite(value)) {
    return false;
  }
  out->is_double = true;
  out->i = 0;
  out->d = value;
  return true;
}

double femu_rtdb_number_as_f64(femu_rtdb_number_t n) {
  return n.is_double ? n.d : (double)n.i;
}

bool femu_rtdb_number_same_form(femu_rtdb_number_t a, femu_rtdb_number_t b) {
  if (a.is_double != b.is_double) {
    return false;
  }
  if (!a.is_double) {
    return a.i == b.i;
  }
  uint64_t x, y;
  memcpy(&x, &a.d, sizeof(x));
  memcpy(&y, &b.d, sizeof(y));
  return x == y;
}

/* The exact order of an integer and a finite double (number.rs:84-97). */
static int cmp_int_double(int64_t value, double d) {
  /* 2^63 is exact as a double; every i64 lies in [-2^63, 2^63). */
  const double two_pow_63 = 9223372036854775808.0;
  if (d >= two_pow_63) {
    return -1;
  }
  if (d < -two_pow_63) {
    return 1;
  }
  double whole = trunc(d);
  /* `whole` is integral and inside the i64 range, so the conversion is exact. */
  int64_t w = (int64_t)whole;
  if (value != w) {
    return value < w ? -1 : 1;
  }
  double fraction = d - whole;
  if (fraction > 0.0) {
    return -1;
  }
  return fraction < 0.0 ? 1 : 0;
}

int femu_rtdb_number_cmp(femu_rtdb_number_t a, femu_rtdb_number_t b) {
  if (!a.is_double && !b.is_double) {
    return a.i == b.i ? 0 : (a.i < b.i ? -1 : 1);
  }
  if (a.is_double && b.is_double) {
    /* Finite doubles always compare; -0.0 equals 0.0. */
    return a.d == b.d ? 0 : (a.d < b.d ? -1 : 1);
  }
  if (!a.is_double) {
    return cmp_int_double(a.i, b.d);
  }
  return -cmp_int_double(b.i, a.d);
}

bool femu_rtdb_number_eq(femu_rtdb_number_t a, femu_rtdb_number_t b) {
  return femu_rtdb_number_cmp(a, b) == 0;
}

/* Whether `a + b` is a 64-bit integer (the sum `increment` keeps as an integer). */
static bool i64_add_fits(int64_t a, int64_t b)
  _ensures(return == ((_specint)a + (_specint)b >= -9223372036854775807 - 1 && (_specint)a + (_specint)b <= 9223372036854775807))
{
  return !((b > 0 && a > INT64_MAX - b) || (b < 0 && a < INT64_MIN - b));
}

femu_rtdb_number_t femu_rtdb_number_increment(femu_rtdb_number_t current, femu_rtdb_number_t delta) {
  if (!current.is_double && !delta.is_double && i64_add_fits(current.i, delta.i)) {
    return femu_rtdb_number_int(current.i + delta.i);
  }
  double sum = femu_rtdb_number_as_f64(current) + femu_rtdb_number_as_f64(delta);
  femu_rtdb_number_t n;
  n.is_double = true;
  n.i = 0;
  n.d = isfinite(sum) ? sum : copysign(DBL_MAX, sum);
  return n;
}

femu_rtdb_number_t femu_rtdb_number_as_priority(femu_rtdb_number_t n) {
  femu_rtdb_number_t widened;
  widened.is_double = true;
  widened.i = 0;
  widened.d = femu_rtdb_number_as_f64(n);
  return widened;
}
