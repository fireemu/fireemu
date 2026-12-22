#ifndef FEMU_RTDB_NUMBER_H
#define FEMU_RTDB_NUMBER_H

/* Numbers of the Realtime Database (fireemu-core-database/src/number.rs).
 *
 * A number is an integer (i64) or a finite double and keeps that type: `1.0` stays a double. Values compare by
 * number, so `1` equals `1.0` and `-0.0` equals `0`. */

#include <stdbool.h>
#include <stdint.h>

#include "pal.h"

typedef struct {
  bool is_double;
  int64_t i; /* when !is_double */
  double d;  /* when is_double; always finite */
} femu_rtdb_number_t;

femu_rtdb_number_t femu_rtdb_number_int(int64_t value)
  _ensures(!return.is_double && return.i == value);

/* `Number::from_f64`: false (and `*out` untouched) when `value` is not finite. */
bool femu_rtdb_number_from_f64(double value, femu_rtdb_number_t *out);

/* The value as a double (integers beyond 2^53 rounded to nearest). */
double femu_rtdb_number_as_f64(femu_rtdb_number_t n);

/* `same_form`: the same kind with the same value, doubles by their bits (so `0.0` and `-0.0` differ). */
bool femu_rtdb_number_same_form(femu_rtdb_number_t a, femu_rtdb_number_t b);

/* `total_cmp`: the exact numeric order, also between integers and doubles: -1, 0 or 1. */
int femu_rtdb_number_cmp(femu_rtdb_number_t a, femu_rtdb_number_t b);

/* Numeric equality (`PartialEq`): `femu_rtdb_number_cmp(a, b) == 0`. */
bool femu_rtdb_number_eq(femu_rtdb_number_t a, femu_rtdb_number_t b);

/* `increment` (`ServerValue.increment`): integer addition while it does not overflow, double addition otherwise; a
 * double sum beyond the range stops at the largest double of its sign. */
femu_rtdb_number_t femu_rtdb_number_increment(femu_rtdb_number_t current, femu_rtdb_number_t delta);

/* A numeric priority as the tree stores it: widened to a double (node.rs:270,611). */
femu_rtdb_number_t femu_rtdb_number_as_priority(femu_rtdb_number_t n);

#endif
