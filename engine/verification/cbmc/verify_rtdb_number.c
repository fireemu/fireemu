/* The RTDB number operations on IEEE doubles, which PAL contracts do not reason about: conversions, equality,
 * finiteness and the server-value increment. */
#include <assert.h>
#include <float.h>
#include "cbmc_finite.h"
#include <string.h>

#include "../../native/rtdb/femu_rtdb_number.c"

bool nondet_bool(void);
int64_t nondet_i64(void);
double nondet_double(void);

/* A number as the store holds one: an integer, or a finite double. */
static femu_rtdb_number_t any_number(void) {
  femu_rtdb_number_t n;
  n.is_double = nondet_bool();
  n.i = n.is_double ? 0 : nondet_i64();
  n.d = n.is_double ? nondet_double() : 0.0;
  __CPROVER_assume(!n.is_double || isfinite(n.d));
  return n;
}

#define EXACT_INT_LIMIT 9007199254740992LL /* 2^53: every integer up to this is a double */

void proof_rtdb_number_as_f64(void) {
  femu_rtdb_number_t n = any_number();
  double d = femu_rtdb_number_as_f64(n);
  if (n.is_double) {
    assert(memcmp(&d, &n.d, sizeof(d)) == 0); /* the same double, sign of zero included */
  } else if (n.i >= -EXACT_INT_LIMIT && n.i <= EXACT_INT_LIMIT) {
    assert((int64_t)d == n.i); /* exact */
  }
  assert(isfinite(d));
}

void proof_rtdb_number_as_priority(void) {
  femu_rtdb_number_t n = any_number();
  femu_rtdb_number_t p = femu_rtdb_number_as_priority(n);
  assert(p.is_double && p.i == 0 && isfinite(p.d));
  assert(p.d == femu_rtdb_number_as_f64(n));
}

void proof_rtdb_number_eq(void) {
  femu_rtdb_number_t a = any_number(), b = any_number();
  bool eq = femu_rtdb_number_eq(a, b);
  assert(femu_rtdb_number_eq(a, a));
  assert(eq == femu_rtdb_number_eq(b, a));
  if (!a.is_double && !b.is_double) assert(eq == (a.i == b.i));
  if (a.is_double && b.is_double) assert(eq == (a.d == b.d)); /* -0.0 equals 0.0 */
  if (!a.is_double && b.is_double && a.i >= -EXACT_INT_LIMIT && a.i <= EXACT_INT_LIMIT) {
    assert(eq == ((double)a.i == b.d));
  }
}

void proof_rtdb_number_from_f64(void) {
  double v = nondet_double();
  femu_rtdb_number_t out;
  out.is_double = false;
  out.i = 7;
  out.d = 1.0;
  bool ok = femu_rtdb_number_from_f64(v, &out);
  assert(ok == (isfinite(v) != 0));
  if (ok) {
    assert(out.is_double && out.i == 0 && memcmp(&out.d, &v, sizeof(v)) == 0);
  } else {
    assert(!out.is_double && out.i == 7 && out.d == 1.0); /* untouched */
  }
}

/* A number of the given kind. The kind is a constant, so the harness's sum below and the function's sum are the same
 * expression and CBMC shares them; with a nondet kind the two adders form a miter that ran for 15 minutes. */
static femu_rtdb_number_t number_of_kind(bool is_double) {
  femu_rtdb_number_t n;
  n.is_double = is_double;
  n.i = is_double ? 0 : nondet_i64();
  n.d = is_double ? nondet_double() : 0.0;
  __CPROVER_assume(!is_double || isfinite(n.d));
  return n;
}

/* The sum stays an integer exactly when it fits; otherwise it is the double sum, saturated to DBL_MAX with its sign. */
static void check_increment(femu_rtdb_number_t current, femu_rtdb_number_t delta) {
  femu_rtdb_number_t sum = femu_rtdb_number_increment(current, delta);
  bool ints = !current.is_double && !delta.is_double;
  bool fits = ints && !((delta.i > 0 && current.i > INT64_MAX - delta.i) || (delta.i < 0 && current.i < INT64_MIN - delta.i));
  if (fits) {
    assert(!sum.is_double && sum.i == current.i + delta.i);
  } else {
    assert(sum.is_double && sum.i == 0 && isfinite(sum.d));
    double exact = femu_rtdb_number_as_f64(current) + femu_rtdb_number_as_f64(delta);
    if (isfinite(exact)) {
      assert(sum.d == exact);
    } else {
      assert(fabs(sum.d) == DBL_MAX && signbit(sum.d) == signbit(exact));
    }
  }
}

void proof_rtdb_number_increment_ii(void) { check_increment(number_of_kind(false), number_of_kind(false)); }
void proof_rtdb_number_increment_id(void) { check_increment(number_of_kind(false), number_of_kind(true)); }
void proof_rtdb_number_increment_di(void) { check_increment(number_of_kind(true), number_of_kind(false)); }
void proof_rtdb_number_increment_dd(void) { check_increment(number_of_kind(true), number_of_kind(true)); }
