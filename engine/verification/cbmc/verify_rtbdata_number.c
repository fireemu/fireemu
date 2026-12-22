/* RTDB number order and representation equality on the full finite binary64 and i64 domains. */
#include <assert.h>
#include "cbmc_finite.h"
#include "../../native/rtdb/femu_rtdb_number.c"

_Bool nondet_bool(void);
int64_t nondet_i64(void);
double nondet_double(void);

void proof_rtbdata_number_form(void) {
  femu_rtdb_number_t a = {nondet_bool(), nondet_i64(), nondet_double()};
  femu_rtdb_number_t b = {nondet_bool(), nondet_i64(), nondet_double()};
  __CPROVER_assume(isfinite(a.d) && isfinite(b.d));
  bool same_float = a.d == b.d && (signbit(a.d) != 0) == (signbit(b.d) != 0);
  bool same = a.is_double == b.is_double && (a.is_double ? same_float : a.i == b.i);
  assert(femu_rtdb_number_same_form(a, b) == same);
}

void proof_rtbdata_number_like(void) {
  femu_rtdb_number_t a = {nondet_bool(), nondet_i64(), nondet_double()};
  femu_rtdb_number_t b = {a.is_double, nondet_i64(), nondet_double()};
  __CPROVER_assume(isfinite(a.d) && isfinite(b.d));
  int order = femu_rtdb_number_cmp(a, b);
  assert(order >= -1 && order <= 1);
  assert((order == -1) == (a.is_double ? a.d < b.d : a.i < b.i));
  assert((order == 1) == (a.is_double ? a.d > b.d : a.i > b.i));
}

void proof_rtbdata_number_mixed(void) {
  int64_t integer = nondet_i64();
  double d = nondet_double();
  __CPROVER_assume(isfinite(d));
  femu_rtdb_number_t a = femu_rtdb_number_int(integer);
  femu_rtdb_number_t b = {true, 0, d};
  int order = femu_rtdb_number_cmp(a, b);
  assert(order >= -1 && order <= 1);
  assert(cmp_int_double(integer, d) == order);
  assert(femu_rtdb_number_cmp(b, a) == -order);
  if (d >= 0x1p63) {
    assert(order == -1);
  } else if (d < -0x1p63) {
    assert(order == 1);
  } else {
    /* A fractional double has magnitude below 2^52. Only a tie with its integer part needs the sign of that fraction. */
    int64_t integral = (int64_t)d;
    if (integer == integral) {
      assert((order == -1) == (d > (double)integral));
      assert((order == 1) == (d < (double)integral));
    } else {
      assert(order == (integer < integral ? -1 : 1));
    }
  }
}
