#include <assert.h>
#include "../../native/services/femu_auth.c"

bool nondet_bool(void);
unsigned nondet_uint(void);

/* Every count through five, all validity/kind choices and three timestamp values. */
void proof_auth_mfa_display_order(void) {
  femu_i128_t times[5];
  bool valid[5], phone[5];
  size_t order[5];
  for (size_t i = 0U; i < 5U; i++) {
    unsigned value = nondet_uint();
    __CPROVER_assume(value <= 2U);
    times[i] = femu_i128_from_i64((int64_t)value);
    valid[i] = nondet_bool();
    phone[i] = nondet_bool();
  }
  unsigned count = nondet_uint();
  __CPROVER_assume(count <= 5U);
  auth_mfa_display_order(count, times, valid, phone, order);
  for (size_t i = 0U; i < count; i++) {
    assert(order[i] < count);
    for (size_t j = i + 1U; j < count; j++) {
      size_t a = order[i], b = order[j];
      assert(a != b);
      assert(valid[a] || !valid[b]);
      if (valid[a] && valid[b]) assert(femu_i128_cmp(times[a], times[b]) <= 0);
      bool tied = (!valid[a] && !valid[b]) || (valid[a] && valid[b] && femu_i128_cmp(times[a], times[b]) == 0);
      if (tied) {
        assert(!phone[a] || phone[b]);
        if (phone[a] == phone[b]) assert(a < b);
      }
    }
  }
}
