#include <assert.h>
#include <stdlib.h>
#include "../../native/io/femu_control_diagnostics.h"

size_t nondet_size(void);
bool nondet_bool(void);

void proof_control_diagnostics(void) {
  bool delivery = nondet_bool(), invocation = nondet_bool(), write = nondet_bool();
  bool duplicate = nondet_bool(), runner = nondet_bool(), conflict = nondet_bool();
  assert(femu_fault_action_allowed(delivery, invocation, write, duplicate, runner, conflict) ==
         ((delivery == duplicate) && (!runner || invocation) && (!conflict || write)));
  size_t nth = nondet_size(), global = nondet_size(), local = nondet_size();
  bool scoped = nondet_bool();
  assert(femu_fault_occurrence(scoped, nth, global, local) == (!nth || nth == (scoped ? local : global)));
  assert(femu_resources_quiet(nth, global, local) == !(nth || global || local));
  bool primary = nondet_bool(), runtime = nondet_bool();
  uint32_t status = femu_control_function_action(primary, runtime);
  assert(status == (primary ? (runtime ? 0U : 404U) : 400U));

  size_t n = nondet_size(), k = nondet_size();
  size_t offset = femu_control_suffix_offset(n, k);
  const size_t prefix = sizeof("/clock:") - 1U;
  if (n >= prefix) assert(femu_control_suffix_offset(n, prefix) + prefix == n);
  assert(offset <= n);
  assert(k <= n ? n - offset == k : offset == n);

  uint8_t action[15];
  size_t length = nondet_size();
  __CPROVER_assume(length <= sizeof(action));
  bool clock = length >= 7U && action[0] == '/' && action[1] == 'c' && action[2] == 'l' &&
               action[3] == 'o' && action[4] == 'c' && action[5] == 'k' && action[6] == ':';
  assert(femu_control_clock_action(femu_slice_from_bytes(action, length)) == clock);

  uint8_t method[6];
  size_t m = nondet_size();
  __CPROVER_assume(m <= sizeof(method));
  bool due = length == 13U && memcmp(action, "/clock:runDue", 13U) == 0;
  bool post = m == 4U && memcmp(method, "POST", 4U) == 0;
  assert(femu_control_runtime_due(runtime, femu_slice_from_bytes(method, m), femu_slice_from_bytes(action, length))
         == (runtime && due && post));

  /* A logical prefix must not borrow even one byte past its allocation. */
  size_t short_len = nondet_size();
  __CPROVER_assume(short_len <= 14U);
  uint8_t *tiny = malloc(short_len);
  if (tiny != NULL) {
    assert(!femu_control_function_diagnostic(femu_slice_from_bytes(tiny, short_len)));
    free(tiny);
  }

  /* An arbitrary byte string up to the length of the default session's bundle path. */
  uint8_t bytes[39];
  size_t len = nondet_size();
  __CPROVER_assume(len <= sizeof(bytes));
  bool session = len >= 13U && memcmp(bytes, "/v1/sessions/", 13U) == 0;
  bool expected = false;
  if (session && len >= 15U) {
    expected = memcmp(bytes + (len - 15U), "/functions/logs", 15U) == 0;
    if (len >= 18U && memcmp(bytes + (len - 18U), "/functions/history", 18U) == 0)
      expected = true;
    if (len >= 19U && memcmp(bytes + (len - 19U), "/diagnostics/bundle", 19U) == 0)
      expected = true;
  }
  assert(femu_control_function_diagnostic(femu_slice_from_bytes(bytes, len)) == expected);
}
