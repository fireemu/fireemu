#include <assert.h>

#include "../../native/services/femu_oidc_refresh_budget.h"

extern bool nondet_bool(void);
extern uint64_t nondet_uint64_t(void);
extern int64_t nondet_int64_t(void);
extern size_t nondet_size_t(void);

void proof_oidc_refresh_budget(void) {
  uint64_t rows = nondet_uint64_t(), used = nondet_uint64_t(), next = nondet_uint64_t();
  uint64_t row_limit = nondet_uint64_t(), byte_limit = nondet_uint64_t();
  unsigned __int128 total = (unsigned __int128)used + (unsigned __int128)next;
  assert(femu_oidc_refresh_budget_fits(rows, used, next, row_limit, byte_limit) == (rows < row_limit && total <= byte_limit));
  assert(femu_oidc_refresh_budget_fits(16383ULL, 33554431ULL, 1ULL, 16384ULL, 33554432ULL));
  assert(!femu_oidc_refresh_budget_fits(16383ULL, 33554431ULL, 2ULL, 16384ULL, 33554432ULL));
  assert(!femu_oidc_refresh_budget_fits(16384ULL, 33554431ULL, 1ULL, 16384ULL, 33554432ULL));
  int64_t sec = nondet_int64_t();
  assert(femu_oidc_refresh_auth_time((uint64_t)sec) == sec);
}

void proof_oidc_refresh_split(void) {
  uint8_t text[13] = {'o', 'r', '1', '.'};
  size_t len = nondet_size_t();
  __CPROVER_assume(len <= sizeof(text));
  for (size_t i = 4U; i < sizeof(text); i++) text[i] = nondet_bool() ? '.' : 'a';
  size_t separators = 0U;
  bool empty_field = len <= 4U;
  for (size_t i = 4U; i < len; i++) {
    if (text[i] == '.') {
      separators++;
      empty_field = empty_field || i == 4U || i + 1U == len || text[i - 1U] == '.';
    }
  }
  femu_slice_t parts[5];
  bool parsed = femu_oidc_refresh_split(femu_slice_from_bytes(text, len), parts);
  assert(parsed == (separators == 4U && !empty_field));
  if (parsed) {
    size_t at = 4U;
    for (size_t i = 0U; i < 5U; i++) {
      assert(parts[i].len > 0U && at < len && parts[i].len <= len - at);
      assert(parts[i].ptr == text + at);
      at += parts[i].len + (i < 4U ? 1U : 0U);
    }
    assert(at == len);
  }
}
