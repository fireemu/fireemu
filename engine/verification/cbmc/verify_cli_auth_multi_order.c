#include <assert.h>
#include "../../native/services/femu_auth.c"

uint64_t nondet_u64(void);
size_t nondet_size(void);

void proof_cli_auth_multi_order(void) {
  auth_artifact_item_t a = {nondet_u64(), nondet_size(), {0}};
  auth_artifact_item_t b = {nondet_u64(), nondet_size(), {0}};
  int cmp = auth_artifact_item_cmp(&a, &b);
  int reverse = auth_artifact_item_cmp(&b, &a);
  assert((cmp == 0) == (a.order == b.order && a.index == b.index));
  assert((cmp < 0) == (reverse > 0));
  assert((cmp > 0) == (reverse < 0));
  if (a.order < b.order) assert(cmp < 0);
  if (a.order == b.order && a.index < b.index) assert(cmp < 0);
}
