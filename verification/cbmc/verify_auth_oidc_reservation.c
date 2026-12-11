#include <assert.h>

#include "../../native/services/femu_auth_oidc.c"

extern bool nondet_bool(void);

void proof_auth_oidc_release_exact_reservation(void) {
  /* A cache with one allocated entry slot and no pending continuations. */
  oidc_used_entry_t entry;
  femu_oidc_used_t cache = {.entries = &entry, .cap = 1U};
  femu_oidc_used_t *used = &cache;
  const uint8_t ns[32] = {1U}, credential[32] = {2U};
  uint64_t original = 0U, newer = 0U;
  assert(femu_oidc_used_reserve(&used, ns, credential, true, 10, 1, &original) == FEMU_OIDC_USED_RESERVED);
  assert(original != 0U && femu_oidc_used_contains(used, ns, credential, 1));
  if (nondet_bool()) {
    femu_oidc_used_forget_namespace(used, ns);
  } else {
    assert(!femu_oidc_used_contains(used, ns, credential, 10));
  }
  assert(femu_oidc_used_reserve(&used, ns, credential, true, 20, 10, &newer) == FEMU_OIDC_USED_RESERVED);
  assert(newer != 0U && newer != original);
  femu_oidc_used_release(used, original);
  assert(femu_oidc_used_contains(used, ns, credential, 10));
  femu_oidc_used_release(used, newer);
  assert(!femu_oidc_used_contains(used, ns, credential, 10));
}
