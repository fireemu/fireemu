#include <assert.h>
#include "femu_arena.c"
#include "femu_remote_config.c"

uint64_t nondet_version(void);
uint32_t nondet_owners(void);

/* Check the actual pointer ring at its production size. A null allocation models an empty slot, and the displaced version has an empty arena. */
void proof_misc_history_views(void) {
  femu_rc_store_t store = {0};
  femu_rc_version_t next;
  uint64_t number = nondet_version(), head = nondet_version();
  uint32_t refs = nondet_owners();
  size_t slot = (number == 0U ? UINT64_MAX : number - 1U) % FEMU_RC_LIMIT;
  femu_rc_version_t *old = malloc(sizeof(*old));
  if (old != NULL) {
    old->arena = (femu_arena_t){0};
    old->extra_owners = refs;
  }
  store.head = head;
  store.versions[slot] = old;
  uint64_t first = head < FEMU_RC_LIMIT ? 1U : head - (FEMU_RC_LIMIT - 1U);
  assert(femu_rc_find(&store, number) == (first <= number && number <= head ? old : NULL));

  next.number = number;
  femu_rc_append(&store, &next);
  assert(store.head == number && store.versions[slot] == &next);
  assert(femu_rc_find(&store, number) == (number == 0U ? NULL : &next));
  if (refs != 0U && old != NULL) {
    assert(old->extra_owners == refs - 1U);
    free(old);
  }
}
