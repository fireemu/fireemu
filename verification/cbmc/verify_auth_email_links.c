#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/services/femu_auth.c"

/* Give each address its own exact allocation. A failed request must never yield a partial spelling. */
static bool failed;
void *femu_arena_alloc_aligned(femu_arena_t *arena, size_t size, size_t align) {
  (void)arena;
  assert(align == 8U);
  void *allocation = malloc(size);
  failed = allocation == NULL;
  return allocation;
}

static void check_pair(const char *sent, const char *entered, const char *canonical, bool same) {
  femu_slice_t issued = auth_email_key(NULL, femu_slice_from_cstr(sent));
  if (failed) {
    assert(issued.ptr == NULL && issued.len == 0U);
    return;
  }
  femu_slice_t stored = auth_stored_email(issued);
  assert(femu_slice_eq(stored, femu_slice_from_cstr(canonical)));
  femu_slice_t key = auth_email_key(NULL, femu_slice_from_cstr(entered));
  if (failed) {
    assert(key.ptr == NULL && key.len == 0U);
  } else {
    femu_slice_t candidate = auth_stored_email(key);
    assert(femu_slice_eq(stored, candidate) == same);
    assert(femu_slice_eq(issued, key) == same);
    free((void *)key.ptr);
  }
  free((void *)issued.ptr);
}

bool nondet_bool(void);
void proof_auth_email_links(void) {
  if (nondet_bool()) check_pair("İ@X", "i\xCC\x87@x", "i\xCC\x87@x", true);
  else if (nondet_bool()) check_pair("i\xCC\x87@x", "İ@X", "i\xCC\x87@x", true);
  else if (nondet_bool()) check_pair("İ@X", "i@x", "i\xCC\x87@x", false);
  else if (nondet_bool()) check_pair("K@X", "k@x", "k@x", true);
  else if (nondet_bool()) check_pair("AΣ@X", "aσ@x", "aς@x", false);
  else check_pair("ẞ@X", "ss@x", "ß@x", false);
}
