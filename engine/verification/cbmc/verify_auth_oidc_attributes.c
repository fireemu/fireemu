#include <assert.h>

#include "../../native/services/femu_auth_oidc.c"

bool nondet_bool(void);

static femu_arena_t arena;
static bool allocation_called;

/* The projection's arena boundary: exact storage or allocation failure. The arena has its own harness. */
void *femu_arena_calloc(femu_arena_t *requested, size_t count, size_t elem_size) {
  assert(requested == &arena);
  assert(!allocation_called);
  assert(count == 2U && elem_size == sizeof(femu_json_member_t));
  allocation_called = true;
  return calloc(2U, sizeof(femu_json_member_t));
}

/* One independently selected standard or custom claim at each of two sorted positions. */
void proof_auth_oidc_sign_in_attributes(void) {
  const bool first_custom = nondet_bool();
  const bool second_custom = nondet_bool();
  femu_json_val_t first_value = {.kind = FEMU_JSON_BOOL, .u.bool_val = true};
  femu_json_val_t second_value = {.kind = FEMU_JSON_NULL};
  femu_json_member_t source[] = {
      {femu_slice_from_cstr(first_custom ? "badge" : "aud"), &first_value},
      {femu_slice_from_cstr(second_custom ? "group" : "email"), &second_value},
  };
  auth_oidc_verified_t verified = {
      .claims = {.kind = FEMU_JSON_OBJECT, .u.object_val = {.count = 2U, .members = source}},
  };
  femu_json_val_t out;
  bool ok = auth_oidc_sign_in_attributes(&verified, &arena, &out);
  assert(out.kind == FEMU_JSON_OBJECT);
  assert(allocation_called == (first_custom || second_custom));
  if (!ok) {
    assert(first_custom || second_custom);
    assert(out.u.object_val.count == 0U);
    assert(out.u.object_val.members == NULL);
  } else {
    assert(out.u.object_val.count == (size_t)first_custom + (size_t)second_custom);
    if (first_custom) {
      assert(out.u.object_val.members[0].key.ptr == source[0].key.ptr);
      assert(out.u.object_val.members[0].key.len == source[0].key.len);
      assert(out.u.object_val.members[0].value == &first_value);
    }
    if (second_custom) {
      assert(out.u.object_val.members[first_custom ? 1U : 0U].key.ptr == source[1].key.ptr);
      assert(out.u.object_val.members[first_custom ? 1U : 0U].key.len == source[1].key.len);
      assert(out.u.object_val.members[first_custom ? 1U : 0U].value == &second_value);
    }
    if (!first_custom && !second_custom) {
      assert(out.u.object_val.members == NULL);
    }
  }
  free((void *)out.u.object_val.members);
}
