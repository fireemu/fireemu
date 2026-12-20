#include <assert.h>
#include "femu_log_json.h"
#include "femu_rc_json.h"

bool nondet_bool(void);
size_t nondet_size(void);
unsigned nondet_kind(void);

/* These views never dereference the borrowed buffers. Their lengths can take every size_t value. */
void proof_misc_json_views(void) {
  femu_json_member_t member;
  femu_json_member_t *members = nondet_bool() ? &member : NULL;
  const uint8_t byte = 0;
  femu_slice_t input = {nondet_bool() ? &byte : NULL, nondet_size()};
  size_t count = nondet_size();
  femu_json_val_t object = femu_log_object(members, count);
  femu_json_val_t string = femu_log_string(input);
  assert(object.kind == FEMU_JSON_OBJECT);
  assert(object.u.object_val.members == members && object.u.object_val.count == count);
  assert(string.kind == FEMU_JSON_STRING);
  assert(string.u.str_val.ptr == input.ptr && string.u.str_val.len == input.len);

  unsigned kind = nondet_kind();
  __CPROVER_assume(kind <= FEMU_JSON_UINT64);
  femu_json_val_t value = {.kind = (femu_json_kind_t)kind};
  if (kind == FEMU_JSON_STRING) value.u.str_val = input;
  if (kind == FEMU_JSON_ARRAY) value.u.array_val.count = count;
  if (kind == FEMU_JSON_OBJECT) value.u.object_val.count = count;
  const femu_json_val_t *v = nondet_bool() ? &value : NULL;
  assert(rc_count(v) == (v && (kind == FEMU_JSON_OBJECT || kind == FEMU_JSON_ARRAY) ? count : 0U));
  femu_slice_t output = rc_text(v);
  if (v && kind == FEMU_JSON_STRING) {
    assert(output.ptr == input.ptr && output.len == input.len);
  } else {
    assert(output.len == 0U && output.ptr != NULL && output.ptr[0] == 0U);
  }
}
