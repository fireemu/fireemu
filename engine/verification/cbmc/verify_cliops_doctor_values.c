#include "../../tools/femu_cli_doctor_values.h"
#include "../../tools/femu_cli_ops_json.h"
#include "../../native/json/femu_json.c"
#include <assert.h>

bool nondet_bool(void);
uint8_t nondet_byte(void);
int64_t nondet_signed(void);
uint64_t nondet_unsigned(void);
size_t nondet_size(void);

/* A missing field is represented by NULL, independently of the kind of the JSON value. */
void proof_cliops_doctor_values(void) {
  bool missing = nondet_bool(), flag = nondet_bool();
  uint8_t tag = nondet_byte();
  int64_t signed_count = nondet_signed();
  uint64_t unsigned_count = nondet_unsigned();
  size_t length = nondet_size();
  femu_json_val_t json = {0};
  json.kind = (femu_json_kind_t)(tag % 8U);
  if (json.kind == FEMU_JSON_ARRAY) json.u.array_val.count = length;
  if (json.kind == FEMU_JSON_BOOL) json.u.bool_val = flag;
  if (json.kind == FEMU_JSON_INT64) json.u.int64_val = signed_count;
  if (json.kind == FEMU_JSON_UINT64) json.u.uint64_val = unsigned_count;

  const femu_json_val_t *entry = missing ? NULL : &json;
  assert(count(entry) == (!missing && json.kind == FEMU_JSON_ARRAY ? length : 0U));
  assert(yes(entry) == (!missing && json.kind == FEMU_JSON_BOOL && flag));
  assert(positive(entry) == (!missing && ((json.kind == FEMU_JSON_INT64 && signed_count > 0) ||
                                         (json.kind == FEMU_JSON_UINT64 && unsigned_count > 0U))));

  const femu_json_val_t first = {.kind = FEMU_JSON_NULL}, second = {.kind = FEMU_JSON_BOOL};
  const femu_json_member_t members[2] = {
    {femu_slice_from_cstr("a"), &first}, {femu_slice_from_cstr("z"), &second}
  };
  size_t used = nondet_byte() % 3U;
  if (json.kind == FEMU_JSON_OBJECT) {
    json.u.object_val.members = members;
    json.u.object_val.count = used;
  }
  char key[2] = {(char)nondet_byte(), 0};
  const femu_json_val_t *expected = NULL;
  if (!missing && json.kind == FEMU_JSON_OBJECT) {
    if (key[0] == 'a' && used >= 1U) expected = &first;
    if (key[0] == 'z' && used >= 2U) expected = &second;
  }
  assert(field(entry, key) == expected);
}
