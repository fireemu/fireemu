#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/services/femu_services.c"

uint8_t nondet_byte(void);
int64_t nondet_int64(void);
size_t nondet_size(void);

/* `fixture_fields`: femu_services.c now includes the protobuf schema table named `fields`. Model lookup in a three-key fixture without passing a member array through
 * a union. CBMC 6.11 can lose that pointer when lowering the JSON union. */
static femu_json_val_t fixture_fields, kind, value, text, array;
static bool has_type, has_value, has_string, has_array;

const femu_json_val_t *femu_json_object_get(const femu_json_val_t *obj, femu_slice_t key) {
  if (obj == &fixture_fields) {
    if (has_type && femu_slice_eq(key, femu_slice_from_cstr("__type__"))) return &kind;
    if (has_value && femu_slice_eq(key, femu_slice_from_cstr("value"))) return &value;
  }
  if (obj == &kind && has_string && femu_slice_eq(key, femu_slice_from_cstr("stringValue"))) return &text;
  if (obj == &value && has_array && femu_slice_eq(key, femu_slice_from_cstr("arrayValue"))) return &array;
  return NULL;
}

void proof_fs_scalar_payload(void) {
  size_t count = nondet_size();
  bool present = nondet_byte() != 0U;
  assert(femu_fs_json_container_keys(count, present) == (count == (size_t)present));

  uint8_t bytes[11];
  size_t length = nondet_byte();
  __CPROVER_assume(length <= sizeof(bytes));
  bool canonical = length == 10U;
  bool sentinel = length == 10U;
  for (size_t i = 0U; i < sizeof(bytes); i++) {
    bytes[i] = nondet_byte();
    if (i < 10U && bytes[i] != (uint8_t)"NULL_VALUE"[i]) canonical = false;
    if (i < 10U && bytes[i] != (uint8_t)"__vector__"[i]) sentinel = false;
  }

  femu_json_val_t payload = {.kind = FEMU_JSON_NULL};
  assert(fs_json_null_payload(&payload));
  payload.kind = FEMU_JSON_DOUBLE;
  assert(!fs_json_null_payload(&payload));
  payload.kind = FEMU_JSON_INT64;
  payload.u.int64_val = nondet_int64();
  assert(fs_json_null_payload(&payload) == (payload.u.int64_val == 0));
  text.kind = FEMU_JSON_STRING;
  text.u.str_val = femu_slice_from_bytes(bytes, length);
  assert(fs_json_null_payload(&text) == canonical);

  size_t tag_count = nondet_byte(), data_count = nondet_byte(), field_count = nondet_byte();
  __CPROVER_assume(tag_count <= 2U && data_count <= 2U && field_count <= 3U);
  fixture_fields.kind = kind.kind = value.kind = array.kind = FEMU_JSON_OBJECT;
  fixture_fields.u.object_val.count = field_count;
  kind.u.object_val.count = tag_count;
  value.u.object_val.count = data_count;
  has_type = nondet_byte() != 0U;
  has_value = nondet_byte() != 0U;
  has_string = nondet_byte() != 0U;
  has_array = nondet_byte() != 0U;
  __CPROVER_assume((size_t)has_type + (size_t)has_value <= field_count);
  __CPROVER_assume((size_t)has_string <= tag_count && (size_t)has_array <= data_count);
  bool exact = field_count == 2U && tag_count == 1U && data_count == 1U &&
               has_type && has_value && has_string && has_array && sentinel;
  assert(fs_vector_array_payload(&fixture_fields) == (exact ? &array : NULL));
}
