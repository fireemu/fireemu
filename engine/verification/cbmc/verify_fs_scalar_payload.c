#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/services/femu_services.c"

uint8_t nondet_byte(void);
int64_t nondet_int64(void);
size_t nondet_size(void);

/* `fixture_fields`: femu_services.c now includes the protobuf schema table named `fields`. The lookup in the two-key
 * fixture is modelled; the members of the two inner values are real arrays, read by the code under proof. */
static femu_json_val_t fixture_fields, kind, value, text, array, null_value;
static bool has_type, has_value;

const femu_json_val_t *femu_json_object_get(const femu_json_val_t *obj, femu_slice_t key) {
  if (obj == &fixture_fields) {
    if (has_type && femu_slice_eq(key, femu_slice_from_cstr("__type__"))) return &kind;
    if (has_value && femu_slice_eq(key, femu_slice_from_cstr("value"))) return &value;
  }
  return NULL;
}

/* Fills up to two members and says whether exactly one is set and it is `wanted`, in either spelling. */
static bool fill(femu_json_val_t *object, femu_json_member_t members[2], size_t count, const char *json, const char *proto,
                 const femu_json_val_t *payload) {
  size_t set = 0U;
  bool wanted = false;
  for (size_t i = 0U; i < 2U; i++) {
    uint8_t name = nondet_byte();
    __CPROVER_assume(name < 7U);
    bool null = nondet_byte() != 0U;
    static const char *const others[] = {"nullValue", "null_value", "bogus", "integerValue", "integer_value"};
    members[i].key = femu_slice_from_cstr(name == 0U ? json : name == 1U ? proto : others[name - 2U]);
    members[i].value = null ? &null_value : payload;
    /* A null leaves a member of Value out; `nullValue` itself and a wrong name stay. */
    if (i < count && (!null || (name >= 2U && name < 5U))) {
      set++;
      wanted = name < 2U;
    }
  }
  object->kind = FEMU_JSON_OBJECT;
  object->u.object_val.members = members;
  object->u.object_val.count = count;
  return set == 1U && wanted;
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
  assert(fs_json_null_payload(payload.kind, 0, false));
  payload.kind = FEMU_JSON_DOUBLE;
  assert(!fs_json_null_payload(payload.kind, 0, false));
  payload.kind = FEMU_JSON_INT64;
  payload.u.int64_val = nondet_int64();
  assert(fs_json_null_payload(payload.kind, payload.u.int64_val, false) == (payload.u.int64_val == 0));
  text.kind = FEMU_JSON_STRING;
  text.u.str_val = femu_slice_from_bytes(bytes, length);
  assert(fs_json_null_payload(text.kind, 0, femu_slice_eq(text.u.str_val, femu_slice_from_cstr("NULL_VALUE"))) == canonical);

  size_t tag_count = nondet_byte(), data_count = nondet_byte(), field_count = nondet_byte();
  __CPROVER_assume(tag_count <= 2U && data_count <= 2U && field_count <= 3U);
  static femu_json_member_t tags[2], data[2];
  null_value.kind = FEMU_JSON_NULL;
  fixture_fields.kind = array.kind = FEMU_JSON_OBJECT;
  fixture_fields.u.object_val.count = field_count;
  has_type = nondet_byte() != 0U;
  has_value = nondet_byte() != 0U;
  __CPROVER_assume((size_t)has_type + (size_t)has_value <= field_count);
  bool tagged = fill(&kind, tags, tag_count, "stringValue", "string_value", &text);
  bool holds = fill(&value, data, data_count, "arrayValue", "array_value", &array);
  bool exact = field_count == 2U && has_type && has_value && tagged && holds && sentinel;
  assert(fs_vector_array_payload(&fixture_fields) == (exact ? &array : NULL));
}
