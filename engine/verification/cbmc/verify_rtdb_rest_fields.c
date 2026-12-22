/* Check the actual descriptors and their wrappers, including fields that are borrowed or optional. */
#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include <stdint.h>
#include <string.h>

#include "../../native/rtdb/femu_rtdb_request.c"
#include "../../native/rtdb/femu_rtdb_rest.c"
#include "../../native/rtdb/femu_rtdb_number.c"
#include "../../native/rtdb/femu_rtdb_server_value.c"

size_t nondet_size(void);
uint8_t nondet_u8(void);
bool nondet_bool(void);
int64_t nondet_i64(void);

void proof_rtdb_rest_response_fields(void) {
  femu_rtdb_rest_options_t options;
  femu_rtdb_rest_options_init(&options);
  assert(options.core.limits.max_depth == 32U && options.core.limits.max_path_bytes == 768U);
  assert(options.core.limits.max_string_bytes == 10485760U && !options.core.production_shapes);
  assert(options.default_namespace && memcmp(options.default_namespace, "fake-server", 12U) == 0);
  assert(options.rules == FEMU_RTDB_RULES_ALLOW_ALL && !options.credentials_strict && !options.inspect_needs_owner);
  assert(!options.id_tokens && !options.id_tokens_ctx && !options.arena_max_bytes && !options.response_max_bytes);

  femu_rtdb_refusal_t refusal = {404U, true, {(const uint8_t *)"error", 5U}};
  assert(!refuse_oom(&refusal));
  assert(!refusal.status && !refusal.plain && !refusal.message.ptr && !refusal.message.len);

  femu_rtdb_response_t response = {.status = 201U};
  char old_name[] = "old", old_value[] = "first", name[] = "new", value[] = "last";
  size_t n = nondet_size();
  response.header_count = n;
  for (size_t i = 0U; i < FEMU_RTDB_RESPONSE_MAX_HEADERS; ++i) {
    response.headers[i].name = old_name;
    response.headers[i].value = old_value;
  }
  add_header(&response, name, value);
  assert(response.status == 201U);
  assert(response.header_count == (n < FEMU_RTDB_RESPONSE_MAX_HEADERS ? n + 1U : n));
  for (size_t i = 0U; i < FEMU_RTDB_RESPONSE_MAX_HEADERS; ++i) {
    assert(response.headers[i].name == (i == n ? name : old_name));
    assert(response.headers[i].value == (i == n ? value : old_value));
  }
}

void proof_rtdb_rest_required_index(void) {
  femu_rtdb_query_t query = {0};
  uint8_t order = nondet_u8();
  uint8_t len = nondet_u8();
  size_t cap = nondet_size();
  __CPROVER_assume(order <= FEMU_RTDB_ORDER_CHILD && len <= 8U && cap <= 10U);
  query.order = (femu_rtdb_order_t)order;
  query.child.len = len;
  for (size_t i = 0U; i < 8U; ++i) query.child.text[i] = nondet_u8();
  char out[10];
  memset(out, 0xa5, sizeof(out));
  bool ok = femu_rtdb_required_index(&query, out, cap);
  bool by_value = query.order == FEMU_RTDB_ORDER_VALUE;
  size_t bytes = by_value ? 6U : len;
  assert(ok == ((by_value || query.order == FEMU_RTDB_ORDER_CHILD) && cap > bytes));
  for (size_t i = 0U; i < sizeof(out); ++i) {
    if (!ok || i > bytes) assert((uint8_t)out[i] == 0xa5U);
    else if (i == bytes) assert(!out[i]);
    else assert((uint8_t)out[i] == (by_value ? (uint8_t)".value"[i] : query.child.text[i]));
  }
}

void proof_rtdb_rest_server_value(void) {
  uint8_t text[10];
  for (size_t i = 0U; i < sizeof(text); ++i) text[i] = nondet_u8();
  uint8_t kind = nondet_u8(), increment_kind = nondet_u8(), len = nondet_u8();
  __CPROVER_assume(kind <= FEMU_RTDB_JSON_OBJECT && increment_kind <= FEMU_RTDB_JSON_OBJECT && len <= sizeof(text));
  femu_rtdb_sv_spec_t spec = {.kind = (femu_rtdb_json_kind_t)kind, .text = nondet_bool() ? text : NULL, .text_len = len,
                              .members = nondet_size(), .has_increment = nondet_bool(),
                              .increment_kind = (femu_rtdb_json_kind_t)increment_kind, .increment.i = nondet_i64()};
  const femu_rtdb_sv_spec_t *p = nondet_bool() ? &spec : NULL;
  bool timestamp = p && kind == FEMU_RTDB_JSON_STRING && spec.text && len == 9U && !memcmp(text, "timestamp", 9U);
  bool increment = p && kind == FEMU_RTDB_JSON_OBJECT && spec.members == 1U && spec.has_increment &&
                   increment_kind == FEMU_RTDB_JSON_NUMBER;
  femu_rtdb_sv_t result = {.kind = FEMU_RTDB_SV_INCREMENT, .delta = {.is_double = true, .i = 42, .d = 1.5}};
  femu_rtdb_err_t err = femu_rtdb_sv_parse(p, &result);
  assert(femu_rtdb_sv_is_placeholder(p) == (timestamp || increment));
  assert(err == (timestamp || increment ? FEMU_RTDB_OK : FEMU_RTDB_ERR_INVALID_SERVER_VALUE));
  if (timestamp || increment) {
    assert(result.kind == (timestamp ? FEMU_RTDB_SV_TIMESTAMP : FEMU_RTDB_SV_INCREMENT));
    assert(!result.delta.is_double && result.delta.i == (timestamp ? 0 : spec.increment.i) && result.delta.d == 0.0);
  } else {
    assert(result.kind == FEMU_RTDB_SV_INCREMENT);
    assert(result.delta.is_double && result.delta.i == 42 && result.delta.d == 1.5);
  }
}

/* For a sorted table of up to four one-byte names, compare the binary search with a linear scan.
 * Exercise borrowed name and tree pointers at and beyond the current table length. */
void proof_rtdb_rest_namespaces(void) {
  uint8_t names[4], key = nondet_u8();
  rest_namespace_t entries[4];
  rest_namespace_t *slots[4];
  size_t count = nondet_size(), index = nondet_size();
  __CPROVER_assume(count <= 4U);
  for (size_t i = 0U; i < count; ++i) {
    names[i] = nondet_u8();
    if (i != 0U) __CPROVER_assume(names[i - 1U] < names[i]);
    entries[i].name = &names[i];
    entries[i].name_len = 1U;
    slots[i] = &entries[i];
  }
  femu_rtdb_db_t db = {.namespaces = slots, .namespace_count = count, .namespace_cap = 4U};
  femu_slice_t ns = {&key, 1U};
  size_t expected = 0U;
  while (expected < count && names[expected] < key) ++expected;
  bool found = false, present = expected < count && names[expected] == key;
  assert(namespace_slot(&db, ns, &found) == expected);
  assert(found == present);
  assert(femu_rtdb_db_tree(&db, ns) == (present ? &entries[expected].tree : NULL));
  femu_slice_t listed = femu_rtdb_db_namespace_at(&db, index);
  assert(listed.len == (index < count ? 1U : 0U));
  assert(listed.ptr == (index < count ? &names[index] : NULL));
}
