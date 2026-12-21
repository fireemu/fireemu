#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/services/femu_auth_query.h"

size_t nondet_size(void);
uint8_t nondet_byte(void);
bool nondet_bool(void);

static femu_json_kind_t any_kind(void) {
  uint8_t kind = nondet_byte();
  __CPROVER_assume(kind <= FEMU_JSON_UINT64);
  return (femu_json_kind_t)kind;
}

/* No array element should be read, regardless of the number of clauses. */
void proof_auth_admin_query(void) {
  size_t count = nondet_size();
  bool value = nondet_bool();
  uint8_t text[5] = {nondet_byte(), nondet_byte(), nondet_byte(), nondet_byte(), nondet_byte()};
  size_t len = nondet_size();
  __CPROVER_assume(len <= sizeof(text));
  femu_json_val_t expr = {.kind = any_kind()}, info = {.kind = any_kind()}, order = {.kind = any_kind()};
  if (expr.kind == FEMU_JSON_ARRAY) expr.u.array_val.count = count;
  if (info.kind == FEMU_JSON_BOOL) info.u.bool_val = value;
  if (order.kind == FEMU_JSON_STRING) order.u.str_val = femu_slice_from_bytes(text, len);
  bool has_expr = nondet_bool(), has_info = nondet_bool(), has_order = nondet_bool();
  uint32_t result = femu_auth_query_fields(has_expr ? &expr : NULL, has_info ? &info : NULL, has_order ? &order : NULL);
  if (has_expr && expr.kind == FEMU_JSON_ARRAY && count > 0U) {
    assert(result == FEMU_AUTH_QUERY_UNIMPLEMENTED);
  } else if (has_info && info.kind == FEMU_JSON_BOOL && value == false) {
    assert(result == FEMU_AUTH_QUERY_COUNT);
  } else if (has_order && order.kind == FEMU_JSON_STRING && len == 4U &&
             text[0] == 'D' && text[1] == 'E' && text[2] == 'S' && text[3] == 'C') {
    assert(result == FEMU_AUTH_QUERY_DESC);
  } else {
    assert(result == FEMU_AUTH_QUERY_ASC);
  }
}
