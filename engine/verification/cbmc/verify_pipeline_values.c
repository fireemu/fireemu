#include <assert.h>
#include <string.h>
#include "../../native/services/femu_fs_pipeline.c"

/* Error destinations are optional. Arrays have at most four entries and the index is unrestricted. */
void proof_pipeline_values(bool output, bool present, bool array, uint8_t count, size_t index,
                           int64_t n, double d, double u, double v, double w, uint8_t a, uint8_t b, uint8_t c, uint8_t len) {
  const char *detail = NULL;
  const Env env = {.detail = output ? &detail : NULL};
  const char first[] = "invalid", second[] = "unsupported";
  assert(invalid(&env, first) == FEMU_SVC_ERR_INVALID_ARGUMENT);
  assert(detail == (output ? first : NULL));
  assert(unobserved(&env, second) == FEMU_SVC_ERR_UNIMPLEMENTED);
  assert(detail == (output ? second : NULL));

  const Json children[4] = {0};
  size_t items = count % 5U;
  const Json list = {.kind = FEMU_JSON_ARRAY, .u.array_val = {children, items}};
  const Json scalar = {.kind = FEMU_JSON_BOOL, .u.bool_val = true};
  const Json *args = !present ? NULL : array ? &list : &scalar;
  assert(length(args) == (present && array ? items : 0U));
  assert(at(args, index) == (present && array && index < items ? &children[index] : NULL));

  Value whole = integer(n);
  assert(whole.kind == FEMU_VAL_INT64 && whole.u.int64_val == n && numeric(whole));
  assert(number(whole) == (double)n);
  Value truth = boolean(output);
  assert(truth.kind == FEMU_VAL_BOOL && truth.u.bool_val == output && !numeric(truth));
  Value fraction = real(d);
  double result = number(fraction);
  assert(fraction.kind == FEMU_VAL_DOUBLE && numeric(fraction));
  assert(memcmp(&result, &d, sizeof(d)) == 0);

  const double dimensions[] = {d, u, v, w};
  /* A symbolic slot keeps CBMC 6.11 from resolving the union's dims pointer to invalid_object. */
  Value vectors[2];
  vectors[output] = (Value){.kind = FEMU_VAL_VECTOR, .u.vector_val = {dimensions, items}};
  const Value *vector = &vectors[output];
  assert(has_direction(vector) == ((items > 0U && d != 0) || (items > 1U && u != 0) ||
                                    (items > 2U && v != 0) || (items > 3U && w != 0)));

  const uint8_t bytes[] = {a, b, c};
  const femu_slice_t name = {present ? bytes : NULL, present ? len % 4U : 0U};
  Value text = string_value(name);
  assert(text.kind == FEMU_VAL_STRING && !numeric(text));
  assert(text.u.slice_val.ptr == name.ptr && text.u.slice_val.len == name.len);
  assert(is(name, "add") == (name.len == 3U && a == 'a' && b == 'd' && c == 'd'));
  assert(is(name, NULL) == (name.len == 0U));

  const femu_map_entry_t x = {.key = name}, y = {.key = {bytes, 3U}};
  assert(entry_order(&x, &y) == (name.len == 3U ? 0 : -1));
  assert(entry_order(&y, &x) == (name.len == 3U ? 0 : 1));

  const OrderedValue vx = {.key = name}, vy = {.key = {bytes, 3U}};
  assert(value_order(&vx, &vy) == (name.len == 3U ? 0 : -1));
  assert(value_order(&vy, &vx) == (name.len == 3U ? 0 : 1));

  assert(!strcmp(type_name((Value){.kind = FEMU_VAL_NULL}), "null"));
  assert(!strcmp(type_name((Value){.kind = FEMU_VAL_BOOL}), "boolean"));
  assert(!strcmp(type_name((Value){.kind = FEMU_VAL_INT64}), "int64"));
  assert(!strcmp(type_name((Value){.kind = FEMU_VAL_DOUBLE}), "float64"));
  assert(!strcmp(type_name((Value){.kind = FEMU_VAL_TIMESTAMP}), "timestamp"));
  assert(!strcmp(type_name((Value){.kind = FEMU_VAL_STRING}), "string"));
  assert(!strcmp(type_name((Value){.kind = FEMU_VAL_BYTES}), "bytes"));
  assert(!strcmp(type_name((Value){.kind = FEMU_VAL_REFERENCE}), "reference"));
  assert(!strcmp(type_name((Value){.kind = FEMU_VAL_GEOPOINT}), "geo_point"));
  assert(!strcmp(type_name((Value){.kind = FEMU_VAL_ARRAY}), "array"));
  assert(!strcmp(type_name((Value){.kind = FEMU_VAL_VECTOR}), "vector"));
  assert(!strcmp(type_name((Value){.kind = FEMU_VAL_MAP}), "map"));
}
