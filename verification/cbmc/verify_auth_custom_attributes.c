#include <assert.h>
#include <stdlib.h>
#include "../../native/services/femu_auth_custom_attributes.h"

uint8_t nondet_byte(void);
bool nondet_bool(void);

/* Abstract both JSON engines at their return-value boundary. */
static femu_json_err_t primary, detail;
static bool object, retried, oom;

femu_json_err_t femu_json_parse_ex(femu_slice_t input, femu_arena_t *arena, femu_json_parse_opts_t opts,
                                    femu_json_val_t *out, size_t *offset) {
  assert(opts.max_depth == 64 && opts.allow_nonfinite_float);
  out->kind = object ? FEMU_JSON_OBJECT : FEMU_JSON_NULL;
  return primary;
}

femu_json_err_t femu_json_parse_preserve_number_kinds_ex(femu_slice_t input, femu_arena_t *arena,
                                                         femu_json_parse_opts_t opts, femu_json_val_t *out) {
  assert(opts.max_depth == 127 && !opts.allow_nonfinite_float);
  retried = true;
  return detail;
}

femu_json_err_t femu_json_write(const femu_json_val_t *value, femu_arena_t *arena, femu_slice_t *out) {
  *out = femu_slice_from_bytes((const uint8_t *)"null", 4U);
  return FEMU_JSON_OK;
}

void *femu_arena_alloc_aligned(femu_arena_t *arena, size_t size, size_t align) {
  void *result = malloc(size);
  oom = result == NULL;
  return result;
}

void proof_auth_custom_attributes(void) {
  uint8_t data[6], len = nondet_byte();
  __CPROVER_assume(len <= sizeof(data));
  for (size_t i = 0; i < sizeof(data); i++) data[i] = nondet_byte();
  primary = nondet_byte();
  detail = nondet_byte();
  object = nondet_bool();
  femu_json_val_t claims;
  femu_arena_t arena;
  femu_auth_attributes_diag_t diag = femu_auth_parse_custom_attributes(femu_slice_from_bytes(data, len), &arena, &claims);
  assert((diag.kind == FEMU_ATTRIBUTES_OBJECT) == (primary == FEMU_JSON_OK && object));
  assert(retried == (primary == FEMU_JSON_OK && !object));
  assert((diag.kind == FEMU_ATTRIBUTES_NONOBJECT) == (retried && detail == FEMU_JSON_OK));
  assert((diag.kind == FEMU_ATTRIBUTES_OOM) == (primary == FEMU_JSON_ERR_OOM || (retried && detail == FEMU_JSON_ERR_OOM)));
  if (diag.kind == FEMU_ATTRIBUTES_COLON) {
    assert(diag.key.len >= 1 && diag.key.len <= 64);
    assert(diag.key.ptr >= data && diag.key.ptr + diag.key.len <= data + len);
    assert(auth_ascii_name_start(diag.key.ptr[0]));
    assert(diag.line >= 1 && diag.line <= len && diag.column >= 2 && diag.column <= len + 1);
  }
  const char *message = femu_auth_render_custom_attributes(diag, &claims, &arena);
  assert((message == NULL) == (oom || diag.kind == FEMU_ATTRIBUTES_OOM || diag.kind == FEMU_ATTRIBUTES_OBJECT));
}

/* Each input byte contributes at most itself and a pair of quotes. */
void proof_auth_quote_keys(void) {
  uint8_t input[6], output[18];
  size_t n = nondet_byte();
  __CPROVER_assume(n <= sizeof input);
  for (size_t i = 0; i < n; ++i) input[i] = nondet_byte();
  size_t written = auth_quote_keys(femu_slice_from_bytes(input, n), output);
  assert(written >= n && written <= 3U * n && (written - n) % 2U == 0U);
}
