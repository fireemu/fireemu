#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "../../native/services/femu_auth.c"

/* Codec and allocator contracts are abstract here; their separate harnesses cover byte-level behavior. */
bool nondet_bool(void);
static bool fail_decode, fail_parse, fail_alloc;

const femu_json_val_t *femu_json_object_get(const femu_json_val_t *obj, femu_slice_t key) {
  for (size_t i = 0U; i < obj->u.object_val.count; i++) {
    const femu_json_member_t *member = &obj->u.object_val.members[i];
    if (femu_slice_eq(member->key, key)) return member->value;
  }
  return NULL;
}
bool femu_ct_slice_eq(femu_slice_t a, femu_slice_t b) { return femu_slice_eq(a, b); }
femu_crypto_err_t femu_base64url_decode_ex(femu_slice_t b64, bool canonical, femu_arena_t *arena, femu_slice_t *out) {
  (void)canonical; (void)arena;
  if (fail_decode) return FEMU_CRYPTO_ERR_INVALID_BASE64;
  *out = b64;
  return FEMU_CRYPTO_OK;
}
femu_json_err_t femu_json_parse_ex(femu_slice_t input, femu_arena_t *arena, femu_json_parse_opts_t opts,
                                   femu_json_val_t *out, size_t *offset) {
  (void)arena; (void)opts; (void)offset;
  if (fail_parse) return FEMU_JSON_ERR_SYNTAX;
  out->kind = FEMU_JSON_OBJECT;
  out->u.object_val.count = input.len;
  out->u.object_val.members = NULL;
  return FEMU_JSON_OK;
}
void *femu_arena_alloc_aligned(femu_arena_t *arena, size_t size, size_t align) {
  (void)arena; (void)align;
  if (fail_alloc) return NULL;
  return malloc(size);
}

/* Two pending keys carry distinct abstract encoded values; only the named entry can be restored. */
void proof_oidc_mfa_pending_restore(void) {
  femu_arena_t arena = {0};
  femu_json_val_t keys[2] = {
      {.kind = FEMU_JSON_STRING, .u.str_val = femu_slice_from_cstr("a")},
      {.kind = FEMU_JSON_STRING, .u.str_val = femu_slice_from_cstr("b")},
  };
  femu_json_val_t encoded[2] = {
      {.kind = FEMU_JSON_STRING, .u.str_val = femu_slice_from_cstr("x")},
      {.kind = FEMU_JSON_STRING, .u.str_val = femu_slice_from_cstr("yz")},
  };
  femu_json_member_t m0[] = {{femu_slice_from_cstr("key"), &keys[0]}, {femu_slice_from_cstr("attributes64"), &encoded[0]}};
  femu_json_member_t m1[] = {{femu_slice_from_cstr("key"), &keys[1]}, {femu_slice_from_cstr("attributes64"), &encoded[1]}};
  femu_json_val_t entries[] = {
      {.kind = FEMU_JSON_OBJECT, .u.object_val = {m0, 2U}},
      {.kind = FEMU_JSON_OBJECT, .u.object_val = {m1, 2U}},
  };
  femu_json_val_t pending = {.kind = FEMU_JSON_ARRAY, .u.array_val = {entries, 2U}};
  auth_user_rec_t user = {.mfa_pending = &pending};
  bool second = nondet_bool();
  fail_decode = nondet_bool(); fail_parse = nondet_bool(); fail_alloc = nondet_bool();
  const femu_json_val_t *out = NULL;
  bool ok = auth_pending_attributes(&user, femu_slice_from_cstr(second ? "b" : "a"), &arena, &out);
  if (fail_decode || fail_parse || fail_alloc) assert(!ok);
  else if (ok) {
    assert(out != NULL && out->kind == FEMU_JSON_OBJECT);
    assert(out->u.object_val.count == (second ? 2U : 1U));
    free((void *)out);
  }
}

static bool fail_write, fail_encode, encoded_written;
femu_timestamp_t femu_services_i128_to_ts(femu_i128_t now) {
  (void)now;
  return (femu_timestamp_t){0};
}
femu_json_err_t femu_json_write(const femu_json_val_t *val, femu_arena_t *arena, femu_slice_t *out) {
  (void)arena;
  if (val->kind == FEMU_JSON_OBJECT) {
    if (fail_write) return FEMU_JSON_ERR_OOM;
    *out = femu_slice_from_cstr("{}");
  } else {
    if (val->kind == FEMU_JSON_STRING && femu_slice_eq(val->u.str_val, femu_slice_from_cstr("e30"))) encoded_written = true;
    *out = femu_slice_from_cstr("\"s\"");
  }
  return FEMU_JSON_OK;
}
femu_crypto_err_t femu_base64url_encode(femu_slice_t raw, femu_arena_t *arena, femu_slice_t *out) {
  (void)raw; (void)arena;
  if (fail_encode) return FEMU_CRYPTO_ERR_OOM;
  *out = femu_slice_from_cstr("e30");
  return FEMU_CRYPTO_OK;
}

/* The real rebuild function stages encoded attributes and does not replace the stored slice on codec failure. */
void proof_oidc_mfa_pending_encode(void) {
  femu_arena_t arena = {0};
  auth_user_rec_t user = {0};
  femu_json_val_t attributes = {.kind = FEMU_JSON_OBJECT};
  femu_slice_t sentinel = femu_slice_from_cstr("unchanged");
  user.mfa_pending_json = sentinel;
  fail_write = nondet_bool(); fail_encode = nondet_bool(); fail_alloc = nondet_bool();
  encoded_written = false;
  bool ok = auth_pending_rebuild_ex(&user, false, femu_slice_from_cstr(""), femu_slice_from_cstr("key"),
                                    femu_slice_from_cstr("oidc.test"), &attributes, femu_slice_from_cstr(""), (femu_i128_t){0}, &arena);
  if (fail_write || fail_encode) assert(!ok);
  if (ok) {
    assert(encoded_written);
    assert(user.mfa_pending_json.ptr != sentinel.ptr && user.mfa_pending_json.len > 0U);
    free((void *)user.mfa_pending_json.ptr);
  } else {
    assert(user.mfa_pending_json.ptr == sentinel.ptr && user.mfa_pending_json.len == sentinel.len);
  }
}
