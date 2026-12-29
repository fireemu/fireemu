#ifndef FEMU_SERVICES_INTERNAL_H
#define FEMU_SERVICES_INTERNAL_H

#include "femu_services.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "FemuStorageAuthSpec.h"
#include "femu_crypto.h"
#include "femu_storage_pal.h"
#include "femu_tx_pal.h"
#include "femu_svc_buffer.h"
#include "femu_svc_query.h"
#include "femu_svc_form_codec.h"
#include "femu_svc_ascii.h"
#include "femu_svc_decimal.h"
#include "femu_tail_sbuf_qparam.h"

bool femu_grpc_invalid_string(femu_slice_t path, femu_slice_t pb, bool assertion, femu_arena_t *arena,
                              uint32_t *status, const char **message);

/* --- Shared Scratch Buffer (`femu_sbuf_t`) --- */

typedef struct {
  femu_arena_t *arena;
  uint8_t *buf;
  size_t len;
  size_t cap;
  bool oom;
  bool own_heap;
} femu_sbuf_t;

static inline void femu_sbuf_init_mode(femu_sbuf_t *b, femu_arena_t *arena, size_t init_cap, bool own_heap) {
  memset(b, 0, sizeof(*b));
  b->arena = arena;
  b->own_heap = own_heap;
  uint32_t plan = femu_tail_sbuf_init_cap(init_cap, PTRDIFF_MAX);
  if (plan == 2U) {
    b->oom = true;
  } else if (plan == 1U) {
    b->buf = arena && !own_heap ? femu_arena_alloc_aligned(arena, init_cap, 1U) : malloc(init_cap);
    if (b->buf == NULL) b->oom = true;
    else b->cap = init_cap;
  }
}

static inline void femu_sbuf_init(femu_sbuf_t *b, femu_arena_t *arena, size_t init_cap) {
  femu_sbuf_init_mode(b, arena, init_cap, false);
}

static inline void femu_sbuf_init_heap(femu_sbuf_t *b, femu_arena_t *arena, size_t init_cap) {
  femu_sbuf_init_mode(b, arena, init_cap, true);
}

static inline void femu_sbuf_free(femu_sbuf_t *b) {
  if (!b->arena || b->own_heap) free(b->buf);
  b->buf = NULL;
  b->len = 0U;
  b->cap = 0U;
}

static inline bool femu_sbuf_put(femu_sbuf_t *b, const void *src, size_t n) {
  uint32_t action = femu_svc_append_action(b->oom, b->len, b->cap, n, PTRDIFF_MAX);
  if (action == 0U) {
    b->oom = true;
    return false;
  }
  if (action == 1U) return true;
  if (action == 3U) {
    size_t ncap = (size_t)femu_svc_grow(b->cap, b->len + n, PTRDIFF_MAX);
    uint8_t *nb = b->arena && !b->own_heap ? femu_arena_realloc(b->arena, b->buf, b->cap, ncap, 1U)
                                            : realloc(b->buf, ncap);
    if (nb == NULL) {
      b->oom = true;
      return false;
    }
    b->buf = nb;
    b->cap = ncap;
  }
  memcpy(b->buf + b->len, src, n);
  b->len += n;
  return true;
}

static inline bool femu_sbuf_puts(femu_sbuf_t *b, const char *s) {
  return femu_sbuf_put(b, s, strlen(s));
}

static inline bool femu_sbuf_put_byte(femu_sbuf_t *b, uint8_t c) {
  return femu_sbuf_put(b, &c, 1U);
}

static inline bool femu_sbuf_put_json_str(femu_sbuf_t *b, femu_slice_t s) {
  femu_json_val_t jv;
  memset(&jv, 0, sizeof(jv));
  jv.kind = FEMU_JSON_STRING;
  jv.u.str_val = s;
  femu_slice_t encoded = femu_slice_from_bytes(NULL, 0U);
  femu_json_err_t err = femu_json_write(&jv, b->arena, &encoded);
  bool put_ok = err == FEMU_JSON_OK && femu_sbuf_put(b, encoded.ptr, encoded.len);
  uint32_t res = femu_tail_sbuf_put_json_result((uint32_t)err, (uint32_t)FEMU_JSON_OK, put_ok);
  if (res == 0U) b->oom = true;
  return res == 2U;
}

static inline bool femu_sbuf_finish_arena(femu_sbuf_t *b, femu_slice_t *out) {
  size_t bytes = (size_t)femu_svc_finish_size(b->oom, b->len, SIZE_MAX);
  if (!b->arena || !bytes) {
    femu_sbuf_free(b);
    return false;
  }
  uint8_t *dst = b->buf;
  if (b->own_heap) {
    dst = femu_arena_alloc_aligned(b->arena, bytes, 1U);
    if (dst && b->len) memcpy(dst, b->buf, b->len);
  } else if (bytes > b->cap) {
    dst = femu_arena_realloc(b->arena, b->buf, b->cap, bytes, 1U);
  }
  if (dst == NULL) {
    femu_sbuf_free(b);
    return false;
  }
  dst[b->len] = '\0';
  *out = femu_slice_from_bytes(dst, b->len);
  femu_sbuf_free(b);
  return true;
}

/* `(default)` or a declared database: it exists without a request having created it. */
bool fs_database_exists_unprompted(const femu_services_t *svc, femu_slice_t db);

static inline femu_slice_t femu_svc_arena_dup(femu_arena_t *arena, femu_slice_t s) {
  size_t bytes = femu_tail_sbuf_arena_dup_bytes(s.len, SIZE_MAX);
  uint8_t *p = bytes ? (uint8_t *)femu_arena_alloc(arena, bytes) : NULL;
  if (p == NULL) return femu_slice_from_bytes(NULL, 0U);
  if (s.len > 0U) memcpy(p, s.ptr, s.len);
  return femu_slice_from_bytes(p, s.len);
}

/* --- Percent Encoding / Query Parameter Helpers --- */

typedef struct {
  femu_slice_t keys[32];
  femu_slice_t vals[32];
  size_t count;
} femu_qparams_t;

static inline bool femu_svc_percent_decode_bytes(femu_slice_t in,
                                              bool plus_as_space,
                                              femu_arena_t *arena,
                                              femu_slice_t *out) {
  uint8_t *dst = (uint8_t *)femu_arena_alloc(arena, in.len == 0U ? 1U : in.len);
  if (dst == NULL) return false;
  size_t o;
  if (!femu_svc_decode_form(in.ptr, in.len, plus_as_space, dst, &o)) return false;
  *out = femu_slice_from_bytes(dst, o);
  return true;
}

static inline bool femu_svc_percent_decode_ex(femu_slice_t in,
                                              bool plus_as_space,
                                              femu_arena_t *arena,
                                              femu_slice_t *out) {
  femu_slice_t decoded;
  if (!femu_svc_percent_decode_bytes(in, plus_as_space, arena, &decoded) ||
      (decoded.len > 0U && !femu_utf8_validate(decoded.ptr, decoded.len))) return false;
  *out = decoded;
  return true;
}

static inline bool femu_svc_percent_encode(femu_slice_t in, femu_arena_t *arena, femu_slice_t *out) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, (size_t)femu_svc_escape_capacity(in.len, SIZE_MAX));
  for (size_t i = 0U; i < in.len; i++) {
    uint8_t bytes[3];
    size_t width = femu_svc_encode_form_byte(bytes, in.ptr[i]);
    if (femu_tail_percent_encode_step(i, in.len, width)) (void)femu_sbuf_put(&b, bytes, width);
  }
  return femu_sbuf_finish_arena(&b, out);
}

/* Take a nonempty form query pair, leaving any following bytes for the next call. */
static inline bool femu_svc_take_qparam(femu_slice_t *raw, femu_slice_t *pair) {
  size_t start = femu_svc_form_start(raw->ptr, raw->len);
  if (start == raw->len) {
    raw->len = 0U;
    return false;
  }
  size_t end = femu_svc_find(raw->ptr, start, raw->len, '&');
  *pair = femu_slice_from_bytes(raw->ptr + start, end - start);
  raw->ptr += end;
  raw->len -= end;
  return true;
}

static inline size_t femu_svc_count_qparams(femu_slice_t raw) {
  return femu_svc_form_count(raw.ptr, raw.len);
}

static inline size_t femu_svc_parse_qparams_into(femu_slice_t qraw, femu_arena_t *arena, femu_slice_t *keys,
                                                  femu_slice_t *vals, size_t capacity) {
  size_t count = 0U;
  femu_slice_t pair;
  for (;;) {
    size_t next_count = count;
    bool took = count < capacity && femu_svc_take_qparam(&qraw, &pair);
    if (!femu_tail_qparam_loop_action(count, capacity, took, &next_count)) break;
    size_t eq;
    size_t value = femu_svc_form_value(pair.ptr, pair.len, &eq);
    size_t vlen = 0U;
    femu_slice_t rk = femu_slice_from_bytes(pair.ptr, eq);
    femu_slice_t rv = femu_tail_qparam_value_slice(eq, value, pair.len, &vlen)
                          ? femu_slice_from_bytes(pair.ptr + value, vlen)
                          : femu_slice_from_bytes((const uint8_t *)"", 0U);
    femu_slice_t dk = rk, dv = rv;
    (void)femu_svc_percent_decode_ex(rk, true, arena, &dk);
    (void)femu_svc_percent_decode_ex(rv, true, arena, &dv);
    keys[count] = dk;
    vals[count] = dv;
    count = next_count;
  }
  return count;
}

static inline void femu_svc_parse_qparams(femu_slice_t qraw, femu_arena_t *arena, femu_qparams_t *out) {
  memset(out, 0, sizeof(*out));
  out->count = femu_svc_parse_qparams_into(qraw, arena, out->keys, out->vals, sizeof(out->keys) / sizeof(out->keys[0]));
}

static inline bool femu_svc_first_qparam(const femu_slice_t *keys, const femu_slice_t *vals, size_t count,
                                          const char *name, femu_slice_t *out) {
  for (size_t i = 0U;; i++) {
    bool matched = i < count && femu_slice_eq(keys[i], femu_slice_from_cstr(name));
    uint32_t step = femu_tail_qparam_lookup_step(i, count, matched);
    if (step == 0U) return false;
    if (step == 1U) {
      *out = vals[i];
      return true;
    }
  }
}

static inline bool femu_svc_get_qparam(const femu_qparams_t *qp, const char *name, femu_slice_t *out) {
  return femu_svc_first_qparam(qp->keys, qp->vals, qp->count, name, out);
}

static inline bool femu_svc_parse_u64_strict(femu_slice_t s, uint64_t *out) {
  uint64_t value;
  if (!femu_svc_decimal_bounded(s.ptr, 0U, s.len, UINT64_MAX, &value)) return false;
  *out = value;
  return true;
}

/* --- Cross-Module Bridges (`femu_services.c` <-> `femu_storage.c` / `femu_auth.c`) --- */

bool femu_services_mint_uuid_v4(femu_arena_t *arena, femu_slice_t *out_tok);
femu_timestamp_t femu_services_i128_to_ts(femu_i128_t now);

bool femu_services_reply_json_err(femu_arena_t *arena,
                                  uint16_t code,
                                  const char *reason,
                                  const char *status_str,
                                  const char *msg,
                                  uint16_t *out_status,
                                  const char **out_reason,
                                  const char **out_ct,
                                  femu_slice_t *out_body);

bool femu_services_reply_svc_err(femu_svc_err_t err,
                                 femu_arena_t *arena,
                                 uint16_t *out_status,
                                 const char **out_reason,
                                 const char **out_ct,
                                 femu_slice_t *out_body);

/* `owner_project` owns the bucket (`femu_services_bucket_project`). `firestore.get()` and `firestore.exists()` read its
 * documents, never another project's. */
bool femu_services_eval_storage_rules(femu_services_t *svc,
                                      const femu_cel_ruleset_t *st_rules,
                                      femu_slice_t owner_project,
                                      femu_cel_method_t method,
                                      const femu_slice_t *path_segs,
                                      size_t path_seg_count,
                                      bool abstract_path,
                                      const femu_cel_auth_t *auth,
                                      femu_i128_t now,
                                      bool has_existing_res,
                                      const femu_cel_val_t *existing_res,
                                      bool include_req_res,
                                      bool has_req_res,
                                      const femu_cel_val_t *req_res,
                                      femu_arena_t *arena,
                                      bool *out_allowed);

void femu_storage_clear_uploads(femu_services_t *svc);
/* Drops the uploads, of either dialect and finished ones too, to the buckets `owns` accepts. */
void femu_storage_clear_uploads_of(femu_services_t *svc, bool (*owns)(void *, femu_slice_t bucket), void *ctx);

bool femu_storage_dispatch_http1(femu_services_t *svc,
                                 const femu_http1_req_t *req,
                                 const femu_qparams_t *qp,
                                 femu_slice_t default_project_id,
                                 const femu_cel_auth_t *auth,
                                 bool admin_bypass,
                                 femu_slice_t raw_auth_hdr,
                                 femu_i128_t now,
                                 femu_arena_t *arena,
                                 uint16_t *out_status,
                                 const char **out_reason,
                                 const char **out_content_type,
                                 femu_http_header_t *out_extra_hdrs,
                                 size_t *out_extra_hdr_count,
                                 femu_slice_t *out_body);

bool femu_auth_preflight_emulator_api_key(const femu_services_t *svc,
                                          const femu_http1_req_t *req,
                                          const femu_rest_path_t *rp,
                                          const femu_qparams_t *qp,
                                          femu_slice_t default_project_id,
                                          femu_arena_t *arena,
                                          femu_slice_t *out_appcheck_project,
                                          uint16_t *out_status,
                                          const char **out_reason,
                                          const char **out_content_type,
                                          femu_slice_t *out_body);
bool femu_auth_dispatch_http1(femu_services_t *svc,
                              femu_slice_t *location,
                              const femu_http1_req_t *req,
                              const femu_rest_path_t *rp,
                              const femu_qparams_t *qp,
                              femu_slice_t default_project_id,
                              bool admin_bypass,
                              femu_i128_t now,
                              femu_arena_t *arena,
                              uint16_t *out_status,
                              const char **out_reason,
                              const char **out_content_type,
                              femu_slice_t *out_body);

#endif
