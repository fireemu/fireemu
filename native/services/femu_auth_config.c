#include "femu_auth_domain.h"
#include "femu_google_json.h"
#include "femu_auth_quota.h"
#include "femu_auth_tenant_seed.h"
#include "femu_auth_internal.h"
#include "femu_auth_artifact_settings.h"
#include "femu_auth_settings_pal.h"

#include <math.h>

/* The project's Auth configuration: the administrator's `admin/v2/projects/{p}/config` (GET and PATCH), the
 * emulator's own `/emulator/v1/projects/{p}/config`, and the client reads of it (`v1/projects`,
 * `v2/passwordPolicy`, `v2/recaptchaConfig`, `v1/recaptchaParams`).
 *
 * Reference: `crates/fireemu-adapter-http/src/identity_toolkit/project_config.rs` (the document each profile
 * answers, the stored members, the value checks), `identity_toolkit/config_proto.rs` (the body read as proto3 JSON,
 * production's refusals, the writable mask paths), `identity_toolkit/project_mfa.rs`, and `identity_toolkit.rs`
 * `project_config_management` (7344-7719) with the helpers it calls (5876-7265, 7723-7772), `project_provider_denial`
 * (6435), `client_project_config` (10559) and `password_policy_json` (16719).
 *
 * The state lives in the Auth store under three keys an account wipe keeps:
 *  - `cfg/project`: `allowDuplicateEmails` and `enableImprovedEmailPrivacy` (two bytes, `0`/`1`);
 *  - `cfg/mfa`: the multi-factor configuration (five bytes);
 *  - `cfg/doc`: every other written value, one JSON object (`auth_cfg_*` below). */

static const char kAuthConfigKey[] = "cfg/project";
static const char kAuthMfaConfigKey[] = "cfg/mfa";
static const char kAuthDocKey[] = "cfg/doc";

size_t auth_config_store_key_count(void) {
  return 3U;
}

const char *auth_config_store_key_at(size_t index) {
  static const char *const kKeys[] = {kAuthConfigKey, kAuthMfaConfigKey, kAuthDocKey};
  return index < 3U ? kKeys[index] : NULL;
}

static bool cfg_strict(const femu_services_t *svc) {
  return svc->profile.kind == FEMU_PROFILE_STRICT;
}

/* --- JSON Values Built in the Arena ---
 * Objects keep their members sorted by key (`femu_slice_cmp`), as the parser leaves them, so `femu_json_object_get`
 * finds them and `femu_json_write` writes them in name order. A value is never changed once built: a write makes a
 * new object along the path. */

static femu_json_val_t *cj_new(femu_arena_t *arena, femu_json_kind_t kind) {
  femu_json_val_t *v = (femu_json_val_t *)femu_arena_alloc(arena, sizeof(femu_json_val_t));
  if (v != NULL) {
    memset(v, 0, sizeof(*v));
    v->kind = kind;
  }
  return v;
}

static const femu_json_val_t *cj_bool(femu_arena_t *arena, bool b) {
  femu_json_val_t *v = cj_new(arena, FEMU_JSON_BOOL);
  if (v != NULL) v->u.bool_val = b;
  return v;
}

static const femu_json_val_t *cj_int(femu_arena_t *arena, int64_t n) {
  femu_json_val_t *v = cj_new(arena, FEMU_JSON_INT64);
  if (v != NULL) v->u.int64_val = n;
  return v;
}

static const femu_json_val_t *cj_str(femu_arena_t *arena, femu_slice_t s) {
  femu_json_val_t *v = cj_new(arena, FEMU_JSON_STRING);
  if (v != NULL) v->u.str_val = s.ptr != NULL ? s : femu_slice_from_cstr("");
  return v;
}

static const femu_json_val_t *cj_cstr(femu_arena_t *arena, const char *s) {
  return cj_str(arena, femu_slice_from_cstr(s));
}

static const femu_json_val_t *cj_obj(femu_arena_t *arena) {
  return cj_new(arena, FEMU_JSON_OBJECT);
}

static bool cj_is_obj(const femu_json_val_t *v) {
  return v != NULL && v->kind == FEMU_JSON_OBJECT;
}

static bool cj_is_null(const femu_json_val_t *v) {
  return v == NULL || v->kind == FEMU_JSON_NULL;
}

static const femu_json_val_t *cj_get(const femu_json_val_t *obj, const char *key) {
  return cj_is_obj(obj) ? femu_json_object_get(obj, femu_slice_from_cstr(key)) : NULL;
}

/* `obj` with `key` set to `val`, or removed when `val` is NULL; NULL only when the arena is exhausted. A missing or
 * non-object `obj` counts as an empty object. */
static const femu_json_val_t *cj_set(femu_arena_t *arena, const femu_json_val_t *obj, femu_slice_t key, const femu_json_val_t *val) {
  size_t count = cj_is_obj(obj) ? obj->u.object_val.count : 0U;
  femu_json_member_t *members = (femu_json_member_t *)femu_arena_alloc(arena, (count + 1U) * sizeof(femu_json_member_t));
  femu_json_val_t *out = cj_new(arena, FEMU_JSON_OBJECT);
  if (members == NULL || out == NULL) return NULL;
  size_t n = 0U;
  bool placed = false;
  for (size_t i = 0U; i < count; i++) {
    const femu_json_member_t *m = &obj->u.object_val.members[i];
    int c = femu_slice_cmp(m->key, key);
    if (c == 0) {
      if (val != NULL) members[n++] = (femu_json_member_t){m->key, val};
      placed = true;
      continue;
    }
    if (c > 0 && !placed) {
      if (val != NULL) members[n++] = (femu_json_member_t){key, val};
      placed = true;
    }
    members[n++] = *m;
  }
  if (!placed && val != NULL) members[n++] = (femu_json_member_t){key, val};
  out->u.object_val.members = members;
  out->u.object_val.count = n;
  return out;
}

static const femu_json_val_t *cj_setc(femu_arena_t *arena, const femu_json_val_t *obj, const char *key, const femu_json_val_t *val) {
  return cj_set(arena, obj, femu_slice_from_cstr(key), val);
}

/* An array of `count` values (copied). */
static const femu_json_val_t *cj_arr(femu_arena_t *arena, const femu_json_val_t *const *items, size_t count) {
  femu_json_val_t *out = cj_new(arena, FEMU_JSON_ARRAY);
  femu_json_val_t *copy = (femu_json_val_t *)femu_arena_alloc(arena, (count + 1U) * sizeof(femu_json_val_t));
  if (out == NULL || copy == NULL) return NULL;
  for (size_t i = 0U; i < count; i++) copy[i] = *items[i];
  out->u.array_val.items = copy;
  out->u.array_val.count = count;
  return out;
}

/* A mask path split at its dots (at most `FEMU_AUTH_CFG_MAX_SEGMENTS` parts). */
#define FEMU_AUTH_CFG_MAX_SEGMENTS 16U

typedef struct {
  femu_slice_t seg[FEMU_AUTH_CFG_MAX_SEGMENTS];
  size_t count;
} cfg_path_t;

static bool cfg_split(femu_slice_t path, cfg_path_t *out) {
  out->count = 0U;
  size_t start = 0U;
  for (size_t i = 0U; i <= path.len; i++) {
    if (i == path.len || path.ptr[i] == (uint8_t)'.') {
      if (out->count == FEMU_AUTH_CFG_MAX_SEGMENTS) return false;
      out->seg[out->count++] = femu_slice_from_bytes(path.ptr + start, i - start);
      start = i + 1U;
    }
  }
  return true;
}

/* `lookup`: the value at `path` below `v`, NULL when absent or JSON null. */
static const femu_json_val_t *cj_lookup(const femu_json_val_t *v, const femu_slice_t *seg, size_t count) {
  for (size_t i = 0U; i < count && v != NULL; i++) {
    v = cj_is_obj(v) ? femu_json_object_get(v, seg[i]) : NULL;
  }
  return cj_is_null(v) ? NULL : v;
}

/* `put`: `root` with `val` written at `seg` (NULL removes it), missing parents created; `*out_ok` false when a parent
 * on the way is a value that is not an object. NULL only when the arena is exhausted. */
static const femu_json_val_t *cj_put(femu_arena_t *arena,
                                     const femu_json_val_t *root,
                                     const femu_slice_t *seg,
                                     size_t count,
                                     const femu_json_val_t *val,
                                     bool *out_ok) {
  *out_ok = true;
  if (count == 0U) return root;
  if (!cj_is_obj(root)) {
    *out_ok = false;
    return root;
  }
  if (count == 1U) return cj_set(arena, root, seg[0], val);
  const femu_json_val_t *child = femu_json_object_get(root, seg[0]);
  if (cj_is_null(child)) child = cj_obj(arena);
  if (child == NULL) return NULL;
  const femu_json_val_t *next = cj_put(arena, child, seg + 1, count - 1U, val, out_ok);
  if (next == NULL || !*out_ok) return next == NULL ? NULL : root;
  return cj_set(arena, root, seg[0], next);
}

/* `without_false`: every `false` member left out, at any depth. */
static const femu_json_val_t *cj_without_false(femu_arena_t *arena, const femu_json_val_t *v) {
  if (v == NULL) return NULL;
  if (v->kind == FEMU_JSON_OBJECT) {
    const femu_json_val_t *out = cj_obj(arena);
    for (size_t i = 0U; out != NULL && i < v->u.object_val.count; i++) {
      const femu_json_member_t *m = &v->u.object_val.members[i];
      if (m->value->kind == FEMU_JSON_BOOL && !m->value->u.bool_val) continue;
      const femu_json_val_t *child = cj_without_false(arena, m->value);
      out = child != NULL ? cj_set(arena, out, m->key, child) : NULL;
    }
    return out;
  }
  if (v->kind == FEMU_JSON_ARRAY) {
    size_t n = v->u.array_val.count;
    const femu_json_val_t **items = (const femu_json_val_t **)femu_arena_alloc(arena, (n + 1U) * sizeof(*items));
    if (items == NULL) return NULL;
    for (size_t i = 0U; i < n; i++) {
      items[i] = cj_without_false(arena, &v->u.array_val.items[i]);
      if (items[i] == NULL) return NULL;
    }
    return cj_arr(arena, items, n);
  }
  return v;
}

/* `contains_non_null_value`. */
static bool cj_has_non_null(const femu_json_val_t *v) {
  if (v == NULL || v->kind == FEMU_JSON_NULL) return false;
  if (v->kind == FEMU_JSON_ARRAY) {
    for (size_t i = 0U; i < v->u.array_val.count; i++) {
      if (cj_has_non_null(&v->u.array_val.items[i])) return true;
    }
    return false;
  }
  if (v->kind == FEMU_JSON_OBJECT) {
    for (size_t i = 0U; i < v->u.object_val.count; i++) {
      if (cj_has_non_null(v->u.object_val.members[i].value)) return true;
    }
    return false;
  }
  return true;
}

/* The compact text of `v` (serde_json's `Display`), `{NULL, 0}` when it cannot be written. */
static femu_slice_t cj_text(femu_arena_t *arena, const femu_json_val_t *v) {
  femu_slice_t out = femu_slice_from_bytes(NULL, 0U);
  if (v == NULL || femu_json_write(v, arena, &out) != FEMU_JSON_OK) return femu_slice_from_bytes(NULL, 0U);
  return out;
}




/* --- Replies --- */

/* Production's 400 `INVALID_ARGUMENT` with `message` and no `errors` list (`config_proto::refusal`). */
static bool cfg_reply_refusal(femu_arena_t *arena,
                              femu_slice_t message,
                              uint16_t *out_status,
                              const char **out_reason,
                              const char **out_content_type,
                              femu_slice_t *out_body) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 2U * message.len + 96U);
  (void)femu_sbuf_puts(&b, "{\"error\":{\"code\":400,\"message\":");
  (void)femu_sbuf_put_json_str(&b, message);
  (void)femu_sbuf_puts(&b, ",\"status\":\"INVALID_ARGUMENT\"}}");
  if (!femu_sbuf_finish_arena(&b, out_body)) return auth_reply_oom(arena, AUTH_OUT);
  *out_status = 400U;
  *out_reason = "Bad Request";
  *out_content_type = "application/json";
  return true;
}

static bool cfg_reply_refusal_c(femu_arena_t *arena,
                                const char *message,
                                uint16_t *out_status,
                                const char **out_reason,
                                const char **out_content_type,
                                femu_slice_t *out_body) {
  return cfg_reply_refusal(arena, femu_slice_from_cstr(message), AUTH_OUT);
}

/* A body that is not JSON, as the server refuses it before any route (server.rs 324-345): Identity Platform's v2
 * shape under the `identitytoolkit.googleapis.com` v2 and admin v2 prefixes, the minimal Firebase shape elsewhere. */
bool auth_reply_malformed_json(const femu_http1_req_t *req,
                               femu_arena_t *arena,
                               uint16_t *out_status,
                               const char **out_reason,
                               const char **out_content_type,
                               femu_slice_t *out_body) {
  static const char kV2[] = "/identitytoolkit.googleapis.com/v2/";
  static const char kAdminV2[] = "/identitytoolkit.googleapis.com/admin/v2/";
  femu_slice_t path = req->path_raw;
  bool v2 = (path.len >= sizeof(kV2) - 1U && memcmp(path.ptr, kV2, sizeof(kV2) - 1U) == 0) ||
            (path.len >= sizeof(kAdminV2) - 1U && memcmp(path.ptr, kAdminV2, sizeof(kAdminV2) - 1U) == 0);
  if (v2) return cfg_reply_refusal_c(arena, "Invalid JSON payload received.", AUTH_OUT);
  *out_body = femu_slice_from_cstr("{\"error\":{\"code\":400,\"message\":\"INVALID_JSON_PAYLOAD\"}}");
  *out_status = 400U;
  *out_reason = "Bad Request";
  *out_content_type = "application/json";
  return true;
}

/* Production's 400 `INVALID_ARGUMENT` with a `google.rpc.BadRequest` field violation (`violation`); `field` may be
 * `{NULL, 0}` for none. */
static bool cfg_reply_violation(femu_arena_t *arena,
                                femu_slice_t field,
                                femu_slice_t description,
                                uint16_t *out_status,
                                const char **out_reason,
                                const char **out_content_type,
                                femu_slice_t *out_body) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 4U * description.len + 2U * field.len + 256U);
  (void)femu_sbuf_puts(&b, "{\"error\":{\"code\":400,\"message\":");
  (void)femu_sbuf_put_json_str(&b, description);
  (void)femu_sbuf_puts(&b, ",\"status\":\"INVALID_ARGUMENT\",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.BadRequest\","
                           "\"fieldViolations\":[{");
  if (field.ptr != NULL) {
    (void)femu_sbuf_puts(&b, "\"field\":");
    (void)femu_sbuf_put_json_str(&b, field);
    (void)femu_sbuf_put_byte(&b, ',');
  }
  (void)femu_sbuf_puts(&b, "\"description\":");
  (void)femu_sbuf_put_json_str(&b, description);
  (void)femu_sbuf_puts(&b, "}]}]}}");
  if (!femu_sbuf_finish_arena(&b, out_body)) return auth_reply_oom(arena, AUTH_OUT);
  *out_status = 400U;
  *out_reason = "Bad Request";
  *out_content_type = "application/json";
  return true;
}

/* A refusal decided while reading or checking a body, answered later. */
typedef enum {
  CFG_ERR_NONE = 0,
  CFG_ERR_INVALID,   /* Identity Toolkit's `INVALID_ARGUMENT` (`error(400, "INVALID_ARGUMENT")`) */
  CFG_ERR_REFUSAL,   /* `refusal(message)` */
  CFG_ERR_VIOLATION, /* `violation(field, message)` */
  CFG_ERR_PRECONDITION,
  CFG_ERR_OOM
} cfg_err_kind_t;

typedef struct {
  cfg_err_kind_t kind;
  femu_slice_t field;
  femu_slice_t message;
} cfg_err_t;

static bool cfg_fail(cfg_err_t *e, cfg_err_kind_t kind) {
  e->kind = kind;
  return false;
}

static bool cfg_fail_refusal(cfg_err_t *e, femu_slice_t message) {
  e->kind = message.ptr != NULL ? CFG_ERR_REFUSAL : CFG_ERR_OOM;
  e->message = message;
  return false;
}

static bool cfg_fail_refusal_c(cfg_err_t *e, const char *message) {
  return cfg_fail_refusal(e, femu_slice_from_cstr(message));
}

static bool cfg_reply_err(const cfg_err_t *e,
                          femu_arena_t *arena,
                          uint16_t *out_status,
                          const char **out_reason,
                          const char **out_content_type,
                          femu_slice_t *out_body) {
  switch (e->kind) {
    case CFG_ERR_REFUSAL:
      return cfg_reply_refusal(arena, e->message, AUTH_OUT);
    case CFG_ERR_VIOLATION:
      return cfg_reply_violation(arena, e->field, e->message, AUTH_OUT);
    case CFG_ERR_PRECONDITION:
      return auth_reply_invalid(arena, "FAILED_PRECONDITION", AUTH_OUT);
    case CFG_ERR_OOM:
      return auth_reply_oom(arena, AUTH_OUT);
    default:
      return auth_reply_invalid(arena, "INVALID_ARGUMENT", AUTH_OUT);
  }
}

/* Text built with printf-style pieces in the arena (`{NULL, 0}` when exhausted). */
static femu_slice_t cfg_concat(femu_arena_t *arena, const femu_slice_t *parts, size_t count) {
  size_t total = 0U;
  for (size_t i = 0U; i < count; i++) total += parts[i].len;
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, total + 1U);
  if (buf == NULL) return femu_slice_from_bytes(NULL, 0U);
  size_t at = 0U;
  for (size_t i = 0U; i < count; i++) {
    if (parts[i].len > 0U) memcpy(buf + at, parts[i].ptr, parts[i].len);
    at += parts[i].len;
  }
  buf[at] = 0U;
  return femu_slice_from_bytes(buf, at);
}

#define CFG_S(text) femu_slice_from_cstr(text)

/* --- SHA-512 (FIPS 180-4), for the scrypt signer key production reports (`hash_config`) --- */

static const uint64_t kSha512K[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL, 0x3956c25bf348b538ULL,
    0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL, 0xd807aa98a3030242ULL, 0x12835b0145706fbeULL,
    0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL, 0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL,
    0xc19bf174cf692694ULL, 0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL, 0x983e5152ee66dfabULL,
    0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL, 0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL, 0x142929670a0e6e70ULL, 0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL,
    0x53380d139d95b3dfULL, 0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL, 0xd192e819d6ef5218ULL,
    0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL, 0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL,
    0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL, 0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL,
    0x682e6ff3d6b2b8a3ULL, 0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL, 0xca273eceea26619cULL,
    0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL, 0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL,
    0x113f9804bef90daeULL, 0x1b710b35131c471bULL, 0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL,
    0x431d67c49c100d4cULL, 0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL};

static uint64_t cfg_rotr64(uint64_t x, unsigned n) {
  return (x >> n) | (x << (64U - n));
}

static void cfg_sha512_block(uint64_t h[8], const uint8_t block[128]) {
  uint64_t w[80];
  for (size_t i = 0U; i < 16U; i++) {
    uint64_t v = 0U;
    for (size_t k = 0U; k < 8U; k++) v = (v << 8U) | block[i * 8U + k];
    w[i] = v;
  }
  for (size_t i = 16U; i < 80U; i++) {
    uint64_t s0 = cfg_rotr64(w[i - 15U], 1U) ^ cfg_rotr64(w[i - 15U], 8U) ^ (w[i - 15U] >> 7U);
    uint64_t s1 = cfg_rotr64(w[i - 2U], 19U) ^ cfg_rotr64(w[i - 2U], 61U) ^ (w[i - 2U] >> 6U);
    w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
  }
  uint64_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
  for (size_t i = 0U; i < 80U; i++) {
    uint64_t t1 = hh + (cfg_rotr64(e, 14U) ^ cfg_rotr64(e, 18U) ^ cfg_rotr64(e, 41U)) + ((e & f) ^ (~e & g)) + kSha512K[i] + w[i];
    uint64_t t2 = (cfg_rotr64(a, 28U) ^ cfg_rotr64(a, 34U) ^ cfg_rotr64(a, 39U)) + ((a & b) ^ (a & c) ^ (b & c));
    hh = g;
    g = f;
    f = e;
    e = d + t1;
    d = c;
    c = b;
    b = a;
    a = t1 + t2;
  }
  h[0] += a;
  h[1] += b;
  h[2] += c;
  h[3] += d;
  h[4] += e;
  h[5] += f;
  h[6] += g;
  h[7] += hh;
}

/* SHA-512 of a message shorter than 2^61 bytes. */
static void cfg_sha512(femu_slice_t msg, uint8_t out[64]) {
  uint64_t h[8] = {0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
                   0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL};
  uint8_t block[128];
  size_t full = msg.len / 128U;
  for (size_t i = 0U; i < full; i++) cfg_sha512_block(h, msg.ptr + i * 128U);
  size_t rest = msg.len - full * 128U;
  memset(block, 0, sizeof(block));
  if (rest > 0U) memcpy(block, msg.ptr + full * 128U, rest);
  block[rest] = 0x80U;
  if (rest >= 112U) {
    cfg_sha512_block(h, block);
    memset(block, 0, sizeof(block));
  }
  uint64_t bits = (uint64_t)msg.len * 8U;
  for (size_t k = 0U; k < 8U; k++) block[127U - k] = (uint8_t)(bits >> (8U * k));
  cfg_sha512_block(h, block);
  for (size_t i = 0U; i < 8U; i++) {
    for (size_t k = 0U; k < 8U; k++) out[i * 8U + k] = (uint8_t)(h[i] >> (56U - 8U * k));
  }
}

/* --- The Stored Configuration ---
 * `cfg/doc` holds the written values, each member only once written:
 *   `signIn`: `{email: {enabled, passwordRequired}, anonymous: {enabled}, phoneNumber: {enabled, testPhoneNumbers}}`,
 *             every switch present (`SignInConfig`);
 *   `authorizedDomains`: the written list (`SignInConfig.authorized_domains`);
 *   `permissions`: `{disabledUserSignup, disabledUserDeletion}`;
 *   `passwordPolicyConfig`: the configured policy as `password_policy_config_json` projects it;
 *   `quotaSimulation`: fireemu's own sign-up quota simulation as written (emulator profile document only);
 *   `members`: the written stored members (`STORED_MEMBERS`) and the private ones (`_allowTenants`,
 *              `_passwordPolicyLastUpdateTime`, `_passwordPolicyWrittenOptions`, `_signUpQuotaConfig`). */

static const char *const kStoredMembers[] = {
    "multiTenant", "notification", "mobileLinksConfig", "smsRegionConfig", "recaptchaConfig", "monitoring",
    "autodeleteAnonymousUsers",
};
#define CFG_STORED_MEMBER_COUNT 7U

static const char kAllowTenants[] = "_allowTenants";
static const char kPolicyUpdateTime[] = "_passwordPolicyLastUpdateTime";
static const char kPolicyWrittenOptions[] = "_passwordPolicyWrittenOptions";
static const char kSignUpQuota[] = "_signUpQuotaConfig";

static const femu_json_val_t *cfg_write_permissions(femu_arena_t *arena, const femu_json_val_t *doc,
                                                      bool signup, bool deletion) {
  if (doc == NULL) return NULL;
  const femu_json_val_t *signup_flag = cj_bool(arena, signup);
  const femu_json_val_t *deletion_flag = cj_bool(arena, deletion);
  const femu_json_val_t *empty = cj_obj(arena);
  if (signup_flag == NULL || deletion_flag == NULL || empty == NULL) return NULL;
  const femu_json_val_t *permissions = cj_setc(arena, empty, "disabledUserSignup", signup_flag);
  if (permissions != NULL) permissions = cj_setc(arena, permissions, "disabledUserDeletion", deletion_flag);
  return permissions != NULL ? cj_setc(arena, doc, "permissions", permissions) : NULL;
}

static const femu_json_val_t *cfg_seed_pw_policy_obj_json(femu_arena_t *arena, const femu_auth_pw_policy_t *pol) {
  const femu_json_val_t *options = cj_obj(arena);
  options = cj_setc(arena, options, "containsUppercaseCharacter", cj_bool(arena, pol->require_upper));
  options = cj_setc(arena, options, "containsLowercaseCharacter", cj_bool(arena, pol->require_lower));
  options = cj_setc(arena, options, "containsNumericCharacter", cj_bool(arena, pol->require_numeric));
  options = cj_setc(arena, options, "containsNonAlphanumericCharacter", cj_bool(arena, pol->require_non_alnum));
  options = cj_setc(arena, options, "minPasswordLength", cj_int(arena, (int64_t)pol->min_length));
  if (options != NULL && pol->has_max_length) {
    options = cj_setc(arena, options, "maxPasswordLength", cj_int(arena, (int64_t)pol->max_length));
  }
  const femu_json_val_t *version = options != NULL ? cj_setc(arena, cj_obj(arena), "customStrengthOptions", options) : NULL;
  const femu_json_val_t *versions = version != NULL ? cj_arr(arena, &version, 1U) : NULL;
  const femu_json_val_t *config = cj_setc(arena, cj_obj(arena), "forceUpgradeOnSignin", cj_bool(arena, pol->force_upgrade));
  config = versions != NULL && config != NULL ? cj_setc(arena, config, "passwordPolicyVersions", versions) : NULL;
  if (config != NULL) {
    config = cj_setc(arena, config, "passwordPolicyEnforcementState",
                     cj_cstr(arena, pol->enforce ? "ENFORCE" : "OFF"));
  }
  return config;
}

static const femu_json_val_t *cfg_seed_password_policy_json(femu_arena_t *arena, const femu_profile_t *p) {
  femu_auth_pw_policy_t pol;
  pol.enforce = p->auth_password_policy_enforce;
  pol.force_upgrade = p->auth_password_policy_force_upgrade;
  pol.min_length = p->auth_password_policy_min_length;
  pol.has_max_length = p->auth_password_policy_has_max_length;
  pol.max_length = p->auth_password_policy_max_length;
  pol.require_upper = p->auth_password_policy_require_upper;
  pol.require_lower = p->auth_password_policy_require_lower;
  pol.require_numeric = p->auth_password_policy_require_numeric;
  pol.require_non_alnum = p->auth_password_policy_require_non_alnum;
  return cfg_seed_pw_policy_obj_json(arena, &pol);
}

static const femu_auth_config_override_t *cfg_find_config_override(const femu_profile_t *p, femu_slice_t project,
                                                                   femu_slice_t tenant) {
  if (project.len == 0U || p->auth_config_overrides == NULL) return NULL;
  for (size_t i = 0U; i < p->auth_config_override_count; i++) {
    const femu_auth_config_override_t *ov = &p->auth_config_overrides[i];
    if (femu_slice_eq(ov->project_id, project) && femu_slice_eq(ov->tenant_id, tenant)) return ov;
  }
  return NULL;
}

static const femu_auth_pw_override_t *cfg_find_pw_override(const femu_profile_t *p, femu_slice_t project,
                                                           femu_slice_t tenant) {
  if (project.len == 0U || p->auth_pw_overrides == NULL) return NULL;
  for (size_t i = 0U; i < p->auth_pw_override_count; i++) {
    const femu_auth_pw_override_t *ov = &p->auth_pw_overrides[i];
    if (femu_slice_eq(ov->project_id, project) && femu_slice_eq(ov->tenant_id, tenant)) return ov;
  }
  return NULL;
}

/* The strict startup default applies only when no multiTenant member was written. An explicit false remains written. */
static void cfg_format_duration_i128(femu_i128_t dur_ns, char dur[64]) {
  unsigned __int128 total_ns = (unsigned __int128)femu_i128_to_native(dur_ns);
  unsigned __int128 qsecs = total_ns / 1000000000U;
  uint32_t qnanos = (uint32_t)(total_ns % 1000000000U);
  char sec_rev[40];
  size_t sec_n = 0U;
  do {
    sec_rev[sec_n++] = (char)('0' + (int)(qsecs % 10U));
    qsecs /= 10U;
  } while (qsecs > 0U && sec_n < sizeof(sec_rev));
  size_t dpos = 0U;
  while (sec_n > 0U) dur[dpos++] = sec_rev[--sec_n];
  if (qnanos == 0U) {
    dur[dpos++] = 's';
    dur[dpos] = '\0';
  } else {
    (void)snprintf(dur + dpos, 64U - dpos, ".%09us", (unsigned)qnanos);
  }
}

static const femu_json_val_t *cfg_build_temp_quota_obj(femu_arena_t *arena, uint64_t qn, femu_i128_t start_ns,
                                                       femu_i128_t dur_ns) {
  char start_rfc[FEMU_RFC3339_MAX_BYTES];
  size_t start_len = 0U;
  if (femu_format_rfc3339(start_ns, false, start_rfc, &start_len) != FEMU_CLOCK_OK) {
    start_rfc[0] = '\0';
    start_len = 0U;
  }
  char dur[64];
  cfg_format_duration_i128(dur_ns, dur);
  char qbuf[32];
  (void)snprintf(qbuf, sizeof(qbuf), "%" PRIu64, qn);
  femu_slice_t q_dup = femu_svc_arena_dup(arena, femu_slice_from_cstr(qbuf));
  femu_slice_t start_dup = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)start_rfc, start_len));
  femu_slice_t dur_dup = femu_svc_arena_dup(arena, femu_slice_from_cstr(dur));
  if (q_dup.ptr == NULL || (start_len > 0U && start_dup.ptr == NULL) || dur_dup.ptr == NULL) return NULL;
  __int128 s_ns = femu_i128_to_native(start_ns);
  __int128 s_rem = s_ns % 1000000000;
  if (s_rem < 0) s_rem += 1000000000;
  int64_t s_sec = (int64_t)((s_ns - s_rem) / 1000000000);
  const femu_json_val_t *sq = cj_obj(arena);
  sq = cj_setc(arena, sq, "quota", cj_str(arena, q_dup));
  sq = cj_setc(arena, sq, "startTime", cj_str(arena, start_len > 0U ? start_dup : femu_slice_from_cstr("")));
  sq = cj_setc(arena, sq, "quotaDuration", cj_str(arena, dur_dup));
  sq = cj_setc(arena, sq, "_startSec", cj_int(arena, s_sec));
  sq = cj_setc(arena, sq, "_startNanos", cj_int(arena, (int64_t)s_rem));
  return sq;
}

static const femu_json_val_t *cfg_public_signup_quota(femu_arena_t *arena, const femu_json_val_t *sq) {
  if (!cj_is_obj(sq)) return sq;
  if (cj_get(sq, "_startSec") == NULL && cj_get(sq, "_startNanos") == NULL) return sq;
  const femu_json_val_t *out = cj_setc(arena, sq, "_startSec", NULL);
  if (out != NULL) out = cj_setc(arena, out, "_startNanos", NULL);
  return out;
}

static const femu_json_val_t *cfg_seed_doc_ex(const femu_services_t *svc, femu_arena_t *arena,
                                              const femu_json_val_t *members, bool include_signin) {
  const femu_json_val_t *tenant = cj_get(members, "multiTenant");
  femu_tristate_t seed = femu_profile_effective_allow_tenants(&svc->profile);
  if (seed != FEMU_TRISTATE_UNSET && (tenant == NULL || svc->profile.auth_allow_tenants_configured != FEMU_TRISTATE_UNSET)) {
    bool on = seed == FEMU_TRISTATE_TRUE;
    const femu_json_val_t *flag = cj_bool(arena, on);
    if (flag == NULL) return NULL;
    tenant = cj_setc(arena, tenant, "allowTenants", flag);
    if (tenant == NULL) return NULL;
    members = cj_setc(arena, members, "multiTenant", tenant);
    if (members == NULL) return NULL;
    members = cj_setc(arena, members, kAllowTenants, on ? flag : NULL);
    if (members == NULL) return NULL;
  }
  const femu_json_val_t *doc = members == NULL ? cj_obj(arena) : cj_setc(arena, NULL, "members", members);
  femu_slice_t active_proj = svc->auth_active_project.len > 0U ? svc->auth_active_project : svc->project_id;
  const femu_auth_config_override_t *proj_cfg_ov =
      cfg_find_config_override(&svc->profile, active_proj, femu_slice_from_bytes(NULL, 0U));
  if (proj_cfg_ov != NULL && proj_cfg_ov->has_client_permissions) {
    doc = cfg_write_permissions(arena, doc, proj_cfg_ov->disabled_user_signup, proj_cfg_ov->disabled_user_deletion);
  } else if (svc->profile.auth_client_permissions_explicit) {
    doc = cfg_write_permissions(arena, doc, svc->profile.auth_disable_user_signup, svc->profile.auth_disable_user_deletion);
  }
  const femu_profile_t *p = &svc->profile;
  if (include_signin && !svc->auth_named_project_active &&
      (p->auth_signin_email_enabled != FEMU_TRISTATE_UNSET || p->auth_signin_password_required != FEMU_TRISTATE_UNSET ||
       p->auth_signin_anonymous_enabled != FEMU_TRISTATE_UNSET || p->auth_signin_phone_enabled != FEMU_TRISTATE_UNSET ||
       p->auth_signin_test_phones_present)) {
    const femu_json_val_t *sign_in = cj_obj(arena);
    if (p->auth_signin_email_enabled != FEMU_TRISTATE_UNSET || p->auth_signin_password_required != FEMU_TRISTATE_UNSET) {
      const femu_json_val_t *email = cj_obj(arena);
      if (p->auth_signin_email_enabled != FEMU_TRISTATE_UNSET) {
        email = cj_setc(arena, email, "enabled", cj_bool(arena, p->auth_signin_email_enabled == FEMU_TRISTATE_TRUE));
      }
      if (p->auth_signin_password_required != FEMU_TRISTATE_UNSET) {
        email = cj_setc(arena, email, "passwordRequired",
                        cj_bool(arena, p->auth_signin_password_required == FEMU_TRISTATE_TRUE));
      }
      sign_in = cj_setc(arena, sign_in, "email", email);
    }
    if (p->auth_signin_anonymous_enabled != FEMU_TRISTATE_UNSET) {
      const femu_json_val_t *anon =
          cj_setc(arena, cj_obj(arena), "enabled", cj_bool(arena, p->auth_signin_anonymous_enabled == FEMU_TRISTATE_TRUE));
      sign_in = cj_setc(arena, sign_in, "anonymous", anon);
    }
    if (p->auth_signin_phone_enabled != FEMU_TRISTATE_UNSET || p->auth_signin_test_phones_present) {
      const femu_json_val_t *phone = cj_obj(arena);
      if (p->auth_signin_phone_enabled != FEMU_TRISTATE_UNSET) {
        phone = cj_setc(arena, phone, "enabled", cj_bool(arena, p->auth_signin_phone_enabled == FEMU_TRISTATE_TRUE));
      }
      if (p->auth_signin_test_phones_present) {
        const femu_json_val_t *nums = cj_obj(arena);
        for (uint8_t i = 0U; i < p->auth_signin_test_phone_count; i++) {
          nums = cj_setc(arena, nums, p->auth_signin_test_phones[i].phone, cj_str(arena, p->auth_signin_test_phones[i].code));
        }
        phone = cj_setc(arena, phone, "testPhoneNumbers", nums);
      }
      sign_in = cj_setc(arena, sign_in, "phoneNumber", phone);
    }
    doc = cj_setc(arena, doc, "signIn", sign_in);
    if (arena->allocation_failed) return NULL;
  }
  if (p->auth_authorized_domains_present) {
    femu_json_val_t *arr = cj_new(arena, FEMU_JSON_ARRAY);
    if (arr == NULL) return NULL;
    if (p->auth_authorized_domain_count > 0U) {
      femu_json_val_t *items =
          (femu_json_val_t *)femu_arena_alloc(arena, p->auth_authorized_domain_count * sizeof(femu_json_val_t));
      if (items == NULL) return NULL;
      for (size_t i = 0U; i < p->auth_authorized_domain_count; i++) {
        items[i].kind = FEMU_JSON_STRING;
        items[i].u.str_val = p->auth_authorized_domains[i];
      }
      arr->u.array_val.items = items;
      arr->u.array_val.count = p->auth_authorized_domain_count;
    }
    doc = cj_setc(arena, doc, "authorizedDomains", arr);
    if (arena->allocation_failed) return NULL;
  }
  const femu_auth_pw_override_t *proj_pw_ov =
      cfg_find_pw_override(p, active_proj, femu_slice_from_bytes(NULL, 0U));
  if (include_signin && proj_pw_ov != NULL) {
    const femu_json_val_t *pol = cfg_seed_pw_policy_obj_json(arena, &proj_pw_ov->policy);
    if (pol == NULL) return NULL;
    doc = cj_setc(arena, doc, "passwordPolicyConfig", pol);
    if (arena->allocation_failed) return NULL;
  } else if (include_signin && !svc->auth_named_project_active && p->auth_password_policy_present) {
    const femu_json_val_t *pol = cfg_seed_password_policy_json(arena, p);
    if (pol == NULL) return NULL;
    doc = cj_setc(arena, doc, "passwordPolicyConfig", pol);
    if (arena->allocation_failed) return NULL;
  }
  if (include_signin && !svc->auth_named_project_active && p->auth_signup_quota_present) {
    const femu_json_val_t *sq =
        cfg_build_temp_quota_obj(arena, p->auth_signup_quota_num, p->auth_signup_quota_start, p->auth_signup_quota_duration);
    if (sq == NULL) return NULL;
    doc = cj_setc(arena, doc, "temporaryQuota", sq);
    if (doc == NULL || arena->allocation_failed) return NULL;
  }
  if (p->auth_quota_sim_explicit) {
    static const char *const k_modes[3] = {"off", "observe", "enforce"};
    const femu_json_val_t *sim = cj_obj(arena);
    sim = cj_setc(arena, sim, "mode", cj_cstr(arena, k_modes[p->auth_quota_sim_mode < 3U ? p->auth_quota_sim_mode : 0U]));
    sim = cj_setc(arena, sim, "algorithm", cj_cstr(arena, "fixed-window-v1"));
    sim = cj_setc(arena, sim, "defaultQuotaPerHour", cj_int(arena, (int64_t)p->auth_quota_sim_default_per_hour));
    sim = cj_setc(arena, sim, "maxTrackedBuckets", cj_int(arena, (int64_t)p->auth_quota_sim_max_buckets));
    if (sim == NULL) return NULL;
    doc = cj_setc(arena, doc, "quotaSimulation", sim);
    if (doc == NULL || arena->allocation_failed) return NULL;
  }
  return doc;
}

static const femu_json_val_t *cfg_seed_doc(const femu_services_t *svc, femu_arena_t *arena,
                                           const femu_json_val_t *members) {
  return cfg_seed_doc_ex(svc, arena, members, true);
}

static const femu_json_val_t *cfg_default_doc(const femu_services_t *svc, femu_arena_t *arena) {
  return cfg_seed_doc(svc, arena, NULL);
}

static const femu_json_val_t *cfg_load_doc(const femu_services_t *svc, femu_arena_t *arena) {
  femu_slice_t stored;
  if (femu_btree_get(&svc->auth_store, femu_slice_from_cstr(kAuthDocKey), &stored)) {
    femu_slice_t copy = femu_svc_arena_dup(arena, stored);
    femu_json_val_t *doc = cj_new(arena, FEMU_JSON_OBJECT);
    if (copy.ptr != NULL && doc != NULL && femu_json_parse(copy, arena, doc) == FEMU_JSON_OK && doc->kind == FEMU_JSON_OBJECT) {
      return doc;
    }
    return cj_obj(arena);
  }
  return cfg_default_doc(svc, arena);
}

static const femu_json_val_t *cfg_doc_members(const femu_json_val_t *doc) {
  const femu_json_val_t *m = cj_get(doc, "members");
  return cj_is_obj(m) ? m : NULL;
}

static bool cfg_doc_allows_tenants(const femu_json_val_t *doc) {
  const femu_json_val_t *v = cj_get(cfg_doc_members(doc), kAllowTenants);
  return v != NULL && v->kind == FEMU_JSON_BOOL && v->u.bool_val;
}

static bool cfg_doc_switch(const femu_json_val_t *doc, const char *outer, const char *inner, bool fallback) {
  const femu_json_val_t *v = cj_get(cj_get(cj_get(doc, "signIn"), outer), inner);
  return v != NULL && v->kind == FEMU_JSON_BOOL ? v->u.bool_val : fallback;
}

auth_project_config_t auth_load_project_config(const femu_services_t *svc) {
  auth_project_config_t config = {svc->profile.auth_duplicate_emails_configured == FEMU_TRISTATE_TRUE,
                                  svc->profile.auth_improved_email_privacy};
  femu_slice_t stored;
  if (femu_btree_get(&svc->auth_store, femu_slice_from_cstr(kAuthConfigKey), &stored) && stored.len == 2U) {
    config.allow_duplicate_emails = stored.ptr[0] == (uint8_t)'1';
    config.improved_email_privacy = stored.ptr[1] == (uint8_t)'1';
  } else {
    femu_slice_t active_proj = svc->auth_active_project.len > 0U ? svc->auth_active_project : svc->project_id;
    const femu_auth_config_override_t *ov =
        cfg_find_config_override(&svc->profile, active_proj, femu_slice_from_bytes(NULL, 0U));
    if (ov != NULL && ov->has_improved_email_privacy) {
      config.improved_email_privacy = ov->improved_email_privacy;
    }
  }
  return config;
}

static bool cfg_save_project_flags(femu_cow_btree_t *store, auth_project_config_t config) {
  const uint8_t flags[] = {config.allow_duplicate_emails ? (uint8_t)'1' : (uint8_t)'0',
                           config.improved_email_privacy ? (uint8_t)'1' : (uint8_t)'0'};
  return femu_btree_upsert(store, CFG_S(kAuthConfigKey), femu_slice_from_bytes(flags, sizeof(flags)), NULL) == FEMU_STORE_OK;
}

bool auth_artifact_is_project_config_key(femu_slice_t key) {
  return femu_slice_eq(key, CFG_S(kAuthConfigKey)) || femu_slice_eq(key, CFG_S(kAuthDocKey));
}

/* The permissions object contains only the two booleans that config.json represents. */
static bool cfg_artifact_permissions(const femu_json_val_t *permissions, femu_auth_artifact_project_t *out) {
  if (!cj_is_obj(permissions)) return false;
  for (size_t i = 0U; i < permissions->u.object_val.count; i++) {
    const femu_json_member_t *member = &permissions->u.object_val.members[i];
    femu_auth_artifact_flag_t *flag;
    if (femu_slice_eq(member->key, CFG_S("disabledUserSignup"))) flag = &out->disable_signup;
    else if (femu_slice_eq(member->key, CFG_S("disabledUserDeletion"))) flag = &out->disable_deletion;
    else return false;
    if (member->value->kind != FEMU_JSON_BOOL) return false;
    flag->enabled = member->value->u.bool_val;
  }
  return true;
}

static bool cfg_artifact_write_settings(femu_slice_t project, const femu_json_val_t *members,
                                        const femu_json_val_t *quota_sim, const femu_json_val_t *temp_quota,
                                        femu_arena_t *arena, femu_slice_t *out);

const char *femu_auth_artifact_export_project(const femu_services_t *svc, femu_arena_t *arena,
                                               femu_auth_artifact_project_t *out) {
  const char *unsupported = "unsupported Auth project settings edited during the run";
  auth_project_config_t flags = auth_load_project_config(svc);
  *out = (femu_auth_artifact_project_t){
      .duplicate_emails = {true, flags.allow_duplicate_emails}, .email_privacy = {true, flags.improved_email_privacy},
      .disable_signup = {true, svc->profile.auth_disable_user_signup}, .disable_deletion = {true, svc->profile.auth_disable_user_deletion},
  };
  femu_slice_t stored;
  if (femu_btree_get(&svc->auth_store, CFG_S(kAuthConfigKey), &stored) &&
      (stored.len != 2U || (stored.ptr[0] != '0' && stored.ptr[0] != '1') ||
       (stored.ptr[1] != '0' && stored.ptr[1] != '1'))) return unsupported;
  femu_json_val_t parsed;
  const femu_json_val_t *document;
  bool has_stored = femu_btree_get(&svc->auth_store, CFG_S(kAuthDocKey), &stored);
  if (has_stored) {
    if (femu_json_parse(stored, arena, &parsed) != FEMU_JSON_OK) return unsupported;
    document = &parsed;
  } else {
    document = cfg_default_doc(svc, arena);
  }
  if (!cj_is_obj(document) || arena->allocation_failed) return unsupported;
  const femu_json_val_t *export_members = NULL;
  const femu_json_val_t *export_sim = NULL;
  const femu_json_val_t *export_temp_quota = NULL;
  for (size_t i = 0U; i < document->u.object_val.count; i++) {
    const femu_json_member_t *member = &document->u.object_val.members[i];
    if (femu_slice_eq(member->key, CFG_S("permissions"))) {
      if (!cfg_artifact_permissions(member->value, out)) return unsupported;
    } else if (femu_slice_eq(member->key, CFG_S("members"))) {
      export_members = member->value;
    } else if (femu_slice_eq(member->key, CFG_S("quotaSimulation"))) {
      export_sim = member->value;
    } else if (femu_slice_eq(member->key, CFG_S("temporaryQuota"))) {
      export_temp_quota = member->value;
    } else if (femu_slice_eq(member->key, CFG_S("signIn")) ||
               femu_slice_eq(member->key, CFG_S("_quotaGeneration")) ||
               (!has_stored && femu_slice_eq(member->key, CFG_S("authorizedDomains")))) {
      /* Config-seeded signIn/authorizedDomains and internal _quotaGeneration allow export; runtime Admin PATCH is refused. */
    } else {
      return unsupported;
    }
  }
  if ((export_members != NULL || export_sim != NULL || export_temp_quota != NULL) &&
      !cfg_artifact_write_settings(svc->project_id, export_members, export_sim, export_temp_quota,
                                   arena, &out->sidecar)) {
    return unsupported;
  }
  return NULL;
}

bool femu_auth_artifact_restore_project(femu_services_t *svc, femu_arena_t *arena,
                                        const femu_auth_artifact_project_t *settings) {
  if (settings == NULL) return true;
  femu_slice_t proj = svc->auth_active_project.len > 0U ? svc->auth_active_project : svc->project_id;
  const femu_auth_config_override_t *cfg_ov =
      cfg_find_config_override(&svc->profile, proj, femu_slice_from_bytes(NULL, 0U));
  const femu_auth_pw_override_t *pw_ov =
      cfg_find_pw_override(&svc->profile, proj, femu_slice_from_bytes(NULL, 0U));
  auth_project_config_t flags = auth_load_project_config(svc);
  if (settings->duplicate_emails.present && svc->profile.auth_duplicate_emails_configured == FEMU_TRISTATE_UNSET) {
    flags.allow_duplicate_emails = settings->duplicate_emails.enabled;
  }
  if (cfg_ov != NULL && cfg_ov->has_improved_email_privacy) {
    flags.improved_email_privacy = cfg_ov->improved_email_privacy;
  } else if (settings->email_privacy.present && !svc->profile.auth_improved_email_privacy_explicit) {
    flags.improved_email_privacy = settings->email_privacy.enabled;
  }
  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  bool write_flags = settings->duplicate_emails.present || settings->email_privacy.present ||
                     (cfg_ov != NULL && cfg_ov->has_improved_email_privacy);
  bool ok = !write_flags || cfg_save_project_flags(&staged, flags);
  bool ov_perms = cfg_ov != NULL && cfg_ov->has_client_permissions;
  bool import_permissions = !ov_perms && !svc->profile.auth_client_permissions_explicit &&
                            (settings->disable_signup.present || settings->disable_deletion.present);
  bool import_sim = !svc->profile.auth_quota_sim_explicit && settings->quota_simulation != NULL;
  bool import_sq = !svc->profile.auth_signup_quota_explicit && settings->sign_up_quota != NULL;
  if (ok && (settings->members != NULL || import_permissions || import_sim || import_sq || ov_perms || pw_ov != NULL)) {
    const femu_json_val_t *doc = cfg_seed_doc(svc, arena, settings->members);
    if (ov_perms) {
      doc = cfg_write_permissions(arena, doc, cfg_ov->disabled_user_signup, cfg_ov->disabled_user_deletion);
    } else if (import_permissions) {
      bool signup = settings->disable_signup.present && settings->disable_signup.enabled;
      bool deletion = settings->disable_deletion.present && settings->disable_deletion.enabled;
      doc = cfg_write_permissions(arena, doc, signup, deletion);
    }
    if (pw_ov != NULL) {
      const femu_json_val_t *pol = cfg_seed_pw_policy_obj_json(arena, &pw_ov->policy);
      if (pol == NULL) {
        ok = false;
      } else {
        doc = cj_setc(arena, doc, "passwordPolicyConfig", pol);
      }
    }
    if (ok && import_sim) {
      doc = cj_setc(arena, doc, "quotaSimulation", settings->quota_simulation);
    }
    if (ok && import_sq) {
      doc = cj_setc(arena, doc, "temporaryQuota", settings->sign_up_quota);
    }
    if (ok) {
      femu_slice_t text = cj_text(arena, doc);
      ok = !arena->allocation_failed && text.ptr != NULL &&
           femu_btree_upsert(&staged, CFG_S(kAuthDocKey), text, NULL) == FEMU_STORE_OK;
    }
  }
  if (ok) femu_btree_adopt_fork(&svc->auth_store, &staged);
  else femu_btree_destroy(&staged);
  return ok;
}

bool femu_auth_copy_project_config(const femu_services_t *svc, const femu_cow_btree_t *source, femu_cow_btree_t *staged) {
  const femu_slice_t keys[] = {CFG_S(kAuthConfigKey), CFG_S(kAuthDocKey)};
  for (size_t i = 0U; i < sizeof(keys) / sizeof(keys[0]); i++) {
    femu_slice_t value;
    if (femu_btree_get(source, keys[i], &value) && femu_btree_upsert(staged, keys[i], value, NULL) != FEMU_STORE_OK) {
      return false;
    }
  }
  if (femu_profile_effective_mfa_state(&svc->profile) == FEMU_MFA_STATE_UNSET) {
    femu_slice_t mfa_val;
    if (femu_btree_get(source, CFG_S(kAuthMfaConfigKey), &mfa_val) &&
        femu_btree_upsert(staged, CFG_S(kAuthMfaConfigKey), mfa_val, NULL) != FEMU_STORE_OK) {
      return false;
    }
  }
  return true;
}

bool femu_auth_restore_authorized_domains_seed(const femu_services_t *svc, femu_cow_btree_t *staged) {
  bool restore_domains = svc->profile.auth_authorized_domains_present;
  bool restore_tenants = svc->profile.auth_allow_tenants_configured != FEMU_TRISTATE_UNSET;
  if (!restore_domains && !restore_tenants) return true;
  femu_slice_t stored;
  if (!femu_btree_get(staged, CFG_S(kAuthDocKey), &stored)) return true;
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 8192U)) return false;
  femu_json_val_t parsed;
  bool ok = false;
  if (femu_json_parse(stored, &arena, &parsed) == FEMU_JSON_OK && parsed.kind == FEMU_JSON_OBJECT) {
    const femu_json_val_t *next = &parsed;
    if (restore_domains) {
      femu_json_val_t *arr = (femu_json_val_t *)femu_arena_alloc(&arena, sizeof(*arr));
      if (arr != NULL) {
        arr->kind = FEMU_JSON_ARRAY;
        arr->u.array_val.items = NULL;
        arr->u.array_val.count = 0U;
        if (svc->profile.auth_authorized_domain_count > 0U) {
          femu_json_val_t *items =
              (femu_json_val_t *)femu_arena_alloc(&arena, svc->profile.auth_authorized_domain_count * sizeof(*items));
          if (items != NULL) {
            for (size_t i = 0U; i < svc->profile.auth_authorized_domain_count; i++) {
              items[i].kind = FEMU_JSON_STRING;
              items[i].u.str_val = svc->profile.auth_authorized_domains[i];
            }
            arr->u.array_val.items = items;
            arr->u.array_val.count = svc->profile.auth_authorized_domain_count;
          }
        }
        next = cj_setc(&arena, next, "authorizedDomains", arr);
      } else {
        next = NULL;
      }
    }
    if (next != NULL && restore_tenants) {
      bool on = svc->profile.auth_allow_tenants_configured == FEMU_TRISTATE_TRUE;
      const femu_json_val_t *flag = cj_bool(&arena, on);
      const femu_json_val_t *members = cj_get(next, "members");
      const femu_json_val_t *tenant = cj_setc(&arena, cj_get(members, "multiTenant"), "allowTenants", flag);
      members = cj_setc(&arena, members, "multiTenant", tenant);
      members = cj_setc(&arena, members, kAllowTenants, on ? flag : NULL);
      next = cj_setc(&arena, next, "members", members);
    }
    if (next != NULL) {
      femu_slice_t text = cj_text(&arena, next);
      ok = !arena.allocation_failed && text.ptr != NULL &&
           femu_btree_upsert(staged, CFG_S(kAuthDocKey), text, NULL) == FEMU_STORE_OK;
    }
  }
  femu_arena_destroy(&arena);
  return ok;
}

bool femu_auth_seed_session_config_for(const femu_services_t *svc, femu_slice_t project, femu_cow_btree_t *store) {
  const femu_auth_config_override_t *cfg_ov =
      cfg_find_config_override(&svc->profile, project, femu_slice_from_bytes(NULL, 0U));
  const femu_auth_pw_override_t *pw_ov =
      cfg_find_pw_override(&svc->profile, project, femu_slice_from_bytes(NULL, 0U));
  auth_project_config_t flags = auth_load_project_config(svc);
  femu_slice_t flag_stored;
  if (!femu_btree_get(&svc->auth_store, femu_slice_from_cstr(kAuthConfigKey), &flag_stored)) {
    const femu_auth_config_override_t *def_ov =
        cfg_find_config_override(&svc->profile, svc->project_id, femu_slice_from_bytes(NULL, 0U));
    if (def_ov != NULL && def_ov->has_improved_email_privacy) {
      flags.improved_email_privacy = def_ov->improved_email_privacy;
    }
  }
  if (cfg_ov != NULL && cfg_ov->has_improved_email_privacy) {
    flags.improved_email_privacy = cfg_ov->improved_email_privacy;
  }
  if (!cfg_save_project_flags(store, flags)) return false;
  femu_slice_t stored;
  bool has_src_doc = femu_btree_get(&svc->auth_store, CFG_S(kAuthDocKey), &stored);
  bool ov_perms = cfg_ov != NULL && cfg_ov->has_client_permissions;
  bool has_seeds = svc->profile.auth_tenant_seed_count > 0U || svc->profile.auth_provider_oidc_present ||
                   svc->profile.auth_provider_saml_present;
  if (!has_src_doc && !ov_perms && pw_ov == NULL && !has_seeds) return true;
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096U)) return false;
  bool ok = true;
  bool perms_changed = false;
  auth_sign_in_switches_t current;
  memset(&current, 0, sizeof(current));
  const femu_json_val_t *src_sim = NULL;
  if (has_src_doc) {
    current = auth_load_sign_in_switches(svc, &arena);
    const femu_json_val_t *src_doc = cfg_load_doc(svc, &arena);
    src_sim = cj_get(src_doc, "quotaSimulation");
    ok = !arena.allocation_failed;
    perms_changed = current.disabled_user_signup != svc->profile.auth_disable_user_signup ||
                    current.disabled_user_deletion != svc->profile.auth_disable_user_deletion;
  }
  if (ok && (perms_changed || src_sim != NULL || ov_perms || pw_ov != NULL)) {
    const femu_json_val_t *doc = cfg_seed_doc_ex(svc, &arena, NULL, false);
    if (ov_perms) {
      doc = cfg_write_permissions(&arena, doc, cfg_ov->disabled_user_signup, cfg_ov->disabled_user_deletion);
    } else if (perms_changed) {
      doc = cfg_write_permissions(&arena, doc, current.disabled_user_signup, current.disabled_user_deletion);
    }
    if (pw_ov != NULL) {
      const femu_json_val_t *pol = cfg_seed_pw_policy_obj_json(&arena, &pw_ov->policy);
      doc = pol != NULL ? cj_setc(&arena, doc, "passwordPolicyConfig", pol) : NULL;
    }
    if (src_sim != NULL) doc = cj_setc(&arena, doc, "quotaSimulation", src_sim);
    femu_slice_t text = cj_text(&arena, doc);
    ok = !arena.allocation_failed && text.ptr != NULL &&
         femu_btree_upsert(store, CFG_S(kAuthDocKey), text, NULL) == FEMU_STORE_OK;
  }
  if (ok && svc->profile.auth_tenant_seed_count > 0U) {
    ok = femu_auth_seed_tenants(svc, project, store, svc->auth_seed_clock_ns, &arena);
  }
  if (ok && (svc->profile.auth_provider_oidc_present || svc->profile.auth_provider_saml_present)) {
    ok = femu_auth_seed_providers(svc, store, &arena);
  }
  femu_arena_destroy(&arena);
  return ok;
}

bool femu_auth_seed_session_config(const femu_services_t *svc, femu_cow_btree_t *store) {
  return femu_auth_seed_session_config_for(svc, femu_slice_from_bytes(NULL, 0U), store);
}

auth_mfa_config_t auth_load_mfa_config(const femu_services_t *svc) {
  auth_mfa_config_t config;
  memset(&config, 0, sizeof(config));
  femu_slice_t stored;
  if (!femu_btree_get(&svc->auth_store, femu_slice_from_cstr(kAuthMfaConfigKey), &stored)) {
    /* Nothing written yet: the daemon's seed (`effective_auth_mfa`), SMS and TOTP under the configured state, the
     * TOTP window left to the store's default; none where the profile seeds none. */
    femu_mfa_state_t seed = femu_profile_effective_mfa_state(&svc->profile);
    if (seed == FEMU_MFA_STATE_UNSET) return config;
    config.state = seed == FEMU_MFA_STATE_MANDATORY ? AUTH_MFA_MANDATORY
                                                    : (seed == FEMU_MFA_STATE_ENABLED ? AUTH_MFA_ENABLED : AUTH_MFA_DISABLED);
    bool explicit = svc->profile.auth_mfa_seed_from_file;
    config.phone_sms = explicit ? svc->profile.auth_mfa_phone_sms : true;
    config.has_totp = explicit ? svc->profile.auth_mfa_has_totp : true;
    config.totp_state = explicit ? (auth_mfa_state_t)svc->profile.auth_mfa_totp_state : AUTH_MFA_ENABLED;
    config.adjacent_intervals = explicit ? svc->profile.auth_mfa_totp_window : FEMU_AUTH_ADJACENT_UNSET;
    return config;
  }
  if (stored.len == 5U && stored.ptr[0] <= 2U && stored.ptr[3] <= 2U &&
      (stored.ptr[4] <= FEMU_AUTH_MAX_ADJACENT_INTERVALS || stored.ptr[4] == FEMU_AUTH_ADJACENT_UNSET)) {
    config.state = (auth_mfa_state_t)stored.ptr[0];
    config.phone_sms = stored.ptr[1] != 0U;
    config.has_totp = stored.ptr[2] != 0U;
    config.totp_state = (auth_mfa_state_t)stored.ptr[3];
    config.adjacent_intervals = stored.ptr[4];
  }
  return config;
}

auth_sign_in_switches_t auth_load_sign_in_switches(const femu_services_t *svc, femu_arena_t *arena) {
  femu_slice_t stored;
  if (!femu_btree_get(&svc->auth_store, femu_slice_from_cstr(kAuthDocKey), &stored)) {
    const femu_profile_t *p = &svc->profile;
    bool use_signin = !svc->auth_named_project_active;
    femu_slice_t active_proj = svc->auth_active_project.len > 0U ? svc->auth_active_project : svc->project_id;
    const femu_auth_config_override_t *proj_ov =
        cfg_find_config_override(p, active_proj, femu_slice_from_bytes(NULL, 0U));
    bool dis_signup = (proj_ov != NULL && proj_ov->has_client_permissions)
                          ? proj_ov->disabled_user_signup
                          : (p->auth_client_permissions_explicit && p->auth_disable_user_signup);
    bool dis_deletion = (proj_ov != NULL && proj_ov->has_client_permissions)
                            ? proj_ov->disabled_user_deletion
                            : (p->auth_client_permissions_explicit && p->auth_disable_user_deletion);
    auth_sign_in_switches_t s = {
        use_signin && p->auth_signin_email_enabled != FEMU_TRISTATE_UNSET ? p->auth_signin_email_enabled == FEMU_TRISTATE_TRUE : true,
        use_signin && p->auth_signin_password_required != FEMU_TRISTATE_UNSET ? p->auth_signin_password_required == FEMU_TRISTATE_TRUE : false,
        use_signin && p->auth_signin_anonymous_enabled != FEMU_TRISTATE_UNSET ? p->auth_signin_anonymous_enabled == FEMU_TRISTATE_TRUE : true,
        use_signin && p->auth_signin_phone_enabled != FEMU_TRISTATE_UNSET ? p->auth_signin_phone_enabled == FEMU_TRISTATE_TRUE : true,
        dis_signup,
        dis_deletion,
    };
    return s;
  }
  const femu_json_val_t *doc = cfg_load_doc(svc, arena);
  if (doc == NULL || arena->allocation_failed) {
    auth_sign_in_switches_t closed = {false, true, false, false, true, true};
    return closed;
  }
  auth_sign_in_switches_t s = {true, false, true, true, false, false};
  s.email_enabled = cfg_doc_switch(doc, "email", "enabled", true);
  s.password_required = cfg_doc_switch(doc, "email", "passwordRequired", false);
  s.anonymous_enabled = cfg_doc_switch(doc, "anonymous", "enabled", true);
  s.phone_enabled = cfg_doc_switch(doc, "phoneNumber", "enabled", true);
  const femu_json_val_t *perm = cj_get(doc, "permissions");
  const femu_json_val_t *su = cj_get(perm, "disabledUserSignup");
  const femu_json_val_t *de = cj_get(perm, "disabledUserDeletion");
  s.disabled_user_signup = su != NULL && su->kind == FEMU_JSON_BOOL && su->u.bool_val;
  s.disabled_user_deletion = de != NULL && de->kind == FEMU_JSON_BOOL && de->u.bool_val;
  return s;
}

bool auth_test_phone_code(const femu_services_t *svc, femu_slice_t phone, femu_arena_t *arena, femu_slice_t *out_code) {
  femu_slice_t stored;
  if (!femu_btree_get(&svc->auth_store, femu_slice_from_cstr(kAuthDocKey), &stored)) {
    if (svc->auth_named_project_active || !svc->profile.auth_signin_test_phones_present) return false;
    for (uint8_t i = 0U; i < svc->profile.auth_signin_test_phone_count; i++) {
      if (femu_slice_eq(phone, CFG_S(svc->profile.auth_signin_test_phones[i].phone))) {
        *out_code = svc->profile.auth_signin_test_phones[i].code;
        return true;
      }
    }
    return false;
  }
  const femu_json_val_t *doc = cfg_load_doc(svc, arena);
  if (doc == NULL || arena->allocation_failed) return false;
  const femu_json_val_t *numbers = cj_get(cj_get(cj_get(doc, "signIn"), "phoneNumber"), "testPhoneNumbers");
  const femu_json_val_t *code = cj_is_obj(numbers) ? femu_json_object_get(numbers, phone) : NULL;
  if (code == NULL || code->kind != FEMU_JSON_STRING) return false;
  *out_code = code->u.str_val;
  return true;
}

bool auth_config_allows_tenants(const femu_services_t *svc, femu_arena_t *arena) {
  return cfg_doc_allows_tenants(cfg_load_doc(svc, arena));
}

/* --- The Body as Proto3 JSON (`config_proto.rs`) --- */

typedef enum {
  PK_MSG,
  PK_LIST,
  PK_MAP,
  PK_ENUM,
  PK_BOOL,
  PK_INT32,
  PK_INT64,
  PK_FLOAT,
  PK_STR,
  PK_TEXT,
  PK_OPAQUE
} cfg_kind_tag_t;

typedef struct cfg_field cfg_field_t;

typedef struct cfg_kind {
  cfg_kind_tag_t tag;
  const cfg_field_t *fields; /* PK_MSG */
  size_t field_count;
  const struct cfg_kind *inner; /* PK_LIST, PK_MAP */
  const char *enum_name;        /* PK_ENUM */
  const char *const *enum_values;
  size_t enum_count;
} cfg_kind_t;

struct cfg_field {
  const char *json;
  const char *proto;
  const cfg_kind_t *kind;
  bool read_only;
  const char *oneof;
};

#define CFG_N(a) (sizeof(a) / sizeof((a)[0]))
#define CFG_MSG(fields) {PK_MSG, fields, CFG_N(fields), NULL, NULL, NULL, 0U}
#define CFG_ENUM(name, values) {PK_ENUM, NULL, 0U, NULL, name, values, CFG_N(values)}

static const cfg_kind_t kKBool = {PK_BOOL, NULL, 0U, NULL, NULL, NULL, 0U};
static const cfg_kind_t kKInt32 = {PK_INT32, NULL, 0U, NULL, NULL, NULL, 0U};
static const cfg_kind_t kKInt64 = {PK_INT64, NULL, 0U, NULL, NULL, NULL, 0U};
static const cfg_kind_t kKFloat = {PK_FLOAT, NULL, 0U, NULL, NULL, NULL, 0U};
static const cfg_kind_t kKStr = {PK_STR, NULL, 0U, NULL, NULL, NULL, 0U};
static const cfg_kind_t kKText = {PK_TEXT, NULL, 0U, NULL, NULL, NULL, 0U};
static const cfg_kind_t kKOpaque = {PK_OPAQUE, NULL, 0U, NULL, NULL, NULL, 0U};
static const cfg_kind_t kKStrList = {PK_LIST, NULL, 0U, &kKStr, NULL, NULL, 0U};
static const cfg_kind_t kKStrMap = {PK_MAP, NULL, 0U, &kKStr, NULL, NULL, 0U};

static const cfg_field_t kPermissions[] = {
    {"disabledUserSignup", "disabled_user_signup", &kKBool, false, NULL},
    {"disabledUserDeletion", "disabled_user_deletion", &kKBool, false, NULL},
};
static const cfg_kind_t kKPermissions = CFG_MSG(kPermissions);
static const cfg_field_t kClient[] = {
    {"apiKey", "api_key", &kKStr, true, NULL},
    {"firebaseSubdomain", "firebase_subdomain", &kKStr, true, NULL},
    {"permissions", "permissions", &kKPermissions, false, NULL},
};
static const cfg_kind_t kKClient = CFG_MSG(kClient);
static const cfg_field_t kStrength[] = {
    {"minPasswordLength", "min_password_length", &kKInt32, false, NULL},
    {"maxPasswordLength", "max_password_length", &kKInt32, false, NULL},
    {"containsLowercaseCharacter", "contains_lowercase_character", &kKBool, false, NULL},
    {"containsUppercaseCharacter", "contains_uppercase_character", &kKBool, false, NULL},
    {"containsNumericCharacter", "contains_numeric_character", &kKBool, false, NULL},
    {"containsNonAlphanumericCharacter", "contains_non_alphanumeric_character", &kKBool, false, NULL},
};
static const cfg_kind_t kKStrength = CFG_MSG(kStrength);
static const cfg_field_t kPolicyVersion[] = {
    {"customStrengthOptions", "custom_strength_options", &kKStrength, false, NULL},
    {"schemaVersion", "schema_version", &kKInt32, true, NULL},
};
static const cfg_kind_t kKPolicyVersion = CFG_MSG(kPolicyVersion);
static const cfg_kind_t kKPolicyVersions = {PK_LIST, NULL, 0U, &kKPolicyVersion, NULL, NULL, 0U};
static const char *const kPolicyStates[] = {"PASSWORD_POLICY_ENFORCEMENT_STATE_UNSPECIFIED", "OFF", "ENFORCE"};
static const cfg_kind_t kKPolicyState = CFG_ENUM("PasswordPolicyConfig.PasswordPolicyEnforcementState", kPolicyStates);
static const cfg_field_t kPolicy[] = {
    {"passwordPolicyEnforcementState", "password_policy_enforcement_state", &kKPolicyState, false, NULL},
    {"passwordPolicyVersions", "password_policy_versions", &kKPolicyVersions, false, NULL},
    {"forceUpgradeOnSignin", "force_upgrade_on_signin", &kKBool, false, NULL},
    {"lastUpdateTime", "last_update_time", &kKText, true, NULL},
};
static const cfg_kind_t kKPolicy = CFG_MSG(kPolicy);
static const cfg_field_t kEmail[] = {
    {"enabled", "enabled", &kKBool, false, NULL},
    {"passwordRequired", "password_required", &kKBool, false, NULL},
};
static const cfg_kind_t kKEmail = CFG_MSG(kEmail);
static const cfg_field_t kPhone[] = {
    {"enabled", "enabled", &kKBool, false, NULL},
    {"testPhoneNumbers", "test_phone_numbers", &kKStrMap, false, NULL},
};
static const cfg_kind_t kKPhone = CFG_MSG(kPhone);
static const cfg_field_t kAnonymous[] = {{"enabled", "enabled", &kKBool, false, NULL}};
static const cfg_kind_t kKAnonymous = CFG_MSG(kAnonymous);
static const cfg_field_t kSignIn[] = {
    {"email", "email", &kKEmail, false, NULL},
    {"phoneNumber", "phone_number", &kKPhone, false, NULL},
    {"hashConfig", "hash_config", &kKOpaque, true, NULL},
    {"allowDuplicateEmails", "allow_duplicate_emails", &kKBool, false, NULL},
    {"anonymous", "anonymous", &kKAnonymous, false, NULL},
};
static const cfg_kind_t kKSignIn = CFG_MSG(kSignIn);
static const cfg_field_t kTemporaryQuota[] = {
    {"quota", "quota", &kKInt64, false, NULL},
    {"startTime", "start_time", &kKText, false, NULL},
    {"quotaDuration", "quota_duration", &kKText, false, NULL},
};
static const cfg_kind_t kKTemporaryQuota = CFG_MSG(kTemporaryQuota);
static const cfg_field_t kQuota[] = {
    {"signUpQuotaConfig", "sign_up_quota_config", &kKTemporaryQuota, false, NULL},
    /* fireemu's own quota simulation (fireemuOnly), configured through the same member. */
    {"quotaSimulation", "quota_simulation", &kKOpaque, false, NULL},
};
static const cfg_kind_t kKQuota = CFG_MSG(kQuota);
static const cfg_field_t kAllowByDefault[] = {{"disallowedRegions", "disallowed_regions", &kKStrList, false, NULL}};
static const cfg_kind_t kKAllowByDefault = CFG_MSG(kAllowByDefault);
static const cfg_field_t kAllowlistOnly[] = {{"allowedRegions", "allowed_regions", &kKStrList, false, NULL}};
static const cfg_kind_t kKAllowlistOnly = CFG_MSG(kAllowlistOnly);
static const cfg_field_t kSmsRegion[] = {
    {"allowByDefault", "allow_by_default", &kKAllowByDefault, false, "sms_region_policy"},
    {"allowlistOnly", "allowlist_only", &kKAllowlistOnly, false, "sms_region_policy"},
};
static const cfg_kind_t kKSmsRegion = CFG_MSG(kSmsRegion);
static const char *const kMobileDomains[] = {"DOMAIN_UNSPECIFIED", "FIREBASE_DYNAMIC_LINK_DOMAIN", "HOSTING_DOMAIN"};
static const cfg_kind_t kKMobileDomain = CFG_ENUM("MobileLinksConfig.Domain", kMobileDomains);
static const cfg_field_t kMobileLinks[] = {{"domain", "domain", &kKMobileDomain, false, NULL}};
static const cfg_kind_t kKMobileLinks = CFG_MSG(kMobileLinks);
static const char *const kRecaptchaStates[] = {"RECAPTCHA_PROVIDER_ENFORCEMENT_STATE_UNSPECIFIED", "OFF", "AUDIT", "ENFORCE"};
static const cfg_kind_t kKRecaptchaState = CFG_ENUM("RecaptchaConfig.RecaptchaProviderEnforcementState", kRecaptchaStates);
static const char *const kRecaptchaActions[] = {"RECAPTCHA_ACTION_UNSPECIFIED", "BLOCK"};
static const cfg_kind_t kKRecaptchaAction = CFG_ENUM("RecaptchaManagedRule.RecaptchaAction", kRecaptchaActions);
static const cfg_field_t kManagedRule[] = {
    {"endScore", "end_score", &kKFloat, false, NULL},
    {"action", "action", &kKRecaptchaAction, false, NULL},
};
static const cfg_kind_t kKManagedRule = CFG_MSG(kManagedRule);
static const cfg_kind_t kKManagedRules = {PK_LIST, NULL, 0U, &kKManagedRule, NULL, NULL, 0U};
static const cfg_field_t kTollFraudRule[] = {
    {"startScore", "start_score", &kKFloat, false, NULL},
    {"action", "action", &kKRecaptchaAction, false, NULL},
};
static const cfg_kind_t kKTollFraudRule = CFG_MSG(kTollFraudRule);
static const cfg_kind_t kKTollFraudRules = {PK_LIST, NULL, 0U, &kKTollFraudRule, NULL, NULL, 0U};
static const char *const kRecaptchaKeyTypes[] = {"CLIENT_TYPE_UNSPECIFIED", "WEB", "IOS", "ANDROID"};
static const cfg_kind_t kKRecaptchaKeyType = CFG_ENUM("RecaptchaKey.ClientType", kRecaptchaKeyTypes);
static const cfg_field_t kRecaptchaKey[] = {
    {"key", "key", &kKStr, false, NULL},
    {"type", "type", &kKRecaptchaKeyType, false, NULL},
};
static const cfg_kind_t kKRecaptchaKey = CFG_MSG(kRecaptchaKey);
static const cfg_kind_t kKRecaptchaKeys = {PK_LIST, NULL, 0U, &kKRecaptchaKey, NULL, NULL, 0U};
static const cfg_field_t kRecaptcha[] = {
    {"emailPasswordEnforcementState", "email_password_enforcement_state", &kKRecaptchaState, false, NULL},
    {"phoneEnforcementState", "phone_enforcement_state", &kKRecaptchaState, false, NULL},
    {"managedRules", "managed_rules", &kKManagedRules, false, NULL},
    {"recaptchaKeys", "recaptcha_keys", &kKRecaptchaKeys, false, NULL},
    {"useAccountDefender", "use_account_defender", &kKBool, false, NULL},
    {"useSmsBotScore", "use_sms_bot_score", &kKBool, false, NULL},
    {"useSmsTollFraudProtection", "use_sms_toll_fraud_protection", &kKBool, false, NULL},
    {"tollFraudManagedRules", "toll_fraud_managed_rules", &kKTollFraudRules, false, NULL},
};
static const cfg_kind_t kKRecaptcha = CFG_MSG(kRecaptcha);
static const cfg_field_t kRequestLogging[] = {{"enabled", "enabled", &kKBool, false, NULL}};
static const cfg_kind_t kKRequestLogging = CFG_MSG(kRequestLogging);
static const cfg_field_t kMonitoring[] = {{"requestLogging", "request_logging", &kKRequestLogging, false, NULL}};
static const cfg_kind_t kKMonitoring = CFG_MSG(kMonitoring);
static const cfg_field_t kMultiTenant[] = {
    {"allowTenants", "allow_tenants", &kKBool, false, NULL},
    {"defaultTenantLocation", "default_tenant_location", &kKStr, false, NULL},
};
static const cfg_kind_t kKMultiTenant = CFG_MSG(kMultiTenant);
static const char *const kSubtypes[] = {"SUBTYPE_UNSPECIFIED", "IDENTITY_PLATFORM", "FIREBASE_AUTH"};
static const cfg_kind_t kKSubtype = CFG_ENUM("Config.Subtype", kSubtypes);
static const cfg_field_t kEmailPrivacy[] = {
    {"enableImprovedEmailPrivacy", "enable_improved_email_privacy", &kKBool, false, NULL},
};
static const cfg_kind_t kKEmailPrivacy = CFG_MSG(kEmailPrivacy);
static const cfg_field_t kConfig[] = {
    {"name", "name", &kKStr, true, NULL},
    {"signIn", "sign_in", &kKSignIn, false, NULL},
    {"notification", "notification", &kKOpaque, false, NULL},
    {"quota", "quota", &kKQuota, false, NULL},
    {"monitoring", "monitoring", &kKMonitoring, false, NULL},
    {"multiTenant", "multi_tenant", &kKMultiTenant, false, NULL},
    {"authorizedDomains", "authorized_domains", &kKStrList, false, NULL},
    {"subtype", "subtype", &kKSubtype, true, NULL},
    {"client", "client", &kKClient, false, NULL},
    {"mfa", "mfa", &kKOpaque, false, NULL},
    {"blockingFunctions", "blocking_functions", &kKOpaque, false, NULL},
    {"smsRegionConfig", "sms_region_config", &kKSmsRegion, false, NULL},
    {"defaultHostingSite", "default_hosting_site", &kKStr, true, NULL},
    {"emailPrivacyConfig", "email_privacy_config", &kKEmailPrivacy, false, NULL},
    {"passwordPolicyConfig", "password_policy_config", &kKPolicy, false, NULL},
    {"recaptchaConfig", "recaptcha_config", &kKRecaptcha, false, NULL},
    {"mobileLinksConfig", "mobile_links_config", &kKMobileLinks, false, NULL},
    {"autodeleteAnonymousUsers", "autodelete_anonymous_users", &kKBool, false, NULL},
};
static const cfg_kind_t kKConfig = CFG_MSG(kConfig);

/* `invalid_value`: "Invalid value at '{path}' ({kind}), {value}". */
static bool cfg_fail_invalid_value(cfg_err_t *e, femu_arena_t *arena, femu_slice_t path, femu_slice_t kind, const femu_json_val_t *value) {
  femu_slice_t text = cj_text(arena, value);
  e->field = path;
  e->message = femu_google_description(arena, FEMU_GOOGLE_INVALID, path, kind, FEMU_GOOGLE_LITERAL, text);
  e->kind = e->message.ptr != NULL && text.ptr != NULL ? CFG_ERR_VIOLATION : CFG_ERR_OOM;
  return false;
}

static bool cfg_fail_violation(cfg_err_t *e, femu_slice_t field, femu_slice_t message) {
  e->field = field;
  e->message = message;
  e->kind = message.ptr != NULL ? CFG_ERR_VIOLATION : CFG_ERR_OOM;
  return false;
}

/* `parse_bool`: literals, and text or numbers production reads as one. */
static bool cfg_parse_bool(const femu_json_val_t *v, bool *out) {
  if (v->kind == FEMU_JSON_BOOL) {
    *out = v->u.bool_val;
    return true;
  }
  if (v->kind == FEMU_JSON_INT64) {
    *out = v->u.int64_val != 0;
    return true;
  }
  if (v->kind == FEMU_JSON_DOUBLE) {
    *out = v->u.double_val != 0.0;
    return true;
  }
  if (v->kind != FEMU_JSON_STRING || v->u.str_val.len > 5U) return false;
  char low[8] = {0};
  for (size_t i = 0U; i < v->u.str_val.len; i++) {
    uint8_t c = v->u.str_val.ptr[i];
    low[i] = (char)((c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c);
  }
  static const char *const kTrue[] = {"true", "yes", "1", "t", "y"};
  static const char *const kFalse[] = {"false", "no", "0", "f", "n", ""};
  for (size_t i = 0U; i < CFG_N(kTrue); i++) {
    if (strcmp(low, kTrue[i]) == 0) {
      *out = true;
      return true;
    }
  }
  for (size_t i = 0U; i < CFG_N(kFalse); i++) {
    if (strcmp(low, kFalse[i]) == 0) {
      *out = false;
      return true;
    }
  }
  return false;
}

static bool cfg_is_ascii_ws(uint8_t c) {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

/* Rust's `str::parse::<i64>` of trimmed text: an optional sign and decimal digits. */
static bool cfg_parse_i64_text(femu_slice_t s, int64_t *out) {
  size_t a = 0U, b = s.len;
  while (a < b && cfg_is_ascii_ws(s.ptr[a])) a++;
  while (b > a && cfg_is_ascii_ws(s.ptr[b - 1U])) b--;
  bool neg = false;
  if (a < b && (s.ptr[a] == '+' || s.ptr[a] == '-')) {
    neg = s.ptr[a] == '-';
    a++;
  }
  if (a == b) return false;
  uint64_t mag = 0U;
  for (size_t i = a; i < b; i++) {
    uint8_t c = s.ptr[i];
    if (c < '0' || c > '9') return false;
    uint64_t d = (uint64_t)(c - '0');
    if (mag > (UINT64_MAX - d) / 10U) return false;
    mag = mag * 10U + d;
  }
  if (neg ? mag > (uint64_t)INT64_MAX + 1U : mag > (uint64_t)INT64_MAX) return false;
  *out = neg ? (mag == (uint64_t)INT64_MAX + 1U ? INT64_MIN : -(int64_t)mag) : (int64_t)mag;
  return true;
}

/* `parse_integer`: an integer, an integral float within i64, or decimal text; 32 bits when `bits32`. */
static bool cfg_parse_integer(const femu_json_val_t *v, bool bits32, int64_t *out) {
  int64_t n;
  if (v->kind == FEMU_JSON_INT64) {
    n = v->u.int64_val;
  } else if (v->kind == FEMU_JSON_DOUBLE) {
    double f = v->u.double_val;
    if (f != floor(f) || !(fabs(f) < 9.2e18)) return false;
    n = (int64_t)f;
  } else if (v->kind == FEMU_JSON_STRING) {
    if (!cfg_parse_i64_text(v->u.str_val, &n)) return false;
  } else {
    return false;
  }
  if (bits32 && (n < INT32_MIN || n > INT32_MAX)) return false;
  *out = n;
  return true;
}

/* Rust's `str::parse::<f64>` of text that is a decimal number (`inf` and `nan` read as JSON null, as `json!` writes
 * them). */
static bool cfg_parse_float_text(femu_slice_t s, femu_arena_t *arena, const femu_json_val_t **out) {
  if (s.len == 0U) return false;
  char *buf = (char *)femu_arena_alloc(arena, s.len + 1U);
  if (buf == NULL) return false;
  memcpy(buf, s.ptr, s.len);
  buf[s.len] = 0;
  for (size_t i = 0U; i < s.len; i++) {
    char c = buf[i];
    bool ok = (c >= '0' && c <= '9') || c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-';
    if (!ok) {
      /* Rust reads `inf`, `infinity` and `nan` in any case, signed or not; `json!` writes them as null. */
      static const char *const kWords[] = {"inf", "infinity", "nan"};
      size_t at = (buf[0] == '+' || buf[0] == '-') ? 1U : 0U;
      for (size_t k = 0U; k < CFG_N(kWords); k++) {
        bool same = s.len - at == strlen(kWords[k]);
        for (size_t j = 0U; same && j < s.len - at; j++) {
          char lc = buf[at + j];
          if (lc >= 'A' && lc <= 'Z') lc = (char)(lc + ('a' - 'A'));
          same = lc == kWords[k][j];
        }
        if (same) {
          *out = cj_new(arena, FEMU_JSON_NULL);
          return *out != NULL;
        }
      }
      return false;
    }
  }
  char *end = NULL;
  double d = strtod(buf, &end);
  if (end == NULL || *end != 0 || end == buf) return false;
  femu_json_val_t *v = cj_new(arena, isfinite(d) ? FEMU_JSON_DOUBLE : FEMU_JSON_NULL);
  if (v != NULL && isfinite(d)) v->u.double_val = d;
  *out = v;
  return v != NULL;
}

static femu_slice_t cfg_child_path(femu_arena_t *arena, femu_slice_t path, femu_slice_t child, bool map) {
  femu_google_buf_t b = {femu_arena_alloc(arena, path.len + child.len + 3), path.len + child.len + 2, 0};
  if (!b.data || !femu_google_field(&b, path)) return (femu_slice_t){0};
  if (!(map ? femu_google_map_key(&b, child) : femu_google_field(&b, child))) return (femu_slice_t){0};
  b.data[b.len] = 0;
  return femu_slice_from_bytes((const uint8_t *)b.data, b.len);
}

/* `check`: the value read as `kind` at `path`; `*out` NULL for JSON null (left out). */
static bool cfg_check(const femu_json_val_t *v, const cfg_kind_t *kind, femu_slice_t path, femu_arena_t *arena,
                      const femu_json_val_t **out, cfg_err_t *e, bool skip_unknown) {
  *out = NULL;
  if (v == NULL || v->kind == FEMU_JSON_NULL) return true;
  switch (kind->tag) {
    case PK_OPAQUE:
      *out = v;
      return true;
    case PK_BOOL: {
      bool b;
      if (!cfg_parse_bool(v, &b)) return cfg_fail_invalid_value(e, arena, path, CFG_S("TYPE_BOOL"), v);
      *out = cj_bool(arena, b);
      return *out != NULL || cfg_fail(e, CFG_ERR_OOM);
    }
    case PK_INT32:
    case PK_INT64: {
      int64_t n;
      if (!cfg_parse_integer(v, kind->tag == PK_INT32, &n)) {
        return cfg_fail_invalid_value(e, arena, path, CFG_S(kind->tag == PK_INT32 ? "TYPE_INT32" : "TYPE_INT64"), v);
      }
      if (kind->tag == PK_INT32) {
        *out = cj_int(arena, n);
      } else {
        char t[24];
        int len = snprintf(t, sizeof(t), "%" PRId64, n);
        *out = cj_str(arena, femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)t, (size_t)len)));
      }
      return *out != NULL || cfg_fail(e, CFG_ERR_OOM);
    }
    case PK_FLOAT:
      if (v->kind == FEMU_JSON_INT64 || v->kind == FEMU_JSON_DOUBLE) {
        *out = v;
        return true;
      }
      if (v->kind == FEMU_JSON_STRING && cfg_parse_float_text(v->u.str_val, arena, out)) return true;
      return cfg_fail_invalid_value(e, arena, path, CFG_S("TYPE_FLOAT"), v);
    case PK_STR:
    case PK_TEXT:
      if (v->kind == FEMU_JSON_STRING) {
        *out = v;
        return true;
      }
      if (v->kind == FEMU_JSON_INT64 || v->kind == FEMU_JSON_UINT64 || v->kind == FEMU_JSON_DOUBLE ||
          v->kind == FEMU_JSON_BOOL) {
        *out = cj_str(arena, cj_text(arena, v));
        return *out != NULL || cfg_fail(e, CFG_ERR_OOM);
      }
      return cfg_fail_invalid_value(e, arena, path, CFG_S("TYPE_STRING"), v);
    case PK_ENUM:
      if (v->kind == FEMU_JSON_STRING) {
        for (size_t i = 0U; i < kind->enum_count; i++) {
          if (femu_auth_text_is(v->u.str_val.ptr, v->u.str_val.len, (const uint8_t *)kind->enum_values[i], strlen(kind->enum_values[i]))) {
            *out = v;
            return true;
          }
        }
      }
      {
        femu_slice_t parts[] = {CFG_S("type.googleapis.com/google.cloud.identitytoolkit.admin.v2."), CFG_S(kind->enum_name)};
        return cfg_fail_invalid_value(e, arena, path, cfg_concat(arena, parts, 2U), v);
      }
    case PK_LIST: {
      if (v->kind != FEMU_JSON_ARRAY) {
        return cfg_fail_violation(e, path, femu_google_description(arena, FEMU_GOOGLE_INVALID, path, CFG_S(""),
                                                                   FEMU_GOOGLE_LITERAL, CFG_S("Proto field is repeated but value is not a list")));
      }
      size_t n = v->u.array_val.count;
      const femu_json_val_t **items = (const femu_json_val_t **)femu_arena_alloc(arena, (n + 1U) * sizeof(*items));
      if (items == NULL) return cfg_fail(e, CFG_ERR_OOM);
      size_t kept = 0U;
      for (size_t i = 0U; i < n; i++) {
        const femu_json_val_t *item;
        char index[32];
        femu_google_buf_t b = {index, sizeof(index), 0};
        (void)femu_google_index(&b, i, false);
        femu_slice_t parts[] = {path, femu_slice_from_bytes((const uint8_t *)index, b.len)};
        if (!cfg_check(&v->u.array_val.items[i], kind->inner, cfg_concat(arena, parts, 2), arena, &item, e, skip_unknown)) return false;
        if (item != NULL) items[kept++] = item;
      }
      *out = cj_arr(arena, items, kept);
      return *out != NULL || cfg_fail(e, CFG_ERR_OOM);
    }
    case PK_MAP: {
      if (v->kind != FEMU_JSON_OBJECT) return cfg_fail_invalid_value(e, arena, path, CFG_S("map"), v);
      const femu_json_val_t *obj = cj_obj(arena);
      for (size_t i = 0U; obj != NULL && i < v->u.object_val.count; i++) {
        const femu_json_member_t *m = &v->u.object_val.members[i];
        const femu_json_val_t *item;
        if (!cfg_check(m->value, kind->inner, cfg_child_path(arena, path, m->key, true), arena, &item, e, skip_unknown)) return false;
        if (item != NULL) obj = cj_set(arena, obj, m->key, item);
      }
      *out = obj;
      return obj != NULL || cfg_fail(e, CFG_ERR_OOM);
    }
    case PK_MSG: {
      if (v->kind != FEMU_JSON_OBJECT) {
        return cfg_fail_violation(e, path, femu_google_description(arena, FEMU_GOOGLE_INVALID, path, CFG_S(""),
                                                                   FEMU_GOOGLE_LITERAL, CFG_S("Starting a message with a scalar")));
      }
      const femu_json_val_t *obj = cj_obj(arena);
      const char *oneofs[4];
      size_t oneof_count = 0U;
      for (size_t i = 0U; obj != NULL && i < v->u.object_val.count; i++) {
        const femu_json_member_t *m = &v->u.object_val.members[i];
        const cfg_field_t *field = NULL;
        for (size_t k = 0U; field == NULL && k < kind->field_count; k++) {
          if (femu_auth_text_is(m->key.ptr, m->key.len, (const uint8_t *)kind->fields[k].json, strlen(kind->fields[k].json)) || femu_auth_text_is(m->key.ptr, m->key.len, (const uint8_t *)kind->fields[k].proto, strlen(kind->fields[k].proto))) field = &kind->fields[k];
        }
        if (field == NULL && skip_unknown) continue;
        if (field == NULL) {
          return cfg_fail_violation(e, path, femu_google_description(arena, FEMU_GOOGLE_UNKNOWN, path, CFG_S(""), FEMU_GOOGLE_RAW, m->key));
        }
        if (field->oneof != NULL && !cj_is_null(m->value)) {
          for (size_t k = 0U; k < oneof_count; k++) {
            if (strcmp(oneofs[k], field->oneof) == 0) {
              return cfg_fail_violation(e, path, femu_google_description(arena, FEMU_GOOGLE_ONEOF, path, CFG_S(field->oneof), FEMU_GOOGLE_LITERAL, m->key));
            }
          }
          if (oneof_count < CFG_N(oneofs)) oneofs[oneof_count++] = field->oneof;
        }
        const femu_json_val_t *checked;
        if (!cfg_check(m->value, field->kind, cfg_child_path(arena, path, CFG_S(field->proto), false), arena, &checked, e, skip_unknown)) return false;
        if (field->read_only || checked == NULL) continue;
        obj = cj_setc(arena, obj, field->json, checked);
      }
      *out = obj;
      return obj != NULL || cfg_fail(e, CFG_ERR_OOM);
    }
  }
  return cfg_fail(e, CFG_ERR_INVALID);
}

/* `keypad_number`: letters read as the digits of a phone keypad. */
static femu_slice_t cfg_keypad_number(femu_arena_t *arena, femu_slice_t number) {
  static const char kKeypad[] = "22233344455566677778889999";
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, number.len + 1U);
  if (buf == NULL) return femu_slice_from_bytes(NULL, 0U);
  for (size_t i = 0U; i < number.len; i++) {
    uint8_t c = number.ptr[i];
    uint8_t low = (c >= 'A' && c <= 'Z') ? (uint8_t)(c + 32U) : c;
    buf[i] = (low >= 'a' && low <= 'z') ? (uint8_t)kKeypad[low - 'a'] : c;
  }
  return femu_slice_from_bytes(buf, number.len);
}

/* `parse_config_body`: the body production stores (read-only members dropped, loose scalars read as their fields'
 * types, test phone numbers in keypad digits), or its refusal. */
static const femu_json_val_t *cfg_parse_config_body(const femu_json_val_t *body, femu_arena_t *arena, cfg_err_t *e) {
  if (!cj_is_obj(body)) {
    cfg_fail_violation(e, femu_slice_from_bytes(NULL, 0U),
                       femu_google_description(arena, FEMU_GOOGLE_ROOT, CFG_S(""), CFG_S(""), FEMU_GOOGLE_RAW, CFG_S("")));
    return NULL;
  }
  const femu_json_val_t *parsed;
  if (!cfg_check(body, &kKConfig, CFG_S("config"), arena, &parsed, e, false)) return NULL;
  const femu_slice_t seg[] = {CFG_S("signIn"), CFG_S("phoneNumber"), CFG_S("testPhoneNumbers")};
  const femu_json_val_t *numbers = cj_lookup(parsed, seg, 3U);
  if (cj_is_obj(numbers)) {
    const femu_json_val_t *converted = cj_obj(arena);
    for (size_t i = 0U; converted != NULL && i < numbers->u.object_val.count; i++) {
      femu_slice_t key = cfg_keypad_number(arena, numbers->u.object_val.members[i].key);
      converted = key.ptr != NULL ? cj_set(arena, converted, key, numbers->u.object_val.members[i].value) : NULL;
    }
    bool ok = true;
    parsed = converted != NULL ? cj_put(arena, parsed, seg, 3U, converted, &ok) : NULL;
  }
  if (parsed == NULL) cfg_fail(e, CFG_ERR_OOM);
  return parsed;
}

/* The deepest mask path taken below a member this module does not model (`MAX_PATH_DEPTH`). */
#define CFG_MAX_PATH_DEPTH 8U

/* `known_writable_path`: an unknown or read-only path in an update mask is ignored, as production ignores it. */
static bool cfg_known_writable_path(femu_slice_t path) {
  cfg_path_t p;
  if (!cfg_split(path, &p)) return false;
  const cfg_kind_t *kind = &kKConfig;
  for (size_t i = 0U; i < p.count; i++) {
    const cfg_field_t *field = NULL;
    for (size_t k = 0U; field == NULL && k < kind->field_count; k++) {
      if (femu_auth_text_is(p.seg[i].ptr, p.seg[i].len, (const uint8_t *)kind->fields[k].json, strlen(kind->fields[k].json)) || femu_auth_text_is(p.seg[i].ptr, p.seg[i].len, (const uint8_t *)kind->fields[k].proto, strlen(kind->fields[k].proto))) field = &kind->fields[k];
    }
    if (field == NULL || field->read_only) return false;
    if (field->kind->tag == PK_MSG) {
      kind = field->kind;
      continue;
    }
    if (field->kind->tag == PK_OPAQUE || field->kind->tag == PK_MAP) return p.count <= CFG_MAX_PATH_DEPTH;
    return i + 1U == p.count;
  }
  return true;
}

/* --- Stored Members (`project_config.rs`) --- */

#define CFG_RSQUO "\xE2\x80\x99"

static const char kResetBody[] =
    "<p>Hello,</p>\n<p>Follow this link to reset your %APP_NAME% password for your %EMAIL% account.</p>\n"
    "<p><a href='%LINK%'>%LINK%</a></p>\n<p>If you didn" CFG_RSQUO
    "t ask to reset your password, you can ignore this email.</p>\n<p>Thanks,</p>\n<p>Your %APP_NAME% team</p>";
static const char kVerifyBody[] =
    "<p>Hello %DISPLAY_NAME%,</p>\n<p>Follow this link to verify your email address.</p>\n"
    "<p><a href='%LINK%'>%LINK%</a></p>\n<p>If you didn" CFG_RSQUO
    "t ask to verify this address, you can ignore this email.</p>\n<p>Thanks,</p>\n<p>Your %APP_NAME% team</p>";
static const char kChangeBody[] =
    "<p>Hello %DISPLAY_NAME%,</p>\n<p>Your sign-in email for %APP_NAME% was changed to %NEW_EMAIL%.</p>\n"
    "<p>If you didn" CFG_RSQUO
    "t ask to change your email, follow this link to reset your sign-in email.</p>\n"
    "<p><a href='%LINK%'>%LINK%</a></p>\n<p>Thanks,</p>\n<p>Your %APP_NAME% team</p>";
static const char kRevertBody[] =
    "<p>Hello %DISPLAY_NAME%,</p>\n<p>Your account in %APP_NAME% has been updated with %SECOND_FACTOR% for 2-step "
    "verification.</p>\n<p>If you didn't add this 2-step verification, click the link below to remove it.</p>\n"
    "<p><a href='%LINK%'>%LINK%</a></p>\n<p>Thanks,</p>\n<p>Your %APP_NAME% team</p>";

typedef struct {
  const char *name;
  const char *subject;
  const char *body;
} cfg_template_t;

/* Production's English templates, the ones a new project reports. */
static const cfg_template_t kEnTemplates[] = {
    {"resetPasswordTemplate", "Reset your password for %APP_NAME%", kResetBody},
    {"verifyEmailTemplate", "Verify your email for %APP_NAME%", kVerifyBody},
    {"changeEmailTemplate", "Your sign-in email was changed for %APP_NAME%", kChangeBody},
    {"revertSecondFactorAdditionTemplate", "You've added 2 step verification to your %APP_NAME% account.", kRevertBody},
};
static const char kEnSms[] = "%LOGIN_CODE% is your verification code for %APP_NAME%.";

/* Production's Japanese templates (`defaultLocale` `ja`, sandbox recording 2026-09-25). */
static const cfg_template_t kJaTemplates[] = {
    {"resetPasswordTemplate", "%APP_NAME% のパスワードを再設定してください",
     "<p>お客様</p>\n<p>%APP_NAME% の %EMAIL% アカウントのパスワードをリセットするには、次のリンクをクリックしてください。</p>\n"
     "<p><a href='%LINK%'>%LINK%</a></p>\n<p>パスワードのリセットを依頼していない場合は、このメールを無視してください。</p>\n"
     "<p>よろしくお願いいたします。</p>\n<p>%APP_NAME% チーム</p>"},
    {"verifyEmailTemplate", "%APP_NAME% のメールアドレスの確認",
     "<p>%DISPLAY_NAME% 様</p>\n<p>メールアドレスを確認するには、次のリンクをクリックしてください。</p>\n"
     "<p><a href='%LINK%'>%LINK%</a></p>\n<p>このアドレスの確認を依頼していない場合は、このメールを無視してください。</p>\n"
     "<p>よろしくお願いいたします。</p>\n<p>%APP_NAME% チーム</p>"},
    {"changeEmailTemplate", "%APP_NAME% のログイン用メールアドレスが変更されました",
     "<p>%DISPLAY_NAME% 様</p>\n<p>%APP_NAME% のログイン用メールアドレスが %NEW_EMAIL% に変更されました。</p>\n"
     "<p>メールの変更を依頼していない場合は、次のリンクをクリックして、ログイン用メールアドレスをリセットしてください。</p>\n"
     "<p><a href='%LINK%'>%LINK%</a></p>\n<p>よろしくお願いいたします。</p>\n<p>%APP_NAME% チーム</p>"},
    {"revertSecondFactorAdditionTemplate", "%APP_NAME% アカウントに 2 段階認証プロセスを追加しました。",
     "<p>%DISPLAY_NAME% 様</p>\n<p>2 段階認証プロセスの %SECOND_FACTOR% で %APP_NAME% のアカウントが更新されました。</p>\n"
     "<p>この 2 段階認証プロセスを追加していない場合は、下のリンクをクリックして削除してください。</p>\n"
     "<p><a href='%LINK%'>%LINK%</a></p>\n<p>よろしくお願いいたします。</p>\n<p>%APP_NAME% チーム</p>"},
};
static const char kJaSms[] = "%APP_NAME% の確認コードは %LOGIN_CODE% です。";

/* The templates production reports and refuses to write (`TEMPLATES`). */
static const char *const kTemplateNames[] = {
    "resetPasswordTemplate", "verifyEmailTemplate", "changeEmailTemplate", "revertSecondFactorAdditionTemplate",
    "legacyResetPasswordTemplate",
};

static const femu_json_val_t *cfg_parse_text(femu_arena_t *arena, femu_slice_t text) {
  femu_json_val_t *v = cj_new(arena, FEMU_JSON_NULL);
  if (v == NULL || text.ptr == NULL || femu_json_parse(text, arena, v) != FEMU_JSON_OK) return NULL;
  return v;
}

static void cfg_put_template(femu_sbuf_t *b, const cfg_template_t *t) {
  (void)femu_sbuf_puts(b, "{\"senderLocalPart\":\"noreply\",\"subject\":");
  (void)femu_sbuf_put_json_str(b, CFG_S(t->subject));
  (void)femu_sbuf_puts(b, ",\"body\":");
  (void)femu_sbuf_put_json_str(b, CFG_S(t->body));
  (void)femu_sbuf_puts(b, ",\"bodyFormat\":\"HTML\",\"replyTo\":\"noreply\"}");
}

/* `initial_notification`: the default email and SMS templates of a new project. */
static const femu_json_val_t *cfg_initial_notification(femu_arena_t *arena, femu_slice_t project) {
  femu_slice_t text;
  femu_sbuf_t u;
  femu_sbuf_init(&u, arena, 128U + project.len);
  (void)femu_sbuf_puts(&u, "https://");
  (void)femu_sbuf_put(&u, project.ptr, project.len);
  (void)femu_sbuf_puts(&u, ".firebaseapp.com/__/auth/action");
  femu_slice_t uri;
  if (!femu_sbuf_finish_arena(&u, &uri)) return NULL;
  femu_sbuf_t c;
  femu_sbuf_init(&c, arena, 4096U);
  (void)femu_sbuf_puts(&c, "{\"sendEmail\":{\"method\":\"DEFAULT\",\"resetPasswordTemplate\":");
  cfg_put_template(&c, &kEnTemplates[0]);
  (void)femu_sbuf_puts(&c, ",\"verifyEmailTemplate\":");
  cfg_put_template(&c, &kEnTemplates[1]);
  (void)femu_sbuf_puts(&c, ",\"changeEmailTemplate\":");
  cfg_put_template(&c, &kEnTemplates[2]);
  (void)femu_sbuf_puts(&c, ",\"callbackUri\":");
  (void)femu_sbuf_put_json_str(&c, uri);
  (void)femu_sbuf_puts(&c, ",\"dnsInfo\":{\"customDomainState\":\"NOT_STARTED\",\"domainVerificationRequestTime\":"
                           "\"1970-01-01T00:00:00Z\"},\"revertSecondFactorAdditionTemplate\":");
  cfg_put_template(&c, &kEnTemplates[3]);
  (void)femu_sbuf_puts(&c, "},\"sendSms\":{\"smsTemplate\":{\"content\":");
  (void)femu_sbuf_put_json_str(&c, CFG_S(kEnSms));
  (void)femu_sbuf_puts(&c, "}},\"defaultLocale\":\"en\"}");
  if (!femu_sbuf_finish_arena(&c, &text)) return NULL;
  return cfg_parse_text(arena, text);
}

/* `initial_member`: production's initial value, or NULL for the members a new project does not report. */
static const femu_json_val_t *cfg_initial_member(femu_arena_t *arena, const char *member, femu_slice_t project) {
  if (strcmp(member, "multiTenant") == 0) return cj_obj(arena);
  if (strcmp(member, "notification") == 0) return cfg_initial_notification(arena, project);
  if (strcmp(member, "mobileLinksConfig") == 0) return cfg_parse_text(arena, CFG_S("{\"domain\":\"HOSTING_DOMAIN\"}"));
  if (strcmp(member, "smsRegionConfig") == 0) return cfg_parse_text(arena, CFG_S("{\"allowlistOnly\":{}}"));
  if (strcmp(member, "monitoring") == 0) return cfg_parse_text(arena, CFG_S("{\"requestLogging\":{}}"));
  return NULL;
}

/* `localized_notification`: the templates follow `defaultLocale` (English, or Japanese for `ja`). */
static const femu_json_val_t *cfg_localized_notification(femu_arena_t *arena, const femu_json_val_t *notification) {
  if (!cj_is_obj(notification)) return notification;
  const femu_json_val_t *locale = cj_get(notification, "defaultLocale");
  bool ja = locale != NULL && locale->kind == FEMU_JSON_STRING && femu_auth_text_is(locale->u.str_val.ptr, locale->u.str_val.len, (const uint8_t *)"ja", sizeof("ja") - 1U);
  const cfg_template_t *templates = ja ? kJaTemplates : kEnTemplates;
  const femu_json_val_t *send_email = cj_get(notification, "sendEmail");
  if (cj_is_obj(send_email)) {
    for (size_t i = 0U; send_email != NULL && i < 4U; i++) {
      const femu_json_val_t *t = cj_get(send_email, templates[i].name);
      if (!cj_is_obj(t)) continue;
      t = cj_setc(arena, t, "subject", cj_cstr(arena, templates[i].subject));
      t = t != NULL ? cj_setc(arena, t, "body", cj_cstr(arena, templates[i].body)) : NULL;
      send_email = t != NULL ? cj_setc(arena, send_email, templates[i].name, t) : NULL;
    }
    notification = send_email != NULL ? cj_setc(arena, notification, "sendEmail", send_email) : NULL;
  }
  const femu_slice_t content[] = {CFG_S("sendSms"), CFG_S("smsTemplate"), CFG_S("content")};
  const femu_json_val_t *sms = cj_get(notification, "sendSms");
  const femu_json_val_t *tmpl = cj_get(sms, "smsTemplate");
  if (cj_is_obj(tmpl) && femu_json_object_get(tmpl, content[2]) != NULL) {
    bool ok = true;
    notification = cj_put(arena, notification, content, 3U, cj_cstr(arena, ja ? kJaSms : kEnSms), &ok);
  }
  return notification;
}

/* `member_value`: as written, else its initial value. */
static const femu_json_val_t *cfg_member_value(femu_arena_t *arena, const femu_json_val_t *members, const char *member, femu_slice_t project) {
  const femu_json_val_t *v = cj_get(members, member);
  if (v == NULL) v = cfg_initial_member(arena, member, project);
  if (strcmp(member, "notification") == 0) v = cfg_localized_notification(arena, v);
  return v;
}

static const char *const kRecaptchaPhoneSide[] = {"phoneEnforcementState", "useSmsBotScore", "useSmsTollFraudProtection"};

/* `recaptcha_phone_side`: what a masked clear leaves of the reCAPTCHA config. */
static const femu_json_val_t *cfg_recaptcha_phone_side(femu_arena_t *arena, const femu_json_val_t *config) {
  const femu_json_val_t *out = cj_obj(arena);
  for (size_t i = 0U; out != NULL && i < CFG_N(kRecaptchaPhoneSide); i++) {
    const femu_json_val_t *v = cj_get(config, kRecaptchaPhoneSide[i]);
    if (v != NULL) out = cj_setc(arena, out, kRecaptchaPhoneSide[i], v);
  }
  return out;
}

/* `with_recaptcha_phone_defaults`. */
static const femu_json_val_t *cfg_with_recaptcha_phone_defaults(femu_arena_t *arena, const femu_json_val_t *config) {
  if (!cj_is_obj(config)) return config;
  if (cj_get(config, "phoneEnforcementState") == NULL) {
    config = cj_setc(arena, config, "phoneEnforcementState", cj_cstr(arena, "RECAPTCHA_PROVIDER_ENFORCEMENT_STATE_UNSPECIFIED"));
  }
  if (config != NULL && cj_get(config, "useSmsBotScore") == NULL) config = cj_setc(arena, config, "useSmsBotScore", cj_bool(arena, false));
  if (config != NULL && cj_get(config, "useSmsTollFraudProtection") == NULL) {
    config = cj_setc(arena, config, "useSmsTollFraudProtection", cj_bool(arena, false));
  }
  return config;
}

/* `apply_stored_members`: the stored members after a PATCH's masked stored-member paths (a path below a stored
 * scalar ignored). A member masked whole takes the body's value (absent: cleared); a masked leaf takes the body's
 * leaf, or a new project's leaf when the body leaves it out. A member equal to a new project's value is unwritten.
 * Returns NULL only when the arena is exhausted. */
static const femu_json_val_t *cfg_apply_stored_members(femu_arena_t *arena,
                                                       const femu_json_val_t *members,
                                                       const femu_json_val_t *body,
                                                       const femu_slice_t *fields,
                                                       size_t field_count,
                                                       femu_slice_t project) {
  if (members == NULL) members = cj_obj(arena);
  for (size_t m = 0U; members != NULL && m < CFG_STORED_MEMBER_COUNT; m++) {
    const char *member = kStoredMembers[m];
    bool any = false, whole = false;
    for (size_t i = 0U; i < field_count; i++) {
      if (femu_auth_path_under(fields[i].ptr, fields[i].len, (const uint8_t *)member, strlen(member))) {
        any = true;
        if (femu_auth_text_is(fields[i].ptr, fields[i].len, (const uint8_t *)member, strlen(member))) whole = true;
      }
    }
    if (!any) continue;
    const femu_json_val_t *initial = cfg_initial_member(arena, member, project);
    const femu_slice_t mseg = CFG_S(member);
    const femu_json_val_t *value;
    if (whole) {
      value = cj_lookup(body, &mseg, 1U);
      if (value == NULL && strcmp(member, "recaptchaConfig") == 0) {
        /* Production's masked clear of the reCAPTCHA config keeps its phone side. */
        const femu_json_val_t *current = cfg_member_value(arena, members, member, project);
        value = current != NULL ? cfg_recaptcha_phone_side(arena, current) : NULL;
      }
    } else {
      value = cfg_member_value(arena, members, member, project);
    }
    for (size_t i = 0U; i < field_count; i++) {
      if (!femu_auth_path_under(fields[i].ptr, fields[i].len, (const uint8_t *)member, strlen(member)) || femu_auth_text_is(fields[i].ptr, fields[i].len, (const uint8_t *)member, strlen(member))) continue;
      cfg_path_t full;
      if (!cfg_split(fields[i], &full)) continue;
      const femu_json_val_t *written = cj_lookup(body, full.seg, full.count);
      const femu_json_val_t *fallback = initial != NULL ? cj_lookup(initial, full.seg + 1, full.count - 1U) : NULL;
      if (value == NULL) value = cj_obj(arena);
      if (value == NULL) return NULL;
      /* Writing one member of a oneof clears the others, as production's proto does. */
      if (written != NULL && cj_is_obj(value) && strcmp(member, "smsRegionConfig") == 0) {
        if (femu_auth_text_is(full.seg[1].ptr, full.seg[1].len, (const uint8_t *)"allowByDefault", sizeof("allowByDefault") - 1U)) value = cj_setc(arena, value, "allowlistOnly", NULL);
        else if (femu_auth_text_is(full.seg[1].ptr, full.seg[1].len, (const uint8_t *)"allowlistOnly", sizeof("allowlistOnly") - 1U)) value = cj_setc(arena, value, "allowByDefault", NULL);
        if (value == NULL) return NULL;
      }
      /* A false account defender written through a deep mask is not stored. */
      bool unset = strcmp(member, "recaptchaConfig") == 0 && full.count == 2U && femu_auth_text_is(full.seg[1].ptr, full.seg[1].len, (const uint8_t *)"useAccountDefender", sizeof("useAccountDefender") - 1U) &&
                   written != NULL && written->kind == FEMU_JSON_BOOL && !written->u.bool_val;
      bool ok = true;
      const femu_json_val_t *next = cj_put(arena, value, full.seg + 1, full.count - 1U, unset ? NULL : (written != NULL ? written : fallback), &ok);
      if (next == NULL) return NULL;
      /* A path below a stored scalar is ignored in both profiles (production ignored `notification.defaultLocale.a`;
       * firebase-tools warns and moves on). */
      if (ok) value = next;
    }
    if (strcmp(member, "recaptchaConfig") == 0 && value != NULL) value = cfg_with_recaptcha_phone_defaults(arena, value);
    bool unwritten = value == NULL || (initial != NULL && femu_json_value_eq(value, initial));
    members = cj_setc(arena, members, member, unwritten ? NULL : value);
  }
  return members;
}

/* --- Values Production Parsed but Will Not Take (`validate_values`) --- */


/* `valid_authorized_domain`: DNS labels only (PAL/CBMC-verified `femu_auth_domain_label_ok`). */
static bool cfg_valid_authorized_domain(femu_slice_t domain) {
  size_t start = 0U;
  for (size_t i = 0U; i <= domain.len; i++) {
    if (i < domain.len && domain.ptr[i] != (uint8_t)'.') continue;
    if (!femu_auth_domain_label_ok(domain.ptr, start, i)) return false;
    start = i + 1U;
  }
  return true;
}

static const char kRegionCodes[] =
    "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA "
    "CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA "
    "GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP "
    "KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS "
    "MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS "
    "RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW "
    "TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW";

static bool cfg_region_code(femu_slice_t region) {
  if (region.len != 2U) return false;
  for (size_t i = 0U; i + 1U < sizeof(kRegionCodes); i += 3U) {
    bool eq = true;
    for (size_t k = 0U; k < 2U; k++) {
      uint8_t c = region.ptr[k];
      if (c >= 'a' && c <= 'z') c = (uint8_t)(c - 32U);
      if (c != (uint8_t)kRegionCodes[i + k]) eq = false;
    }
    if (eq) return true;
  }
  return false;
}

/* `valid_score`: one of production's eleven values 0.0..=1.0. */
static bool cfg_valid_score(const femu_json_val_t *v) {
  double score;
  if (v == NULL) return false;
  if (v->kind == FEMU_JSON_INT64) score = (double)v->u.int64_val;
  else if (v->kind == FEMU_JSON_DOUBLE) score = v->u.double_val;
  else return false;
  return score >= 0.0 && score <= 1.0 && fabs(round(score * 10.0) - score * 10.0) < 1e-6;
}

static bool cfg_masked(const femu_slice_t *fields, size_t field_count, const char *member) {
  size_t n = strlen(member);
  for (size_t i = 0U; i < field_count; i++) {
    femu_slice_t f = fields[i];
    if (femu_auth_path_under(f.ptr, f.len, (const uint8_t *)member, strlen(member))) return true;
    if (f.len < n && memcmp(member, f.ptr, f.len) == 0 && member[f.len] == '.') return true;
  }
  return false;
}

static bool cfg_recaptcha_rules_ok(const femu_json_val_t *recaptcha, const char *key, const char *score_key, const char *score_message,
                                   cfg_err_t *e) {
  const femu_json_val_t *rules = cj_get(recaptcha, key);
  if (rules == NULL || rules->kind != FEMU_JSON_ARRAY) return true;
  for (size_t i = 0U; i < rules->u.array_val.count; i++) {
    const femu_json_val_t *rule = &rules->u.array_val.items[i];
    if (!cfg_valid_score(cj_get(rule, score_key))) return cfg_fail_refusal_c(e, score_message);
    const femu_json_val_t *action = cj_get(rule, "action");
    if (action == NULL || action->kind != FEMU_JSON_STRING || femu_auth_text_is(action->u.str_val.ptr, action->u.str_val.len, (const uint8_t *)"RECAPTCHA_ACTION_UNSPECIFIED", sizeof("RECAPTCHA_ACTION_UNSPECIFIED") - 1U)) {
      return cfg_fail_refusal_c(e, "INVALID_CONFIG : The action in reCAPTCHA managed rules must be set.");
    }
  }
  return true;
}

static bool cfg_validate_values(const femu_json_val_t *body, const femu_slice_t *fields, size_t field_count, bool strict,
                                femu_arena_t *arena, cfg_err_t *e) {
  if (cfg_masked(fields, field_count, "signIn.phoneNumber.testPhoneNumbers")) {
    const femu_json_val_t *numbers = cj_get(cj_get(cj_get(body, "signIn"), "phoneNumber"), "testPhoneNumbers");
    for (size_t i = 0U; cj_is_obj(numbers) && i < numbers->u.object_val.count; i++) {
      if (!femu_auth_config_phone_ok(numbers->u.object_val.members[i].key.ptr, numbers->u.object_val.members[i].key.len)) return cfg_fail_refusal_c(e, "INVALID_PHONE_NUMBER : Invalid format.");
    }
  }
  if (cfg_masked(fields, field_count, "authorizedDomains")) {
    const femu_json_val_t *domains = cj_get(body, "authorizedDomains");
    for (size_t i = 0U; domains != NULL && domains->kind == FEMU_JSON_ARRAY && i < domains->u.array_val.count; i++) {
      const femu_json_val_t *d = &domains->u.array_val.items[i];
      if (d->kind != FEMU_JSON_STRING) continue;
      if (d->u.str_val.len == 0U) return cfg_fail_refusal_c(e, "INVALID_AUTHORIZED_DOMAIN : An authorized domain is empty.");
      if (strict && !cfg_valid_authorized_domain(d->u.str_val)) {
        femu_slice_t parts[] = {CFG_S("INVALID_AUTHORIZED_DOMAIN : "), d->u.str_val, CFG_S(" should only contain the valid domain.")};
        return cfg_fail_refusal(e, cfg_concat(arena, parts, CFG_N(parts)));
      }
    }
  }
  if (!strict) return true;
  if (cfg_masked(fields, field_count, "smsRegionConfig")) {
    const femu_json_val_t *sms = cj_get(body, "smsRegionConfig");
    const femu_json_val_t *lists[] = {cj_get(cj_get(sms, "allowByDefault"), "disallowedRegions"),
                                      cj_get(cj_get(sms, "allowlistOnly"), "allowedRegions")};
    for (size_t l = 0U; l < 2U; l++) {
      for (size_t i = 0U; lists[l] != NULL && lists[l]->kind == FEMU_JSON_ARRAY && i < lists[l]->u.array_val.count; i++) {
        const femu_json_val_t *r = &lists[l]->u.array_val.items[i];
        if (r->kind == FEMU_JSON_STRING && !cfg_region_code(r->u.str_val)) {
          return cfg_fail_refusal_c(e, "INVALID_REGION_CODE : Invalid region code.");
        }
      }
    }
  }
  if (cfg_masked(fields, field_count, "recaptchaConfig")) {
    const femu_json_val_t *recaptcha = cj_get(body, "recaptchaConfig");
    if (recaptcha != NULL) {
      if (!cfg_recaptcha_rules_ok(recaptcha, "managedRules", "endScore",
                                  "INVALID_CONFIG : The end score in reCAPTCHA managed rules must be a value between 0.0 and 1.0, "
                                  "at 11 discrete values; e.g. 0.1, 0.2, 0.3, 0.4, ... 0.9, 1.0.",
                                  e) ||
          !cfg_recaptcha_rules_ok(recaptcha, "tollFraudManagedRules", "startScore",
                                  "INVALID_CONFIG : The start score in reCAPTCHA managed rules must be a value between 0.0 and "
                                  "1.0, at 11 discrete values; e.g. 0.1, 0.2, 0.3, 0.4, ... 0.9, 1.0.",
                                  e)) {
        return false;
      }
      const femu_json_val_t *state = cj_get(recaptcha, "phoneEnforcementState");
      bool phone_on = state != NULL && state->kind == FEMU_JSON_STRING &&
                      (femu_auth_text_is(state->u.str_val.ptr, state->u.str_val.len, (const uint8_t *)"AUDIT", sizeof("AUDIT") - 1U) || femu_auth_text_is(state->u.str_val.ptr, state->u.str_val.len, (const uint8_t *)"ENFORCE", sizeof("ENFORCE") - 1U));
      const femu_json_val_t *bot = cj_get(recaptcha, "useSmsBotScore");
      const femu_json_val_t *toll = cj_get(recaptcha, "useSmsTollFraudProtection");
      bool sms_flag = (bot != NULL && bot->kind == FEMU_JSON_BOOL && bot->u.bool_val) ||
                      (toll != NULL && toll->kind == FEMU_JSON_BOOL && toll->u.bool_val);
      if (sms_flag && !phone_on) {
        return cfg_fail_refusal_c(e, "INVALID_RECAPTCHA_PHONE_AUTH_CONFIGURATION : Phone auth enforcement state must be aligned "
                                     "with toll fraud or bot score enablement.");
      }
      const femu_json_val_t *keys = cj_get(recaptcha, "recaptchaKeys");
      if (keys != NULL && keys->kind == FEMU_JSON_ARRAY && keys->u.array_val.count > 0U) return cfg_fail_refusal_c(e, "INVALID_SITE_KEY");
    }
  }
  for (size_t i = 0U; i < field_count; i++) {
    for (size_t t = 0U; t < CFG_N(kTemplateNames); t++) {
      femu_slice_t parts[] = {CFG_S("notification.sendEmail."), CFG_S(kTemplateNames[t])};
      femu_slice_t path = cfg_concat(arena, parts, 2U);
      if (path.ptr == NULL) return cfg_fail(e, CFG_ERR_OOM);
      if (femu_auth_path_under(fields[i].ptr, fields[i].len, (const uint8_t *)(const char *)path.ptr, strlen((const char *)path.ptr))) return cfg_fail_refusal_c(e, "EMAIL_TEMPLATE_UPDATE_NOT_ALLOWED");
    }
  }
  return true;
}

/* --- The Password Policy (`password_policy.rs`, `password_policy_from_*`, `password_policy_config_json`) --- */

typedef enum { CFG_POLICY_OFF = 0, CFG_POLICY_ENFORCE = 1, CFG_POLICY_UNSPECIFIED = 2 } cfg_policy_state_t;

typedef struct {
  cfg_policy_state_t state;
  bool force_upgrade_on_signin;
  int64_t min_length;
  bool has_max;
  int64_t max_length;
  bool upper, lower, numeric, non_alphanumeric;
  bool configured;
  bool min_length_written;
} cfg_policy_t;

static cfg_policy_t cfg_policy_default(void) {
  cfg_policy_t p;
  memset(&p, 0, sizeof(p));
  p.state = CFG_POLICY_OFF;
  p.min_length = 6;
  return p;
}

/* `password_policy_config_json`. */
static const femu_json_val_t *cfg_policy_json(femu_arena_t *arena, const cfg_policy_t *p) {
  const femu_json_val_t *options = cj_obj(arena);
  options = cj_setc(arena, options, "containsUppercaseCharacter", cj_bool(arena, p->upper));
  options = cj_setc(arena, options, "containsLowercaseCharacter", cj_bool(arena, p->lower));
  options = cj_setc(arena, options, "containsNumericCharacter", cj_bool(arena, p->numeric));
  options = cj_setc(arena, options, "containsNonAlphanumericCharacter", cj_bool(arena, p->non_alphanumeric));
  if (options != NULL && (p->min_length_written || !p->configured)) options = cj_setc(arena, options, "minPasswordLength", cj_int(arena, p->min_length));
  if (options != NULL && p->has_max) options = cj_setc(arena, options, "maxPasswordLength", cj_int(arena, p->max_length));
  const femu_json_val_t *version = options != NULL ? cj_setc(arena, cj_obj(arena), "customStrengthOptions", options) : NULL;
  const femu_json_val_t *versions = version != NULL ? cj_arr(arena, &version, 1U) : NULL;
  const femu_json_val_t *config = cj_setc(arena, cj_obj(arena), "forceUpgradeOnSignin", cj_bool(arena, p->force_upgrade_on_signin));
  config = versions != NULL && config != NULL ? cj_setc(arena, config, "passwordPolicyVersions", versions) : NULL;
  if (config != NULL && p->state != CFG_POLICY_UNSPECIFIED) {
    config = cj_setc(arena, config, "passwordPolicyEnforcementState", cj_cstr(arena, p->state == CFG_POLICY_ENFORCE ? "ENFORCE" : "OFF"));
  }
  return config;
}

static bool cfg_only_members(const femu_json_val_t *obj, const char *const *names, size_t count) {
  return cj_is_obj(obj) && auth_json_only_members(obj, names, count);
}

/* A non-negative integer (`as_u64`). */
static bool cfg_as_u64(const femu_json_val_t *v, uint64_t *out) {
  if (v == NULL || v->kind != FEMU_JSON_INT64 || v->u.int64_val < 0) return false;
  *out = (uint64_t)v->u.int64_val;
  return true;
}

/* `password_policy_from_config_json`: strict (`one_version`) requires exactly one version. */
static bool cfg_policy_from_json(const femu_json_val_t *value, bool one_version, cfg_policy_t *out, cfg_err_t *e) {
  static const char *const kFields[] = {"passwordPolicyEnforcementState", "forceUpgradeOnSignin", "passwordPolicyVersions"};
  static const char *const kOptions[] = {"minPasswordLength",          "maxPasswordLength",        "containsUppercaseCharacter",
                                         "containsLowercaseCharacter", "containsNumericCharacter", "containsNonAlphanumericCharacter"};
  if (!cfg_only_members(value, kFields, CFG_N(kFields))) return cfg_fail(e, CFG_ERR_INVALID);
  cfg_policy_t p = cfg_policy_default();
  const femu_json_val_t *state = cj_get(value, "passwordPolicyEnforcementState");
  if (!cj_is_null(state)) {
    if (state->kind != FEMU_JSON_STRING) return cfg_fail(e, CFG_ERR_INVALID);
    if (femu_auth_text_is(state->u.str_val.ptr, state->u.str_val.len, (const uint8_t *)"OFF", sizeof("OFF") - 1U)) p.state = CFG_POLICY_OFF;
    else if (femu_auth_text_is(state->u.str_val.ptr, state->u.str_val.len, (const uint8_t *)"ENFORCE", sizeof("ENFORCE") - 1U)) p.state = CFG_POLICY_ENFORCE;
    else if (femu_auth_text_is(state->u.str_val.ptr, state->u.str_val.len, (const uint8_t *)"PASSWORD_POLICY_ENFORCEMENT_STATE_UNSPECIFIED", sizeof("PASSWORD_POLICY_ENFORCEMENT_STATE_UNSPECIFIED") - 1U)) p.state = CFG_POLICY_UNSPECIFIED;
    else return cfg_fail(e, CFG_ERR_INVALID);
  }
  const femu_json_val_t *force = cj_get(value, "forceUpgradeOnSignin");
  if (!cj_is_null(force)) {
    if (force->kind != FEMU_JSON_BOOL) return cfg_fail(e, CFG_ERR_INVALID);
    p.force_upgrade_on_signin = force->u.bool_val;
  }
  /* `policy_version_options`. */
  const femu_json_val_t *options = NULL;
  const femu_json_val_t *versions = cj_get(value, "passwordPolicyVersions");
  if (cj_is_null(versions)) {
    if (one_version) return cfg_fail_refusal_c(e, "INVALID_CONFIG : Policy versions list must be of length 1");
  } else if (versions->kind == FEMU_JSON_ARRAY) {
    if (versions->u.array_val.count != 1U) {
      return one_version ? cfg_fail_refusal_c(e, "INVALID_CONFIG : Policy versions list must be of length 1") : cfg_fail(e, CFG_ERR_INVALID);
    }
    const femu_json_val_t *version = &versions->u.array_val.items[0];
    static const char *const kVersionFields[] = {"customStrengthOptions"};
    if (!cfg_only_members(version, kVersionFields, 1U)) return cfg_fail(e, CFG_ERR_INVALID);
    options = cj_get(version, "customStrengthOptions");
    if (options == NULL || (options->kind != FEMU_JSON_OBJECT && options->kind != FEMU_JSON_NULL)) return cfg_fail(e, CFG_ERR_INVALID);
    if (options->kind == FEMU_JSON_NULL) options = NULL;
  } else {
    return cfg_fail(e, CFG_ERR_INVALID);
  }
  if (options != NULL && !cfg_only_members(options, kOptions, CFG_N(kOptions))) return cfg_fail(e, CFG_ERR_INVALID);
  const femu_json_val_t *min = cj_get(options, "minPasswordLength");
  if (!cj_is_null(min)) {
    uint64_t n;
    if (!cfg_as_u64(min, &n) || n > (uint64_t)INT64_MAX) return cfg_fail(e, CFG_ERR_INVALID);
    p.min_length = (int64_t)n;
  }
  bool *flags[] = {&p.upper, &p.lower, &p.numeric, &p.non_alphanumeric};
  for (size_t i = 0U; i < 4U; i++) {
    const femu_json_val_t *b = cj_get(options, kOptions[2U + i]);
    if (cj_is_null(b)) continue;
    if (b->kind != FEMU_JSON_BOOL) return cfg_fail(e, CFG_ERR_INVALID);
    *flags[i] = b->u.bool_val;
  }
  const femu_json_val_t *max = cj_get(options, "maxPasswordLength");
  if (!cj_is_null(max)) {
    uint64_t n;
    if (!cfg_as_u64(max, &n) || n > (uint64_t)INT64_MAX) return cfg_fail(e, CFG_ERR_INVALID);
    p.has_max = true;
    p.max_length = (int64_t)n;
  }
  if (p.min_length < 6 || p.min_length > 30) return cfg_fail_refusal_c(e, "INVALID_CONFIG : Minimum password length must be between 6 and 30");
  if (p.has_max && (p.max_length < p.min_length || p.max_length > 4096)) {
    return cfg_fail_refusal_c(e, p.max_length > 4096 ? "INVALID_CONFIG : Maximum password length must be less than or equal to 4096"
                                                     : "INVALID_CONFIG : Maximum password length must be greater than or equal "
                                                       "to the minimum password length");
  }
  p.configured = true;
  p.min_length_written = !cj_is_null(min);
  *out = p;
  return true;
}

/* The configured policy as stored (`password_policy_config_json` of it): no state is UNSPECIFIED. */
static cfg_policy_t cfg_policy_from_stored(const femu_json_val_t *stored) {
  cfg_policy_t p = cfg_policy_default();
  if (!cj_is_obj(stored)) return p;
  cfg_err_t e;
  memset(&e, 0, sizeof(e));
  if (!cfg_policy_from_json(stored, false, &p, &e)) return cfg_policy_default();
  if (cj_get(stored, "passwordPolicyEnforcementState") == NULL) p.state = CFG_POLICY_UNSPECIFIED;
  return p;
}

/* `password_policy_from_update`: `*out_changed` false when the mask names no policy field. */
static bool cfg_policy_from_update(const cfg_policy_t *current, const femu_json_val_t *body, const femu_slice_t *fields, size_t field_count,
                                   bool one_version, femu_arena_t *arena, cfg_policy_t *out, bool *out_changed, cfg_err_t *e) {
  *out_changed = false;
  size_t policy_fields = 0U;
  bool whole = false;
  for (size_t i = 0U; i < field_count; i++) {
    if (femu_auth_path_under(fields[i].ptr, fields[i].len, (const uint8_t *)"passwordPolicyConfig", sizeof("passwordPolicyConfig") - 1U)) {
      policy_fields++;
      if (femu_auth_text_is(fields[i].ptr, fields[i].len, (const uint8_t *)"passwordPolicyConfig", sizeof("passwordPolicyConfig") - 1U)) whole = true;
    }
  }
  if (policy_fields == 0U) return true;
  *out_changed = true;
  const femu_json_val_t *value = cj_get(body, "passwordPolicyConfig");
  if (cj_is_null(value) && whole) {
    if (policy_fields != 1U) return cfg_fail(e, CFG_ERR_INVALID);
    *out = cfg_policy_default();
    return true;
  }
  const femu_json_val_t *object = cj_is_null(value) ? cj_obj(arena) : value;
  if (!cj_is_obj(object)) return cfg_fail(e, CFG_ERR_INVALID);
  if (cj_get(object, "passwordPolicyVersions") != NULL) {
    cfg_policy_t supplied;
    if (!cfg_policy_from_json(object, one_version, &supplied, e)) return false;
  }
  if (whole) {
    if (policy_fields != 1U) return cfg_fail(e, CFG_ERR_INVALID);
    return cfg_policy_from_json(object, one_version, out, e);
  }
  /* Production merges a leaf into the stored policy, or into none (strict); the emulator profile merges into the
   * default policy. */
  const femu_json_val_t *merged = current->configured || !one_version ? cfg_policy_json(arena, current) : cj_obj(arena);
  cfg_policy_t def = cfg_policy_default();
  const femu_json_val_t *defaults = cfg_policy_json(arena, &def);
  for (size_t i = 0U; merged != NULL && i < field_count; i++) {
    if (!femu_auth_path_under(fields[i].ptr, fields[i].len, (const uint8_t *)"passwordPolicyConfig", sizeof("passwordPolicyConfig") - 1U) || femu_auth_text_is(fields[i].ptr, fields[i].len, (const uint8_t *)"passwordPolicyConfig", sizeof("passwordPolicyConfig") - 1U)) continue;
    femu_slice_t child = femu_slice_from_bytes(fields[i].ptr + 21U, fields[i].len - 21U);
    if (!femu_auth_text_is(child.ptr, child.len, (const uint8_t *)"passwordPolicyEnforcementState", sizeof("passwordPolicyEnforcementState") - 1U) && !femu_auth_text_is(child.ptr, child.len, (const uint8_t *)"forceUpgradeOnSignin", sizeof("forceUpgradeOnSignin") - 1U) &&
        !femu_auth_text_is(child.ptr, child.len, (const uint8_t *)"passwordPolicyVersions", sizeof("passwordPolicyVersions") - 1U)) {
      return cfg_fail(e, CFG_ERR_INVALID);
    }
    const femu_json_val_t *v = femu_json_object_get(object, child);
    if (cj_is_null(v)) v = femu_json_object_get(defaults, child);
    if (v != NULL) merged = cj_set(arena, merged, child, v);
  }
  if (merged == NULL) return cfg_fail(e, CFG_ERR_OOM);
  return cfg_policy_from_json(merged, one_version, out, e);
}

/* --- The Sign-up Quota (`quota_config_from_*`) ---
 * Production's `signUpQuotaConfig` is stored as `with_derived_members` normalizes it; fireemu's own
 * `quotaSimulation` is kept for the emulator profile's document and enforced by `auth_signup_quota_reserve`. */

typedef struct {
  int mode; /* 0 off, 1 observe, 2 enforce */
  uint64_t default_quota_per_hour;
  uint64_t max_tracked_buckets;
} cfg_quota_sim_t;

static cfg_quota_sim_t cfg_quota_sim_default(void) {
  cfg_quota_sim_t q = {0, 100U, 4096U};
  return q;
}

static const char *const kQuotaModes[] = {"off", "observe", "enforce"};

static const femu_json_val_t *cfg_quota_sim_json(femu_arena_t *arena, const cfg_quota_sim_t *q) {
  const femu_json_val_t *o = cj_setc(arena, cj_obj(arena), "mode", cj_cstr(arena, kQuotaModes[q->mode]));
  o = cj_setc(arena, o, "algorithm", cj_cstr(arena, "fixed-window-v1"));
  o = cj_setc(arena, o, "defaultQuotaPerHour", cj_int(arena, (int64_t)q->default_quota_per_hour));
  return cj_setc(arena, o, "maxTrackedBuckets", cj_int(arena, (int64_t)q->max_tracked_buckets));
}

static cfg_quota_sim_t cfg_quota_sim_from_stored(const femu_json_val_t *stored) {
  cfg_quota_sim_t q = cfg_quota_sim_default();
  const femu_json_val_t *mode = cj_get(stored, "mode");
  for (int i = 0; mode != NULL && mode->kind == FEMU_JSON_STRING && i < 3; i++) {
    if (femu_auth_text_is(mode->u.str_val.ptr, mode->u.str_val.len, (const uint8_t *)kQuotaModes[i], strlen(kQuotaModes[i]))) q.mode = i;
  }
  uint64_t n;
  if (cfg_as_u64(cj_get(stored, "defaultQuotaPerHour"), &n)) q.default_quota_per_hour = n;
  if (cfg_as_u64(cj_get(stored, "maxTrackedBuckets"), &n)) q.max_tracked_buckets = n;
  return q;
}

static bool cfg_parse_duration_i128(const femu_json_val_t *v, femu_i128_t *out) {
  if (v == NULL || v->kind != FEMU_JSON_STRING) return false;
  femu_slice_t s = v->u.str_val;
  if (s.len < 2U || s.ptr[s.len - 1U] != (uint8_t)'s') return false;
  size_t end = s.len - 1U, i = 0U;
  const __int128 max = (__int128)(((unsigned __int128)1U << 127U) - 1U);
  __int128 seconds = 0;
  while (i < end && s.ptr[i] >= '0' && s.ptr[i] <= '9') {
    __int128 d = (__int128)(s.ptr[i] - '0');
    if (seconds > (max - d) / 10) return false;
    seconds = seconds * 10 + d;
    i++;
  }
  if (i == 0U) return false;
  __int128 fraction = 0;
  if (i < end) {
    if (s.ptr[i] != (uint8_t)'.') return false;
    size_t frac = end - i - 1U;
    if (frac == 0U || frac > 9U) return false;
    for (size_t k = i + 1U; k < end; k++) {
      if (s.ptr[k] < '0' || s.ptr[k] > '9') return false;
      fraction = fraction * 10 + (__int128)(s.ptr[k] - '0');
    }
    for (size_t k = frac; k < 9U; k++) fraction *= 10;
  }
  if (seconds > (max - fraction) / 1000000000) return false;
  __int128 total = seconds * 1000000000 + fraction;
  if (total <= 0) return false;
  *out = (femu_i128_t){.hi = (int64_t)((unsigned __int128)total >> 64), .lo = (uint64_t)(unsigned __int128)total};
  return true;
}

bool auth_config_load_signup_quota(const femu_services_t *svc, femu_arena_t *arena, auth_signup_quota_cfg_t *out) {
  memset(out, 0, sizeof(*out));
  out->mode = 0U;
  out->default_quota_per_hour = 100ULL;
  out->max_tracked_buckets = 4096ULL;
  const femu_json_val_t *doc = cfg_load_doc(svc, arena);
  if (doc == NULL || arena->allocation_failed) return false;
  cfg_quota_sim_t sim = cfg_quota_sim_from_stored(cj_get(doc, "quotaSimulation"));
  out->mode = (uint8_t)(sim.mode >= 0 && sim.mode <= 2 ? sim.mode : 0);
  out->default_quota_per_hour = sim.default_quota_per_hour;
  out->max_tracked_buckets = sim.max_tracked_buckets;
  {
    const femu_json_val_t *jg = cj_get(doc, "_quotaGeneration");
    if (jg != NULL && jg->kind == FEMU_JSON_INT64 && jg->u.int64_val > 0) {
      out->generation = (uint64_t)jg->u.int64_val;
    }
  }
  const femu_json_val_t *tq = cj_get(doc, "temporaryQuota");
  if (cj_is_obj(tq)) {
    const femu_json_val_t *jq = cj_get(tq, "quota");
    const femu_json_val_t *js = cj_get(tq, "startTime");
    const femu_json_val_t *jd = cj_get(tq, "quotaDuration");
    uint64_t qn = 0ULL;
    femu_i128_t st, dur;
    size_t at = 0U;
    bool q_ok = false;
    if (cfg_as_u64(jq, &qn)) {
      q_ok = true;
    } else if (jq != NULL && jq->kind == FEMU_JSON_STRING && jq->u.str_val.len > 0U) {
      q_ok = true;
      for (size_t i = 0U; i < jq->u.str_val.len; i++) {
        uint8_t ch = jq->u.str_val.ptr[i];
        if (ch < '0' || ch > '9') { q_ok = false; break; }
        uint64_t d = (uint64_t)(ch - '0');
        if (!femu_auth_quota_int64_digit_ok(qn, d)) { q_ok = false; break; }
        qn = qn * 10ULL + d;
      }
    }
    if (q_ok && cfg_parse_duration_i128(jd, &dur)) {
      const femu_json_val_t *jsec = cj_get(tq, "_startSec");
      const femu_json_val_t *jnanos = cj_get(tq, "_startNanos");
      bool start_ok = false;
      if (jsec != NULL && jsec->kind == FEMU_JSON_INT64 &&
          jnanos != NULL && jnanos->kind == FEMU_JSON_INT64 &&
          jnanos->u.int64_val >= 0 && jnanos->u.int64_val < 1000000000LL) {
        __int128 s_ns = (__int128)jsec->u.int64_val * 1000000000 + (__int128)jnanos->u.int64_val;
        st = (femu_i128_t){.hi = (int64_t)((unsigned __int128)s_ns >> 64), .lo = (uint64_t)(unsigned __int128)s_ns};
        start_ok = true;
      } else if (js != NULL && js->kind == FEMU_JSON_STRING &&
                 femu_parse_rfc3339(js->u.str_val, &st, &at) == FEMU_CLOCK_OK) {
        start_ok = true;
      }
      if (start_ok) {
        out->has_temporary = true;
        out->temp_quota = qn;
        out->temp_start = st;
        out->temp_duration = dur;
      }
    }
  }
  return true;
}

/* `quota_duration_from_json`: `<seconds>[.<1-9 digits>]s`, its nanoseconds within i128. */
static bool cfg_valid_duration(const femu_json_val_t *v) {
  if (v == NULL || v->kind != FEMU_JSON_STRING) return false;
  femu_slice_t s = v->u.str_val;
  if (s.len < 2U || s.ptr[s.len - 1U] != (uint8_t)'s') return false;
  size_t end = s.len - 1U, i = 0U;
  const __int128 max = (__int128)(((unsigned __int128)1U << 127U) - 1U);
  __int128 seconds = 0;
  while (i < end && s.ptr[i] >= '0' && s.ptr[i] <= '9') {
    __int128 d = (__int128)(s.ptr[i] - '0');
    if (seconds > (max - d) / 10) return false;
    seconds = seconds * 10 + d;
    i++;
  }
  if (i == 0U) return false; /* no digit before the fraction, or a sign */
  __int128 fraction = 0;
  if (i < end) {
    if (s.ptr[i] != (uint8_t)'.') return false;
    size_t frac = end - i - 1U;
    if (frac == 0U || frac > 9U) return false;
    for (size_t k = i + 1U; k < end; k++) {
      if (s.ptr[k] < '0' || s.ptr[k] > '9') return false;
      fraction = fraction * 10 + (__int128)(s.ptr[k] - '0');
    }
    for (size_t k = frac; k < 9U; k++) fraction *= 10;
  }
  return seconds <= (max - fraction) / 1000000000;
}

/* `quota_config_from_json`: `*sim` updated with the simulation members given. */
static bool cfg_quota_from_json(const femu_json_val_t *value, cfg_quota_sim_t *sim, cfg_err_t *e) {
  static const char *const kQuotaFields[] = {"signUpQuotaConfig", "quotaSimulation"};
  static const char *const kSignUpFields[] = {"quota", "startTime", "quotaDuration"};
  static const char *const kSimFields[] = {"mode", "algorithm", "defaultQuotaPerHour", "maxTrackedBuckets"};
  if (!cfg_only_members(value, kQuotaFields, 2U)) return cfg_fail(e, CFG_ERR_INVALID);
  const femu_json_val_t *temp = cj_get(value, "signUpQuotaConfig");
  if (!cj_is_null(temp)) {
    if (!cfg_only_members(temp, kSignUpFields, 3U)) return cfg_fail(e, CFG_ERR_INVALID);
    const femu_json_val_t *quota = cj_get(temp, "quota");
    if (!cj_is_null(quota)) {
      int64_t n;
      bool ok = (quota->kind == FEMU_JSON_STRING && cfg_parse_i64_text(quota->u.str_val, &n) && quota->u.str_val.len > 0U &&
                 !cfg_is_ascii_ws(quota->u.str_val.ptr[0]) && !cfg_is_ascii_ws(quota->u.str_val.ptr[quota->u.str_val.len - 1U])) ||
                quota->kind == FEMU_JSON_INT64;
      if (!ok) return cfg_fail(e, CFG_ERR_INVALID);
    }
    const femu_json_val_t *start = cj_get(temp, "startTime");
    if (start != NULL && start->kind == FEMU_JSON_STRING) {
      femu_i128_t at;
      if (femu_parse_rfc3339(start->u.str_val, &at, NULL) != FEMU_CLOCK_OK) return cfg_fail(e, CFG_ERR_INVALID);
    }
    const femu_json_val_t *duration = cj_get(temp, "quotaDuration");
    if (!cj_is_null(duration) && !cfg_valid_duration(duration)) return cfg_fail(e, CFG_ERR_INVALID);
  }
  const femu_json_val_t *s = cj_get(value, "quotaSimulation");
  if (!cj_is_null(s)) {
    if (!cfg_only_members(s, kSimFields, 4U)) return cfg_fail(e, CFG_ERR_INVALID);
    const femu_json_val_t *mode = cj_get(s, "mode");
    if (!cj_is_null(mode)) {
      int found = -1;
      for (int i = 0; mode->kind == FEMU_JSON_STRING && i < 3; i++) {
        if (femu_auth_text_is(mode->u.str_val.ptr, mode->u.str_val.len, (const uint8_t *)kQuotaModes[i], strlen(kQuotaModes[i]))) found = i;
      }
      if (found < 0) return cfg_fail(e, CFG_ERR_INVALID);
      sim->mode = found;
    }
    const femu_json_val_t *alg = cj_get(s, "algorithm");
    if (!cj_is_null(alg) && (alg->kind != FEMU_JSON_STRING || !femu_auth_text_is(alg->u.str_val.ptr, alg->u.str_val.len, (const uint8_t *)"fixed-window-v1", sizeof("fixed-window-v1") - 1U))) return cfg_fail(e, CFG_ERR_INVALID);
    const femu_json_val_t *per_hour = cj_get(s, "defaultQuotaPerHour");
    if (!cj_is_null(per_hour)) {
      uint64_t n;
      if (!cfg_as_u64(per_hour, &n) || n > 1000000U) return cfg_fail(e, CFG_ERR_INVALID);
      sim->default_quota_per_hour = n;
    }
    const femu_json_val_t *buckets = cj_get(s, "maxTrackedBuckets");
    if (!cj_is_null(buckets)) {
      uint64_t n;
      if (!cfg_as_u64(buckets, &n) || n < 1U || n > 65536U) return cfg_fail(e, CFG_ERR_INVALID);
      sim->max_tracked_buckets = n;
    }
  }
  return true;
}

static bool cfg_valid_quota_field(femu_slice_t f) {
  return femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"quota", sizeof("quota") - 1U) || femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"quota.signUpQuotaConfig", sizeof("quota.signUpQuotaConfig") - 1U) || femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"quota.quotaSimulation", sizeof("quota.quotaSimulation") - 1U) ||
         femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"quota.quotaSimulation.mode", sizeof("quota.quotaSimulation.mode") - 1U) || femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"quota.quotaSimulation.algorithm", sizeof("quota.quotaSimulation.algorithm") - 1U) ||
         femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"quota.quotaSimulation.defaultQuotaPerHour", sizeof("quota.quotaSimulation.defaultQuotaPerHour") - 1U) || femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"quota.quotaSimulation.maxTrackedBuckets", sizeof("quota.quotaSimulation.maxTrackedBuckets") - 1U);
}

/* `quota_config_from_update`, for the simulation it leaves (`*out_changed` false when no quota field is masked). */
static bool cfg_quota_from_update(const cfg_quota_sim_t *current, const femu_json_val_t *body, const femu_slice_t *fields, size_t field_count,
                                  femu_arena_t *arena, cfg_quota_sim_t *out, bool *out_changed, cfg_err_t *e) {
  *out_changed = false;
  size_t n = 0U;
  bool whole = false, sim_whole = false, sim_leaf = false, sign_up = false;
  for (size_t i = 0U; i < field_count; i++) {
    if (!cfg_valid_quota_field(fields[i])) continue;
    n++;
    if (femu_auth_text_is(fields[i].ptr, fields[i].len, (const uint8_t *)"quota", sizeof("quota") - 1U)) whole = true;
    else if (femu_auth_text_is(fields[i].ptr, fields[i].len, (const uint8_t *)"quota.signUpQuotaConfig", sizeof("quota.signUpQuotaConfig") - 1U)) sign_up = true;
    else if (femu_auth_text_is(fields[i].ptr, fields[i].len, (const uint8_t *)"quota.quotaSimulation", sizeof("quota.quotaSimulation") - 1U)) sim_whole = true;
    else sim_leaf = true;
  }
  if (n == 0U) return true;
  *out_changed = true;
  if (whole && n != 1U) return cfg_fail(e, CFG_ERR_INVALID);
  cfg_quota_sim_t def = cfg_quota_sim_default();
  const femu_json_val_t *defaults = cfg_quota_sim_json(arena, &def);
  const femu_json_val_t *quota = cj_get(body, "quota");
  *out = *current;
  if (cj_is_null(quota)) {
    if (whole) {
      *out = def;
      return true;
    }
    const femu_json_val_t *selected = cj_obj(arena);
    if (sim_whole) {
      selected = cj_setc(arena, selected, "quotaSimulation", defaults);
    } else if (sim_leaf) {
      const femu_json_val_t *sim = cj_obj(arena);
      for (size_t i = 0U; sim != NULL && i < field_count; i++) {
        if (!cfg_valid_quota_field(fields[i]) || !femu_svc_prefix(fields[i].ptr, fields[i].len, (const uint8_t *)"quota.quotaSimulation.", sizeof("quota.quotaSimulation.") - 1U)) continue;
        femu_slice_t leaf = femu_slice_from_bytes(fields[i].ptr + 22U, fields[i].len - 22U);
        const femu_json_val_t *d = femu_json_object_get(defaults, leaf);
        if (d != NULL) sim = cj_set(arena, sim, leaf, d);
      }
      selected = cj_setc(arena, selected, "quotaSimulation", sim);
    }
    (void)sign_up;
    if (selected == NULL) return cfg_fail(e, CFG_ERR_OOM);
    return cfg_quota_from_json(selected, out, e);
  }
  if (!cj_is_obj(quota)) return cfg_fail(e, CFG_ERR_INVALID);
  cfg_quota_sim_t scratch = *current;
  if (!cfg_quota_from_json(quota, &scratch, e)) return false;
  const femu_json_val_t *selected = cj_obj(arena);
  if (whole || sim_whole) {
    const femu_json_val_t *s = femu_json_object_get(quota, CFG_S("quotaSimulation"));
    if (s != NULL) selected = cj_setc(arena, selected, "quotaSimulation", cj_is_null(s) ? defaults : s);
  }
  if (sim_leaf) {
    const femu_json_val_t *given = cj_get(quota, "quotaSimulation");
    const femu_json_val_t *sim = cj_obj(arena);
    for (size_t i = 0U; sim != NULL && i < field_count; i++) {
      if (!cfg_valid_quota_field(fields[i]) || !femu_svc_prefix(fields[i].ptr, fields[i].len, (const uint8_t *)"quota.quotaSimulation.", sizeof("quota.quotaSimulation.") - 1U)) continue;
      femu_slice_t leaf = femu_slice_from_bytes(fields[i].ptr + 22U, fields[i].len - 22U);
      const femu_json_val_t *v = cj_is_obj(given) ? femu_json_object_get(given, leaf) : NULL;
      if (cj_is_null(v)) v = femu_json_object_get(defaults, leaf);
      if (v != NULL) sim = cj_set(arena, sim, leaf, v);
    }
    selected = cj_setc(arena, selected, "quotaSimulation", sim);
  }
  if (selected == NULL) return cfg_fail(e, CFG_ERR_OOM);
  return cfg_quota_from_json(selected, out, e);
}

/* `normalized_sign_up_quota`: a zero quota left out, a missing start as the epoch, a missing duration as zero; NULL
 * when cleared. */
static const femu_json_val_t *cfg_normalized_sign_up_quota(femu_arena_t *arena, const femu_json_val_t *body) {
  const femu_json_val_t *written = cj_get(cj_get(body, "quota"), "signUpQuotaConfig");
  if (cj_is_null(written)) return NULL;
  const femu_json_val_t *out = cj_obj(arena);
  const femu_json_val_t *quota = cj_get(written, "quota");
  femu_slice_t text = femu_slice_from_bytes(NULL, 0U);
  if (quota != NULL && quota->kind == FEMU_JSON_STRING) text = quota->u.str_val;
  else if (quota != NULL && quota->kind == FEMU_JSON_INT64) text = cj_text(arena, quota);
  if (text.ptr != NULL && !femu_auth_text_is(text.ptr, text.len, (const uint8_t *)"0", sizeof("0") - 1U)) out = cj_setc(arena, out, "quota", cj_str(arena, text));
  const femu_json_val_t *start = cj_get(written, "startTime");
  out = cj_setc(arena, out, "startTime", start != NULL ? start : cj_cstr(arena, "1970-01-01T00:00:00Z"));
  const femu_json_val_t *duration = cj_get(written, "quotaDuration");
  return cj_setc(arena, out, "quotaDuration", duration != NULL ? duration : cj_cstr(arena, "0s"));
}

/* --- The Multi-Factor Configuration (`project_mfa.rs`) --- */

static bool cfg_mfa_is_default(const auth_mfa_config_t *c) {
  return c->state == AUTH_MFA_DISABLED && !c->phone_sms && !c->has_totp;
}

static const char *cfg_mfa_state_name(auth_mfa_state_t state) {
  return state == AUTH_MFA_MANDATORY ? "MANDATORY" : (state == AUTH_MFA_ENABLED ? "ENABLED" : "DISABLED");
}

/* `mfa_config_json`: the read-back form, an interval of 0 left out. */
static const femu_json_val_t *cfg_mfa_json(femu_arena_t *arena, const auth_mfa_config_t *c) {
  const femu_json_val_t *out = cj_setc(arena, cj_obj(arena), "state", cj_cstr(arena, cfg_mfa_state_name(c->state)));
  if (out != NULL && c->phone_sms) {
    const femu_json_val_t *sms = cj_cstr(arena, "PHONE_SMS");
    out = sms != NULL ? cj_setc(arena, out, "enabledProviders", cj_arr(arena, &sms, 1U)) : NULL;
  }
  if (out != NULL && c->has_totp) {
    const femu_json_val_t *provider = cj_obj(arena);
    if (c->adjacent_intervals > 0U && c->adjacent_intervals != FEMU_AUTH_ADJACENT_UNSET) provider = cj_setc(arena, provider, "adjacentIntervals", cj_int(arena, c->adjacent_intervals));
    const femu_json_val_t *entry = cj_setc(arena, cj_obj(arena), "state", cj_cstr(arena, cfg_mfa_state_name(c->totp_state)));
    entry = entry != NULL && provider != NULL ? cj_setc(arena, entry, "totpProviderConfig", provider) : NULL;
    out = entry != NULL ? cj_setc(arena, out, "providerConfigs", cj_arr(arena, &entry, 1U)) : NULL;
  }
  return out;
}

/* `MfaConfigRefusal`: a value that is no enum name (the field, its proto type and the value), an interval out of
 * range, or a value of the wrong shape. */
typedef struct {
  enum { CFG_MFA_NONE, CFG_MFA_ENUM, CFG_MFA_RANGE, CFG_MFA_SHAPE } kind;
  char field[64];
  const char *type_name;
  femu_slice_t value;
} cfg_mfa_refusal_t;

static bool cfg_mfa_shape(cfg_mfa_refusal_t *r) {
  r->kind = CFG_MFA_SHAPE;
  return false;
}

/* `state_member`: strict also reads an enum by its number, as proto3 JSON does. */
static bool cfg_mfa_state_member(const femu_json_val_t *v, const char *field, bool strict, auth_mfa_state_t *out,
                                 cfg_mfa_refusal_t *r) {
  *out = AUTH_MFA_DISABLED;
  if (v == NULL || v->kind == FEMU_JSON_NULL) return true;
  if (strict && v->kind == FEMU_JSON_INT64) {
    if (v->u.int64_val == 0 || v->u.int64_val == 1) return true;
    if (v->u.int64_val == 2 || v->u.int64_val == 3) {
      *out = v->u.int64_val == 2 ? AUTH_MFA_ENABLED : AUTH_MFA_MANDATORY;
      return true;
    }
    return cfg_mfa_shape(r);
  }
  if (v->kind != FEMU_JSON_STRING) return cfg_mfa_shape(r);
  if (femu_auth_text_is(v->u.str_val.ptr, v->u.str_val.len, (const uint8_t *)"DISABLED", sizeof("DISABLED") - 1U) || femu_auth_text_is(v->u.str_val.ptr, v->u.str_val.len, (const uint8_t *)"STATE_UNSPECIFIED", sizeof("STATE_UNSPECIFIED") - 1U)) return true;
  if (femu_auth_text_is(v->u.str_val.ptr, v->u.str_val.len, (const uint8_t *)"ENABLED", sizeof("ENABLED") - 1U) || femu_auth_text_is(v->u.str_val.ptr, v->u.str_val.len, (const uint8_t *)"MANDATORY", sizeof("MANDATORY") - 1U)) {
    *out = femu_auth_text_is(v->u.str_val.ptr, v->u.str_val.len, (const uint8_t *)"ENABLED", sizeof("ENABLED") - 1U) ? AUTH_MFA_ENABLED : AUTH_MFA_MANDATORY;
    return true;
  }
  r->kind = CFG_MFA_ENUM;
  (void)snprintf(r->field, sizeof(r->field), "%s", field);
  r->type_name = "MultiFactorAuthConfig.State";
  r->value = v->u.str_val;
  return false;
}

/* Rust's `str::parse::<i64>` without trimming: an optional sign and decimal digits. */
static bool cfg_parse_i64_exact(femu_slice_t s, int64_t *out) {
  if (s.len == 0U || cfg_is_ascii_ws(s.ptr[0]) || cfg_is_ascii_ws(s.ptr[s.len - 1U])) return false;
  return cfg_parse_i64_text(s, out);
}

/* `mfa_config_from_json_in`: null is the default; an object may name only `state`, `enabledProviders` and
 * `providerConfigs`; a provider entry without `totpProviderConfig` is dropped and the last TOTP entry wins. */
static bool cfg_mfa_from_json(const femu_json_val_t *v, bool strict, auth_mfa_config_t *out, cfg_mfa_refusal_t *r) {
  memset(out, 0, sizeof(*out));
  r->kind = CFG_MFA_NONE;
  if (v == NULL || v->kind == FEMU_JSON_NULL) return true;
  static const char *const kMembers[] = {"state", "enabledProviders", "providerConfigs"};
  if (v->kind != FEMU_JSON_OBJECT || !auth_json_only_members(v, kMembers, 3U)) return cfg_mfa_shape(r);
  if (!cfg_mfa_state_member(cj_get(v, "state"), "config.mfa.state", strict, &out->state, r)) return false;
  const femu_json_val_t *providers = cj_get(v, "enabledProviders");
  if (!cj_is_null(providers)) {
    if (providers->kind != FEMU_JSON_ARRAY) return cfg_mfa_shape(r);
    for (size_t i = 0U; i < providers->u.array_val.count; i++) {
      const femu_json_val_t *p = &providers->u.array_val.items[i];
      if (p->kind != FEMU_JSON_STRING) return cfg_mfa_shape(r);
      if (femu_auth_text_is(p->u.str_val.ptr, p->u.str_val.len, (const uint8_t *)"PHONE_SMS", sizeof("PHONE_SMS") - 1U)) {
        out->phone_sms = true;
      } else if (!femu_auth_text_is(p->u.str_val.ptr, p->u.str_val.len, (const uint8_t *)"PROVIDER_UNSPECIFIED", sizeof("PROVIDER_UNSPECIFIED") - 1U)) {
        r->kind = CFG_MFA_ENUM;
        (void)snprintf(r->field, sizeof(r->field), "config.mfa.enabled_providers[%zu]", i);
        r->type_name = "MultiFactorAuthConfig.Provider";
        r->value = p->u.str_val;
        return false;
      }
    }
  }
  const femu_json_val_t *configs = cj_get(v, "providerConfigs");
  if (!cj_is_null(configs)) {
    if (configs->kind != FEMU_JSON_ARRAY) return cfg_mfa_shape(r);
    static const char *const kEntryMembers[] = {"state", "totpProviderConfig"};
    static const char *const kTotpMembers[] = {"adjacentIntervals"};
    for (size_t i = 0U; i < configs->u.array_val.count; i++) {
      const femu_json_val_t *entry = &configs->u.array_val.items[i];
      if (entry->kind != FEMU_JSON_OBJECT || !auth_json_only_members(entry, kEntryMembers, 2U)) return cfg_mfa_shape(r);
      char field[64];
      (void)snprintf(field, sizeof(field), "config.mfa.provider_configs[%zu].state", i);
      auth_mfa_state_t entry_state;
      if (!cfg_mfa_state_member(cj_get(entry, "state"), field, strict, &entry_state, r)) return false;
      const femu_json_val_t *totp = cj_get(entry, "totpProviderConfig");
      if (cj_is_null(totp)) continue;
      if (totp->kind != FEMU_JSON_OBJECT || !auth_json_only_members(totp, kTotpMembers, 1U)) return cfg_mfa_shape(r);
      const femu_json_val_t *n = cj_get(totp, "adjacentIntervals");
      uint8_t intervals = 0U;
      if (!cj_is_null(n)) {
        int64_t count;
        if (n->kind == FEMU_JSON_INT64) {
          count = n->u.int64_val;
        } else if (!(strict && n->kind == FEMU_JSON_STRING && cfg_parse_i64_exact(n->u.str_val, &count))) {
          return cfg_mfa_shape(r);
        }
        if (count < 0 || count > FEMU_AUTH_MAX_ADJACENT_INTERVALS) {
          r->kind = CFG_MFA_RANGE;
          return false;
        }
        intervals = (uint8_t)count;
      }
      out->has_totp = true;
      out->totp_state = entry_state;
      out->adjacent_intervals = intervals;
    }
  }
  return true;
}

bool femu_auth_parse_authorized_domains_seed(const femu_json_val_t *value,
                                             bool strict,
                                             femu_arena_t *out_arena,
                                             femu_arena_t *scratch,
                                             const femu_slice_t **out_domains,
                                             size_t *out_count,
                                             femu_slice_t *out_err) {
  if (out_err != NULL) *out_err = femu_slice_from_bytes(NULL, 0U);
  const femu_json_val_t *wrapped = cj_setc(scratch, cj_obj(scratch), "authorizedDomains", value);
  if (wrapped == NULL || scratch->allocation_failed) {
    if (out_err != NULL) *out_err = CFG_S("out of memory");
    return false;
  }
  cfg_err_t cerr;
  memset(&cerr, 0, sizeof(cerr));
  const femu_json_val_t *body = cfg_parse_config_body(wrapped, scratch, &cerr);
  const femu_slice_t field = CFG_S("authorizedDomains");
  if (body == NULL || !cfg_validate_values(body, &field, 1U, strict, scratch, &cerr)) {
    if (out_err != NULL) {
      *out_err = cerr.message.len > 0U ? cerr.message : CFG_S("INVALID_ARGUMENT");
    }
    return false;
  }
  const femu_json_val_t *list = cj_get(body, "authorizedDomains");
  size_t count = (list != NULL && list->kind == FEMU_JSON_ARRAY) ? list->u.array_val.count : 0U;
  femu_slice_t *dst = NULL;
  if (count > 0U) {
    dst = (femu_slice_t *)femu_arena_alloc(out_arena, count * sizeof(femu_slice_t));
    if (dst == NULL) {
      if (out_err != NULL) *out_err = CFG_S("out of memory");
      return false;
    }
    for (size_t i = 0U; i < count; i++) {
      const femu_json_val_t *item = &list->u.array_val.items[i];
      femu_slice_t s = item->kind == FEMU_JSON_STRING ? item->u.str_val : femu_slice_from_bytes(NULL, 0U);
      uint8_t *copy = (uint8_t *)femu_arena_alloc(out_arena, s.len + 1U);
      if (copy == NULL) {
        if (out_err != NULL) *out_err = CFG_S("out of memory");
        return false;
      }
      if (s.len > 0U) memcpy(copy, s.ptr, s.len);
      copy[s.len] = '\0';
      dst[i] = femu_slice_from_bytes(copy, s.len);
    }
  }
  *out_domains = dst;
  *out_count = count;
  return true;
}

bool femu_auth_parse_mfa_seed(const femu_json_val_t *value, femu_profile_t *profile, char *err, size_t err_cap) {
  auth_mfa_config_t parsed;
  cfg_mfa_refusal_t refusal;
  memset(&refusal, 0, sizeof(refusal));
  if (!cfg_mfa_from_json(value, false, &parsed, &refusal)) {
    if (refusal.kind == CFG_MFA_SHAPE) {
      (void)snprintf(err, err_cap, "the value is not an Identity Platform mfa config (state, enabledProviders, providerConfigs)");
    } else if (refusal.kind == CFG_MFA_RANGE) {
      (void)snprintf(err, err_cap, "INVALID_ADJACENT_INTERVAL_RANGE : Allowed number of adjacent intervals must be between 0 and 10, inclusive");
    } else {
      char kind[192];
      snprintf(kind, sizeof(kind), "type.googleapis.com/google.cloud.identitytoolkit.admin.v2.%s", refusal.type_name);
      femu_google_format(err, err_cap, FEMU_GOOGLE_INVALID, refusal.field, kind, FEMU_GOOGLE_RAW, refusal.value);
    }
    return false;
  }
  profile->auth_mfa_configured = (femu_mfa_state_t)((unsigned)parsed.state + 1U);
  profile->auth_mfa_seed_from_file = true;
  profile->auth_mfa_phone_sms = parsed.phone_sms;
  profile->auth_mfa_has_totp = parsed.has_totp;
  profile->auth_mfa_totp_state = (uint8_t)parsed.totp_state;
  profile->auth_mfa_totp_window = parsed.adjacent_intervals;
  profile->explicit_keys |= 1U << (unsigned)FEMU_DEVDEF_AUTH_MFA_STATE;
  return true;
}

/* `mfa_state_update`: the body's state, every other member kept. A body that carries no state is refused under
 * strict and ignored otherwise (`*out_changed` false). */
static bool cfg_mfa_state_update(const auth_mfa_config_t *current, const femu_json_val_t *body, bool strict,
                                 auth_mfa_config_t *out, bool *out_changed, cfg_mfa_refusal_t *r) {
  *out = *current;
  *out_changed = false;
  r->kind = CFG_MFA_NONE;
  const femu_json_val_t *mfa = cj_get(body, "mfa");
  const femu_json_val_t *state = cj_is_obj(mfa) ? cj_get(mfa, "state") : NULL;
  if (cj_is_null(state)) return strict ? cfg_mfa_shape(r) : true;
  if (!cfg_mfa_state_member(state, "config.mfa.state", strict, &out->state, r)) return false;
  *out_changed = true;
  return true;
}

/* `mfa_config_refusal`: an enum refusal carries the field violation, a range refusal its words, a shape refusal the
 * plain INVALID_ARGUMENT. */
static bool cfg_reply_mfa_refusal(const cfg_mfa_refusal_t *r,
                                  femu_arena_t *arena,
                                  uint16_t *out_status,
                                  const char **out_reason,
                                  const char **out_content_type,
                                  femu_slice_t *out_body) {
  if (r->kind == CFG_MFA_SHAPE) return auth_reply_invalid(arena, "INVALID_ARGUMENT", AUTH_OUT);
  if (r->kind == CFG_MFA_RANGE) {
    return cfg_reply_refusal_c(arena,
                               "INVALID_ADJACENT_INTERVAL_RANGE : Allowed number of adjacent intervals must be between 0 "
                               "and 10, inclusive",
                               AUTH_OUT);
  }
  char kind[192];
  snprintf(kind, sizeof(kind), "type.googleapis.com/google.cloud.identitytoolkit.admin.v2.%s", r->type_name);
  femu_slice_t message = femu_google_description(arena, FEMU_GOOGLE_INVALID, CFG_S(r->field), CFG_S(kind), FEMU_GOOGLE_RAW, r->value);
  if (message.ptr == NULL) return auth_reply_oom(arena, AUTH_OUT);
  return cfg_reply_violation(arena, CFG_S(r->field), message, AUTH_OUT);
}

/* --- The Document Each Profile Answers (`strict_document`, `emulator_document`) --- */

/* The sign-in providers as stored, with a new project's switches for what was never written. */
typedef struct {
  bool email_enabled, password_required, anonymous_enabled, phone_enabled;
  const femu_json_val_t *test_numbers; /* an object, possibly empty */
} cfg_sign_in_t;

static cfg_sign_in_t cfg_sign_in_of(const femu_json_val_t *doc, femu_arena_t *arena) {
  cfg_sign_in_t s;
  s.email_enabled = cfg_doc_switch(doc, "email", "enabled", true);
  s.password_required = cfg_doc_switch(doc, "email", "passwordRequired", false);
  s.anonymous_enabled = cfg_doc_switch(doc, "anonymous", "enabled", true);
  s.phone_enabled = cfg_doc_switch(doc, "phoneNumber", "enabled", true);
  s.test_numbers = cj_get(cj_get(cj_get(doc, "signIn"), "phoneNumber"), "testPhoneNumbers");
  if (!cj_is_obj(s.test_numbers)) s.test_numbers = cj_obj(arena);
  return s;
}

static bool cfg_has_test_numbers(const cfg_sign_in_t *s) {
  return s->test_numbers != NULL && s->test_numbers->u.object_val.count > 0U;
}

/* The stored form of the providers (`signIn` of `cfg/doc`). */
static const femu_json_val_t *cfg_sign_in_stored(femu_arena_t *arena, const cfg_sign_in_t *s) {
  const femu_json_val_t *email = cj_setc(arena, cj_obj(arena), "enabled", cj_bool(arena, s->email_enabled));
  email = cj_setc(arena, email, "passwordRequired", cj_bool(arena, s->password_required));
  const femu_json_val_t *anonymous = cj_setc(arena, cj_obj(arena), "enabled", cj_bool(arena, s->anonymous_enabled));
  const femu_json_val_t *phone = cj_setc(arena, cj_obj(arena), "enabled", cj_bool(arena, s->phone_enabled));
  phone = cj_setc(arena, phone, "testPhoneNumbers", s->test_numbers);
  const femu_json_val_t *out = cj_setc(arena, cj_obj(arena), "email", email);
  out = cj_setc(arena, out, "anonymous", anonymous);
  return cj_setc(arena, out, "phoneNumber", phone);
}

/* `sign_in_providers`: every provider object with its switches (strict). */
static const femu_json_val_t *cfg_sign_in_providers(femu_arena_t *arena, const cfg_sign_in_t *s) {
  const femu_json_val_t *email = cj_setc(arena, cj_obj(arena), "enabled", cj_bool(arena, s->email_enabled));
  email = cj_setc(arena, email, "passwordRequired", cj_bool(arena, s->password_required));
  const femu_json_val_t *anonymous = cj_setc(arena, cj_obj(arena), "enabled", cj_bool(arena, s->anonymous_enabled));
  const femu_json_val_t *phone = cj_setc(arena, cj_obj(arena), "enabled", cj_bool(arena, s->phone_enabled));
  if (cfg_has_test_numbers(s)) phone = cj_setc(arena, phone, "testPhoneNumbers", s->test_numbers);
  const femu_json_val_t *out = cj_setc(arena, cj_obj(arena), "email", email);
  out = cj_setc(arena, out, "anonymous", anonymous);
  return cj_setc(arena, out, "phoneNumber", phone);
}

/* `add_sign_in_config_json`: an enabled provider reports `enabled`, a disabled one is omitted (emulator). */
static const femu_json_val_t *cfg_sign_in_emulator(femu_arena_t *arena, const cfg_sign_in_t *s) {
  const femu_json_val_t *out = cj_obj(arena);
  if (s->email_enabled) {
    const femu_json_val_t *email = cj_setc(arena, cj_obj(arena), "enabled", cj_bool(arena, true));
    if (s->password_required) email = cj_setc(arena, email, "passwordRequired", cj_bool(arena, true));
    out = cj_setc(arena, out, "email", email);
  }
  if (s->anonymous_enabled) out = cj_setc(arena, out, "anonymous", cj_setc(arena, cj_obj(arena), "enabled", cj_bool(arena, true)));
  if (s->phone_enabled || cfg_has_test_numbers(s)) {
    const femu_json_val_t *phone = cj_obj(arena);
    if (s->phone_enabled) phone = cj_setc(arena, phone, "enabled", cj_bool(arena, true));
    if (cfg_has_test_numbers(s)) phone = cj_setc(arena, phone, "testPhoneNumbers", s->test_numbers);
    out = cj_setc(arena, out, "phoneNumber", phone);
  }
  return out;
}

/* `AuthStore::authorized_domains`: the written list, else a new Firebase project's. */
static const femu_json_val_t *cfg_authorized_domains(femu_arena_t *arena, const femu_json_val_t *doc, femu_slice_t project) {
  const femu_json_val_t *written = cj_get(doc, "authorizedDomains");
  if (written != NULL && written->kind == FEMU_JSON_ARRAY) return written;
  femu_slice_t a[] = {project, CFG_S(".firebaseapp.com")};
  femu_slice_t b[] = {project, CFG_S(".web.app")};
  const femu_json_val_t *items[] = {cj_cstr(arena, "localhost"), cj_str(arena, cfg_concat(arena, a, 2U)),
                                    cj_str(arena, cfg_concat(arena, b, 2U))};
  for (size_t i = 0U; i < 3U; i++) {
    if (items[i] == NULL || items[i]->u.str_val.ptr == NULL) return NULL;
  }
  return cj_arr(arena, items, 3U);
}

bool auth_config_authorizes_domain(const femu_services_t *svc, femu_slice_t project, femu_slice_t host, femu_arena_t *arena) {
  femu_slice_t raw;
  const femu_json_val_t *doc = NULL;
  if (femu_btree_get(&svc->auth_store, CFG_S(kAuthDocKey), &raw)) {
    femu_json_val_t parsed;
    if (femu_json_parse(raw, arena, &parsed) != FEMU_JSON_OK || parsed.kind != FEMU_JSON_OBJECT ||
        arena->allocation_failed) {
      return false;
    }
    doc = &parsed;
    const femu_json_val_t *domains = cfg_authorized_domains(arena, doc, project);
    if (domains == NULL || arena->allocation_failed) return false;
    for (size_t i = 0U; i < domains->u.array_val.count; i++) {
      const femu_json_val_t *d = &domains->u.array_val.items[i];
      if (d->kind != FEMU_JSON_STRING || d->u.str_val.len != host.len) continue;
      bool same = true;
      for (size_t k = 0U; same && k < host.len; k++) {
        uint8_t a = d->u.str_val.ptr[k], b = host.ptr[k];
        if (a >= 'A' && a <= 'Z') a = (uint8_t)(a + ('a' - 'A'));
        if (b >= 'A' && b <= 'Z') b = (uint8_t)(b + ('a' - 'A'));
        same = a == b;
      }
      if (same) return true;
    }
    return false;
  }
  doc = cfg_seed_doc(svc, arena, NULL);
  if (doc == NULL || arena->allocation_failed) return false;
  const femu_json_val_t *domains = cfg_authorized_domains(arena, doc, project);
  if (domains == NULL || arena->allocation_failed) return false;
  for (size_t i = 0U; i < domains->u.array_val.count; i++) {
    const femu_json_val_t *d = &domains->u.array_val.items[i];
    if (d->kind != FEMU_JSON_STRING || d->u.str_val.len != host.len) continue;
    bool same = true;
    for (size_t k = 0U; same && k < host.len; k++) {
      uint8_t a = d->u.str_val.ptr[k], b = host.ptr[k];
      if (a >= 'A' && a <= 'Z') a = (uint8_t)(a + ('a' - 'A'));
      if (b >= 'A' && b <= 'Z') b = (uint8_t)(b + ('a' - 'A'));
      same = a == b;
    }
    if (same) return true;
  }
  return false;
}

/* `hash_config`: production's scrypt parameters, the signer key derived from the project id. */
static const femu_json_val_t *cfg_hash_config(femu_arena_t *arena, femu_slice_t project) {
  femu_slice_t parts[] = {CFG_S("fireemu scrypt signer key "), project};
  femu_slice_t seed = cfg_concat(arena, parts, 2U);
  if (seed.ptr == NULL) return NULL;
  uint8_t digest[64];
  cfg_sha512(seed, digest);
  femu_slice_t key, separator;
  const uint8_t seven = 7U;
  if (femu_base64_std_encode(femu_slice_from_bytes(digest, 64U), arena, &key) != FEMU_CRYPTO_OK ||
      femu_base64_std_encode(femu_slice_from_bytes(&seven, 1U), arena, &separator) != FEMU_CRYPTO_OK) {
    return NULL;
  }
  const femu_json_val_t *out = cj_setc(arena, cj_obj(arena), "algorithm", cj_cstr(arena, "SCRYPT"));
  out = cj_setc(arena, out, "signerKey", cj_str(arena, key));
  out = cj_setc(arena, out, "saltSeparator", cj_str(arena, separator));
  out = cj_setc(arena, out, "rounds", cj_int(arena, 8));
  return cj_setc(arena, out, "memoryCost", cj_int(arena, 14));
}

static bool cfg_doc_bool(const femu_json_val_t *obj, const char *key) {
  const femu_json_val_t *v = cj_get(obj, key);
  return v != NULL && v->kind == FEMU_JSON_BOOL && v->u.bool_val;
}

/* What both documents are assembled from. */
typedef struct {
  femu_slice_t project;
  const femu_json_val_t *doc;
  auth_project_config_t config;
  auth_mfa_config_t mfa;
} cfg_sources_t;

static cfg_sources_t cfg_sources(const femu_services_t *svc, femu_slice_t project, femu_arena_t *arena) {
  cfg_sources_t s;
  s.project = project;
  s.doc = cfg_load_doc(svc, arena);
  s.config = auth_load_project_config(svc);
  s.mfa = auth_load_mfa_config(svc);
  return s;
}

static const femu_json_val_t *cfg_strict_document(femu_arena_t *arena, const cfg_sources_t *src) {
  femu_slice_t project = src->project;
  const femu_json_val_t *doc = src->doc;
  const femu_json_val_t *members = cfg_doc_members(doc);
  cfg_sign_in_t sign_in_cfg = cfg_sign_in_of(doc, arena);
  const femu_json_val_t *sign_in = cfg_sign_in_providers(arena, &sign_in_cfg);
  sign_in = cj_setc(arena, sign_in, "allowDuplicateEmails", cj_bool(arena, src->config.allow_duplicate_emails));
  sign_in = cj_setc(arena, sign_in, "hashConfig", cfg_hash_config(arena, project));
  const femu_json_val_t *quota = cj_obj(arena);
  const femu_json_val_t *sign_up = cj_get(members, kSignUpQuota);
  if (sign_up == NULL) sign_up = cfg_public_signup_quota(arena, cj_get(doc, "temporaryQuota"));
  if (sign_up != NULL) quota = cj_setc(arena, quota, "signUpQuotaConfig", sign_up);
  const femu_json_val_t *perm = cj_get(doc, "permissions");
  const femu_json_val_t *permissions = cj_setc(arena, cj_obj(arena), "disabledUserSignup", cj_bool(arena, cfg_doc_bool(perm, "disabledUserSignup")));
  permissions = cj_setc(arena, permissions, "disabledUserDeletion", cj_bool(arena, cfg_doc_bool(perm, "disabledUserDeletion")));
  const femu_json_val_t *client = cj_setc(arena, cj_obj(arena), "permissions", permissions);
  client = cj_setc(arena, client, "firebaseSubdomain", cj_str(arena, project));
  femu_slice_t name_parts[] = {CFG_S("projects/"), project, CFG_S("/config")};
  const femu_json_val_t *out = cj_setc(arena, cj_obj(arena), "name", cj_str(arena, cfg_concat(arena, name_parts, 3U)));
  out = cj_setc(arena, out, "signIn", sign_in);
  out = cj_setc(arena, out, "quota", quota);
  out = cj_setc(arena, out, "multiTenant", cj_obj(arena));
  out = cj_setc(arena, out, "authorizedDomains", cfg_authorized_domains(arena, doc, project));
  out = cj_setc(arena, out, "subtype", cj_cstr(arena, "IDENTITY_PLATFORM"));
  out = cj_setc(arena, out, "client", client);
  out = cj_setc(arena, out, "mfa", cfg_mfa_json(arena, &src->mfa));
  out = cj_setc(arena, out, "blockingFunctions", cj_obj(arena));
  out = cj_setc(arena, out, "emailPrivacyConfig",
                cj_setc(arena, cj_obj(arena), "enableImprovedEmailPrivacy", cj_bool(arena, src->config.improved_email_privacy)));
  out = cj_setc(arena, out, "defaultHostingSite", cj_str(arena, project));
  const femu_json_val_t *policy = cj_get(doc, "passwordPolicyConfig");
  if (out != NULL && cj_is_obj(policy)) {
    const femu_json_val_t *versions = cj_get(policy, "passwordPolicyVersions");
    if (versions != NULL && versions->kind == FEMU_JSON_ARRAY) {
      size_t n = versions->u.array_val.count;
      const femu_json_val_t **items = (const femu_json_val_t **)femu_arena_alloc(arena, (n + 1U) * sizeof(*items));
      if (items == NULL) return NULL;
      for (size_t i = 0U; i < n; i++) {
        items[i] = cj_setc(arena, &versions->u.array_val.items[i], "schemaVersion", cj_int(arena, 1));
        if (items[i] == NULL) return NULL;
      }
      policy = cj_setc(arena, policy, "passwordPolicyVersions", cj_arr(arena, items, n));
    }
    const femu_json_val_t *time = cj_get(members, kPolicyUpdateTime);
    if (policy != NULL && time != NULL) policy = cj_setc(arena, policy, "lastUpdateTime", time);
    out = policy != NULL ? cj_setc(arena, out, "passwordPolicyConfig", policy) : NULL;
  }
  /* A false switch of the members modelled here is left out; a written member keeps what was written. */
  out = cj_without_false(arena, out);
  const femu_json_val_t *written = cj_get(members, kPolicyWrittenOptions);
  const femu_slice_t options_path[] = {CFG_S("passwordPolicyConfig"), CFG_S("passwordPolicyVersions")};
  const femu_json_val_t *pv = cj_lookup(out, options_path, 2U);
  if (out != NULL && written != NULL && written->kind == FEMU_JSON_ARRAY && pv != NULL && pv->kind == FEMU_JSON_ARRAY &&
      pv->u.array_val.count > 0U) {
    const femu_json_val_t *first = &pv->u.array_val.items[0];
    const femu_json_val_t *options = cj_get(first, "customStrengthOptions");
    if (cj_is_obj(options)) {
      for (size_t i = 0U; options != NULL && i < written->u.array_val.count; i++) {
        const femu_json_val_t *name = &written->u.array_val.items[i];
        if (name->kind == FEMU_JSON_STRING && femu_json_object_get(options, name->u.str_val) == NULL) {
          options = cj_set(arena, options, name->u.str_val, cj_bool(arena, false));
        }
      }
      const femu_json_val_t *version = options != NULL ? cj_setc(arena, first, "customStrengthOptions", options) : NULL;
      const femu_json_val_t **items = (const femu_json_val_t **)femu_arena_alloc(arena, pv->u.array_val.count * sizeof(*items));
      if (version == NULL || items == NULL) return NULL;
      items[0] = version;
      for (size_t i = 1U; i < pv->u.array_val.count; i++) items[i] = &pv->u.array_val.items[i];
      bool ok = true;
      out = cj_put(arena, out, options_path, 2U, cj_arr(arena, items, pv->u.array_val.count), &ok);
    }
  }
  for (size_t m = 0U; out != NULL && m < CFG_STORED_MEMBER_COUNT; m++) {
    const femu_json_val_t *value = cfg_member_value(arena, members, kStoredMembers[m], project);
    if (value == NULL) continue;
    if (strcmp(kStoredMembers[m], "multiTenant") == 0) value = cj_without_false(arena, value);
    out = value != NULL ? cj_setc(arena, out, kStoredMembers[m], value) : NULL;
  }
  return out;
}

static const femu_json_val_t *cfg_emulator_document(femu_arena_t *arena, const cfg_sources_t *src) {
  const femu_json_val_t *doc = src->doc;
  const femu_json_val_t *members = cfg_doc_members(doc);
  cfg_sign_in_t s = cfg_sign_in_of(doc, arena);
  bool sign_in_written = !s.email_enabled || s.password_required || !s.anonymous_enabled || !s.phone_enabled || cfg_has_test_numbers(&s);
  const femu_json_val_t *sign_in = sign_in_written ? cfg_sign_in_emulator(arena, &s) : cj_obj(arena);
  sign_in = cj_setc(arena, sign_in, "allowDuplicateEmails", cj_bool(arena, src->config.allow_duplicate_emails));
  const femu_json_val_t *out = cj_setc(arena, cj_obj(arena), "signIn", sign_in);
  out = cj_setc(arena, out, "blockingFunctions", cj_obj(arena));
  out = cj_setc(arena, out, "emailPrivacyConfig",
                cj_setc(arena, cj_obj(arena), "enableImprovedEmailPrivacy", cj_bool(arena, src->config.improved_email_privacy)));
  if (!cfg_mfa_is_default(&src->mfa)) out = cj_setc(arena, out, "mfa", cfg_mfa_json(arena, &src->mfa));
  const femu_json_val_t *perm = cj_get(doc, "permissions");
  bool signup = cfg_doc_bool(perm, "disabledUserSignup"), deletion = cfg_doc_bool(perm, "disabledUserDeletion");
  if (signup || deletion) {
    const femu_json_val_t *p = cj_setc(arena, cj_obj(arena), "disabledUserSignup", cj_bool(arena, signup));
    p = cj_setc(arena, p, "disabledUserDeletion", cj_bool(arena, deletion));
    out = cj_setc(arena, out, "client", cj_setc(arena, cj_obj(arena), "permissions", p));
  }
  const femu_json_val_t *policy = cj_get(doc, "passwordPolicyConfig");
  if (cj_is_obj(policy)) out = cj_setc(arena, out, "passwordPolicyConfig", policy);
  const femu_json_val_t *quota = cj_obj(arena);
  const femu_json_val_t *sign_up = cj_get(members, kSignUpQuota);
  if (sign_up == NULL) sign_up = cfg_public_signup_quota(arena, cj_get(doc, "temporaryQuota"));
  if (sign_up != NULL) quota = cj_setc(arena, quota, "signUpQuotaConfig", sign_up);
  cfg_quota_sim_t sim = cfg_quota_sim_from_stored(cj_get(doc, "quotaSimulation"));
  if (sim.mode != 0) quota = cj_setc(arena, quota, "quotaSimulation", cfg_quota_sim_json(arena, &sim));
  if (quota != NULL && quota->u.object_val.count > 0U) out = cj_setc(arena, out, "quota", quota);
  const femu_json_val_t *domains = cj_get(doc, "authorizedDomains");
  if (domains != NULL) out = cj_setc(arena, out, "authorizedDomains", domains);
  for (size_t i = 0U; out != NULL && members != NULL && i < members->u.object_val.count; i++) {
    const femu_json_member_t *m = &members->u.object_val.members[i];
    if (m->key.len > 0U && m->key.ptr[0] == (uint8_t)'_') continue;
    out = cj_set(arena, out, m->key, m->value);
  }
  return out;
}

static const femu_json_val_t *cfg_document(const femu_services_t *svc, femu_slice_t project, femu_arena_t *arena) {
  cfg_sources_t src = cfg_sources(svc, project, arena);
  return cfg_strict(svc) ? cfg_strict_document(arena, &src) : cfg_emulator_document(arena, &src);
}

/* `patch_answer`: the configuration without the email templates (strict). */
static const femu_json_val_t *cfg_patch_answer(femu_arena_t *arena, const femu_json_val_t *document) {
  const femu_slice_t path[] = {CFG_S("notification"), CFG_S("sendEmail")};
  const femu_json_val_t *send_email = cj_lookup(document, path, 2U);
  if (!cj_is_obj(send_email)) return document;
  for (size_t t = 0U; send_email != NULL && t < CFG_N(kTemplateNames); t++) send_email = cj_setc(arena, send_email, kTemplateNames[t], NULL);
  bool ok = true;
  return send_email != NULL ? cj_put(arena, document, path, 2U, send_email, &ok) : NULL;
}

static bool cfg_reply_value(femu_arena_t *arena,
                            const femu_json_val_t *value,
                            uint16_t *out_status,
                            const char **out_reason,
                            const char **out_content_type,
                            femu_slice_t *out_body) {
  femu_slice_t text = cj_text(arena, value);
  if (text.ptr == NULL) return auth_reply_oom(arena, AUTH_OUT);
  *out_body = text;
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}

/* --- PATCH (`project_config_management`) --- */

/* The most update mask paths one request may name; past it the request is refused as INVALID_ARGUMENT. */
#define CFG_MAX_MASK_FIELDS 64U

/* `update_mask_with`: the `updateMask` query parameter's fields (named once; each a dotted path of identifiers; a
 * repeated field counted once). `*out_masked` false when the request has none. */
static bool cfg_update_mask(const femu_qparams_t *qp, femu_slice_t *fields, size_t cap, size_t *out_count, bool *out_masked) {
  *out_count = 0U;
  *out_masked = false;
  femu_slice_t value = femu_slice_from_cstr("");
  for (size_t i = 0U; qp != NULL && i < qp->count; i++) {
    if (!femu_auth_text_is(qp->keys[i].ptr, qp->keys[i].len, (const uint8_t *)"updateMask", sizeof("updateMask") - 1U)) continue;
    if (*out_masked) return false;
    *out_masked = true;
    value = qp->vals[i];
  }
  size_t start = 0U;
  while (value.len > 0U && start <= value.len) {
    size_t end = start;
    while (end < value.len && value.ptr[end] != (uint8_t)',') end++;
    femu_slice_t field = femu_slice_from_bytes(value.ptr + start, end - start);
    bool at_part_start = true;
    if (field.len == 0U) return false;
    for (size_t k = 0U; k < field.len; k++) {
      uint8_t ch = field.ptr[k];
      if (ch == (uint8_t)'.') {
        if (at_part_start) return false;
        at_part_start = true;
        continue;
      }
      bool alpha = (ch >= (uint8_t)'a' && ch <= (uint8_t)'z') || (ch >= (uint8_t)'A' && ch <= (uint8_t)'Z') || ch == (uint8_t)'_';
      bool digit = ch >= (uint8_t)'0' && ch <= (uint8_t)'9';
      if (!(alpha || (!at_part_start && digit))) return false;
      at_part_start = false;
    }
    if (at_part_start) return false;
    bool seen = false;
    for (size_t k = 0U; k < *out_count; k++) {
      if (femu_slice_eq(fields[k], field)) seen = true;
    }
    if (!seen) {
      if (*out_count >= cap) return false;
      fields[(*out_count)++] = field;
    }
    start = end + 1U;
  }
  return true;
}

/* Whether every `Origin` the request carries is a loopback page (`origin_is_local`); none is local too. */
static bool cfg_origin_is_local(const femu_http1_req_t *req) {
  for (size_t i = 0U; i < req->header_count; i++) {
    femu_slice_t name = req->headers[i].name;
    bool is_origin = name.len == 6U;
    for (size_t k = 0U; is_origin && k < 6U; k++) {
      uint8_t ch = name.ptr[k];
      if (ch >= 'A' && ch <= 'Z') ch = (uint8_t)(ch + ('a' - 'A'));
      is_origin = ch == (uint8_t)"origin"[k];
    }
    if (is_origin && !femu_origin_is_loopback(req->headers[i].value)) return false;
  }
  return true;
}

static const char *const kSignInProviderFields[] = {
    "signIn.email",       "signIn.email.enabled",       "signIn.email.passwordRequired",       "signIn.anonymous",
    "signIn.anonymous.enabled", "signIn.phoneNumber", "signIn.phoneNumber.enabled", "signIn.phoneNumber.testPhoneNumbers",
    "authorizedDomains",
};

static const char *const kModelledFields[] = {
    "mfa",
    "mfa.state",
    "signIn",
    "signIn.allowDuplicateEmails",
    "emailPrivacyConfig",
    "emailPrivacyConfig.enableImprovedEmailPrivacy",
    "client.permissions",
    "client.permissions.disabledUserSignup",
    "client.permissions.disabledUserDeletion",
    "passwordPolicyConfig",
    "passwordPolicyConfig.passwordPolicyEnforcementState",
    "passwordPolicyConfig.forceUpgradeOnSignin",
    "passwordPolicyConfig.passwordPolicyVersions",
    "quota",
    "quota.signUpQuotaConfig",
    "quota.quotaSimulation",
    "quota.quotaSimulation.mode",
    "quota.quotaSimulation.algorithm",
    "quota.quotaSimulation.defaultQuotaPerHour",
    "quota.quotaSimulation.maxTrackedBuckets",
    "blockingFunctions",
    "blockingFunctions.triggers",
    "blockingFunctions.triggers.beforeCreate",
    "blockingFunctions.triggers.beforeSignIn",
    "blockingFunctions.triggers.beforeSendEmail",
    "blockingFunctions.triggers.beforeSendSms",
    "blockingFunctions.forwardInboundCredentials",
    "blockingFunctions.forwardInboundCredentials.idToken",
    "blockingFunctions.forwardInboundCredentials.accessToken",
    "blockingFunctions.forwardInboundCredentials.refreshToken",
};

static bool cfg_in_list(femu_slice_t field, const char *const *list, size_t count) {
  for (size_t i = 0U; i < count; i++) {
    if (femu_auth_text_is(field.ptr, field.len, (const uint8_t *)list[i], strlen(list[i]))) return true;
  }
  return false;
}

/* `valid_project_config_field || stored_member_field`. */
static bool cfg_modelled_field(femu_slice_t field) {
  if (cfg_in_list(field, kModelledFields, CFG_N(kModelledFields)) ||
      cfg_in_list(field, kSignInProviderFields, CFG_N(kSignInProviderFields))) {
    return true;
  }
  for (size_t m = 0U; m < CFG_STORED_MEMBER_COUNT; m++) {
    if (femu_auth_path_under(field.ptr, field.len, (const uint8_t *)kStoredMembers[m], strlen(kStoredMembers[m]))) return true;
  }
  return false;
}

static bool cfg_any_field(const femu_slice_t *fields, size_t count, const char *name) {
  for (size_t i = 0U; i < count; i++) {
    if (femu_auth_text_is(fields[i].ptr, fields[i].len, (const uint8_t *)name, strlen(name))) return true;
  }
  return false;
}

/* `validate_project_config_payload`, for what the proto reading leaves to it: a supplied policy, quota or blocking
 * configuration that cannot be read. */
static bool cfg_validate_payload(const femu_json_val_t *body, bool strict, cfg_err_t *e) {
  const femu_json_val_t *policy = cj_get(body, "passwordPolicyConfig");
  if (policy != NULL && cj_get(policy, "passwordPolicyVersions") != NULL) {
    cfg_policy_t p;
    if (!cfg_policy_from_json(policy, strict, &p, e)) return false;
  }
  const femu_json_val_t *quota = cj_get(body, "quota");
  if (!cj_is_null(quota)) {
    cfg_quota_sim_t sim = cfg_quota_sim_default();
    if (!cfg_quota_from_json(quota, &sim, e)) return false;
  }
  const femu_json_val_t *blocking = cj_get(body, "blockingFunctions");
  if (!cj_is_null(blocking)) {
    static const char *const kBlocking[] = {"triggers", "forwardInboundCredentials"};
    static const char *const kStrictEvents[] = {"beforeCreate", "beforeSignIn", "beforeSendEmail", "beforeSendSms"};
    static const char *const kForward[] = {"idToken", "accessToken", "refreshToken"};
    if (!cfg_only_members(blocking, kBlocking, 2U)) return cfg_fail(e, CFG_ERR_INVALID);
    const femu_json_val_t *triggers = cj_get(blocking, "triggers");
    if (!cj_is_null(triggers)) {
      if (!cfg_only_members(triggers, kStrictEvents, strict ? 4U : 2U)) return cfg_fail(e, CFG_ERR_INVALID);
      for (size_t i = 0U; i < triggers->u.object_val.count; i++) {
        const femu_json_val_t *t = triggers->u.object_val.members[i].value;
        if (cj_is_null(t)) continue;
        if (!cj_is_obj(t)) return cfg_fail(e, CFG_ERR_INVALID);
        for (size_t k = 0U; k < t->u.object_val.count; k++) {
          femu_slice_t key = t->u.object_val.members[k].key;
          if (!femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"functionUri", sizeof("functionUri") - 1U) && !(strict && femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"updateTime", sizeof("updateTime") - 1U))) return cfg_fail(e, CFG_ERR_INVALID);
        }
        const femu_json_val_t *time = cj_get(t, "updateTime");
        const femu_json_val_t *uri = cj_get(t, "functionUri");
        if ((time != NULL && time->kind != FEMU_JSON_STRING) || uri == NULL || uri->kind != FEMU_JSON_STRING || uri->u.str_val.len == 0U) {
          return cfg_fail(e, CFG_ERR_INVALID);
        }
      }
    }
    const femu_json_val_t *forward = cj_get(blocking, "forwardInboundCredentials");
    if (!cj_is_null(forward)) {
      if (!cfg_only_members(forward, kForward, 3U)) return cfg_fail(e, CFG_ERR_INVALID);
      for (size_t i = 0U; i < forward->u.object_val.count; i++) {
        femu_json_kind_t k = forward->u.object_val.members[i].value->kind;
        if (k != FEMU_JSON_BOOL && k != FEMU_JSON_NULL) return cfg_fail(e, CFG_ERR_INVALID);
      }
    }
  }
  return true;
}

/* `nested_bool_default_false`, after the proto reading made every present switch a boolean. */
static bool cfg_body_bool(const femu_json_val_t *body, const char *a, const char *b, const char *c) {
  const femu_json_val_t *v = cj_get(cj_get(body, a), b);
  if (c != NULL) v = cj_get(v, c);
  return v != NULL && v->kind == FEMU_JSON_BOOL && v->u.bool_val;
}

/* `sign_in_config_from_update`: `*out_changed` false when the mask names no sign-in provider field. `domains` is
 * the written list (or NULL to keep it). */
static bool cfg_sign_in_from_update(cfg_sign_in_t *next, const femu_json_val_t **domains, const femu_json_val_t *body,
                                    const femu_slice_t *fields, size_t count, femu_arena_t *arena, bool *out_changed, cfg_err_t *e) {
  *out_changed = false;
  const femu_json_val_t *sign_in = cj_get(body, "signIn");
  const femu_json_val_t *numbers = cj_get(cj_get(sign_in, "phoneNumber"), "testPhoneNumbers");
  const femu_json_val_t *written_numbers = cj_is_obj(numbers) ? numbers : cj_obj(arena);
  for (size_t i = 0U; i < count; i++) {
    femu_slice_t f = fields[i];
    bool sign_in_whole = femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"signIn", sizeof("signIn") - 1U);
    if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"signIn.email", sizeof("signIn.email") - 1U) || (sign_in_whole && !cj_is_null(cj_get(sign_in, "email")))) {
      next->email_enabled = cfg_body_bool(body, "signIn", "email", "enabled");
      next->password_required = cfg_body_bool(body, "signIn", "email", "passwordRequired");
      *out_changed = true;
    }
    if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"signIn.anonymous", sizeof("signIn.anonymous") - 1U) || (sign_in_whole && !cj_is_null(cj_get(sign_in, "anonymous")))) {
      next->anonymous_enabled = cfg_body_bool(body, "signIn", "anonymous", "enabled");
      *out_changed = true;
    }
    if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"signIn.phoneNumber", sizeof("signIn.phoneNumber") - 1U) || (sign_in_whole && !cj_is_null(cj_get(sign_in, "phoneNumber")))) {
      next->phone_enabled = cfg_body_bool(body, "signIn", "phoneNumber", "enabled");
      next->test_numbers = written_numbers;
      *out_changed = true;
    }
    if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"signIn.email.enabled", sizeof("signIn.email.enabled") - 1U)) {
      next->email_enabled = cfg_body_bool(body, "signIn", "email", "enabled");
    } else if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"signIn.email.passwordRequired", sizeof("signIn.email.passwordRequired") - 1U)) {
      next->password_required = cfg_body_bool(body, "signIn", "email", "passwordRequired");
    } else if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"signIn.anonymous.enabled", sizeof("signIn.anonymous.enabled") - 1U)) {
      next->anonymous_enabled = cfg_body_bool(body, "signIn", "anonymous", "enabled");
    } else if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"signIn.phoneNumber.enabled", sizeof("signIn.phoneNumber.enabled") - 1U)) {
      next->phone_enabled = cfg_body_bool(body, "signIn", "phoneNumber", "enabled");
    } else if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"signIn.phoneNumber.testPhoneNumbers", sizeof("signIn.phoneNumber.testPhoneNumbers") - 1U)) {
      next->test_numbers = written_numbers;
    } else if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"authorizedDomains", sizeof("authorizedDomains") - 1U)) {
      const femu_json_val_t *list = cj_get(body, "authorizedDomains");
      *domains = list != NULL && list->kind == FEMU_JSON_ARRAY ? list : cj_arr(arena, NULL, 0U);
      if (*domains == NULL) return cfg_fail(e, CFG_ERR_OOM);
    } else {
      continue;
    }
    *out_changed = true;
  }
  if (!*out_changed) return true;
  /* `SignInConfig::is_valid`: non-empty string domains, at most ten E.164 test numbers. */
  if (*domains != NULL) {
    for (size_t i = 0U; i < (*domains)->u.array_val.count; i++) {
      const femu_json_val_t *d = &(*domains)->u.array_val.items[i];
      if (d->kind != FEMU_JSON_STRING || d->u.str_val.len == 0U) return cfg_fail(e, CFG_ERR_INVALID);
    }
  }
  if (next->test_numbers->u.object_val.count > 10U) return cfg_fail(e, CFG_ERR_INVALID);
  for (size_t i = 0U; i < next->test_numbers->u.object_val.count; i++) {
    if (!femu_auth_config_phone_ok(next->test_numbers->u.object_val.members[i].key.ptr, next->test_numbers->u.object_val.members[i].key.len) ||
        next->test_numbers->u.object_val.members[i].value->kind != FEMU_JSON_STRING) {
      return cfg_fail(e, CFG_ERR_INVALID);
    }
  }
  return true;
}

/* `with_derived_members`: the tenant switch, the normalized sign-up quota, and when the password policy was last
 * written and which of its options. */
static const femu_json_val_t *cfg_with_derived_members(femu_arena_t *arena, const femu_json_val_t *members, const femu_json_val_t *body,
                                                       const femu_slice_t *fields, size_t count, bool policy_configured,
                                                       femu_i128_t now) {
  if (cfg_any_field(fields, count, "multiTenant") || cfg_any_field(fields, count, "multiTenant.allowTenants")) {
    bool allowed = cfg_body_bool(body, "multiTenant", "allowTenants", NULL);
    members = cj_setc(arena, members, kAllowTenants, allowed ? cj_bool(arena, true) : NULL);
  }
  bool quota = false, policy = false, versions = false;
  for (size_t i = 0U; i < count; i++) {
    if (femu_auth_text_is(fields[i].ptr, fields[i].len, (const uint8_t *)"quota", sizeof("quota") - 1U) || femu_svc_prefix(fields[i].ptr, fields[i].len, (const uint8_t *)"quota.signUpQuotaConfig", sizeof("quota.signUpQuotaConfig") - 1U)) quota = true;
    if (femu_svc_prefix(fields[i].ptr, fields[i].len, (const uint8_t *)"passwordPolicyConfig", sizeof("passwordPolicyConfig") - 1U)) policy = true;
    if (femu_auth_text_is(fields[i].ptr, fields[i].len, (const uint8_t *)"passwordPolicyConfig", sizeof("passwordPolicyConfig") - 1U) || femu_svc_prefix(fields[i].ptr, fields[i].len, (const uint8_t *)"passwordPolicyConfig.passwordPolicyVersions", sizeof("passwordPolicyConfig.passwordPolicyVersions") - 1U)) {
      versions = true;
    }
  }
  if (members != NULL && quota) members = cj_setc(arena, members, kSignUpQuota, cfg_normalized_sign_up_quota(arena, body));
  if (members != NULL && policy) {
    const femu_json_val_t *time = NULL;
    if (policy_configured) {
      char buf[FEMU_RFC3339_MAX_BYTES];
      size_t len = 0U;
      if (femu_format_rfc3339(now, false, buf, &len) == FEMU_CLOCK_OK) {
        time = cj_str(arena, femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)buf, len)));
      }
    }
    members = cj_setc(arena, members, kPolicyUpdateTime, time);
    if (members != NULL && !policy_configured) {
      members = cj_setc(arena, members, kPolicyWrittenOptions, NULL);
    } else if (members != NULL && versions) {
      const femu_slice_t path[] = {CFG_S("passwordPolicyConfig"), CFG_S("passwordPolicyVersions")};
      const femu_json_val_t *pv = cj_lookup(body, path, 2U);
      const femu_json_val_t *options = pv != NULL && pv->kind == FEMU_JSON_ARRAY && pv->u.array_val.count > 0U
                                           ? cj_get(&pv->u.array_val.items[0], "customStrengthOptions")
                                           : NULL;
      const femu_json_val_t *names = NULL;
      if (cj_is_obj(options)) {
        size_t n = options->u.object_val.count;
        const femu_json_val_t **items = (const femu_json_val_t **)femu_arena_alloc(arena, (n + 1U) * sizeof(*items));
        if (items == NULL) return NULL;
        for (size_t i = 0U; i < n; i++) {
          items[i] = cj_str(arena, options->u.object_val.members[i].key);
          if (items[i] == NULL) return NULL;
        }
        names = cj_arr(arena, items, n);
        if (names == NULL) return NULL;
      }
      members = cj_setc(arena, members, kPolicyWrittenOptions, names);
    }
  }
  return members;
}

/* Parses a positive protobuf duration string (`Ns` or `N.Fs`, 1..9 fraction digits) into signed 128-bit nanos. */
static bool cfg_parse_positive_duration_i128(femu_slice_t s, femu_i128_t *out_ns) {
  if (s.len < 2U || s.ptr[s.len - 1U] != 's' || s.ptr[0] == '+' || s.ptr[0] == '-') return false;
  size_t body = s.len - 1U;
  size_t dot = body;
  for (size_t i = 0U; i < body; i++) {
    if (s.ptr[i] == '.') {
      if (dot != body) return false;
      dot = i;
    } else if (s.ptr[i] < '0' || s.ptr[i] > '9') {
      return false;
    }
  }
  size_t sec_len = dot;
  size_t frac_len = dot < body ? (body - dot - 1U) : 0U;
  if (sec_len == 0U || (dot < body && (frac_len == 0U || frac_len > 9U))) return false;
  __int128 secs = 0;
  const __int128 max_i128 = ((__int128)1 << 126) - 1 + ((__int128)1 << 126);
  for (size_t i = 0U; i < sec_len; i++) {
    int d = (int)(s.ptr[i] - '0');
    if (secs > (max_i128 - d) / 10) return false;
    secs = secs * 10 + d;
  }
  uint32_t frac = 0U;
  for (size_t i = 0U; i < 9U; i++) {
    uint32_t d = i < frac_len ? (uint32_t)(s.ptr[dot + 1U + i] - '0') : 0U;
    frac = frac * 10U + d;
  }
  unsigned __int128 usecs = (unsigned __int128)secs;
  if (!femu_auth_quota_duration_fits_i128((uint64_t)(usecs >> 64), (uint64_t)usecs, frac)) return false;
  if (secs == 0 && frac == 0U) return false;
  unsigned __int128 total_ns = usecs * 1000000000U + (unsigned __int128)frac;
  *out_ns = (femu_i128_t){.hi = (int64_t)(total_ns >> 64), .lo = (uint64_t)total_ns};
  return true;
}

static bool cfg_temporary_quota_valid(const femu_json_val_t *sq, int64_t *out_quota, femu_i128_t *out_start,
                                      femu_i128_t *out_dur, femu_slice_t *out_dur_str) {
  if (!cj_is_obj(sq)) return false;
  const femu_json_val_t *sq_q = cj_get(sq, "quota");
  const femu_json_val_t *sq_s = cj_get(sq, "startTime");
  const femu_json_val_t *sq_d = cj_get(sq, "quotaDuration");
  const femu_json_val_t *sq_sec = cj_get(sq, "_startSec");
  const femu_json_val_t *sq_nanos = cj_get(sq, "_startNanos");
  if (sq_q == NULL || sq_q->kind != FEMU_JSON_STRING || sq_q->u.str_val.len == 0U ||
      sq_d == NULL || sq_d->kind != FEMU_JSON_STRING || sq_d->u.str_val.len == 0U) {
    return false;
  }
  uint64_t qn = 0ULL;
  for (size_t i = 0U; i < sq_q->u.str_val.len; i++) {
    uint8_t ch = sq_q->u.str_val.ptr[i];
    if (ch < '0' || ch > '9') return false;
    uint64_t d = (uint64_t)(ch - '0');
    if (!femu_auth_quota_int64_digit_ok(qn, d)) return false;
    qn = qn * 10ULL + d;
  }
  femu_i128_t start_ns, dur_ns;
  if (sq_sec != NULL || sq_nanos != NULL) {
    if (sq_sec == NULL || sq_sec->kind != FEMU_JSON_INT64 || sq_nanos == NULL || sq_nanos->kind != FEMU_JSON_INT64 ||
        sq_nanos->u.int64_val < 0 || sq_nanos->u.int64_val >= 1000000000) {
      return false;
    }
    start_ns = femu_i128_from_sec_nanos(sq_sec->u.int64_val, (uint32_t)sq_nanos->u.int64_val);
  } else {
    size_t at = 0U;
    if (sq_s == NULL || sq_s->kind != FEMU_JSON_STRING || sq_s->u.str_val.len == 0U ||
        femu_parse_rfc3339(sq_s->u.str_val, &start_ns, &at) != FEMU_CLOCK_OK) {
      return false;
    }
  }
  if (!cfg_parse_positive_duration_i128(sq_d->u.str_val, &dur_ns)) return false;
  const __int128 max_i128 = ((__int128)1 << 126) - 1 + ((__int128)1 << 126);
  if (femu_i128_to_native(start_ns) > max_i128 - femu_i128_to_native(dur_ns)) return false;
  *out_quota = (int64_t)qn;
  *out_start = start_ns;
  *out_dur = dur_ns;
  *out_dur_str = sq_d->u.str_val;
  return true;
}

/* Formats an instant at Rust `import_export.rs::rfc3339_text` millisecond precision (`YYYY-MM-DDTHH:MM:SS.mmmZ`),
 * supporting years outside `0000..=9999` (e.g. `-001-12-31T23:59:00.000Z`) identically to Rust. */
static bool cfg_format_rfc3339_millis(femu_i128_t instant, char out[48], size_t *out_len) {
  __int128 ns = femu_i128_to_native(instant);
  __int128 rem = ns % 1000000000;
  if (rem < 0) rem += 1000000000;
  __int128 sec128 = (ns - rem) / 1000000000;
  int64_t seconds = sec128 > INT64_MAX ? INT64_MAX : (sec128 < INT64_MIN ? INT64_MIN : (int64_t)sec128);
  int64_t millis = (int64_t)(rem / 1000000);
  int64_t rest = seconds % 86400;
  int64_t days = seconds / 86400;
  if (rest < 0) {
    rest += 86400;
    days -= 1;
  }
  int64_t z = days + 719468;
  int64_t era = (z >= 0 ? z : z - 146096) / 146097;
  uint64_t doe = (uint64_t)(z - era * 146097);
  uint64_t yoe = (doe - doe / 1460U + doe / 36524U - doe / 146096U) / 365U;
  int64_t y = (int64_t)yoe + era * 400;
  uint64_t doy = doe - (365U * yoe + yoe / 4U - yoe / 100U);
  uint64_t mp = (5U * doy + 2U) / 153U;
  uint64_t d = doy - (153U * mp + 2U) / 5U + 1U;
  uint64_t m = mp < 10U ? mp + 3U : mp - 9U;
  if (m <= 2U) y += 1;
  int n = snprintf(out, 48U, "%04" PRId64 "-%02" PRIu64 "-%02" PRIu64 "T%02" PRId64 ":%02" PRId64 ":%02" PRId64 ".%03" PRId64 "Z",
                   y, m, d, rest / 3600, (rest % 3600) / 60, rest % 60, millis);
  if (n <= 0 || (size_t)n >= 48U) return false;
  if (out_len != NULL) *out_len = (size_t)n;
  return true;
}

/* Builds the effective simulatable `temporaryQuota` JSON from an Admin PATCH `body`, matching Rust `identity_toolkit.rs:6809-6830`. */
static const femu_json_val_t *cfg_temporary_quota_from_patch(femu_arena_t *arena, const femu_json_val_t *body) {
  const femu_json_val_t *sq = cj_get(cj_get(body, "quota"), "signUpQuotaConfig");
  if (!cj_is_obj(sq)) return NULL;
  const femu_json_val_t *jq = cj_get(sq, "quota");
  uint64_t qn = 0ULL;
  if (jq != NULL && jq->kind != FEMU_JSON_NULL) {
    if (jq->kind == FEMU_JSON_INT64) {
      if (jq->u.int64_val < 0) return NULL;
      qn = (uint64_t)jq->u.int64_val;
    } else if (jq->kind == FEMU_JSON_STRING && jq->u.str_val.len > 0U) {
      for (size_t i = 0U; i < jq->u.str_val.len; i++) {
        uint8_t ch = jq->u.str_val.ptr[i];
        if (ch < '0' || ch > '9') return NULL;
        uint64_t d = (uint64_t)(ch - '0');
        if (!femu_auth_quota_int64_digit_ok(qn, d)) return NULL;
        qn = qn * 10ULL + d;
      }
    } else {
      return NULL;
    }
  }
  femu_i128_t start_ns = femu_i128_zero();
  const femu_json_val_t *js = cj_get(sq, "startTime");
  if (js != NULL && js->kind == FEMU_JSON_STRING) {
    size_t at = 0U;
    if (femu_parse_rfc3339(js->u.str_val, &start_ns, &at) != FEMU_CLOCK_OK) return NULL;
  }
  const femu_json_val_t *jd = cj_get(sq, "quotaDuration");
  if (jd == NULL || jd->kind != FEMU_JSON_STRING) return NULL;
  femu_i128_t dur_ns;
  if (!cfg_parse_positive_duration_i128(jd->u.str_val, &dur_ns)) return NULL;
  const __int128 max_i128 = ((__int128)1 << 126) - 1 + ((__int128)1 << 126);
  if (femu_i128_to_native(start_ns) > max_i128 - femu_i128_to_native(dur_ns)) return NULL;
  return cfg_build_temp_quota_obj(arena, qn, start_ns, dur_ns);
}

/* Reuse the emulator PATCH validation for both profiles. Only accept settings that survive a write without losing any member. */
static const femu_json_val_t *cfg_artifact_restore_members(femu_slice_t project, const femu_json_val_t *raw,
                                                           femu_arena_t *arena) {
  if (!cj_is_obj(raw)) return NULL;
  const femu_json_val_t *sq_member = cj_get(raw, "signUpQuotaConfig");
  const femu_json_val_t *pub_raw = raw;
  if (sq_member != NULL) {
    if (!cj_is_obj(sq_member)) return NULL;
    const femu_json_val_t *wrapped = cj_setc(arena, cj_obj(arena), "quota",
                                             cj_setc(arena, cj_obj(arena), "signUpQuotaConfig", sq_member));
    const femu_json_val_t *norm = cfg_normalized_sign_up_quota(arena, wrapped);
    if (norm == NULL || !femu_json_value_eq(norm, sq_member) || arena->allocation_failed) return NULL;
    pub_raw = cj_setc(arena, raw, "signUpQuotaConfig", NULL);
    if (pub_raw == NULL || arena->allocation_failed) return NULL;
  }
  const femu_json_val_t *members = NULL;
  if (pub_raw->u.object_val.count > 0U) {
    femu_slice_t fields[CFG_STORED_MEMBER_COUNT];
    size_t count = 0U;
    for (size_t i = 0U; i < CFG_STORED_MEMBER_COUNT; i++) {
      if (!cj_is_null(cj_get(pub_raw, kStoredMembers[i]))) fields[count++] = CFG_S(kStoredMembers[i]);
    }
    if (!femu_auth_settings_members(pub_raw->u.object_val.count, count, CFG_STORED_MEMBER_COUNT)) return NULL;
    cfg_err_t err = {0};
    const femu_json_val_t *body = cfg_parse_config_body(pub_raw, arena, &err);
    if (body == NULL || !cfg_validate_values(body, fields, count, false, arena, &err)) return NULL;
    members = cfg_apply_stored_members(arena, NULL, body, fields, count, project);
    if (!femu_json_value_eq(members, pub_raw)) return NULL;
    members = cfg_with_derived_members(arena, members, body, fields, count, false, femu_i128_zero());
  } else if (sq_member == NULL) {
    return NULL;
  }
  if (sq_member != NULL) {
    members = cj_setc(arena, members, kSignUpQuota, sq_member);
  }
  return (members == NULL || arena->allocation_failed) ? NULL : members;
}

static bool cfg_artifact_restore_quota(const femu_json_val_t *raw_quota, femu_arena_t *arena,
                                       const femu_json_val_t **out_sim, const femu_json_val_t **out_sq) {
  *out_sim = NULL;
  *out_sq = NULL;
  if (!cj_is_obj(raw_quota)) return false;
  const femu_json_val_t *jmode = cj_get(raw_quota, "mode");
  const femu_json_val_t *jalg = cj_get(raw_quota, "algorithm");
  const femu_json_val_t *jph = cj_get(raw_quota, "defaultQuotaPerHour");
  const femu_json_val_t *jbkt = cj_get(raw_quota, "maxTrackedBuckets");
  const femu_json_val_t *jtemp = cj_get(raw_quota, "temporary");
  size_t expected = jtemp != NULL ? 5U : 4U;
  if (raw_quota->u.object_val.count != expected) return false;
  if (jmode == NULL || jmode->kind != FEMU_JSON_STRING || jalg == NULL || jalg->kind != FEMU_JSON_STRING ||
      !femu_slice_eq(jalg->u.str_val, CFG_S("fixed-window-v1")) || jph == NULL || jph->kind != FEMU_JSON_INT64 ||
      jph->u.int64_val < 0 || jph->u.int64_val > 1000000 || jbkt == NULL || jbkt->kind != FEMU_JSON_INT64 ||
      jbkt->u.int64_val < 1 || jbkt->u.int64_val > 65536) {
    return false;
  }
  if (!femu_slice_eq(jmode->u.str_val, CFG_S("off")) && !femu_slice_eq(jmode->u.str_val, CFG_S("observe")) &&
      !femu_slice_eq(jmode->u.str_val, CFG_S("enforce"))) {
    return false;
  }
  const femu_json_val_t *sim = cj_obj(arena);
  sim = cj_setc(arena, sim, "mode", jmode);
  sim = cj_setc(arena, sim, "algorithm", jalg);
  sim = cj_setc(arena, sim, "defaultQuotaPerHour", jph);
  sim = cj_setc(arena, sim, "maxTrackedBuckets", jbkt);
  if (sim == NULL || arena->allocation_failed) return false;
  *out_sim = sim;
  if (jtemp != NULL && jtemp->kind != FEMU_JSON_NULL) {
    if (!cj_is_obj(jtemp) || jtemp->u.object_val.count != 3U) return false;
    const femu_json_val_t *tq = cj_get(jtemp, "quota");
    const femu_json_val_t *ts = cj_get(jtemp, "startTime");
    const femu_json_val_t *td = cj_get(jtemp, "quotaDuration");
    if (tq == NULL || tq->kind != FEMU_JSON_INT64 || tq->u.int64_val < 0 || ts == NULL ||
        ts->kind != FEMU_JSON_STRING || ts->u.str_val.len == 0U || td == NULL || td->kind != FEMU_JSON_STRING ||
        td->u.str_val.len == 0U) {
      return false;
    }
    femu_i128_t parsed_ns, dur_ns;
    size_t at = 0U;
    if (femu_parse_rfc3339(ts->u.str_val, &parsed_ns, &at) != FEMU_CLOCK_OK) return false;
    if (!cfg_parse_positive_duration_i128(td->u.str_val, &dur_ns)) return false;
    const __int128 max_i128 = ((__int128)1 << 126) - 1 + ((__int128)1 << 126);
    if (femu_i128_to_native(parsed_ns) > max_i128 - femu_i128_to_native(dur_ns)) return false;
    const femu_json_val_t *sq = cfg_build_temp_quota_obj(arena, (uint64_t)tq->u.int64_val, parsed_ns, dur_ns);
    if (sq == NULL || arena->allocation_failed) return false;
    *out_sq = sq;
  }
  return true;
}

bool femu_auth_artifact_read_settings(femu_slice_t project, femu_slice_t text, femu_arena_t *arena,
                                      femu_auth_artifact_project_t *out) {
  /* Unescaped strings in the parsed tree borrow input bytes. Keep them alive until the startup store is installed. */
  const femu_json_val_t *doc = cfg_parse_text(arena, femu_svc_arena_dup(arena, text));
  const femu_json_val_t *version = cj_get(doc, "version");
  const femu_json_val_t *id = cj_get(doc, "projectId");
  const femu_json_val_t *record = cj_get(doc, "project");
  const femu_json_val_t *namespaces = cj_get(doc, "namespaces");
  if (version == NULL || version->kind != FEMU_JSON_INT64 || id == NULL || id->kind != FEMU_JSON_STRING ||
      !cj_is_obj(record) || namespaces == NULL || namespaces->kind != FEMU_JSON_ARRAY) return false;
  const femu_json_val_t *cm = cj_get(record, "configMembers");
  const femu_json_val_t *rq = cj_get(record, "quota");
  size_t recognized = (cm != NULL ? 1U : 0U) + (rq != NULL ? 1U : 0U);
  if (recognized == 0U || recognized != record->u.object_val.count ||
      !femu_auth_settings_envelope(version->u.int64_val, doc->u.object_val.count, 1U,
                                   namespaces->u.array_val.count, femu_slice_eq(id->u.str_val, project))) {
    return false;
  }
  out->members = NULL;
  out->quota_simulation = NULL;
  out->sign_up_quota = NULL;
  if (cm != NULL) {
    out->members = cfg_artifact_restore_members(project, cm, arena);
    if (out->members == NULL) return false;
  }
  if (rq != NULL) {
    if (!cfg_artifact_restore_quota(rq, arena, &out->quota_simulation, &out->sign_up_quota)) return false;
  }
  return true;
}

static bool cfg_artifact_write_settings(femu_slice_t project, const femu_json_val_t *members,
                                        const femu_json_val_t *quota_sim, const femu_json_val_t *temp_quota,
                                        femu_arena_t *arena, femu_slice_t *out) {
  if (members != NULL && !cj_is_obj(members)) return false;
  const femu_json_val_t *raw = NULL;
  if (members != NULL && members->u.object_val.count > 0U) {
    raw = cj_setc(arena, members, kAllowTenants, NULL);
    if (raw == NULL || arena->allocation_failed) return false;
    const femu_json_val_t *sq_m = cj_get(raw, kSignUpQuota);
    if (sq_m != NULL) {
      raw = cj_setc(arena, raw, kSignUpQuota, NULL);
      if (raw == NULL || arena->allocation_failed) return false;
      raw = cj_setc(arena, raw, "signUpQuotaConfig", sq_m);
      if (raw == NULL || arena->allocation_failed) return false;
    }
  }
  bool has_members = raw != NULL && raw->u.object_val.count > 0U;
  int64_t temp_q = 0;
  femu_i128_t temp_start = femu_i128_zero(), temp_dur_ns = femu_i128_zero();
  femu_slice_t temp_dur = femu_slice_from_bytes(NULL, 0U);
  bool has_temp = temp_quota != NULL && cfg_temporary_quota_valid(temp_quota, &temp_q, &temp_start, &temp_dur_ns, &temp_dur);
  if (temp_quota != NULL && !has_temp) return false;
  cfg_quota_sim_t sim = cfg_quota_sim_from_stored(quota_sim);
  cfg_quota_sim_t def_sim = cfg_quota_sim_default();
  bool has_quota = has_temp || sim.mode != def_sim.mode ||
                   sim.default_quota_per_hour != def_sim.default_quota_per_hour ||
                   sim.max_tracked_buckets != def_sim.max_tracked_buckets;
  if (!has_members && !has_quota) return true;
  const femu_json_val_t *record = cj_obj(arena);
  femu_i128_t exported_start = femu_i128_zero();
  bool start_in_rfc_range = false;
  if (has_quota) {
    static const char *const k_modes[3] = {"off", "observe", "enforce"};
    const femu_json_val_t *qobj = cj_obj(arena);
    qobj = cj_setc(arena, qobj, "mode", cj_cstr(arena, k_modes[sim.mode < 3 ? sim.mode : 0]));
    qobj = cj_setc(arena, qobj, "algorithm", cj_cstr(arena, "fixed-window-v1"));
    qobj = cj_setc(arena, qobj, "defaultQuotaPerHour", cj_int(arena, sim.default_quota_per_hour));
    qobj = cj_setc(arena, qobj, "maxTrackedBuckets", cj_int(arena, sim.max_tracked_buckets));
    if (has_temp) {
      char ms_rfc[48];
      size_t slen = 0U;
      if (!cfg_format_rfc3339_millis(temp_start, ms_rfc, &slen)) return false;
      size_t at = 0U;
      start_in_rfc_range =
          femu_parse_rfc3339(femu_slice_from_bytes((const uint8_t *)ms_rfc, slen), &exported_start, &at) == FEMU_CLOCK_OK;
      femu_slice_t exp_start = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)ms_rfc, slen));
      if (exp_start.ptr == NULL) return false;
      const femu_json_val_t *temp = cj_obj(arena);
      temp = cj_setc(arena, temp, "quota", cj_int(arena, temp_q));
      temp = cj_setc(arena, temp, "startTime", cj_str(arena, exp_start));
      temp = cj_setc(arena, temp, "quotaDuration", cj_str(arena, temp_dur));
      qobj = cj_setc(arena, qobj, "temporary", temp);
    }
    record = cj_setc(arena, record, "quota", qobj);
  }
  if (has_members) record = cj_setc(arena, record, "configMembers", raw);
  const femu_json_val_t *doc = cj_setc(arena, NULL, "namespaces", cj_arr(arena, NULL, 0U));
  doc = cj_setc(arena, doc, "project", record);
  doc = cj_setc(arena, doc, "projectId", cj_str(arena, project));
  doc = cj_setc(arena, doc, "version", cj_int(arena, 2));
  if (arena->allocation_failed) return false;
  *out = cj_text(arena, doc);
  if (out->ptr == NULL) return false;
  if (has_temp && !start_in_rfc_range) return true;
  /* The sidecar envelope adds a level of nesting. Check the actual bytes with the startup parser before replacing any file. */
  femu_auth_artifact_project_t restored = {0};
  if (!femu_auth_artifact_read_settings(project, *out, arena, &restored)) return false;
  if (has_members && !femu_json_value_eq(members, restored.members)) return false;
  if (has_quota) {
    if (restored.quota_simulation == NULL) return false;
    cfg_quota_sim_t rsim = cfg_quota_sim_from_stored(restored.quota_simulation);
    if (rsim.mode != sim.mode || rsim.default_quota_per_hour != sim.default_quota_per_hour ||
        rsim.max_tracked_buckets != sim.max_tracked_buckets) {
      return false;
    }
    if (has_temp) {
      int64_t rq = 0;
      femu_i128_t rstart = femu_i128_zero(), rdur = femu_i128_zero();
      femu_slice_t rdur_str = femu_slice_from_bytes(NULL, 0U);
      if (restored.sign_up_quota == NULL ||
          !cfg_temporary_quota_valid(restored.sign_up_quota, &rq, &rstart, &rdur, &rdur_str) ||
          rq != temp_q || femu_i128_cmp(rstart, exported_start) != 0 || femu_i128_cmp(rdur, temp_dur_ns) != 0) {
        return false;
      }
    }
  }
  return true;
}

bool auth_config_reply_invalid_project(femu_arena_t *arena,
                                       femu_slice_t default_project_id,
                                       bool v2,
                                       uint16_t *out_status,
                                       const char **out_reason,
                                       const char **out_content_type,
                                       femu_slice_t *out_body) {
  femu_slice_t parts[] = {CFG_S("INVALID_PROJECT_ID : this runtime serves project "), default_project_id};
  femu_slice_t message = cfg_concat(arena, parts, 2U);
  if (message.ptr == NULL) return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, AUTH_OUT);
  return v2 ? auth_config_reply_v2(arena, 400U, (const char *)message.ptr, AUTH_OUT)
            : auth_reply_invalid(arena, (const char *)message.ptr, AUTH_OUT);
}

/* The PATCH proper: every refusal is decided before the one store write. */
static bool cfg_admin_patch(femu_services_t *svc,
                            const femu_http1_req_t *req,
                            const femu_qparams_t *qp,
                            femu_slice_t project,
                            femu_i128_t now,
                            femu_arena_t *arena,
                            uint16_t *out_status,
                            const char **out_reason,
                            const char **out_content_type,
                            femu_slice_t *out_body) {
  bool strict = cfg_strict(svc);
  femu_json_val_t raw;
  memset(&raw, 0, sizeof(raw));
  raw.kind = FEMU_JSON_OBJECT;
  if (req->body.len > 0U && femu_json_parse(req->body, arena, &raw) != FEMU_JSON_OK) {
    return auth_reply_malformed_json(req, arena, AUTH_OUT);
  }
  femu_slice_t fields[CFG_MAX_MASK_FIELDS];
  size_t count = 0U;
  bool masked = false;
  bool mask_ok = cfg_update_mask(qp, fields, CFG_MAX_MASK_FIELDS, &count, &masked);
  cfg_mfa_refusal_t mfa_refusal;
  memset(&mfa_refusal, 0, sizeof(mfa_refusal));
  /* Strict: production names a masked `mfa` member's fault before another member's. */
  if (strict && mask_ok && masked) {
    auth_mfa_config_t scratch;
    if (cfg_any_field(fields, count, "mfa")) {
      if (!cfg_mfa_from_json(cj_get(&raw, "mfa"), true, &scratch, &mfa_refusal)) return cfg_reply_mfa_refusal(&mfa_refusal, arena, AUTH_OUT);
    } else if (cfg_any_field(fields, count, "mfa.state")) {
      auth_mfa_config_t none;
      memset(&none, 0, sizeof(none));
      bool changed;
      if (!cfg_mfa_state_update(&none, &raw, true, &scratch, &changed, &mfa_refusal)) {
        return cfg_reply_mfa_refusal(&mfa_refusal, arena, AUTH_OUT);
      }
    }
  }
  cfg_err_t e;
  memset(&e, 0, sizeof(e));
  const femu_json_val_t *body = cfg_parse_config_body(&raw, arena, &e);
  if (body == NULL) return cfg_reply_err(&e, arena, AUTH_OUT);
  if (!mask_ok) return auth_reply_invalid(arena, "INVALID_ARGUMENT", AUTH_OUT);
  if (!masked) {
    /* Without a mask, each member the body gives a value. */
    const femu_json_val_t *quota = cj_get(body, "quota");
    if (cj_has_non_null(cj_get(body, "signIn"))) fields[count++] = CFG_S("signIn");
    if (cj_has_non_null(cj_get(body, "emailPrivacyConfig"))) fields[count++] = CFG_S("emailPrivacyConfig");
    if (cj_has_non_null(cj_get(cj_get(body, "client"), "permissions"))) fields[count++] = CFG_S("client.permissions");
    if (cj_has_non_null(cj_get(body, "passwordPolicyConfig"))) fields[count++] = CFG_S("passwordPolicyConfig");
    if (cj_has_non_null(cj_get(quota, "quotaSimulation"))) fields[count++] = CFG_S("quota.quotaSimulation");
    if (cj_has_non_null(cj_get(quota, "signUpQuotaConfig"))) fields[count++] = CFG_S("quota.signUpQuotaConfig");
    if (cj_has_non_null(cj_get(body, "blockingFunctions"))) fields[count++] = CFG_S("blockingFunctions");
    if (!cj_is_null(cj_get(body, "authorizedDomains"))) fields[count++] = CFG_S("authorizedDomains");
    if (!cj_is_null(cj_get(body, "mfa"))) fields[count++] = CFG_S("mfa");
    for (size_t m = 0U; m < CFG_STORED_MEMBER_COUNT; m++) {
      if (!cj_is_null(cj_get(body, kStoredMembers[m]))) fields[count++] = CFG_S(kStoredMembers[m]);
    }
  }
  /* A path production does not know or may not write is ignored, as production ignores it. */
  size_t kept = 0U;
  for (size_t i = 0U; i < count; i++) {
    if (cfg_known_writable_path(fields[i])) fields[kept++] = fields[i];
  }
  count = kept;
  if (!cfg_validate_values(body, fields, count, strict, arena, &e) || !cfg_validate_payload(body, strict, &e)) {
    return cfg_reply_err(&e, arena, AUTH_OUT);
  }
  /* A writable path this emulator does not model is refused. */
  for (size_t i = 0U; i < count; i++) {
    if (!cfg_modelled_field(fields[i])) return auth_reply_invalid(arena, "INVALID_ARGUMENT", AUTH_OUT);
  }
  /* No blocking function is configured through this route (`project_blocking_settings_update` without a hook). */
  for (size_t i = 0U; i < count; i++) {
    if (femu_auth_path_under(fields[i].ptr, fields[i].len, (const uint8_t *)"blockingFunctions", sizeof("blockingFunctions") - 1U)) return auth_reply_invalid(arena, "FAILED_PRECONDITION", AUTH_OUT);
  }
  /* `apply_project_config_fields`. */
  auth_project_config_t config = auth_load_project_config(svc);
  const femu_json_val_t *doc = cfg_load_doc(svc, arena);
  const femu_json_val_t *perm = cj_get(doc, "permissions");
  bool signup_off = cfg_doc_bool(perm, "disabledUserSignup"), deletion_off = cfg_doc_bool(perm, "disabledUserDeletion");
  bool config_changed = false, permissions_changed = false;
  for (size_t i = 0U; i < count; i++) {
    femu_slice_t f = fields[i];
    if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"signIn", sizeof("signIn") - 1U)) {
      const femu_json_val_t *sign_in = cj_get(body, "signIn");
      if (cj_is_null(sign_in)) {
        config.allow_duplicate_emails = false;
      } else if (cj_get(sign_in, "allowDuplicateEmails") != NULL) {
        config.allow_duplicate_emails = cfg_body_bool(body, "signIn", "allowDuplicateEmails", NULL);
      }
      config_changed = true;
    } else if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"signIn.allowDuplicateEmails", sizeof("signIn.allowDuplicateEmails") - 1U)) {
      config.allow_duplicate_emails = cfg_body_bool(body, "signIn", "allowDuplicateEmails", NULL);
      config_changed = true;
    } else if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"emailPrivacyConfig", sizeof("emailPrivacyConfig") - 1U)) {
      const femu_json_val_t *privacy = cj_get(body, "emailPrivacyConfig");
      if (cj_is_null(privacy)) {
        config.improved_email_privacy = false;
      } else if (cj_get(privacy, "enableImprovedEmailPrivacy") != NULL) {
        config.improved_email_privacy = cfg_body_bool(body, "emailPrivacyConfig", "enableImprovedEmailPrivacy", NULL);
      }
      config_changed = true;
    } else if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"emailPrivacyConfig.enableImprovedEmailPrivacy", sizeof("emailPrivacyConfig.enableImprovedEmailPrivacy") - 1U)) {
      config.improved_email_privacy = cfg_body_bool(body, "emailPrivacyConfig", "enableImprovedEmailPrivacy", NULL);
      config_changed = true;
    } else if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"client.permissions", sizeof("client.permissions") - 1U)) {
      signup_off = cfg_body_bool(body, "client", "permissions", "disabledUserSignup");
      deletion_off = cfg_body_bool(body, "client", "permissions", "disabledUserDeletion");
      permissions_changed = true;
    } else if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"client.permissions.disabledUserSignup", sizeof("client.permissions.disabledUserSignup") - 1U)) {
      signup_off = cfg_body_bool(body, "client", "permissions", "disabledUserSignup");
      permissions_changed = true;
    } else if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"client.permissions.disabledUserDeletion", sizeof("client.permissions.disabledUserDeletion") - 1U)) {
      deletion_off = cfg_body_bool(body, "client", "permissions", "disabledUserDeletion");
      permissions_changed = true;
    }
  }
  /* The masked `mfa` member replaces the whole multi-factor configuration; `mfa.state` only its state. */
  auth_mfa_config_t mfa = auth_load_mfa_config(svc);
  bool mfa_changed = false;
  if (cfg_any_field(fields, count, "mfa")) {
    if (!cfg_mfa_from_json(cj_get(body, "mfa"), strict, &mfa, &mfa_refusal)) return cfg_reply_mfa_refusal(&mfa_refusal, arena, AUTH_OUT);
    mfa_changed = true;
  } else if (cfg_any_field(fields, count, "mfa.state")) {
    auth_mfa_config_t current = mfa;
    if (!cfg_mfa_state_update(&current, body, strict, &mfa, &mfa_changed, &mfa_refusal)) {
      return cfg_reply_mfa_refusal(&mfa_refusal, arena, AUTH_OUT);
    }
  }
  /* The sign-in providers, the password policy, the quota and the stored members, from the current ones. */
  cfg_sign_in_t sign_in = cfg_sign_in_of(doc, arena);
  const femu_json_val_t *domains = NULL;
  bool sign_in_changed = false;
  if (!cfg_sign_in_from_update(&sign_in, &domains, body, fields, count, arena, &sign_in_changed, &e)) return cfg_reply_err(&e, arena, AUTH_OUT);
  cfg_policy_t policy = cfg_policy_from_stored(cj_get(doc, "passwordPolicyConfig"));
  bool policy_changed = false;
  if (!cfg_policy_from_update(&policy, body, fields, count, strict, arena, &policy, &policy_changed, &e)) return cfg_reply_err(&e, arena, AUTH_OUT);
  cfg_quota_sim_t sim = cfg_quota_sim_from_stored(cj_get(doc, "quotaSimulation"));
  bool quota_changed = false;
  if (!cfg_quota_from_update(&sim, body, fields, count, arena, &sim, &quota_changed, &e)) return cfg_reply_err(&e, arena, AUTH_OUT);
  const femu_json_val_t *members = cfg_apply_stored_members(arena, cfg_doc_members(doc), body, fields, count, project);
  if (members == NULL) return auth_reply_oom(arena, AUTH_OUT);
  members = cfg_with_derived_members(arena, members, body, fields, count, policy.configured, now);
  if (members == NULL) return auth_reply_oom(arena, AUTH_OUT);

  const femu_json_val_t *next = doc;
  if (sign_in_changed) next = cj_setc(arena, next, "signIn", cfg_sign_in_stored(arena, &sign_in));
  if (next != NULL && domains != NULL) next = cj_setc(arena, next, "authorizedDomains", domains);
  if (next != NULL && permissions_changed) {
    const femu_json_val_t *p = cj_setc(arena, cj_obj(arena), "disabledUserSignup", cj_bool(arena, signup_off));
    next = cj_setc(arena, next, "permissions", cj_setc(arena, p, "disabledUserDeletion", cj_bool(arena, deletion_off)));
  }
  if (next != NULL && policy_changed) next = cj_setc(arena, next, "passwordPolicyConfig", policy.configured ? cfg_policy_json(arena, &policy) : NULL);
  if (next != NULL && quota_changed) {
    next = cj_setc(arena, next, "quotaSimulation", cfg_quota_sim_json(arena, &sim));
  }
  bool temp_quota_masked = false;
  for (size_t i = 0U; i < count; i++) {
    if (femu_auth_text_is(fields[i].ptr, fields[i].len, (const uint8_t *)"quota", sizeof("quota") - 1U) || femu_auth_text_is(fields[i].ptr, fields[i].len, (const uint8_t *)"quota.signUpQuotaConfig", sizeof("quota.signUpQuotaConfig") - 1U)) {
      temp_quota_masked = true;
      break;
    }
  }
  if (next != NULL && temp_quota_masked) {
    const femu_json_val_t *next_temp = cfg_temporary_quota_from_patch(arena, body);
    if (arena->allocation_failed) return auth_reply_oom(arena, AUTH_OUT);
    next = cj_setc(arena, next, "temporaryQuota", next_temp);
  }
  if (next != NULL && (quota_changed || temp_quota_masked)) {
    int64_t cur_gen = 0;
    const femu_json_val_t *jg = cj_get(doc, "_quotaGeneration");
    if (jg != NULL && jg->kind == FEMU_JSON_INT64 && jg->u.int64_val >= 0 && jg->u.int64_val < INT64_MAX) {
      cur_gen = jg->u.int64_val;
    }
    next = cj_setc(arena, next, "_quotaGeneration", cj_int(arena, cur_gen + 1));
  }
  if (next != NULL) next = cj_setc(arena, next, "members", members);
  femu_slice_t doc_text = cj_text(arena, next);
  if (doc_text.ptr == NULL) return auth_reply_oom(arena, AUTH_OUT);

  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  uint8_t stored[2] = {config.allow_duplicate_emails ? (uint8_t)'1' : (uint8_t)'0',
                       config.improved_email_privacy ? (uint8_t)'1' : (uint8_t)'0'};
  uint8_t stored_mfa[5] = {(uint8_t)mfa.state, mfa.phone_sms ? 1U : 0U, mfa.has_totp ? 1U : 0U, (uint8_t)mfa.totp_state,
                           mfa.adjacent_intervals};
  bool ok = femu_btree_upsert(&staged, CFG_S(kAuthDocKey), doc_text, NULL) == FEMU_STORE_OK;
  if (ok && config_changed) ok = femu_btree_upsert(&staged, CFG_S(kAuthConfigKey), femu_slice_from_bytes(stored, 2U), NULL) == FEMU_STORE_OK;
  if (ok && mfa_changed) ok = femu_btree_upsert(&staged, CFG_S(kAuthMfaConfigKey), femu_slice_from_bytes(stored_mfa, 5U), NULL) == FEMU_STORE_OK;
  if (!ok) {
    femu_btree_destroy(&staged);
    return auth_reply_oom(arena, AUTH_OUT);
  }
  femu_btree_adopt_fork(&svc->auth_store, &staged);
  const femu_json_val_t *document = cfg_document(svc, project, arena);
  if (document != NULL && strict) document = cfg_patch_answer(arena, document);
  if (document == NULL) return auth_reply_oom(arena, AUTH_OUT);
  return cfg_reply_value(arena, document, AUTH_OUT);
}

bool auth_is_admin_project_config(const femu_rest_path_t *rp, femu_slice_t *out_project) {
  if (rp->custom_method.len != 0U || rp->segment_count < 4U) return false;
  size_t at = 0U;
  if (femu_auth_text_is(rp->segments[0].ptr, rp->segments[0].len, (const uint8_t *)"identitytoolkit.googleapis.com", sizeof("identitytoolkit.googleapis.com") - 1U)) at = 1U;
  if (at < rp->segment_count && femu_auth_text_is(rp->segments[at].ptr, rp->segments[at].len, (const uint8_t *)"admin", sizeof("admin") - 1U)) at++;
  if (rp->segment_count == at + 4U && femu_auth_text_is(rp->segments[at].ptr, rp->segments[at].len, (const uint8_t *)"v2", sizeof("v2") - 1U) && femu_auth_text_is((rp->segments[at + 1U]).ptr, (rp->segments[at + 1U]).len, (const uint8_t *)"projects", sizeof("projects") - 1U) &&
      rp->segments[at + 2U].len > 0U && femu_auth_text_is((rp->segments[at + 3U]).ptr, (rp->segments[at + 3U]).len, (const uint8_t *)"config", sizeof("config") - 1U)) {
    if (out_project != NULL) *out_project = rp->segments[at + 2U];
    return true;
  }
  return false;
}

/* `GET` and `PATCH [identitytoolkit.googleapis.com/][admin/]v2/projects/{p}/config`, the administrator's: the control
 * token, then a page on another origin, then another project are refused before anything is read or written. */
static bool cfg_header_present(const femu_http1_req_t *req, const char *lower_name) {
  size_t n = strlen(lower_name);
  for (size_t i = 0U; i < req->header_count; i++) {
    femu_slice_t name = req->headers[i].name;
    bool same = name.len == n;
    for (size_t k = 0U; same && k < n; k++) {
      uint8_t ch = name.ptr[k];
      if (ch >= 'A' && ch <= 'Z') ch = (uint8_t)(ch + ('a' - 'A'));
      same = ch == (uint8_t)lower_name[k];
    }
    if (same) return true;
  }
  return false;
}

/* `admin_request_guard` (identity_toolkit.rs 1735-1760) for a caller without the owner credential: without an
 * `Authorization` header an API key alone cannot address a project (400) and nothing at all is an unregistered
 * caller (403, `unregistered_caller` 1722); any other credential is 401 MISSING_OWNER_CREDENTIAL. */
static bool cfg_reply_admin_refusal(const femu_http1_req_t *req,
                                    const femu_qparams_t *qp,
                                    femu_arena_t *arena,
                                    uint16_t *out_status,
                                    const char **out_reason,
                                    const char **out_content_type,
                                    femu_slice_t *out_body) {
  if (cfg_header_present(req, "authorization")) {
    return auth_reply_identity_error(arena, 401U, "Unauthorized",
                                     "MISSING_OWNER_CREDENTIAL : project-scoped routes require 'Authorization: Bearer owner'",
                                     AUTH_OUT);
  }
  bool api_key = false;
  for (size_t i = 0U; qp != NULL && i < qp->count; i++) api_key = api_key || femu_auth_text_is(qp->keys[i].ptr, qp->keys[i].len, (const uint8_t *)"key", sizeof("key") - 1U);
  if (api_key) {
    return auth_reply_identity_error(arena, 400U, "Bad Request",
                                     "INSUFFICIENT_PERMISSION : Only authenticated requests can specify target_project_id.",
                                     AUTH_OUT);
  }
  static const char kMessage[] =
      "Method doesn't allow unregistered callers (callers without established identity). Please use API Key or other "
      "form of API consumer identity to call this API.";
  const femu_json_val_t *err = cj_obj(arena);
  err = cj_setc(arena, err, "code", cj_int(arena, 403));
  err = cj_setc(arena, err, "message", cj_cstr(arena, kMessage));
  const femu_json_val_t *entry = cj_obj(arena);
  entry = cj_setc(arena, entry, "message", cj_cstr(arena, kMessage));
  entry = cj_setc(arena, entry, "domain", cj_cstr(arena, "global"));
  entry = cj_setc(arena, entry, "reason", cj_cstr(arena, "forbidden"));
  err = cj_setc(arena, err, "errors", cj_arr(arena, &entry, 1U));
  err = cj_setc(arena, err, "status", cj_cstr(arena, "PERMISSION_DENIED"));
  const femu_json_val_t *root = cj_setc(arena, cj_obj(arena), "error", err);
  if (root == NULL) return auth_reply_oom(arena, AUTH_OUT);
  (void)cfg_reply_value(arena, root, AUTH_OUT);
  *out_status = 403U;
  *out_reason = "Forbidden";
  return true;
}

static bool cfg_admin_config(femu_services_t *svc,
                             const femu_http1_req_t *req,
                             const femu_qparams_t *qp,
                             femu_slice_t project,
                             femu_slice_t default_project_id,
                             bool admin_bypass,
                             femu_i128_t now,
                             femu_arena_t *arena,
                             uint16_t *out_status,
                             const char **out_reason,
                             const char **out_content_type,
                             femu_slice_t *out_body) {
  bool is_get = femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"GET", sizeof("GET") - 1U);
  if (!admin_bypass) return cfg_reply_admin_refusal(req, qp, arena, AUTH_OUT);
  if (!cfg_origin_is_local(req)) return auth_reply_identity_error(arena, 403U, "Forbidden", "FORBIDDEN_ORIGIN", AUTH_OUT);
  /* The route names GET and PATCH; another method is refused after the caller is (`MethodNotAllowed`). */
  if (!is_get && !femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"PATCH", sizeof("PATCH") - 1U)) {
    return auth_reply_identity_error(arena, 405U, "Method Not Allowed", "METHOD_NOT_ALLOWED", AUTH_OUT);
  }
  if (default_project_id.len == 0U || !femu_slice_eq(project, default_project_id)) {
    return auth_config_reply_invalid_project(arena, default_project_id, false, AUTH_OUT);
  }
  if (!is_get) return cfg_admin_patch(svc, req, qp, project, now, arena, AUTH_OUT);
  const femu_json_val_t *document = cfg_document(svc, project, arena);
  if (document == NULL) return auth_reply_oom(arena, AUTH_OUT);
  return cfg_reply_value(arena, document, AUTH_OUT);
}

/* --- A Tenant's Document (`tenant_document.rs`; `config_proto::parse_tenant_body`) ---
 * The stored document (`femu_auth_tenant.c` keeps its text) holds each member as written, after the proto3 reading
 * of `parse_tenant_body`; the password policy in the stored form of the project's (`password_policy_config_json`),
 * and four members of fireemu's own: `_policyTime` and `_policyOptions` (when the policy was written and the
 * strength options it named), and `_privacyWritten` and `_clientWritten` (whether the privacy or the permissions
 * were ever written, which production then answers even when off). */

static const cfg_field_t kInheritance[] = {{"emailSendingConfig", "email_sending_config", &kKBool, false, NULL}};
static const cfg_kind_t kKInheritance = CFG_MSG(kInheritance);
static const cfg_field_t kTenant[] = {
    {"name", "name", &kKStr, true, NULL},
    {"displayName", "display_name", &kKStr, false, NULL},
    {"allowPasswordSignup", "allow_password_signup", &kKBool, false, NULL},
    {"enableEmailLinkSignin", "enable_email_link_signin", &kKBool, false, NULL},
    {"disableAuth", "disable_auth", &kKBool, false, NULL},
    {"enableAnonymousUser", "enable_anonymous_user", &kKBool, false, NULL},
    {"mfaConfig", "mfa_config", &kKOpaque, false, NULL},
    {"testPhoneNumbers", "test_phone_numbers", &kKStrMap, false, NULL},
    {"hashConfig", "hash_config", &kKOpaque, true, NULL},
    {"inheritance", "inheritance", &kKInheritance, false, NULL},
    {"monitoring", "monitoring", &kKMonitoring, false, NULL},
    {"smsRegionConfig", "sms_region_config", &kKSmsRegion, false, NULL},
    {"recaptchaConfig", "recaptcha_config", &kKRecaptcha, false, NULL},
    {"mobileLinksConfig", "mobile_links_config", &kKMobileLinks, false, NULL},
    {"passwordPolicyConfig", "password_policy_config", &kKPolicy, false, NULL},
    {"emailPrivacyConfig", "email_privacy_config", &kKEmailPrivacy, false, NULL},
    {"client", "client", &kKClient, false, NULL},
    {"autodeleteAnonymousUsers", "autodelete_anonymous_users", &kKBool, false, NULL},
};
static const cfg_kind_t kKTenant = CFG_MSG(kTenant);

/* `known_writable_tenant_path`: `cfg_known_writable_path` over the tenant's members. */
bool auth_config_known_writable_tenant_path(femu_slice_t path) {
  cfg_path_t p;
  if (!cfg_split(path, &p)) return false;
  const cfg_kind_t *kind = &kKTenant;
  for (size_t i = 0U; i < p.count; i++) {
    const cfg_field_t *field = NULL;
    for (size_t k = 0U; field == NULL && k < kind->field_count; k++) {
      if (femu_auth_text_is(p.seg[i].ptr, p.seg[i].len, (const uint8_t *)kind->fields[k].json, strlen(kind->fields[k].json)) || femu_auth_text_is(p.seg[i].ptr, p.seg[i].len, (const uint8_t *)kind->fields[k].proto, strlen(kind->fields[k].proto))) field = &kind->fields[k];
    }
    if (field == NULL || field->read_only) return false;
    if (field->kind->tag == PK_MSG) {
      kind = field->kind;
      continue;
    }
    if (field->kind->tag == PK_OPAQUE || field->kind->tag == PK_MAP) return p.count <= CFG_MAX_PATH_DEPTH;
    return i + 1U == p.count;
  }
  return true;
}

/* The JSON name of the member a (JSON- or proto-named) path starts with, NULL for none. */
static const char *cfg_tenant_member_of(femu_slice_t path) {
  cfg_path_t p;
  if (!cfg_split(path, &p) || p.count == 0U) return NULL;
  for (size_t k = 0U; k < CFG_N(kTenant); k++) {
    if (femu_auth_text_is(p.seg[0].ptr, p.seg[0].len, (const uint8_t *)kTenant[k].json, strlen(kTenant[k].json)) || femu_auth_text_is(p.seg[0].ptr, p.seg[0].len, (const uint8_t *)kTenant[k].proto, strlen(kTenant[k].proto))) return kTenant[k].json;
  }
  return NULL;
}

/* `display_name_refusal`: 4 to 20 bytes, a letter first, then letters, digits and hyphens; none or an empty one is
 * MISSING_DISPLAY_NAME. NULL when the name is valid. */
static const char *cfg_tenant_name_refusal(const femu_json_val_t *v) {
  if (v == NULL || v->kind != FEMU_JSON_STRING || v->u.str_val.len == 0U) {
    return "MISSING_DISPLAY_NAME : Missing tenant with valid display_name.";
  }
  femu_slice_t s = v->u.str_val;
  bool ok = s.len >= 4U && s.len <= 20U;
  for (size_t i = 0U; ok && i < s.len; i++) {
    uint8_t c = s.ptr[i];
    bool alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    bool digit = c >= '0' && c <= '9';
    ok = i == 0U ? alpha : (alpha || digit || c == '-');
  }
  return ok ? NULL
            : "INVALID_DISPLAY_NAME : display_name should start with a letter and only consist of letters, digits and "
              "hyphens with 4-20 characters.";
}

/* Whether `fields` names `member` or a path below it. */
static bool cfg_fields_touch(const femu_slice_t *fields, size_t count, const char *member) {
  for (size_t i = 0U; i < count; i++) {
    const char *m = cfg_tenant_member_of(fields[i]);
    if (m != NULL && strcmp(m, member) == 0) return true;
  }
  return false;
}

/* `value` with every empty list left out, at any depth (`smsRegionConfig.allowByDefault.disallowedRegions: []`
 * reads back as `allowByDefault: {}`). */
static const femu_json_val_t *cj_without_empty_lists(femu_arena_t *arena, const femu_json_val_t *v) {
  if (!cj_is_obj(v)) return v;
  const femu_json_val_t *out = cj_obj(arena);
  for (size_t i = 0U; out != NULL && i < v->u.object_val.count; i++) {
    const femu_json_member_t *m = &v->u.object_val.members[i];
    if (m->value->kind == FEMU_JSON_ARRAY && m->value->u.array_val.count == 0U) continue;
    const femu_json_val_t *child = cj_without_empty_lists(arena, m->value);
    out = child != NULL ? cj_set(arena, out, m->key, child) : NULL;
  }
  return out;
}

/* The names of the strength options the policy of `body` writes (`_policyOptions`), NULL for none. */
static const femu_json_val_t *cfg_tenant_policy_options(femu_arena_t *arena, const femu_json_val_t *policy) {
  const femu_json_val_t *pv = cj_get(policy, "passwordPolicyVersions");
  const femu_json_val_t *options = pv != NULL && pv->kind == FEMU_JSON_ARRAY && pv->u.array_val.count > 0U
                                       ? cj_get(&pv->u.array_val.items[0], "customStrengthOptions")
                                       : NULL;
  if (!cj_is_obj(options)) return NULL;
  size_t n = options->u.object_val.count;
  const femu_json_val_t **items = (const femu_json_val_t **)femu_arena_alloc(arena, (n + 1U) * sizeof(*items));
  if (items == NULL) return NULL;
  for (size_t i = 0U; i < n; i++) {
    items[i] = cj_str(arena, options->u.object_val.members[i].key);
    if (items[i] == NULL) return NULL;
  }
  return cj_arr(arena, items, n);
}

/* One field of an update applied to the stored document `doc` (`WrittenMembers::apply`): a whole member takes the
 * body's value (none clears it), a path below one writes into the stored value. */
static const femu_json_val_t *cfg_tenant_apply_field(femu_arena_t *arena, const femu_json_val_t *doc, const femu_json_val_t *body,
                                                     femu_slice_t field) {
  cfg_path_t p;
  const char *member = cfg_tenant_member_of(field);
  if (member == NULL || !cfg_split(field, &p)) return doc;
  if (strcmp(member, "emailPrivacyConfig") == 0) doc = cj_setc(arena, doc, "_privacyWritten", cj_bool(arena, true));
  if (doc != NULL && strcmp(member, "client") == 0) doc = cj_setc(arena, doc, "_clientWritten", cj_bool(arena, true));
  if (doc == NULL) return NULL;
  const femu_slice_t mseg = CFG_S(member);
  if (p.count == 1U) return cj_setc(arena, doc, member, cj_lookup(body, &mseg, 1U));
  const femu_json_val_t *value = cj_lookup(doc, &mseg, 1U);
  if (value == NULL) value = cj_obj(arena);
  p.seg[0] = mseg;
  bool ok = true;
  const femu_json_val_t *next = value != NULL ? cj_put(arena, value, p.seg + 1, p.count - 1U, cj_lookup(body, p.seg, p.count), &ok) : NULL;
  if (next == NULL) return NULL;
  return ok ? cj_setc(arena, doc, member, next) : doc;
}

bool auth_config_tenant_write(const femu_json_val_t *current,
                              const femu_http1_req_t *req,
                              const femu_qparams_t *qp,
                              bool create,
                              bool strict,
                              femu_i128_t now,
                              femu_arena_t *arena,
                              const femu_json_val_t **out_doc,
                              uint16_t *out_status,
                              const char **out_reason,
                              const char **out_content_type,
                              femu_slice_t *out_body) {
  *out_doc = NULL;
  femu_json_val_t raw;
  memset(&raw, 0, sizeof(raw));
  raw.kind = FEMU_JSON_OBJECT;
  if (req->body.len > 0U && femu_json_parse(req->body, arena, &raw) != FEMU_JSON_OK) {
    return auth_reply_malformed_json(req, arena, AUTH_OUT);
  }
  cfg_err_t e;
  memset(&e, 0, sizeof(e));
  if (!cj_is_obj(&raw)) {
    cfg_fail_violation(&e, femu_slice_from_bytes(NULL, 0U),
                       femu_google_description(arena, FEMU_GOOGLE_ROOT, CFG_S(""), CFG_S(""), FEMU_GOOGLE_RAW, CFG_S("")));
    return cfg_reply_err(&e, arena, AUTH_OUT);
  }
  const femu_json_val_t *body;
  if (!cfg_check(&raw, &kKTenant, CFG_S("tenant"), arena, &body, &e, !strict)) return cfg_reply_err(&e, arena, AUTH_OUT);
  if (body == NULL) body = cj_obj(arena);
  const femu_json_val_t *numbers = cj_get(body, "testPhoneNumbers");
  if (cj_is_obj(numbers)) {
    const femu_json_val_t *converted = cj_obj(arena);
    for (size_t i = 0U; converted != NULL && i < numbers->u.object_val.count; i++) {
      femu_slice_t key = cfg_keypad_number(arena, numbers->u.object_val.members[i].key);
      converted = key.ptr != NULL ? cj_set(arena, converted, key, numbers->u.object_val.members[i].value) : NULL;
    }
    body = converted != NULL ? cj_setc(arena, body, "testPhoneNumbers", converted) : NULL;
  }
  if (body == NULL) return auth_reply_oom(arena, AUTH_OUT);
  femu_slice_t fields[CFG_MAX_MASK_FIELDS];
  size_t count = 0U;
  bool masked = false;
  if (!create && !cfg_update_mask(qp, fields, CFG_MAX_MASK_FIELDS, &count, &masked)) {
    return cfg_reply_refusal_c(arena, "INVALID_ARGUMENT", AUTH_OUT);
  }
  if (masked) {
    /* A path production does not know changes nothing (manage#patch-unknown-mask). */
    size_t kept = 0U;
    for (size_t i = 0U; i < count; i++) {
      if (auth_config_known_writable_tenant_path(fields[i])) fields[kept++] = fields[i];
    }
    count = kept;
  } else if (!create && strict) {
    /* Without a mask production replaces the whole tenant, which needs a display name (manage#patch-no-mask). */
    if (cfg_tenant_name_refusal(cj_get(body, "displayName")) != NULL) {
      return cfg_reply_refusal_c(arena, "MISSING_DISPLAY_NAME : Missing tenant with valid display_name.", AUTH_OUT);
    }
    for (size_t k = 0U; k < CFG_N(kTenant); k++) {
      if (!kTenant[k].read_only) fields[count++] = CFG_S(kTenant[k].json);
    }
  } else {
    for (size_t k = 0U; k < CFG_N(kTenant); k++) {
      const femu_json_val_t *v = cj_get(body, kTenant[k].json);
      if (!kTenant[k].read_only && (create ? !cj_is_null(v) : cj_has_non_null(v))) fields[count++] = CFG_S(kTenant[k].json);
    }
  }
  if (strict && (create || cfg_fields_touch(fields, count, "displayName"))) {
    const char *refusal = cfg_tenant_name_refusal(cj_get(body, "displayName"));
    if (refusal != NULL) return cfg_reply_refusal_c(arena, refusal, AUTH_OUT);
  }
  /* The multi-factor configuration is read as the project's is (`MultiFactorAuthConfig`). */
  if (cfg_fields_touch(fields, count, "mfaConfig") && !cj_is_null(cj_get(body, "mfaConfig"))) {
    auth_mfa_config_t scratch;
    cfg_mfa_refusal_t r;
    memset(&r, 0, sizeof(r));
    if (!cfg_mfa_from_json(cj_get(body, "mfaConfig"), strict, &scratch, &r)) return cfg_reply_mfa_refusal(&r, arena, AUTH_OUT);
  }
  const femu_json_val_t *doc = current != NULL ? current : cj_obj(arena);
  for (size_t i = 0U; doc != NULL && i < count; i++) {
    const char *member = cfg_tenant_member_of(fields[i]);
    if (member == NULL || strcmp(member, "passwordPolicyConfig") == 0) continue;
    doc = cfg_tenant_apply_field(arena, doc, body, fields[i]);
  }
  /* The password policy is written whole, in the project's stored form. */
  if (doc != NULL && cfg_fields_touch(fields, count, "passwordPolicyConfig")) {
    const femu_json_val_t *written = cj_get(body, "passwordPolicyConfig");
    const femu_json_val_t *stored = NULL, *time = NULL, *options = NULL;
    if (!cj_is_null(written)) {
      cfg_policy_t policy;
      if (!cfg_policy_from_json(written, false, &policy, &e)) return cfg_reply_err(&e, arena, AUTH_OUT);
      stored = cfg_policy_json(arena, &policy);
      char buf[FEMU_RFC3339_MAX_BYTES];
      size_t len = 0U;
      if (femu_format_rfc3339(now, false, buf, &len) == FEMU_CLOCK_OK) {
        time = cj_str(arena, femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)buf, len)));
      }
      options = cfg_tenant_policy_options(arena, written);
      if (stored == NULL || arena->allocation_failed) return auth_reply_oom(arena, AUTH_OUT);
    }
    doc = cj_setc(arena, doc, "passwordPolicyConfig", stored);
    doc = cj_setc(arena, doc, "_policyTime", time);
    doc = cj_setc(arena, doc, "_policyOptions", options);
  }
  if (doc == NULL) return auth_reply_oom(arena, AUTH_OUT);
  *out_doc = doc;
  return false;
}

static bool cfg_tenant_id_matches_generated(femu_slice_t id, femu_slice_t display_name) {
  if (id.len != display_name.len + 6U) return false;
  if (display_name.len > 0U && memcmp(id.ptr, display_name.ptr, display_name.len) != 0) return false;
  if (id.ptr[display_name.len] != (uint8_t)'-') return false;
  for (size_t i = 0U; i < 5U; i++) {
    if (!femu_auth_tenant_gen_suffix_byte_ok(id.ptr[display_name.len + 1U + i])) return false;
  }
  return true;
}


static bool cfg_slice_eq_ascii_ci(femu_slice_t a, femu_slice_t b) {
  if (a.len != b.len) return false;
  for (size_t i = 0U; i < a.len; i++) {
    if (femu_auth_tenant_ascii_lower(a.ptr[i]) != femu_auth_tenant_ascii_lower(b.ptr[i])) return false;
  }
  return true;
}

static femu_slice_t cfg_extract_error_msg(femu_slice_t resp_body, femu_arena_t *arena) {
  femu_json_val_t parsed;
  if (resp_body.len > 0U && femu_json_parse(resp_body, arena, &parsed) == FEMU_JSON_OK && parsed.kind == FEMU_JSON_OBJECT) {
    const femu_json_val_t *err_obj = cj_get(&parsed, "error");
    const femu_json_val_t *msg = cj_get(err_obj, "message");
    if (msg != NULL && msg->kind == FEMU_JSON_STRING && msg->u.str_val.len > 0U) {
      return msg->u.str_val;
    }
  }
  return CFG_S("refused");
}

bool femu_auth_parse_tenant_seeds(const femu_json_val_t *value,
                                  const femu_profile_t *profile,
                                  femu_arena_t *out_arena,
                                  femu_arena_t *scratch,
                                  const femu_auth_tenant_seed_t **out_seeds,
                                  size_t *out_count,
                                  char *err,
                                  size_t err_cap) {
  *out_seeds = NULL;
  *out_count = 0U;
  if (value == NULL || value->kind == FEMU_JSON_NULL) return true;
  if (value->kind != FEMU_JSON_ARRAY) {
    (void)snprintf(err, err_cap, "auth.tenants must be an array");
    return false;
  }
  size_t count = value->u.array_val.count;
  if (count == 0U) return true;
  femu_auth_tenant_seed_t *rows =
      (femu_auth_tenant_seed_t *)femu_arena_alloc(out_arena, count * sizeof(*rows));
  if (rows == NULL) {
    (void)snprintf(err, err_cap, "out of memory");
    return false;
  }
  bool strict = profile->kind == FEMU_PROFILE_STRICT;
  for (size_t i = 0U; i < count; i++) {
    const femu_json_val_t *entry = &value->u.array_val.items[i];
    if (entry->kind != FEMU_JSON_OBJECT) {
      (void)snprintf(err, err_cap, "auth.tenants[%zu]: a tenant is an object", i);
      return false;
    }
    const femu_json_val_t *jid = cj_get(entry, "tenantId");
    if (jid == NULL || jid->kind != FEMU_JSON_STRING) {
      (void)snprintf(err, err_cap, "auth.tenants[%zu]: tenantId is required, a string", i);
      return false;
    }
    femu_slice_t id = jid->u.str_val;
    const femu_json_val_t *members = cj_setc(scratch, entry, "tenantId", NULL);
    if (members == NULL) {
      (void)snprintf(err, err_cap, "out of memory");
      return false;
    }
    cfg_err_t ce;
    memset(&ce, 0, sizeof(ce));
    const femu_json_val_t *parsed = NULL;
    if (!cfg_check(members, &kKTenant, CFG_S("tenant"), scratch, &parsed, &ce, false)) {
      femu_slice_t m = ce.message.len > 0U ? ce.message : CFG_S("refused");
      (void)snprintf(err, err_cap, "auth.tenants[%zu]: %.*s", i, (int)m.len, (const char *)m.ptr);
      return false;
    }
    if (parsed == NULL) parsed = cj_obj(scratch);
    const femu_json_val_t *jdn = cj_get(parsed, "displayName");
    const char *dn_refusal = cfg_tenant_name_refusal(jdn);
    if (dn_refusal != NULL) {
      (void)snprintf(err, err_cap, "auth.tenants[%zu]: %s", i, dn_refusal);
      return false;
    }
    femu_slice_t display_name = (jdn != NULL && jdn->kind == FEMU_JSON_STRING) ? jdn->u.str_val : femu_slice_from_bytes(NULL, 0U);
    if (profile->auth_tenant_id_format_generated) {
      if (!cfg_tenant_id_matches_generated(id, display_name)) {
        char *qid = femu_services_debug_string(id);
        char *qdn = femu_services_debug_string(display_name);
        (void)snprintf(err, err_cap,
                       "auth.tenants[%zu]: tenantId %s is not the display name %s, a hyphen and five characters of a-z and 0-9, "
                       "as production generates one (auth.tenantIdFormat \"generated\"; \"readable\" accepts an id such as \"tenant-a\")",
                       i, qid ? qid : "\"\"", qdn ? qdn : "\"\"");
        free(qid);
        free(qdn);
        return false;
      }
    } else {
      if (!femu_auth_readable_tenant_id_ok(id.ptr, id.len)) {
        char *qid = femu_services_debug_string(id);
        (void)snprintf(err, err_cap,
                       "auth.tenants[%zu]: tenantId %s must start with a letter and hold only letters, digits and hyphens, at most 63 characters",
                       i, qid ? qid : "\"\"");
        free(qid);
        return false;
      }
    }
    femu_slice_t members_json = cj_text(scratch, members);
    femu_slice_t raw_json = cj_text(scratch, entry);
    if (members_json.ptr == NULL || raw_json.ptr == NULL) {
      (void)snprintf(err, err_cap, "out of memory");
      return false;
    }
    femu_http1_req_t fake_req;
    memset(&fake_req, 0, sizeof(fake_req));
    fake_req.method = CFG_S("POST");
    fake_req.body = members_json;
    const femu_json_val_t *doc_out = NULL;
    uint16_t status = 0U;
    const char *reason = NULL;
    const char *ct = NULL;
    femu_slice_t resp_body = femu_slice_from_bytes(NULL, 0U);
    if (auth_config_tenant_write(NULL, &fake_req, NULL, true, strict, (femu_i128_t){0, 0}, scratch, &doc_out, &status,
                                 &reason, &ct, &resp_body)) {
      femu_slice_t m = cfg_extract_error_msg(resp_body, scratch);
      (void)snprintf(err, err_cap, "auth.tenants[%zu]: %.*s", i, (int)m.len, (const char *)m.ptr);
      return false;
    }
    for (size_t j = 0U; j < i; j++) {
      if (cfg_slice_eq_ascii_ci(rows[j].id, id)) {
        char *qid = femu_services_debug_string(id);
        (void)snprintf(err, err_cap,
                       "auth.tenants[%zu]: tenantId %s repeats an earlier entry (ids are compared ignoring case)",
                       i, qid ? qid : "\"\"");
        free(qid);
        return false;
      }
    }
    rows[i].id = femu_svc_arena_dup(out_arena, id);
    rows[i].body_json = femu_svc_arena_dup(out_arena, members_json);
    rows[i].raw_doc_json = femu_svc_arena_dup(out_arena, raw_json);
    if ((id.len > 0U && rows[i].id.ptr == NULL) ||
        (members_json.len > 0U && rows[i].body_json.ptr == NULL) ||
        (raw_json.len > 0U && rows[i].raw_doc_json.ptr == NULL)) {
      (void)snprintf(err, err_cap, "out of memory");
      return false;
    }
  }
  bool emulator = profile->kind == FEMU_PROFILE_EMULATOR;
  bool effective_allow = femu_profile_effective_allow_tenants(profile) == FEMU_TRISTATE_TRUE;
  if (!femu_auth_tenants_allow_ok(emulator, count, effective_allow)) {
    (void)snprintf(err, err_cap,
                   "auth.tenants needs auth.multiTenant.allowTenants: true under the strict profile with productionExact "
                   "(or with the switch declared off): production creates tenants only in a project that allows them");
    return false;
  }
  *out_seeds = rows;
  *out_count = count;
  return true;
}

/* The tenant's password policy as production answers it: one `schemaVersion: 1` per version, the time it was
 * written, false options left out except those the request named. */
static const femu_json_val_t *cfg_tenant_policy_answer(femu_arena_t *arena, const femu_json_val_t *doc) {
  const femu_json_val_t *policy = cj_get(doc, "passwordPolicyConfig");
  if (!cj_is_obj(policy)) return NULL;
  const femu_json_val_t *versions = cj_get(policy, "passwordPolicyVersions");
  const femu_json_val_t *options = versions != NULL && versions->kind == FEMU_JSON_ARRAY && versions->u.array_val.count > 0U
                                       ? cj_get(&versions->u.array_val.items[0], "customStrengthOptions")
                                       : NULL;
  options = cj_is_obj(options) ? cj_without_false(arena, options) : cj_obj(arena);
  const femu_json_val_t *written = cj_get(doc, "_policyOptions");
  for (size_t i = 0U; options != NULL && written != NULL && written->kind == FEMU_JSON_ARRAY && i < written->u.array_val.count; i++) {
    const femu_json_val_t *name = &written->u.array_val.items[i];
    if (name->kind == FEMU_JSON_STRING && femu_json_object_get(options, name->u.str_val) == NULL) {
      options = cj_set(arena, options, name->u.str_val, cj_bool(arena, false));
    }
  }
  const femu_json_val_t *version = cj_setc(arena, cj_obj(arena), "customStrengthOptions", options);
  version = cj_setc(arena, version, "schemaVersion", cj_int(arena, 1));
  const femu_json_val_t *out = cj_without_false(arena, policy);
  out = version != NULL ? cj_setc(arena, out, "passwordPolicyVersions", cj_arr(arena, &version, 1U)) : NULL;
  const femu_json_val_t *time = cj_get(doc, "_policyTime");
  if (out != NULL && time != NULL) out = cj_setc(arena, out, "lastUpdateTime", time);
  return out;
}

static void cfg_put_member(femu_sbuf_t *b, const char *name, femu_slice_t text) {
  (void)femu_sbuf_puts(b, ",\"");
  (void)femu_sbuf_puts(b, name);
  (void)femu_sbuf_puts(b, "\":");
  (void)femu_sbuf_put(b, text.ptr, text.len);
}

bool auth_config_tenant_answer(femu_arena_t *arena,
                               const femu_json_val_t *doc,
                               femu_slice_t name,
                               femu_slice_t hash_label,
                               femu_slice_t *out_text) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 512U);
  (void)femu_sbuf_puts(&b, "{\"name\":");
  (void)femu_sbuf_put_json_str(&b, name);
  const femu_json_val_t *display = cj_get(doc, "displayName");
  if (display != NULL && display->kind == FEMU_JSON_STRING) {
    (void)femu_sbuf_puts(&b, ",\"displayName\":");
    (void)femu_sbuf_put_json_str(&b, display->u.str_val);
  }
  static const char *const kSwitches[] = {"allowPasswordSignup", "enableEmailLinkSignin", "disableAuth"};
  for (size_t i = 0U; i < CFG_N(kSwitches); i++) {
    if (cfg_doc_bool(doc, kSwitches[i])) cfg_put_member(&b, kSwitches[i], CFG_S("true"));
  }
  bool ok = true;
  if (hash_label.ptr != NULL) {
    /* In production's member order (manage#get-recreated). */
    const femu_json_val_t *hash = cfg_hash_config(arena, hash_label);
    const femu_json_val_t *key = cj_get(hash, "signerKey");
    const femu_json_val_t *separator = cj_get(hash, "saltSeparator");
    ok = key != NULL && separator != NULL;
    if (ok) {
      (void)femu_sbuf_puts(&b, ",\"hashConfig\":{\"algorithm\":\"SCRYPT\",\"signerKey\":");
      (void)femu_sbuf_put_json_str(&b, key->u.str_val);
      (void)femu_sbuf_puts(&b, ",\"saltSeparator\":");
      (void)femu_sbuf_put_json_str(&b, separator->u.str_val);
      (void)femu_sbuf_puts(&b, ",\"rounds\":8,\"memoryCost\":14}");
    }
  }
  if (cfg_doc_bool(doc, "enableAnonymousUser")) cfg_put_member(&b, "enableAnonymousUser", CFG_S("true"));
  const femu_json_val_t *numbers = cj_get(doc, "testPhoneNumbers");
  const femu_json_val_t *inheritance = cj_get(doc, "inheritance");
  inheritance = cj_is_obj(inheritance) ? cj_without_false(arena, inheritance) : cj_obj(arena);
  const femu_json_val_t *sms = cj_get(doc, "smsRegionConfig");
  const struct {
    const char *name;
    const femu_json_val_t *value;
  } members[] = {
      {"mfaConfig", cj_get(doc, "mfaConfig")},
      {"testPhoneNumbers", cj_is_obj(numbers) && numbers->u.object_val.count > 0U ? numbers : NULL},
      {"inheritance", inheritance},
      {"monitoring", cj_get(doc, "monitoring")},
      {"smsRegionConfig", sms != NULL ? cj_without_empty_lists(arena, sms) : NULL},
      {"recaptchaConfig", cj_get(doc, "recaptchaConfig")},
      {"mobileLinksConfig", cj_get(doc, "mobileLinksConfig")},
      {"passwordPolicyConfig", cfg_tenant_policy_answer(arena, doc)},
  };
  for (size_t i = 0U; ok && i < CFG_N(members); i++) {
    if (cj_is_null(members[i].value)) continue;
    femu_slice_t text = cj_text(arena, members[i].value);
    ok = text.ptr != NULL;
    if (ok) cfg_put_member(&b, members[i].name, text);
  }
  if (cfg_doc_bool(doc, "_privacyWritten")) {
    bool on = cfg_doc_bool(cj_get(doc, "emailPrivacyConfig"), "enableImprovedEmailPrivacy");
    cfg_put_member(&b, "emailPrivacyConfig", on ? CFG_S("{\"enableImprovedEmailPrivacy\":true}") : CFG_S("{}"));
  }
  if (ok && cfg_doc_bool(doc, "_clientWritten")) {
    const femu_json_val_t *permissions = cj_get(cj_get(doc, "client"), "permissions");
    permissions = cj_is_obj(permissions) ? cj_without_false(arena, permissions) : cj_obj(arena);
    femu_slice_t text = cj_text(arena, permissions);
    ok = text.ptr != NULL;
    if (ok) {
      (void)femu_sbuf_puts(&b, ",\"client\":{\"permissions\":");
      (void)femu_sbuf_put(&b, text.ptr, text.len);
      (void)femu_sbuf_put_byte(&b, '}');
    }
  }
  (void)femu_sbuf_put_byte(&b, '}');
  return ok && femu_sbuf_finish_arena(&b, out_text);
}

const femu_json_val_t *auth_config_parse_stored(femu_arena_t *arena, femu_slice_t text) {
  femu_slice_t copy = femu_svc_arena_dup(arena, text);
  femu_json_val_t *doc = cj_new(arena, FEMU_JSON_OBJECT);
  if (doc == NULL || (copy.ptr == NULL && text.len > 0U)) return NULL;
  if (femu_json_parse(copy, arena, doc) != FEMU_JSON_OK || doc->kind != FEMU_JSON_OBJECT) return cj_obj(arena);
  return doc;
}

femu_slice_t auth_config_stored_text(femu_arena_t *arena, const femu_json_val_t *doc) {
  return cj_text(arena, doc);
}

const femu_json_val_t *auth_config_apply_tenant_overrides(const femu_services_t *svc, const femu_cow_btree_t *store,
                                                          femu_slice_t project, femu_slice_t tenant_id,
                                                          const femu_json_val_t *doc, femu_arena_t *arena) {
  if (doc == NULL) return NULL;
  /* Reference `prepare_tenant_create` (`identity_toolkit.rs:9088-9103`): under strict, a tenant create/seed writes
   * `disabledUserSignup`, `disabledUserDeletion` and `enableImprovedEmailPrivacy` as sent or false (never inheriting
   * project settings or startup `configOverrides`); under emulator, `improvedEmailPrivacy` follows the project /
   * tenant override when omitted. `passwordPolicyOverrides` applies under either profile when omitted. */
  if (svc->profile.kind == FEMU_PROFILE_EMULATOR) {
    const femu_cow_btree_t *parent_store = store != NULL ? store : &svc->auth_store;
    const femu_auth_config_override_t *proj_ov =
        cfg_find_config_override(&svc->profile, project, femu_slice_from_bytes(NULL, 0U));
    const femu_auth_config_override_t *cfg_ov = cfg_find_config_override(&svc->profile, project, tenant_id);
    bool parent_privacy = (proj_ov != NULL && proj_ov->has_improved_email_privacy)
                              ? proj_ov->improved_email_privacy
                              : svc->profile.auth_improved_email_privacy;
    femu_slice_t flags_raw;
    if (femu_btree_get(parent_store, femu_slice_from_cstr(kAuthConfigKey), &flags_raw) && flags_raw.len == 2U) {
      parent_privacy = flags_raw.ptr[1] == (uint8_t)'1';
    }
    bool eff_privacy = (cfg_ov != NULL && cfg_ov->has_improved_email_privacy) ? cfg_ov->improved_email_privacy
                                                                              : parent_privacy;
    if ((cfg_ov != NULL && cfg_ov->has_improved_email_privacy) || eff_privacy) {
      const femu_json_val_t *epc = cj_get(doc, "emailPrivacyConfig");
      if (cj_is_null(cj_get(epc, "enableImprovedEmailPrivacy"))) {
        const femu_json_val_t *new_epc = cj_setc(arena, cj_is_obj(epc) ? epc : cj_obj(arena),
                                                 "enableImprovedEmailPrivacy", cj_bool(arena, eff_privacy));
        doc = cj_setc(arena, doc, "emailPrivacyConfig", new_epc);
        if (eff_privacy) {
          doc = cj_setc(arena, doc, "_privacyWritten", cj_bool(arena, true));
        }
        if (doc == NULL || arena->allocation_failed) return NULL;
      }
    }
  }
  const femu_auth_pw_override_t *pw_ov = cfg_find_pw_override(&svc->profile, project, tenant_id);
  if (pw_ov != NULL && cj_is_null(cj_get(doc, "passwordPolicyConfig"))) {
    const femu_json_val_t *pol = cfg_seed_pw_policy_obj_json(arena, &pw_ov->policy);
    if (pol == NULL) return NULL;
    doc = cj_setc(arena, doc, "passwordPolicyConfig", pol);
    if (doc == NULL || arena->allocation_failed) return NULL;
  }
  return doc;
}

bool auth_config_install_tenant(const femu_services_t *svc, femu_cow_btree_t *tree, const femu_json_val_t *doc,
                                femu_arena_t *arena) {
  /* Every provider switch on: the tenant's own switches are judged before a route runs
   * (`tenant_policy_denial_with_metadata`); its test phone numbers, permissions and policy are the tenant's. */
  cfg_sign_in_t sign_in;
  sign_in.email_enabled = true;
  sign_in.password_required = false;
  sign_in.anonymous_enabled = true;
  sign_in.phone_enabled = true;
  sign_in.test_numbers = cj_get(doc, "testPhoneNumbers");
  if (!cj_is_obj(sign_in.test_numbers)) sign_in.test_numbers = cj_obj(arena);
  const femu_json_val_t *perm = cj_get(cj_get(doc, "client"), "permissions");
  const femu_json_val_t *p = cj_setc(arena, cj_obj(arena), "disabledUserSignup", cj_bool(arena, cfg_doc_bool(perm, "disabledUserSignup")));
  p = cj_setc(arena, p, "disabledUserDeletion", cj_bool(arena, cfg_doc_bool(perm, "disabledUserDeletion")));
  /* No `members`: the admin configuration that reads them is the project's route, never run in a tenant. */
  const femu_json_val_t *stored = cj_setc(arena, cj_obj(arena), "signIn", cfg_sign_in_stored(arena, &sign_in));
  stored = cj_setc(arena, stored, "permissions", p);
  stored = cj_setc(arena, stored, "passwordPolicyConfig", cj_get(doc, "passwordPolicyConfig"));
  /* Tenant sendOobCode continueUrl checks the parent project's live authorizedDomains list. Fail closed if the
   * parent's stored config cannot be read or parsed so we never fall back to default domains on OOM. */
  femu_slice_t parent_raw;
  const femu_json_val_t *parent_doc = NULL;
  if (femu_btree_get(&svc->auth_store, CFG_S(kAuthDocKey), &parent_raw)) {
    femu_json_val_t parsed;
    if (femu_json_parse(parent_raw, arena, &parsed) != FEMU_JSON_OK || parsed.kind != FEMU_JSON_OBJECT ||
        arena->allocation_failed) {
      return false;
    }
    parent_doc = &parsed;
    const femu_json_val_t *parent_domains = cj_get(parent_doc, "authorizedDomains");
    if (parent_domains != NULL && parent_domains->kind == FEMU_JSON_ARRAY) {
      stored = cj_setc(arena, stored, "authorizedDomains", parent_domains);
    }
  } else {
    parent_doc = cfg_seed_doc(svc, arena, NULL);
    if (parent_doc == NULL || arena->allocation_failed) return false;
    const femu_json_val_t *parent_domains = cj_get(parent_doc, "authorizedDomains");
    if (parent_domains != NULL && parent_domains->kind == FEMU_JSON_ARRAY) {
      stored = cj_setc(arena, stored, "authorizedDomains", parent_domains);
    }
  }
  if (stored == NULL || arena->allocation_failed) return false;
  femu_slice_t text = cj_text(arena, stored);
  if (text.ptr == NULL) return false;
  /* A tenant inherits neither duplicate addresses nor the project's privacy. */
  bool privacy = cfg_doc_bool(cj_get(doc, "emailPrivacyConfig"), "enableImprovedEmailPrivacy");
  uint8_t project[2] = {(uint8_t)'0', privacy ? (uint8_t)'1' : (uint8_t)'0'};
  auth_mfa_config_t mfa;
  memset(&mfa, 0, sizeof(mfa));
  mfa.adjacent_intervals = FEMU_AUTH_ADJACENT_UNSET;
  const femu_json_val_t *mfa_config = cj_get(doc, "mfaConfig");
  cfg_mfa_refusal_t r;
  if (!cj_is_null(mfa_config) && !cfg_mfa_from_json(mfa_config, false, &mfa, &r)) {
    memset(&mfa, 0, sizeof(mfa));
    mfa.adjacent_intervals = FEMU_AUTH_ADJACENT_UNSET;
  }
  uint8_t stored_mfa[5] = {(uint8_t)mfa.state, mfa.phone_sms ? 1U : 0U, mfa.has_totp ? 1U : 0U, (uint8_t)mfa.totp_state,
                           mfa.adjacent_intervals};
  return femu_btree_upsert(tree, CFG_S(kAuthDocKey), text, NULL) == FEMU_STORE_OK &&
         femu_btree_upsert(tree, CFG_S(kAuthConfigKey), femu_slice_from_bytes(project, 2U), NULL) == FEMU_STORE_OK &&
         femu_btree_upsert(tree, CFG_S(kAuthMfaConfigKey), femu_slice_from_bytes(stored_mfa, 5U), NULL) == FEMU_STORE_OK;
}

bool auth_config_reply_v2(femu_arena_t *arena,
                          uint16_t code,
                          const char *message,
                          uint16_t *out_status,
                          const char **out_reason,
                          const char **out_content_type,
                          femu_slice_t *out_body) {
  if (code == 400U) return cfg_reply_refusal_c(arena, message, AUTH_OUT);
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 128U);
  (void)femu_sbuf_puts(&b, "{\"error\":{\"code\":404,\"message\":");
  (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(message));
  (void)femu_sbuf_puts(&b, ",\"status\":\"NOT_FOUND\"}}");
  if (!femu_sbuf_finish_arena(&b, out_body)) return auth_reply_oom(arena, AUTH_OUT);
  *out_status = 404U;
  *out_reason = "Not Found";
  *out_content_type = "application/json";
  return true;
}

bool auth_config_reply_admin_refusal(const femu_http1_req_t *req,
                                     const femu_qparams_t *qp,
                                     femu_arena_t *arena,
                                     uint16_t *out_status,
                                     const char **out_reason,
                                     const char **out_content_type,
                                     femu_slice_t *out_body) {
  return cfg_reply_admin_refusal(req, qp, arena, AUTH_OUT);
}

bool auth_config_origin_is_local(const femu_http1_req_t *req) {
  return cfg_origin_is_local(req);
}

/* --- The Emulator's Own Config (`/emulator/v1/projects/{p}/config`) --- */

/* A PATCH applies the switches the request names as booleans and answers both; `client.permissions` is ignored, as
 * the official emulator ignores it. */
static bool cfg_emulator_config(femu_services_t *svc,
                                const femu_http1_req_t *req,
                                femu_arena_t *arena,
                                uint16_t *out_status,
                                const char **out_reason,
                                const char **out_content_type,
                                femu_slice_t *out_body) {
  bool is_get = femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"GET", sizeof("GET") - 1U);
  if (!is_get && !femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"PATCH", sizeof("PATCH") - 1U)) {
    (void)auth_reply_invalid(arena, "METHOD_NOT_ALLOWED", AUTH_OUT);
    *out_status = 405U;
    *out_reason = "Method Not Allowed";
    return true;
  }
  auth_project_config_t config = auth_load_project_config(svc);
  if (!is_get) {
    femu_json_val_t body;
    memset(&body, 0, sizeof(body));
    if (req->body.len > 0U && femu_json_parse(req->body, arena, &body) != FEMU_JSON_OK) {
      return auth_reply_malformed_json(req, arena, AUTH_OUT);
    }
    const femu_json_val_t *dup = auth_json_path2(&body, "signIn", "allowDuplicateEmails");
    const femu_json_val_t *privacy = auth_json_path2(&body, "emailPrivacyConfig", "enableImprovedEmailPrivacy");
    if (dup != NULL && dup->kind == FEMU_JSON_BOOL) config.allow_duplicate_emails = dup->u.bool_val;
    if (privacy != NULL && privacy->kind == FEMU_JSON_BOOL) config.improved_email_privacy = privacy->u.bool_val;
    femu_cow_btree_t staged;
    femu_btree_fork_view(&svc->auth_store, &staged);
    if (!cfg_save_project_flags(&staged, config)) {
      femu_btree_destroy(&staged);
      return auth_reply_oom(arena, AUTH_OUT);
    }
    femu_btree_adopt_fork(&svc->auth_store, &staged);
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 128U);
  (void)femu_sbuf_puts(&b, config.allow_duplicate_emails ? "{\"signIn\":{\"allowDuplicateEmails\":true}"
                                                         : "{\"signIn\":{\"allowDuplicateEmails\":false}");
  (void)femu_sbuf_puts(&b, config.improved_email_privacy ? ",\"emailPrivacyConfig\":{\"enableImprovedEmailPrivacy\":true}}"
                                                         : ",\"emailPrivacyConfig\":{\"enableImprovedEmailPrivacy\":false}}");
  return auth_reply_json_ok(&b, arena, AUTH_OUT);
}

/* --- The Client Reads (`client_project_config`, `password_policy_json`, `client_recaptcha_config`) --- */

/* `[identitytoolkit.googleapis.com/]<version>/<leaf>` with no custom method. */
static bool cfg_is_client_route(const femu_rest_path_t *rp, const char *version, const char *leaf) {
  if (rp->custom_method.len != 0U) return false;
  size_t at = rp->segment_count == 3U && femu_auth_text_is(rp->segments[0].ptr, rp->segments[0].len, (const uint8_t *)"identitytoolkit.googleapis.com", sizeof("identitytoolkit.googleapis.com") - 1U) ? 1U : 0U;
  return rp->segment_count == at + 2U && femu_auth_text_is(rp->segments[at].ptr, rp->segments[at].len, (const uint8_t *)version, strlen(version)) && femu_auth_text_is((rp->segments[at + 1U]).ptr, (rp->segments[at + 1U]).len, (const uint8_t *)leaf, strlen(leaf));
}

/* `GET v1/projects`: the project and its authorized domains; the emulator profile keeps the official emulator's
 * `localhost` until domains are configured. */
static const femu_json_val_t *cfg_client_project(const femu_services_t *svc, femu_slice_t project, femu_arena_t *arena) {
  const femu_json_val_t *doc = cfg_load_doc(svc, arena);
  const femu_json_val_t *domains;
  if (cfg_strict(svc) || cj_get(doc, "authorizedDomains") != NULL) {
    domains = cfg_authorized_domains(arena, doc, project);
  } else {
    const femu_json_val_t *local = cj_cstr(arena, "localhost");
    domains = local != NULL ? cj_arr(arena, &local, 1U) : NULL;
  }
  const femu_json_val_t *out = cj_setc(arena, cj_obj(arena), "projectId", cj_str(arena, project));
  return domains != NULL ? cj_setc(arena, out, "authorizedDomains", domains) : NULL;
}

static const char kNonAlphanumericOrder[] = "^$*.[]{}()?\"!@#%&/\\,><':;|_~`-";

/* The project's password policy applied to a new or presented password (`validate_password_for`,
 * `validate_existing_password_for_signin`, store.rs 4952-5017; `PasswordPolicy::violations`, password_policy.rs
 * 189-217; `password_requirements_message`, identity_toolkit.rs 1183-1222). Only an enforced policy refuses, and
 * a sign-in only when it forces an upgrade. Each unmet requirement is a sentence, in the policy's order; a password
 * under the hard minimum of 6 is WEAK_PASSWORD instead. NULL when it holds, "" when out of memory. */
const char *auth_config_password_policy_refusal(const femu_services_t *svc,
                                                femu_slice_t password,
                                                bool sign_in,
                                                femu_arena_t *arena) {
  femu_slice_t stored;
  const femu_json_val_t *doc = NULL;
  if (femu_btree_get(&svc->auth_store, femu_slice_from_cstr(kAuthDocKey), &stored)) {
    femu_slice_t copy = femu_svc_arena_dup(arena, stored);
    femu_json_val_t *parsed = cj_new(arena, FEMU_JSON_OBJECT);
    if (copy.ptr == NULL || parsed == NULL || femu_json_parse(copy, arena, parsed) != FEMU_JSON_OK ||
        parsed->kind != FEMU_JSON_OBJECT || arena->allocation_failed) {
      return "";
    }
    doc = parsed;
  } else {
    doc = cfg_default_doc(svc, arena);
    if (doc == NULL || arena->allocation_failed) return "";
  }
  cfg_policy_t p = cfg_policy_from_stored(cj_get(doc, "passwordPolicyConfig"));
  if (p.state != CFG_POLICY_ENFORCE || (sign_in && !p.force_upgrade_on_signin)) return NULL;
  int64_t units = 0;
  bool lower = false, upper = false, digit = false, punct = false;
  for (size_t i = 0U; i < password.len; i++) {
    uint8_t b = password.ptr[i];
    if ((b & 0xC0U) != 0x80U) units += (b >= 0xF0U) ? 2 : 1;
    lower = lower || (b >= 'a' && b <= 'z');
    upper = upper || (b >= 'A' && b <= 'Z');
    digit = digit || (b >= '0' && b <= '9');
    punct = punct || (b != 0U && memchr(kNonAlphanumericOrder, b, sizeof(kNonAlphanumericOrder) - 1U) != NULL);
  }
  bool too_short = units < p.min_length;
  bool too_long = p.has_max && units > p.max_length;
  bool missing[4] = {p.lower && !lower, p.upper && !upper, p.numeric && !digit, p.non_alphanumeric && !punct};
  if (!too_short && !too_long && !missing[0] && !missing[1] && !missing[2] && !missing[3]) return NULL;
  if (!sign_in && too_short && units < 6) return "WEAK_PASSWORD : Password should be at least 6 characters";
  static const char *const kMissing[4] = {"Password must contain a lower case character",
                                          "Password must contain an upper case character",
                                          "Password must contain a numeric character",
                                          "Password must contain a non-alphanumeric character"};
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U);
  (void)femu_sbuf_puts(&b, "PASSWORD_DOES_NOT_MEET_REQUIREMENTS : Missing password requirements: [");
  bool first = true;
  char sentence[64];
  if (too_short) {
    (void)snprintf(sentence, sizeof(sentence), "Password must contain at least %" PRId64 " characters", p.min_length);
    (void)femu_sbuf_puts(&b, sentence);
    first = false;
  }
  if (too_long) {
    (void)snprintf(sentence, sizeof(sentence), "%sPassword may contain at most %" PRId64 " characters", first ? "" : ", ",
                   p.max_length);
    (void)femu_sbuf_puts(&b, sentence);
    first = false;
  }
  for (size_t i = 0U; i < 4U; i++) {
    if (!missing[i]) continue;
    if (!first) (void)femu_sbuf_puts(&b, ", ");
    (void)femu_sbuf_puts(&b, kMissing[i]);
    first = false;
  }
  (void)femu_sbuf_put_byte(&b, ']');
  femu_slice_t text;
  if (!femu_sbuf_finish_arena(&b, &text)) return "";
  char *out = (char *)femu_arena_alloc(arena, text.len + 1U);
  if (out == NULL) return "";
  memcpy(out, text.ptr, text.len);
  out[text.len] = '\0';
  return out;
}

/* `password_policy_json`: production's default policy until one is configured. */
static const femu_json_val_t *cfg_client_password_policy(const femu_services_t *svc, femu_arena_t *arena) {
  const femu_json_val_t *doc = cfg_load_doc(svc, arena);
  if (doc == NULL || arena->allocation_failed) return NULL;
  cfg_policy_t p = cfg_policy_from_stored(cj_get(doc, "passwordPolicyConfig"));
  if (!p.configured) {
    const femu_json_val_t *options = cj_setc(arena, cj_obj(arena), "minPasswordLength", cj_int(arena, p.min_length));
    options = cj_setc(arena, options, "maxPasswordLength", cj_int(arena, 4096));
    const femu_json_val_t *out = cj_setc(arena, cj_obj(arena), "customStrengthOptions", options);
    out = cj_setc(arena, out, "schemaVersion", cj_int(arena, 1));
    return cj_setc(arena, out, "enforcementState", cj_cstr(arena, "ENFORCE"));
  }
  const femu_slice_t path[] = {CFG_S("passwordPolicyVersions")};
  const femu_json_val_t *versions = cj_lookup(cfg_policy_json(arena, &p), path, 1U);
  const femu_json_val_t *options = versions != NULL && versions->u.array_val.count > 0U
                                       ? cj_get(&versions->u.array_val.items[0], "customStrengthOptions")
                                       : NULL;
  options = options != NULL ? cj_without_false(arena, options) : cj_obj(arena);
  const char *state = p.state == CFG_POLICY_ENFORCE ? "ENFORCE" : (p.state == CFG_POLICY_OFF ? "OFF" : "ENFORCEMENT_STATE_UNSPECIFIED");
  const femu_json_val_t *out = cj_setc(arena, cj_obj(arena), "customStrengthOptions", options);
  out = cj_setc(arena, out, "schemaVersion", cj_int(arena, 1));
  out = cj_setc(arena, out, "enforcementState", cj_cstr(arena, state));
  if (out != NULL && p.non_alphanumeric) {
    size_t n = sizeof(kNonAlphanumericOrder) - 1U;
    const femu_json_val_t *items[sizeof(kNonAlphanumericOrder)];
    for (size_t i = 0U; i < n; i++) {
      items[i] = cj_str(arena, femu_slice_from_bytes((const uint8_t *)kNonAlphanumericOrder + i, 1U));
      if (items[i] == NULL) return NULL;
    }
    out = cj_setc(arena, out, "allowedNonAlphanumericCharacters", cj_arr(arena, items, n));
  }
  if (out != NULL && p.force_upgrade_on_signin) out = cj_setc(arena, out, "forceUpgradeOnSignin", cj_bool(arena, true));
  return out;
}

/* `client_recaptcha_config`: both providers' states, the SMS switches, and production's refusals of a missing or
 * unknown client type and a missing version. */
static bool cfg_client_recaptcha_config(const femu_services_t *svc,
                                        const femu_qparams_t *qp,
                                        femu_arena_t *arena,
                                        uint16_t *out_status,
                                        const char **out_reason,
                                        const char **out_content_type,
                                        femu_slice_t *out_body) {
  static const char *const kClientTypes[] = {"CLIENT_TYPE_UNSPECIFIED", "CLIENT_TYPE_WEB", "CLIENT_TYPE_ANDROID", "CLIENT_TYPE_IOS"};
  femu_slice_t client_type, version;
  if (qp == NULL || !femu_svc_get_qparam(qp, "clientType", &client_type)) return cfg_reply_refusal_c(arena, "MISSING_CLIENT_TYPE", AUTH_OUT);
  if (!cfg_in_list(client_type, kClientTypes, CFG_N(kClientTypes))) {
    femu_slice_t message = femu_google_description(arena, FEMU_GOOGLE_INVALID, CFG_S("client_type"),
                                                   CFG_S("type.googleapis.com/google.cloud.identitytoolkit.v2.ClientType"), FEMU_GOOGLE_RAW, client_type);
    if (message.ptr == NULL) return auth_reply_oom(arena, AUTH_OUT);
    return cfg_reply_violation(arena, CFG_S("client_type"), message, AUTH_OUT);
  }
  if (!femu_svc_get_qparam(qp, "version", &version)) return cfg_reply_refusal_c(arena, "MISSING_RECAPTCHA_VERSION", AUTH_OUT);
  const femu_json_val_t *config = cj_get(cfg_doc_members(cfg_load_doc(svc, arena)), "recaptchaConfig");
  const char *const keys[] = {"emailPasswordEnforcementState", "phoneEnforcementState"};
  const char *const providers[] = {"EMAIL_PASSWORD_PROVIDER", "PHONE_PROVIDER"};
  const femu_json_val_t *entries[2];
  for (size_t i = 0U; i < 2U; i++) {
    const femu_json_val_t *s = cj_get(config, keys[i]);
    bool named = s != NULL && s->kind == FEMU_JSON_STRING &&
                 (femu_auth_text_is(s->u.str_val.ptr, s->u.str_val.len, (const uint8_t *)"OFF", sizeof("OFF") - 1U) || femu_auth_text_is(s->u.str_val.ptr, s->u.str_val.len, (const uint8_t *)"AUDIT", sizeof("AUDIT") - 1U) || femu_auth_text_is(s->u.str_val.ptr, s->u.str_val.len, (const uint8_t *)"ENFORCE", sizeof("ENFORCE") - 1U));
    const femu_json_val_t *entry = cj_setc(arena, cj_obj(arena), "provider", cj_cstr(arena, providers[i]));
    entries[i] = cj_setc(arena, entry, "enforcementState", named ? s : cj_cstr(arena, "ENFORCEMENT_STATE_UNSPECIFIED"));
    if (entries[i] == NULL) return auth_reply_oom(arena, AUTH_OUT);
  }
  const femu_json_val_t *out = cj_setc(arena, cj_obj(arena), "recaptchaEnforcementState", cj_arr(arena, entries, 2U));
  out = cj_setc(arena, out, "useSmsBotScore", cj_bool(arena, cfg_doc_bool(config, "useSmsBotScore")));
  out = cj_setc(arena, out, "useSmsTollFraudProtection", cj_bool(arena, cfg_doc_bool(config, "useSmsTollFraudProtection")));
  if (out == NULL) return auth_reply_oom(arena, AUTH_OUT);
  return cfg_reply_value(arena, out, AUTH_OUT);
}

/* `v1/recaptchaParams`: the official emulator's fake parameters; strict also names production's reCAPTCHA project. */
static const femu_json_val_t *cfg_client_recaptcha_params(const femu_services_t *svc, femu_arena_t *arena) {
  const femu_json_val_t *out = cj_setc(arena, cj_obj(arena), "kind", cj_cstr(arena, "identitytoolkit#GetRecaptchaParamResponse"));
  out = cj_setc(arena, out, "recaptchaStoken",
                cj_cstr(arena, "This-is-a-fake-token__Dont-send-this-to-the-Recaptcha-service__The-Auth-Emulator-does-not-support-Recaptcha"));
  out = cj_setc(arena, out, "recaptchaSiteKey", cj_cstr(arena, "Fake-key__Do-not-send-this-to-Recaptcha_"));
  if (out != NULL && cfg_strict(svc)) out = cj_setc(arena, out, "producerProjectNumber", cj_cstr(arena, "000000000000"));
  return out;
}

/* --- The Route --- */

bool femu_auth_config_route(femu_services_t *svc,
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
                            femu_slice_t *out_body) {
  femu_slice_t project;
  if (auth_is_admin_project_config(rp, &project)) {
    return cfg_admin_config(svc, req, qp, project, default_project_id, admin_bypass, now, arena, AUTH_OUT);
  }
  if (rp->custom_method.len == 0U && rp->segment_count == 5U && femu_auth_text_is(rp->segments[0].ptr, rp->segments[0].len, (const uint8_t *)"emulator", sizeof("emulator") - 1U) &&
      femu_auth_text_is(rp->segments[1].ptr, rp->segments[1].len, (const uint8_t *)"v1", sizeof("v1") - 1U) && femu_auth_text_is(rp->segments[2].ptr, rp->segments[2].len, (const uint8_t *)"projects", sizeof("projects") - 1U) && rp->segments[3].len > 0U &&
      femu_auth_text_is(rp->segments[4].ptr, rp->segments[4].len, (const uint8_t *)"config", sizeof("config") - 1U)) {
    /* Auth dispatch supplies the selected registered project's store and ID. */
    if (default_project_id.len == 0U || !femu_slice_eq(rp->segments[3], default_project_id)) {
      return auth_reply_identity_error(arena, 400U, "Bad Request", "INVALID_PROJECT_ID", AUTH_OUT);
    }
    return cfg_emulator_config(svc, req, arena, AUTH_OUT);
  }
  if (!femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"GET", sizeof("GET") - 1U)) return false;
  const femu_json_val_t *answer = NULL;
  if (cfg_is_client_route(rp, "v1", "projects")) {
    answer = cfg_client_project(svc, default_project_id, arena);
  } else if (cfg_is_client_route(rp, "v2", "passwordPolicy")) {
    answer = cfg_client_password_policy(svc, arena);
  } else if (cfg_is_client_route(rp, "v1", "recaptchaParams")) {
    answer = cfg_client_recaptcha_params(svc, arena);
  } else if (cfg_is_client_route(rp, "v2", "recaptchaConfig")) {
    return cfg_client_recaptcha_config(svc, qp, arena, AUTH_OUT);
  } else {
    return false;
  }
  if (answer == NULL) return auth_reply_oom(arena, AUTH_OUT);
  return cfg_reply_value(arena, answer, AUTH_OUT);
}
