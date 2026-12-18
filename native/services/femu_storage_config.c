#include "femu_storage_config.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_crypto.h"

/* Reference: `crates/fireemu-adapter-http/src/storage_cors.rs` (the `cors` list and its decisions),
 * `storage_signature.rs` (`SignerKeys`), `crates/fireemu/src/main.rs` `load_signer_keys` (3831). */

static void sc_fail(char *err, size_t cap, const char *fmt, ...) {
  if (err == NULL || cap == 0U) return;
  va_list ap;
  va_start(ap, fmt);
  (void)vsnprintf(err, cap, fmt, ap);
  va_end(ap);
}

static femu_slice_t sc_dup(femu_arena_t *arena, femu_slice_t s) {
  uint8_t *p = (uint8_t *)femu_arena_alloc(arena, s.len + 1U);
  if (p == NULL) return femu_slice_from_bytes(NULL, 0U);
  if (s.len > 0U) memcpy(p, s.ptr, s.len);
  p[s.len] = '\0';
  return femu_slice_from_bytes(p, s.len);
}

femu_storage_settings_t *femu_storage_settings_new(void) {
  femu_storage_settings_t *s = (femu_storage_settings_t *)calloc(1U, sizeof(*s));
  if (s == NULL) return NULL;
  if (!femu_arena_init(&s->arena, 4096U)) {
    free(s);
    return NULL;
  }
  return s;
}

void femu_storage_settings_free(femu_storage_settings_t *s) {
  if (s == NULL) return;
  femu_arena_destroy(&s->arena);
  /* Public keys only, but a key file's account name is not formatted anywhere either: wipe before freeing. */
  volatile uint8_t *p = (volatile uint8_t *)s->keys;
  for (size_t i = 0U; i < sizeof(s->keys); i++) p[i] = 0U;
  free(s);
}

static femu_storage_names_t *sc_list(femu_storage_settings_t *s, femu_storage_list_t list) {
  if (list == FEMU_STORAGE_LIST_BUCKETS) return &s->buckets;
  if (list == FEMU_STORAGE_LIST_PUBLIC_BUCKETS) return &s->public_buckets;
  return &s->signed_url_key_paths;
}

static bool sc_names_have(const femu_storage_names_t *names, femu_slice_t name) {
  for (size_t i = 0U; i < names->count; i++) {
    if (femu_slice_eq(names->items[i], name)) return true;
  }
  return false;
}

bool femu_storage_settings_add(femu_storage_settings_t *s, femu_storage_list_t list, femu_slice_t name) {
  femu_storage_names_t *names = sc_list(s, list);
  if (sc_names_have(names, name)) return true;
  femu_slice_t *grown = (femu_slice_t *)femu_arena_alloc_aligned(&s->arena, (names->count + 1U) * sizeof(femu_slice_t),
                                                                 _Alignof(femu_slice_t));
  femu_slice_t copy = sc_dup(&s->arena, name);
  if (grown == NULL || copy.ptr == NULL) return false;
  if (names->count > 0U) memcpy(grown, names->items, names->count * sizeof(femu_slice_t));
  grown[names->count] = copy;
  names->items = grown;
  names->count++;
  return true;
}

bool femu_storage_settings_lists(const femu_storage_settings_t *s, femu_storage_list_t list, femu_slice_t name) {
  if (s == NULL) return false;
  const femu_storage_names_t *names = list == FEMU_STORAGE_LIST_BUCKETS
                                          ? &s->buckets
                                          : (list == FEMU_STORAGE_LIST_PUBLIC_BUCKETS ? &s->public_buckets
                                                                                      : &s->signed_url_key_paths);
  return sc_names_have(names, name);
}

femu_storage_default_buckets_t femu_storage_settings_default_buckets(const femu_storage_settings_t *s) {
  return s == NULL ? FEMU_STORAGE_DEFAULT_BUCKETS_BOTH : s->default_buckets;
}

const femu_storage_bucket_cors_t *femu_storage_settings_cors(const femu_storage_settings_t *s, femu_slice_t bucket) {
  if (s == NULL) return NULL;
  for (size_t i = 0U; i < s->cors_count; i++) {
    if (femu_slice_eq(s->cors[i].bucket, bucket)) return &s->cors[i];
  }
  return NULL;
}

/* --- `storage.cors` --- */

/* An origin is `*` or a non-empty string of printable ASCII without spaces or backslashes. */
static bool sc_valid_origin(femu_slice_t s) {
  if (femu_slice_eq(s, femu_slice_from_cstr("*"))) return true;
  if (s.len == 0U) return false;
  for (size_t i = 0U; i < s.len; i++) {
    if (s.ptr[i] < 0x21U || s.ptr[i] > 0x7EU || s.ptr[i] == '\\') return false;
  }
  return true;
}

/* A method is `*` or an upper-case HTTP method token. */
static bool sc_valid_method(femu_slice_t s) {
  if (femu_slice_eq(s, femu_slice_from_cstr("*"))) return true;
  if (s.len == 0U) return false;
  for (size_t i = 0U; i < s.len; i++) {
    if (!((s.ptr[i] >= 'A' && s.ptr[i] <= 'Z') || s.ptr[i] == '-')) return false;
  }
  return true;
}

/* A header name is `*` or an HTTP token. */
static bool sc_valid_header_name(femu_slice_t s) {
  if (femu_slice_eq(s, femu_slice_from_cstr("*"))) return true;
  if (s.len == 0U) return false;
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t b = s.ptr[i];
    bool alnum = (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9');
    if (!alnum && (b == 0U || strchr("!#$%&'*+-.^_`|~", (int)b) == NULL)) return false;
  }
  return true;
}

static bool sc_string_list(femu_arena_t *arena, const femu_json_val_t *obj, const char *field,
                           bool (*valid)(femu_slice_t), femu_storage_names_t *out, char *err, size_t cap,
                           size_t index) {
  out->items = NULL;
  out->count = 0U;
  const femu_json_val_t *v = femu_json_object_get(obj, femu_slice_from_cstr(field));
  if (v == NULL) return true;
  if (v->kind != FEMU_JSON_ARRAY) {
    sc_fail(err, cap, "[%zu]: %s must be an array of strings", index, field);
    return false;
  }
  if (v->u.array_val.count > FEMU_STORAGE_CORS_MAX_ENTRIES) {
    sc_fail(err, cap, "[%zu]: %s has more than %u entries", index, field, FEMU_STORAGE_CORS_MAX_ENTRIES);
    return false;
  }
  size_t n = v->u.array_val.count;
  femu_slice_t *items = (femu_slice_t *)femu_arena_alloc_aligned(arena, (n == 0U ? 1U : n) * sizeof(femu_slice_t),
                                                                 _Alignof(femu_slice_t));
  if (items == NULL) {
    sc_fail(err, cap, "out of memory");
    return false;
  }
  for (size_t i = 0U; i < n; i++) {
    const femu_json_val_t *e = &v->u.array_val.items[i];
    if (e->kind != FEMU_JSON_STRING || e->u.str_val.len > FEMU_STORAGE_CORS_MAX_ENTRY_BYTES || !valid(e->u.str_val)) {
      sc_fail(err, cap, "[%zu]: %s holds an entry that is not valid", index, field);
      return false;
    }
    items[i] = sc_dup(arena, e->u.str_val);
    if (items[i].ptr == NULL) {
      sc_fail(err, cap, "out of memory");
      return false;
    }
  }
  out->items = items;
  out->count = n;
  return true;
}

/* Rust's `{:?}` of a key: `"`, `\` and control characters escaped. */
static void sc_debug_key(femu_slice_t key, char *out, size_t cap) {
  size_t n = 0U;
  if (cap < 3U) {
    if (cap > 0U) out[0] = '\0';
    return;
  }
  out[n++] = '"';
  for (size_t i = 0U; i < key.len; i++) {
    char esc[12];
    uint8_t ch = key.ptr[i];
    if (ch == '"' || ch == '\\') {
      esc[0] = '\\';
      esc[1] = (char)ch;
      esc[2] = '\0';
    } else if (ch == 0U) {
      strcpy(esc, "\\0");
    } else if (ch == '\t') {
      strcpy(esc, "\\t");
    } else if (ch == '\n') {
      strcpy(esc, "\\n");
    } else if (ch == '\r') {
      strcpy(esc, "\\r");
    } else if (ch < 0x20U || ch == 0x7FU) {
      (void)snprintf(esc, sizeof(esc), "\\u{%x}", (unsigned)ch);
    } else {
      esc[0] = (char)ch;
      esc[1] = '\0';
    }
    size_t k = strlen(esc);
    if (n + k + 2U > cap) break;
    memcpy(out + n, esc, k);
    n += k;
  }
  out[n++] = '"';
  out[n] = '\0';
}

static bool sc_parse_rule(femu_arena_t *arena, const femu_json_val_t *rule, size_t index, femu_storage_cors_rule_t *out,
                          char *err, size_t cap) {
  if (rule->kind != FEMU_JSON_OBJECT) {
    sc_fail(err, cap, "[%zu]: must be an object", index);
    return false;
  }
  static const char *const k_keys[] = {"origin", "method", "responseHeader", "maxAgeSeconds"};
  for (size_t i = 0U; i < rule->u.object_val.count; i++) {
    femu_slice_t key = rule->u.object_val.members[i].key;
    bool known = false;
    for (size_t k = 0U; k < sizeof(k_keys) / sizeof(k_keys[0]); k++) known = known || femu_slice_eq(key, femu_slice_from_cstr(k_keys[k]));
    if (!known) {
      char quoted[160];
      sc_debug_key(key, quoted, sizeof(quoted));
      sc_fail(err, cap, "[%zu]: has an unknown key %s (expected origin, method, responseHeader, maxAgeSeconds)", index,
              quoted);
      return false;
    }
  }
  if (!sc_string_list(arena, rule, "origin", sc_valid_origin, &out->origins, err, cap, index) ||
      !sc_string_list(arena, rule, "method", sc_valid_method, &out->methods, err, cap, index) ||
      !sc_string_list(arena, rule, "responseHeader", sc_valid_header_name, &out->response_headers, err, cap, index)) {
    return false;
  }
  out->max_age_seconds = FEMU_STORAGE_CORS_DEFAULT_MAX_AGE;
  const femu_json_val_t *age = femu_json_object_get(rule, femu_slice_from_cstr("maxAgeSeconds"));
  if (age != NULL) {
    if (age->kind != FEMU_JSON_INT64 || age->u.int64_val < 0 || age->u.int64_val > (int64_t)UINT32_MAX) {
      sc_fail(err, cap, "[%zu]: maxAgeSeconds must be a non-negative whole number", index);
      return false;
    }
    out->max_age_seconds = (uint32_t)age->u.int64_val;
  }
  return true;
}

bool femu_storage_settings_set_cors(femu_storage_settings_t *s,
                                    femu_slice_t bucket,
                                    const femu_json_val_t *rules,
                                    char *err,
                                    size_t err_cap) {
  if (rules->kind != FEMU_JSON_ARRAY) {
    sc_fail(err, err_cap, "must be an array of CORS rules");
    return false;
  }
  size_t n = rules->u.array_val.count;
  if (n > FEMU_STORAGE_CORS_MAX_RULES) {
    sc_fail(err, err_cap, "has more than %u CORS rules", FEMU_STORAGE_CORS_MAX_RULES);
    return false;
  }
  femu_storage_cors_rule_t *parsed = (femu_storage_cors_rule_t *)femu_arena_alloc_aligned(
      &s->arena, (n == 0U ? 1U : n) * sizeof(femu_storage_cors_rule_t), _Alignof(femu_storage_cors_rule_t));
  if (parsed == NULL) {
    sc_fail(err, err_cap, "out of memory");
    return false;
  }
  for (size_t i = 0U; i < n; i++) {
    if (!sc_parse_rule(&s->arena, &rules->u.array_val.items[i], i, &parsed[i], err, err_cap)) return false;
  }
  for (size_t i = 0U; i < s->cors_count; i++) {
    if (femu_slice_eq(s->cors[i].bucket, bucket)) {
      s->cors[i].rules = parsed;
      s->cors[i].rule_count = n;
      return true;
    }
  }
  femu_storage_bucket_cors_t *grown = (femu_storage_bucket_cors_t *)femu_arena_alloc_aligned(
      &s->arena, (s->cors_count + 1U) * sizeof(femu_storage_bucket_cors_t), _Alignof(femu_storage_bucket_cors_t));
  femu_slice_t name = sc_dup(&s->arena, bucket);
  if (grown == NULL || name.ptr == NULL) {
    sc_fail(err, err_cap, "out of memory");
    return false;
  }
  if (s->cors_count > 0U) memcpy(grown, s->cors, s->cors_count * sizeof(femu_storage_bucket_cors_t));
  grown[s->cors_count] = (femu_storage_bucket_cors_t){name, parsed, n};
  s->cors = grown;
  s->cors_count++;
  return true;
}

/* --- CORS decisions --- */

static bool sc_ieq(femu_slice_t a, femu_slice_t b) {
  if (a.len != b.len) return false;
  for (size_t i = 0U; i < a.len; i++) {
    uint8_t x = a.ptr[i], y = b.ptr[i];
    if (x >= 'A' && x <= 'Z') x = (uint8_t)(x + 32U);
    if (y >= 'A' && y <= 'Z') y = (uint8_t)(y + 32U);
    if (x != y) return false;
  }
  return true;
}

static bool sc_has_star(const femu_storage_names_t *n) { return sc_names_have(n, femu_slice_from_cstr("*")); }

static bool sc_rule_origin(const femu_storage_cors_rule_t *r, femu_slice_t origin) {
  return sc_has_star(&r->origins) || sc_names_have(&r->origins, origin);
}

static bool sc_rule_method(const femu_storage_cors_rule_t *r, femu_slice_t method) {
  return sc_has_star(&r->methods) || sc_names_have(&r->methods, method);
}

static bool sc_rule_header(const femu_storage_cors_rule_t *r, femu_slice_t header) {
  for (size_t i = 0U; i < r->response_headers.count; i++) {
    if (femu_slice_eq(r->response_headers.items[i], femu_slice_from_cstr("*")) ||
        sc_ieq(r->response_headers.items[i], header)) {
      return true;
    }
  }
  return false;
}

static void sc_out(femu_storage_cors_headers_t *out, const char *name, femu_slice_t value) {
  if (out->count >= FEMU_STORAGE_CORS_MAX_HEADERS) return;
  out->name[out->count] = femu_slice_from_cstr(name);
  out->value[out->count] = value;
  out->count++;
}

/* `names` joined with `,`, keeping only those `keep` admits (all when `keep` is NULL). */
static femu_slice_t sc_join(femu_arena_t *arena, const femu_storage_names_t *names,
                            const femu_slice_t *wanted, size_t wanted_count, bool filter) {
  size_t total = 1U;
  for (size_t i = 0U; i < names->count; i++) total += names->items[i].len + 1U;
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, total);
  if (buf == NULL) return femu_slice_from_bytes(NULL, 0U);
  size_t n = 0U;
  for (size_t i = 0U; i < names->count; i++) {
    bool keep = !filter;
    for (size_t w = 0U; filter && w < wanted_count && !keep; w++) keep = sc_ieq(names->items[i], wanted[w]);
    if (!keep) continue;
    if (n > 0U) buf[n++] = ',';
    memcpy(buf + n, names->items[i].ptr, names->items[i].len);
    n += names->items[i].len;
  }
  return femu_slice_from_bytes(buf, n);
}

static bool sc_is_space(uint8_t b)
  _ensures(return == (b == 32 || (b >= 9 && b <= 13)))
{ return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == 0x0BU || b == 0x0CU; }

static femu_slice_t sc_trim(femu_slice_t s) {
  while (s.len > 0U && sc_is_space(s.ptr[0])) s = femu_slice_from_bytes(s.ptr + 1U, s.len - 1U);
  while (s.len > 0U && sc_is_space(s.ptr[s.len - 1U])) s.len--;
  return s;
}

bool femu_storage_cors_actual(const femu_storage_bucket_cors_t *cors,
                              femu_slice_t origin,
                              femu_slice_t method,
                              femu_arena_t *arena,
                              femu_storage_cors_headers_t *out) {
  out->count = 0U;
  for (size_t i = 0U; cors != NULL && i < cors->rule_count; i++) {
    const femu_storage_cors_rule_t *r = &cors->rules[i];
    if (!sc_rule_origin(r, origin) || !sc_rule_method(r, method)) continue;
    bool star = sc_has_star(&r->origins);
    sc_out(out, "access-control-allow-origin", star ? femu_slice_from_cstr("*") : origin);
    if (!star) sc_out(out, "vary", femu_slice_from_cstr("Origin"));
    if (r->response_headers.count > 0U) {
      femu_slice_t joined = sc_join(arena, &r->response_headers, NULL, 0U, false);
      if (joined.ptr == NULL) return false;
      sc_out(out, "access-control-expose-headers", joined);
    }
    return true;
  }
  return false;
}

#define SC_MAX_WANTED 64U

bool femu_storage_cors_preflight(const femu_storage_bucket_cors_t *cors,
                                 femu_slice_t origin,
                                 femu_slice_t request_method,
                                 bool has_request_headers,
                                 femu_slice_t request_headers,
                                 femu_arena_t *arena,
                                 femu_storage_cors_headers_t *out) {
  out->count = 0U;
  femu_slice_t wanted[SC_MAX_WANTED];
  size_t wanted_count = 0U;
  bool overflow = false;
  if (has_request_headers) {
    size_t st = 0U;
    for (size_t i = 0U; i <= request_headers.len; i++) {
      if (i < request_headers.len && request_headers.ptr[i] != ',') continue;
      femu_slice_t part = sc_trim(femu_slice_from_bytes(request_headers.ptr + st, i - st));
      st = i + 1U;
      if (part.len == 0U) continue;
      if (wanted_count == SC_MAX_WANTED) {
        overflow = true; /* More names than any rule could list: no rule admits them all (fail closed) */
        break;
      }
      wanted[wanted_count++] = part;
    }
  }
  if (overflow) return false;
  for (size_t i = 0U; cors != NULL && i < cors->rule_count; i++) {
    const femu_storage_cors_rule_t *r = &cors->rules[i];
    if (!sc_rule_origin(r, origin) || !sc_rule_method(r, request_method)) continue;
    bool all = true;
    for (size_t w = 0U; w < wanted_count && all; w++) all = sc_rule_header(r, wanted[w]);
    if (!all) continue;
    bool star = sc_has_star(&r->origins);
    femu_slice_t methods = sc_join(arena, &r->methods, NULL, 0U, false);
    femu_slice_t allowed = femu_slice_from_cstr("");
    if (wanted_count > 0U) {
      allowed = sc_has_star(&r->response_headers) ? request_headers
                                                  : sc_join(arena, &r->response_headers, wanted, wanted_count, true);
    }
    if (methods.ptr == NULL || allowed.ptr == NULL) return false;
    char age[16];
    (void)snprintf(age, sizeof(age), "%u", (unsigned)r->max_age_seconds);
    femu_slice_t age_s = sc_dup(arena, femu_slice_from_cstr(age));
    if (age_s.ptr == NULL) return false;
    sc_out(out, "access-control-allow-origin", star ? femu_slice_from_cstr("*") : origin);
    sc_out(out, "access-control-allow-methods", methods);
    sc_out(out, "access-control-allow-headers", allowed);
    sc_out(out, "access-control-max-age", age_s);
    if (!star) sc_out(out, "vary", femu_slice_from_cstr("Origin"));
    return true;
  }
  return false;
}

/* --- Signing keys --- */

typedef struct {
  const uint8_t *p;
  size_t len;
} sc_der_t;

/* Reads one DER element of `tag` from the front of `in` into `body`. */
static bool sc_der_take(sc_der_t *in, uint8_t tag, sc_der_t *body) {
  if (in->len < 2U || in->p[0] != tag) return false;
  size_t at = 2U, len = in->p[1];
  if (len >= 0x80U) {
    size_t bytes = len & 0x7FU;
    if (bytes == 0U || bytes > 3U || in->len < 2U + bytes) return false;
    len = 0U;
    for (size_t i = 0U; i < bytes; i++) len = (len << 8U) | in->p[2U + i];
    at = 2U + bytes;
  }
  if (len > in->len - at) return false;
  body->p = in->p + at;
  body->len = len;
  in->p += at + len;
  in->len -= at + len;
  return true;
}

/* The magnitude of a DER INTEGER, without its sign octet. */
static bool sc_der_uint(sc_der_t *in, sc_der_t *out) {
  if (!sc_der_take(in, 0x02U, out) || out->len == 0U || (out->p[0] & 0x80U) != 0U) return false;
  while (out->len > 1U && out->p[0] == 0U) {
    out->p++;
    out->len--;
  }
  return true;
}

typedef enum { SC_KEY_OK = 0, SC_KEY_UNUSABLE, SC_KEY_SHORT, SC_KEY_UNSUPPORTED } sc_key_result_t;

/* `n` and `e` as a key this build verifies: 2048 bits and exponent 65537. */
static sc_key_result_t sc_key_from(sc_der_t n, sc_der_t e, femu_storage_signer_key_t *out) {
  if (n.len == 1U && n.p[0] == 0U) return SC_KEY_UNUSABLE;
  size_t bits = n.len * 8U;
  for (uint8_t top = n.p[0]; (top & 0x80U) == 0U; top = (uint8_t)(top << 1U)) bits--;
  if (bits < 2048U) return SC_KEY_SHORT;
  if (bits != 2048U || (n.p[n.len - 1U] & 1U) == 0U) return SC_KEY_UNSUPPORTED;
  if (!(e.len == 3U && e.p[0] == 0x01U && e.p[1] == 0x00U && e.p[2] == 0x01U)) return SC_KEY_UNSUPPORTED;
  memcpy(out->n_be, n.p, 256U);
  return SC_KEY_OK;
}

/* `RSAPublicKey ::= SEQUENCE { n, e }`. */
static sc_key_result_t sc_rsa_public(sc_der_t der, femu_storage_signer_key_t *out) {
  sc_der_t seq, n, e;
  if (!sc_der_take(&der, 0x30U, &seq) || der.len != 0U || !sc_der_uint(&seq, &n) || !sc_der_uint(&seq, &e) ||
      seq.len != 0U) {
    return SC_KEY_UNUSABLE;
  }
  return sc_key_from(n, e, out);
}

/* `RSAPrivateKey ::= SEQUENCE { version, n, e, d, ... }`: only `n` and `e` are read. */
static sc_key_result_t sc_rsa_private(sc_der_t der, femu_storage_signer_key_t *out) {
  sc_der_t seq, version, n, e;
  if (!sc_der_take(&der, 0x30U, &seq) || der.len != 0U || !sc_der_uint(&seq, &version) || !sc_der_uint(&seq, &n) ||
      !sc_der_uint(&seq, &e)) {
    return SC_KEY_UNUSABLE;
  }
  return sc_key_from(n, e, out);
}

static const uint8_t k_rsa_oid[] = {0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x01U};

/* `AlgorithmIdentifier` naming rsaEncryption. */
static bool sc_rsa_algorithm(sc_der_t *seq) {
  sc_der_t alg, oid;
  if (!sc_der_take(seq, 0x30U, &alg) || !sc_der_take(&alg, 0x06U, &oid)) return false;
  return oid.len == sizeof(k_rsa_oid) && memcmp(oid.p, k_rsa_oid, sizeof(k_rsa_oid)) == 0;
}

/* `SubjectPublicKeyInfo ::= SEQUENCE { algorithm, BIT STRING RSAPublicKey }`. */
static sc_key_result_t sc_spki(sc_der_t der, femu_storage_signer_key_t *out) {
  sc_der_t seq, bits;
  if (!sc_der_take(&der, 0x30U, &seq) || der.len != 0U || !sc_rsa_algorithm(&seq) ||
      !sc_der_take(&seq, 0x03U, &bits) || seq.len != 0U || bits.len < 1U || bits.p[0] != 0U) {
    return SC_KEY_UNUSABLE;
  }
  return sc_rsa_public((sc_der_t){bits.p + 1U, bits.len - 1U}, out);
}

/* `PrivateKeyInfo ::= SEQUENCE { version, algorithm, OCTET STRING RSAPrivateKey, ... }`. */
static sc_key_result_t sc_pkcs8(sc_der_t der, femu_storage_signer_key_t *out) {
  sc_der_t seq, version, octets;
  if (!sc_der_take(&der, 0x30U, &seq) || der.len != 0U || !sc_der_uint(&seq, &version) || !sc_rsa_algorithm(&seq) ||
      !sc_der_take(&seq, 0x04U, &octets)) {
    return SC_KEY_UNUSABLE;
  }
  return sc_rsa_private(octets, out);
}

static bool sc_starts(femu_slice_t s, size_t at, const char *lit) {
  size_t n = strlen(lit);
  return at + n <= s.len && memcmp(s.ptr + at, lit, n) == 0;
}

/* One PEM block filling the whole (trimmed) text, decoded by its label. */
static sc_key_result_t sc_pem(femu_slice_t text, femu_arena_t *arena, femu_storage_signer_key_t *out) {
  static const struct {
    const char *label;
    sc_key_result_t (*read)(sc_der_t, femu_storage_signer_key_t *);
  } k_forms[] = {{"PUBLIC KEY", sc_spki}, {"RSA PUBLIC KEY", sc_rsa_public}, {"PRIVATE KEY", sc_pkcs8},
                 {"RSA PRIVATE KEY", sc_rsa_private}};
  text = sc_trim(text);
  for (size_t f = 0U; f < sizeof(k_forms) / sizeof(k_forms[0]); f++) {
    char begin[48], end[48];
    (void)snprintf(begin, sizeof(begin), "-----BEGIN %s-----", k_forms[f].label);
    (void)snprintf(end, sizeof(end), "-----END %s-----", k_forms[f].label);
    size_t bl = strlen(begin), el = strlen(end);
    if (!sc_starts(text, 0U, begin) || text.len < bl + el || !sc_starts(text, text.len - el, end)) continue;
    uint8_t *b64 = (uint8_t *)femu_arena_alloc(arena, text.len);
    if (b64 == NULL) return SC_KEY_UNUSABLE;
    size_t n = 0U;
    for (size_t i = bl; i < text.len - el; i++) {
      uint8_t ch = text.ptr[i];
      if (sc_is_space(ch)) continue;
      b64[n++] = ch;
    }
    femu_slice_t der;
    if (femu_base64_std_decode(femu_slice_from_bytes(b64, n), arena, &der) != FEMU_CRYPTO_OK) return SC_KEY_UNUSABLE;
    return k_forms[f].read((sc_der_t){der.ptr, der.len}, out);
  }
  return SC_KEY_UNUSABLE;
}

/* The reference's lenient base64url (`storage_signature.rs` `base64url_decode`): trailing `=` dropped, leftover bits
 * ignored. */
static bool sc_b64url(femu_slice_t text, femu_arena_t *arena, sc_der_t *out) {
  while (text.len > 0U && text.ptr[text.len - 1U] == '=') text.len--;
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, text.len + 1U);
  if (buf == NULL) return false;
  uint32_t acc = 0U, bits = 0U;
  size_t n = 0U;
  for (size_t i = 0U; i < text.len; i++) {
    uint8_t b = text.ptr[i], v;
    if (b >= 'A' && b <= 'Z') {
      v = (uint8_t)(b - 'A');
    } else if (b >= 'a' && b <= 'z') {
      v = (uint8_t)(b - 'a' + 26U);
    } else if (b >= '0' && b <= '9') {
      v = (uint8_t)(b - '0' + 52U);
    } else if (b == '-') {
      v = 62U;
    } else if (b == '_') {
      v = 63U;
    } else {
      return false;
    }
    acc = ((acc << 6U) | v) & 0xFFFFFFU;
    bits += 6U;
    if (bits >= 8U) {
      bits -= 8U;
      buf[n++] = (uint8_t)((acc >> bits) & 0xFFU);
    }
  }
  out->p = buf;
  out->len = n;
  return true;
}

static const char k_not_a_key[] =
    "a signing key file is not an RSA public or private key in PEM form, a service-account JSON or an RSA JWK";
static const char k_bad_json[] = "a signing key JSON is neither a service account nor an RSA JWK";

static bool sc_key_error(sc_key_result_t r, bool json, char *err, size_t cap) {
  if (r == SC_KEY_OK) return true;
  if (r == SC_KEY_SHORT) {
    sc_fail(err, cap, "a signing key is shorter than 2048 bits");
  } else if (r == SC_KEY_UNSUPPORTED) {
    sc_fail(err, cap, "a signing key is not a 2048-bit RSA key with exponent 65537, the only kind femu_cli verifies");
  } else {
    sc_fail(err, cap, "%s", json ? k_bad_json : k_not_a_key);
  }
  return false;
}

/* The magnitude of a big-endian octet string as a DER-less integer (leading zero octets dropped). */
static sc_der_t sc_strip(sc_der_t v) {
  while (v.len > 1U && v.p[0] == 0U) {
    v.p++;
    v.len--;
  }
  return v;
}

static bool sc_json_key(femu_slice_t text, femu_arena_t *arena, femu_storage_signer_key_t *key, char *err, size_t cap) {
  femu_json_val_t root;
  if (femu_json_parse(text, arena, &root) != FEMU_JSON_OK || root.kind != FEMU_JSON_OBJECT) {
    sc_fail(err, cap, "%s", k_bad_json);
    return false;
  }
  const femu_json_val_t *pem = femu_json_object_get(&root, femu_slice_from_cstr("private_key"));
  if (pem != NULL && pem->kind == FEMU_JSON_STRING) {
    sc_key_result_t r = sc_pem(pem->u.str_val, arena, key);
    if (r == SC_KEY_UNUSABLE) {
      sc_fail(err, cap, "%s", k_not_a_key);
      return false;
    }
    if (!sc_key_error(r, false, err, cap)) return false;
    const femu_json_val_t *email = femu_json_object_get(&root, femu_slice_from_cstr("client_email"));
    if (email != NULL && email->kind == FEMU_JSON_STRING) {
      femu_slice_t e = email->u.str_val;
      bool usable = e.len > 0U && e.len <= FEMU_STORAGE_SIGNER_MAX_EMAIL;
      for (size_t i = 0U; usable && i < e.len; i++) usable = e.ptr[i] != '/' && e.ptr[i] != '\r' && e.ptr[i] != '\n';
      if (usable) {
        key->has_email = true;
        key->email_len = e.len;
        memcpy(key->email, e.ptr, e.len);
        key->email[e.len] = '\0';
      }
    }
    return true;
  }
  const femu_json_val_t *kty = femu_json_object_get(&root, femu_slice_from_cstr("kty"));
  if (kty != NULL && kty->kind == FEMU_JSON_STRING && femu_slice_eq(kty->u.str_val, femu_slice_from_cstr("RSA"))) {
    const femu_json_val_t *n = femu_json_object_get(&root, femu_slice_from_cstr("n"));
    const femu_json_val_t *e = femu_json_object_get(&root, femu_slice_from_cstr("e"));
    sc_der_t nb, eb;
    if (n == NULL || e == NULL || n->kind != FEMU_JSON_STRING || e->kind != FEMU_JSON_STRING ||
        !sc_b64url(n->u.str_val, arena, &nb) || !sc_b64url(e->u.str_val, arena, &eb) || nb.len == 0U || eb.len == 0U) {
      sc_fail(err, cap, "%s", k_bad_json);
      return false;
    }
    return sc_key_error(sc_key_from(sc_strip(nb), sc_strip(eb), key), true, err, cap);
  }
  sc_fail(err, cap, "%s", k_bad_json);
  return false;
}

bool femu_storage_settings_add_key(femu_storage_settings_t *s, femu_slice_t contents, char *err, size_t err_cap) {
  if (s->key_count >= FEMU_STORAGE_SIGNER_MAX_KEYS) {
    sc_fail(err, err_cap, "more than %u signing keys", FEMU_STORAGE_SIGNER_MAX_KEYS);
    return false;
  }
  if (contents.len > FEMU_STORAGE_SIGNER_MAX_FILE_BYTES) {
    sc_fail(err, err_cap, "a signing key file is too large");
    return false;
  }
  if (contents.len > 0U && !femu_utf8_validate(contents.ptr, contents.len)) {
    sc_fail(err, err_cap, "a signing key file is not UTF-8 text");
    return false;
  }
  femu_arena_t scratch;
  if (!femu_arena_init(&scratch, 2U * contents.len + 1024U)) {
    sc_fail(err, err_cap, "out of memory");
    return false;
  }
  femu_storage_signer_key_t key;
  memset(&key, 0, sizeof(key));
  femu_slice_t trimmed = sc_trim(contents);
  bool ok;
  if (trimmed.len > 0U && trimmed.ptr[0] == '{') {
    ok = sc_json_key(trimmed, &scratch, &key, err, err_cap);
  } else {
    sc_key_result_t r = sc_pem(contents, &scratch, &key);
    ok = sc_key_error(r, false, err, err_cap);
  }
  femu_arena_destroy(&scratch);
  if (ok) s->keys[s->key_count++] = key;
  volatile uint8_t *p = (volatile uint8_t *)&key;
  for (size_t i = 0U; i < sizeof(key); i++) p[i] = 0U;
  return ok;
}

/* `std::io::ErrorKind`'s display text for the errors opening a key file can give. */
static const char *sc_errno_kind(int e) {
  switch (e) {
    case ENOENT:
      return "entity not found";
    case EACCES:
    case EPERM:
      return "permission denied";
    case EISDIR:
      return "is a directory";
    default:
      return "other error";
  }
}

bool femu_storage_settings_load_keys(femu_storage_settings_t *s, char *err, size_t err_cap) {
  for (size_t i = 0U; i < s->signed_url_key_paths.count; i++) {
    const char *path = (const char *)s->signed_url_key_paths.items[i].ptr;
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
      sc_fail(err, err_cap, "storage.signedUrlKeys[%zu] %s: %s", i, path, sc_errno_kind(errno));
      return false;
    }
    /* At most one byte past the limit is read, so an oversized file is refused without reading it whole. */
    uint8_t *buf = (uint8_t *)malloc(FEMU_STORAGE_SIGNER_MAX_FILE_BYTES + 1U);
    if (buf == NULL) {
      (void)fclose(fp);
      sc_fail(err, err_cap, "out of memory");
      return false;
    }
    size_t n = fread(buf, 1U, FEMU_STORAGE_SIGNER_MAX_FILE_BYTES + 1U, fp);
    int read_error = ferror(fp);
    (void)fclose(fp);
    char why[192];
    why[0] = '\0';
    bool ok = read_error == 0 && femu_storage_settings_add_key(s, femu_slice_from_bytes(buf, n), why, sizeof(why));
    if (read_error != 0) (void)snprintf(why, sizeof(why), "%s", sc_errno_kind(EISDIR));
    volatile uint8_t *p = (volatile uint8_t *)buf;
    for (size_t k = 0U; k < n; k++) p[k] = 0U;
    free(buf);
    if (!ok) {
      sc_fail(err, err_cap, "storage.signedUrlKeys[%zu] %s: %s", i, path, why);
      return false;
    }
  }
  return true;
}

/* --- Bucket names --- */

const char *femu_storage_bucket_name_violation(femu_slice_t name) {
  static const char k_goog[] = "a bucket name does not start with 'goog' or contain 'google'";
  if (name.len < 3U) return "a bucket name has at least 3 characters";
  if (name.len > 222U) return "a bucket name has at most 222 characters";
  for (size_t i = 0U; i < name.len; i++) {
    uint8_t b = name.ptr[i];
    if (!((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' || b == '_' || b == '.')) {
      return "a bucket name uses lowercase letters, digits, '-', '_' and '.' only";
    }
  }
  uint8_t first = name.ptr[0], last = name.ptr[name.len - 1U];
  if (!((first >= 'a' && first <= 'z') || (first >= '0' && first <= '9')) ||
      !((last >= 'a' && last <= 'z') || (last >= '0' && last <= '9'))) {
    return "a bucket name starts and ends with a letter or a digit";
  }
  size_t start = 0U, parts = 0U;
  bool all_u8 = true;
  for (size_t i = 0U; i <= name.len; i++) {
    if (i < name.len && name.ptr[i] != '.') continue;
    size_t len = i - start;
    if (len == 0U || len > 63U) return "each dot-separated component of a bucket name has 1 to 63 characters";
    /* Rust's `u8::from_str`: decimal digits (the alphabet has no sign) with a value up to 255. */
    unsigned value = 0U;
    for (size_t k = start; k < i && all_u8; k++) {
      uint8_t d = name.ptr[k];
      if (d < '0' || d > '9') {
        all_u8 = false;
      } else {
        value = value * 10U + (unsigned)(d - '0');
        if (value > 255U) all_u8 = false;
      }
    }
    parts++;
    start = i + 1U;
  }
  if (name.len >= 4U && memcmp(name.ptr, "goog", 4U) == 0) return k_goog;
  for (size_t i = 0U; i + 6U <= name.len; i++) {
    if (memcmp(name.ptr + i, "google", 6U) == 0) return k_goog;
  }
  if (parts == 4U && all_u8) return "a bucket name is not shaped like an IP address";
  return NULL;
}

/* --- Which CORS policy a request falls under --- */

typedef enum {
  SR_NONE = 0, /* `NotImplemented`, or a segment that does not decode (`route` answers `Err`) */
  SR_SET_RULES,
  SR_FB_ROOT,
  SR_FB_BUCKET,
  SR_FB_OBJECT,
  SR_GCS_LIST_BUCKETS,
  SR_GCS_LIST,
  SR_GCS_BUCKET,
  SR_GCS_BUCKET_SHORT,
  SR_GCS_OBJECT,
  SR_GCS_ACL,
  SR_GCS_ACL_ENTRY,
  SR_GCS_COPY,
  SR_GCS_UPLOAD,
  SR_FORM_UPLOAD,
  SR_XML_STYLE
} sr_kind_t;

#ifndef C2PULSE
_Static_assert(SR_GCS_LIST_BUCKETS == 5 && SR_GCS_LIST == 6 && SR_GCS_BUCKET == 7 && SR_GCS_BUCKET_SHORT == 8 &&
                   SR_GCS_OBJECT == 9 && SR_GCS_ACL == 10 && SR_GCS_ACL_ENTRY == 11 && SR_GCS_COPY == 12 && SR_GCS_UPLOAD == 13,
               "the JSON API kinds are 5 to 13");
#endif

#define SR_MAX_SEGMENTS 12U

typedef struct {
  femu_slice_t seg[SR_MAX_SEGMENTS];
  size_t count; /* The number of segments, though only the first SR_MAX_SEGMENTS are kept */
} sr_segments_t;

static int sr_hex(uint8_t c)
  _ensures(return == (c >= 48 && c <= 57 ? (_specint)c - 48 : c >= 97 && c <= 102 ? (_specint)c - 87 :
                      c >= 65 && c <= 70 ? (_specint)c - 55 : -1))
{
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

/* `decode_segment`: well-formed percent escapes, `+` kept, the bytes UTF-8. `out` (may be NULL) receives the bytes
 * in `arena`. */
static bool sr_decode(femu_slice_t s, femu_arena_t *arena, femu_slice_t *out, bool *oom) {
  for (size_t i = 0U; i < s.len; i++) {
    if (s.ptr[i] != '%') continue;
    if (i + 2U >= s.len || sr_hex(s.ptr[i + 1U]) < 0 || sr_hex(s.ptr[i + 2U]) < 0) return false;
    i += 2U;
  }
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, s.len + 1U);
  if (buf == NULL) {
    *oom = true;
    return false;
  }
  size_t n = 0U;
  for (size_t i = 0U; i < s.len; i++) {
    if (s.ptr[i] == '%') {
      buf[n++] = (uint8_t)(sr_hex(s.ptr[i + 1U]) * 16 + sr_hex(s.ptr[i + 2U]));
      i += 2U;
    } else {
      buf[n++] = s.ptr[i];
    }
  }
  buf[n] = '\0';
  if (n > 0U && !femu_utf8_validate(buf, n)) return false;
  if (out != NULL) *out = femu_slice_from_bytes(buf, n);
  return true;
}

/* `path.trim_start_matches('/').split('/')`, the trailing empty segments popped when `pop`. Only the first
 * SR_MAX_SEGMENTS are kept; no named route has more than eleven, and the fallthrough reads the rest from the path. */
static void sr_split(femu_slice_t path, bool pop, sr_segments_t *out) {
  size_t p = 0U;
  while (p < path.len && path.ptr[p] == '/') p++;
  out->count = 0U;
  size_t st = p;
  for (size_t i = p; i <= path.len; i++) {
    if (i < path.len && path.ptr[i] != '/') continue;
    if (out->count < SR_MAX_SEGMENTS) out->seg[out->count] = femu_slice_from_bytes(path.ptr + st, i - st);
    out->count++;
    st = i + 1U;
  }
  if (!pop) return;
  /* The rest after the leading slashes is empty (one empty segment) or starts with a non-slash, so the trailing empty
   * segments are exactly its trailing slashes. */
  if (p == path.len) {
    out->count = 0U;
    return;
  }
  for (size_t i = path.len; i > p && path.ptr[i - 1U] == '/'; i--) out->count--;
}

static bool sr_eq(femu_slice_t s, const char *lit) { return femu_slice_eq(s, femu_slice_from_cstr(lit)); }

static bool sr_seg(const sr_segments_t *s, size_t i, const char *lit) {
  return i < s->count && i < SR_MAX_SEGMENTS && sr_eq(s->seg[i], lit);
}

static bool sr_method(femu_slice_t m, const char *a, const char *b, const char *c, const char *d, const char *e) {
  const char *const list[5] = {a, b, c, d, e};
  for (size_t i = 0U; i < 5U; i++) {
    if (list[i] != NULL && sr_eq(m, list[i])) return true;
  }
  return false;
}

/* `fallthrough`: a GET, PUT or DELETE of `/{bucket}/{rest...}` is the XML-style object route, a POST of `/{bucket}`
 * the form upload; every segment must decode. */
static sr_kind_t sr_fallthrough(femu_slice_t method, femu_slice_t path, bool pop, femu_arena_t *arena,
                                femu_slice_t *bucket, bool *oom) {
  sr_segments_t s;
  sr_split(path, pop, &s);
  bool xml = sr_method(method, "GET", "PUT", "DELETE", NULL, NULL) && s.count >= 2U;
  bool form = sr_eq(method, "POST") && s.count == 1U;
  if (!xml && !form) return SR_NONE;
  if (!sr_decode(s.seg[0], arena, bucket, oom)) return SR_NONE;
  /* Every later segment must decode too; they are read from the path itself, past the kept ones. */
  size_t p = 0U;
  while (p < path.len && path.ptr[p] == '/') p++;
  while (p < path.len && path.ptr[p] != '/') p++;
  size_t index = 1U, st = p + 1U;
  for (size_t i = st; xml && i <= path.len && index < s.count; i++) {
    if (i < path.len && path.ptr[i] != '/') continue;
    if (!sr_decode(femu_slice_from_bytes(path.ptr + st, i - st), arena, NULL, oom)) return SR_NONE;
    index++;
    st = i + 1U;
  }
  return xml ? SR_XML_STYLE : SR_FORM_UPLOAD;
}

/* `fallback_route`. */
static sr_kind_t sr_fallback(femu_slice_t method, femu_slice_t path, femu_arena_t *arena, femu_slice_t *bucket,
                             bool *oom) {
  if (sr_eq(method, "PUT") || sr_eq(method, "DELETE")) {
    sr_segments_t o;
    sr_split(path, false, &o);
    bool reserved = sr_seg(&o, 0U, "internal") || sr_seg(&o, 0U, "v0") ||
                    (sr_seg(&o, 0U, "storage") && sr_seg(&o, 1U, "v1")) ||
                    (sr_seg(&o, 0U, "upload") && sr_seg(&o, 1U, "storage") && sr_seg(&o, 2U, "v1")) ||
                    (sr_eq(method, "DELETE") && sr_seg(&o, 0U, "download") && sr_seg(&o, 1U, "storage") &&
                     sr_seg(&o, 2U, "v1"));
    if (reserved) return SR_NONE;
    return sr_fallthrough(method, path, false, arena, bucket, oom);
  }
  return sr_fallthrough(method, path, true, arena, bucket, oom);
}

/* `route`: the route kind and the bucket it names (decoded). */
static sr_kind_t sr_route(femu_slice_t method, femu_slice_t path, femu_arena_t *arena, femu_slice_t *bucket, bool *oom) {
  *bucket = femu_slice_from_bytes(NULL, 0U);
  if (sr_eq(method, "PUT") && sr_eq(path, "/internal/setRules")) return SR_SET_RULES;
  sr_segments_t s;
  sr_split(path, true, &s);
  size_t n = s.count;
  bool get = sr_eq(method, "GET"), post = sr_eq(method, "POST");
  if (sr_seg(&s, 0U, "v0")) {
    if (get && n == 1U) return SR_FB_ROOT;
    if (n == 4U && sr_seg(&s, 1U, "b") && sr_seg(&s, 3U, "o") && sr_method(method, "GET", "POST", "PUT", NULL, NULL)) {
      return sr_decode(s.seg[2], arena, bucket, oom) ? SR_FB_BUCKET : SR_NONE;
    }
    if (n == 5U && sr_seg(&s, 1U, "b") && sr_seg(&s, 3U, "o") &&
        sr_method(method, "GET", "POST", "PUT", "PATCH", "DELETE")) {
      return sr_decode(s.seg[2], arena, bucket, oom) && sr_decode(s.seg[4], arena, NULL, oom) ? SR_FB_OBJECT : SR_NONE;
    }
    return sr_fallback(method, path, arena, bucket, oom);
  }
  if (get && n == 1U && sr_seg(&s, 0U, "b")) return SR_GCS_LIST_BUCKETS;
  /* `b` indexes the bucket segment of the `/b/...` and `/storage/v1/b/...` spellings. */
  size_t b = SIZE_MAX;
  if (sr_seg(&s, 0U, "b")) b = 1U;
  if (sr_seg(&s, 0U, "storage") && sr_seg(&s, 1U, "v1") && sr_seg(&s, 2U, "b")) b = 3U;
  sr_kind_t kind = SR_NONE;
  size_t name_at = SIZE_MAX, extra_at = SIZE_MAX;
  if (b != SIZE_MAX && n > b) {
    size_t rest = n - b; /* Segments from the bucket on */
    if (get && rest == 2U && sr_seg(&s, b + 1U, "o")) {
      kind = SR_GCS_LIST;
    } else if (sr_method(method, "GET", "PATCH", NULL, NULL, NULL) && rest == 1U) {
      kind = b == 3U ? SR_GCS_BUCKET : SR_GCS_BUCKET_SHORT;
    } else if (sr_method(method, "GET", "PATCH", "PUT", "DELETE", NULL) && rest == 3U && sr_seg(&s, b + 1U, "o")) {
      kind = SR_GCS_OBJECT;
      name_at = b + 2U;
    } else if (post && rest == 4U && sr_seg(&s, b + 1U, "o") && sr_seg(&s, b + 3U, "acl")) {
      kind = SR_GCS_ACL;
      name_at = b + 2U;
    } else if (sr_eq(method, "DELETE") && rest == 5U && sr_seg(&s, b + 1U, "o") && sr_seg(&s, b + 3U, "acl")) {
      kind = SR_GCS_ACL_ENTRY;
      name_at = b + 2U;
      extra_at = b + 4U;
    } else if (post && rest == 8U && sr_seg(&s, b + 1U, "o") &&
               (sr_seg(&s, b + 3U, "copyTo") || sr_seg(&s, b + 3U, "rewriteTo")) && sr_seg(&s, b + 4U, "b") &&
               sr_seg(&s, b + 6U, "o")) {
      kind = SR_GCS_COPY;
      name_at = b + 2U;
    }
  }
  if (kind == SR_NONE && get && n == 7U && sr_seg(&s, 0U, "download") && sr_seg(&s, 1U, "storage") &&
      sr_seg(&s, 2U, "v1") && sr_seg(&s, 3U, "b") && sr_seg(&s, 5U, "o")) {
    kind = SR_GCS_OBJECT;
    b = 4U;
    name_at = 6U;
  }
  if (kind == SR_NONE && sr_method(method, "POST", "PUT", "DELETE", NULL, NULL) && n == 6U &&
      sr_seg(&s, 0U, "upload") && sr_seg(&s, 1U, "storage") && sr_seg(&s, 2U, "v1") && sr_seg(&s, 3U, "b") &&
      sr_seg(&s, 5U, "o")) {
    kind = SR_GCS_UPLOAD;
    b = 4U;
  }
  if (kind == SR_NONE) return sr_fallback(method, path, arena, bucket, oom);
  if (!sr_decode(s.seg[b], arena, bucket, oom)) return SR_NONE;
  if (name_at != SIZE_MAX && !sr_decode(s.seg[name_at], arena, NULL, oom)) return SR_NONE;
  if (extra_at != SIZE_MAX && !sr_decode(s.seg[extra_at], arena, NULL, oom)) return SR_NONE;
  if (kind == SR_GCS_COPY &&
      (!sr_decode(s.seg[b + 5U], arena, NULL, oom) || !sr_decode(s.seg[b + 7U], arena, NULL, oom))) {
    return SR_NONE;
  }
  return kind;
}

static bool sr_is_json_api(sr_kind_t k)
  _ensures(return == (k >= 5 && k <= 13))
{
  return k == SR_GCS_LIST_BUCKETS || k == SR_GCS_LIST || k == SR_GCS_BUCKET || k == SR_GCS_BUCKET_SHORT ||
         k == SR_GCS_OBJECT || k == SR_GCS_COPY || k == SR_GCS_ACL || k == SR_GCS_ACL_ENTRY || k == SR_GCS_UPLOAD;
}

static bool sr_has_prefix_segment(femu_slice_t path, const char *prefix) {
  size_t n = strlen(prefix);
  return path.len >= n && memcmp(path.ptr, prefix, n) == 0 && (path.len == n || path.ptr[n] == '/');
}

bool femu_storage_cors_route(femu_slice_t method, femu_slice_t path, femu_arena_t *arena, femu_storage_cors_route_t *out) {
  memset(out, 0, sizeof(*out));
  bool oom = false;
  bool options = sr_eq(method, "OPTIONS");
  static const char *const k_preflight[] = {"POST", "GET", "PUT", "DELETE"};
  static const char *const k_canonical[] = {"GET", "POST", "PUT", "PATCH", "DELETE"};
  /* `is_json_api_endpoint`. */
  size_t at = 0U, end = path.len;
  while (at < end && path.ptr[at] == '/') at++;
  while (end > at && path.ptr[end - 1U] == '/') end--;
  if (sr_eq(femu_slice_from_bytes(path.ptr + at, end - at), "storage/v1/b")) out->json_api_endpoint = true;
  bool canonical = sr_has_prefix_segment(path, "/storage/v1") || sr_has_prefix_segment(path, "/upload/storage/v1") ||
                   sr_has_prefix_segment(path, "/download/storage/v1");
  const char *const *methods = canonical ? k_canonical : (options ? k_preflight : NULL);
  size_t method_count = canonical ? 5U : (options ? 4U : 1U);
  femu_slice_t unused;
  for (size_t i = 0U; i < method_count && !out->json_api_endpoint; i++) {
    femu_slice_t m = methods != NULL ? femu_slice_from_cstr(methods[i]) : method;
    if (sr_is_json_api(sr_route(m, path, arena, &unused, &oom))) out->json_api_endpoint = true;
  }
  /* `cors_bucket`: the first of the methods whose route names a bucket. */
  for (size_t i = 0U; i < (options ? 4U : 1U); i++) {
    femu_slice_t m = options ? femu_slice_from_cstr(k_preflight[i]) : method;
    femu_slice_t bucket;
    sr_kind_t k = sr_route(m, path, arena, &bucket, &oom);
    if (k == SR_NONE || k == SR_GCS_LIST_BUCKETS || k == SR_SET_RULES || k == SR_FB_ROOT) continue;
    out->has_bucket = true;
    out->bucket = bucket;
    out->firebase = path.len >= 4U && memcmp(path.ptr, "/v0/", 4U) == 0;
    out->json_api_route = sr_is_json_api(k);
    break;
  }
  return !oom;
}
