#include "femu_storage_bucket_name.h"
#include "femu_storage_cors_text.h"
#include "femu_svc_ascii.h"
#include "femu_text_slice.h"
#include "femu_storage_config.h"
#include "femu_storage_config_routes.h"
#include "femu_storage_config_rules.h"
#include "femu_storage_config_encoding.h"
#include "femu_storage_escape_scan.h"
#include "femu_storage_path_scan.h"
#include "femu_storage_routes.h"
#include "femu_svc_same.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_crypto.h"

/* Reference: `crates/fireemu-adapter-http/src/storage_cors.rs` (the `cors` list and its decisions),
 * `storage_signature.rs` (`SignerKeys`), `crates/fireemu/src/main.rs` `load_signer_keys` (3831). */

#ifndef C2PULSE
_Static_assert(FEMU_STORAGE_LIST_BUCKETS == 0 && FEMU_STORAGE_LIST_PUBLIC_BUCKETS == 1 && FEMU_STORAGE_LIST_KEY_PATHS == 2,
               "the selector indexes the three storage name lists");
_Static_assert(FEMU_JSON_INT64 == 2 && FEMU_JSON_ARRAY == 5 && FEMU_STORAGE_CORS_DEFAULT_MAX_AGE == 3600U,
               "the CORS validators use these JSON kinds and default age");
#endif

static void sc_fail(char *err, size_t cap, const char *fmt, ...) {
  if (err == NULL || cap == 0U) return;
  va_list ap;
  va_start(ap, fmt);
  (void)vsnprintf(err, cap, fmt, ap);
  va_end(ap);
}

static femu_slice_t sc_dup(femu_arena_t *arena, femu_slice_t s) {
  size_t size = sc_next_slot(s.len, SIZE_MAX);
  if (size == 0U) return femu_slice_from_bytes(NULL, 0U);
  uint8_t *p = (uint8_t *)femu_arena_alloc(arena, size);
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
  sc_wipe((volatile uint8_t *)s->keys, sizeof(s->keys));
  free(s);
}

static uint32_t sc_names_have(const femu_storage_names_t *names, femu_slice_t name, bool wildcard, bool fold) {
  uint32_t mode = SC_MISS;
  for (size_t i = 0U; i < names->count; i++) {
    femu_slice_t item = names->items[i];
    uint32_t match = sc_name_match(item.ptr, item.len, name.ptr, name.len, wildcard, fold);
    if (match == SC_STAR || (match == SC_MATCH && !wildcard)) return match;
    if (match == SC_MATCH) mode = match;
  }
  return mode;
}

bool femu_storage_settings_add(femu_storage_settings_t *s, femu_storage_list_t list, femu_slice_t name) {
  femu_storage_names_t *const lists[] = {&s->buckets, &s->public_buckets, &s->signed_url_key_paths};
  femu_storage_names_t *names = lists[sc_list((uint32_t)list)];
  if (sc_names_have(names, name, false, false) != SC_MISS) return true;
  size_t count = sc_next_slot(names->count, SIZE_MAX / sizeof(femu_slice_t));
  if (count == 0U) return false;
  femu_slice_t *grown = (femu_slice_t *)femu_arena_alloc_aligned(&s->arena, count * sizeof(femu_slice_t),
                                                                 _Alignof(femu_slice_t));
  femu_slice_t copy = sc_dup(&s->arena, name);
  if (grown == NULL || copy.ptr == NULL) return false;
  if (names->count > 0U) memcpy(grown, names->items, names->count * sizeof(femu_slice_t));
  grown[names->count] = copy;
  names->items = grown;
  names->count = count;
  return true;
}

bool femu_storage_settings_lists(const femu_storage_settings_t *s, femu_storage_list_t list, femu_slice_t name) {
  if (s == NULL) return false;
  const femu_storage_names_t *const lists[] = {&s->buckets, &s->public_buckets, &s->signed_url_key_paths};
  return sc_names_have(lists[sc_list((uint32_t)list)], name, false, false) != SC_MISS;
}

femu_storage_default_buckets_t femu_storage_settings_default_buckets(const femu_storage_settings_t *s) {
  return s == NULL ? FEMU_STORAGE_DEFAULT_BUCKETS_BOTH : s->default_buckets;
}

const femu_storage_bucket_cors_t *femu_storage_settings_cors(const femu_storage_settings_t *s, femu_slice_t bucket) {
  if (s == NULL) return NULL;
  for (size_t i = 0U; i < s->cors_count; i++) {
    if (femu_svc_same(s->cors[i].bucket.ptr, s->cors[i].bucket.len, bucket.ptr, bucket.len)) return &s->cors[i];
  }
  return NULL;
}

/* --- `storage.cors` --- */

/* An origin is `*` or a non-empty string of printable ASCII without spaces or backslashes. */
/* A method is `*` or an upper-case HTTP method token. */
/* A header name is `*` or an HTTP token. */
static bool sc_string_list(femu_arena_t *arena, const femu_json_val_t *obj, const char *field,
                           bool (*valid)(const uint8_t *, size_t), femu_storage_names_t *out, char *err, size_t cap,
                           size_t index) {
  out->items = NULL;
  out->count = 0U;
  const femu_json_val_t *v = femu_json_object_get(obj, femu_slice_from_cstr(field));
  if (v == NULL) return true;
  size_t n = v->kind == FEMU_JSON_ARRAY ? v->u.array_val.count : 0U;
  uint32_t status = sc_array_status((uint32_t)v->kind, n, FEMU_STORAGE_CORS_MAX_ENTRIES);
  if (status == SC_NOT_ARRAY) {
    sc_fail(err, cap, "[%zu]: %s must be an array of strings", index, field);
    return false;
  }
  if (status == SC_TOO_MANY) {
    sc_fail(err, cap, "[%zu]: %s has more than %u entries", index, field, FEMU_STORAGE_CORS_MAX_ENTRIES);
    return false;
  }
  femu_slice_t *items = (femu_slice_t *)femu_arena_alloc_aligned(arena, (n == 0U ? 1U : n) * sizeof(femu_slice_t),
                                                                 _Alignof(femu_slice_t));
  if (items == NULL) {
    sc_fail(err, cap, "out of memory");
    return false;
  }
  for (size_t i = 0U; i < n; i++) {
    const femu_json_val_t *e = &v->u.array_val.items[i];
    if (e->kind != FEMU_JSON_STRING || e->u.str_val.len > FEMU_STORAGE_CORS_MAX_ENTRY_BYTES || !valid(e->u.str_val.ptr, e->u.str_val.len)) {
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
    for (size_t k = 0U; !known && k < sizeof(k_keys) / sizeof(k_keys[0]); k++) {
      known = femu_svc_same(key.ptr, key.len, (const uint8_t *)k_keys[k], strlen(k_keys[k]));
    }
    if (!known) {
      char quoted[160];
      (void)sc_debug_key(key.ptr, key.len, (uint8_t *)quoted, sizeof(quoted));
      sc_fail(err, cap, "[%zu]: has an unknown key %s (expected origin, method, responseHeader, maxAgeSeconds)", index,
              quoted);
      return false;
    }
  }
  if (!sc_string_list(arena, rule, "origin", femu_storage_cors_origin_ok, &out->origins, err, cap, index) ||
      !sc_string_list(arena, rule, "method", femu_storage_cors_method_ok, &out->methods, err, cap, index) ||
      !sc_string_list(arena, rule, "responseHeader", femu_storage_cors_header_ok, &out->response_headers, err, cap, index)) {
    return false;
  }
  const femu_json_val_t *age = femu_json_object_get(rule, femu_slice_from_cstr("maxAgeSeconds"));
  uint32_t kind = age == NULL ? FEMU_JSON_NULL : (uint32_t)age->kind;
  int64_t value = kind == FEMU_JSON_INT64 ? age->u.int64_val : 0;
  if (!sc_max_age(age != NULL, kind, value, &out->max_age_seconds)) {
    sc_fail(err, cap, "[%zu]: maxAgeSeconds must be a non-negative whole number", index);
    return false;
  }
  return true;
}

bool femu_storage_parse_cors(femu_arena_t *arena, const femu_json_val_t *rules, femu_storage_bucket_cors_t *out,
                             char *err, size_t err_cap) {
  size_t n = rules->kind == FEMU_JSON_ARRAY ? rules->u.array_val.count : 0U;
  uint32_t status = sc_array_status((uint32_t)rules->kind, n, FEMU_STORAGE_CORS_MAX_RULES);
  if (status == SC_NOT_ARRAY) {
    sc_fail(err, err_cap, "must be an array of CORS rules");
    return false;
  }
  if (status == SC_TOO_MANY) {
    sc_fail(err, err_cap, "has more than %u CORS rules", FEMU_STORAGE_CORS_MAX_RULES);
    return false;
  }
  femu_storage_cors_rule_t *parsed = (femu_storage_cors_rule_t *)femu_arena_alloc_aligned(
      arena, (n == 0U ? 1U : n) * sizeof(femu_storage_cors_rule_t), _Alignof(femu_storage_cors_rule_t));
  if (parsed == NULL) {
    sc_fail(err, err_cap, "out of memory");
    return false;
  }
  for (size_t i = 0U; i < n; i++) {
    if (!sc_parse_rule(arena, &rules->u.array_val.items[i], i, &parsed[i], err, err_cap)) return false;
  }
  out->rules = parsed;
  out->rule_count = n;
  return true;
}

bool femu_storage_settings_set_cors(femu_storage_settings_t *s,
                                    femu_slice_t bucket,
                                    const femu_json_val_t *rules,
                                    char *err,
                                    size_t err_cap) {
  femu_storage_bucket_cors_t result = {0};
  if (!femu_storage_parse_cors(&s->arena, rules, &result, err, err_cap)) return false;
  const femu_storage_cors_rule_t *parsed = result.rules;
  size_t n = result.rule_count;
  for (size_t i = 0U; i < s->cors_count; i++) {
    if (femu_svc_same(s->cors[i].bucket.ptr, s->cors[i].bucket.len, bucket.ptr, bucket.len)) {
      s->cors[i].rules = parsed;
      s->cors[i].rule_count = n;
      return true;
    }
  }
  size_t count = sc_next_slot(s->cors_count, SIZE_MAX / sizeof(femu_storage_bucket_cors_t));
  femu_storage_bucket_cors_t *grown = count == 0U ? NULL : (femu_storage_bucket_cors_t *)femu_arena_alloc_aligned(
      &s->arena, count * sizeof(femu_storage_bucket_cors_t), _Alignof(femu_storage_bucket_cors_t));
  femu_slice_t name = sc_dup(&s->arena, bucket);
  if (grown == NULL || name.ptr == NULL) {
    sc_fail(err, err_cap, "out of memory");
    return false;
  }
  if (s->cors_count > 0U) memcpy(grown, s->cors, s->cors_count * sizeof(femu_storage_bucket_cors_t));
  grown[s->cors_count] = (femu_storage_bucket_cors_t){name, parsed, n};
  s->cors = grown;
  s->cors_count = count;
  return true;
}

/* --- CORS decisions --- */

static void sc_out(femu_storage_cors_headers_t *out, const char *name, femu_slice_t value) {
  size_t next = sc_next_slot(out->count, FEMU_STORAGE_CORS_MAX_HEADERS);
  if (next == 0U) return;
  out->name[out->count] = femu_slice_from_cstr(name);
  out->value[out->count] = value;
  out->count = next;
}

/* Preserve the configured order even when filtering by requested header names. */
static femu_slice_t sc_join(femu_arena_t *arena, const femu_storage_names_t *names,
                            const femu_slice_t *wanted, size_t wanted_count, bool filter) {
  size_t total = 1U;
  for (size_t i = 0U; i < names->count; i++) {
    total = sc_join_capacity(total, names->items[i].len, SIZE_MAX);
    if (total == 0U) return femu_slice_from_bytes(NULL, 0U);
  }
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, total);
  if (buf == NULL) return femu_slice_from_bytes(NULL, 0U);
  size_t n = 0U;
  for (size_t i = 0U; i < names->count; i++) {
    bool keep = !filter;
    for (size_t w = 0U; filter && w < wanted_count && !keep; w++) keep = femu_svc_ieq(names->items[i].ptr, names->items[i].len, wanted[w].ptr, wanted[w].len);
    if (!keep) continue;
    if (n > 0U) buf[n++] = ',';
    memcpy(buf + n, names->items[i].ptr, names->items[i].len);
    n += names->items[i].len;
  }
  return femu_slice_from_bytes(buf, n);
}

bool femu_storage_cors_actual(const femu_storage_bucket_cors_t *cors,
                              femu_slice_t origin,
                              femu_slice_t method,
                              femu_arena_t *arena,
                              femu_storage_cors_headers_t *out) {
  out->count = 0U;
  for (size_t i = 0U; cors != NULL && i < cors->rule_count; i++) {
    const femu_storage_cors_rule_t *r = &cors->rules[i];
    uint32_t origin_match = sc_names_have(&r->origins, origin, true, false);
    if (origin_match == SC_MISS) continue;
    uint32_t mode = sc_rule_mode(origin_match, sc_names_have(&r->methods, method, true, false));
    if (mode == SC_MISS) continue;
    bool star = mode == SC_STAR;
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
  if (has_request_headers && request_headers.len > 0U) {
    size_t start = 0U;
    for (;;) {
      size_t i = femu_svc_find(request_headers.ptr, start, request_headers.len, ',');
      femu_slice_t part = femu_text_trim(femu_slice_from_bytes(request_headers.ptr + start, i - start));
      uint32_t action = sc_wanted_action(part.len, wanted_count, SC_MAX_WANTED);
      if (action == SC_OVERFLOW) return false;
      if (action == SC_KEEP) wanted[wanted_count++] = part;
      if (i == request_headers.len) break;
      start = i + 1U;
    }
  }
  for (size_t i = 0U; cors != NULL && i < cors->rule_count; i++) {
    const femu_storage_cors_rule_t *r = &cors->rules[i];
    uint32_t origin_match = sc_names_have(&r->origins, origin, true, false);
    if (origin_match == SC_MISS) continue;
    uint32_t mode = sc_rule_mode(origin_match, sc_names_have(&r->methods, request_method, true, false));
    if (mode == SC_MISS) continue;
    uint32_t match = SC_MATCH;
    for (size_t w = 0U; w < wanted_count; w++) {
      match = sc_names_have(&r->response_headers, wanted[w], true, true);
      if (match != SC_MATCH) break;
    }
    if (match == SC_MISS) continue;
    bool star = mode == SC_STAR;
    femu_slice_t methods = sc_join(arena, &r->methods, NULL, 0U, false);
    uint32_t header_mode = sc_header_mode(wanted_count, match);
    femu_slice_t allowed = femu_slice_from_cstr("");
    if (header_mode == SC_STAR) allowed = request_headers;
    if (header_mode == SC_MATCH) allowed = sc_join(arena, &r->response_headers, wanted, wanted_count, true);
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

/* One PEM block filling the whole (trimmed) text, decoded by its label. */
static sc_key_result_t sc_pem(femu_slice_t text, femu_arena_t *arena, femu_storage_signer_key_t *out) {
  static const struct {
    const char *label;
    bool wrapped;
    bool private_form;
  } k_forms[] = {{"PUBLIC KEY", true, false}, {"RSA PUBLIC KEY", false, false}, {"PRIVATE KEY", true, true},
                 {"RSA PRIVATE KEY", false, true}};
  text = femu_text_trim(text);
  for (size_t f = 0U; f < sizeof(k_forms) / sizeof(k_forms[0]); f++) {
    char begin[48], end[48];
    (void)snprintf(begin, sizeof(begin), "-----BEGIN %s-----", k_forms[f].label);
    (void)snprintf(end, sizeof(end), "-----END %s-----", k_forms[f].label);
    size_t bl = strlen(begin), el = strlen(end);
    if (text.len < bl + el || !sc_starts(text.ptr, text.len, 0U, (const uint8_t *)begin, bl) ||
        !sc_starts(text.ptr, text.len, text.len - el, (const uint8_t *)end, el)) continue;
    uint8_t *b64 = (uint8_t *)femu_arena_alloc(arena, text.len);
    if (b64 == NULL) return SC_KEY_UNUSABLE;
    size_t n = sc_pem_data(text.ptr, bl, text.len - el, b64);
    femu_slice_t der;
    if (femu_base64_std_decode(femu_slice_from_bytes(b64, n), arena, &der) != FEMU_CRYPTO_OK) return SC_KEY_UNUSABLE;
    size_t at = 0U, limit = der.len;
    bool private_form = k_forms[f].private_form;
    if (k_forms[f].wrapped) {
      limit = sc_key_wrapper(der.ptr, der.len, private_form, &at);
      if (limit == 0U) return SC_KEY_UNUSABLE;
    }
    size_t first, n_end, e_first;
    size_t e_end = sc_key_fields(der.ptr, at, limit, private_form, &first, &n_end, &e_first);
    if (e_end == 0U) return SC_KEY_UNUSABLE;
    size_t magnitude = sc_strip(der.ptr, first, n_end);
    bool exponent = sc_exponent(der.ptr, sc_strip(der.ptr, e_first, e_end), e_end);
    return sc_key_from(der.ptr, magnitude, n_end, exponent, out->n_be);
  }
  return SC_KEY_UNUSABLE;
}

static const char k_not_a_key[] =
    "a signing key file is not an RSA public or private key in PEM form, a service-account JSON or an RSA JWK";
static const char k_bad_json[] = "a signing key JSON is neither a service account nor an RSA JWK";

static const char *const k_key_error[] = {
    NULL, "a signing key is shorter than 2048 bits",
    "a signing key is not a 2048-bit RSA key with exponent 65537, the only kind femu_cli verifies",
    k_bad_json, k_not_a_key};

static bool sc_json_key(femu_slice_t text, femu_arena_t *arena, femu_storage_signer_key_t *key, char *err, size_t cap) {
  femu_json_val_t root;
  if (femu_json_parse(text, arena, &root) != FEMU_JSON_OK || root.kind != FEMU_JSON_OBJECT) {
    sc_fail(err, cap, "%s", k_bad_json);
    return false;
  }
  const femu_json_val_t *pem = femu_json_object_get(&root, femu_slice_from_cstr("private_key"));
  if (pem != NULL && pem->kind == FEMU_JSON_STRING) {
    sc_key_result_t r = sc_pem(pem->u.str_val, arena, key);
    uint32_t reason = sc_key_error(r, false);
    if (reason != 0U) {
      sc_fail(err, cap, "%s", k_key_error[reason]);
      return false;
    }
    const femu_json_val_t *email = femu_json_object_get(&root, femu_slice_from_cstr("client_email"));
    if (email != NULL && email->kind == FEMU_JSON_STRING) {
      femu_slice_t e = email->u.str_val;
      if (sc_account_name(e.ptr, e.len, FEMU_STORAGE_SIGNER_MAX_EMAIL)) {
        key->has_email = true;
        key->email_len = e.len;
        memcpy(key->email, e.ptr, e.len);
        key->email[e.len] = '\0';
      }
    }
    return true;
  }
  const femu_json_val_t *kty = femu_json_object_get(&root, femu_slice_from_cstr("kty"));
  if (kty != NULL && kty->kind == FEMU_JSON_STRING &&
      femu_svc_same(kty->u.str_val.ptr, kty->u.str_val.len, (const uint8_t *)"RSA", 3U)) {
    const femu_json_val_t *n = femu_json_object_get(&root, femu_slice_from_cstr("n"));
    const femu_json_val_t *e = femu_json_object_get(&root, femu_slice_from_cstr("e"));
    const femu_json_val_t *fields[] = {n, e};
    if (n == NULL || e == NULL || n->kind != FEMU_JSON_STRING || e->kind != FEMU_JSON_STRING) {
      sc_fail(err, cap, "%s", k_bad_json);
      return false;
    }
    femu_slice_t parts[2];
    for (size_t i = 0U; i < 2U; i++) {
      femu_slice_t value = fields[i]->u.str_val;
      size_t len = sc_padding_start(value.ptr, value.len);
      size_t size = sc_next_slot(len, SIZE_MAX);
      uint8_t *bytes = size == 0U ? NULL : (uint8_t *)femu_arena_alloc(arena, size);
      size_t count = bytes == NULL ? 0U : sc_b64url(value.ptr, len, bytes);
      if (count == 0U) {
        sc_fail(err, cap, "%s", k_bad_json);
        return false;
      }
      size_t at = sc_strip(bytes, 0U, count);
      parts[i] = femu_slice_from_bytes(bytes + at, count - at);
    }
    bool exponent = sc_exponent(parts[1].ptr, 0U, parts[1].len);
    uint32_t reason = sc_key_error(sc_key_from(parts[0].ptr, 0U, parts[0].len, exponent, key->n_be), true);
    if (reason != 0U) sc_fail(err, cap, "%s", k_key_error[reason]);
    return reason == 0U;
  }
  sc_fail(err, cap, "%s", k_bad_json);
  return false;
}

bool femu_storage_settings_add_key(femu_storage_settings_t *s, femu_slice_t contents, char *err, size_t err_cap) {
  size_t capacity;
  uint32_t status = sc_file_limit(s->key_count, FEMU_STORAGE_SIGNER_MAX_KEYS, contents.len,
                                  FEMU_STORAGE_SIGNER_MAX_FILE_BYTES, SIZE_MAX, &capacity);
  if (status == 1U) {
    sc_fail(err, err_cap, "more than %u signing keys", FEMU_STORAGE_SIGNER_MAX_KEYS);
    return false;
  }
  if (status == 2U) {
    sc_fail(err, err_cap, "a signing key file is too large");
    return false;
  }
  if (contents.len > 0U && !femu_utf8_validate(contents.ptr, contents.len)) {
    sc_fail(err, err_cap, "a signing key file is not UTF-8 text");
    return false;
  }
  femu_arena_t scratch;
  if (status == 3U || !femu_arena_init(&scratch, capacity)) {
    sc_fail(err, err_cap, "out of memory");
    return false;
  }
  femu_storage_signer_key_t key;
  memset(&key, 0, sizeof(key));
  femu_slice_t trimmed = femu_text_trim(contents);
  bool ok;
  if (trimmed.len > 0U && trimmed.ptr[0] == '{') {
    ok = sc_json_key(trimmed, &scratch, &key, err, err_cap);
  } else {
    sc_key_result_t r = sc_pem(contents, &scratch, &key);
    uint32_t reason = sc_key_error(r, false);
    if (reason != 0U) sc_fail(err, err_cap, "%s", k_key_error[reason]);
    ok = reason == 0U;
  }
  femu_arena_destroy(&scratch);
  if (ok) s->keys[s->key_count++] = key;
  sc_wipe((volatile uint8_t *)&key, sizeof(key));
  return ok;
}

/* `std::io::ErrorKind`'s display text for the errors opening a key file can give. */
static const char *const k_io_kind[] = {"other error", "entity not found", "permission denied", "is a directory"};

bool femu_storage_settings_load_keys(femu_storage_settings_t *s, char *err, size_t err_cap) {
  for (size_t i = 0U; i < s->signed_url_key_paths.count; i++) {
    const char *path = (const char *)s->signed_url_key_paths.items[i].ptr;
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
      sc_fail(err, err_cap, "storage.signedUrlKeys[%zu] %s: %s", i, path, k_io_kind[sc_errno_kind(errno)]);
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
    if (read_error != 0) (void)snprintf(why, sizeof(why), "%s", k_io_kind[sc_errno_kind(EISDIR)]);
    sc_wipe(buf, n);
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
  static const char *const k_rule[8] = {
      NULL,
      "a bucket name has at least 3 characters",
      "a bucket name has at most 222 characters",
      "a bucket name uses lowercase letters, digits, '-', '_' and '.' only",
      "a bucket name starts and ends with a letter or a digit",
      "each dot-separated component of a bucket name has 1 to 63 characters",
      "a bucket name does not start with 'goog' or contain 'google'",
      "a bucket name is not shaped like an IP address",
  };
  return k_rule[femu_storage_bucket_rule(name.ptr, name.len)];
}

/* --- Which CORS policy a request falls under --- */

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
  if (!femu_storage_escapes_ok(s.ptr, s.len)) return false;
  size_t size = sc_next_slot(s.len, SIZE_MAX);
  uint8_t *buf = size == 0U ? NULL : (uint8_t *)femu_arena_alloc(arena, size);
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
  size_t start = femu_storage_slashes_end(path.ptr, 0U, path.len);
  size_t end = pop ? sr_trim_end(path.ptr, start, path.len) : path.len;
  out->count = 0U;
  if (pop && start == end) return;
  for (;;) {
    size_t i = femu_svc_find(path.ptr, start, end, '/');
    if (out->count < SR_MAX_SEGMENTS) {
      const uint8_t *base = start == 0U ? path.ptr : path.ptr + start;
      out->seg[out->count] = femu_slice_from_bytes(base, i - start);
    }
    out->count++;
    if (i == end) return;
    start = i + 1U;
  }
}

static bool sr_seg(const sr_segments_t *s, size_t i, const char *lit) {
  if (i >= s->count || i >= SR_MAX_SEGMENTS) return false;
  return femu_svc_same(s->seg[i].ptr, s->seg[i].len, (const uint8_t *)lit, strlen(lit));
}

/* A PUT or DELETE retains trailing empty segments and reserves the API prefixes. Every segment of an XML route must decode, including those beyond the stored prefix. */
static sr_kind_t sr_fallthrough(uint32_t method, femu_slice_t path, femu_arena_t *arena, femu_slice_t *bucket, bool *oom) {
  sr_segments_t s;
  sr_split(path, method != 3U && method != 5U, &s);
  bool storage = sr_seg(&s, 1U, "storage") && sr_seg(&s, 2U, "v1");
  bool reserved = sr_fallback(method, sr_seg(&s, 0U, "internal"), sr_seg(&s, 0U, "v0"),
                              sr_seg(&s, 0U, "storage") && sr_seg(&s, 1U, "v1"),
                              storage && sr_seg(&s, 0U, "upload"), storage && sr_seg(&s, 0U, "download"));
  uint32_t route = femu_storage_ac_xml(method, s.count, reserved);
  if (route == 0U || !sr_decode(s.seg[0], arena, bucket, oom)) return SR_NONE;
  if (route == 14U) return SR_FORM_UPLOAD;
  size_t at = femu_storage_slashes_end(path.ptr, 0U, path.len) + s.seg[0].len;
  for (size_t i = 1U; i < s.count; i++) {
    if (at == path.len) return SR_NONE;
    size_t start = at + 1U;
    at = femu_svc_find(path.ptr, start, path.len, '/');
    if (!sr_decode(femu_slice_from_bytes(path.ptr + start, at - start), arena, NULL, oom)) return SR_NONE;
  }
  return SR_XML_STYLE;
}

/* App Check and CORS use the same method and resource classification. CORS additionally decodes every segment named by the route. */
static sr_kind_t sr_route(uint32_t method, femu_slice_t path, femu_arena_t *arena, femu_slice_t *bucket, bool *oom) {
  *bucket = femu_slice_from_bytes(NULL, 0U);
  if (method == 5U && femu_svc_same(path.ptr, path.len, (const uint8_t *)"/internal/setRules", sizeof("/internal/setRules") - 1U)) {
    return SR_SET_RULES;
  }
  sr_segments_t s;
  sr_split(path, true, &s);
  size_t n = s.count, b = 0U;
  sr_kind_t kind = SR_NONE;
  size_t targets = 3U;
  if (sr_seg(&s, 0U, "v0")) {
    kind = sr_kind(femu_storage_ac_firebase(method, n, sr_seg(&s, 1U, "b") && sr_seg(&s, 3U, "o")));
    if (kind == SR_FB_ROOT) return kind;
    b = 2U;
  } else {
    if (sr_seg(&s, 0U, "b")) b = 1U;
    if (sr_seg(&s, 0U, "storage") && sr_seg(&s, 1U, "v1") && sr_seg(&s, 2U, "b")) b = 3U;
    if (b != 0U) {
      uint32_t tail = sr_resource_tail(sr_seg(&s, b + 3U, "acl"),
                                       sr_seg(&s, b + 3U, "copyTo") || sr_seg(&s, b + 3U, "rewriteTo"),
                                       sr_seg(&s, b + 4U, "b"), sr_seg(&s, b + 6U, "o"),
                                       sr_seg(&s, b + 3U, "moveTo") && sr_seg(&s, b + 4U, "o"));
      if (tail == 3U) targets = 2U; /* A move's destination is where a copy names its bucket. */
      kind = sr_kind(femu_storage_ac_resource(method, n - b + 1U, b == 3U, sr_seg(&s, b + 1U, "o"), tail));
      if (kind == SR_GCS_LIST_BUCKETS) return kind;
    } else {
      bool shape = sr_seg(&s, 1U, "storage") && sr_seg(&s, 2U, "v1") && sr_seg(&s, 3U, "b") && sr_seg(&s, 5U, "o");
      kind = sr_transfer(method, n, sr_seg(&s, 0U, "download"), sr_seg(&s, 0U, "upload"), shape);
      b = 4U;
    }
  }
  if (kind == SR_NONE) return sr_fallthrough(method, path, arena, bucket, oom);
  if (b >= n || !sr_decode(s.seg[b], arena, bucket, oom)) return SR_NONE;
  for (size_t i = 0U; i < targets; i++) {
    size_t at = sr_target(kind, b, i);
    if (at == 0U) break;
    if (at >= n || !sr_decode(s.seg[at], arena, NULL, oom)) return SR_NONE;
  }
  return kind;
}

static bool sr_is_json_api(sr_kind_t k)
  _ensures(return == (k >= 5 && k <= 13))
{
  return k == SR_GCS_LIST_BUCKETS || k == SR_GCS_LIST || k == SR_GCS_BUCKET || k == SR_GCS_BUCKET_SHORT ||
         k == SR_GCS_OBJECT || k == SR_GCS_COPY || k == SR_GCS_ACL || k == SR_GCS_ACL_ENTRY || k == SR_GCS_UPLOAD;
}

bool femu_storage_cors_route(femu_slice_t method, femu_slice_t path, femu_arena_t *arena, femu_storage_cors_route_t *out) {
  memset(out, 0, sizeof(*out));
  bool oom = false;
  bool options = femu_svc_same(method.ptr, method.len, (const uint8_t *)"OPTIONS", sizeof("OPTIONS") - 1U);
  uint32_t actual = femu_storage_method_code(method.ptr, method.len);
  size_t at = femu_storage_slashes_end(path.ptr, 0U, path.len);
  size_t end = sr_trim_end(path.ptr, at, path.len);
  out->json_api_endpoint = end > at && femu_svc_same(path.ptr + at, end - at, (const uint8_t *)"storage/v1/b", sizeof("storage/v1/b") - 1U);
  bool canonical = sr_has_prefix_segment(path.ptr, path.len, (const uint8_t *)"/storage/v1", sizeof("/storage/v1") - 1U) ||
                   sr_has_prefix_segment(path.ptr, path.len, (const uint8_t *)"/upload/storage/v1", sizeof("/upload/storage/v1") - 1U) ||
                   sr_has_prefix_segment(path.ptr, path.len, (const uint8_t *)"/download/storage/v1", sizeof("/download/storage/v1") - 1U);
  for (size_t i = 0U; !out->json_api_endpoint; i++) {
    uint32_t m = sr_method(actual, canonical, options, i);
    if (m == SR_PROBES_DONE) break;
    femu_slice_t unused;
    out->json_api_endpoint = sr_is_json_api(sr_route(m, path, arena, &unused, &oom));
  }
  /* The first available route that names a bucket supplies its settings. */
  for (size_t i = 0U;; i++) {
    uint32_t m = sr_method(actual, false, options, i);
    if (m == SR_PROBES_DONE) break;
    femu_slice_t bucket;
    sr_kind_t k = sr_route(m, path, arena, &bucket, &oom);
    if (!sr_names_bucket(k)) continue;
    out->has_bucket = true;
    out->bucket = bucket;
    out->firebase = femu_svc_prefix(path.ptr, path.len, (const uint8_t *)"/v0/", sizeof("/v0/") - 1U);
    out->json_api_route = sr_is_json_api(k);
    break;
  }
  return !oom;
}
