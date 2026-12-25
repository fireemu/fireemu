/* The Cloud Storage XML API's signed-URL checks under the strict profile: the expiry and shape of a signed URL
 * (reference `crates/fireemu-adapter-http/src/storage_xml.rs` 1-206) and the V4 signature (`storage_signature.rs`
 * `verify_v4`, `canonical_request`, 246-470). The handlers that use them are in `femu_storage.c`. */

#include "femu_storage_percent.h"
#include "femu_text_slice.h"
#include "femu_svc_decimal.h"
#include "femu_storage_scan.h"
#include "femu_storage_escape_scan.h"
#include "femu_storage_bytes_order.h"
#include "femu_storage_path_scan.h"
#include "femu_storage_digest_text.h"
#include "femu_storage_xml.h"
#include "femu_storage_xml_rules.h"
#include "femu_storage_answers.h"
#include "femu_svc_text_out.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "femu_storage_pal.h"
#include "femu_clock.h"
#include "femu_crypto.h"

static int64_t sx_realtime_nanos(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
  return sx_wall_time((int64_t)ts.tv_sec, (int64_t)ts.tv_nsec);
}

int64_t (*femu_storage_wall_nanos)(void) = sx_realtime_nanos;

/* Strict decoding keeps literal plus signs and validates both sides before allocation. Form decoding keeps the spaced input when escapes or UTF-8 are invalid. */
static bool sx_form_decode(femu_slice_t s, bool strict, femu_arena_t *arena, femu_slice_t *out) {
  *out = s;
  if (s.len == SIZE_MAX) return !strict;
  if (!strict) {
    uint8_t *spaced = (uint8_t *)femu_arena_alloc(arena, s.len + 1U);
    if (spaced == NULL) return true;
    sx_form_spaces(s.ptr, s.len, spaced);
    s = femu_slice_from_bytes(spaced, s.len);
    *out = s;
  }
  if (!strict && !femu_storage_escapes_ok(s.ptr, s.len)) return true;
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, s.len + 1U);
  if (buf == NULL) return !strict;
  size_t n = sx_decode(s.ptr, s.len, buf);
  if (n > 0U && !femu_utf8_validate(buf, n)) return !strict;
  *out = femu_slice_from_bytes(buf, n);
  return true;
}

/* Split on the original delimiters. Decoding either half cannot introduce a new key or value. */
static bool sx_parse_query(femu_slice_t query, bool strict, femu_arena_t *arena, femu_st_query_t *out) {
  if (query.len == SIZE_MAX) return false;
  size_t fields = sx_cells(query.ptr, query.len, 0U, SIZE_MAX);
  size_t parts = sx_slots(fields, false, SIZE_MAX / sizeof(femu_slice_t));
  if (!parts) return false;
  out->names = (femu_slice_t *)femu_arena_alloc_aligned(arena, parts * sizeof(femu_slice_t), _Alignof(femu_slice_t));
  out->values = (femu_slice_t *)femu_arena_alloc_aligned(arena, parts * sizeof(femu_slice_t), _Alignof(femu_slice_t));
  out->count = 0U;
  if (out->names == NULL || out->values == NULL) return false;
  size_t start = 0U;
  while (start < query.len) {
    size_t equal;
    size_t end = sx_field_end(query.ptr, start, query.len, &equal);
    if (end != start) {
      femu_slice_t k = femu_slice_from_bytes(query.ptr + start, equal - start);
      femu_slice_t v = equal < end ? femu_slice_from_bytes(query.ptr + equal + 1U, end - equal - 1U)
                                  : femu_slice_from_bytes(k.ptr, 0U);
      if (strict && (!femu_storage_escapes_ok(k.ptr, k.len) || !femu_storage_escapes_ok(v.ptr, v.len))) return false;
      if (out->count == parts || !sx_form_decode(k, strict, arena, &out->names[out->count]) ||
          !sx_form_decode(v, strict, arena, &out->values[out->count])) return false;
      out->count++;
    }
    if (end == query.len) break;
    start = end + 1U;
  }
  return true;
}

bool femu_storage_query_occurrences(femu_slice_t query, femu_arena_t *arena, femu_st_query_t *out) {
  return sx_parse_query(query, false, arena, out);
}

/* The signature uses the first occurrence and expiration uses the last. A NULL output tests presence only. */
static bool sx_first(const femu_st_query_t *q, const char *lower, bool reverse, femu_slice_t *out) {
  size_t len = strlen(lower);
  for (size_t i = 0U; i < q->count; i++) {
    size_t at = reverse ? q->count - i - 1U : i;
    femu_slice_t name = q->names[at];
    if (femu_svc_ieq(name.ptr, name.len, (const uint8_t *)lower, len)) {
      if (out != NULL) *out = q->values[at];
      return true;
    }
  }
  return false;
}

bool femu_storage_parse_v4_date(femu_slice_t text, int64_t *out_unix) {
  if (!sx_date_shape(text.ptr, text.len)) return false;
  uint8_t iso[20];
  sx_expand_date(text.ptr, iso);
  femu_i128_t instant;
  if (femu_parse_rfc3339(femu_slice_from_bytes(iso, sizeof(iso)), &instant, NULL) != FEMU_CLOCK_OK) return false;
  __int128 nanos = femu_i128_to_native(instant);
  __int128 secs = nanos >= 0 ? nanos / 1000000000 : -((-nanos + 999999999) / 1000000000);
  *out_unix = (int64_t)secs;
  return true;
}

_Static_assert(FEMU_STORAGE_MAX_SIGNED_URL_SECONDS == 604800ULL, "V4 duration limit");

femu_st_signed_url_t femu_storage_check_signed_url(const femu_st_query_t *q, int64_t now_unix, const char **details) {
  *details = "";
  femu_slice_t v;
  if (sx_first(q, "x-goog-signature", false, NULL)) {
    int64_t date = 0;
    if (!sx_first(q, "x-goog-date", true, &v) || !femu_storage_parse_v4_date(v, &date)) {
      *details = "X-Goog-Date is missing or is not YYYYMMDDTHHMMSSZ.";
      return FEMU_ST_SIGNED_INVALID;
    }
    uint64_t seconds = 0U;
    if (!sx_first(q, "x-goog-expires", true, &v) || !femu_storage_plus_decimal(v.ptr, 0U, v.len, UINT64_MAX, &seconds)) {
      *details = "X-Goog-Expires is missing or is not a whole number.";
      return FEMU_ST_SIGNED_INVALID;
    }
    int timing = sx_signed_time(date, seconds, now_unix);
    if (timing == SX_DURATION) {
      *details = "X-Goog-Expires must be between 1 and 604800 seconds.";
      return FEMU_ST_SIGNED_INVALID;
    }
    /* Up to 15 minutes of clock skew before the signing time. */
    if (timing == SX_FUTURE) {
      *details = FEMU_STORAGE_SIGNED_DATE_IN_THE_FUTURE;
      return FEMU_ST_SIGNED_INVALID;
    }
    return timing == SX_EXPIRED ? FEMU_ST_SIGNED_EXPIRED : FEMU_ST_SIGNED_VALID;
  }
  if (sx_first(q, "signature", false, NULL)) {
    int64_t expires = 0;
    if (!sx_first(q, "expires", true, &v) || !femu_svc_decimal_i64(v.ptr, 0U, v.len, &expires)) {
      *details = "Expires is missing or is not a Unix time.";
      return FEMU_ST_SIGNED_INVALID;
    }
    return now_unix > expires ? FEMU_ST_SIGNED_EXPIRED : FEMU_ST_SIGNED_VALID;
  }
  return FEMU_ST_SIGNED_ABSENT;
}

bool femu_storage_v4_signature_missing(const femu_st_query_t *q) {
  bool signature = false, algorithm = false, credential = false, date = false, expires = false, headers = false;
  for (size_t i = 0U; i < q->count; i++) {
    femu_slice_t name = q->names[i];
    if (ascii_ieq_cstr(name, "x-goog-signature")) {
      signature = true;
      break;
    }
    if (ascii_ieq_cstr(name, "x-goog-algorithm")) algorithm = true;
    else if (ascii_ieq_cstr(name, "x-goog-credential")) credential = true;
    else if (ascii_ieq_cstr(name, "x-goog-date")) date = true;
    else if (ascii_ieq_cstr(name, "x-goog-expires")) expires = true;
    else if (ascii_ieq_cstr(name, "x-goog-signedheaders")) headers = true;
  }
  return sx_signature_missing(signature, algorithm, credential, date, expires, headers);
}

bool femu_storage_conflicting_signing_parameter(const femu_st_query_t *q) {
  static const char *const k_names[] = {"x-goog-date", "x-goog-expires", "expires"};
  for (size_t n = 0U; n < sizeof(k_names) / sizeof(k_names[0]); n++) {
    bool seen = false;
    femu_slice_t first = femu_slice_from_bytes(NULL, 0U);
    for (size_t i = 0U; i < q->count; i++) {
      bool matches = ascii_ieq_cstr(q->names[i], k_names[n]);
      int decision = sx_occurrence(matches, seen, matches && seen && femu_slice_eq(first, q->values[i]));
      if (decision == SX_RECORD) {
        seen = true;
        first = q->values[i];
      } else if (decision == SX_CONFLICT) {
        return true;
      }
    }
  }
  return false;
}

femu_slice_t femu_storage_v4_expiry_details(const femu_st_query_t *q, femu_arena_t *arena) {
  femu_slice_t date_text, expires_text;
  int64_t date = 0, seconds = 0;
  if (!sx_first(q, "x-goog-date", true, &date_text) || !femu_storage_parse_v4_date(date_text, &date) ||
      !sx_first(q, "x-goog-expires", true, &expires_text) || !femu_svc_decimal_i64(expires_text.ptr, 0U, expires_text.len, &seconds)) {
    return femu_slice_from_bytes(NULL, 0U);
  }
  int64_t expires;
  if (!sx_expiry(date, seconds, &expires)) {
    return femu_slice_from_bytes(NULL, 0U);
  }
  char when[FEMU_RFC3339_MAX_BYTES];
  if (femu_format_rfc3339(femu_i128_from_sec_nanos(expires, 0U), false, when, NULL) != FEMU_CLOCK_OK) {
    return femu_slice_from_bytes(NULL, 0U);
  }
  size_t wl = strlen(when);
  if (wl == 0U || when[wl - 1U] != 'Z') return femu_slice_from_bytes(NULL, 0U);
  when[wl - 1U] = '\0';
  char text[160];
  int n = snprintf(text, sizeof(text), "The provided token has expired. Request signature expired at: %s+00:00", when);
  if (n < 0 || (size_t)n >= sizeof(text)) return femu_slice_from_bytes(NULL, 0U);
  uint8_t *out = (uint8_t *)femu_arena_alloc(arena, (size_t)n);
  if (out == NULL) return femu_slice_from_bytes(NULL, 0U);
  memcpy(out, text, (size_t)n);
  return femu_slice_from_bytes(out, (size_t)n);
}

femu_slice_t femu_storage_host_without_port(femu_slice_t host) {
  size_t after = femu_svc_after_last(host.ptr, 0U, host.len, ':');
  if (after == 0U || !femu_storage_host_port_ok(host.ptr, host.len, after - 1U)) return host;
  return femu_slice_from_bytes(host.ptr, after - 1U);
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
static _Thread_local size_t escape_countdown;

void femu_test_xml_escape_fail_at(size_t index) { escape_countdown = index; }
#endif

femu_slice_t femu_storage_xml_escape(femu_slice_t text, femu_arena_t *arena) {
  if (text.len > (SIZE_MAX - 1U) / 5U) return femu_slice_from_bytes(NULL, 0U);
  size_t capacity = sx_cells(text.ptr, text.len, 1U, SIZE_MAX);
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (escape_countdown && --escape_countdown == 0) return femu_slice_from_bytes(NULL, 0U);
#endif
  uint8_t *out = (uint8_t *)femu_arena_alloc(arena, capacity);
  if (out == NULL) return femu_slice_from_bytes(NULL, 0U);
  size_t o = 0U;
  for (size_t i = 0U; i < text.len; i++) {
    uint8_t escaped[5];
    size_t width = femu_storage_xml_byte(text.ptr[i], escaped);
    if (width > capacity - o) return femu_slice_from_bytes(NULL, 0U);
    memcpy(out + o, escaped, width);
    o += width;
  }
  return femu_slice_from_bytes(out, o);
}

/* --- V4 signature --- */

/* A growable text buffer in the arena. */
typedef struct {
  femu_arena_t *arena;
  uint8_t *p;
  size_t len, cap;
  bool oom;
} sx_buf_t;

static void sx_put(sx_buf_t *b, const void *src, size_t n) {
  if (b->oom || !n) return;
  size_t cap = sx_grow(b->cap, b->len, n, SIZE_MAX);
  if (!cap) {
    b->oom = true;
    return;
  }
  if (cap > b->cap) {
    uint8_t *grown = (uint8_t *)femu_arena_alloc(b->arena, cap);
    if (grown == NULL) {
      b->oom = true;
      return;
    }
    if (b->len > 0U) memcpy(grown, b->p, b->len);
    b->p = grown;
    b->cap = cap;
  }
  memcpy(b->p + b->len, src, n);
  b->len += n;
}

static void sx_puts(sx_buf_t *b, const char *s) { sx_put(b, s, strlen(s)); }
static void sx_put_slice(sx_buf_t *b, femu_slice_t s) { sx_put(b, s.ptr, s.len); }

/* `encode_component`, or `encode_path` (each `/`-separated segment encoded) when `keep_slash`. */
static void sx_encode(sx_buf_t *b, femu_slice_t s, bool keep_slash) {
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t esc[3] = {s.ptr[i], 0U, 0U};
    bool keep = femu_storage_unreserved(s.ptr[i]) || (keep_slash && s.ptr[i] == '/');
    if (!keep) femu_storage_percent_put(s.ptr[i], esc);
    sx_put(b, esc, keep ? 1U : 3U);
  }
}

typedef struct {
  femu_slice_t name, value;
} sx_pair_t;

/* qsort's order of encoded (name, value) pairs: by name, then by value. */
static int sx_pair_cmp(const void *x, const void *y) {
  const sx_pair_t *a = (const sx_pair_t *)x, *b = (const sx_pair_t *)y;
  int c = femu_storage_bytes_cmp(a->name.ptr, a->name.len, b->name.ptr, b->name.len);
  return c != 0 ? c : femu_storage_bytes_cmp(a->value.ptr, a->value.len, b->value.ptr, b->value.len);
}

/* `collapse_whitespace`: the words of `value` joined by one space. */
static void sx_collapsed(sx_buf_t *b, femu_slice_t value) {
  bool first = true;
  size_t i = 0U;
  while (i < value.len) {
    size_t st = sx_run_end(value.ptr, i, value.len, true);
    i = sx_run_end(value.ptr, st, value.len, false);
    if (i > st) {
      if (!first) sx_puts(b, " ");
      sx_put(b, value.ptr + st, i - st);
      first = false;
    }
  }
}

typedef struct {
  femu_st_header_fn header;
  void *ctx;
  bool strip_host_port;
} sx_headers_t;

/* `canonical_request` of the request for the decoded query `q`. */
static femu_slice_t sx_canonical(femu_slice_t method, femu_slice_t path_raw, const femu_st_query_t *q,
                                 const sx_headers_t *h, femu_arena_t *arena, bool *oom) {
  sx_buf_t b = {arena, NULL, 0U, 0U, false};
  sx_put_slice(&b, method);
  sx_puts(&b, "\n");
  femu_slice_t decoded;
  if (femu_storage_escapes_ok(path_raw.ptr, path_raw.len) && sx_form_decode(path_raw, true, arena, &decoded)) {
    sx_encode(&b, decoded, true);
  } else {
    sx_put_slice(&b, path_raw);
  }
  sx_puts(&b, "\n");
  /* Every parameter but the signature, each side encoded, sorted as (name, value) pairs. */
  size_t n = q->count;
  size_t slots = sx_slots(n, true, SIZE_MAX / sizeof(sx_pair_t));
  sx_pair_t *pairs = slots ? (sx_pair_t *)femu_arena_alloc_aligned(arena, slots * sizeof(sx_pair_t), _Alignof(sx_pair_t)) : NULL;
  if (pairs == NULL) {
    *oom = true;
    return femu_slice_from_bytes(NULL, 0U);
  }
  size_t kept = 0U;
  for (size_t i = 0U; i < n; i++) {
    if (ascii_ieq_cstr(q->names[i], "x-goog-signature") || ascii_ieq_cstr(q->names[i], "x-amz-signature")) continue;
    sx_buf_t kb = {arena, NULL, 0U, 0U, false}, vb = {arena, NULL, 0U, 0U, false};
    sx_encode(&kb, q->names[i], false);
    sx_encode(&vb, q->values[i], false);
    if (kb.oom || vb.oom) {
      *oom = true;
      return femu_slice_from_bytes(NULL, 0U);
    }
    pairs[kept].name = femu_slice_from_bytes(kb.p, kb.len);
    pairs[kept].value = femu_slice_from_bytes(vb.p, vb.len);
    kept++;
  }
  /* Pairs that compare equal are equal bytes, so the order qsort leaves them in does not show. */
  if (kept > 1U) qsort(pairs, kept, sizeof(pairs[0]), sx_pair_cmp);
  for (size_t i = 0U; i < kept; i++) {
    if (i > 0U) sx_puts(&b, "&");
    sx_put_slice(&b, pairs[i].name);
    sx_puts(&b, "=");
    sx_put_slice(&b, pairs[i].value);
  }
  sx_puts(&b, "\n");
  femu_slice_t payload = femu_slice_from_cstr("UNSIGNED-PAYLOAD");
  femu_slice_t signed_names = femu_slice_from_bytes(NULL, 0U);
  (void)sx_first(q, "x-goog-signedheaders", false, &signed_names);
  size_t st = 0U;
  while (st < signed_names.len) {
    size_t i = femu_svc_find(signed_names.ptr, st, signed_names.len, ';');
    femu_slice_t name = femu_slice_from_bytes(signed_names.ptr + st, i - st);
    st = i < signed_names.len ? i + 1U : i;
    if (name.len == 0U) continue;
    uint8_t *lower = (uint8_t *)femu_arena_alloc(arena, name.len);
    if (lower == NULL) {
      *oom = true;
      return femu_slice_from_bytes(NULL, 0U);
    }
    femu_svc_lower_copy(name.ptr, name.len, lower);
    femu_slice_t lname = femu_slice_from_bytes(lower, name.len);
    sx_put_slice(&b, lname);
    sx_puts(&b, ":");
    femu_slice_t value;
    if (h->header(h->ctx, lname, &value)) {
      int mode = sx_header_mode(h->strip_host_port, femu_slice_eq(lname, femu_slice_from_cstr("host")),
                                ascii_ieq_cstr(lname, "x-goog-content-sha256"));
      if (mode == SX_HOST) value = femu_storage_host_without_port(value);
      if (mode == SX_PAYLOAD) payload = value;
      sx_collapsed(&b, value);
    }
    sx_puts(&b, "\n");
  }
  sx_puts(&b, "\n");
  sx_put_slice(&b, signed_names);
  sx_puts(&b, "\n");
  sx_collapsed(&b, payload);
  if (b.oom) {
    *oom = true;
    return femu_slice_from_bytes(NULL, 0U);
  }
  return femu_slice_from_bytes(b.p, b.len);
}

/* Use the exact payload field covered by RSA, including on the portless host retry. */
bool femu_storage_v4_body_matches(femu_slice_t canonical, femu_slice_t body) {
  /* The payload hash is the canonical request's last line. */
  size_t start = femu_svc_after_last(canonical.ptr, 0U, canonical.len, '\n');
  if (start == 0U) return false;
  femu_slice_t payload = femu_slice_from_bytes(canonical.ptr + start, canonical.len - start);
  if (femu_slice_eq(payload, femu_slice_from_cstr("UNSIGNED-PAYLOAD"))) return true;
  uint8_t digest[FEMU_SHA256_DIGEST_BYTES];
  if (payload.len != 2U * sizeof(digest)) return false;
  femu_sha256(body, digest);
  return femu_storage_hex_digest_eq(canonical.ptr, start, canonical.len, digest, sizeof(digest));
}

static femu_slice_t sx_string_to_sign(femu_slice_t date, femu_slice_t scope, femu_slice_t canonical, femu_arena_t *arena) {
  uint8_t digest[FEMU_SHA256_DIGEST_BYTES];
  femu_sha256(canonical, digest);
  uint8_t hex[2U * FEMU_SHA256_DIGEST_BYTES];
  femu_svc_hex(digest, FEMU_SHA256_DIGEST_BYTES, hex);
  sx_buf_t b = {arena, NULL, 0U, 0U, false};
  sx_puts(&b, "GOOG4-RSA-SHA256\n");
  sx_put_slice(&b, date);
  sx_puts(&b, "\n");
  sx_put_slice(&b, scope);
  sx_puts(&b, "\n");
  sx_put(&b, hex, sizeof(hex));
  return b.oom ? femu_slice_from_bytes(NULL, 0U) : femu_slice_from_bytes(b.p, b.len);
}

static bool sx_verifies(const femu_storage_settings_t *keys, femu_slice_t email, femu_slice_t to_sign,
                        femu_slice_t signature) {
  bool ok = false;
  for (size_t i = 0U; i < keys->key_count; i++) {
    const femu_storage_signer_key_t *k = &keys->keys[i];
    if (k->has_email && !femu_svc_same((const uint8_t *)k->email, k->email_len, email.ptr, email.len)) continue;
    ok = ok || femu_rsa2048_verify_pkcs1_sha256(k->n_be, to_sign, signature);
  }
  return ok;
}

femu_st_verdict_t femu_storage_verify_v4(const femu_storage_settings_t *keys,
                                         femu_slice_t method,
                                         femu_slice_t path_raw,
                                         femu_slice_t query_raw,
                                         femu_st_header_fn header,
                                         void *header_ctx,
                                         femu_arena_t *arena,
                                         femu_slice_t *string_to_sign,
                                         femu_slice_t *canonical_request) {
  *string_to_sign = femu_slice_from_cstr("");
  *canonical_request = femu_slice_from_cstr("");
  if (keys == NULL || keys->key_count == 0U) return FEMU_ST_VERDICT_NOT_V4;
  femu_st_query_t q;
  if (!sx_parse_query(query_raw, true, arena, &q)) {
    /* A query that does not read fails closed when any name in it is the signature (`mismatch_without_signature`). */
    size_t st = 0U;
    while (st < query_raw.len) {
      size_t equal;
      size_t end = sx_field_end(query_raw.ptr, st, query_raw.len, &equal);
      femu_slice_t name = femu_slice_from_bytes(query_raw.ptr + st, equal - st), decoded;
      if (femu_storage_escapes_ok(name.ptr, name.len) && sx_form_decode(name, true, arena, &decoded) &&
          ascii_ieq_cstr(decoded, "x-goog-signature")) {
        return FEMU_ST_VERDICT_MISMATCH;
      }
      if (end == query_raw.len) break;
      st = end + 1U;
    }
    return FEMU_ST_VERDICT_NOT_V4;
  }
  femu_slice_t signature_hex;
  if (!sx_first(&q, "x-goog-signature", false, &signature_hex)) return FEMU_ST_VERDICT_NOT_V4;
  sx_headers_t h = {header, header_ctx, false};
  bool oom = false;
  femu_slice_t canonical = sx_canonical(method, path_raw, &q, &h, arena, &oom);
  femu_slice_t algorithm = {0}, credential = femu_slice_from_bytes(NULL, 0U), date = femu_slice_from_bytes(NULL, 0U);
  bool has_algorithm = sx_first(&q, "x-goog-algorithm", false, &algorithm);
  bool has_credential = sx_first(&q, "x-goog-credential", false, &credential);
  bool has_date = sx_first(&q, "x-goog-date", false, &date);
  femu_slice_t scope = femu_slice_from_bytes(NULL, 0U), email = femu_slice_from_bytes(NULL, 0U);
  size_t slash = has_credential ? femu_svc_find(credential.ptr, 0U, credential.len, '/') : 0U;
  bool has_scope = slash < credential.len;
  if (has_scope) {
    email = femu_slice_from_bytes(credential.ptr, slash);
    scope = femu_slice_from_bytes(credential.ptr + slash + 1U, credential.len - slash - 1U);
  }
  if (oom) return FEMU_ST_VERDICT_MISMATCH;
  femu_slice_t to_sign = sx_string_to_sign(date, scope, canonical, arena);
  *string_to_sign = to_sign;
  *canonical_request = canonical;
  if (to_sign.ptr == NULL) return FEMU_ST_VERDICT_MISMATCH;
  uint8_t sig[512];
  bool supported = has_algorithm && femu_slice_eq(algorithm, femu_slice_from_cstr("GOOG4-RSA-SHA256"));
  size_t sig_len = sx_unhex(signature_hex.ptr, signature_hex.len, sig, sizeof(sig));
  if (!sx_signature_fields(supported, has_date, has_credential, has_scope, sig_len)) {
    return FEMU_ST_VERDICT_MISMATCH;
  }
  femu_slice_t signature = femu_slice_from_bytes(sig, sig_len);
  if (sx_verifies(keys, email, to_sign, signature)) return FEMU_ST_VERDICT_VALID;
  /* `@google-cloud/storage` signs `host` without the port for a local endpoint: the request is read that way too. */
  femu_slice_t host;
  if (header(header_ctx, femu_slice_from_cstr("host"), &host) &&
      femu_storage_host_without_port(host).len != host.len) {
    h.strip_host_port = true;
    femu_slice_t retry = sx_canonical(method, path_raw, &q, &h, arena, &oom);
    femu_slice_t retry_sign = oom ? retry : sx_string_to_sign(date, scope, retry, arena);
    if (!oom && retry_sign.ptr != NULL && sx_verifies(keys, email, retry_sign, signature)) {
      *canonical_request = retry;
      *string_to_sign = retry_sign;
      return FEMU_ST_VERDICT_VALID;
    }
  }
  return FEMU_ST_VERDICT_MISMATCH;
}
