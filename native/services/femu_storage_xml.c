/* The Cloud Storage XML API's signed-URL checks under the strict profile: the expiry and shape of a signed URL
 * (reference `crates/fireemu-adapter-http/src/storage_xml.rs` 1-206) and the V4 signature (`storage_signature.rs`
 * `verify_v4`, `canonical_request`, 246-470). The handlers that use them are in `femu_storage.c`. */

#include "femu_storage_xml.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "femu_storage_pal.h"
#include "femu_clock.h"
#include "femu_crypto.h"

static int64_t sx_realtime_nanos(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
  return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

int64_t (*femu_storage_wall_nanos)(void) = sx_realtime_nanos;

static int sx_nibble(uint8_t c)
  _ensures(return == (c >= 48 && c <= 57 ? (_specint)c - 48 : c >= 65 && c <= 70 ? (_specint)c - 55 :
                      c >= 97 && c <= 102 ? (_specint)c - 87 : -1))
{
  if (c >= '0' && c <= '9') return (int)(c - '0');
  if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
  if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
  return -1;
}

/* `percent_escapes_are_well_formed`. */
static bool sx_escapes_ok(femu_slice_t s) {
  for (size_t i = 0U; i < s.len; i++) {
    if (s.ptr[i] != '%') continue;
    if (i + 2U >= s.len || sx_nibble(s.ptr[i + 1U]) < 0 || sx_nibble(s.ptr[i + 2U]) < 0) return false;
    i += 2U;
  }
  return true;
}

/* `percent_decode_bytes` with a literal `+` (optionally a space first), then UTF-8 validated: `false` when not. */
static bool sx_decode(femu_slice_t s, bool plus_space, femu_arena_t *arena, femu_slice_t *out) {
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, s.len + 1U);
  if (buf == NULL) return false;
  size_t n = 0U;
  for (size_t i = 0U; i < s.len; i++) {
    if (s.ptr[i] == '%' && i + 2U < s.len && sx_nibble(s.ptr[i + 1U]) >= 0 && sx_nibble(s.ptr[i + 2U]) >= 0) {
      buf[n++] = (uint8_t)((sx_nibble(s.ptr[i + 1U]) << 4) | sx_nibble(s.ptr[i + 2U]));
      i += 2U;
    } else {
      buf[n++] = (plus_space && s.ptr[i] == '+') ? (uint8_t)' ' : s.ptr[i];
    }
  }
  if (n > 0U && !femu_utf8_validate(buf, n)) return false;
  *out = femu_slice_from_bytes(buf, n);
  return true;
}

/* `form_decode`: `+` as a space, then the escapes when they are well formed and decode to UTF-8; else the text with
 * spaces as it is. */
static femu_slice_t sx_form_decode(femu_slice_t s, femu_arena_t *arena) {
  femu_slice_t spaced;
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, s.len + 1U);
  if (buf == NULL) return s;
  for (size_t i = 0U; i < s.len; i++) buf[i] = s.ptr[i] == '+' ? (uint8_t)' ' : s.ptr[i];
  spaced = femu_slice_from_bytes(buf, s.len);
  femu_slice_t decoded;
  if (sx_escapes_ok(spaced) && sx_decode(spaced, false, arena, &decoded)) return decoded;
  return spaced;
}

bool femu_storage_query_occurrences(femu_slice_t query, femu_arena_t *arena, femu_st_query_t *out) {
  size_t parts = 1U;
  for (size_t i = 0U; i < query.len; i++) parts += query.ptr[i] == '&' ? 1U : 0U;
  out->names = (femu_slice_t *)femu_arena_alloc_aligned(arena, parts * sizeof(femu_slice_t), _Alignof(femu_slice_t));
  out->values = (femu_slice_t *)femu_arena_alloc_aligned(arena, parts * sizeof(femu_slice_t), _Alignof(femu_slice_t));
  out->count = 0U;
  if (out->names == NULL || out->values == NULL) return false;
  size_t st = 0U;
  for (size_t i = 0U; i <= query.len; i++) {
    if (i < query.len && query.ptr[i] != '&') continue;
    femu_slice_t kv = femu_slice_from_bytes(query.ptr + st, i - st);
    st = i + 1U;
    if (kv.len == 0U) continue;
    size_t eq = 0U;
    while (eq < kv.len && kv.ptr[eq] != '=') eq++;
    femu_slice_t k = femu_slice_from_bytes(kv.ptr, eq);
    femu_slice_t v = eq < kv.len ? femu_slice_from_bytes(kv.ptr + eq + 1U, kv.len - eq - 1U) : femu_slice_from_bytes(kv.ptr, 0U);
    out->names[out->count] = sx_form_decode(k, arena);
    out->values[out->count] = sx_form_decode(v, arena);
    out->count++;
  }
  return true;
}

static bool sx_ieq(femu_slice_t a, const char *lit) {
  size_t n = strlen(lit);
  if (a.len != n) return false;
  for (size_t i = 0U; i < n; i++) {
    uint8_t x = a.ptr[i];
    if (x >= 'A' && x <= 'Z') x = (uint8_t)(x + 32U);
    if (x != (uint8_t)lit[i]) return false;
  }
  return true;
}

/* The value of the last occurrence named `lower` (any case). */
static bool sx_last(const femu_st_query_t *q, const char *lower, femu_slice_t *out) {
  bool found = false;
  for (size_t i = 0U; i < q->count; i++) {
    if (sx_ieq(q->names[i], lower)) {
      *out = q->values[i];
      found = true;
    }
  }
  return found;
}

static bool sx_has(const femu_st_query_t *q, const char *lower) {
  femu_slice_t ignored;
  return sx_last(q, lower, &ignored);
}

/* Rust's `u64::from_str` / `i64::from_str`: an optional sign (`+`, or `-` when signed), then decimal digits. */
static bool sx_parse_int(femu_slice_t s, bool is_signed, int64_t *out_signed, uint64_t *out_unsigned) {
  bool neg = false;
  size_t i = 0U;
  if (s.len > 0U && (s.ptr[0] == '+' || (is_signed && s.ptr[0] == '-'))) {
    neg = s.ptr[0] == '-';
    i = 1U;
  }
  if (i >= s.len) return false;
  uint64_t v = 0U;
  for (; i < s.len; i++) {
    if (s.ptr[i] < '0' || s.ptr[i] > '9') return false;
    uint64_t d = (uint64_t)(s.ptr[i] - '0');
    if (v > (UINT64_MAX - d) / 10U) return false;
    v = v * 10U + d;
  }
  if (!is_signed) {
    *out_unsigned = v;
    return true;
  }
  if (neg) {
    if (v > (uint64_t)INT64_MAX + 1U) return false;
    *out_signed = v == (uint64_t)INT64_MAX + 1U ? INT64_MIN : -(int64_t)v;
  } else {
    if (v > (uint64_t)INT64_MAX) return false;
    *out_signed = (int64_t)v;
  }
  return true;
}

bool femu_storage_parse_v4_date(femu_slice_t text, int64_t *out_unix) {
  if (text.len != 16U || text.ptr[8] != 'T' || text.ptr[15] != 'Z') return false;
  char iso[21];
  static const size_t k_src[14] = {0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14};
  static const size_t k_dst[14] = {0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18};
  memcpy(iso, "0000-00-00T00:00:00Z", 21U);
  for (size_t i = 0U; i < 14U; i++) {
    uint8_t ch = text.ptr[k_src[i]];
    if (ch < '0' || ch > '9') return false;
    iso[k_dst[i]] = (char)ch;
  }
  femu_i128_t instant;
  if (femu_parse_rfc3339(femu_slice_from_bytes((const uint8_t *)iso, 20U), &instant, NULL) != FEMU_CLOCK_OK) return false;
  __int128 nanos = femu_i128_to_native(instant);
  __int128 secs = nanos >= 0 ? nanos / 1000000000 : -((-nanos + 999999999) / 1000000000);
  *out_unix = (int64_t)secs;
  return true;
}

static int64_t sx_sat_add(int64_t a, int64_t b)
  _ensures((_specint)return == ((_specint)a + (_specint)b > 9223372036854775807 ? 9223372036854775807 :
                                (_specint)a + (_specint)b < -9223372036854775808 ? -9223372036854775808 : (_specint)a + (_specint)b))
{
  if (b > 0 && a > INT64_MAX - b) return INT64_MAX;
  if (b < 0 && a < INT64_MIN - b) return INT64_MIN;
  return a + b;
}

femu_st_signed_url_t femu_storage_check_signed_url(const femu_st_query_t *q, int64_t now_unix, const char **details) {
  *details = "";
  femu_slice_t v;
  if (sx_has(q, "x-goog-signature")) {
    int64_t date = 0;
    if (!sx_last(q, "x-goog-date", &v) || !femu_storage_parse_v4_date(v, &date)) {
      *details = "X-Goog-Date is missing or is not YYYYMMDDTHHMMSSZ.";
      return FEMU_ST_SIGNED_INVALID;
    }
    uint64_t seconds = 0U;
    if (!sx_last(q, "x-goog-expires", &v) || !sx_parse_int(v, false, NULL, &seconds)) {
      *details = "X-Goog-Expires is missing or is not a whole number.";
      return FEMU_ST_SIGNED_INVALID;
    }
    if (seconds == 0U || seconds > FEMU_STORAGE_MAX_SIGNED_URL_SECONDS) {
      *details = "X-Goog-Expires must be between 1 and 604800 seconds.";
      return FEMU_ST_SIGNED_INVALID;
    }
    /* Up to 15 minutes of clock skew before the signing time. */
    if (date > sx_sat_add(now_unix, 900)) {
      *details = FEMU_STORAGE_SIGNED_DATE_IN_THE_FUTURE;
      return FEMU_ST_SIGNED_INVALID;
    }
    return now_unix > sx_sat_add(date, (int64_t)seconds) ? FEMU_ST_SIGNED_EXPIRED : FEMU_ST_SIGNED_VALID;
  }
  if (sx_has(q, "signature")) {
    int64_t expires = 0;
    if (!sx_last(q, "expires", &v) || !sx_parse_int(v, true, &expires, NULL)) {
      *details = "Expires is missing or is not a Unix time.";
      return FEMU_ST_SIGNED_INVALID;
    }
    return now_unix > expires ? FEMU_ST_SIGNED_EXPIRED : FEMU_ST_SIGNED_VALID;
  }
  return FEMU_ST_SIGNED_ABSENT;
}

bool femu_storage_v4_signature_missing(const femu_st_query_t *q) {
  static const char *const k_needed[] = {"x-goog-algorithm", "x-goog-credential", "x-goog-date", "x-goog-expires",
                                         "x-goog-signedheaders"};
  if (sx_has(q, "x-goog-signature")) return false;
  for (size_t i = 0U; i < sizeof(k_needed) / sizeof(k_needed[0]); i++) {
    if (!sx_has(q, k_needed[i])) return false;
  }
  return true;
}

bool femu_storage_conflicting_signing_parameter(const femu_st_query_t *q) {
  static const char *const k_names[] = {"x-goog-date", "x-goog-expires", "expires"};
  for (size_t n = 0U; n < sizeof(k_names) / sizeof(k_names[0]); n++) {
    bool seen = false;
    femu_slice_t first = femu_slice_from_bytes(NULL, 0U);
    for (size_t i = 0U; i < q->count; i++) {
      if (!sx_ieq(q->names[i], k_names[n])) continue;
      if (!seen) {
        seen = true;
        first = q->values[i];
      } else if (!femu_slice_eq(first, q->values[i])) {
        return true;
      }
    }
  }
  return false;
}

femu_slice_t femu_storage_v4_expiry_details(const femu_st_query_t *q, femu_arena_t *arena) {
  femu_slice_t date_text, expires_text;
  int64_t date = 0, seconds = 0;
  if (!sx_last(q, "x-goog-date", &date_text) || !femu_storage_parse_v4_date(date_text, &date) ||
      !sx_last(q, "x-goog-expires", &expires_text) || !sx_parse_int(expires_text, true, &seconds, NULL)) {
    return femu_slice_from_bytes(NULL, 0U);
  }
  if ((seconds > 0 && date > INT64_MAX - seconds) || (seconds < 0 && date < INT64_MIN - seconds)) {
    return femu_slice_from_bytes(NULL, 0U);
  }
  char when[FEMU_RFC3339_MAX_BYTES];
  if (femu_format_rfc3339(femu_i128_from_sec_nanos(date + seconds, 0U), false, when, NULL) != FEMU_CLOCK_OK) {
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
  size_t colon = host.len;
  for (size_t i = host.len; i > 0U; i--) {
    if (host.ptr[i - 1U] == ':') {
      colon = i - 1U;
      break;
    }
  }
  if (colon == host.len) return host;
  femu_slice_t name = femu_slice_from_bytes(host.ptr, colon);
  femu_slice_t port = femu_slice_from_bytes(host.ptr + colon + 1U, host.len - colon - 1U);
  if (port.len == 0U) return host;
  for (size_t i = 0U; i < port.len; i++) {
    if (port.ptr[i] < '0' || port.ptr[i] > '9') return host;
  }
  bool name_has_colon = memchr(name.ptr, ':', name.len) != NULL;
  if (name_has_colon && !(name.len > 0U && name.ptr[name.len - 1U] == ']')) return host;
  return name;
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
static _Thread_local size_t escape_countdown;

void femu_test_xml_escape_fail_at(size_t index) { escape_countdown = index; }
#endif

femu_slice_t femu_storage_xml_escape(femu_slice_t text, femu_arena_t *arena) {
  size_t n = 0U;
  for (size_t i = 0U; i < text.len; i++) n += text.ptr[i] == '&' ? 5U : ((text.ptr[i] == '<' || text.ptr[i] == '>') ? 4U : 1U);
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (escape_countdown && --escape_countdown == 0) return femu_slice_from_bytes(NULL, 0U);
#endif
  uint8_t *out = (uint8_t *)femu_arena_alloc(arena, n + 1U);
  if (out == NULL) return femu_slice_from_bytes(NULL, 0U);
  size_t o = 0U;
  for (size_t i = 0U; i < text.len; i++) {
    const char *rep = text.ptr[i] == '&' ? "&amp;" : (text.ptr[i] == '<' ? "&lt;" : (text.ptr[i] == '>' ? "&gt;" : NULL));
    if (rep == NULL) {
      out[o++] = text.ptr[i];
    } else {
      memcpy(out + o, rep, strlen(rep));
      o += strlen(rep);
    }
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
  if (b->oom) return;
  if (b->len + n > b->cap) {
    size_t cap = b->cap == 0U ? 256U : b->cap;
    while (cap < b->len + n) cap *= 2U;
    uint8_t *grown = (uint8_t *)femu_arena_alloc(b->arena, cap);
    if (grown == NULL) {
      b->oom = true;
      return;
    }
    if (b->len > 0U) memcpy(grown, b->p, b->len);
    b->p = grown;
    b->cap = cap;
  }
  if (n > 0U) memcpy(b->p + b->len, src, n);
  b->len += n;
}

static void sx_puts(sx_buf_t *b, const char *s) { sx_put(b, s, strlen(s)); }
static void sx_put_slice(sx_buf_t *b, femu_slice_t s) { sx_put(b, s.ptr, s.len); }

static bool sx_unreserved(uint8_t c)
  _ensures(return == ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 45 || c == 95 ||
                      c == 46 || c == 126))
{
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
         c == '.' || c == '~';
}

/* `encode_component`, or `encode_path` (each `/`-separated segment encoded) when `keep_slash`. */
static void sx_encode(sx_buf_t *b, femu_slice_t s, bool keep_slash) {
  static const char k_hex[] = "0123456789ABCDEF";
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t c = s.ptr[i];
    if (sx_unreserved(c) || (keep_slash && c == '/')) {
      sx_put(b, &c, 1U);
    } else {
      char esc[3] = {'%', k_hex[c >> 4U], k_hex[c & 0x0FU]};
      sx_put(b, esc, 3U);
    }
  }
}

/* `parse_query`: split on `&`, each side percent-decoded with `+` literal; `false` for a bad escape or non-UTF-8. */
static bool sx_parse_query(femu_slice_t query, femu_arena_t *arena, femu_st_query_t *out) {
  size_t parts = 1U;
  for (size_t i = 0U; i < query.len; i++) parts += query.ptr[i] == '&' ? 1U : 0U;
  out->names = (femu_slice_t *)femu_arena_alloc_aligned(arena, parts * sizeof(femu_slice_t), _Alignof(femu_slice_t));
  out->values = (femu_slice_t *)femu_arena_alloc_aligned(arena, parts * sizeof(femu_slice_t), _Alignof(femu_slice_t));
  out->count = 0U;
  if (out->names == NULL || out->values == NULL) return false;
  size_t st = 0U;
  for (size_t i = 0U; i <= query.len; i++) {
    if (i < query.len && query.ptr[i] != '&') continue;
    femu_slice_t kv = femu_slice_from_bytes(query.ptr + st, i - st);
    st = i + 1U;
    if (kv.len == 0U) continue;
    size_t eq = 0U;
    while (eq < kv.len && kv.ptr[eq] != '=') eq++;
    femu_slice_t k = femu_slice_from_bytes(kv.ptr, eq);
    femu_slice_t v = eq < kv.len ? femu_slice_from_bytes(kv.ptr + eq + 1U, kv.len - eq - 1U) : femu_slice_from_bytes(kv.ptr, 0U);
    if (!sx_escapes_ok(k) || !sx_escapes_ok(v) || !sx_decode(k, false, arena, &out->names[out->count]) ||
        !sx_decode(v, false, arena, &out->values[out->count])) {
      return false;
    }
    out->count++;
  }
  return true;
}

static bool sx_first(const femu_st_query_t *q, const char *lower, femu_slice_t *out) {
  for (size_t i = 0U; i < q->count; i++) {
    if (sx_ieq(q->names[i], lower)) {
      *out = q->values[i];
      return true;
    }
  }
  return false;
}

static int sx_cmp(femu_slice_t a, femu_slice_t b) {
  size_t n = a.len < b.len ? a.len : b.len;
  int c = n > 0U ? memcmp(a.ptr, b.ptr, n) : 0;
  if (c != 0) return c;
  return a.len < b.len ? -1 : (a.len > b.len ? 1 : 0);
}

static bool sx_is_space(uint8_t c)
  _ensures(return == (c == 32 || (c >= 9 && c <= 13)))
{ return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == 0x0BU || c == 0x0CU; }

/* `collapse_whitespace`: the words of `value` joined by one space. */
static void sx_collapsed(sx_buf_t *b, femu_slice_t value) {
  bool first = true;
  size_t i = 0U;
  while (i < value.len) {
    while (i < value.len && sx_is_space(value.ptr[i])) i++;
    size_t st = i;
    while (i < value.len && !sx_is_space(value.ptr[i])) i++;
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
  if (sx_escapes_ok(path_raw) && sx_decode(path_raw, false, arena, &decoded)) {
    sx_encode(&b, decoded, true);
  } else {
    sx_put_slice(&b, path_raw);
  }
  sx_puts(&b, "\n");
  /* Every parameter but the signature, each side encoded, sorted as (name, value) pairs. */
  size_t n = q->count;
  femu_slice_t *en = (femu_slice_t *)femu_arena_alloc_aligned(arena, (n + 1U) * sizeof(femu_slice_t), _Alignof(femu_slice_t));
  femu_slice_t *ev = (femu_slice_t *)femu_arena_alloc_aligned(arena, (n + 1U) * sizeof(femu_slice_t), _Alignof(femu_slice_t));
  if (en == NULL || ev == NULL) {
    *oom = true;
    return femu_slice_from_bytes(NULL, 0U);
  }
  size_t kept = 0U;
  for (size_t i = 0U; i < n; i++) {
    if (sx_ieq(q->names[i], "x-goog-signature") || sx_ieq(q->names[i], "x-amz-signature")) continue;
    sx_buf_t kb = {arena, NULL, 0U, 0U, false}, vb = {arena, NULL, 0U, 0U, false};
    sx_encode(&kb, q->names[i], false);
    sx_encode(&vb, q->values[i], false);
    if (kb.oom || vb.oom) {
      *oom = true;
      return femu_slice_from_bytes(NULL, 0U);
    }
    femu_slice_t k = femu_slice_from_bytes(kb.p, kb.len), v = femu_slice_from_bytes(vb.p, vb.len);
    size_t at = kept;
    while (at > 0U && (sx_cmp(en[at - 1U], k) > 0 || (sx_cmp(en[at - 1U], k) == 0 && sx_cmp(ev[at - 1U], v) > 0))) {
      en[at] = en[at - 1U];
      ev[at] = ev[at - 1U];
      at--;
    }
    en[at] = k;
    ev[at] = v;
    kept++;
  }
  for (size_t i = 0U; i < kept; i++) {
    if (i > 0U) sx_puts(&b, "&");
    sx_put_slice(&b, en[i]);
    sx_puts(&b, "=");
    sx_put_slice(&b, ev[i]);
  }
  sx_puts(&b, "\n");
  femu_slice_t payload = femu_slice_from_cstr("UNSIGNED-PAYLOAD");
  femu_slice_t signed_names = femu_slice_from_bytes(NULL, 0U);
  (void)sx_first(q, "x-goog-signedheaders", &signed_names);
  size_t st = 0U;
  for (size_t i = 0U; i <= signed_names.len; i++) {
    if (i < signed_names.len && signed_names.ptr[i] != ';') continue;
    femu_slice_t name = femu_slice_from_bytes(signed_names.ptr + st, i - st);
    st = i + 1U;
    if (name.len == 0U) continue;
    uint8_t *lower = (uint8_t *)femu_arena_alloc(arena, name.len);
    if (lower == NULL) {
      *oom = true;
      return femu_slice_from_bytes(NULL, 0U);
    }
    for (size_t k = 0U; k < name.len; k++) {
      uint8_t c = name.ptr[k];
      lower[k] = (c >= 'A' && c <= 'Z') ? (uint8_t)(c + 32U) : c;
    }
    femu_slice_t lname = femu_slice_from_bytes(lower, name.len);
    sx_put_slice(&b, lname);
    sx_puts(&b, ":");
    femu_slice_t value;
    if (h->header(h->ctx, lname, &value)) {
      if (h->strip_host_port && femu_slice_eq(lname, femu_slice_from_cstr("host"))) {
        value = femu_storage_host_without_port(value);
      }
      if (sx_ieq(lname, "x-goog-content-sha256")) payload = value;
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
  size_t start = canonical.len;
  while (start != 0U && canonical.ptr[start - 1U] != '\n') start--;
  if (start == 0U) return false;
  femu_slice_t payload = femu_slice_from_bytes(canonical.ptr + start, canonical.len - start);
  if (femu_slice_eq(payload, femu_slice_from_cstr("UNSIGNED-PAYLOAD"))) return true;
  uint8_t digest[FEMU_SHA256_DIGEST_BYTES];
  if (payload.len != 2U * sizeof(digest)) return false;
  femu_sha256(body, digest);
  for (size_t i = 0U; i < sizeof(digest); i++) {
    if (!femu_storage_hex_matches(payload.ptr[2U * i], digest[i] >> 4U) ||
        !femu_storage_hex_matches(payload.ptr[2U * i + 1U], digest[i] & 15U)) return false;
  }
  return true;
}

static femu_slice_t sx_string_to_sign(femu_slice_t date, femu_slice_t scope, femu_slice_t canonical, femu_arena_t *arena) {
  uint8_t digest[FEMU_SHA256_DIGEST_BYTES];
  femu_sha256(canonical, digest);
  static const char k_hex[] = "0123456789abcdef";
  char hex[2U * FEMU_SHA256_DIGEST_BYTES];
  for (size_t i = 0U; i < FEMU_SHA256_DIGEST_BYTES; i++) {
    hex[2U * i] = k_hex[digest[i] >> 4U];
    hex[2U * i + 1U] = k_hex[digest[i] & 0x0FU];
  }
  sx_buf_t b = {arena, NULL, 0U, 0U, false};
  sx_puts(&b, "GOOG4-RSA-SHA256\n");
  sx_put_slice(&b, date);
  sx_puts(&b, "\n");
  sx_put_slice(&b, scope);
  sx_puts(&b, "\n");
  sx_put(&b, hex, sizeof(hex));
  return b.oom ? femu_slice_from_bytes(NULL, 0U) : femu_slice_from_bytes(b.p, b.len);
}

/* `unhex`: an even, non-empty run of hex digits. */
static bool sx_unhex(femu_slice_t text, uint8_t *out, size_t cap, size_t *out_len) {
  if (text.len == 0U || (text.len % 2U) != 0U || text.len / 2U > cap) return false;
  for (size_t i = 0U; i < text.len; i += 2U) {
    int hi = sx_nibble(text.ptr[i]), lo = sx_nibble(text.ptr[i + 1U]);
    if (hi < 0 || lo < 0) return false;
    out[i / 2U] = (uint8_t)((hi << 4) | lo);
  }
  *out_len = text.len / 2U;
  return true;
}

static bool sx_verifies(const femu_storage_settings_t *keys, femu_slice_t email, femu_slice_t to_sign,
                        femu_slice_t signature) {
  bool ok = false;
  for (size_t i = 0U; i < keys->key_count; i++) {
    const femu_storage_signer_key_t *k = &keys->keys[i];
    if (k->has_email && !femu_slice_eq(femu_slice_from_bytes((const uint8_t *)k->email, k->email_len), email)) continue;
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
  if (!sx_parse_query(query_raw, arena, &q)) {
    /* A query that does not read fails closed when any name in it is the signature (`mismatch_without_signature`). */
    size_t st = 0U;
    for (size_t i = 0U; i <= query_raw.len; i++) {
      if (i < query_raw.len && query_raw.ptr[i] != '&') continue;
      femu_slice_t part = femu_slice_from_bytes(query_raw.ptr + st, i - st);
      st = i + 1U;
      size_t eq = 0U;
      while (eq < part.len && part.ptr[eq] != '=') eq++;
      femu_slice_t name = femu_slice_from_bytes(part.ptr, eq), decoded;
      if (sx_escapes_ok(name) && sx_decode(name, false, arena, &decoded) && sx_ieq(decoded, "x-goog-signature")) {
        return FEMU_ST_VERDICT_MISMATCH;
      }
    }
    return FEMU_ST_VERDICT_NOT_V4;
  }
  femu_slice_t signature_hex;
  if (!sx_first(&q, "x-goog-signature", &signature_hex)) return FEMU_ST_VERDICT_NOT_V4;
  sx_headers_t h = {header, header_ctx, false};
  bool oom = false;
  femu_slice_t canonical = sx_canonical(method, path_raw, &q, &h, arena, &oom);
  femu_slice_t algorithm = {0}, credential = femu_slice_from_bytes(NULL, 0U), date = femu_slice_from_bytes(NULL, 0U);
  bool has_algorithm = sx_first(&q, "x-goog-algorithm", &algorithm);
  bool has_credential = sx_first(&q, "x-goog-credential", &credential);
  bool has_date = sx_first(&q, "x-goog-date", &date);
  femu_slice_t scope = femu_slice_from_bytes(NULL, 0U), email = femu_slice_from_bytes(NULL, 0U);
  bool has_scope = false;
  for (size_t i = 0U; has_credential && i < credential.len; i++) {
    if (credential.ptr[i] == '/') {
      email = femu_slice_from_bytes(credential.ptr, i);
      scope = femu_slice_from_bytes(credential.ptr + i + 1U, credential.len - i - 1U);
      has_scope = true;
      break;
    }
  }
  if (oom) return FEMU_ST_VERDICT_MISMATCH;
  femu_slice_t to_sign = sx_string_to_sign(date, scope, canonical, arena);
  *string_to_sign = to_sign;
  *canonical_request = canonical;
  if (to_sign.ptr == NULL) return FEMU_ST_VERDICT_MISMATCH;
  uint8_t sig[512];
  size_t sig_len = 0U;
  if (!has_algorithm || !femu_slice_eq(algorithm, femu_slice_from_cstr("GOOG4-RSA-SHA256")) || !has_date ||
      !has_credential || !sx_unhex(signature_hex, sig, sizeof(sig), &sig_len) || !has_scope) {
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
