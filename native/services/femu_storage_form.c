#include "femu_storage_form.h"

#include <stdio.h>
#include <string.h>

#include "femu_clock.h"
#include "femu_json.h"

/* `storage.rs` `MAX_MULTIPART_BOUNDARY_LEN`. */
#define FEMU_ST_FORM_MAX_BOUNDARY 70U

/* --- Text helpers: Rust's `str::trim` (Unicode White_Space), `from_utf8_lossy` --- */

/* The length of the White_Space character `p` begins with, 0 when it begins with something else. */
static size_t form_space_len(const uint8_t *p, size_t len) {
  if (len == 0U) return 0U;
  uint8_t b = p[0];
  if (b == ' ' || (b >= 0x09U && b <= 0x0DU)) return 1U;
  if (len >= 2U && b == 0xC2U && (p[1] == 0x85U || p[1] == 0xA0U)) return 2U;
  if (len >= 3U && b == 0xE1U && p[1] == 0x9AU && p[2] == 0x80U) return 3U; /* U+1680 */
  if (len >= 3U && b == 0xE2U && p[1] == 0x80U &&
      ((p[2] >= 0x80U && p[2] <= 0x8AU) || p[2] == 0xA8U || p[2] == 0xA9U || p[2] == 0xAFU)) {
    return 3U; /* U+2000..U+200A, U+2028, U+2029, U+202F */
  }
  if (len >= 3U && b == 0xE2U && p[1] == 0x81U && p[2] == 0x9FU) return 3U; /* U+205F */
  if (len >= 3U && b == 0xE3U && p[1] == 0x80U && p[2] == 0x80U) return 3U; /* U+3000 */
  return 0U;
}

/* The start of the last character of `p[0..len)` (`len` > 0). */
static size_t form_last_char_start(const uint8_t *p, size_t len) {
  size_t i = len - 1U;
  while (i > 0U && (p[i] & 0xC0U) == 0x80U && len - i < 4U) i--;
  return i;
}

femu_slice_t femu_storage_form_trim(femu_slice_t s) {
  size_t start = 0U, end = s.len, n;
  while (start < end && (n = form_space_len(s.ptr + start, end - start)) > 0U) start += n;
  while (end > start) {
    size_t last = form_last_char_start(s.ptr + start, end - start) + start;
    if (form_space_len(s.ptr + last, end - last) != end - last) break;
    end = last;
  }
  return femu_slice_from_bytes(s.ptr + start, end - start);
}

/* The length of the malformed part `bytes` begins with, as Rust's `Utf8Error::error_len` reports it; 0 when `bytes`
 * begins with a well-formed sequence. A sequence cut by the end is malformed to the end. */
static size_t form_malformed_len(const uint8_t *bytes, size_t len) {
  uint8_t lead = bytes[0];
  if (lead < 0x80U) return 0U;
  size_t need;
  uint8_t lo = 0x80U, hi = 0xBFU;
  if (lead >= 0xC2U && lead <= 0xDFU) {
    need = 2U;
  } else if (lead >= 0xE0U && lead <= 0xEFU) {
    need = 3U;
    if (lead == 0xE0U) lo = 0xA0U;
    if (lead == 0xEDU) hi = 0x9FU;
  } else if (lead >= 0xF0U && lead <= 0xF4U) {
    need = 4U;
    if (lead == 0xF0U) lo = 0x90U;
    if (lead == 0xF4U) hi = 0x8FU;
  } else {
    return 1U;
  }
  if (len < 2U) return 1U;
  if (bytes[1] < lo || bytes[1] > hi) return 1U;
  for (size_t i = 2U; i < need; i++) {
    if (i >= len) return i;
    if (bytes[i] < 0x80U || bytes[i] > 0xBFU) return i;
  }
  return 0U;
}

static size_t form_char_len(uint8_t lead) {
  if (lead < 0x80U) return 1U;
  if (lead < 0xE0U) return 2U;
  if (lead < 0xF0U) return 3U;
  return 4U;
}

/* `String::from_utf8_lossy`: `s` itself when it is UTF-8. */
static bool form_lossy(femu_slice_t s, femu_arena_t *arena, femu_slice_t *out) {
  size_t i = 0U;
  while (i < s.len && form_malformed_len(s.ptr + i, s.len - i) == 0U) i += form_char_len(s.ptr[i]);
  if (i >= s.len) {
    *out = s;
    return true;
  }
  if (s.len > (SIZE_MAX - 1U) / 3U) return false;
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, s.len * 3U + 1U);
  if (buf == NULL) return false;
  size_t n = 0U;
  i = 0U;
  while (i < s.len) {
    size_t bad = form_malformed_len(s.ptr + i, s.len - i);
    if (bad == 0U) {
      size_t step = form_char_len(s.ptr[i]);
      memcpy(buf + n, s.ptr + i, step);
      n += step;
      i += step;
    } else {
      buf[n++] = 0xEFU;
      buf[n++] = 0xBFU;
      buf[n++] = 0xBDU;
      i += bad;
    }
  }
  *out = femu_slice_from_bytes(buf, n);
  return true;
}

static bool form_starts_with(femu_slice_t s, const char *prefix) {
  size_t n = strlen(prefix);
  return s.len >= n && memcmp(s.ptr, prefix, n) == 0;
}

static bool form_ieq(femu_slice_t a, femu_slice_t b) {
  if (a.len != b.len) return false;
  for (size_t i = 0U; i < a.len; i++) {
    uint8_t x = a.ptr[i], y = b.ptr[i];
    if (x >= 'A' && x <= 'Z') x = (uint8_t)(x + 32U);
    if (y >= 'A' && y <= 'Z') y = (uint8_t)(y + 32U);
    if (x != y) return false;
  }
  return true;
}

/* `trim_matches(ch)`: every leading and trailing `ch` removed. */
static femu_slice_t form_trim_matches(femu_slice_t s, uint8_t ch) {
  size_t start = 0U, end = s.len;
  while (start < end && s.ptr[start] == ch) start++;
  while (end > start && s.ptr[end - 1U] == ch) end--;
  return femu_slice_from_bytes(s.ptr + start, end - start);
}

/* --- multipart/form-data --- */

/* `find_delimiter`: the first line start at or after `from` where a delimiter line begins (the delimiter followed by
 * a line break or the end, or by `--`, optional blanks and a line break or the end). */
static bool form_find_delimiter(femu_slice_t body, size_t from, femu_slice_t delim, size_t *out) {
  if (from > body.len) return false;
  for (size_t pos = from; pos + delim.len <= body.len; pos++) {
    if (pos != 0U && body.ptr[pos - 1U] != '\n') continue;
    if (memcmp(body.ptr + pos, delim.ptr, delim.len) != 0) continue;
    size_t after = pos + delim.len;
    bool line_end = after == body.len || body.ptr[after] == '\r' || body.ptr[after] == '\n';
    if (!line_end && after + 2U <= body.len && body.ptr[after] == '-' && body.ptr[after + 1U] == '-') {
      size_t q = after + 2U;
      while (q < body.len && (body.ptr[q] == ' ' || body.ptr[q] == '\t')) q++;
      line_end = q == body.len || body.ptr[q] == '\r' || body.ptr[q] == '\n';
    }
    if (line_end) {
      *out = pos;
      return true;
    }
  }
  return false;
}

static bool form_find(femu_slice_t hay, const char *needle, size_t *out) {
  size_t n = strlen(needle);
  for (size_t i = 0U; i + n <= hay.len; i++) {
    if (memcmp(hay.ptr + i, needle, n) == 0) {
      *out = i;
      return true;
    }
  }
  return false;
}

/* The headers of one part a form reads (`split_headers`, lower-cased names, the last of a repeated name). */
typedef struct {
  bool has_disposition, has_type;
  femu_slice_t disposition, type;
} form_headers_t;

/* `split_headers`: the headers before the first blank line and the offset of the content (0 when there is none). */
static bool form_split_headers(femu_slice_t part, femu_arena_t *arena, form_headers_t *h, size_t *content_start) {
  memset(h, 0, sizeof(*h));
  *content_start = 0U;
  size_t at, sep;
  if (form_find(part, "\r\n\r\n", &at)) {
    sep = 4U;
  } else if (form_find(part, "\n\n", &at)) {
    sep = 2U;
  } else {
    return true;
  }
  femu_slice_t text;
  if (!form_lossy(femu_slice_from_bytes(part.ptr, at), arena, &text)) return false;
  /* `str::lines`: split at `\n`, one trailing `\r` dropped from each line. */
  size_t p = 0U;
  while (p < text.len) {
    size_t e = p;
    while (e < text.len && text.ptr[e] != '\n') e++;
    size_t line_end = e;
    if (line_end > p && text.ptr[line_end - 1U] == '\r') line_end--;
    femu_slice_t line = femu_slice_from_bytes(text.ptr + p, line_end - p);
    const uint8_t *colon = (const uint8_t *)memchr(line.ptr, ':', line.len);
    if (colon != NULL) {
      femu_slice_t k = femu_storage_form_trim(femu_slice_from_bytes(line.ptr, (size_t)(colon - line.ptr)));
      femu_slice_t v = femu_storage_form_trim(femu_slice_from_bytes(colon + 1, line.len - (size_t)(colon - line.ptr) - 1U));
      if (form_ieq(k, femu_slice_from_cstr("content-disposition"))) {
        h->has_disposition = true;
        h->disposition = v;
      } else if (form_ieq(k, femu_slice_from_cstr("content-type"))) {
        h->has_type = true;
        h->type = v;
      }
    }
    p = e < text.len ? e + 1U : e;
  }
  *content_start = at + sep;
  return true;
}

/* A `name=` parameter of a Content-Disposition value: the first `;` segment, trimmed, that starts with it, the rest
 * with every leading and trailing `"` removed. */
static bool form_param(femu_slice_t disposition, const char *name, femu_slice_t *out) {
  size_t n = strlen(name);
  size_t p = 0U;
  for (;;) {
    size_t e = p;
    while (e < disposition.len && disposition.ptr[e] != ';') e++;
    femu_slice_t seg = femu_storage_form_trim(femu_slice_from_bytes(disposition.ptr + p, e - p));
    if (seg.len >= n + 1U && memcmp(seg.ptr, name, n) == 0 && seg.ptr[n] == '=') {
      *out = form_trim_matches(femu_slice_from_bytes(seg.ptr + n + 1U, seg.len - n - 1U), '"');
      return true;
    }
    if (e >= disposition.len) return false;
    p = e + 1U;
  }
}

femu_st_form_result_t femu_storage_parse_form_data(femu_slice_t content_type, femu_slice_t body, femu_arena_t *arena,
                                                   femu_st_form_t *out, femu_slice_t *error) {
  memset(out, 0, sizeof(*out));
  *error = femu_slice_from_cstr("");
  /* The boundary: the first `;` segment of the header, trimmed, that starts with `boundary=`. */
  femu_slice_t boundary = femu_slice_from_cstr("");
  bool found = false;
  for (size_t p = 0U;;) {
    size_t e = p;
    while (e < content_type.len && content_type.ptr[e] != ';') e++;
    femu_slice_t seg = femu_storage_form_trim(femu_slice_from_bytes(content_type.ptr + p, e - p));
    if (form_starts_with(seg, "boundary=")) {
      boundary = form_trim_matches(form_trim_matches(femu_slice_from_bytes(seg.ptr + 9U, seg.len - 9U), '"'), '\'');
      found = true;
      break;
    }
    if (e >= content_type.len) break;
    p = e + 1U;
  }
  if (!found) {
    size_t cap = content_type.len + 20U;
    char *msg = (char *)femu_arena_alloc(arena, cap);
    if (msg == NULL) return FEMU_ST_FORM_OOM;
    int n = snprintf(msg, cap, "Bad content type. %.*s", (int)content_type.len, (const char *)content_type.ptr);
    *error = femu_slice_from_bytes((const uint8_t *)msg, (size_t)n);
    return FEMU_ST_FORM_REFUSED;
  }
  if (boundary.len > FEMU_ST_FORM_MAX_BOUNDARY) {
    *error = femu_slice_from_cstr("multipart boundary is too long");
    return FEMU_ST_FORM_REFUSED;
  }
  uint8_t dbuf[2U + FEMU_ST_FORM_MAX_BOUNDARY];
  dbuf[0] = '-';
  dbuf[1] = '-';
  memcpy(dbuf + 2U, boundary.ptr, boundary.len);
  femu_slice_t delim = femu_slice_from_bytes(dbuf, 2U + boundary.len);
  static const char k_separator[] = "Failed to parse multipart part: Missing header-body separator.";

  /* `split_multipart_parts`: count first, then fill. */
  size_t cursor;
  if (!form_find_delimiter(body, 0U, delim, &cursor)) {
    *error = femu_slice_from_cstr(k_separator);
    return FEMU_ST_FORM_REFUSED;
  }
  size_t cap = 0U;
  for (size_t scan = cursor;;) {
    size_t after = scan + delim.len;
    if (after + 2U <= body.len && body.ptr[after] == '-' && body.ptr[after + 1U] == '-') break;
    size_t p = after;
    if (p < body.len && body.ptr[p] == '\r') p++;
    if (p < body.len && body.ptr[p] == '\n') p++;
    size_t next;
    if (!form_find_delimiter(body, p, delim, &next)) {
      *error = femu_slice_from_cstr(k_separator);
      return FEMU_ST_FORM_REFUSED;
    }
    cap++;
    scan = next;
  }
  if (cap == 0U) {
    *error = femu_slice_from_cstr(k_separator);
    return FEMU_ST_FORM_REFUSED;
  }
  out->parts = (femu_st_form_part_t *)femu_arena_alloc(arena, cap * sizeof(femu_st_form_part_t));
  if (out->parts == NULL) return FEMU_ST_FORM_OOM;
  for (size_t i = 0U; i < cap; i++) {
    size_t after = cursor + delim.len;
    size_t p = after;
    if (p < body.len && body.ptr[p] == '\r') p++;
    if (p < body.len && body.ptr[p] == '\n') p++;
    size_t next = p;
    (void)form_find_delimiter(body, p, delim, &next);
    size_t end = next;
    if (end - p >= 2U && body.ptr[end - 2U] == '\r' && body.ptr[end - 1U] == '\n') {
      end -= 2U;
    } else if (end - p >= 1U && body.ptr[end - 1U] == '\n') {
      end -= 1U;
    }
    femu_slice_t part = femu_slice_from_bytes(body.ptr + p, end - p);
    form_headers_t h;
    size_t content_start;
    if (!form_split_headers(part, arena, &h, &content_start)) return FEMU_ST_FORM_OOM;
    femu_slice_t content = femu_slice_from_bytes(part.ptr + content_start, part.len - content_start);
    femu_slice_t disposition = h.has_disposition ? h.disposition : femu_slice_from_cstr("");
    femu_st_form_part_t *fp = &out->parts[out->count];
    memset(fp, 0, sizeof(*fp));
    if (!form_param(disposition, "name", &fp->name)) {
      *error = femu_slice_from_cstr(
          "Failed to parse multipart form-data. Missing 'name' in Content-Disposition header.");
      return FEMU_ST_FORM_REFUSED;
    }
    femu_slice_t filename;
    if (form_param(disposition, "filename", &filename)) {
      fp->file = true;
      fp->value = content;
      fp->has_content_type = h.has_type;
      fp->content_type = h.type;
    } else if (!form_lossy(content, arena, &fp->value)) {
      return FEMU_ST_FORM_OOM;
    }
    out->count++;
    cursor = next;
  }
  return FEMU_ST_FORM_OK;
}

/* --- The policy document --- */

/* `decode_base64`: standard or URL-safe, padded or not; reading stops at the first `=`. 1: decoded, 0: not base64,
 * -1: out of memory. */
static int form_decode_base64(femu_slice_t text, femu_arena_t *arena, femu_slice_t *out) {
  text = femu_storage_form_trim(text);
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, text.len + 1U);
  if (buf == NULL) return -1;
  size_t n = 0U;
  uint32_t acc = 0U;
  unsigned bits = 0U;
  for (size_t i = 0U; i < text.len; i++) {
    uint8_t c = text.ptr[i], v;
    if (c >= 'A' && c <= 'Z') v = (uint8_t)(c - 'A');
    else if (c >= 'a' && c <= 'z') v = (uint8_t)(c - 'a' + 26);
    else if (c >= '0' && c <= '9') v = (uint8_t)(c - '0' + 52);
    else if (c == '+' || c == '-') v = 62U;
    else if (c == '/' || c == '_') v = 63U;
    else if (c == '=') break;
    else return 0;
    acc = (acc << 6U) | v;
    bits += 6U;
    if (bits >= 8U) {
      bits -= 8U;
      buf[n++] = (uint8_t)((acc >> bits) & 0xFFU);
    }
  }
  *out = femu_slice_from_bytes(buf, n);
  return 1;
}

typedef struct {
  const femu_slice_t *names, *values;
  size_t count;
  femu_slice_t bucket;
} form_fields_t;

/* `field(name)`: the first field whose name equals `name` ignoring ASCII case. */
static bool form_field(const form_fields_t *f, femu_slice_t name, femu_slice_t *out) {
  for (size_t i = 0U; i < f->count; i++) {
    if (form_ieq(f->names[i], name)) {
      *out = f->values[i];
      return true;
    }
  }
  return false;
}

/* `value_of`: the bucket for `bucket` / `$bucket`, else the field (empty when the form lacks it). */
static femu_slice_t form_value_of(const form_fields_t *f, femu_slice_t name) {
  if (name.len > 0U && name.ptr[0] == '$') name = femu_slice_from_bytes(name.ptr + 1U, name.len - 1U);
  if (form_ieq(name, femu_slice_from_cstr("bucket"))) return f->bucket;
  femu_slice_t v = femu_slice_from_cstr("");
  (void)form_field(f, name, &v);
  return v;
}

static bool form_detail(femu_arena_t *arena, femu_slice_t *detail, const char *prefix, femu_slice_t text) {
  size_t plen = strlen(prefix);
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, plen + text.len + 1U);
  if (buf == NULL) return false;
  memcpy(buf, prefix, plen);
  if (text.len > 0U) memcpy(buf + plen, text.ptr, text.len);
  *detail = femu_slice_from_bytes(buf, plen + text.len);
  return true;
}

/* The condition as serde_json writes it, after `prefix`. */
static femu_st_policy_t form_condition_fault(femu_st_policy_t fault, const char *prefix, const femu_json_val_t *cond,
                                             femu_arena_t *arena, femu_slice_t *detail) {
  femu_slice_t text;
  if (femu_json_write(cond, arena, &text) != FEMU_JSON_OK || !form_detail(arena, detail, prefix, text)) {
    return FEMU_ST_POLICY_OOM;
  }
  return fault;
}

static bool form_as_u64(const femu_json_val_t *v, uint64_t *out) {
  if (v->kind == FEMU_JSON_UINT64) {
    *out = v->u.uint64_val;
    return true;
  }
  if (v->kind == FEMU_JSON_INT64 && v->u.int64_val >= 0) {
    *out = (uint64_t)v->u.int64_val;
    return true;
  }
  return false;
}

static bool form_slice_eq(femu_slice_t a, femu_slice_t b) {
  return a.len == b.len && (a.len == 0U || memcmp(a.ptr, b.ptr, a.len) == 0);
}

femu_st_policy_t femu_storage_check_post_policy(const femu_slice_t *names, const femu_slice_t *values, size_t count,
                                                femu_slice_t bucket, uint64_t file_len, int64_t now_unix,
                                                femu_arena_t *arena, femu_slice_t *detail) {
  *detail = femu_slice_from_cstr("");
  form_fields_t f = {names, values, count, bucket};
  femu_slice_t policy, ignored;
  if (!form_field(&f, femu_slice_from_cstr("policy"), &policy) ||
      !(form_field(&f, femu_slice_from_cstr("x-goog-signature"), &ignored) ||
        form_field(&f, femu_slice_from_cstr("signature"), &ignored))) {
    return FEMU_ST_POLICY_UNSIGNED;
  }
  femu_slice_t decoded;
  int b64 = form_decode_base64(policy, arena, &decoded);
  if (b64 < 0) return FEMU_ST_POLICY_OOM;
  if (b64 == 0) {
    *detail = femu_slice_from_cstr("the policy is not base64");
    return FEMU_ST_POLICY_MALFORMED;
  }
  femu_json_val_t doc;
  femu_json_parse_opts_t opts = {128U, false};
  femu_json_err_t jerr = decoded.len == 0U ? FEMU_JSON_ERR_EOF : femu_json_parse_unsigned(decoded, arena, opts, &doc);
  if (jerr == FEMU_JSON_ERR_OOM) return FEMU_ST_POLICY_OOM;
  if (jerr != FEMU_JSON_OK) {
    *detail = femu_slice_from_cstr("the policy is not JSON");
    return FEMU_ST_POLICY_MALFORMED;
  }
  if (doc.kind != FEMU_JSON_OBJECT) {
    *detail = femu_slice_from_cstr("the policy is not an object");
    return FEMU_ST_POLICY_MALFORMED;
  }
  const femu_json_val_t *exp = femu_json_object_get(&doc, femu_slice_from_cstr("expiration"));
  femu_i128_t expiration;
  if (exp == NULL || exp->kind != FEMU_JSON_STRING ||
      femu_parse_rfc3339(exp->u.str_val, &expiration, NULL) != FEMU_CLOCK_OK) {
    *detail = femu_slice_from_cstr("the policy has no valid expiration");
    return FEMU_ST_POLICY_MALFORMED;
  }
  const femu_json_val_t *conditions = femu_json_object_get(&doc, femu_slice_from_cstr("conditions"));
  if (conditions == NULL || conditions->kind != FEMU_JSON_ARRAY) {
    *detail = femu_slice_from_cstr("the policy has no conditions");
    return FEMU_ST_POLICY_MALFORMED;
  }
  __int128 ns = femu_i128_to_native(expiration);
  __int128 secs = ns / (__int128)1000000000;
  if (ns % (__int128)1000000000 < 0) secs--;
  if ((__int128)now_unix > secs) return FEMU_ST_POLICY_EXPIRED;
  for (size_t i = 0U; i < conditions->u.array_val.count; i++) {
    const femu_json_val_t *cond = &conditions->u.array_val.items[i];
    if (cond->kind == FEMU_JSON_OBJECT) {
      for (size_t m = 0U; m < cond->u.object_val.count; m++) {
        femu_slice_t name = cond->u.object_val.members[m].key;
        const femu_json_val_t *expected = cond->u.object_val.members[m].value;
        if (expected->kind != FEMU_JSON_STRING) {
          uint8_t *t = (uint8_t *)femu_arena_alloc(arena, name.len + 32U);
          if (t == NULL) return FEMU_ST_POLICY_OOM;
          int n = snprintf((char *)t, name.len + 32U, "condition %.*s is not a string", (int)name.len,
                           (const char *)name.ptr);
          *detail = femu_slice_from_bytes(t, (size_t)n);
          return FEMU_ST_POLICY_MALFORMED;
        }
        if (!form_slice_eq(form_value_of(&f, name), expected->u.str_val)) {
          return form_condition_fault(FEMU_ST_POLICY_CONDITION, "", cond, arena, detail);
        }
      }
      continue;
    }
    if (cond->kind == FEMU_JSON_ARRAY && cond->u.array_val.count == 3U) {
      const femu_json_val_t *a = cond->u.array_val.items;
      bool strings = a[0].kind == FEMU_JSON_STRING && a[1].kind == FEMU_JSON_STRING && a[2].kind == FEMU_JSON_STRING;
      if (strings && form_ieq(a[0].u.str_val, femu_slice_from_cstr("eq"))) {
        if (!form_slice_eq(form_value_of(&f, a[1].u.str_val), a[2].u.str_val)) {
          return form_condition_fault(FEMU_ST_POLICY_CONDITION, "", cond, arena, detail);
        }
        continue;
      }
      if (strings && form_ieq(a[0].u.str_val, femu_slice_from_cstr("starts-with"))) {
        femu_slice_t v = form_value_of(&f, a[1].u.str_val), prefix = a[2].u.str_val;
        if (!(v.len >= prefix.len && (prefix.len == 0U || memcmp(v.ptr, prefix.ptr, prefix.len) == 0))) {
          return form_condition_fault(FEMU_ST_POLICY_CONDITION, "", cond, arena, detail);
        }
        continue;
      }
      if (a[0].kind == FEMU_JSON_STRING && form_ieq(a[0].u.str_val, femu_slice_from_cstr("content-length-range"))) {
        uint64_t min, max;
        if (!form_as_u64(&a[1], &min) || !form_as_u64(&a[2], &max)) {
          *detail = femu_slice_from_cstr("content-length-range takes two whole numbers");
          return FEMU_ST_POLICY_MALFORMED;
        }
        if (file_len > max) return FEMU_ST_POLICY_TOO_LARGE;
        if (file_len < min) return FEMU_ST_POLICY_TOO_SMALL;
        continue;
      }
    }
    return form_condition_fault(FEMU_ST_POLICY_MALFORMED, "unknown condition ", cond, arena, detail);
  }
  return FEMU_ST_POLICY_OK;
}
