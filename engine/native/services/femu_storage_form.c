#include "femu_storage_form.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

#include "femu_clock.h"
#include "femu_format.h"
#include "femu_json.h"
#include "femu_storage_form_scan.h"
#include "femu_storage_form_rules.h"
#include "femu_storage_form_separators.h"
#include "femu_storage_base64_loose.h"
#include "femu_storage_part_split.h"
#include "femu_storage_requests.h"
#include "femu_storage_multipart_scan.h"
#include "femu_svc_ascii.h"

_Static_assert(FEMU_JSON_INT64 == 2 && FEMU_JSON_ARRAY == 5 && FEMU_JSON_OBJECT == 6 && FEMU_JSON_UINT64 == 7,
               "Policy condition kinds must agree with the JSON parser");

/* `storage.rs` `MAX_MULTIPART_BOUNDARY_LEN`. */
#define FEMU_ST_FORM_MAX_BOUNDARY 70U

/* --- Text helpers: Rust's `str::trim` (Unicode White_Space), `from_utf8_lossy` --- */

femu_slice_t femu_storage_form_trim(femu_slice_t s) {
  size_t start = 0U, end = s.len, n;
  while (start < end && (n = femu_storage_form_space_len(s.ptr, start, end)) > 0U) start += n;
  while (end > start) {
    size_t last = femu_storage_form_last_char_start(s.ptr, start, end);
    if (femu_storage_form_space_len(s.ptr, last, end) != end - last) break;
    end = last;
  }
  return femu_slice_from_bytes(s.ptr + start, end - start);
}

/* `String::from_utf8_lossy`: `s` itself when it is UTF-8. */
static bool form_lossy(femu_slice_t s, femu_arena_t *arena, femu_slice_t *out) {
  size_t i = 0U;
  while (i < s.len && femu_storage_form_malformed_len(s.ptr, i, s.len) == 0U) i += femu_storage_form_char_len(s.ptr[i]);
  if (i >= s.len) {
    *out = s;
    return true;
  }
  size_t capacity = form_lossy_capacity(s.len, SIZE_MAX);
  if (capacity == 0U) return false;
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, capacity);
  if (buf == NULL) return false;
  size_t n = 0U;
  i = 0U;
  while (i < s.len) {
    size_t bad = femu_storage_form_malformed_len(s.ptr, i, s.len);
    if (bad == 0U) {
      size_t step = femu_storage_form_char_len(s.ptr[i]);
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
  return femu_svc_prefix(s.ptr, s.len, (const uint8_t *)prefix, strlen(prefix));
}

static bool form_ieq(femu_slice_t a, femu_slice_t b) {
  return femu_svc_ieq(a.ptr, a.len, b.ptr, b.len);
}

/* --- multipart/form-data --- */

/* The headers of one part a form reads (`split_headers`, lower-cased names, the last of a repeated name). */
typedef struct {
  bool has_disposition, has_type;
  femu_slice_t disposition, type;
} form_headers_t;

/* `split_headers`: the headers before the first blank line and the offset of the content (0 when there is none). */
static bool form_split_headers(femu_slice_t part, femu_arena_t *arena, form_headers_t *h, size_t *content_start) {
  memset(h, 0, sizeof(*h));
  *content_start = 0U;
  size_t sep;
  size_t at = form_find(part.ptr, part.len, &sep);
  if (sep == 0U) return true;
  femu_slice_t text;
  if (!form_lossy(femu_slice_from_bytes(part.ptr, at), arena, &text)) return false;
  /* `str::lines`: split at `\n`, one trailing `\r` dropped from each line. */
  size_t p = 0U;
  while (p < text.len) {
    size_t e = femu_svc_find(text.ptr, p, text.len, '\n');
    size_t line_end = form_line_end(text.ptr, p, e);
    size_t colon = femu_svc_find(text.ptr, p, line_end, ':');
    if (colon < line_end) {
      femu_slice_t k = femu_storage_form_trim(femu_slice_from_bytes(text.ptr + p, colon - p));
      femu_slice_t v = femu_storage_form_trim(femu_slice_from_bytes(text.ptr + colon + 1U, line_end - colon - 1U));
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
    size_t e = femu_svc_find(disposition.ptr, p, disposition.len, ';');
    femu_slice_t seg = femu_storage_form_trim(femu_slice_from_bytes(disposition.ptr + p, e - p));
    if (n < seg.len && seg.ptr[n] == '=' && femu_svc_prefix(seg.ptr, seg.len, (const uint8_t *)name, n)) {
      size_t first;
      size_t last = form_trim_matches(seg.ptr, n + 1U, seg.len, '"', &first);
      *out = femu_slice_from_bytes(seg.ptr + first, last - first);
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
    size_t e = femu_svc_find(content_type.ptr, p, content_type.len, ';');
    femu_slice_t seg = femu_storage_form_trim(femu_slice_from_bytes(content_type.ptr + p, e - p));
    if (form_starts_with(seg, "boundary=")) {
      size_t first;
      size_t last = form_trim_matches(seg.ptr, 9U, seg.len, '"', &first);
      last = form_trim_matches(seg.ptr, first, last, '\'', &first);
      boundary = femu_slice_from_bytes(seg.ptr + first, last - first);
      found = true;
      break;
    }
    if (e >= content_type.len) break;
    p = e + 1U;
  }
  int boundary_kind = form_boundary_kind(found, boundary.len, FEMU_ST_FORM_MAX_BOUNDARY);
  if (boundary_kind == FORM_BOUNDARY_ABSENT) {
    size_t cap = form_text_capacity(19U, content_type.len, SIZE_MAX);
    if (cap == 0U || content_type.len > INT_MAX) return FEMU_ST_FORM_OOM;
    char *msg = (char *)femu_arena_alloc(arena, cap);
    if (msg == NULL) return FEMU_ST_FORM_OOM;
    int n = snprintf(msg, cap, "Bad content type. %.*s", (int)content_type.len, (const char *)content_type.ptr);
    if (n < 0 || (size_t)n >= cap) return FEMU_ST_FORM_OOM;
    *error = femu_slice_from_bytes((const uint8_t *)msg, (size_t)n);
    return FEMU_ST_FORM_REFUSED;
  }
  if (boundary_kind == FORM_BOUNDARY_LONG) {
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
  size_t cursor = form_find_delimiter(body.ptr, body.len, 0U, delim.ptr, delim.len);
  if (cursor == body.len) {
    *error = femu_slice_from_cstr(k_separator);
    return FEMU_ST_FORM_REFUSED;
  }
  size_t cap = 0U;
  for (size_t scan = cursor;;) {
    size_t after = scan + delim.len;
    if (femu_storage_closing_delimiter(body.ptr, after, body.len)) break;
    size_t p = form_part_start(body.ptr, after, body.len);
    size_t next = form_find_delimiter(body.ptr, body.len, p, delim.ptr, delim.len);
    if (next == body.len) {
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
  if (cap > SIZE_MAX / sizeof(femu_st_form_part_t)) return FEMU_ST_FORM_OOM;
  out->parts = (femu_st_form_part_t *)femu_arena_alloc(arena, cap * sizeof(femu_st_form_part_t));
  if (out->parts == NULL) return FEMU_ST_FORM_OOM;
  for (size_t i = 0U; i < cap; i++) {
    size_t after = cursor + delim.len;
    size_t p = form_part_start(body.ptr, after, body.len);
    size_t next = form_find_delimiter(body.ptr, body.len, p, delim.ptr, delim.len);
    size_t end = femu_storage_part_content_end(body.ptr, p, next, SIZE_MAX);
    if (end == SIZE_MAX) end = next;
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
  size_t capacity = form_text_capacity(0U, text.len, SIZE_MAX);
  if (capacity == 0U) return -1;
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, capacity);
  if (buf == NULL) return -1;
  size_t end = femu_storage_loose_end(text.ptr, text.len);
  if (end < text.len && text.ptr[end] != '=') return 0;
  size_t n = femu_storage_loose_decode(text.ptr, end, buf);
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
  size_t start = form_field_start(name.ptr, name.len);
  if (start > 0U) name = femu_slice_from_bytes(name.ptr + start, name.len - start);
  if (form_ieq(name, femu_slice_from_cstr("bucket"))) return f->bucket;
  femu_slice_t v = femu_slice_from_cstr("");
  (void)form_field(f, name, &v);
  return v;
}

static bool form_detail(femu_arena_t *arena, femu_slice_t *detail, const char *prefix, femu_slice_t text) {
  size_t plen = strlen(prefix);
  size_t capacity = form_text_capacity(plen, text.len, SIZE_MAX);
  if (capacity == 0U) return false;
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, capacity);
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
  /* The clock accepts a four-digit year, so the quotient fits a signed 64-bit second count. */
  if (form_policy_expired(now_unix, (int64_t)secs, ns % (__int128)1000000000 < 0)) return FEMU_ST_POLICY_EXPIRED;
  for (size_t i = 0U; i < conditions->u.array_val.count; i++) {
    const femu_json_val_t *cond = &conditions->u.array_val.items[i];
    int kind = form_condition_kind(cond->kind, cond->kind == FEMU_JSON_ARRAY ? cond->u.array_val.count : 0U);
    if (kind == FORM_FIELDS) {
      for (size_t m = 0U; m < cond->u.object_val.count; m++) {
        femu_slice_t name = cond->u.object_val.members[m].key;
        const femu_json_val_t *expected = cond->u.object_val.members[m].value;
        if (expected->kind != FEMU_JSON_STRING) {
          size_t doubled = name.len <= (SIZE_MAX - 32U) / 2U ? 2U * name.len + 32U : 0U;
          char *t = doubled != 0U && name.len <= INT_MAX ? (char *)femu_arena_alloc(arena, doubled) : NULL;
          if (t == NULL) return FEMU_ST_POLICY_OOM;
          *detail = femu_slice_from_cstr(
              femu_format_bounded(t, doubled, "condition %.*s is not a string", (int)name.len, (const char *)name.ptr));
          return FEMU_ST_POLICY_MALFORMED;
        }
        if (!femu_slice_eq(form_value_of(&f, name), expected->u.str_val)) {
          return form_condition_fault(FEMU_ST_POLICY_CONDITION, "", cond, arena, detail);
        }
      }
      continue;
    }
    if (kind == FORM_TRIPLE) {
      const femu_json_val_t *a = cond->u.array_val.items;
      bool strings = a[0].kind == FEMU_JSON_STRING && a[1].kind == FEMU_JSON_STRING && a[2].kind == FEMU_JSON_STRING;
      bool word = a[0].kind == FEMU_JSON_STRING;
      int op = form_operator(strings, word && form_ieq(a[0].u.str_val, femu_slice_from_cstr("eq")),
                             word && form_ieq(a[0].u.str_val, femu_slice_from_cstr("starts-with")),
                             word && form_ieq(a[0].u.str_val, femu_slice_from_cstr("content-length-range")));
      if (op == FORM_OP_EQUALS) {
        if (!femu_slice_eq(form_value_of(&f, a[1].u.str_val), a[2].u.str_val)) {
          return form_condition_fault(FEMU_ST_POLICY_CONDITION, "", cond, arena, detail);
        }
        continue;
      }
      if (op == FORM_OP_PREFIX) {
        femu_slice_t v = form_value_of(&f, a[1].u.str_val), prefix = a[2].u.str_val;
        if (!femu_svc_prefix(v.ptr, v.len, prefix.ptr, prefix.len)) {
          return form_condition_fault(FEMU_ST_POLICY_CONDITION, "", cond, arena, detail);
        }
        continue;
      }
      if (op == FORM_OP_LENGTH) {
        uint64_t bounds[2] = {0U, 0U};
        for (size_t j = 0U; j < 2U; j++) {
          const femu_json_val_t *bound = &a[j + 1U];
          if (!form_as_u64(bound->kind, bound->kind == FEMU_JSON_INT64 ? bound->u.int64_val : 0,
                           bound->kind == FEMU_JSON_UINT64 ? bound->u.uint64_val : 0U, &bounds[j])) {
            *detail = femu_slice_from_cstr("content-length-range takes two whole numbers");
            return FEMU_ST_POLICY_MALFORMED;
          }
        }
        int status = form_length_result(file_len, bounds[0], bounds[1]);
        if (status == FORM_LENGTH_OVER) return FEMU_ST_POLICY_TOO_LARGE;
        if (status == FORM_LENGTH_UNDER) return FEMU_ST_POLICY_TOO_SMALL;
        continue;
      }
    }
    return form_condition_fault(FEMU_ST_POLICY_MALFORMED, "unknown condition ", cond, arena, detail);
  }
  return FEMU_ST_POLICY_OK;
}
