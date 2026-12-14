#include "femu_functions_pal.h"
#include "femu_fn_schedule_retry.h"

#ifndef C2PULSE

#include "femu_functions.h"
#include "femu_fn_database.h"
#include "femu_calendar_zone.h"
#include "femu_functions_task_lookup.h"
#include "femu_fn_schedule_limits.h"

#include <ctype.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_arena.h"
#include "femu_json.h"
#include "femu_tzdb_bundle.h"

static void fn_set_err(char *err_buf, size_t err_cap, const char *fmt, ...) {
  if (!err_buf || err_cap == 0U) {
    return;
  }
  va_list ap;
  va_start(ap, fmt);
  (void)vsnprintf(err_buf, err_cap, fmt, ap);
  va_end(ap);
}

static void fn_copy_cstr(char *dst, size_t dst_cap, const char *src, size_t src_len) {
  if (!dst || dst_cap == 0U) {
    return;
  }
  size_t n = src_len < (dst_cap - 1U) ? src_len : (dst_cap - 1U);
  if (n > 0U && src) {
#ifdef CBMC_LINK_FUNCTIONS_C
    for (size_t i = 0U; i < n; i++) {
      dst[i] = src[i];
    }
#else
    memcpy(dst, src, n);
#endif
  }
  dst[n] = '\0';
}

/* `b` is always a lowercase ASCII literal keyword. */
static bool fn_ascii_ieq_n(const char *a, size_t a_len, const char *b) {
  size_t b_len = strlen(b);
  if (a_len != b_len) {
    return false;
  }
  for (size_t i = 0U; i < a_len; i++) {
    unsigned char ca = (unsigned char)a[i];
    if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca - 'A' + 'a');
    if (ca != (unsigned char)b[i]) return false;
  }
  return true;
}

/* Euclidean floor division / modulo for positive `b > 0`. */
static int64_t fn_div_euclid_i64(int64_t a, int64_t b) {
  int64_t q = a / b;
  int64_t r = a % b;
  if (r < 0) {
    q -= 1;
  }
  return q;
}

static int64_t fn_rem_euclid_i64(int64_t a, int64_t b) {
  int64_t r = a % b;
  if (r < 0) {
    r += b;
  }
  return r;
}

/* =========================================================================
 * 1. Firestore Document Trigger PathPattern (`fireemu-core-functions/src/pattern.rs`)
 * ========================================================================= */

static bool fn_is_capture_ident_char(uint8_t c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

bool femu_fn_pattern_parse(const char *raw,
                           size_t raw_len,
                           femu_fn_pattern_t *out,
                           char *err_buf,
                           size_t err_cap) {
  if (!out) {
    return false;
  }
  memset(out, 0, sizeof(*out));
  if (!raw) {
    fn_set_err(err_buf, err_cap, "pattern has an empty segment");
    return false;
  }
  if (raw_len > 0U && memchr(raw, '\0', raw_len) != NULL) {
    fn_set_err(err_buf, err_cap, "pattern contains embedded NUL byte");
    return false;
  }

  size_t start = 0U;
  size_t end = raw_len;
  while (start < end && raw[start] == '/') start++;
  while (end > start && raw[end - 1U] == '/') end--;
  if (start == end) {
    fn_set_err(err_buf, err_cap, "pattern has an empty segment");
    return false;
  }

  size_t pos = start;
  while (pos < end) {
    if (out->seg_count >= FEMU_FN_MAX_PATTERN_SEGS) {
      fn_set_err(err_buf, err_cap, "pattern exceeds maximum segment count");
      return false;
    }
    size_t slash = pos;
    while (slash < end && raw[slash] != '/') slash++;
    size_t seg_len = slash - pos;
    const char *seg_ptr = raw + pos;
    bool is_last = (slash == end);

    if (seg_len == 0U) {
      fn_set_err(err_buf, err_cap, "pattern has an empty segment");
      return false;
    }

    femu_fn_pattern_seg_t *dst = &out->segs[out->seg_count];
    if (seg_len == 1U && seg_ptr[0] == '*') {
      dst->kind = FEMU_FN_SEG_SINGLE_WILDCARD;
      dst->text[0] = '\0';
    } else if (seg_len == 2U && seg_ptr[0] == '*' && seg_ptr[1] == '*') {
      if (!is_last) {
        fn_set_err(err_buf, err_cap, "a multi-segment wildcard must be the last segment");
        return false;
      }
      dst->kind = FEMU_FN_SEG_MULTI_WILDCARD;
      dst->text[0] = '\0';
      out->ends_with_multi = true;
    } else if (seg_ptr[0] == '{') {
      if (seg_len < 3U || seg_ptr[seg_len - 1U] != '}') {
        fn_set_err(err_buf, err_cap, "malformed capture \"%.*s\"", (int)seg_len, seg_ptr);
        return false;
      }
      const char *inner = seg_ptr + 1U;
      size_t inner_len = seg_len - 2U;
      const char *eq = memchr(inner, '=', inner_len);
      size_t name_len = inner_len;
      bool is_multi = false;
      if (eq) {
        name_len = (size_t)(eq - inner);
        size_t rhs_len = inner_len - name_len - 1U;
        const char *rhs = eq + 1U;
        if (rhs_len == 2U && rhs[0] == '*' && rhs[1] == '*') {
          is_multi = true;
        } else {
          fn_set_err(err_buf, err_cap, "malformed capture \"%.*s\"", (int)seg_len, seg_ptr);
          return false;
        }
      }
      if (name_len == 0U || name_len >= sizeof(dst->text)) {
        fn_set_err(err_buf, err_cap, "malformed capture \"%.*s\"", (int)seg_len, seg_ptr);
        return false;
      }
      for (size_t k = 0U; k < name_len; k++) {
        if (!fn_is_capture_ident_char((uint8_t)inner[k])) {
          fn_set_err(err_buf, err_cap, "malformed capture \"%.*s\"", (int)seg_len, seg_ptr);
          return false;
        }
      }
      for (uint32_t prev = 0U; prev < out->seg_count; prev++) {
        if ((out->segs[prev].kind == FEMU_FN_SEG_CAPTURE ||
             out->segs[prev].kind == FEMU_FN_SEG_MULTI_CAPTURE) &&
            strlen(out->segs[prev].text) == name_len &&
            memcmp(out->segs[prev].text, inner, name_len) == 0) {
          fn_set_err(err_buf, err_cap, "capture \"%.*s\" appears twice", (int)name_len, inner);
          return false;
        }
      }
      if (is_multi && !is_last) {
        fn_set_err(err_buf, err_cap, "a multi-segment wildcard must be the last segment");
        return false;
      }
      dst->kind = is_multi ? FEMU_FN_SEG_MULTI_CAPTURE : FEMU_FN_SEG_CAPTURE;
      fn_copy_cstr(dst->text, sizeof(dst->text), inner, name_len);
      if (is_multi) {
        out->ends_with_multi = true;
      }
    } else {
      if (seg_len >= sizeof(dst->text)) {
        fn_set_err(err_buf, err_cap, "pattern literal segment too long");
        return false;
      }
      dst->kind = FEMU_FN_SEG_LITERAL;
      fn_copy_cstr(dst->text, sizeof(dst->text), seg_ptr, seg_len);
    }

    out->seg_count++;
    if (slash == end) {
      break;
    }
    pos = slash + 1U;
    if (pos == end) {
      fn_set_err(err_buf, err_cap, "pattern has an empty segment");
      return false;
    }
  }
  return true;
}

bool femu_fn_pattern_is_document(const femu_fn_pattern_t *pat) {
  if (!pat) {
    return false;
  }
  return femu_fn_is_doc_pattern_arity(pat->seg_count, pat->ends_with_multi);
}

bool femu_fn_pattern_match(const femu_fn_pattern_t *pat,
                           const char *doc_path,
                           size_t doc_path_len,
                           femu_fn_captures_t *out_caps) {
  if (out_caps) {
    out_caps->count = 0U;
  }
  if (!pat || pat->seg_count == 0U || !doc_path) {
    return false;
  }
  if (doc_path_len > 0U && memchr(doc_path, '\0', doc_path_len) != NULL) {
    return false;
  }

  size_t start = 0U;
  size_t end = doc_path_len;
  while (start < end && doc_path[start] == '/') start++;
  while (end > start && doc_path[end - 1U] == '/') end--;

  /* Stream segments directly from `doc_path[start..end]` with zero fixed segment-count limit,
   * matching `path.trim_matches('/').split('/')` in `pattern.rs` (`""` -> 1 empty segment). */
  bool has_part = true;
  size_t cur_pos = start;

  for (uint32_t s = 0U; s < pat->seg_count; s++) {
    const femu_fn_pattern_seg_t *seg = &pat->segs[s];
    switch (seg->kind) {
      case FEMU_FN_SEG_MULTI_WILDCARD:
        return true;

      case FEMU_FN_SEG_MULTI_CAPTURE: {
        if (out_caps) {
          if (out_caps->count >= FEMU_FN_MAX_PATTERN_CAPTURES) return false;
          femu_fn_capture_pair_t *pair = &out_caps->items[out_caps->count++];
          fn_copy_cstr(pair->name, sizeof(pair->name), seg->text, strlen(seg->text));
          if (has_part && start < end) {
            pair->value_ptr = doc_path + cur_pos;
            pair->value_len = end - cur_pos;
          } else {
            pair->value_ptr = "";
            pair->value_len = 0U;
          }
        }
        return true;
      }

      case FEMU_FN_SEG_LITERAL:
      case FEMU_FN_SEG_SINGLE_WILDCARD:
      case FEMU_FN_SEG_CAPTURE: {
        if (!has_part) return false;
        const char *part_ptr = "";
        size_t part_len = 0U;
        if (start == end) {
          has_part = false;
        } else {
          size_t slash = cur_pos;
          while (slash < end && doc_path[slash] != '/') slash++;
          part_ptr = doc_path + cur_pos;
          part_len = slash - cur_pos;
          if (slash == end) {
            has_part = false;
          } else {
            cur_pos = slash + 1U;
          }
        }

        if (seg->kind == FEMU_FN_SEG_LITERAL) {
          size_t lit_len = strlen(seg->text);
          if (part_len != lit_len || (lit_len > 0U && memcmp(part_ptr, seg->text, lit_len) != 0)) {
            return false;
          }
        } else if (seg->kind == FEMU_FN_SEG_CAPTURE && out_caps) {
          if (out_caps->count >= FEMU_FN_MAX_PATTERN_CAPTURES) return false;
          femu_fn_capture_pair_t *pair = &out_caps->items[out_caps->count++];
          fn_copy_cstr(pair->name, sizeof(pair->name), seg->text, strlen(seg->text));
          pair->value_ptr = part_ptr;
          pair->value_len = part_len;
        }
        break;
      }
    }
  }

  return !has_part;
}

/* =========================================================================
 * 2. Dotenv & User Environment Loader (`fireemu-core-functions/src/env.rs`)
 * ========================================================================= */

static const char *const k_reserved_keys[19] = {
    "FIREBASE_CONFIG",
    "CLOUD_RUNTIME_CONFIG",
    "EVENTARC_CLOUD_EVENT_SOURCE",
    "ENTRY_POINT",
    "GCP_PROJECT",
    "GCLOUD_PROJECT",
    "GOOGLE_CLOUD_PROJECT",
    "FUNCTION_TRIGGER_TYPE",
    "FUNCTION_NAME",
    "FUNCTION_MEMORY_MB",
    "FUNCTION_TIMEOUT_SEC",
    "FUNCTION_IDENTITY",
    "FUNCTION_REGION",
    "FUNCTION_TARGET",
    "FUNCTION_SIGNATURE_TYPE",
    "K_SERVICE",
    "K_REVISION",
    "PORT",
    "K_CONFIGURATION",
};

static const char *const k_reserved_prefixes[4] = {
    "X_GOOGLE_",
    "FIREBASE_",
    "EXT_",
    "KIT_",
};

static const char *const k_reserved_prefix_allowlist[3] = {
    "FIREBASE_SECRET_REF_",
    "EXT_MIGRATED_SYSTEM_",
    "EXT_SELECTED_EVENTS",
};

void femu_fn_env_init(femu_fn_env_t *env) {
  if (!env) return;
  env->count = 0U;
  env->cap = 0U;
  env->entries = NULL;
}

void femu_fn_env_destroy(femu_fn_env_t *env) {
  if (!env) return;
  for (size_t i = 0U; i < env->count; i++) {
    free(env->entries[i].key);
    free(env->entries[i].value);
  }
  free(env->entries);
  env->entries = NULL;
  env->count = 0U;
  env->cap = 0U;
}

bool femu_fn_env_validate_user_key(const char *key,
                                   size_t key_len,
                                   char *err_buf,
                                   size_t err_cap) {
  if (!key || key_len > UINT32_MAX) {
    fn_set_err(err_buf, err_cap, "Key is empty or too long.");
    return false;
  }
  for (size_t i = 0U; i < 19U; i++) {
    size_t rlen = strlen(k_reserved_keys[i]);
    if (key_len == rlen && memcmp(key, k_reserved_keys[i], rlen) == 0) {
      fn_set_err(err_buf, err_cap, "Key %.*s is reserved for internal use.", (int)key_len, key);
      return false;
    }
  }
  if (!femu_fn_dotenv_user_key_shaped((const uint8_t *)key, (uint32_t)key_len)) {
    fn_set_err(err_buf,
               err_cap,
               "Key %.*s must start with an uppercase ASCII letter or underscore, and then consist of uppercase ASCII letters, digits, and underscores.",
               (int)key_len,
               key);
    return false;
  }

  bool has_reserved_prefix = false;
  for (size_t i = 0U; i < 4U; i++) {
    size_t plen = strlen(k_reserved_prefixes[i]);
    if (key_len >= plen && memcmp(key, k_reserved_prefixes[i], plen) == 0) {
      has_reserved_prefix = true;
      break;
    }
  }
  bool in_allowlist_prefix = false;
  for (size_t i = 0U; i < 3U; i++) {
    size_t alen = strlen(k_reserved_prefix_allowlist[i]);
    if (key_len >= alen && memcmp(key, k_reserved_prefix_allowlist[i], alen) == 0) {
      in_allowlist_prefix = true;
      if (key_len == alen) {
        fn_set_err(err_buf,
                   err_cap,
                   "Key %.*s is a known prefix with an empty suffix",
                   (int)key_len,
                   key);
        return false;
      }
      break;
    }
  }
  if (has_reserved_prefix && !in_allowlist_prefix) {
    fn_set_err(err_buf,
               err_cap,
               "Key %.*s starts with a reserved prefix (X_GOOGLE_ FIREBASE_ EXT_ KIT_)",
               (int)key_len,
               key);
    return false;
  }
  return true;
}

bool femu_fn_env_set(femu_fn_env_t *env,
                     const char *key,
                     size_t key_len,
                     const char *val,
                     size_t val_len,
                     bool is_secret) {
  if (!env || !key || key_len == 0U) return false;
  char *vcopy = (char *)malloc(val_len + 1U);
  if (!vcopy) return false;
  if (val_len > 0U && val) memcpy(vcopy, val, val_len);
  vcopy[val_len] = '\0';

  for (size_t i = 0U; i < env->count; i++) {
    if (strlen(env->entries[i].key) == key_len &&
        memcmp(env->entries[i].key, key, key_len) == 0) {
      free(env->entries[i].value);
      env->entries[i].value = vcopy;
      env->entries[i].is_secret = is_secret;
      return true;
    }
  }

  if (env->count == env->cap) {
    size_t new_cap = env->cap == 0U ? 16U : env->cap * 2U;
    femu_fn_env_entry_t * grown =
        (femu_fn_env_entry_t *)realloc(env->entries, new_cap * sizeof(femu_fn_env_entry_t));
    if (!grown) {
      free(vcopy);
      return false;
    }
    env->entries = grown;
    env->cap = new_cap;
  }
  char *kcopy = (char *)malloc(key_len + 1U);
  if (!kcopy) {
    free(vcopy);
    return false;
  }
  memcpy(kcopy, key, key_len);
  kcopy[key_len] = '\0';

  env->entries[env->count].key = kcopy;
  env->entries[env->count].value = vcopy;
  env->entries[env->count].is_secret = is_secret;
  env->count++;
  return true;
}

const char *femu_fn_env_get(const femu_fn_env_t *env, const char *key) {
  if (!env || !key) return NULL;
  for (size_t i = 0U; i < env->count; i++) {
    if (strcmp(env->entries[i].key, key) == 0) {
      return env->entries[i].value;
    }
  }
  return NULL;
}

static bool fn_is_dotenv_ws(char c) {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

static size_t fn_dotenv_space_at(const char *value, size_t available) {
  return femu_fn_dotenv_space_width((uint8_t)value[0],
                                    available >= 2U ? (uint8_t)value[1] : 0U,
                                    available >= 3U ? (uint8_t)value[2] : 0U);
}

static bool fn_is_dotenv_key_byte(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
         c == '_' || c == '.' || c == '/';
}

static bool fn_find_closing_quote(const char *s, size_t len, char quote, size_t *out_idx) {
  size_t i = 0U;
  while (i < len) {
    if (s[i] == '\\') {
      i += 2U;
      continue;
    }
    if (s[i] == quote) {
      *out_idx = i;
      return true;
    }
    i++;
  }
  return false;
}

static char *fn_unescape_dotenv_val(const char *raw, size_t len, char quote, size_t *out_len) {
  char *buf = (char *)malloc(len + 1U);
  if (!buf) return NULL;
  if (quote == '\'') {
    if (len > 0U) memcpy(buf, raw, len);
    buf[len] = '\0';
    *out_len = len;
    return buf;
  }
  size_t w = 0U;
  for (size_t i = 0U; i < len; i++) {
    if (raw[i] != '\\') {
      buf[w++] = raw[i];
      continue;
    }
    if (i + 1U >= len) {
      buf[w++] = '\\';
      break;
    }
    char esc = raw[++i];
    switch (esc) {
      case 'n': buf[w++] = '\n'; break;
      case 'r': buf[w++] = '\r'; break;
      case 't': buf[w++] = '\t'; break;
      case 'v': buf[w++] = '\v'; break;
      case '\\':
      case '\'':
      case '"':
        buf[w++] = esc;
        break;
      default:
        buf[w++] = '\\';
        buf[w++] = esc;
        break;
    }
  }
  buf[w] = '\0';
  *out_len = w;
  return buf;
}

bool femu_fn_dotenv_parse(const char *content,
                          size_t content_len,
                          bool validate_keys,
                          bool is_secret,
                          femu_fn_env_t *io_env,
                          char *err_buf,
                          size_t err_cap) {
  if (!io_env || (!content && content_len > 0U)) {
    return false;
  }
  if (content_len > 0U && memchr(content, '\0', content_len) != NULL) {
    fn_set_err(err_buf, err_cap, "Invalid dotenv file: embedded NUL byte");
    return false;
  }

  /* Normalize CRLF and bare CR to LF (`env.rs:141`). */
  char *norm = (char *)malloc(content_len + 1U);
  if (!norm) {
    fn_set_err(err_buf, err_cap, "out of memory");
    return false;
  }
  size_t nlen = 0U;
  for (size_t i = 0U; i < content_len; i++) {
    if (content[i] == '\r') {
      if (i + 1U < content_len && content[i + 1U] == '\n') {
        i++;
      }
      norm[nlen++] = '\n';
    } else {
      norm[nlen++] = content[i];
    }
  }
  norm[nlen] = '\0';

  femu_fn_env_t staged;
  femu_fn_env_init(&staged);

  size_t pos = 0U;
  while (pos < nlen) {
    size_t nl = pos;
    while (nl < nlen && norm[nl] != '\n') nl++;
    const char *line = norm + pos;
    size_t line_len = nl - pos;
    pos = (nl < nlen) ? (nl + 1U) : nlen;

    size_t l = 0U;
    size_t r = line_len;
    while (l < r && fn_is_dotenv_ws(line[l])) l++;
    while (r > l && fn_is_dotenv_ws(line[r - 1U])) r--;
    if (l == r || line[l] == '#') {
      continue;
    }

    const char *assign = line + l;
    size_t assign_len = r - l;
    if (assign_len > 7U && memcmp(assign, "export ", 7U) == 0) {
      assign += 7U;
      assign_len -= 7U;
      while (assign_len > 0U && fn_is_dotenv_ws(assign[0])) {
        assign++;
        assign_len--;
      }
    }

    const char *eq = memchr(assign, '=', assign_len);
    if (!eq) {
      fn_set_err(err_buf, err_cap, "Invalid dotenv file, error on lines: %.*s", (int)(r - l), line + l);
      femu_fn_env_destroy(&staged);
      free(norm);
      return false;
    }

    size_t k_end = (size_t)(eq - assign);
    while (k_end > 0U && fn_is_dotenv_ws(assign[k_end - 1U])) k_end--;
    if (k_end == 0U) {
      fn_set_err(err_buf, err_cap, "Invalid dotenv file, error on lines: %.*s", (int)(r - l), line + l);
      femu_fn_env_destroy(&staged);
      free(norm);
      return false;
    }
    for (size_t k = 0U; k < k_end; k++) {
      if (!fn_is_dotenv_key_byte(assign[k])) {
        fn_set_err(err_buf, err_cap, "Invalid dotenv file, error on lines: %.*s", (int)(r - l), line + l);
        femu_fn_env_destroy(&staged);
        free(norm);
        return false;
      }
    }

    /* Value starts on original `line` after `=`, trimming leading horizontal whitespace (`env.rs:169`). */
    size_t eq_in_line = (size_t)((eq - line) + 1);
    while (eq_in_line < line_len &&
           (line[eq_in_line] == ' ' || line[eq_in_line] == '\t' ||
            line[eq_in_line] == '\v' || line[eq_in_line] == '\f')) {
      eq_in_line++;
    }
    const char *head = line + eq_in_line;
    size_t head_len = line_len - eq_in_line;

    if (head_len > 0U && (head[0] == '\'' || head[0] == '"')) {
      char quote = head[0];
      const char *body = head + 1U;
      size_t body_len = head_len - 1U;
      size_t close_idx = 0U;
      if (fn_find_closing_quote(body, body_len, quote, &close_idx)) {
        size_t ulen = 0U;
        char *uval = fn_unescape_dotenv_val(body, close_idx, quote, &ulen);
        if (!uval || !femu_fn_env_set(&staged, assign, k_end, uval, ulen, is_secret)) {
          free(uval);
          femu_fn_env_destroy(&staged);
          free(norm);
          return false;
        }
        free(uval);
      } else {
        /* Multi-line quoted value (`env.rs:193-210`). */
        size_t cap = body_len + 64U;
        char *acc = (char *)malloc(cap);
        if (!acc) {
          femu_fn_env_destroy(&staged);
          free(norm);
          return false;
        }
        memcpy(acc, body, body_len);
        size_t alen = body_len;

        while (pos < nlen) {
          size_t nl2 = pos;
          while (nl2 < nlen && norm[nl2] != '\n') nl2++;
          const char *next_line = norm + pos;
          size_t next_len = nl2 - pos;
          pos = (nl2 < nlen) ? (nl2 + 1U) : nlen;

          if (alen + 1U + next_len + 1U > cap) {
            cap = (alen + next_len + 64U) * 2U;
            char *g = (char *)realloc(acc, cap);
            if (!g) {
              free(acc);
              femu_fn_env_destroy(&staged);
              free(norm);
              return false;
            }
            acc = g;
          }
          acc[alen++] = '\n';
          size_t c2 = 0U;
          if (fn_find_closing_quote(next_line, next_len, quote, &c2)) {
            memcpy(acc + alen, next_line, c2);
            alen += c2;
            break;
          }
          memcpy(acc + alen, next_line, next_len);
          alen += next_len;
        }
        size_t ulen = 0U;
        char *uval = fn_unescape_dotenv_val(acc, alen, quote, &ulen);
        free(acc);
        if (!uval || !femu_fn_env_set(&staged, assign, k_end, uval, ulen, is_secret)) {
          free(uval);
          femu_fn_env_destroy(&staged);
          free(norm);
          return false;
        }
        free(uval);
      }
    } else {
      const char *hash = memchr(head, '#', head_len);
      size_t v_end = hash ? (size_t)(hash - head) : head_len;
      size_t v_start = 0U;
      while (v_start < v_end) {
        size_t width = fn_dotenv_space_at(head + v_start, v_end - v_start);
        if (width == 0U) break;
        v_start += width;
      }
      while (v_start < v_end) {
        size_t width = 1U;
        while (width <= 3U && width <= v_end - v_start &&
               fn_dotenv_space_at(head + v_end - width, width) != width) width++;
        if (width > 3U || width > v_end - v_start) break;
        v_end -= width;
      }
      if (!femu_fn_env_set(&staged, assign, k_end, head + v_start, v_end - v_start, is_secret)) {
        femu_fn_env_destroy(&staged);
        free(norm);
        return false;
      }
    }
  }
  free(norm);

  if (validate_keys) {
    char kerr[256];
    for (size_t i = 0U; i < staged.count; i++) {
      if (!femu_fn_env_validate_user_key(
              staged.entries[i].key, strlen(staged.entries[i].key), kerr, sizeof(kerr))) {
        fn_set_err(err_buf,
                   err_cap,
                   "Validation failed: Failed to validate key %s: %s",
                   staged.entries[i].key,
                   kerr);
        femu_fn_env_destroy(&staged);
        return false;
      }
    }
  }

  for (size_t i = 0U; i < staged.count; i++) {
    if (!femu_fn_env_set(io_env,
                         staged.entries[i].key,
                         strlen(staged.entries[i].key),
                         staged.entries[i].value,
                         strlen(staged.entries[i].value),
                         staged.entries[i].is_secret)) {
      femu_fn_env_destroy(&staged);
      return false;
    }
  }
  femu_fn_env_destroy(&staged);
  return true;
}

static bool fn_read_optional_file(const char *path, char **out_buf, size_t *out_len, bool *out_exists) {
  *out_buf = NULL;
  *out_len = 0U;
  *out_exists = false;
  FILE *fp = fopen(path, "rb");
  if (!fp) {
    return true;
  }
  *out_exists = true;
  if (fseek(fp, 0L, SEEK_END) != 0) {
    fclose(fp);
    return false;
  }
  long sz = ftell(fp);
  if (sz < 0 || (uint64_t)sz > (4ULL * 1024ULL * 1024ULL)) {
    fclose(fp);
    return false;
  }
  rewind(fp);
  char *buf = (char *)malloc((size_t)sz + 1U);
  if (!buf) {
    fclose(fp);
    return false;
  }
  size_t got = sz > 0 ? fread(buf, 1U, (size_t)sz, fp) : 0U;
  fclose(fp);
  if (got != (size_t)sz) {
    free(buf);
    return false;
  }
  buf[got] = '\0';
  *out_buf = buf;
  *out_len = got;
  return true;
}

bool femu_fn_dotenv_load_dir(const char *functions_dir,
                             const char *project_id,
                             femu_fn_env_t *out_env,
                             char *err_buf,
                             size_t err_cap) {
  if (!functions_dir || !out_env) return false;
  femu_fn_env_init(out_env);

  char proj_file[256];
  proj_file[0] = '\0';
  if (project_id && project_id[0] != '\0') {
    (void)snprintf(proj_file, sizeof(proj_file), ".env.%s", project_id);
  }

  const char *files[4] = {".env", proj_file[0] ? proj_file : NULL, ".env.local", ".secret.local"};
  bool is_secret_flags[4] = {false, false, false, true};

  for (size_t i = 0U; i < 4U; i++) {
    if (!files[i]) continue;
    char full_path[1024];
    (void)snprintf(full_path, sizeof(full_path), "%s/%s", functions_dir, files[i]);
    char *data = NULL;
    size_t dlen = 0U;
    bool exists = false;
    if (!fn_read_optional_file(full_path, &data, &dlen, &exists)) {
      fn_set_err(err_buf, err_cap, "failed reading %s", full_path);
      femu_fn_env_destroy(out_env);
      return false;
    }
    if (!exists) continue;
    bool ok = femu_fn_dotenv_parse(data, dlen, true, is_secret_flags[i], out_env, err_buf, err_cap);
    free(data);
    if (!ok) {
      femu_fn_env_destroy(out_env);
      return false;
    }
  }

  /* Optional `.runtimeconfig.json` -> `CLOUD_RUNTIME_CONFIG` */
  char rc_path[1024];
  (void)snprintf(rc_path, sizeof(rc_path), "%s/.runtimeconfig.json", functions_dir);
  char *rc_data = NULL;
  size_t rc_len = 0U;
  bool rc_exists = false;
  if (fn_read_optional_file(rc_path, &rc_data, &rc_len, &rc_exists) && rc_exists) {
    if (rc_len > 0U && memchr(rc_data, '\0', rc_len) != NULL) {
      free(rc_data);
      fn_set_err(err_buf, err_cap, "Invalid .runtimeconfig.json: embedded NUL byte");
      femu_fn_env_destroy(out_env);
      return false;
    }
    /* Match `functions.rs:2686-2698`: validate & compact-serialize `.runtimeconfig.json`;
     * if invalid JSON, leave `CLOUD_RUNTIME_CONFIG` unset rather than injecting raw text. */
    femu_arena_t rc_arena;
    if (femu_arena_init(&rc_arena, rc_len + 4096U)) {
      femu_json_val_t rc_val;
      femu_slice_t rc_compact;
      if (femu_json_parse(femu_slice_from_bytes((const uint8_t *)rc_data, rc_len), &rc_arena, &rc_val) ==
              FEMU_JSON_OK &&
          femu_json_write(&rc_val, &rc_arena, &rc_compact) == FEMU_JSON_OK) {
        (void)femu_fn_env_set(out_env,
                              "CLOUD_RUNTIME_CONFIG",
                              strlen("CLOUD_RUNTIME_CONFIG"),
                              (const char *)rc_compact.ptr,
                              rc_compact.len,
                              false);
      }
      femu_arena_destroy(&rc_arena);
    }
    free(rc_data);
  }
  return true;
}

/* =========================================================================
 * 3. 5-Field Unix Cron + App Engine Groc Schedule (`fireemu-core-functions/src/cron.rs`)
 * ========================================================================= */

static const char *const k_cron_months_short[12] = {
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"};
static const char *const k_cron_months_full[12] = {
    "january", "february", "march",     "april",   "may",      "june",
    "july",    "august",   "september", "october", "november", "december"};
static const char *const k_cron_days_short[7] = {"sun", "mon", "tue", "wed", "thu", "fri", "sat"};
static const char *const k_cron_days_full[7] = {
    "sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"};
static const char *const k_groc_ordinals_short[5] = {"1st", "2nd", "3rd", "4th", "5th"};
static const char *const k_groc_ordinals_full[5] = {"first", "second", "third", "fourth", "fifth"};

bool femu_fn_tz_fixed_offset_seconds(const char *tz, int32_t *out_offset_sec) {
  if (!out_offset_sec) return false;
  if (!tz || tz[0] == '\0') {
    *out_offset_sec = 0;
    return true;
  }
  if (strcmp(tz, "UTC") == 0 || strcmp(tz, "Etc/UTC") == 0 ||
      strcmp(tz, "GMT") == 0 || strcmp(tz, "Etc/GMT") == 0) {
    *out_offset_sec = 0;
    return true;
  }
  if (strcmp(tz, "Asia/Tokyo") == 0 || strcmp(tz, "Asia/Seoul") == 0 || strcmp(tz, "Japan") == 0) {
    *out_offset_sec = 32400;
    return true;
  }
  if (strcmp(tz, "Asia/Shanghai") == 0 || strcmp(tz, "Asia/Singapore") == 0 ||
      strcmp(tz, "Asia/Hong_Kong") == 0 || strcmp(tz, "Asia/Taipei") == 0 ||
      strcmp(tz, "Asia/Kuala_Lumpur") == 0) {
    *out_offset_sec = 28800;
    return true;
  }
  if (strcmp(tz, "Asia/Bangkok") == 0 || strcmp(tz, "Asia/Jakarta") == 0 ||
      strcmp(tz, "Asia/Ho_Chi_Minh") == 0) {
    *out_offset_sec = 25200;
    return true;
  }
  if (strcmp(tz, "Asia/Kolkata") == 0 || strcmp(tz, "Asia/Calcutta") == 0) {
    *out_offset_sec = 19800;
    return true;
  }
  if (strcmp(tz, "Asia/Dubai") == 0) {
    *out_offset_sec = 14400;
    return true;
  }
  if (strcmp(tz, "Africa/Johannesburg") == 0) {
    *out_offset_sec = 7200;
    return true;
  }
  if (strcmp(tz, "Africa/Lagos") == 0) {
    *out_offset_sec = 3600;
    return true;
  }
  if (strcmp(tz, "Africa/Nairobi") == 0 || strcmp(tz, "Asia/Riyadh") == 0) {
    *out_offset_sec = 10800;
    return true;
  }
  if (strcmp(tz, "America/Phoenix") == 0) {
    *out_offset_sec = -25200;
    return true;
  }
  if (strcmp(tz, "Pacific/Honolulu") == 0) {
    *out_offset_sec = -36000;
    return true;
  }
  return false;
}

static bool fn_parse_u32_strict(const char *s, size_t len, uint32_t *out_v) {
  if (len == 0U || len > 9U) return false;
  uint32_t acc = 0U;
  for (size_t i = 0U; i < len; i++) {
    if (s[i] < '0' || s[i] > '9') return false;
    acc = acc * 10U + (uint32_t)(s[i] - '0');
  }
  *out_v = acc;
  return true;
}

static bool fn_cron_parse_val(const char *s,
                              size_t len,
                              const char *const *names,
                              size_t names_count,
                              uint32_t base,
                              uint32_t *out_v) {
  if (fn_parse_u32_strict(s, len, out_v)) {
    return true;
  }
  for (size_t i = 0U; i < names_count; i++) {
    if (fn_ascii_ieq_n(s, len, names[i])) {
      *out_v = base + (uint32_t)i;
      return true;
    }
  }
  return false;
}

static bool fn_cron_parse_field(const char *s,
                                size_t len,
                                uint32_t min_v,
                                uint32_t max_v,
                                const char *const *names,
                                size_t names_count,
                                uint64_t *out_mask,
                                bool *out_restricted) {
  if (len == 0U) return false;
  uint64_t mask = 0ULL;
  bool restricted = false;

  size_t pos = 0U;
  while (pos <= len) {
    size_t comma = pos;
    while (comma < len && s[comma] != ',') comma++;
    const char *item = s + pos;
    size_t item_len = comma - pos;
    if (item_len == 0U) return false;

    const char *slash = memchr(item, '/', item_len);
    const char *range_ptr = item;
    size_t range_len = item_len;
    uint32_t step = 1U;
    if (slash) {
      range_len = (size_t)(slash - item);
      if (!fn_parse_u32_strict(slash + 1U, item_len - range_len - 1U, &step) || step == 0U) {
        return false;
      }
    }

    uint32_t lo = 0U;
    uint32_t hi = 0U;
    if (range_len == 1U && range_ptr[0] == '*') {
      lo = min_v;
      hi = max_v;
      if (step > 1U) restricted = true;
    } else {
      const char *dash = memchr(range_ptr, '-', range_len);
      restricted = true;
      if (dash) {
        size_t a_len = (size_t)(dash - range_ptr);
        size_t b_len = range_len - a_len - 1U;
        if (!fn_cron_parse_val(range_ptr, a_len, names, names_count, min_v, &lo) ||
            !fn_cron_parse_val(dash + 1U, b_len, names, names_count, min_v, &hi)) {
          return false;
        }
      } else {
        uint32_t v = 0U;
        if (!fn_cron_parse_val(range_ptr, range_len, names, names_count, min_v, &v)) {
          return false;
        }
        lo = v;
        hi = (step > 1U) ? max_v : v;
      }
    }

    if (lo < min_v || hi > max_v || lo > hi) {
      return false;
    }
    for (uint32_t v = lo; v <= hi; v += step) {
      mask |= (1ULL << v);
      if (hi - v < step) break;
    }

    if (comma == len) break;
    pos = comma + 1U;
  }

  *out_mask = mask;
  *out_restricted = restricted;
  return true;
}

static uint32_t fn_split_ws_words(const char *s,
                                  size_t len,
                                  const char **out_ptrs,
                                  size_t *out_lens,
                                  uint32_t max_words) {
  uint32_t count = 0U;
  size_t i = 0U;
  while (i < len) {
    while (i < len && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) i++;
    if (i >= len) break;
    size_t start = i;
    while (i < len && s[i] != ' ' && s[i] != '\t' && s[i] != '\n' && s[i] != '\r') i++;
    if (count < max_words) {
      out_ptrs[count] = s + start;
      out_lens[count] = i - start;
    }
    count++;
  }
  return count;
}

static bool fn_parse_groc_time(const char *s, size_t len, uint8_t *out_hour, uint8_t *out_min) {
  const char *colon = memchr(s, ':', len);
  if (!colon) return false;
  size_t h_len = (size_t)(colon - s);
  size_t m_len = len - h_len - 1U;
  if ((h_len != 1U && h_len != 2U) || m_len != 2U) return false;
  uint32_t h = 0U;
  uint32_t m = 0U;
  if (!fn_parse_u32_strict(s, h_len, &h) || !fn_parse_u32_strict(colon + 1U, m_len, &m)) {
    return false;
  }
  if (h >= 24U || m >= 60U) return false;
  *out_hour = (uint8_t)h;
  *out_min = (uint8_t)m;
  return true;
}

static bool fn_parse_name_list(const char *s,
                               size_t len,
                               const char *const *short_names,
                               const char *const *long_names,
                               size_t count,
                               uint32_t base,
                               uint64_t *out_mask) {
  if (len == 0U) return false;
  uint64_t mask = 0ULL;
  size_t pos = 0U;
  while (pos <= len) {
    size_t comma = pos;
    while (comma < len && s[comma] != ',') comma++;
    const char *w = s + pos;
    size_t wlen = comma - pos;
    if (wlen == 0U) return false;
    bool found = false;
    for (size_t i = 0U; i < count; i++) {
      if (fn_ascii_ieq_n(w, wlen, short_names[i]) || fn_ascii_ieq_n(w, wlen, long_names[i])) {
        mask |= (1ULL << (base + (uint32_t)i));
        found = true;
        break;
      }
    }
    if (!found) return false;
    if (comma == len) break;
    pos = comma + 1U;
  }
  *out_mask = mask;
  return true;
}

/* --- RFC 8536 TZif v1/v2/v3 Binary Loader & POSIX.1-2017 TZ Footer Engine --- */

typedef enum {
  FN_POSIX_RULE_NONE = 0,
  FN_POSIX_RULE_MWD = 1,    /* `Mm.w.d` */
  FN_POSIX_RULE_JULIAN = 2, /* `Jn` (`1..365`, no Feb 29) */
  FN_POSIX_RULE_DOY0 = 3    /* `n` (`0..365`, counts Feb 29) */
} fn_posix_rule_kind_t;

typedef struct {
  fn_posix_rule_kind_t kind;
  uint16_t month;
  uint16_t week;
  uint16_t dow;
  uint16_t day;
  int32_t time_sec; /* local wall seconds from 00:00 (default 7200 = 02:00) */
} fn_posix_trans_t;

struct femu_fn_tzif_zone {
  char name[128];
  uint32_t timecnt;
  uint32_t typecnt;
  int64_t *trans_times;
  uint8_t *trans_types;
  int32_t *type_utoff;
  int32_t initial_utoff;
  bool has_posix_footer;
  bool posix_has_dst;
  int32_t posix_std_sec;
  int32_t posix_dst_sec;
  fn_posix_trans_t posix_start;
  fn_posix_trans_t posix_end;
  struct femu_fn_tzif_zone *next;
};

#ifndef CBMC_LINK_FUNCTIONS_C
static femu_fn_tzif_zone_t *g_tzif_cache_head = NULL;

static uint32_t fn_read_be32_u(const uint8_t *p) {
  return ((uint32_t)p[0] << 24U) | ((uint32_t)p[1] << 16U) | ((uint32_t)p[2] << 8U) | (uint32_t)p[3];
}

static int32_t fn_read_be32_s(const uint8_t *p) {
  uint32_t u = fn_read_be32_u(p);
  int32_t s;
  memcpy(&s, &u, sizeof(s));
  return s;
}

static int64_t fn_read_be64_s(const uint8_t *p) {
  uint64_t u = ((uint64_t)fn_read_be32_u(p) << 32U) | (uint64_t)fn_read_be32_u(p + 4U);
  int64_t s;
  memcpy(&s, &u, sizeof(s));
  return s;
}

static const char *fn_skip_posix_tz_name(const char *p) {
  if (*p == '<') {
    p++;
    const char *start = p;
    while (*p && *p != '>') p++;
    if (*p != '>' || p == start) return NULL;
    return p + 1;
  }
  const char *start = p;
  while ((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z')) p++;
  if ((size_t)(p - start) < 1U) return NULL;
  return p;
}

static const char *fn_parse_posix_hms(const char *p, bool allow_large_hours, int32_t *out_sec) {
  int sign = 1;
  if (*p == '+') {
    p++;
  } else if (*p == '-') {
    sign = -1;
    p++;
  }
  if (*p < '0' || *p > '9') return NULL;
  int32_t hh = 0;
  int digits = 0;
  while (*p >= '0' && *p <= '9' && digits < 4) {
    hh = hh * 10 + (*p - '0');
    p++;
    digits++;
  }
  int32_t max_h = allow_large_hours ? 167 : 24;
  if (hh > max_h) return NULL;
  int32_t mm = 0;
  int32_t ss = 0;
  if (*p == ':') {
    p++;
    if (p[0] < '0' || p[0] > '9' || p[1] < '0' || p[1] > '9') return NULL;
    mm = (p[0] - '0') * 10 + (p[1] - '0');
    if (mm > 59) return NULL;
    p += 2;
    if (*p == ':') {
      p++;
      if (p[0] < '0' || p[0] > '9' || p[1] < '0' || p[1] > '9') return NULL;
      ss = (p[0] - '0') * 10 + (p[1] - '0');
      if (ss > 59) return NULL;
      p += 2;
    }
  }
  *out_sec = sign * (hh * 3600 + mm * 60 + ss);
  return p;
}

static const char *fn_parse_posix_rule_item(const char *p, fn_posix_trans_t *out) {
  memset(out, 0, sizeof(*out));
  out->time_sec = 7200; /* default 02:00:00 */
  if (*p == 'M') {
    p++;
    uint32_t m = 0U, w = 0U, d = 0U;
    if (*p < '0' || *p > '9') return NULL;
    while (*p >= '0' && *p <= '9') { m = m * 10U + (uint32_t)(*p++ - '0'); }
    if (*p != '.' || m < 1U || m > 12U) return NULL;
    p++;
    if (*p < '1' || *p > '5') return NULL;
    w = (uint32_t)(*p++ - '0');
    if (*p != '.') return NULL;
    p++;
    if (*p < '0' || *p > '6') return NULL;
    d = (uint32_t)(*p++ - '0');
    out->kind = FN_POSIX_RULE_MWD;
    out->month = (uint16_t)m;
    out->week = (uint16_t)w;
    out->dow = (uint16_t)d;
  } else if (*p == 'J') {
    p++;
    uint32_t n = 0U;
    if (*p < '0' || *p > '9') return NULL;
    while (*p >= '0' && *p <= '9' && n <= 400U) { n = n * 10U + (uint32_t)(*p++ - '0'); }
    if (n < 1U || n > 365U) return NULL;
    out->kind = FN_POSIX_RULE_JULIAN;
    out->day = (uint16_t)n;
  } else if (*p >= '0' && *p <= '9') {
    uint32_t n = 0U;
    while (*p >= '0' && *p <= '9' && n <= 400U) { n = n * 10U + (uint32_t)(*p++ - '0'); }
    if (n > 365U) return NULL;
    out->kind = FN_POSIX_RULE_DOY0;
    out->day = (uint16_t)n;
  } else {
    return NULL;
  }
  if (*p == '/') {
    p++;
    p = fn_parse_posix_hms(p, true, &out->time_sec);
    if (!p) return NULL;
  }
  return p;
}

static bool fn_parse_posix_tz_footer(const char *footer, femu_fn_tzif_zone_t *z) {
  if (!footer || footer[0] == '\0') return false;
  const char *p = fn_skip_posix_tz_name(footer);
  if (!p) return false;
  int32_t west_std = 0;
  p = fn_parse_posix_hms(p, false, &west_std);
  if (!p) return false;
  z->posix_std_sec = -west_std;
  if (*p == '\0') {
    z->has_posix_footer = true;
    z->posix_has_dst = false;
    z->posix_dst_sec = z->posix_std_sec;
    return true;
  }
  p = fn_skip_posix_tz_name(p);
  if (!p) return false;
  int32_t dst_east = z->posix_std_sec + 3600;
  if (*p != ',' && *p != '\0') {
    int32_t west_dst = 0;
    p = fn_parse_posix_hms(p, false, &west_dst);
    if (!p) return false;
    dst_east = -west_dst;
  }
  if (*p != ',') return false;
  p++;
  p = fn_parse_posix_rule_item(p, &z->posix_start);
  if (!p || *p != ',') return false;
  p++;
  p = fn_parse_posix_rule_item(p, &z->posix_end);
  if (!p || *p != '\0') return false;
  z->has_posix_footer = true;
  z->posix_has_dst = true;
  z->posix_dst_sec = dst_east;
  return true;
}

/* Zones come only from the bundled database (femu_tzdb_bundle.c), looked up by exact name, so a
 * schedule evaluates the same on every host. `Factory` names no place and is refused. */
static femu_fn_tzif_zone_t *fn_tzif_zone_from_bytes(const char *tz, const uint8_t *buf, size_t total);

static const femu_fn_tzif_zone_t *fn_load_iana_tzif_zone(const char *tz) {
  if (!tz || tz[0] == '\0' || strcmp(tz, "Factory") == 0) return NULL;
  for (const femu_fn_tzif_zone_t *it = g_tzif_cache_head; it != NULL; it = it->next) {
    if (strcmp(it->name, tz) == 0) return it;
  }

  const uint8_t *buf = NULL;
  size_t total = 0U;
  if (!femu_tzdb_lookup(tz, &buf, &total)) return NULL;
  femu_fn_tzif_zone_t *z = fn_tzif_zone_from_bytes(tz, buf, total);
  if (z == NULL) return NULL;
  z->next = g_tzif_cache_head;
  g_tzif_cache_head = z;
  return z;
}

/* Parses and discards: the zones the scheduler uses come only from the bundled database. */
bool femu_fn_tzif_bytes_usable(const char *name, const uint8_t *buf, size_t total) {
  if (name == NULL || buf == NULL) return false;
  femu_fn_tzif_zone_t *z = fn_tzif_zone_from_bytes(name, buf, total);
  if (z == NULL) return false;
  free(z->type_utoff);
  free(z->trans_times);
  free(z->trans_types);
  free(z);
  return true;
}

/* Reads no byte past `total`: the 44-byte header is checked before any of it is read. The zone is the
 * caller's (not interned). */
static femu_fn_tzif_zone_t *fn_tzif_zone_from_bytes(const char *tz, const uint8_t *buf, size_t total) {
  if (total < 44U) return NULL;
  if (memcmp(buf, "TZif", 4U) != 0) {
    return NULL;
  }
  uint8_t ver = buf[4];
  uint32_t v1_isut = fn_read_be32_u(buf + 20U);
  uint32_t v1_isstd = fn_read_be32_u(buf + 24U);
  uint32_t v1_leap = fn_read_be32_u(buf + 28U);
  uint32_t v1_time = fn_read_be32_u(buf + 32U);
  uint32_t v1_type = fn_read_be32_u(buf + 36U);
  uint32_t v1_char = fn_read_be32_u(buf + 40U);
  if (v1_type == 0U || v1_type > 512U || v1_time > 8192U || v1_char > 16384U ||
      v1_leap > 512U || v1_isstd > v1_type || v1_isut > v1_type) {
    return NULL;
  }
  size_t v1_data = (size_t)v1_time * 5U + (size_t)v1_type * 6U + (size_t)v1_char +
                   (size_t)v1_leap * 8U + (size_t)v1_isstd + (size_t)v1_isut;
  if (44U + v1_data > total) {
    return NULL;
  }

  bool is_v2 = (ver == '2' || ver == '3' || ver == '4') && (44U + v1_data + 44U <= total) &&
               (memcmp(buf + 44U + v1_data, "TZif", 4U) == 0);
  size_t hdr_off = is_v2 ? (44U + v1_data) : 0U;
  uint32_t isutcnt = fn_read_be32_u(buf + hdr_off + 20U);
  uint32_t isstdcnt = fn_read_be32_u(buf + hdr_off + 24U);
  uint32_t leapcnt = fn_read_be32_u(buf + hdr_off + 28U);
  uint32_t timecnt = fn_read_be32_u(buf + hdr_off + 32U);
  uint32_t typecnt = fn_read_be32_u(buf + hdr_off + 36U);
  uint32_t charcnt = fn_read_be32_u(buf + hdr_off + 40U);
  if (typecnt == 0U || typecnt > 512U || timecnt > 8192U || charcnt > 16384U ||
      leapcnt > 512U || isstdcnt > typecnt || isutcnt > typecnt) {
    return NULL;
  }
  size_t tsize = is_v2 ? 8U : 4U;
  size_t lsize = is_v2 ? 12U : 8U;
  size_t data_off = hdr_off + 44U;
  size_t block_len = (size_t)timecnt * (tsize + 1U) + (size_t)typecnt * 6U + (size_t)charcnt +
                     (size_t)leapcnt * lsize + (size_t)isstdcnt + (size_t)isutcnt;
  if (data_off + block_len > total) {
    return NULL;
  }

  femu_fn_tzif_zone_t *z = (femu_fn_tzif_zone_t *)calloc(1U, sizeof(femu_fn_tzif_zone_t));
  if (!z) {
    return NULL;
  }
  fn_copy_cstr(z->name, sizeof(z->name), tz, strlen(tz));
  z->timecnt = timecnt;
  z->typecnt = typecnt;
  if (timecnt > 0U) {
    z->trans_times = (int64_t *)malloc((size_t)timecnt * sizeof(int64_t));
    z->trans_types = (uint8_t *)malloc((size_t)timecnt);
    if (!z->trans_times || !z->trans_types) {
      free(z->trans_times);
      free(z->trans_types);
      free(z);
      return NULL;
    }
  }
  z->type_utoff = (int32_t *)malloc((size_t)typecnt * sizeof(int32_t));
  if (!z->type_utoff) {
    free(z->trans_times);
    free(z->trans_types);
    free(z);
    return NULL;
  }

  const uint8_t *p_times = buf + data_off;
  const uint8_t *p_types = p_times + (size_t)timecnt * tsize;
  const uint8_t *p_ttinfo = p_types + (size_t)timecnt;

  for (uint32_t i = 0U; i < timecnt; i++) {
    z->trans_times[i] = is_v2 ? fn_read_be64_s(p_times + (size_t)i * 8U)
                              : (int64_t)fn_read_be32_s(p_times + (size_t)i * 4U);
    if (p_types[i] >= typecnt) {
      free(z->type_utoff);
      free(z->trans_times);
      free(z->trans_types);
      free(z);
      return NULL;
    }
    z->trans_types[i] = p_types[i];
  }

  bool found_init_std = false;
  for (uint32_t t = 0U; t < typecnt; t++) {
    int32_t utoff = fn_read_be32_s(p_ttinfo + (size_t)t * 6U);
    uint8_t isdst = p_ttinfo[(size_t)t * 6U + 4U];
    z->type_utoff[t] = utoff;
    if (!found_init_std && isdst == 0U) {
      z->initial_utoff = utoff;
      found_init_std = true;
    }
  }
  if (!found_init_std) {
    z->initial_utoff = z->type_utoff[0];
  }

  if (is_v2 && data_off + block_len < total) {
    const uint8_t *f_start = buf + data_off + block_len;
    size_t f_rem = total - (data_off + block_len);
    if (f_rem >= 2U && f_start[0] == '\n') {
      const uint8_t *nl2 = (const uint8_t *)memchr(f_start + 1U, '\n', f_rem - 1U);
      if (nl2 && (size_t)(nl2 - (f_start + 1U)) < 128U) {
        char f_cstr[128];
        size_t flen = (size_t)(nl2 - (f_start + 1U));
        memcpy(f_cstr, f_start + 1U, flen);
        f_cstr[flen] = '\0';
        if (flen > 0U) {
          (void)fn_parse_posix_tz_footer(f_cstr, z);
        }
      }
    }
  }

  return z;
}
#endif /* !CBMC_LINK_FUNCTIONS_C */

static bool fn_resolve_tz_rules(const char *tz,
                                femu_fn_tz_rule_t *out_rule,
                                int32_t *out_std_sec,
                                const femu_fn_tzif_zone_t **out_zone) {
  *out_zone = NULL;
  if (!tz || tz[0] == '\0') {
    *out_rule = FEMU_FN_TZ_RULE_FIXED;
    *out_std_sec = 0;
    return true;
  }
  if (strcmp(tz, "Factory") == 0) {
    return false;
  }
#ifndef CBMC_LINK_FUNCTIONS_C
  const femu_fn_tzif_zone_t *z = fn_load_iana_tzif_zone(tz);
  if (z != NULL) {
    *out_rule = FEMU_FN_TZ_RULE_TZIF;
    *out_std_sec = z->initial_utoff;
    *out_zone = z;
    return true;
  }
#endif
  int32_t fixed = 0;
  if (femu_fn_tz_fixed_offset_seconds(tz, &fixed)) {
    *out_rule = FEMU_FN_TZ_RULE_FIXED;
    *out_std_sec = fixed;
    return true;
  }
  return false;
}

bool femu_fn_schedule_parse(const char *expr,
                            const char *tz_opt,
                            femu_fn_schedule_t *out,
                            char *err_buf,
                            size_t err_cap) {
  if (!expr || !out) return false;
  memset(out, 0, sizeof(*out));

  femu_fn_tz_rule_t tz_rule = FEMU_FN_TZ_RULE_FIXED;
  int32_t tz_std = 0;
  const femu_fn_tzif_zone_t *tz_zone = NULL;
  if (tz_opt && tz_opt[0] != '\0') {
    if (!fn_resolve_tz_rules(tz_opt, &tz_rule, &tz_std, &tz_zone)) {
      fn_set_err(err_buf, err_cap, "unknown time zone \"%s\"", tz_opt);
      return false;
    }
    fn_copy_cstr(out->tz_name, sizeof(out->tz_name), tz_opt, strlen(tz_opt));
  } else {
    fn_copy_cstr(out->tz_name, sizeof(out->tz_name), "UTC", 3U);
  }
  out->tz_rule = tz_rule;
  out->tz_offset_sec = tz_std;
  out->tz_dst_offset_sec = tz_std;
  out->tz_zone = tz_zone;

  size_t len = strlen(expr);
  while (len > 0U && fn_is_dotenv_ws(expr[0])) {
    expr++;
    len--;
  }
  while (len > 0U && fn_is_dotenv_ws(expr[len - 1U])) {
    len--;
  }
  if (len == 0U) {
    fn_set_err(err_buf, err_cap, "unrecognised schedule \"\"");
    return false;
  }

  const char *w_ptrs[8];
  size_t w_lens[8];
  uint32_t w_count = fn_split_ws_words(expr, len, w_ptrs, w_lens, 8U);

  /* 1. App Engine interval: `every minute` or `every N minutes|mins|minute|hours|hour` */
  if (w_count == 2U && fn_ascii_ieq_n(w_ptrs[0], w_lens[0], "every") &&
      fn_ascii_ieq_n(w_ptrs[1], w_lens[1], "minute")) {
    out->kind = FEMU_FN_SCHED_INTERVAL;
    out->interval_ms = 60000ULL;
    return true;
  }
  if (w_count == 3U && fn_ascii_ieq_n(w_ptrs[0], w_lens[0], "every")) {
    uint32_t n = 0U;
    if (fn_parse_u32_strict(w_ptrs[1], w_lens[1], &n)) {
      if ((fn_ascii_ieq_n(w_ptrs[2], w_lens[2], "minutes") ||
           fn_ascii_ieq_n(w_ptrs[2], w_lens[2], "mins") ||
           fn_ascii_ieq_n(w_ptrs[2], w_lens[2], "minute"))) {
        if (n >= 1U && n <= 1440U) {
          out->kind = FEMU_FN_SCHED_INTERVAL;
          out->interval_ms = (uint64_t)n * 60000ULL;
          return true;
        }
        fn_set_err(err_buf, err_cap, "unrecognised schedule \"%.*s\"", (int)len, expr);
        return false;
      }
      if (fn_ascii_ieq_n(w_ptrs[2], w_lens[2], "hours") ||
          fn_ascii_ieq_n(w_ptrs[2], w_lens[2], "hour")) {
        if (n >= 1U) {
          out->kind = FEMU_FN_SCHED_INTERVAL;
          out->interval_ms = (uint64_t)n * 3600000ULL;
          return true;
        }
        fn_set_err(err_buf, err_cap, "unrecognised schedule \"%.*s\"", (int)len, expr);
        return false;
      }
    }
  }

  /* 2. Groc ordinal-weekday: `1st,3rd friday [of month|quarter|jan,jul] H:MM` (`cron.rs:745-781`) */
  if (w_count >= 1U) {
    size_t head_len = 0U;
    while (head_len < w_lens[0] && w_ptrs[0][head_len] != ',') head_len++;
    bool starts_with_ordinal = false;
    for (size_t i = 0U; i < 5U; i++) {
      if (fn_ascii_ieq_n(w_ptrs[0], head_len, k_groc_ordinals_short[i]) ||
          fn_ascii_ieq_n(w_ptrs[0], head_len, k_groc_ordinals_full[i])) {
        starts_with_ordinal = true;
        break;
      }
    }
    if (starts_with_ordinal) {
      const char *time_ptr = NULL;
      size_t time_len = 0U;
      uint64_t months_mask = 0x1FFEULL; /* bits 1..12 */
      if (w_count == 3U) {
        time_ptr = w_ptrs[2];
        time_len = w_lens[2];
      } else if (w_count == 5U && fn_ascii_ieq_n(w_ptrs[2], w_lens[2], "of")) {
        if (fn_ascii_ieq_n(w_ptrs[3], w_lens[3], "month")) {
          months_mask = 0x1FFEULL;
        } else if (fn_ascii_ieq_n(w_ptrs[3], w_lens[3], "quarter")) {
          months_mask = (1ULL << 1) | (1ULL << 4) | (1ULL << 7) | (1ULL << 10);
        } else if (!fn_parse_name_list(w_ptrs[3],
                                       w_lens[3],
                                       k_cron_months_short,
                                       k_cron_months_full,
                                       12U,
                                       1U,
                                       &months_mask)) {
          fn_set_err(err_buf, err_cap, "unrecognised schedule \"%.*s\"", (int)len, expr);
          return false;
        }
        time_ptr = w_ptrs[4];
        time_len = w_lens[4];
      } else {
        fn_set_err(err_buf, err_cap, "unrecognised schedule \"%.*s\"", (int)len, expr);
        return false;
      }

      uint64_t ord_mask = 0ULL;
      uint64_t dow_mask = 0ULL;
      uint8_t hh = 0U;
      uint8_t mm = 0U;
      if (!fn_parse_name_list(
              w_ptrs[0], w_lens[0], k_groc_ordinals_short, k_groc_ordinals_full, 5U, 1U, &ord_mask) ||
          !fn_parse_name_list(
              w_ptrs[1], w_lens[1], k_cron_days_short, k_cron_days_full, 7U, 0U, &dow_mask) ||
          !fn_parse_groc_time(time_ptr, time_len, &hh, &mm)) {
        fn_set_err(err_buf, err_cap, "unrecognised schedule \"%.*s\"", (int)len, expr);
        return false;
      }
      out->kind = FEMU_FN_SCHED_GROC_ORDINAL_WEEKDAY;
      out->cron_minutes = (1ULL << mm);
      out->cron_hours = (uint32_t)(1U << hh);
      out->cron_dom = 0xFFFFFFFEU;
      out->cron_months = (uint16_t)months_mask;
      out->cron_dow = (uint8_t)dow_mask;
      out->dom_restricted = false;
      out->dow_restricted = true;
      out->groc_ordinals_mask = (uint8_t)ord_mask;
      out->groc_dow_mask = (uint8_t)dow_mask;
      out->groc_months_mask = (uint16_t)months_mask;
      out->groc_hour = hh;
      out->groc_minute = mm;
      return true;
    }
  }

  /* 3. Expand `@...` macros and `every day|<weekday> HH:MM` / `1,15 of jan,jul HH:MM` into 5-field cron */
  char expanded[256];
  const char *cron_str = expr;
  size_t cron_len = len;

  if (fn_ascii_ieq_n(expr, len, "@hourly")) {
    cron_str = "0 * * * *";
    cron_len = strlen(cron_str);
  } else if (fn_ascii_ieq_n(expr, len, "@daily") || fn_ascii_ieq_n(expr, len, "@midnight")) {
    cron_str = "0 0 * * *";
    cron_len = strlen(cron_str);
  } else if (fn_ascii_ieq_n(expr, len, "@weekly")) {
    cron_str = "0 0 * * 0";
    cron_len = strlen(cron_str);
  } else if (fn_ascii_ieq_n(expr, len, "@monthly")) {
    cron_str = "0 0 1 * *";
    cron_len = strlen(cron_str);
  } else if (fn_ascii_ieq_n(expr, len, "@yearly") || fn_ascii_ieq_n(expr, len, "@annually")) {
    cron_str = "0 0 1 1 *";
    cron_len = strlen(cron_str);
  } else if (w_count == 3U && fn_ascii_ieq_n(w_ptrs[0], w_lens[0], "every")) {
    const char *colon = memchr(w_ptrs[2], ':', w_lens[2]);
    uint32_t hh = 0U;
    uint32_t mm = 0U;
    if (!colon ||
        !fn_parse_u32_strict(w_ptrs[2], (size_t)(colon - w_ptrs[2]), &hh) ||
        !fn_parse_u32_strict(colon + 1U, w_lens[2] - (size_t)(colon - w_ptrs[2]) - 1U, &mm) ||
        hh > 23U || mm > 59U) {
      fn_set_err(err_buf, err_cap, "unrecognised schedule \"%.*s\"", (int)len, expr);
      return false;
    }
    char dow_buf[8];
    if (fn_ascii_ieq_n(w_ptrs[1], w_lens[1], "day")) {
      strcpy(dow_buf, "*");
    } else {
      int matched_dow = -1;
      for (size_t d = 0U; d < 7U; d++) {
        if (w_lens[1] >= 3U && fn_ascii_ieq_n(w_ptrs[1], 3U, k_cron_days_short[d])) {
          matched_dow = (int)d;
          break;
        }
      }
      if (matched_dow < 0) {
        fn_set_err(err_buf, err_cap, "unrecognised schedule \"%.*s\"", (int)len, expr);
        return false;
      }
      (void)snprintf(dow_buf, sizeof(dow_buf), "%d", matched_dow);
    }
    int n = snprintf(expanded, sizeof(expanded), "%u %u * * %s", mm, hh, dow_buf);
    if (n <= 0 || (size_t)n >= sizeof(expanded)) {
      fn_set_err(err_buf, err_cap, "unrecognised schedule \"%.*s\"", (int)len, expr);
      return false;
    }
    cron_str = expanded;
    cron_len = (size_t)n;
  } else if (w_count == 4U && fn_ascii_ieq_n(w_ptrs[1], w_lens[1], "of")) {
    uint8_t hh = 0U;
    uint8_t mm = 0U;
    if (!fn_parse_groc_time(w_ptrs[3], w_lens[3], &hh, &mm)) {
      fn_set_err(err_buf, err_cap, "unrecognised schedule \"%.*s\"", (int)len, expr);
      return false;
    }
    bool all_m = fn_ascii_ieq_n(w_ptrs[2], w_lens[2], "month");
    int n = snprintf(expanded,
                     sizeof(expanded),
                     "%u %u %.*s %.*s *",
                     (unsigned)mm,
                     (unsigned)hh,
                     (int)w_lens[0],
                     w_ptrs[0],
                     all_m ? 1 : (int)w_lens[2],
                     all_m ? "*" : w_ptrs[2]);
    if (n <= 0 || (size_t)n >= sizeof(expanded)) {
      fn_set_err(err_buf, err_cap, "unrecognised schedule \"%.*s\"", (int)len, expr);
      return false;
    }
    cron_str = expanded;
    cron_len = (size_t)n;
  }

  const char *f_ptrs[8];
  size_t f_lens[8];
  uint32_t f_count = fn_split_ws_words(cron_str, cron_len, f_ptrs, f_lens, 8U);
  if (f_count != 5U) {
    fn_set_err(err_buf, err_cap, "unrecognised schedule \"%.*s\"", (int)len, expr);
    return false;
  }

  uint64_t m_mask = 0ULL;
  uint64_t h_mask = 0ULL;
  uint64_t dom_mask = 0ULL;
  uint64_t mon_mask = 0ULL;
  uint64_t dow_mask = 0ULL;
  bool dummy = false;
  bool dom_rest = false;
  bool dow_rest = false;

  if (!fn_cron_parse_field(f_ptrs[0], f_lens[0], 0U, 59U, NULL, 0U, &m_mask, &dummy) ||
      !fn_cron_parse_field(f_ptrs[1], f_lens[1], 0U, 23U, NULL, 0U, &h_mask, &dummy) ||
      !fn_cron_parse_field(f_ptrs[2], f_lens[2], 1U, 31U, NULL, 0U, &dom_mask, &dom_rest) ||
      !fn_cron_parse_field(
          f_ptrs[3], f_lens[3], 1U, 12U, k_cron_months_short, 12U, &mon_mask, &dummy) ||
      !fn_cron_parse_field(
          f_ptrs[4], f_lens[4], 0U, 7U, k_cron_days_short, 7U, &dow_mask, &dow_rest)) {
    fn_set_err(err_buf, err_cap, "cron field out of range in \"%.*s\"", (int)len, expr);
    return false;
  }

  if ((dow_mask & (1ULL << 7)) != 0ULL) {
    dow_mask |= 1ULL;
    dow_mask &= ~(1ULL << 7);
  }

  out->kind = FEMU_FN_SCHED_CRON;
  out->cron_minutes = m_mask;
  out->cron_hours = (uint32_t)h_mask;
  out->cron_dom = (uint32_t)dom_mask;
  out->cron_months = (uint16_t)mon_mask;
  out->cron_dow = (uint8_t)(dow_mask & 0x7FULL);
  out->dom_restricted = dom_rest;
  out->dow_restricted = dow_rest;
  return true;
}

/* Howard Hinnant's proleptic Gregorian civil-from-days / days-from-civil (`cron.rs:858-892`). */
typedef struct {
  int64_t year;
  uint32_t month;
  uint32_t day;
  uint32_t hour;
  uint32_t minute;
  uint32_t weekday; /* 0 = Sunday */
} fn_civil_t;

static int64_t fn_days_from_civil(int64_t y, uint32_t m, uint32_t d) {
  int64_t yr = y - (m <= 2U ? 1 : 0);
  int64_t era = (yr >= 0 ? yr : yr - 399) / 400;
  uint32_t yoe = (uint32_t)(yr - era * 400);
  uint32_t mp = m > 2U ? (m - 3U) : (m + 9U);
  uint32_t doy = (153U * mp + 2U) / 5U + d - 1U;
  uint32_t doe = yoe * 365U + yoe / 4U - yoe / 100U + doy;
  return era * 146097 + (int64_t)doe - 719468;
}

static fn_civil_t fn_civil_from_unix_secs(int64_t secs) {
  int64_t days = fn_div_euclid_i64(secs, 86400);
  int64_t rem = fn_rem_euclid_i64(secs, 86400);
  int64_t z = days + 719468;
  int64_t era = (z >= 0 ? z : z - 146096) / 146097;
  uint32_t doe = (uint32_t)(z - era * 146097);
  uint32_t yoe = (doe - doe / 1460U + doe / 36524U - doe / 146096U) / 365U;
  int64_t y = (int64_t)yoe + era * 400;
  uint32_t doy = doe - (365U * yoe + yoe / 4U - yoe / 100U);
  uint32_t mp = (5U * doy + 2U) / 153U;
  uint32_t d = doy - (153U * mp + 2U) / 5U + 1U;
  uint32_t m = mp < 10U ? (mp + 3U) : (mp - 9U);
  if (m <= 2U) y += 1;
  uint32_t wd = (uint32_t)fn_rem_euclid_i64(days + 4, 7);

  fn_civil_t out;
  out.year = y;
  out.month = m;
  out.day = d;
  out.hour = (uint32_t)(rem / 3600);
  out.minute = (uint32_t)((rem % 3600) / 60);
  out.weekday = wd;
  return out;
}

static bool fn_bitset_next_from(uint64_t mask, uint32_t v, uint32_t *out_bit) {
  if (v >= 64U) return false;
  uint64_t above = (mask >> v) << v;
  if (above == 0ULL) return false;
  uint32_t tz = 0U;
  while (((above >> tz) & 1ULL) == 0ULL) tz++;
  *out_bit = tz;
  return true;
}

static bool fn_schedule_day_matches(const femu_fn_schedule_t *sched, const fn_civil_t *c) {
  if (sched->kind == FEMU_FN_SCHED_GROC_ORDINAL_WEEKDAY) {
    uint32_t nth = (c->day - 1U) / 7U + 1U;
    return ((sched->cron_dow >> c->weekday) & 1U) != 0U &&
           ((sched->groc_ordinals_mask >> nth) & 1U) != 0U;
  }
  bool dom = ((sched->cron_dom >> c->day) & 1U) != 0U;
  bool dow = ((sched->cron_dow >> c->weekday) & 1U) != 0U;
  if (sched->dom_restricted && sched->dow_restricted) return dom || dow;
  if (sched->dom_restricted) return dom;
  if (sched->dow_restricted) return dow;
  return true;
}

static bool fn_is_leap_year_i64(int64_t y) {
  return (y % 4 == 0) && ((y % 100 != 0) || (y % 400 == 0));
}

static uint32_t fn_days_in_month_i64(int64_t y, uint32_t m) {
  static const uint8_t k_dim[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
  if (m < 1U || m > 12U) return 30U;
  if (m == 2U && fn_is_leap_year_i64(y)) return 29U;
  return (uint32_t)k_dim[m - 1U];
}

static int64_t fn_sat_add_i64(int64_t a, int64_t b) {
  if (b > 0 && a > INT64_MAX - b) return INT64_MAX;
  if (b < 0 && a < INT64_MIN - b) return INT64_MIN;
  return a + b;
}

static int64_t fn_posix_trans_utc_for_year(const fn_posix_trans_t *tr, int64_t y, int32_t prev_off_sec) {
  int64_t days = 0;
  if (tr->kind == FN_POSIX_RULE_MWD) {
    int64_t d1 = fn_days_from_civil(y, tr->month, 1U);
    uint32_t wd1 = (uint32_t)fn_rem_euclid_i64(d1 + 4, 7);
    uint32_t first_d = 1U + (((uint32_t)tr->dow + 7U - wd1) % 7U);
    uint32_t dom = first_d + ((uint32_t)tr->week - 1U) * 7U;
    uint32_t dim = fn_days_in_month_i64(y, tr->month);
    while (dom > dim) dom -= 7U;
    days = fn_days_from_civil(y, tr->month, dom);
  } else if (tr->kind == FN_POSIX_RULE_JULIAN) {
    days = fn_days_from_civil(y, 1U, 1U) + (int64_t)(tr->day - 1U) +
           ((tr->day > 59U && fn_is_leap_year_i64(y)) ? 1LL : 0LL);
  } else {
    days = fn_days_from_civil(y, 1U, 1U) + (int64_t)tr->day;
  }
  return days * 86400LL + (int64_t)tr->time_sec - (int64_t)prev_off_sec;
}

static int32_t fn_tzif_offset_at(const femu_fn_tzif_zone_t *z, int64_t utc_secs) {
  if (!z) return 0;
  /* Match `jiff` instant clamping in `zone.rs:31` (`[-377705023201, 253402207200]`) so extreme
   * `i64::MIN` / `i64::MAX` / year > 9999 instants apply the nearest representable offset cleanly. */
  const int64_t kJiffMinSec = -377705023201LL;
  const int64_t kJiffMaxSec = 253402207200LL;
  int64_t q = utc_secs < kJiffMinSec ? kJiffMinSec : (utc_secs > kJiffMaxSec ? kJiffMaxSec : utc_secs);

  if (z->timecnt == 0U || q < z->trans_times[0]) {
    if (z->timecnt == 0U && z->has_posix_footer && !z->posix_has_dst) {
      return z->posix_std_sec;
    }
    return z->initial_utoff;
  }

  if (q > z->trans_times[z->timecnt - 1U] && z->has_posix_footer) {
    if (!z->posix_has_dst) {
      return z->posix_std_sec;
    }
    fn_civil_t lc = fn_civil_from_unix_secs(q + (int64_t)z->posix_std_sec);
    int64_t y = lc.year;
    int64_t t_start = fn_posix_trans_utc_for_year(&z->posix_start, y, z->posix_std_sec);
    int64_t t_end = fn_posix_trans_utc_for_year(&z->posix_end, y, z->posix_dst_sec);
    bool in_dst = (t_start < t_end) ? (q >= t_start && q < t_end) : (q >= t_start || q < t_end);
    return in_dst ? z->posix_dst_sec : z->posix_std_sec;
  }

  /* Binary search greatest `i` with `trans_times[i] <= q` */
  uint32_t lo = 0U;
  uint32_t hi = z->timecnt;
  while (lo + 1U < hi) {
    uint32_t mid = lo + (hi - lo) / 2U;
    if (z->trans_times[mid] <= q) {
      lo = mid;
    } else {
      hi = mid;
    }
  }
  return z->type_utoff[z->trans_types[lo]];
}

static int32_t fn_sched_offset_at(const femu_fn_schedule_t *sched, int64_t utc_secs) {
  if (sched->tz_rule == FEMU_FN_TZ_RULE_TZIF && sched->tz_zone != NULL) {
    return fn_tzif_offset_at(sched->tz_zone, utc_secs);
  }
  return sched->tz_offset_sec;
}

static int64_t fn_tz_local_of(const femu_fn_schedule_t *sched, int64_t utc_secs) {
  return fn_sat_add_i64(utc_secs, (int64_t)fn_sched_offset_at(sched, utc_secs));
}

/* `ZoneRules::utc_of` (`zone.rs:96-104`): returns `false` on a spring-forward gap,
 * and returns the earlier UTC occurrence on ANY fall-back fold (30m, 60m, 120m, historical or future). */
static bool fn_tz_utc_of(const femu_fn_schedule_t *sched, int64_t local_secs, int64_t *out_utc_secs) {
  if (sched->tz_rule != FEMU_FN_TZ_RULE_TZIF || sched->tz_zone == NULL) {
    int64_t off = (int64_t)sched->tz_offset_sec;
    if ((off < 0 && local_secs > INT64_MAX + off) || (off > 0 && local_secs < INT64_MIN + off)) {
      return false;
    }
    *out_utc_secs = local_secs - off;
    return true;
  }

  const femu_fn_tzif_zone_t *z = sched->tz_zone;
  int32_t cand_offs[10];
  size_t cand_cnt = 0U;
  const int64_t probes[7] = {
      fn_sat_add_i64(local_secs, -108000LL),
      fn_sat_add_i64(local_secs, -54000LL),
      fn_sat_add_i64(local_secs, -7200LL),
      local_secs,
      fn_sat_add_i64(local_secs, 7200LL),
      fn_sat_add_i64(local_secs, 54000LL),
      fn_sat_add_i64(local_secs, 108000LL),
  };
  for (size_t i = 0U; i < 7U; i++) {
    int32_t o = fn_tzif_offset_at(z, probes[i]);
    bool dup = false;
    for (size_t k = 0U; k < cand_cnt; k++) {
      if (cand_offs[k] == o) { dup = true; break; }
    }
    if (!dup) cand_offs[cand_cnt++] = o;
  }
  const int32_t extra_offs[3] = {z->initial_utoff, z->posix_std_sec, z->posix_dst_sec};
  for (size_t i = 0U; i < 3U && cand_cnt < 10U; i++) {
    bool dup = false;
    for (size_t k = 0U; k < cand_cnt; k++) {
      if (cand_offs[k] == extra_offs[i]) { dup = true; break; }
    }
    if (!dup) cand_offs[cand_cnt++] = extra_offs[i];
  }

  bool any_valid = false;
  int64_t best_utc = 0;
  for (size_t i = 0U; i < cand_cnt; i++) {
    int64_t off = (int64_t)cand_offs[i];
    if ((off < 0 && local_secs > INT64_MAX + off) || (off > 0 && local_secs < INT64_MIN + off)) {
      continue;
    }
    int64_t u = local_secs - off;
    if (fn_tz_local_of(sched, u) == local_secs) {
      if (!any_valid || u < best_utc) {
        best_utc = u;
        any_valid = true;
      }
    }
  }
  if (any_valid) {
    *out_utc_secs = best_utc;
  }
  return any_valid;
}

bool femu_calendar_zone_open(const char *name, femu_fn_schedule_t *zone) {
  return name && name[0] && fn_resolve_tz_rules(name, &zone->tz_rule, &zone->tz_offset_sec, &zone->tz_zone);
}

int64_t femu_calendar_local(const femu_fn_schedule_t *zone, int64_t utc) {
  return fn_tz_local_of(zone, utc);
}

int64_t femu_calendar_utc(const femu_fn_schedule_t *zone, int64_t local) {
  int64_t utc;
  if (fn_tz_utc_of(zone, local, &utc)) return utc;
  /* Unlike cron, calendar arithmetic carries a skipped wall time forward by the gap.
   * A probe 30 hours earlier precedes the jump even for a date-line change. */
  int32_t before = fn_sched_offset_at(zone, fn_sat_add_i64(local, -108000));
  return fn_sat_add_i64(local, -(int64_t)before);
}

bool femu_fn_schedule_next_after(const femu_fn_schedule_t *sched,
                                 int64_t after_epoch_ms,
                                 int64_t *out_next_ms) {
  if (!sched || !out_next_ms) return false;
  const int64_t kMaxMsSec = INT64_MAX / 1000LL;
  const int64_t kMinMsSec = INT64_MIN / 1000LL;
  int64_t after_secs = fn_div_euclid_i64(after_epoch_ms, 1000);

  if (sched->kind == FEMU_FN_SCHED_INTERVAL) {
    int64_t iv_secs = (int64_t)(sched->interval_ms / 1000ULL);
    if (iv_secs <= 0) return false;
    int64_t base_q = fn_div_euclid_i64(after_secs, iv_secs);
    if (base_q > (kMaxMsSec - iv_secs) / iv_secs) return false;
    int64_t next_secs = base_q * iv_secs + iv_secs;
    if (next_secs > kMaxMsSec || next_secs < kMinMsSec) return false;
    *out_next_ms = next_secs * 1000LL;
    return true;
  }

  int64_t init_local = fn_tz_local_of(sched, after_secs);
  int64_t local_min = fn_div_euclid_i64(init_local, 60);
  if (local_min >= (INT64_MAX - 60LL) / 60LL) return false;
  int64_t local = local_min * 60LL + 60LL;
  int64_t span = 8LL * 366LL * 86400LL;
  int64_t limit = (local > INT64_MAX - span) ? INT64_MAX : (local + span);

  while (local < limit) {
    fn_civil_t c = fn_civil_from_unix_secs(local);
    if (((sched->cron_months >> c.month) & 1U) == 0U) {
      int64_t ny = (c.month == 12U) ? (c.year + 1) : c.year;
      uint32_t nm = (c.month == 12U) ? 1U : (c.month + 1U);
      local = fn_days_from_civil(ny, nm, 1U) * 86400LL;
      continue;
    }
    if (!fn_schedule_day_matches(sched, &c)) {
      local = (fn_div_euclid_i64(local, 86400) + 1) * 86400LL;
      continue;
    }
    int64_t day_base = fn_div_euclid_i64(local, 86400) * 86400LL;
    if (((sched->cron_hours >> c.hour) & 1U) == 0U) {
      uint32_t nh = 0U;
      if (fn_bitset_next_from((uint64_t)sched->cron_hours, c.hour + 1U, &nh)) {
        local = day_base + (int64_t)nh * 3600LL;
      } else {
        local = day_base + 86400LL;
      }
      continue;
    }
    int64_t hour_base = fn_div_euclid_i64(local, 3600) * 3600LL;
    uint32_t nm_min = 0U;
    if (!fn_bitset_next_from(sched->cron_minutes, c.minute, &nm_min)) {
      local = hour_base + 3600LL;
      continue;
    }
    if (nm_min != c.minute) {
      local = hour_base + (int64_t)nm_min * 60LL;
      continue;
    }
    int64_t utc_secs = 0;
    if (fn_tz_utc_of(sched, local, &utc_secs) && utc_secs > after_secs) {
      if (utc_secs > kMaxMsSec || utc_secs < kMinMsSec) return false;
      *out_next_ms = utc_secs * 1000LL;
      return true;
    }
    uint32_t next_m = 0U;
    if (fn_bitset_next_from(sched->cron_minutes, c.minute + 1U, &next_m)) {
      local = hour_base + (int64_t)next_m * 60LL;
    } else {
      local = hour_base + 3600LL;
    }
  }
  return false;
}

bool femu_fn_schedule_runs_between(const femu_fn_schedule_t *sched,
                                   int64_t from_exclusive_ms,
                                   int64_t to_inclusive_ms,
                                   uint32_t max_runs,
                                   int64_t *out_runs_ms,
                                   uint32_t *out_count,
                                   bool *out_truncated) {
  if (!sched || !out_count) return false;
  *out_count = 0U;
  if (out_truncated) *out_truncated = false;
  if (to_inclusive_ms <= from_exclusive_ms || max_runs == 0U) {
    return true;
  }

  int64_t cursor = from_exclusive_ms;
  uint32_t count = 0U;
  while (count < max_runs) {
    int64_t next_ms = 0;
    if (!femu_fn_schedule_next_after(sched, cursor, &next_ms) || next_ms > to_inclusive_ms) {
      *out_count = count;
      return true;
    }
    if (out_runs_ms) {
      out_runs_ms[count] = next_ms;
    }
    count++;
    cursor = next_ms;
  }

  *out_count = count;
  if (out_truncated) {
    int64_t extra_ms = 0;
    if (femu_fn_schedule_next_after(sched, cursor, &extra_ms) && extra_ms <= to_inclusive_ms) {
      *out_truncated = true;
    }
  }
  return true;
}

/* =========================================================================
 * 4. RetryPolicy (`fireemu-core-events/src/retry.rs` + `FemuFunctionsSpec_fn_retry_step_ms`)
 * ========================================================================= */

femu_fn_retry_policy_t femu_fn_retry_policy_disabled(void) {
  femu_fn_retry_policy_t p;
  p.max_attempts = 1U;
  p.min_backoff_ms = 0ULL;
  p.max_backoff_ms = 0ULL;
  p.max_doublings = 0U;
  return p;
}

femu_fn_retry_policy_t femu_fn_retry_policy_enabled_default(void) {
  femu_fn_retry_policy_t p;
  p.max_attempts = 4U;
  p.min_backoff_ms = 10000ULL;
  p.max_backoff_ms = 600000ULL;
  p.max_doublings = UINT32_MAX;
  return p;
}

uint64_t femu_fn_retry_backoff_for_failure(const femu_fn_retry_policy_t *pol, uint32_t failed_attempt) {
  if (!pol || pol->max_backoff_ms == 0ULL) return 0ULL;
  uint64_t cur = pol->min_backoff_ms <= pol->max_backoff_ms ? pol->min_backoff_ms : pol->max_backoff_ms;
  uint32_t steps = failed_attempt > 1U ? (failed_attempt - 1U) : 0U;
  for (uint32_t s = 0U; s < steps; s++) {
    bool do_double = (pol->max_doublings == UINT32_MAX) || (s < pol->max_doublings);
    cur = FemuFunctionsSpec_fn_retry_step_ms(cur, pol->max_backoff_ms, do_double);
    if (cur >= pol->max_backoff_ms) break;
  }
  return cur;
}

/* =========================================================================
 * 5. Function Manifest & Trigger Registry
 * ========================================================================= */

void femu_fn_registry_init(femu_fn_registry_t *reg) {
  if (!reg) return;
  memset(reg, 0, sizeof(*reg));
}

void femu_fn_registry_destroy(femu_fn_registry_t *reg) {
  if (!reg) return;
  for (uint32_t i = 0U; i < reg->count; i++) {
    free(reg->defs[i].eventarc_filters_json);
  }
  free(reg->defs);
  free(reg->ignored_json);
  memset(reg, 0, sizeof(*reg));
}

static const femu_json_val_t *fn_jget(const femu_json_val_t *obj, const char *key) {
  if (!obj || obj->kind != FEMU_JSON_OBJECT) return NULL;
  return femu_json_object_get(obj, femu_slice_from_cstr(key));
}

static bool fn_jcopy_str(const femu_json_val_t *obj, const char *key, char *dst, size_t dst_cap) {
  const femu_json_val_t *v = fn_jget(obj, key);
  if (!v || v->kind != FEMU_JSON_STRING) return false;
  fn_copy_cstr(dst, dst_cap, (const char *)v->u.str_val.ptr, v->u.str_val.len);
  return true;
}

static bool fn_ignored_scope_known(femu_slice_t scope) {
  return femu_slice_eq(scope, femu_slice_from_cstr("deferred")) ||
         femu_slice_eq(scope, femu_slice_from_cstr("planned")) ||
         femu_slice_eq(scope, femu_slice_from_cstr("notPlanned")) ||
         femu_slice_eq(scope, femu_slice_from_cstr("unsupported"));
}

/* Scope is a manifest enum. The inventory retains only its specified fields, with two text defaults. */
static bool fn_read_ignored(femu_fn_registry_t *reg, const femu_json_val_t *root, femu_arena_t *arena,
                            char *error, size_t error_cap) {
  const femu_json_val_t *ignored = fn_jget(root, "ignored");
  if (ignored == NULL || ignored->kind != FEMU_JSON_ARRAY || ignored->u.array_val.count == 0U) return true;
  const femu_json_val_t default_region = {.kind = FEMU_JSON_STRING, .u.str_val = femu_slice_from_cstr("us-central1")};
  const femu_json_val_t unknown_trigger = {.kind = FEMU_JSON_STRING, .u.str_val = femu_slice_from_cstr("unknown")};
  const struct {
    const char *key;
    const femu_json_val_t *fallback;
  } fields[] = {{"name", NULL}, {"reason", NULL}, {"region", &default_region}, {"scope", NULL},
                {"triggerType", &unknown_trigger}};
  size_t count = ignored->u.array_val.count;
  femu_json_val_t *entries = femu_arena_calloc(arena, count, sizeof(*entries));
  if (entries == NULL) goto oom;
  for (size_t i = 0U; i < count; i++) {
    const femu_json_val_t *entry = &ignored->u.array_val.items[i];
    const femu_json_val_t *scope = fn_jget(entry, "scope");
    if (scope == NULL || scope->kind != FEMU_JSON_STRING || !fn_ignored_scope_known(scope->u.str_val)) {
      fn_set_err(error, error_cap, "ignored function entry has missing or unknown scope");
      return false;
    }
    const size_t field_count = sizeof(fields) / sizeof(fields[0]);
    femu_json_member_t *members = femu_arena_calloc(arena, field_count, sizeof(*members));
    if (members == NULL) goto oom;
    for (size_t k = 0U; k < field_count; k++) {
      const femu_json_val_t *value = fn_jget(entry, fields[k].key);
      if (value == NULL || value->kind != FEMU_JSON_STRING) value = fields[k].fallback;
      if (value == NULL) {
        fn_set_err(error, error_cap, "ignored function entry lacks %s", fields[k].key);
        return false;
      }
      members[k] = (femu_json_member_t){.key = femu_slice_from_cstr(fields[k].key), .value = value};
    }
    entries[i] = (femu_json_val_t){.kind = FEMU_JSON_OBJECT, .u.object_val = {members, field_count}};
  }
  const femu_json_val_t projected = {.kind = FEMU_JSON_ARRAY, .u.array_val = {entries, count}};
  femu_slice_t json;
  if (femu_json_write(&projected, arena, &json) != FEMU_JSON_OK) goto oom;
  reg->ignored_json = malloc(json.len + 1U);
  if (reg->ignored_json == NULL) goto oom;
  memcpy(reg->ignored_json, json.ptr, json.len);
  reg->ignored_json[json.len] = '\0';
  return true;

oom:
  fn_set_err(error, error_cap, "out of memory retaining ignored functions");
  return false;
}

static double fn_task_number(const femu_json_val_t *section, const char *key, double fallback) {
  const femu_json_val_t *value = fn_jget(section, key);
  if (value != NULL && value->kind == FEMU_JSON_INT64) return (double)value->u.int64_val;
  if (value != NULL && value->kind == FEMU_JSON_DOUBLE) return value->u.double_val;
  return fallback;
}

static uint32_t fn_task_count(double value) {
  return (uint32_t)fmin(fmax(value, 0.0), (double)UINT32_MAX);
}

uint64_t femu_fn_task_emulator_deadline_seconds(femu_slice_t text) {
  size_t length = text.len;
  while (length > 0U && text.ptr[length - 1U] == 's') length--;
  size_t start = length > 0U && text.ptr[0] == '+' ? 1U : 0U;
  if (start == length) return 60U;
  uint64_t seconds = 0U;
  for (size_t i = start; i < length; i++) {
    uint8_t byte = text.ptr[i];
    if (byte < '0' || byte > '9') return 60U;
    uint64_t digit = (uint64_t)(byte - '0');
    if (seconds > (UINT64_MAX - digit) / 10U) return 60U;
    seconds = seconds * 10U + digit;
  }
  return seconds;
}

uint64_t femu_fn_task_watchdog_deadline_ms(uint64_t now_ms, uint64_t seconds) {
  /* The native request timer reports first. Leave one second for its IPC response. */
  uint64_t space = UINT64_MAX - now_ms;
  if (space < 1000U || seconds > (space - 1000U) / 1000U) return UINT64_MAX;
  return now_ms + seconds * 1000U + 1000U;
}

static unsigned __int128 fn_task_stat_value(femu_u128_t value) {
  return ((unsigned __int128)value.hi << 64U) | value.lo;
}

static femu_u128_t fn_task_stat_limbs(unsigned __int128 value) {
  return (femu_u128_t){.hi = (uint64_t)(value >> 64U), .lo = (uint64_t)value};
}

static void fn_task_stat_remove_oldest(femu_fn_task_stat_window_t *window) {
  window->sum = fn_task_stat_limbs(fn_task_stat_value(window->sum) - window->buckets[window->head].count);
  window->head = (window->head + 1U) % FEMU_TASK_STAT_BUCKETS;
  window->count--;
}

static void fn_task_stat_expire(femu_fn_task_stat_window_t *window, femu_u128_t now, uint64_t interval_ns) {
  unsigned __int128 current = fn_task_stat_value(now);
  while (window->count != 0U) {
    unsigned __int128 at = fn_task_stat_value(window->buckets[window->head].instant);
    if (current < at || current - at < interval_ns) break;
    fn_task_stat_remove_oldest(window);
  }
}

bool femu_fn_task_stat_record(femu_fn_task_stat_window_t *window, femu_u128_t now, uint64_t interval_ns) {
  if (window->buckets == NULL) {
    window->buckets = calloc(FEMU_TASK_STAT_BUCKETS, sizeof(*window->buckets));
    if (window->buckets == NULL) return false;
  }
  fn_task_stat_expire(window, now, interval_ns);
  if (window->count != 0U) {
    uint32_t last = (window->head + window->count - 1U) % FEMU_TASK_STAT_BUCKETS;
    femu_fn_task_stat_bucket_t *previous = &window->buckets[last];
    if (previous->instant.hi == now.hi && previous->instant.lo == now.lo) {
      if (previous->count != UINT64_MAX) {
        previous->count++;
        window->sum = fn_task_stat_limbs(fn_task_stat_value(window->sum) + 1U);
      }
      return true;
    }
  }
  if (window->count == FEMU_TASK_STAT_BUCKETS) fn_task_stat_remove_oldest(window);
  uint32_t slot = (window->head + window->count) % FEMU_TASK_STAT_BUCKETS;
  window->buckets[slot] = (femu_fn_task_stat_bucket_t){.instant = now, .count = 1U};
  window->count++;
  window->sum = fn_task_stat_limbs(fn_task_stat_value(window->sum) + 1U);
  return true;
}

uint64_t femu_fn_task_stat_count(femu_fn_task_stat_window_t *window, femu_u128_t now, uint64_t interval_ns) {
  fn_task_stat_expire(window, now, interval_ns);
  return window->sum.hi != 0U ? UINT64_MAX : window->sum.lo;
}

void femu_fn_task_stat_destroy(femu_fn_task_stat_window_t *window) {
  free(window->buckets);
  *window = (femu_fn_task_stat_window_t){0};
}

bool femu_fn_task_strict_id_valid(femu_slice_t id) {
  if (id.len == 0U || id.len > 500U) return false;
  for (size_t i = 0U; i < id.len; i++) {
    uint8_t c = id.ptr[i];
    if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
          c == '_' || c == '-')) return false;
  }
  return true;
}

uint64_t femu_fn_task_strict_id(uint64_t instant_residue, uint64_t counter) {
  uint64_t x = instant_residue;
  x ^= counter * UINT64_C(0x9E3779B97F4A7C15);
  x = (x ^ (x >> 30U)) * UINT64_C(0xBF58476D1CE4E5B9);
  x = (x ^ (x >> 27U)) * UINT64_C(0x94D049BB133111EB);
  x ^= x >> 31U;
  return UINT64_C(1000000000000000000) + x % UINT64_C(8000000000000000000);
}

bool femu_fn_task_strict_duration(femu_slice_t text, int64_t *out_seconds, uint32_t *out_nanos) {
  if (text.len < 2U || text.ptr[text.len - 1U] != 's') return false;
  size_t i = text.ptr[0] == '-' ? 1U : 0U;
  size_t start = i;
  uint64_t seconds = 0U;
  while (i < text.len - 1U && text.ptr[i] != '.') {
    uint8_t c = text.ptr[i++];
    if (c < '0' || c > '9') return false;
    seconds = seconds * 10U + (uint64_t)(c - '0');
    if (seconds > UINT64_C(315576000000)) return false;
  }
  if (i == start) return false;
  uint32_t fraction = 0U;
  unsigned digits = 0U;
  if (i < text.len - 1U) {
    i++;
    while (i < text.len - 1U) {
      uint8_t c = text.ptr[i++];
      if (c < '0' || c > '9' || digits == 9U) return false;
      fraction = fraction * 10U + (uint32_t)(c - '0');
      digits++;
    }
    if (digits == 0U) return false;
    while (digits++ < 9U) fraction *= 10U;
  }
  *out_seconds = text.ptr[0] == '-' && (seconds != 0U || fraction != 0U) ? -1 : (int64_t)seconds;
  *out_nanos = fraction;
  return true;
}

/* The manifest uses whole seconds. The first unrepresentable unsigned second is exactly 2^64. */
static uint64_t fn_schedule_seconds(double seconds) {
  if (!(seconds > 0.0)) return 0U;
  return seconds >= 0x1p64 ? UINT64_MAX : (uint64_t)seconds;
}

static femu_fn_schedule_retry_t fn_schedule_retry(const femu_json_val_t *trigger) {
  const femu_json_val_t *retry = fn_jget(trigger, "retryConfig");
  return (femu_fn_schedule_retry_t){
      .retry_count = fn_task_count(fn_task_number(retry, "retryCount", 0.0)),
      .max_doublings = fn_task_count(fn_task_number(retry, "maxDoublings", 5.0)),
      .max_retry_seconds = fn_schedule_seconds(fn_task_number(retry, "maxRetrySeconds", 0.0)),
      .max_backoff_seconds = fn_schedule_seconds(fn_task_number(retry, "maxBackoffSeconds", 3600.0)),
      .min_backoff_seconds = fn_schedule_seconds(fn_task_number(retry, "minBackoffSeconds", 5.0)),
  };
}

static uint64_t fn_task_duration_ms(double seconds) {
  double rounded = round(fmax(seconds, 0.0) * 1000.0);
  return rounded >= 0x1p64 ? UINT64_MAX : (uint64_t)rounded;
}

static bool fn_read_task_queue(const femu_json_val_t *trigger, bool production, femu_fn_task_queue_options_t *out) {
  const femu_json_val_t *retry = fn_jget(trigger, "retryConfig");
  const femu_json_val_t *rate = fn_jget(trigger, "rateLimits");
  const femu_json_val_t *limit = fn_jget(retry, "maxAttempts");
  double retry_seconds = fn_task_number(retry, "maxRetrySeconds", NAN);
  *out = (femu_fn_task_queue_options_t){
      .max_attempts = femu_fn_task_attempts(production, limit != NULL && limit->kind != FEMU_JSON_NULL,
                                            fn_task_count(fn_task_number(retry, "maxAttempts", 3.0))),
      .max_retry_ms = fn_task_duration_ms(retry_seconds),
      .has_max_retry_ms = !isnan(retry_seconds),
      .max_backoff_ms = fn_task_duration_ms(fn_task_number(retry, "maxBackoffSeconds", 3600.0)),
      .max_doublings = fn_task_count(fn_task_number(retry, "maxDoublings", 16.0)),
      .min_backoff_ms = fn_task_duration_ms(fn_task_number(retry, "minBackoffSeconds", 0.1)),
      .max_concurrent_dispatches = fn_task_count(fn_task_number(rate, "maxConcurrentDispatches", 1000.0)),
      .max_dispatches_per_second = fn_task_number(rate, "maxDispatchesPerSecond", 500.0),
  };
  return out->max_concurrent_dispatches <= 5000U && out->max_dispatches_per_second > 0.0 &&
         out->max_dispatches_per_second <= 500.0;
}

static bool fn_manifest_cpu_capacity(const femu_json_val_t *item,
                                     const femu_fn_def_t *def,
                                     bool *at_least_one,
                                     char *err,
                                     size_t err_cap) {
  *at_least_one = true;
  const femu_json_val_t *options = fn_jget(item, "platformOptions");
  if (options == NULL) return true;
  if (options->kind != FEMU_JSON_OBJECT) {
    fn_set_err(err, err_cap, "function %s platformOptions must be an object", def->name);
    return false;
  }
  const femu_json_val_t *memory = fn_jget(options, "availableMemoryMb");
  uint32_t memory_mb = 256U;
  if (memory != NULL && memory->kind != FEMU_JSON_NULL) {
    if (memory->kind != FEMU_JSON_INT64 || memory->u.int64_val <= 0 || memory->u.int64_val > UINT32_MAX) {
      fn_set_err(err, err_cap, "function %s platformOptions.availableMemoryMb must be a positive integer", def->name);
      return false;
    }
    memory_mb = (uint32_t)memory->u.int64_val;
  }
  const femu_json_val_t *cpu = fn_jget(options, "cpu");
  if (cpu == NULL || cpu->kind == FEMU_JSON_NULL) return true;
  if (def->generation == 1U) {
    fn_set_err(err, err_cap, "function %s platformOptions.cpu is only supported for generation 2", def->name);
    return false;
  }
  if (cpu->kind == FEMU_JSON_STRING && cpu->u.str_val.len != 0U) {
    femu_slice_t raw = cpu->u.str_val;
    if (femu_slice_eq(raw, femu_slice_from_cstr("gcf_gen1"))) {
      *at_least_one = memory_mb >= 2048U;
      return true;
    }
    char *text = malloc(raw.len + 1U);
    if (text == NULL) {
      fn_set_err(err, err_cap, "out of memory");
      return false;
    }
    memcpy(text, raw.ptr, raw.len);
    text[raw.len] = '\0';
    char *end = text;
    double cores = 0.0;
    if (strspn(text, "0123456789.+-eE") == raw.len) cores = strtod(text, &end);
    bool valid = end == text + raw.len && isfinite(cores) && cores > 0.0;
    free(text);
    if (valid) {
      *at_least_one = cores >= 1.0;
      return true;
    }
  }
  fn_set_err(err, err_cap, "function %s platformOptions.cpu must be gcf_gen1 or a positive finite number", def->name);
  return false;
}

bool femu_fn_registry_load_worker(femu_fn_registry_t *reg,
                                  bool configured_manifest, bool production_defaults, bool strict,
                                  const char *default_zone,
                                  const char *manifest_json,
                                  size_t manifest_len,
                                  const char *default_bucket,
                                  int64_t anchor_now_ms,
                                  char *err_buf,
                                  size_t err_cap) {
  if (!reg || !manifest_json) return false;
  femu_fn_registry_destroy(reg);

  femu_arena_t arena;
  if (!femu_arena_init(&arena, 16384U)) {
    fn_set_err(err_buf, err_cap, "out of memory");
    return false;
  }

  femu_json_val_t root;
  femu_slice_t in = {(const uint8_t *)manifest_json, manifest_len};
  if (femu_json_parse(in, &arena, &root) != FEMU_JSON_OK || root.kind != FEMU_JSON_OBJECT) {
    fn_set_err(err_buf, err_cap, "invalid manifest JSON");
    goto fail;
  }

  const femu_json_val_t *fns_arr = fn_jget(&root, "functions");
  if (!fns_arr || fns_arr->kind != FEMU_JSON_ARRAY) {
    fn_set_err(err_buf, err_cap, "manifest missing functions array");
    goto fail;
  }

  const char *refusal = NULL;
  /* A later definition can reallocate the registry before validation finishes. */
  uint32_t refused_index = 0U;
  for (size_t i = 0U; i < fns_arr->u.array_val.count; i++) {
    if (reg->count >= FEMU_FN_MAX_FUNCTIONS) {
      fn_set_err(err_buf, err_cap, "too many functions in manifest");
      goto fail;
    }
    if (reg->count == reg->cap) {
      uint32_t ncap = reg->cap == 0U ? 16U : (reg->cap * 2U);
      if (ncap > FEMU_FN_MAX_FUNCTIONS) ncap = FEMU_FN_MAX_FUNCTIONS;
      femu_fn_def_t *nd = (femu_fn_def_t *)realloc(reg->defs, (size_t)ncap * sizeof(femu_fn_def_t));
      if (!nd) {
        fn_set_err(err_buf, err_cap, "out of memory");
        goto fail;
      }
      reg->defs = nd;
      reg->cap = ncap;
    }
    const femu_json_val_t *item = &fns_arr->u.array_val.items[i];
    if (item->kind != FEMU_JSON_OBJECT) continue;

    femu_fn_def_t *def = &reg->defs[reg->count];
    memset(def, 0, sizeof(*def));
    if (!fn_jcopy_str(item, "name", def->name, sizeof(def->name))) {
      fn_set_err(err_buf, err_cap, "function entry missing name");
      goto fail;
    }
    if (!fn_jcopy_str(item, "entryPoint", def->entry_point, sizeof(def->entry_point))) {
      fn_copy_cstr(def->entry_point, sizeof(def->entry_point), def->name, strlen(def->name));
    }
    if (!fn_jcopy_str(item, "region", def->region, sizeof(def->region))) {
      fn_copy_cstr(def->region, sizeof(def->region), "us-central1", 11U);
    }

    const femu_json_val_t *gen_v = fn_jget(item, "generation");
    def->generation = (gen_v && gen_v->kind == FEMU_JSON_INT64 && gen_v->u.int64_val == 2) ? 2U : 1U;

    def->event_concurrency = def->generation == 1U ? 1U : 80U;
    if (configured_manifest) {
      bool full_cpu;
      if (!fn_manifest_cpu_capacity(item, def, &full_cpu, err_buf, err_cap)) goto fail;
      if (!full_cpu) def->event_concurrency = 1U;
      const femu_json_val_t *configured = fn_jget(item, "concurrency");
      if (configured && configured->kind != FEMU_JSON_NULL) {
        if (configured->kind != FEMU_JSON_INT64 || configured->u.int64_val <= 0 ||
            configured->u.int64_val > 1000 || def->generation == 1U) {
          fn_set_err(err_buf, err_cap, "function %s concurrency must be 1 to 1000 for generation 2", def->name);
          goto fail;
        }
        if (!full_cpu && configured->u.int64_val != 1) {
          fn_set_err(err_buf, err_cap, "function %s concurrency must be 1 when platformOptions.cpu is less than 1",
                     def->name);
          goto fail;
        }
        def->configured_concurrency = (uint32_t)configured->u.int64_val;
        def->event_concurrency = def->configured_concurrency;
      }
    } else {
      const femu_json_val_t *limit = fn_jget(item, "eventConcurrency");
      if (limit && limit->kind == FEMU_JSON_INT64 && limit->u.int64_val > 0 && limit->u.int64_val <= 1000) {
        def->event_concurrency = (uint32_t)limit->u.int64_val;
      }
      const femu_json_val_t *configured = fn_jget(item, "configuredConcurrency");
      if (configured && configured->kind == FEMU_JSON_INT64 &&
          configured->u.int64_val > 0 && configured->u.int64_val <= 1000) {
        def->configured_concurrency = (uint32_t)configured->u.int64_val;
      }
    }
    const femu_json_val_t *to_v = fn_jget(item, "timeoutSeconds");
    if (to_v && to_v->kind == FEMU_JSON_INT64 && to_v->u.int64_val > 0 && to_v->u.int64_val <= 3600) {
      def->timeout_ms = (uint32_t)(to_v->u.int64_val * 1000);
    } else {
      def->timeout_ms = 60000U;
    }

    const femu_json_val_t *ret_v = fn_jget(item, "retry");
    def->retry_enabled = (ret_v && ret_v->kind == FEMU_JSON_BOOL && ret_v->u.bool_val);
    def->retry_policy =
        def->retry_enabled ? femu_fn_retry_policy_enabled_default() : femu_fn_retry_policy_disabled();

    const femu_json_val_t *trig = fn_jget(item, "trigger");
    if (!trig || trig->kind != FEMU_JSON_OBJECT) {
      fn_set_err(err_buf, err_cap, "function %s missing trigger object", def->name);
      goto fail;
    }
    char ttype[32];
    if (!fn_jcopy_str(trig, "type", ttype, sizeof(ttype))) {
      fn_set_err(err_buf, err_cap, "function %s missing trigger.type", def->name);
      goto fail;
    }

    if (strcmp(ttype, "http") == 0) {
      const femu_json_val_t *cal = fn_jget(trig, "callable");
      bool is_callable = (cal && cal->kind == FEMU_JSON_BOOL && cal->u.bool_val);
      def->kind = is_callable ? FEMU_FN_TRIG_CALLABLE : FEMU_FN_TRIG_HTTPS;
      const femu_json_val_t *inv = fn_jget(trig, "invoker");
      if (inv && inv->kind == FEMU_JSON_ARRAY && inv->u.array_val.count > 0U) {
        bool has_public = false;
        for (size_t k = 0U; k < inv->u.array_val.count; k++) {
          const femu_json_val_t *entry = &inv->u.array_val.items[k];
          if (entry->kind == FEMU_JSON_STRING &&
              femu_slice_eq(entry->u.str_val, femu_slice_from_cstr("public"))) {
            has_public = true;
            break;
          }
        }
        def->invoker_restricted = !has_public;
      }
      if (is_callable) {
        const femu_json_val_t *enf = fn_jget(trig, "enforceAppCheck");
        const femu_json_val_t *con = fn_jget(trig, "consumeAppCheckToken");
        def->enforce_app_check = (enf && enf->kind == FEMU_JSON_BOOL && enf->u.bool_val);
        def->consume_app_check_token = (con && con->kind == FEMU_JSON_BOOL && con->u.bool_val);
        /* Absent means `false`; any value other than a boolean (the runner writes "undetermined") is not
         * evidence of `false`, so the callable is treated as enforcing and consuming. */
        if ((enf && enf->kind != FEMU_JSON_BOOL) || (con && con->kind != FEMU_JSON_BOOL)) {
          def->app_check_undetermined = true;
          def->enforce_app_check = true;
          def->consume_app_check_token = true;
        }
      }
    } else if (strcmp(ttype, "database") == 0) {
      def->kind = FEMU_FN_TRIG_DATABASE;
      const char *keys[] = {"ref", "instance", "eventType"};
      char *dest[] = {def->db_ref, def->db_instance, def->db_type};
      size_t caps[] = {sizeof(def->db_ref), sizeof(def->db_instance), sizeof(def->db_type)};
      for (size_t k = 0; k < 3; k++) {
        const femu_json_val_t *value = fn_jget(trig, keys[k]);
        if (!value && k == 1) strcpy(def->db_instance, "*");
        else if (!fn_jcopy_str(trig, keys[k], dest[k], caps[k]) || strlen(dest[k]) != value->u.str_val.len) {
          fn_set_err(err_buf, err_cap, "invalid database %s", keys[k]);
          goto fail;
        }
      }
      if (!fn_database_pattern(def->db_ref) || !def->db_instance[0] || strchr(def->db_instance, '/') ||
          !fn_database_pattern(def->db_instance) || strchr(def->db_instance, '{') ||
          (strcmp(def->db_type, "google.firebase.database.ref.v1.created") &&
           strcmp(def->db_type, "google.firebase.database.ref.v1.updated") &&
           strcmp(def->db_type, "google.firebase.database.ref.v1.deleted") &&
           strcmp(def->db_type, "google.firebase.database.ref.v1.written"))) {
        fn_set_err(err_buf, err_cap, "invalid database trigger %s", def->name);
        goto fail;
      }
    } else if (strcmp(ttype, "firestore") == 0) {
      def->kind = FEMU_FN_TRIG_FIRESTORE;
      char ev_str[128];
      if (!fn_jcopy_str(trig, "eventType", ev_str, sizeof(ev_str)) ||
          !fn_jcopy_str(trig, "document", def->fs_document_raw, sizeof(def->fs_document_raw))) {
        fn_set_err(err_buf, err_cap, "firestore trigger %s missing eventType or document", def->name);
        goto fail;
      }
      if (!fn_jcopy_str(trig, "database", def->fs_database, sizeof(def->fs_database))) {
        fn_copy_cstr(def->fs_database, sizeof(def->fs_database), "(default)", 9U);
      }
      if (!fn_jcopy_str(trig, "namespace", def->fs_namespace, sizeof(def->fs_namespace))) {
        fn_copy_cstr(def->fs_namespace, sizeof(def->fs_namespace), "(default)", 9U);
      }
      const femu_json_val_t *pb_v = fn_jget(trig, "protobuf");
      def->fs_protobuf_payload = (pb_v && pb_v->kind == FEMU_JSON_BOOL && pb_v->u.bool_val);
      const femu_json_val_t *standalone = fn_jget(trig, "standalone");
      def->fs_standalone = standalone && standalone->kind == FEMU_JSON_BOOL && standalone->u.bool_val;

      size_t ev_len = strlen(ev_str);
      if (ev_len > 16U && strcmp(ev_str + ev_len - 16U, ".withAuthContext") == 0) {
        def->fs_with_auth_context = true;
        ev_str[ev_len - 16U] = '\0';
      }
      if (strcmp(ev_str, "google.cloud.firestore.document.v1.created") == 0) {
        def->fs_event = FEMU_FN_FS_CREATED;
      } else if (strcmp(ev_str, "google.cloud.firestore.document.v1.updated") == 0) {
        def->fs_event = FEMU_FN_FS_UPDATED;
      } else if (strcmp(ev_str, "google.cloud.firestore.document.v1.deleted") == 0) {
        def->fs_event = FEMU_FN_FS_DELETED;
      } else if (strcmp(ev_str, "google.cloud.firestore.document.v1.written") == 0) {
        def->fs_event = FEMU_FN_FS_WRITTEN;
      } else {
        fn_set_err(err_buf, err_cap, "unsupported firestore eventType %s", ev_str);
        goto fail;
      }
      if (!femu_fn_pattern_parse(def->fs_document_raw,
                                 strlen(def->fs_document_raw),
                                 &def->fs_pattern,
                                 err_buf,
                                 err_cap) ||
          !femu_fn_pattern_is_document(&def->fs_pattern)) {
        if (err_buf && err_cap > 0U && err_buf[0] == '\0') {
          fn_set_err(err_buf, err_cap, "firestore trigger pattern must address a document");
        }
        goto fail;
      }
    } else if (strcmp(ttype, "storage") == 0) {
      def->kind = FEMU_FN_TRIG_STORAGE;
      char ev_str[128];
      if (!fn_jcopy_str(trig, "eventType", ev_str, sizeof(ev_str))) {
        fn_set_err(err_buf, err_cap, "storage trigger %s missing eventType", def->name);
        goto fail;
      }
      if (!fn_jcopy_str(trig, "bucket", def->st_bucket, sizeof(def->st_bucket))) {
        const char *fb = (default_bucket && default_bucket[0]) ? default_bucket : "";
        fn_copy_cstr(def->st_bucket, sizeof(def->st_bucket), fb, strlen(fb));
      }
      if (strcmp(ev_str, "google.cloud.storage.object.v1.finalized") == 0) {
        def->st_event = FEMU_FN_ST_FINALIZED;
      } else if (strcmp(ev_str, "google.cloud.storage.object.v1.deleted") == 0) {
        def->st_event = FEMU_FN_ST_DELETED;
      } else if (strcmp(ev_str, "google.cloud.storage.object.v1.metadataUpdated") == 0) {
        def->st_event = FEMU_FN_ST_METADATA_UPDATED;
      } else if (strcmp(ev_str, "google.cloud.storage.object.v1.archived") == 0) {
        def->st_event = FEMU_FN_ST_ARCHIVED;
      } else {
        fn_set_err(err_buf, err_cap, "unsupported storage eventType %s", ev_str);
        goto fail;
      }
    } else if (strcmp(ttype, "auth") == 0) {
      def->kind = FEMU_FN_TRIG_AUTH;
      char ev_str[128];
      if (!fn_jcopy_str(trig, "eventType", ev_str, sizeof(ev_str))) {
        fn_set_err(err_buf, err_cap, "auth trigger %s missing eventType", def->name);
        goto fail;
      }
      if (strcmp(ev_str, "google.firebase.auth.user.v1.created") == 0) {
        def->auth_event = FEMU_FN_AUTH_CREATE;
      } else if (strcmp(ev_str, "google.firebase.auth.user.v1.deleted") == 0) {
        def->auth_event = FEMU_FN_AUTH_DELETE;
      } else {
        fn_set_err(err_buf, err_cap, "unsupported auth eventType %s", ev_str);
        goto fail;
      }
    } else if (strcmp(ttype, "blockingAuth") == 0) {
      def->kind = FEMU_FN_TRIG_AUTH_BLOCKING;
      char ev_str[128];
      if (!fn_jcopy_str(trig, "eventType", ev_str, sizeof(ev_str))) {
        fn_set_err(err_buf, err_cap, "blockingAuth trigger %s missing eventType", def->name);
        goto fail;
      }
      if (strstr(ev_str, "beforeCreate") != NULL) {
        def->blocking_event = FEMU_FN_BLOCK_BEFORE_CREATE;
      } else if (strstr(ev_str, "beforeSignIn") != NULL) {
        def->blocking_event = FEMU_FN_BLOCK_BEFORE_SIGN_IN;
      } else if (strstr(ev_str, "beforeSendEmail") != NULL) {
        def->blocking_event = FEMU_FN_BLOCK_BEFORE_SEND_EMAIL;
      } else if (strstr(ev_str, "beforeSendSms") != NULL) {
        def->blocking_event = FEMU_FN_BLOCK_BEFORE_SEND_SMS;
      } else {
        fn_set_err(err_buf, err_cap, "unsupported blockingAuth eventType %s", ev_str);
        goto fail;
      }
      const femu_json_val_t *idt = fn_jget(trig, "idToken");
      const femu_json_val_t *act = fn_jget(trig, "accessToken");
      const femu_json_val_t *rft = fn_jget(trig, "refreshToken");
      def->blocking_id_token = (idt && idt->kind == FEMU_JSON_BOOL && idt->u.bool_val);
      def->blocking_access_token = (act && act->kind == FEMU_JSON_BOOL && act->u.bool_val);
      def->blocking_refresh_token = (rft && rft->kind == FEMU_JSON_BOOL && rft->u.bool_val);
    } else if (strcmp(ttype, "eventarc") == 0) {
      const femu_json_val_t *filters = fn_jget(trig, "filters");
      const femu_json_val_t *jev = fn_jget(trig, "eventType");
      const femu_json_val_t *jch = fn_jget(trig, "channel");
      char event[257], channel[513];
      if (!jev || jev->kind != FEMU_JSON_STRING || jev->u.str_val.len == 0U ||
          jev->u.str_val.len >= sizeof(event) ||
          memchr(jev->u.str_val.ptr, '\0', jev->u.str_val.len) != NULL ||
          !jch || jch->kind != FEMU_JSON_STRING || jch->u.str_val.len == 0U ||
          jch->u.str_val.len >= sizeof(channel) ||
          memchr(jch->u.str_val.ptr, '\0', jch->u.str_val.len) != NULL ||
          !fn_jcopy_str(trig, "eventType", event, sizeof(event)) ||
          !fn_jcopy_str(trig, "channel", channel, sizeof(channel))) {
        fn_set_err(err_buf, err_cap, "invalid Eventarc trigger %s", def->name);
        goto fail;
      }
      if (strcmp(event, FEMU_FN_ALERT_EVENT) == 0 && strcmp(channel, "google") == 0) {
        const femu_json_val_t *type = fn_jget(filters, "alerttype"), *app = fn_jget(filters, "appid");
        if (!type || type->kind != FEMU_JSON_STRING || type->u.str_val.len >= sizeof(def->alert_type) ||
            !fn_jcopy_str(filters, "alerttype", def->alert_type, sizeof(def->alert_type)) ||
            (app && (app->kind != FEMU_JSON_STRING || app->u.str_val.len >= sizeof(def->alert_app) ||
                     !fn_jcopy_str(filters, "appid", def->alert_app, sizeof(def->alert_app))))) {
          fn_set_err(err_buf, err_cap, "invalid Firebase alert trigger %s", def->name);
          goto fail;
        }
        def->kind = FEMU_FN_TRIG_ALERT;
        def->alert_has_app = app != NULL;
      } else {
        def->kind = FEMU_FN_TRIG_EVENTARC;
        snprintf(def->eventarc_event_type, sizeof(def->eventarc_event_type), "%s", event);
        snprintf(def->eventarc_channel, sizeof(def->eventarc_channel), "%s", channel);
        if (filters && filters->kind == FEMU_JSON_OBJECT) {
          femu_slice_t fj = {0};
          if (femu_json_write(filters, &arena, &fj) != FEMU_JSON_OK) {
            fn_set_err(err_buf, err_cap, "failed to serialize Eventarc filters for %s", def->name);
            goto fail;
          }
          def->eventarc_filters_json = (char *)malloc(fj.len + 1U);
          if (!def->eventarc_filters_json) {
            fn_set_err(err_buf, err_cap, "out of memory");
            goto fail;
          }
          if (fj.len > 0U) memcpy(def->eventarc_filters_json, fj.ptr, fj.len);
          def->eventarc_filters_json[fj.len] = '\0';
        } else {
          def->eventarc_filters_json = (char *)malloc(3U);
          if (!def->eventarc_filters_json) {
            fn_set_err(err_buf, err_cap, "out of memory");
            goto fail;
          }
          memcpy(def->eventarc_filters_json, "{}", 3U);
        }
      }
    } else if (strcmp(ttype, "remoteConfig") == 0) {
      def->kind = FEMU_FN_TRIG_REMOTE_CONFIG;
    } else if (strcmp(ttype, "pubsub") == 0) {
      def->kind = FEMU_FN_TRIG_PUBSUB;
      if (!fn_jcopy_str(trig, "topic", def->pubsub_topic, sizeof(def->pubsub_topic)) ||
          def->pubsub_topic[0] == '\0') {
        fn_set_err(err_buf, err_cap, "pubsub trigger %s missing topic", def->name);
        goto fail;
      }
    } else if (strcmp(ttype, "tasks") == 0) {
      def->kind = FEMU_FN_TRIG_TASKS;
      if (!fn_read_task_queue(trig, production_defaults, &def->task_queue)) {
        fn_set_err(err_buf, err_cap, "task queue %s has invalid rateLimits", def->name);
        goto fail;
      }
    } else if (strcmp(ttype, "schedule") == 0) {
      def->kind = FEMU_FN_TRIG_SCHEDULE;
      if (!fn_jcopy_str(trig, "schedule", def->schedule_expr, sizeof(def->schedule_expr))) {
        fn_set_err(err_buf, err_cap, "schedule trigger %s missing schedule", def->name);
        goto fail;
      }
      def->schedule_retry = fn_schedule_retry(trig);
      const femu_json_val_t *zone = fn_jget(trig, "timeZone");
      const bool unset = zone == NULL || zone->kind == FEMU_JSON_NULL;
      const bool configured = default_zone != NULL && default_zone[0] != 0;
      if (unset && configured) {
        fn_copy_cstr(def->schedule_tz, sizeof(def->schedule_tz), default_zone, strlen(default_zone));
        def->has_schedule_tz = true;
      } else if (femu_fn_schedule_default_pacific(strict, def->generation, unset, configured)) {
        static const char pacific[] = "America/Los_Angeles";
        fn_copy_cstr(def->schedule_tz, sizeof(def->schedule_tz), pacific, sizeof(pacific) - 1U);
        def->has_schedule_tz = true;
      } else if (zone != NULL && zone->kind == FEMU_JSON_STRING && zone->u.str_val.len != 0U) {
        fn_copy_cstr(def->schedule_tz, sizeof(def->schedule_tz), (const char *)zone->u.str_val.ptr, zone->u.str_val.len);
        def->has_schedule_tz = true;
      } else {
        fn_copy_cstr(def->schedule_tz, sizeof(def->schedule_tz), "UTC", 3U);
      }
      if (!femu_fn_schedule_parse(
              def->schedule_expr, def->schedule_tz, &def->schedule, err_buf, err_cap)) {
        goto fail;
      }
      if (refusal == NULL) {
        const double seconds = fn_task_number(fn_jget(trig, "retryConfig"), "maxRetrySeconds", 0.0);
        const femu_fn_schedule_retry_t retry = def->schedule_retry;
        const uint8_t reason = femu_fn_schedule_refusal(strict, retry.retry_count, isfinite(seconds) && trunc(seconds) != seconds,
                                                       retry.min_backoff_seconds, retry.max_backoff_seconds);
        if (reason == 1U) refusal = "invalid retry count. The retry_count must be a positive integer less than 5: invalid argument";
        if (reason == 2U) refusal = "retryConfig.max_retry_duration.nanos cannot be set: invalid argument";
        if (reason == 3U) refusal = "retryConfig.min_backoff_duration must be less than or equal to retryConfig.max_backoff_duration: invalid argument";
        refused_index = reg->count;
      }
      def->has_last_scheduled = true;
      def->last_scheduled_ms = anchor_now_ms;
    } else {
      continue;
    }

    reg->count++;
  }

  if (!fn_read_ignored(reg, &root, &arena, err_buf, err_cap)) goto fail;
  if (refusal != NULL) {
    fn_set_err(err_buf, err_cap, "manifest: function \"%s\": Cloud Scheduler refuses this schedule's job (HTTP 400 INVALID_ARGUMENT): %s",
               reg->defs[refused_index].name, refusal);
    goto fail;
  }
  femu_arena_destroy(&arena);
  return true;

fail:
  femu_fn_registry_destroy(reg);
  femu_arena_destroy(&arena);
  return false;
}

bool femu_fn_registry_load_manifest_json(femu_fn_registry_t *reg,
                                        const char *manifest_json,
                                        size_t manifest_len,
                                        const char *default_bucket,
                                        int64_t anchor_now_ms,
                                        char *err_buf,
                                        size_t err_cap) {
  return femu_fn_registry_load_worker(reg, false, false, false, NULL, manifest_json, manifest_len, default_bucket, anchor_now_ms, err_buf, err_cap);
}

bool femu_fn_registry_load_configured_manifest_json(femu_fn_registry_t *reg,
                                                   const char *manifest_json,
                                                   size_t manifest_len,
                                                   const char *default_bucket,
                                                   int64_t anchor_now_ms,
                                                   char *err_buf,
                                                   size_t err_cap) {
  return femu_fn_registry_load_worker(reg, true, false, false, NULL, manifest_json, manifest_len, default_bucket, anchor_now_ms, err_buf, err_cap);
}

const femu_fn_def_t *femu_fn_registry_find(const femu_fn_registry_t *reg, const char *name) {
  if (!reg || !name) return NULL;
  for (uint32_t i = 0U; i < reg->count; i++) {
    if (strcmp(reg->defs[i].name, name) == 0) {
      return &reg->defs[i];
    }
  }
  return NULL;
}

const femu_fn_def_t *femu_fn_registry_find_http(const femu_fn_registry_t *reg,
                                                const char *region,
                                                const char *name) {
  if (!reg || !region || !name) return NULL;
  for (uint32_t i = 0U; i < reg->count; i++) {
    const femu_fn_def_t *d = &reg->defs[i];
    if ((d->kind == FEMU_FN_TRIG_HTTPS || d->kind == FEMU_FN_TRIG_CALLABLE) &&
        strcmp(d->region, region) == 0 && strcmp(d->name, name) == 0) {
      return d;
    }
  }
  return NULL;
}

const femu_fn_def_t *femu_fn_registry_find_blocking(const femu_fn_registry_t *reg,
                                                    femu_fn_blocking_event_t ev) {
  if (!reg) return NULL;
  for (uint32_t i = 0U; i < reg->count; i++) {
    const femu_fn_def_t *d = &reg->defs[i];
    if (d->kind == FEMU_FN_TRIG_AUTH_BLOCKING && d->blocking_event == ev) {
      return d;
    }
  }
  return NULL;
}

/* =========================================================================
 * 6. EventOutbox, Retained History Ring, Dead-Letter Ring, & Worker Log Ring
 * ========================================================================= */

const char *femu_fn_event_state_name(femu_fn_event_state_t st) {
  switch (st) {
    case FEMU_FN_EV_PENDING: return "pending";
    case FEMU_FN_EV_LEASED: return "leased";
    case FEMU_FN_EV_RUNNING: return "running";
    case FEMU_FN_EV_RETRY_WAITING: return "retry_waiting";
    case FEMU_FN_EV_SUCCEEDED: return "succeeded";
    case FEMU_FN_EV_DEAD_LETTERED: return "dead_lettered";
    case FEMU_FN_EV_CANCELLED: return "cancelled";
    case FEMU_FN_EV_DISCARDED_STALE_EPOCH: return "discarded_stale_epoch";
  }
  return "unknown";
}

static void fn_record_free_payloads(femu_fn_event_record_t *rec) {
  if (!rec) return;
  free(rec->event_json);
  rec->event_json = NULL;
  rec->event_json_len = 0U;
  free(rec->params_json);
  rec->params_json = NULL;
  rec->params_json_len = 0U;
  free(rec->task_emulator_key.ptr);
  rec->task_emulator_key = (femu_mut_slice_t){0};
  free(rec->task_extended_id);
  rec->task_extended_id = NULL;
}

static void fn_record_clone_meta(femu_fn_event_record_t *dst, const femu_fn_event_record_t *src) {
  fn_record_free_payloads(dst);
  *dst = *src;
  dst->event_json = NULL;
  dst->event_json_len = 0U;
  dst->params_json = NULL;
  dst->params_json_len = 0U;
  dst->task_extended_id = NULL;
  dst->task_emulator_key = (femu_mut_slice_t){0};
}

static void fn_outbox_push_history(femu_fn_outbox_t *ob, femu_fn_event_record_t *rec) {
  if (!ob->history) {
    ob->history = (femu_fn_event_record_t *)calloc(FEMU_FN_MAX_HISTORY_RECORDS, sizeof(*ob->history));
    if (!ob->history) return;
  }
  uint32_t slot;
  if (ob->history_count < FEMU_FN_MAX_HISTORY_RECORDS) {
    slot = femu_fn_ring_slot_index(ob->history_head, ob->history_count, FEMU_FN_MAX_HISTORY_RECORDS);
    ob->history_count++;
  } else {
    slot = ob->history_head;
    ob->history_head = femu_fn_ring_slot_index(ob->history_head, 1U, FEMU_FN_MAX_HISTORY_RECORDS);
  }
  fn_record_clone_meta(&ob->history[slot], rec);
  ob->history[slot].task_extended_id = rec->task_extended_id;
  rec->task_extended_id = NULL;
}

static void fn_outbox_push_dead_letter(femu_fn_outbox_t *ob, const femu_fn_event_record_t *rec) {
  if (!ob->dead_letters) {
    ob->dead_letters = (femu_fn_event_record_t *)calloc(FEMU_FN_MAX_DEAD_LETTERS, sizeof(*ob->dead_letters));
    if (!ob->dead_letters) return;
  }
  uint32_t slot;
  if (ob->dead_count < FEMU_FN_MAX_DEAD_LETTERS) {
    slot = femu_fn_ring_slot_index(ob->dead_head, ob->dead_count, FEMU_FN_MAX_DEAD_LETTERS);
    ob->dead_count++;
  } else {
    slot = ob->dead_head;
    ob->dead_head = femu_fn_ring_slot_index(ob->dead_head, 1U, FEMU_FN_MAX_DEAD_LETTERS);
  }
  fn_record_clone_meta(&ob->dead_letters[slot], rec);
}

static void fn_outbox_dec_counter(femu_fn_outbox_t *ob, femu_fn_event_state_t st) {
  switch (st) {
    case FEMU_FN_EV_PENDING:
      if (ob->pending_count > 0U) ob->pending_count--;
      break;
    case FEMU_FN_EV_LEASED:
      if (ob->leased_count > 0U) ob->leased_count--;
      break;
    case FEMU_FN_EV_RUNNING:
      if (ob->running_count > 0U) ob->running_count--;
      break;
    case FEMU_FN_EV_RETRY_WAITING:
      if (ob->retry_waiting_count > 0U) ob->retry_waiting_count--;
      break;
    default:
      break;
  }
}

static void fn_outbox_inc_counter(femu_fn_outbox_t *ob, femu_fn_event_state_t st) {
  switch (st) {
    case FEMU_FN_EV_PENDING: ob->pending_count++; break;
    case FEMU_FN_EV_LEASED: ob->leased_count++; break;
    case FEMU_FN_EV_RUNNING: ob->running_count++; break;
    case FEMU_FN_EV_RETRY_WAITING: ob->retry_waiting_count++; break;
    default: break;
  }
}

void femu_fn_outbox_init(femu_fn_outbox_t *ob) {
  if (!ob) return;
  memset(ob, 0, sizeof(*ob));
  ob->epoch = 1ULL;
  ob->next_seq_id = 1ULL;
  ob->background_triggers_enabled = true;
  ob->next_log_seq = 1ULL;
}

void femu_fn_outbox_destroy(femu_fn_outbox_t *ob) {
  if (!ob) return;
  for (uint32_t i = 0U; i < ob->active_count; i++) {
    fn_record_free_payloads(&ob->active[i]);
  }
  free(ob->active);
  ob->active = NULL;
  ob->active_count = 0U;
  ob->active_cap = 0U;
  ob->active_bytes = 0ULL;

  if (ob->history) {
    for (uint32_t i = 0U; i < FEMU_FN_MAX_HISTORY_RECORDS; i++) {
      fn_record_free_payloads(&ob->history[i]);
    }
    free(ob->history);
    ob->history = NULL;
  }
  ob->history_head = 0U;
  ob->history_count = 0U;

  if (ob->dead_letters) {
    for (uint32_t i = 0U; i < FEMU_FN_MAX_DEAD_LETTERS; i++) {
      fn_record_free_payloads(&ob->dead_letters[i]);
    }
    free(ob->dead_letters);
    ob->dead_letters = NULL;
  }
  ob->dead_head = 0U;
  ob->dead_count = 0U;

  if (ob->logs) {
    for (uint32_t i = 0U; i < FEMU_FN_MAX_LOG_RECORDS; i++) {
      free(ob->logs[i].message);
      ob->logs[i].message = NULL;
      ob->logs[i].message_len = 0U;
    }
    free(ob->logs);
    ob->logs = NULL;
  }
  ob->log_head = 0U;
  ob->log_count = 0U;
  ob->log_bytes = 0ULL;
}

bool femu_fn_outbox_can_enqueue(const femu_fn_outbox_t *ob,
                                uint32_t add_records,
                                uint64_t add_bytes) {
  if (!ob) return false;
  return femu_fn_outbox_can_admit(ob->active_count, add_records, ob->active_bytes, add_bytes);
}

static size_t fn_append_u64_dec(char *dst, size_t pos, size_t cap, uint64_t v) {
  if (v < 10ULL) {
    if (pos + 1U < cap) dst[pos++] = (char)('0' + (unsigned)v);
    if (cap > 0U) dst[pos] = '\0';
    return pos;
  }
  char rev[20];
  size_t n = 0U;
  if (v == 0ULL) {
    rev[n++] = '0';
  } else {
    while (v > 0ULL && n < 20U) {
      rev[n++] = (char)('0' + (v % 10ULL));
      v /= 10ULL;
    }
  }
  while (n > 0U && pos + 1U < cap) {
    dst[pos++] = rev[--n];
  }
  if (cap > 0U) dst[pos] = '\0';
  return pos;
}

static size_t fn_append_lit(char *dst, size_t pos, size_t cap, const char *s) {
  if (!s) return pos;
  while (*s != '\0' && pos + 1U < cap) {
    dst[pos++] = *s++;
  }
  if (cap > 0U) dst[pos] = '\0';
  return pos;
}

static void fn_outbox_check_loop_rate(femu_fn_outbox_t *ob, const char *fn_name, uint64_t now_ms) {
  while (ob->recent_count > 0U) {
    uint64_t oldest = ob->recent_enqueue_ms[ob->recent_head];
    if (now_ms >= oldest && (now_ms - oldest) > FEMU_FN_LOOP_WARN_WINDOW_MS) {
      ob->recent_head = femu_fn_ring_slot_index(ob->recent_head, 1U, FEMU_FN_LOOP_WARN_THRESHOLD);
      ob->recent_count--;
    } else {
      break;
    }
  }
  if (ob->recent_count + 1U >= FEMU_FN_LOOP_WARN_THRESHOLD) {
    ob->loop_warnings_emitted++;
    char warn_msg[256];
    size_t pos = 0U;
    pos = fn_append_lit(warn_msg, pos, sizeof(warn_msg),
                        "Potential recursive trigger loop detected: >= ");
    pos = fn_append_u64_dec(warn_msg, pos, sizeof(warn_msg), (uint64_t)FEMU_FN_LOOP_WARN_THRESHOLD);
    pos = fn_append_lit(warn_msg, pos, sizeof(warn_msg),
                        " background events enqueued within 5s (latest: ");
    pos = fn_append_lit(warn_msg, pos, sizeof(warn_msg), fn_name ? fn_name : "");
    pos = fn_append_lit(warn_msg, pos, sizeof(warn_msg), ")");
    femu_fn_outbox_append_log(ob, now_ms, "WARNING", fn_name ? fn_name : "", "", warn_msg, pos);
    /* Reset window so warning does not spam every single subsequent write in the same burst. */
    ob->recent_head = 0U;
    ob->recent_count = 0U;
    return;
  }
  uint32_t slot =
      femu_fn_ring_slot_index(ob->recent_head, ob->recent_count, FEMU_FN_LOOP_WARN_THRESHOLD);
  ob->recent_enqueue_ms[slot] = now_ms;
  ob->recent_count++;
}

static bool fn_outbox_ensure_active_cap(femu_fn_outbox_t *ob, uint32_t needed) {
  if (needed > FEMU_FN_MAX_ACTIVE_RECORDS) return false;
  if (needed <= ob->active_cap) return true;
  uint32_t new_cap = ob->active_cap == 0U ? FEMU_FN_ACTIVE_INIT_CAP : ob->active_cap;
  while (new_cap < needed && new_cap < FEMU_FN_MAX_ACTIVE_RECORDS) {
    new_cap = (new_cap > FEMU_FN_MAX_ACTIVE_RECORDS / 2U) ? FEMU_FN_MAX_ACTIVE_RECORDS : (new_cap * 2U);
  }
  femu_fn_event_record_t *grown =
      (femu_fn_event_record_t *)malloc((size_t)new_cap * sizeof(femu_fn_event_record_t));
  if (!grown) return false;
  if (ob->active != NULL && ob->active_count > 0U) {
    for (uint32_t k = 0U; k < ob->active_count; k++) {
      grown[k] = ob->active[k];
    }
  }
  free(ob->active);
  ob->active = grown;
  ob->active_cap = new_cap;
  return true;
}

static bool fn_outbox_init_staged_record(femu_fn_event_record_t *rec,
                                         const femu_fn_def_t *def,
                                         const char *trigger_type,
                                         const char *event_id,
                                         const char *event_json,
                                         size_t event_json_len,
                                         const char *params_json,
                                         size_t params_json_len,
                                         uint64_t now_ms) {
  char *ev_copy = (char *)malloc(event_json_len + 1U);
  if (!ev_copy) return false;
  if (event_json_len > 0U) memcpy(ev_copy, event_json, event_json_len);
  ev_copy[event_json_len] = '\0';

  char *pm_copy = NULL;
  if (params_json && params_json_len > 0U) {
    pm_copy = (char *)malloc(params_json_len + 1U);
    if (!pm_copy) {
      free(ev_copy);
      return false;
    }
    memcpy(pm_copy, params_json, params_json_len);
    pm_copy[params_json_len] = '\0';
  }

  static const femu_fn_event_record_t zero_record;
  *rec = zero_record;
  if (event_id && event_id[0]) {
    fn_copy_cstr(rec->event_id, sizeof(rec->event_id), event_id, strlen(event_id));
  }
  fn_copy_cstr(rec->function_name, sizeof(rec->function_name), def->name, strlen(def->name));
  fn_copy_cstr(rec->entry_point, sizeof(rec->entry_point), def->entry_point, strlen(def->entry_point));
  fn_copy_cstr(rec->trigger_type, sizeof(rec->trigger_type), trigger_type, strlen(trigger_type));
  rec->generation = def->generation;
  rec->timeout_ms = def->timeout_ms;
  rec->retry = def->retry_policy;
  if (def->kind == FEMU_FN_TRIG_SCHEDULE && def->retry_enabled) {
    const femu_fn_schedule_retry_t *config = &def->schedule_retry;
    bool first = def->generation == 1U;
    bool defaults = config->min_backoff_seconds == 0U && config->max_backoff_seconds == 0U;
    uint64_t minimum = defaults ? 5U : config->min_backoff_seconds;
    uint64_t maximum = defaults ? 3600U : config->max_backoff_seconds;
    rec->retry.max_attempts = femu_fn_schedule_attempts(first, config->retry_count);
    rec->retry.min_backoff_ms = femu_fn_schedule_millis(minimum);
    rec->retry.max_backoff_ms = femu_fn_schedule_millis(maximum < minimum ? minimum : maximum);
    rec->retry.max_doublings = config->max_doublings == 0U ? 5U : config->max_doublings;
    rec->schedule_retry_window_ms = first ? 0U : femu_fn_schedule_millis(config->max_retry_seconds);
    rec->schedule_retry_origin_ms = now_ms;
  }
  rec->state = FEMU_FN_EV_PENDING;
  rec->attempt = 0U;
  rec->created_ms = now_ms;
  rec->next_due_ms = now_ms;
  rec->event_json = ev_copy;
  rec->event_json_len = event_json_len;
  rec->params_json = pm_copy;
  rec->params_json_len = (pm_copy != NULL) ? params_json_len : 0U;
  return true;
}

void femu_fn_outbox_stage_begin(femu_fn_outbox_tx_t *tx) {
  if (!tx) return;
  memset(tx, 0, sizeof(*tx));
}

void femu_fn_outbox_stage_truncate(femu_fn_outbox_tx_t *tx, uint32_t keep) {
  while (tx->count > keep) {
    femu_fn_event_record_t *record = &tx->items[--tx->count];
    tx->bytes -= (uint64_t)record->event_json_len + record->params_json_len + record->retained_metadata_bytes;
    fn_record_free_payloads(record);
  }
}

void femu_fn_outbox_stage_abort(femu_fn_outbox_tx_t *tx) {
  if (!tx) return;
  femu_fn_outbox_stage_truncate(tx, 0U);
  free(tx->items);
  memset(tx, 0, sizeof(*tx));
}

bool femu_fn_outbox_stage_add(femu_fn_outbox_t *ob,
                              femu_fn_outbox_tx_t *tx,
                              const femu_fn_def_t *def,
                              const char *trigger_type,
                              const char *event_id,
                              const char *event_json,
                              size_t event_json_len,
                              const char *params_json,
                              size_t params_json_len,
                              uint64_t now_ms) {
  if (!ob || !tx || !def || !trigger_type || !event_json) return false;
  if (!femu_fn_trigger_enabled(ob->background_triggers_enabled, def->kind == FEMU_FN_TRIG_TASKS,
                               def->kind == FEMU_FN_TRIG_SCHEDULE)) return true;

  uint64_t payload_bytes = (uint64_t)event_json_len + ((params_json && params_json_len > 0U) ? (uint64_t)params_json_len : 0ULL);
  if (!femu_fn_outbox_can_admit(ob->active_count, tx->count, ob->active_bytes, tx->bytes)) {
    return false;
  }
  if (!femu_fn_outbox_can_admit(
          ob->active_count + tx->count, 1U, ob->active_bytes + tx->bytes, payload_bytes)) {
    return false;
  }
  if (!fn_outbox_ensure_active_cap(ob, ob->active_count + tx->count + 1U)) {
    return false;
  }
  if (tx->count == tx->cap) {
    uint32_t ncap = tx->cap == 0U ? FEMU_FN_TX_INIT_CAP : (tx->cap * 2U);
    if (ncap > FEMU_FN_MAX_ACTIVE_RECORDS) ncap = FEMU_FN_MAX_ACTIVE_RECORDS;
    femu_fn_event_record_t *ni =
        (femu_fn_event_record_t *)malloc((size_t)ncap * sizeof(femu_fn_event_record_t));
    if (!ni) return false;
    if (tx->items != NULL && tx->count > 0U) {
      for (uint32_t k = 0U; k < tx->count; k++) {
        ni[k] = tx->items[k];
      }
    }
    free(tx->items);
    tx->items = ni;
    tx->cap = ncap;
  }
  if (!fn_outbox_init_staged_record(&tx->items[tx->count],
                                    def,
                                    trigger_type,
                                    event_id,
                                    event_json,
                                    event_json_len,
                                    params_json,
                                    params_json_len,
                                    now_ms)) {
    return false;
  }
  tx->count++;
  tx->bytes += payload_bytes;
  return true;
}

static void fn_format_invocation_id(char *out, size_t out_cap, uint64_t epoch, uint64_t seq_id) {
  if (out_cap < 8U) {
    if (out_cap > 0U) out[0] = '\0';
    return;
  }
  memcpy(out, "inv-", 4U);
  size_t pos = fn_append_u64_dec(out, 4U, out_cap, epoch);
  if (pos + 1U < out_cap) out[pos++] = '-';
  (void)fn_append_u64_dec(out, pos, out_cap, seq_id);
}

void femu_fn_outbox_stage_commit(femu_fn_outbox_t *ob, femu_fn_outbox_tx_t *tx) {
  if (!ob || !tx) return;
  for (uint32_t i = 0U; i < tx->count; i++) {
    femu_fn_event_record_t *rec = &ob->active[ob->active_count++];
    *rec = tx->items[i];
    rec->seq_id = ob->next_seq_id++;
    rec->epoch = ob->epoch;
    fn_format_invocation_id(rec->invocation_id, sizeof(rec->invocation_id), rec->epoch, rec->seq_id);
    if (rec->event_id[0] == '\0') {
      fn_copy_cstr(rec->event_id, sizeof(rec->event_id), rec->invocation_id, strlen(rec->invocation_id));
    }
    uint64_t payload_bytes = (uint64_t)rec->event_json_len + (uint64_t)rec->params_json_len + rec->retained_metadata_bytes;
    ob->active_bytes += payload_bytes;
    ob->pending_count++;
    fn_outbox_check_loop_rate(ob, rec->function_name, rec->created_ms);
  }
  free(tx->items);
  memset(tx, 0, sizeof(*tx));
}

bool femu_fn_outbox_enqueue(femu_fn_outbox_t *ob,
                            const femu_fn_def_t *def,
                            const char *trigger_type,
                            const char *event_id,
                            const char *event_json,
                            size_t event_json_len,
                            const char *params_json,
                            size_t params_json_len,
                            uint64_t now_ms,
                            uint64_t *out_seq_id) {
  if (!ob || !def || !trigger_type || !event_json) return false;
  femu_fn_outbox_tx_t tx;
  femu_fn_outbox_stage_begin(&tx);
  if (!femu_fn_outbox_stage_add(ob,
                                &tx,
                                def,
                                trigger_type,
                                event_id,
                                event_json,
                                event_json_len,
                                params_json,
                                params_json_len,
                                now_ms)) {
    femu_fn_outbox_stage_abort(&tx);
    return false;
  }
  if (tx.count == 0U) {
    if (out_seq_id) *out_seq_id = 0ULL;
    return true;
  }
  femu_fn_outbox_stage_commit(ob, &tx);
  if (out_seq_id) *out_seq_id = ob->active[ob->active_count - 1U].seq_id;
  return true;
}

bool femu_fn_event_waiting_for_schedule(const femu_fn_event_record_t *rec, femu_i128_t instant) {
  bool future = rec->task_has_schedule && femu_i128_cmp(instant, rec->task_schedule) < 0;
  return femu_fn_task_waits_for_schedule(rec->attempt, rec->task_run_now, future);
}

const femu_fn_event_record_t *femu_fn_outbox_lease_and_start_next(femu_fn_outbox_t *ob,
                                                                    uint64_t now_ms,
                                                                    femu_i128_t instant) {
  return femu_fn_outbox_lease_and_start_next_at(ob, now_ms, instant, now_ms);
}

static uint64_t fn_outbox_saturating_time(uint64_t base, uint64_t offset) {
  return UINT64_MAX - base >= offset ? base + offset : UINT64_MAX;
}

static void fn_outbox_retire_active_at(femu_fn_outbox_t *ob, uint32_t idx) {
  femu_fn_event_record_t *rec = &ob->active[idx];
  uint64_t bytes = (uint64_t)rec->event_json_len + (uint64_t)rec->params_json_len + rec->retained_metadata_bytes;
  bytes += rec->task_emulator_key.len;
  if (rec->task_extended_id != NULL) bytes += (uint64_t)strlen(rec->task_extended_id) + 1U;
  if (ob->active_bytes >= bytes) ob->active_bytes -= bytes;
  else ob->active_bytes = 0ULL;

  if (rec->task_dispatch && rec->epoch == ob->epoch && ob->task_name_retired != NULL) {
    ob->task_name_retired(ob->task_name_context, rec);
  }
  if (rec->state == FEMU_FN_EV_SUCCEEDED && !rec->task_dispatch) {
    ob->succeeded_events_total += ob->succeeded_events_total != UINT64_MAX;
  } else if (rec->state == FEMU_FN_EV_DEAD_LETTERED) {
    uint64_t *total = rec->task_dispatch ? &ob->failed_tasks_total : &ob->dead_lettered_events_total;
    *total += *total != UINT64_MAX;
  }
  fn_outbox_push_history(ob, rec);
  if (rec->state == FEMU_FN_EV_DEAD_LETTERED) {
    fn_outbox_push_dead_letter(ob, rec);
  }
  fn_record_free_payloads(rec);

  if (idx + 1U < ob->active_count) {
    memmove(&ob->active[idx],
            &ob->active[idx + 1U],
            (size_t)(ob->active_count - idx - 1U) * sizeof(femu_fn_event_record_t));
  }
  ob->active_count--;
}

static bool fn_outbox_retire_expired_task(femu_fn_outbox_t *outbox, uint32_t index, uint64_t now_ms, uint64_t task_now_ms) {
  femu_fn_event_record_t *rec = &outbox->active[index];
  if (!rec->task_dispatch || rec->attempt == 0U || rec->attempt < rec->task_attempt_limit ||
      task_now_ms <= rec->task_retry_expiry_ms) {
    return false;
  }
  uint8_t state = (uint8_t)rec->state;
  uint32_t attempt = rec->attempt;
  if (!FemuFunctionsSpec_fn_event_step((uint8_t)FEMU_FN_ACT_CANCEL, rec->retry.max_attempts, now_ms,
                                        rec->next_due_ms, rec->epoch, outbox->epoch, &state, &attempt)) {
    return false;
  }
  fn_outbox_dec_counter(outbox, rec->state);
  rec->state = (femu_fn_event_state_t)state;
  rec->finished_ms = now_ms;
  rec->task_finished_ms = task_now_ms;
  outbox->failed_tasks_total += outbox->failed_tasks_total != UINT64_MAX;
  fn_outbox_retire_active_at(outbox, index);
  return true;
}

const femu_fn_event_record_t *femu_fn_outbox_lease_and_start_next_at(femu_fn_outbox_t *ob,
                                                                  uint64_t now_ms, femu_i128_t instant,
                                                                  uint64_t task_now_ms) {
  return femu_fn_outbox_lease_selected(ob, now_ms, instant, task_now_ms, NULL, NULL);
}

/* Divide one second by the exact binary64 rate and round upward once. */
static unsigned __int128 fn_task_rate_period(double rate) {
  uint64_t bits;
  memcpy(&bits, &rate, sizeof(bits));
  unsigned exponent = (unsigned)((bits >> 52) & 0x7ffU);
  uint64_t significand = (bits & UINT64_C(0xfffffffffffff)) | (exponent == 0U ? 0U : UINT64_C(1) << 52);
  unsigned __int128 maximum = (unsigned __int128)UINT64_MAX * 1000000000U + 999999999U;
  if (significand == 0U) return 0U;
  unsigned __int128 quotient = 1000000000U / significand;
  uint64_t remainder = 1000000000U % significand;
  for (unsigned bit = exponent == 0U ? 1U : exponent; bit < 1075U; bit++) {
    remainder *= 2U;
    quotient = quotient * 2U + remainder / significand;
    if (quotient > maximum) return 0U;
    remainder %= significand;
  }
  quotient += remainder != 0U;
  return quotient <= maximum ? quotient : 0U;
}

static uint32_t fn_task_strict_capacity(double rate) {
  if (rate == 1.0) return 10U;
  if (rate == 500.0) return 100U;
  return rate > 1.0 ? (uint32_t)rate : 1U;
}

void femu_fn_task_rate_init(femu_fn_task_rate_t *bucket, double rate, bool strict, unsigned __int128 now) {
  *bucket = (femu_fn_task_rate_t){.last_nanos = now};
  if (!strict || !(rate > 0.0 && rate <= 500.0)) return;
  bucket->period_nanos = fn_task_rate_period(rate);
  if (rate == 1.0 || rate == 500.0) {
    bucket->budget_nanos = bucket->period_nanos * fn_task_strict_capacity(rate);
  }
}

void femu_fn_task_rate_refill(femu_fn_task_rate_t *bucket, double rate, bool strict, unsigned __int128 now) {
  unsigned __int128 elapsed = now < bucket->last_nanos ? 0U : now - bucket->last_nanos;
  if (strict) {
    if (bucket->period_nanos != 0U) {
      unsigned __int128 capacity = bucket->period_nanos * fn_task_strict_capacity(rate);
      unsigned __int128 room = capacity - bucket->budget_nanos;
      bucket->budget_nanos += elapsed < room ? elapsed : room;
    }
  } else {
    if (elapsed < 1000000000U) return;
    double seconds = (double)(elapsed / 1000000000U) + (double)(elapsed % 1000000000U) / 1.0e9;
    bucket->tokens = fmin(bucket->tokens + seconds * rate, fmax(rate, 1.1));
  }
  bucket->last_nanos = now;
}

bool femu_fn_task_rate_ready(const femu_fn_task_rate_t *bucket, bool strict) {
  return strict ? bucket->period_nanos != 0U && bucket->budget_nanos >= bucket->period_nanos
                : bucket->tokens >= 1.0;
}

void femu_fn_task_rate_take(femu_fn_task_rate_t *bucket, bool strict) {
  if (!femu_fn_task_rate_ready(bucket, strict)) return;
  if (strict) bucket->budget_nanos -= bucket->period_nanos;
  else bucket->tokens -= 1.0;
}

femu_fn_event_record_t *femu_fn_outbox_lease_selected(femu_fn_outbox_t *ob,
    uint64_t now_ms, femu_i128_t instant, uint64_t task_now_ms,
    femu_fn_dispatch_eligible_t eligible, void *context) {
  if (!ob || ob->pending_count == 0U) return NULL;
  uint32_t i = 0U;
  while (i < ob->active_count) {
    femu_fn_event_record_t *rec = &ob->active[i];
    if (rec->state != FEMU_FN_EV_PENDING || femu_fn_event_waiting_for_schedule(rec, instant)) {
      i++;
      continue;
    }
    if (fn_outbox_retire_expired_task(ob, i, now_ms, task_now_ms)) continue;

    if (eligible && !eligible(rec, context)) {
      i++;
      continue;
    }

    uint8_t st = (uint8_t)rec->state;
    uint32_t att = rec->attempt;
    if (!FemuFunctionsSpec_fn_event_step((uint8_t)FEMU_FN_ACT_LEASE,
                                         rec->retry.max_attempts,
                                         now_ms,
                                         rec->next_due_ms,
                                         rec->epoch,
                                         ob->epoch,
                                         &st,
                                         &att)) {
      i++;
      continue;
    }
    if (!FemuFunctionsSpec_fn_event_step((uint8_t)FEMU_FN_ACT_START,
                                         rec->retry.max_attempts,
                                         now_ms,
                                         rec->next_due_ms,
                                         rec->epoch,
                                         ob->epoch,
                                         &st,
                                         &att)) {
      i++;
      continue;
    }
    fn_outbox_dec_counter(ob, rec->state);
    rec->state = (femu_fn_event_state_t)st;
    rec->attempt = att;
    rec->started_ms = now_ms;
    if (rec->task_dispatch && att == 1U) {
      rec->task_retry_expiry_ms = fn_outbox_saturating_time(task_now_ms, rec->task_retry_budget_ms);
    }
    fn_outbox_inc_counter(ob, rec->state);
    return rec;
  }
  return NULL;
}

uint32_t femu_fn_outbox_run_tasks_now(femu_fn_outbox_t *ob, uint32_t queue, femu_slice_t id) {
  uint32_t released = 0U;
  for (uint32_t i = 0U; i < ob->active_count; i++) {
    femu_fn_event_record_t *rec = &ob->active[i];
    if (!femu_fn_task_can_release(rec->task_dispatch, rec->state == FEMU_FN_EV_PENDING, rec->attempt,
                                  rec->task_run_now, rec->task_queue_index, queue)) continue;
    if (id.ptr != NULL && rec->task_emulator_key.ptr != NULL) {
      femu_slice_t name = femu_fn_task_key_name(rec->task_emulator_key);
      if (!femu_slice_eq(id, name) && !femu_slice_eq(id, femu_fn_task_leaf(name))) continue;
    } else if (id.ptr != NULL) {
      const char *stored = rec->task_extended_id != NULL ? rec->task_extended_id : rec->event_id;
      if (!femu_slice_eq(id, femu_slice_from_cstr(stored))) continue;
    }
    rec->task_run_now = true;
    released++;
  }
  return released;
}

bool femu_fn_outbox_cancel_pending_task(femu_fn_outbox_t *ob, uint64_t seq_id, uint64_t now_ms,
                                           uint64_t task_now_ms, bool release_name) {
  if (!ob) return false;
  for (uint32_t i = 0U; i < ob->active_count; i++) {
    femu_fn_event_record_t *rec = &ob->active[i];
    if (rec->seq_id != seq_id || !rec->task_dispatch || rec->state != FEMU_FN_EV_PENDING || rec->attempt != 0U) continue;
    uint8_t state = (uint8_t)rec->state;
    uint32_t attempt = rec->attempt;
    if (!FemuFunctionsSpec_fn_event_step((uint8_t)FEMU_FN_ACT_CANCEL, rec->retry.max_attempts, now_ms,
                                          rec->next_due_ms, rec->epoch, ob->epoch, &state, &attempt)) return false;
    fn_outbox_dec_counter(ob, rec->state);
    rec->state = (femu_fn_event_state_t)state;
    rec->finished_ms = now_ms;
    rec->task_finished_ms = task_now_ms;
    rec->task_name_released = release_name;
    fn_outbox_retire_active_at(ob, i);
    return true;
  }
  return false;
}

static uint64_t fn_task_backoff_ms(const femu_fn_retry_policy_t *policy, uint32_t failed_attempt) {
  uint32_t doubles = failed_attempt < policy->max_doublings ? failed_attempt : policy->max_doublings;
  uint64_t minimum = policy->min_backoff_ms;
  uint64_t maximum = policy->max_backoff_ms;
  if (minimum == 0U) return 0U;
  if (doubles >= 64U || minimum > (maximum >> doubles)) return maximum;
  uint64_t step = minimum << doubles;
  uint64_t factor = (uint64_t)(failed_attempt - doubles) + 1U;
  return step <= maximum / factor ? step * factor : maximum;
}

bool femu_fn_outbox_complete(femu_fn_outbox_t *ob, uint64_t seq_id, bool ok, const char *err_msg, uint64_t now_ms) {
  return femu_fn_outbox_complete_at(ob, seq_id, ok, err_msg, now_ms, now_ms, 0U);
}

bool femu_fn_outbox_complete_at(femu_fn_outbox_t *ob, uint64_t seq_id, bool ok, const char *err_msg,
                                uint64_t now_ms, uint64_t task_now_ms, uint16_t task_status) {
  if (!ob) return false;
  for (uint32_t i = 0U; i < ob->active_count; i++) {
    femu_fn_event_record_t *rec = &ob->active[i];
    if (rec->seq_id != seq_id) continue;

    uint8_t st = (uint8_t)rec->state;
    uint32_t att = rec->attempt;
    bool retry = rec->attempt < rec->retry.max_attempts;
    if (!ok && !retry && rec->schedule_retry_window_ms != 0U) {
      uint64_t origin = rec->schedule_retry_origin_ms;
      uint64_t elapsed = now_ms < origin ? 0U : now_ms - origin;
      uint64_t delay = femu_fn_retry_backoff_for_failure(&rec->retry, rec->attempt);
      if (femu_fn_schedule_extend(rec->attempt, elapsed, delay, rec->schedule_retry_window_ms)) {
        rec->retry.max_attempts = rec->attempt + 1U;
        retry = true;
      }
    }
    bool extended_task_retry = rec->task_dispatch && rec->attempt >= rec->task_attempt_limit;
    if (extended_task_retry) {
      retry = retry && rec->task_retry_budget_ms > 0U && task_now_ms <= rec->task_retry_expiry_ms;
    }
    uint8_t act = ok ? (uint8_t)FEMU_FN_ACT_COMPLETE_OK
                     : (retry ? (uint8_t)FEMU_FN_ACT_SCHEDULE_RETRY : (uint8_t)FEMU_FN_ACT_DEAD_LETTER);
    if (!FemuFunctionsSpec_fn_event_step(
            act, rec->retry.max_attempts, now_ms, rec->next_due_ms, rec->epoch, ob->epoch, &st, &att)) {
      return false;
    }

    fn_outbox_dec_counter(ob, rec->state);
    rec->state = (femu_fn_event_state_t)st;
    rec->attempt = att;
    rec->finished_ms = now_ms;
    if (rec->task_dispatch) rec->task_finished_ms = task_now_ms;
    if (!ok && rec->task_dispatch && task_status != 0U) {
      rec->task_previous_response = task_status;
      if (task_status < 500U || task_status >= 600U) rec->task_execution_count++;
    }
    if (!ok && err_msg) {
      fn_copy_cstr(rec->last_error, sizeof(rec->last_error), err_msg, strlen(err_msg));
    }

    if (FemuFunctionsSpec_fn_event_is_terminal(st)) {
      fn_outbox_retire_active_at(ob, i);
    } else {
      uint64_t backoff = rec->task_dispatch ? fn_task_backoff_ms(&rec->retry, rec->attempt - (rec->task_strict ? 1U : 0U))
                                            : femu_fn_retry_backoff_for_failure(&rec->retry, rec->attempt);
      if (rec->task_dispatch) backoff = femu_fn_task_retry_gap(rec->task_production_gaps, rec->attempt, backoff);
      uint64_t current = rec->task_dispatch ? task_now_ms : now_ms;
      uint64_t due = fn_outbox_saturating_time(current, backoff);
      rec->next_due_ms = extended_task_retry && rec->task_retry_expiry_ms < due ? rec->task_retry_expiry_ms : due;
      fn_outbox_inc_counter(ob, rec->state);
    }
    return true;
  }
  return false;
}

void femu_fn_outbox_on_worker_crash(femu_fn_outbox_t *ob, const char *reason, uint64_t now_ms) {
  femu_fn_outbox_on_worker_crash_at(ob, reason, now_ms, now_ms);
}

void femu_fn_outbox_on_worker_crash_at(femu_fn_outbox_t *ob, const char *reason, uint64_t now_ms, uint64_t task_now_ms) {
  if (!ob) return;
  uint32_t i = 0U;
  while (i < ob->active_count) {
    femu_fn_event_record_t *rec = &ob->active[i];
    if (rec->state == FEMU_FN_EV_RUNNING || rec->state == FEMU_FN_EV_LEASED) {
      uint64_t seq = rec->seq_id;
      (void)femu_fn_outbox_complete_at(ob, seq, false, reason ? reason : "worker crashed", now_ms, task_now_ms, 0U);
      /* If `rec` retired to terminal history/dead-letter, `active[i]` is now the next record. */
      if (i < ob->active_count && ob->active[i].seq_id != seq) {
        continue;
      }
    }
    i++;
  }
}

uint32_t femu_fn_outbox_promote_due_retries(femu_fn_outbox_t *ob, uint64_t now_ms) {
  return femu_fn_outbox_promote_due_retries_at(ob, now_ms, now_ms);
}

uint32_t femu_fn_outbox_promote_due_retries_at(femu_fn_outbox_t *ob, uint64_t now_ms, uint64_t task_now_ms) {
  if (!ob || ob->retry_waiting_count == 0U) return 0U;
  uint32_t promoted = 0U;
  uint32_t i = 0U;
  while (i < ob->active_count) {
    femu_fn_event_record_t *rec = &ob->active[i];
    if (rec->state != FEMU_FN_EV_RETRY_WAITING) {
      i++;
      continue;
    }
    uint8_t st = (uint8_t)rec->state;
    uint32_t att = rec->attempt;
    if (fn_outbox_retire_expired_task(ob, i, now_ms, task_now_ms)) continue;
    if (FemuFunctionsSpec_fn_event_step((uint8_t)FEMU_FN_ACT_PROMOTE_DUE,
                                        rec->retry.max_attempts,
                                        rec->task_dispatch ? task_now_ms : now_ms,
                                        rec->next_due_ms,
                                        rec->epoch,
                                        ob->epoch,
                                        &st,
                                        &att)) {
      fn_outbox_dec_counter(ob, rec->state);
      rec->state = (femu_fn_event_state_t)st;
      fn_outbox_inc_counter(ob, rec->state);
      promoted++;
    }
    i++;
  }
  return promoted;
}

void femu_fn_outbox_bump_epoch_and_clear(femu_fn_outbox_t *ob,
                                         bool clear_history_and_logs,
                                         uint64_t now_ms) {
  if (!ob) return;
  ob->epoch++;
  while (ob->active_count > 0U) {
    femu_fn_event_record_t *rec = &ob->active[0];
    uint8_t st = (uint8_t)rec->state;
    uint32_t att = rec->attempt;
    (void)FemuFunctionsSpec_fn_event_step((uint8_t)FEMU_FN_ACT_EPOCH_RESET,
                                          rec->retry.max_attempts,
                                          now_ms,
                                          rec->next_due_ms,
                                          rec->epoch,
                                          ob->epoch,
                                          &st,
                                          &att);
    fn_outbox_dec_counter(ob, rec->state);
    rec->state = (femu_fn_event_state_t)st;
    rec->finished_ms = now_ms;
    fn_outbox_retire_active_at(ob, 0U);
  }
  ob->pending_count = 0U;
  ob->leased_count = 0U;
  ob->running_count = 0U;
  ob->retry_waiting_count = 0U;
  ob->active_bytes = 0ULL;
  ob->recent_head = 0U;
  ob->recent_count = 0U;

  ob->failed_tasks_total = 0U;
  if (clear_history_and_logs) {
    ob->history_head = 0U;
    ob->history_count = 0U;
    ob->dead_head = 0U;
    ob->dead_count = 0U;
    if (ob->logs) {
      for (uint32_t i = 0U; i < FEMU_FN_MAX_LOG_RECORDS; i++) {
        free(ob->logs[i].message);
        ob->logs[i].message = NULL;
        ob->logs[i].message_len = 0U;
      }
    }
    ob->log_head = 0U;
    ob->log_count = 0U;
    ob->log_bytes = 0ULL;
  }
}

bool femu_fn_outbox_is_quiescent(const femu_fn_outbox_t *ob,
                                 bool scope_all,
                                 uint32_t active_http_count) {
  if (!ob) return active_http_count == 0U;
  return FemuFunctionsSpec_fn_is_quiescent(scope_all,
                                           ob->pending_count,
                                           ob->leased_count,
                                           ob->running_count,
                                           active_http_count,
                                           ob->retry_waiting_count);
}

void femu_fn_outbox_append_log(femu_fn_outbox_t *ob,
                               uint64_t timestamp_ms,
                               const char *severity,
                               const char *function_name,
                               const char *invocation_id,
                               const char *message,
                               size_t message_len) {
  if (!ob) return;
  if (!ob->logs) {
    ob->logs = (femu_fn_log_entry_t *)calloc(FEMU_FN_MAX_LOG_RECORDS, sizeof(*ob->logs));
    if (!ob->logs) return;
  }
  if (message_len > FEMU_FN_MAX_LOG_MSG_BYTES) message_len = FEMU_FN_MAX_LOG_MSG_BYTES;

  /* Evict oldest log entries while byte budget (`8 MiB`) or slot budget (`1000`) requires space. */
  while (ob->log_count > 0U &&
         (ob->log_count >= FEMU_FN_MAX_LOG_RECORDS ||
          ob->log_bytes + (uint64_t)message_len > FEMU_FN_MAX_LOG_BYTES)) {
    femu_fn_log_entry_t *old = &ob->logs[ob->log_head];
    if (ob->log_bytes >= (uint64_t)old->message_len) {
      ob->log_bytes -= (uint64_t)old->message_len;
    } else {
      ob->log_bytes = 0ULL;
    }
    free(old->message);
    old->message = NULL;
    old->message_len = 0U;
    ob->log_head = femu_fn_ring_slot_index(ob->log_head, 1U, FEMU_FN_MAX_LOG_RECORDS);
    ob->log_count--;
  }

  char *mcopy = (char *)malloc(message_len + 1U);
  if (!mcopy) return;
  if (message_len > 0U && message) {
#ifdef CBMC_LINK_FUNCTIONS_C
    for (size_t i = 0U; i < message_len; i++) {
      mcopy[i] = message[i];
    }
#else
    memcpy(mcopy, message, message_len);
#endif
  }
  mcopy[message_len] = '\0';

  uint32_t slot = femu_fn_ring_slot_index(ob->log_head, ob->log_count, FEMU_FN_MAX_LOG_RECORDS);
  femu_fn_log_entry_t *dst = &ob->logs[slot];
  memset(dst, 0, sizeof(*dst));
  dst->seq = ob->next_log_seq++;
  dst->timestamp_ms = timestamp_ms;
  fn_copy_cstr(dst->severity, sizeof(dst->severity), severity ? severity : "INFO", strlen(severity ? severity : "INFO"));
  if (function_name) {
    fn_copy_cstr(dst->function_name, sizeof(dst->function_name), function_name, strlen(function_name));
  }
  if (invocation_id) {
    fn_copy_cstr(dst->invocation_id, sizeof(dst->invocation_id), invocation_id, strlen(invocation_id));
  }
  dst->message = mcopy;
  dst->message_len = message_len;
  ob->log_count++;
  ob->log_bytes += (uint64_t)message_len;
}

/* =========================================================================
 * 7. Deterministic Event IDs & `HttpsError` Status Mapping (`events.rs`)
 * ========================================================================= */

static uint64_t fn_seeded_stream_init(const char *seed, size_t len) {
  uint64_t state = 0xcbf29ce484222325ULL;
  for (size_t i = 0U; i < len; i++) {
    state = (state ^ (uint64_t)(uint8_t)seed[i]) * 0x0100000001b3ULL;
  }
  state ^= ((uint64_t)len) * 0x9e3779b97f4a7c15ULL;
  return state;
}

static uint64_t fn_seeded_stream_next(uint64_t *state) {
  *state += 0x9e3779b97f4a7c15ULL;
  uint64_t z = *state;
  z = (z ^ (z >> 30U)) * 0xbf58476d1ce4e5b9ULL;
  z = (z ^ (z >> 27U)) * 0x94d049bb133111ebULL;
  return z ^ (z >> 31U);
}

void femu_fn_remote_event_id(const char *project, uint64_t version, char out[32]) {
  if (version > UINT32_MAX) {
    snprintf(out, 32, "v%llu", (unsigned long long)version);
    return;
  }
  char seed[96];
  snprintf(seed, sizeof(seed), "remote-config/%s/firebase", project);
  uint64_t state = fn_seeded_stream_init(seed, strlen(seed));
  uint32_t key = (uint32_t)fn_seeded_stream_next(&state);
  uint32_t n = (uint32_t)version;
  uint32_t id = ((n ^ (n >> 16)) * 0x9e3779b1U) ^ key;
  snprintf(out, 32, "%d", (int32_t)(id ? id : key));
}

void femu_fn_database_id_bytes(const char *seed, uint8_t bytes[20]) {
  uint64_t state = fn_seeded_stream_init(seed, strlen(seed));
  uint64_t word = 0;
  for (size_t i = 0; i < 20; i++) {
    if (i % 8 == 0) word = fn_seeded_stream_next(&state);
    bytes[i] = (uint8_t)(word >> (56 - (i % 8) * 8));
  }
}

void femu_fn_event_id_uuid(const char *seed, char out_uuid[37]) {
  if (!out_uuid) return;
  const char *s = seed ? seed : "";
  uint64_t st = fn_seeded_stream_init(s, strlen(s));
  uint64_t hi = fn_seeded_stream_next(&st);
  uint64_t lo = fn_seeded_stream_next(&st);
  uint8_t b[16];
  for (int i = 0; i < 8; i++) {
    b[i] = (uint8_t)(hi >> (56 - i * 8));
    b[8 + i] = (uint8_t)(lo >> (56 - i * 8));
  }
  b[6] = (uint8_t)((b[6] & 0x0fU) | 0x40U);
  b[8] = (uint8_t)((b[8] & 0x3fU) | 0x80U);
  (void)snprintf(out_uuid,
                 37U,
                 "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                 b[0], b[1], b[2], b[3],
                 b[4], b[5],
                 b[6], b[7],
                 b[8], b[9],
                 b[10], b[11], b[12], b[13], b[14], b[15]);
}

void femu_fn_storage_event_id(const char *seed, char out_id[32]) {
  if (!out_id) return;
  const uint64_t id_first = 10000000000000000ULL;
  const uint64_t id_span = 90000000000000000ULL;
  const uint64_t id_step = 61803398874989483ULL;
  const char *s = seed ? seed : "";
  size_t len = strlen(s);
  const char *dash = strrchr(s, '-');
  bool has_counted = false;
  uint64_t n = 0ULL;
  size_t sess_len = 0U;
  if (dash && dash[1] != '\0') {
    bool digits_ok = true;
    for (const char *p = dash + 1; *p != '\0'; p++) {
      if (*p < '0' || *p > '9') {
        digits_ok = false;
        break;
      }
      n = n * 10ULL + (uint64_t)(*p - '0');
    }
    if (digits_ok) {
      has_counted = true;
      sess_len = (size_t)(dash - s);
    }
  }

  uint64_t pos_u64 = 0ULL;
  if (has_counted) {
    uint64_t st = fn_seeded_stream_init(s, sess_len);
    uint64_t off = fn_seeded_stream_next(&st);
    __uint128_t pos = ((__uint128_t)off + (__uint128_t)n * (__uint128_t)id_step) % (__uint128_t)id_span;
    pos_u64 = (uint64_t)pos;
  } else {
    uint64_t st = fn_seeded_stream_init(s, len);
    pos_u64 = fn_seeded_stream_next(&st) % id_span;
  }
  (void)snprintf(out_id, 32U, "%" PRIu64, id_first + pos_u64);
}

void femu_fn_pubsub_subscription_id(const char *project_id,
                                    const char *region,
                                    const char *fn_name,
                                    uint8_t generation,
                                    const char *topic,
                                    char *out_buf,
                                    size_t out_cap) {
  if (!out_buf || out_cap == 0U) return;
  if (generation != 2U) {
    (void)snprintf(out_buf, out_cap, "emulator-sub-%s", topic ? topic : "");
    return;
  }
  const char *parts[3] = {
      project_id ? project_id : "",
      region ? region : "us-central1",
      fn_name ? fn_name : "",
  };
  uint64_t h = 0xcbf29ce484222325ULL;
  for (int i = 0; i < 3; i++) {
    for (const char *p = parts[i]; *p != '\0'; p++) {
      h ^= (uint64_t)(uint8_t)(*p);
      h *= 0x0100000001b3ULL;
    }
    h ^= 0ULL;
    h *= 0x0100000001b3ULL;
  }
  uint64_t fn_num = h % 1000000ULL;
  uint64_t sub_num = (h / 1000000ULL) % 1000ULL;
  char lower_fn[128];
  size_t flen = strlen(parts[2]);
  if (flen >= sizeof(lower_fn)) flen = sizeof(lower_fn) - 1U;
  for (size_t i = 0U; i < flen; i++) {
    unsigned char c = (unsigned char)parts[2][i];
    lower_fn[i] = (char)((c >= 'A' && c <= 'Z') ? (c - 'A' + 'a') : c);
  }
  lower_fn[flen] = '\0';
  (void)snprintf(out_buf,
                 out_cap,
                 "eventarc-%s-%s-%06" PRIu64 "-sub-%03" PRIu64,
                 parts[1],
                 lower_fn,
                 fn_num,
                 sub_num);
}

uint16_t femu_fn_https_error_status_from_name(const char *code_name, const char **out_grpc_status) {
  static const struct {
    const char *slug;
    const char *canonical;
    uint8_t id;
  } k_codes[17] = {
      {"ok", "OK", 0U},
      {"cancelled", "CANCELLED", 1U},
      {"unknown", "UNKNOWN", 2U},
      {"invalid-argument", "INVALID_ARGUMENT", 3U},
      {"deadline-exceeded", "DEADLINE_EXCEEDED", 4U},
      {"not-found", "NOT_FOUND", 5U},
      {"already-exists", "ALREADY_EXISTS", 6U},
      {"permission-denied", "PERMISSION_DENIED", 7U},
      {"unauthenticated", "UNAUTHENTICATED", 8U},
      {"resource-exhausted", "RESOURCE_EXHAUSTED", 9U},
      {"failed-precondition", "FAILED_PRECONDITION", 10U},
      {"aborted", "ABORTED", 11U},
      {"out-of-range", "OUT_OF_RANGE", 12U},
      {"unimplemented", "UNIMPLEMENTED", 13U},
      {"internal", "INTERNAL", 14U},
      {"unavailable", "UNAVAILABLE", 15U},
      {"data-loss", "DATA_LOSS", 16U},
  };
  if (code_name) {
    for (size_t i = 0U; i < 17U; i++) {
      if (strcmp(code_name, k_codes[i].slug) == 0 || strcmp(code_name, k_codes[i].canonical) == 0) {
        if (out_grpc_status) *out_grpc_status = k_codes[i].canonical;
        return FemuFunctionsSpec_fn_https_error_http_status(k_codes[i].id);
      }
    }
  }
  if (out_grpc_status) *out_grpc_status = "INTERNAL";
  return FemuFunctionsSpec_fn_https_error_http_status(14U);
}

#endif /* !C2PULSE */

#define FEMU_FN_INTERIM_HEAD_MAX 65536U

size_t femu_fn_http_interim_head_len(const uint8_t *buf, size_t len) {
  /* Shortest head: "HTTP/1.1 1xx" (12 bytes) + CRLF CRLF. */
  if (len < 16U || memcmp(buf, "HTTP/1.", 7U) != 0 || buf[8] != ' ' || buf[9] != '1' ||
      buf[10] < '0' || buf[10] > '9' || buf[11] < '0' || buf[11] > '9' ||
      (buf[10] == '0' && buf[11] == '1')) {
    return 0U;
  }
  size_t scan_end = len < FEMU_FN_INTERIM_HEAD_MAX ? len : FEMU_FN_INTERIM_HEAD_MAX;
  for (size_t i = 12U; i + 4U <= scan_end; i++) {
    if (buf[i] == '\r' && buf[i + 1U] == '\n' && buf[i + 2U] == '\r' && buf[i + 3U] == '\n') return i + 4U;
  }
  return 0U;
}
