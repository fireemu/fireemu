#include "femu_fn_core_rules.h"
#include "femu_fn_core_text.h"
#include "femu_fn_core_env.h"
#include "femu_fn_core_dispatch.h"
#include "femu_fn_core_stats.h"
#include "femu_fn_core_recent.h"
#include "femu_fn_core_schedule.h"
#include "femu_functions_pal.h"
#include "femu_fn_schedule_retry.h"

#ifndef C2PULSE

#include "femu_functions.h"
#include "femu_regular_file.h"
#include "femu_fn_database.h"
#include "femu_calendar_zone.h"
#include "femu_functions_task_lookup.h"
#include "femu_fn_schedule_limits.h"
#include "femu_fn_profile.h"
#include "femu_fn_runtime_policy.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "femu_arena.h"
#include "femu_dec2flt.h"
#include "femu_json.h"
#include "femu_format.h"
#include "femu_fn_manifest_name.h"
#include "femu_text_fit.h"
#include "femu_bytes_decide.h"
#include "femu_tzdb_bundle.h"

#define fn_set_err(err_buf, err_cap, ...) ((void)femu_format_bounded((err_buf), (err_buf) ? (err_cap) : 0U, __VA_ARGS__))

/* `b` is always a lowercase ASCII literal keyword. */
#define fn_ascii_ieq_n(a, a_len, b) \
  femu_fn_ascii_ieq((const uint8_t *)(a), (a_len), (const uint8_t *)(b), strlen(b))

/* =========================================================================
 * 1. Firestore Document Trigger PathPattern (`fireemu-core-functions/src/pattern.rs`)
 * ========================================================================= */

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

  const uint8_t *raw_bytes = (const uint8_t *)raw;
  size_t start = femu_fn_skip_byte(raw_bytes, 0U, raw_len, '/');
  size_t end = femu_fn_trim_byte_end(raw_bytes, start, raw_len, '/');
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
    size_t slash = femu_fn_find_byte(raw_bytes, pos, end, '/');
    size_t seg_len = slash - pos;
    const char *seg_ptr = raw + pos;
    bool is_last = (slash == end);

    if (seg_len == 0U) {
      fn_set_err(err_buf, err_cap, "pattern has an empty segment");
      return false;
    }

    femu_fn_pattern_seg_t *dst = &out->segs[out->seg_count];
    uint32_t form = femu_fn_segment_shape(raw_bytes, pos, slash);
    if (form == 1U) {
      dst->kind = FEMU_FN_SEG_SINGLE_WILDCARD;
      dst->text[0] = '\0';
    } else if (form == 2U) {
      if (!is_last) {
        fn_set_err(err_buf, err_cap, "a multi-segment wildcard must be the last segment");
        return false;
      }
      dst->kind = FEMU_FN_SEG_MULTI_WILDCARD;
      dst->text[0] = '\0';
      out->ends_with_multi = true;
    } else if (form == 3U) {
      size_t name_len = 0U;
      uint32_t shape = femu_fn_capture_shape(raw_bytes + pos, seg_len, sizeof(dst->text), &name_len);
      if (shape == 0U) {
        fn_set_err(err_buf, err_cap, "malformed capture \"%.*s\"", (int)seg_len, seg_ptr);
        return false;
      }
      const char *inner = seg_ptr + 1U;
      bool is_multi = shape == 2U;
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

  const uint8_t *path_bytes = (const uint8_t *)doc_path;
  size_t start = femu_fn_skip_byte(path_bytes, 0U, doc_path_len, '/');
  size_t end = femu_fn_trim_byte_end(path_bytes, start, doc_path_len, '/');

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
          size_t slash = femu_fn_find_byte(path_bytes, cur_pos, end, '/');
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

bool femu_fn_env_validate_user_key(bool passthrough, const char *key,
                                   size_t key_len,
                                   char *err_buf,
                                   size_t err_cap) {
  if (!key || key_len > UINT32_MAX) {
    fn_set_err(err_buf, err_cap, "Key is empty or too long.");
    return false;
  }
  if (passthrough && ((key_len >= 9U && !memcmp(key, "CLOUDSDK_", 9U)) ||
                      (key_len >= 8U && !memcmp(key, "FIREEMU_", 8U)) ||
                      (key_len == 30U && !memcmp(key, "GOOGLE_APPLICATION_CREDENTIALS", 30U)) ||
                      (key_len == 18U && !memcmp(key, "FUNCTIONS_EMULATOR", 18U)) ||
                      (key_len >= 14U && !memcmp(key + key_len - 14U, "_EMULATOR_HOST", 14U)))) return false;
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
    const char *held = env->entries[i].key;
    if (femu_fn_same_text((const uint8_t *)held, strlen(held), (const uint8_t *)key, key_len)) {
      free(env->entries[i].value);
      env->entries[i].value = vcopy;
      env->entries[i].is_secret = is_secret;
      return true;
    }
  }

  if (env->count == env->cap) {
    size_t new_cap = femu_fn_next_cap(env->cap, 16U, SIZE_MAX / sizeof(femu_fn_env_entry_t));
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

/* White space of a dotenv text (`char::is_whitespace` without U+0085, and the byte order mark). */
#define fn_dotenv_space_at(value, available) femu_fn_dotenv_space((const uint8_t *)(value), 0U, (available))
#define fn_skip_dotenv_space(text, pos, end) femu_fn_dotenv_skip((const uint8_t *)(text), (pos), (end))

/* The text of a dotenv file as Node.js reads it with "utf8": each ill-formed sequence becomes U+FFFD, so no value can
 * put raw bytes into the runner's JSON frames. CRLF and bare CR become LF (`env.rs:141`). NULL: out of memory. */
static char *fn_dotenv_decode(const uint8_t *content, size_t len, size_t *out_len) {
  size_t room = femu_fn_dotenv_room(len, SIZE_MAX);
  char *text = room != 0U ? (char *)malloc(room) : NULL;
  if (!text) return NULL;
  size_t used = 0U;
  for (size_t at = 0U; at < len;) {
    size_t width;
    /* Zeros after the end: a sequence the file cuts short is one ill-formed sequence, as before any other byte. */
    uint8_t ahead[4] = {0};
    memcpy(ahead, content + at, len - at < sizeof(ahead) ? len - at : sizeof(ahead));
    uint32_t unit = femu_fn_dotenv_unit(ahead[0], ahead[1] == '\n', femu_utf8_step(content, len, at),
                                        femu_fn_bad_utf8_prefix(ahead, sizeof(ahead)), &width);
    size_t written = unit == FEMU_FN_DOTENV_NEWLINE ? 1U : unit == FEMU_FN_DOTENV_REPLACE ? 3U : width;
    memcpy(text + used, unit == FEMU_FN_DOTENV_NEWLINE ? "\n" : unit == FEMU_FN_DOTENV_REPLACE ? "\xef\xbf\xbd" :
           (const char *)content + at, written);
    used += written;
    at += width;
  }
  text[used] = '\0';
  *out_len = used;
  return text;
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

  size_t nlen = 0U;
  char *norm = fn_dotenv_decode((const uint8_t *)content, content_len, &nlen);
  if (!norm) {
    fn_set_err(err_buf, err_cap, "out of memory");
    return false;
  }

  femu_fn_env_t staged;
  femu_fn_env_init(&staged);

  size_t pos = 0U;
  while (pos < nlen) {
    /* LINE_RE permits whitespace across physical lines before export, the key and '='. */
    pos = fn_skip_dotenv_space(norm, pos, nlen);
    if (pos == nlen) break;
    if (norm[pos] == '#') {
      pos = femu_fn_find_byte((const uint8_t *)norm, pos, nlen, '\n');
      continue;
    }
    if (nlen - pos > 6U && memcmp(norm + pos, "export", 6U) == 0 && norm[pos + 6U] != '=') {
      pos += 6U;
      pos = fn_skip_dotenv_space(norm, pos, nlen);
    }
    const char *assign = norm + pos;
    while (pos < nlen && femu_fn_dotenv_key_byte((uint8_t)norm[pos])) pos++;
    size_t k_end = (size_t)(norm + pos - assign);
    pos = fn_skip_dotenv_space(norm, pos, nlen);
    if (!k_end || pos == nlen || norm[pos] != '=') {
      fn_set_err(err_buf, err_cap, "Invalid dotenv file, error on lines: invalid assignment");
      femu_fn_env_destroy(&staged);
      free(norm);
      return false;
    }
    size_t begin = ++pos;
    pos = fn_skip_dotenv_space(norm, pos, nlen);
    /* Only the quoted alternatives consume leading newlines. */
    size_t close_idx = 0U;
    bool quoted = pos < nlen && (norm[pos] == '\'' || norm[pos] == '"');
    if (quoted) {
      close_idx = femu_fn_quote_end((const uint8_t *)norm + pos + 1U, nlen - pos - 1U, (uint8_t)norm[pos]);
      if (close_idx == nlen - pos - 1U) quoted = !validate_keys;
    }
    if (quoted && validate_keys) {
      size_t tail = pos + close_idx + 2U;
      while (tail < nlen && norm[tail] != '\n') {
        size_t width = fn_dotenv_space_at(norm + tail, nlen - tail);
        if (!width) break;
        tail += width;
      }
      quoted = tail == nlen || norm[tail] == '\n' || norm[tail] == '#';
    }
    if (quoted) {
      size_t ulen = 0U;
      char *uval = malloc(close_idx + 1U);
      if (uval != NULL) {
        ulen = fn_unescape_dotenv_val((uint8_t *)uval, (const uint8_t *)norm + pos + 1U, close_idx, norm[pos] == 39);
      }
      if (!uval || !femu_fn_env_set(&staged, assign, k_end, uval, ulen, is_secret)) {
        free(uval);
        femu_fn_env_destroy(&staged);
        free(norm);
        return false;
      }
      free(uval);
      pos += close_idx + 1U;
      pos = femu_fn_find_byte((const uint8_t *)norm, pos, nlen, '\n');
    } else {
      pos = femu_fn_find_byte((const uint8_t *)norm, begin, nlen, '\n');
      const char *head = norm + begin;
      size_t head_len = pos - begin;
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
      if (!is_secret && !strcmp(staged.entries[i].key, "FIREBASE_DATABASE_EMULATOR_HOST")) {
        /* This authority is embedded in the worker's JSON database URL. */
        const char *host = staged.entries[i].value;
        if (strlen(host) > 260U || host[strspn(host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_:[]")]) {
          fn_set_err(err_buf, err_cap, "Invalid FIREBASE_DATABASE_EMULATOR_HOST");
          femu_fn_env_destroy(&staged);
          return false;
        }
        continue;
      }
      if (!femu_fn_env_validate_user_key(
              false, staged.entries[i].key, strlen(staged.entries[i].key), kerr, sizeof(kerr))) {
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

/* Opened relative to its directory, so the length of the directory's path cannot shorten or refuse the file's name. */
static bool fn_read_optional_file(int dir, const char *name, char **out_buf, size_t *out_len, bool *out_exists) {
  *out_buf = NULL;
  *out_len = 0U;
  *out_exists = false;
  int fd = openat(dir, name, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
  if (fd < 0) return true;
  struct stat st;
  FILE *fp = femu_regular_fd_stream(fd, &st);
  if (!fp) {
    close(fd);
    return false;
  }
  *out_exists = true;
  if (fseek(fp, 0L, SEEK_END) != 0) {
    fclose(fp);
    return false;
  }
  long sz = ftell(fp);
  if (!femu_fn_config_size_ok((int64_t)sz)) {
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
    int n = snprintf(proj_file, sizeof(proj_file), ".env.%s", project_id);
    /* No file can have a longer name; a shortened one would name another file. */
    if (!femu_text_fits(n, sizeof(proj_file), false)) proj_file[0] = '\0';
  }

  const char *files[4] = {".env", proj_file[0] ? proj_file : NULL, ".env.local", ".secret.local"};
  bool is_secret_flags[4] = {false, false, false, true};

  int dir = open(functions_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dir < 0) {
    if (errno == ENOENT || errno == ENOTDIR) return true; /* no directory, no files */
    fn_set_err(err_buf, err_cap, "failed opening %s: %s", functions_dir, strerror(errno));
    return false;
  }

  for (size_t i = 0U; i < 4U; i++) {
    if (!files[i]) continue;
    char *data = NULL;
    size_t dlen = 0U;
    bool exists = false;
    if (!fn_read_optional_file(dir, files[i], &data, &dlen, &exists)) {
      fn_set_err(err_buf, err_cap, "failed reading %s in %s", files[i], functions_dir);
      close(dir);
      femu_fn_env_destroy(out_env);
      return false;
    }
    if (!exists) continue;
    bool ok = femu_fn_dotenv_parse(data, dlen, true, is_secret_flags[i], out_env, err_buf, err_cap);
    free(data);
    if (!ok) {
      close(dir);
      femu_fn_env_destroy(out_env);
      return false;
    }
  }

  /* Optional `.runtimeconfig.json` -> `CLOUD_RUNTIME_CONFIG` */
  char *rc_data = NULL;
  size_t rc_len = 0U;
  bool rc_exists = false;
  bool rc_read = fn_read_optional_file(dir, ".runtimeconfig.json", &rc_data, &rc_len, &rc_exists);
  close(dir);
  if (rc_read && rc_exists) {
    if (femu_fn_find_byte((const uint8_t *)rc_data, 0U, rc_len, 0U) < rc_len) {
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

static const struct {
  const char *name;
  int32_t seconds;
} k_fixed_zones[] = {
    {"", 0}, {"UTC", 0}, {"Etc/UTC", 0}, {"GMT", 0}, {"Etc/GMT", 0},
    {"Asia/Tokyo", 32400}, {"Asia/Seoul", 32400}, {"Japan", 32400},
    {"Asia/Shanghai", 28800}, {"Asia/Singapore", 28800}, {"Asia/Hong_Kong", 28800}, {"Asia/Taipei", 28800},
    {"Asia/Kuala_Lumpur", 28800},
    {"Asia/Bangkok", 25200}, {"Asia/Jakarta", 25200}, {"Asia/Ho_Chi_Minh", 25200},
    {"Asia/Kolkata", 19800}, {"Asia/Calcutta", 19800},
    {"Asia/Dubai", 14400}, {"Africa/Johannesburg", 7200}, {"Africa/Lagos", 3600},
    {"Africa/Nairobi", 10800}, {"Asia/Riyadh", 10800},
    {"America/Phoenix", -25200}, {"Pacific/Honolulu", -36000},
};

bool femu_fn_tz_fixed_offset_seconds(const char *tz, int32_t *out_offset_sec) {
  if (!out_offset_sec) return false;
  const char *name = tz ? tz : "";
  size_t len = strlen(name);
  for (size_t i = 0U; i < sizeof(k_fixed_zones) / sizeof(k_fixed_zones[0]); i++) {
    const char *known = k_fixed_zones[i].name;
    if (femu_fn_same_text((const uint8_t *)name, len, (const uint8_t *)known, strlen(known))) {
      *out_offset_sec = k_fixed_zones[i].seconds;
      return true;
    }
  }
  return false;
}

static bool fn_cron_parse_val(const char *s,
                              size_t len,
                              const char *const *names,
                              size_t names_count,
                              uint32_t base,
                              uint32_t *out_v) {
  if (femu_fn_digits_u32((const uint8_t *)s, len, out_v)) {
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

static bool fn_cron_parse_field(bool strict, const char *s,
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
    size_t comma = femu_fn_find_byte((const uint8_t *)s, pos, len, ',');
    const char *item = s + pos;
    size_t item_len = comma - pos;
    if (item_len == 0U) return false;

    const char *slash = memchr(item, '/', item_len);
    const char *range_ptr = item;
    size_t range_len = item_len;
    uint32_t step = 1U;
    if (slash) {
      range_len = (size_t)(slash - item);
      if (!femu_fn_digits_u32((const uint8_t *)slash + 1U, item_len - range_len - 1U, &step) || step == 0U) {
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
        hi = femu_fn_single_end(strict, range_ptr[0] >= '0' && range_ptr[0] <= '9', step, v, max_v);
      }
    }

    if (!femu_fn_cron_range_ok(lo, hi, min_v, max_v)) {
      return false;
    }
    mask |= femu_fn_cron_mask(lo, hi, step);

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
  const uint8_t *text = (const uint8_t *)s;
  uint32_t count = 0U;
  size_t i = femu_fn_word_start(text, 0U, len);
  while (i < len) {
    size_t start = i;
    i = femu_fn_word_end(text, start, len);
    if (count < max_words) {
      out_ptrs[count] = s + start;
      out_lens[count] = i - start;
    }
    count++;
    i = femu_fn_word_start(text, i, len);
  }
  return count;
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
    size_t comma = femu_fn_find_byte((const uint8_t *)s, pos, len, ',');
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
#include <stdatomic.h>
#define FEMU_TZIF_CACHE_SLOTS 1024U
static _Atomic(femu_fn_tzif_zone_t *) g_tzif_cache[FEMU_TZIF_CACHE_SLOTS];

static bool fn_tzdb_find_index(const char *tz, size_t *out_idx) {
  size_t lo = 0U;
  size_t hi = femu_tzdb_zone_count();
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2U;
    int cmp = strcmp(tz, femu_tzdb_zone_name(mid));
    if (cmp == 0) {
      *out_idx = mid;
      return true;
    }
    if (cmp < 0) hi = mid;
    else lo = mid + 1U;
  }
  return false;
}

#define fn_read_be32_u(p) femu_fn_be32((p), 0U)
#define fn_read_be32_s(p) femu_fn_be32s((p), 0U)
#define fn_read_be64_s(p) femu_fn_be64s((p), 0U)

/* A POSIX transition rule at `at` of `s[0..len)`: `Mm.w.d`, `Jn` or `n`, then an optional `/time` (02:00:00 without
 * one). Returns the position after it, or 0 when it is malformed. */
static size_t fn_parse_posix_rule_item(const uint8_t *s, size_t at, size_t len, fn_posix_trans_t *out) {
  memset(out, 0, sizeof(*out));
  out->time_sec = 7200;
  if (at >= len || ((s[at] == 'M' || s[at] == 'J') && at + 1U == len)) return 0U;
  uint32_t day = 0U;
  size_t end;
  if (s[at] == 'M') {
    uint32_t month = 0U, week = 0U;
    end = femu_fn_posix_month_rule(s, at + 1U, len, &month, &week, &day);
    out->kind = FN_POSIX_RULE_MWD;
    out->month = (uint16_t)month;
    out->week = (uint16_t)week;
    out->dow = (uint16_t)day;
  } else {
    bool julian = s[at] == 'J';
    end = femu_fn_posix_day(s, julian ? at + 1U : at, len, &day);
    if (julian && day == 0U) return 0U;
    out->kind = julian ? FN_POSIX_RULE_JULIAN : FN_POSIX_RULE_DOY0;
    out->day = (uint16_t)day;
  }
  if (end == 0U || end == len || s[end] != '/') return end;
  return end + 1U == len ? 0U : femu_fn_posix_hms(s, end + 1U, len, 167U, &out->time_sec);
}

static bool fn_parse_posix_tz_footer(const uint8_t *s, size_t len, femu_fn_tzif_zone_t *z) {
  if (len == 0U) return false;
  int32_t west = 0;
  size_t at = femu_fn_posix_name_end(s, 0U, len);
  if (at == 0U || at == len) return false;
  at = femu_fn_posix_hms(s, at, len, 24U, &west);
  if (at == 0U) return false;
  z->posix_std_sec = -west;
  if (at == len) {
    z->has_posix_footer = true;
    z->posix_has_dst = false;
    z->posix_dst_sec = z->posix_std_sec;
    return true;
  }
  at = femu_fn_posix_name_end(s, at, len);
  if (at == 0U || at == len) return false;
  west -= 3600;
  if (s[at] != ',') at = femu_fn_posix_hms(s, at, len, 24U, &west);
  if (at == 0U || at == len || s[at] != ',') return false;
  at = fn_parse_posix_rule_item(s, at + 1U, len, &z->posix_start);
  if (at == 0U || at == len || s[at] != ',') return false;
  if (fn_parse_posix_rule_item(s, at + 1U, len, &z->posix_end) != len) return false;
  z->has_posix_footer = true;
  z->posix_has_dst = true;
  z->posix_dst_sec = -west;
  return true;
}

/* Zones come only from the bundled database (femu_tzdb_bundle.c), looked up by exact name, so a
 * schedule evaluates the same on every host. `Factory` names no place and is refused. */
static femu_fn_tzif_zone_t *fn_tzif_zone_from_bytes(const char *tz, const uint8_t *buf, size_t total);

static void fn_tzif_zone_free(femu_fn_tzif_zone_t *z) {
  if (z == NULL) return;
  free(z->type_utoff);
  free(z->trans_times);
  free(z->trans_types);
  free(z);
}

static const femu_fn_tzif_zone_t *fn_load_iana_tzif_zone(const char *tz) {
  if (!tz || tz[0] == '\0' || femu_fn_same_text((const uint8_t *)tz, strlen(tz), (const uint8_t *)"Factory", 7U)) return NULL;
  size_t idx = 0U;
  if (!fn_tzdb_find_index(tz, &idx) || idx >= FEMU_TZIF_CACHE_SLOTS) return NULL;
  femu_fn_tzif_zone_t *cached = atomic_load_explicit(&g_tzif_cache[idx], memory_order_acquire);
  if (cached != NULL) return cached;

  const uint8_t *buf = NULL;
  size_t total = 0U;
  if (!femu_tzdb_lookup(tz, &buf, &total)) return NULL;
  femu_fn_tzif_zone_t *z = fn_tzif_zone_from_bytes(tz, buf, total);
  if (z == NULL) return NULL;
  femu_fn_tzif_zone_t *expected = NULL;
  if (atomic_compare_exchange_strong_explicit(&g_tzif_cache[idx], &expected, z,
                                              memory_order_acq_rel, memory_order_acquire)) {
    return z;
  }
  fn_tzif_zone_free(z);
  return expected;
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
  if (!femu_fn_tzif_header_at(buf, total, 0U)) return NULL;
  uint8_t ver = buf[4];
  uint32_t v1_isut = fn_read_be32_u(buf + 20U);
  uint32_t v1_isstd = fn_read_be32_u(buf + 24U);
  uint32_t v1_leap = fn_read_be32_u(buf + 28U);
  uint32_t v1_time = fn_read_be32_u(buf + 32U);
  uint32_t v1_type = fn_read_be32_u(buf + 36U);
  uint32_t v1_char = fn_read_be32_u(buf + 40U);
  if (!femu_fn_tzif_counts_ok(v1_type, v1_time, v1_char, v1_leap, v1_isstd, v1_isut)) {
    return NULL;
  }
  size_t v1_data = (size_t)femu_fn_tzif_block(v1_type, v1_time, v1_char, v1_leap, v1_isstd, v1_isut, false);
  if (44U + v1_data > total) {
    return NULL;
  }

  bool is_v2 = femu_fn_tzif_second(ver, v1_data, total) &&
               femu_fn_tzif_header_at(buf, total, 44U + v1_data);
  size_t hdr_off = is_v2 ? (44U + v1_data) : 0U;
  uint32_t isutcnt = fn_read_be32_u(buf + hdr_off + 20U);
  uint32_t isstdcnt = fn_read_be32_u(buf + hdr_off + 24U);
  uint32_t leapcnt = fn_read_be32_u(buf + hdr_off + 28U);
  uint32_t timecnt = fn_read_be32_u(buf + hdr_off + 32U);
  uint32_t typecnt = fn_read_be32_u(buf + hdr_off + 36U);
  uint32_t charcnt = fn_read_be32_u(buf + hdr_off + 40U);
  if (!femu_fn_tzif_counts_ok(typecnt, timecnt, charcnt, leapcnt, isstdcnt, isutcnt)) {
    return NULL;
  }
  size_t data_off = hdr_off + 44U;
  size_t block_len = (size_t)femu_fn_tzif_block(typecnt, timecnt, charcnt, leapcnt, isstdcnt, isutcnt, is_v2);
  size_t indices = 0U, records = 0U;
  if (!femu_fn_tzif_sections(data_off, total, block_len, is_v2, timecnt, typecnt, &indices, &records)) return NULL;
  if (femu_fn_tzif_valid_indices(buf + indices, timecnt, typecnt) != timecnt) return NULL;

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
  const uint8_t *p_ttinfo = buf + records;
  if (timecnt > 0U) memcpy(z->trans_types, buf + indices, timecnt);
  for (uint32_t i = 0U; i < timecnt; i++) {
    z->trans_times[i] = is_v2 ? fn_read_be64_s(p_times + (size_t)i * 8U)
                              : (int64_t)fn_read_be32_s(p_times + (size_t)i * 4U);
  }
  for (uint32_t t = 0U; t < typecnt; t++) {
    z->type_utoff[t] = fn_read_be32_s(p_ttinfo + (size_t)t * 6U);
  }
  z->initial_utoff = z->type_utoff[femu_fn_tzif_initial_type(p_ttinfo, typecnt)];

  if (is_v2 && data_off + block_len < total) {
    const uint8_t *f_start = buf + data_off + block_len;
    size_t f_rem = total - (data_off + block_len);
    size_t end = femu_fn_tzif_footer_end(f_start, f_rem);
    if (end != 0U) {
      size_t flen = femu_fn_find_byte(f_start + 1U, 0U, end - 1U, 0U);
      (void)fn_parse_posix_tz_footer(f_start + 1U, flen, z);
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
  if (femu_fn_same_text((const uint8_t *)tz, strlen(tz), (const uint8_t *)"Factory", 7U)) {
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

bool femu_fn_schedule_parse(bool strict, const char *expr,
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
  while (len > 0U && femu_fn_dotenv_ws_byte((uint8_t)expr[0])) {
    expr++;
    len--;
  }
  while (len > 0U && femu_fn_dotenv_ws_byte((uint8_t)expr[len - 1U])) {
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
  if ((w_count == 3U || w_count == 4U || w_count == 7U) && fn_ascii_ieq_n(w_ptrs[0], w_lens[0], "every")) {
    uint32_t n = 0U;
    if (femu_fn_digits_u32((const uint8_t *)w_ptrs[1], w_lens[1], &n)) {
      bool hours = fn_ascii_ieq_n(w_ptrs[2], w_lens[2], "hours") || fn_ascii_ieq_n(w_ptrs[2], w_lens[2], "hour");
      bool minutes = fn_ascii_ieq_n(w_ptrs[2], w_lens[2], "minutes") || fn_ascii_ieq_n(w_ptrs[2], w_lens[2], "mins") ||
                     fn_ascii_ieq_n(w_ptrs[2], w_lens[2], "minute");
      uint64_t every = femu_fn_every_ms(n, hours);
      bool valid = (hours || minutes) && every != 0U;
      if (w_count == 4U) {
        valid = valid && fn_ascii_ieq_n(w_ptrs[3], w_lens[3], "synchronized") && 86400000ULL % every == 0U;
        out->synchronized = true;
        out->window_end = 1439U;
      } else if (w_count == 7U) {
        uint32_t h1 = 0U, m1 = 0U, h2 = 0U, m2 = 0U;
        valid = valid && fn_ascii_ieq_n(w_ptrs[3], w_lens[3], "from") && fn_ascii_ieq_n(w_ptrs[5], w_lens[5], "to") &&
                femu_fn_groc_time((const uint8_t *)w_ptrs[4], w_lens[4], &h1, &m1) &&
                femu_fn_groc_time((const uint8_t *)w_ptrs[6], w_lens[6], &h2, &m2);
        out->window_start = h1 * 60U + m1;
        out->window_end = h2 * 60U + m2;
        valid = valid && out->window_start <= out->window_end;
      }
      if (valid) {
        out->kind = FEMU_FN_SCHED_INTERVAL;
        out->interval_ms = every;
        out->windowed = w_count != 3U;
        return true;
      }
      fn_set_err(err_buf, err_cap, "unrecognised schedule \"%.*s\"", (int)len, expr);
      return false;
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
      uint32_t hh = 0U;
      uint32_t mm = 0U;
      if (!fn_parse_name_list(
              w_ptrs[0], w_lens[0], k_groc_ordinals_short, k_groc_ordinals_full, 5U, 1U, &ord_mask) ||
          !fn_parse_name_list(
              w_ptrs[1], w_lens[1], k_cron_days_short, k_cron_days_full, 7U, 0U, &dow_mask) ||
          !femu_fn_groc_time((const uint8_t *)time_ptr, time_len, &hh, &mm)) {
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
      out->groc_hour = (uint8_t)hh;
      out->groc_minute = (uint8_t)mm;
      return true;
    }
  }

  /* 3. Expand `@...` macros and `every day|<weekday> HH:MM` / `1,15 of jan,jul HH:MM` into 5-field cron */
  char expanded[256];
  uint64_t weekdays = 0;
  const char *cron_str = expr;
  size_t cron_len = len;

  if (strict && expr[0] == '@') {
    fn_set_err(err_buf, err_cap, "The provided schedule or timezone are invalid.");
    return false;
  }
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
        !femu_fn_digits_u32((const uint8_t *)w_ptrs[2], (size_t)(colon - w_ptrs[2]), &hh) ||
        !femu_fn_digits_u32((const uint8_t *)colon + 1U, w_lens[2] - (size_t)(colon - w_ptrs[2]) - 1U, &mm) ||
        hh > 23U || mm > 59U) {
      fn_set_err(err_buf, err_cap, "unrecognised schedule \"%.*s\"", (int)len, expr);
      return false;
    }
    if (!fn_ascii_ieq_n(w_ptrs[1], w_lens[1], "day") &&
        !fn_parse_name_list(w_ptrs[1], femu_fn_weekday_length(strict, w_lens[1]),
                            k_cron_days_short, k_cron_days_full, 7U, 0U, &weekdays)) {
      fn_set_err(err_buf, err_cap, "unrecognised schedule \"%.*s\"", (int)len, expr);
      return false;
    }
    int n = snprintf(expanded, sizeof(expanded), "%u %u * * *", mm, hh);
    if (n <= 0 || (size_t)n >= sizeof(expanded)) {
      fn_set_err(err_buf, err_cap, "unrecognised schedule \"%.*s\"", (int)len, expr);
      return false;
    }
    cron_str = expanded;
    cron_len = (size_t)n;
  } else if (w_count == 4U && fn_ascii_ieq_n(w_ptrs[1], w_lens[1], "of")) {
    uint32_t hh = 0U;
    uint32_t mm = 0U;
    if (!femu_fn_groc_time((const uint8_t *)w_ptrs[3], w_lens[3], &hh, &mm)) {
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

  if (!fn_cron_parse_field(strict, f_ptrs[0], f_lens[0], 0U, 59U, NULL, 0U, &m_mask, &dummy) ||
      !fn_cron_parse_field(strict, f_ptrs[1], f_lens[1], 0U, 23U, NULL, 0U, &h_mask, &dummy) ||
      !fn_cron_parse_field(strict, f_ptrs[2], f_lens[2], 1U, 31U, NULL, 0U, &dom_mask, &dom_rest) ||
      !fn_cron_parse_field(strict,
          f_ptrs[3], f_lens[3], 1U, 12U, k_cron_months_short, 12U, &mon_mask, &dummy) ||
      !fn_cron_parse_field(strict,
          f_ptrs[4], f_lens[4], 0U, 7U, k_cron_days_short, 7U, &dow_mask, &dow_rest)) {
    fn_set_err(err_buf, err_cap, "cron field out of range in \"%.*s\"", (int)len, expr);
    return false;
  }

  if (weekdays != 0U) {
    dow_mask = weekdays;
    dow_rest = true;
  }
  dow_mask = femu_fn_sunday_zero(dow_mask);

  if (strict && cron_str == expr) {
    uint32_t day = 0;
    const uint64_t long_months = 0x15AAU; /* January, March, May, July, August, October, December. */
    /* Strict numeric n/step denotes n. Keep lists and ranges distinct from a single day. */
    size_t day_len = femu_fn_find_byte((const uint8_t *)f_ptrs[2], 0U, f_lens[2], '/');
    bool numeric_months = femu_fn_numeric_month_end((const uint8_t *)f_ptrs[3], f_lens[3]) == f_lens[3];
    out->impossible_day = !memchr(f_ptrs[2], ',', f_lens[2]) &&
        femu_fn_digits_u32((const uint8_t *)f_ptrs[2], day_len, &day) &&
        femu_fn_impossible_day(day, numeric_months, !dow_rest, mon_mask == 4U, (mon_mask & long_months) != 0U);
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

/* The UTC second of the zone's transition `rule` in year `y` (femu_fn_transition_utc). */
#define fn_transition_utc(rule, y, offset) \
  femu_fn_transition_utc((uint32_t)(rule).kind, (rule).month, (rule).week, (rule).dow, (rule).day, (rule).time_sec, (y), (offset))

static int32_t fn_tzif_offset_at(const femu_fn_tzif_zone_t *z, int64_t utc_secs) {
  if (!z) return 0;
  /* Match `jiff` instant clamping in `zone.rs:31` (`[-377705023201, 253402207200]`) so extreme
   * `i64::MIN` / `i64::MAX` / year > 9999 instants apply the nearest representable offset cleanly. */
  int64_t q = femu_fn_jiff_clamp(utc_secs);

  bool some = z->timecnt != 0U;
  uint32_t source = femu_fn_zone_source(z->timecnt, some && q < z->trans_times[0], some && q > z->trans_times[z->timecnt - 1U],
                                        z->has_posix_footer, z->posix_has_dst);
  if (source == 0U) return z->initial_utoff;
  if (source == 1U) return z->posix_std_sec;
  if (source == 2U) {
    int64_t y = 0;
    uint32_t month = 0U, day = 0U;
    femu_fn_civil_date(femu_fn_div_euclid(q + (int64_t)z->posix_std_sec, 86400), &y, &month, &day);
    int64_t t_start = fn_transition_utc(z->posix_start, y, z->posix_std_sec);
    int64_t t_end = fn_transition_utc(z->posix_end, y, z->posix_dst_sec);
    bool in_dst = femu_fn_in_dst(q, t_start, t_end);
    return in_dst ? z->posix_dst_sec : z->posix_std_sec;
  }

  /* Binary search greatest `i` with `trans_times[i] <= q` */
  return z->type_utoff[z->trans_types[femu_fn_tzif_index(z->trans_times, z->timecnt, q)]];
}

static int32_t fn_sched_offset_at(const femu_fn_schedule_t *sched, int64_t utc_secs) {
  if (sched->tz_rule == FEMU_FN_TZ_RULE_TZIF && sched->tz_zone != NULL) {
    return fn_tzif_offset_at(sched->tz_zone, utc_secs);
  }
  return sched->tz_offset_sec;
}

static int64_t fn_tz_local_of(const femu_fn_schedule_t *sched, int64_t utc_secs) {
  return femu_fn_sat_add(utc_secs, (int64_t)fn_sched_offset_at(sched, utc_secs));
}

/* `ZoneRules::utc_of` (`zone.rs:96-104`): returns `false` on a spring-forward gap,
 * and returns the earlier UTC occurrence on ANY fall-back fold (30m, 60m, 120m, historical or future). */
static bool fn_tz_utc_of(const femu_fn_schedule_t *sched, int64_t local_secs, int64_t *out_utc_secs) {
  if (sched->tz_rule != FEMU_FN_TZ_RULE_TZIF || sched->tz_zone == NULL) {
    return femu_fn_local_to_utc(local_secs, (int64_t)sched->tz_offset_sec, out_utc_secs);
  }

  const femu_fn_tzif_zone_t *z = sched->tz_zone;
  int32_t cand_offs[10];
  size_t cand_cnt = 0U;
  const int64_t probes[7] = {
      femu_fn_sat_add(local_secs, -108000LL),
      femu_fn_sat_add(local_secs, -54000LL),
      femu_fn_sat_add(local_secs, -7200LL),
      local_secs,
      femu_fn_sat_add(local_secs, 7200LL),
      femu_fn_sat_add(local_secs, 54000LL),
      femu_fn_sat_add(local_secs, 108000LL),
  };
  for (size_t i = 0U; i < 7U; i++) {
    int32_t o = fn_tzif_offset_at(z, probes[i]);
    if (!femu_fn_offset_known(cand_offs, cand_cnt, o)) cand_offs[cand_cnt++] = o;
  }
  const int32_t extra_offs[3] = {z->initial_utoff, z->posix_std_sec, z->posix_dst_sec};
  for (size_t i = 0U; i < 3U && cand_cnt < 10U; i++) {
    if (!femu_fn_offset_known(cand_offs, cand_cnt, extra_offs[i])) cand_offs[cand_cnt++] = extra_offs[i];
  }

  bool any_valid = false;
  int64_t best_utc = 0;
  for (size_t i = 0U; i < cand_cnt; i++) {
    int64_t u = 0;
    if (femu_fn_local_to_utc(local_secs, (int64_t)cand_offs[i], &u)) {
      any_valid = femu_fn_calendar_fold(local_secs, fn_tz_local_of(sched, u), u, any_valid, &best_utc);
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
  int32_t before = fn_sched_offset_at(zone, femu_fn_sat_add(local, -108000));
  return femu_fn_sat_add(local, -(int64_t)before);
}

bool femu_fn_schedule_next_after(const femu_fn_schedule_t *sched,
                                 int64_t after_epoch_ms,
                                 int64_t *out_next_ms) {
  if (!sched || !out_next_ms) return false;
  int64_t after_secs = femu_fn_div_euclid(after_epoch_ms, 1000);

  if (sched->kind == FEMU_FN_SCHED_INTERVAL && !sched->windowed) {
    if (sched->interval_phase_secs != 0) {
      int64_t period = (int64_t)(sched->interval_ms / 1000U);
      if (sched->interval_phase_secs < 0 || sched->interval_phase_secs >= period || period > 9223372036854775LL) return false;
      int64_t elapsed = femu_fn_rem_euclid(after_secs - sched->interval_phase_secs, period);
      return femu_fn_seconds_ms(femu_fn_period_next(after_secs, period, elapsed), out_next_ms);
    }
    int64_t next_secs = 0;
    if (!femu_fn_interval_next(after_secs, sched->interval_ms, &next_secs)) return false;
    *out_next_ms = next_secs * 1000LL;
    return true;
  }

  int64_t local = 0;
  if (!femu_fn_next_minute(fn_tz_local_of(sched, after_secs), &local)) return false;
  int64_t span = 8LL * 366LL * 86400LL;
  int64_t limit = femu_fn_sat_add(local, span);

  if (sched->windowed) {
    uint64_t step = sched->interval_ms / 60000U;
    if (step == 0U) return false;
    for (; local < limit; local += 60LL) {
      uint32_t minute = (uint32_t)((local - femu_fn_floor_to(local, 86400)) / 60LL);
      if (!femu_fn_window_match(minute, sched->window_start, sched->window_end, step)) continue;
      int64_t utc = 0;
      if (fn_tz_utc_of(sched, local, &utc) && utc > after_secs) return femu_fn_seconds_ms(utc, out_next_ms);
    }
    return false;
  }

  while (local < limit) {
    int64_t year = 0;
    uint32_t month = 0U, day = 0U, hour = 0U, minute = 0U, weekday = 0U;
    femu_fn_civil_time(local, &year, &month, &day, &hour, &minute, &weekday);
    if (!femu_fn_bit_set(sched->cron_months, month)) {
      int64_t ny = 0;
      uint32_t nm = femu_fn_next_month(year, month, &ny);
      local = femu_fn_civil_days(ny, nm, 1U) * 86400LL;
      continue;
    }
    if (!femu_fn_day_matches(sched->kind == FEMU_FN_SCHED_GROC_ORDINAL_WEEKDAY, day, weekday, sched->cron_dom,
                             sched->cron_dow, sched->groc_ordinals_mask, sched->dom_restricted,
                             sched->dow_restricted)) {
      local = femu_fn_floor_to(local, 86400) + 86400LL;
      continue;
    }
    int64_t day_base = femu_fn_floor_to(local, 86400);
    if (!femu_fn_bit_set(sched->cron_hours, hour)) {
      uint32_t nh = 0U;
      bool found = femu_fn_bit_next((uint64_t)sched->cron_hours, hour + 1U, &nh);
      local = femu_fn_cron_resume(day_base, false, found, nh);
      continue;
    }
    int64_t hour_base = femu_fn_floor_to(local, 3600);
    uint32_t nm_min = 0U;
    bool found = femu_fn_bit_next(sched->cron_minutes, minute, &nm_min);
    if (!found || nm_min != minute) {
      local = femu_fn_cron_resume(hour_base, true, found, nm_min);
      continue;
    }
    int64_t utc_secs = 0;
    if (fn_tz_utc_of(sched, local, &utc_secs) && utc_secs > after_secs) {
      int64_t next_ms = 0;
      if (!femu_fn_seconds_ms(utc_secs, &next_ms)) return false;
      *out_next_ms = next_ms;
      return true;
    }
    uint32_t next_m = 0U;
    found = femu_fn_bit_next(sched->cron_minutes, minute + 1U, &next_m);
    local = femu_fn_cron_resume(hour_base, true, found, next_m);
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
  if (!femu_fn_catch_up_window(from_exclusive_ms, to_inclusive_ms, max_runs)) {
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

/* The manifest is kept in C strings of a fixed size. A text that one cannot hold would lose its end, and two different
 * names would then count as one, so it is refused here. `cap` 0 is for a text only compared with known ones, all shorter
 * than its buffer. Writes the refusal and returns `false`. */
static bool fn_manifest_texts_fit(const femu_json_val_t *item, femu_slice_t name, char *err, size_t err_cap) {
  static const struct {
    const char *key;
    size_t cap;
    bool in_trigger;
  } fields[] = {{"name", sizeof(((femu_fn_def_t *)0)->name), false},
                {"entryPoint", sizeof(((femu_fn_def_t *)0)->entry_point), false},
                {"region", sizeof(((femu_fn_def_t *)0)->region), false},
                {"type", 0U, true},
                {"eventType", 0U, true},
                {"document", sizeof(((femu_fn_def_t *)0)->fs_document_raw), true},
                {"database", sizeof(((femu_fn_def_t *)0)->fs_database), true},
                {"namespace", sizeof(((femu_fn_def_t *)0)->fs_namespace), true},
                {"bucket", sizeof(((femu_fn_def_t *)0)->st_bucket), true},
                {"topic", sizeof(((femu_fn_def_t *)0)->pubsub_topic), true},
                {"schedule", sizeof(((femu_fn_def_t *)0)->schedule_expr), true},
                {"timeZone", sizeof(((femu_fn_def_t *)0)->schedule_tz), true}};
  const femu_json_val_t *trigger = fn_jget(item, "trigger");
  for (size_t i = 0U; i < sizeof(fields) / sizeof(fields[0]); i++) {
    const femu_json_val_t *v = fn_jget(fields[i].in_trigger ? trigger : item, fields[i].key);
    if (v == NULL || v->kind != FEMU_JSON_STRING) continue;
    femu_slice_t text = v->u.str_val;
    uint32_t refused = femu_text_fit(text.ptr, text.len, fields[i].cap);
    if (refused == 1U) {
      fn_set_err(err, err_cap, "function %.*s: %s contains a NUL", (int)name.len, (const char *)name.ptr, fields[i].key);
      return false;
    }
    if (refused != 0U) {
      fn_set_err(err, err_cap, "function %.*s: %s is longer than %zu bytes", (int)(name.len < 128U ? name.len : 128U),
                 (const char *)name.ptr, fields[i].key, fields[i].cap - 1U);
      return false;
    }
  }
  return true;
}

static bool fn_jcopy_str(const femu_json_val_t *obj, const char *key, char *dst, size_t dst_cap) {
  const femu_json_val_t *v = fn_jget(obj, key);
  if (!v || v->kind != FEMU_JSON_STRING) return false;
  fn_copy_cstr(dst, dst_cap, (const char *)v->u.str_val.ptr, v->u.str_val.len);
  return true;
}

static const char *const k_ignored_scopes[4] = {"deferred", "planned", "notPlanned", "unsupported"};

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
    bool known = false;
    for (size_t k = 0U; scope != NULL && scope->kind == FEMU_JSON_STRING && k < 4U; k++) {
      known |= femu_fn_same_text(scope->u.str_val.ptr, scope->u.str_val.len, (const uint8_t *)k_ignored_scopes[k],
                                 strlen(k_ignored_scopes[k]));
    }
    if (!known) {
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
  return femu_fn_deadline_seconds(text.ptr, femu_fn_trailing_s_end(text.ptr, text.len));
}

static void fn_task_stat_expire(femu_fn_task_stat_window_t *window, femu_u128_t now, uint64_t interval_ns) {
  while (window->count != 0U) {
    femu_u128_t at = window->buckets[window->head].instant;
    if (!femu_fn_stat_expired(now.hi, now.lo, at.hi, at.lo, interval_ns)) break;
    fn_task_stat_remove_oldest(&window->head, &window->count, FEMU_TASK_STAT_BUCKETS,
                               &window->sum.hi, &window->sum.lo, window->buckets[window->head].count);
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
      femu_fn_stat_increment(&previous->count, &window->sum.hi, &window->sum.lo);
      return true;
    }
  }
  if (window->count == FEMU_TASK_STAT_BUCKETS) {
    fn_task_stat_remove_oldest(&window->head, &window->count, FEMU_TASK_STAT_BUCKETS,
                               &window->sum.hi, &window->sum.lo, window->buckets[window->head].count);
  }
  uint32_t slot = femu_fn_history_push(&window->head, &window->count, FEMU_TASK_STAT_BUCKETS);
  window->buckets[slot] = (femu_fn_task_stat_bucket_t){.instant = now, .count = 1U};
  window->sum.lo = femu_fn_wide_add(window->sum.hi, window->sum.lo, 1U, &window->sum.hi);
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
  return femu_fn_task_id_ok(id.ptr, id.len);
}

bool femu_fn_task_strict_duration(femu_slice_t text, int64_t *out_seconds, uint32_t *out_nanos) {
  if (text.len < 2U || text.ptr[text.len - 1U] != 's') return false;
  const uint8_t *s = text.ptr;
  size_t start = s[0] == '-' ? 1U : 0U;
  size_t end = text.len - 1U;
  size_t dot = femu_fn_find_byte(s, start, end, '.');
  uint64_t seconds = 0U, fraction = 0U;
  if (!femu_svc_decimal_bounded(s, start, dot, UINT64_C(315576000000), &seconds)) return false;
  if (dot < end) {
    size_t digits = end - dot - 1U;
    if (digits > 9U || !femu_svc_decimal_bounded(s, dot + 1U, end, 999999999U, &fraction)) return false;
    fraction = femu_fn_nanos((uint32_t)fraction, digits);
  }
  *out_seconds = start == 1U && (seconds != 0U || fraction != 0U) ? -1 : (int64_t)seconds;
  *out_nanos = (uint32_t)fraction;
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

static bool fn_manifest_capacity(const femu_json_val_t *options, bool configured_manifest,
                                 femu_fn_def_t *def, bool *at_least_one, char *err, size_t err_cap) {
  *at_least_one = true;
  if (options == NULL) return true;
  const femu_json_val_t *instances = fn_jget(options, "maxInstances");
  bool integer = instances && instances->kind == FEMU_JSON_INT64;
  int64_t declared = integer ? instances->u.int64_val : 0;
  if (femu_fn_max_instances_refused(configured_manifest, instances && instances->kind != FEMU_JSON_NULL, integer, declared)) {
    fn_set_err(err, err_cap, "function %s platformOptions.maxInstances must be a non-negative integer", def->name);
    return false;
  }
  def->max_instances = femu_fn_max_instances(integer, declared);
  if (!configured_manifest) return true;
  if (options->kind != FEMU_JSON_OBJECT) {
    fn_set_err(err, err_cap, "function %s platformOptions must be an object", def->name);
    return false;
  }
  const femu_json_val_t *memory = fn_jget(options, "availableMemoryMb");
  uint32_t memory_mb = 256U;
  if (memory != NULL && memory->kind != FEMU_JSON_NULL) {
    memory_mb = femu_fn_memory_mb(memory->kind == FEMU_JSON_INT64, memory->u.int64_val);
    if (memory_mb == 0U) {
      fn_set_err(err, err_cap, "function %s platformOptions.availableMemoryMb must be a positive integer", def->name);
      return false;
    }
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
    /* The reference's `cpu.parse::<f64>()`, then finite and above zero. */
    double cores = 0.0;
    bool valid = femu_parse_f64(raw.ptr, raw.len, &cores) && isfinite(cores) && cores > 0.0;
    if (valid) {
      *at_least_one = cores >= 1.0;
      return true;
    }
  }
  fn_set_err(err, err_cap, "function %s platformOptions.cpu must be gcf_gen1 or a positive finite number", def->name);
  return false;
}

static bool fn_manifest_timeout(const femu_json_val_t *item, femu_fn_def_t *def, const char *ttype,
                                bool strict, char *err_buf, size_t err_cap) {
  const femu_json_val_t *to_v = fn_jget(item, "timeoutSeconds");
  const uint32_t limit = femu_fn_timeout_limit(
      def->generation,
      def->kind == FEMU_FN_TRIG_HTTPS || def->kind == FEMU_FN_TRIG_CALLABLE,
      def->kind == FEMU_FN_TRIG_SCHEDULE || def->kind == FEMU_FN_TRIG_TASKS,
      def->kind == FEMU_FN_TRIG_AUTH_BLOCKING);
  int64_t seconds = 0;
  bool fractional = false;
  char supplied[48];
  if (to_v && to_v->kind == FEMU_JSON_INT64) {
    seconds = to_v->u.int64_val;
    snprintf(supplied, sizeof supplied, "%lld", (long long)seconds);
  } else if (to_v && to_v->kind == FEMU_JSON_UINT64) {
    uint64_t value = to_v->u.uint64_val;
    seconds = value > limit ? (int64_t)limit + 1 : (int64_t)value;
    snprintf(supplied, sizeof supplied, "%llu", (unsigned long long)value);
  } else if (to_v && to_v->kind == FEMU_JSON_DOUBLE) {
    double value = to_v->u.double_val;
    snprintf(supplied, sizeof supplied, "%.17g", value);
    /* Narrow only bounded finite values. A positive fraction must never select the zero default. */
    if (value > limit) seconds = (int64_t)limit + 1;
    else if (!isfinite(value) || value < 0) seconds = -1;
    else {
      seconds = (int64_t)value;
      fractional = value != (double)seconds;
      if (fractional && seconds == 0) seconds = 1;
    }
  }
  def->base_timeout_ms = femu_fn_timeout_ms(seconds, limit);
  def->timeout_ms = def->base_timeout_ms;
  if (femu_fn_timeout_invalid(seconds, limit, fractional)) {
    const char *reason = fractional ? "not an integer in" : "outside";
    if (strict) {
      fn_set_err(err_buf, err_cap, "function %s (%s) timeoutSeconds=%s %s 1..%u",
                 def->name, ttype, supplied, reason, limit);
      return false;
    }
    fprintf(stderr, "warning: function %s (%s) timeoutSeconds=%s %s 1..%u, clamped to %u seconds\n",
            def->name, ttype, supplied, reason, limit, def->timeout_ms / 1000U);
  }
  return true;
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

  const char *current = "";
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
    current = "";
    if (reg->count >= FEMU_FN_MAX_FUNCTIONS) {
      fn_set_err(err_buf, err_cap, "too many functions in manifest (limit %u)", FEMU_FN_MAX_FUNCTIONS);
      goto fail;
    }
    if (reg->count == reg->cap) {
      uint32_t ncap = (uint32_t)femu_fn_next_cap(reg->cap, 16U, FEMU_FN_MAX_FUNCTIONS);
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
    const femu_json_val_t *name = fn_jget(item, "name");
    if (name == NULL || name->kind != FEMU_JSON_STRING) {
      fn_set_err(err_buf, err_cap, "function entry missing name");
      goto fail;
    }
    if (!femu_fn_manifest_name_ok(name->u.str_val.ptr, name->u.str_val.len)) {
      fn_set_err(err_buf, err_cap, "invalid function name");
      goto fail;
    }
    (void)fn_jcopy_str(item, "name", def->name, sizeof(def->name));
    current = def->name;
    if (!fn_manifest_texts_fit(item, name->u.str_val, err_buf, err_cap)) goto fail;
    if (!fn_jcopy_str(item, "entryPoint", def->entry_point, sizeof(def->entry_point))) {
      fn_copy_cstr(def->entry_point, sizeof(def->entry_point), def->name, strlen(def->name));
    }
    if (!fn_jcopy_str(item, "region", def->region, sizeof(def->region))) {
      fn_copy_cstr(def->region, sizeof(def->region), "us-central1", 11U);
    }

    const femu_json_val_t *gen_v = fn_jget(item, "generation");
    const bool gen_int = gen_v != NULL && gen_v->kind == FEMU_JSON_INT64;
    def->generation = femu_fn_generation(gen_int, gen_int ? gen_v->u.int64_val : 0);

    const femu_json_val_t *secrets = fn_jget(item, "secrets");
    const femu_json_val_t *deployment = fn_jget(item, "platformOptions");
    const femu_json_val_t *bindings = fn_jget(deployment, "secrets");
    def->has_secrets = (secrets && secrets->kind == FEMU_JSON_ARRAY && secrets->u.array_val.count != 0U) ||
                       (bindings && bindings->kind == FEMU_JSON_ARRAY && bindings->u.array_val.count != 0U);
    bool full_cpu;
    if (!fn_manifest_capacity(deployment, configured_manifest, def, &full_cpu, err_buf, err_cap)) goto fail;
    def->event_concurrency = femu_fn_default_concurrency(def->generation, full_cpu);
    if (configured_manifest) {
      const femu_json_val_t *configured = fn_jget(item, "concurrency");
      if (configured && configured->kind != FEMU_JSON_NULL) {
        uint32_t wanted = femu_fn_concurrency(configured->kind == FEMU_JSON_INT64, configured->u.int64_val);
        uint32_t problem = femu_fn_concurrency_refusal(wanted, def->generation, full_cpu);
        if (problem == 1U) {
          fn_set_err(err_buf, err_cap, "function %s concurrency must be 1 to 1000 for generation 2", def->name);
          goto fail;
        }
        if (problem == 2U) {
          fn_set_err(err_buf, err_cap, "function %s concurrency must be 1 when platformOptions.cpu is less than 1",
                     def->name);
          goto fail;
        }
        def->configured_concurrency = wanted;
        def->event_concurrency = wanted;
      }
    } else {
      const femu_json_val_t *limit = fn_jget(item, "eventConcurrency");
      uint32_t events = limit ? femu_fn_concurrency(limit->kind == FEMU_JSON_INT64, limit->u.int64_val) : 0U;
      if (events != 0U) def->event_concurrency = events;
      const femu_json_val_t *configured = fn_jget(item, "configuredConcurrency");
      def->configured_concurrency =
          configured ? femu_fn_concurrency(configured->kind == FEMU_JSON_INT64, configured->u.int64_val) : 0U;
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
        const femu_json_val_t *options[] = {fn_jget(trig, "enforceAppCheck"), fn_jget(trig, "consumeAppCheckToken")};
        bool enabled[2] = {false, false};
        def->app_check_undetermined = false;
        for (size_t k = 0; k < 2; ++k) {
          const femu_json_val_t *option = options[k];
          if (!option) continue;
          if (option->kind == FEMU_JSON_BOOL) enabled[k] = option->u.bool_val;
          else if (option->kind == FEMU_JSON_STRING && femu_slice_eq(option->u.str_val, femu_slice_from_cstr("enabled")))
            enabled[k] = true;
          else if (option->kind != FEMU_JSON_STRING || !femu_slice_eq(option->u.str_val, femu_slice_from_cstr("disabled")))
            def->app_check_undetermined = true;
        }
        /* Either unknown option fails closed for both settings. */
        def->enforce_app_check = femu_fn_app_check_on(options[0] != NULL, enabled[0], def->app_check_undetermined);
        def->consume_app_check_token = femu_fn_app_check_on(options[1] != NULL, enabled[1], def->app_check_undetermined);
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
      if (femu_fn_has_suffix((const uint8_t *)ev_str, ev_len, (const uint8_t *)".withAuthContext", 16U)) {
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
      } else if (strcmp(ev_str, rt_auth_v2_event_type((uint32_t)FEMU_FN_AUTH_CREATE)) == 0) {
        def->auth_event = FEMU_FN_AUTH_CREATE;
        def->auth_v2 = true;
      } else if (strcmp(ev_str, rt_auth_v2_event_type((uint32_t)FEMU_FN_AUTH_DELETE)) == 0) {
        def->auth_event = FEMU_FN_AUTH_DELETE;
        def->auth_v2 = true;
      } else {
        fn_set_err(err_buf, err_cap, "unsupported auth eventType %s", ev_str);
        goto fail;
      }
      const femu_json_val_t *tenant = fn_jget(trig, "tenantId");
      if (tenant != NULL && tenant->kind != FEMU_JSON_NULL) {
        if (!def->auth_v2) {
          fn_set_err(err_buf, err_cap, "auth trigger %s: only 2nd gen triggers filter by tenantId", def->name);
          goto fail;
        }
        if (tenant->kind != FEMU_JSON_STRING || tenant->u.str_val.len >= sizeof(def->auth_tenant)) {
          fn_set_err(err_buf, err_cap, "auth trigger %s has an invalid tenantId", def->name);
          goto fail;
        }
        fn_copy_cstr(def->auth_tenant, sizeof(def->auth_tenant), (const char *)tenant->u.str_val.ptr,
                     tenant->u.str_val.len);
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
            (type->u.str_val.len != 0U && memchr(type->u.str_val.ptr, 0, type->u.str_val.len) != NULL) ||
            !fn_jcopy_str(filters, "alerttype", def->alert_type, sizeof(def->alert_type)) ||
            (app && (app->kind != FEMU_JSON_STRING || app->u.str_val.len >= sizeof(def->alert_app) ||
                     (app->u.str_val.len != 0U && memchr(app->u.str_val.ptr, 0, app->u.str_val.len) != NULL) ||
                     !fn_jcopy_str(filters, "appid", def->alert_app, sizeof(def->alert_app))))) {
          fn_set_err(err_buf, err_cap, "invalid Firebase alert trigger %s", def->name);
          goto fail;
        }
        def->kind = FEMU_FN_TRIG_ALERT;
        def->alert_has_app = app != NULL;
      } else {
        uint8_t refused = femu_fn_refused_filter(strict, strcmp(channel, "google") == 0,
                                                 fn_jget(filters, "source") != NULL, fn_jget(filters, "subject") != NULL);
        if (refused) {
          static const char *const attrs[] = {"", "source", "subject"};
          const char *attr = attrs[refused];
          fn_set_err(err_buf, err_cap, "manifest: function \"%s\": Cloud Functions refuses this Eventarc trigger (HTTP 400): "
                     "Validation failed for trigger projects/<project>/locations/%s/triggers/<trigger-id>: "
                     "The request was invalid: invalid filter '%s' in trigger.event_filters: filter '%s' is not allowed for this trigger",
                     def->name, def->region, attr, attr);
          goto fail;
        }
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
      const bool pacific_zone = femu_fn_schedule_default_pacific(strict, def->generation, unset, configured);
      const uint32_t choice = femu_fn_zone_choice(unset, configured, pacific_zone,
                                                  zone != NULL && zone->kind == FEMU_JSON_STRING && zone->u.str_val.len != 0U);
      if (choice == 1U) {
        fn_copy_cstr(def->schedule_tz, sizeof(def->schedule_tz), default_zone, strlen(default_zone));
        def->has_schedule_tz = true;
      } else if (choice == 2U) {
        static const char pacific[] = "America/Los_Angeles";
        fn_copy_cstr(def->schedule_tz, sizeof(def->schedule_tz), pacific, sizeof(pacific) - 1U);
        def->has_schedule_tz = true;
      } else if (choice == 3U) {
        fn_copy_cstr(def->schedule_tz, sizeof(def->schedule_tz), (const char *)zone->u.str_val.ptr, zone->u.str_val.len);
        def->has_schedule_tz = true;
      } else {
        fn_copy_cstr(def->schedule_tz, sizeof(def->schedule_tz), "UTC", 3U);
      }
      femu_fn_schedule_t *schedule = &def->schedule;
      bool parsed = femu_fn_schedule_parse(strict, def->schedule_expr, def->schedule_tz, schedule, err_buf, err_cap);
      if (strict && parsed && schedule->kind == FEMU_FN_SCHED_INTERVAL && !schedule->windowed) {
        int64_t minute = femu_fn_div_euclid(anchor_now_ms, 60000);
        schedule->interval_phase_secs = femu_fn_rem_euclid(minute * 60, (int64_t)(schedule->interval_ms / 1000U));
      }
      int64_t first;
      if (!parsed || (strict && !femu_fn_schedule_next_after(schedule, anchor_now_ms, &first))) {
        static const char *const errors[] = {"Cannot find next schedule time.", "The provided schedule or timezone are invalid."};
        if (strict) fn_set_err(err_buf, err_cap, "manifest: function \"%s\": schedule: %s", def->name,
                               errors[!parsed || schedule->impossible_day]);
        goto fail;
      }
      if (refusal == NULL) {
        const double seconds = fn_task_number(fn_jget(trig, "retryConfig"), "maxRetrySeconds", 0.0);
        const femu_fn_schedule_retry_t retry = def->schedule_retry;
        const uint8_t reason = femu_fn_schedule_refusal(strict, retry.retry_count, isfinite(seconds) && trunc(seconds) != seconds,
                                                       retry.min_backoff_seconds, retry.max_backoff_seconds);
        static const char *const reasons[] = {
          NULL,
          "invalid retry count. The retry_count must be a positive integer less than 5: invalid argument",
          "retryConfig.max_retry_duration.nanos cannot be set: invalid argument",
          "retryConfig.min_backoff_duration must be less than or equal to retryConfig.max_backoff_duration: invalid argument"
        };
        refusal = reasons[reason];
        refused_index = reg->count;
      }
      def->has_last_scheduled = true;
      def->last_scheduled_ms = anchor_now_ms;
    } else {
      continue;
    }

    /* Include owned Eventarc filters in registry cleanup on strict timeout rejection. */
    reg->count++;
    if (!fn_manifest_timeout(item, def, ttype, strict, err_buf, err_cap)) goto fail;
  }

  current = "";
  if (!fn_read_ignored(reg, &root, &arena, err_buf, err_cap)) goto fail;
  for (uint32_t i = 0U; i < reg->count; i++) {
    for (uint32_t j = 0U; j < i; j++) {
      const femu_fn_def_t *a = &reg->defs[j], *b = &reg->defs[i];
      /* A deployed function is identified by its region and name. */
      if (strcmp(a->name, b->name) == 0 && strcmp(a->region, b->region) == 0) {
        current = b->name;
        fn_set_err(err_buf, err_cap, "function %s declared twice", reg->defs[i].name);
        goto fail;
      }
    }
  }
  if (refusal != NULL) {
    current = reg->defs[refused_index].name;
    fn_set_err(err_buf, err_cap, "manifest: function \"%s\": Cloud Scheduler refuses this schedule's job (HTTP 400 INVALID_ARGUMENT): %s",
               reg->defs[refused_index].name, refusal);
    goto fail;
  }
  femu_arena_destroy(&arena);
  return true;

fail:
  {
    char failed[sizeof reg->failed_name] = {0};
    snprintf(failed, sizeof failed, "%s", current);
    femu_fn_registry_destroy(reg);
    memcpy(reg->failed_name, failed, sizeof failed);
  }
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

const femu_fn_def_t *femu_fn_registry_find(const femu_fn_registry_t *reg, const char *name, const char *region) {
  if (!reg || !name) return NULL;
  for (uint32_t i = 0U; i < reg->count; i++) {
    if (strcmp(reg->defs[i].name, name) == 0 && (region == NULL || strcmp(reg->defs[i].region, region) == 0)) {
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

static void fn_record_free_payloads(femu_fn_event_record_t *rec) {
  if (!rec) return;
  free(rec->ordering.bytes);
  rec->ordering = (femu_fn_ordering_t){0};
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
  dst->ordering = (femu_fn_ordering_t){0};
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
  uint32_t slot = femu_fn_history_push(&ob->history_head, &ob->history_count, FEMU_FN_MAX_HISTORY_RECORDS);
  fn_record_clone_meta(&ob->history[slot], rec);
  ob->history[slot].task_extended_id = rec->task_extended_id;
  rec->task_extended_id = NULL;
}

static void fn_outbox_push_dead_letter(femu_fn_outbox_t *ob, const femu_fn_event_record_t *rec) {
  if (!ob->dead_letters) {
    ob->dead_letters = (femu_fn_event_record_t *)calloc(FEMU_FN_MAX_DEAD_LETTERS, sizeof(*ob->dead_letters));
    if (!ob->dead_letters) return;
  }
  uint32_t slot = femu_fn_history_push(&ob->dead_head, &ob->dead_count, FEMU_FN_MAX_DEAD_LETTERS);
  fn_record_clone_meta(&ob->dead_letters[slot], rec);
}

_Static_assert(FEMU_FN_EV_PENDING == 0 && FEMU_FN_EV_LEASED == 1 && FEMU_FN_EV_RUNNING == 2 && FEMU_FN_EV_RETRY_WAITING == 3,
               "The outbox counter rules use the four live event state codes");

void femu_fn_outbox_init(femu_fn_outbox_t *ob) {
  if (!ob) return;
  memset(ob, 0, sizeof(*ob));
  ob->epoch = 1ULL;
  ob->next_seq_id = 1ULL;
  ob->background_triggers_enabled = true;
  ob->next_log_seq = 1ULL;
}

/* Frees every retained log message. */
static void fn_outbox_clear_logs(femu_fn_outbox_t *ob) {
  for (uint32_t i = 0U; ob->logs != NULL && i < FEMU_FN_MAX_LOG_RECORDS; i++) {
    free(ob->logs[i].message);
    ob->logs[i].message = NULL;
    ob->logs[i].message_len = 0U;
  }
  ob->log_head = 0U;
  ob->log_count = 0U;
  ob->log_bytes = 0ULL;
}

void femu_fn_outbox_destroy(femu_fn_outbox_t *ob) {
  if (!ob) return;
  for (uint32_t i = 0U; i < ob->active_count; i++) {
    fn_record_free_payloads(&ob->active[i]);
  }
  free(ob->active);
  ob->active = NULL;
  ob->active_head = 0U;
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

  fn_outbox_clear_logs(ob);
  free(ob->logs);
  ob->logs = NULL;
}

bool femu_fn_outbox_can_enqueue(const femu_fn_outbox_t *ob,
                                uint32_t add_records,
                                uint64_t add_bytes) {
  if (!ob) return false;
  return femu_fn_outbox_can_admit(ob->active_count, add_records, ob->active_bytes, add_bytes, ob->max_records, false);
}

static bool fn_outbox_ensure_active_cap(femu_fn_outbox_t *ob, uint32_t needed) {
  if (needed > FEMU_FN_HARD_RECORDS) return false;
  if (needed <= ob->active_cap) return true;
  uint32_t new_cap =
      (uint32_t)femu_fn_grown_cap(ob->active_cap, needed, FEMU_FN_ACTIVE_INIT_CAP, FEMU_FN_HARD_RECORDS);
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
  fn_copy_cstr(rec->region, sizeof(rec->region), def->region, strlen(def->region));
  fn_copy_cstr(rec->entry_point, sizeof(rec->entry_point), def->entry_point, strlen(def->entry_point));
  fn_copy_cstr(rec->trigger_type, sizeof(rec->trigger_type), trigger_type, strlen(trigger_type));
  rec->generation = def->generation;
  rec->timeout_ms = def->timeout_ms;
  rec->retry = def->retry_policy;
  if (def->kind == FEMU_FN_TRIG_SCHEDULE && def->retry_enabled) {
    const femu_fn_schedule_retry_t *config = &def->schedule_retry;
    bool first = def->generation == 1U;
    uint64_t maximum = 0U;
    uint64_t minimum = femu_fn_schedule_delays(config->min_backoff_seconds, config->max_backoff_seconds, &maximum);
    rec->retry.max_attempts = femu_fn_schedule_attempts(first, config->retry_count);
    rec->retry.min_backoff_ms = femu_fn_schedule_millis(minimum);
    rec->retry.max_backoff_ms = femu_fn_schedule_millis(maximum);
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

  uint64_t payload_bytes = 0U;
  if (!femu_fn_stage_payload(event_json_len, params_json != NULL, params_json_len, FEMU_FN_MAX_ACTIVE_BYTES, &payload_bytes) ||
      !femu_fn_outbox_can_admit(ob->active_count, tx->count, ob->active_bytes, tx->bytes, ob->max_records, tx->worker_write) ||
      !femu_fn_outbox_can_admit(ob->active_count + tx->count, 1U, ob->active_bytes + tx->bytes, payload_bytes,
                                ob->max_records, tx->worker_write)) {
    if (ob->refusals[tx->worker_write ? 1 : 0]++ % 1024U == 0U)
      fprintf(stderr, "warning: functions: EventOutbox capacity exhausted (active=%u/%u, bytes=%llu/%llu); "
                      "raise functions.maxOutboxRecords or FIREEMU_FN_MAX_OUTBOX_RECORDS\n",
              ob->active_count, (ob->max_records ? ob->max_records : FEMU_FN_MAX_ACTIVE_RECORDS) + (tx->worker_write ? FEMU_FN_RESERVE_RECORDS : 0U),
              (unsigned long long)ob->active_bytes, FEMU_FN_MAX_ACTIVE_BYTES + (tx->worker_write ? FEMU_FN_RESERVE_BYTES : 0ULL));
    return false;
  }
  if (!fn_outbox_ensure_active_cap(ob, ob->active_count + tx->count + 1U)) {
    return false;
  }
  if (tx->count == tx->cap) {
    uint32_t ncap = (uint32_t)femu_fn_next_cap(tx->cap, FEMU_FN_TX_INIT_CAP, FEMU_FN_HARD_RECORDS);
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

void femu_fn_outbox_stage_commit(femu_fn_outbox_t *ob, femu_fn_outbox_tx_t *tx) {
  if (!ob || !tx) return;
  for (uint32_t i = 0U; i < tx->count; i++) {
    uint32_t slot = ob->active_count++;
    femu_fn_event_record_t *rec = &ob->active[slot];
    *rec = tx->items[i];
    rec->fifo_next = ob->active_head;
    rec->fifo_prev = slot ? ob->active[ob->active_head].fifo_prev : slot;
    ob->active[rec->fifo_prev].fifo_next = slot;
    ob->active[ob->active_head].fifo_prev = slot;
    rec->seq_id = ob->next_seq_id++;
    rec->epoch = ob->epoch;
    fn_format_invocation_id(rec->invocation_id, sizeof(rec->invocation_id), rec->epoch, rec->seq_id);
    if (rec->event_id[0] == '\0') {
      fn_copy_cstr(rec->event_id, sizeof(rec->event_id), rec->invocation_id, strlen(rec->invocation_id));
    }
    uint64_t payload_bytes = (uint64_t)rec->event_json_len + (uint64_t)rec->params_json_len + rec->retained_metadata_bytes;
    ob->active_bytes += payload_bytes;
    ob->pending_count++;
    if (fn_outbox_check_loop_rate(ob->recent_enqueue_ms, FEMU_FN_LOOP_WARN_THRESHOLD, &ob->recent_head,
                                   &ob->recent_count, rec->created_ms, FEMU_FN_LOOP_WARN_WINDOW_MS)) {
      ob->loop_warnings_emitted++;
      char warn_msg[256];
      size_t pos = 0U;
      static const char prefix[] = "Potential recursive trigger loop detected: >= ";
      static const char suffix[] = " background events enqueued within 5s (latest: ";
      pos = fn_append_lit(warn_msg, pos, sizeof(warn_msg), prefix, sizeof(prefix) - 1U);
      pos = fn_append_u64_dec(warn_msg, pos, sizeof(warn_msg), (uint64_t)FEMU_FN_LOOP_WARN_THRESHOLD);
      pos = fn_append_lit(warn_msg, pos, sizeof(warn_msg), suffix, sizeof(suffix) - 1U);
      pos = fn_append_lit(warn_msg, pos, sizeof(warn_msg), rec->function_name, strlen(rec->function_name));
      pos = fn_append_lit(warn_msg, pos, sizeof(warn_msg), ")", 1U);
      femu_fn_outbox_append_log(ob, rec->created_ms, "WARNING", rec->function_name, "", warn_msg, pos);
    }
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

static void fn_outbox_retire_active_at(femu_fn_outbox_t *ob, uint32_t idx) {
  femu_fn_event_record_t *rec = &ob->active[idx];
  uint64_t bytes = (uint64_t)rec->event_json_len + (uint64_t)rec->params_json_len + rec->retained_metadata_bytes;
  bytes += rec->task_emulator_key.len;
  if (rec->task_extended_id != NULL) bytes += (uint64_t)strlen(rec->task_extended_id) + 1U;
  ob->active_bytes = femu_fn_sub_floor(ob->active_bytes, bytes);

  if (rec->task_dispatch && rec->epoch == ob->epoch && ob->task_name_retired != NULL) {
    ob->task_name_retired(ob->task_name_context, rec);
  }
  uint32_t total = femu_fn_retired_total((uint32_t)rec->state, rec->task_dispatch);
  if (total == 1U) ob->succeeded_events_total = femu_fn_total_up(ob->succeeded_events_total);
  if (total == 2U) ob->failed_tasks_total = femu_fn_total_up(ob->failed_tasks_total);
  if (total == 3U) ob->dead_lettered_events_total = femu_fn_total_up(ob->dead_lettered_events_total);
  fn_outbox_push_history(ob, rec);
  if (rec->state == FEMU_FN_EV_DEAD_LETTERED) {
    fn_outbox_push_dead_letter(ob, rec);
  }
  fn_record_free_payloads(rec);

  /* Unlink first so even an adjacent last slot has its final links before it moves. */
  ob->active[rec->fifo_prev].fifo_next = rec->fifo_next;
  ob->active[rec->fifo_next].fifo_prev = rec->fifo_prev;
  if (idx == ob->active_head) ob->active_head = rec->fifo_next;
  uint32_t last = --ob->active_count;
  if (idx != last) {
    *rec = ob->active[last];
    if (rec->fifo_prev == last) rec->fifo_prev = idx;
    if (rec->fifo_next == last) rec->fifo_next = idx;
    ob->active[rec->fifo_prev].fifo_next = idx;
    ob->active[rec->fifo_next].fifo_prev = idx;
    if (ob->active_head == last) ob->active_head = idx;
  }
}

static bool fn_outbox_retire_expired_task(femu_fn_outbox_t *outbox, uint32_t index, uint64_t now_ms, uint64_t task_now_ms) {
  femu_fn_event_record_t *rec = &outbox->active[index];
  if (!femu_fn_task_expired(rec->task_dispatch, rec->attempt, rec->task_attempt_limit, task_now_ms,
                            rec->task_retry_expiry_ms)) {
    return false;
  }
  uint8_t state = (uint8_t)rec->state;
  uint32_t attempt = rec->attempt;
  if (!FemuFunctionsSpec_fn_event_step((uint8_t)FEMU_FN_ACT_CANCEL, rec->retry.max_attempts, now_ms,
                                        rec->next_due_ms, rec->epoch, outbox->epoch, &state, &attempt)) {
    return false;
  }
  fn_outbox_dec_counter((uint32_t)rec->state, &outbox->pending_count, &outbox->leased_count, &outbox->running_count, &outbox->retry_waiting_count);
  rec->state = (femu_fn_event_state_t)state;
  rec->finished_ms = now_ms;
  rec->task_finished_ms = task_now_ms;
  outbox->failed_tasks_total = femu_fn_total_up(outbox->failed_tasks_total);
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
  uint64_t significand = femu_fn_rate_significand(bits);
  unsigned __int128 maximum = (unsigned __int128)UINT64_MAX * 1000000000U + 999999999U;
  if (significand == 0U) return 0U;
  unsigned __int128 quotient = 1000000000U / significand;
  uint64_t remainder = 1000000000U % significand;
  for (uint32_t bit = femu_fn_rate_shift(bits); bit < 1075U; bit++) {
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
  uint32_t i = ob->active_head;
  while (i < ob->active_count) {
    uint32_t next = FEMU_FN_FIFO_NEXT(ob, i);
    femu_fn_event_record_t *rec = &ob->active[i];
    if (rec->state != FEMU_FN_EV_PENDING || femu_fn_event_waiting_for_schedule(rec, instant)) {
      i = next;
      continue;
    }
    if (fn_outbox_retire_expired_task(ob, i, now_ms, task_now_ms)) {
      if (next != ob->active_count) i = next;
      continue;
    }

    if (eligible && !eligible(rec, context)) {
      i = next;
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
      i = next;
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
      i = next;
      continue;
    }
    fn_outbox_dec_counter((uint32_t)rec->state, &ob->pending_count, &ob->leased_count, &ob->running_count, &ob->retry_waiting_count);
    rec->state = (femu_fn_event_state_t)st;
    rec->attempt = att;
    rec->started_ms = now_ms;
    if (rec->task_dispatch && att == 1U) {
      rec->task_retry_expiry_ms = femu_fn_saturating_time(task_now_ms, rec->task_retry_budget_ms);
    }
    fn_outbox_inc_counter((uint32_t)rec->state, &ob->pending_count, &ob->leased_count, &ob->running_count, &ob->retry_waiting_count);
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
    if (!femu_fn_task_cancellable(rec->seq_id, seq_id, rec->task_dispatch, (uint32_t)rec->state, rec->attempt)) continue;
    uint8_t state = (uint8_t)rec->state;
    uint32_t attempt = rec->attempt;
    if (!FemuFunctionsSpec_fn_event_step((uint8_t)FEMU_FN_ACT_CANCEL, rec->retry.max_attempts, now_ms,
                                          rec->next_due_ms, rec->epoch, ob->epoch, &state, &attempt)) return false;
    fn_outbox_dec_counter((uint32_t)rec->state, &ob->pending_count, &ob->leased_count, &ob->running_count, &ob->retry_waiting_count);
    rec->state = (femu_fn_event_state_t)state;
    rec->finished_ms = now_ms;
    rec->task_finished_ms = task_now_ms;
    rec->task_name_released = release_name;
    fn_outbox_retire_active_at(ob, i);
    return true;
  }
  return false;
}

#define fn_task_backoff_ms(policy, failed_attempt) \
  femu_fn_task_backoff((policy)->min_backoff_ms, (policy)->max_backoff_ms, (policy)->max_doublings, (failed_attempt))

bool femu_fn_outbox_complete(femu_fn_outbox_t *ob, uint64_t seq_id, bool ok, const char *err_msg, uint64_t now_ms) {
  return femu_fn_outbox_complete_at(ob, seq_id, ok, err_msg, now_ms, now_ms, 0U);
}

bool femu_fn_outbox_complete_at(femu_fn_outbox_t *ob, uint64_t seq_id, bool ok, const char *err_msg,
                                uint64_t now_ms, uint64_t task_now_ms, uint16_t task_status) {
  if (!ob) return false;
  for (uint32_t i = ob->active_head; i < ob->active_count; i = FEMU_FN_FIFO_NEXT(ob, i)) {
    femu_fn_event_record_t *rec = &ob->active[i];
    if (rec->seq_id != seq_id) continue;

    uint8_t st = (uint8_t)rec->state;
    uint32_t att = rec->attempt;
    bool retry = rec->attempt < rec->retry.max_attempts;
    if (!ok && !retry && rec->schedule_retry_window_ms != 0U) {
      uint64_t elapsed = femu_fn_sub_floor(now_ms, rec->schedule_retry_origin_ms);
      uint64_t delay = femu_fn_retry_backoff_for_failure(&rec->retry, rec->attempt);
      if (femu_fn_schedule_extend(rec->attempt, elapsed, delay, rec->schedule_retry_window_ms)) {
        rec->retry.max_attempts = rec->attempt + 1U;
        retry = true;
      }
    }
    bool extended_task_retry = femu_fn_task_extended(rec->task_dispatch, rec->attempt, rec->task_attempt_limit);
    retry = femu_fn_may_retry(retry, extended_task_retry, rec->task_retry_budget_ms, task_now_ms, rec->task_retry_expiry_ms);
    uint8_t act = femu_fn_completion_action(ok, retry);
    if (!FemuFunctionsSpec_fn_event_step(
            act, rec->retry.max_attempts, now_ms, rec->next_due_ms, rec->epoch, ob->epoch, &st, &att)) {
      return false;
    }

    fn_outbox_dec_counter((uint32_t)rec->state, &ob->pending_count, &ob->leased_count, &ob->running_count, &ob->retry_waiting_count);
    rec->state = (femu_fn_event_state_t)st;
    rec->attempt = att;
    rec->finished_ms = now_ms;
    if (rec->task_dispatch) rec->task_finished_ms = task_now_ms;
    if (!ok && rec->task_dispatch && task_status != 0U) {
      rec->task_previous_response = task_status;
      if (femu_fn_counts_execution(task_status)) rec->task_execution_count++;
    }
    if (!ok && err_msg) {
      fn_copy_cstr(rec->last_error, sizeof(rec->last_error), err_msg, strlen(err_msg));
    }

    if (FemuFunctionsSpec_fn_event_is_terminal(st)) {
      fn_outbox_retire_active_at(ob, i);
    } else {
      uint64_t backoff = rec->task_dispatch ? fn_task_backoff_ms(&rec->retry, rec->attempt - 1U)
                                            : femu_fn_retry_backoff_for_failure(&rec->retry, rec->attempt);
      if (rec->task_dispatch) backoff = femu_fn_task_retry_gap(rec->task_production_gaps, rec->attempt, backoff);
      uint64_t due = femu_fn_saturating_time(femu_fn_event_clock(rec->task_dispatch, task_now_ms, now_ms), backoff);
      rec->next_due_ms = femu_fn_retry_due(extended_task_retry, rec->task_retry_expiry_ms, due);
      fn_outbox_inc_counter((uint32_t)rec->state, &ob->pending_count, &ob->leased_count, &ob->running_count, &ob->retry_waiting_count);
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
  uint32_t i = ob->active_head;
  while (i < ob->active_count) {
    uint32_t next = FEMU_FN_FIFO_NEXT(ob, i);
    femu_fn_event_record_t *rec = &ob->active[i];
    if (femu_fn_event_on_worker((uint32_t)rec->state)) {
      uint64_t seq = rec->seq_id;
      (void)femu_fn_outbox_complete_at(ob, seq, false, reason ? reason : "worker crashed", now_ms, task_now_ms, 0U);
      if (next == ob->active_count) continue;
    }
    i = next;
  }
}

uint32_t femu_fn_outbox_promote_due_retries(femu_fn_outbox_t *ob, uint64_t now_ms) {
  return femu_fn_outbox_promote_due_retries_at(ob, now_ms, now_ms);
}

uint32_t femu_fn_outbox_promote_due_retries_at(femu_fn_outbox_t *ob, uint64_t now_ms, uint64_t task_now_ms) {
  if (!ob || (!ob->retry_waiting_count && !ob->pending_count)) return 0U;
  uint32_t promoted = 0U;
  uint32_t i = ob->active_head;
  while (i < ob->active_count) {
    uint32_t next = FEMU_FN_FIFO_NEXT(ob, i);
    femu_fn_event_record_t *rec = &ob->active[i];
    /* A promoted retry may have expired while waiting for a dispatch slot. */
    if ((rec->state == FEMU_FN_EV_PENDING || rec->state == FEMU_FN_EV_RETRY_WAITING) &&
        fn_outbox_retire_expired_task(ob, i, now_ms, task_now_ms)) {
      if (next != ob->active_count) i = next;
      continue;
    }
    if (rec->state != FEMU_FN_EV_RETRY_WAITING) {
      i = next;
      continue;
    }
    uint8_t st = (uint8_t)rec->state;
    uint32_t att = rec->attempt;
    if (FemuFunctionsSpec_fn_event_step((uint8_t)FEMU_FN_ACT_PROMOTE_DUE,
                                        rec->retry.max_attempts,
                                        femu_fn_event_clock(rec->task_dispatch, task_now_ms, now_ms),
                                        rec->next_due_ms,
                                        rec->epoch,
                                        ob->epoch,
                                        &st,
                                        &att)) {
      fn_outbox_dec_counter((uint32_t)rec->state, &ob->pending_count, &ob->leased_count, &ob->running_count, &ob->retry_waiting_count);
      rec->state = (femu_fn_event_state_t)st;
      fn_outbox_inc_counter((uint32_t)rec->state, &ob->pending_count, &ob->leased_count, &ob->running_count, &ob->retry_waiting_count);
      promoted++;
    }
    i = next;
  }
  return promoted;
}

void femu_fn_outbox_bump_epoch_and_clear(femu_fn_outbox_t *ob,
                                         bool clear_history_and_logs,
                                         uint64_t now_ms) {
  if (!ob) return;
  ob->epoch++;
  while (ob->active_count > 0U) {
    femu_fn_event_record_t *rec = &ob->active[ob->active_head];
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
    fn_outbox_dec_counter((uint32_t)rec->state, &ob->pending_count, &ob->leased_count, &ob->running_count, &ob->retry_waiting_count);
    rec->state = (femu_fn_event_state_t)st;
    rec->finished_ms = now_ms;
    fn_outbox_retire_active_at(ob, ob->active_head);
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
    fn_outbox_clear_logs(ob);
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
  while (femu_fn_log_full(ob->log_count, ob->log_bytes, (uint64_t)message_len, FEMU_FN_MAX_LOG_RECORDS,
                          FEMU_FN_MAX_LOG_BYTES)) {
    femu_fn_log_entry_t *old = &ob->logs[ob->log_head];
    ob->log_bytes = femu_fn_sub_floor(ob->log_bytes, (uint64_t)old->message_len);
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

/* The stream of an event id seed; its `k`th value (from 1) mixes `k` steps of the state. */
#define fn_stream_seed(text, len) femu_fn_stream_seed((const uint8_t *)(text), (len))
#define fn_stream_value(state, k) femu_fn_stream_mix((state) + (k) * 0x9e3779b97f4a7c15ULL)

void femu_fn_remote_event_id(const char *project, uint64_t version, char out[32]) {
  if (version > UINT32_MAX) {
    snprintf(out, 32, "v%llu", (unsigned long long)version);
    return;
  }
  char seed[96];
  snprintf(seed, sizeof(seed), "remote-config/%s/firebase", project);
  uint64_t state = fn_stream_seed(seed, strlen(seed));
  uint32_t key = (uint32_t)fn_stream_value(state, 1U);
  uint32_t n = (uint32_t)version;
  uint32_t id = ((n ^ (n >> 16)) * 0x9e3779b1U) ^ key;
  snprintf(out, 32, "%d", (int32_t)(id ? id : key));
}

void femu_fn_database_id_bytes(const char *seed, uint8_t bytes[20]) {
  uint64_t state = fn_stream_seed(seed, strlen(seed));
  uint64_t word = 0;
  for (size_t i = 0; i < 20; i++) {
    if (i % 8 == 0) word = fn_stream_value(state, (uint64_t)(i / 8U) + 1U);
    bytes[i] = (uint8_t)(word >> (56 - (i % 8) * 8));
  }
}

void femu_fn_event_id_uuid(const char *seed, char out_uuid[37]) {
  if (!out_uuid) return;
  const char *s = seed ? seed : "";
  uint64_t st = fn_stream_seed(s, strlen(s));
  uint64_t hi = fn_stream_value(st, 1U);
  uint64_t lo = fn_stream_value(st, 2U);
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
  const uint8_t *bytes = (const uint8_t *)s;
  size_t dash = femu_fn_last_byte(bytes, len, '-');
  bool has_counted = dash + 1U < len && femu_fn_digit_end(bytes, dash + 1U, len) == len;
  uint64_t n = 0ULL;
  for (size_t i = dash + 1U; has_counted && i < len; i++) n = n * 10ULL + (uint64_t)(bytes[i] - '0');

  uint64_t pos_u64 = 0ULL;
  if (has_counted) {
    uint64_t st = fn_stream_seed(s, dash);
    uint64_t off = fn_stream_value(st, 1U);
    __uint128_t pos = ((__uint128_t)off + (__uint128_t)n * (__uint128_t)id_step) % (__uint128_t)id_span;
    pos_u64 = (uint64_t)pos;
  } else {
    uint64_t st = fn_stream_seed(s, len);
    pos_u64 = fn_stream_value(st, 1U) % id_span;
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
    /* Each part with its terminator. */
    h = femu_fn_fnv((const uint8_t *)parts[i], strlen(parts[i]) + 1U, h);
  }
  uint64_t fn_num = h % 1000000ULL;
  uint64_t sub_num = (h / 1000000ULL) % 1000ULL;
  char lower_fn[128];
  size_t flen = femu_fn_text_room(0U, strlen(parts[2]), sizeof(lower_fn));
  for (size_t i = 0U; i < flen; i++) {
    lower_fn[i] = (char)femu_fn_ascii_lower((uint8_t)parts[2][i]);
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
  size_t found = 14U; /* internal */
  size_t len = code_name ? strlen(code_name) : 0U;
  for (size_t i = 0U; code_name && i < 17U; i++) {
    const char *slug = k_codes[i].slug, *canonical = k_codes[i].canonical;
    if (femu_fn_same_text((const uint8_t *)code_name, len, (const uint8_t *)slug, strlen(slug)) ||
        femu_fn_same_text((const uint8_t *)code_name, len, (const uint8_t *)canonical, strlen(canonical))) found = i;
  }
  if (out_grpc_status) *out_grpc_status = k_codes[found].canonical;
  return FemuFunctionsSpec_fn_https_error_http_status(k_codes[found].id);
}

#endif /* !C2PULSE */

/* Each result is the address of the indicated NUL-terminated ASCII literal. */
const char *femu_fn_event_state_name(femu_fn_event_state_t st)
  _ensures(return != NULL)
  _ensures(st == FEMU_FN_EV_PENDING ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (112y :: 101y :: 110y :: 100y :: 105y :: 110y :: 103y :: 0y :: []))))
  _ensures(st == FEMU_FN_EV_LEASED ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (108y :: 101y :: 97y :: 115y :: 101y :: 100y :: 0y :: []))))
  _ensures(st == FEMU_FN_EV_RUNNING ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (114y :: 117y :: 110y :: 110y :: 105y :: 110y :: 103y :: 0y :: []))))
  _ensures(st == FEMU_FN_EV_RETRY_WAITING ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (114y :: 101y :: 116y :: 114y :: 121y :: 95y :: 119y :: 97y :: 105y :: 116y :: 105y :: 110y :: 103y :: 0y :: []))))
  _ensures(st == FEMU_FN_EV_SUCCEEDED ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (115y :: 117y :: 99y :: 99y :: 101y :: 101y :: 100y :: 101y :: 100y :: 0y :: []))))
  _ensures(st == FEMU_FN_EV_DEAD_LETTERED ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (100y :: 101y :: 97y :: 100y :: 95y :: 108y :: 101y :: 116y :: 116y :: 101y :: 114y :: 101y :: 100y :: 0y :: []))))
  _ensures(st == FEMU_FN_EV_CANCELLED ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (99y :: 97y :: 110y :: 99y :: 101y :: 108y :: 108y :: 101y :: 100y :: 0y :: []))))
  _ensures(st == FEMU_FN_EV_DISCARDED_STALE_EPOCH ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (100y :: 105y :: 115y :: 99y :: 97y :: 114y :: 100y :: 101y :: 100y :: 95y :: 115y :: 116y :: 97y :: 108y :: 101y :: 95y :: 101y :: 112y :: 111y :: 99y :: 104y :: 0y :: []))))
  _ensures(st > FEMU_FN_EV_DISCARDED_STALE_EPOCH ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (117y :: 110y :: 107y :: 110y :: 111y :: 119y :: 110y :: 0y :: []))))
{
  switch (st)
  _ensures(return != NULL)
  _ensures(st == FEMU_FN_EV_PENDING ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (112y :: 101y :: 110y :: 100y :: 105y :: 110y :: 103y :: 0y :: []))))
  _ensures(st == FEMU_FN_EV_LEASED ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (108y :: 101y :: 97y :: 115y :: 101y :: 100y :: 0y :: []))))
  _ensures(st == FEMU_FN_EV_RUNNING ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (114y :: 117y :: 110y :: 110y :: 105y :: 110y :: 103y :: 0y :: []))))
  _ensures(st == FEMU_FN_EV_RETRY_WAITING ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (114y :: 101y :: 116y :: 114y :: 121y :: 95y :: 119y :: 97y :: 105y :: 116y :: 105y :: 110y :: 103y :: 0y :: []))))
  _ensures(st == FEMU_FN_EV_SUCCEEDED ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (115y :: 117y :: 99y :: 99y :: 101y :: 101y :: 100y :: 101y :: 100y :: 0y :: []))))
  _ensures(st == FEMU_FN_EV_DEAD_LETTERED ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (100y :: 101y :: 97y :: 100y :: 95y :: 108y :: 101y :: 116y :: 116y :: 101y :: 114y :: 101y :: 100y :: 0y :: []))))
  _ensures(st == FEMU_FN_EV_CANCELLED ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (99y :: 97y :: 110y :: 99y :: 101y :: 108y :: 108y :: 101y :: 100y :: 0y :: []))))
  _ensures(st == FEMU_FN_EV_DISCARDED_STALE_EPOCH ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (100y :: 105y :: 115y :: 99y :: 97y :: 114y :: 100y :: 101y :: 100y :: 95y :: 115y :: 116y :: 97y :: 108y :: 101y :: 95y :: 101y :: 112y :: 111y :: 99y :: 104y :: 0y :: []))))
  _ensures(st > FEMU_FN_EV_DISCARDED_STALE_EPOCH ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (117y :: 110y :: 107y :: 110y :: 111y :: 119y :: 110y :: 0y :: []))))
{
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

/* A strict Cloud Tasks task id: a splitmix64 mix of the instant and counter (FnCore.stream), as a 19-digit number from
 * 10^18. */
uint64_t femu_fn_task_strict_id(uint64_t instant_residue, uint64_t counter)
  _ensures(return >= 1000000000000000000ULL && return < 9000000000000000000ULL)
  _ensures((_specint)return == (_specint)_inline_pulse(1000000000000000000 + UInt64.v (FnCore.stream (FStar.UInt64.logxor $(instant_residue)
    (FStar.UInt64.mul_mod $(counter) 11400714819323198485uL))) % 8000000000000000000))
{
  return 1000000000000000000ULL + femu_fn_stream_mix(instant_residue ^ (counter * 11400714819323198485ULL)) % 8000000000000000000ULL;
}

#define FEMU_FN_INTERIM_STATUS(b) (b[0] == 72 && b[1] == 84 && b[2] == 84 && b[3] == 80 && b[4] == 47 && b[5] == 49 && \
  b[6] == 46 && b[8] == 32 && b[9] == 49 && b[10] >= 48 && b[10] <= 57 && b[11] >= 48 && b[11] <= 57 && \
  !(b[10] == 48 && b[11] == 49))

#define FEMU_FN_INTERIM_HEAD_MAX 65536U

/* The length of a complete `HTTP/1.x 1xx` interim response head (but not `101`) at the start of `buf[0..len)`, through
 * its first blank line within the first 64 KiB; 0 when there is none. */
size_t femu_fn_http_interim_head_len(_array const uint8_t *buf, size_t len)
  _requires(len <= buf._length)
  _ensures(return != 0 ==> (len >= 16 && FEMU_FN_INTERIM_STATUS(buf) && return >= 16 && return <= len &&
                            return <= 65536 && FEMU_FN_CRLF2(buf, return - 4)))
  _ensures(return != 0 ==> _forall(size_t k, (12 <= k && k + 4 < return) ==> !FEMU_FN_CRLF2(buf, k)))
  _ensures((return == 0 && len >= 16 && FEMU_FN_INTERIM_STATUS(buf)) ==>
           _forall(size_t k, (12 <= k && k + 4 <= len && k + 4 <= 65536) ==> !FEMU_FN_CRLF2(buf, k)))
{
  /* Shortest head: "HTTP/1.1 1xx" (12 bytes) + CRLF CRLF. */
  if (len < 16U) return 0U;
  /* The status class first: almost every response is not interim. */
  if (buf[9] != 49U) return 0U;
  if (buf[0] != 72U || buf[1] != 84U || buf[2] != 84U || buf[3] != 80U || buf[4] != 47U || buf[5] != 49U) return 0U;
  if (buf[6] != 46U || buf[8] != 32U) return 0U;
  if (buf[10] < 48U || buf[10] > 57U || buf[11] < 48U || buf[11] > 57U || (buf[10] == 48U && buf[11] == 49U)) return 0U;
  size_t scan_end = len < FEMU_FN_INTERIM_HEAD_MAX ? len : FEMU_FN_INTERIM_HEAD_MAX;
  size_t i = 12U;
  while (scan_end - i >= 4U)
    _invariant(12 <= i && i <= scan_end && scan_end <= len && len <= buf._length && scan_end <= 65536)
    _invariant(scan_end == len || scan_end == 65536)
    _invariant(_forall(size_t k, (12 <= k && k < i) ==> !FEMU_FN_CRLF2(buf, k)))
    _decreases(scan_end - i)
  {
    size_t step = femu_fn_crlf2_step(buf, len, i);
    if (step == 0U) return i + 4U;
    i = i + step;
  }
  return 0U;
}

/* Whether the pattern names a document: an even number of segments, or any number (not 0) when the last one takes the
 * rest of the path. */
bool femu_fn_pattern_is_document(const femu_fn_pattern_t *pat)
  _ensures(return == (pat->seg_count >= 1 && (pat->ends_with_multi || pat->seg_count % 2 == 0)))
{
  return femu_fn_is_doc_pattern_arity(pat->seg_count, pat->ends_with_multi);
}

/* The retry policy of a function without retries: one attempt. */
femu_fn_retry_policy_t femu_fn_retry_policy_disabled(void)
  _ensures(return.max_attempts == 1 && return.min_backoff_ms == 0 && return.max_backoff_ms == 0 && return.max_doublings == 0)
{
  femu_fn_retry_policy_t p = {.max_attempts = 1U, .min_backoff_ms = 0U, .max_backoff_ms = 0U, .max_doublings = 0U};
  return p;
}

/* The default retry policy: four attempts, 10 seconds doubling up to 10 minutes. */
femu_fn_retry_policy_t femu_fn_retry_policy_enabled_default(void)
  _ensures(return.max_attempts == 4 && return.min_backoff_ms == 10000 && return.max_backoff_ms == 600000 &&
           return.max_doublings == 4294967295U)
{
  femu_fn_retry_policy_t p = {.max_attempts = 4U, .min_backoff_ms = 10000U, .max_backoff_ms = 600000U, .max_doublings = 4294967295U};
  return p;
}

/* The delay before the attempt after `failed_attempt` under a policy (femu_fn_event_backoff). */
uint64_t femu_fn_retry_backoff_for_failure(const femu_fn_retry_policy_t *pol, uint32_t failed_attempt)
  _ensures(return <= pol->max_backoff_ms)
  _ensures((_specint)return == (_specint)_inline_pulse(
    FnCore.retry (if UInt64.v $(pol->min_backoff_ms) <= UInt64.v $(pol->max_backoff_ms) then UInt64.v $(pol->min_backoff_ms) else UInt64.v $(pol->max_backoff_ms))
                 (UInt64.v $(pol->max_backoff_ms)) 0 (if UInt32.v $(failed_attempt) > 1 then UInt32.v $(failed_attempt) - 1 else 0)
                 (UInt32.v $(pol->max_doublings))))
{
  return femu_fn_event_backoff(pol->min_backoff_ms, pol->max_backoff_ms, pol->max_doublings, failed_attempt);
}
