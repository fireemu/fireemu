#ifndef FEMU_AUTH_CUSTOM_ATTRIBUTES_H
#define FEMU_AUTH_CUSTOM_ATTRIBUTES_H

#include "femu_json.h"
#include <stdio.h>
#include <string.h>

/* The lenient reader has consumed the unexpected byte when it reports the column. */
static inline size_t femu_auth_attributes_column(size_t at, size_t line_start)
  _requires(line_start <= at)
  _requires(at < 1024)
  _ensures(return == at - line_start + 2)
  _ensures(return <= 1025)
{
  return at - line_start + 2U;
}

/* UTF-8 width of a Unicode White_Space prefix. Missing continuation bytes are zero. */
static inline size_t femu_auth_space_width(uint8_t a, uint8_t b, uint8_t c)
  _ensures(return <= 3)
  _ensures((return == 1) == ((a >= 9 && a <= 13) || a == 32))
  _ensures((return == 2) == (a == 0xC2 && (b == 0x85 || b == 0xA0)))
  _ensures((return == 3) == ((a == 0xE1 && b == 0x9A && c == 0x80) ||
                            (a == 0xE2 && b == 0x80 && ((c >= 0x80 && c <= 0x8A) || c == 0xA8 || c == 0xA9 || c == 0xAF)) ||
                            (a == 0xE2 && b == 0x81 && c == 0x9F) || (a == 0xE3 && b == 0x80 && c == 0x80)))
{
  if ((a >= 9U && a <= 13U) || a == ' ') return 1U;
  if (a == 0xC2U && (b == 0x85U || b == 0xA0U)) return 2U;
  if (a == 0xE1U && b == 0x9AU && c == 0x80U) return 3U;
  if (a == 0xE2U && b == 0x80U && ((c >= 0x80U && c <= 0x8AU) || c == 0xA8U || c == 0xA9U || c == 0xAFU)) return 3U;
  if (a == 0xE2U && b == 0x81U && c == 0x9FU) return 3U;
  if (a == 0xE3U && b == 0x80U && c == 0x80U) return 3U;
  return 0U;
}

#ifndef C2PULSE
typedef enum {
  FEMU_ATTRIBUTES_OBJECT,
  FEMU_ATTRIBUTES_NONOBJECT,
  FEMU_ATTRIBUTES_MALFORMED,
  FEMU_ATTRIBUTES_COLON,
  FEMU_ATTRIBUTES_TRAILING,
  FEMU_ATTRIBUTES_EOF,
  FEMU_ATTRIBUTES_OOM
} femu_auth_attributes_kind_t;

typedef struct {
  femu_auth_attributes_kind_t kind;
  size_t line;
  size_t column;
  femu_slice_t key;
} femu_auth_attributes_diag_t;

static inline bool auth_ascii_space(uint8_t c) {
  return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r';
}

static inline bool auth_ascii_name_start(uint8_t c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$';
}

/* Only the recorded missing-colon form permits a bounded ASCII name in the diagnostic. */
static inline femu_auth_attributes_diag_t femu_auth_attributes_malformed(femu_slice_t a) {
  const femu_auth_attributes_diag_t generic = {.kind = FEMU_ATTRIBUTES_MALFORMED};
  size_t at = 0U;
  if (a.len > 1024U) return generic;
  while (at < a.len && auth_ascii_space(a.ptr[at])) at++;
  if (at >= a.len || a.ptr[at] != '{') return generic;
  at++;
  while (at < a.len && auth_ascii_space(a.ptr[at])) at++;
  size_t key_start = at;
  if (at >= a.len || !auth_ascii_name_start(a.ptr[at])) return generic;
  at++;
  while (at < a.len && (auth_ascii_name_start(a.ptr[at]) || (a.ptr[at] >= '0' && a.ptr[at] <= '9'))) at++;
  size_t key_end = at;
  if (key_end - key_start > 64U || at >= a.len || !auth_ascii_space(a.ptr[at])) return generic;
  while (at < a.len && auth_ascii_space(a.ptr[at])) at++;
  if (at >= a.len || !auth_ascii_name_start(a.ptr[at])) return generic;
  /* Gson's lenient reader has consumed the first byte of the unexpected value when it reports the delimiter. */
  size_t line = 1U, line_start = 0U;
  for (size_t i = 0U; i <= at; i++) {
    if (a.ptr[i] != '\n') continue;
    line++;
    line_start = i + 1U;
  }
  return (femu_auth_attributes_diag_t){FEMU_ATTRIBUTES_COLON, line, femu_auth_attributes_column(at, line_start),
                                       femu_slice_from_bytes(a.ptr + key_start, key_end - key_start)};
}

/* Values and the diagnostic key may borrow text. The caller owns both text and arena. */
static inline femu_auth_attributes_diag_t femu_auth_parse_custom_attributes(femu_slice_t text,
                                                                           femu_arena_t *arena,
                                                                           femu_json_val_t *claims) {
  const femu_json_parse_opts_t input = {FEMU_JSON_DEFAULT_MAX_DEPTH, true};
  femu_json_err_t parsed = femu_json_parse_ex(text, arena, input, claims, NULL);
  if (parsed == FEMU_JSON_ERR_OOM) return (femu_auth_attributes_diag_t){.kind = FEMU_ATTRIBUTES_OOM};
  if (parsed == FEMU_JSON_OK && claims->kind == FEMU_JSON_OBJECT)
    return (femu_auth_attributes_diag_t){.kind = FEMU_ATTRIBUTES_OBJECT};
  if (parsed != FEMU_JSON_OK) return femu_auth_attributes_malformed(text);
  /* Only a successfully decoded non-object gets the serde_json rendering. */
  const femu_json_parse_opts_t diagnostic = {127U, false};
  femu_json_err_t detail = femu_json_parse_preserve_number_kinds_ex(text, arena, diagnostic, claims);
  if (detail == FEMU_JSON_ERR_OOM) return (femu_auth_attributes_diag_t){.kind = FEMU_ATTRIBUTES_OOM};
  if (detail == FEMU_JSON_OK) return (femu_auth_attributes_diag_t){.kind = FEMU_ATTRIBUTES_NONOBJECT};
  return femu_auth_attributes_malformed(text);
}

/* Quote ASCII identifiers in key position only. The strict parser validates the entire result before use. */
static inline size_t auth_quote_keys(femu_slice_t input, uint8_t *out) {
  size_t used = 0U;
  bool quoted = false, key = false;
  for (size_t i = 0U; i < input.len; ++i) {
    uint8_t c = input.ptr[i];
    if (quoted) {
      out[used++] = c;
      if (c == '\\' && i + 1U < input.len) out[used++] = input.ptr[++i];
      else if (c == '"') quoted = false;
      continue;
    }
    if (key && auth_ascii_name_start(c)) {
      size_t end = i + 1U;
      while (end < input.len && (auth_ascii_name_start(input.ptr[end]) ||
             (input.ptr[end] >= '0' && input.ptr[end] <= '9'))) ++end;
      size_t colon = end;
      while (colon < input.len && auth_ascii_space(input.ptr[colon])) ++colon;
      if (colon < input.len && input.ptr[colon] == ':') {
        out[used++] = '"';
        memcpy(out + used, input.ptr + i, end - i);
        used += end - i;
        out[used++] = '"';
        i = end - 1U;
        key = false;
        continue;
      }
    }
    if (!auth_ascii_space(c)) key = c == '{' || c == ',';
    quoted = c == '"';
    out[used++] = c;
  }
  return used;
}

static inline bool auth_safe_diagnostic(femu_slice_t s) {
  for (size_t i = 0; i < s.len; ++i) {
    uint8_t c = s.ptr[i];
    if ((c < 32U && c != '\n' && c != '\r' && c != '\t') || c == 127U ||
        (c == 194U && i + 1U < s.len && (s.ptr[i + 1U] & 224U) == 128U)) return false;
  }
  return true;
}

static inline femu_auth_attributes_diag_t auth_position(femu_slice_t text, size_t at, femu_slice_t key,
                                                        femu_auth_attributes_kind_t kind) {
  size_t line = 1U, column = kind == FEMU_ATTRIBUTES_EOF ? 1U : 2U;
  for (size_t i = 0; i < at; ++i) {
    uint8_t c = text.ptr[i];
    if (c == '\n') { ++line; column = kind == FEMU_ATTRIBUTES_EOF ? 1U : 2U; }
    else if ((c & 192U) != 128U) column += c >= 240U ? 2U : 1U;
  }
  return (femu_auth_attributes_diag_t){kind, line, column, key};
}

static inline bool auth_word_is(femu_slice_t word, const char *lower) {
  size_t n = strlen(lower);
  if (word.len != n) return false;
  for (size_t i = 0U; i < n; ++i)
    if ((word.ptr[i] | 32U) != (uint8_t)lower[i]) return false;
  return true;
}

/* Gson reads a run of characters without a delimiter as null, a boolean or a string. Any other character after the
 * word is malformed. False leaves the text to the caller: it starts no ASCII word, or the word is a JSON value that
 * the strict parser already judged. */
static inline bool auth_bare_word(femu_slice_t s, size_t start, femu_arena_t *arena, femu_json_val_t *claims,
                                  femu_auth_attributes_diag_t *diag) {
  static const char delimiters[] = "/\\;#={}[]:, \t\f\r\n";
  size_t end = start;
  while (end < s.len && s.ptr[end] < 128U && memchr(delimiters, s.ptr[end], sizeof(delimiters) - 1U) == NULL) ++end;
  if (end == start || s.ptr[start] == '"' || s.ptr[start] == '\'') return false;
  if (end < s.len && (s.ptr[end] >= 128U || s.ptr[end] == '/' || s.ptr[end] == '#')) return false;
  femu_slice_t word = femu_slice_from_bytes(s.ptr + start, end - start);
  while (end < s.len && auth_ascii_space(s.ptr[end])) ++end;
  if (end < s.len) {
    *diag = auth_position(s, end, (femu_slice_t){0}, FEMU_ATTRIBUTES_TRAILING);
    return true;
  }
  *diag = (femu_auth_attributes_diag_t){.kind = FEMU_ATTRIBUTES_NONOBJECT};
  if (auth_word_is(word, "null")) *claims = (femu_json_val_t){.kind = FEMU_JSON_NULL};
  else if (auth_word_is(word, "true") || auth_word_is(word, "false"))
    *claims = (femu_json_val_t){.kind = FEMU_JSON_BOOL, .u.bool_val = word.len == 4U};
  else {
    *claims = (femu_json_val_t){.kind = FEMU_JSON_STRING, .u.str_val = word};
    /* Only a number outside the range of a double is still a JSON value here. It keeps its spelling, without quotes. */
    femu_json_val_t number;
    const femu_json_parse_opts_t opts = {FEMU_JSON_DEFAULT_MAX_DEPTH, true};
    femu_json_err_t result = femu_json_parse_ex(word, arena, opts, &number, NULL);
    if (result == FEMU_JSON_ERR_OOM) diag->kind = FEMU_ATTRIBUTES_OOM;
    if (result == FEMU_JSON_OK) diag->key = word;
  }
  return true;
}

/* Keep the caller's original spelling for strict objects and return normalized text for lenient ones. */
static inline femu_auth_attributes_diag_t auth_management_attributes(femu_slice_t *source, femu_arena_t *arena,
                                                                    femu_json_val_t *claims) {
  femu_slice_t s = *source;
  size_t i = 0U;
  while (i < s.len && auth_ascii_space(s.ptr[i])) ++i;
  /* Only the blank-input diagnostic uses Rust trim semantics. Keep JSON separators unchanged. */
  size_t at = i;
  while (at < s.len) {
    size_t width = femu_auth_space_width(s.ptr[at], s.len - at >= 2U ? s.ptr[at + 1U] : 0U,
                                         s.len - at >= 3U ? s.ptr[at + 2U] : 0U);
    if (width == 0U) break;
    at += width;
  }
  if (at == s.len) {
    *claims = (femu_json_val_t){.kind = FEMU_JSON_NULL};
    return (femu_auth_attributes_diag_t){.kind = FEMU_ATTRIBUTES_NONOBJECT};
  }
  femu_auth_attributes_diag_t d = femu_auth_parse_custom_attributes(s, arena, claims);
  if (d.kind != FEMU_ATTRIBUTES_MALFORMED && d.kind != FEMU_ATTRIBUTES_COLON) return d;
  const femu_auth_attributes_diag_t generic = {.kind = FEMU_ATTRIBUTES_MALFORMED};
  const femu_auth_attributes_diag_t oom = {.kind = FEMU_ATTRIBUTES_OOM};
  if (s.len > 2048U) return generic;
  const femu_json_parse_opts_t opts = {FEMU_JSON_DEFAULT_MAX_DEPTH, true};
  if (s.ptr[i] == '{') {
    uint8_t *output = femu_arena_alloc(arena, 3U * s.len);
    if (!output) return oom;
    size_t length = auth_quote_keys(s, output);
    if (length != s.len) {
      femu_slice_t normalized = femu_slice_from_bytes(output, length);
      femu_json_err_t result = femu_json_parse_ex(normalized, arena, opts, claims, NULL);
      if (result == FEMU_JSON_ERR_OOM) return oom;
      if (result == FEMU_JSON_OK && claims->kind == FEMU_JSON_OBJECT) {
        *source = normalized;
        return (femu_auth_attributes_diag_t){.kind = FEMU_ATTRIBUTES_OBJECT};
      }
    }
  }
  /* Limit echoed diagnostics only after validating lenient object strings. */
  if (!auth_safe_diagnostic(s)) return generic;
  if (auth_bare_word(s, i, arena, claims, &d)) return d;
  size_t offset = 0U;
  femu_json_val_t val;
  femu_json_err_t result = femu_json_parse_ex(s, arena, opts, &val, &offset);
  if (result == FEMU_JSON_ERR_OOM) return oom;
  if (result == FEMU_JSON_ERR_TRAILING_BYTES && offset < s.len)
    return auth_position(s, offset, (femu_slice_t){0}, FEMU_ATTRIBUTES_TRAILING);
  if (s.ptr[i++] != '{') return generic;
  while (i < s.len && auth_ascii_space(s.ptr[i])) ++i;
  if (i == s.len) return generic;
  size_t start = i;
  femu_slice_t key;
  if (s.ptr[i] == '"') {
    ++i;
    while (i < s.len && s.ptr[i] != '"') {
      if (s.ptr[i] == '\\' && i + 1U < s.len) ++i;
      ++i;
    }
    if (i == s.len) return generic;
    ++i;
    result = femu_json_parse_ex(femu_slice_from_bytes(s.ptr + start, i - start), arena, opts, &val, NULL);
    if (result == FEMU_JSON_ERR_OOM) return oom;
    if (result != FEMU_JSON_OK || val.kind != FEMU_JSON_STRING) return generic;
    key = val.u.str_val;
    if (!auth_safe_diagnostic(key)) return generic;
    for (size_t j = 0; j < key.len; ++j) if (key.ptr[j] < 32U) return generic;
  } else {
    if (!auth_ascii_name_start(s.ptr[i])) return generic;
    while (i < s.len && (auth_ascii_name_start(s.ptr[i]) || (s.ptr[i] >= '0' && s.ptr[i] <= '9'))) ++i;
    key = femu_slice_from_bytes(s.ptr + start, i - start);
  }
  while (i < s.len && auth_ascii_space(s.ptr[i])) ++i;
  if (i == s.len) return generic;
  if (s.ptr[i++] != ':') return auth_position(s, i - 1U, key, FEMU_ATTRIBUTES_COLON);
  result = femu_json_parse_ex(femu_slice_from_bytes(s.ptr + i, s.len - i), arena, opts, &val, NULL);
  if (result == FEMU_JSON_ERR_OOM) return oom;
  if (result == FEMU_JSON_OK) return auth_position(s, s.len, key, FEMU_ATTRIBUTES_EOF);
  return generic;
}

/* Render a rejection from the parser. NULL signals allocation or serialization failure. */
static inline const char *femu_auth_render_custom_attributes(femu_auth_attributes_diag_t diag,
                                                            const femu_json_val_t *claims, femu_arena_t *arena) {
  if (diag.kind == FEMU_ATTRIBUTES_MALFORMED) return "INVALID_CLAIMS : customAttributes must be a JSON object";
  if (diag.kind == FEMU_ATTRIBUTES_NONOBJECT) {
    static const char kNotObject[] = "INVALID_CLAIMS : Not a JSON Object: ";
    femu_slice_t shown;
    if (diag.key.len != 0U) shown = diag.key;
    else if (femu_json_write(claims, arena, &shown) != FEMU_JSON_OK) return NULL;
    if (shown.len > SIZE_MAX - sizeof(kNotObject)) return NULL;
    char *message = (char *)femu_arena_alloc(arena, sizeof(kNotObject) + shown.len);
    if (message == NULL) return NULL;
    memcpy(message, kNotObject, sizeof(kNotObject) - 1U);
    memcpy(message + sizeof(kNotObject) - 1U, shown.ptr, shown.len);
    message[sizeof(kNotObject) - 1U + shown.len] = '\0';
    return message;
  }
  if (diag.kind == FEMU_ATTRIBUTES_TRAILING || diag.kind == FEMU_ATTRIBUTES_EOF) {
    char *reason = femu_arena_alloc(arena, 320U + diag.key.len);
    if (!reason) return NULL;
    if (diag.kind == FEMU_ATTRIBUTES_TRAILING) {
      snprintf(reason, 320U, "INVALID_CLAIMS : com.google.gson.stream.MalformedJsonException: Use JsonReader.setStrictness(Strictness.LENIENT) to accept malformed JSON at line %zu column %zu path $\nSee https://github.com/google/gson/blob/main/Troubleshooting.md#malformed-json", diag.line, diag.column);
    } else {
      snprintf(reason, 320U + diag.key.len, "INVALID_CLAIMS : java.io.EOFException: End of input at line %zu column %zu path $.%.*s",
               diag.line, diag.column, (int)diag.key.len, diag.key.len ? (const char *)diag.key.ptr : "");
    }
    return reason;
  }
  if (diag.kind != FEMU_ATTRIBUTES_COLON) return NULL;
  size_t capacity = diag.key.len <= 64U ? 320U : 320U + diag.key.len;
  char *message = (char *)femu_arena_alloc(arena, capacity);
  if (message == NULL) return NULL;
  snprintf(message, capacity,
           "INVALID_CLAIMS : com.google.gson.stream.MalformedJsonException: Expected ':' at line %zu column %zu path $.%.*s\n"
           "See https://github.com/google/gson/blob/main/Troubleshooting.md#malformed-json",
           diag.line, diag.column, (int)diag.key.len, diag.key.len ? (const char *)diag.key.ptr : "");
  return message;
}

#endif
#endif
