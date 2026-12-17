#ifndef FEMU_GSON_READER_H
#define FEMU_GSON_READER_H

/* Gson 2.11.0's lenient `JsonParser.parseString`, which production reads `customAttributes` with: comments, words and
 * names without quotes, single quotes, `;` and `=`. The text is rewritten as strict JSON, so that one parser builds every
 * value, and a refusal is worded as Gson words it, with its line, column and path. */

#include "femu_gson_scan.h"
#include "femu_json.h"
#include <stdio.h>
#include <string.h>

#define FEMU_GSON_MAX_INPUT 2048U
/* `,` in an array stands for a null and a control character for \u00XX. Nothing grows more. */
#define FEMU_GSON_GROWTH 6U

typedef enum {
  FEMU_GSON_VALUE,
  FEMU_GSON_MALFORMED, /* MalformedJsonException: `reason` at `line`, `column` and `path` */
  FEMU_GSON_EOF,       /* EOFException, at the same places */
  FEMU_GSON_REFUSED,   /* not judged as Gson does: lone surrogates and raw control characters */
  FEMU_GSON_OOM
} femu_gson_kind_t;

typedef struct {
  femu_gson_kind_t kind;
  femu_slice_t json;   /* VALUE: strict JSON. Numbers keep their spelling. */
  const char *reason;
  femu_slice_t quoted; /* the input text that ends `reason` */
  size_t line, column;
  femu_slice_t path;
} femu_gson_result_t;

typedef enum { GSON_DOCUMENT, GSON_ARRAY, GSON_OBJECT } gson_scope_t;

typedef struct {
  gson_scope_t scope;
  bool started;
  size_t index;       /* the elements that are complete */
  femu_slice_t name;  /* GSON_OBJECT: of the member being read (`ptr` NULL: none yet) */
} gson_frame_t;

typedef struct {
  femu_slice_t in;
  size_t pos;
  size_t origin;      /* where the columns of the first line begin: after a byte order mark */
  size_t guard_end;   /* after the guard, whose line break Gson does not count (0: none) */
  uint8_t *out, *names; /* the rewritten text, and the names without escapes for the path */
  size_t out_len, out_cap, names_len;
  gson_frame_t *frames;
  size_t depth;
  bool refused, failed;
  femu_gson_result_t result;
} gson_reader_t;

static inline void gson_put(gson_reader_t *r, const void *bytes, size_t len) {
  if (len > r->out_cap - r->out_len) {
    r->failed = true;
    r->result.kind = FEMU_GSON_OOM;
    return;
  }
  memcpy(r->out + r->out_len, bytes, len);
  r->out_len += len;
}

static inline void gson_put_text(gson_reader_t *r, const char *text) { gson_put(r, text, strlen(text)); }

static inline size_t gson_units(const gson_reader_t *r, size_t from, size_t to) {
  return femu_gson_units(r->in.ptr, from, to);
}

static inline void gson_locate(gson_reader_t *r, size_t consumed) {
  femu_slice_t s = r->in;
  size_t start = femu_gson_line_start(s.ptr, r->origin, r->pos);
  size_t lines = 1U + femu_gson_newlines(s.ptr, r->origin, r->pos);
  if (r->guard_end != 0U) lines--;
  if (r->guard_end != 0U && start == r->guard_end)
    start = femu_gson_line_start(s.ptr, r->origin, r->guard_end - 1U);
  r->result.line = lines;
  r->result.column = gson_units(r, start, r->pos) + 1U + consumed;
}

/* `consumed`: the reader had taken the character at `pos` when it refused it. Always returns false. */
static inline bool gson_fail(gson_reader_t *r, femu_gson_kind_t kind, const char *reason, size_t consumed) {
  if (r->failed) return false;
  r->failed = true;
  r->result.kind = kind;
  r->result.reason = reason;
  gson_locate(r, consumed);
  return false;
}

static inline bool gson_malformed(gson_reader_t *r, const char *reason, size_t consumed) {
  return gson_fail(r, FEMU_GSON_MALFORMED, reason, consumed);
}

/* Moves to the next character that is neither space nor comment. False at the end of the text, or after a refusal. */
static inline bool gson_skip_space(gson_reader_t *r) {
  const uint8_t *text = r->in.ptr;
  while (r->pos < r->in.len) {
    uint8_t c = text[r->pos];
    uint8_t second = r->pos + 1U < r->in.len ? text[r->pos + 1U] : 0U;
    if (c == ' ' || c == '\n' || c == '\r' || c == '\t') {
      r->pos++;
    } else if (c == '#' || (c == '/' && second == '/')) {
      r->pos = femu_gson_line_end(text, r->in.len, r->pos);
    } else if (c == '/' && second == '*') {
      size_t body = r->pos + 2U, end = femu_gson_comment_end(text, r->in.len, body);
      if (end == r->in.len) {
        /* Gson stops before the last UTF-16 unit, where the two characters no longer fit. */
        size_t last = body < r->in.len ? r->in.len - 1U : body;
        while (last > body && (text[last] & 0xC0U) == 0x80U) last--;
        r->pos = last;
        return gson_malformed(r, "Unterminated comment", r->in.len - last == 4U ? 1U : 0U);
      }
      r->pos = end + 2U;
    } else {
      return true;
    }
  }
  return false;
}

static inline bool gson_next(gson_reader_t *r, uint8_t *c) {
  if (!gson_skip_space(r)) return gson_fail(r, FEMU_GSON_EOF, "End of input", 0U);
  *c = r->in.ptr[r->pos];
  return true;
}

/* One decoded character: quoted as Gson writes it, and as it is for the path when it belongs to a name. */
static inline void gson_put_char(gson_reader_t *r, const uint8_t *c, size_t width, bool name) {
  if (name) {
    memcpy(r->names + r->names_len, c, width);
    r->names_len += width;
  }
  char escaped[8] = {'\\'};
  uint8_t letter = width == 1U ? femu_gson_short_escape(c[0]) : 0U;
  if (letter != 0U) {
    escaped[1] = (char)letter;
    gson_put(r, escaped, 2U);
    return;
  }
  if (width == 1U && c[0] < 32U) {
    snprintf(escaped, sizeof(escaped), "\\u%04x", (unsigned)c[0]);
    gson_put(r, escaped, 6U);
  } else if (width == 3U && c[0] == 0xE2U && c[1] == 0x80U && (c[2] == 0xA8U || c[2] == 0xA9U)) {
    gson_put_text(r, c[2] == 0xA8U ? "\\u2028" : "\\u2029");
  } else {
    gson_put(r, c, width);
  }
}

/* The four digits after \u, with `pos` on the first one. */
static inline bool gson_unicode(gson_reader_t *r, uint32_t *unit) {
  size_t end = r->pos;
  while (end < r->in.len && gson_units(r, r->pos, end) < 4U) end += femu_gson_width(r->in.ptr, r->in.len, end);
  size_t units = gson_units(r, r->pos, end);
  if (units < 4U) return gson_malformed(r, "Unterminated escape sequence", 0U);
  *unit = 0U;
  for (size_t i = r->pos; i < end; i++) {
    uint32_t digit = femu_gson_hex(r->in.ptr[i]);
    if (digit == 16U) {
      if (units != 4U) r->refused = true; /* The quoted part would end inside a surrogate pair. */
      r->result.quoted = femu_slice_from_bytes(r->in.ptr + r->pos, end - r->pos);
      return gson_malformed(r, "Malformed Unicode escape \\u", 0U);
    }
    *unit = *unit * 16U + digit;
  }
  r->pos = end;
  return true;
}

/* An escape, with `pos` after its backslash: its character in `decoded`, and its UTF-16 unit when it was written as one. */
static inline bool gson_escape(gson_reader_t *r, uint8_t decoded[4], size_t *width, uint32_t *unit) {
  if (r->pos >= r->in.len) return gson_malformed(r, "Unterminated escape sequence", 0U);
  uint8_t c = r->in.ptr[r->pos];
  decoded[0] = femu_gson_unescape(c);
  *width = 1U;
  if (c != 'u' && decoded[0] == 0U) return gson_malformed(r, "Invalid escape sequence", 1U);
  r->pos++;
  if (c != 'u') return true;
  if (!gson_unicode(r, unit)) return false;
  *width = femu_gson_encode(*unit, decoded);
  return true;
}

/* One character of a string. `high` holds the first half of a surrogate pair until the second one follows. */
static inline bool gson_character(gson_reader_t *r, uint32_t *high, bool name) {
  uint8_t c = r->in.ptr[r->pos];
  size_t width = femu_gson_width(r->in.ptr, r->in.len, r->pos);
  uint8_t decoded[4] = {c};
  uint32_t unit = 0U;
  if (c != '\\') {
    if (c < 32U && c != '\t' && c != '\n' && c != '\r') r->refused = true;
    memcpy(decoded, r->in.ptr + r->pos, width);
    r->pos += width;
  } else {
    r->pos++;
    if (!gson_escape(r, decoded, &width, &unit)) return false;
  }
  bool second = unit >= 0xDC00U && unit <= 0xDFFFU;
  if (second && *high != 0U) {
        width = femu_gson_encode(0x10000U + ((*high - 0xD800U) << 10U) + (unit - 0xDC00U), decoded);
  } else if (second || *high != 0U) {
    r->refused = true; /* one half alone */
  }
  *high = unit >= 0xD800U && unit <= 0xDBFFU ? unit : 0U;
  if (*high == 0U) gson_put_char(r, decoded, width, name);
  return true;
}

/* A string after its opening quote. */
static inline bool gson_quoted(gson_reader_t *r, uint8_t quote, bool name) {
  uint32_t high = 0U;
  gson_put_text(r, "\"");
  while (r->pos < r->in.len && r->in.ptr[r->pos] != quote)
    if (!gson_character(r, &high, name)) return false;
  if (r->pos == r->in.len) return gson_malformed(r, "Unterminated string", 0U);
  r->pos++;
  if (high != 0U) r->refused = true;
  gson_put_text(r, "\"");
  return true;
}

static inline femu_slice_t gson_word(gson_reader_t *r) {
  size_t start = r->pos;
  r->pos = femu_gson_word_end(r->in.ptr, r->in.len, start);
  return femu_slice_from_bytes(r->in.ptr + start, r->pos - start);
}

static inline void gson_put_word(gson_reader_t *r, femu_slice_t word, bool name) {
  gson_put_text(r, "\"");
  for (size_t i = 0U; i < word.len;) {
    size_t width = femu_gson_width(word.ptr, word.len, i);
    if (word.ptr[i] < 32U) r->refused = true;
    gson_put_char(r, word.ptr + i, width, name);
    i += width;
  }
  gson_put_text(r, "\"");
}

static inline void gson_open(gson_reader_t *r, gson_scope_t scope) {
  r->pos++;
  gson_put_text(r, scope == GSON_ARRAY ? "[" : "{");
  r->frames[r->depth++] = (gson_frame_t){.scope = scope};
}

static inline bool gson_scalar(gson_reader_t *r, uint8_t c) {
  bool array = r->frames[r->depth - 1U].scope == GSON_ARRAY;
  if (c == ']' || c == ';' || c == ',') {
    if (!array) return gson_malformed(r, "Unexpected value", 1U);
    gson_put_text(r, "null"); /* Nothing between two separators is a null. */
    return true;
  }
  if (c == '"' || c == '\'') {
    r->pos++;
    return gson_quoted(r, c, false);
  }
  femu_slice_t word = gson_word(r);
  if (word.len == 0U) return gson_malformed(r, "Expected value", 0U);
  static const char *const keywords[] = {NULL, "true", "false", "null"};
  uint32_t keyword = femu_gson_keyword(word.ptr, word.len);
  if (keyword != 0U) gson_put_text(r, keywords[keyword]);
  else if (femu_gson_number(word.ptr, word.len)) gson_put(r, word.ptr, word.len);
  else gson_put_word(r, word, false);
  return true;
}

/* One value, or the opening of an array or object. */
static inline bool gson_value(gson_reader_t *r) {
  uint8_t c;
  if (!gson_next(r, &c)) return false;
  if (c == '[' || c == '{') {
    gson_open(r, c == '[' ? GSON_ARRAY : GSON_OBJECT);
    return true;
  }
  if (!gson_scalar(r, c)) return false;
  r->frames[r->depth - 1U].index++;
  return true;
}

static inline bool gson_name(gson_reader_t *r, gson_frame_t *frame, uint8_t c) {
  size_t start = r->names_len;
  if (c == '"' || c == '\'') {
    r->pos++;
    if (!gson_quoted(r, c, true)) return false;
  } else {
    femu_slice_t word = gson_word(r);
    if (word.len == 0U) return gson_malformed(r, "Expected name", 0U);
    gson_put_word(r, word, true);
  }
  frame->name = femu_slice_from_bytes(r->names + start, r->names_len - start);
  if (!gson_next(r, &c)) return false;
  if (c != ':' && c != '=') return gson_malformed(r, "Expected ':'", 1U);
  r->pos++;
  if (c == '=' && r->pos < r->in.len && r->in.ptr[r->pos] == '>') r->pos++;
  gson_put_text(r, ":");
  return true;
}

/* The next element or member of the innermost array or object, or its end. */
static inline bool gson_step(gson_reader_t *r) {
  gson_frame_t *frame = &r->frames[r->depth - 1U];
  bool array = frame->scope == GSON_ARRAY;
  uint8_t c, end = array ? ']' : '}';
  if (!gson_next(r, &c)) return false;
  if (c != end && frame->started) {
    if (c != ',' && c != ';') return gson_malformed(r, array ? "Unterminated array" : "Unterminated object", 1U);
    r->pos++;
    gson_put_text(r, ",");
    if (!array) {
      if (!gson_next(r, &c)) return false;
      if (c == '}') return gson_malformed(r, "Expected name", 1U);
    }
  } else if (c == end) {
    r->pos++;
    r->frames[--r->depth - 1U].index++;
    gson_put_text(r, array ? "]" : "}");
    return true;
  }
  frame->started = true;
  if (!array && !gson_name(r, frame, c)) return false;
  return gson_value(r);
}

/* The guard against reading JSON as a script is skipped. Gson does not count its line. */
static inline void gson_skip_guard(gson_reader_t *r) {
  static const char guard[] = ")]}'\n";
  size_t n = sizeof(guard) - 1U;
  if (gson_skip_space(r) && r->in.len - r->pos >= n && memcmp(r->in.ptr + r->pos, guard, n) == 0)
    r->guard_end = r->pos += n;
}

/* The guard and the first value, or the opening of the array or object that holds everything. */
static inline void gson_begin(gson_reader_t *r) {
  gson_skip_guard(r);
  if (r->failed) return;
  if (gson_skip_space(r)) (void)gson_value(r);
  else if (!r->failed) gson_put_text(r, "null"); /* An empty document is a null. */
}

/* Gson looks for further text only after a value that is not null, and then without leniency. */
static inline void gson_finish(gson_reader_t *r) {
  if (r->out_len == 4U && memcmp(r->out, "null", 4U) == 0) return;
  while (r->pos < r->in.len) {
    uint8_t c = r->in.ptr[r->pos];
    if (c != ' ' && c != '\t' && c != '\r' && c != '\n') {
      (void)gson_malformed(r, "Use JsonReader.setStrictness(Strictness.LENIENT) to accept malformed JSON", 1U);
      return;
    }
    r->pos++;
  }
}

/* Each step takes a character or begins an array or object, so there are at most two for each character. */
static inline void gson_document(gson_reader_t *r) {
  gson_begin(r);
  while (!r->failed && r->depth > 1U) (void)gson_step(r);
  if (!r->failed) gson_finish(r);
}

/* `$`, then `[index]` or `.name` for every open array and object. */
static inline bool gson_path(gson_reader_t *r, femu_arena_t *arena) {
  size_t cap = 2U + 24U * r->depth + r->names_len, len = 1U;
  char *path = femu_arena_alloc(arena, cap);
  if (path == NULL) return false;
  path[0] = '$';
  for (size_t i = 1U; i < r->depth; i++) {
    const gson_frame_t *frame = &r->frames[i];
    if (frame->scope == GSON_ARRAY) {
      len += (size_t)snprintf(path + len, cap - len, "[%zu]", frame->index);
      continue;
    }
    path[len++] = '.';
    if (frame->name.len != 0U) memcpy(path + len, frame->name.ptr, frame->name.len);
    len += frame->name.len;
  }
  r->result.path = femu_slice_from_bytes((const uint8_t *)path, len);
  return true;
}

/* `text` is valid UTF-8. Everything in the result lives in `arena`, or in `text`. */
static inline femu_gson_result_t femu_gson_read(femu_slice_t text, femu_arena_t *arena) {
  const femu_gson_result_t oom = {.kind = FEMU_GSON_OOM};
  if (text.len > FEMU_GSON_MAX_INPUT) return (femu_gson_result_t){.kind = FEMU_GSON_REFUSED};
  size_t frames = 2U;
  for (size_t i = 0U; i < text.len; i++) frames += text.ptr[i] == '[' || text.ptr[i] == '{';
  gson_reader_t r = {.in = text, .depth = 1U, .out_cap = FEMU_GSON_GROWTH * text.len + 8U};
  r.out = femu_arena_alloc(arena, r.out_cap);
  r.names = femu_arena_alloc(arena, text.len + 1U);
  r.frames = femu_arena_alloc(arena, frames * sizeof(*r.frames));
  if (r.out == NULL || r.names == NULL || r.frames == NULL) return oom;
  r.frames[0] = (gson_frame_t){.scope = GSON_DOCUMENT};
  if (text.len >= 3U && memcmp(text.ptr, "\xEF\xBB\xBF", 3U) == 0) r.pos = r.origin = 3U;
  gson_document(&r);
  if (r.failed && r.result.kind == FEMU_GSON_OOM) return oom;
  if (r.refused) return (femu_gson_result_t){.kind = FEMU_GSON_REFUSED};
  if (r.failed) return gson_path(&r, arena) ? r.result : oom;
  return (femu_gson_result_t){.kind = FEMU_GSON_VALUE, .json = femu_slice_from_bytes(r.out, r.out_len)};
}
#endif
