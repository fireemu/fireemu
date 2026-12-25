#ifndef FEMU_GSON_READER_H
#define FEMU_GSON_READER_H

/* Gson 2.11.0's lenient `JsonParser.parseString`, which production reads `customAttributes` with: comments, words and
 * names without quotes, single quotes, `;` and `=`. The text is rewritten as strict JSON, so that one parser builds every
 * value, and a refusal is worded as Gson words it, with its line, column and path. */

#include "femu_gson_cursor.h"
#include "femu_gson_decisions.h"
#include "femu_json.h"
#include <stdio.h>
#include <string.h>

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
  if (!femu_gson_can_append(r->out_cap, r->out_len, len)) {
    r->failed = true;
    r->result.kind = FEMU_GSON_OOM;
    return;
  }
  memcpy(r->out + r->out_len, bytes, len);
  r->out_len += len;
}

/* The first failure wins. Consumed is one if Gson had already taken the character at the cursor. */
static inline bool gson_fail(gson_reader_t *r, femu_gson_kind_t kind, const char *reason, size_t consumed) {
  if (r->failed) return false;
  r->failed = true;
  r->result.kind = kind;
  r->result.reason = reason;
  size_t start = gson_locate(r->in.ptr, r->origin, r->pos, r->guard_end);
  size_t lines = femu_gson_newlines(r->in.ptr, r->origin, r->pos);
  size_t units = femu_gson_units(r->in.ptr, start, r->pos);
  r->result.column = femu_gson_position(lines, r->guard_end != 0U, units, consumed, &r->result.line);
  return false;
}

/* EOF is permitted before the first value, including after the guard. */
static inline bool gson_next(gson_reader_t *r, uint8_t *c, bool required) {
  uint32_t error;
  r->pos = gson_skip_space(r->in.ptr, r->in.len, r->pos, &error);
  if (error != 0U) return gson_fail(r, FEMU_GSON_MALFORMED, "Unterminated comment", error - 1U);
  if (r->pos == r->in.len) {
    if (required) return gson_fail(r, FEMU_GSON_EOF, "End of input", 0U);
    return false;
  }
  *c = r->in.ptr[r->pos];
  return true;
}

/* Names keep the decoded bytes for paths. The JSON buffer receives their escaped spelling. */
static inline void gson_put_char(gson_reader_t *r, const uint8_t *c, size_t width, bool name) {
  if (name) {
    memcpy(r->names + r->names_len, c, width);
    r->names_len += width;
  }
  uint8_t escaped[6] = {0};
  size_t n = femu_gson_quote(c, width, escaped);
  if (n != 0U) gson_put(r, escaped, n);
  else gson_put(r, c, width);
}

/* A high surrogate is held until the following character. A malformed escape leaves the cursor at the error. */
static inline bool gson_character(gson_reader_t *r, uint32_t *high, bool name) {
  uint8_t c = r->in.ptr[r->pos];
  size_t width;
  uint8_t decoded[4] = {0};
  uint32_t unit = 0U;
  if (c != '\\') {
    if (femu_gson_raw_control(c, true)) r->refused = true;
    width = femu_gson_width(r->in.ptr, r->in.len, r->pos);
    memcpy(decoded, r->in.ptr + r->pos, width);
    r->pos += width;
  } else {
    r->pos++;
    size_t next;
    unit = gson_escape(r->in.ptr, r->in.len, r->pos, &next);
    if (unit == GSON_INVALID_ESCAPE) return gson_fail(r, FEMU_GSON_MALFORMED, "Invalid escape sequence", 1U);
    if (unit == GSON_SHORT_ESCAPE) {
      if (r->pos < next) r->pos++;
      return gson_fail(r, FEMU_GSON_MALFORMED, "Unterminated escape sequence", 0U);
    }
    if (unit == GSON_INVALID_HEX || unit == GSON_SPLIT_PAIR) {
      if (unit == GSON_SPLIT_PAIR) r->refused = true;
      r->pos++;
      r->result.quoted = femu_slice_from_bytes(r->in.ptr + r->pos, next - r->pos);
      return gson_fail(r, FEMU_GSON_MALFORMED, "Malformed Unicode escape \\u", 0U);
    }
    r->pos = next;
    width = femu_gson_encode(unit, decoded);
  }
  uint32_t pair = femu_gson_surrogate(*high, unit, high);
  if (pair == GSON_BAD_PAIR) r->refused = true;
  else if (pair != 0U) width = femu_gson_encode(pair, decoded);
  if (*high == 0U) gson_put_char(r, decoded, width, name);
  return true;
}

/* A string after its opening quote. */
static inline bool gson_quoted(gson_reader_t *r, uint8_t quote, bool name) {
  uint32_t high = 0U;
  gson_put(r, "\"", 1U);
  while (r->pos < r->in.len && r->in.ptr[r->pos] != quote) {
    size_t end = high == 0U ? femu_gson_plain_end(r->in.ptr, r->in.len, r->pos, quote) : r->pos;
    if (end > r->pos) {
      size_t len = end - r->pos;
      const uint8_t *bytes = r->in.ptr + r->pos;
      if (name) {
        memcpy(r->names + r->names_len, bytes, len);
        r->names_len += len;
      }
      gson_put(r, bytes, len);
      r->pos = end;
    } else if (!gson_character(r, &high, name)) {
      return false;
    }
  }
  if (r->pos == r->in.len) return gson_fail(r, FEMU_GSON_MALFORMED, "Unterminated string", 0U);
  r->pos++;
  if (high != 0U) r->refused = true;
  gson_put(r, "\"", 1U);
  return true;
}

/* Names are always strings. Words used as values can also denote a keyword or number. */
static inline bool gson_put_word(gson_reader_t *r, bool name) {
  size_t start = r->pos;
  r->pos = femu_gson_word_end(r->in.ptr, r->in.len, start);
  femu_slice_t word = femu_slice_from_bytes(r->in.ptr + start, r->pos - start);
  uint32_t form = gson_word(word.ptr, word.len, name);
  if (form == GSON_EMPTY_WORD) return gson_fail(r, FEMU_GSON_MALFORMED, name ? "Expected name" : "Expected value", 0U);
  if (form < GSON_NUMBER_WORD) {
    static const char *const keywords[] = {NULL, "true", "false", "null"};
    gson_put(r, keywords[form], word.len);
    return true;
  }
  if (form == GSON_NUMBER_WORD) {
    gson_put(r, word.ptr, word.len);
    return true;
  }
  gson_put(r, "\"", 1U);
  for (size_t i = 0U; i < word.len;) {
    size_t width = femu_gson_width(word.ptr, word.len, i);
    if (femu_gson_raw_control(word.ptr[i], false)) r->refused = true;
    gson_put_char(r, word.ptr + i, width, name);
    i += width;
  }
  gson_put(r, "\"", 1U);
  return true;
}

/* One value at the cursor, or the opening of an array or object. */
static inline bool gson_value(gson_reader_t *r, uint8_t c) {
  gson_frame_t *parent = &r->frames[r->depth - 1U];
  uint32_t action = gson_scalar(c, parent->scope == GSON_ARRAY);
  if (action == GSON_OPEN_ARRAY || action == GSON_OPEN_OBJECT) {
    r->pos++;
    gson_put(r, &c, 1U);
    r->frames[r->depth++] = (gson_frame_t){.scope = action == GSON_OPEN_ARRAY ? GSON_ARRAY : GSON_OBJECT};
    return true;
  }
  if (action == GSON_UNEXPECTED) return gson_fail(r, FEMU_GSON_MALFORMED, "Unexpected value", 1U);
  if (action == GSON_IMPLICIT_NULL) {
    gson_put(r, "null", 4U);
  } else if (action == GSON_QUOTED) {
    r->pos++;
    if (!gson_quoted(r, c, false)) return false;
  } else if (!gson_put_word(r, false)) {
    return false;
  }
  parent->index++;
  return true;
}

static inline bool gson_name(gson_reader_t *r, gson_frame_t *frame, uint8_t c) {
  size_t start = r->names_len;
  if (gson_scalar(c, false) == GSON_QUOTED) {
    r->pos++;
    if (!gson_quoted(r, c, true)) return false;
  } else if (!gson_put_word(r, true)) {
    return false;
  }
  frame->name = femu_slice_from_bytes(r->names + start, r->names_len - start);
  if (!gson_next(r, &c, true)) return false;
  size_t after = femu_gson_separator(r->in.ptr, r->in.len, r->pos);
  if (after == r->pos) return gson_fail(r, FEMU_GSON_MALFORMED, "Expected ':'", 1U);
  r->pos = after;
  gson_put(r, ":", 1U);
  return true;
}

/* The next element or member of the innermost array or object, or its end. */
static inline bool gson_step(gson_reader_t *r) {
  gson_frame_t *frame = &r->frames[r->depth - 1U];
  bool array = frame->scope == GSON_ARRAY;
  uint8_t c = 0U;
  if (!gson_next(r, &c, true)) return false;
  uint32_t action = femu_gson_step_action(c, array, frame->started);
  if (action == GSON_CLOSE) {
    r->pos++;
    r->frames[--r->depth - 1U].index++;
    gson_put(r, &c, 1U);
    return true;
  }
  if (action == GSON_MISSING_SEPARATOR)
    return gson_fail(r, FEMU_GSON_MALFORMED, array ? "Unterminated array" : "Unterminated object", 1U);
  if (action == GSON_SEPARATOR) {
    r->pos++;
    gson_put(r, ",", 1U);
    if (!gson_next(r, &c, true)) return false;
    if (!array && c == '}') return gson_fail(r, FEMU_GSON_MALFORMED, "Expected name", 1U);
  }
  frame->started = true;
  if (!array && (!gson_name(r, frame, c) || !gson_next(r, &c, true))) return false;
  return gson_value(r, c);
}

/* The guard and the first value, or the opening of the array or object that holds everything. */
static inline void gson_begin(gson_reader_t *r) {
  uint8_t c = 0U;
  bool value = gson_next(r, &c, false);
  if (value) {
    r->guard_end = gson_skip_guard(r->in.ptr, r->in.len, r->pos);
    if (r->guard_end != 0U) {
      r->pos = r->guard_end;
      value = gson_next(r, &c, false);
    }
  }
  if (value) (void)gson_value(r, c);
  else if (!r->failed) gson_put(r, "null", 4U);
}

/* Gson looks for further text only after a value that is not null, and then without leniency. */
static inline void gson_finish(gson_reader_t *r) {
  if (femu_gson_null_document(r->out, r->out_len)) return;
  r->pos = femu_gson_trailing(r->in.ptr, r->in.len, r->pos);
  if (r->pos < r->in.len)
    (void)gson_fail(r, FEMU_GSON_MALFORMED, "Use JsonReader.setStrictness(Strictness.LENIENT) to accept malformed JSON", 1U);
}

/* A dollar sign, then a bracketed index or dot and name for every open array and object. */
static inline bool gson_path(gson_reader_t *r, femu_arena_t *arena) {
  size_t cap = femu_gson_path_capacity(r->depth, r->names_len), len = 1U;
  if (cap == 0U) return false;
  char *path = femu_arena_alloc(arena, cap);
  if (path == NULL) return false;
  path[0] = '$';
  for (size_t i = 1U; i < r->depth; i++) {
    const gson_frame_t *frame = &r->frames[i];
    if (frame->scope == GSON_ARRAY) {
      int n = snprintf(path + len, cap - len, "[%zu]", frame->index);
      if (n < 0 || (size_t)n >= cap - len) return false;
      len += (size_t)n;
      continue;
    }
    if (len == cap || !femu_gson_can_append(cap, len + 1U, frame->name.len)) return false;
    path[len++] = '.';
    if (frame->name.len != 0U) memcpy(path + len, frame->name.ptr, frame->name.len);
    len += frame->name.len;
  }
  r->result.path = femu_slice_from_bytes((const uint8_t *)path, len);
  return true;
}

/* The text is valid UTF-8. Everything in the result lives in the arena or in the text. */
static inline femu_gson_result_t femu_gson_read(femu_slice_t text, femu_arena_t *arena) {
  const femu_gson_result_t oom = {.kind = FEMU_GSON_OOM}, refused = {.kind = FEMU_GSON_REFUSED};
  size_t cap = femu_gson_output_capacity(text.len);
  if (cap == 0U) return refused;
  size_t frames = femu_gson_frames(text.ptr, text.len);
  gson_reader_t r = {.in = text, .depth = 1U, .out_cap = cap};
  if (frames > SIZE_MAX / sizeof(*r.frames)) return oom;
  r.out = femu_arena_alloc(arena, r.out_cap);
  r.names = femu_arena_alloc(arena, text.len + 1U);
  r.frames = femu_arena_alloc(arena, frames * sizeof(*r.frames));
  if (r.out == NULL || r.names == NULL || r.frames == NULL) return oom;
  r.frames[0] = (gson_frame_t){.scope = GSON_DOCUMENT};
  r.pos = r.origin = femu_gson_origin(text.ptr, text.len);
  gson_begin(&r);
  while (!r.failed && r.depth > 1U) (void)gson_step(&r);
  if (!r.failed) gson_finish(&r);
  uint32_t action = femu_gson_disposition(r.failed, r.result.kind == FEMU_GSON_OOM, r.refused);
  if (action == GSON_RETURN_OOM) return oom;
  if (action == GSON_RETURN_REFUSED) return refused;
  if (action == GSON_RETURN_ERROR) return gson_path(&r, arena) ? r.result : oom;
  return (femu_gson_result_t){.kind = FEMU_GSON_VALUE, .json = femu_slice_from_bytes(r.out, r.out_len)};
}
#endif
