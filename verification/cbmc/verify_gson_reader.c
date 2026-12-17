#include <assert.h>
#include <stdlib.h>
#include "../../native/base/femu_slice.h"

/* The scans are proved with PAL (femu_gson_scan.h). Here each is whatever its contract allows. */
#define FEMU_GSON_SCAN_H
uint8_t nondet_byte(void);
size_t nondet_size(void);
bool nondet_bool(void);

/* Every stub asserts what the contract requires: `low <= high` says it of the positions it is given. */
static size_t between(size_t low, size_t high) {
  assert(low <= high);
  size_t at = nondet_size();
  __CPROVER_assume(at >= low && at <= high);
  return at;
}
static bool starts(const uint8_t *text, size_t len, size_t at, uint8_t c) { return at < len && text[at] == c; }

static uint32_t femu_gson_hex(uint8_t c) {
  uint32_t digit = (uint32_t)between(0U, 16U);
  __CPROVER_assume((digit == 16U) == !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')));
  return digit;
}
static void requires_text(const uint8_t *text, size_t len) { assert(len == 0U || __CPROVER_r_ok(text, len)); }
static size_t femu_gson_word_end(const uint8_t *text, size_t len, size_t at) {
  requires_text(text, len);
  size_t end = between(at, len);
  __CPROVER_assume(end != at || at == len || starts(text, len, at, '/') || starts(text, len, at, '\\') ||
                   starts(text, len, at, ':') || starts(text, len, at, '=') || starts(text, len, at, '}') ||
                   starts(text, len, at, '{') || starts(text, len, at, '[') || starts(text, len, at, ']') ||
                   starts(text, len, at, ';') || starts(text, len, at, ',') || starts(text, len, at, '#') || text[at] <= ' ');
  return end;
}
static size_t femu_gson_comment_end(const uint8_t *text, size_t len, size_t at) {
  requires_text(text, len);
  size_t end = between(at, len);
  __CPROVER_assume(end == len || (end + 1U < len && text[end] == '*' && text[end + 1U] == '/'));
  return end;
}
static size_t femu_gson_line_end(const uint8_t *text, size_t len, size_t at) {
  requires_text(text, len);
  size_t end = between(at, len);
  __CPROVER_assume(at == len || end > at); /* The first character, # or /, is no line break. */
  return end;
}
static size_t femu_gson_line_start(const uint8_t *text, size_t from, size_t to) { requires_text(text, to); return between(from, to); }
static size_t femu_gson_newlines(const uint8_t *text, size_t from, size_t to) { requires_text(text, to); assert(from <= to); return between(0U, to - from); }
static size_t femu_gson_units(const uint8_t *text, size_t from, size_t to) {
  requires_text(text, to);
  assert(from <= to);
  size_t units = between(0U, 2U * (to - from));
  bool ascii = true;
  for (size_t i = from; i < to; i++) ascii = ascii && text[i] < 128U;
  __CPROVER_assume(!ascii || units == to - from);
  return units;
}
static size_t femu_gson_width(const uint8_t *text, size_t len, size_t at) {
  requires_text(text, len);
  assert(at < len);
  size_t width = between(1U, len - at < 4U ? len - at : 4U);
  __CPROVER_assume(text[at] >= 128U || width == 1U);
  return width;
}
static uint8_t femu_gson_short_escape(uint8_t c) {
  uint8_t letter = nondet_byte();
  __CPROVER_assume((letter == 0U) == (c != 8U && c != 9U && c != 10U && c != 12U && c != 13U && c != 34U && c != 92U));
  return letter;
}
static uint8_t femu_gson_unescape(uint8_t c) { (void)c; return nondet_byte(); }
static size_t femu_gson_encode(uint32_t code, uint8_t *bytes) {
  assert(code <= 0x10FFFFU && __CPROVER_w_ok(bytes, 4U));
  for (size_t i = 0U; i < 4U; i++) bytes[i] = nondet_byte();
  return code < 0x80U ? 1U : code < 0x800U ? 2U : code < 0x10000U ? 3U : 4U;
}
static uint32_t femu_gson_keyword(const uint8_t *word, size_t len) {
  requires_text(word, len);
  uint32_t keyword = (uint32_t)between(0U, 3U);
  __CPROVER_assume(keyword == 0U || len == (keyword == 2U ? 5U : 4U));
  return keyword;
}
static bool femu_gson_number(const uint8_t *word, size_t len) { requires_text(word, len); return len != 0U && nondet_bool(); }

/* What the buffers hold decides nothing but the test for a null document, so a copy into them is only checked for room.
 * `decoded`, of 4 bytes, is judged by the reader and is really copied. */
static void checked_copy(void *to, const void *from, size_t len) {
  assert(len == 0U || (__CPROVER_w_ok(to, len) && __CPROVER_r_ok(from, len)));
  if (__CPROVER_OBJECT_SIZE(to) != 4U) return;
  for (size_t i = 0U; i < 4U; i++)
    if (i < len) ((uint8_t *)to)[i] = ((const uint8_t *)from)[i];
}
static int checked_compare(const void *a, const void *b, size_t len) {
  assert(__CPROVER_r_ok(a, len) && __CPROVER_r_ok(b, len));
  return nondet_bool();
}
/* Only "\\u%04x" and "[%zu]" are written. */
static int checked_format(char *to, size_t cap, size_t longest) {
  assert(cap > longest && __CPROVER_w_ok(to, cap));
  return (int)between(3U, longest);
}
#include <stdio.h>
#include <string.h>
#undef memcpy
#undef memcmp
#undef snprintf
#define memcpy(to, from, len) checked_copy(to, from, len)
#define memcmp(a, b, len) checked_compare(a, b, len)
#define snprintf(to, cap, format, value) checked_format(to, cap, (format)[0] == '[' ? 22U : 6U)
#include "../../native/services/femu_gson_reader.h"

#ifndef GSON_BYTES
#define GSON_BYTES 4
#endif

void *femu_arena_alloc_aligned(femu_arena_t *arena, size_t size, size_t align) {
  (void)arena;
  (void)align;
  return malloc(size);
}

/* The proofs go by steps. `reader_holds` is true when the reader begins, every step keeps it, and nothing that a step
 * does from such a state is unsafe or runs out of room. The number of steps has no bound; the text has GSON_BYTES bytes,
 * valid UTF-8 or not. */
static uint8_t text[GSON_BYTES], out[FEMU_GSON_GROWTH * GSON_BYTES + 8U], names[GSON_BYTES + 1U];
static gson_frame_t frames[GSON_BYTES + 2U];

static size_t openings(size_t end) {
  size_t count = 0U;
  for (size_t i = 0U; i < GSON_BYTES; i++) count += i < end && (text[i] == '[' || text[i] == '{');
  return count;
}

/* The names of the open objects lie in `names` one after another, so they fit in the path together. */
static bool frames_hold(const gson_reader_t *r) {
  size_t used = 0U;
  bool holds = frames[0].scope == GSON_DOCUMENT;
  for (size_t i = 1U; i < GSON_BYTES + 2U; i++) {
    if (i >= r->depth) continue;
    holds = holds && (frames[i].scope == GSON_ARRAY || frames[i].scope == GSON_OBJECT);
    if (frames[i].name.ptr == NULL) {
      holds = holds && frames[i].name.len == 0U;
      continue;
    }
    size_t start = (size_t)(frames[i].name.ptr - names);
    holds = holds && start >= used && start <= r->names_len && frames[i].name.len <= r->names_len - start;
    used = start + frames[i].name.len;
  }
  return holds;
}

/* A separator, or the opening, has been paid for with one character. A value may then be `null` without taking one. */
static bool reader_holds(const gson_reader_t *r) {
  if (r->pos > r->in.len || r->origin > r->pos || r->guard_end > r->pos || (r->guard_end != 0U && r->guard_end <= r->origin) || r->names_len > r->pos) return false;
  if (r->depth < 1U || r->depth > openings(r->pos) + 1U) return false;
  bool fresh = r->depth > 1U && !frames[r->depth - 1U].started;
  if (r->out_len > FEMU_GSON_GROWTH * r->pos + 4U) return false;
  if (fresh && (r->pos == 0U || r->out_len > FEMU_GSON_GROWTH * r->pos - 1U)) return false;
  return frames_hold(r);
}

static gson_reader_t any_text(void) {
  size_t len = between(0U, GSON_BYTES);
  for (size_t i = 0U; i < GSON_BYTES; i++) text[i] = nondet_byte();
  return (gson_reader_t){.in = femu_slice_from_bytes(text, len), .depth = 1U, .out = out, .names = names, .frames = frames,
                         .out_cap = FEMU_GSON_GROWTH * len + 8U};
}

static gson_reader_t any_state(void) {
  gson_reader_t r = any_text();
  r.pos = between(0U, r.in.len);
  r.origin = nondet_bool() ? 3U : 0U;
  r.guard_end = between(0U, r.pos);
  r.names_len = between(0U, r.pos);
  r.out_len = between(0U, r.out_cap);
  r.depth = between(1U, GSON_BYTES + 1U);
  r.refused = nondet_bool();
  for (size_t i = 0U; i < GSON_BYTES + 2U; i++) {
    size_t start = between(0U, r.names_len);
    frames[i].scope = i == 0U ? GSON_DOCUMENT : nondet_bool() ? GSON_ARRAY : GSON_OBJECT;
    frames[i].started = nondet_bool();
    frames[i].index = nondet_size();
    frames[i].name = nondet_bool() ? (femu_slice_t){0} : femu_slice_from_bytes(names + start, between(0U, r.names_len - start));
  }
  __CPROVER_assume(reader_holds(&r));
  return r;
}

/* A refusal is whole, and is never for want of room. */
static void check_refusal(const gson_reader_t *r) {
  assert(r->result.kind == FEMU_GSON_MALFORMED || r->result.kind == FEMU_GSON_EOF);
  assert(r->result.reason != NULL && r->result.column >= 1U);
  assert(r->depth >= 1U && r->pos <= r->in.len && r->names_len <= r->in.len && frames_hold(r));
  femu_slice_t quoted = r->result.quoted;
  assert(quoted.len == 0U || (quoted.ptr >= text && quoted.ptr + quoted.len <= text + r->in.len));
}

void proof_gson_begin(void) {
  gson_reader_t r = any_text();
  frames[0] = (gson_frame_t){.scope = GSON_DOCUMENT};
  if (r.in.len >= 3U && nondet_bool()) r.pos = r.origin = 3U;
  gson_begin(&r);
  if (r.failed) check_refusal(&r);
  else assert(reader_holds(&r));
}

void proof_gson_step(void) {
  gson_reader_t r = any_state();
  __CPROVER_assume(r.depth > 1U);
  size_t pos = r.pos, top = r.depth - 1U;
  bool started = frames[top].started;
  (void)gson_step(&r);
  if (r.failed) {
    check_refusal(&r);
    return;
  }
  assert(reader_holds(&r));
  assert(r.pos > pos || (!started && frames[top].started));
}

void proof_gson_finish(void) {
  gson_reader_t r = any_state();
  __CPROVER_assume(r.depth == 1U);
  gson_finish(&r);
  if (r.failed) check_refusal(&r);
}

void proof_gson_path(void) {
  gson_reader_t r = any_state();
  femu_arena_t arena;
  if (!gson_path(&r, &arena)) return;
  assert(r.result.path.len >= 1U && r.result.path.ptr[0] == '$');
}

/* One character of a string, with the first half of a surrogate pair before it or not. That half took six bytes and gave
 * none, so the pair has its room. With 12 bytes the text holds both halves. */
static bool string_holds(const gson_reader_t *r, uint32_t high) {
  size_t owed = high != 0U ? 6U : 0U;
  return (high == 0U || (high >= 0xD800U && high <= 0xDBFFU)) && r->pos <= r->in.len && owed <= r->pos &&
         r->names_len <= r->pos - owed && r->out_len <= FEMU_GSON_GROWTH * (r->pos - owed) + 2U;
}

void proof_gson_character(void) {
  gson_reader_t r = any_text();
  r.pos = between(0U, r.in.len);
  r.names_len = between(0U, r.in.len);
  r.out_len = between(0U, r.out_cap);
  uint32_t high = (uint32_t)nondet_size();
  __CPROVER_assume(r.pos < r.in.len && string_holds(&r, high));
  size_t pos = r.pos;
  if (gson_character(&r, &high, nondet_bool())) {
    assert(!r.failed && r.pos > pos && string_holds(&r, high));
    return;
  }
  assert(r.failed && r.result.kind == FEMU_GSON_MALFORMED && r.result.column >= 1U);
  assert(r.result.quoted.len == 0U || (r.result.quoted.ptr >= text && r.result.quoted.ptr + r.result.quoted.len <= text + r.in.len));
}
