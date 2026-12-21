#include <assert.h>
#include <stdlib.h>
#include "../../native/services/femu_gson_reader.h"

uint8_t nondet_byte(void);
size_t nondet_size(void);
bool nondet_bool(void);

/* The only external binding is the arena. Keep distinct allocations and allow each one to fail. */
static void *blocks[4];
static size_t allocated;

void *femu_arena_alloc_aligned(femu_arena_t *arena, size_t size, size_t align) {
  assert(arena != NULL && align == 8U && allocated < 4U);
  assert(size > 0U);
  blocks[allocated] = malloc(size);
  return blocks[allocated++];
}

void proof_gson_document(void) {
  uint8_t name = nondet_bool() ? 'x' : 'y';
  uint8_t value = nondet_bool() ? '1' : '2';
  bool missing = nondet_bool();
  const uint8_t text[] = {'{', name, missing ? ' ' : '=', value, '}'};
  femu_arena_t arena;
  femu_gson_result_t result = femu_gson_read(femu_slice_from_bytes(text, sizeof(text)), &arena);
  bool workspace = blocks[0] != NULL && blocks[1] != NULL && blocks[2] != NULL;
  assert(allocated == (workspace && missing ? 4U : 3U));
  if (!workspace || (missing && blocks[3] == NULL)) {
    assert(result.kind == FEMU_GSON_OOM && result.json.len == 0U && result.path.len == 0U);
  } else if (missing) {
    assert(result.kind == FEMU_GSON_MALFORMED && result.line == 1U && result.column == 5U);
    assert(result.path.len == 3U && result.path.ptr[0] == '$' && result.path.ptr[1] == '.' && result.path.ptr[2] == name);
  } else {
    const uint8_t expect[] = {'{', '"', name, '"', ':', value, '}'};
    assert(result.kind == FEMU_GSON_VALUE && result.json.len == sizeof(expect));
    for (size_t i = 0U; i < sizeof(expect); i++) assert(result.json.ptr[i] == expect[i]);
  }
  for (size_t i = 0U; i < allocated; i++) free(blocks[i]);
}

void proof_gson_copy(void) {
  uint8_t out[8], src[4];
  size_t cap = nondet_size(), used = nondet_size(), len = nondet_size();
  __CPROVER_assume(used <= cap && cap <= sizeof(out) && len <= sizeof(src));
  for (size_t i = 0U; i < sizeof(out); i++) out[i] = (uint8_t)i;
  for (size_t i = 0U; i < sizeof(src); i++) src[i] = nondet_byte();
  gson_reader_t r = {.out = out, .out_len = used, .out_cap = cap};
  gson_put(&r, src, len);
  bool fits = used + len <= cap;
  assert(r.failed == !fits && (fits || r.result.kind == FEMU_GSON_OOM));
  assert(r.out_len == (fits ? used + len : used));
  for (size_t i = 0U; i < sizeof(out); i++) {
    if (fits && used <= i && i < used + len) assert(out[i] == src[i - used]);
    else assert(out[i] == (uint8_t)i);
  }
}

void proof_gson_quoted(void) {
  uint8_t letter = nondet_byte();
  __CPROVER_assume(letter >= 'a' && letter <= 'z');
  uint8_t text[] = {letter, '"', '\t', '\''}, names[4], out[8];
  gson_reader_t r = {.in = femu_slice_from_bytes(text, sizeof(text)), .out = out, .out_cap = sizeof(out), .names = names};
  bool ok = gson_quoted(&r, '\'', true);
  const uint8_t expect[] = {'"', letter, '\\', '"', '\\', 't', '"'};
  assert(ok && !r.failed && !r.refused && r.pos == sizeof(text));
  assert(r.out_len == sizeof(expect) && r.names_len == 3U);
  for (size_t i = 0U; i < sizeof(expect); i++) assert(out[i] == expect[i]);
  for (size_t i = 0U; i < r.names_len; i++) assert(names[i] == text[i]);
}

void proof_gson_diagnostic(void) {
  uint8_t text[] = {')', ']', '}', '\'', '\n', '/', '*', 0xF0U, 0x9FU, 0x98U, 0x80U};
  uint8_t c = 0U;
  gson_reader_t r = {.in = femu_slice_from_bytes(text, sizeof(text)), .pos = 5U, .guard_end = 5U};
  bool found = gson_next(&r, &c, nondet_bool());
  assert(!found && r.failed && r.pos == 7U && r.result.kind == FEMU_GSON_MALFORMED);
  assert(r.result.line == 1U && r.result.column == 9U);
  const char *reason = r.result.reason;
  bool accepted = gson_fail(&r, FEMU_GSON_EOF, "End of input", 0U);
  assert(!accepted && r.result.kind == FEMU_GSON_MALFORMED && reason != NULL && r.result.reason == reason);
  assert(r.result.line == 1U && r.result.column == 9U);
}

void proof_gson_slots(void) {
  uint8_t text[] = {'[', nondet_bool() ? ',' : ';', ']'}, out[11];
  gson_frame_t frames[2] = {{.scope = GSON_DOCUMENT}};
  gson_reader_t r = {.in = femu_slice_from_bytes(text, sizeof(text)), .depth = 1U, .frames = frames, .out = out, .out_cap = sizeof(out)};
  gson_begin(&r);
  assert(!r.failed && r.pos == 1U && r.depth == 2U && !frames[1].started);
  bool first = gson_step(&r);
  assert(first && !r.failed && r.pos == 1U && frames[1].started && frames[1].index == 1U);
  bool second = gson_step(&r);
  assert(second && !r.failed && r.pos == 2U && frames[1].index == 2U);
  bool close = gson_step(&r);
  assert(close && !r.failed && r.depth == 1U && r.pos == sizeof(text) && frames[0].index == 1U);
  gson_finish(&r);
  assert(!r.failed && r.out_len == sizeof(out));
  for (size_t i = 0U; i < sizeof(out); i++) assert(out[i] == (uint8_t)"[null,null]"[i]);
}

void proof_gson_hex_pair(void) {
  uint8_t text[5] = {'u'};
  uint32_t expected = 0U;
  for (size_t i = 1U; i < sizeof(text); i++) {
    uint8_t digit = nondet_byte();
    __CPROVER_assume(digit < 16U);
    text[i] = (uint8_t)(digit < 10U ? '0' + digit : (nondet_bool() ? 'a' : 'A') + digit - 10);
    expected = expected * 16U + digit;
  }
  size_t next;
  uint32_t unit = gson_escape(text, sizeof(text), 0U, &next);
  assert(next == sizeof(text) && unit == expected);
  uint32_t high = 0xD800U + expected / 64U, low = 0xDC00U + expected % 1024U, pending;
  uint32_t pair = femu_gson_surrogate(high, low, &pending);
  assert(pending == 0U && pair == 0x10000U + ((high & 1023U) << 10U) + (low & 1023U));
}
