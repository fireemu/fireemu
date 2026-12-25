/* Exercise the production adapter with arbitrary UTF-8 or malformed input of up to four bytes. The rules engine supplies any documented answer or an unknown diagnostic. The real allocator may fail. */
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

static size_t input_length;
static bool attempted, allocated;
static bool started, called;
static bool expected_case;
static size_t expected_count;
static uint32_t expected[4];

static void *probe_calloc(size_t slots, size_t width) {
  assert(!attempted && !started && !called);
  assert(slots == input_length + 1U && width == sizeof(uint32_t));
  attempted = true;
  void *buffer = calloc(slots, width);
  allocated = buffer != NULL;
  return buffer;
}

#define calloc probe_calloc
#include "../../tools/femu_rtdb_regex_probe.h"
#undef calloc

static rt12b_answer_t response;

void femu_rtdb_rules_regex_begin_load(void) {
  assert(allocated && !started && !called);
  started = true;
}

const char *femu_rtdb_rules_regex_admit(const uint32_t *pattern, size_t len, bool ignore_case, bool *oom) {
  assert(allocated && started && !called);
  assert(len == expected_count && len <= input_length && ignore_case == expected_case);
  for (size_t i = 0U; i < len; ++i) {
    assert(pattern[i] == expected[i]);
    assert(pattern[i] <= 0x10FFFFU && (pattern[i] < 0xD800U || pattern[i] > 0xDFFFU));
  }
  called = true;
  *oom = response == RT12B_OOM;
  switch (response) {
  case RT12B_OK:
  case RT12B_OOM: return NULL;
  case RT12B_RESOURCE: return "Illegal regular expression, could not determinize efficiently";
  case RT12B_CASE_RANGE: return "Could not check regular expression: case-insensitive range ends at U+FFFF";
  case RT12B_GRAMMAR: return "Could not check regular expression: admission grammar disagrees with the literal parser";
  case RT12B_INVARIANT: return "Could not check regular expression: admission invariant failed";
  case RT12B_LIMIT: return FEMU_RTDB_RULES_REGEX_UNDECIDED_TEXT;
  default: return "unrecognized diagnostic";
  }
}

extern bool nondet_bool(void);
extern uint8_t nondet_u8(void);

void proof_cli_rtdb_regex_probe(void) {
  uint8_t text[4];
  for (size_t i = 0U; i < sizeof(text); ++i) text[i] = nondet_u8();
  input_length = nondet_u8();
  __CPROVER_assume(input_length <= sizeof(text));
  expected_case = nondet_bool();
  response = (rt12b_answer_t)nondet_u8();
  __CPROVER_assume(response <= RT12B_UNKNOWN && response != RT12B_ENCODING);

  /* The PAL contract specifies the scalar sequence. Check that this very sequence is passed on, in full and exactly once. */
  expected_count = SIZE_MAX;
  bool valid = rt12b_scalars(text, input_length, expected, &expected_count);
  assert(valid ? expected_count <= input_length : expected_count == SIZE_MAX);
  assert(rt12b_admit(text, SIZE_MAX, expected_case) == RT12B_OOM);
  assert(!attempted && !started && !called);
  rt12b_answer_t answer = rt12b_admit(text, input_length, expected_case);
  assert(attempted && started == called && called == (allocated && valid));
  assert(answer == (!allocated ? RT12B_OOM : !valid ? RT12B_ENCODING : response));
}
