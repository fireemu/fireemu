#define FEMU_SCALAR_SCANS 1
#include "../../native/base/femu_arena.c"
#include "../../native/base/femu_utf8.c"
#include "../../native/cel/femu_cel.c"
#include <assert.h>

extern bool nondet_bool(void);
extern uint8_t nondet_u8(void);

/* Verify the error priority of the public compile entry points before they allocate a ruleset. */
void proof_cel_compile_inputs(void) {
  uint8_t invalid[] = {0xffU};
  static const uint8_t too_long[FEMU_CEL_MAX_SOURCE_BYTES] = {0xffU};
  femu_slice_t missing = {NULL, 1U};
  femu_cel_ruleset_t existing = {0}, *rules = &existing;
  uint32_t line = 0U, column = 0U;
  bool strict = nondet_bool();
  femu_cel_diagnostic_t diagnostic = FEMU_CEL_DIAGNOSTIC_SEMICOLON_AS_EXPRESSION;
  assert(femu_cel_compile(missing, &rules, &line, &column) == FEMU_CEL_ERR_SYNTAX);
  assert(rules == NULL && line == 1U && column == 1U);
  rules = &existing;
  assert(femu_cel_compile_lone((femu_slice_t){too_long, sizeof too_long}, strict, &rules, NULL, NULL) ==
         FEMU_CEL_ERR_SOURCE_TOO_LARGE);
  assert(rules == NULL);
  rules = &existing;
  assert(femu_cel_compile_lone_with_diagnostic((femu_slice_t){invalid, 1U}, strict, &rules, &line, &column, &diagnostic) ==
         FEMU_CEL_ERR_INVALID_UTF8);
  assert(rules == NULL && line == 1U && column == 1U && diagnostic == FEMU_CEL_DIAGNOSTIC_NONE);
  femu_cel_report_t report;
  assert(femu_cel_compile_report(missing, strict, &rules, &report) == FEMU_CEL_ERR_SYNTAX);
  assert(!report.complete && report.offset == 0U && report.line == 1U && report.column == 1U);
  assert(femu_cel_compile_report(missing, strict, &rules, NULL) == FEMU_CEL_ERR_SYNTAX);
}

/* A copy may contain NUL or be empty. A failed growth must not publish a partial list. */
void proof_cel_arena_lists(void) {
  femu_arena_t arena;
  if (!femu_arena_init_bounded(&arena, 12U, 12U)) return;
  uint8_t text[2] = {nondet_u8(), nondet_u8()};
  size_t n = nondet_bool() ? 2U : 0U;
  femu_slice_t copy = arena_dup_slice(&arena, text, n);
  assert(copy.ptr != NULL && copy.ptr != text && copy.len == n);
  if (n != 0U) assert(copy.ptr[0] == text[0] && copy.ptr[1] == text[1]);
  void *items = text;
  uint32_t cap = 1U;
  assert(grow_stmt_list(&arena, &items, &cap, 1U, sizeof text));
  assert(cap == 2U && items != text && items != NULL);
  uint8_t *bytes = items;
  assert(bytes[0] == text[0] && bytes[1] == text[1]);
  bytes[2] = 3U;
  bytes[3] = 4U;
  assert(!grow_stmt_list(&arena, &items, &cap, 2U, sizeof text));
  assert(cap == 2U && items == bytes && bytes[2] == 3U && bytes[3] == 4U);
  femu_slice_t fail = arena_dup_slice(&arena, text, sizeof text);
  assert(fail.ptr == NULL && fail.len == 0U);
  femu_arena_destroy(&arena);
}

/* Even a failed initialization may be destroyed. Reinitialization must preserve an existing table and its counters. */
void proof_cel_coverage_lifecycle(void) {
  femu_cel_position_t positions[1] = {0};
  femu_cel_program_t prog = {.positions = positions, .expression_count = nondet_bool() ? 0U : 1U};
  femu_cel_ruleset_t rs = {.program = &prog};
  femu_cel_coverage_t *c = calloc(1, sizeof *c);
  if (c != NULL) {
    bool ok = femu_cel_coverage_init(c, &rs);
    assert(c->positions == positions && c->size == prog.expression_count);
    assert(ok == (c->size == 0U || c->counts != NULL));
    if (ok && c->size != 0U) {
      femu_cel_counts_t *first = c->counts;
      assert(first[0].omitted == 0U && first[0].values == NULL);
      first[0].omitted = 7U;
      assert(femu_cel_coverage_init(c, &rs));
      assert(c->counts == first && first[0].omitted == 7U);
    }
    c->traces[0].json = malloc(1U);
    femu_cel_coverage_destroy(c);
    assert(c->traces[0].json == NULL && c->positions == NULL && c->counts == NULL && c->size == 0U);
  }
  cel_coverage_release(c);
}
