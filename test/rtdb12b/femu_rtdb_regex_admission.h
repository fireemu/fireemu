#ifndef FEMU_RTDB_REGEX_ADMISSION_H
#define FEMU_RTDB_REGEX_ADMISSION_H

/* Load-time admission of a regular-expression literal of Realtime Database rules
 * (fireemu-core-database/src/rules/regex_admission.rs and regex_admission/).
 *
 * The official emulator compiles every literal of a rules file to a minimal automaton when it loads the file, and
 * refuses the file when a determinization visits more than 5001 subsets ("could not determinize efficiently"). The
 * check here builds the same automata in the same order and counts the same subsets, so it admits and refuses the
 * same literals. It reads the pattern as the rules lexer leaves it (without the slashes and the flags) and does not
 * check its shape: the anchors, groups and counts are checked before it (parse.rs `check_anchors` and
 * `check_groups_and_counts`), and what that check lets through but this grammar cannot read is refused as
 * FEMU_RTDB_REGEX_REFUSED_GRAMMAR.
 *
 * The check is a pure function of its arguments. It keeps no native recursion (nesting costs heap, not stack) and
 * bounds its own work and memory: see femu_rtdb_regex_admission_limits_t. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_rtdb_error.h"
#include "pal.h"

/* The subsets a determinization may visit after the first (the reference's `compile(5000, ..)`). */
#define FEMU_RTDB_REGEX_GUARD_THRESHOLD 5000U
/* Counts are Java ints: `{2147483647}` is read, `{2147483648}` is not. */
#define FEMU_RTDB_REGEX_COUNT_MAX 2147483647U
#define FEMU_RTDB_REGEX_COUNT_OVERFLOW 2147483648U

/* The default bounds of one check. The reference has neither: it works for as long, and holds as much, as the
 * literal asks. A literal that passes these is judged exactly as there; one that does not is refused. */
#define FEMU_RTDB_REGEX_DEFAULT_MAX_WORK (1ULL << 28)
#define FEMU_RTDB_REGEX_DEFAULT_MAX_BYTES ((size_t)256U << 20)

typedef enum {
  /* The literal loads. */
  FEMU_RTDB_REGEX_ADMITTED = 0,
  /* `Failure::Resource`: a determinization passed the guard. */
  FEMU_RTDB_REGEX_REFUSED_RESOURCE,
  /* `Failure::NonTerminatingCanonicalConstruction`: with the flag `i`, a class range that ends at U+FFFF. */
  FEMU_RTDB_REGEX_REFUSED_CASE_RANGE,
  /* `Failure::Integer` and `Failure::Syntax`: a count above 2147483647, or a shape this grammar cannot read. */
  FEMU_RTDB_REGEX_REFUSED_GRAMMAR,
  /* Not a result of the reference: the check passed its bound of work or of memory. */
  FEMU_RTDB_REGEX_REFUSED_LIMIT,
  /* Not a result of the reference (its patterns are strings): the pattern is not UTF-8. */
  FEMU_RTDB_REGEX_REFUSED_ENCODING,
  /* `Failure::Allocation`: memory ran out. The check then returns FEMU_RTDB_ERR_OOM. */
  FEMU_RTDB_REGEX_UNCHECKED_OOM,
} femu_rtdb_regex_admission_kind_t;

typedef struct {
  femu_rtdb_regex_admission_kind_t kind;
  /* NULL when admitted; otherwise the reference's message for the kind, a string that lives forever. */
  const char *message;
  /* The work spent and the most bytes held at once. */
  uint64_t work;
  size_t peak_bytes;
} femu_rtdb_regex_admission_t;

typedef struct {
  /* Units of work: about one per automaton edge, subset member or pattern unit visited. */
  uint64_t max_work;
  /* Bytes held at once. */
  size_t max_bytes;
} femu_rtdb_regex_admission_limits_t;

/* The message of a kind (NULL for FEMU_RTDB_REGEX_ADMITTED). */
const char *femu_rtdb_regex_admission_message(femu_rtdb_regex_admission_kind_t kind);

/* --- C-with-PAL kernels --- */

/* `guard_count`: whether visiting the `count`th subset passes the guard. */
bool femu_rtdb_regex_guard_exceeded(uint64_t count, uint64_t threshold)
  _ensures(return == (count > 0 && count - 1 > threshold));

/* A count read one more digit: the value, or FEMU_RTDB_REGEX_COUNT_OVERFLOW once it is past a Java int. */
uint32_t femu_rtdb_regex_count_push(uint32_t value, uint32_t digit)
  _requires(value <= FEMU_RTDB_REGEX_COUNT_OVERFLOW && digit <= 9)
  _ensures(return <= FEMU_RTDB_REGEX_COUNT_OVERFLOW)
  _ensures(value <= 214748364 && value * 10 + digit <= FEMU_RTDB_REGEX_COUNT_MAX ==> return == value * 10 + digit)
  _ensures(value > 214748364 ==> return == FEMU_RTDB_REGEX_COUNT_OVERFLOW);

/* Whether the interval that starts at `lo` continues the one that ends at `hi` (both UTF-16 units). */
bool femu_rtdb_regex_adjacent(uint16_t hi, uint16_t lo)
  _ensures(return == (hi < 65535 && lo == hi + 1));

/* --- The check --- */

/* Checks the literal `pattern` (UTF-8, `len` bytes, as the lexer leaves it), read without regard to case when
 * `case_insensitive` (the flag `i`). `limits` NULL means the defaults. Returns FEMU_RTDB_OK with the answer in
 * `out`, or FEMU_RTDB_ERR_OOM (and FEMU_RTDB_REGEX_UNCHECKED_OOM in `out`) when memory ran out: the literal is then
 * neither admitted nor refused. Everything allocated is freed before returning. */
femu_rtdb_err_t femu_rtdb_regex_admission_check(const uint8_t *pattern, size_t len, bool case_insensitive,
                                                const femu_rtdb_regex_admission_limits_t *limits,
                                                femu_rtdb_regex_admission_t *out);

/* The same for a pattern in UTF-16 units (lone surrogates are units like any other, as in the reference). */
femu_rtdb_err_t femu_rtdb_regex_admission_check_units(const uint16_t *units, size_t count, bool case_insensitive,
                                                      const femu_rtdb_regex_admission_limits_t *limits,
                                                      femu_rtdb_regex_admission_t *out);

#if defined(FEMU_TEST_ALLOC_COUNTERS) && !defined(C2PULSE)
/* Test hooks. */

/* The `n`th allocation of the checks from now on fails (1 is the next one); 0 disarms it. */
void femu_rtdb_regex_admission_debug_fail_at(size_t n);
size_t femu_rtdb_regex_admission_debug_steps(void);

typedef struct {
  femu_rtdb_regex_admission_t outcome;
  /* The tree the reader made, as the reference's `Ast::encode` writes it; NULL when the reader refused. Only for
   * shallow trees (the writer recurses). */
  char *tree;
  /* The automaton of the whole literal as the reference's `normal()` writes it; NULL unless admitted. */
  char *normal;
  /* The tree nodes compiled, and the guard count of the last one (`has_guard` false: it took no guard). */
  size_t steps;
  bool has_guard;
  uint64_t guard;
} femu_rtdb_regex_admission_debug_t;

/* Runs the check and keeps what it built; `want_tree` asks for the tree. Free the answer with
 * femu_rtdb_regex_admission_debug_free. */
femu_rtdb_err_t femu_rtdb_regex_admission_debug(const uint8_t *pattern, size_t len, bool case_insensitive,
                                                const femu_rtdb_regex_admission_limits_t *limits, bool want_tree,
                                                femu_rtdb_regex_admission_debug_t *out);
void femu_rtdb_regex_admission_debug_free(femu_rtdb_regex_admission_debug_t *debug);

/* The tree of the flag `i` for one character and for a class range (`Ast::ascii_char`, `Ast::ascii_range`); NULL when
 * the range is refused or memory ran out. Free with free(). */
char *femu_rtdb_regex_admission_debug_case_char(uint16_t unit);
char *femu_rtdb_regex_admission_debug_case_range(uint16_t lo, uint16_t hi);
#endif

#endif
