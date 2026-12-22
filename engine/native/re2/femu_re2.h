#ifndef FEMU_RE2_H
#define FEMU_RE2_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_slice.h"
#include "pal.h"

#ifndef FEMU_RE2_MAX_PATTERN_BYTES
#define FEMU_RE2_MAX_PATTERN_BYTES 4096U /* The longest pattern production Security Rules accept */
#endif

#ifndef FEMU_RE2_MAX_GROUP_DEPTH
#define FEMU_RE2_MAX_GROUP_DEPTH 20U /* Production Security Rules accept 20 nested groups and refuse 21 */
#endif

#ifndef FEMU_RE2_MAX_REPEAT_BOUND
#define FEMU_RE2_MAX_REPEAT_BOUND 1000U /* Matches `{n,m}` <= 1000 */
#endif

#ifndef FEMU_RE2_MAX_GROUPS
#define FEMU_RE2_MAX_GROUPS 16U /* Captures $0..$9 plus extra groups up to 16 */
#endif

#ifndef FEMU_RE2_MAX_STATES
#define FEMU_RE2_MAX_STATES 8192U
#endif

#ifndef FEMU_RE2_MAX_CLASSES
#define FEMU_RE2_MAX_CLASSES 256U
#endif

#ifndef FEMU_RE2_MAX_CLASS_RANGES
#define FEMU_RE2_MAX_CLASS_RANGES 32U
#endif

typedef enum {
  FEMU_RE2_OK = 0,
  FEMU_RE2_ERR_OOM,
  FEMU_RE2_ERR_INVALID_UTF8,
  FEMU_RE2_ERR_PATTERN_TOO_LONG,
  FEMU_RE2_ERR_NESTING_TOO_DEEP,
  FEMU_RE2_ERR_BACKREF_UNSUPPORTED,
  FEMU_RE2_ERR_LOOKAROUND_UNSUPPORTED,
  FEMU_RE2_ERR_REPEAT_RANGE,
  FEMU_RE2_ERR_STATE_LIMIT,
  FEMU_RE2_ERR_CUT_SURROGATE_PAIR,
  FEMU_RE2_ERR_SYNTAX,
  /* A lone surrogate unit inside a character class (reference `regex.rs` `LONE_SURROGATE_IN_CLASS`), WTF-8 only */
  FEMU_RE2_ERR_LONE_IN_CLASS
} femu_re2_err_t;

typedef enum {
  FEMU_RE2_OP_MATCH = 0,
  FEMU_RE2_OP_CHAR,
  FEMU_RE2_OP_ANY,
  FEMU_RE2_OP_CLASS,
  FEMU_RE2_OP_JMP,
  FEMU_RE2_OP_SPLIT,
  FEMU_RE2_OP_SAVE,
  FEMU_RE2_OP_ASSERT,
  FEMU_RE2_OP_EPS_ENTER,
  FEMU_RE2_OP_EPS_GUARD
} femu_re2_op_t;

typedef enum {
  FEMU_RE2_ASSERT_TEXT_START = 0,
  FEMU_RE2_ASSERT_TEXT_END,
  FEMU_RE2_ASSERT_LINE_START,
  FEMU_RE2_ASSERT_LINE_END,
  FEMU_RE2_ASSERT_WORD_BOUNDARY,
  FEMU_RE2_ASSERT_NOT_WORD_BOUNDARY
} femu_re2_assert_kind_t;

typedef struct {
  uint32_t lo;
  uint32_t hi;
} femu_re2_cp_range_t;

typedef struct {
  uint64_t ascii_bits[4]; /* Precomputed 256-bit table for fast O(1) ASCII byte lookup */
  bool negated;
  bool case_insensitive;
  uint64_t properties[2][4]; /* Separate sets of positive and complemented Unicode groups. */
  bool has_properties;
  bool ascii_complement;
  uint16_t range_count;
  /* Under `(?i)` the POSIX classes and `\w` / `\W` read U+017F as `s` and U+212A as `k` (reference
   * `AsciiClass::contains_folded`); whether those items hold each of the two, and whether a negated item that does not
   * fold (`\D`, `\S`) holds every non-ASCII code point. */
  bool fold_long_s;
  bool fold_kelvin;
  bool unfolded_nonascii;
  femu_re2_cp_range_t ranges[FEMU_RE2_MAX_CLASS_RANGES]; /* Non-ASCII / full scalar ranges */
} femu_re2_class_t;

typedef struct {
  uint8_t op;    /* `femu_re2_op_t` */
  uint8_t flags; /* bit 0 = case_insensitive, bit 1 = dot_all, bit 2 = case_insensitive folds ASCII only */
  uint16_t aux;  /* save slot index, class index, or assertion kind */
  uint32_t cp;   /* expected codepoint for `FEMU_RE2_OP_CHAR` */
  uint32_t out;  /* primary target PC */
  uint32_t out1; /* secondary target PC (`FEMU_RE2_OP_SPLIT`) */
} femu_re2_inst_t;

/* The name of the capturing group `(?P<name>...)`. */
typedef struct {
  uint32_t group;
  uint32_t len;
  const uint8_t *text;
} femu_re2_group_name_t;

typedef struct {
  uint32_t num_states;
  uint32_t start_pc;
  uint32_t num_groups;  /* Number of `( ... )` capturing groups, at most FEMU_RE2_MAX_GROUPS */
  uint32_t group_count; /* Number of capturing groups in the pattern, recorded or not */
  uint32_t num_names;
  femu_re2_group_name_t *names; /* One allocation with the texts; NULL from femu_re2_compile_into */
  bool heap_owned;
  femu_re2_inst_t *insts;
  uint32_t num_classes;
  femu_re2_class_t *classes;
} femu_re2_prog_t;

/* Caller-supplied scratch workspace for zero-allocation / CBMC-friendly PikeVM execution.
 * `cap_states` is at least `prog->num_states`; the visited, list and `eps_blocked` arrays hold `cap_states` entries
 * and the `dfs_*` arrays, the explicit stack of the epsilon closure, `3 * cap_states`. */
typedef struct {
  uint32_t cap_states;
  uint32_t *visited_dense;
  uint32_t *visited_sparse;
  uint32_t *clist;
  uint32_t *nlist;
  uint32_t *dfs_pc;
  uint8_t *dfs_kind;
  uint32_t *dfs_slot;
  int32_t *dfs_val;
  uint8_t *eps_blocked;
  int32_t *cur_caps;  /* `cap_states * FEMU_RE2_MAX_CAPTURE_SLOTS` */
  int32_t *next_caps; /* `cap_states * FEMU_RE2_MAX_CAPTURE_SLOTS` */
} femu_re2_scratch_t;

#define FEMU_RE2_MAX_CAPTURE_SLOTS (2U * (FEMU_RE2_MAX_GROUPS + 1U))

/* --- C-with-PAL verified 256-bit ASCII class bitset & compiler bound kernels --- */

static inline bool femu_re2_bitset256_test(_array const uint64_t *words, uint8_t b)
  _requires(words._length == 4)
  _ensures(return == (((words[b / 64] >> (b % 64)) & 1) != 0))
{
  uint32_t idx = (uint32_t)b / 64U;
  uint32_t bit = (uint32_t)b % 64U;
  return ((words[idx] >> bit) & 1ULL) != 0ULL;
}

static inline void femu_re2_bitset256_set(_array uint64_t *words, uint8_t b)
  _requires(words._length == 4)
  _ensures(words[b / 64] == (_old(words[b / 64]) | (1ULL << (b % 64))))
  _ensures(_forall(uint32_t i, (i < 4 && i != b / 64) ==> words[i] == _old(words[i])))
{
  uint32_t idx = (uint32_t)b / 64U;
  uint32_t bit = (uint32_t)b % 64U;
  words[idx] = words[idx] | (1ULL << bit);
}

/* Check before appending a digit to a 64-bit repeat count (Rust usize on the reference host). */
static inline bool femu_re2_digit_fits(uint64_t value, uint64_t digit)
  _requires(digit <= 9U)
  _ensures(return == (value < 1844674407370955161ULL || (value == 1844674407370955161ULL && digit <= 5U)))
{
  return value < 1844674407370955161ULL || (value == 1844674407370955161ULL && digit <= 5U);
}

static inline bool femu_re2_repeat_bounds_valid(uint32_t min_rep, uint32_t max_rep, bool has_max)
  _ensures(return == (min_rep <= 1000U && (!has_max || (max_rep >= min_rep && max_rep <= 1000U))))
{
  if (min_rep > 1000U) {
    return false;
  }
  if (has_max && (max_rep < min_rep || max_rep > 1000U)) {
    return false;
  }
  return true;
}

static inline bool femu_re2_can_emit_states(uint32_t cur_states, uint32_t add_states, uint32_t max_states)
  _ensures(return == (cur_states <= max_states && add_states <= max_states - cur_states))
{
  return cur_states <= max_states && add_states <= max_states - cur_states;
}

void femu_re2_bitset256_invert(_array uint64_t *words)
  _requires(words._length == 4)
  _ensures(_forall(uint32_t i, i < 4 ==> words[i] == ~_old(words[i])));

/* --- Public Linear-Time Ken Thompson / PikeVM Sparse-Set Regex API --- */

/* Compile into caller-provided instruction & character-class buffers (zero heap allocation) */
femu_re2_err_t femu_re2_compile_into(femu_slice_t pattern,
                                     femu_re2_inst_t *inst_buf,
                                     uint32_t inst_cap,
                                     femu_re2_class_t *class_buf,
                                     uint32_t class_cap,
                                     femu_re2_prog_t *out_prog);

/* The cause is prefix + argument[0..length] + suffix. The argument may contain NUL.
 * Use FEMU_RE2_DISPLAY_PREFIX before the cause for RegexError::fmt. */
#define FEMU_RE2_DISPLAY_PREFIX "invalid regular expression: "
typedef struct {
  const char *category;
  const char *prefix;
  const char *suffix;
  uint8_t argument[FEMU_RE2_MAX_PATTERN_BYTES];
  uint32_t length;
} femu_re2_diagnostic_t;

femu_re2_err_t femu_re2_compile_diagnostic(femu_slice_t pattern, bool allow_wtf8,
                                            femu_re2_prog_t *out_prog, femu_re2_diagnostic_t *detail);

/* Heap-backed compile / destroy */
femu_re2_err_t femu_re2_compile(femu_slice_t pattern, femu_re2_prog_t *out_prog);

/* Compile a Firestore pipeline pattern, whose syntax production reads differently from Security Rules: `(?i)` folds
 * ASCII letters only, `\s` holds VT, `(?u)`, `(?-u)` and `(?U)` have no effect, and `(?m)` and POSIX classes are syntax
 * errors. `*out_unobserved` says that the pattern holds a construct, or fails in a way, that no recorded production
 * answer covers. It is written on success and on failure. */
femu_re2_err_t femu_re2_compile_pipeline(femu_slice_t pattern, femu_re2_prog_t *out_prog, bool *out_unobserved);
void femu_re2_destroy(femu_re2_prog_t *prog);

/* Full-string anchored match (`string.matches(re)` semantics) in guaranteed O(|S| * |N|) time */
femu_re2_err_t femu_re2_is_full_match_with_scratch(const femu_re2_prog_t *prog,
                                                   femu_slice_t text,
                                                   femu_re2_scratch_t *scratch,
                                                   bool *out_matched);

femu_re2_err_t femu_re2_is_full_match(const femu_re2_prog_t *prog,
                                      femu_slice_t text,
                                      bool *out_matched);

/* The iterator borrows the program and text until destroy. Empty matches advance one scalar and are skipped when they start at the previous match endpoint. femu_re2_iter_next writes
 * prog->num_groups + 1 slices to groups (FEMU_RE2_MAX_GROUPS + 1 always suffices). */
typedef struct femu_re2_iter femu_re2_iter_t;
femu_re2_err_t femu_re2_iter_init(const femu_re2_prog_t *prog, femu_slice_t text,
                                  size_t start_byte, femu_re2_iter_t **out);
femu_re2_err_t femu_re2_iter_next(femu_re2_iter_t *it, femu_slice_t *groups, bool *found);
void femu_re2_iter_destroy(femu_re2_iter_t *it);

/* First match and captures borrow text. Supply a zero-initialized group array. */
bool femu_re2_find(const femu_re2_prog_t *prog, femu_slice_t text,
                   femu_slice_t groups[FEMU_RE2_MAX_GROUPS + 1U]);

/* First match at or after start_byte while keeping full-text anchor context. */
bool femu_re2_find_from(const femu_re2_prog_t *prog, femu_slice_t text, size_t start_byte,
                        femu_slice_t groups[FEMU_RE2_MAX_GROUPS + 1U]);

/* Replace all non-overlapping matches (`string.replace(re, sub)`), reading the replacement as RE2/J `replaceAll` does:
 * `$n` is a group, taking further digits only while they still name one; `${name}` is a named group; `\` makes the next
 * character literal; any other `$` is literal. A reference to a group the pattern lacks is FEMU_RE2_ERR_SYNTAX, raised
 * only when there is a match to replace. */
femu_re2_err_t femu_re2_replace_all(const femu_re2_prog_t *prog,
                                    femu_slice_t text,
                                    femu_slice_t replacement,
                                    femu_arena_t *arena,
                                    femu_slice_t *out_result);

/* Split `text` around matches, dropping trailing empty parts (`string.split(re)` / RE2J parity) */
femu_re2_err_t femu_re2_split(const femu_re2_prog_t *prog,
                              femu_slice_t text,
                              femu_arena_t *arena,
                              femu_slice_t **out_parts,
                              size_t *out_count);

/* WTF-8 variants for Security Rules strings that may hold lone UTF-16 surrogate units (`ED A0..BF 80..BF`).
 * A lone unit is modeled as a distinct element above U+10FFFF (matching `fireemu_core_rules::regex`). */
femu_re2_err_t femu_re2_compile_wtf8(femu_slice_t pattern, femu_re2_prog_t *out_prog);
femu_re2_err_t femu_re2_is_full_match_wtf8(const femu_re2_prog_t *prog,
                                           femu_slice_t text,
                                           bool *out_matched);
femu_re2_err_t femu_re2_replace_all_wtf8(const femu_re2_prog_t *prog,
                                         femu_slice_t text,
                                         femu_slice_t replacement,
                                         femu_arena_t *arena,
                                         femu_slice_t *out_result);
femu_re2_err_t femu_re2_split_wtf8(const femu_re2_prog_t *prog,
                                   femu_slice_t text,
                                   femu_arena_t *arena,
                                   femu_slice_t **out_parts,
                                   bool **out_part_cuts,
                                   size_t *out_count);

#endif
