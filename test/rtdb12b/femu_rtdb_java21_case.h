#ifndef FEMU_RTDB_JAVA21_CASE_H
#define FEMU_RTDB_JAVA21_CASE_H

/* Java 21's `Character.isAlphabetic`, `toLowerCase` and `toUpperCase` for the UTF-16 units U+0000..U+FFFF
 * (fireemu-core-database/src/rules/regex_admission/java21_case.rs). The official emulator builds the automaton of a
 * regular expression with the flag `i` from these, so the admission check (femu_rtdb_regex_admission.h) needs the
 * same facts. The tables are generated: scripts/gen-rtdb-java21-case.py (`--check` compares them with the
 * reference). */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* A range `first..=second` of alphabetic units, or a unit `first` and the unit `second` it maps to. */
typedef struct {
  uint16_t first;
  uint16_t second;
} femu_rtdb_java21_pair_t;

/* Sorted by `first`; the alphabetic ranges do not overlap. */
extern const femu_rtdb_java21_pair_t femu_rtdb_java21_alphabetic_ranges[];
extern const size_t femu_rtdb_java21_alphabetic_count;
extern const femu_rtdb_java21_pair_t femu_rtdb_java21_lower_pairs[];
extern const size_t femu_rtdb_java21_lower_count;
extern const femu_rtdb_java21_pair_t femu_rtdb_java21_upper_pairs[];
extern const size_t femu_rtdb_java21_upper_count;

/* Whether a sorted table of `count` ranges holds `unit`. */
bool femu_rtdb_java21_in_ranges(const femu_rtdb_java21_pair_t *ranges, size_t count, uint16_t unit);
/* What a sorted table of `count` pairs maps `unit` to; `unit` itself when the table does not name it. */
uint16_t femu_rtdb_java21_mapped(const femu_rtdb_java21_pair_t *pairs, size_t count, uint16_t unit);

bool femu_rtdb_java21_alphabetic(uint16_t unit);
uint16_t femu_rtdb_java21_lower(uint16_t unit);
uint16_t femu_rtdb_java21_upper(uint16_t unit);

#endif
