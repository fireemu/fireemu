#ifndef FEMU_PS_LABEL_H
#define FEMU_PS_LABEL_H

/* Unicode general-category classification of label keys and values (`fireemu_core_pubsub::label_value`) and the
 * strict label check (`configuration::validate_labels`, configuration.rs:80-120).
 *
 * The range tables live in generated/femu_ps_label_table.c (copied from the reference by scripts/gen-ps-tables.py)
 * and are searched by bisection. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_ps_error.h"
#include "femu_ps_options.h"
#include "pal.h"

/* Maximum label key and value length, in Unicode scalars. */
#define FEMU_PS_LABEL_MAX_CHARS 63U

extern const uint32_t femu_ps_letter_first[];
extern const uint32_t femu_ps_letter_last[];
extern const uint32_t femu_ps_letter_count;
extern const uint32_t femu_ps_letter_or_number_first[];
extern const uint32_t femu_ps_letter_or_number_last[];
extern const uint32_t femu_ps_letter_or_number_count;
extern const uint32_t femu_ps_debug_escape_first[];
extern const uint32_t femu_ps_debug_escape_last[];
extern const uint32_t femu_ps_debug_escape_count;

/* Whether `scalar` lies in one of the `n` sorted, disjoint inclusive ranges `[first[i], last[i]]`. */
#define FEMU_PS_ORDERED_RANGES(a, b, n) (_forall(uint32_t j, j < n ==> a[j] <= b[j] && _forall(uint32_t k, j < k && k < n ==> b[j] < a[k])))
#define FEMU_PS_IN_RANGES(a, b, n, x) (_exists(uint32_t j, j < n && a[j] <= x && x <= b[j]))
bool femu_ps_ranges_contain(_array const uint32_t *first, _array const uint32_t *last, uint32_t n, uint32_t scalar)
  _requires(n <= first._length && n <= last._length)
  _ensures(return ==> FEMU_PS_IN_RANGES(first, last, n, scalar))
  _ensures(FEMU_PS_ORDERED_RANGES(first, last, n) ==> return == FEMU_PS_IN_RANGES(first, last, n, scalar));

/* `\p{Ll}` or `\p{Lo}` (`is_lowercase_or_other_letter`). */
bool femu_ps_is_lowercase_or_other_letter(uint32_t scalar);
/* `\p{Ll}`, `\p{Lo}` or `\p{N}` (`is_lowercase_other_letter_or_number`). */
bool femu_ps_is_lowercase_other_letter_or_number(uint32_t scalar);
/* A label value character: `\p{Ll}`, `\p{Lo}`, `\p{N}`, `_` or `-` (`is_label_value_char`). */
bool femu_ps_is_label_value_char(uint32_t scalar);

/* Validates one label pair exactly as `validate_labels` does for it, with the reference's diagnostics. A map is
 * checked pair by pair in key byte order (the reference iterates a `BTreeMap`). Bytes that are not UTF-8 (a proto
 * string never carries them) are refused with a local diagnostic. */
bool femu_ps_label_validate(femu_slice_t key, femu_slice_t value, femu_ps_error_t *err);

/* The profile gate: strict validates (`femu_ps_label_validate`), the emulator admits any pair. */
bool femu_ps_label_admit(const femu_ps_options_t *opts, femu_slice_t key, femu_slice_t value, femu_ps_error_t *err);

#endif
