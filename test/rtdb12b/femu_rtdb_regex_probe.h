#ifndef FEMU_RTDB_REGEX_PROBE_H
#define FEMU_RTDB_REGEX_PROBE_H

/* The one place where the checks of unit 12b (the differential oracle's `R` lines in tools/femu_cli_rtdb.inc, the
 * tables of test/test_rtdb_12b.inc, the fuzz target rtdb_regex) ask the product whether a regular-expression
 * literal of rules is admitted: rt12b_admit. It calls femu_rtdb_rules_regex_admit (femu_rtdb_rules.h) and names the
 * answer. Not part of the product: nothing under native/ includes it. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "femu_rtdb_rules.h"

typedef enum {
  RT12B_OK = 0,     /* admitted */
  RT12B_RESOURCE,   /* "Illegal regular expression, could not determinize efficiently" */
  RT12B_CASE_RANGE, /* "... case-insensitive range ends at U+FFFF" */
  RT12B_GRAMMAR,    /* "... admission grammar disagrees with the literal parser" */
  RT12B_INVARIANT,  /* "... admission invariant failed" */
  RT12B_LIMIT,      /* a bound of the C implementation, not an answer of the reference */
  RT12B_ENCODING,   /* the probe's own: the pattern is not UTF-8 */
  RT12B_OOM,        /* memory ran out */
  RT12B_UNKNOWN     /* a text this probe does not know */
} rt12b_answer_t;

static inline const char *rt12b_name(rt12b_answer_t answer) {
  static const char *const names[] = {"ok",    "resource", "case-range", "grammar", "invariant",
                                      "limit", "encoding", "oom",        "unknown"};
  return names[answer];
}

/* The scalar values of well-formed UTF-8 (RFC 3629) in `out` (room for `len`), or false. */
static inline bool rt12b_scalars(const uint8_t *text, size_t len, uint32_t *out, size_t *out_count) {
  size_t n = 0U, i = 0U;
  while (i < len) {
    uint8_t lead = text[i];
    uint32_t code, least;
    size_t more;
    if (lead < 0x80U) {
      code = lead, more = 0U, least = 0U;
    } else if (lead >= 0xC2U && lead <= 0xDFU) {
      code = lead & 0x1FU, more = 1U, least = 0x80U;
    } else if (lead >= 0xE0U && lead <= 0xEFU) {
      code = lead & 0x0FU, more = 2U, least = 0x800U;
    } else if (lead >= 0xF0U && lead <= 0xF4U) {
      code = lead & 0x07U, more = 3U, least = 0x10000U;
    } else {
      return false;
    }
    if (len - i <= more) return false;
    for (size_t k = 1U; k <= more; k++) {
      if ((text[i + k] & 0xC0U) != 0x80U) return false;
      code = (code << 6) | (text[i + k] & 0x3FU);
    }
    if (code < least || code > 0x10FFFFU || (code >= 0xD800U && code <= 0xDFFFU)) return false;
    out[n++] = code;
    i += more + 1U;
  }
  *out_count = n;
  return true;
}

/* The product's answer for the literal `pattern` (UTF-8), read without regard to case when `ignore_case`, as the only
 * literal of a load (femu_rtdb_rules_regex_begin_load starts the shared count of steps afresh). */
static inline rt12b_answer_t rt12b_admit(const uint8_t *pattern, size_t len, bool ignore_case) {
  uint32_t *scalars = (uint32_t *)malloc((len + 1U) * sizeof(*scalars));
  if (scalars == NULL) return RT12B_OOM;
  size_t count = 0U;
  rt12b_answer_t answer = RT12B_ENCODING;
  if (rt12b_scalars(pattern, len, scalars, &count)) {
    bool oom = false;
    femu_rtdb_rules_regex_begin_load();
    const char *text = femu_rtdb_rules_regex_admit(scalars, count, ignore_case, &oom);
    if (oom) {
      answer = RT12B_OOM;
    } else if (text == NULL) {
      answer = RT12B_OK;
    } else if (strcmp(text, "Illegal regular expression, could not determinize efficiently") == 0) {
      answer = RT12B_RESOURCE;
    } else if (strcmp(text, "Could not check regular expression: case-insensitive range ends at U+FFFF") == 0) {
      answer = RT12B_CASE_RANGE;
    } else if (strcmp(text, "Could not check regular expression: admission grammar disagrees with the literal parser") == 0) {
      answer = RT12B_GRAMMAR;
    } else if (strcmp(text, "Could not check regular expression: admission invariant failed") == 0) {
      answer = RT12B_INVARIANT;
    } else if (strcmp(text, FEMU_RTDB_RULES_REGEX_UNDECIDED_TEXT) == 0) {
      answer = RT12B_LIMIT;
    } else {
      answer = RT12B_UNKNOWN;
    }
  }
  free(scalars);
  return answer;
}

#endif
