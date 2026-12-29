#ifndef FEMU_TRIAGE_RULES_H
#define FEMU_TRIAGE_RULES_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

enum {
  FEMU_TRIAGE_MISSING_INDEX,
  FEMU_TRIAGE_REQUEST_LIMIT,
  FEMU_TRIAGE_AUTH_IDP_ASSERTION,
  FEMU_TRIAGE_AUTH_EXPIRED_TOKEN,
  FEMU_TRIAGE_ASSERTION_READ_ONLY,
  FEMU_TRIAGE_COUNT
};

static inline uint64_t femu_triage_total(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e)
  _ensures(return == (b > 18446744073709551615 - a || c > 18446744073709551615 - a - b ||
                      d > 18446744073709551615 - a - b - c || e > 18446744073709551615 - a - b - c - d ? 18446744073709551615 : a + b + c + d + e))
{
  if (b > 18446744073709551615ULL - a) return 18446744073709551615ULL;
  a += b;
  if (c > 18446744073709551615ULL - a) return 18446744073709551615ULL;
  a += c;
  if (d > 18446744073709551615ULL - a) return 18446744073709551615ULL;
  a += d;
  if (e > 18446744073709551615ULL - a) return 18446744073709551615ULL;
  return a + e;
}

static inline bool femu_triage_should_emit_summary(bool is_exec_daemon, bool log_quiet, bool has_other_divergences,
                                                   bool has_missing_indexes, bool write_indexes, bool is_strict)
  _ensures(return == (is_strict && is_exec_daemon && !log_quiet && (has_other_divergences || (has_missing_indexes && !write_indexes))))
{
  return is_strict && is_exec_daemon && !log_quiet && (has_other_divergences || (has_missing_indexes && !write_indexes));
}

static inline bool femu_triage_category_active(uint64_t count)
  _ensures(return == (count > 0))
{
  return count != 0U;
}

static inline uint32_t femu_triage_classification_kind(uint32_t cat)
  _requires(cat < 5)
  _ensures(return == (cat == 4 ? 1 : 0))
{
  return cat == 4U ? 1U : 0U;
}
#endif
