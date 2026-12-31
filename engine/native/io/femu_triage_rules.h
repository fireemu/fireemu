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

static inline uint64_t femu_triage_record(uint64_t count)
  _ensures(return == (count == 18446744073709551615 ? count : count + 1))
{
  return count == 18446744073709551615ULL ? count : count + 1U;
}

#ifndef C2PULSE
#include <stdio.h>
#include <stdatomic.h>
typedef _Atomic uint64_t femu_triage_counter_t;
typedef _Atomic unsigned femu_triage_flags_t;
#else
/* PAL only verifies the pure kernels. Keep the counter layout visible to other translation units. */
typedef uint64_t femu_triage_counter_t;
typedef unsigned femu_triage_flags_t;
#endif

typedef struct femu_strict_divergences {
  struct femu_strict_divergences *daemon; /* Only children have a separate rollup. */
  femu_triage_counter_t request_limits;
  femu_triage_counter_t pubsub_owner_401;
  femu_triage_counter_t auth_unsigned_custom_token;
  femu_triage_counter_t auth_idp_assertion;
  femu_triage_counter_t auth_sms_region;
  femu_triage_counter_t storage_rules_missing;
  femu_triage_counter_t storage_undeclared_bucket;
  femu_triage_counter_t storage_soft_delete;
  femu_triage_counter_t rtdb_patch_etag;
  femu_triage_counter_t auth_expired_token;
  femu_triage_counter_t assertion_port_write;
  femu_triage_counter_t world_missing_indexes;
  femu_triage_flags_t noted;
  bool quiet;
} femu_strict_divergences_t;

enum {
  FEMU_NOTE_IDP = 1U, FEMU_NOTE_CUSTOM = 2U, FEMU_NOTE_SMS = 4U, FEMU_NOTE_BUCKET = 8U,
  FEMU_NOTE_RULES = 16U, FEMU_NOTE_DELETE = 32U, FEMU_NOTE_OWNER = 64U, FEMU_NOTE_ETAG = 128U,
  FEMU_NOTE_INDEX = 256U, FEMU_NOTE_RAW = 512U
};

#ifdef C2PULSE
void femu_triage_note(bool refused, femu_strict_divergences_t *d, femu_triage_counter_t *count, unsigned bit, const char *line);
#else
static inline void femu_triage_note(bool refused, femu_strict_divergences_t *d, femu_triage_counter_t *count,
                                    unsigned bit, const char *line) {
  if (!refused || !d) return;
  uint64_t old = atomic_load(count);
  while (!atomic_compare_exchange_weak(count, &old, femu_triage_record(old))) {}
  if (!d->quiet && bit && !(atomic_fetch_or(&d->noted, bit) & bit)) fputs(line, stderr);
}
#endif

/* Record locally first. Only the daemon owns the shared once-per-category note. */
#define FEMU_TRIAGE_NOTE(refused, local, field, bit, line) do { \
  femu_strict_divergences_t *local_counts = (local); \
  if ((refused) && local_counts) { \
    femu_strict_divergences_t *rollup = local_counts->daemon; \
    if (rollup) femu_triage_note(true, local_counts, &local_counts->field, 0U, NULL); \
    else rollup = local_counts; \
    femu_triage_note(true, rollup, &rollup->field, bit, line); \
  } \
} while (0)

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
