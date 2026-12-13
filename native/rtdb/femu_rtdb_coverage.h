#ifndef FEMU_RTDB_COVERAGE_H
#define FEMU_RTDB_COVERAGE_H

#include "femu_rtdb_json.h"
#include "femu_rtdb_rules.h"
#include "femu_slice.h"

bool femu_rtdb_coverage_report(const femu_rtdb_rules_t *rules, femu_slice_t source, bool require_observations,
                               size_t max_bytes, femu_rtdb_text_t *out, bool *out_too_large);

/* Only primitive JSON values survive an evaluation. String bytes follow the entry. */
typedef struct coverage_entry {
  struct coverage_entry *next;
  int64_t count;
  femu_rtdb_json_t value;
  uint8_t bytes[];
} coverage_entry_t;

typedef struct {
  coverage_entry_t *first;
  uint32_t count, bytes;
  int64_t omitted;
} histogram_t;

typedef struct femu_rtdb_observation {
  histogram_t result, name, prefix;
} observation_t;

#endif
