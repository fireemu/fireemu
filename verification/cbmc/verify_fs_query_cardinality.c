#include <assert.h>
#include "../../native/services/femu_fs_query_cardinality.h"

uint64_t nondet_count(void);
bool nondet_bool(void);

void proof_fs_query_cardinality(void) {
  uint64_t count = nondet_count();
  bool aggregation = nondet_bool();
  bool refused = femu_fs_query_cardinality_error(aggregation, count);
  if (count == 0U) assert(refused == aggregation);
  if (count == 1U) assert(!refused);
  if (count >= 2U) assert(refused != aggregation);
}
