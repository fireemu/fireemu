/* Check the production stop predicate within a bounded prefix of ascending-key admissions. */
#include <assert.h>
#include <stdint.h>

#include "../../native/rtdb/femu_rtdb_query.c"

bool nondet_bool(void);
uint8_t nondet_u8(void);

void proof_rtdb_query_key_prefix(void) {
  const bool eligible[4] = {nondet_bool(), nondet_bool(), nondet_bool(), nondet_bool()};
  const uint8_t limit = nondet_u8();
  __CPROVER_assume(limit >= 1U && limit <= 4U);
  const bool first_by_key = nondet_bool();
  size_t retained = 0U;
  uint8_t selected = 0U;
  size_t positions = 0U;
  for (; positions < 4U; positions++) {
    if (!eligible[positions] || retained == limit) continue;
    selected |= (uint8_t)(1U << positions);
    retained++;
    if (key_prefix_complete(first_by_key, retained, limit)) break;
  }

  /* Independently count earlier admitted keys. A child is in the full prefix iff its rank is below the limit. */
  for (size_t child = 0U; child < 4U; child++) {
    size_t earlier = 0U;
    for (size_t prev = 0U; prev < child; prev++) {
      if (eligible[prev]) earlier++;
    }
    assert(((selected >> child) & 1U) == (eligible[child] && earlier < limit));
  }
  if (positions < 4U) assert(first_by_key && retained == limit);
  else if (first_by_key) assert(retained < limit);
}
