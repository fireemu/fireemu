#include <assert.h>
#include "femu_storage_marker_pal.h"

size_t nondet_size(void);
bool nondet_bool(void);

void proof_storage_marker(void) {
  const size_t a = nondet_size(), b = nondet_size(), p = nondet_size();
  const size_t n = femu_storage_marker_span(a, b, p);
  assert((n != 0U) == (a == b && b > p));
  if (n != 0U) {
    assert(p < a && p < b);
    assert(p + n == a && p + n == b);
  }

  const bool folded = nondet_bool(), trailing = nondet_bool(), exact = nondet_bool(), seen = nondet_bool();
  bool prefix, marker;
  const bool keep = femu_storage_marker_slot(folded, trailing, exact, seen, &prefix, &marker);
  if (!folded) assert(keep && !prefix && !marker);
  else if (exact && trailing) assert(keep && marker && prefix != seen);
  else assert(!marker && keep == !seen && prefix == keep);
}
