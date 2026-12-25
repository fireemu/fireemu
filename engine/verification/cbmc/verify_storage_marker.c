#include <assert.h>
#include "femu_storage_marker_pal.h"
#include "femu_slice.h"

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
  const bool prefix_cursor = nondet_bool();
  const bool resume = femu_storage_marker_resume(trailing, prefix_cursor, a, p);
  assert(resume == (trailing && !prefix_cursor && p < a));
  if (resume && a <= 4U) {
    const uint8_t name[4] = {nondet_size(), nondet_size(), nondet_size(), nondet_size()};
    const size_t width = femu_utf8_step(name, a, p);
    assert(width <= a - p);
    if (name[p] >= 128U && name[p] < 192U) assert(width == 0U);
  }

  bool prefix, marker;
  const bool keep = femu_storage_marker_slot(folded, trailing, exact, seen, &prefix, &marker);
  if (!folded) assert(keep && !prefix && !marker);
  else if (exact && trailing) assert(keep && marker && prefix != seen);
  else assert(!marker && keep == !seen && prefix == keep);
}
