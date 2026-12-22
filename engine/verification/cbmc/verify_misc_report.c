#include <assert.h>
#include "femu_rules_report.c"

uint32_t nondet_offset(void);
uint64_t nondet_order(void);

/* Source spans are sorted through a pointer array. The trace array holds its records by value and sorts newest first. */
void proof_misc_report_order(void) {
  femu_cel_position_t x = {.start = nondet_offset()}, y = {.start = nondet_offset()};
  const femu_cel_position_t *a = &x, *b = &y;
  assert(by_source(&a, &b) == ((x.start > y.start) - (x.start < y.start)));
  assert(by_source(&a, &a) == 0);
  femu_cel_trace_t left = {.order = nondet_order()}, right = {.order = nondet_order()};
  assert(newest(&left, &right) == ((left.order < right.order) - (left.order > right.order)));
  assert(newest(&right, &right) == 0);
}
