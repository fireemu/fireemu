#include <assert.h>
#include <stdbool.h>

#include "femu_fs_rest_transaction.h"

bool nondet_bool(void);
uint64_t nondet_id(void);

int proof_fs_rest_transaction(void) {
  bool transaction = nondet_bool();
  bool read_time = nondet_bool();
  bool new_transaction = nondet_bool();
  unsigned int supplied = (unsigned int)transaction + (unsigned int)read_time + (unsigned int)new_transaction;
  assert(femu_fs_rest_selectors_conflict(transaction, read_time, new_transaction) == (supplied >= 2U));
  uint64_t pending = nondet_id(), current = nondet_id();
  bool active = nondet_bool();
  assert(femu_fs_rest_cancel_owned(pending, current, active) == (active && current && current == pending));
  return 0;
}
