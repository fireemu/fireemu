#ifndef FEMU_FS_REST_TRANSACTION_H
#define FEMU_FS_REST_TRANSACTION_H

#include <stdbool.h>

#include "pal.h"

/* The three inputs represent non-null members of the REST consistency oneof. */
static inline bool femu_fs_rest_selectors_conflict(bool transaction, bool read_time, bool new_transaction)
  _ensures(return == ((transaction && read_time) || (transaction && new_transaction) ||
                      (read_time && new_transaction)))
{
  return (transaction && (read_time || new_transaction)) || (read_time && new_transaction);
}

#endif
