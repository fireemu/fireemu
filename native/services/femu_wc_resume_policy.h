#ifndef FEMU_WC_RESUME_POLICY_H
#define FEMU_WC_RESUME_POLICY_H

#include <stddef.h>

#include "pal.h"

/* The next slot in a nonempty round-robin scan. */
static inline size_t femu_wc_resume_next_slot(size_t slot, size_t total)
  _requires(slot < total)
  _ensures(return < total)
  _ensures(slot + 1 == total ==> return == 0)
  _ensures(slot + 1 < total ==> return == slot + 1)
{
  size_t next = slot + 1U;
  return next == total ? 0U : next;
}

#endif
