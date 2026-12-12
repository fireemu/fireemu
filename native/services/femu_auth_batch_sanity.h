#ifndef FEMU_AUTH_BATCH_SANITY_H
#define FEMU_AUTH_BATCH_SANITY_H

#include "femu_slice.h"

#define FEMU_BATCH_EMAIL 0U
#define FEMU_BATCH_PROVIDER 1U
#define FEMU_BATCH_UID 2U

/* Request-wide checks run in this order, before the row decoder examines any timestamps. */
static inline bool femu_auth_batch_check_key(uint32_t kind, bool strict, bool sanity, bool duplicates, bool overwrite)
  _requires(kind <= 2)
  _ensures(kind == 0 ==> return == (sanity && (strict || !duplicates)))
  _ensures(kind == 1 ==> return == (sanity && !strict))
  _ensures(kind == 2 ==> return == (!overwrite && !strict))
{
  if (kind == FEMU_BATCH_EMAIL) return sanity && (strict || !duplicates);
  if (kind == FEMU_BATCH_PROVIDER) return sanity && !strict;
  return !overwrite && !strict;
}

/* Sorting by key and then position groups matching entries. Select the earliest repeat in input order. */
static inline bool femu_auth_batch_earlier_repeat(bool equal, size_t position, size_t earliest)
  _ensures(return == (equal && position < earliest))
{
  return equal && position < earliest;
}

/* Reserve one byte between the provider and raw ID. */
static inline bool femu_auth_batch_provider_fits(size_t provider, size_t raw, size_t limit)
  _ensures(return == (raw < limit && provider < limit - raw))
{
  return provider < limit && raw <= limit - provider - 1U;
}

#endif
