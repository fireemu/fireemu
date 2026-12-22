#ifndef FEMU_IMPORT_LIMITS_H
#define FEMU_IMPORT_LIMITS_H
/* The bounds of one `--import`. The export measures itself against the same table, so it can say when the artifact it
 * wrote is one the import refuses. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* An index of the table below and of `femu_hub_omissions_t.measured`. */
enum {
  FEMU_IMPORT_DOCUMENTS,       /* documents in one Firestore output file */
  FEMU_IMPORT_FIRESTORE_BYTES, /* every file of the Firestore sections and the field configuration */
  FEMU_IMPORT_OBJECTS,         /* Storage objects */
  FEMU_IMPORT_STORAGE_BYTES,   /* Storage blobs and metadata */
  FEMU_IMPORT_DATABASE_BYTES,  /* Realtime Database namespaces */
  FEMU_IMPORT_ACCOUNT_BYTES,   /* accounts.json */
  FEMU_IMPORT_LIMIT_COUNT
};

#define FEMU_IMPORT_MAX_DOCUMENTS 1000000U
#define FEMU_IMPORT_MAX_OBJECTS 1000000U
#define FEMU_IMPORT_MAX_SECTION_BYTES 1073741824U
#define FEMU_IMPORT_MAX_ACCOUNT_BYTES 67108864U
#define FEMU_IMPORT_MAX_MANIFEST_BYTES 4194304U

static inline uint64_t femu_import_limit(uint32_t kind)
  _requires(kind < 6)
  _ensures(return == (kind == 0 || kind == 2 ? 1000000 : (kind == 5 ? 67108864 : 1073741824)))
{
  if (kind == 0U || kind == 2U) return 1000000U;
  return kind == 5U ? 67108864U : 1073741824U;
}

/* The first measure at or after `from` that is over its limit, or 6 when the rest fit. */
static inline uint32_t femu_import_exceeded(_array const uint64_t *measured, uint32_t from)
  _requires(measured._length == 6 && from <= 6)
  _ensures(return >= from && return <= 6)
  _ensures(return < 6 ==> measured[return] > (return == 0 || return == 2 ? 1000000 : (return == 5 ? 67108864 : 1073741824)))
  _ensures(_forall(uint32_t k, k >= from && k < return ==> measured[k] <= (k == 0 || k == 2 ? 1000000 : (k == 5 ? 67108864 : 1073741824))))
{
  uint32_t i = from;
  while (i < 6U)
    _invariant(measured._length == 6 && i >= from && i <= 6)
    _invariant(_forall(uint32_t k, k >= from && k < i ==> measured[k] <= (k == 0 || k == 2 ? 1000000 : (k == 5 ? 67108864 : 1073741824))))
    _decreases(6 - i)
  {
    if (measured[i] > femu_import_limit(i)) return i;
    i = i + 1U;
  }
  return 6U;
}

#endif
