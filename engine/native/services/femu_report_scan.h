#ifndef FEMU_REPORT_SCAN_H
#define FEMU_REPORT_SCAN_H

#include "femu_fs_collection_scan.h"

/* An odd segment count means the caller has to strip a database or project prefix before replaying the document read. */
static inline bool femu_report_needs_prefix(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (FEMU_FS_PATH_EVEN(s, len) == 1))
{
  bool even = true;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(FEMU_FS_PATH_EVEN(s, i) == (even ? 1 : 0))
    _decreases(len - i)
  {
    _ghost_stmt(FemuFsCollectionScan.step (reveal val_s) (SizeT.v $(i)));
    uint8_t c = s[i];
    even = c == 47U ? !even : even;
    i++;
  }
  return even;
}

/* A replay cannot consist of just the prefix. The caller compares the literal bytes only on success. */
static inline bool femu_report_prefix_span(size_t len, size_t name, size_t database, bool full, _out size_t *start, _out size_t *prefix)
  _ensures(*start == (full ? 0 : database))
  _ensures(return == (*start <= name && len > name - *start))
  _ensures(*prefix == (return ? name - *start : 0))
  _ensures(return ==> (*start + *prefix == name && *prefix < len))
{
  size_t at = full ? 0U : database;
  *start = at;
  *prefix = 0U;
  if (at > name || len <= name - at) return false;
  *prefix = name - at;
  return true;
}

#endif
