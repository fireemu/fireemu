#ifndef FEMU_FS_ADMIN_SNAPSHOT_H
#define FEMU_FS_ADMIN_SNAPSHOT_H
/* Room a named-session restore needs in one row array of the Firestore Admin catalog. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The rows an array holds once `own` of its `live` rows are replaced with `saved` ones; `*rows` says how many. False,
 * and 0 rows, when that is over `most`. */
static inline bool femu_fs_admin_restored_rows(size_t live, size_t own, size_t saved, size_t most, _out size_t *rows)
  _requires(own <= live)
  _ensures(return == ((_specint)live - (_specint)own + (_specint)saved <= (_specint)most))
  _ensures((_specint)*rows == (return ? (_specint)live - (_specint)own + (_specint)saved : 0))
{
  size_t others = live - own;
  if (others > most || saved > most - others) {
    *rows = 0U;
    return false;
  }
  *rows = others + saved;
  return true;
}

#endif
