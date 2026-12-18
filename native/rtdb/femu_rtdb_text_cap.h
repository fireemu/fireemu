#ifndef FEMU_RTDB_TEXT_CAP_H
#define FEMU_RTDB_TEXT_CAP_H

/* C-with-PAL kernel: the capacity a growing text buffer (femu_rtdb_text_append) moves to. */

#include <stdint.h>

#include "pal.h"

/* No capacity at or past 2^62 bytes is doubled; a text that would need it fails as out of memory. */
#define FEMU_RTDB_TEXT_CAP_LIMIT 4611686018427387904U

/* The capacity for `add` more bytes after `used` of a buffer holding `cap`, which has no room for them: from `cap`
 * (at least 128), doubled until they fit. 0 when doubling would pass FEMU_RTDB_TEXT_CAP_LIMIT. */
static inline uint64_t femu_rtdb_text_grown_cap(uint64_t cap, uint64_t used, uint64_t add)
  _requires(used <= cap && cap - used < add)
  _ensures(return == 0 || (return >= 128 && return >= cap && return - used >= add))
  _ensures(return == 0 ==> (_specint)used + (_specint)add > 4611686018427387904)
  _ensures(return == 0 || return == 128 || return == cap || (_specint)return / 2 - (_specint)used < (_specint)add)
{
  uint64_t grown = cap < 128U ? 128U : cap;
  while (grown - used < add)
    _invariant(grown >= 128 && grown >= cap && grown >= used)
    _invariant(grown == 128 || grown == cap || (_specint)grown / 2 - (_specint)used < (_specint)add)
    _invariant((_specint)grown <= 9223372036854775807 || grown == cap)
    _decreases(18446744073709551615 - (_specint)grown)
  {
    if (grown >= FEMU_RTDB_TEXT_CAP_LIMIT) {
      return 0U;
    }
    grown = grown + grown;
  }
  return grown;
}

#endif
