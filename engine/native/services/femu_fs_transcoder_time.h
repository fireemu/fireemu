#ifndef FEMU_FS_TRANSCODER_TIME_H
#define FEMU_FS_TRANSCODER_TIME_H

#include "femu_fs_value_limits.h"

/* Report an absent offset before checking the year and fractional precision. */
static inline const char *fs_tc_timestamp_problem(_array const uint8_t *s, size_t n, _out size_t *dash, _out size_t *dot)
  _requires(n <= s._length)
  _ensures(*dash <= n && (*dash < n ==> s[*dash] == 45) && _forall(size_t j, j < *dash ==> s[j] != 45))
  _ensures(*dot <= n && (*dot < n ==> s[*dot] == 46) && _forall(size_t j, j < *dot ==> s[j] != 46))
  _ensures((return == NULL) == (FEMU_FS_TS_OFFSET(s, n) && *dash <= 4 && !FEMU_FS_TS_ZERO_YEAR(s, *dash) &&
                               !FEMU_FS_TS_LONG_FRACTION(s, n, *dot)))
{
  switch (femu_fs_timestamp_text_problem(s, n, dash, dot)) {
    case 1U: return "Illegal timestamp format; timestamps must end with 'Z' or have a valid timezone offset.";
    case 2U: return "Timestamp value exceeds limits";
    default: return NULL;
  }
}

#endif
