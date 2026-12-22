#ifndef FEMU_SVC_SPELLING_H
#define FEMU_SVC_SPELLING_H

#include "femu_fs_field_path.h"
#include "femu_svc_ascii.h"
#include "femu_svc_fields.h"
#include "femu_svc_property.h"

/* Keep the precise raw span and next cursor even when an escaped segment cannot fit in scratch. */
static inline uint32_t femu_svc_field_plan(_array const uint8_t *s, size_t n, size_t pos, bool scratch, size_t cap,
                                             _out size_t *lo, _out size_t *hi, _out size_t *next)
  _requires(pos < n && n <= s._length)
  _ensures(*lo <= *hi && *hi <= n && pos < *next && *next <= n)
  _ensures(*lo == (s[pos] == 96 ? pos + 1 : pos))
  _ensures((_specint)*hi == FEMU_FS_FPQ(seg_end, pos) && (_specint)*next == FEMU_FS_FPQ(next_at, pos))
  _ensures((return == 1) == (s[pos] != 96 || _forall(size_t i, (*lo <= i && i < *hi) ==> s[i] != 92)))
  _ensures(return != 1 ==> return == (scratch && *hi - *lo <= cap ? 2 : 0))
  _ensures(return == 2 ==> scratch && *hi - *lo <= cap)
{
  bool quoted = femu_fs_fp_segment(s, n, pos, lo, hi, next);
  bool escaped = quoted && *hi > *lo && femu_svc_find(s, *lo, *hi, 92U) < *hi;
  return femu_svc_segment_mode(quoted, *hi - *lo, escaped, scratch, cap);
}

/* Canonicalization consumes any escaped byte and an optional separator after a closing quote. */
static inline size_t femu_svc_canonical_step(_array const uint8_t *s, size_t len, size_t pos, _out size_t *lo, _out size_t *hi)
  _requires(pos < len && len <= s._length)
  _ensures(*lo <= *hi && *hi <= len && pos < return && return <= len)
  _ensures(*lo == (s[pos] == 96 ? pos + 1 : pos))
  _ensures(s[pos] == 96 ==> (_specint)*hi == FEMU_SVC_CANONICAL_STOP(*lo))
  _ensures(s[pos] == 96 ==> return == (*hi == len ? len : *hi + 1 < len && s[*hi + 1] == 46 ? *hi + 2 : *hi + 1))
  _ensures(s[pos] != 96 ==> ((*hi == len || s[*hi] == 46) && return == (*hi < len ? *hi + 1 : len)))
  _ensures(s[pos] != 96 ==> _forall(size_t j, (pos <= j && j < *hi) ==> s[j] != 46))
{
  if (s[pos] == 96U) {
    *lo = pos + 1U;
    *hi = femu_svc_quoted_end(s, *lo, len);
    if (*hi == len) return len;
    size_t after = *hi + 1U;
    return after < len && s[after] == 46U ? after + 1U : after;
  }
  *lo = pos;
  *hi = femu_svc_find(s, pos, len, 46U);
  return *hi < len ? *hi + 1U : len;
}

#endif
