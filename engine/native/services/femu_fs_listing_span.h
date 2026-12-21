#ifndef FEMU_FS_LISTING_SPAN_H
#define FEMU_FS_LISTING_SPAN_H

#include "femu_fs_value_limits.h"

/* A run of Unicode white space contains full encodings. For each skipped byte, identify a space starting at that byte or one of the two preceding bytes. */
#define FEMU_FS_LIST_TWO(a, b) ((a) == 194 && ((b) == 133 || (b) == 160))
#define FEMU_FS_LIST_THREE(a, b, c) \
  (((a) == 225 && (b) == 154 && (c) == 128) || \
   ((a) == 226 && (b) == 128 && (((c) >= 128 && (c) <= 138) || (c) == 168 || (c) == 169 || (c) == 175)) || \
   ((a) == 226 && (b) == 129 && (c) == 159) || ((a) == 227 && (b) == 128 && (c) == 128))
#define FEMU_FS_LIST_START(s, i, n) \
  (FEMU_FS_SPACE1(s[i]) || (n - i >= 2 && FEMU_FS_LIST_TWO(s[i], s[i + 1])) || \
   (n - i >= 3 && FEMU_FS_LIST_THREE(s[i], s[i + 1], s[i + 2])))
#define FEMU_FS_LIST_SPACE_BYTE(s, i, lo, hi) \
  (FEMU_FS_LIST_START(s, i, hi) || (i > lo && FEMU_FS_LIST_TWO(s[i - 1], s[i])) || \
   (i > lo && hi - i >= 2 && FEMU_FS_LIST_THREE(s[i - 1], s[i], s[i + 1])) || \
   (i - lo >= 2 && FEMU_FS_LIST_THREE(s[i - 2], s[i - 1], s[i])))

static inline size_t femu_fs_listing_span(_array const uint8_t *s, size_t n, size_t start, bool spaces)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(return < n ==> spaces != FEMU_FS_LIST_START(s, return, n))
  _ensures(_forall(size_t j, (start <= j && j < return) ==>
           (spaces ? FEMU_FS_LIST_SPACE_BYTE(s, j, start, return) : !FEMU_FS_LIST_START(s, j, n))))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==>
               (spaces ? FEMU_FS_LIST_SPACE_BYTE(s, j, start, i) : !FEMU_FS_LIST_START(s, j, n))))
    _decreases(n - i)
  {
    size_t width = femu_fs_space_width(s + i, n - i);
    if (spaces != (width != 0U)) return i;
    i += spaces ? width : 1U;
  }
  return n;
}

#undef FEMU_FS_LIST_TWO
#undef FEMU_FS_LIST_THREE
#undef FEMU_FS_LIST_START
#undef FEMU_FS_LIST_SPACE_BYTE
#endif
