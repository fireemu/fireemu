#ifndef FEMU_FS_RAW_ROW_H
#define FEMU_FS_RAW_ROW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A stored document and a returned one encode a field alike, except for the tag before it. Its bytes can be returned
 * as they are when decoding and encoding them again would change nothing. These functions recognise that form.
 * Whatever they do not recognise is decoded as before. */

/* The next one-based slot, or zero when the fixed buffer cannot accept a hit. */
static inline size_t femu_fs_raw_hit(size_t count, size_t wanted)
  _ensures(return == (count < wanted && wanted <= 8 ? count + 1 : 0))
  _ensures(return <= 8 && return <= wanted)
{
  if (wanted > 8U || count >= wanted) return 0U;
  return count + 1U;
}

/* The bytes of the length at `p`: one to four groups in the shortest form, or 0 for any other form. */
#define FEMU_FS_RAW_WIDTH(b, p, end) \
  ((_specint)p + 1 <= (_specint)end && b[p] < 128 ? 1 : \
   (_specint)p + 2 <= (_specint)end && b[p] >= 128 && b[p + 1] < 128 ? (b[p + 1] > 0 ? 2 : 0) : \
   (_specint)p + 3 <= (_specint)end && b[p] >= 128 && b[p + 1] >= 128 && b[p + 2] < 128 ? (b[p + 2] > 0 ? 3 : 0) : \
   (_specint)p + 4 <= (_specint)end && b[p] >= 128 && b[p + 1] >= 128 && b[p + 2] >= 128 && b[p + 3] < 128 ? \
     (b[p + 3] > 0 ? 4 : 0) : 0)

static inline size_t femu_fs_raw_width(_array const uint8_t *b, size_t p, size_t end)
  _requires(p <= end && end <= b._length)
  _ensures((_specint)return == FEMU_FS_RAW_WIDTH(b, p, end))
  _ensures(return <= 4 && return <= end - p)
{
  size_t room = end - p;
  if (room < 1U) return 0U;
  if (b[p] < 128U) return 1U;
  if (room < 2U) return 0U;
  uint8_t second = b[p + 1U];
  if (second < 128U) return second > 0U ? 2U : 0U;
  if (room < 3U) return 0U;
  uint8_t third = b[p + 2U];
  if (third < 128U) return third > 0U ? 3U : 0U;
  if (room < 4U) return 0U;
  uint8_t fourth = b[p + 3U];
  if (fourth < 128U) return fourth > 0U ? 4U : 0U;
  return 0U;
}

/* The number that `width` groups encode, seven bits each, the lowest first. */
#define FEMU_FS_RAW_NUMBER(b, p, width) \
  (width == 1 ? (_specint)b[p] : \
   width == 2 ? (_specint)b[p] - 128 + 128 * (_specint)b[p + 1] : \
   width == 3 ? (_specint)b[p] - 128 + 128 * ((_specint)b[p + 1] - 128) + 16384 * (_specint)b[p + 2] : \
                  (_specint)b[p] - 128 + 128 * ((_specint)b[p + 1] - 128) + 16384 * ((_specint)b[p + 2] - 128) + \
                    2097152 * (_specint)b[p + 3])

static inline size_t femu_fs_raw_number(_array const uint8_t *b, size_t p, size_t width)
  _requires(width >= 1 && width <= 4 && p <= b._length && width <= b._length - p)
  _requires(b[p + (width - 1)] < 128)
  _requires(width > 1 ==> b[p] >= 128)
  _requires(width > 2 ==> b[p + 1] >= 128)
  _requires(width > 3 ==> b[p + 2] >= 128)
  _ensures((_specint)return == FEMU_FS_RAW_NUMBER(b, p, width))
  _ensures(return < 268435456)
{
  size_t low = b[p];
  if (width == 1U) return low;
  size_t second = b[p + 1U];
  if (width == 2U) return low - 128U + 128U * second;
  size_t third = b[p + 2U];
  if (width == 3U) return low - 128U + 128U * (second - 128U) + 16384U * third;
  size_t fourth = b[p + 3U];
  return low - 128U + 128U * (second - 128U) + 16384U * (third - 128U) + 2097152U * fourth;
}

/* The end of the bytes whose length stands at `p`, with their start in `first`; 0 when the length is not in the
 * shortest form or runs past `end`. */
static inline size_t femu_fs_raw_span(_array const uint8_t *b, size_t p, size_t end, _out size_t *first)
  _requires(p <= end && end <= b._length)
  _ensures(*first == 0 || (p < *first && *first <= end))
  _ensures(return == 0 || (p < *first && *first <= return && return <= end))
  _ensures(*first == 0 ? FEMU_FS_RAW_WIDTH(b, p, end) == 0 : (_specint)*first == (_specint)p + FEMU_FS_RAW_WIDTH(b, p, end))
  _ensures(return != 0 ==> (*first > p &&
                            (_specint)return - (_specint)*first == FEMU_FS_RAW_NUMBER(b, p, (*first - p))))
  _ensures((return == 0 && *first > p) ==> (_specint)*first + FEMU_FS_RAW_NUMBER(b, p, (*first - p)) > (_specint)end)
{
  *first = 0U;
  size_t width = femu_fs_raw_width(b, p, end);
  if (width == 0U) return 0U;
  size_t size = femu_fs_raw_number(b, p, width);
  size_t start = p + width;
  *first = start;
  if (size > end - start) return 0U;
  return start + size;
}

/* The end of the map entry at `at`: a tag, a length, one key and one value, and nothing else. The key is
 * [*key, *key_end) and the value starts at `value`. 0 for any other layout. */
static inline size_t femu_fs_raw_entry(_array const uint8_t *b, size_t at, size_t end,
                                       _out size_t *key, _out size_t *key_end, _out size_t *value)
  _requires(at < end && end <= b._length)
  _ensures(return == 0 || (at < *key && *key <= *key_end && *key_end < *value && *value <= return && return <= end))
  _ensures(return != 0 ==> (b[at] == 10 && b[*key_end] == 18))
{
  *key = 0U;
  *key_end = 0U;
  *value = 0U;
  if (b[at] != 10U) return 0U;
  size_t body;
  size_t last = femu_fs_raw_span(b, at + 1U, end, &body);
  if (last == 0U || body >= last || b[body] != 10U) return 0U;
  size_t name;
  size_t name_end = femu_fs_raw_span(b, body + 1U, last, &name);
  if (name_end == 0U || name_end >= last || b[name_end] != 18U) return 0U;
  size_t item;
  size_t item_end = femu_fs_raw_span(b, name_end + 1U, last, &item);
  if (item_end != last) return 0U;
  *key = name;
  *key_end = name_end;
  *value = item;
  return last;
}

#endif
