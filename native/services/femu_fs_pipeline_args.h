#ifndef FEMU_FS_PIPELINE_ARGS_H
#define FEMU_FS_PIPELINE_ARGS_H
/* Checks of pipeline function arguments that decide over plain numbers and bytes. Proved. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* What is wrong with the count of a function's arguments, in the order the checks run: 0 nothing, 1 `array_reverse`
 * with none, 2 outside `low..=high`, 3 `map` with an odd count, 4 `map_set` with an even count. */
static inline uint32_t femu_fs_arity_problem(size_t argc, size_t low, size_t high, bool reverse, bool map, bool map_set)
  _ensures(return <= 4)
  _ensures((return == 1) == (argc == 0 && reverse))
  _ensures((return == 2) == (!(argc == 0 && reverse) && (argc < low || argc > high)))
  _ensures((return == 3) == (!(argc == 0 && reverse) && argc >= low && argc <= high && map && argc % 2 == 1))
  _ensures((return == 4) == (!(argc == 0 && reverse) && argc >= low && argc <= high && !(map && argc % 2 == 1) && map_set && argc % 2 == 0))
{
  if (argc == 0U && reverse) return 1U;
  if (argc < low || argc > high) return 2U;
  if (map && argc % 2U == 1U) return 3U;
  if (map_set && argc % 2U == 0U) return 4U;
  return 0U;
}

#define FEMU_FS_DIGIT_AT(s, i) ((s)[i] >= 48 && (s)[i] <= 57)
#define FEMU_FS_TWO_DIGITS(s, i, max) \
  (FEMU_FS_DIGIT_AT(s, i) && FEMU_FS_DIGIT_AT(s, i + 1) && ((s)[i] - 48) * 10 + ((s)[i + 1] - 48) <= max)

/* Two decimal digits at `i` that make at most `max`. */
static inline bool femu_fs_two_digits(_array const uint8_t *s, size_t i, uint32_t max)
  _requires(i + 2 <= s._length)
  _ensures(return == FEMU_FS_TWO_DIGITS(s, i, max))
{
  uint8_t tens = s[i];
  uint8_t ones = s[i + 1U];
  if (tens < 48U || tens > 57U || ones < 48U || ones > 57U) return false;
  return (uint32_t)(tens - 48U) * 10U + (uint32_t)(ones - 48U) <= max;
}

/* A custom time zone `GMT+hh`, `GMT+hh:mm` or `GMT+hh:mm:ss` (or with `-`): hours to 23, minutes and seconds to 59. */
static inline bool femu_fs_gmt_offset(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == ((n == 6 || n == 9 || n == 12) && s[0] == 71 && s[1] == 77 && s[2] == 84 &&
                      (s[3] == 43 || s[3] == 45) && FEMU_FS_TWO_DIGITS(s, 4, 23) &&
                      (n >= 9 ==> (s[6] == 58 && FEMU_FS_TWO_DIGITS(s, 7, 59))) &&
                      (n == 12 ==> (s[9] == 58 && FEMU_FS_TWO_DIGITS(s, 10, 59)))))
{
  if (n != 6U && n != 9U && n != 12U) return false;
  if (s[0] != 71U || s[1] != 77U || s[2] != 84U || (s[3] != 43U && s[3] != 45U)) return false;
  if (!femu_fs_two_digits(s, 4U, 23U)) return false;
  if (n == 6U) return true;
  if (s[6] != 58U || !femu_fs_two_digits(s, 7U, 59U)) return false;
  if (n == 9U) return true;
  return s[9] == 58U && femu_fs_two_digits(s, 10U, 59U);
}

#endif
