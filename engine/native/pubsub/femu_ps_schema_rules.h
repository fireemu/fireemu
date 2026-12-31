#ifndef FEMU_PS_SCHEMA_RULES_H
#define FEMU_PS_SCHEMA_RULES_H
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "pal.h"

/* Padded Base64 occupies four bytes per group of up to three wire bytes. */
static inline bool femu_ps_schema_details_fit(size_t bytes)
  _ensures(return == (bytes <= 768))
{
  return bytes <= 1024U / 4U * 3U;
}

static inline bool femu_ps_schema_id_byte(uint8_t c, bool first)
  _ensures(return == ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) ||
                       (!first && ((c >= 48 && c <= 57) || c == 45 || c == 46 || c == 95 || c == 126 || c == 37 || c == 43))))
{
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122) ||
         (!first && ((c >= 48 && c <= 57) || c == 45 || c == 46 || c == 95 || c == 126 || c == 37 || c == 43));
}

static inline bool femu_ps_schema_id_size(uint64_t n, bool goog)
  _ensures(return == (n >= 3 && n <= 255 && !goog))
{
  return n >= 3 && n <= 255 && !goog;
}

static inline bool femu_ps_schema_wire(uint32_t expected, uint32_t actual, bool repeated)
  _ensures(return == (actual == expected || (repeated && actual == 2)))
{
  return actual == expected || (repeated && actual == 2);
}

static inline int64_t femu_ps_schema_zigzag(uint64_t n)
  _ensures(return == (n % 2 == 0 ? n / 2 : -1 - (_specint)(n / 2)))
{
  int64_t half = (int64_t)(n / 2U);
  return n % 2U == 0U ? half : -1 - half;
}

static inline bool femu_ps_schema_int(int64_t value, bool narrow, bool positive)
  _ensures(return == (positive ? (value >= 0 && (!narrow || value <= 4294967295)) :
                                  (!narrow || (value >= -2147483647 - 1 && value <= 2147483647))))
{
  if (positive) return value >= 0 && (!narrow || value <= 4294967295LL);
  return !narrow || (value >= -2147483647 - 1 && value <= 2147483647);
}

static inline bool femu_ps_schema_reserved(uint32_t tag, uint32_t first, uint32_t last)
  _ensures(return == (first <= tag && tag <= last))
{
  return tag >= first && tag <= last;
}

/* Return the start of the final component, including the unqualified case. */
static inline size_t femu_ps_schema_local(_array const uint8_t *text, size_t n)
  _requires(n <= text._length)
  _ensures(return <= n)
  _ensures(return > 0 ==> text[return - 1] == 46)
  _ensures(_forall(size_t j, (return <= j && j < n) ==> text[j] != 46))
{
  size_t i = n;
  while (i > 0)
    _invariant(i <= n && n <= text._length)
    _invariant(_forall(size_t j, (i <= j && j < n) ==> text[j] != 46))
    _decreases(i)
  {
    if (text[i - 1] == 46U) return i;
    i--;
  }
  return 0;
}
#endif
