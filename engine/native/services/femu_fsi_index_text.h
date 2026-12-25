#ifndef FEMU_FSI_INDEX_TEXT_H
#define FEMU_FSI_INDEX_TEXT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The reserved document-name component is the entire C string, including its terminator. */
static inline bool fsi_is_name_cstr(_array const uint8_t *p)
  _requires(_exists(size_t e, e < p._length && p[e] == 0))
  _ensures(return == (p._length > 8 && p[0] == 95 && p[1] == 95 && p[2] == 110 && p[3] == 97 && p[4] == 109 && p[5] == 101 && p[6] == 95 && p[7] == 95 && p[8] == 0))
{
  if (p[0] != 95U || p[1] != 95U || p[2] != 110U || p[3] != 97U) return false;
  if (p[4] != 109U || p[5] != 101U || p[6] != 95U || p[7] != 95U) return false;
  return p[8] == 0U;
}

/* The projects/ and /databases/ components take twenty bytes, followed by five variable strings and a NUL. */
static inline size_t femu_fsi_name_capacity(size_t project, size_t database, size_t tail, size_t group, size_t last, size_t precision, size_t limit)
  _ensures((return == 0) == (project > precision || database > precision || (_specint)project + database + tail + group + last + 21 > (_specint)limit))
  _ensures(return != 0 ==> (_specint)return == (_specint)project + database + tail + group + last + 21)
  _ensures(return <= limit)
{
  if (project > precision || database > precision || limit < 21U) return 0U;
  size_t n = 21U;
  if (project > limit - n) return 0U;
  n += project;
  if (database > limit - n) return 0U;
  n += database;
  if (tail > limit - n) return 0U;
  n += tail;
  if (group > limit - n) return 0U;
  n += group;
  if (last > limit - n) return 0U;
  return n + last;
}

/* The base64url scratch space holds 64 characters. All nonfinal chunks contain sixteen complete triples. */
static inline size_t femu_fsi_blob_next(size_t start, size_t length)
  _ensures((_specint)return == ((_specint)start + 48 < (_specint)length ? (_specint)start + 48 : (_specint)length))
  _ensures(start < length ==> start < return && (_specint)return - start <= 48)
{
  if (start >= length || length - start <= 48U) return length;
  return start + 48U;
}

#endif
