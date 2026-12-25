#ifndef FEMU_FN_STARTUP_TEXT_H
#define FEMU_FN_STARTUP_TEXT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* `Cannot find `, then `module '` without a path or `package '`: how Node names a module it did not find. */
#define FEMU_FN_CANNOT(s, a) \
  ((s)[(a)] == 67 && (s)[(a) + 1] == 97 && (s)[(a) + 2] == 110 && (s)[(a) + 3] == 110 && (s)[(a) + 4] == 111 && (s)[(a) + 5] == 116)
#define FEMU_FN_FIND(s, a) \
  ((s)[(a) + 6] == 32 && (s)[(a) + 7] == 102 && (s)[(a) + 8] == 105 && (s)[(a) + 9] == 110 && (s)[(a) + 10] == 100 && (s)[(a) + 11] == 32)
#define FEMU_FN_MODULE(s, a) \
  ((s)[(a) + 12] == 109 && (s)[(a) + 13] == 111 && (s)[(a) + 14] == 100 && (s)[(a) + 15] == 117 && (s)[(a) + 16] == 108 && (s)[(a) + 17] == 101 && \
   (s)[(a) + 18] == 32 && (s)[(a) + 19] == 39)
#define FEMU_FN_PACKAGE(s, a) \
  ((s)[(a) + 12] == 112 && (s)[(a) + 13] == 97 && (s)[(a) + 14] == 99 && (s)[(a) + 15] == 107 && (s)[(a) + 16] == 97 && (s)[(a) + 17] == 103 && \
   (s)[(a) + 18] == 101 && (s)[(a) + 19] == 32 && (s)[(a) + 20] == 39)
#define FEMU_FN_PATH(s, a) ((s)[(a) + 20] == 46 || (s)[(a) + 20] == 47)
#define FEMU_FN_UNINSTALLED_AT(s, a) \
  (FEMU_FN_CANNOT(s, a) && FEMU_FN_FIND(s, a) && ((FEMU_FN_MODULE(s, a) && !FEMU_FN_PATH(s, a)) || FEMU_FN_PACKAGE(s, a)))

static inline bool femu_fn_text_cannot(_array const uint8_t *s, size_t a)
  _requires(a <= s._length && 21 <= s._length - a)
  _ensures(return == FEMU_FN_CANNOT(s, a))
{
  return FEMU_FN_CANNOT(s, a);
}

static inline bool femu_fn_text_find(_array const uint8_t *s, size_t a)
  _requires(a <= s._length && 21 <= s._length - a)
  _ensures(return == FEMU_FN_FIND(s, a))
{
  return FEMU_FN_FIND(s, a);
}

static inline bool femu_fn_text_module(_array const uint8_t *s, size_t a)
  _requires(a <= s._length && 21 <= s._length - a)
  _ensures(return == FEMU_FN_MODULE(s, a))
{
  return FEMU_FN_MODULE(s, a);
}

static inline bool femu_fn_text_package(_array const uint8_t *s, size_t a)
  _requires(a <= s._length && 21 <= s._length - a)
  _ensures(return == FEMU_FN_PACKAGE(s, a))
{
  return FEMU_FN_PACKAGE(s, a);
}

static inline bool femu_fn_text_path(_array const uint8_t *s, size_t a)
  _requires(a <= s._length && 21 <= s._length - a)
  _ensures(return == FEMU_FN_PATH(s, a))
{
  return FEMU_FN_PATH(s, a);
}

static inline bool femu_fn_uninstalled_at(_array const uint8_t *s, size_t a)
  _requires(a <= s._length && 21 <= s._length - a)
  _ensures(return == FEMU_FN_UNINSTALLED_AT(s, a))
{
  if (!femu_fn_text_cannot(s, a)) return false;
  if (!femu_fn_text_find(s, a)) return false;
  if (femu_fn_text_package(s, a)) return true;
  if (!femu_fn_text_module(s, a)) return false;
  return !femu_fn_text_path(s, a);
}

/* Whether a worker's error text `s[0..len)` names a package that is not installed. A relative or absolute path is a file
 * of the codebase itself, which no installation brings back. */
static inline bool femu_fn_uninstalled_package(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == _exists(size_t j, j < len && len - j >= 21 && FEMU_FN_UNINSTALLED_AT(s, j)))
{
  size_t i = 0U;
  while (len - i >= 21U)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> !FEMU_FN_UNINSTALLED_AT(s, j)))
    _decreases(len - i)
  {
    if (femu_fn_uninstalled_at(s, i)) return true;
    i++;
  }
  return false;
}

#endif
