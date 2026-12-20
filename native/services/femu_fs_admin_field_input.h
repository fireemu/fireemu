#ifndef FEMU_FS_ADMIN_FIELD_INPUT_H
#define FEMU_FS_ADMIN_FIELD_INPUT_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_fs_admin_scalar.h"
#include "femu_svc_decimal.h"

/* PAL group: femu_fs_admin_offset */

#define FEMU_FS_OFFSET_START(s) (s[0] == 45 ? 1 : 0)
#define FEMU_FS_OFFSET_STOP(s, n, d) \
  (d >= FEMU_FS_OFFSET_START(s) && d < n && \
   _forall(size_t j, (FEMU_FS_OFFSET_START(s) <= j && j < d) ==> FEMU_SVC_DIGIT(s[j])) && \
   (d == n - 1 || !FEMU_SVC_DIGIT(s[d])))
#define FEMU_FS_OFFSET_FRACTION(s, n, d) \
  (d == n - 1 || (s[d] == 46 && (_specint)d + 2 < (_specint)n && (_specint)n <= (_specint)d + 11 && \
   _forall(size_t j, (d < j && j < n - 1) ==> FEMU_SVC_DIGIT(s[j]))))
#define FEMU_FS_OFFSET_SECONDS(s, d) \
  (s[0] == 45 ? FEMU_SVC_DECIMAL(s, 1, d) : FEMU_SVC_DECIMAL(s, 0, d))
#define FEMU_FS_OFFSET_SYNTAX(s, n, d) (d != FEMU_FS_OFFSET_START(s) && FEMU_FS_OFFSET_FRACTION(s, n, d))
#define FEMU_FS_OFFSET_EXACT(s, n, d) _forall(size_t j, (d < j && j < n - 1) ==> s[j] == 48)
#define FEMU_FS_OFFSET_RANGE(s, d) \
  (FEMU_FS_OFFSET_SECONDS(s, d) <= 2147483647 && (s[0] != 45 || FEMU_FS_OFFSET_SECONDS(s, d) == 0))

/* A malformed duration takes priority over subsecond precision, which takes priority over range. Negative zero is valid. */
static inline uint32_t femu_fs_admin_offset(_array const uint8_t *s, size_t n, _out uint64_t *seconds)
  _requires(n <= s._length)
  _ensures(return <= 3 && *seconds <= 2147483647 && (return != 0 ==> *seconds == 0))
  _ensures((n < 2 || s[n - 1] != 115) ==> return == 1)
  _ensures((n >= 2 && s[n - 1] == 115) ==> _exists(size_t k, FEMU_FS_OFFSET_STOP(s, n, k)))
  _ensures((n >= 2 && s[n - 1] == 115) ==> _forall(size_t k, FEMU_FS_OFFSET_STOP(s, n, k) ==>
           ((return == 1) == !FEMU_FS_OFFSET_SYNTAX(s, n, k))))
  _ensures((n >= 2 && s[n - 1] == 115 && return != 1) ==> _forall(size_t k, FEMU_FS_OFFSET_STOP(s, n, k) ==>
           ((return == 2) == !FEMU_FS_OFFSET_EXACT(s, n, k))))
  _ensures((return == 0 || return == 3) ==> (n >= 2 && _forall(size_t k, FEMU_FS_OFFSET_STOP(s, n, k) ==>
           ((return == 0) == FEMU_FS_OFFSET_RANGE(s, k)))))
  _ensures(return == 0 ==> (n >= 2 && _forall(size_t k, FEMU_FS_OFFSET_STOP(s, n, k) ==>
           (_specint)*seconds == FEMU_FS_OFFSET_SECONDS(s, k))))
{
  *seconds = 0U;
  if (n < 2U || s[n - 1U] != 115U) return 1U;
  size_t end = n - 1U;
  size_t start = s[0] == 45U ? 1U : 0U;
  size_t d = femu_fs_digits_end(s, start, end);
  _assert(_exists(size_t k = d, FEMU_FS_OFFSET_STOP(s, n, k)));
  _assert(_forall(size_t k, FEMU_FS_OFFSET_STOP(s, n, k) ==> k == d));
  if (d == start) return 1U;
  if (d < end) {
    if (s[d] != 46U || d + 1U == end || end - d > 10U) return 1U;
    size_t tail = femu_fs_digits_end(s, d + 1U, end);
    if (tail != end) {
      _assert(!FEMU_FS_OFFSET_FRACTION(s, n, d));
      return 1U;
    }
    if (!femu_fs_all_zeros(s, d + 1U, end)) return 2U;
  }
  uint64_t value = 0U;
  if (!femu_svc_decimal_bounded(s, start, d, 2147483647U, &value)) return 3U;
  if (start && value) return 3U;
  *seconds = value;
  return 0U;
}

/* PAL group: femu_fs_admin_inheritance */

/* A later match wins ties. A wildcard path never reports an inherited ancestor. */
static inline bool femu_fs_admin_mode_choice(_array const uint8_t *path, size_t len, _array const uint8_t *field, size_t n,
                                             size_t *best, bool *ancestor)
  _requires(len <= path._length && n <= field._length)
  _ensures(return == (n >= _old(*best) && (n == 0 || (n <= len && _forall(size_t j, j < n ==> path[j] == field[j]) &&
                                                      (n == len || path[n] == 46)))))
  _ensures(*best == (return ? n : _old(*best)))
  _ensures(*ancestor == (return ? (n != len && !(len == 1 && path[0] == 42)) : _old(*ancestor)))
{
  if (n < *best || !femu_fs_field_covers(path, len, field, n)) return false;
  *best = n;
  *ancestor = n != len && !(len == 1U && path[0] == 42U);
  return true;
}

/* PAL group: femu_fs_admin_shape */

/* Count array components and remember the first vector and any explicit document name. Both index validation and serialization use this summary. */
static inline void femu_fs_admin_index_field(size_t i, size_t count, uint32_t mode, bool named,
                                             size_t *arrays, size_t *first_vector, bool *has_name)
  _requires(i < count && *arrays <= i && (*first_vector == count || *first_vector < i))
  _ensures((_specint)*arrays == (_specint)_old(*arrays) + (mode == 3 ? 1 : 0) && *arrays <= i + 1)
  _ensures(*first_vector == (mode == 4 && _old(*first_vector) == count ? i : _old(*first_vector)))
  _ensures(*first_vector == count || *first_vector <= i)
  _ensures(*has_name == (_old(*has_name) || named))
{
  if (mode == 3U) *arrays = *arrays + 1U;
  if (mode == 4U && *first_vector == count) *first_vector = i;
  if (named) *has_name = true;
}

#endif
