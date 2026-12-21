#ifndef FEMU_FS_TEXT_SCAN_H
#define FEMU_FS_TEXT_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Byte-level checks of Firestore's managed export reader and admin gRPC routing. */

/* A path segment of an export's document key: nonempty, not `.` or `..`, no `/` (femu_fs_managed_export.c). */
static inline bool femu_fs_export_segment_ok(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len > 0 && !(len == 1 && s[0] == 46) && !(len == 2 && s[0] == 46 && s[1] == 46) &&
                      _forall(size_t k, k < len ==> s[k] != 47)))
{
  if (len == 0U) return false;
  if (len == 1U && s[0] == 46U) return false;
  if (len == 2U && s[0] == 46U && s[1] == 46U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t k, k < i ==> s[k] != 47))
    _decreases(len - i)
  {
    if (s[i] == 47U) return false;
    i++;
  }
  return true;
}

#define FEMU_FS_C1_AT(s, len, k) (s[k] == 194 && k + 1 < len && s[k + 1] >= 128 && s[k + 1] <= 159)

/* A routing identifier (femu_fs_admin_grpc.c): nonempty, without C0 controls, DEL or a C1 control (U+0080..U+009F,
 * UTF-8 C2 80..C2 9F). */
static inline bool femu_fs_admin_id_ok(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len > 0 && _forall(size_t k, k < len ==> (s[k] >= 32 && s[k] != 127 && !FEMU_FS_C1_AT(s, len, k)))))
{
  if (len == 0U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t k, k < i ==> (s[k] >= 32 && s[k] != 127 && !FEMU_FS_C1_AT(s, len, k))))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    uint8_t next = i + 1U < len ? s[i + 1U] : 0U;
    bool c1 = c == 194U && i + 1U < len && next >= 128U && next <= 159U;
    if (c < 32U || c == 127U || c1) return false;
    i++;
  }
  return true;
}

/* Whether `s` ends with the `slen` bytes of `suffix` and has more before them. */
static inline bool femu_fs_proper_suffix(_array const uint8_t *s, size_t len, _array const uint8_t *suffix, size_t slen)
  _requires(len <= s._length && slen <= suffix._length)
  _ensures(return == (slen < len && _forall(size_t k, k < slen ==> s[len - slen + k] == suffix[k])))
{
  if (slen >= len) return false;
  size_t i = 0U;
  while (i < slen)
    _invariant(i <= slen && slen < len && len <= s._length && slen <= suffix._length)
    _invariant(_forall(size_t k, k < i ==> s[len - slen + k] == suffix[k]))
    _decreases(slen - i)
  {
    if (s[len - slen + i] != suffix[i]) return false;
    i++;
  }
  return true;
}

#endif
