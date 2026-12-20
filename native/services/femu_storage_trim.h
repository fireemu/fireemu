#ifndef FEMU_STORAGE_TRIM_H
#define FEMU_STORAGE_TRIM_H
#include "femu_slice.h"
#include "femu_svc_ascii.h"

/* Strip spaces and horizontal tabs on both sides, preserving the first nonblank byte and the backing storage. */
static inline femu_slice_t trim_ascii_ws(_nullable _array const uint8_t *s, size_t len)
  _requires(s != NULL || len == 0)
  _requires(len <= s._length)
  _ensures(return.len <= len)
  _ensures(s == NULL ==> (return.ptr == NULL && return.len == 0))
  _ensures(_exists(size_t a, a <= len && return.len <= len - a && return.ptr == s + a &&
                  (a == len || !FEMU_SVC_BLANK(s[a])) &&
                  (return.len == 0 || !FEMU_SVC_BLANK(s[a + return.len - 1])) &&
                  _forall(size_t j, (j < a || (a + return.len <= j && j < len)) ==> FEMU_SVC_BLANK(s[j]))))
{
  if (s == NULL) return (femu_slice_t){NULL, 0U};
  size_t start = femu_svc_blank_end(s, 0U, len);
  size_t end = femu_svc_blank_start(s, start, len);
  return (femu_slice_t){s + start, end - start};
}

#endif
