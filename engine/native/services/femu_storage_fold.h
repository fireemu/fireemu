#ifndef FEMU_STORAGE_FOLD_H
#define FEMU_STORAGE_FOLD_H
#include "femu_slice.h"
#include "femu_storage_form_scan.h"
#include "femu_storage_list_plan.h"

/* A prefix entry ends at the first full delimiter after the requested prefix. Empty delimiters leave all entries as objects. */
static inline femu_slice_t se_fold(_nullable _array const uint8_t *name, size_t len, size_t prefix,
                                   _nullable _array const uint8_t *delim, size_t n)
  _requires((name != NULL || len == 0) && (delim != NULL || n == 0))
  _requires(len <= name._length)
  _requires(n <= delim._length)
  _ensures((return.len == 0) == (return.ptr == NULL))
  _ensures(return.len > 0 ==> (return.ptr == name && n > 0 && (_specint)prefix + n <= return.len && return.len <= len))
  _ensures(return.len > 0 ==> _forall(size_t j, j < n ==> name[return.len - n + j] == delim[j]))
  _ensures(_forall(size_t k, (prefix <= k && k < len && n > 0 && n <= len - k &&
                               (return.len == 0 || (_specint)k + n < return.len)) ==>
                              !_forall(size_t j, j < n ==> name[k + j] == delim[j])))
{
  if (name == NULL) return (femu_slice_t){NULL, 0U};
  if (delim == NULL) return (femu_slice_t){NULL, 0U};
  size_t rest = femu_storage_fold_span(len, prefix, n);
  if (rest == 0U) return (femu_slice_t){NULL, 0U};
  size_t at = femu_storage_form_find(name + prefix, rest, delim, n);
  if (at < rest) return (femu_slice_t){name, prefix + at + n};
  return (femu_slice_t){NULL, 0U};
}

#endif
