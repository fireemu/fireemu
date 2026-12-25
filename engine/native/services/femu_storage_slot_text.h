#ifndef FEMU_STORAGE_SLOT_TEXT_H
#define FEMU_STORAGE_SLOT_TEXT_H
#include "femu_svc_text_out.h"

/* A failed slot assignment preserves both the recorded length and the entire previous string. */
static inline bool se_slot_set_text(_array uint8_t *dst, size_t cap, size_t *out_len, _array const uint8_t *src, size_t len)
  _requires(cap <= dst._length && len <= src._length)
  _ensures(return == (len < cap) && dst._length == _old(dst._length))
  _ensures(*out_len == (return ? len : _old(*out_len)))
  _ensures(return ==> (dst[len] == 0 && _forall(size_t j, j < len ==> dst[j] == src[j])))
  _ensures(_forall(size_t j, (j < dst._length && (!return || j > len)) ==> dst[j] == _old(dst[j])))
{
  if (!femu_svc_copy_text(dst, cap, src, len)) return false;
  *out_len = len;
  return true;
}

#endif
