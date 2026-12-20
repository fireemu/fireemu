#ifndef FEMU_STORAGE_CHECKPOINT_H
#define FEMU_STORAGE_CHECKPOINT_H
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Keep the four rolling words together when a final chunk may have to be undone. */
static inline void femu_storage_checkpoint_words(_array uint32_t *dst, _array const uint32_t *src)
  _requires(dst._length == 4 && src._length == 4)
  _ensures(dst._length == 4)
  _ensures(dst[0] == src[0] && dst[1] == src[1] && dst[2] == src[2] && dst[3] == src[3])
{
  dst[0] = src[0];
  dst[1] = src[1];
  dst[2] = src[2];
  dst[3] = src[3];
}

/* Copy a declared checksum or the partial block saved for quota rollback. */
static inline void femu_storage_checkpoint_bytes(_array uint8_t *dst, _array const uint8_t *src, size_t len)
  _requires(len <= dst._length && len <= src._length)
  _ensures(dst._length == _old(dst._length))
  _ensures(_forall(size_t j, j < len ==> dst[j] == src[j]))
  _ensures(_forall(size_t j, (len <= j && j < dst._length) ==> dst[j] == _old(dst[j])))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= dst._length && len <= src._length && dst._length == _old(dst._length))
    _invariant(_forall(size_t j, j < i ==> dst[j] == src[j]))
    _invariant(_forall(size_t j, (i <= j && j < dst._length) ==> dst[j] == _old(dst[j])))
    _decreases(len - i)
  {
    dst[i] = src[i];
    i++;
  }
}

#endif
