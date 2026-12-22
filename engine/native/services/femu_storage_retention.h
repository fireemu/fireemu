#ifndef FEMU_STORAGE_RETENTION_H
#define FEMU_STORAGE_RETENTION_H
/* How long a resumable upload lives, and which storage class text an import keeps. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Cloud Storage's lifetime of a session URI: seven days, here of virtual time. */
#define FEMU_STORAGE_UPLOAD_LIFETIME_NS 604800000000000ULL

/* A storage class name: 1 to 32 capital letters and underscores. It is answered in a header, so nothing else passes. */
#define FEMU_STORAGE_CLASS_BYTE(c) (((c) >= 65 && (c) <= 90) || (c) == 95)

static inline bool femu_storage_class_token(_array const uint8_t *text, size_t len)
  _requires(len <= text._length)
  _ensures(return == (len > 0 && len <= 32 && _forall(size_t k, k < len ==> FEMU_STORAGE_CLASS_BYTE(text[k]))))
{
  if (len == 0U || len > 32U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= text._length)
    _invariant(_forall(size_t k, k < i ==> FEMU_STORAGE_CLASS_BYTE(text[k])))
    _decreases(len - i)
  {
    uint8_t c = text[i];
    if ((c < 65U || c > 90U) && c != 95U) return false;
    i = i + 1U;
  }
  return true;
}

#undef FEMU_STORAGE_CLASS_BYTE

#endif
