#ifndef FEMU_FS_SYNTAX_REPLY_H
#define FEMU_FS_SYNTAX_REPLY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The optional diagnostic suffix is followed by one NUL. Zero denotes an unrepresentable reservation. */
static inline size_t femu_fs_message_capacity(size_t message, size_t suffix, size_t limit)
  _ensures((_specint)return == ((_specint)message + suffix < (_specint)limit ? (_specint)message + suffix + 1 : 0))
{
  if (message >= limit || suffix >= limit - message) return 0U;
  return message + suffix + 1U;
}

/* Replace only the three digits of the HTTP status in the JSON envelope. */
static inline void femu_fs_status_digits(uint16_t code, _array uint8_t *out)
  _requires(100 <= code && code <= 999 && out._length >= 3)
  _ensures(out._length == _old(out._length))
  _ensures(out[0] == 48 + code / 100 && out[1] == 48 + code / 10 % 10 && out[2] == 48 + code % 10)
  _ensures(_forall(size_t j, (3 <= j && j < out._length) ==> out[j] == _old(out[j])))
{
  out[0] = (uint8_t)(48U + code / 100U);
  out[1] = (uint8_t)(48U + code / 10U % 10U);
  out[2] = (uint8_t)(48U + code % 10U);
}

#endif
