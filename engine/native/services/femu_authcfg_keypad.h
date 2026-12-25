#ifndef FEMU_AUTHCFG_KEYPAD_H
#define FEMU_AUTHCFG_KEYPAD_H

#include "femu_auth_scan.h"

#define FEMU_AUTHCFG_KEY(c) (((c) >= 65 && (c) <= 90) ? FEMU_AUTH_KEYPAD(c) : \
                            (((c) >= 97 && (c) <= 122) ? FEMU_AUTH_KEYPAD((_specint)c - 32) : (_specint)(c)))

/* Test phone numbers retain every non-letter byte, including punctuation and separators. */
static inline uint8_t femu_authcfg_keypad_byte(uint8_t c)
  _ensures((_specint)return == FEMU_AUTHCFG_KEY(c))
{
  if (c >= 65U && c <= 90U) return auth_keypad_digit(c);
  if (c >= 97U && c <= 122U) return auth_keypad_digit((uint8_t)(c - 32U));
  return c;
}

static inline void femu_authcfg_keypad(_array const uint8_t *src, size_t len, _array uint8_t *dst)
  _requires(len <= src._length && len < dst._length)
  _ensures(dst._length == _old(dst._length) && dst[len] == 0)
  _ensures(_forall(size_t k, k < len ==> (_specint)dst[k] == FEMU_AUTHCFG_KEY(src[k])))
  _ensures(_forall(size_t k, (k > len && k < dst._length) ==> dst[k] == _old(dst[k])))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= src._length && len < dst._length && dst._length == _old(dst._length))
    _invariant(_forall(size_t k, k < i ==> (_specint)dst[k] == FEMU_AUTHCFG_KEY(src[k])))
    _invariant(_forall(size_t k, (i <= k && k < dst._length) ==> dst[k] == _old(dst[k])))
    _decreases(len - i)
  {
    dst[i] = femu_authcfg_keypad_byte(src[i]);
    i++;
  }
  dst[len] = 0U;
}

#undef FEMU_AUTHCFG_KEY
#endif
