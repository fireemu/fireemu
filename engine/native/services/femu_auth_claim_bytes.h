#ifndef FEMU_AUTH_CLAIM_BYTES_H
#define FEMU_AUTH_CLAIM_BYTES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Recognize unsigned hexadecimal, octal and binary literals in JavaScript numeric claims. */
static inline uint32_t femu_auth_js_base(uint8_t first, uint8_t second)
  _ensures(return == (first != 48 ? 0 : (second == 88 || second == 120 ? 16 :
                       (second == 79 || second == 111 ? 8 : (second == 66 || second == 98 ? 2 : 0)))))
{
  if (first != 48U) return 0U;
  if (second == 88U || second == 120U) return 16U;
  if (second == 79U || second == 111U) return 8U;
  return second == 66U || second == 98U ? 2U : 0U;
}

/* Sixteen is outside every supported radix. */
static inline uint32_t femu_auth_js_value(uint8_t byte, uint32_t radix)
  _requires(radix == 2 || radix == 8 || radix == 16)
  _ensures(return == (byte >= 48 && byte < 48 + radix && byte <= 57 ? byte - 48 :
                       (radix == 16 && byte >= 65 && byte <= 70 ? byte - 55 :
                       (radix == 16 && byte >= 97 && byte <= 102 ? byte - 87 : 16))))
  _ensures(return < radix || return == 16)
{
  if (byte >= 48U && byte <= 57U && byte - 48U < radix) return byte - 48U;
  if (radix == 16U && byte >= 65U && byte <= 70U) return byte - 55U;
  if (radix == 16U && byte >= 97U && byte <= 102U) return byte - 87U;
  return 16U;
}

/* Exclude the parser's special-value spellings. The decimal parser validates the syntax of the remaining bytes. */
static inline bool femu_auth_js_decimal(_array const uint8_t *text, size_t length)
  _requires(length <= text._length)
  _ensures(return == _forall(size_t k, k < length ==> ((text[k] >= 48 && text[k] <= 57) || text[k] == 46 ||
                                                       text[k] == 101 || text[k] == 69 || text[k] == 43 || text[k] == 45)))
{
  size_t i = 0U;
  while (i < length)
    _invariant(i <= length && length <= text._length)
    _invariant(_forall(size_t k, k < i ==> ((text[k] >= 48 && text[k] <= 57) || text[k] == 46 ||
                                             text[k] == 101 || text[k] == 69 || text[k] == 43 || text[k] == 45)))
    _decreases(length - i)
  {
    uint8_t c = text[i];
    if (!((c >= 48U && c <= 57U) || c == 46U || c == 101U || c == 69U || c == 43U || c == 45U)) return false;
    i++;
  }
  return true;
}

/* Equal to the issuer prefix immediately followed by the project. Check lengths without overflowing their sum. */
static inline bool femu_auth_issuer(_array const uint8_t *claim, size_t length, _array const uint8_t *prefix, size_t fixed,
                                     _array const uint8_t *project, size_t count)
  _requires(length <= claim._length && fixed <= prefix._length && count <= project._length)
  _ensures(return == ((_specint)length == (_specint)fixed + (_specint)count &&
                      _forall(size_t k, k < fixed ==> claim[k] == prefix[k]) &&
                      _forall(size_t k, k < count ==> claim[fixed + k] == project[k])))
{
  if (length < fixed || length - fixed != count) return false;
  size_t i = 0U;
  while (i < fixed)
    _invariant(i <= fixed && fixed <= prefix._length && fixed <= length && length <= claim._length)
    _invariant(_forall(size_t k, k < i ==> claim[k] == prefix[k]))
    _decreases(fixed - i)
  {
    if (claim[i] != prefix[i]) return false;
    i++;
  }
  size_t j = 0U;
  while (j < count)
    _invariant(j <= count && count <= project._length && length <= claim._length)
    _invariant((_specint)length == (_specint)fixed + (_specint)count)
    _invariant(_forall(size_t k, k < j ==> claim[fixed + k] == project[k]))
    _decreases(count - j)
  {
    if (claim[fixed + j] != project[j]) return false;
    j++;
  }
  return true;
}

#endif
