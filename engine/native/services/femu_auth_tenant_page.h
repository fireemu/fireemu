#ifndef FEMU_AUTH_TENANT_PAGE_H
#define FEMU_AUTH_TENANT_PAGE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_appcheck_scan.h"

#define FEMU_TN_HEX_VALUE(c) ((c >= 97 && c <= 102) ? c - 87 : ((c >= 65 && c <= 70) ? c - 55 : c - 48))
#define FEMU_TN_IS_PAIR(s, k) (FEMU_AC_HEX_CI(s[1 + 2 * k]) && FEMU_AC_HEX_CI(s[2 + 2 * k]))
#define FEMU_TN_PAIR(s, k) (16 * FEMU_TN_HEX_VALUE(s[1 + 2 * k]) + FEMU_TN_HEX_VALUE(s[2 + 2 * k]))

/* A bare t names the empty cursor. No other leading byte, incomplete byte or invalid digit is accepted. */
static inline bool femu_tn_page_decode(_array const uint8_t *s, size_t len, _array uint8_t *dst)
  _requires(len <= s._length && len / 2 <= dst._length)
  _ensures(dst._length == _old(dst._length))
  _ensures(return == (len % 2 == 1 && s[0] == 116 && _forall(size_t k, k < len / 2 ==> FEMU_TN_IS_PAIR(s, k))))
  _ensures(return ==> _forall(size_t k, k < len / 2 ==> dst[k] == FEMU_TN_PAIR(s, k)))
  _ensures(_forall(size_t k, (len / 2 <= k && k < dst._length) ==> dst[k] == _old(dst[k])))
{
  if (len % 2U != 1U || s[0] != 116U) return false;
  size_t i = 0U;
  while (i < len / 2U)
    _invariant(len % 2 == 1 && s[0] == 116 && len <= s._length)
    _invariant(i <= len / 2 && len / 2 <= dst._length && dst._length == _old(dst._length))
    _invariant(_forall(size_t k, k < i ==> (FEMU_TN_IS_PAIR(s, k) && dst[k] == FEMU_TN_PAIR(s, k))))
    _invariant(_forall(size_t k, (i <= k && k < dst._length) ==> dst[k] == _old(dst[k])))
    _decreases(len / 2 - i)
  {
    uint8_t hi = femu_appcheck_hex_digit(s[1U + 2U * i]);
    uint8_t lo = femu_appcheck_hex_digit(s[2U + 2U * i]);
    if (hi == 16U || lo == 16U) return false;
    dst[i] = (uint8_t)(16U * hi + lo);
    i++;
  }
  return true;
}

#define FEMU_TN_LIST_EMPTY 0U
#define FEMU_TN_LIST_RAW 1U
#define FEMU_TN_LIST_DECODED 2U

/* A malformed token means an empty result under strict and a raw last ID in the emulator. */
static inline uint8_t femu_tn_page_mode(bool decoded, bool strict)
  _ensures(return == (decoded ? 2 : (strict ? 0 : 1)))
{
  if (decoded) return FEMU_TN_LIST_DECODED;
  return strict ? FEMU_TN_LIST_EMPTY : FEMU_TN_LIST_RAW;
}

#define FEMU_TN_SKIP 0U
#define FEMU_TN_TAKE 1U
#define FEMU_TN_MORE 2U

/* A row at or before the cursor does not indicate another page, even if the current page is full. */
static inline uint8_t femu_tn_page_cut(bool cursor, int32_t order, size_t listed, size_t page)
  _ensures(return == (cursor && order <= 0 ? 0 : (listed == page ? 2 : 1)))
{
  if (cursor && order <= 0) return FEMU_TN_SKIP;
  return listed == page ? FEMU_TN_MORE : FEMU_TN_TAKE;
}

/* Append each pair separately to keep the output builder's allocation behavior independent of the ID length. */
#define FEMU_TN_HEX_CHAR(n) ((n) < 10 ? 48 + (n) : 87 + (n))
static inline void femu_tn_page_hex(uint8_t byte, _array uint8_t *pair)
  _requires(pair._length == 2)
  _ensures(pair._length == 2 && pair[0] == FEMU_TN_HEX_CHAR(byte / 16) && pair[1] == FEMU_TN_HEX_CHAR(byte % 16))
{
  uint8_t hi = (uint8_t)(byte / 16U);
  uint8_t lo = (uint8_t)(byte % 16U);
  pair[0] = hi < 10U ? (uint8_t)(48U + hi) : (uint8_t)(87U + hi);
  pair[1] = lo < 10U ? (uint8_t)(48U + lo) : (uint8_t)(87U + lo);
}

#endif
