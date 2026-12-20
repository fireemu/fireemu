#ifndef FEMU_RTDB_REQUEST_NUMBER_H
#define FEMU_RTDB_REQUEST_NUMBER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Java trims bytes through U+0020 before consuming the optional sign. */
static inline size_t req_trim_start(_array const uint8_t *text, size_t len)
  _requires(len <= text._length)
  _ensures(return <= len && (return < len ==> text[return] > 32))
  _ensures(_forall(size_t j, j < return ==> text[j] <= 32))
{
  size_t i = 0U;
  while (i < len && text[i] <= 32U)
    _invariant(i <= len && len <= text._length)
    _invariant(_forall(size_t j, j < i ==> text[j] <= 32))
    _decreases(len - i)
  {
    i++;
  }
  return i;
}

static inline size_t req_trim_end(_array const uint8_t *text, size_t len, size_t start)
  _requires(start <= len && len <= text._length)
  _ensures(start <= return && return <= len && (start < return ==> text[return - 1] > 32))
  _ensures(_forall(size_t j, (return <= j && j < len) ==> text[j] <= 32))
{
  size_t i = len;
  while (i > start && text[i - 1U] <= 32U)
    _invariant(start <= i && i <= len && len <= text._length)
    _invariant(_forall(size_t j, (i <= j && j < len) ==> text[j] <= 32))
    _decreases(i - start)
  {
    i--;
  }
  return i;
}

/* Shared by decimal signs and hexadecimal exponent signs. */
static inline int req_number_sign(_array const uint8_t *text, size_t len)
  _requires(len <= text._length)
  _ensures(return == (len == 0 ? 0 : (text[0] == 45 ? -1 : (text[0] == 43 ? 1 : 0))))
{
  if (len == 0U) return 0;
  if (text[0] == '-') return -1;
  return text[0] == '+' ? 1 : 0;
}

static inline bool req_hex_prefix(_array const uint8_t *text, size_t len)
  _requires(len <= text._length)
  _ensures(return == (len >= 2 && text[0] == 48 && (text[1] == 120 || text[1] == 88)))
{
  return len >= 2U && text[0] == '0' && (text[1] == 'x' || text[1] == 'X');
}

/* The first p or P terminates the mantissa, or len if neither occurs. */
static inline size_t req_hex_exponent(_array const uint8_t *text, size_t len)
  _requires(len <= text._length)
  _ensures(return <= len && (return < len ==> (text[return] == 112 || text[return] == 80)))
  _ensures(_forall(size_t j, j < return ==> (text[j] != 112 && text[j] != 80)))
{
  size_t i = 0U;
  while (i < len && text[i] != 'p' && text[i] != 'P')
    _invariant(i <= len && len <= text._length)
    _invariant(_forall(size_t j, j < i ==> (text[j] != 112 && text[j] != 80)))
    _decreases(len - i)
  {
    i++;
  }
  return i;
}

/* -1 is malformed. The saturated magnitude is far beyond the range of a double. */
static inline int64_t req_exponent_digit(int64_t shift, uint8_t byte)
  _requires(0 <= shift && shift <= 1099511627776)
  _ensures(return >= -1 && return <= 1099511627776)
  _ensures((byte < 48 || byte > 57) ==> return == -1)
  _ensures((byte >= 48 && byte <= 57) ==> (_specint)return ==
           ((_specint)shift * 10 + byte - 48 > 1099511627776 ? 1099511627776 : (_specint)shift * 10 + byte - 48))
{
  if (byte < '0' || byte > '9') return -1;
  int64_t next = shift * 10 + (int64_t)(byte - '0');
  return next > 1099511627776LL ? 1099511627776LL : next;
}

/* Retain fifteen significant hexadecimal digits. Further nonzero digits set the sticky bit. */
static inline uint64_t req_mantissa(uint64_t bits, size_t kept, uint8_t digit)
  _requires(digit <= 15)
  _ensures(kept < 15 ==> (_specint)return == ((_specint)bits * 16 + digit) % 18446744073709551616)
  _ensures(kept >= 15 ==> (_specint)return == (_specint)bits + (digit != 0 && bits % 2 == 0 ? 1 : 0))
{
  if (kept < 15U) return bits * 16U + digit;
  if (digit != 0U && bits % 2U == 0U) return bits + 1U;
  return bits;
}

/* Keep each argument to ldexp within the range of a normal double and make progress towards zero. */
static inline int req_binary_step(int64_t power)
  _ensures((_specint)return == (power > 1000 ? 1000 : (power < -1000 ? -1000 : (_specint)power)))
  _ensures(power > 0 ==> (return > 0 && return <= (_specint)power))
  _ensures(power < 0 ==> (return < 0 && return >= (_specint)power))
{
  if (power > 1000) return 1000;
  if (power < -1000) return -1000;
  return (int)power;
}

#endif
