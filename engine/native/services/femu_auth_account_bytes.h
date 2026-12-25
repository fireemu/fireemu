#ifndef FEMU_AUTH_ACCOUNT_BYTES_H
#define FEMU_AUTH_ACCOUNT_BYTES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Reserve the fixed bytes and both variable fields of a key or record. Zero denotes overflow for a nonempty prefix. */
static inline size_t femu_auth_record_size(size_t fixed, size_t left, size_t right, size_t limit)
  _ensures((_specint)return == ((_specint)fixed + (_specint)left + (_specint)right <= (_specint)limit ?
                                (_specint)fixed + (_specint)left + (_specint)right : 0))
{
  if (fixed > limit || left > limit - fixed || right > limit - fixed - left) return 0U;
  return fixed + left + right;
}

/* End of the prefix which can be lowercased without the Unicode expansion table. */
static inline size_t femu_auth_email_ascii_end(_array const uint8_t *input, size_t length)
  _requires(length <= input._length)
  _ensures(return <= length && (return < length ==> input[return] >= 128))
  _ensures(_forall(size_t k, k < return ==> input[k] < 128))
{
  size_t at = 0U;
  while (at < length && input[at] < 128U)
    _invariant(at <= length && length <= input._length)
    _invariant(_forall(size_t k, k < at ==> input[k] < 128))
    _decreases(length - at)
  {
    at++;
  }
  return at;
}

/* The destination is the exact payload of an ASCII index key, after its namespace. */
static inline void femu_auth_email_ascii_copy(_array const uint8_t *input, size_t length, _array uint8_t *out)
  _requires(length <= input._length && length == out._length)
  _ensures(out._length == length)
  _ensures(_forall(size_t k, k < length ==> out[k] == ((input[k] >= 65 && input[k] <= 90) ? input[k] + 32 : input[k])))
{
  size_t at = 0U;
  while (at < length)
    _invariant(at <= length && length <= input._length && length == out._length)
    _invariant(_forall(size_t k, k < at ==> out[k] == ((input[k] >= 65 && input[k] <= 90) ? input[k] + 32 : input[k])))
    _decreases(length - at)
  {
    uint8_t byte = input[at];
    out[at] = byte >= 65U && byte <= 90U ? (uint8_t)(byte + 32U) : byte;
    at++;
  }
}

/* The iterator's end marker is valid even when the last byte filled the reservation. */
static inline uint32_t femu_auth_email_capacity_step(uint32_t next, size_t used, size_t capacity)
  _ensures(return == (next == 256 ? 1 : (next > 255 || used >= capacity ? 2 : 0)))
  _ensures(return == 0 ==> next <= 255 && used < capacity)
{
  if (next == 256U) return 1U;
  return next > 255U || used >= capacity ? 2U : 0U;
}

/* vsnprintf excludes the terminator. Zero and negative lengths produce no notice. */
static inline size_t femu_auth_notice_size(int32_t result, size_t limit)
  _ensures((_specint)return == ((_specint)result > 0 && (_specint)result < (_specint)limit ? (_specint)result + 1 : 0))
{
  if (result <= 0 || (uint32_t)result >= limit) return 0U;
  return (size_t)result + 1U;
}

/* Timestamp suffix including its terminator. */
static inline void femu_auth_millis_tail(_array uint8_t *out, uint32_t millis)
  _requires(out._length == 6 && millis < 1000)
  _ensures(out._length == 6 && out[0] == 46 && out[4] == 90 && out[5] == 0)
  _ensures(out[1] == 48 + millis / 100 && out[2] == 48 + millis / 10 % 10 && out[3] == 48 + millis % 10)
{
  out[0] = 46U;
  out[1] = (uint8_t)(48U + millis / 100U);
  out[2] = (uint8_t)(48U + millis / 10U % 10U);
  out[3] = (uint8_t)(48U + millis % 10U);
  out[4] = 90U;
  out[5] = 0U;
}

/* Pending credentials show the initial plus sign and at most four trailing digits. */
static inline uint8_t femu_auth_phone_display_byte(uint8_t byte, size_t index, size_t length)
  _requires(index < length)
  _ensures(return == (index == 0 || (_specint)index + 4 >= (_specint)length ? byte : 42))
{
  return index == 0U || length - index <= 4U ? byte : 42U;
}

#endif
