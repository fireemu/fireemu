#ifndef FEMU_AUTH_URI_HOST_H
#define FEMU_AUTH_URI_HOST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Find the first :// sequence without adding to an unchecked cursor. A missing sequence returns length. */
static inline size_t femu_auth_uri_marker(_array const uint8_t *uri, size_t length)
  _requires(length <= uri._length)
  _ensures(return <= length)
  _ensures(return < length ==> (length - return >= 3 && uri[return] == 58 && uri[return + 1] == 47 && uri[return + 2] == 47))
  _ensures(_forall(size_t k, (k < return && length - k >= 3) ==>
                    (uri[k] != 58 || uri[k + 1] != 47 || uri[k + 2] != 47)))
{
  size_t i = 0U;
  while (length - i >= 3U)
    _invariant(i <= length)
    _invariant(_forall(size_t k, (k < i && length - k >= 3) ==>
                         (uri[k] != 58 || uri[k + 1] != 47 || uri[k + 2] != 47)))
    _decreases(length - i)
  {
    if (uri[i] == 58U && uri[i + 1U] == 47U && uri[i + 2U] == 47U) return i;
    i++;
  }
  return length;
}

/* Stop before the path, query or fragment, accepting both path separators used by the emulator. */
static inline size_t femu_auth_uri_authority_end(_array const uint8_t *uri, size_t start, size_t length)
  _requires(start <= length && length <= uri._length)
  _ensures(start <= return && return <= length)
  _ensures(return < length ==> (uri[return] == 47 || uri[return] == 92 || uri[return] == 63 || uri[return] == 35))
  _ensures(_forall(size_t k, (start <= k && k < return) ==> (uri[k] != 47 && uri[k] != 92 && uri[k] != 63 && uri[k] != 35)))
{
  size_t i = start;
  while (i < length && uri[i] != 47U && uri[i] != 92U && uri[i] != 63U && uri[i] != 35U)
    _invariant(start <= i && i <= length)
    _invariant(_forall(size_t k, (start <= k && k < i) ==> (uri[k] != 47 && uri[k] != 92 && uri[k] != 63 && uri[k] != 35)))
    _decreases(length - i)
  {
    i++;
  }
  return i;
}

/* Discard all user information up to and including the final at sign. */
static inline size_t femu_auth_uri_host_start(_array const uint8_t *uri, size_t start, size_t end)
  _requires(start <= end && end <= uri._length)
  _ensures(start <= return && return <= end)
  _ensures(return > start ==> uri[return - 1] == 64)
  _ensures(_forall(size_t k, (return <= k && k < end) ==> uri[k] != 64))
{
  size_t i = end;
  while (i > start && uri[i - 1U] != 64U)
    _invariant(start <= i && i <= end)
    _invariant(_forall(size_t k, (i <= k && k < end) ==> uri[k] != 64))
    _decreases(i - start)
  {
    i--;
  }
  return i;
}

/* A bracketed address needs a closing bracket and a nonempty interior. A plain host can end at the authority boundary. */
static inline bool femu_auth_uri_host_bounds(size_t host, size_t stop, size_t end, bool bracket, _out size_t *start, _out size_t *length)
  _ensures(return == (host < stop && stop <= end && (!bracket || (stop < end && stop - host > 1))))
  _ensures(return ==> (*start == (bracket ? host + 1 : host) && *start < stop && *length == stop - *start && *length > 0))
  _ensures(!return ==> (*start == 0 && *length == 0))
{
  *start = 0U;
  *length = 0U;
  if (host >= stop || stop > end) return false;
  if (bracket && (stop == end || stop - host == 1U)) return false;
  *start = bracket ? host + 1U : host;
  *length = stop - *start;
  return true;
}

#endif
