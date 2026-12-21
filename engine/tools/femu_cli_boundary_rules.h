#ifndef FEMU_CLI_BOUNDARY_RULES_H
#define FEMU_CLI_BOUNDARY_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_fs_admin_text.h"

/* Reserve a nonempty suffix, including any terminator. Zero denotes a size overflow. */
static inline size_t femu_cli_reserve_size(size_t length, size_t extra, size_t limit)
  _requires(extra > 0)
  _ensures((_specint)return == ((_specint)length + (_specint)extra <= (_specint)limit ? (_specint)length + (_specint)extra : 0))
{
  if (extra > limit || length > limit - extra) return 0U;
  return length + extra;
}

/* IPv6 uses network byte order. Only ::1 is a loopback address. */
static inline bool femu_cli_ipv6_loopback(_array const uint8_t *address, size_t n)
  _requires(n <= address._length)
  _ensures(return == (n == 16 && address[15] == 1 && _forall(size_t j, j < 15 ==> address[j] == 0)))
{
  if (n != 16U || address[15] != 1U) return false;
  size_t i = 0U;
  while (i < 15U)
    _invariant(i <= 15 && n == 16 && n <= address._length && address[15] == 1)
    _invariant(_forall(size_t j, j < i ==> address[j] == 0))
    _decreases(15 - i)
  {
    if (address[i] != 0U) return false;
    i++;
  }
  return true;
}

/* Return the first nonblank offset and erase only the trailing whitespace. An all-blank input is left intact. */
static inline size_t femu_cli_trim_in_place(_array uint8_t *text, size_t n)
  _requires(n <= text._length)
  _ensures(return <= n)
  _ensures(return < n ==> !FEMU_FS_BLANK(text[return]) && text[return] == _old(text[return]))
  _ensures(_forall(size_t j, j < return ==> FEMU_FS_BLANK(text[j]) && text[j] == _old(text[j])))
  _ensures(_forall(size_t j, j < text._length && text[j] != _old(text[j]) ==> j < n && return < j && text[j] == 0 && FEMU_FS_BLANK(_old(text[j]))))
  _ensures(return == n || !FEMU_FS_BLANK(text[n - 1]))
{
  size_t first = femu_fs_trim_start(text, n);
  size_t end = femu_fs_trim_end(text, first, n);
  size_t i = end;
  while (i < n)
    _invariant(first <= end && end <= i && i <= n && n <= text._length)
    _invariant(first < n ==> first < end && !FEMU_FS_BLANK(text[first]))
    _invariant(end > first ==> !FEMU_FS_BLANK(text[end - 1]))
    _invariant(i > end ==> text[i - 1] == 0)
    _invariant(_forall(size_t j, j < first ==> FEMU_FS_BLANK(text[j])))
    _invariant(_forall(size_t j, j < text._length && (j < end || j >= i) ==> text[j] == _old(text[j])))
    _invariant(_forall(size_t j, end <= j && j < n ==> FEMU_FS_BLANK(_old(text[j]))))
    _invariant(_forall(size_t j, end <= j && j < i ==> text[j] == 0))
    _decreases(n - i)
  {
    text[i] = 0U;
    i++;
  }
  return first;
}

#endif
