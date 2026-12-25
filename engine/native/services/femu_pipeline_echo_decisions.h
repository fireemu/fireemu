#ifndef FEMU_PIPELINE_ECHO_DECISIONS_H
#define FEMU_PIPELINE_ECHO_DECISIONS_H

#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Append the three dots to the prefix selected by femu_fs_echo_len. Leave the rest of the scratch space unchanged. */
static inline size_t femu_operand_ellipsis(_array const uint8_t *text, size_t n, _array uint8_t *out)
  _requires(n <= text._length && n <= 1024 && out._length >= 1027)
  _ensures(return == n + 3 && return <= 1027 && out._length == _old(out._length))
  _ensures(_forall(size_t j, j < n ==> out[j] == text[j]))
  _ensures(out[n] == 46 && out[n + 1] == 46 && out[n + 2] == 46)
  _ensures(_forall(size_t j, (return <= j && j < out._length) ==> out[j] == _old(out[j])))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= text._length && n <= 1024 && out._length >= 1027)
    _invariant(out._length == _old(out._length))
    _invariant(_forall(size_t j, j < i ==> out[j] == text[j]))
    _invariant(_forall(size_t j, (i <= j && j < out._length) ==> out[j] == _old(out[j])))
    _decreases(n - i)
  {
    out[i] = text[i];
    i++;
  }
  out[n] = '.';
  out[n + 1U] = '.';
  out[n + 2U] = '.';
  return n + 3U;
}

/* Return the last non-continuation byte at or before the proposed cut, or zero. */
static inline size_t femu_operand_cut(_array const uint8_t *text, size_t start)
  _requires(start < text._length)
  _ensures(return <= start)
  _ensures(return == 0 || text[return] < 128 || text[return] >= 192)
  _ensures(_forall(size_t j, (return < j && j <= start) ==> (text[j] >= 128 && text[j] < 192)))
{
  size_t i = start;
  while (i && text[i] >= 128U && text[i] < 192U)
    _invariant(i <= start && start < text._length)
    _invariant(_forall(size_t j, (i < j && j <= start) ==> (text[j] >= 128 && text[j] < 192)))
    _decreases(i)
  {
    i--;
  }
  return i;
}

#endif
