#ifndef FEMU_PIPELINE_RENDER_DECISIONS_H
#define FEMU_PIPELINE_RENDER_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Capacity excludes the terminator. Refusal leaves both the length and every byte unchanged. */
static inline bool search_text_put(_array uint8_t *out, size_t capacity, size_t *used, _array const uint8_t *bytes, size_t len)
  _requires(*used <= capacity && capacity < out._length && len <= bytes._length)
  _ensures(return == (len <= capacity - _old(*used)))
  _ensures(out._length == _old(out._length))
  _ensures(*used <= capacity && *used == (return ? _old(*used) + len : _old(*used)))
  _ensures(return ==> out[*used] == 0 && _forall(size_t j, j < len ==> out[_old(*used) + j] == bytes[j]))
  _ensures(_forall(size_t j, (j < out._length && (!return || j < _old(*used) || j > *used)) ==> out[j] == _old(out[j])))
{
  size_t start = *used;
  if (len > capacity - start) return false;
  size_t i = 0;
  while (i < len)
    _invariant(i <= len && len <= bytes._length && start == _old(*used) && start <= capacity && len <= capacity - start)
    _invariant(capacity < out._length && out._length == _old(out._length))
    _invariant(_forall(size_t j, j < i ==> out[start + j] == bytes[j]))
    _invariant(_forall(size_t j, (j < out._length && (j < start || j >= start + i)) ==> out[j] == _old(out[j])))
    _decreases(len - i)
  {
    out[start + i] = bytes[i];
    ++i;
  }
  out[start + len] = 0;
  *used = start + len;
  return true;
}

#define FEMU_RENDER_CHAR(c) ((c) == 95 || ((c) >= 48 && (c) <= 57) || ((c) >= 65 && (c) <= 90) || ((c) >= 97 && (c) <= 122))

/* Only ASCII names of up to 64 bytes can be shown in the recorded diagnostic. */
static inline bool femu_render_name(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n <= 64 && _forall(size_t j, j < n ==> FEMU_RENDER_CHAR(s[j]))))
{
  if (n > 64U) return false;
  size_t i = 0;
  while (i < n)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_RENDER_CHAR(s[j])))
    _decreases(n - i)
  {
    uint8_t c = s[i];
    if (!FEMU_RENDER_CHAR(c)) return false;
    ++i;
  }
  return true;
}

#undef FEMU_RENDER_CHAR

static inline bool femu_render_node(uint32_t depth, uint32_t *nodes)
  _ensures(return == (depth > 0 && _old(*nodes) > 0))
  _ensures(*nodes == (return ? _old(*nodes) - 1 : _old(*nodes)))
{
  if (!depth || !*nodes) return false;
  *nodes -= 1U;
  return true;
}

#endif
