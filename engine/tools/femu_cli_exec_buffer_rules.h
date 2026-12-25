#ifndef FEMU_CLI_EXEC_BUFFER_RULES_H
#define FEMU_CLI_EXEC_BUFFER_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* base follows the last slash. ext follows the last dot in the basename or equals base if there was no dot. */
static inline bool femu_exec_node_basename(_array const uint8_t *path, size_t n, size_t base, size_t ext)
  _requires(base <= ext && ext <= n && n <= path._length)
  _ensures(return == ((ext == base ? n - base == 4 : ext - base == 5) &&
                      path[base] == 110 && path[base + 1] == 111 && path[base + 2] == 100 && path[base + 3] == 101))
{
  size_t end = ext == base ? n : ext - 1U;
  if (end - base != 4U) return false;
  return path[base] == 'n' && path[base + 1U] == 'o' && path[base + 2U] == 'd' && path[base + 3U] == 'e';
}

/* Reject an overflowing diagnostic before writing its separator. Include the final NUL in the capacity check. */
static inline bool femu_exec_append_name(_array uint8_t *buf, size_t cap, size_t used, _array const uint8_t *name, size_t len)
  _requires(used < cap && cap <= buf._length && len <= name._length)
  _ensures(return == ((_specint)used + (_specint)len + (used == 0 ? 0 : 2) < (_specint)cap))
  _ensures(_forall(size_t j, (j < buf._length && (!return || j < used || j >= cap)) ==> buf[j] == _old(buf[j])))
  _ensures(return && used != 0 ==> buf[used] == 44 && buf[used + 1] == 32)
  _ensures(return ==> buf[used + (used == 0 ? 0 : 2) + len] == 0)
  _ensures(_forall(size_t j, (return && j < len) ==> buf[used + (used == 0 ? 0 : 2) + j] == name[j]))
{
  size_t start = used;
  if (used != 0U) {
    if (cap - used <= 2U) return false;
    start = used + 2U;
  }
  if (len >= cap - start) return false;
  if (used != 0U) {
    buf[used] = ',';
    buf[used + 1U] = ' ';
  }
  size_t i = 0U;
  while (i < len)
    _invariant(used < cap && cap <= buf._length && len <= name._length && i <= len)
    _invariant(start == used + (used == 0 ? 0 : 2) && start < cap && len < cap - start)
    _invariant(used == 0 || (buf[used] == 44 && buf[used + 1] == 32))
    _invariant(_forall(size_t j, (j < buf._length && (j < used || j >= cap)) ==> buf[j] == _old(buf[j])))
    _invariant(_forall(size_t j, j < i ==> buf[start + j] == name[j]))
    _decreases(len - i)
  {
    buf[start + i] = name[i];
    i++;
  }
  buf[start + len] = 0U;
  return true;
}

#endif
