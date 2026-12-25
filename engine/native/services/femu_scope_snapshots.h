#ifndef FEMU_SCOPE_SNAPSHOTS_H
#define FEMU_SCOPE_SNAPSHOTS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A sorted lookup stops before the first larger name or on the matching entry. */
static inline bool femu_scope_search(size_t at, size_t count, int order, _out size_t *next, _out bool *found)
  _requires(at <= count)
  _ensures(return == (at < count && order < 0))
  _ensures(*next == (return ? at + 1 : at) && *next <= count)
  _ensures(*found == (at < count && order == 0))
  _ensures(*found ==> (!return && *next < count))
{
  *found = at < count && order == 0;
  if (at < count && order < 0) {
    *next = at + 1U;
    return true;
  }
  *next = at;
  return false;
}

/* Inserting a new name shifts the suffix right. Replacing a name at capacity is still legal. */
static inline uint16_t femu_scope_insert(size_t count, size_t at, bool found, _out size_t *move, _out size_t *retained)
  _requires(count <= 16 && at <= count && (found ==> at < count))
  _ensures(return == (!found && count == 16 ? 429 : 200))
  _ensures(*retained == (found || count == 16 ? count : count + 1))
  _ensures(*move == (!found && count < 16 ? count - at : 0))
  _ensures(return == 200 ==> (at < *retained && *retained <= 16 && at + *move < *retained))
{
  *move = 0U;
  *retained = count;
  if (found) return 200U;
  if (count == 16U) return 429U;
  *move = count - at;
  *retained = count + 1U;
  return 200U;
}

/* Erasing an entry shifts its successors left, with no source read after the last item. */
static inline bool femu_scope_drop(size_t count, size_t at, _out size_t *move, _out size_t *retained)
  _ensures(return == (at < count && count <= 16))
  _ensures(!return ==> (*move == 0 && *retained == count))
  _ensures(return ==> (*retained == count - 1 && *move == count - at - 1 && at + *move == *retained && *retained < 16))
{
  if (count > 16U || at >= count) {
    *move = 0U;
    *retained = count;
    return false;
  }
  *retained = count - 1U;
  *move = count - at - 1U;
  return true;
}

/* The replacement receives credit for its previous charge before the one GiB budget check. */
static inline bool femu_scope_budget(uint64_t total, uint64_t replaced, uint64_t incoming, _out uint64_t *projected)
  _requires(replaced <= total)
  _ensures(return == ((_specint)total - replaced + incoming <= 1073741824))
  _ensures((_specint)*projected == ((_specint)total - replaced + incoming > 18446744073709551615 ? 18446744073709551615 : (_specint)total - replaced + incoming))
{
  uint64_t other = total - replaced;
  if (incoming > UINT64_MAX - other) {
    *projected = UINT64_MAX;
    return false;
  }
  uint64_t next = other + incoming;
  *projected = next;
  return next <= 1073741824ULL;
}

/* Preserve the exact snprintf truncation rule for the registry's fixed clock field. */
static inline void femu_scope_clock(_array const uint8_t *text, size_t len, _array uint8_t *dst)
  _requires(len <= text._length && dst._length == 64)
  _ensures(dst._length == 64 && dst[len < 63 ? len : 63] == 0)
  _ensures(_forall(size_t j, (j < len && j < 63) ==> dst[j] == text[j]))
  _ensures(_forall(size_t j, (j > len && j < 64) ==> dst[j] == _old(dst[j])))
{
  size_t n = len < 63U ? len : 63U;
  size_t i = 0U;
  while (i < n)
    _invariant(n == (len < 63 ? len : 63) && i <= n && len <= text._length && dst._length == 64)
    _invariant(_forall(size_t j, j < i ==> dst[j] == text[j]))
    _invariant(_forall(size_t j, (j >= i && j < 64) ==> dst[j] == _old(dst[j])))
    _decreases(n - i)
  {
    dst[i] = text[i];
    i++;
  }
  dst[n] = 0U;
}

#endif
