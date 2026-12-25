#ifndef FEMU_RTDB_WS_PENDING_PLAN_H
#define FEMU_RTDB_WS_PENDING_PLAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Count pending leaves without wrapping. A saturated count cannot fit in the member allocation. */
static inline size_t ws_pending_sum(size_t total, size_t add, size_t maximum)
  _ensures(return <= maximum)
  _ensures((_specint)return == ((_specint)total + add > maximum ? (_specint)maximum : (_specint)total + add))
{
  if (total > maximum || add > maximum - total) return maximum;
  return total + add;
}

/* Recheck permission for each leaf. A denied leaf is skipped, a root value overrides the patch, and a child consumes one slot. */
static inline int ws_pending_member(uint32_t verdict, bool root, size_t count, size_t cap, _out size_t *next)
  _ensures(return == (verdict == 2 ? -1 : (verdict == 0 ? 0 : (root ? 1 : (count < cap ? 2 : -1)))))
  _ensures(*next == (return == 2 ? count + 1 : count))
  _ensures(return == 2 ==> *next <= cap)
{
  *next = count;
  if (verdict == 2U) return -1;
  if (!verdict) return 0;
  if (root) return 1;
  if (count >= cap) return -1;
  *next = count + 1U;
  return 2;
}

/* Each child needs a node pointer, a key slice and a position in the traversal permutation. */
static inline bool ws_pending_tables(size_t count, size_t nodes, size_t keys, size_t order)
  _ensures(return == (count <= nodes && count <= keys && count <= order))
{
  return count <= nodes && count <= keys && count <= order;
}

/* No partial patch is applied. A root PUT wins even when no child was accepted. */
static inline int ws_pending_output(bool collected, bool root, size_t count, size_t keys)
  _ensures(return == (!collected ? 0 : (root ? 1 : (count > 0 && count <= keys ? 2 : 0))))
{
  if (!collected) return 0;
  if (root) return 1;
  return count && count <= keys ? 2 : 0;
}

/* Empty and unrepresentable lists need no allocation. The successful byte length fits without overflow. */
static inline size_t ws_pending_bytes(size_t leaves, size_t width, size_t maximum)
  _ensures(return <= maximum)
  _ensures((_specint)return == ((_specint)leaves * width <= maximum ? (_specint)leaves * width : 0))
{
  if (!width || leaves > maximum / width) return 0U;
  return leaves * width;
}

#endif
