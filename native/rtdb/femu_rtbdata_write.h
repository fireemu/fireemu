#ifndef FEMU_RTBDATA_WRITE_H
#define FEMU_RTBDATA_WRITE_H

#include "femu_rtdb_error.h"
#include "femu_rtdb_node.h"

typedef enum {
  RTB_WRITE_JOIN,
  RTB_WRITE_VALUE,
  RTB_WRITE_PRIORITY,
  RTB_WRITE_DONE,
  RTB_WRITE_ABORT
} rtbdata_write_phase_t;

/* Joining and writing are separate passes, with the disjointness check between them. In the write pass, issue every value before the first pending priority. */
static inline rtbdata_write_phase_t rtbdata_write_next(rtbdata_write_phase_t phase, size_t count, bool ok,
                                                        size_t *cursor, _out size_t *slot)
  _requires(*cursor <= count)
  _requires(phase == RTB_WRITE_JOIN || phase == RTB_WRITE_VALUE || phase == RTB_WRITE_PRIORITY)
  _ensures(return == (!ok ? RTB_WRITE_ABORT :
                      (_old(*cursor) < count ? phase :
                       (phase == RTB_WRITE_VALUE && count != 0 ? RTB_WRITE_PRIORITY : RTB_WRITE_DONE))))
  _ensures(*slot == (ok && _old(*cursor) == count && phase == RTB_WRITE_VALUE && count != 0 ? 0 : _old(*cursor)))
  _ensures((return == RTB_WRITE_DONE || return == RTB_WRITE_ABORT) ==> *cursor == _old(*cursor))
  _ensures((return != RTB_WRITE_DONE && return != RTB_WRITE_ABORT) ==> (*slot < count && *cursor == (_specint)*slot + 1))
  _ensures(*cursor <= count)
{
  size_t i = *cursor;
  *slot = i;
  if (!ok) return RTB_WRITE_ABORT;
  if (i < count) {
    *cursor = i + 1U;
    return phase;
  }
  if (phase == RTB_WRITE_VALUE && count > 0U) {
    *slot = 0U;
    *cursor = 1U;
    return RTB_WRITE_PRIORITY;
  }
  return RTB_WRITE_DONE;
}

typedef enum {
  RTB_ANCESTOR_DESCEND,
  RTB_ANCESTOR_IGNORE,
  RTB_ANCESTOR_REMOVE,
  RTB_ANCESTOR_KEEP_PRIORITY
} rtbdata_ancestor_action_t;

/* A delete under a leaf has no effect. A replacement turns that leaf into a parent with its old priority. */
static inline rtbdata_ancestor_action_t rtbdata_ancestor_action(bool children, bool deleting,
                                                               femu_rtdb_priority_kind_t priority)
  _ensures(return == (children ? RTB_ANCESTOR_DESCEND :
                      (deleting ? RTB_ANCESTOR_IGNORE :
                       (priority == FEMU_RTDB_PRIORITY_NONE ? RTB_ANCESTOR_REMOVE : RTB_ANCESTOR_KEEP_PRIORITY))))
{
  if (children) return RTB_ANCESTOR_DESCEND;
  if (deleting) return RTB_ANCESTOR_IGNORE;
  return priority == FEMU_RTDB_PRIORITY_NONE ? RTB_ANCESTOR_REMOVE : RTB_ANCESTOR_KEEP_PRIORITY;
}

/* The next ancestor to reconsider after a deletion. The walk stops at the first surviving sibling. */
static inline bool rtbdata_prune_next(_array const uint32_t *lengths, size_t removed,
                                       size_t *cursor, _out uint32_t *length)
  _requires(*cursor <= lengths._length)
  _ensures(return == (removed > 0 && _old(*cursor) > 0))
  _ensures(return ==> (*cursor < lengths._length && (_specint)*cursor + 1 == _old(*cursor) && *length == lengths[*cursor]))
  _ensures(!return ==> (*cursor == _old(*cursor) && *length == 0))
{
  size_t i = *cursor;
  if (removed == 0U || i == 0U) {
    *length = 0U;
    return false;
  }
  size_t next = i - 1U;
  *cursor = next;
  *length = lengths[next];
  return true;
}

/* A reserved name inside the path takes precedence over any invalid ordinary key. Only the final component can be a priority write. */
static inline femu_rtdb_err_t rtbdata_write_component(femu_rtdb_err_t previous, bool priority, bool last,
                                                       bool writing_priority, bool valid)
  _requires(previous == FEMU_RTDB_OK || previous == FEMU_RTDB_ERR_INVALID_KEY)
  _ensures(return == (priority && !last ? FEMU_RTDB_ERR_INVALID_PATH :
                      (previous != FEMU_RTDB_OK || (!valid && !(last && writing_priority)) ?
                       FEMU_RTDB_ERR_INVALID_KEY : FEMU_RTDB_OK)))
{
  if (priority && !last) return FEMU_RTDB_ERR_INVALID_PATH;
  if (!valid && !(last && writing_priority)) return FEMU_RTDB_ERR_INVALID_KEY;
  return previous;
}

/* A priority child whose parent was valid but outside storage is an absent-node error. Other oversized children inherit any earlier path error. */
static inline femu_rtdb_err_t rtbdata_oversize_child(femu_rtdb_err_t parent, bool priority, _out bool *check_value)
  _ensures(*check_value == (parent == FEMU_RTDB_ERR_PATH_TOO_LONG || (parent == FEMU_RTDB_OK && !priority)))
  _ensures(return == (parent == FEMU_RTDB_OK && priority ? FEMU_RTDB_ERR_PRIORITY_ON_ABSENT_NODE : parent))
{
  *check_value = parent == FEMU_RTDB_ERR_PATH_TOO_LONG || (parent == FEMU_RTDB_OK && !priority);
  if (parent == FEMU_RTDB_OK && priority) return FEMU_RTDB_ERR_PRIORITY_ON_ABSENT_NODE;
  return parent;
}

/* Server value checks precede the path limit. Deleting a missing path can only fail the depth limit after those checks. */
static inline femu_rtdb_err_t rtbdata_unstored_write(femu_rtdb_err_t checked, femu_rtdb_json_kind_t kind,
                                                      size_t depth, uint32_t maximum)
  _ensures(return == (checked != FEMU_RTDB_OK ? checked :
                      (kind != FEMU_RTDB_JSON_NULL ? FEMU_RTDB_ERR_PATH_TOO_LONG :
                       (depth <= maximum ? FEMU_RTDB_OK : FEMU_RTDB_ERR_PATH_TOO_DEEP))))
{
  if (checked != FEMU_RTDB_OK) return checked;
  if (kind != FEMU_RTDB_JSON_NULL) return FEMU_RTDB_ERR_PATH_TOO_LONG;
  return depth <= maximum ? FEMU_RTDB_OK : FEMU_RTDB_ERR_PATH_TOO_DEEP;
}

#endif
