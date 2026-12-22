#ifndef FEMU_FS_TRANSCODER_RULES_H
#define FEMU_FS_TRANSCODER_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FS_TC_MAX_VIOLATIONS 16U
#define FS_TC_MAX_ECHO 1024U
#define FS_TC_MAX_PATH 256U
#define FS_TC_MAX_ONEOFS 4U

/* The echo writer keeps one byte beyond the display limit so it can distinguish an exact fit from a truncated value. */
static inline size_t femu_fs_tc_literal_size(size_t used, size_t capacity, size_t requested)
  _ensures(used >= capacity ==> return == 0)
  _ensures(used < capacity ==> return == (requested < capacity - used ? requested : capacity - used))
  _ensures(return <= requested)
  _ensures(used <= capacity ==> (_specint)used + (_specint)return <= (_specint)capacity)
{
  if (used >= capacity) return 0U;
  size_t room = capacity - used;
  return requested < room ? requested : room;
}

#define FEMU_FS_TC_END 0U
#define FEMU_FS_TC_FIRST 1U
#define FEMU_FS_TC_NEXT 2U

/* A comma precedes every subsequent array item or object member while the writer still has room. */
static inline uint32_t femu_fs_tc_echo_item(size_t index, size_t count, size_t written, size_t capacity)
  _ensures(return == (index >= count || written >= capacity ? 0 : index == 0 ? 1 : 2))
  _ensures(return != 0 ==> index < count && written < capacity)
{
  if (index >= count || written >= capacity) return FEMU_FS_TC_END;
  return index == 0U ? FEMU_FS_TC_FIRST : FEMU_FS_TC_NEXT;
}

/* JSON nesting is at most 64 deep. Each level may add a field, an index and a wrapper's value. */
static inline bool femu_fs_tc_push_depth(size_t depth, _out size_t *next)
  _ensures(return == (depth < 256))
  _ensures(return ==> *next == depth + 1 && *next <= 256)
  _ensures(!return ==> *next == depth)
{
  *next = depth;
  if (depth >= FS_TC_MAX_PATH) return false;
  *next = depth + 1U;
  return true;
}

static inline bool fs_tc_full(size_t count)
  _ensures(return == (count >= 16))
{
  return count >= FS_TC_MAX_VIOLATIONS;
}

/* Commit a field and its description as a pair. An allocation failure may not consume a slot. */
static inline bool femu_fs_tc_commit(size_t count, bool path, bool description, _out size_t *next)
  _ensures(return == (count < 16 && path && description))
  _ensures(return ==> *next == count + 1 && *next <= 16)
  _ensures(!return ==> *next == count)
{
  *next = count;
  if (fs_tc_full(count) || !path || !description) return false;
  *next = count + 1U;
  return true;
}

#define FEMU_FS_TC_VALUE 0U
#define FEMU_FS_TC_UNKNOWN 1U
#define FEMU_FS_TC_ONEOF 2U
#define FEMU_FS_TC_TIMESTAMP 3U

/* Unknown fields and timestamps have dedicated messages. The remaining choices echo either the JSON value or a second oneof key. */
static inline uint32_t femu_fs_tc_diagnostic(int kind)
  _ensures(return == (kind == 0 ? 0 : kind == 1 ? 1 : kind == 3 ? 3 : 2))
{
  if (kind == 1) return FEMU_FS_TC_UNKNOWN;
  if (kind == 3) return FEMU_FS_TC_TIMESTAMP;
  return kind == 0 ? FEMU_FS_TC_VALUE : FEMU_FS_TC_ONEOF;
}

#define FEMU_FS_TC_IGNORE_GROUP 0U
#define FEMU_FS_TC_DUPLICATE_GROUP 1U
#define FEMU_FS_TC_RECORD_GROUP 2U

/* Repeated oneof names always produce a violation, including when all four tracking slots are already occupied. */
static inline uint32_t femu_fs_tc_group(bool seen, size_t count, _out size_t *next)
  _ensures(return == (seen ? 1 : count < 4 ? 2 : 0))
  _ensures(return == 2 ==> *next == count + 1 && *next <= 4)
  _ensures(return != 2 ==> *next == count)
{
  *next = count;
  if (seen) return FEMU_FS_TC_DUPLICATE_GROUP;
  if (count >= FS_TC_MAX_ONEOFS) return FEMU_FS_TC_IGNORE_GROUP;
  *next = count + 1U;
  return FEMU_FS_TC_RECORD_GROUP;
}

/* Reserve space for the complete text, including exactly one separator between adjacent descriptions. */
static inline bool femu_fs_tc_join(size_t used, bool separator, size_t length, size_t limit, _out size_t *next)
  _ensures(return == ((_specint)used + (_specint)length + (separator ? 1 : 0) <= (_specint)limit))
  _ensures(return ==> (_specint)*next == (_specint)used + (_specint)length + (separator ? 1 : 0) && *next <= limit)
  _ensures(!return ==> *next == used)
{
  *next = used;
  if (used > limit || length > limit - used) return false;
  size_t total = used + length;
  if (separator && total == limit) return false;
  *next = separator ? total + 1U : total;
  return true;
}

#endif
