#ifndef FEMU_RTDB_WS_WRITE_PLAN_H
#define FEMU_RTDB_WS_WRITE_PLAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* A missing tree or failed hash closes the socket. A stale conditional write gets a protocol reply instead. */
static inline int ws_write_lookup(bool tree, bool conditional, bool hashed, bool equal)
  _ensures(return == (!tree || (conditional && !hashed) ? -1 : (conditional && !equal ? 0 : 1)))
{
  if (!tree || (conditional && !hashed)) return -1;
  return conditional && !equal ? 0 : 1;
}

/* Admission takes precedence over the REST result, including any priority error recorded during the attempted patch. */
static inline int ws_write_reply(uint16_t admission, uint16_t status, uint32_t error)
  _ensures(return == (admission != 0 ? (admission == 400 ? 2 : 3) :
                     (status == 401 ? 0 : (status == 200 || status == 204 ? 1 : (error == 10 ? -1 : -2)))))
{
  if (admission != 0U) return admission == 400U ? 2 : 3;
  if (status == 401U) return 0;
  if (status == 200U || status == 204U) return 1;
  return error == 10U ? -1 : -2;
}

/* Preserve insertion order only for immediate keys in the d.b.d object of the wire request. */
static inline bool ws_patch_key(_array bool *branch, size_t depth, bool single, uint8_t byte,
                                 size_t count, size_t keys, _out size_t *next)
  _requires(branch._length == 3 && count < keys)
  _ensures(branch._length == 3 && return == (depth == 3 && _old(branch[2])))
  _ensures(*next == (return ? count + 1 : count) && *next <= keys)
  _ensures(branch[0] == (depth == 0 ? single && byte == 100 : _old(branch[0])))
  _ensures(branch[1] == (depth == 1 ? _old(branch[0]) && single && byte == 98 : _old(branch[1])))
  _ensures(branch[2] == (depth == 2 ? _old(branch[1]) && single && byte == 100 : _old(branch[2])))
{
  (void)keys;
  *next = count;
  if (depth == 0U) branch[0] = single && byte == 'd';
  else if (depth == 1U) branch[1] = branch[0] && single && byte == 'b';
  else if (depth == 2U) branch[2] = branch[1] && single && byte == 'd';
  else if (depth == 3U && branch[2]) {
    *next = count + 1U;
    return true;
  }
  return false;
}

/* For a pending edit: keep a leaf, unwrap a removed priority, wrap a scalar, or rebuild the ordinary object. */
static inline int ws_edit_plan(bool leaf, bool wrapped, bool priority, bool removed, bool absent, size_t size)
  _ensures(return == (leaf && removed && !priority ? 0 : (priority && removed && wrapped ? 1 :
                     (priority && size == 0 && !absent ? 2 : 3))))
{
  if (leaf && removed && !priority) return 0;
  if (priority && removed && wrapped) return 1;
  if (priority && size == 0U && !absent) return 2;
  return 3;
}

/* A matched member supplies the old value. Replacing a leaf discards other members except its priority. */
static inline int ws_edit_member(bool same, bool leaf, bool priority, bool metadata,
                                 size_t used, size_t capacity, _out size_t *next)
  _requires(used < capacity)
  _ensures(return == (same ? -1 : (!leaf || priority || metadata ? 1 : 0)))
  _ensures(*next == (return == 1 ? used + 1 : used) && *next <= capacity)
{
  (void)capacity;
  *next = used;
  if (same) return -1;
  if (leaf && !priority && !metadata) return 0;
  *next = used + 1U;
  return 1;
}

/* An empty edit and a lone priority both resolve to JSON null. */
static inline bool ws_edit_shape(bool append, bool first_priority, size_t count, size_t cap, _out size_t *next)
  _requires(count < cap)
  _ensures(*next == (append ? count + 1 : count) && *next <= cap)
  _ensures(return == (*next > 0 && (*next > 1 || !first_priority)))
{
  (void)cap;
  *next = append ? count + 1U : count;
  return *next != 0U && (*next != 1U || !first_priority);
}

/* A missing transformed child is a failure. A JSON null is an ordinary omission. */
static inline int ws_clean_append(bool ok, bool removed, size_t used, size_t count, _out size_t *next)
  _requires(used < count)
  _ensures(return == (!ok ? -1 : (removed ? 0 : 1)))
  _ensures(*next == (return == 1 ? used + 1 : used) && *next <= count)
{
  (void)count;
  *next = used;
  if (!ok) return -1;
  if (removed) return 0;
  *next = used + 1U;
  return 1;
}

/* The edited subtree vanishes at the exact target. Only a non-leaf object can have a removable descendant. */
static inline int ws_vanish_step(size_t depth, size_t length, bool object, bool wrapped)
  _ensures(return == (depth == length ? 1 : (depth > length || !object || wrapped ? 0 : 2)))
  _ensures(return == 2 ==> depth + 1 <= length)
{
  if (depth == length) return 1;
  if (depth > length || !object || wrapped) return 0;
  return 2;
}

/* Deferred operations reject a supplied hash unless they cancel. Both merge forms require an object. */
static inline int ws_write_operation(bool cancel, bool merge, bool scheduled_merge, bool conditional, bool object,
                                     size_t members, _out size_t *count)
  _ensures(*count == (merge || scheduled_merge ? members : 1))
  _ensures(return == ((!merge && !cancel && conditional) || ((merge || scheduled_merge) && !object) ? -1 :
                     (merge || scheduled_merge ? 1 : 0)))
{
  bool multi = merge || scheduled_merge;
  *count = multi ? members : 1U;
  if ((!merge && !cancel && conditional) || (multi && !object)) return -1;
  return multi ? 1 : 0;
}

/* Strict or deferred writes use the wire error. Ordinary merges distinguish syntax, length, empty keys and depth. */
static inline int ws_write_path_issue(bool valid, bool merge, bool strict, bool too_long,
                                      size_t key_len, size_t depth, size_t maximum)
  _ensures(return == (!valid ? (!merge || strict ? -1 : (too_long ? 1 : 2)) :
                     (!merge || strict ? 0 : (key_len == 0 ? 3 : (depth > maximum ? 4 : 0)))))
{
  if (!valid) {
    if (!merge || strict) return -1;
    return too_long ? 1 : 2;
  }
  if (!merge || strict) return 0;
  if (!key_len) return 3;
  return depth > maximum ? 4 : 0;
}

/* Both precision arguments to snprintf must fit in int, in addition to the combined message fitting in size_t. */
static inline size_t ws_overlap_capacity(size_t first, size_t second, size_t maximum)
  _ensures(return <= maximum)
  _ensures((_specint)return == (first > 2147483647 || second > 2147483647 || (_specint)first + second + 64 > maximum ?
           0 : (_specint)first + second + 64))
{
  if (first > 2147483647U || second > 2147483647U) return 0U;
  if (first > maximum || second > maximum - first || maximum - first - second < 64U) return 0U;
  return first + second + 64U;
}

static inline int ws_write_validation(bool valid, bool allowed)
  _ensures(return == (!valid ? -1 : (allowed ? 1 : 0)))
{
  if (!valid) return -1;
  return allowed ? 1 : 0;
}

/* A rolled-back transaction releases the root only if it allocated it. A commit drops an empty pending tree. */
static inline bool ws_write_cleanup(bool committed, bool created, bool value, bool children)
  _ensures(return == (committed ? (!value && !children) : created))
{
  if (!committed) return created;
  return !value && !children;
}

#endif
