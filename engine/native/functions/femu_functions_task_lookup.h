#ifndef FEMU_FUNCTIONS_TASK_LOOKUP_H
#define FEMU_FUNCTIONS_TASK_LOOKUP_H

#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Rust's rsplit('/').next() includes the empty segment after a trailing slash. */
static inline size_t femu_fn_task_leaf_offset(_array const uint8_t *name, size_t length)
  _requires(length <= name._length)
  _ensures(return <= length)
  _ensures(return > 0 ==> name[return - 1] == 47)
  _ensures(_forall(size_t k, (return <= k && k < length) ==> name[k] != 47))
{
  size_t i = length;
  while (i > 0U)
    _invariant(i <= length && length <= name._length)
    _invariant(_forall(size_t k, (i <= k && k < length) ==> name[k] != 47))
    _decreases(i)
  {
    size_t previous = i - 1U;
    if (name[previous] == 47U) return i;
    i = previous;
  }
  return 0U;
}

static inline size_t femu_fn_task_queue_end(_array const uint8_t *key, size_t length)
  _requires(length <= key._length)
  _ensures(return <= length)
  _ensures(return < length ==> key[return] == 0)
  _ensures(_forall(size_t k, k < return ==> key[k] != 0))
{
  size_t i = 0U;
  while (i < length)
    _invariant(i <= length && length <= key._length)
    _invariant(_forall(size_t k, k < i ==> key[k] != 0))
    _decreases(length - i)
  {
    if (key[i] == 0U) return i;
    size_t next = i + 1U;
    _assert(next > i);
    i = next;
  }
  return length;
}

/* The queue includes its terminator, so zero unambiguously signals an oversized tuple. */
static inline size_t femu_fn_task_key_size(size_t head, size_t path, size_t suffix, size_t limit)
  _requires(head > 0 && head <= limit)
  _ensures(return <= limit)
  _ensures((path <= limit - head && suffix <= limit - head - path) ==> (return >= head && return == head + path + suffix))
  _ensures((path > limit - head || suffix > limit - head - path) ==> return == 0)
{
  if (path > limit - head || suffix > limit - head - path) return 0U;
  return head + path + suffix;
}

#ifndef C2PULSE
#include <stdlib.h>
#include <string.h>
#include "femu_slice.h"

/* Queue names are C strings. The first zero separates the queue from the exact, possibly empty, task name. */
static inline femu_mut_slice_t femu_fn_task_new_key(const char *queue, const char *prefix, femu_slice_t suffix) {
  size_t head = strlen(queue) + 1U;
  size_t path = strlen(prefix);
  size_t total = femu_fn_task_key_size(head, path, suffix.len, SIZE_MAX);
  if (total == 0U) return (femu_mut_slice_t){0};
  uint8_t *key = malloc(total);
  if (key == NULL) return (femu_mut_slice_t){0};
  memcpy(key, queue, head);
  memcpy(key + head, prefix, path);
  if (suffix.len != 0U) memcpy(key + head + path, suffix.ptr, suffix.len);
  return (femu_mut_slice_t){key, total};
}

static inline femu_slice_t femu_fn_task_key_view(femu_mut_slice_t key) {
  return femu_slice_from_bytes(key.ptr, key.len);
}

static inline femu_slice_t femu_fn_task_key_name(femu_mut_slice_t key) {
  size_t end = femu_fn_task_queue_end(key.ptr, key.len);
  if (end == key.len) return (femu_slice_t){0};
  size_t start = end + 1U;
  return femu_slice_from_bytes(key.ptr + start, key.len - start);
}

static inline femu_slice_t femu_fn_task_leaf(femu_slice_t name) {
  if (name.len == 0U) return name;
  size_t start = femu_fn_task_leaf_offset(name.ptr, name.len);
  return femu_slice_from_bytes(name.ptr + start, name.len - start);
}
#endif
#endif
