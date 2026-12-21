#ifndef FEMU_STORAGE_VERSION_RULES_H
#define FEMU_STORAGE_VERSION_RULES_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A stored boolean has three states. The absent state must not turn into an explicit false. */
static inline int vs_tri(bool specified, bool value)
  _ensures(return == (!specified ? -1 : value ? 1 : 0))
{
  if (!specified) return -1;
  return value ? 1 : 0;
}

static inline bool vs_bucket_known(int versioning, int uniform_access)
  _ensures(return == (versioning >= 0 || uniform_access >= 0))
{
  return versioning >= 0 || uniform_access >= 0;
}

/* The stored metageneration must be positive. Missing or noninteger fields arrive as zero. */
static inline uint64_t vs_metageneration(int64_t stored)
  _ensures((_specint)return == (stored > 0 ? (_specint)stored : 1))
{
  return stored > 0 ? (uint64_t)stored : 1U;
}

/* Zero denotes an unrepresentable initial allocation. Every caller reserves a nonempty fixed prefix. */
static inline size_t vs_key_capacity(size_t bucket, size_t name, size_t fixed, size_t limit)
  _requires(fixed > 0)
  _ensures((_specint)return == ((_specint)bucket + (_specint)name + (_specint)fixed <= (_specint)limit ?
                                 (_specint)bucket + (_specint)name + (_specint)fixed : 0))
{
  if (fixed > limit || bucket > limit - fixed) return 0U;
  size_t prefix = fixed + bucket;
  return name <= limit - prefix ? prefix + name : 0U;
}

/* A removal of a missing label is a no-op. Only an insertion can require the two arrays to grow. */
enum { VS_UNCHANGED, VS_REMOVE, VS_UPDATE, VS_INSERT, VS_GROW };
static inline int vs_label_action(bool remove, bool present, size_t count, size_t capacity)
  _ensures(return == (remove ? (present ? 1 : 0) : present ? 2 : count == capacity ? 4 : 3))
{
  if (remove) return present ? VS_REMOVE : VS_UNCHANGED;
  if (present) return VS_UPDATE;
  return count == capacity ? VS_GROW : VS_INSERT;
}

/* The caller gives the smallest capacity bound among all arrays grown together. */
static inline size_t vs_grown(size_t capacity, size_t initial, size_t limit)
  _requires(initial > 0)
  _ensures((_specint)return == (capacity == 0 ? (initial <= limit ? (_specint)initial : 0) :
                                 2 * (_specint)capacity <= (_specint)limit ? 2 * (_specint)capacity : 0))
  _ensures(return == 0 || (capacity < return && return <= limit))
{
  if (capacity == 0U) return initial <= limit ? initial : 0U;
  return capacity > limit / 2U ? 0U : capacity * 2U;
}

/* In the open-addressing table zero is vacant. Occupied positions are stored one-based. */
static inline size_t vs_mask_index(size_t slot, size_t count)
  _ensures(return == (slot > 0 && slot <= count ? slot - 1 : count))
  _ensures(return <= count)
{
  if (slot == 0U || slot > count) return count;
  return slot - 1U;
}

/* The first slash or opening parenthesis ends the selector's name. */
static inline size_t vs_name_end(_array const uint8_t *text, size_t length)
  _requires(length <= text._length)
  _ensures(return <= length)
  _ensures(return < length ==> (text[return] == 47 || text[return] == 40))
  _ensures(_forall(size_t k, k < return ==> (text[k] != 47 && text[k] != 40)))
{
  size_t i = 0U;
  while (i < length)
    _invariant(i <= length && length <= text._length)
    _invariant(_forall(size_t k, k < i ==> (text[k] != 47 && text[k] != 40)))
    _decreases(length - i)
  {
    uint8_t c = text[i];
    if (c == '/' || c == '(') return i;
    i++;
  }
  return length;
}

/* A parenthesized group loses at most one trailing ')', even for malformed input. */
static inline size_t vs_group_length(_array const uint8_t *text, size_t length)
  _requires(length <= text._length)
  _ensures(return == (length > 0 && text[length - 1] == 41 ? length - 1 : length))
{
  if (length > 0U && text[length - 1U] == ')') return length - 1U;
  return length;
}

/* The first whole-field selection wins over all later partial selections. */
enum { VS_KEEP, VS_CREATE_CHILD, VS_REUSE_CHILD };
static inline int vs_child_action(bool present, bool has_child)
  _ensures(return == (!present ? 1 : has_child ? 2 : 0))
{
  if (!present) return VS_CREATE_CHILD;
  return has_child ? VS_REUSE_CHILD : VS_KEEP;
}

/* Once the request exceeds the selector depth limit, keep the remainder unchanged. */
enum { VS_COPY_VALUE, VS_PROJECT_ARRAY, VS_PROJECT_OBJECT };
static inline int vs_projection(unsigned depth, int kind)
  _ensures(return == (depth > 64 ? 0 : kind == 5 ? 1 : kind == 6 ? 2 : 0))
{
  if (depth > 64U) return VS_COPY_VALUE;
  if (kind == 5) return VS_PROJECT_ARRAY;
  if (kind == 6) return VS_PROJECT_OBJECT;
  return VS_COPY_VALUE;
}

/* Resolve an exact selector before the wildcard. Zero omits the member. */
static inline int vs_selection(bool exact, bool wildcard)
  _ensures(return == (exact ? 1 : wildcard ? 2 : 0))
{
  if (exact) return 1;
  return wildcard ? 2 : 0;
}

/* The random polynomial base must be strictly between 1 and the prime. */
static inline uint64_t vs_hash_base(uint64_t seed)
  _ensures(return == (seed % 2147483647 < 2 ? 131 : seed % 2147483647))
  _ensures(return >= 2 && return < 2147483647)
{
  uint64_t base = seed % 2147483647U;
  return base < 2U ? 131U : base;
}
#endif
