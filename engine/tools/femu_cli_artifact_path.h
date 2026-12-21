#ifndef FEMU_CLI_ARTIFACT_PATH_H
#define FEMU_CLI_ARTIFACT_PATH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_cli_artifact_io.h"
#include "femu_fs_ids.h"

/* On Windows, convert backslashes in the copied path without touching its terminator. */
static inline void artifact_normalize(_array uint8_t *text, size_t len)
  _requires(len <= text._length)
  _ensures(_forall(size_t k, k < len ==> text[k] == (_old(text[k]) == 92 ? 47 : _old(text[k]))))
  _ensures(_forall(size_t k, (len <= k && k < text._length) ==> text[k] == _old(text[k])))
{
  size_t i = 0;
  while (i < len)
    _invariant(i <= len && len <= text._length)
    _invariant(_forall(size_t k, k < i ==> text[k] == (_old(text[k]) == 92 ? 47 : _old(text[k]))))
    _invariant(_forall(size_t k, (i <= k && k < text._length) ==> text[k] == _old(text[k])))
    _decreases(len - i)
  {
    uint8_t c = text[i];
    text[i] = c == '\\' ? '/' : c;
    ++i;
  }
}

/* Return the width of an ASCII drive prefix, including its slash when present. */
static inline size_t artifact_drive(_array const uint8_t *text, size_t len)
  _requires(len <= text._length)
  _ensures(return == (len >= 2 && ((text[0] >= 65 && text[0] <= 90) || (text[0] >= 97 && text[0] <= 122)) &&
                      text[1] == 58 ? (len >= 3 && text[2] == 47 ? 3 : 2) : 0))
  _ensures(return <= len)
{
  if (len < 2 || text[1] != ':') return 0;
  uint8_t c = text[0];
  if ((c < 'A' || c > 'Z') && (c < 'a' || c > 'z')) return 0;
  return len >= 3 && text[2] == '/' ? 3 : 2;
}

/* Stop before the trailing slashes, retaining "/" or the three bytes of a Windows root. */
static inline size_t artifact_trim(_array const uint8_t *text, size_t len, size_t root)
  _requires(len <= text._length)
  _ensures(return <= len && return >= (root < len ? root : len))
  _ensures(return > root ==> text[return - 1] != 47)
  _ensures(_forall(size_t k, (return <= k && k < len) ==> text[k] == 47))
{
  size_t end = len;
  while (end > root)
    _invariant(end <= len && len <= text._length && end >= (root < len ? root : len))
    _invariant(_forall(size_t k, (end <= k && k < len) ==> text[k] == 47))
    _decreases(end)
  {
    if (text[end - 1] != '/') return end;
    --end;
  }
  return end;
}

static inline bool artifact_leaf(_array const uint8_t *name, size_t len, size_t limit)
  _requires(len <= name._length)
  _ensures(return == (len != 0 && len <= limit && !(len == 1 && name[0] == 46) &&
                      !(len == 2 && name[0] == 46 && name[1] == 46)))
{
  if (len == 0 || len > limit) return false;
  return !femu_fs_dot_name(name, len);
}

static inline size_t artifact_parent_end(size_t leaf_start, bool drive)
  _ensures(return == (leaf_start <= 1 || (drive && leaf_start == 3) ? leaf_start : leaf_start - 1))
  _ensures(return <= leaf_start)
{
  if (leaf_start <= 1 || (drive && leaf_start == 3)) return leaf_start;
  return leaf_start - 1;
}

/* Import prepends a component and always reserves separator space. Export appends and inserts a separator only when needed. */
static inline bool artifact_missing_span(size_t used, size_t component, size_t capacity, bool prepend,
                                          _out size_t *offset)
  _ensures(return == ((_specint)used + (_specint)component + (used != 0 || prepend ? 1 : 0) < capacity))
  _ensures((_specint)*offset == (return ? (prepend ? (_specint)component : (_specint)used) + (used != 0 ? 1 : 0) : 0))
  _ensures(return ==> (_specint)*offset + (prepend ? (_specint)used : (_specint)component) < capacity)
{
  *offset = 0;
  if (used >= capacity || component >= capacity - used) return false;
  if ((used || prepend) && capacity - used - component <= 1) return false;
  *offset = (prepend ? component : used) + (used ? 1 : 0);
  return true;
}

enum { ART_PROPAGATE, ART_INVALID_PARENT, ART_APPEND_PARENT };

/* Never invent missing directories inside a link expansion or after a failed lookup other than ENOENT. */
static inline uint32_t artifact_unresolved(bool original, bool pending, bool absent, bool parent)
  _ensures(return == (!original || (!pending && !absent) ? 0 : (parent ? 1 : 2)))
{
  if (!original || (!pending && !absent)) return ART_PROPAGATE;
  return parent ? ART_INVALID_PARENT : ART_APPEND_PARENT;
}

/* For a link's original suffix, skip both repeated separators and complete "./" components before checking for "..". */
#define FEMU_ART_SKIP(s, len, i, dots) ((s)[i] == 47 || ((dots) && (s)[i] == 46 && i + 1 < (len) && (s)[i + 1] == 47))

static inline size_t artifact_skip(_array const uint8_t *text, size_t len, bool dots)
  _requires(len <= text._length)
  _ensures(return <= len)
  _ensures(return < len ==> !FEMU_ART_SKIP(text, len, return, dots))
  _ensures(_forall(size_t k, k < return ==> FEMU_ART_SKIP(text, len, k, dots)))
{
  size_t i = 0;
  while (i < len)
    _invariant(i <= len && len <= text._length)
    _invariant(_forall(size_t k, k < i ==> FEMU_ART_SKIP(text, len, k, dots)))
    _decreases(len - i)
  {
    if (text[i] != '/' && !(dots && text[i] == '.' && i + 1 < len && text[i + 1] == '/')) return i;
    ++i;
  }
  return i;
}

#undef FEMU_ART_SKIP

/* The target is followed by a slash and a terminated tail. Preserve the marker for the original, creatable suffix. */
static inline bool artifact_link_layout(size_t target, size_t tail, size_t gap, size_t capacity, _out size_t *origin)
  _ensures(return == (target > 0 && gap <= tail && (_specint)target + (_specint)tail + 2 <= capacity))
  _ensures((_specint)*origin == (return ? (_specint)target + 1 + (_specint)gap : 0))
  _ensures(return ==> *origin < capacity && target < *origin && (_specint)target + (_specint)tail + 1 < capacity)
{
  *origin = 0;
  if (!target || gap > tail || target >= capacity || tail >= capacity - target) return false;
  if (capacity - target - tail < 2) return false;
  *origin = target + 1 + gap;
  return true;
}

/* The first separator may coincide with the end of the string. Consume it only if present. */
static inline bool artifact_next_part(size_t len, size_t slash, size_t limit, _out size_t *next)
  _ensures(return == (slash != 0 && slash <= limit && slash <= len))
  _ensures(*next == (return ? (slash < len ? slash + 1 : slash) : 0))
  _ensures(return ==> 0 < *next && *next <= len)
{
  *next = 0;
  if (!slash || slash > limit || slash > len) return false;
  *next = slash < len ? slash + 1 : slash;
  return true;
}

/* Reject the filesystem root and a component-aligned prefix of the working directory, including the directory itself. */
static inline bool artifact_ancestor(_array const uint8_t *path, size_t len, _array const uint8_t *current, size_t size)
  _requires(len <= path._length && size <= current._length)
  _ensures(return == ((len == 1 && path[0] == 47) ||
                      (len <= size && (len == size || current[len] == 47) &&
                       _forall(size_t k, k < len ==> current[k] == path[k]))))
{
  if (len == 1 && path[0] == '/') return true;
  if (len > size || (len < size && current[len] != '/')) return false;
  return artifact_name_matches(current, size, path, len, false);
}

#endif
