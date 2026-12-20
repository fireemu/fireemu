#ifndef FEMU_AUTHCFG_JSON_RULES_H
#define FEMU_AUTHCFG_JSON_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Reserve a spare slot for an insertion, including the initially empty object. Zero denotes overflow. */
static inline size_t femu_authcfg_array_bytes(size_t count, size_t width, size_t limit)
  _ensures((return == 0) == (width == 0 || count >= limit / width))
  _ensures(return != 0 ==> ((_specint)return == ((_specint)count + 1) * (_specint)width && return <= limit))
{
  if (width == 0U || count >= limit / width) return 0U;
  return (count + 1U) * width;
}

/* Space for a concatenation and its suffix. The suffix includes the final NUL. */
static inline size_t femu_authcfg_text_bytes(size_t a, size_t b, size_t suffix, size_t limit)
  _requires(suffix > 0)
  _ensures((_specint)a + (_specint)b + (_specint)suffix > (_specint)limit ==> return == 0)
  _ensures((_specint)a + (_specint)b + (_specint)suffix <= (_specint)limit ==>
           (_specint)return == (_specint)a + (_specint)b + (_specint)suffix)
{
  if (suffix > limit || a > limit - suffix || b > limit - suffix - a) return 0U;
  return a + b + suffix;
}

/* Merge a single edit into the ordered members. On equality a replacement keeps the original key. */
typedef struct {
  bool placed;
  bool write;
  bool retain;
} femu_authcfg_edit_t;

static inline femu_authcfg_edit_t femu_authcfg_member_edit(int32_t order, bool placed, bool present)
  _ensures(return.placed == (placed || order >= 0))
  _ensures(return.write == (present && (order == 0 || (!placed && order > 0))))
  _ensures(return.retain == (order != 0))
  _ensures((return.write && return.retain) ==> (!placed && return.placed && order > 0))
{
  femu_authcfg_edit_t edit = {placed, false, true};
  if (order == 0) {
    edit.placed = true;
    edit.write = present;
    edit.retain = false;
  } else if (order > 0 && !placed) {
    edit.placed = true;
    edit.write = present;
  }
  return edit;
}

typedef enum { FEMU_AUTHCFG_KEEP = 0, FEMU_AUTHCFG_INVALID, FEMU_AUTHCFG_SET, FEMU_AUTHCFG_DESCEND } femu_authcfg_put_t;

/* An empty path is a no-op even when its root is not an object. */
static inline femu_authcfg_put_t femu_authcfg_put_action(size_t count, bool object)
  _ensures(return == (count == 0 ? 0 : (!object ? 1 : (count == 1 ? 2 : 3))))
  _ensures(return == 3 ==> count > 1)
{
  if (count == 0U) return FEMU_AUTHCFG_KEEP;
  if (!object) return FEMU_AUTHCFG_INVALID;
  if (count == 1U) return FEMU_AUTHCFG_SET;
  return FEMU_AUTHCFG_DESCEND;
}

typedef enum { FEMU_AUTHCFG_EMPTY = 0, FEMU_AUTHCFG_SCALAR, FEMU_AUTHCFG_LIST, FEMU_AUTHCFG_MAP } femu_authcfg_content_t;

/* JSON null and empty collections contain no non-null leaves. Scalars include false, zero and the empty string. */
static inline femu_authcfg_content_t femu_authcfg_content(uint32_t kind, size_t count)
  _ensures(return == (kind == 0 || ((kind == 5 || kind == 6) && count == 0) ? 0 :
                      (kind == 5 ? 2 : (kind == 6 ? 3 : 1))))
{
  if (kind == 0U) return FEMU_AUTHCFG_EMPTY;
  if (kind == 5U || kind == 6U) {
    if (count == 0U) return FEMU_AUTHCFG_EMPTY;
    return kind == 5U ? FEMU_AUTHCFG_LIST : FEMU_AUTHCFG_MAP;
  }
  return FEMU_AUTHCFG_SCALAR;
}

/* The two projections discard different object members. A false boolean in an array remains a list element. */
static inline bool femu_authcfg_skip_member(bool lists, uint32_t kind, bool value, size_t count)
  _ensures(return == (lists ? (kind == 5 && count == 0) : (kind == 1 && !value)))
{
  if (lists) return kind == 5U && count == 0U;
  return kind == 1U && !value;
}

#endif
