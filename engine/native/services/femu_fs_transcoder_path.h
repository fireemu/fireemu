#ifndef FEMU_FS_TRANSCODER_PATH_H
#define FEMU_FS_TRANSCODER_PATH_H

#include "femu_arena.h"
#include "femu_slice.h"
#include "femu_fs_transcoder_rules.h"

/* Path entries borrow their field names. A push never follows those pointers. */
typedef struct _plain {
  const char *field; /* NULL: an index (or a map entry when `entry`) */
  size_t index;
  bool entry;
} fs_tc_segment_t;

typedef struct _plain {
  femu_arena_t *arena;
  fs_tc_segment_t path[FS_TC_MAX_PATH];
  size_t depth;
  femu_slice_t fields[FS_TC_MAX_VIOLATIONS];
  femu_slice_t descriptions[FS_TC_MAX_VIOLATIONS];
  size_t count;
  bool oom;
} fs_tc_checker_t;

static inline bool fs_tc_push(fs_tc_checker_t *c, _plain const char *field, size_t index, bool entry)
  _ensures(return == (_old(c->depth) < 256))
  _ensures(c->count == _old(c->count) && (return ==> c->oom == _old(c->oom)))
  _ensures(return ==> c->depth == _old(c->depth) + 1 && c->depth <= 256)
  _ensures(!return ==> c->depth == _old(c->depth) && c->oom)
  _ensures(return ==> c->path[_old(c->depth)].index == index && c->path[_old(c->depth)].entry == entry)
  _ensures(return ==> c->path[_old(c->depth)].field == field)
{
  size_t slot = c->depth;
  size_t next;
  if (!femu_fs_tc_push_depth(slot, &next)) {
    c->oom = true; /* deeper than the JSON parser lets a body be */
    return false;
  }
  c->path[slot].field = field;
  c->path[slot].index = index;
  c->path[slot].entry = entry;
  c->depth = next;
  return true;
}

#endif
