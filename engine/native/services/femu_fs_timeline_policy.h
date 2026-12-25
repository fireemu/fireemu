#ifndef FEMU_FS_TIMELINE_POLICY_H
#define FEMU_FS_TIMELINE_POLICY_H

#include "femu_clock.h"
#include "pal.h"

/* All deadlines and logical instants use a signed upper limb and an unsigned lower limb. */
#define FEMU_FS_BEFORE(ah, al, bh, bl) ((ah) < (bh) || ((ah) == (bh) && (al) < (bl)))

static inline femu_i128_t fs_timeline_now(bool committed, femu_i128_t commit, femu_i128_t now)
  _ensures(!committed ==> (return.hi == now.hi && return.lo == now.lo))
  _ensures(committed && FEMU_FS_BEFORE(now.hi, now.lo, commit.hi, commit.lo) ==>
           (return.hi == commit.hi && return.lo == commit.lo))
  _ensures(committed && !FEMU_FS_BEFORE(now.hi, now.lo, commit.hi, commit.lo) ==>
           (return.hi == now.hi && return.lo == now.lo))
{
  if (committed && (now.hi < commit.hi || (now.hi == commit.hi && now.lo < commit.lo))) return commit;
  return now;
}

static inline femu_i128_t fs_timeline_rewound(femu_i128_t value, femu_i128_t now, femu_i128_t replacement)
  _ensures(FEMU_FS_BEFORE(now.hi, now.lo, value.hi, value.lo) ==>
           (return.hi == replacement.hi && return.lo == replacement.lo))
  _ensures(!FEMU_FS_BEFORE(now.hi, now.lo, value.hi, value.lo) ==>
           (return.hi == value.hi && return.lo == value.lo))
{
  if (FEMU_FS_BEFORE(now.hi, now.lo, value.hi, value.lo)) return replacement;
  return value;
}

static inline void fs_note_request_time(bool *known, femu_i128_t *first, femu_i128_t now)
  _ensures(*known)
  _ensures((!_old(*known) || FEMU_FS_BEFORE(now.hi, now.lo, _old(first->hi), _old(first->lo))) ==>
           (first->hi == now.hi && first->lo == now.lo))
  _ensures((_old(*known) && !FEMU_FS_BEFORE(now.hi, now.lo, _old(first->hi), _old(first->lo))) ==>
           (first->hi == _old(first->hi) && first->lo == _old(first->lo)))
{
  if (!*known || now.hi < first->hi || (now.hi == first->hi && now.lo < first->lo)) {
    *first = now;
    *known = true;
  }
}

#undef FEMU_FS_BEFORE
#endif
