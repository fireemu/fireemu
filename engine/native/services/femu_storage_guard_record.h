#ifndef FEMU_STORAGE_GUARD_RECORD_H
#define FEMU_STORAGE_GUARD_RECORD_H
#include "femu_storage_record.h"
#include "femu_storage_conditions.h"

typedef struct {
  bool has_gen_match, has_meta_match, has_gen_not_match, has_meta_not_match;
  uint64_t gen_match, meta_match, gen_not_match, meta_not_match;
} se_pre_t;

typedef enum { SE_PRE_OK, SE_PRE_NOT_MODIFIED, SE_PRE_FAILED } se_pre_outcome_t;

_Static_assert(SE_PRE_OK == 0 && SE_PRE_NOT_MODIFIED == 1 && SE_PRE_FAILED == 2, "Storage guard outcomes");

/* A missing object satisfies only a zero generation match. For a live object a failed match takes precedence over a not-match. */
static inline se_pre_outcome_t se_pre_check(const se_pre_t *p, _nullable _array const se_obj_meta_t *m)
  _requires(m == NULL || m._length >= 1)
  _ensures(m == NULL ==> return == (((!p->has_gen_match || p->gen_match == 0) && !p->has_meta_match &&
                                     !p->has_gen_not_match && !p->has_meta_not_match) ? 0 : 2))
  _ensures(m != NULL ==> return == (((p->has_gen_match && m[0].generation != p->gen_match) ||
                                     (p->has_meta_match && m[0].metageneration != p->meta_match)) ? 2 :
                                    ((p->has_gen_not_match && m[0].generation == p->gen_not_match) ||
                                     (p->has_meta_not_match && m[0].metageneration == p->meta_not_match)) ? 1 : 0))
{
  uint64_t generation = 0U, meta = 0U;
  if (m != NULL) {
    generation = m[0].generation;
    meta = m[0].metageneration;
  }
  return (se_pre_outcome_t)femu_storage_precondition(m != NULL, generation, meta, p->has_gen_match, p->gen_match,
      p->has_meta_match, p->meta_match, p->has_gen_not_match, p->gen_not_match, p->has_meta_not_match, p->meta_not_match);
}

#endif
