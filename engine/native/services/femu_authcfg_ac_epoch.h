#ifndef FEMU_AUTHCFG_AC_EPOCH_H
#define FEMU_AUTHCFG_AC_EPOCH_H

#include "femu_appcheck.h"
#include "pal.h"

#define AC_EPOCH_BYTES 16U

typedef struct {
  char id[FEMU_APPCHECK_MAX_PROJECT_ID_BYTES + 1U];
  uint8_t id_len;
  char number[FEMU_APPCHECK_MAX_PROJECT_NUMBER_BYTES + 1U];
  uint8_t epoch[AC_EPOCH_BYTES]; /* Session epoch: rotated by reset and restore */
  uint64_t jti_counter;          /* Per epoch */
  uint64_t generation;           /* Non-secret policy generation */
} ac_project_t;

/* Starting a new epoch resets its counter and advances the unsigned generation modulo 2^64. */
static inline void ac_install_project_epoch(ac_project_t *project, _array const uint8_t *fresh)
  _requires(fresh._length >= 16)
  _ensures(project->jti_counter == 0)
  _ensures(project->generation == (_old(project->generation) == 18446744073709551615 ? 0 : _old(project->generation) + 1))
  _ensures(_forall(size_t k, k < 16 ==> project->epoch[k] == fresh[k]))
  _ensures(project->id_len == _old(project->id_len))
  _ensures(_forall(size_t k, k < 64 ==> project->id[k] == _old(project->id[k])))
  _ensures(_forall(size_t k, k < 33 ==> project->number[k] == _old(project->number[k])))
{
  size_t i = 0U;
  while (i < AC_EPOCH_BYTES)
    _invariant(i <= 16 && 16 <= fresh._length)
    _invariant(project->generation == _old(project->generation) && project->id_len == _old(project->id_len))
    _invariant(_forall(size_t k, k < i ==> project->epoch[k] == fresh[k]))
    _invariant(_forall(size_t k, k < 64 ==> project->id[k] == _old(project->id[k])))
    _invariant(_forall(size_t k, k < 33 ==> project->number[k] == _old(project->number[k])))
    _decreases(16 - i)
  {
    project->epoch[i] = fresh[i];
    i++;
  }
  project->jti_counter = 0U;
  project->generation = project->generation == UINT64_MAX ? 0U : project->generation + 1U;
}

#endif
