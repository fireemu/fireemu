#ifndef FEMU_AUTHCFG_AC_CAPTURE_H
#define FEMU_AUTHCFG_AC_CAPTURE_H

#include "femu_authcfg_ac_storage.h"
#include "femu_auth_token_scan.h"

typedef enum {
  FEMU_AUTHCFG_AC_NO_CAPTURE,
  FEMU_AUTHCFG_AC_BAD_CAPTURE,
  FEMU_AUTHCFG_AC_CAPTURE
} femu_authcfg_ac_action_t;

/* Absent services have nothing to copy. Slots are zero based and named captures require a nonempty project ID. */
static inline femu_authcfg_ac_action_t femu_authcfg_ac_capture_action(bool active, bool named, size_t key)
  _ensures(return == (!active ? FEMU_AUTHCFG_AC_NO_CAPTURE :
           ((named ? key > 0 && key <= 63 : key < 16) ? FEMU_AUTHCFG_AC_CAPTURE : FEMU_AUTHCFG_AC_BAD_CAPTURE)))
{
  if (!active) return FEMU_AUTHCFG_AC_NO_CAPTURE;
  if (named ? key == 0U || key > 63U : key >= 16U) return FEMU_AUTHCFG_AC_BAD_CAPTURE;
  return FEMU_AUTHCFG_AC_CAPTURE;
}

typedef struct {
  bool valid;
  size_t name_bytes;
  size_t token_bytes;
} femu_authcfg_ac_copy_size_t;

/* Compute both allocations before copying a captured ID or its registrations. An empty list has no token allocation. */
static inline femu_authcfg_ac_copy_size_t femu_authcfg_ac_copy_size(size_t project, size_t id, size_t count, size_t width, size_t limit)
  _ensures(return.valid == (project <= 63 && id <= 256 && id < limit && count <= 128 &&
                            (count == 0 || (width > 0 && (_specint)count * (_specint)width <= (_specint)limit))))
  _ensures(return.valid ==> (return.name_bytes == id + 1 && return.name_bytes <= limit && return.token_bytes <= limit))
  _ensures(return.valid ==> (_specint)return.token_bytes == (_specint)count * (_specint)width)
  _ensures(!return.valid ==> (return.name_bytes == 0 && return.token_bytes == 0))
{
  femu_authcfg_ac_copy_size_t result = {false, 0U, 0U};
  if (project > 63U || id > 256U || id >= limit || count > 128U) return result;
  size_t bytes = femu_authcfg_ac_extent(count, width, limit);
  if (count != 0U && bytes == 0U) return result;
  result.valid = true;
  result.name_bytes = id + 1U;
  result.token_bytes = bytes;
  return result;
}

typedef struct {
  bool valid;
  bool copy;
  size_t next;
} femu_authcfg_ac_capture_step_t;

/* Both passes apply the same filter. A selected entry needs a free slot before the cursor may advance. */
static inline femu_authcfg_ac_capture_step_t femu_authcfg_ac_capture_step(bool named, _array const uint8_t *filter, size_t len,
                                                                        _array const uint8_t *project, size_t size, size_t used, size_t bound)
  _requires(len <= filter._length && size <= project._length)
  _ensures(return.copy == (!named || (len == size && _forall(size_t k, k < size ==> filter[k] == project[k]))))
  _ensures(return.valid == (used <= bound && (!return.copy || used < bound)))
  _ensures(return.next == (return.valid && return.copy ? used + 1 : used))
  _ensures(return.valid ==> return.next <= bound)
{
  bool copy = !named || femu_auth_text_is(filter, len, project, size);
  bool valid = copy ? used < bound : used <= bound;
  femu_authcfg_ac_capture_step_t step = {valid, copy, valid && copy ? used + 1U : used};
  return step;
}

#endif
