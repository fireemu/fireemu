#ifndef FEMU_SVC_FRAME_H
#define FEMU_SVC_FRAME_H

#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Copy between separate byte arrays. Offsets are relative to their complete arrays so no new pointer provenance is required. */
static inline void femu_svc_frame_copy(_array uint8_t *dst, size_t at, _array const uint8_t *src, size_t from, size_t width)
  _requires(at <= dst._length && width <= dst._length - at && from <= src._length && width <= src._length - from)
  _ensures(dst._length == _old(dst._length))
  _ensures(_forall(size_t j, j < width ==> dst[at + j] == src[from + j]))
  _ensures(_forall(size_t j, (j < at || (at + width <= j && j < dst._length)) ==> dst[j] == _old(dst[j])))
{
  size_t i = 0U;
  while (i < width)
    _invariant(i <= width && at <= dst._length && width <= dst._length - at && dst._length == _old(dst._length))
    _invariant(from <= src._length && width <= src._length - from)
    _invariant(_forall(size_t j, j < i ==> dst[at + j] == src[from + j]))
    _invariant(_forall(size_t j, (j < at || (at + i <= j && j < dst._length)) ==> dst[j] == _old(dst[j])))
    _decreases(width - i)
  {
    dst[at + i] = src[from + i];
    i++;
  }
}

/* A CEL document access borrows the slash-prefixed database path. Prepend exactly projects/ and the request project. */
static inline void femu_svc_lookup_name(_array uint8_t *out, _array const uint8_t *project, size_t np,
                                        _array const uint8_t *path, size_t nc)
  _requires(np <= project._length && nc <= path._length && (_specint)np + nc + 9 <= out._length)
  _ensures(out._length == _old(out._length))
  _ensures(out[0] == 112 && out[1] == 114 && out[2] == 111 && out[3] == 106 && out[4] == 101 &&
           out[5] == 99 && out[6] == 116 && out[7] == 115 && out[8] == 47)
  _ensures(_forall(size_t j, j < np ==> out[9 + j] == project[j]))
  _ensures(_forall(size_t j, j < nc ==> out[9 + np + j] == path[j]))
  _ensures(_forall(size_t j, (9 + np + nc <= j && j < out._length) ==> out[j] == _old(out[j])))
{
  out[0] = 'p';
  out[1] = 'r';
  out[2] = 'o';
  out[3] = 'j';
  out[4] = 'e';
  out[5] = 'c';
  out[6] = 't';
  out[7] = 's';
  out[8] = '/';
  femu_svc_frame_copy(out, 9U, project, 0U, np);
  femu_svc_frame_copy(out, 9U + np, path, 0U, nc);
}

/* FPB1 and FPB2 retain the host representation of the seconds and nanoseconds fields, without struct padding. */
static inline void femu_svc_write_stamp(_array uint8_t *header, size_t at, _array const uint8_t *sec, _array const uint8_t *ns)
  _requires((at == 4 || at == 16) && header._length >= 28 && sec._length >= 8 && ns._length >= 4)
  _ensures(_forall(size_t j, j < 8 ==> header[at + j] == sec[j]))
  _ensures(_forall(size_t j, j < 4 ==> header[at + 8 + j] == ns[j]))
  _ensures(_forall(size_t j, (j < at || (at + 12 <= j && j < header._length)) ==> header[j] == _old(header[j])))
{
  femu_svc_frame_copy(header, at, sec, 0U, 8U);
  femu_svc_frame_copy(header, at + 8U, ns, 0U, 4U);
}

static inline void femu_svc_read_stamp(_array const uint8_t *header, size_t at, _array uint8_t *sec, _array uint8_t *ns)
  _requires((at == 4 || at == 16) && header._length >= 28 && sec._length == 8 && ns._length == 4)
  _ensures(_forall(size_t j, j < 8 ==> sec[j] == header[at + j]))
  _ensures(_forall(size_t j, j < 4 ==> ns[j] == header[at + 8 + j]))
{
  femu_svc_frame_copy(sec, 0U, header, at, 8U);
  femu_svc_frame_copy(ns, 0U, header, at + 8U, 4U);
}

/* Each present field contributes a tag and exactly eight bytes. Omitting latitude moves longitude to the first slot. */
static inline size_t femu_svc_point_payload(_array uint8_t *out, uint32_t mask, _array const uint8_t *lat, _array const uint8_t *lng)
  _requires(out._length >= 18 && lat._length >= 8 && lng._length >= 8 && mask < 4)
  _ensures(return == (mask == 0 ? 0 : mask == 3 ? 18 : 9))
  _ensures(mask % 2 == 1 ==> out[0] == 9 && _forall(size_t j, j < 8 ==> out[1 + j] == lat[j]))
  _ensures(mask >= 2 ==> out[return - 9] == 17 && _forall(size_t j, j < 8 ==> out[return - 8 + j] == lng[j]))
  _ensures(_forall(size_t j, (return <= j && j < out._length) ==> out[j] == _old(out[j])))
{
  size_t p = 0U;
  if (mask % 2U == 1U) {
    out[0] = 9U;
    femu_svc_frame_copy(out, 1U, lat, 0U, 8U);
    p = 9U;
  }
  if (mask >= 2U) {
    out[p] = 17U;
    femu_svc_frame_copy(out, p + 1U, lng, 0U, 8U);
    p += 9U;
  }
  return p;
}

/* Assemble the optional protobuf Timestamp fields. A zero length denotes an omitted default, never a bare tag. */
static inline size_t femu_svc_time_payload(_array uint8_t *out, _array const uint8_t *seconds, size_t sec,
                                          _array const uint8_t *nanos, size_t ns)
  _requires(out._length >= 22 && sec <= 10 && ns <= 10 && sec <= seconds._length && ns <= nanos._length)
  _ensures(return == (sec == 0 ? 0 : sec + 1) + (ns == 0 ? 0 : ns + 1))
  _ensures(return <= 22)
  _ensures(sec > 0 ==> out[0] == 8 && _forall(size_t j, j < sec ==> out[1 + j] == seconds[j]))
  _ensures(ns > 0 ==> out[return - ns - 1] == 16 && _forall(size_t j, j < ns ==> out[return - ns + j] == nanos[j]))
  _ensures(_forall(size_t j, (return <= j && j < out._length) ==> out[j] == _old(out[j])))
{
  size_t p = 0U;
  if (sec > 0U) {
    out[0] = 8U;
    femu_svc_frame_copy(out, 1U, seconds, 0U, sec);
    p = sec + 1U;
  }
  if (ns > 0U) {
    out[p] = 16U;
    femu_svc_frame_copy(out, p + 1U, nanos, 0U, ns);
    p += ns + 1U;
  }
  return p;
}

#endif
