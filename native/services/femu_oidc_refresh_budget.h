#ifndef FEMU_OIDC_REFRESH_BUDGET_H
#define FEMU_OIDC_REFRESH_BUDGET_H

#include <stdbool.h>
#include <stdint.h>

#include "pal.h"

#define FEMU_OIDC_REFRESH_MAX_ROWS 16384ULL
#define FEMU_OIDC_REFRESH_MAX_BYTES 33554432ULL
#define FEMU_OIDC_REFRESH_MAX_RECORD_BYTES 524288ULL

/* Charge fixed-size index overhead together with the stored key and value. */
static inline bool femu_oidc_refresh_budget_fits(uint64_t rows, uint64_t charged, uint64_t next,
                                                uint64_t row_limit, uint64_t byte_limit)
  _ensures((return == (rows < row_limit && (_specint)charged + (_specint)next <= (_specint)byte_limit)))
{
  return rows < row_limit && charged <= byte_limit && next <= byte_limit - charged;
}

#ifndef C2PULSE
#include "femu_slice.h"

#define FEMU_OIDC_REFRESH_PREFIX_BYTES 4U
#define FEMU_OIDC_REFRESH_WIRE_BYTES 2048U

/* Decode the wire's unsigned representation of a signed Unix second without an out-of-range cast. */
static inline int64_t femu_oidc_refresh_auth_time(uint64_t bits) {
  return bits <= (uint64_t)INT64_MAX ? (int64_t)bits : -1 - (int64_t)(UINT64_MAX - bits);
}

/* Split the five nonempty fields of a recognized or1. capability, returning borrowed slices. */
static inline bool femu_oidc_refresh_split(femu_slice_t token, femu_slice_t parts[5]) {
  if (token.len > FEMU_OIDC_REFRESH_WIRE_BYTES) return false;
  size_t begin = FEMU_OIDC_REFRESH_PREFIX_BYTES;
  for (size_t part = 0U; part < 5U; part++) {
    if (begin >= token.len) return false;
    size_t end = begin;
    while (end < token.len && token.ptr[end] != '.') end++;
    if ((part == 4U) != (end == token.len)) return false;
    if (begin == end) return false;
    parts[part] = femu_slice_from_bytes(token.ptr + begin, end - begin);
    begin = end + 1U;
  }
  return true;
}
#endif

#endif
