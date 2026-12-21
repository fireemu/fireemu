#ifndef FEMU_OIDC_REFRESH_BUDGET_H
#define FEMU_OIDC_REFRESH_BUDGET_H

#include <stdbool.h>
#include <stdint.h>

#include "pal.h"
#include "femu_svc_ascii.h"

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

/* Decode the wire's unsigned representation of a signed Unix second without an out-of-range cast: the two's
 * complement reading of the 64 bits. */
static inline int64_t femu_oidc_refresh_auth_time(uint64_t bits)
  _ensures((_specint)bits <= 9223372036854775807 ==> (_specint)return == (_specint)bits)
  _ensures((_specint)bits > 9223372036854775807 ==> (_specint)return == (_specint)bits - 18446744073709551616)
{
  if (bits <= 9223372036854775807ULL) return (int64_t)bits;
  return -1 - (int64_t)(18446744073709551615ULL - bits);
}

/* Field `part` (0 to 4) of a refresh capability runs from `begin` to `end`, the first dot at or after `begin` or the
 * end of the token: it is there and nonempty, and the last field, alone, ends the token. */
static inline bool femu_oidc_refresh_field_ok(uint32_t part, size_t begin, size_t end, size_t len)
  _ensures(return == (begin < len && begin != end && ((part == 4) == (end == len))))
{
  if (begin >= len) return false;
  if ((part == 4U) != (end == len)) return false;
  return begin != end;
}

#ifndef C2PULSE
#include "femu_slice.h"

#define FEMU_OIDC_REFRESH_PREFIX_BYTES 4U
#define FEMU_OIDC_REFRESH_WIRE_BYTES 2048U


/* Split the five nonempty fields of a recognized or1. capability, returning borrowed slices. The search and the
 * judgement of each field are the proved kernels above. */
static inline bool femu_oidc_refresh_split(femu_slice_t token, femu_slice_t parts[5]) {
  if (token.len > FEMU_OIDC_REFRESH_WIRE_BYTES) return false;
  size_t begin = FEMU_OIDC_REFRESH_PREFIX_BYTES;
  for (uint32_t part = 0U; part < 5U; part++) {
    size_t end = begin < token.len ? femu_svc_find(token.ptr, begin, token.len, (uint8_t)'.') : begin;
    if (!femu_oidc_refresh_field_ok(part, begin, end, token.len)) return false;
    parts[part] = femu_slice_from_bytes(token.ptr + begin, end - begin);
    begin = end + 1U;
  }
  return true;
}
#endif

#endif
