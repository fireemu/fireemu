#ifndef FEMU_TX_PAL_H
#define FEMU_TX_PAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* --- C-with-PAL Verified Transaction Token, Aggregation `upTo`, & `findNearest` Kernels --- */

/* Pack a 64-bit unsigned integer into 8 big-endian bytes (`token[0..8]`, `token[16..24]`).
 * Exact bit-vector roundtrip `unpack(pack(v)) == v` across all 2^64 inputs is proved in
 * `verification/smt/verify_tx_agg_equiv.smt2` and `verification/cbmc/verify_tx_agg.c`; PAL proves
 * separation-logic array bounds safety and zero preservation. */
static inline void femu_tx_pack_u64_be(_array uint8_t *dst, uint64_t val)
  _requires(dst._length == 8)
  _ensures(val == 0ULL ==> (dst[0] == 0U && dst[7] == 0U))
{
  dst[0] = (uint8_t)(val >> 56U);
  dst[1] = (uint8_t)(val >> 48U);
  dst[2] = (uint8_t)(val >> 40U);
  dst[3] = (uint8_t)(val >> 32U);
  dst[4] = (uint8_t)(val >> 24U);
  dst[5] = (uint8_t)(val >> 16U);
  dst[6] = (uint8_t)(val >> 8U);
  dst[7] = (uint8_t)(val);
}

/* Unpack 8 big-endian bytes into a 64-bit unsigned integer */
static inline uint64_t femu_tx_unpack_u64_be(_array const uint8_t *src)
  _requires(src._length == 8)
  _ensures((src[0] == 0U && src[1] == 0U && src[2] == 0U && src[3] == 0U &&
            src[4] == 0U && src[5] == 0U && src[6] == 0U && src[7] == 0U) ==> return == 0ULL)
{
  return (((uint64_t)src[0]) << 56U) +
         (((uint64_t)src[1]) << 48U) +
         (((uint64_t)src[2]) << 40U) +
         (((uint64_t)src[3]) << 32U) +
         (((uint64_t)src[4]) << 24U) +
         (((uint64_t)src[5]) << 16U) +
         (((uint64_t)src[6]) << 8U)  +
         ((uint64_t)src[7]);
}

/* An explicit zero cap makes a count independent of the matched rows. */
static inline bool femu_agg_is_zero_count(bool is_count, bool has_up_to, int64_t up_to)
  _ensures(return == (is_count && has_up_to && up_to == 0))
{
  return is_count && has_up_to && up_to == 0LL;
}

/* Clamp `COUNT` matched row count against optional `up_to >= 0` (`store.rs:6683`) */
static inline int64_t femu_agg_clamp_up_to(uint64_t matched, bool has_up_to, int64_t up_to)
  _requires(matched <= 9223372036854775807ULL && (!has_up_to || up_to >= 0LL))
  _ensures(return == (has_up_to && up_to < (int64_t)matched ? up_to : (int64_t)matched))
{
  int64_t m = (int64_t)matched;
  if (has_up_to && up_to < m) {
    return up_to;
  }
  return m;
}

/* Validate `StructuredQuery.FindNearest.limit` (`1..=1000`, `query.rs:505`) */
static inline bool femu_find_nearest_valid_limit(int64_t limit_val)
  _ensures(return == (limit_val >= 1LL && limit_val <= 1000LL))
{
  return limit_val >= 1LL && limit_val <= 1000LL;
}

/* Check transaction token incarnation against live `database_incarnation` (`local.rs:6031`) */
static inline bool femu_tx_incarnation_matches(uint64_t token_inc, uint64_t live_inc)
  _ensures(return == (token_inc == live_inc && live_inc >= 1ULL))
{
  return live_inc >= 1ULL && token_inc == live_inc;
}

#endif
