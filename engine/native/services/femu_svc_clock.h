#ifndef FEMU_SVC_CLOCK_H
#define FEMU_SVC_CLOCK_H

#include "femu_clock.h"
#include "femu_order_key.h"
#include "femu_svc_buffer.h"

/* Divide one base-2^32 limb with the previous subsecond remainder. The quotient fits in a limb. */
static inline uint32_t femu_svc_seconds_limb(uint32_t remainder, uint32_t limb, _out uint32_t *next)
  _requires(remainder < 1000000000)
  _ensures(*next < 1000000000)
  _ensures((_specint)return * 1000000000 + *next == (_specint)remainder * 4294967296 + limb)
{
  uint64_t value = (uint64_t)remainder * 4294967296ULL + limb;
  *next = (uint32_t)(value % 1000000000U);
  return (uint32_t)(value / 1000000000U);
}

/* The API stores the low 64 bits of a signed seconds count even outside the RFC 3339 date range. */
static inline int64_t femu_svc_seconds_signed(uint32_t high, uint32_t low)
  _ensures((_specint)return + (return < 0 ? 18446744073709551616 : 0) == (_specint)high * 4294967296 + low)
{
  uint64_t raw = (uint64_t)high * 4294967296ULL + low;
  if (raw <= (uint64_t)INT64_MAX) return (int64_t)raw;
  return -(int64_t)(UINT64_MAX - raw) - 1;
}

/* Divide the signed high word first. Its quotient is a multiple of 2^64 seconds, so only its Euclidean remainder enters the low word. */
static inline femu_timestamp_t femu_svc_instant_parts(femu_i128_t now)
  _ensures(return.nanos < 1000000000)
  _ensures(((_specint)now.hi * 18446744073709551616 + now.lo -
            ((_specint)return.seconds * 1000000000 + return.nanos)) % 18446744073709551616000000000 == 0)
{
  int32_t carry;
  uint32_t rem = femu_svc_time_remainder((int32_t)(now.hi % 1000000000LL), &carry);
  uint32_t high = femu_svc_seconds_limb(rem, (uint32_t)(now.lo / 4294967296ULL), &rem);
  uint32_t low = femu_svc_seconds_limb(rem, (uint32_t)(now.lo % 4294967296ULL), &rem);
  femu_timestamp_t ts;
  ts.seconds = femu_svc_seconds_signed(high, low);
  ts.nanos = rem;
  return ts;
}

#endif
