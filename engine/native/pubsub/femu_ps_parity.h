#ifndef FEMU_PS_PARITY_H
#define FEMU_PS_PARITY_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

static inline uint32_t femu_ps_escape_digits(uint8_t b)
  _ensures(return == (b == 117 ? 4 : (b == 120 ? 2 : 0)))
{
  if (b == 'u') return 4U;
  return b == 'x' ? 2U : 0U;
}

/* Invalid digits and isolated UTF-16 surrogates have no scalar value. */
static inline int femu_ps_escape_scalar(int a, int b, int c, int d)
  _requires(a >= -1 && a <= 15 && b >= -1 && b <= 15 && c >= -1 && c <= 15 && d >= -1 && d <= 15)
  _ensures(return == ((a < 0 || b < 0 || c < 0 || d < 0 || (a == 0 && b == 0 && c == 0 && d == 0) || (a == 13 && b >= 8)) ? -1 :
                      a * 4096 + b * 256 + c * 16 + d))
{
  if (a < 0 || b < 0 || c < 0 || d < 0) return -1;
  if (a == 0 && b == 0 && c == 0 && d == 0) return -1;
  if (a == 13 && b >= 8) return -1;
  return ((a * 16 + b) * 16 + c) * 16 + d;
}

static inline bool femu_ps_boolean_chain(bool seen, bool previous_and, bool next_and)
  _ensures(return == (!seen || previous_and == next_and))
{
  return !seen || previous_and == next_and;
}

static inline bool femu_ps_minus(uint8_t b)
  _ensures(return == (b == 45))
{
  return b == '-';
}

/* 0 absent, 1 wrapped, 2 raw, 3 raw with metadata, 4 invalid oneof. */
static inline uint32_t femu_ps_wrapper_mode(bool wrapped, bool raw, bool metadata)
  _ensures(return == (wrapped ? (raw ? 4 : 1) : (raw ? (metadata ? 3 : 2) : 0)))
{
  if (wrapped) return raw ? 4U : 1U;
  if (!raw) return 0U;
  return metadata ? 3U : 2U;
}

/* Per topic, at most 4096 references and 64 MiB of payload and attribute data. */
static inline bool femu_ps_history_full(uint64_t count, uint64_t bytes)
  _ensures(return == (count > 4096 || bytes > 67108864))
{
  return count > 4096U || bytes > 67108864U;
}

static inline bool femu_ps_history_admits(int64_t published, int64_t target, bool expired)
  _ensures(return == (!expired && published >= target))
{
  return !expired && published >= target;
}

/* Restrict attribute names to a safe subset of HTTP tokens. */
static inline bool femu_ps_header_byte(uint8_t b, bool name)
  _ensures(return == (name ? ((b >= 48 && b <= 57) || (b >= 65 && b <= 90) ||
                              (b >= 97 && b <= 122) || b == 45 || b == 95 || b == 46)
                           : (b >= 32 && b != 127)))
{
  if (!name) return b >= 32U && b != 127U;
  return (b >= 48U && b <= 57U) || (b >= 65U && b <= 90U) ||
         (b >= 97U && b <= 122U) || b == 45U || b == 95U || b == 46U;
}

static inline int64_t femu_ps_effective_window(int64_t sub, int64_t topic)
  _ensures(return == (topic > sub ? topic : sub))
{
  return topic > sub ? topic : sub;
}
#endif
