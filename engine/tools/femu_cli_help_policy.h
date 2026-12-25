#ifndef FEMU_CLI_HELP_POLICY_H
#define FEMU_CLI_HELP_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

static inline bool help_flag(_array const char *arg, size_t len)
  _requires(arg._length >= len)
  _ensures(return == ((len == 2 && arg[0] == 45 && arg[1] == 104) ||
                      (len == 6 && arg[0] == 45 && arg[1] == 45 && arg[2] == 104 &&
                       arg[3] == 101 && arg[4] == 108 && arg[5] == 112)))
{
  if (len == 2U) return arg[0] == '-' && arg[1] == 'h';
  return len == 6U && arg[0] == '-' && arg[1] == '-' && arg[2] == 'h' &&
         arg[3] == 'e' && arg[4] == 'l' && arg[5] == 'p';
}

/* The first two slots hold the executable and the command. A value is never a flag, even when it looks like one. */
static inline int cli_help_next(int at, int argc, bool required)
  _requires(at >= 2 && at < argc)
  _ensures(return > at && return <= argc)
  _ensures(return == (required && argc - at > 1 ? at + 2 : at + 1))
{
  if (required && argc - at > 1) return at + 2;
  return at + 1;
}

/* A bare help command and a help flag in place of its topic both select the overview. */
static inline bool cli_help_overall(int argc, bool explicit_help, bool first_flag, bool second_flag)
  _ensures(return == (first_flag || (explicit_help && (argc == 2 || second_flag))))
{
  return first_flag || (explicit_help && (argc == 2 || second_flag));
}

/* A failed write must win over a successful flush. */
static inline int cli_help_write_status(bool write_failed, bool flush_failed, bool stream_error)
  _ensures(return == (write_failed || flush_failed || stream_error ? 1 : 0))
{
  return write_failed || flush_failed || stream_error ? 1 : 0;
}

/* Supervised options take precedence over ordinary required-value consumption, including --seed. */
static inline bool cli_help_supervised(bool attach, bool inspector, bool plan, bool json, bool seed,
                                      bool seed_ready, bool deny_inherited, bool allow_inherited)
  _ensures(return == (attach || inspector || plan || json || seed || seed_ready || deny_inherited || allow_inherited))
{
  return attach || inspector || plan || json || seed || seed_ready || deny_inherited || allow_inherited;
}

/* The length of the longest common suffix of `a` and `b`, at most `limit`. */
static inline size_t cli_common_suffix(_array const uint8_t *a, size_t alen, _array const uint8_t *b, size_t blen, size_t limit)
  _requires(alen <= a._length && blen <= b._length && limit <= alen && limit <= blen)
  _ensures(return <= limit)
  _ensures(_forall(size_t j, j < return ==> a[alen - 1 - j] == b[blen - 1 - j]))
  _ensures(return < limit ==> a[alen - 1 - return] != b[blen - 1 - return])
{
  size_t n = 0U;
  while (n < limit)
    _invariant(alen <= a._length && blen <= b._length && limit <= alen && limit <= blen && n <= limit)
    _invariant(_forall(size_t j, j < n ==> a[alen - 1 - j] == b[blen - 1 - j]))
    _decreases(limit - n)
  {
    if (a[alen - 1U - n] != b[blen - 1U - n]) return n;
    n = n + 1U;
  }
  return n;
}

/* The bytes left between the common prefix and the common suffix of the longer word: 1 for one wrong, missing or extra
 * letter, 2 for two swapped neighbours. */
static inline size_t cli_typo_gap(size_t alen, size_t blen, size_t prefix, size_t suffix)
  _requires(prefix <= alen && prefix <= blen && suffix <= alen - prefix && suffix <= blen - prefix)
  _ensures((_specint)return == (_specint)(alen > blen ? alen : blen) - prefix - suffix)
{
  size_t longer = alen > blen ? alen : blen;
  return longer - prefix - suffix;
}

/* A known command is suggested when at most two bytes differ, some of the typed word is kept, and it is closer than the
 * best one so far. */
static inline bool cli_typo_better(size_t gap, size_t typed, size_t best)
  _ensures(return == (gap <= 2 && gap < typed && gap < best))
{
  return gap <= 2U && gap < typed && gap < best;
}

#endif
