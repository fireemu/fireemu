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

#endif
