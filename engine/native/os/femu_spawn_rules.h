#ifndef FEMU_SPAWN_RULES_H
#define FEMU_SPAWN_RULES_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "pal.h"

/* close_range end is inclusive; cover existing FDs above the current soft limit as well. */
static inline uint32_t femu_spawn_close_last(void)
  _ensures(return == 4294967295U)
{
  return 4294967295U;
}

/* A linux_dirent64 record must contain at least one name byte and its terminator. */
static inline bool femu_spawn_record_ok(size_t remaining, size_t record)
  _ensures(return == (record >= 21U && record <= remaining))
{
  return record >= 21U && record <= remaining;
}

/* Stop at the first NUL (padding is unspecified), or at the record boundary. */
static inline size_t femu_spawn_name_end(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return <= len && (return < len ==> s[return] == 0))
  _ensures(_forall(size_t j, j < return ==> s[j] != 0))
{
  size_t i = 0;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> s[j] != 0))
    _decreases(len - i)
  {
    if (s[i] == 0) return i;
    ++i;
  }
  return i;
}

/* Append one decimal digit. The sentinel cannot name a Linux descriptor. */
#define FEMU_SPAWN_BAD_FD 2147483648U
static inline uint32_t femu_spawn_fd_digit(uint32_t fd, uint8_t c)
  _ensures(return <= FEMU_SPAWN_BAD_FD)
  _ensures(return == ((c < 48 || c > 57 || (_specint)fd * 10 + c - 48 > 2147483647)
                       ? FEMU_SPAWN_BAD_FD : (_specint)fd * 10 + c - 48))
{
  if (c < 48U || c > 57U || fd > 214748364U || (fd == 214748364U && c > 55U)) return FEMU_SPAWN_BAD_FD;
  return fd * 10U + ((uint32_t)c - 48U);
}

static inline bool femu_spawn_should_close(uint32_t fd, uint32_t dir, uint32_t report)
  _ensures(return == (fd >= 3U && fd <= 2147483647U && fd != dir && fd != report))
{
  return fd >= 3U && fd <= 2147483647U && fd != dir && fd != report;
}

static inline uint32_t femu_spawn_flags(uint32_t group, uint32_t mask, uint32_t defaults, uint32_t cloexec)
  _ensures(return == (group | mask | defaults | cloexec))
{
  return group | mask | defaults | cloexec;
}

/* Source FDs occupying stdio slots can be clobbered by an earlier dup2(). */
static inline bool femu_spawn_move_source(int32_t fd)
  _ensures(return == (fd >= 0 && fd < 3))
{
  return fd >= 0 && fd < 3;
}

static inline bool femu_spawn_reset_signal(int32_t sig, int32_t kill_sig, int32_t stop_sig)
  _ensures(return == (sig != kill_sig && sig != stop_sig))
{
  return sig != kill_sig && sig != stop_sig;
}

#endif
