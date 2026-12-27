#ifndef FEMU_SPAWN_RULES_H
#define FEMU_SPAWN_RULES_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* close_rangeの終端は包含。起動時のsoft limitより大きい既存FDも対象にする。 */
static inline uint32_t femu_spawn_close_last(void)
  _ensures(return == 4294967295U)
{
  return 4294967295U;
}

static inline uint32_t femu_spawn_flags(uint32_t group, uint32_t mask, uint32_t defaults, uint32_t cloexec)
  _ensures(return == (group | mask | defaults | cloexec))
{
  return group | mask | defaults | cloexec;
}

/* 標準FDに入力元があると、先行するdup2で上書きされ得る。 */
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
