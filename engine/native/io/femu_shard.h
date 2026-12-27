#ifndef FEMU_SHARD_H
#define FEMU_SHARD_H

#include <stdint.h>
#include "pal.h"

#define FEMU_SHARD_MAX_REENTRY 8U

/* A full shard stack may still dispatch I/O, but cannot start another sibling turn. */
static inline uint32_t femu_shard_next_depth(uint32_t depth)
  _ensures(return <= 8U && return == (depth < 8U ? depth + 1U : 8U))
{
  return depth < FEMU_SHARD_MAX_REENTRY ? depth + 1U : FEMU_SHARD_MAX_REENTRY;
}

#ifndef C2PULSE
#include "femu_server.h"
#include "femu_spsc.h"

#define WORLD_UNWATCHED_WAIT_MS 5

typedef struct femu_shard femu_shard_t;
typedef struct femu_shard_pool femu_shard_pool_t;

/* Root owns the directory and all load counters. Only the receiving shard may
 * dereference a world after attach. A completion carries its row and generation. */
femu_shard_pool_t *femu_shards_create(femu_server_t *root, size_t limit, size_t capacity);
size_t femu_shards_started(const femu_shard_pool_t *pool);
femu_shard_t *femu_shards_attach(femu_shard_pool_t *pool, uint32_t row, uint64_t generation, femu_server_t *world);
void femu_shard_close(femu_shard_t *s, uint32_t row, uint64_t generation);
int femu_shard_poll(femu_shard_t *s, int timeout);
void femu_shard_yield(femu_server_t *world);
bool femu_shards_pop(femu_shard_pool_t *pool, femu_shard_msg_t *msg);
int femu_shards_wait(femu_shard_pool_t *pool, femu_event_loop_t *loop, femu_io_event_t *events, size_t cap, int timeout);
void femu_shards_wait_completion(femu_shard_pool_t *pool, int timeout);
void femu_shard_retire(femu_shard_t *s);
void femu_shards_shutdown(femu_shard_pool_t *pool);
bool femu_shards_finished(const femu_shard_pool_t *pool);
void femu_shards_join(femu_shard_pool_t *pool, femu_server_t *root);
#endif
#endif
