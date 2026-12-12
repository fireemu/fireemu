#ifndef FEMU_LISTEN_BACKLOG_H
#define FEMU_LISTEN_BACKLOG_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "pal.h"

/* The HTTP/2 buffer limit applies to a whole block of complete gRPC messages. */
static inline bool femu_listen_block_full(size_t used, size_t extra, size_t limit)
  _ensures(return == (used > limit || (used <= limit && extra > limit - used)))
{
  return used > limit || extra > limit - used;
}

/* Frames retain their five-byte gRPC header. Charge consumed file space until close. */
static inline bool femu_listen_record_fits(uint64_t used, uint64_t payload, uint64_t limit)
  _ensures(return == (payload >= 5 && payload <= 16777216 && used <= limit && payload <= limit - used))
{
  return payload >= 5U && payload <= 16777216U && payload <= limit && used <= limit - payload;
}

/* Never recalculate a snapshot while it still has unsent data. */
static inline bool femu_listen_defer_refresh(size_t sent, size_t buffered, bool stored)
  _requires(sent <= buffered)
  _ensures(return == (stored || buffered - sent > 0))
{
  return stored || sent < buffered;
}

#ifndef C2PULSE
#include <stdio.h>
#include "FemuWireSpec.h"
#include <stdlib.h>

#define FEMU_LISTEN_BLOCK_BYTES (16U * 1024U * 1024U)
#define FEMU_LISTEN_FILE_BUDGET 1258291200U

typedef struct femu_listen_backlog {
  FILE *file;
  uint64_t start;
  uint64_t end;
  size_t waiting;
} femu_listen_backlog_t;

static inline void femu_listen_backlog_drop(femu_listen_backlog_t **owner, uint64_t *used) {
  femu_listen_backlog_t *q = *owner;
  if (!q) return;
  *owner = NULL;
  if (used) *used -= q->end;
  fclose(q->file);
  free(q);
}

/* The stream owns its anonymous file until the last record is read, reset or teardown. */
static inline bool femu_listen_backlog_put(femu_listen_backlog_t **owner, uint64_t *used,
                                           const uint8_t *data, size_t len, FILE *(*create)(void)) {
  if (!femu_listen_record_fits(*used, len, FEMU_LISTEN_FILE_BUDGET)) return false;
  femu_listen_backlog_t *q = *owner;
  if (!q) {
    q = (femu_listen_backlog_t *)calloc(1U, sizeof(*q));
    if (!q) return false;
    q->file = create();
    if (!q->file) {
      free(q);
      return false;
    }
    *owner = q;
  }
  if (fseek(q->file, (long)q->end, SEEK_SET) != 0 || fwrite(data, 1U, len, q->file) != len) {
    femu_listen_backlog_drop(owner, used);
    return false;
  }
  q->end += len;
  *used += len;
  return true;
}

/* A successful pull with no data leaves the cursor in place until shared credit becomes available. */
static inline bool femu_listen_backlog_take(femu_listen_backlog_t **owner, uint64_t *used,
                                            size_t available, uint8_t **data, size_t *len) {
  femu_listen_backlog_t *q = *owner;
  uint8_t header[5];
  *data = NULL;
  *len = 0U;
  if (!q || fseek(q->file, (long)q->start, SEEK_SET) != 0 ||
      fread(header, 1U, sizeof(header), q->file) != sizeof(header) || header[0] != 0U) return false;
  uint64_t size = 5ULL + FemuWireSpec_pack_be32(header[1], header[2], header[3], header[4]);
  if (!femu_listen_record_fits(q->start, size, q->end)) return false;
#if SIZE_MAX < FEMU_LISTEN_BLOCK_BYTES
  if (size > SIZE_MAX) return false;
#endif
  q->waiting = size > available ? (size_t)size : 0U;
  if (q->waiting) return true;
  uint8_t *block = (uint8_t *)malloc((size_t)size);
  if (!block) return false;
  for (size_t i = 0U; i < sizeof(header); i++) block[i] = header[i];
  size_t payload = (size_t)size - sizeof(header);
  if (fread(block + sizeof(header), 1U, payload, q->file) != payload) {
    free(block);
    return false;
  }
  q->start += size;
  if (q->start == q->end) femu_listen_backlog_drop(owner, used);
  *data = block;
  *len = (size_t)size;
  return true;
}
#endif
#endif
