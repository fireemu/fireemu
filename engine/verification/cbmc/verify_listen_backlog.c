#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>

_Bool nondet_bool(void);
uint8_t nondet_byte(void);
uint64_t nondet_u64(void);
size_t nondet_size(void);

/* One anonymous file, with independently fallible creation, seeks and short transfers. */
static uint8_t contents[6], handle;
static size_t pos, end;
static bool opened, positioned;

static FILE *file_create(void) {
  assert(!opened);
  if (nondet_bool()) return NULL;
  opened = true;
  return (FILE *)&handle;
}

static int file_close(FILE *file) {
  assert(opened && file == (FILE *)&handle);
  opened = false;
  return 0;
}

static int file_seek(FILE *file, long at, int origin) {
  assert(opened && file == (FILE *)&handle && origin == SEEK_SET);
  assert(at >= 0 && (size_t)at <= end);
  if (nondet_bool()) return -1;
  positioned = true;
  pos = (size_t)at;
  return 0;
}

static size_t file_write(const void *src, size_t size, size_t n, FILE *file) {
  assert(opened && positioned && file == (FILE *)&handle && size == 1U && pos == 0U && n == 6U);
  positioned = false;
  if (nondet_bool()) return 0U;
  for (size_t i = 0U; i < n; i++) contents[pos++] = ((const uint8_t *)src)[i];
  end = pos;
  return n;
}

static size_t file_read(void *out, size_t size, size_t n, FILE *file) {
  assert(opened && file == (FILE *)&handle && size == 1U && pos <= end && n <= end - pos);
  if (nondet_bool()) return 0U;
  for (size_t i = 0U; i < n; i++) ((uint8_t *)out)[i] = contents[pos++];
  return n;
}

#include "../../native/wire/generated/FemuWireSpec.c"

#define fclose file_close
#define fseek file_seek
#define fwrite file_write
#define fread file_read
#include "femu_listen_backlog.h"

void proof_listen_backlog(void) {
  size_t used = nondet_size(), added = nondet_size(), cap = nondet_size();
  assert(femu_listen_block_full(used, added, cap) == (used > cap || added > cap - used));
  bool stored = nondet_bool();
  if (used <= cap) assert(femu_listen_defer_refresh(used, cap, stored) == (stored || cap != used));
  uint64_t bytes = nondet_u64(), count = nondet_u64(), limit = nondet_u64();
  assert(femu_listen_record_fits(bytes, count, limit) ==
         (bytes <= limit && count >= 5U && count <= 16777216U && count <= limit - bytes));

  uint8_t msg[6] = {0U, 0U, 0U, 0U, 1U, nondet_byte()};
  uint64_t charged = 7U;
  femu_listen_backlog_t *q = NULL;
  if (femu_listen_backlog_put(&q, &charged, msg, 6U, file_create)) {
    assert(opened && q && q->start == 0U && q->end == 6U && charged == 13U);
    size_t credit = nondet_size(), len = 0U;
    uint8_t *result = NULL;
    bool ok = femu_listen_backlog_take(&q, &charged, credit, &result, &len);
    if (!ok || credit < 6U) {
      assert(q && opened && q->start == 0U && charged == 13U && !result && !len);
      if (ok) assert(q->waiting == 6U);
    } else {
      assert(!q && !opened && charged == 7U && result && len == 6U);
      for (size_t i = 0U; i < len; i++) assert(result[i] == msg[i]);
      free(result);
    }
    femu_listen_backlog_drop(&q, &charged);
  }
  assert(!q && !opened && charged == 7U);
}
