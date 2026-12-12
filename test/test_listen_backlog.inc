#include "femu_listen_backlog.h"

static FILE *ms_listen_file_failure(void) { return NULL; }

static FEMU_TEST_NOINLINE void test_mut_server_listen_backlog(void) {
  CHECK(!femu_listen_block_full(5U, 7U, 12U) && femu_listen_block_full(5U, 8U, 12U));
  CHECK(!femu_listen_block_full(SIZE_MAX, 0U, SIZE_MAX) && femu_listen_block_full(SIZE_MAX, 1U, SIZE_MAX));
  CHECK(femu_listen_block_full(8U, 0U, 7U));
  CHECK(!femu_listen_record_fits(0U, 4U, 5U) && femu_listen_record_fits(0U, 5U, 5U));
  CHECK(femu_listen_record_fits(0U, FEMU_LISTEN_BLOCK_BYTES, FEMU_LISTEN_BLOCK_BYTES));
  CHECK(!femu_listen_record_fits(0U, FEMU_LISTEN_BLOCK_BYTES + 1ULL, UINT64_MAX));
  CHECK(!femu_listen_record_fits(UINT64_MAX - 4U, 5U, UINT64_MAX));
  CHECK(femu_listen_record_fits(UINT64_MAX - 5U, 5U, UINT64_MAX));
  const uint8_t two[] = {0, 0, 0, 0, 2, 'A', 'B', 0, 0, 0, 0, 0};
  const uint8_t last[] = {0, 0, 0, 0, 1, 'C'};
  femu_listen_backlog_t *q = NULL;
  uint64_t used = 9U;
  uint8_t *data = NULL;
  size_t len = 0U;
  CHECK(!femu_listen_backlog_put(&q, &used, two, sizeof(two), ms_listen_file_failure));
  CHECK(!q && used == 9U && !femu_listen_backlog_take(&q, &used, 99U, &data, &len));
  CHECK(femu_listen_backlog_put(&q, &used, two, sizeof(two), tmpfile));
  CHECK(q && q->start == 0U && q->end == 12U && used == 21U);
  CHECK(femu_listen_backlog_take(&q, &used, 6U, &data, &len));
  CHECK(!data && !len && q->waiting == 7U && q->start == 0U && used == 21U);
  CHECK(femu_listen_backlog_take(&q, &used, 7U, &data, &len));
  CHECK(len == 7U && memcmp(data, two, len) == 0 && q && !q->waiting && q->start == 7U);
  free(data);
  CHECK(fseek(q->file, 0L, SEEK_SET) == 0);
  CHECK(femu_listen_backlog_put(&q, &used, last, sizeof(last), ms_listen_file_failure));
  CHECK(q->start == 7U && q->end == 18U && used == 27U);
  CHECK(femu_listen_backlog_take(&q, &used, 5U, &data, &len));
  CHECK(len == 5U && memcmp(data, two + 7U, len) == 0 && q && q->start == 12U);
  free(data);
  CHECK(femu_listen_backlog_take(&q, &used, 6U, &data, &len));
  CHECK(len == sizeof(last) && memcmp(data, last, len) == 0 && !q && used == 9U);
  free(data);
  femu_listen_backlog_drop(&q, &used);
  CHECK(used == 9U);
  static const uint8_t invalid[][5] = {
      {0, 0, 0, 0, 1}, {1, 0, 0, 0, 0}, {0, 255, 255, 255, 255},
      {0, 1, 0, 0, 0}, {0, 0, 1, 0, 0}, {0, 0, 0, 1, 0}};
  for (size_t i = 0U; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
    CHECK(femu_listen_backlog_put(&q, &used, invalid[i], 5U, tmpfile));
    CHECK(!femu_listen_backlog_take(&q, &used, 0U, &data, &len));
    CHECK(q && !q->waiting && !data && !len);
    CHECK(!femu_listen_backlog_take(&q, &used, SIZE_MAX, &data, &len));
    CHECK(!data && !len && used == 14U && q && q->start == 0U);
    femu_listen_backlog_drop(&q, &used);
    CHECK(!q && used == 9U);
  }
  for (size_t n = 256U; n <= 65536U; n *= 256U) {
    uint8_t *frame = (uint8_t *)calloc(n + 5U, 1U);
    CHECK(frame);
    frame[n == 256U ? 3U : 2U] = 1U;
    frame[n + 4U] = 155U;
    CHECK(femu_listen_backlog_put(&q, &used, frame, n + 5U, tmpfile));
    CHECK(femu_listen_backlog_take(&q, &used, n + 5U, &data, &len));
    CHECK(!q && len == n + 5U && used == 9U && memcmp(frame, data, len) == 0);
    free(frame);
    free(data);
  }
  CHECK(femu_listen_backlog_put(&q, &used, two, sizeof(two), tmpfile));
  femu_listen_backlog_drop(&q, NULL);
  CHECK(!q);
  used = FEMU_LISTEN_FILE_BUDGET - sizeof(last);
  CHECK(femu_listen_backlog_put(&q, &used, last, sizeof(last), tmpfile));
  CHECK(used == FEMU_LISTEN_FILE_BUDGET && !femu_listen_backlog_put(&q, &used, last, sizeof(last), tmpfile));
  femu_listen_backlog_drop(&q, &used);
  CHECK(!q && used == FEMU_LISTEN_FILE_BUDGET - sizeof(last));
}
