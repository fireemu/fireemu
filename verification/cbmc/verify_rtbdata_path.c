/* Write-path error precedence and atomic appends into an existing encoded key. */
#define FEMU_SCALAR_SCANS 1

#include <assert.h>
#include <string.h>

#include "../../native/base/femu_utf8.c"
#include "../../native/rtdb/femu_rtdb_key.c"
#include "../../native/rtdb/femu_rtdb_path.c"
#include "../../native/rtdb/femu_rtdb_tree.c"

uint8_t nondet_byte(void);
size_t nondet_size(void);

void proof_rtbdata_write_path(void) {
  static const struct {
    uint8_t text[18];
    uint16_t len;
    uint16_t depth;
    bool priority;
    femu_rtdb_err_t expected;
  } cases[] = {
    {"", 0U, 0U, false, FEMU_RTDB_OK},
    {"a", 1U, 1U, false, FEMU_RTDB_OK},
    {"x/y", 3U, 2U, false, FEMU_RTDB_OK},
    {".info", 5U, 1U, false, FEMU_RTDB_ERR_READ_ONLY_PATH},
    {".priority", 9U, 1U, true, FEMU_RTDB_OK},
    {"a/.priority", 11U, 2U, true, FEMU_RTDB_OK},
    {".info/.priority", 15U, 2U, true, FEMU_RTDB_ERR_READ_ONLY_PATH},
    {"a/.info", 7U, 2U, false, FEMU_RTDB_ERR_INVALID_KEY},
    {"a/$", 3U, 2U, false, FEMU_RTDB_ERR_INVALID_KEY},
    {"$/.priority", 11U, 2U, true, FEMU_RTDB_ERR_INVALID_KEY},
    {".priority/b", 11U, 2U, false, FEMU_RTDB_ERR_INVALID_PATH},
    {"$/.priority/b", 13U, 3U, false, FEMU_RTDB_ERR_INVALID_PATH},
    {".info/.priority/b", 17U, 3U, false, FEMU_RTDB_ERR_READ_ONLY_PATH},
    {"a/.priority/b", 13U, 3U, false, FEMU_RTDB_ERR_INVALID_PATH}
  };
  size_t i = nondet_byte();
  __CPROVER_assume(i < sizeof(cases) / sizeof(cases[0]));
  femu_rtdb_path_t path = {0};
  memcpy(path.text, cases[i].text, sizeof(cases[i].text));
  path.len = cases[i].len;
  path.depth = cases[i].depth;
  bool priority = false;
  assert(check_write_path(&path, &priority) == cases[i].expected);
  assert(priority == cases[i].priority);
}

void proof_rtbdata_key_push(void) {
  uint8_t key[3];
  size_t n = nondet_byte();
  __CPROVER_assume(n > 0U && n <= 3U);
  for (size_t i = 0U; i < 3U; ++i) key[i] = nondet_byte();
  uint8_t buf[FEMU_RTDB_TREE_KEY_CAP];
  size_t at = nondet_size(), observe = nondet_size();
  __CPROVER_assume(at <= sizeof(buf) && observe < sizeof(buf));
  uint8_t before = nondet_byte();
  buf[observe] = before;
  size_t len = at;
  bool fits = at + n + 8U <= sizeof(buf);
  bool pushed = key_push(buf, &len, key, n);
  assert(pushed == (fits && femu_rtdb_validate_key(key, n) == FEMU_RTDB_OK));
  assert(len <= sizeof(buf));
  if (!pushed) assert(len == at);
  if (observe < at || observe >= len) assert(buf[observe] == before);
  if (pushed) {
    uint8_t decoded[11];
    size_t decoded_len = 0U;
    assert(len > at && len - at <= sizeof(decoded));
    size_t consumed = femu_rtdb_tree_decode_key(buf + at, len - at, decoded, &decoded_len);
    assert(consumed == len - at && decoded_len == n);
    for (size_t i = 0U; i < n; ++i) assert(decoded[i] == key[i]);
  }
}
