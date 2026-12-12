#include <assert.h>

#include "femu_fs_rest_json_syntax.h"

size_t nondet_size(void);
uint8_t nondet_byte(void);

void proof_fs_rest_json_syntax(void) {
  uint8_t body[10];
  size_t length = nondet_size();
  __CPROVER_assume(length <= sizeof(body));
  for (size_t i = 0U; i < length; i++) body[i] = nondet_byte();

  size_t at = femu_fs_json_missing_first_colon(body, length);
  if (at) {
    assert(at < length);
    assert(body[at] != ':');
    assert(at >= 2U);
    assert(body[at - 1U] == ' ' || (body[at - 1U] >= 9U && body[at - 1U] <= 13U) ||
           body[at] == '-');
  }

  size_t open = nondet_size(), key = nondet_size(), end = nondet_size(), follower = nondet_size();
  __CPROVER_assume(open < key && key < end && end < follower && follower < length);
  for (size_t i = 0U; i < follower; i++) {
    body[i] = i == open ? '{' : (i >= key && i < end ? 'a' : '\t');
  }
  body[follower] = '9';
  assert(femu_fs_json_missing_first_colon(body, length) == follower);
  body[follower] = ':';
  assert(femu_fs_json_missing_first_colon(body, length) == 0U);

  assert(femu_fs_json_missing_first_colon((const uint8_t *)"{null no", 8U) == 0U);
  assert(femu_fs_json_missing_first_colon((const uint8_t *)"{true no", 8U) == 0U);
  assert(femu_fs_json_missing_first_colon((const uint8_t *)"{false no", 9U) == 0U);
  assert(femu_fs_json_missing_first_colon((const uint8_t *)"{null0 no", 9U) == 7U);
  assert(femu_fs_json_missing_first_colon((const uint8_t *)"{a-", 3U) == 2U);
}

void proof_fs_rest_json_caret(void) {
  size_t length = nondet_size(), at = nondet_size();
  __CPROVER_assume(at <= length);
  size_t begin = femu_fs_json_caret_start(at);
  size_t end = femu_fs_json_caret_end(at, length);
  assert(begin <= at && at <= end && end <= length);
  assert(at - begin == (at < 20U ? at : 20U));
  assert(end - at == (length - at < 20U ? length - at : 20U));
  assert(end - begin <= 40U);
}
