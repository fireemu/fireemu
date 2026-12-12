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

/* Completing the prefix with a valid scalar's smallest continuation bytes
 * witnesses the standard maximal subpart before resuming after an error. */
static bool can_complete_utf8(const uint8_t *prefix, size_t length) {
  uint8_t probe[4] = {prefix[0], 0x80U, 0x80U, 0x80U};
  for (size_t i = 1U; i < length; i++) probe[i] = prefix[i];
  return femu_utf8_step(probe, sizeof(probe), 0U) >= length;
}

void proof_fs_rest_json_invalid_utf8(void) {
  const uint8_t bytes[] = {nondet_byte(), nondet_byte(), nondet_byte(), nondet_byte(), nondet_byte()};
  size_t len = nondet_size(), at = nondet_size();
  __CPROVER_assume(at < len && len <= sizeof(bytes));
  __CPROVER_assume(femu_utf8_step(bytes, len, at) == 0U);
  const uint8_t *first = bytes + at;
  size_t expected = 1U;
  for (size_t n = 2U; n <= 3U && n <= len - at; n++) {
    if (can_complete_utf8(first, n)) expected = n;
  }
  assert(femu_fs_json_invalid_utf8_prefix(bytes, len, at) == expected);
}
