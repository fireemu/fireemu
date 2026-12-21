#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/services/femu_auth.c"

_Bool nondet_bool(void);
size_t nondet_size(void);
uint8_t nondet_byte(void);
int32_t nondet_order(void);

/* The codec has its own bounded proof. Model its two outcomes after successful validation. */
static bool decodable, room, called;
static const uint8_t source[] = "YQ==", decoded[] = "a";

bool femu_pwhash_base64_valid(femu_slice_t input) {
  assert(input.ptr == source && input.len == 4U);
  return decodable;
}

bool femu_pwhash_base64_decode(femu_slice_t input, femu_arena_t *arena, femu_slice_t *out) {
  (void)arena;
  assert(decodable && input.ptr == source && input.len == 4U && !called);
  called = true;
  if (room) *out = femu_slice_from_bytes(decoded, 1U);
  return room;
}

static void check_import_bytes(bool strict) {
  static const femu_pwhash_spec_t spec;
  const femu_pwhash_spec_t *selected = &spec;
  femu_slice_t data = {0};
  static const char error[] = "bad";
  decodable = nondet_bool();
  room = nondet_bool();
  const char *result = auth_batch_import_bytes(femu_slice_from_bytes(source, 4U), strict, error, NULL, &selected, &data);
  assert(called == decodable);
  if (decodable) {
    assert(selected == &spec);
    if (room) assert(result == NULL && data.ptr == decoded && data.len == 1U);
    else assert(result != NULL && result[0] == 0);
  } else if (strict) {
    assert(result == error && selected == &spec);
  } else {
    assert(result == NULL && selected == NULL && data.ptr == source && data.len == 4U);
  }
}

void proof_auth_batch_sanity(void) {
  bool strict = nondet_bool(), sanity = nondet_bool(), duplicates = nondet_bool(), overwrite = nondet_bool();
  assert(femu_auth_batch_check_key(0U, strict, sanity, duplicates, overwrite) ==
         (strict ? sanity : (sanity && !duplicates)));
  assert(femu_auth_batch_check_key(1U, strict, sanity, duplicates, overwrite) == (!strict && sanity));
  assert(femu_auth_batch_check_key(2U, strict, sanity, duplicates, overwrite) == (!strict && !overwrite));

  check_import_bytes(strict);
  bool text = nondet_bool();
  assert(femu_auth_batch_ignore_option_error(strict, text) == (text && !strict));
  bool encoded = nondet_bool();
  assert(femu_auth_batch_byte_mode(strict, encoded) == (encoded ? 0U : (strict ? 2U : 1U)));

  bool canonical = nondet_bool();
  uint32_t mode = femu_auth_batch_email_mode(strict, canonical, sanity, duplicates);
  assert(mode == (strict || !canonical ? 1U : (sanity && !duplicates ? 2U : 0U)));

  bool derived = nondet_bool(), raw_text = nondet_bool(), pair = nondet_bool(), email_text = nondet_bool();
  uint32_t issue = femu_auth_batch_provider_issue(derived, raw_text, pair, email_text);
  assert(issue == (derived ? 1U : (!raw_text ? 2U : (!pair ? 3U : (!email_text ? 4U : 0U)))));

  bool invalid_uid = nondet_bool(), invalid_email = nondet_bool(), invalid_text = nondet_bool();
  uint32_t profile = femu_auth_batch_profile_issue(invalid_uid, invalid_email, invalid_text);
  assert(profile == (invalid_uid ? 1U : (invalid_email ? 2U : (invalid_text ? 1U : 0U))));

  int32_t order = nondet_order();
  assert(femu_auth_owner_change(order) == (order > 0 ? 2U : (order < 0 ? 1U : 0U)));

  size_t provider = nondet_size(), raw = nondet_size(), limit = nondet_size();
  assert(femu_auth_batch_provider_fits(provider, raw, limit) == (raw < limit && provider < limit - raw));
  size_t framing = nondet_size();
  __CPROVER_assume(framing > 0U && framing <= limit);
  size_t capacity = femu_auth_batch_error_size(raw, framing, limit);
  assert((capacity == 0U) == (raw > limit || framing > limit - raw));
  if (capacity != 0U) assert(capacity >= framing && capacity - framing == raw);
  size_t index = nondet_size(), earliest = nondet_size();
  bool same = nondet_bool();
  assert(femu_auth_batch_earlier_repeat(same, index, earliest) == (same && index < earliest));

  /* The C library sort is trusted. Check its comparator and the selection scan against all earlier entries. */
  uint8_t bytes[4];
  auth_batch_key_t entries[4];
  size_t count = nondet_size();
  __CPROVER_assume(count <= 4U);
  for (size_t i = 0U; i < count; i++) {
    bytes[i] = nondet_byte();
    entries[i].key = femu_slice_from_bytes(&bytes[i], 1U);
    entries[i].index = nondet_byte();
    entries[i].split = 0U;
    if (i != 0U) {
      __CPROVER_assume(bytes[i - 1U] < bytes[i] ||
                       (bytes[i - 1U] == bytes[i] && entries[i - 1U].index < entries[i].index));
      assert(auth_batch_key_cmp(&entries[i - 1U], &entries[i]) < 0);
      assert(auth_batch_key_cmp(&entries[i], &entries[i - 1U]) > 0);
    }
    assert(auth_batch_key_cmp(&entries[i], &entries[i]) == 0);
  }
  size_t expected = SIZE_MAX;
  for (size_t i = 0U; i < count; i++) {
    for (size_t j = 0U; j < i; j++) {
      if (bytes[i] == bytes[j] && entries[i].index < expected) expected = entries[i].index;
    }
  }
  const auth_batch_key_t *found = auth_batch_first_repeat(entries, count);
  assert((found == NULL) == (expected == SIZE_MAX));
  if (found != NULL) assert(found->index == expected);
}
