#include <assert.h>

#include "../../native/io/femu_config.c"

uint8_t nondet_u8(void);
size_t nondet_size_t(void);

static bool release_component(const uint8_t *bytes, size_t start, size_t end) {
  if (start >= end || (end - start > 1U && bytes[start] == '0')) return false;
  for (size_t i = start; i < end; i++) {
    if (bytes[i] < '0' || bytes[i] > '9') return false;
  }
  return true;
}

static void check_scheduler_modes(void) {
  uint8_t policy[8], clock[8];
  for (size_t i = 0U; i < sizeof(policy); i++) {
    policy[i] = nondet_u8();
    clock[i] = nondet_u8();
  }
  size_t n = nondet_size_t(), m = nondet_size_t();
  __CPROVER_assume(n <= sizeof(policy) && m <= sizeof(clock));
  uint8_t pk = nondet_u8(), ck = nondet_u8();
  __CPROVER_assume(pk <= FEMU_JSON_UINT64 && ck <= FEMU_JSON_UINT64);
  femu_json_val_t p = {.kind = (femu_json_kind_t)pk, .u.str_val = {policy, n}};
  femu_json_val_t c = {.kind = (femu_json_kind_t)ck, .u.str_val = {clock, m}};
  bool has_policy = nondet_u8() != 0U, has_clock = nondet_u8() != 0U;
  uint8_t initial = nondet_u8();
  __CPROVER_assume(initial <= FEMU_SCHED_CATCH_UP_NONE);
  femu_scheduler_config_t settings = {.catch_up = (femu_scheduler_catch_up_t)initial};
  uint8_t refusal = scheduler_modes(has_policy ? &p : NULL, has_clock ? &c : NULL, &settings);
  bool all = has_policy && pk == FEMU_JSON_STRING && n == 3U && memcmp(policy, "all", 3U) == 0;
  bool latest = has_policy && pk == FEMU_JSON_STRING && n == 6U && memcmp(policy, "latest", 6U) == 0;
  bool none = has_policy && pk == FEMU_JSON_STRING && n == 4U && memcmp(policy, "none", 4U) == 0;
  bool accepted = !has_clock || (ck == FEMU_JSON_STRING && m == 7U && memcmp(clock, "virtual", 7U) == 0);
  bool wall = has_clock && ck == FEMU_JSON_STRING && m == 4U && memcmp(clock, "wall", 4U) == 0;
  bool recognized = all || latest || none;
  assert(refusal == (has_policy && !recognized ? 1U : accepted ? 0U : wall ? 2U : 3U));
  if (!recognized) assert(settings.catch_up == initial);
  if (all) assert(settings.catch_up == FEMU_SCHED_CATCH_UP_ALL);
  if (latest) assert(settings.catch_up == FEMU_SCHED_CATCH_UP_LATEST);
  if (none) assert(settings.catch_up == FEMU_SCHED_CATCH_UP_NONE);
}

void proof_config_schema_release_number(void) {
  check_scheduler_modes();
  uint8_t bytes[8];
  for (size_t i = 0U; i < sizeof(bytes); i++) bytes[i] = nondet_u8();
  size_t len = nondet_size_t();
  __CPROVER_assume(len <= sizeof(bytes));
  bool valid_name = len > 0U;
  for (size_t i = 0U; i < len; i++) {
    if (bytes[i] == 0U) valid_name = false;
  }
  assert(femu_config_zone_input(bytes, len) == valid_name);
  uint8_t oversized[64] = {0};
  assert(!femu_config_zone_input(oversized, sizeof(oversized)));
  size_t first = 0U;
  while (first < len && bytes[first] != '.') first++;
  bool expected = false;
  if (first < len) {
    size_t second = first + 1U;
    while (second < len && bytes[second] != '.') second++;
    size_t patch_end = second + 1U;
    while (patch_end < len && bytes[patch_end] != '-') patch_end++;
    expected = second < len && release_component(bytes, 0U, first) &&
               release_component(bytes, first + 1U, second) && release_component(bytes, second + 1U, patch_end);
    if (expected && patch_end < len) {
      size_t start = patch_end + 1U;
      for (size_t end = start; end <= len; end++) {
        if (end < len && bytes[end] != '.') continue;
        bool numeric = true;
        for (size_t j = start; j < end; j++) {
          uint8_t ch = bytes[j];
          if (ch >= '0' && ch <= '9') continue;
          numeric = false;
          if (ch != '-' && !(ch >= 'A' && ch <= 'Z') && !(ch >= 'a' && ch <= 'z')) expected = false;
        }
        if (numeric && !release_component(bytes, start, end)) expected = false;
        start = end + 1U;
      }
    }
  }
  assert(femu_config_release_number(bytes, len) == expected);
}
