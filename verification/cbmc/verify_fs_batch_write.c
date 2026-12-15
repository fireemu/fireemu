#include "../../native/json/femu_json.c"
#include "../../native/services/femu_fs_batch_write.h"
#include <assert.h>

size_t nondet_size(void);
uint8_t nondet_byte(void);

void proof_fs_batch_write(void) {
  femu_json_obj_node_t a = {.seq_order = nondet_size()}, b = {.seq_order = nondet_size()};
  femu_json_member_t left = {.value = &a.val}, right = {.value = &b.val};
  int order = femu_json_parsed_member_source_cmp(&left, &right);
  assert((order == 0) == (a.seq_order == b.seq_order));
  assert((order < 0) == (a.seq_order < b.seq_order));
  assert((order > 0) == (a.seq_order > b.seq_order));

  uint8_t text[24];
  size_t len = nondet_size();
  __CPROVER_assume(len <= sizeof(text));
  bool zone = false;
  for (size_t i = 0U; i < sizeof(text); ++i) {
    text[i] = nondet_byte();
    if (i + 1U == len && (text[i] == 'Z' || text[i] == 'z')) zone = true;
    if (i >= 10U && i < len && (text[i] == '+' || text[i] == '-')) zone = true;
  }
  assert(femu_fs_batch_zone_missing(text, len) == !zone);
}
