/* Exercise the actual qsort callbacks, including the casts from void pointers and the priority of their tie breakers. */
#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include <stdint.h>

#include "../../native/rtdb/femu_rtdb_request.c"
#include "../../native/rtdb/femu_rtdb_rest.c"
#include "../../native/rtdb/femu_rtdb_path.c"
#include "../../native/rtdb/femu_rtdb_key.c"

size_t nondet_size(void);
uint8_t nondet_u8(void);

void proof_rtdb_rest_hearing(void) {
  ws_listen_t left = {0}, right = {0};
  left.path.len = right.path.len = 1U;
  left.path.depth = right.path.depth = 1U;
  left.path.text[0] = 'a' + nondet_u8() % 26U;
  right.path.text[0] = 'a' + nondet_u8() % 26U;
  ws_delivery_t a = {&left, nondet_size(), nondet_size(), nondet_size(), nondet_size()};
  ws_delivery_t b = {&right, nondet_size(), nondet_size(), nondet_size(), nondet_size()};
  size_t x = a.group, y = b.group;
  if (x == y) {
    x = a.group == 1U ? left.path.text[0] : 0U;
    y = b.group == 1U ? right.path.text[0] : 0U;
    if (x == y) {
      x = a.rank;
      y = b.rank;
      if (x == y) {
        x = a.depth;
        y = b.depth;
        if (x == y) {
          x = a.registration;
          y = b.registration;
        }
      }
    }
  }
  int order = ws_hearing_order(&a, &b);
  assert(order == ((x > y) - (x < y)));
  assert(ws_hearing_order(&b, &a) == -order);
}

/* The window slots, query parameters and UTF-16 comparator order these keys lexically. The wire response puts 2 before 10. */
void proof_rtdb_rest_names(void) {
  static const uint8_t keys[4][2] = {{'2', 0}, {'1', '0'}, {'a', 0}, {'z', 0}};
  unsigned i = nondet_u8() % 4U, j = nondet_u8() % 4U;
  femu_rtdb_member_t a = {keys[i], i == 1U ? 2U : 1U, NULL};
  femu_rtdb_member_t b = {keys[j], j == 1U ? 2U : 1U, NULL};
  assert(ws_member_name_cmp(&a, &b) == ((i > j) - (i < j)));
  ws_slot_t x = {.key = a.key, .len = a.key_len};
  ws_slot_t y = {.key = b.key, .len = b.key_len};
  named_t left = {{x.key, x.len}, nondet_size()}, right = {{y.key, y.len}, nondet_size()};
  int lexical = (keys[i][0] > keys[j][0]) - (keys[i][0] < keys[j][0]);
  int window = ws_slot_order(&x, &y), names = name_order(left.name, right.name);
  assert((window > 0) - (window < 0) == lexical);
  assert((names > 0) - (names < 0) == lexical);
  assert(utf16_slice_cmp(&left.name, &right.name) == lexical);
  int tie = (left.at > right.at) - (left.at < right.at);
  int sorted = named_order(&left, &right);
  assert((sorted > 0) - (sorted < 0) == (i == j ? tie : lexical));
}
