/* Render into the real bounded arena with just enough room or one byte too little.
 * On success, check the payload independently, including the insertion position and every escaped byte. */
#include <assert.h>
#include <stdint.h>
#include <string.h>

#include "../../native/base/femu_arena.c"
#include "../../native/ui/femu_ui_assets.c"

uint8_t nondet_u8(void);
bool nondet_bool(void);

void proof_ui_index_render(void) {
  static const uint8_t page[] = "A</head>B";
  size_t page_len = nondet_bool() ? 9U : 1U;
  femu_ui_bundle_file_t file = {"index.html", page, page_len, page_len, false};
  uint8_t nonce = nondet_u8();
  uint8_t bytes[2] = {nondet_u8(), nondet_u8()};
  size_t n = nondet_u8();
  __CPROVER_assume(n <= 2U);
  bool with_nonce = nondet_bool();
  bool short_by_one = nondet_bool();
  static const uint8_t before[] = "<script nonce=\"";
  static const uint8_t middle[] = "\">window.__FIREEMU__ = ";
  static const uint8_t escaped[] = "\\u003c";
  static const uint8_t after[] = ";</script>";
  size_t insert = page_len == 1U ? 0U : 1U;
  size_t middle_at = insert + sizeof(before) - 1U + (with_nonce ? 1U : 0U);
  size_t json_at = middle_at + sizeof(middle) - 1U;
  size_t next_at = json_at + (n == 0U ? 0U : bytes[0] == '<' ? sizeof(escaped) - 1U : 1U);
  size_t close_at = next_at + (n < 2U ? 0U : bytes[1] == '<' ? sizeof(escaped) - 1U : 1U);
  size_t suffix_at = close_at + sizeof(after) - 1U;
  size_t used = suffix_at + (page_len - insert);

  size_t cap = short_by_one ? used - 1U : used;
  femu_arena_t arena;
  if (!femu_arena_init_bounded(&arena, cap, cap)) return;
  femu_slice_t out = femu_slice_from_bytes(page, 1U);
  bool ok = femu_ui_render_index(&file, 1U, femu_slice_from_bytes(n ? bytes : NULL, n),
                                femu_slice_from_bytes(with_nonce ? &nonce : NULL, with_nonce ? 1U : 0U), &arena, &out);
  assert(ok == !short_by_one);
  if (ok) {
    assert(out.len == used && out.ptr != NULL);
    size_t i = nondet_u8();
    if (i < used) {
      uint8_t actual = out.ptr[i];
      if (i < insert) assert(actual == page[i]);
      else if (i < insert + sizeof(before) - 1U) assert(actual == before[i - insert]);
      else if (i < middle_at) assert(with_nonce && actual == nonce);
      else if (i < json_at) assert(actual == middle[i - middle_at]);
      else if (i < next_at) assert(actual == (bytes[0] == '<' ? escaped[i - json_at] : bytes[0]));
      else if (i < close_at) assert(actual == (bytes[1] == '<' ? escaped[i - next_at] : bytes[1]));
      else if (i < suffix_at) assert(actual == after[i - close_at]);
      else assert(actual == page[insert + (i - suffix_at)]);
    }
  } else {
    assert(out.ptr == page && out.len == 1U);
  }
  femu_arena_destroy(&arena);
}
