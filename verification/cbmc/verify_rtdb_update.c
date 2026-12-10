/* Realtime Database multi-path updates (native/rtdb/femu_rtdb_update.c): the keys of an update entry below the base,
 * which the PATCH echo gathers by, for every path text up to a few bytes (any bytes, malformed ones included).
 *
 * - The count is the number of `/`-separated segments after the first `skip` (none for the empty text), at most the
 *   room given; nothing is written past it.
 * - Each key written is a whole segment of the text: it lies inside the text, holds no `/`, starts at the text's start
 *   or after a `/` and ends at the text's end or before one, and the k-th written is segment `skip + k`.
 * Slices are checked through their offsets into the text (no read through a slice's own pointer, see VERIFICATION.md
 * on CBMC 6.11 and member pointers). */
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../../native/rtdb/femu_rtdb_update.c"

uint8_t nondet_u8(void);
size_t nondet_size(void);

#define N 6U
#define CAP 4U

void proof_rtdb_keys_after(void) {
  uint8_t text[N];
  femu_slice_t out[CAP];
  size_t len = nondet_size(), skip = nondet_size(), cap = nondet_size();
  __CPROVER_assume(len <= N && skip <= 3U && cap <= CAP);
  for (size_t i = 0U; i < N; i++) text[i] = nondet_u8();
  for (size_t k = 0U; k < CAP; k++) out[k] = femu_slice_from_bytes(NULL, 99U);
  size_t got = femu_rtdb_keys_after(text, len, skip, out, cap);
  size_t segments = 0U;
  if (len > 0U) {
    segments = 1U;
    for (size_t i = 0U; i < len; i++) segments += text[i] == '/' ? 1U : 0U;
  }
  size_t want = segments > skip ? segments - skip : 0U;
  if (want > cap) want = cap;
  assert(got == want);
  for (size_t k = 0U; k < CAP; k++) {
    if (k >= got) {
      assert(out[k].ptr == NULL && out[k].len == 99U);
      continue;
    }
    assert(out[k].ptr >= text && out[k].ptr <= text + len);
    size_t start = (size_t)(out[k].ptr - text), end = start + out[k].len;
    assert(end <= len);
    assert(start == 0U || text[start - 1U] == '/');
    assert(end == len || text[end] == '/');
    size_t before = 0U;
    for (size_t i = 0U; i < N; i++) {
      if (i < start) before += text[i] == '/' ? 1U : 0U;
      if (i >= start && i < end) assert(text[i] != '/');
    }
    assert(before == skip + k);
  }
}
