/* Realtime Database tree keys (native/rtdb/femu_rtdb_tree.c): what the PAL contracts leave open.
 *
 * The tree keeps its records in a byte-ordered store, so the children of a node come out in key order only if the
 * encoded segments compare, as bytes, the way `femu_rtdb_name_compare` orders the keys.
 *
 * - The lead byte map is a bijection and its inverse is `femu_rtdb_tree_lead_decode`.
 * - On every pair of valid UTF-8 keys without a zero byte up to the bound, the byte order of the encoded segments
 *   is the key order, and no segment is a proper prefix of another (so a key's records never fall inside the range
 *   of a sibling).
 * - The same over strings of signs, digits and a letter, long enough for integer keys with leading zeros.
 * - Decoding an encoded segment gives the key back and consumes the whole segment. */
#define FEMU_SCALAR_SCANS 1

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../../native/base/femu_utf8.c"
#include "../../native/rtdb/femu_rtdb_key.c"
#include "../../native/rtdb/femu_rtdb_tree.c"

uint8_t nondet_u8(void);
size_t nondet_size(void);

static int sign_of(int v) { return v == 0 ? 0 : (v < 0 ? -1 : 1); }

/* The byte order of two segments; `prefix` is set when one is a proper prefix of the other. */
static int cmp_segments(const uint8_t *a, size_t an, const uint8_t *b, size_t bn, bool *prefix) {
  size_t n = an < bn ? an : bn;
  *prefix = false;
  for (size_t i = 0U; i < n; i++) {
    if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
  }
  *prefix = an != bn;
  return an == bn ? 0 : (an < bn ? -1 : 1);
}

/* Harness 1: the lead byte map and its inverse. */
void proof_rtdb_tree_lead_bijection(void) {
  uint8_t b = nondet_u8();
  uint8_t c = nondet_u8();
  assert(femu_rtdb_tree_lead_decode(femu_rtdb_tree_lead_encode(b)) == b);
  assert(femu_rtdb_tree_lead_encode(femu_rtdb_tree_lead_decode(b)) == b);
  if (b != c) assert(femu_rtdb_tree_lead_encode(b) != femu_rtdb_tree_lead_encode(c));
  /* Bytes that are not the lead of a three or four byte sequence stay, so the terminator stays below every byte. */
  if (b < 0xEEU) assert(femu_rtdb_tree_lead_encode(b) == b);
}

#define RT_KEY_BYTES 4U
#define RT_SEG_CAP 16U

static void check_pair(const uint8_t *a, size_t al, const uint8_t *b, size_t bl) {
  uint8_t ea[RT_SEG_CAP], eb[RT_SEG_CAP];
  size_t na = femu_rtdb_tree_encode_key(a, al, ea);
  size_t nb = femu_rtdb_tree_encode_key(b, bl, eb);
  assert(na <= RT_SEG_CAP && nb <= RT_SEG_CAP);
  bool prefix = false;
  int by_bytes = cmp_segments(ea, na, eb, nb, &prefix);
  assert(by_bytes == sign_of(femu_rtdb_name_compare(a, al, b, bl)));
  assert(!prefix);
  /* Every segment sorts below the tag that closes a range. */
  assert(ea[0] < 0x03U);
}

/* Harness 2: the segment order is the key order on valid UTF-8 keys. */
void proof_rtdb_tree_segment_order(void) {
  uint8_t a[RT_KEY_BYTES], b[RT_KEY_BYTES];
  size_t al = nondet_size(), bl = nondet_size();
  __CPROVER_assume(al >= 1U && al <= RT_KEY_BYTES && bl >= 1U && bl <= RT_KEY_BYTES);
  for (size_t i = 0U; i < RT_KEY_BYTES; i++) {
    a[i] = nondet_u8();
    b[i] = nondet_u8();
    __CPROVER_assume(a[i] != 0U && b[i] != 0U);
  }
  __CPROVER_assume(femu_utf8_validate(a, al) && femu_utf8_validate(b, bl));
  check_pair(a, al, b, bl);
}

#define RT_INT_KEY_BYTES 5U

/* Harness 3: the same where integer keys meet each other and text keys (`-0`, `01`, `-`, `1a`). */
void proof_rtdb_tree_segment_order_int(void) {
  static const uint8_t alphabet[5] = {'-', '0', '1', '9', 'a'};
  uint8_t a[RT_INT_KEY_BYTES], b[RT_INT_KEY_BYTES];
  size_t al = nondet_size(), bl = nondet_size();
  __CPROVER_assume(al >= 1U && al <= RT_INT_KEY_BYTES && bl >= 1U && bl <= RT_INT_KEY_BYTES);
  for (size_t i = 0U; i < RT_INT_KEY_BYTES; i++) {
    uint8_t pa = nondet_u8(), pb = nondet_u8();
    __CPROVER_assume(pa < 5U && pb < 5U);
    a[i] = alphabet[pa];
    b[i] = alphabet[pb];
  }
  check_pair(a, al, b, bl);
}

/* Harness 4: decoding gives the key back. */
void proof_rtdb_tree_segment_round_trip(void) {
  static const uint8_t alphabet[8] = {'-', '0', '7', 'a', 0xEEU, 0xEFU, 0xF0U, 0xF4U};
  uint8_t key[RT_KEY_BYTES], seg[RT_SEG_CAP], back[RT_SEG_CAP];
  size_t len = nondet_size();
  __CPROVER_assume(len >= 1U && len <= RT_KEY_BYTES);
  for (size_t i = 0U; i < RT_KEY_BYTES; i++) {
    uint8_t pick = nondet_u8();
    __CPROVER_assume(pick < 8U);
    key[i] = alphabet[pick];
  }
  size_t n = femu_rtdb_tree_encode_key(key, len, seg);
  size_t back_len = 0U;
  /* Bytes of a following segment do not change what is read. */
  for (size_t i = n; i < RT_SEG_CAP; i++) seg[i] = nondet_u8();
  size_t used = femu_rtdb_tree_decode_key(seg, RT_SEG_CAP, back, &back_len);
  assert(used == n);
  assert(back_len == len);
  assert(memcmp(back, key, len) == 0);
}
