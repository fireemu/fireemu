/* Realtime Database keys (native/rtdb/femu_rtdb_key.c): what the PAL contracts leave open.
 *
 * - `femu_rtdb_utf16_rank` orders every pair of Unicode scalar values as their UTF-16 code unit sequences compare.
 * - `femu_rtdb_utf16_cmp` equals the UTF-16 code unit order on every pair of valid UTF-8 strings up to the bound.
 * - `femu_rtdb_key_as_int` equals the reference's `key_as_int` (key.rs:46-58) on every byte string up to the bound.
 * - `femu_rtdb_name_compare` is antisymmetric and is 0 exactly on equal strings, on every valid pair up to the bound. */
#define FEMU_SCALAR_SCANS 1

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../../native/base/femu_utf8.c"
#include "../../native/rtdb/femu_rtdb_key.c"

uint8_t nondet_u8(void);
uint32_t nondet_u32(void);
size_t nondet_size(void);

/* The UTF-16 code units of the scalar `cp`. */
static size_t utf16_units(uint32_t cp, uint16_t units[2]) {
  if (cp < 0x10000U) {
    units[0] = (uint16_t)cp;
    return 1U;
  }
  uint32_t v = cp - 0x10000U;
  units[0] = (uint16_t)(0xD800U + (v >> 10));
  units[1] = (uint16_t)(0xDC00U + (v & 0x3FFU));
  return 2U;
}

static int cmp_units(const uint16_t *a, size_t an, const uint16_t *b, size_t bn) {
  size_t n = an < bn ? an : bn;
  for (size_t i = 0U; i < n; i++) {
    if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return an == bn ? 0 : (an < bn ? -1 : 1);
}

static uint32_t nondet_scalar(void) {
  uint32_t cp = nondet_u32();
  __CPROVER_assume(cp <= 0x10FFFFU && !(cp >= 0xD800U && cp <= 0xDFFFU));
  return cp;
}

/* Harness 1: the rank orders scalars as UTF-16 does. */
void proof_rtdb_utf16_rank_order(void) {
  uint32_t x = nondet_scalar();
  uint32_t y = nondet_scalar();
  uint16_t ux[2], uy[2];
  size_t nx = utf16_units(x, ux);
  size_t ny = utf16_units(y, uy);
  uint32_t rx = femu_rtdb_utf16_rank(x);
  uint32_t ry = femu_rtdb_utf16_rank(y);
  int by_rank = rx == ry ? 0 : (rx < ry ? -1 : 1);
  assert(by_rank == cmp_units(ux, nx, uy, ny));
}

#define RT_MAX_BYTES 5U

/* The UTF-16 code units of valid UTF-8 `s`. */
static size_t utf8_to_units(const uint8_t *s, size_t len, uint16_t *out) {
  size_t n = 0U, at = 0U;
  while (at < len) {
    uint32_t cp = 0U;
    size_t w = decode_at(s, len, at, &cp);
    assert(w > 0U);
    n += utf16_units(cp, out + n);
    at += w;
  }
  return n;
}

/* Harness 2: the UTF-16 comparison of UTF-8 strings. */
void proof_rtdb_utf16_cmp(void) {
  uint8_t a[RT_MAX_BYTES], b[RT_MAX_BYTES];
  size_t al = nondet_size(), bl = nondet_size();
  __CPROVER_assume(al <= RT_MAX_BYTES && bl <= RT_MAX_BYTES);
  for (size_t i = 0U; i < RT_MAX_BYTES; i++) {
    a[i] = nondet_u8();
    b[i] = nondet_u8();
  }
  __CPROVER_assume(femu_utf8_validate(a, al) && femu_utf8_validate(b, bl));
  uint16_t ua[2U * RT_MAX_BYTES], ub[2U * RT_MAX_BYTES];
  size_t na = utf8_to_units(a, al, ua);
  size_t nb = utf8_to_units(b, bl, ub);
  assert(femu_rtdb_utf16_cmp(a, al, b, bl) == cmp_units(ua, na, ub, nb));
}

/* The reference's `key_as_int`, step by step. */
static bool spec_key_as_int(const uint8_t *key, size_t len, int32_t *out) {
  size_t start = (len > 0U && key[0] == '-') ? 1U : 0U;
  if (start == len) return false;
  for (size_t i = start; i < len; i++) {
    if (key[i] < '0' || key[i] > '9') return false;
  }
  size_t first = start;
  while (first < len && key[first] == '0') first++;
  if (len - first > 10U) return false;
  int64_t v = 0;
  for (size_t i = first; i < len; i++) v = v * 10 + (key[i] - '0');
  if (start == 1U) v = -v;
  if (v < INT32_MIN || v > INT32_MAX) return false;
  *out = (int32_t)v;
  return true;
}

#define RT_INT_BYTES 13U

/* Harness 3: integer keys over every string of '-', '0', '1', '2', '9', 'a' up to the bound (long enough for an
 * eleven-digit number after a sign and a zero). */
void proof_rtdb_key_as_int(void) {
  static const uint8_t alphabet[6] = {'-', '0', '1', '2', '9', 'a'};
  uint8_t key[RT_INT_BYTES];
  size_t len = nondet_size();
  __CPROVER_assume(len <= RT_INT_BYTES);
  for (size_t i = 0U; i < RT_INT_BYTES; i++) {
    uint8_t pick = nondet_u8();
    __CPROVER_assume(pick < 6U);
    key[i] = alphabet[pick];
  }
  int32_t got = 7, want = 7;
  bool ok = femu_rtdb_key_as_int(key, len, &got);
  bool spec = spec_key_as_int(key, len, &want);
  assert(ok == spec);
  if (ok) assert(got == want);
}

/* Harness 4: the key order is antisymmetric and total on valid UTF-8 keys up to the bound. */
void proof_rtdb_name_compare_antisymmetric(void) {
  uint8_t a[4], b[4];
  size_t al = nondet_size(), bl = nondet_size();
  __CPROVER_assume(al <= 4U && bl <= 4U);
  for (size_t i = 0U; i < 4U; i++) {
    a[i] = nondet_u8();
    b[i] = nondet_u8();
  }
  __CPROVER_assume(femu_utf8_validate(a, al) && femu_utf8_validate(b, bl));
  int ab = femu_rtdb_name_compare(a, al, b, bl);
  int ba = femu_rtdb_name_compare(b, bl, a, al);
  assert(ab == -ba);
  assert(ab >= -1 && ab <= 1);
  assert((ab == 0) == (al == bl && memcmp(a, b, al) == 0));
}
