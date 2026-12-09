/* The admission of regular-expression literals (test/rtdb12b/femu_rtdb_regex_admission.c, the
 * second implementation the tests and the fuzz target hold the product's check against): what the PAL contracts
 * leave open.
 *
 * - A repetition count of any number of digits, folded with femu_rtdb_regex_count_push, is the number the digits
 *   spell when that is a Java int, and the overflow mark otherwise (by induction on the digits): leading zeros do
 *   not matter, and no number above 2147483647 comes out as a count.
 * - The two table lookups (a unit in sorted, disjoint ranges; a unit's image in pairs sorted by their first unit)
 *   answer as a walk over the whole table does, for every table of up to four rows.
 * - The reader's UTF-8 decoder accepts exactly the text femu_utf8_validate accepts, for every text of up to five
 *   bytes, yields as many units as femu_utf8_utf16_units counts, never a lone surrogate, and leaves nothing
 *   allocated when the check's memory is released, also when an allocation fails. */
#define FEMU_SCALAR_SCANS 1

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../../native/base/femu_utf8.c"
#include "../../test/rtdb12b/femu_rtdb_regex_admission.c"

uint8_t nondet_u8(void);
uint16_t nondet_u16(void);
uint64_t nondet_u64(void);
size_t nondet_size(void);

#define RX_ROWS 4U
#define RX_TEXT 5U

/* Harness 1: counts, one digit at a time. `spelled` is the number the digits read so far spell (any number: a count
   has any number of digits); the fold holds it while it is a Java int and the overflow mark from then on, and one
   more digit keeps that so. */
void proof_rtdb_regex_count_digits(void) {
  uint64_t spelled = nondet_u64();
  uint8_t digit = nondet_u8();
  __CPROVER_assume(spelled <= (UINT64_MAX - 9U) / 10U && digit <= 9U);
  uint32_t folded = spelled <= FEMU_RTDB_REGEX_COUNT_MAX ? (uint32_t)spelled : FEMU_RTDB_REGEX_COUNT_OVERFLOW;
  uint64_t next = spelled * 10U + digit;
  uint32_t pushed = femu_rtdb_regex_count_push(folded, digit);
  assert(pushed == (next <= FEMU_RTDB_REGEX_COUNT_MAX ? (uint32_t)next : FEMU_RTDB_REGEX_COUNT_OVERFLOW));
  /* No digits spell zero, which is where the reader starts. */
  assert(femu_rtdb_regex_count_push(0U, digit) == digit);
}

/* Harness 2: the lookups. */
void proof_rtdb_regex_table_lookup(void) {
  femu_rtdb_java21_pair_t ranges[RX_ROWS], pairs[RX_ROWS];
  size_t count = nondet_size();
  __CPROVER_assume(count <= RX_ROWS);
  for (size_t i = 0U; i < RX_ROWS; i++) {
    ranges[i].first = nondet_u16();
    ranges[i].second = nondet_u16();
    pairs[i].first = nondet_u16();
    pairs[i].second = nondet_u16();
  }
  for (size_t i = 0U; i < count; i++) {
    __CPROVER_assume(ranges[i].first <= ranges[i].second);
    if (i > 0U) {
      __CPROVER_assume(ranges[i - 1U].second < ranges[i].first);
      __CPROVER_assume(pairs[i - 1U].first < pairs[i].first);
    }
  }
  uint16_t unit = nondet_u16();
  bool inside = false;
  uint16_t image = unit;
  for (size_t i = 0U; i < count; i++) {
    if (ranges[i].first <= unit && unit <= ranges[i].second) inside = true;
    if (pairs[i].first == unit) image = pairs[i].second;
  }
  assert(femu_rtdb_java21_in_ranges(ranges, count, unit) == inside);
  assert(femu_rtdb_java21_mapped(pairs, count, unit) == image);
}

/* Harness 3: the decoder. */
void proof_rtdb_regex_utf8_units(void) {
  uint8_t text[RX_TEXT];
  size_t len = nondet_size();
  __CPROVER_assume(len <= RX_TEXT);
  for (size_t i = 0U; i < RX_TEXT; i++) text[i] = nondet_u8();

  femu_ra_ctx_t ctx;
  ctx_init(&ctx, NULL);
  size_t count = 0U;
  uint16_t *units = decode_utf8(&ctx, text, len, &count);
  bool valid = femu_utf8_validate(text, len);
  if (units != NULL) {
    size_t expected = 0U;
    assert(valid);
    assert(femu_utf8_utf16_units(text, len, &expected) && expected == count);
    assert(ctx.fail == FEMU_RA_FAIL_NONE);
    for (size_t i = 0U; i < count; i++) {
      bool high = units[i] >= 0xD800U && units[i] <= 0xDBFFU;
      bool low = units[i] >= 0xDC00U && units[i] <= 0xDFFFU;
      if (high) assert(i + 1U < count && units[i + 1U] >= 0xDC00U && units[i + 1U] <= 0xDFFFU);
      if (low) assert(i > 0U && units[i - 1U] >= 0xD800U && units[i - 1U] <= 0xDBFFU);
    }
  } else {
    assert(ctx.fail == FEMU_RA_FAIL_OOM || (ctx.fail == FEMU_RA_FAIL_ENCODING && !valid));
  }
  ctx_release(&ctx);
  assert(ctx.blocks == NULL && ctx.live == 0U);
}
