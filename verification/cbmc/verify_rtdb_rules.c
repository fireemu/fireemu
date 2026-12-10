/* Realtime Database rules reader (native/rtdb/femu_rtdb_rules_file.c): the cores the PAL kernels leave open.
 *
 * - decode_lossy reads one scalar value or one U+FFFD per maximal invalid sequence, as `String::from_utf8_lossy`
 *   does. Checked against well-formedness written out here independently (Unicode table 3-7): a well-formed
 *   sequence decodes to its value and consumes its width; anything else gives U+FFFD and consumes exactly the
 *   longest prefix that could still begin a well-formed sequence (at least one byte); a decoded value is a scalar
 *   value and re-encodes (utf8_put, utf8_len) to the very bytes read.
 * - read_unit_escape reads exactly the four hex digits after a `u` (checked against a reading written out here): it
 *   succeeds only on four digits with their value, stops on the last digit or on the first character that is not
 *   one, moves the column by the UTF-16 units it passed (never the line), and refuses there with "Parse error."
 *   unless asked to be quiet. (read_string as a whole is past what CBMC unrolls in minutes: its growth of four
 *   arrays through realloc; the unit tests, the recorded answers and the fuzz target cover it.) */
#define FEMU_SCALAR_SCANS 1

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../../native/rtdb/femu_rtdb_rules_file.c"

uint8_t nondet_u8(void);
uint32_t nondet_u32(void);
size_t nondet_size(void);

/* Table 3-7: whether bytes[0..k) can begin a well-formed UTF-8 sequence (k >= 1), and the width it needs. */
static size_t spec_width(uint8_t b0) {
  if (b0 < 0x80U) return 1U;
  if (b0 >= 0xC2U && b0 <= 0xDFU) return 2U;
  if (b0 >= 0xE0U && b0 <= 0xEFU) return 3U;
  if (b0 >= 0xF0U && b0 <= 0xF4U) return 4U;
  return 0U;
}

static int spec_second_ok(uint8_t b0, uint8_t b1) {
  if (b0 == 0xE0U) return b1 >= 0xA0U && b1 <= 0xBFU;
  if (b0 == 0xEDU) return b1 >= 0x80U && b1 <= 0x9FU;
  if (b0 == 0xF0U) return b1 >= 0x90U && b1 <= 0xBFU;
  if (b0 == 0xF4U) return b1 >= 0x80U && b1 <= 0x8FU;
  return b1 >= 0x80U && b1 <= 0xBFU;
}

static int spec_prefix_ok(const uint8_t *b, size_t k) {
  size_t w = spec_width(b[0]);
  if (w == 0U || k > w) return 0;
  for (size_t i = 1U; i < k; i++) {
    if (i == 1U ? !spec_second_ok(b[0], b[1]) : (b[i] < 0x80U || b[i] > 0xBFU)) return 0;
  }
  return 1;
}

/* Harness 1: one step of the lossy decoding. */
void proof_rtdb_rules_decode_lossy(void) {
  uint8_t text[4];
  for (size_t i = 0U; i < 4U; i++) text[i] = nondet_u8();
  size_t len = nondet_size();
  __CPROVER_assume(len >= 1U && len <= 4U);
  size_t at = 0U;
  uint32_t cp = decode_lossy(text, len, &at);
  assert(at >= 1U && at <= len);
  size_t w = spec_width(text[0]);
  int well_formed = w != 0U && w <= len && spec_prefix_ok(text, w);
  if (well_formed) {
    assert(at == w);
    assert(cp <= 0x10FFFFU && !(cp >= 0xD800U && cp <= 0xDFFFU));
    uint8_t again[4];
    assert(utf8_len(cp) == w);
    assert(utf8_put(again, cp) == w);
    for (size_t i = 0U; i < w; i++) assert(again[i] == text[i]);
  } else {
    assert(cp == 0xFFFDU);
    /* The maximal subpart: a lone byte that begins nothing, or the longest prefix that could still begin a
       well-formed sequence. */
    if (w == 0U) {
      assert(at == 1U);
    } else {
      assert(at < w && spec_prefix_ok(text, at));
      if (at < len) assert(!spec_prefix_ok(text, at + 1U));
    }
  }
}

/* Harness 2: the four hex digits of a `\u` escape, and the places the reader moves through. */
void proof_rtdb_rules_unit_escape(void) {
  uint32_t chars[6];
  size_t n = nondet_size();
  __CPROVER_assume(n >= 1U && n <= 6U);
  for (size_t i = 0U; i < 6U; i++) {
    chars[i] = nondet_u32();
    __CPROVER_assume(chars[i] <= 0x10FFFFU);
  }
  chars[0] = 'u';
  /* The owner's list is a fixed array (a refusal records two blocks): growing it through realloc would put pointers
     in a dynamic object written at a symbolic index, a shape CBMC 6.11 may convert wrongly
     (verification/cbmc/tools/run_prog.sh). */
  void *slots[4];
  owner_t owner = {slots, 0U, 4U};
  reader_t r;
  memset(&r, 0, sizeof(r));
  r.chars = chars;
  r.n = n;
  r.line = nondet_u32() % 8U + 1U;
  r.column = nondet_u32() % 8U + 1U;
  r.owner = &owner;
  size_t line0 = r.line, column0 = r.column;
  bool quiet = nondet_u8() & 1U;
  uint32_t value = 0xFFFFFFFFU;
  bool ok = read_unit_escape(&r, quiet, &value);
  /* The independent reading: the four characters after the `u`, each a hex digit. */
  size_t digits = 0U;
  uint32_t want = 0U;
  while (digits < 4U && 1U + digits < n) {
    uint32_t c = chars[1U + digits];
    uint32_t d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10U
               : c >= 'A' && c <= 'F' ? c - 'A' + 10U : 16U;
    if (d == 16U) break;
    want = want * 16U + d;
    digits++;
  }
  assert(ok == (digits == 4U));
  /* The reader stops on the last digit read, or on the character that is not one (or at the end). */
  assert(r.at == (ok ? 4U : digits + 1U));
  assert(r.line == line0);
  size_t units = 0U;
  for (size_t i = 0U; i < r.at; i++) units += chars[i] >= 0x10000U ? 2U : 1U;
  assert(r.column == column0 + units && r.units == units);
  if (ok) {
    assert(value == want && value <= 0xFFFFU && !r.failed);
  } else if (quiet) {
    assert(!r.failed && r.error == NULL);
  } else {
    assert(r.failed && (r.oom || (r.error != NULL && r.error->line == line0 && r.error->column == column0 + units)));
    assert(r.oom || strcmp(r.error->message, "Parse error.") == 0);
  }
}
