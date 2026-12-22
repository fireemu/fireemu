#define FEMU_RE2_MAX_PATTERN_BYTES 8U
#include "verify_re2_cel.c"

/* Isolate the early length check from recursive parsing. Exercise the escape parser directly. */
void proof_re2_diagnostic(void) {
  const uint8_t pattern[FEMU_RE2_MAX_PATTERN_BYTES + 1U] = {0};
  femu_re2_prog_t program;
  femu_re2_diagnostic_t detail;
  femu_re2_err_t err = femu_re2_compile_diagnostic(femu_slice_from_bytes(pattern, sizeof(pattern)), false, &program, &detail);
  assert(err == FEMU_RE2_ERR_OOM || err == FEMU_RE2_ERR_PATTERN_TOO_LONG);
  assert(!program.heap_owned);
  assert(detail.category != NULL && detail.prefix != NULL && detail.suffix != NULL);
  assert(detail.category[0] == (err == FEMU_RE2_ERR_OOM ? 'r' : 'l') && detail.length == 0U);
  uint32_t cp = 'q';
  re2_parser_t parser = {0};
  parser.cps = &cp;
  parser.len = 1U;
  parser.detail = &detail;
  re2_esc_item_t item;
  bool parsed = parse_escape_item(&parser, false, &item);
  assert(!parsed && parser.err == FEMU_RE2_ERR_SYNTAX);
  assert(detail.length == 1U && detail.argument[0] == 'q');
  /* A possible closing brace in the unused tail of the decode buffer must not complete the escape. */
  const uint32_t chars[] = {'x', '{', '}'};
  parser.cps = chars;
  parser.len = 2U;
  parser.pos = 0U;
  parser.err = FEMU_RE2_OK;
  detail.length = 0U;
  parsed = parse_escape_item(&parser, false, &item);
  assert(!parsed && parser.err == FEMU_RE2_ERR_SYNTAX);
  assert(detail.prefix[0] == 'u' && detail.prefix[1] == 'n');
}

void proof_re2_cause(void) {
  femu_re2_diagnostic_t detail;
  uint32_t cp = nondet_u32();
  __CPROVER_assume(cp <= 0x10FFFFU);
  uint32_t length = nondet_u32();
  __CPROVER_assume(length <= FEMU_RE2_MAX_PATTERN_BYTES);
  detail.length = length;
  re2_cause(&detail, "unknown escape", &cp, 1U, "");
  uint32_t width = cp < 0x80U ? 1U : cp < 0x800U ? 2U : cp < 0x10000U ? 3U : 4U;
  assert(detail.length == (width <= FEMU_RE2_MAX_PATTERN_BYTES - length ? length + width : length));
  assert(detail.length <= FEMU_RE2_MAX_PATTERN_BYTES);
  uint64_t n = (uint64_t)nondet_i64();
  uint64_t digit = nondet_u8();
  __CPROVER_assume(digit < 10U);
  assert(femu_re2_digit_fits(n, digit) == (n <= (UINT64_MAX - digit) / 10U));
}
