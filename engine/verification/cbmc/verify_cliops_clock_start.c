#include "../../tools/femu_cli_exec.h"
#include "../../native/io/femu_clock.c"
#include <assert.h>

uint8_t nondet_byte(void);

/* Check UTC seconds in the epoch minute, plus malformed or incomplete time zone suffixes. */
void proof_cliops_clock_start(void) {
  char text[] = "1970-01-01T00:00:00Z";
  uint8_t seconds = nondet_byte() % 100U;
  char suffix = (char)nondet_byte();
  text[17] = (char)('0' + seconds / 10U);
  text[18] = (char)('0' + seconds % 10U);
  text[19] = suffix;

  femu_i128_t instant = {1, 1};
  size_t offset = SIZE_MAX;
  bool valid = femu_cli_clock_start(text, &instant, &offset);
  bool utc = suffix == 'Z' || suffix == 'z';
  assert(valid == (utc && seconds < 60U));
  assert(instant.hi == 0);
  assert(instant.lo == (valid ? (uint64_t)seconds * 1000000000U : 0U));
  if (!valid) {
    size_t expected = utc ? 17U : suffix == '.' || suffix == '+' || suffix == '-' ? 20U : 19U;
    assert(offset == expected);
  }
}
