/* Pub/Sub dead-letter forwarding (native/pubsub/femu_ps_dead_letter.c): what the PAL contracts of its kernels leave
 * open.
 *
 * - The attempt limit: a message is reserved for the dead-letter topic exactly when a limit is in force and its
 *   attempts reached it, so with a limit of 5 the fifth delivery is the last one and the sixth pull reserves it.
 * - The fraction of the strict publish-time attribute: for every nanosecond count below one second, the kept digits
 *   are nine minus the trailing zeros: every dropped digit is 0 (nothing is lost) and the last kept digit is not (so
 *   the trimmed text is the reference's `trim_end_matches('0')`).
 * - The project number check is exactly the reference's: 1 to 20 ASCII digits without a leading zero
 *   (state.rs:320-333), for every byte string up to 22 bytes. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#undef memcpy
#undef memmove
#undef memset

#include "../../native/pubsub/femu_ps_dead_letter.c"

uint8_t nondet_u8(void);
uint32_t nondet_u32(void);
bool nondet_bool(void);
size_t nondet_size(void);

/* Harness 1: the attempt limit. */
void proof_ps_dead_letter_attempt_limit(void) {
  bool has_limit = nondet_bool();
  uint32_t attempt = nondet_u32();
  uint32_t limit = nondet_u32();
  bool exhausted = femu_ps_dead_letter_exhausted(has_limit, attempt, limit);
  assert(exhausted == (has_limit && attempt >= limit));
  /* No limit: never reserved. A limit: every attempt below it is delivered again, every attempt from it on is not. */
  if (!has_limit) assert(!exhausted);
  if (has_limit && attempt < limit) assert(!exhausted);
  if (has_limit && attempt >= limit) assert(exhausted);
  /* Monotone in the attempt: once reserved, a later attempt count is reserved as well. */
  if (exhausted && attempt < UINT32_MAX) assert(femu_ps_dead_letter_exhausted(has_limit, attempt + 1U, limit));
  /* The budget of five (the minimum the reference admits): attempts 1..4 are delivered again, the fifth is not. */
  assert(!femu_ps_dead_letter_exhausted(true, 4U, 5U));
  assert(femu_ps_dead_letter_exhausted(true, 5U, 5U));
}

/* Harness 2: the fraction digits. */
void proof_ps_dead_letter_fraction(void) {
  uint32_t nanos = nondet_u32();
  __CPROVER_assume(nanos < 1000000000U);
  uint32_t digits = femu_ps_fraction_digits(nanos);
  assert(digits <= 9U);
  /* `digits` is d exactly when the 9-d dropped digits are all zero (nothing is lost) and the last kept digit is not
   * (no trailing zero survives): 10^(9-d) divides the count and 10^(10-d) does not. Stated with divisions by
   * constants only: a division of the kept value by a symbolic power of ten did not finish in eight minutes. */
  bool exact = false;
  switch (digits) {
    case 0U: exact = nanos == 0U; break;
    case 1U: exact = nanos % 100000000U == 0U && nanos != 0U; break;
    case 2U: exact = nanos % 10000000U == 0U && nanos % 100000000U != 0U; break;
    case 3U: exact = nanos % 1000000U == 0U && nanos % 10000000U != 0U; break;
    case 4U: exact = nanos % 100000U == 0U && nanos % 1000000U != 0U; break;
    case 5U: exact = nanos % 10000U == 0U && nanos % 100000U != 0U; break;
    case 6U: exact = nanos % 1000U == 0U && nanos % 10000U != 0U; break;
    case 7U: exact = nanos % 100U == 0U && nanos % 1000U != 0U; break;
    case 8U: exact = nanos % 10U == 0U && nanos % 100U != 0U; break;
    default: exact = nanos % 10U != 0U; break;
  }
  assert(exact);
}

/* Harness 3: the project number check against the reference's rule. */
void proof_ps_dead_letter_project_number(void) {
  uint8_t bytes[22];
  for (size_t i = 0U; i < sizeof(bytes); i++) bytes[i] = nondet_u8();
  size_t len = nondet_size();
  __CPROVER_assume(len <= sizeof(bytes));
  bool digits = true;
  for (size_t i = 0U; i < len; i++) digits = digits && bytes[i] >= (uint8_t)'0' && bytes[i] <= (uint8_t)'9';
  bool expected = len >= 1U && len <= 20U && bytes[0] != (uint8_t)'0' && digits;
  assert(femu_ps_project_number_ok(bytes, len) == expected);
}
