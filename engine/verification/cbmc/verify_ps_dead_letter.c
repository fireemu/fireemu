/* Pub/Sub dead-letter forwarding (native/pubsub/femu_ps_dead_letter.c): what the PAL contracts of its kernels leave
 * open.
 *
 * - The attempt limit: a message is reserved for the dead-letter topic exactly when a limit is in force and its
 *   attempts reached it, so with a limit of 5 the fifth delivery is the last one and the sixth pull reserves it.
 * - The fraction digits of the strict publish-time attribute are not here: their PAL contract is complete (d digits
 *   exactly when 10^(9-d) divides the count and 10^(10-d) does not), and Z3 proves it at once, while the same
 *   statement as a CBMC harness (divisions by constants on a 30-bit value) ran for over nine minutes.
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

/* Harness 2: the project number check against the reference's rule. */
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
