/* Pub/Sub registry (native/pubsub/femu_ps_registry.c): what the PAL contracts of its kernels leave open.
 *
 * - The page window: for every profile, page size, list length and start, the selected window is exactly the
 *   reference's `take(limit)` (pagination.rs:34), and a refused size is exactly a strict size outside 0..=1000.
 * - The etag and token encoder: `femu_ps_base64_nopad` writes exactly ceil(4n/3) alphabet characters and a
 *   terminator, never a byte more, and distinct inputs of one length give distinct texts (so an etag names one
 *   incarnation and revision).
 * - The duration order breaks a tie of seconds by nanoseconds, the retention and backoff bounds are intervals of
 *   that order, and the policy counters never leave their 24-bit and 48-bit spaces (0 means exhausted). */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#undef memcpy
#undef memmove
#undef memset

#include "../../native/pubsub/femu_ps_registry.c"

uint8_t nondet_u8(void);
uint32_t nondet_u32(void);
int32_t nondet_i32(void);
uint64_t nondet_u64(void);
int64_t nondet_i64(void);
bool nondet_bool(void);

/* Harness 1: the page window. */
void proof_ps_registry_page_window(void) {
  bool strict = nondet_bool();
  int32_t page_size = nondet_i32();
  uint32_t count = nondet_u32();
  uint32_t start = nondet_u32();
  __CPROVER_assume(start <= count);
  bool ok = femu_ps_page_size_ok(strict, page_size);
  assert(ok == (!strict || (page_size >= 0 && page_size <= 1000)));
  if (!ok) return;
  uint32_t limit = femu_ps_page_limit(strict, page_size);
  uint32_t end = femu_ps_page_end(start, limit, count);
  assert(end >= start && end <= count);
  uint32_t rest = count - start;
  if (page_size > 0) {
    /* `take(page_size)`. */
    assert(end - start == (rest < (uint32_t)page_size ? rest : (uint32_t)page_size));
  } else if (strict) {
    /* Strict 0: everything that is left. */
    assert(end == count);
  } else {
    /* The emulator reads a non-positive size as 1000. */
    assert(end - start == (rest < 1000U ? rest : 1000U));
  }
  /* A page that stops short of the end is full, so a continuation token always follows a non-empty page. */
  if (end < count) assert(end > start);
}

static bool is_alphabet(char c, bool url_safe) {
  if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) return true;
  return url_safe ? (c == '-' || c == '_') : (c == '+' || c == '/');
}

/* Harness 2: the base64 writer over every input of up to nine bytes (an etag is three or nine). */
void proof_ps_registry_base64(void) {
  uint8_t a[9];
  uint8_t b[9];
  for (size_t i = 0U; i < 9U; i++) {
    a[i] = nondet_u8();
    b[i] = nondet_u8();
  }
  size_t len = nondet_u8();
  __CPROVER_assume(len <= 9U);
  bool url_safe = nondet_bool();
  char out_a[16];
  char out_b[16];
  for (size_t i = 0U; i < 16U; i++) {
    out_a[i] = 0x55;
    out_b[i] = 0x55;
  }
  size_t n = femu_ps_base64_nopad(a, len, url_safe, out_a);
  assert(n == (len * 4U + 2U) / 3U);
  assert(out_a[n] == '\0');
  for (size_t i = 0U; i < n; i++) assert(is_alphabet(out_a[i], url_safe));
  for (size_t i = n + 1U; i < 16U; i++) assert(out_a[i] == 0x55);
  /* Injective: equal texts mean equal bytes. */
  size_t m = femu_ps_base64_nopad(b, len, url_safe, out_b);
  assert(m == n);
  bool same_text = true;
  for (size_t i = 0U; i < n; i++) same_text = same_text && out_a[i] == out_b[i];
  bool same_bytes = true;
  for (size_t i = 0U; i < len; i++) same_bytes = same_bytes && a[i] == b[i];
  assert(same_text == same_bytes);
}

/* Harness 3: an etag is four characters before the first write and twelve after, and it fits its buffer. */
void proof_ps_registry_etag(void) {
  uint32_t incarnation = nondet_u32();
  uint64_t revision = nondet_u64();
  bool revised = nondet_bool();
  char out[FEMU_PS_ETAG_MAX_LEN + 4U];
  for (size_t i = 0U; i < sizeof(out); i++) out[i] = 0x55;
  femu_ps_policy_etag(incarnation, revision, revised, out);
  size_t n = revised ? 12U : 4U;
  assert(n <= FEMU_PS_ETAG_MAX_LEN);
  assert(out[n] == '\0');
  for (size_t i = 0U; i < n; i++) assert(is_alphabet(out[i], false));
  for (size_t i = n + 1U; i < sizeof(out); i++) assert(out[i] == 0x55);
}

/* Harness 4: durations and policy counters. */
void proof_ps_registry_durations_and_counters(void) {
  int64_t as = nondet_i64();
  int64_t bs = nondet_i64();
  int32_t an = nondet_i32();
  int32_t bn = nondet_i32();
  __CPROVER_assume(an >= 0 && an <= 999999999 && bn >= 0 && bn <= 999999999);
  /* The order is seconds first, then nanoseconds (both durations are normalized, so this is the order of the total). */
  int32_t c = femu_ps_duration_cmp(as, an, bs, bn);
  int32_t want = as < bs ? -1 : (as > bs ? 1 : (an < bn ? -1 : (an > bn ? 1 : 0)));
  assert(c == want);
  /* Antisymmetric, and zero only for equal durations. */
  assert(femu_ps_duration_cmp(bs, bn, as, an) == -c);
  assert((c == 0) == (as == bs && an == bn));
  /* The bounds are intervals of that order: retention is ten minutes to thirty-one days (configuration.rs), a backoff
   * zero to six hundred seconds (subscription.rs), both inclusive. */
  assert(femu_ps_retention_in_bounds(as, an) ==
         (femu_ps_duration_cmp(as, an, 600, 0) >= 0 && femu_ps_duration_cmp(as, an, 2678400, 0) <= 0));
  assert(femu_ps_backoff_in_bounds(as, an) ==
         (femu_ps_duration_cmp(as, an, 0, 0) >= 0 && femu_ps_duration_cmp(as, an, 600, 0) <= 0));

  uint32_t incarnation = nondet_u32();
  uint32_t next_incarnation = femu_ps_policy_next_incarnation(incarnation);
  assert(next_incarnation <= 0x00ffffffU);
  assert((next_incarnation == 0U) == (incarnation >= 0x00ffffffU));
  assert(next_incarnation == 0U || next_incarnation == incarnation + 1U);
  uint64_t revision = nondet_u64();
  uint64_t next_revision = femu_ps_policy_next_revision(revision);
  assert(next_revision <= 0x0000ffffffffffffULL);
  assert((next_revision == 0U) == (revision >= 0x0000ffffffffffffULL));
  assert(next_revision == 0U || next_revision == revision + 1U);
}
