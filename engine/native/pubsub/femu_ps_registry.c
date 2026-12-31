#include "femu_ps_schema.h"
#include "femu_ps_registry.h"
#include "femu_ps_numbers.h"
#include "femu_snapshot_bytes.h"
#include "femu_key_index.h"


/* --- C-with-PAL kernels (scripts/verify-pal.sh) --- */

uint32_t femu_ps_reset_action(bool owned, bool loses_topic)
  _ensures(owned ==> return == 1)
  _ensures((!owned && loses_topic) ==> return == 2)
  _ensures((!owned && !loses_topic) ==> return == 0)
{
  if (owned) {
    return 1U;
  }
  if (loses_topic) {
    return 2U;
  }
  return 0U;
}

bool femu_ps_page_size_ok(bool strict, int32_t page_size)
  _ensures(return == (!strict || (page_size >= 0 && page_size <= 1000)))
{
  if (!strict) {
    return true;
  }
  return page_size >= 0 && page_size <= 1000;
}

uint32_t femu_ps_page_limit(bool strict, int32_t page_size)
  _ensures(return >= 1)
  _ensures((strict && page_size <= 0) ==> return == 4294967295U)
  _ensures((!strict && page_size <= 0) ==> return == 1000)
{
  if (page_size <= 0) {
    if (strict) {
      return 4294967295U;
    }
    return 1000U;
  }
  return (uint32_t)page_size;
}

uint32_t femu_ps_page_end(uint32_t start, uint32_t limit, uint32_t count)
  _requires(start <= count)
  _ensures(return >= start && return <= count)
  _ensures(return - start <= limit)
{
  if (limit >= count - start) {
    return count;
  }
  return start + limit;
}

int32_t femu_ps_duration_cmp(int64_t a_seconds, int32_t a_nanos, int64_t b_seconds, int32_t b_nanos)
  _requires(a_nanos >= 0 && a_nanos <= 999999999 && b_nanos >= 0 && b_nanos <= 999999999)
  _ensures(return >= -1 && return <= 1)
  _ensures((a_seconds == b_seconds && a_nanos == b_nanos) ==> return == 0)
  _ensures(a_seconds < b_seconds ==> return == -1)
  _ensures(a_seconds > b_seconds ==> return == 1)
  _ensures((a_seconds == b_seconds && a_nanos < b_nanos) ==> return == -1)
  _ensures((a_seconds == b_seconds && a_nanos > b_nanos) ==> return == 1)
{
  if (a_seconds < b_seconds) {
    return -1;
  }
  if (a_seconds > b_seconds) {
    return 1;
  }
  if (a_nanos < b_nanos) {
    return -1;
  }
  if (a_nanos > b_nanos) {
    return 1;
  }
  return 0;
}

bool femu_ps_retention_in_bounds(int64_t seconds, int32_t nanos)
  _requires(nanos >= 0 && nanos <= 999999999)
  _ensures(return == (seconds >= 600 && (seconds < 2678400 || (seconds == 2678400 && nanos == 0))))
{
  if (seconds < 600LL) {
    return false;
  }
  if (seconds < 2678400LL) {
    return true;
  }
  return seconds == 2678400LL && nanos == 0;
}

bool femu_ps_backoff_in_bounds(int64_t seconds, int32_t nanos)
  _requires(nanos >= 0 && nanos <= 999999999)
  _ensures(return == (seconds >= 0 && (seconds < 600 || (seconds == 600 && nanos == 0))))
{
  if (seconds < 0LL) {
    return false;
  }
  if (seconds < 600LL) {
    return true;
  }
  return seconds == 600LL && nanos == 0;
}

uint32_t femu_ps_policy_next_incarnation(uint32_t current)
  _ensures(current < 16777215U ==> return == current + 1)
  _ensures(current >= 16777215U ==> return == 0)
{
  if (current >= 16777215U) {
    return 0U;
  }
  return current + 1U;
}

uint64_t femu_ps_policy_next_revision(uint64_t current)
  _ensures(current < 281474976710655ULL ==> return == current + 1)
  _ensures(current >= 281474976710655ULL ==> return == 0)
{
  if (current >= 281474976710655ULL) {
    return 0ULL;
  }
  return current + 1ULL;
}

uint8_t femu_ps_base64_char(uint32_t six_bits, bool url_safe)
  _requires(six_bits < 64)
  _ensures(return == FEMU_PS_BASE64_CHAR(six_bits, url_safe))
{
  if (six_bits < 26U) {
    return (uint8_t)(65U + six_bits);
  }
  if (six_bits < 52U) {
    return (uint8_t)(97U + (six_bits - 26U));
  }
  if (six_bits < 62U) {
    return (uint8_t)(48U + (six_bits - 52U));
  }
  if (six_bits == 62U) {
    if (url_safe) {
      return 45U;
    }
    return 43U;
  }
  if (url_safe) {
    return 95U;
  }
  return 47U;
}

/* A duration's whole seconds and nanosecond fraction as written after its sign: a negative duration with a fraction
 * has one second less, and the fraction is what is left to the next whole second. */
static void femu_ps_duration_parts(int64_t seconds, int32_t nanos, _out uint64_t *whole, _out uint32_t *fraction)
  _requires(nanos >= 0 && nanos <= 999999999)
  _ensures(seconds >= 0 ==> ((_specint)*whole == (_specint)seconds && *fraction == nanos))
  _ensures((seconds < 0 && nanos > 0) ==> ((_specint)*whole == -(_specint)seconds - 1 && *fraction == 1000000000 - nanos))
  _ensures((seconds < 0 && nanos == 0) ==> ((_specint)*whole == -(_specint)seconds && *fraction == 0))
{
  if (seconds >= 0) {
    *whole = (uint64_t)seconds;
    *fraction = (uint32_t)nanos;
    return;
  }
  uint64_t magnitude = femu_ps_i64_magnitude(seconds);
  *whole = nanos > 0 ? magnitude - 1U : magnitude;
  *fraction = nanos > 0 ? 1000000000U - (uint32_t)nanos : 0U;
}

#define FEMU_PS_DIGIT9(f, k) ((f) / FEMU_PS_P10N(8 - (k)) % 10)
#define FEMU_PS_P10N(e) (e == 0 ? 1 : (e == 1 ? 10 : (e == 2 ? 100 : (e == 3 ? 1000 : (e == 4 ? 10000 : (e == 5 ? 100000 : (e == 6 ? 1000000 : (e == 7 ? 10000000 : 100000000))))))))

/* The nine decimal digits of a fraction of a second, and how many are left once trailing zeros are dropped. */
static size_t femu_ps_fraction_digits(uint32_t fraction, _array uint8_t *digits)
  _requires(fraction > 0 && fraction <= 999999999 && digits._length == 9)
  _ensures(digits._length == 9 && _forall(size_t k, k < 9 ==> digits[k] == 48 + FEMU_PS_DIGIT9(fraction, k)))
  _ensures(return >= 1 && return <= 9 && (return == 1 || digits[return - 1] != 48) && _forall(size_t k, return <= k && k < 9 ==> digits[k] == 48))
{
  uint32_t divisor = 100000000U;
  size_t k = 0U;
  while (k < 9U)
    _invariant(k <= 9 && digits._length == 9 && fraction > 0 && fraction <= 999999999)
    _invariant(k < 9 ==> divisor == FEMU_PS_P10N(8 - k))
    _invariant(_forall(size_t j, j < k ==> digits[j] == 48 + FEMU_PS_DIGIT9(fraction, j)))
    _decreases(9 - k)
  {
    digits[k] = (uint8_t)(48U + fraction / divisor % 10U);
    divisor /= 10U;
    k++;
  }
  size_t n = 9U;
  while (n > 1U && digits[n - 1U] == 48U)
    _invariant(n >= 1 && n <= 9 && digits._length == 9 && _forall(size_t k, k < 9 ==> digits[k] == 48 + FEMU_PS_DIGIT9(fraction, k)))
    _invariant(_forall(size_t k, n <= k && k < 9 ==> digits[k] == 48))
    _decreases(n)
  {
    n--;
  }
  return n;
}

/* The rest of the file is visible to PAL too: functions with a contract here are proved in place. */

#include <stdlib.h>
#include <string.h>

#include "femu_ps_delivery.h"
#include "femu_ps_label.h"
#include "femu_ps_name.h"
#include "femu_ps_snapshot.h"
#include "femu_ps_registry_scan.h"
#include "femu_ps_parity.h"
#include "femu_ps_flow_rules.h"
#include "femu_ps_registry_rules.h"

/* --- Allocation (the test hook fails a chosen one) --- */

#if defined(FEMU_TEST_ALLOC_COUNTERS)
static _Thread_local size_t g_fail_at = 0U;
static _Thread_local size_t g_allocs = 0U;

void femu_ps_registry_debug_fail_at(size_t n) {
  g_fail_at = n;
  g_allocs = 0U;
}

size_t femu_ps_registry_debug_allocs(void) { return g_allocs; }

static bool alloc_allowed(void) {
  g_allocs++;
  return g_fail_at == 0U || g_allocs != g_fail_at;
}
#else
/* Without the test hook every allocation is allowed. */
static bool alloc_allowed(void)
  _ensures(return)
{
  return true;
}
#endif

void *femu_ps_alloc(size_t size) {
  if (!alloc_allowed()) return NULL;
  return malloc(size > 0U ? size : 1U);
}

void *femu_ps_realloc(void *ptr, size_t size) {
  if (!alloc_allowed()) return NULL;
  return realloc(ptr, size > 0U ? size : 1U);
}

/* --- Small helpers --- */

/* memcmp's sign as -1, 0 or 1. */
static int32_t memcmp_sign(const uint8_t *a, const uint8_t *b, size_t n) {
  int c = n > 0U ? memcmp(a, b, n) : 0;
  return c < 0 ? -1 : (c > 0 ? 1 : 0);
}

static int slice_cmp(femu_slice_t a, femu_slice_t b) {
  size_t n = a.len < b.len ? a.len : b.len;
  return femu_ps_order_of(memcmp_sign(a.ptr, b.ptr, n), a.len, b.len);
}

static bool slice_eq(femu_slice_t a, femu_slice_t b) {
  return femu_ps_same_bytes(a.len, b.len, a.len == b.len ? memcmp_sign(a.ptr, b.ptr, a.len) : 0);
}

static bool slice_starts_with(femu_slice_t s, femu_slice_t prefix) {
  return femu_ps_has_prefix(s.len, prefix.len, s.len >= prefix.len ? memcmp_sign(s.ptr, prefix.ptr, prefix.len) : 0);
}

static void buf_i64(femu_ps_buf_t *b, int64_t v) {
  if (v < 0) femu_ps_buf_bytes(b, "-", 1U);
  femu_ps_buf_u64(b, femu_ps_i64_magnitude(v));
}

/* "<a><name><b>" as an error of `code`. Returns false. */
static bool fail_named(femu_ps_error_t *err, femu_ps_code_t code, const char *a, femu_slice_t name, const char *b) {
  femu_ps_buf_t m;
  femu_ps_buf_init(&m);
  femu_ps_buf_str(&m, a);
  femu_ps_buf_slice(&m, name);
  femu_ps_buf_str(&m, b);
  return femu_ps_fail_buf(err, code, &m);
}

/* "the maximum of <n> <what> has been reached". */
static bool fail_limit(femu_ps_error_t *err, uint64_t limit, const char *what) {
  femu_ps_buf_t m;
  femu_ps_buf_init(&m);
  femu_ps_buf_str(&m, "the maximum of ");
  femu_ps_buf_u64(&m, limit);
  femu_ps_buf_bytes(&m, " ", 1U);
  femu_ps_buf_str(&m, what);
  femu_ps_buf_str(&m, " has been reached");
  return femu_ps_fail_buf(err, FEMU_PS_RESOURCE_EXHAUSTED, &m);
}

/* --- Durations (configuration.rs:9-78) --- */

static femu_ps_duration_t seconds_of(int64_t seconds)
  _ensures(return.seconds == seconds && return.nanos == 0)
{
  femu_ps_duration_t d = {seconds, 0};
  return d;
}

static int32_t duration_cmp(femu_ps_duration_t a, femu_ps_duration_t b)
  _requires(a.nanos >= 0 && a.nanos <= 999999999 && b.nanos >= 0 && b.nanos <= 999999999)
  _ensures(return == (a.seconds < b.seconds ? -1 : (a.seconds > b.seconds ? 1 : (a.nanos < b.nanos ? -1 : (a.nanos > b.nanos ? 1 : 0)))))
{
  return femu_ps_duration_cmp(a.seconds, a.nanos, b.seconds, b.nanos);
}

/* The duration in whole seconds, truncated toward zero as the reference's `as_nanos() / 1_000_000_000`. */

/* Whole seconds as hours, minutes under 60 and seconds under 60. */
static void femu_ps_clock_parts(uint64_t seconds, _out uint64_t *hours, _out uint64_t *minutes, _out uint64_t *rest)
  _ensures(*hours == seconds / 3600 && *minutes == seconds % 3600 / 60 && *rest == seconds % 60)
  _ensures(*minutes < 60 && *rest < 60 && 3600 * (_specint)*hours + 60 * (_specint)*minutes + *rest == seconds)
{
  *hours = seconds / 3600U;
  *minutes = seconds % 3600U / 60U;
  *rest = seconds % 60U;
}

void femu_ps_human_duration(femu_ps_buf_t *out, femu_ps_duration_t d) {
  uint64_t seconds = 0U;
  uint32_t fraction = 0U;
  femu_ps_duration_parts(d.seconds, d.nanos, &seconds, &fraction);
  if (d.seconds < 0) femu_ps_buf_bytes(out, "-", 1U);
  uint64_t hours = 0U;
  uint64_t minutes = 0U;
  uint64_t rest = 0U;
  femu_ps_clock_parts(seconds, &hours, &minutes, &rest);
  uint32_t parts = femu_ps_duration_layout(hours, minutes, rest, fraction);
  if ((parts & 1U) != 0U) {
    femu_ps_buf_u64(out, hours);
    femu_ps_buf_bytes(out, "h", 1U);
  }
  if ((parts & 2U) != 0U) {
    femu_ps_buf_u64(out, minutes);
    femu_ps_buf_bytes(out, "m", 1U);
  }
  if ((parts & 4U) != 0U) {
    uint8_t digits[9];
    size_t n = femu_ps_fraction_digits(fraction, digits);
    femu_ps_buf_u64(out, rest);
    femu_ps_buf_bytes(out, ".", 1U);
    femu_ps_buf_bytes(out, (const char *)digits, n);
    femu_ps_buf_bytes(out, "s", 1U);
  } else if ((parts & 8U) != 0U) {
    femu_ps_buf_u64(out, rest);
    femu_ps_buf_bytes(out, "s", 1U);
  }
}

/* "<a><human duration><b>" as INVALID_ARGUMENT. */
static bool fail_duration(femu_ps_error_t *err, const char *a, femu_ps_duration_t d, const char *b) {
  femu_ps_buf_t m;
  femu_ps_buf_init(&m);
  femu_ps_buf_str(&m, a);
  femu_ps_human_duration(&m, d);
  femu_ps_buf_str(&m, b);
  return femu_ps_fail_buf(err, FEMU_PS_INVALID_ARGUMENT, &m);
}

bool femu_ps_validate_retention(femu_ps_duration_t d, femu_ps_error_t *err) {
  if (femu_ps_retention_in_bounds(d.seconds, d.nanos)) return true;
  return fail_duration(err, "The value for message retention duration is out of bounds. You passed ", d,
                       " in the request, but the value must be between 10m and 744h.");
}

/* --- Subscription configuration (subscription.rs:139-207) --- */

static bool fail_attempts(femu_ps_error_t *err, uint32_t attempts, const char *size, const char *bound,
                          uint32_t limit) {
  femu_ps_buf_t m;
  femu_ps_buf_init(&m);
  femu_ps_buf_str(&m, "The value for max_delivery_attempts is too ");
  femu_ps_buf_str(&m, size);
  femu_ps_buf_str(&m, ". You passed ");
  femu_ps_buf_u64(&m, attempts);
  femu_ps_buf_str(&m, " in the request, but the ");
  femu_ps_buf_str(&m, bound);
  femu_ps_buf_str(&m, " value is ");
  femu_ps_buf_u64(&m, limit);
  femu_ps_buf_bytes(&m, ".", 1U);
  return femu_ps_fail_buf(err, FEMU_PS_INVALID_ARGUMENT, &m);
}

static bool check_backoff(femu_ps_duration_t value, const char *field, femu_ps_error_t *err) {
  if (femu_ps_backoff_in_bounds(value.seconds, value.nanos)) return true;
  femu_ps_buf_t m;
  femu_ps_buf_init(&m);
  femu_ps_buf_str(&m, "The value for ");
  femu_ps_buf_str(&m, field);
  femu_ps_buf_str(&m, " is out of bounds. You passed ");
  femu_ps_human_duration(&m, value);
  femu_ps_buf_str(&m, " in the request, but the value must be between 0 and 10m.");
  return femu_ps_fail_buf(err, FEMU_PS_INVALID_ARGUMENT, &m);
}

bool femu_ps_subscription_config_validate(const femu_ps_subscription_config_t *c, femu_ps_error_t *err) {
  _Static_assert(FEMU_PS_MAX_ACK_DEADLINE_SECONDS == 600U && FEMU_PS_MIN_DEAD_LETTER_ATTEMPTS == 5U &&
                     FEMU_PS_MAX_DEAD_LETTER_ATTEMPTS == 100U, "the limits in femu_ps_config_check");
  bool retention_ok = !c->has_message_retention ||
                      femu_ps_retention_in_bounds(c->message_retention.seconds, c->message_retention.nanos);
  bool retry = c->has_retry_policy;
  bool min_ok = !retry || femu_ps_backoff_in_bounds(c->retry_minimum_backoff.seconds, c->retry_minimum_backoff.nanos);
  bool max_ok = !retry || femu_ps_backoff_in_bounds(c->retry_maximum_backoff.seconds, c->retry_maximum_backoff.nanos);
  int32_t order = retry && min_ok && max_ok ? duration_cmp(c->retry_minimum_backoff, c->retry_maximum_backoff) : 0;
  switch (femu_ps_config_check(c->ack_deadline_seconds, c->has_message_retention, retention_ok,
                               c->has_dead_letter_policy, c->max_delivery_attempts, retry, min_ok, max_ok, order)) {
    case FEMU_PS_CONFIG_ACK_DEADLINE:
      return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "ackDeadlineSeconds must be 1..=600");
    case FEMU_PS_CONFIG_RETENTION:
      return femu_ps_validate_retention(c->message_retention, err);
    case FEMU_PS_CONFIG_ATTEMPTS_SMALL:
      return fail_attempts(err, c->max_delivery_attempts, "small", "minimum", FEMU_PS_MIN_DEAD_LETTER_ATTEMPTS);
    case FEMU_PS_CONFIG_ATTEMPTS_LARGE:
      return fail_attempts(err, c->max_delivery_attempts, "large", "maximum", FEMU_PS_MAX_DEAD_LETTER_ATTEMPTS);
    case FEMU_PS_CONFIG_MIN_BACKOFF:
      return check_backoff(c->retry_minimum_backoff, "minimum_backoff", err);
    case FEMU_PS_CONFIG_MAX_BACKOFF:
      return check_backoff(c->retry_maximum_backoff, "maximum_backoff", err);
    case FEMU_PS_CONFIG_BACKOFF_ORDER: {
      femu_ps_buf_t m;
      femu_ps_buf_init(&m);
      femu_ps_buf_str(&m, "The specified maximum_backoff ");
      femu_ps_human_duration(&m, c->retry_maximum_backoff);
      femu_ps_buf_str(&m, " cannot be smaller than minimum_backoff ");
      femu_ps_human_duration(&m, c->retry_minimum_backoff);
      femu_ps_buf_bytes(&m, ".", 1U);
      return femu_ps_fail_buf(err, FEMU_PS_INVALID_ARGUMENT, &m);
    }
    default:
      return true;
  }
}

/* The retention a subscription keeps: its own, or seven days when it sets none. It takes the flag and the duration, not
 * the configuration, whose pointers PAL --portable cannot lay out. */
static femu_ps_duration_t femu_ps_resolved_retention_of(bool has_retention, femu_ps_duration_t retention)
  _ensures(return.seconds == (has_retention ? retention.seconds : 604800))
  _ensures(return.nanos == (has_retention ? retention.nanos : 0))
{
  return has_retention ? retention : seconds_of(604800);
}

femu_ps_duration_t femu_ps_subscription_resolved_retention(const femu_ps_subscription_config_t *c) {
  return femu_ps_resolved_retention_of(c->has_message_retention, c->message_retention);
}

/* `validate_labels` over a map: pair by pair in key byte order (the reference iterates a `BTreeMap`). A sorted input
 * (every decoded protobuf map) takes one pass; otherwise each step selects the next key. */
static bool validate_labels_in_key_order(const femu_ps_attr_t *labels, size_t count, femu_ps_error_t *err) {
  bool sorted = true;
  for (size_t i = 1U; i < count && sorted; i++) {
    sorted = slice_cmp(labels[i - 1U].key, labels[i].key) < 0;
  }
  if (sorted) {
    for (size_t i = 0U; i < count; i++) {
      if (!femu_ps_label_validate(labels[i].key, labels[i].value, err)) return false;
    }
    return true;
  }
  const femu_ps_attr_t *previous = NULL;
  for (size_t done = 0U; done < count; done++) {
    const femu_ps_attr_t *next = NULL;
    for (size_t i = 0U; i < count; i++) {
      int32_t against_previous = previous != NULL ? slice_cmp(labels[i].key, previous->key) : 0;
      int32_t against_best = next != NULL ? slice_cmp(labels[i].key, next->key) : 0;
      if (femu_ps_label_next(previous != NULL, against_previous, next != NULL, against_best)) next = &labels[i];
    }
    if (next == NULL) break; /* repeated keys: every distinct key was visited */
    if (!femu_ps_label_validate(next->key, next->value, err)) return false;
    previous = next;
  }
  return true;
}

bool femu_ps_subscription_config_validate_production(const femu_ps_subscription_config_t *c, femu_ps_error_t *err) {
  _Static_assert(FEMU_PS_MIN_ACK_DEADLINE_SECONDS == 10U && FEMU_PS_MAX_ACK_DEADLINE_SECONDS == 600U,
                 "the range in femu_ps_ack_deadline_in_range");
  if (!femu_ps_ack_deadline_in_range(c->ack_deadline_seconds)) {
    femu_ps_buf_t m;
    femu_ps_buf_init(&m);
    femu_ps_buf_str(&m, "Invalid ack deadline given (ack_deadline=");
    femu_ps_buf_u64(&m, c->ack_deadline_seconds);
    femu_ps_buf_str(&m, "). The ack deadline must be between 10 and 600 seconds.");
    return femu_ps_fail_buf(err, FEMU_PS_INVALID_ARGUMENT, &m);
  }
  if (!validate_labels_in_key_order(c->labels, c->label_count, err)) return false;
  /* No policy means the service default of 31 days; a policy without a TTL never expires. */
  bool has_ttl = femu_ps_expiration_applies(c->has_expiration_policy, c->has_expiration_ttl);
  femu_ps_duration_t ttl = c->has_expiration_policy ? c->expiration_ttl : seconds_of(2678400);
  femu_ps_duration_t retention = femu_ps_subscription_resolved_retention(c);
  uint32_t verdict = femu_ps_ttl_check(has_ttl, has_ttl ? duration_cmp(ttl, seconds_of(86400)) : 0,
                                       has_ttl ? duration_cmp(retention, ttl) : 0);
  if (verdict == FEMU_PS_TTL_TOO_SMALL) {
    return fail_duration(err, "The value for expiration duration is too small. You passed ", ttl,
                         " in the request, but the minimum value is 24h.");
  }
  if (verdict == FEMU_PS_TTL_BELOW_RETENTION) {
    femu_ps_buf_t m;
    femu_ps_buf_init(&m);
    femu_ps_buf_str(&m, "The subscription's message retention duration (");
    buf_i64(&m, femu_ps_whole_seconds(retention.seconds, retention.nanos));
    femu_ps_buf_str(&m, " seconds) cannot be greater than the TTL in the subscription's expiration policy (");
    buf_i64(&m, femu_ps_whole_seconds(ttl.seconds, ttl.nanos));
    femu_ps_buf_str(&m, " seconds), since messages cannot be retained past subscription expiration.");
    return femu_ps_fail_buf(err, FEMU_PS_INVALID_ARGUMENT, &m);
  }
  return true;
}

/* --- Tokens (pagination.rs:107, iam.rs:92) --- */

/* Encodes `len` bytes three at a time; a trailing chunk of n bytes gives n + 1 characters, as both references do
 * (the etag only ever has whole chunks). Returns the characters written. */
size_t femu_ps_base64_nopad(_array const uint8_t *bytes, size_t len, bool url_safe, _array char *out)
  _requires(len <= bytes._length && FEMU_PS_BASE64_LEN(len) < out._length)
  _ensures(out._length == _old(out._length))
  _ensures(return == FEMU_PS_BASE64_LEN(len) && out[return] == 0)
{
  size_t n = 0U;
  size_t at = 0U;
  while (at < len)
    _invariant(at <= len && (at == len || at % 3 == 0) && len <= bytes._length)
    _invariant(n == FEMU_PS_BASE64_LEN(at) && FEMU_PS_BASE64_LEN(len) < out._length && out._length == _old(out._length))
  {
    size_t chunk = len - at < 3U ? len - at : 3U;
    uint32_t bits = (uint32_t)bytes[at] * 65536U;
    if (chunk > 1U) bits += (uint32_t)bytes[at + 1U] * 256U;
    if (chunk > 2U) bits += (uint32_t)bytes[at + 2U];
    for (size_t index = 0U; index <= chunk; index++)
      _invariant(index <= chunk + 1 && n == FEMU_PS_BASE64_LEN(at) + index && bits < 16777216)
      _invariant(FEMU_PS_BASE64_LEN(len) < out._length && out._length == _old(out._length) && chunk >= 1 && chunk <= 3 && at + chunk <= len)
      _invariant((at + chunk == len || chunk == 3) && at % 3 == 0 && at < len && len <= bytes._length)
    {
      out[n] = (char)femu_ps_base64_char((bits >> (18U - index * 6U)) % 64U, url_safe);
      n++;
    }
    at += chunk;
  }
  out[n] = 0;
  return n;
}

/* `opaque_token`: three FNV-1a hashes of the name, each from its own seed (femu_key_index_hash), as big-endian bytes;
 * the first 19 of them (two whole hashes and three bytes of the third) in URL-safe base64. */
void femu_ps_page_token(_array const uint8_t *name, size_t len, _array char *out)
  _requires(len <= name._length && FEMU_PS_PAGE_TOKEN_LEN < out._length)
  _ensures(out._length == _old(out._length) && out[FEMU_PS_PAGE_TOKEN_LEN] == 0)
{
  /* The three hashes big-endian, of which the first 19 bytes are encoded (each byte written here: PAL keeps a local
   * array as its initializer across a call that fills it). */
  uint64_t h0 = femu_key_index_hash(0xcbf29ce484222325ULL, name, len);
  uint64_t h1 = femu_key_index_hash(0x84222325cbf29ce4ULL, name, len);
  uint64_t h2 = femu_key_index_hash(0x9e3779b97f4a7c15ULL, name, len);
  uint8_t bytes[19] = {0};
  bytes[0] = (uint8_t)(h0 / 72057594037927936ULL % 256U);
  bytes[1] = (uint8_t)(h0 / 281474976710656ULL % 256U);
  bytes[2] = (uint8_t)(h0 / 1099511627776ULL % 256U);
  bytes[3] = (uint8_t)(h0 / 4294967296ULL % 256U);
  bytes[4] = (uint8_t)(h0 / 16777216ULL % 256U);
  bytes[5] = (uint8_t)(h0 / 65536ULL % 256U);
  bytes[6] = (uint8_t)(h0 / 256ULL % 256U);
  bytes[7] = (uint8_t)(h0 / 1ULL % 256U);
  bytes[8] = (uint8_t)(h1 / 72057594037927936ULL % 256U);
  bytes[9] = (uint8_t)(h1 / 281474976710656ULL % 256U);
  bytes[10] = (uint8_t)(h1 / 1099511627776ULL % 256U);
  bytes[11] = (uint8_t)(h1 / 4294967296ULL % 256U);
  bytes[12] = (uint8_t)(h1 / 16777216ULL % 256U);
  bytes[13] = (uint8_t)(h1 / 65536ULL % 256U);
  bytes[14] = (uint8_t)(h1 / 256ULL % 256U);
  bytes[15] = (uint8_t)(h1 / 1ULL % 256U);
  bytes[16] = (uint8_t)(h2 / 72057594037927936ULL % 256U);
  bytes[17] = (uint8_t)(h2 / 281474976710656ULL % 256U);
  bytes[18] = (uint8_t)(h2 / 1099511627776ULL % 256U);
  (void)femu_ps_base64_nopad(bytes, 19U, true, out);
}


void femu_ps_policy_etag(uint32_t incarnation, uint64_t revision, bool revised, _array char *out)
  _requires(FEMU_PS_ETAG_MAX_LEN < out._length)
  _ensures(out._length == _old(out._length) && out[revised ? 12 : 4] == 0)
{
  uint8_t bytes[9] = {0};
  bytes[0] = (uint8_t)(incarnation / 65536U % 256U);
  bytes[1] = (uint8_t)(incarnation / 256U % 256U);
  bytes[2] = (uint8_t)(incarnation % 256U);
  bytes[3] = (uint8_t)(revision / 1099511627776ULL % 256U);
  bytes[4] = (uint8_t)(revision / 4294967296ULL % 256U);
  bytes[5] = (uint8_t)(revision / 16777216U % 256U);
  bytes[6] = (uint8_t)(revision / 65536U % 256U);
  bytes[7] = (uint8_t)(revision / 256U % 256U);
  bytes[8] = (uint8_t)(revision % 256U);
  (void)femu_ps_base64_nopad(bytes, revised ? 9U : 3U, false, out);
}

/* --- Pagination (pagination.rs:34-103) --- */

bool femu_ps_paginate(const femu_slice_t *names, size_t count, int32_t page_size, femu_slice_t page_token, bool strict,
                      const femu_slice_t *issued_boundary, femu_ps_page_t *out, femu_ps_error_t *err) {
  out->first = 0U;
  out->count = 0U;
  out->next_page_token = femu_slice_from_bytes((const uint8_t *)out->token, 0U);
  out->token[0] = '\0';
  if (!femu_ps_page_size_ok(strict, page_size)) {
    femu_ps_buf_t m;
    femu_ps_buf_init(&m);
    femu_ps_buf_str(&m, "The value for page_size is out of bounds. You passed ");
    buf_i64(&m, page_size);
    femu_ps_buf_str(&m, " in the request, but the value must be between 0 and 1000.");
    return femu_ps_fail_buf(err, FEMU_PS_INVALID_ARGUMENT, &m);
  }
  if (!femu_ps_page_total_fits(count)) return femu_ps_fail_oom(err);
  uint32_t total = (uint32_t)count;
  bool found = false;
  uint32_t found_at = 0U;
  uint32_t boundary_at = total;
  uint32_t loose_at = total;
  if (page_token.len != 0U && strict) {
    if (page_token.len == FEMU_PS_PAGE_TOKEN_LEN) {
      char token[FEMU_PS_PAGE_TOKEN_LEN + 1U];
      for (uint32_t i = 0U; i < total && !found; i++) {
        femu_ps_page_token(names[i].ptr, names[i].len, token);
        if (memcmp(token, page_token.ptr, FEMU_PS_PAGE_TOKEN_LEN) == 0) {
          found_at = i;
          found = true;
        }
      }
    }
    for (uint32_t i = 0U; !found && issued_boundary != NULL && i < total; i++) {
      if (slice_cmp(names[i], *issued_boundary) > 0) {
        boundary_at = i;
        break;
      }
    }
  } else if (page_token.len != 0U) {
    for (uint32_t i = 0U; i < total; i++) {
      if (slice_cmp(names[i], page_token) >= 0) {
        loose_at = i;
        break;
      }
    }
  }
  bool invalid = false;
  uint32_t start = femu_ps_page_start(page_token.len, strict, found, found_at, issued_boundary != NULL, boundary_at,
                                      loose_at, &invalid);
  if (invalid) return fail_named(err, FEMU_PS_INVALID_ARGUMENT, "Invalid page token given (token=", page_token, ").");
  uint32_t end = femu_ps_page_end(start, femu_ps_page_limit(strict, page_size), total);
  out->first = start;
  out->count = end - start;
  switch (femu_ps_page_next(strict, end, total)) {
    case FEMU_PS_PAGE_NEXT_TOKEN:
      femu_ps_page_token(names[end - 1U].ptr, names[end - 1U].len, out->token);
      out->next_page_token = femu_slice_from_bytes((const uint8_t *)out->token, FEMU_PS_PAGE_TOKEN_LEN);
      break;
    case FEMU_PS_PAGE_NEXT_NAME:
      out->next_page_token = names[end];
      break;
    default:
      break;
  }
  return true;
}

/* --- Entry storage: one allocation per entry body, built by running the same copier twice (measure, then fill) --- */

typedef struct {
  uint8_t *base; /* NULL while measuring */
  size_t used;
  bool too_big; /* a body would pass 2^64 - 17 bytes: blob_build refuses it */
} blob_t;

_Static_assert(_Alignof(femu_slice_t) <= 16 && _Alignof(femu_ps_attr_t) <= 16 && _Alignof(femu_ps_filter_t) <= 16 &&
                   _Alignof(femu_ps_binding_t) <= 16 && sizeof(size_t) == sizeof(uint64_t),
               "femu_ps_blob_span takes alignments of 1, 2, 4, 8 or 16 and 64-bit sizes");
/* Room for `count` items of `width` bytes; NULL while measuring and once the body is too big. */
static void *blob_take(blob_t *b, size_t count, size_t width, size_t align) {
  uint64_t at = 0U, end = 0U;
  if (b->too_big || !femu_ps_blob_span(b->used, count, width, align, &at, &end)) {
    b->too_big = true;
    return NULL;
  }
  b->used = (size_t)end;
  return b->base != NULL ? b->base + at : NULL;
}

static femu_slice_t blob_str(blob_t *b, femu_slice_t s) {
  uint8_t *p = blob_take(b, s.len + 1U, 1U, 1U);
  if (p != NULL) {
    if (s.len > 0U) memcpy(p, s.ptr, s.len);
    p[s.len] = 0U;
  }
  return femu_slice_from_bytes(p, s.len);
}

static int attr_key_cmp(const void *a, const void *b) {
  return slice_cmp(((const femu_ps_attr_t *)a)->key, ((const femu_ps_attr_t *)b)->key);
}

/* Copies a map and sorts it by key (the reference keeps a `BTreeMap`). */
static const femu_ps_attr_t *blob_attrs(blob_t *b, const femu_ps_attr_t *src, size_t count) {
  femu_ps_attr_t *dst = blob_take(b, count, sizeof(femu_ps_attr_t), _Alignof(femu_ps_attr_t));
  for (size_t i = 0U; i < count; i++) {
    femu_slice_t key = blob_str(b, src[i].key);
    femu_slice_t value = blob_str(b, src[i].value);
    if (dst != NULL) {
      dst[i].key = key;
      dst[i].value = value;
    }
  }
  if (dst != NULL && count > 1U) qsort(dst, count, sizeof(femu_ps_attr_t), attr_key_cmp);
  return dst;
}

static const femu_slice_t *blob_slices(blob_t *b, const femu_slice_t *src, size_t count) {
  femu_slice_t *dst = blob_take(b, count, sizeof(femu_slice_t), _Alignof(femu_slice_t));
  for (size_t i = 0U; i < count; i++) {
    femu_slice_t item = blob_str(b, src[i]);
    if (dst != NULL) dst[i] = item;
  }
  return dst;
}

/* Runs `copy(blob, src, view)` to measure and then to fill one allocation. NULL when memory runs out. */
typedef void (*blob_copier_t)(blob_t *b, const void *src, void *view);

static void *blob_build(blob_copier_t copy, const void *src, void *view) {
  blob_t b = {NULL, 0U, false};
  copy(&b, src, view);
  if (b.too_big) return NULL;
  uint8_t *base = femu_ps_alloc(b.used);
  if (base == NULL) return NULL;
  b.base = base;
  b.used = 0U;
  copy(&b, src, view);
  return base;
}

static void copy_topic(blob_t *b, const void *src_, void *view_) {
  const femu_ps_topic_t *src = src_;
  femu_ps_topic_t v = *src;
  v.name = blob_str(b, src->name);
  v.labels = blob_attrs(b, src->labels, src->label_count);
  v.allowed_persistence_regions =
      src->has_storage_policy ? blob_slices(b, src->allowed_persistence_regions, src->region_count) : NULL;
  v.region_count = src->has_storage_policy ? src->region_count : 0U;
  v.enforce_in_transit = src->has_storage_policy && src->enforce_in_transit;
  if (src->schema.name.len) {
    v.schema.name = blob_str(b, src->schema.name);
    v.schema.first = blob_str(b, src->schema.first);
    v.schema.last = blob_str(b, src->schema.last);
  }
  v.kms_key_name = blob_str(b, src->kms_key_name);
  v.tags = blob_attrs(b, src->tags, src->tag_count);
  *(femu_ps_topic_t *)view_ = v;
}

/* The source of a subscription body: its configuration and the parsed filter to keep (NULL: always true). */
typedef struct {
  const femu_ps_subscription_config_t *config;
  const femu_ps_filter_t *filter;
} sub_source_t;

typedef struct {
  femu_ps_subscription_config_t config;
  const femu_ps_filter_t *filter;
} sub_view_t;

static void copy_subscription(blob_t *b, const void *src_, void *view_) {
  const sub_source_t *src = src_;
  const femu_ps_subscription_config_t *c = src->config;
  sub_view_t v;
  v.config = *c;
  v.filter = NULL;
  if (src->filter != NULL) {
    femu_ps_filter_t *f = blob_take(b, 1U, sizeof(femu_ps_filter_t), _Alignof(femu_ps_filter_t));
    if (f != NULL) memcpy(f, src->filter, sizeof(femu_ps_filter_t));
    v.filter = f;
  }
  v.config.has_expiration_ttl = c->has_expiration_policy && c->has_expiration_ttl;
  v.config.name = blob_str(b, c->name);
  v.config.topic = blob_str(b, c->topic);
  v.config.labels = blob_attrs(b, c->labels, c->label_count);
  v.config.filter = blob_str(b, c->filter);
  v.config.dead_letter_topic = blob_str(b, c->has_dead_letter_policy ? c->dead_letter_topic : femu_slice_from_cstr(""));
  v.config.push_endpoint = blob_str(b, c->push_endpoint);
  v.config.push_attributes = blob_attrs(b, c->push_attributes, c->push_attribute_count);
  *(sub_view_t *)view_ = v;
}

static void copy_snapshot(blob_t *b, const void *src_, void *view_) {
  const femu_ps_snapshot_t *src = src_;
  femu_ps_snapshot_t v = *src;
  v.name = blob_str(b, src->name);
  v.owner_project = blob_str(b, src->owner_project);
  v.topic = blob_str(b, src->topic);
  v.labels = blob_attrs(b, src->labels, src->label_count);
  *(femu_ps_snapshot_t *)view_ = v;
}

typedef struct {
  const femu_ps_binding_t *bindings;
  size_t count;
} bindings_t;

/* Bindings keep the caller's order, repeats included (iam.rs:19). */
static void copy_bindings(blob_t *b, const void *src_, void *view_) {
  const bindings_t *src = src_;
  femu_ps_binding_t *dst = blob_take(b, src->count, sizeof(femu_ps_binding_t), _Alignof(femu_ps_binding_t));
  for (size_t i = 0U; i < src->count; i++) {
    femu_slice_t role = blob_str(b, src->bindings[i].role);
    const femu_slice_t *members = blob_slices(b, src->bindings[i].members, src->bindings[i].member_count);
    if (dst != NULL) {
      dst[i].role = role;
      dst[i].members = members;
      dst[i].member_count = src->bindings[i].member_count;
    }
  }
  bindings_t v = {dst, src->count};
  *(bindings_t *)view_ = v;
}

/* --- Registry state --- */

typedef struct {
  uint32_t incarnation;
  uint64_t revision;
  bool has_version;
  void *block; /* owns `bindings` (NULL: none) */
  bindings_t bindings;
  char etag[FEMU_PS_ETAG_MAX_LEN + 1U];
  size_t etag_len;
} policy_state_t;

typedef struct {
  void *block; /* owns the strings of `view` */
  femu_ps_topic_t view;
  uint64_t schema_generation;
  femu_slice_t project;
  policy_state_t policy;
  femu_ps_stored_t **history;
  size_t count, capacity;
  uint64_t history_bytes;
} topic_entry_t;

typedef _plain struct {
  void *block; /* owns the strings of `view` and the parsed filter */
  sub_view_t view;
  femu_slice_t project;
  policy_state_t policy;
  /* Whether the subscription is a member of its topic's set (`topic_subs`): true from creation until that topic is
   * deleted. `view.config.topic` is the membership key while attached. */
  bool attached;
  bool function_owned;
  femu_ps_sub_state_t *delivery; /* the message log and leases (femu_ps_delivery.c); lives as long as the entry */
  uint64_t generation;           /* see `femu_ps_sub_ref_t` */
} sub_entry_t;

typedef struct {
  void *block;
  femu_ps_snapshot_t view;
  femu_ps_snap_capture_t capture; /* the messages it holds (femu_ps_snapshot.h) */
} snapshot_entry_t;

typedef struct {
  char token[FEMU_PS_PAGE_TOKEN_LEN + 1U];
  char *boundary; /* NULL once two different boundaries produced this token */
  size_t boundary_len;
} issued_token_t;

typedef struct {
  char *context;
  size_t context_len;
  issued_token_t *tokens;
  size_t count;
  size_t cap;
} issued_context_t;

/* Pointers in ascending key order. */
typedef _plain struct {
  void **items;
  size_t count;
  size_t cap;
} vec_t;

struct _plain femu_ps_registry {
  ps_schema *schemas;
  vec_t topics;    /* topic_entry_t, by full name */
  vec_t subs;      /* sub_entry_t, by full name */
  vec_t snapshots; /* snapshot_entry_t, by full name */
  vec_t issued;    /* issued_context_t, unordered */
  uint64_t topic_counter;
  uint64_t sub_generation; /* the last subscription generation given out; never reset */
  uint32_t policy_incarnation;
  uint64_t snapshot_counter;
  bool has_next_snapshot_expiry; /* may be earlier than every live snapshot after a deletion */
  int64_t next_snapshot_expiry;
  femu_ps_broker_t broker; /* the message counter and the ack id stream (femu_ps_delivery.h) */
  femu_ps_snap_store_t snap_store; /* what the live snapshots retain, by the reference's estimate */
};

static bool vec_reserve(vec_t *v, size_t extra) {
  _Static_assert(sizeof(void *) <= 8 && sizeof(size_t) == 8, "femu_ps_vec_target bounds the byte size for 8-byte pointers");
  uint64_t target = 0U;
  uint32_t plan = femu_ps_vec_target(v->count, extra, v->cap, &target);
  if (plan == 0U) return true;
  if (plan == 2U) return false; /* more than a table can hold: refused like an allocation failure */
  size_t cap = (size_t)target;
  void **grown = femu_ps_realloc(v->items, cap * sizeof(void *));
  if (grown == NULL) return false;
  v->items = grown;
  v->cap = cap;
  return true;
}

/* Room was reserved by the caller. */
static void vec_insert(vec_t *v, size_t at, void *item) {
  memmove(v->items + at + 1U, v->items + at, (v->count - at) * sizeof(void *));
  v->items[at] = item;
  v->count++;
}

static void vec_remove(vec_t *v, size_t at) {
  memmove(v->items + at, v->items + at + 1U, (v->count - at - 1U) * sizeof(void *));
  v->count--;
}

typedef femu_slice_t (*key_of_t)(const void *entry);

static femu_slice_t topic_key(const void *e) { return ((const topic_entry_t *)e)->view.name; }
static femu_slice_t sub_key(const void *e) { return ((const sub_entry_t *)e)->view.config.name; }
static femu_slice_t snapshot_key(const void *e) { return ((const snapshot_entry_t *)e)->view.name; }

/* Binary search: true and the index when `key` is present, else false and where it would be inserted. */
static bool vec_find(const vec_t *v, key_of_t key_of, femu_slice_t key, size_t *at) {
  size_t lo = 0U;
  size_t hi = v->count;
  while (lo < hi) {
    size_t mid = femu_ps_bisect_mid(lo, hi);
    int c = slice_cmp(key_of(v->items[mid]), key);
    if (femu_ps_bisect_step(lo, hi, c < 0 ? -1 : (c > 0 ? 1 : 0), &lo, &hi)) {
      *at = mid;
      return true;
    }
  }
  *at = lo;
  return false;
}

static topic_entry_t *find_topic(const femu_ps_registry_t *reg, femu_slice_t key) {
  size_t at;
  return vec_find(&reg->topics, topic_key, key, &at) ? reg->topics.items[at] : NULL;
}

static sub_entry_t *find_sub(const femu_ps_registry_t *reg, femu_slice_t key) {
  size_t at;
  return vec_find(&reg->subs, sub_key, key, &at) ? reg->subs.items[at] : NULL;
}

/* --- Policies (iam.rs) --- */

static void policy_init(policy_state_t *p, uint32_t incarnation) {
  memset(p, 0, sizeof(*p));
  p->incarnation = incarnation;
  femu_ps_policy_etag(incarnation, 0U, false, p->etag);
  p->etag_len = strlen(p->etag);
}

static void policy_free(policy_state_t *p) {
  free(p->block);
  p->block = NULL;
}

static void policy_view(const policy_state_t *p, femu_ps_policy_t *out) {
  out->has_version = p->has_version;
  out->version = p->has_version ? 1U : 0U;
  out->bindings = p->bindings.bindings;
  out->binding_count = p->bindings.count;
  out->etag = femu_slice_from_bytes((const uint8_t *)p->etag, p->etag_len);
}

static policy_state_t *find_policy(const femu_ps_registry_t *reg, femu_slice_t resource) {
  topic_entry_t *topic = find_topic(reg, resource);
  if (topic != NULL) return &topic->policy;
  sub_entry_t *sub = find_sub(reg, resource);
  return sub != NULL ? &sub->policy : NULL;
}

static bool fail_no_resource(femu_ps_error_t *err, femu_slice_t resource) {
  return fail_named(err, FEMU_PS_NOT_FOUND, "resource ", resource, " not found");
}

bool femu_ps_registry_get_policy(const femu_ps_registry_t *reg, femu_slice_t resource, femu_ps_policy_t *out,
                                 femu_ps_error_t *err) {
  const policy_state_t *p = find_policy(reg, resource);
  if (p == NULL) return fail_no_resource(err, resource);
  policy_view(p, out);
  return true;
}

bool femu_ps_registry_set_policy(femu_ps_registry_t *reg, femu_slice_t resource, femu_slice_t etag, bool has_version,
                                 uint32_t version, const femu_ps_binding_t *bindings, size_t binding_count,
                                 femu_ps_policy_t *out, femu_ps_error_t *err) {
  policy_state_t *p = find_policy(reg, resource);
  bool etag_same = p != NULL && slice_eq(etag, femu_slice_from_bytes((const uint8_t *)p->etag, p->etag_len));
  uint64_t revision = p != NULL ? femu_ps_policy_next_revision(p->revision) : 0U;
  switch (femu_ps_set_policy_check(p != NULL, etag_same, has_version, version, revision)) {
    case FEMU_PS_SET_POLICY_NOT_FOUND:
      return fail_no_resource(err, resource);
    case FEMU_PS_SET_POLICY_ETAG:
      return femu_ps_fail(err, FEMU_PS_FAILED_PRECONDITION, "resource policy etag does not match");
    case FEMU_PS_SET_POLICY_VERSION:
      return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "unsupported resource policy version");
    case FEMU_PS_SET_POLICY_EXHAUSTED:
      return femu_ps_fail(err, FEMU_PS_RESOURCE_EXHAUSTED, "resource policy revision space exhausted");
    default:
      break;
  }
  bindings_t source = {bindings, binding_count};
  bindings_t stored = {NULL, 0U};
  void *block = NULL;
  if (binding_count > 0U) {
    block = blob_build(copy_bindings, &source, &stored);
    if (block == NULL) return femu_ps_fail_oom(err);
  }
  free(p->block);
  p->block = block;
  p->bindings = stored;
  p->revision = revision;
  p->has_version = true;
  femu_ps_policy_etag(p->incarnation, revision, true, p->etag);
  p->etag_len = strlen(p->etag);
  if (out != NULL) policy_view(p, out);
  return true;
}

bool femu_ps_registry_policy_grants(const femu_ps_registry_t *reg, femu_slice_t resource, femu_slice_t role,
                                    femu_slice_t member) {
  const policy_state_t *p = find_policy(reg, resource);
  if (p == NULL) return false;
  for (size_t i = 0U; i < p->bindings.count; i++) {
    const femu_ps_binding_t *binding = &p->bindings.bindings[i];
    bool same_length = binding->role.len == role.len;
    if (!femu_ps_same_bytes(binding->role.len, role.len,
                            same_length ? memcmp_sign(binding->role.ptr, role.ptr, role.len) : 0)) {
      continue;
    }
    for (size_t m = 0U; m < binding->member_count; m++) {
      if (slice_eq(binding->members[m], member)) return true;
    }
  }
  return false;
}

/* --- Issued page boundaries (state.rs:518-548) --- */

static void issued_context_free(issued_context_t *c) {
  for (size_t i = 0U; i < c->count; i++) free(c->tokens[i].boundary);
  free(c->tokens);
  free(c->context);
  free(c);
}

static issued_context_t *issued_find(const femu_ps_registry_t *reg, femu_slice_t context) {
  for (size_t i = 0U; i < reg->issued.count; i++) {
    issued_context_t *c = reg->issued.items[i];
    if (slice_eq(femu_slice_from_bytes((const uint8_t *)c->context, c->context_len), context)) return c;
  }
  return NULL;
}

static issued_token_t *issued_token_find(const issued_context_t *c, femu_slice_t token) {
  for (size_t i = 0U; i < c->count; i++) {
    if (slice_eq(femu_slice_from_bytes((const uint8_t *)c->tokens[i].token, FEMU_PS_PAGE_TOKEN_LEN), token)) {
      return &c->tokens[i];
    }
  }
  return NULL;
}

/* Drops every context `drop(context, arg)` selects. */
static void issued_retain(femu_ps_registry_t *reg, bool (*drop)(femu_slice_t context, const void *arg),
                          const void *arg) {
  size_t kept = 0U;
  for (size_t i = 0U; i < reg->issued.count; i++) {
    issued_context_t *c = reg->issued.items[i];
    if (drop(femu_slice_from_bytes((const uint8_t *)c->context, c->context_len), arg)) {
      issued_context_free(c);
    } else {
      reg->issued.items[kept++] = c;
    }
  }
  reg->issued.count = kept;
}

static char *dup_bytes(femu_slice_t s) {
  char *copy = femu_ps_alloc(s.len + 1U);
  if (copy == NULL) return NULL;
  if (s.len > 0U) memcpy(copy, s.ptr, s.len);
  copy[s.len] = '\0';
  return copy;
}

/* Remembers that `token` was issued after `boundary` in `context`. False when memory runs out (nothing changed). */
static bool issued_record(femu_ps_registry_t *reg, femu_slice_t context, femu_slice_t token, femu_slice_t boundary) {
  issued_context_t *c = issued_find(reg, context);
  if (c != NULL) {
    issued_token_t *known = issued_token_find(c, token);
    if (known != NULL) {
      bool same = known->boundary != NULL &&
                  slice_eq(femu_slice_from_bytes((const uint8_t *)known->boundary, known->boundary_len), boundary);
      if (femu_ps_boundary_forget(known->boundary != NULL, same)) {
        free(known->boundary);
        known->boundary = NULL;
        known->boundary_len = 0U;
      }
      return true;
    }
  }
  char *boundary_copy = dup_bytes(boundary);
  if (boundary_copy == NULL) return false;
  issued_context_t *fresh = NULL;
  if (c == NULL) {
    fresh = femu_ps_alloc(sizeof(*fresh));
    char *context_copy = fresh != NULL ? dup_bytes(context) : NULL;
    if (context_copy == NULL || !vec_reserve(&reg->issued, 1U)) {
      free(context_copy);
      free(fresh);
      free(boundary_copy);
      return false;
    }
    memset(fresh, 0, sizeof(*fresh));
    fresh->context = context_copy;
    fresh->context_len = context.len;
    c = fresh;
  }
  if (c->count == c->cap) {
    uint64_t cap = femu_ps_doubled_cap(c->cap, 4U, (uint64_t)(SIZE_MAX / sizeof(issued_token_t)));
    issued_token_t *grown = cap != 0U ? femu_ps_realloc(c->tokens, (size_t)cap * sizeof(issued_token_t)) : NULL;
    if (grown == NULL) {
      if (fresh != NULL) issued_context_free(fresh);
      free(boundary_copy);
      return false;
    }
    c->tokens = grown;
    c->cap = (size_t)cap;
  }
  issued_token_t *slot = &c->tokens[c->count++];
  memcpy(slot->token, token.ptr, FEMU_PS_PAGE_TOKEN_LEN);
  slot->token[FEMU_PS_PAGE_TOKEN_LEN] = '\0';
  slot->boundary = boundary_copy;
  slot->boundary_len = boundary.len;
  if (fresh != NULL) reg->issued.items[reg->issued.count++] = fresh;
  return true;
}

bool femu_ps_registry_paginate(femu_ps_registry_t *reg, femu_slice_t context, const femu_slice_t *names, size_t count,
                               int32_t page_size, femu_slice_t page_token, bool strict, femu_ps_page_t *out,
                               femu_ps_error_t *err) {
  femu_slice_t boundary;
  const femu_slice_t *issued_boundary = NULL;
  const issued_context_t *c = issued_find(reg, context);
  const issued_token_t *known = c != NULL ? issued_token_find(c, page_token) : NULL;
  if (femu_ps_page_has_boundary(known != NULL, known != NULL && known->boundary != NULL)) {
    boundary = femu_slice_from_bytes((const uint8_t *)known->boundary, known->boundary_len);
    issued_boundary = &boundary;
  }
  if (!femu_ps_paginate(names, count, page_size, page_token, strict, issued_boundary, out, err)) return false;
  if (femu_ps_page_records(strict, out->next_page_token.len)) {
    femu_slice_t last = names[out->first + out->count - 1U];
    if (!issued_record(reg, context, out->next_page_token, last)) return femu_ps_fail_oom(err);
  }
  return true;
}

/* --- Lifecycle --- */

/* A deleted binding stays detached even if the same name is created again. */
void femu_ps_schema_detach(femu_ps_registry_t *reg, femu_slice_t name) {
  for (size_t i = 0; i < reg->topics.count; i++) {
    topic_entry_t *topic = reg->topics.items[i];
    if (slice_eq(topic->view.schema.name, name))
      topic->view.schema.name = femu_slice_from_cstr("_deleted-schema_");
  }
}

ps_schema **femu_ps_schemas(femu_ps_registry_t *reg) { return &reg->schemas; }

femu_ps_registry_t *femu_ps_registry_new(void) {
  femu_ps_registry_t *reg = femu_ps_alloc(sizeof(*reg));
  if (reg != NULL) {
    memset(reg, 0, sizeof(*reg));
    femu_ps_broker_init(&reg->broker, 0U);
    femu_ps_snap_store_init(&reg->snap_store);
  }
  return reg;
}

static void topic_free(topic_entry_t *t) {
  for (size_t i = 0U; i < t->count; i++) femu_ps_stored_release(t->history[i]);
  free(t->history);
  policy_free(&t->policy);
  free(t->block);
  free(t);
}

static void sub_free(sub_entry_t *s) {
  femu_ps_sub_state_free(s->delivery);
  policy_free(&s->policy);
  free(s->block);
  free(s);
}

static void snapshot_free(snapshot_entry_t *s) {
  femu_ps_snap_capture_free(&s->capture);
  free(s->block);
  free(s);
}

/* `remove_snapshot` (state.rs:1649): what the snapshot alone held is released, then the entry is freed. */
static void snapshot_drop(femu_ps_registry_t *reg, snapshot_entry_t *s) {
  femu_ps_snap_store_remove(&reg->snap_store, &s->view, &s->capture);
  snapshot_free(s);
}

/* Releases of the entries a vector holds, through void* for release_items. */
static void topic_release(void *entry) { topic_free(entry); }
static void sub_release(void *entry) { sub_free(entry); }
static void snapshot_release(void *entry) { snapshot_free(entry); }
static void issued_release(void *entry) { issued_context_free(entry); }

static void release_items(void *const *items, size_t count, void (*release)(void *)) {
  for (size_t i = 0U; i < count; i++) release(items[i]);
}

void femu_ps_registry_clear(femu_ps_registry_t *reg) {
  femu_ps_schema_clear(reg, NULL, NULL);
  release_items(reg->topics.items, reg->topics.count, topic_release);
  release_items(reg->subs.items, reg->subs.count, sub_release);
  release_items(reg->snapshots.items, reg->snapshots.count, snapshot_release);
  release_items(reg->issued.items, reg->issued.count, issued_release);
  reg->topics.count = 0U;
  reg->subs.count = 0U;
  reg->snapshots.count = 0U;
  reg->issued.count = 0U;
  reg->snapshot_counter = 0U;
  reg->has_next_snapshot_expiry = false;
  femu_ps_snap_store_clear(&reg->snap_store);
  femu_ps_broker_reset(&reg->broker);
  /* Topic and policy incarnations stay monotonic across a reset (state.rs:696), and so do subscription generations
   * (the push dispatcher's `next_generation`, lib.rs:125). */
}

void femu_ps_registry_free(femu_ps_registry_t *reg) {
  if (reg == NULL) return;
  femu_ps_registry_clear(reg);
  femu_ps_broker_free(&reg->broker);
  free(reg->topics.items);
  free(reg->subs.items);
  free(reg->snapshots.items);
  free(reg->issued.items);
  free(reg);
}

void femu_ps_names_free(femu_ps_names_t *names) {
  free(names->items);
  names->items = NULL;
  names->count = 0U;
}

static size_t count_selected(const vec_t *v, bool (*select)(const void *entry, const void *arg), const void *arg) {
  size_t matches = 0U;
  for (size_t i = 0U; i < v->count; i++) {
    if (select(v->items[i], arg)) matches++;
  }
  return matches;
}

/* Appends to `out`, which has room for them, the keys of the entries `select` accepts. */
static void fill_selected(const vec_t *v, key_of_t key_of, bool (*select)(const void *entry, const void *arg),
                          const void *arg, femu_ps_names_t *out) {
  for (size_t i = 0U; i < v->count; i++) {
    if (select(v->items[i], arg)) out->items[out->count++] = key_of(v->items[i]);
  }
}

/* Collects the keys of the entries `select(entry, arg)` accepts, in order. */
static bool collect_names(const vec_t *v, key_of_t key_of, bool (*select)(const void *entry, const void *arg),
                          const void *arg, femu_ps_names_t *out) {
  out->items = NULL;
  out->count = 0U;
  size_t matches = count_selected(v, select, arg);
  if (matches == 0U) return true;
  out->items = femu_ps_alloc(matches * sizeof(femu_slice_t));
  if (out->items == NULL) return false;
  fill_selected(v, key_of, select, arg, out);
  return true;
}

/* --- Topics (state.rs:1090-1295) --- */

static bool fail_no_topic(femu_ps_error_t *err, femu_slice_t key) {
  return fail_named(err, FEMU_PS_NOT_FOUND, "topic ", key, " not found");
}

bool femu_ps_registry_create_topic(femu_ps_registry_t *reg, const femu_ps_topic_t *topic, femu_ps_error_t *err) {
  femu_ps_name_t name;
  if (!femu_ps_topic_name_parse(topic->name, &name, err)) return false;
  uint64_t generation = 0;
  if (!femu_ps_schema_reference(reg, topic->schema, &generation, err)) return false;
  if (topic->has_message_retention && !femu_ps_validate_retention(topic->message_retention, err)) return false;
  size_t at;
  bool exists = vec_find(&reg->topics, topic_key, topic->name, &at);
  uint32_t incarnation = femu_ps_policy_next_incarnation(reg->policy_incarnation);
  _Static_assert(FEMU_PS_MAX_TOPICS == 10000U, "the limit in femu_ps_create_topic_check");
  switch (femu_ps_create_topic_check(exists, reg->topics.count, reg->topic_counter, incarnation)) {
    case FEMU_PS_CREATE_EXISTS:
      return fail_named(err, FEMU_PS_ALREADY_EXISTS, "topic ", topic->name, " already exists");
    case FEMU_PS_CREATE_LIMIT:
      return fail_limit(err, FEMU_PS_MAX_TOPICS, "topics");
    case FEMU_PS_CREATE_COUNTER:
      return femu_ps_fail(err, FEMU_PS_RESOURCE_EXHAUSTED, "topic incarnation space exhausted");
    case FEMU_PS_CREATE_INCARNATION:
      return femu_ps_fail(err, FEMU_PS_RESOURCE_EXHAUSTED, "resource policy incarnation space exhausted");
    default:
      break;
  }
  topic_entry_t *entry = femu_ps_alloc(sizeof(*entry));
  if (entry != NULL) memset(entry, 0, sizeof(*entry));
  void *block = entry != NULL ? blob_build(copy_topic, topic, &entry->view) : NULL;
  if (block == NULL || !vec_reserve(&reg->topics, 1U)) {
    free(block);
    free(entry);
    return femu_ps_fail_oom(err);
  }
  entry->block = block;
  entry->schema_generation = generation;
  entry->view.incarnation = reg->topic_counter + 1U;
  entry->project = femu_slice_from_bytes(entry->view.name.ptr + (name.project.ptr - topic->name.ptr), name.project.len);
  policy_init(&entry->policy, incarnation);
  reg->topic_counter++;
  reg->policy_incarnation = incarnation;
  vec_insert(&reg->topics, at, entry);
  return true;
}

bool femu_ps_registry_get_topic(const femu_ps_registry_t *reg, femu_slice_t name, femu_ps_topic_t *out,
                                femu_ps_error_t *err) {
  femu_ps_name_t parsed;
  if (!femu_ps_topic_name_parse(name, &parsed, err)) return false;
  const topic_entry_t *entry = find_topic(reg, name);
  if (entry == NULL) return fail_no_topic(err, name);
  *out = entry->view;
  return true;
}

bool femu_ps_registry_topic_exists(const femu_ps_registry_t *reg, femu_slice_t name) {
  return find_topic(reg, name) != NULL;
}

static void prune_history(topic_entry_t *topic, int64_t now);

bool femu_ps_registry_update_topic(femu_ps_registry_t *reg, femu_slice_t name, const femu_ps_topic_update_t *update,
                                   bool strict, femu_ps_error_t *err) {
  femu_ps_name_t parsed;
  if (!femu_ps_topic_name_parse(name, &parsed, err)) return false;
  if (femu_ps_update_checks_labels(strict, update->set_labels) &&
      !validate_labels_in_key_order(update->labels, update->label_count, err)) {
    return false;
  }
  topic_entry_t *entry = find_topic(reg, name);
  if (entry == NULL) return fail_no_topic(err, name);
  femu_ps_topic_t candidate = entry->view;
  uint64_t generation = entry->schema_generation;
  if (update->set_schema) {
    if (!femu_ps_schema_reference(reg, update->schema, &generation, err)) return false;
    candidate.schema = update->schema;
  }
  if (update->set_labels) {
    candidate.labels = update->labels;
    candidate.label_count = update->label_count;
  }
  if (update->set_message_retention) {
    if (update->has_message_retention && !femu_ps_validate_retention(update->message_retention, err)) return false;
    candidate.has_message_retention = update->has_message_retention;
    candidate.message_retention = update->message_retention;
  }
  if (update->set_storage_policy) {
    candidate.has_storage_policy = update->has_storage_policy;
    candidate.allowed_persistence_regions = update->allowed_persistence_regions;
    candidate.region_count = update->region_count;
    candidate.enforce_in_transit = update->enforce_in_transit;
  }
  if (update->set_kms_key_name) candidate.kms_key_name = update->kms_key_name;
  femu_ps_topic_t stored;
  void *block = blob_build(copy_topic, &candidate, &stored);
  if (block == NULL) return femu_ps_fail_oom(err);
  /* Expire under the previous policy before an extension can make old messages visible again. */
  if (update->set_message_retention && entry->view.has_message_retention) prune_history(entry, update->logical_now);
  size_t project_at = (size_t)(entry->project.ptr - entry->view.name.ptr);
  free(entry->block);
  entry->block = block;
  entry->view = stored;
  entry->schema_generation = generation;
  if (update->set_message_retention) {
    if (stored.has_message_retention) prune_history(entry, update->logical_now);
    for (size_t i = 0; i < reg->subs.count; i++) {
      sub_entry_t *sub = reg->subs.items[i];
      if (sub->attached && slice_eq(sub->view.config.topic, stored.name))
        sub->view.config.topic_retention = stored.has_message_retention ? stored.message_retention : seconds_of(0);
    }
  }
  if (!stored.has_message_retention) {
    for (size_t i = 0U; i < entry->count; i++) femu_ps_stored_release(entry->history[i]);
    free(entry->history);
    entry->history = NULL;
    entry->count = entry->capacity = entry->history_bytes = 0U;
  }
  entry->project = femu_slice_from_bytes(stored.name.ptr + project_at, entry->project.len);
  return true;
}

static bool context_under(femu_slice_t context, const void *arg) {
  /* `{key}/...` */
  const femu_slice_t *key = arg;
  bool starts = slice_starts_with(context, *key);
  return femu_ps_context_under(context.len, key->len, starts, context.len > key->len ? context.ptr[key->len] : 0U);
}

/* Removes the topic at `at` with everything `delete_topic` does (state.rs:1269). Never allocates. */
static void remove_topic_at(femu_ps_registry_t *reg, size_t at) {
  topic_entry_t *entry = reg->topics.items[at];
  femu_slice_t key = entry->view.name;
  issued_retain(reg, context_under, &key);
  for (size_t i = 0U; i < reg->subs.count; i++) {
    sub_entry_t *sub = reg->subs.items[i];
    if (sub->attached && slice_eq(sub->view.config.topic, key)) {
      sub->view.config.topic_retention = seconds_of(0);
      sub->attached = false;
      sub->view.config.topic = femu_slice_from_cstr(FEMU_PS_DELETED_TOPIC);
    }
  }
  vec_remove(&reg->topics, at);
  topic_free(entry);
}

bool femu_ps_registry_delete_topic(femu_ps_registry_t *reg, femu_slice_t name, femu_ps_error_t *err) {
  femu_ps_name_t parsed;
  if (!femu_ps_topic_name_parse(name, &parsed, err)) return false;
  size_t at;
  if (!vec_find(&reg->topics, topic_key, name, &at)) return fail_no_topic(err, name);
  remove_topic_at(reg, at);
  return true;
}

static bool topic_in_project(const void *entry, const void *arg) {
  return slice_eq(((const topic_entry_t *)entry)->project, *(const femu_slice_t *)arg);
}

bool femu_ps_registry_list_topics(const femu_ps_registry_t *reg, femu_slice_t project, femu_ps_names_t *out) {
  return collect_names(&reg->topics, topic_key, topic_in_project, &project, out);
}

static bool sub_attached_to(const void *entry, const void *arg) {
  const sub_entry_t *sub = entry;
  return sub->attached && slice_eq(sub->view.config.topic, *(const femu_slice_t *)arg);
}

bool femu_ps_registry_topic_subscriptions(const femu_ps_registry_t *reg, femu_slice_t topic, femu_ps_names_t *out,
                                          femu_ps_error_t *err) {
  femu_ps_name_t parsed;
  out->items = NULL;
  out->count = 0U;
  if (!femu_ps_topic_name_parse(topic, &parsed, err)) return false;
  return collect_names(&reg->subs, sub_key, sub_attached_to, &topic, out) || femu_ps_fail_oom(err);
}

femu_slice_t femu_ps_registry_topic_name_at(const femu_ps_registry_t *reg, size_t index) {
  return topic_key(reg->topics.items[index]);
}

size_t femu_ps_registry_topic_count(const femu_ps_registry_t *reg) { return reg->topics.count; }

/* --- Subscriptions (state.rs:1297-1614) --- */

static bool fail_no_sub(femu_ps_error_t *err, femu_slice_t key) {
  return fail_named(err, FEMU_PS_NOT_FOUND, "subscription ", key, " not found");
}

static bool is_push(const femu_ps_subscription_config_t *c)
  _ensures(return == (c->push_endpoint.len != 0))
{
  return c->push_endpoint.len != 0U;
}

bool femu_ps_registry_create_subscription(femu_ps_registry_t *reg, const femu_ps_subscription_config_t *config,
                                          femu_ps_error_t *err) {
  femu_ps_name_t name;
  femu_ps_name_t topic;
  femu_ps_name_t dead_letter;
  femu_ps_filter_t filter;
  if (!femu_ps_subscription_name_parse(config->name, &name, err)) return false;
  if (!femu_ps_topic_name_parse(config->topic, &topic, err)) return false;
  if (!femu_ps_filter_parse(&filter, config->filter.ptr, config->filter.len, err)) return false;
  if (config->has_dead_letter_policy && !femu_ps_topic_name_parse(config->dead_letter_topic, &dead_letter, err)) {
    return false;
  }
  if (!femu_ps_subscription_config_validate(config, err)) return false;
  size_t at;
  bool exists = vec_find(&reg->subs, sub_key, config->name, &at);
  topic_entry_t *parent = topic.deleted_sentinel ? NULL : find_topic(reg, config->topic);
  bool topic_found = parent != NULL;
  bool dead_letter_found = config->has_dead_letter_policy && find_topic(reg, config->dead_letter_topic) != NULL;
  uint32_t incarnation = femu_ps_policy_next_incarnation(reg->policy_incarnation);
  _Static_assert(FEMU_PS_MAX_SUBSCRIPTIONS == 10000U, "the limit in femu_ps_create_subscription_check");
  switch (femu_ps_create_subscription_check(exists, topic.deleted_sentinel, topic_found, config->has_dead_letter_policy,
                                            dead_letter_found, reg->subs.count, incarnation)) {
    case FEMU_PS_CREATE_EXISTS:
      return fail_named(err, FEMU_PS_ALREADY_EXISTS, "subscription ", config->name, " already exists");
    case FEMU_PS_CREATE_NO_TOPIC:
      return fail_no_topic(err, config->topic);
    case FEMU_PS_CREATE_NO_DEAD_LETTER:
      return fail_named(err, FEMU_PS_NOT_FOUND, "dead-letter topic ", config->dead_letter_topic, " not found");
    case FEMU_PS_CREATE_LIMIT:
      return fail_limit(err, FEMU_PS_MAX_SUBSCRIPTIONS, "subscriptions");
    case FEMU_PS_CREATE_INCARNATION:
      return femu_ps_fail(err, FEMU_PS_RESOURCE_EXHAUSTED, "resource policy incarnation space exhausted");
    default:
      break;
  }
  /* A filter of only whitespace is stored as the empty, always-true filter (filter.rs:69). */
  femu_ps_subscription_config_t stored = *config;
  stored.topic_retention = parent && parent->view.has_message_retention ? parent->view.message_retention : seconds_of(0);
  stored.filter = femu_ps_filter_source(&filter);
  sub_source_t source = {&stored, filter.node_count != 0U ? &filter : NULL};
  sub_entry_t *entry = femu_ps_alloc(sizeof(*entry));
  void *block = entry != NULL ? blob_build(copy_subscription, &source, &entry->view) : NULL;
  femu_ps_sub_state_t *delivery = block != NULL ? femu_ps_sub_state_new() : NULL;
  if (delivery == NULL || !vec_reserve(&reg->subs, 1U)) {
    femu_ps_sub_state_free(delivery);
    free(block);
    free(entry);
    return femu_ps_fail_oom(err);
  }
  femu_ps_sub_set_push_minimum(delivery, reg->broker.push_minimum_nanos);
  entry->delivery = delivery;
  entry->block = block;
  entry->project =
      femu_slice_from_bytes(entry->view.config.name.ptr + (name.project.ptr - config->name.ptr), name.project.len);
  policy_init(&entry->policy, incarnation);
  entry->attached = true;
  entry->function_owned = false;
  /* 2^64 creations never happen; wrapping as `next_generation.wrapping_add(1)` does. */
  reg->sub_generation++;
  entry->generation = reg->sub_generation;
  reg->policy_incarnation = incarnation;
  vec_insert(&reg->subs, at, entry);
  return true;
}

/* Parses `name` and finds the subscription, or fails as `subscription_config` does. */
static sub_entry_t *lookup_sub(const femu_ps_registry_t *reg, femu_slice_t name, femu_ps_error_t *err) {
  femu_ps_name_t parsed;
  if (!femu_ps_subscription_name_parse(name, &parsed, err)) return NULL;
  sub_entry_t *entry = find_sub(reg, name);
  if (entry == NULL) fail_no_sub(err, name);
  return entry;
}

/* Reclaim expired references on publish and seek. Logical time can move backwards. */
static void prune_history(topic_entry_t *topic, int64_t now) {
  femu_ps_duration_t d = topic->view.message_retention;
  int64_t window = femu_ps_time_add(femu_ps_seconds_to_nanos(d.seconds), d.nanos);
  size_t kept = 0U;
  for (size_t i = 0U; i < topic->count; i++) {
    femu_ps_stored_t *m = topic->history[i];
    if (femu_ps_retention_lapsed(now, m->publish_nanos, window)) {
      topic->history_bytes -= m->bytes;
      femu_ps_stored_release(m);
    } else {
      topic->history[kept++] = m;
    }
  }
  size_t drop = 0U;
  while (femu_ps_history_full(kept - drop, topic->history_bytes)) {
    femu_ps_stored_t *m = topic->history[drop++];
    topic->history_bytes -= m->bytes;
    femu_ps_stored_release(m);
  }
  topic->count = kept - drop;
  if (drop && topic->count) memmove(topic->history, topic->history + drop, topic->count * sizeof(*topic->history));
}

bool femu_ps_seek_to_time(femu_ps_registry_t *reg, femu_slice_t subscription, int64_t time_nanos,
                          femu_ps_times_t times, femu_ps_error_t *err) {
  sub_entry_t *sub = lookup_sub(reg, subscription, err);
  if (!sub) return false;
  topic_entry_t *topic = femu_ps_fans_out(sub->attached, sub->function_owned)
                             ? find_topic(reg, sub->view.config.topic) : NULL;
  if (topic && topic->count) prune_history(topic, times.logical);
  return femu_ps_sub_seek_to_time(sub->delivery, time_nanos, times, sub->view.filter,
                                  topic ? topic->history : NULL, topic ? topic->count : 0U, err);
}

bool femu_ps_registry_get_subscription(const femu_ps_registry_t *reg, femu_slice_t name,
                                       femu_ps_subscription_config_t *out, femu_ps_error_t *err) {
  const sub_entry_t *entry = lookup_sub(reg, name, err);
  if (entry == NULL) return false;
  *out = entry->view.config;
  return true;
}

const femu_ps_filter_t *femu_ps_registry_subscription_filter(const femu_ps_registry_t *reg, femu_slice_t name) {
  const sub_entry_t *entry = find_sub(reg, name);
  return entry != NULL ? entry->view.filter : NULL;
}

femu_slice_t femu_ps_registry_reported_topic(const femu_ps_registry_t *reg, femu_slice_t name) {
  const sub_entry_t *entry = find_sub(reg, name);
  if (entry == NULL) return femu_slice_from_cstr("");
  return find_topic(reg, entry->view.config.topic) != NULL ? entry->view.config.topic : femu_slice_from_cstr(FEMU_PS_DELETED_TOPIC);
}

bool femu_ps_registry_delete_subscription(femu_ps_registry_t *reg, femu_slice_t name, femu_ps_error_t *err) {
  femu_ps_name_t parsed;
  if (!femu_ps_subscription_name_parse(name, &parsed, err)) return false;
  size_t at;
  if (!vec_find(&reg->subs, sub_key, name, &at)) return fail_no_sub(err, name);
  sub_entry_t *entry = reg->subs.items[at];
  vec_remove(&reg->subs, at);
  sub_free(entry);
  return true;
}

bool femu_ps_registry_update_ack_deadline(femu_ps_registry_t *reg, femu_slice_t name, uint32_t seconds,
                                          femu_ps_error_t *err) {
  sub_entry_t *entry = lookup_sub(reg, name, err);
  if (entry == NULL) return false;
  if (!femu_ps_ack_deadline_in_range(seconds)) {
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "ackDeadlineSeconds must be 10..=600");
  }
  entry->view.config.ack_deadline_seconds = seconds;
  return true;
}

/* Stores `candidate` (whose slices may point into the current body) as the subscription's configuration. */
static bool replace_config(sub_entry_t *entry, const femu_ps_subscription_config_t *candidate, femu_ps_error_t *err) {
  sub_source_t source = {candidate, entry->view.filter};
  sub_view_t stored;
  void *block = blob_build(copy_subscription, &source, &stored);
  if (block == NULL) return femu_ps_fail_oom(err);
  size_t project_at = (size_t)(entry->project.ptr - entry->view.config.name.ptr);
  free(entry->block);
  entry->block = block;
  entry->view = stored;
  entry->project = femu_slice_from_bytes(stored.config.name.ptr + project_at, entry->project.len);
  return true;
}

bool femu_ps_registry_update_push_config(femu_ps_registry_t *reg, femu_slice_t name, femu_slice_t endpoint,
                                         const femu_ps_attr_t *attributes, size_t attribute_count,
                                         femu_ps_error_t *err) {
  sub_entry_t *entry = lookup_sub(reg, name, err);
  if (entry == NULL) return false;
  femu_ps_subscription_config_t candidate = entry->view.config;
  candidate.wrapper_mode = 0U;
  candidate.push_endpoint = endpoint;
  candidate.push_attributes = attributes;
  candidate.push_attribute_count = attribute_count;
  return replace_config(entry, &candidate, err);
}

bool femu_ps_registry_update_subscription(femu_ps_registry_t *reg, femu_slice_t name,
                                          const femu_ps_subscription_update_t *u, bool strict,
                                          femu_ps_error_t *err) {
  femu_ps_name_t parsed;
  femu_ps_name_t dead_letter;
  if (!femu_ps_subscription_name_parse(name, &parsed, err)) return false;
  if (u->set_dead_letter_policy && u->has_dead_letter_policy &&
      !femu_ps_topic_name_parse(u->dead_letter_topic, &dead_letter, err)) {
    return false;
  }
  sub_entry_t *entry = find_sub(reg, name);
  if (entry == NULL) return fail_no_sub(err, name);
  femu_ps_subscription_config_t c = entry->view.config;
  if (u->set_ack_deadline) c.ack_deadline_seconds = u->ack_deadline_seconds;
  if (u->set_labels) {
    c.labels = u->labels;
    c.label_count = u->label_count;
  }
  if (u->set_retain_acked_messages) c.retain_acked_messages = u->retain_acked_messages;
  if (u->set_message_retention) {
    c.has_message_retention = u->has_message_retention;
    c.message_retention = u->message_retention;
  }
  if (u->set_expiration_policy) {
    c.has_expiration_policy = u->has_expiration_policy;
    c.has_expiration_ttl = femu_ps_expiration_ttl_flag(u->has_expiration_policy, u->has_expiration_ttl);
    c.expiration_ttl = u->expiration_ttl;
  }
  if (u->set_retry_policy) {
    c.has_retry_policy = u->has_retry_policy;
    c.retry_minimum_backoff = u->retry_minimum_backoff;
    c.retry_maximum_backoff = u->retry_maximum_backoff;
  }
  if (u->set_dead_letter_policy) {
    c.has_dead_letter_policy = u->has_dead_letter_policy;
    c.dead_letter_topic = u->dead_letter_topic;
    c.max_delivery_attempts = u->max_delivery_attempts;
  }
  if (u->set_push_config) {
    c.wrapper_mode = u->wrapper_mode;
    c.push_endpoint = u->push_endpoint;
    c.push_attributes = u->push_attributes;
    c.push_attribute_count = u->push_attribute_count;
  }
  if (!femu_ps_subscription_config_validate(&c, err)) return false;
  if (strict && !femu_ps_subscription_config_validate_production(&c, err)) return false;
  return replace_config(entry, &c, err);
}

static bool sub_in_project(const void *entry, const void *arg) {
  return slice_eq(((const sub_entry_t *)entry)->project, *(const femu_slice_t *)arg);
}

bool femu_ps_registry_list_subscriptions(const femu_ps_registry_t *reg, femu_slice_t project, femu_ps_names_t *out) {
  return collect_names(&reg->subs, sub_key, sub_in_project, &project, out);
}

static bool sub_pushes_to(const void *entry, const void *arg) {
  return sub_attached_to(entry, arg) && is_push(&((const sub_entry_t *)entry)->view.config);
}

bool femu_ps_registry_push_subscriptions(const femu_ps_registry_t *reg, femu_slice_t topic, femu_ps_names_t *out,
                                         femu_ps_error_t *err) {
  femu_ps_name_t parsed;
  out->items = NULL;
  out->count = 0U;
  if (!femu_ps_topic_name_parse(topic, &parsed, err)) return false;
  return collect_names(&reg->subs, sub_key, sub_pushes_to, &topic, out) || femu_ps_fail_oom(err);
}

bool femu_ps_registry_mark_function_subscription(femu_ps_registry_t *reg, femu_slice_t name, femu_ps_error_t *err) {
  sub_entry_t *entry = lookup_sub(reg, name, err);
  if (entry == NULL) return false;
  entry->function_owned = true;
  return true;
}

bool femu_ps_registry_is_function_subscription(const femu_ps_registry_t *reg, femu_slice_t name) {
  const sub_entry_t *entry = find_sub(reg, name);
  return entry != NULL && entry->function_owned;
}

size_t femu_ps_registry_subscription_count(const femu_ps_registry_t *reg) { return reg->subs.count; }

/* --- The hooks of the delivery state --- */

static void sub_ref(const sub_entry_t *entry, femu_ps_sub_ref_t *out)
  _ensures(out->filter == entry->view.filter && out->state == entry->delivery
           && out->generation == entry->generation && out->attached == entry->attached
           && out->function_owned == entry->function_owned)
{
  out->config = &entry->view.config;
  out->filter = entry->view.filter;
  out->state = entry->delivery;
  out->generation = entry->generation;
  out->attached = entry->attached;
  out->function_owned = entry->function_owned;
}

bool femu_ps_registry_sub_ref(const femu_ps_registry_t *reg, femu_slice_t name, femu_ps_sub_ref_t *out) {
  const sub_entry_t *entry = find_sub(reg, name);
  if (entry == NULL) return false;
  sub_ref(entry, out);
  return true;
}

void femu_ps_registry_sub_ref_at(const femu_ps_registry_t *reg, size_t index, femu_ps_sub_ref_t *out) {
  sub_ref(reg->subs.items[index], out);
}

struct femu_ps_broker *femu_ps_registry_broker(const femu_ps_registry_t *reg) {
  return &((femu_ps_registry_t *)reg)->broker;
}

/* --- Snapshots (state.rs:1616-2002) --- */

/* `parse_snapshot_name`: `projects/{p}/snapshots/{s}`, split at the first `/snapshots/`. */
static bool parse_snapshot_name(femu_slice_t name, femu_slice_t *project, femu_ps_error_t *err) {
  static const char kShape[] = "snapshot name must be projects/{p}/snapshots/{s}";
  const size_t prefix = 9U;     /* `projects/` */
  const size_t separator = 11U; /* `/snapshots/` */
  if (!femu_ps_projects_prefix(name.ptr, name.len)) return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, kShape);
  size_t at = femu_ps_snapshots_separator(name.ptr, name.len, prefix);
  if (at == name.len) return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, kShape);
  *project = femu_slice_from_bytes(name.ptr + prefix, at - prefix);
  femu_slice_t id = femu_slice_from_bytes(name.ptr + at + separator, name.len - at - separator);
  return femu_ps_validate_project(*project, err) && femu_ps_validate_resource_id(id, "snapshot", err);
}

static void remove_snapshot_at(femu_ps_registry_t *reg, size_t at) {
  snapshot_entry_t *entry = reg->snapshots.items[at];
  vec_remove(&reg->snapshots, at);
  snapshot_drop(reg, entry);
}

/* `remove_expired_snapshots` (state.rs:1628). */
static void remove_expired_snapshots(femu_ps_registry_t *reg, int64_t now) {
  if (!femu_ps_expiry_due(reg->has_next_snapshot_expiry, reg->next_snapshot_expiry, now)) return;
  bool has_next = false;
  int64_t next = 0;
  size_t kept = 0U;
  for (size_t i = 0U; i < reg->snapshots.count; i++) {
    snapshot_entry_t *entry = reg->snapshots.items[i];
    bool now_has = false;
    int64_t now_next = 0;
    if (femu_ps_expiry_step(entry->view.expire_at_nanos, now, has_next, next, &now_has, &now_next)) {
      snapshot_drop(reg, entry);
      continue;
    }
    has_next = now_has;
    next = now_next;
    reg->snapshots.items[kept++] = entry;
  }
  reg->snapshots.count = kept;
  reg->has_next_snapshot_expiry = has_next;
  reg->next_snapshot_expiry = next;
}

static bool fail_no_snapshot(femu_ps_error_t *err, femu_slice_t name) {
  return fail_named(err, FEMU_PS_NOT_FOUND, "snapshot ", name, " not found");
}

/* `snapshot_lifetime` (state.rs:1754): seven days less the age of the oldest unacknowledged message, in nanoseconds;
 * refused under an hour. */
static bool snapshot_lifetime(const femu_ps_snapshot_source_t *source, int64_t now, int64_t *lifetime,
                              femu_ps_error_t *err) {
  _Static_assert(FEMU_PS_SNAPSHOT_TTL_SECONDS * 1000000000LL == 604800000000000LL, "seven days in femu_ps_snapshot_lifetime");
  _Static_assert(FEMU_PS_MIN_SNAPSHOT_TTL_SECONDS == 3600LL, "the minimum in femu_ps_snapshot_admit");
  int64_t result = femu_ps_snapshot_lifetime(source != NULL && source->has_oldest_unacked, now,
                                             source != NULL ? source->oldest_unacked_publish_nanos : 0);
  if (femu_ps_snapshot_admit(true, false, 0U, result) == FEMU_PS_SNAPSHOT_SHORT_LIFETIME) {
    return femu_ps_fail(err, FEMU_PS_FAILED_PRECONDITION, "snapshot lifetime must be at least 3600 seconds");
  }
  *lifetime = result;
  return true;
}

bool femu_ps_registry_create_snapshot(femu_ps_registry_t *reg, femu_slice_t requested_name, femu_slice_t subscription,
                                      const femu_ps_attr_t *labels, size_t label_count, int64_t now,
                                      const femu_ps_snapshot_source_t *source, femu_ps_snapshot_t *out,
                                      femu_ps_error_t *err) {
  return femu_ps_registry_create_snapshot_captured(reg, requested_name, subscription, labels, label_count, now, source,
                                                   NULL, out, err);
}

bool femu_ps_registry_create_snapshot_captured(femu_ps_registry_t *reg, femu_slice_t requested_name,
                                               femu_slice_t subscription, const femu_ps_attr_t *labels,
                                               size_t label_count, int64_t now,
                                               const femu_ps_snapshot_source_t *source,
                                               femu_ps_snap_capture_t *capture, femu_ps_snapshot_t *out,
                                               femu_ps_error_t *err) {
  femu_ps_snap_capture_t empty;
  femu_ps_snap_capture_init(&empty);
  if (capture == NULL) capture = &empty;
  femu_ps_name_t sub_name;
  if (!femu_ps_subscription_name_parse(subscription, &sub_name, err)) return false;
  remove_expired_snapshots(reg, now);
  const sub_entry_t *sub = find_sub(reg, subscription);
  if (sub == NULL) return fail_no_sub(err, subscription);
  femu_slice_t topic = sub->view.config.topic;
  const topic_entry_t *topic_entry = find_topic(reg, topic);
  if (slice_eq(topic, femu_slice_from_cstr(FEMU_PS_DELETED_TOPIC)) || topic_entry == NULL) return fail_no_topic(err, topic);
  femu_ps_buf_t generated;
  femu_ps_buf_init(&generated);
  femu_slice_t name = requested_name;
  uint64_t counter = reg->snapshot_counter;
  bool numbered = requested_name.len == 0U;
  size_t at = 0U;
  bool ok = true;
  while (numbered) {
    /* `available_snapshot_name` (state.rs:1777): the next number whose name is free. */
    uint64_t next_counter = femu_ps_snapshot_counter_next(counter);
    if (next_counter == 0U) {
      ok = femu_ps_fail(err, FEMU_PS_RESOURCE_EXHAUSTED, "snapshot identifier space exhausted");
      break;
    }
    counter = next_counter;
    generated.len = 0U;
    femu_ps_buf_str(&generated, "projects/");
    femu_ps_buf_slice(&generated, sub_name.project);
    femu_ps_buf_str(&generated, "/snapshots/snapshot-");
    femu_ps_buf_u64(&generated, counter);
    if (generated.failed) {
      ok = femu_ps_fail_oom(err);
      break;
    }
    name = femu_slice_from_bytes((const uint8_t *)generated.ptr, generated.len);
    if (!vec_find(&reg->snapshots, snapshot_key, name, &at)) break;
  }
  femu_slice_t project = femu_slice_from_cstr("");
  ok = ok && parse_snapshot_name(name, &project, err);
  if (ok) {
    bool same_project = slice_eq(project, sub_name.project);
    bool exists = same_project && vec_find(&reg->snapshots, snapshot_key, name, &at);
    _Static_assert(FEMU_PS_MAX_SNAPSHOTS == 10000U, "the limit in femu_ps_snapshot_admit");
    switch (femu_ps_snapshot_admit(same_project, exists, reg->snapshots.count, 3600000000000LL)) {
      case FEMU_PS_SNAPSHOT_OTHER_PROJECT:
        ok = femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "snapshot and subscription must belong to the same project");
        break;
      case FEMU_PS_SNAPSHOT_EXISTS:
        ok = fail_named(err, FEMU_PS_ALREADY_EXISTS, "snapshot ", name, " already exists");
        break;
      case FEMU_PS_SNAPSHOT_LIMIT:
        ok = fail_limit(err, FEMU_PS_MAX_SNAPSHOTS, "snapshots");
        break;
      default:
        break;
    }
  }
  int64_t lifetime = 0;
  ok = ok && snapshot_lifetime(source, now, &lifetime, err);
  if (ok) {
    femu_ps_snapshot_t fresh;
    fresh.name = name;
    fresh.owner_project = project;
    fresh.topic = topic;
    fresh.topic_incarnation = topic_entry->view.incarnation;
    fresh.created_at_nanos = now;
    fresh.expire_at_nanos = femu_ps_snapshot_expire_at(now, lifetime);
    fresh.labels = labels;
    fresh.label_count = label_count;
    /* `additional_snapshot_bytes` (state.rs:1887). */
    uint64_t bytes = femu_ps_snap_store_additional(&reg->snap_store, &fresh, capture);
    snapshot_entry_t *entry = NULL;
    void *block = NULL;
    if (!femu_ps_snapshot_budget_fits(reg->snap_store.retained_bytes, bytes)) {
      ok = femu_ps_fail(err, FEMU_PS_RESOURCE_EXHAUSTED, "snapshots retain at most 67108864 bytes");
    } else if ((entry = femu_ps_alloc(sizeof(*entry))) == NULL ||
               (block = blob_build(copy_snapshot, &fresh, &entry->view)) == NULL ||
               !vec_reserve(&reg->snapshots, 1U) || !femu_ps_id_table_reserve(&reg->snap_store.refs, capture->count)) {
      free(block);
      free(entry);
      ok = femu_ps_fail_oom(err);
    } else {
      entry->block = block;
      /* The capture moves into the entry. */
      entry->capture = *capture;
      femu_ps_snap_capture_init(capture);
      femu_ps_snap_store_add(&reg->snap_store, &entry->capture, bytes);
      if (numbered) reg->snapshot_counter = counter;
      reg->next_snapshot_expiry =
          femu_ps_earlier_deadline(reg->has_next_snapshot_expiry, reg->next_snapshot_expiry, fresh.expire_at_nanos);
      reg->has_next_snapshot_expiry = true;
      vec_insert(&reg->snapshots, at, entry);
      if (out != NULL) *out = entry->view;
    }
  }
  femu_ps_buf_free(&generated);
  return ok;
}

/* Parses the name, drops expired snapshots and finds the entry's index. */
static bool lookup_snapshot(femu_ps_registry_t *reg, femu_slice_t name, int64_t now, size_t *at,
                            femu_ps_error_t *err) {
  femu_slice_t project;
  if (!parse_snapshot_name(name, &project, err)) return false;
  remove_expired_snapshots(reg, now);
  if (!vec_find(&reg->snapshots, snapshot_key, name, at)) return fail_no_snapshot(err, name);
  return true;
}

bool femu_ps_registry_get_snapshot(femu_ps_registry_t *reg, femu_slice_t name, int64_t now, femu_ps_snapshot_t *out,
                                   femu_ps_error_t *err) {
  size_t at;
  if (!lookup_snapshot(reg, name, now, &at, err)) return false;
  *out = ((const snapshot_entry_t *)reg->snapshots.items[at])->view;
  return true;
}

bool femu_ps_registry_update_snapshot(femu_ps_registry_t *reg, femu_slice_t name, const femu_ps_attr_t *labels,
                                      size_t label_count, int64_t now, femu_ps_snapshot_t *out,
                                      femu_ps_error_t *err) {
  size_t at;
  if (!lookup_snapshot(reg, name, now, &at, err)) return false;
  snapshot_entry_t *entry = reg->snapshots.items[at];
  femu_ps_snapshot_t candidate = entry->view;
  candidate.labels = labels;
  candidate.label_count = label_count;
  /* state.rs:1975-1990: the labels are re-charged. */
  uint64_t non_label = femu_ps_snapshot_non_label_bytes(&entry->view, &entry->capture);
  uint64_t previous = scope_bytes_add(non_label, femu_ps_snapshot_label_bytes(entry->view.labels, entry->view.label_count));
  uint64_t updated = scope_bytes_add(non_label, femu_ps_snapshot_label_bytes(labels, label_count));
  uint64_t rest = femu_ps_retained_rest(reg->snap_store.retained_bytes, previous);
  if (!femu_ps_snapshot_budget_fits(rest, updated)) {
    return femu_ps_fail(err, FEMU_PS_RESOURCE_EXHAUSTED, "snapshots retain at most 67108864 bytes");
  }
  femu_ps_snapshot_t stored;
  void *block = blob_build(copy_snapshot, &candidate, &stored);
  if (block == NULL) return femu_ps_fail_oom(err);
  reg->snap_store.retained_bytes = rest + updated;
  free(entry->block);
  entry->block = block;
  entry->view = stored;
  if (out != NULL) *out = stored;
  return true;
}

bool femu_ps_registry_delete_snapshot(femu_ps_registry_t *reg, femu_slice_t name, int64_t now, femu_ps_error_t *err) {
  size_t at;
  if (!lookup_snapshot(reg, name, now, &at, err)) return false;
  remove_snapshot_at(reg, at);
  return true;
}

static bool snapshot_owned_by(const void *entry, const void *arg) {
  return slice_eq(((const snapshot_entry_t *)entry)->view.owner_project, *(const femu_slice_t *)arg);
}


bool femu_ps_registry_list_snapshots(femu_ps_registry_t *reg, femu_slice_t project, int64_t now,
                                     femu_ps_names_t *out) {
  remove_expired_snapshots(reg, now);
  return collect_names(&reg->snapshots, snapshot_key, snapshot_owned_by, &project, out);
}

static bool snapshot_of_topic(const void *entry, const void *arg) {
  const femu_ps_snapshot_t *snapshot = &((const snapshot_entry_t *)entry)->view;
  const femu_ps_topic_t *topic = arg;
  return femu_ps_snapshot_of_topic(snapshot->topic_incarnation, topic->incarnation, slice_eq(snapshot->topic, topic->name));
}

bool femu_ps_registry_list_topic_snapshots(femu_ps_registry_t *reg, femu_slice_t topic, int64_t now,
                                           femu_ps_names_t *out, femu_ps_error_t *err) {
  femu_ps_name_t parsed;
  out->items = NULL;
  out->count = 0U;
  if (!femu_ps_topic_name_parse(topic, &parsed, err)) return false;
  remove_expired_snapshots(reg, now);
  const topic_entry_t *entry = find_topic(reg, topic);
  if (entry == NULL) return fail_no_topic(err, topic);
  return collect_names(&reg->snapshots, snapshot_key, snapshot_of_topic, &entry->view, out) || femu_ps_fail_oom(err);
}

femu_slice_t femu_ps_snapshot_resource_at(const femu_ps_registry_t *reg, size_t index, size_t *count, uint64_t *bytes) {
  const snapshot_entry_t *entry = reg->snapshots.items[index];
  *count = entry->capture.count;
  *bytes = 0;
  for (size_t i = 0; i < *count; i++) *bytes = scope_bytes_add(*bytes, entry->capture.messages[i]->message.data.len);
  return entry->view.name;
}

size_t femu_ps_registry_snapshot_count(const femu_ps_registry_t *reg) { return reg->snapshots.count; }

bool femu_ps_registry_snapshot_capture(femu_ps_registry_t *reg, femu_slice_t name, int64_t now_nanos,
                                       femu_ps_snapshot_t *view, const struct femu_ps_snap_capture **capture,
                                       femu_ps_error_t *err) {
  size_t at;
  if (!lookup_snapshot(reg, name, now_nanos, &at, err)) return false;
  const snapshot_entry_t *entry = reg->snapshots.items[at];
  *view = entry->view;
  *capture = &entry->capture;
  return true;
}

/* The snapshots of the current incarnation of `topic` (none when it is absent), in name order. */
static size_t topic_snapshots(const femu_ps_registry_t *reg, femu_slice_t topic, snapshot_entry_t **out) {
  const topic_entry_t *entry = find_topic(reg, topic);
  if (entry == NULL) return 0U;
  size_t n = 0U;
  for (size_t i = 0U; i < reg->snapshots.count; i++) {
    snapshot_entry_t *snapshot = reg->snapshots.items[i];
    if (!femu_ps_snapshot_of_topic(snapshot->view.topic_incarnation, entry->view.incarnation,
                                   slice_eq(snapshot->view.topic, entry->view.name))) {
      continue;
    }
    if (out != NULL) out[n] = snapshot;
    n++;
  }
  return n;
}

bool femu_ps_registry_snapshot_publish_total(const femu_ps_registry_t *reg, femu_slice_t topic,
                                             femu_ps_stored_t *const *published, size_t count, uint64_t *total,
                                             femu_ps_error_t *err) {
  return femu_ps_snap_store_publish_total(&reg->snap_store, topic_snapshots(reg, topic, NULL), published, count, total,
                                          err);
}

bool femu_ps_registry_snapshot_reserve(femu_ps_registry_t *reg, femu_slice_t topic, size_t count,
                                       femu_ps_error_t *err) {
  topic_entry_t *entry = find_topic(reg, topic);
  if (entry && entry->view.has_message_retention) {
    uint64_t target = 0U;
    uint32_t plan = femu_ps_vec_target(entry->count, count, entry->capacity, &target);
    if (plan == 2U) return femu_ps_fail_oom(err);
    if (plan == 1U) {
      femu_ps_stored_t **grown = femu_ps_realloc(entry->history, target * sizeof(*grown));
      if (!grown) return femu_ps_fail_oom(err);
      entry->history = grown;
      entry->capacity = target;
    }
  }
  size_t n = topic_snapshots(reg, topic, NULL);
  if (n == 0U) return true;
  snapshot_entry_t **snapshots = femu_ps_alloc(n * sizeof(*snapshots));
  if (snapshots == NULL) return femu_ps_fail_oom(err);
  (void)topic_snapshots(reg, topic, snapshots);
  bool ok = femu_ps_id_table_reserve(&reg->snap_store.refs, count);
  for (size_t i = 0U; i < n && ok; i++) ok = femu_ps_snap_capture_reserve(&snapshots[i]->capture, count);
  free(snapshots);
  return ok || femu_ps_fail_oom(err);
}

void femu_ps_registry_snapshot_retain(femu_ps_registry_t *reg, femu_slice_t topic, femu_ps_stored_t *const *published,
                                      size_t count, uint64_t total) {
  topic_entry_t *topic_entry = find_topic(reg, topic);
  if (topic_entry && topic_entry->view.has_message_retention && count > 0U) {
    for (size_t k = 0U; k < count; k++) {
      topic_entry->history[topic_entry->count++] = femu_ps_stored_retain(published[k]);
      topic_entry->history_bytes += published[k]->bytes;
    }
    prune_history(topic_entry, published[0]->publish_nanos);
  }
  size_t n = 0U;
  for (size_t i = 0U; topic_entry != NULL && i < reg->snapshots.count; i++) {
    snapshot_entry_t *snapshot = reg->snapshots.items[i];
    if (!snapshot_of_topic(snapshot, &topic_entry->view)) continue;
    for (size_t k = 0U; k < count; k++) femu_ps_snap_capture_push(&snapshot->capture, published[k], true);
    n++;
  }
  /* state.rs:2348: each message gains one reference per snapshot. */
  for (size_t k = 0U; k < count && n > 0U; k++) {
    femu_ps_id_slot_t *slot = femu_ps_id_table_insert(&reg->snap_store.refs, published[k]);
    slot->value = scope_bytes_add(slot->value, n);
  }
  reg->snap_store.retained_bytes = total;
}

uint64_t femu_ps_snapshot_retained_bytes(const femu_ps_registry_t *reg) { return reg->snap_store.retained_bytes; }

#ifdef FEMU_TEST_ALLOC_COUNTERS
void femu_ps_snapshot_debug_set_retained_bytes(femu_ps_registry_t *reg, uint64_t bytes) {
  reg->snap_store.retained_bytes = bytes;
}
#endif


void femu_ps_registry_expire_snapshots(femu_ps_registry_t *reg, int64_t now_nanos) {
  remove_expired_snapshots(reg, now_nanos);
}

/* The project a list context belongs to (`context.split('/').nth(1)`), for contexts `clear_project` can remove. */
static bool context_project(const issued_context_t *c, femu_slice_t *project) {
  femu_slice_t context = femu_slice_from_bytes((const uint8_t *)c->context, c->context_len);
  femu_slice_t prefix = femu_slice_from_cstr("projects/");
  if (!slice_starts_with(context, prefix)) return false;
  const uint8_t *start = context.ptr + prefix.len;
  const uint8_t *slash = memchr(start, '/', context.len - prefix.len);
  if (slash == NULL) return false;
  *project = femu_slice_from_bytes(start, (size_t)(slash - start));
  return true;
}

/* --- Session scope capture (state.rs:765-820) --- */

struct _plain femu_ps_scope_snapshot {
  femu_ps_registry_t *registry;
  uint64_t retained_bytes;
  /* Indexed by the saved subscription's position. Zero represents an internal or detached attachment. */
  uint64_t external_topics[];
};

static bool clone_policy(const policy_state_t *source, policy_state_t *copy) {
  *copy = *source;
  if (source->block == NULL) return true;
  copy->block = blob_build(copy_bindings, &source->bindings, &copy->bindings);
  return copy->block != NULL;
}

static topic_entry_t *clone_topic(const topic_entry_t *source) {
  topic_entry_t *copy = femu_ps_alloc(sizeof(*copy));
  if (copy == NULL) return NULL;
  memset(copy, 0, sizeof(*copy));
  if (source->count > 0U) {
    copy->history = femu_ps_alloc(femu_ps_sat_mul(source->count, sizeof(*copy->history)));
    if (!copy->history) {
      free(copy);
      return NULL;
    }
    copy->capacity = copy->count = source->count;
    copy->history_bytes = source->history_bytes;
    for (size_t i = 0U; i < source->count; i++) copy->history[i] = femu_ps_stored_retain(source->history[i]);
  }
  copy->schema_generation = source->schema_generation;
  copy->block = blob_build(copy_topic, &source->view, &copy->view);
  copy->policy.block = NULL;
  if (copy->block == NULL || !clone_policy(&source->policy, &copy->policy)) {
    topic_free(copy);
    return NULL;
  }
  size_t offset = (size_t)(source->project.ptr - source->view.name.ptr);
  copy->project = femu_slice_from_bytes(copy->view.name.ptr + offset, source->project.len);
  return copy;
}

static sub_entry_t *clone_subscription(const sub_entry_t *source) {
  sub_entry_t *copy = femu_ps_alloc(sizeof(*copy));
  if (copy == NULL) return NULL;
  *copy = *source;
  sub_source_t input = {&source->view.config, source->view.filter};
  copy->block = blob_build(copy_subscription, &input, &copy->view);
  copy->policy.block = NULL;
  copy->delivery = NULL;
  if (copy->block == NULL || !clone_policy(&source->policy, &copy->policy) ||
      (copy->delivery = femu_ps_sub_state_clone(source->delivery, NULL)) == NULL) {
    sub_free(copy);
    return NULL;
  }
  size_t offset = (size_t)(source->project.ptr - source->view.config.name.ptr);
  copy->project = femu_slice_from_bytes(copy->view.config.name.ptr + offset, source->project.len);
  return copy;
}

static snapshot_entry_t *clone_snapshot(const snapshot_entry_t *source) {
  snapshot_entry_t *copy = femu_ps_alloc(sizeof(*copy));
  if (copy == NULL) return NULL;
  femu_ps_snap_capture_init(&copy->capture);
  copy->block = blob_build(copy_snapshot, &source->view, &copy->view);
  if (copy->block == NULL || !femu_ps_snap_capture_reserve(&copy->capture, source->capture.count)) {
    snapshot_free(copy);
    return NULL;
  }
  for (size_t i = 0U; i < source->capture.count; i++) {
    femu_ps_stored_t *message = source->capture.messages[i];
    femu_ps_snap_capture_push(&copy->capture, message, femu_ps_snap_capture_unacked(&source->capture, message->message_id));
  }
  return copy;
}

/* Copies the tokens of `source` with their boundaries into `copy`, which has room for them; false when out of memory
 * (`copy` then holds the ones copied so far). */
static bool clone_tokens(issued_context_t *copy, const issued_context_t *source) {
  for (size_t i = 0U; i < source->count; i++) {
    issued_token_t token = source->tokens[i];
    if (token.boundary != NULL) {
      token.boundary = dup_bytes(femu_slice_from_bytes((const uint8_t *)token.boundary, token.boundary_len));
      if (token.boundary == NULL) return false;
    }
    copy->tokens[copy->count++] = token;
  }
  return true;
}

static issued_context_t *clone_context(const issued_context_t *source) {
  issued_context_t *copy = femu_ps_alloc(sizeof(*copy));
  if (copy == NULL) return NULL;
  *copy = (issued_context_t){.context_len = source->context_len, .cap = source->count};
  copy->context = dup_bytes(femu_slice_from_bytes((const uint8_t *)source->context, source->context_len));
  if (copy->context == NULL ||
      (copy->tokens = femu_ps_alloc(source->count * sizeof(*copy->tokens))) == NULL) {
    issued_context_free(copy);
    return NULL;
  }
  if (!clone_tokens(copy, source)) {
    issued_context_free(copy);
    return NULL;
  }
  return copy;
}

/* Rebuilds the seek budget for a private image, counting each message ID once and retaining every occurrence. */
static bool scope_account_snapshot(femu_ps_registry_t *image, const snapshot_entry_t *snapshot) {
  const femu_ps_snap_capture_t *capture = &snapshot->capture;
  femu_ps_snap_store_t *store = &image->snap_store;
  if (!femu_ps_id_table_reserve(&store->refs, capture->ids.count)) return false;
  uint64_t bytes = scope_bytes_add(femu_ps_snapshot_non_label_bytes(&snapshot->view, capture),
                                   femu_ps_snapshot_label_bytes(snapshot->view.labels, snapshot->view.label_count));
  for (size_t i = 0U; i < capture->ids.cap; i++) {
    const femu_ps_stored_t *message = capture->ids.slots[i].owner;
    if (message != NULL && femu_ps_id_table_find(&store->refs, message->message_id) == NULL) {
      bytes = scope_bytes_add(bytes, femu_ps_snapshot_shared_message_bytes(message));
    }
  }
  femu_ps_snap_store_add(store, capture, bytes);
  image->next_snapshot_expiry =
      femu_ps_earlier_deadline(image->has_next_snapshot_expiry, image->next_snapshot_expiry, snapshot->view.expire_at_nanos);
  image->has_next_snapshot_expiry = true;
  return true;
}

/* Rust reference layout on a 64-bit target. Scope capture clones the subscription Vec at its exact length. */
#define RUST_TOPIC_ENTRY_BYTES 192ULL
#define RUST_SUBSCRIPTION_STATE_BYTES 560ULL
#define RUST_SUBSCRIPTION_ENTRY_BYTES 80ULL
#define RUST_OUTSTANDING_LEASE_BYTES (32ULL + 64ULL + 2ULL * FEMU_PS_ACK_ID_LEN)

static uint64_t scope_topic_bytes(const topic_entry_t *entry) {
  const femu_ps_topic_t *topic = &entry->view;
  uint64_t total = scope_bytes_add(femu_ps_snapshot_string_bytes(topic->name.len), RUST_TOPIC_ENTRY_BYTES);
  total = scope_bytes_add(total, femu_ps_name_parts(topic->name.len, sizeof("projects//topics/") - 1U));
  total = scope_bytes_add(total, topic->kms_key_name.len);
  total = scope_bytes_add(total, topic->schema.name.len);
  total = scope_bytes_add(total, topic->schema.first.len);
  total = scope_bytes_add(total, topic->schema.last.len);
  total = scope_bytes_add(total, femu_ps_snapshot_label_bytes(topic->labels, topic->label_count));
  return scope_bytes_add(total, femu_ps_snapshot_label_bytes(topic->tags, topic->tag_count));
}

/* The Rust external-topic index owns a freshly formatted name instead of cloning a string. */
static uint64_t scope_external_topic_bytes(const topic_entry_t *topic) {
  uint64_t capacity = 2U * (sizeof("projects//topics/") - 1U);
  uint64_t ends[] = {sizeof("projects/") - 1U + topic->project.len,
                     sizeof("projects//topics/") - 1U + topic->project.len, topic->view.name.len};
  for (size_t i = 0U; i < sizeof(ends) / sizeof(ends[0]); i++) capacity = femu_ps_rust_string_grow(capacity, ends[i]);
  return femu_ps_snapshot_string_bytes(capacity) + 8U;
}

static uint64_t scope_subscription_bytes(const sub_entry_t *sub) {
  const femu_ps_subscription_config_t *config = &sub->view.config;
  uint64_t topic_parts = femu_ps_name_parts(config->topic.len, slice_eq(config->topic, femu_slice_from_cstr(FEMU_PS_DELETED_TOPIC))
                                                                      ? 0U : sizeof("projects//topics/") - 1U);
  uint64_t total = scope_bytes_add(femu_ps_snapshot_string_bytes(config->name.len), RUST_SUBSCRIPTION_STATE_BYTES);
  total = scope_bytes_add(total, femu_ps_name_parts(config->name.len, sizeof("projects//subscriptions/") - 1U));
  total = scope_bytes_add(total, topic_parts);
  total = scope_bytes_add(total, config->filter.len);
  total = scope_bytes_add(total, config->push_endpoint.len);
  total = scope_bytes_add(total, femu_ps_sat_mul(femu_ps_sub_entry_count(sub->delivery), RUST_SUBSCRIPTION_ENTRY_BYTES));
  total = scope_bytes_add(total, femu_ps_sat_mul(femu_ps_sub_outstanding_count(sub->delivery), RUST_OUTSTANDING_LEASE_BYTES));
  total = scope_bytes_add(total, femu_ps_snapshot_label_bytes(config->labels, config->label_count));
  return scope_bytes_add(total, femu_ps_snapshot_label_bytes(config->push_attributes, config->push_attribute_count));
}

static bool scope_account_message(femu_ps_id_table_t *seen, uint64_t *total, femu_ps_stored_t *message) {
  if (femu_ps_id_table_find(seen, message->message_id) != NULL) return true;
  if (!femu_ps_id_table_reserve(seen, 1U)) return false;
  femu_ps_id_table_insert(seen, message);
  *total = scope_bytes_add(*total, femu_ps_snapshot_shared_message_bytes(message));
  return true;
}

/* The messages the subscriptions of `image` retain, each once. */
static bool scope_account_logs(const femu_ps_registry_t *image, femu_ps_id_table_t *seen, uint64_t *total) {
  for (size_t i = 0U; i < image->subs.count; i++) {
    const sub_entry_t *sub = image->subs.items[i];
    for (size_t j = 0U; j < femu_ps_sub_entry_count(sub->delivery); j++) {
      if (!scope_account_message(seen, total, femu_ps_sub_message_at(sub->delivery, j))) return false;
    }
  }
  return true;
}

/* The messages the snapshots of `image` keep for seeks, each once. */
static bool scope_account_seek_refs(const femu_ps_registry_t *image, femu_ps_id_table_t *seen, uint64_t *total) {
  const femu_ps_id_table_t *seek = &image->snap_store.refs;
  for (size_t i = 0U; i < seek->cap; i++) {
    femu_ps_stored_t *message = seek->slots[i].owner;
    if (message != NULL && !scope_account_message(seen, total, message)) return false;
  }
  return true;
}

static bool scope_account_messages(femu_ps_scope_snapshot_t *capture) {
  const femu_ps_registry_t *image = capture->registry;
  femu_ps_id_table_t seen;
  femu_ps_id_table_init(&seen, false);
  bool ok = scope_account_logs(image, &seen, &capture->retained_bytes) &&
            scope_account_seek_refs(image, &seen, &capture->retained_bytes);
  for (size_t i = 0; ok && i < image->topics.count; i++) {
    const topic_entry_t *topic = image->topics.items[i];
    for (size_t j = 0; ok && j < topic->count; j++)
      ok = scope_account_message(&seen, &capture->retained_bytes, topic->history[j]);
  }
  femu_ps_id_table_free(&seen);
  return ok;
}

uint64_t femu_ps_scope_snapshot_retained_bytes(const femu_ps_scope_snapshot_t *capture) {
  return capture->retained_bytes;
}

void femu_ps_scope_snapshot_free(femu_ps_scope_snapshot_t *capture) {
  if (capture == NULL) return;
  femu_ps_registry_free(capture->registry);
  free(capture);
}

/* Recompile into independent arenas before committing a clone or scope restore. */
static bool copy_schemas(femu_ps_registry_t *dst, const ps_schema *src, femu_ps_project_pred_t owns, void *ctx,
                         bool selected, femu_ps_error_t *err) {
  for (; src; src = src->next) {
    if (owns(ctx, src->project) != selected) continue;
    ps_request q = {.action = SC_CREATE, .project = src->project, .definition = src->definition, .type = src->type};
    femu_slice_t project;
    ps_result result;
    if (!femu_ps_name_split(src->name, "schemas", &project, &q.id) ||
        !femu_ps_schema_call(dst, q, src->created, &result, err)) return false;
    result.first->generation = src->generation;
  }
  return true;
}

static femu_ps_scope_snapshot_t *capture_scope(const femu_ps_registry_t *reg, femu_ps_project_pred_t owns,
                                              void *ctx, bool account, femu_ps_error_t *err) {
  size_t subscriptions = 0U;
  for (size_t i = 0U; i < reg->subs.count; i++) {
    const sub_entry_t *entry = reg->subs.items[i];
    if (owns(ctx, entry->project)) subscriptions++;
  }
  femu_ps_scope_snapshot_t *capture = femu_ps_alloc(sizeof(*capture) + subscriptions * sizeof(uint64_t));
  if (capture == NULL) goto out_of_memory;
  femu_ps_registry_t *image = femu_ps_registry_new();
  capture->registry = image;
  capture->retained_bytes = 0U;
  if (image == NULL) goto out_of_memory;
  if (!vec_reserve(&image->subs, subscriptions)) goto out_of_memory;
  if (!copy_schemas(image, reg->schemas, owns, ctx, true, err)) goto out_of_memory;
  for (const ps_schema *s = image->schemas; account && s; s = s->next) {
    capture->retained_bytes = scope_bytes_add(capture->retained_bytes, s->name.len);
    capture->retained_bytes = scope_bytes_add(capture->retained_bytes, s->definition.len);
  }

  uint8_t external_seen[(FEMU_PS_MAX_TOPICS + 7U) / 8U] = {0};
  for (size_t i = 0U; i < reg->topics.count; i++) {
    const topic_entry_t *entry = reg->topics.items[i];
    if (!owns(ctx, entry->project)) continue;
    if (!vec_reserve(&image->topics, 1U)) goto out_of_memory;
    topic_entry_t *copy = clone_topic(entry);
    if (copy == NULL) goto out_of_memory;
    image->topics.items[image->topics.count++] = copy;
    if (account) capture->retained_bytes = scope_bytes_add(capture->retained_bytes, scope_topic_bytes(copy));
  }
  for (size_t i = 0U; i < reg->subs.count; i++) {
    const sub_entry_t *entry = reg->subs.items[i];
    if (!owns(ctx, entry->project)) continue;
    sub_entry_t *copy = clone_subscription(entry);
    if (copy == NULL) goto out_of_memory;
    size_t at;
    const topic_entry_t *topic = entry->attached && vec_find(&reg->topics, topic_key, entry->view.config.topic, &at)
                                     ? reg->topics.items[at] : NULL;
    bool external = femu_ps_scope_external(topic != NULL, topic != NULL && owns(ctx, topic->project));
    capture->external_topics[image->subs.count] = external ? topic->view.incarnation : 0U;
    if (account) {
      capture->retained_bytes = scope_bytes_add(capture->retained_bytes, scope_subscription_bytes(copy));
      if (external) {
        uint8_t mask = femu_ps_bit_of(at);
        if ((external_seen[at / 8U] & mask) == 0U) {
          capture->retained_bytes = scope_bytes_add(capture->retained_bytes, scope_external_topic_bytes(topic));
          external_seen[at / 8U] |= mask;
        }
      }
    }
    image->subs.items[image->subs.count++] = copy;
  }
  for (size_t i = 0U; i < reg->snapshots.count; i++) {
    const snapshot_entry_t *entry = reg->snapshots.items[i];
    if (!owns(ctx, entry->view.owner_project)) continue;
    if (!vec_reserve(&image->snapshots, 1U)) goto out_of_memory;
    snapshot_entry_t *copy = clone_snapshot(entry);
    if (copy == NULL) goto out_of_memory;
    image->snapshots.items[image->snapshots.count++] = copy;
    if (!scope_account_snapshot(image, copy)) goto out_of_memory;
    if (account) {
      uint64_t metadata = scope_bytes_add(femu_ps_snapshot_non_label_bytes(&copy->view, &copy->capture),
                                         femu_ps_snapshot_label_bytes(copy->view.labels, copy->view.label_count));
      capture->retained_bytes = scope_bytes_add(capture->retained_bytes, metadata);
      capture->retained_bytes = scope_bytes_add(capture->retained_bytes, femu_ps_snapshot_string_bytes(copy->view.name.len));
    }
  }
  for (size_t i = 0U; i < reg->issued.count; i++) {
    const issued_context_t *entry = reg->issued.items[i];
    femu_slice_t project;
    if (!context_project(entry, &project) || !owns(ctx, project)) continue;
    if (!vec_reserve(&image->issued, 1U)) goto out_of_memory;
    issued_context_t *copy = clone_context(entry);
    if (copy == NULL) goto out_of_memory;
    image->issued.items[image->issued.count++] = copy;
  }
  if (account && !scope_account_messages(capture)) goto out_of_memory;
  return capture;

out_of_memory:
  femu_ps_scope_snapshot_free(capture);
  femu_ps_fail_oom(err);
  return NULL;
}

femu_ps_scope_snapshot_t *femu_ps_registry_capture_scope(const femu_ps_registry_t *reg, femu_ps_project_pred_t owns,
                                                         void *ctx, femu_ps_error_t *err) {
  return capture_scope(reg, owns, ctx, true, err);
}

static bool owns_every_project(void *ctx, femu_slice_t project) {
  (void)ctx;
  (void)project;
  return true;
}

femu_ps_registry_t *femu_ps_registry_clone(const femu_ps_registry_t *reg, bool keep_function_subscriptions,
                                           femu_ps_error_t *err) {
  femu_ps_scope_snapshot_t *image = capture_scope(reg, owns_every_project, NULL, false, err);
  if (image == NULL) return NULL;
  femu_ps_registry_t *copy = image->registry;
  free(image); /* The image held only the registry, which the caller now owns. */
  copy->topic_counter = reg->topic_counter;
  copy->sub_generation = reg->sub_generation;
  copy->policy_incarnation = reg->policy_incarnation;
  copy->snapshot_counter = reg->snapshot_counter;
  copy->broker = reg->broker;
  copy->broker.project_numbers = NULL; /* The table is owned by the live registry. */
  for (size_t i = copy->subs.count; !keep_function_subscriptions && i > 0U; i--) {
    sub_entry_t *sub = copy->subs.items[i - 1U];
    if (!sub->function_owned) continue;
    vec_remove(&copy->subs, i - 1U);
    sub_free(sub);
  }
  return copy;
}

#if defined(FEMU_TEST_ALLOC_COUNTERS)
femu_ps_registry_t *femu_ps_scope_snapshot_debug_registry(femu_ps_scope_snapshot_t *capture) {
  return capture->registry;
}

uint64_t femu_ps_scope_snapshot_debug_external_topic(const femu_ps_scope_snapshot_t *capture, femu_slice_t subscription) {
  size_t at;
  return vec_find(&capture->registry->subs, sub_key, subscription, &at) ? capture->external_topics[at] : 0U;
}
#endif

/* --- Session scope restore (state.rs:822-1074) --- */

typedef struct {
  femu_ps_project_pred_t owns;
  void *ctx;
} scope_selection_t;

struct femu_ps_scope_restore {
  femu_ps_registry_t *live;
  femu_ps_scope_snapshot_t *owned;
  femu_ps_registry_t next; /* borrows pointers from `live` or `owned` until commit */
  size_t retired_topics;
  size_t retired_subs;
  size_t retired_snapshots;
  size_t retired_issued;
};

static femu_slice_t topic_owner_key(const void *entry) { return ((const topic_entry_t *)entry)->project; }
static femu_slice_t sub_owner_key(const void *entry) { return ((const sub_entry_t *)entry)->project; }
static femu_slice_t snapshot_owner_key(const void *entry) { return ((const snapshot_entry_t *)entry)->view.owner_project; }

static femu_slice_t context_owner_key(const void *entry) {
  femu_slice_t project = {0};
  context_project(entry, &project);
  return project;
}

static bool scope_selects(scope_selection_t selection, femu_slice_t project) {
  return project.ptr != NULL && selection.owns(selection.ctx, project);
}

static bool fail_scope_attachment(femu_ps_error_t *err, const sub_entry_t *sub, bool incoming) {
  femu_ps_buf_t message;
  femu_ps_buf_init(&message);
  femu_ps_buf_str(&message, incoming ? "cannot restore Pub/Sub scope: retained subscription "
                                     : "cannot restore Pub/Sub scope: captured subscription ");
  femu_ps_buf_slice(&message, sub->view.config.name);
  femu_ps_buf_str(&message, incoming ? " would lose its topic incarnation at " : " has no matching topic incarnation at ");
  femu_ps_buf_slice(&message, sub->view.config.topic);
  return femu_ps_fail_buf(err, FEMU_PS_FAILED_PRECONDITION, &message);
}

static bool scope_validate_attachments(const femu_ps_registry_t *live, const femu_ps_registry_t *next, const femu_ps_scope_snapshot_t *capture,
                                       scope_selection_t selection, femu_ps_error_t *err) {
  for (size_t i = 0U; i < live->subs.count; i++) {
    const sub_entry_t *sub = live->subs.items[i];
    if (!sub->attached || scope_selects(selection, sub->project)) continue;
    femu_slice_t topic_name = sub->view.config.topic;
    femu_ps_name_t name;
    if (!femu_ps_topic_name_parse(topic_name, &name, err)) return false;
    bool topic_in_scope = !name.deleted_sentinel && scope_selects(selection, name.project);
    const topic_entry_t *topic = topic_in_scope ? find_topic(live, topic_name) : NULL;
    const topic_entry_t *captured = topic_in_scope ? find_topic(capture->registry, topic_name) : NULL;
    if (femu_ps_scope_incoming(true, false, name.deleted_sentinel, topic_in_scope, topic != NULL, captured != NULL,
                               topic != NULL ? topic->view.incarnation : 0U,
                               captured != NULL ? captured->view.incarnation : 0U) == FEMU_PS_SCOPE_BROKEN) {
      return fail_scope_attachment(err, sub, true);
    }
  }
  for (size_t i = 0U; i < capture->registry->subs.count; i++) {
    const sub_entry_t *sub = capture->registry->subs.items[i];
    if (!sub->attached || !scope_selects(selection, sub->project)) continue;
    femu_slice_t topic_name = sub->view.config.topic;
    femu_ps_name_t name;
    if (!femu_ps_topic_name_parse(topic_name, &name, err)) return false;
    bool topic_in_scope = !name.deleted_sentinel && scope_selects(selection, name.project);
    const topic_entry_t *topic = name.deleted_sentinel ? NULL : find_topic(next, topic_name);
    if (femu_ps_scope_outgoing(true, true, name.deleted_sentinel, topic_in_scope, topic != NULL,
                               topic != NULL ? topic->view.incarnation : 0U,
                               capture->external_topics[i]) == FEMU_PS_SCOPE_BROKEN) {
      if (!topic_in_scope) return fail_scope_attachment(err, sub, false);
      /* The former owner disappeared. Only the private subscription copy may be detached. */
      sub_entry_t *copy = find_sub(next, sub_key(sub));
      if (!copy) return fail_scope_attachment(err, sub, false);
      copy->attached = false;
      copy->view.config.topic_retention = seconds_of(0);
      copy->view.config.topic = femu_slice_from_cstr(FEMU_PS_DELETED_TOPIC);
    }
  }
  return true;
}

static bool fail_scope_capacity(femu_ps_error_t *err, const char *resource, uint64_t maximum) {
  femu_ps_buf_t message;
  femu_ps_buf_init(&message);
  femu_ps_buf_str(&message, "restoring Pub/Sub snapshot would exceed the maximum of ");
  femu_ps_buf_u64(&message, maximum);
  femu_ps_buf_str(&message, " ");
  femu_ps_buf_str(&message, resource);
  return femu_ps_fail_buf(err, FEMU_PS_RESOURCE_EXHAUSTED, &message);
}

/* The initialized prefix is the final index. Slots immediately after it hold the live entries discarded at commit. */
static bool scope_merge_vector(vec_t *next, const vec_t *live, const vec_t *restored, key_of_t owner,
                               key_of_t key, scope_selection_t selection, size_t *retired, size_t limit,
                               const char *resource, femu_ps_error_t *err) {
  size_t kept = 0U;
  for (size_t i = 0U; i < live->count; i++) {
    if (!scope_selects(selection, owner(live->items[i]))) kept++;
  }
  if (!femu_ps_merge_fits(kept, restored->count, limit)) return fail_scope_capacity(err, resource, limit);
  const size_t count = kept + restored->count;
  if (!vec_reserve(next, live->count + restored->count)) return femu_ps_fail_oom(err);

  size_t saved = 0U;
  for (size_t i = 0U; i < live->count; i++) {
    void *entry = live->items[i];
    if (scope_selects(selection, owner(entry))) {
      next->items[count + (*retired)++] = entry;
      continue;
    }
    // tmt:ignore[comparison-boundary,integer-threshold:order >= 1] A resource key encodes its owner and cannot be both selected and foreign.
    while (femu_ps_merge_restored_first(key != NULL, saved < restored->count,
                                        key != NULL && saved < restored->count
                                            ? slice_cmp(key(restored->items[saved]), key(entry)) : 0)) {
      next->items[next->count++] = restored->items[saved++];
    }
    next->items[next->count++] = entry;
  }
  while (saved < restored->count) next->items[next->count++] = restored->items[saved++];
  return true;
}

static void scope_release_index(femu_ps_registry_t *reg) {
  femu_ps_snap_store_clear(&reg->snap_store);
  free(reg->topics.items);
  free(reg->subs.items);
  free(reg->snapshots.items);
  free(reg->issued.items);
}

void femu_ps_scope_restore_free(femu_ps_scope_restore_t *restore) {
  if (restore == NULL) return;
  scope_release_index(&restore->next);
  femu_ps_scope_snapshot_free(restore->owned);
  free(restore);
}

femu_ps_scope_restore_t *femu_ps_registry_prepare_scope_restore(femu_ps_registry_t *reg, const femu_ps_scope_snapshot_t *capture,
                                                                femu_ps_project_pred_t owns, void *ctx, femu_ps_error_t *err) {
  scope_selection_t selection = {owns, ctx};
  femu_ps_scope_restore_t *restore = femu_ps_alloc(sizeof(*restore));
  if (restore == NULL) {
    femu_ps_fail_oom(err);
    return NULL;
  }
  *restore = (femu_ps_scope_restore_t){.live = reg};
  femu_ps_snap_store_init(&restore->next.snap_store);
  restore->owned = capture_scope(capture->registry, owns, ctx, false, err);
  if (restore->owned == NULL) goto failed;
  if (!copy_schemas(restore->owned->registry, reg->schemas, owns, ctx, false, err)) goto failed;

  femu_ps_registry_t *next = &restore->next;
  const femu_ps_registry_t *saved = restore->owned->registry;
  if (!scope_merge_vector(&next->topics, &reg->topics, &saved->topics, topic_owner_key, topic_key,
                          selection, &restore->retired_topics, FEMU_PS_MAX_TOPICS, "topics", err) ||
      !scope_merge_vector(&next->subs, &reg->subs, &saved->subs, sub_owner_key, sub_key,
                          selection, &restore->retired_subs, FEMU_PS_MAX_SUBSCRIPTIONS, "subscriptions", err) ||
      !scope_merge_vector(&next->snapshots, &reg->snapshots, &saved->snapshots, snapshot_owner_key, snapshot_key,
                          selection, &restore->retired_snapshots, FEMU_PS_MAX_SNAPSHOTS, "snapshots", err) ||
      !scope_merge_vector(&next->issued, &reg->issued, &saved->issued, context_owner_key, NULL,
                          selection, &restore->retired_issued, SIZE_MAX, "pagination contexts", err)) goto failed;

  for (size_t i = 0U; i < next->snapshots.count; i++) {
    if (!scope_account_snapshot(next, next->snapshots.items[i])) {
      femu_ps_fail_oom(err);
      goto failed;
    }
    if (!femu_ps_snapshot_budget_fits(next->snap_store.retained_bytes, 0U)) {
      fail_scope_capacity(err, "retained snapshot bytes", FEMU_PS_MAX_SNAPSHOT_RETAINED_BYTES);
      goto failed;
    }
  }
  if (!scope_validate_attachments(reg, next, capture, selection, err)) goto failed;
  return restore;

failed:
  femu_ps_scope_restore_free(restore);
  return NULL;
}

static void release_retired_items(void **items, size_t offset, size_t count, void (*release_fn)(void *)) {
  if (count > 0U && items != NULL) release_items(items + offset, count, release_fn);
}

void femu_ps_scope_restore_commit(femu_ps_scope_restore_t *restore) {
  femu_ps_registry_t *live = restore->live;
  femu_ps_registry_t *next = &restore->next;
  femu_ps_registry_t *saved = restore->owned->registry;
  for (size_t i = 0U; i < saved->subs.count; i++) {
    sub_entry_t *sub = saved->subs.items[i];
    sub->generation = ++live->sub_generation;
  }
  /* Only at commit may we update subscriptions shared with the live registry. */
  for (size_t i = 0U; i < next->subs.count; i++) {
    sub_entry_t *sub = next->subs.items[i];
    const topic_entry_t *parent = sub->attached ? find_topic(next, sub->view.config.topic) : NULL;
    sub->view.config.topic_retention = parent && parent->view.has_message_retention ? parent->view.message_retention : seconds_of(0);
  }
  release_retired_items(next->topics.items, next->topics.count, restore->retired_topics, topic_release);
  release_retired_items(next->subs.items, next->subs.count, restore->retired_subs, sub_release);
  release_retired_items(next->snapshots.items, next->snapshots.count, restore->retired_snapshots, snapshot_release);
  release_retired_items(next->issued.items, next->issued.count, restore->retired_issued, issued_release);

  femu_ps_schema_clear(live, NULL, NULL);
  live->schemas = saved->schemas;
  /* Both restored and retained topics can point across the scope boundary. */
  for (size_t i = 0; i < next->topics.count; i++) {
    topic_entry_t *topic = next->topics.items[i];
    femu_ps_schema_settings_t *binding = &topic->view.schema;
    if (!binding->name.len) continue;
    const ps_schema *s = live->schemas;
    while (s && s->generation != topic->schema_generation) s = s->next;
    if (!s || !slice_eq(s->name, binding->name) ||
        (binding->first.len && !slice_eq(s->revision, binding->first)) ||
        (binding->last.len && !slice_eq(s->revision, binding->last)))
      binding->name = femu_slice_from_cstr("_deleted-schema_");
  }
  saved->schemas = NULL;
  scope_release_index(live);
  live->topics = next->topics;
  live->subs = next->subs;
  live->snapshots = next->snapshots;
  live->issued = next->issued;
  live->snap_store = next->snap_store;
  live->has_next_snapshot_expiry = next->has_next_snapshot_expiry;
  live->next_snapshot_expiry = next->next_snapshot_expiry;
  saved->topics.count = 0U;
  saved->subs.count = 0U;
  saved->snapshots.count = 0U;
  saved->issued.count = 0U;
  femu_ps_scope_snapshot_free(restore->owned);
  free(restore);
}

/* --- Project reset (state.rs:699-762) --- */

static bool same_project(void *ctx, femu_slice_t owner) {
  return slice_eq(*(const femu_slice_t *)ctx, owner);
}

void femu_ps_registry_clear_project(femu_ps_registry_t *reg, femu_slice_t project) {
  (void)femu_ps_registry_clear_projects_where(reg, same_project, &project);
}

bool femu_ps_registry_clear_projects_where(femu_ps_registry_t *reg, femu_ps_project_pred_t matches, void *ctx) {
  femu_ps_schema_clear(reg, matches, ctx);
  /* Compact each sorted vector in place. No project names need copying and no allocation can fail after a deletion. */
  scope_selection_t selection = {matches, ctx};
  size_t kept = 0U;
  for (size_t i = 0U; i < reg->issued.count; i++) {
    issued_context_t *entry = reg->issued.items[i];
    if (scope_selects(selection, context_owner_key(entry))) {
      issued_context_free(entry);
    } else {
      reg->issued.items[kept++] = entry;
    }
  }
  reg->issued.count = kept;

  /* Resolve attachments while the topic index is still intact. Detachment keeps the consumer's queued messages. */
  kept = 0U;
  for (size_t i = 0U; i < reg->subs.count; i++) {
    sub_entry_t *sub = reg->subs.items[i];
    bool owned = matches(ctx, sub->project);
    const topic_entry_t *source = !owned && sub->attached ? find_topic(reg, sub->view.config.topic) : NULL;
    uint32_t action = femu_ps_reset_action(owned, source != NULL && matches(ctx, source->project));
    if (action == 1U) {
      sub_free(sub);
    } else {
      if (action == 2U) {
        sub->view.config.topic_retention = seconds_of(0);
        sub->attached = false;
        sub->view.config.topic = femu_slice_from_cstr(FEMU_PS_DELETED_TOPIC);
      }
      reg->subs.items[kept++] = sub;
    }
  }
  reg->subs.count = kept;
  kept = 0U;
  for (size_t i = 0U; i < reg->topics.count; i++) {
    topic_entry_t *topic = reg->topics.items[i];
    if (matches(ctx, topic->project)) {
      topic_free(topic);
    } else {
      reg->topics.items[kept++] = topic;
    }
  }
  reg->topics.count = kept;
  kept = 0U;
  for (size_t i = 0U; i < reg->snapshots.count; i++) {
    snapshot_entry_t *snapshot = reg->snapshots.items[i];
    if (matches(ctx, snapshot->view.owner_project)) {
      snapshot_drop(reg, snapshot);
    } else {
      reg->snapshots.items[kept++] = snapshot;
    }
  }
  reg->snapshots.count = kept;
  return true;
}

#if defined(FEMU_TEST_ALLOC_COUNTERS)
void femu_ps_registry_debug_set_policy_incarnation(femu_ps_registry_t *reg, uint32_t value) {
  reg->policy_incarnation = value;
}

bool femu_ps_registry_debug_set_policy_revision(femu_ps_registry_t *reg, femu_slice_t resource, uint64_t value) {
  policy_state_t *p = find_policy(reg, resource);
  if (p == NULL) return false;
  p->revision = value;
  return true;
}

void femu_ps_registry_debug_set_snapshot_counter(femu_ps_registry_t *reg, uint64_t value) {
  reg->snapshot_counter = value;
}

bool femu_ps_registry_debug_reserve_topics(femu_ps_registry_t *reg, size_t extra) {
  return vec_reserve(&reg->topics, extra);
}
#endif
