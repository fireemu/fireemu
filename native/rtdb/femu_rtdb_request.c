/* Parsing a REST request: the `.json` path, the query parameters and the query
 * (fireemu-adapter-database/src/request.rs, fireemu-core-types/src/codec.rs). Every refusal text is the reference's.
 *
 * Everything decoded or built here lives in the request's arena. A check answers true when the request passes; false
 * with a status is the refusal, false with status 0 means the arena is exhausted. */

#include "femu_rtdb_bytes.h"
#include "femu_rtdb_rest.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_dec2flt.h"

#include "femu_rtdb_key.h"
#include "femu_rtdb_path_scan.h"
#include "femu_rtdb_rest_scan.h"
#include "femu_rtdb_sorted.h"

/* --- C-with-PAL kernels --- */

int femu_rtdb_percent_value(uint8_t hi, uint8_t lo) {
  int h = -1;
  int l = -1;
  if (hi >= 48U && hi <= 57U) {
    h = (int)hi - 48;
  } else if (hi >= 65U && hi <= 70U) {
    h = (int)hi - 55;
  } else if (hi >= 97U && hi <= 102U) {
    h = (int)hi - 87;
  }
  if (lo >= 48U && lo <= 57U) {
    l = (int)lo - 48;
  } else if (lo >= 65U && lo <= 70U) {
    l = (int)lo - 55;
  } else if (lo >= 97U && lo <= 102U) {
    l = (int)lo - 87;
  }
  if (h < 0 || l < 0) return -1;
  return h * 16 + l;
}

int femu_rtdb_timeout_class(int64_t nanos)
  _ensures(nanos <= 0 ==> return == 1)
  _ensures(nanos > 0 && nanos <= 900000000000 ==> return == 0)
  _ensures(nanos > 900000000000 ==> return == 2)
{
  if (nanos <= 0) return 1;
  if (nanos > 900000000000LL) return 2;
  return 0;
}

uint32_t femu_rtdb_limit_clamp(int64_t value)
  _ensures(value <= 0 ==> return == 0)
  _ensures(value > 0 && value <= 4294967295 ==> return == value)
  _ensures(value > 4294967295 ==> return == 4294967295)
{
  if (value <= 0) return 0U;
  if (value > 4294967295LL) return 4294967295U;
  return (uint32_t)value;
}

/* --- Refusals --- */

static bool refuse(femu_rtdb_refusal_t *refusal, uint16_t status, const char *message) {
  refusal->status = status;
  refusal->plain = false;
  refusal->message = femu_slice_from_cstr(message);
  return false;
}

static bool refuse_oom(femu_rtdb_refusal_t *refusal) {
  refusal->status = 0U;
  refusal->plain = false;
  refusal->message = femu_slice_from_bytes(NULL, 0U);
  return false;
}

/* A 400 whose text is `before`, `middle` (bytes) and `after`. */
static bool refuse_built(femu_rtdb_refusal_t *refusal, femu_arena_t *arena, const char *before, femu_slice_t middle,
                         const char *after) {
  size_t before_len = strlen(before), after_len = strlen(after);
  uint8_t *text = (uint8_t *)femu_arena_alloc(arena, before_len + middle.len + after_len + 1U);
  if (text == NULL) return refuse_oom(refusal);
  memcpy(text, before, before_len); /* (the literals are never NULL; an empty slice may be) */
  if (middle.len > 0U) memcpy(text + before_len, middle.ptr, middle.len);
  memcpy(text + before_len + middle.len, after, after_len);
  refusal->status = 400U;
  refusal->plain = false;
  refusal->message = femu_slice_from_bytes(text, before_len + middle.len + after_len);
  return false;
}

/* --- Percent escapes --- */

bool femu_rtdb_escapes_well_formed(_array const uint8_t *text, size_t len) {
  size_t i = 0U;
  bool ok = true;
  while (i < len)
    _invariant(i <= len && text._length == len)
    _invariant(ok ==> (_Bool)_inline_pulse(RtdbRequestScan.escapes_ok (reveal val_text) (SizeT.v $(len)) 0 = RtdbRequestScan.escapes_ok (reveal val_text) (SizeT.v $(len)) (SizeT.v $(i))))
    _invariant(!ok ==> (_Bool)_inline_pulse(RtdbRequestScan.escapes_ok (reveal val_text) (SizeT.v $(len)) 0 = 0))
    _decreases(len - i)
  {
    if (text[i] != (uint8_t)'%') {
      i = i + 1U;
    } else if (len - i < 3U || femu_rtdb_percent_value(text[i + 1U], text[i + 2U]) < 0) {
      ok = false;
      i = len; /* stops the scan */
    } else {
      i = i + 3U;
    }
  }
  return ok;
}


bool femu_rtdb_percent_decode(const uint8_t *text, size_t len, bool plus_is_space, femu_arena_t *arena,
                              femu_slice_t *out) {
  /* Decoding never grows the text; each malformed byte grows to at most three (U+FFFD). */
  uint8_t *raw = (uint8_t *)femu_arena_alloc(arena, len + 1U);
  if (raw == NULL) return false;
  size_t raw_len = 0U;
  for (size_t i = 0U; i < len;) {
    int value = (text[i] == (uint8_t)'%' && len - i >= 3U) ? femu_rtdb_percent_value(text[i + 1U], text[i + 2U]) : -1;
    if (value >= 0) {
      raw[raw_len++] = (uint8_t)value;
      i += 3U;
    } else {
      raw[raw_len++] = (text[i] == (uint8_t)'+' && plus_is_space) ? (uint8_t)' ' : text[i];
      i++;
    }
  }
  if (femu_utf8_validate(raw, raw_len)) {
    *out = femu_slice_from_bytes(raw, raw_len);
    return true;
  }
  if (raw_len > (SIZE_MAX - 1U) / 3U) return false;
  uint8_t *fixed = (uint8_t *)femu_arena_alloc(arena, raw_len * 3U + 1U);
  if (fixed == NULL) return false;
  size_t fixed_len = 0U;
  for (size_t i = 0U; i < raw_len;) {
    size_t bad = femu_rtdb_utf8_error_len(raw + i, raw_len - i);
    if (bad > 0U) {
      fixed[fixed_len++] = 0xEFU;
      fixed[fixed_len++] = 0xBFU;
      fixed[fixed_len++] = 0xBDU;
      i += bad;
      continue;
    }
    size_t step = femu_utf8_step(raw, raw_len, i);
    if (step == 0U) step = 1U; /* unreachable: a well-formed sequence has a width */
    memcpy(fixed + fixed_len, raw + i, step);
    fixed_len += step;
    i += step;
  }
  *out = femu_slice_from_bytes(fixed, fixed_len);
  return true;
}

#define slice_is(s, text) femu_rtdb_bytes_is((s).ptr, (s).len, FEMU_RTDB_LIT(text))

/* --- The target --- */

/* The first `byte` in `text[from..limit)`, or `limit` when there is none. */
static size_t byte_end(_array const uint8_t *text, size_t limit, size_t from, uint8_t byte)
  _requires(limit <= text._length && from <= limit)
  _ensures(from <= return && return <= limit)
  _ensures(_forall(size_t k, (from <= k && k < return) ==> text[k] != byte))
  _ensures(return < limit ==> text[return] == byte)
{
  for (size_t i = from; i < limit; i++)
    _invariant(from <= i && i <= limit && limit <= text._length)
    _invariant(_forall(size_t k, (from <= k && k < i) ==> text[k] != byte))
  {
    if (text[i] == byte) return i;
  }
  return limit;
}

/* The first byte of `query` from `at` that is not a `&`, or the end. */
static size_t ampersands_end(_array const uint8_t *query, size_t len, size_t at)
  _requires(query._length == len && at <= len)
  _ensures(at <= return && return <= len)
  _ensures(_forall(size_t k, (at <= k && k < return) ==> query[k] == 38))
  _ensures(return < len ==> query[return] != 38)
{
  for (size_t i = at; i < len; i++)
    _invariant(at <= i && i <= len && query._length == len)
    _invariant(_forall(size_t k, (at <= k && k < i) ==> query[k] == 38))
  {
    if (query[i] != 38U) return i;
  }
  return len;
}

/* The next `&`-separated pair of `query` from `*at` that is not empty: it is `*start..*end`, its name ends at the
 * first `=` or at `*end` (`*eq`), and `*at` moves past the `&` after it; false, with `*at` at the end, when only `&`
 * are left. */
static bool next_pair(_array const uint8_t *query, size_t len, size_t *at, _out size_t *start, _out size_t *eq,
                      _out size_t *end)
  _requires(query._length == len && *at <= len)
  _ensures(!return ==> (*at == len && _forall(size_t k, (_old(*at) <= k && k < len) ==> query[k] == 38)))
  _ensures(return ==> (_old(*at) <= *start && *start < *end && *end <= len && *start <= *eq && *eq <= *end))
  _ensures(return ==> _forall(size_t k, (_old(*at) <= k && k < *start) ==> query[k] == 38))
  _ensures(return ==> _forall(size_t k, (*start <= k && k < *end) ==> query[k] != 38))
  _ensures(return ==> _forall(size_t k, (*start <= k && k < *eq) ==> query[k] != 61))
  _ensures(return ==> (*eq < *end ==> query[*eq] == 61))
  _ensures(return ==> (*end < len ==> query[*end] == 38))
  _ensures(return ==> *at == (*end < len ? *end + 1 : *end))
{
  *start = 0U;
  *eq = 0U;
  *end = 0U;
  size_t from = ampersands_end(query, len, *at);
  if (from == len) {
    *at = len;
    return false;
  }
  size_t to = byte_end(query, len, from, '&');
  size_t name_end = byte_end(query, to, from, '=');
  *start = from;
  *eq = name_end;
  *end = to;
  *at = to < len ? to + 1U : to;
  return true;
}

/* The query of a target whose first `?` is at `mark` (the empty end of a target without one). */
#define QUERY_OF(target, mark)                                                                                         \
  femu_slice_from_bytes((target).ptr + ((mark) < (target).len ? (mark) + 1U : (mark)),                                 \
                        (mark) < (target).len ? (target).len - (mark) - 1U : 0U)

/* The name and the value of a pair that next_pair read (an empty value without a `=`). */
#define PAIR_NAME(query, start, eq) femu_slice_from_bytes((query).ptr + (start), (eq) - (start))
#define PAIR_VALUE(query, eq, end)                                                                                     \
  femu_slice_from_bytes((query).ptr + ((eq) < (end) ? (eq) + 1U : (end)), (eq) < (end) ? (end) - (eq) - 1U : 0U)

/* Treat the start of the query as an implicit ampersand. Empty pairs take no space. */
static size_t param_count_step(size_t count, size_t length, uint8_t previous, uint8_t current)
  _requires(count < length)
  _ensures(return <= length)
  _ensures(previous == 38 && current != 38 ==> return == count + 1)
  _ensures(previous != 38 || current == 38 ==> return == count)
{
  (void)length;
  if (previous == 38U && current != 38U) return count + 1U;
  return count;
}

/* The non-empty pairs of a query, counted from its bytes, as a function for the contract below: a byte that is not a
 * `&` opens a pair when it is the first byte or follows a `&`. */
_include_pulse(RtdbQueryPairs,
  module S = FStar.Seq
  let byte (s: S.seq FStar.UInt8.t) (j: nat) : int = if j < S.length s then FStar.UInt8.v (S.index s j) else 38
  let rec pairs (s: S.seq FStar.UInt8.t) (n: nat) : Tot nat (decreases n) =
    if n = 0 then 0
    else pairs s (n - 1) + (if (n = 1 || byte s (n - 2) = 38) && byte s (n - 1) <> 38 then 1 else 0)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The number of pairs next_pair reads from `query`: how many parameters it can hold. */
static size_t param_capacity(_array const uint8_t *query, size_t len)
  _requires(query._length == len)
  _ensures(return <= len)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == RtdbQueryPairs.pairs (reveal val_query) (SizeT.v $(len))))
{
  size_t count = 0U;
  uint8_t previous = 38U;
  for (size_t i = 0U; i < len; i++)
    _invariant(i <= len && query._length == len && count <= i)
    _invariant(i == 0 ==> previous == 38)
    _invariant(i > 0 ==> previous == query[i - 1])
    _invariant((_Bool)_inline_pulse(SizeT.v $(count) == RtdbQueryPairs.pairs (reveal val_query) (SizeT.v $(i))))
  {
    uint8_t current = query[i];
    count = param_count_step(count, len, previous, current);
    previous = current;
  }
  return count;
}

/* The order of two names: their bytes, then the shorter first. */
static int name_order(femu_slice_t a, femu_slice_t b) {
  size_t common = femu_rtdb_sorted_common(a.len, b.len);
  return femu_rtdb_sorted_then(common == 0U ? 0 : memcmp(a.ptr, b.ptr, common), a.len, b.len);
}

/* A decoded name and where it stands in the query. */
typedef struct {
  femu_slice_t name;
  size_t at;
} named_t;

static int named_order(const void *a, const void *b) {
  const named_t *x = a, *y = b;
  return femu_rtdb_sorted_then(name_order(x->name, y->name), x->at, y->at);
}

/* From this many names on, a query's names are sorted to find the repeated ones and looked up by binary search; below,
 * each name is compared with the ones before it, which is faster for the few names of an ordinary request. Comparing
 * every pair made a target of many names quadratic (54 ms for 28 KiB of names). */
#define PARAMS_SORTED_FROM 16U

/* The names of a query sorted (each with its place), so that repeated names are neighbours. */
static named_t *sorted_names(const femu_slice_t *names, size_t count, femu_arena_t *arena) {
  /* (At least one entry, so that no count allocates nothing; qsort leaves one entry or none as it is.) */
  named_t *sorted = (named_t *)femu_arena_calloc(arena, count + (size_t)(count == 0U), sizeof(*sorted));
  if (sorted == NULL) return NULL;
  for (size_t i = 0U; i < count; i++) sorted[i] = (named_t){names[i], i};
  qsort(sorted, count, sizeof(*sorted), named_order);
  return sorted;
}

/* `femu_rtdb_split_target` for a few names: each is compared with the ones kept before it; lookups scan. */
static bool params_by_scan(femu_slice_t query, size_t capacity, femu_arena_t *arena, femu_rtdb_params_t *params) {
  size_t at = 0U, start, eq, end;
  params->items = (femu_rtdb_param_t *)femu_arena_calloc(arena, capacity, sizeof(*params->items));
  if (params->items == NULL) return false;
  while (next_pair(query.ptr, query.len, &at, &start, &eq, &end)) {
    femu_slice_t raw_name = PAIR_NAME(query, start, eq), raw_value = PAIR_VALUE(query, eq, end), name, value;
    if (!femu_rtdb_percent_decode(raw_name.ptr, raw_name.len, false, arena, &name)) return false;
    /* A `+` stays a plus, except in `timeout`, which the official emulator reads with `+` as a space. */
    if (!femu_rtdb_percent_decode(raw_value.ptr, raw_value.len, slice_is(name, "timeout"), arena, &value)) return false;
    size_t slot = params->count;
    for (size_t i = 0U; i < params->count; i++) {
      slot = femu_rtdb_last_match_step(slot, i, femu_slice_eq(params->items[i].name, name)); /* the last one wins */
    }
    if (slot == params->count) params->count++;
    params->items[slot].name = name;
    params->items[slot].value = value;
  }
  return true;
}

bool femu_rtdb_split_target(femu_slice_t target, femu_arena_t *arena, femu_slice_t *path, femu_rtdb_params_t *params) {
  size_t at = 0U, start, eq, end;
  size_t mark = byte_end(target.ptr, target.len, 0U, '?');
  *path = femu_slice_from_bytes(target.ptr, mark);
  femu_slice_t query = QUERY_OF(target, mark);
  params->count = 0U;
  params->items = NULL;
  size_t capacity = param_capacity(query.ptr, query.len);
  if (capacity == 0U) return true;
  if (capacity < PARAMS_SORTED_FROM) return params_by_scan(query, capacity, arena, params);
  femu_slice_t *names = (femu_slice_t *)femu_arena_calloc(arena, capacity, sizeof(*names));
  femu_slice_t *values = (femu_slice_t *)femu_arena_calloc(arena, capacity, sizeof(*values));
  if (names == NULL || values == NULL) return false;
  size_t pairs = 0U;
  while (next_pair(query.ptr, query.len, &at, &start, &eq, &end)) {
    femu_slice_t raw_name = PAIR_NAME(query, start, eq), raw_value = PAIR_VALUE(query, eq, end), name, value;
    if (!femu_rtdb_percent_decode(raw_name.ptr, raw_name.len, false, arena, &name)) return false;
    /* A `+` stays a plus, except in `timeout`, which the official emulator reads with `+` as a space. */
    if (!femu_rtdb_percent_decode(raw_value.ptr, raw_value.len, slice_is(name, "timeout"), arena, &value)) return false;
    names[pairs] = name;
    values[pairs] = value;
    pairs++;
  }
  named_t *sorted = sorted_names(names, pairs, arena);
  /* For each place: whether it is the first of its name, and then the value of the last of its name. */
  bool *first = (bool *)femu_arena_calloc(arena, pairs == 0U ? 1U : pairs, sizeof(*first));
  size_t *last = (size_t *)femu_arena_calloc(arena, pairs == 0U ? 1U : pairs, sizeof(*last));
  size_t *item_of = (size_t *)femu_arena_calloc(arena, pairs == 0U ? 1U : pairs, sizeof(*item_of));
  params->items = (femu_rtdb_param_t *)femu_arena_calloc(arena, capacity, sizeof(*params->items));
  size_t *by_name = (size_t *)femu_arena_calloc(arena, capacity, sizeof(*by_name));
  if (sorted == NULL || first == NULL || last == NULL || item_of == NULL || params->items == NULL || by_name == NULL)
    return false;
  for (size_t g = 0U; g < pairs;) {
    size_t end = g + 1U;
    while (end < pairs && name_order(sorted[end].name, sorted[g].name) == 0) end++;
    first[sorted[g].at] = true;
    last[sorted[g].at] = sorted[end - 1U].at;
    g = end;
  }
  for (size_t i = 0U; i < pairs; i++) {
    if (!first[i]) continue;
    item_of[i] = params->count;
    params->items[params->count++] = (femu_rtdb_param_t){names[last[i]], values[last[i]]};
  }
  size_t ranked = 0U;
  for (size_t g = 0U; g < pairs; g++) {
    if (first[sorted[g].at]) by_name[ranked++] = item_of[sorted[g].at];
  }
  params->by_name = by_name;
  return true;
}

/* The sorted lookup of `femu_rtdb_param`, for a query of many names. Kept out of line: inlined, its registers were
 * saved on every call, and the lookups of a request without a query took 40 % longer. */
#if defined(__GNUC__) && !defined(C2PULSE)
__attribute__((noinline))
#endif
static bool param_by_name(const femu_rtdb_params_t *params, const char *name, femu_slice_t *value) {
  femu_slice_t wanted = femu_slice_from_cstr(name);
  size_t lo = 0U, hi = params->count;
  while (lo < hi) {
    const femu_rtdb_param_t *item = &params->items[params->by_name[femu_rtdb_bisect_mid(lo, hi)]];
    int cmp = name_order(item->name, wanted);
    if (cmp == 0) {
      if (value != NULL) *value = item->value;
      return true;
    }
    size_t next_lo = femu_rtdb_bisect_lo(lo, hi, cmp);
    hi = femu_rtdb_bisect_hi(lo, hi, cmp);
    lo = next_lo;
  }
  return false;
}

bool femu_rtdb_param(const femu_rtdb_params_t *params, const char *name, femu_slice_t *value) {
  /* A few names are scanned (`by_name` is set only for many). The choice sits inside the loop so that a request without
   * a query tests `count` once and returns, as before `by_name` existed (measured: 5 lookups 5.2 ns, not 5.9 ns). */
  size_t count = params->count;
  for (size_t i = 0U; i < count; i++) {
    if (i == 0U && count >= PARAMS_SORTED_FROM) return param_by_name(params, name, value);
    if (femu_rtdb_bytes_is(params->items[i].name.ptr, params->items[i].name.len, (const uint8_t *)name, strlen(name))) {
      if (value != NULL) *value = params->items[i].value;
      return true;
    }
  }
  return false;
}

static bool has_param(const femu_rtdb_params_t *params, const char *name) { return femu_rtdb_param(params, name, NULL); }

/* The place of the first name of `sorted` (`count` names) that repeats one before it, `count` when none does. */
static size_t first_repeat(const named_t *sorted, size_t count) {
  /* Within a run of one name, the second place is the first repeat of that name. */
  size_t found = count;
  bool same_prev = false;
  for (size_t g = 1U; g < count; g++) {
    bool same_here = name_order(sorted[g - 1U].name, sorted[g].name) == 0;
    found = femu_rtdb_first_repeat_step(found, same_prev, same_here, sorted[g].at);
    same_prev = same_here;
  }
  return found;
}

/* `femu_rtdb_check_ambiguity` for a few names: each is compared with the ones before it as it is read. */
static bool ambiguity_by_scan(femu_slice_t query, femu_slice_t *names, size_t authorization_count, femu_arena_t *arena,
                              femu_rtdb_refusal_t *refusal) {
  size_t at = 0U, seen = 0U, start, eq, end;
  bool auth = false, access_token = false;
  while (next_pair(query.ptr, query.len, &at, &start, &eq, &end)) {
    femu_slice_t raw_name = PAIR_NAME(query, start, eq), name;
    if (!femu_rtdb_percent_decode(raw_name.ptr, raw_name.len, false, arena, &name)) return refuse_oom(refusal);
    for (size_t i = 0U; i < seen; i++) {
      if (femu_slice_eq(names[i], name)) {
        return refuse_built(refusal, arena, "Ambiguous request: the query parameter '", name, "' is given more than once.");
      }
    }
    names[seen++] = name;
    if (slice_is(name, "auth")) auth = true;
    if (slice_is(name, "access_token")) access_token = true;
  }
  if (femu_rtdb_credentials_ambiguous(auth, access_token, authorization_count)) {
    return refuse(refusal, 400U,
                  "Ambiguous request: more than one credential (auth, access_token or an Authorization header).");
  }
  return true;
}

bool femu_rtdb_check_ambiguity(femu_slice_t target, size_t authorization_count, femu_arena_t *arena,
                               femu_rtdb_refusal_t *refusal) {
  size_t at = 0U, seen = 0U, start, eq, end;
  size_t mark = byte_end(target.ptr, target.len, 0U, '?');
  femu_slice_t query = QUERY_OF(target, mark);
  femu_slice_t *names = NULL;
  size_t pairs = 0U;
  for (size_t i = 0U; i <= query.len; i++) {
    if (i == query.len || query.ptr[i] == (uint8_t)'&') pairs++;
  }
  names = (femu_slice_t *)femu_arena_alloc(arena, pairs * sizeof(*names));
  if (names == NULL) return refuse_oom(refusal);
  if (pairs < PARAMS_SORTED_FROM) return ambiguity_by_scan(query, names, authorization_count, arena, refusal);
  /* The names are decoded first, then the first repeat is found by sorting them; a name that could not be decoded
   * ends the scan as it did when each name was compared on reading, so a repeat before it is still refused first. */
  bool decoded = true;
  while (next_pair(query.ptr, query.len, &at, &start, &eq, &end)) {
    femu_slice_t raw_name = PAIR_NAME(query, start, eq), name;
    if (!femu_rtdb_percent_decode(raw_name.ptr, raw_name.len, false, arena, &name)) {
      decoded = false;
      break;
    }
    names[seen++] = name;
  }
  named_t *sorted = sorted_names(names, seen, arena);
  if (sorted == NULL) return refuse_oom(refusal);
  size_t repeat = first_repeat(sorted, seen);
  if (repeat < seen) {
    return refuse_built(refusal, arena, "Ambiguous request: the query parameter '", names[repeat],
                        "' is given more than once.");
  }
  if (!decoded) return refuse_oom(refusal);
  bool auth = false, access_token = false;
  for (size_t i = 0U; i < seen; i++) {
    if (slice_is(names[i], "auth")) auth = true;
    if (slice_is(names[i], "access_token")) access_token = true;
  }
  if (femu_rtdb_credentials_ambiguous(auth, access_token, authorization_count)) {
    return refuse(refusal, 400U,
                  "Ambiguous request: more than one credential (auth, access_token or an Authorization header).");
  }
  return true;
}

/* The length of a path without its `.json` suffix; `len` when it has none. */
static size_t strip_json_suffix(_array const uint8_t *path, size_t len)
  _requires(path._length == len)
  _ensures(return == ((len >= 5 && path[len - 5] == 46 && path[len - 4] == 106 && path[len - 3] == 115 &&
                       path[len - 2] == 111 && path[len - 1] == 110) ? len - 5 : len))
{
  if (len < 5U) return len;
  size_t at = len - 5U;
  if (path[at] == '.' && path[at + 1U] == 'j' && path[at + 2U] == 's' && path[at + 3U] == 'o' && path[at + 4U] == 'n') {
    return at;
  }
  return len;
}

/* Whether the first non-empty `/`-separated segment of `path` is `.settings`. */
static bool first_segment_is_settings(_array const uint8_t *path, size_t len)
  _requires(path._length == len)
  _ensures(return == _exists(size_t s, s + 9 <= len && _forall(size_t j, j < s ==> path[j] == 47) &&
                                       path[s] == 46 && path[s + 1] == 115 && path[s + 2] == 101 && path[s + 3] == 116 &&
                                       path[s + 4] == 116 && path[s + 5] == 105 && path[s + 6] == 110 &&
                                       path[s + 7] == 103 && path[s + 8] == 115 && (s + 9 == len || path[s + 9] == 47)))
{
  size_t s = femu_rtdb_path_slashes_end(path, len, 0U);
  if (len - s < 9U) return false;
  if (len - s > 9U) {
    if (path[s + 9U] != '/') return false;
  }
  return path[s] == '.' && path[s + 1U] == 's' && path[s + 2U] == 'e' && path[s + 3U] == 't' && path[s + 4U] == 't' &&
         path[s + 5U] == 'i' && path[s + 6U] == 'n' && path[s + 7U] == 'g' && path[s + 8U] == 's';
}

bool femu_rtdb_names_settings(femu_slice_t raw_path, femu_arena_t *arena) {
  femu_slice_t decoded;
  /* Out of memory reads as the rules route, the more guarded of the two. */
  if (!femu_rtdb_percent_decode(raw_path.ptr, strip_json_suffix(raw_path.ptr, raw_path.len), false, arena, &decoded)) {
    return true;
  }
  return first_segment_is_settings(decoded.ptr, decoded.len);
}

static bool refuse_number(femu_rtdb_refusal_t *refusal, femu_arena_t *arena, const char *format, uint32_t number) {
  char text[160];
  int n = snprintf(text, sizeof(text), format, (unsigned)number);
  if (n < 0 || (size_t)n >= sizeof(text)) return refuse_oom(refusal);
  return refuse_built(refusal, arena, "", femu_slice_from_bytes((const uint8_t *)text, (size_t)n), "");
}

bool femu_rtdb_location(femu_slice_t raw_path, bool writing, const femu_rtdb_limits_t *limits, femu_arena_t *arena,
                        femu_rtdb_location_t *out, femu_rtdb_refusal_t *refusal) {
  /* `/.inspect` is answered whatever follows it, `.json` or not. */
  size_t lead = 0U;
  while (lead < raw_path.len && raw_path.ptr[lead] == (uint8_t)'/') lead++;
  if (raw_path.len - lead >= 8U && memcmp(raw_path.ptr + lead, ".inspect", 8U) == 0) {
    size_t rest = lead + 8U;
    if (rest == raw_path.len || raw_path.ptr[rest] == (uint8_t)'/') {
      while (rest < raw_path.len && raw_path.ptr[rest] == (uint8_t)'/') rest++;
      out->kind = FEMU_RTDB_LOCATION_INSPECT;
      out->inspect = femu_slice_from_bytes(raw_path.ptr + rest, raw_path.len - rest);
      return true;
    }
  }
  size_t stem_len = strip_json_suffix(raw_path.ptr, raw_path.len);
  femu_slice_t decoded;
  if (stem_len == raw_path.len) {
    refusal->status = 400U;
    refusal->plain = true;
    refusal->message = femu_slice_from_cstr("Append .json to your URL to use the REST API.");
    return false;
  }
  if (!femu_rtdb_percent_decode(raw_path.ptr, stem_len, false, arena, &decoded)) return refuse_oom(refusal);
  if (first_segment_is_settings(decoded.ptr, decoded.len)) {
    out->kind = FEMU_RTDB_LOCATION_SETTINGS;
    return true;
  }
  femu_rtdb_err_t err = femu_rtdb_path_parse(decoded.ptr, decoded.len, limits, &out->path);
  if (err == FEMU_RTDB_ERR_PATH_TOO_LONG) {
    return refuse_number(refusal, arena,
                         "Invalid path: Path specified exceeds the maximum length that can be written (%u bytes).",
                         limits->max_path_bytes);
  }
  if (err != FEMU_RTDB_OK || femu_rtdb_path_is_info(&out->path)) {
    return refuse(refusal, 400U, "Invalid path: Invalid token in path");
  }
  if (writing && femu_rtdb_path_depth(&out->path) > limits->max_depth) {
    return refuse_number(refusal, arena,
                         "Invalid path: Path specified exceeds the maximum depth that can be written (%u).",
                         limits->max_depth);
  }
  out->kind = FEMU_RTDB_LOCATION_DATA;
  return true;
}

/* --- Output options --- */

bool femu_rtdb_output(const femu_rtdb_params_t *params, bool writing, femu_rtdb_output_t *out,
                      femu_rtdb_refusal_t *refusal) {
  femu_slice_t value;
  memset(out, 0, sizeof(*out));
  /* A write ignores `format`. */
  if (!writing && femu_rtdb_param(params, "format", &value)) {
    if (!slice_is(value, "export")) return refuse(refusal, 400U, "Export format must be export if present");
    out->export_format = true;
  }
  out->style = FEMU_RTDB_JSON_COMPACT;
  if (femu_rtdb_param(params, "print", &value)) {
    if (slice_is(value, "pretty")) out->style = FEMU_RTDB_JSON_PRETTY;
    out->silent = slice_is(value, "silent");
  }
  /* The official emulator reads `true` in any case. */
  out->shallow = femu_rtdb_param(params, "shallow", &value) && femu_rtdb_rest_name_is(value.ptr, value.len, FEMU_RTDB_LIT("true"));
  out->has_callback = femu_rtdb_param(params, "callback", &out->callback);
  out->has_download = femu_rtdb_param(params, "download", &out->download);
  return true;
}

bool femu_rtdb_check_write_size_limit(const femu_rtdb_params_t *params, bool production_shapes,
                                      femu_rtdb_refusal_t *refusal) {
  femu_slice_t limit;
  if (!femu_rtdb_param(params, "writeSizeLimit", &limit)) return true;
  if (slice_is(limit, "tiny") || slice_is(limit, "small") || slice_is(limit, "medium") || slice_is(limit, "large") ||
      slice_is(limit, "unlimited")) {
    return true;
  }
  /* The official emulator lists the values in one order, production (RTDB-REST-20261104-01) in another. */
  return refuse(refusal, 400U,
                production_shapes ? "writeSizeLimit should be one of {tiny, large, small, medium, unlimited}"
                                  : "writeSizeLimit should be one of {medium, tiny, large, unlimited, small}");
}

bool femu_rtdb_check_disable_triggers(const femu_rtdb_params_t *params, bool writing, bool has_authorization,
                                      femu_slice_t authorization, femu_rtdb_refusal_t *refusal) {
  femu_slice_t value;
  if (!writing || !femu_rtdb_param(params, "disableTriggers", &value)) return true;
  if (!slice_is(value, "true") && !slice_is(value, "false")) {
    return refuse(refusal, 400U, "disableTriggers should be one of {true, false}");
  }
  bool bearer = has_authorization && femu_rtdb_rest_is_bearer(authorization.ptr, authorization.len);
  if (!bearer && !has_param(params, "access_token")) {
    return refuse(refusal, 400U,
                  "Only users with firebasedatabase.instances.update permissions are allowed to specify disableTriggers");
  }
  return true;
}

static const char *const k_query_params[] = {"orderBy",  "startAt", "startAfter",   "endAt",
                                             "endBefore", "equalTo", "limitToFirst", "limitToLast"};

bool femu_rtdb_has_query(const femu_rtdb_params_t *params) {
  for (size_t i = 0U; i < sizeof(k_query_params) / sizeof(k_query_params[0]); i++) {
    if (has_param(params, k_query_params[i])) return true;
  }
  return false;
}

/* --- Limits --- */

bool femu_rtdb_parse_i64(_array const uint8_t *text, size_t len, int64_t *out) {
  size_t start = 0U;
  if (len > 0U && (text[0] == (uint8_t)'+' || text[0] == (uint8_t)'-')) start = 1U;
  if (start == len) return false;
  bool negative = text[0] == (uint8_t)'-';
  /* The largest magnitude the sign allows (|INT64_MIN| for a minus) is 922337203685477580 tens and `last` more, so
   * the test below needs no division. */
  uint64_t last = negative ? 8U : 7U;
  uint64_t magnitude = 0U;
  bool digits = true;
  bool over = false;
  size_t i = start;
  while (i < len)
    _invariant(start <= i && i <= len && text._length == len && start == (_specint)_inline_pulse(RtdbRequestScan.sign_len (reveal val_text) (SizeT.v $(len))))
    _invariant(negative == (_Bool)_inline_pulse(RtdbRequestScan.negative (reveal val_text) (SizeT.v $(len))))
    _invariant(last == (negative ? 8 : 7) && *out == _old(*out))
    _invariant(digits == (_Bool)_inline_pulse(RtdbRequestScan.all_digits (reveal val_text) (SizeT.v $(start)) (SizeT.v $(i)) = 1))
    _invariant((digits && !over) ==> (magnitude <= 9223372036854775800ULL + last && (_Bool)_inline_pulse(UInt64.v $(magnitude) = RtdbRequestScan.decimal (reveal val_text) (SizeT.v $(start)) (SizeT.v $(i)))))
    _invariant((digits && over) ==> (_Bool)_inline_pulse(RtdbRequestScan.decimal (reveal val_text) (SizeT.v $(start)) (SizeT.v $(i)) > 9223372036854775800 + UInt64.v $(last)))
    _decreases(len - i)
  {
    uint8_t b = text[i];
    if (b < (uint8_t)'0' || b > (uint8_t)'9') {
      digits = false;
    } else if (digits && !over) {
      uint64_t digit = (uint64_t)b - 48U;
      if (magnitude > 922337203685477580ULL || (magnitude == 922337203685477580ULL && digit > last)) {
        over = true;
      } else {
        magnitude = magnitude * 10U + digit;
      }
    }
    i = i + 1U;
  }
  if (!digits || over) return false;
  if (!negative) {
    *out = (int64_t)magnitude;
  } else if (magnitude == 9223372036854775808ULL) {
    *out = INT64_MIN;
  } else {
    *out = -(int64_t)magnitude;
  }
  return true;
}

/* `limit`: absent, or a positive integer capped at the largest u32. */
static bool read_limit(const femu_rtdb_params_t *params, const char *name, femu_arena_t *arena, bool *present,
                       uint32_t *out, femu_rtdb_refusal_t *refusal) {
  femu_slice_t text;
  int64_t value;
  *present = femu_rtdb_param(params, name, &text);
  if (!*present) return true;
  femu_slice_t name_slice = femu_slice_from_cstr(name);
  if (!femu_rtdb_parse_i64(text.ptr, text.len, &value)) {
    return refuse_built(refusal, arena, "", name_slice, " must be an integer");
  }
  *out = femu_rtdb_limit_clamp(value);
  if (*out == 0U) return refuse_built(refusal, arena, "", name_slice, " must be positive");
  return true;
}

/* --- The query --- */

static bool refuse_order(femu_rtdb_refusal_t *refusal) {
  return refuse(refusal, 400U, "orderBy must be a valid JSON encoded path");
}

/* `order_by`: `$key`, `$value`, `$priority`, `.priority`, or a child path (the root included). */
static bool read_order(femu_slice_t text, femu_arena_t *arena, femu_rtdb_query_t *query, femu_rtdb_refusal_t *refusal) {
  femu_rtdb_json_read_t read;
  femu_rtdb_json_read_err_t err = femu_rtdb_json_read(text.ptr, text.len, NULL, arena, &read);
  if (err == FEMU_RTDB_JSON_READ_OOM) return refuse_oom(refusal);
  if (err != FEMU_RTDB_JSON_READ_OK || read.json->kind != FEMU_RTDB_JSON_STRING) return refuse_order(refusal);
  femu_slice_t name = femu_slice_from_bytes(read.json->text, read.json->text_len);
  if (slice_is(name, "$key")) {
    femu_rtdb_query_init(query, FEMU_RTDB_ORDER_KEY, NULL);
    return true;
  }
  if (slice_is(name, "$value")) {
    femu_rtdb_query_init(query, FEMU_RTDB_ORDER_VALUE, NULL);
    return true;
  }
  if (slice_is(name, "$priority")) {
    femu_rtdb_query_init(query, FEMU_RTDB_ORDER_PRIORITY, NULL);
    return true;
  }
  femu_rtdb_limits_t limits = femu_rtdb_limits_production();
  femu_rtdb_path_t path;
  if (femu_rtdb_path_parse(name.ptr, name.len, &limits, &path) != FEMU_RTDB_OK || femu_rtdb_path_is_info(&path)) {
    return refuse_order(refusal);
  }
  if (femu_rtdb_path_depth(&path) == 1U && femu_rtdb_path_is_priority(&path)) {
    femu_rtdb_query_init(query, FEMU_RTDB_ORDER_PRIORITY, NULL);
    return true;
  }
  femu_rtdb_query_init(query, FEMU_RTDB_ORDER_CHILD, &path);
  return true;
}

/* Rust's `char::is_whitespace` at `text[at]`: the width of the character when it is white space, else 0. */
static size_t unicode_space_width(_array const uint8_t *text, size_t len, size_t at)
  _requires(text._length == len && at < len)
  _ensures((_specint)return == FEMU_RTDB_REQ_UNICODE_SPACE(text, len, at))
{
  uint8_t b = text[at];
  if ((b >= 0x09U && b <= 0x0DU) || b == 0x20U) return 1U;
  if (b == 0xC2U && len - at >= 2U && (text[at + 1U] == 0x85U || text[at + 1U] == 0xA0U)) return 2U;
  if (len - at < 3U) return 0U;
  uint8_t c = text[at + 1U], d = text[at + 2U];
  if (b == 0xE1U && c == 0x9AU && d == 0x80U) return 3U;                             /* U+1680 */
  if (b == 0xE2U && c == 0x80U && ((d >= 0x80U && d <= 0x8AU) || d == 0xA8U || d == 0xA9U || d == 0xAFU)) return 3U;
  if (b == 0xE2U && c == 0x81U && d == 0x9FU) return 3U;                             /* U+205F */
  if (b == 0xE3U && c == 0x80U && d == 0x80U) return 3U;                             /* U+3000 */
  return 0U;
}

static const femu_rtdb_json_t k_json_null = {.kind = FEMU_RTDB_JSON_NULL};

/* A bound's JSON value: the emulator profile (`lenient`) reads a lone surrogate escape in a string as `?`. Returns 1
 * when read, 0 when it does not parse, -1 when memory ran out. */
static int parse_bound(femu_slice_t text, bool lenient, bool prefix, femu_arena_t *arena, femu_rtdb_json_read_t *read) {
  femu_rtdb_json_read_opts_t opts;
  memset(&opts, 0, sizeof(opts));
  opts.lone = lenient ? FEMU_RTDB_JSON_LONE_REPLACE : FEMU_RTDB_JSON_LONE_REFUSE;
  opts.lone_with = (uint32_t)'?';
  opts.prefix = prefix;
  femu_rtdb_json_read_err_t err = femu_rtdb_json_read(text.ptr, text.len, &opts, arena, read);
  if (err == FEMU_RTDB_JSON_READ_OOM) return -1;
  return err == FEMU_RTDB_JSON_READ_OK ? 1 : 0;
}

typedef struct {
  bool present;
  const femu_rtdb_json_t *value;
  bool has_key;
  femu_slice_t key;
} bound_param_t;

/* `bound_value`: a JSON primitive, optionally followed by `,` and a JSON string key. An object or array value is
 * read as `null`, as the official emulator reads `{}`. */
static bool read_bound(const femu_rtdb_params_t *params, const char *name, bool key_order, bool lenient,
                       femu_arena_t *arena, bound_param_t *out, femu_rtdb_refusal_t *refusal) {
  femu_slice_t text;
  memset(out, 0, sizeof(*out));
  out->present = femu_rtdb_param(params, name, &text);
  if (!out->present) return true;
  femu_rtdb_json_read_t read;
  int got = parse_bound(text, lenient, false, arena, &read);
  if (got < 0) return refuse_oom(refusal);
  if (got == 0) {
    /* `value,"key"`: the value ends where its grammar ends, then a comma and a JSON string. */
    femu_rtdb_json_read_t key;
    got = parse_bound(text, lenient, true, arena, &read);
    if (got < 0) return refuse_oom(refusal);
    bool ok = got == 1;
    size_t at = ok ? read.consumed : 0U;
    while (ok && at < text.len) {
      size_t width = unicode_space_width(text.ptr, text.len, at);
      if (width == 0U) break;
      at += width;
    }
    ok = ok && at < text.len && text.ptr[at] == (uint8_t)',';
    if (ok) {
      got = parse_bound(femu_slice_from_bytes(text.ptr + at + 1U, text.len - at - 1U), lenient, false, arena, &key);
      if (got < 0) return refuse_oom(refusal);
      ok = got == 1 && key.json->kind == FEMU_RTDB_JSON_STRING;
    }
    if (!ok) return refuse(refusal, 400U, "Constraint index field must be a JSON primitive");
    out->has_key = true;
    out->key = femu_slice_from_bytes(key.json->text, key.json->text_len);
  }
  out->value = read.json;
  if (key_order) {
    if (out->has_key) return refuse(refusal, 400U, "Too many parameters for key index");
    if (out->value->kind != FEMU_RTDB_JSON_STRING) {
      return refuse(refusal, 400U, "Provided key index type is invalid, must be string");
    }
  }
  if (out->value->kind == FEMU_RTDB_JSON_ARRAY || out->value->kind == FEMU_RTDB_JSON_OBJECT) out->value = &k_json_null;
  return true;
}

bool femu_rtdb_request_query(const femu_rtdb_params_t *params, bool check_timeout, bool lenient, femu_arena_t *arena,
                             bool *has_query, femu_rtdb_query_t *query, femu_rtdb_refusal_t *refusal) {
  femu_slice_t order_text;
  *has_query = femu_rtdb_has_query(params);
  if (!*has_query) return !check_timeout || femu_rtdb_check_timeout(params, refusal);
  if (!femu_rtdb_param(params, "orderBy", &order_text)) {
    return refuse(refusal, 400U, "orderBy must be defined when other query parameters are defined");
  }
  if (!read_order(order_text, arena, query, refusal)) return false;
  bool start_at = has_param(params, "startAt"), start_after = has_param(params, "startAfter");
  bool end_at = has_param(params, "endAt"), end_before = has_param(params, "endBefore");
  if (start_at && start_after) return refuse(refusal, 400U, "Only one of startAfter and startAt may be specified");
  if (end_at && end_before) return refuse(refusal, 400U, "Only one of endAt and endBefore may be specified");
  if (has_param(params, "equalTo") && (start_at || start_after || end_at || end_before)) {
    return refuse(refusal, 400U,
                  "equalTo cannot be specified in addition to startAfter, startAt, endAt, or endBefore");
  }
  bool key_order = query->order == FEMU_RTDB_ORDER_KEY;
  bound_param_t bound;
#define FEMU_RTDB_BOUND(NAME, APPLY)                                                         \
  if (!read_bound(params, NAME, key_order, lenient, arena, &bound, refusal)) return false;   \
  if (bound.present) APPLY(query, bound.value, bound.has_key ? bound.key.ptr : NULL, bound.has_key ? bound.key.len : 0U)
  FEMU_RTDB_BOUND("equalTo", femu_rtdb_query_equal_to);
  FEMU_RTDB_BOUND("startAt", femu_rtdb_query_start_at);
  FEMU_RTDB_BOUND("startAfter", femu_rtdb_query_start_after);
  FEMU_RTDB_BOUND("endAt", femu_rtdb_query_end_at);
  FEMU_RTDB_BOUND("endBefore", femu_rtdb_query_end_before);
#undef FEMU_RTDB_BOUND
  if (check_timeout && !femu_rtdb_check_timeout(params, refusal)) return false;
  bool has_first, has_last;
  uint32_t first = 0U, last = 0U;
  if (!read_limit(params, "limitToFirst", arena, &has_first, &first, refusal)) return false;
  if (!read_limit(params, "limitToLast", arena, &has_last, &last, refusal)) return false;
  if (has_first && has_last) return refuse(refusal, 400U, "Only one of limitToFirst and limitToLast may be specified");
  if (has_first) femu_rtdb_query_limit_to_first(query, first);
  if (has_last) femu_rtdb_query_limit_to_last(query, last);
  return true;
}

bool femu_rtdb_shallow_page(const femu_rtdb_params_t *params, femu_rtdb_shallow_page_t *out,
                            femu_rtdb_refusal_t *refusal) {
  static const struct {
    const char *name;
    const char *message;
  } k_refused[] = {
      {"limitToLast", "limitToLast not supported for with shallow GET"},
      {"startAt", "startAt not supported for with shallow GET, use startAfter"},
      {"endAt", "endAt not supported for with shallow GET, use limitToFirst"},
      {"orderBy", "orderBy not supported for with shallow GET, keys are returned in lexicographical order"},
  };
  memset(out, 0, sizeof(*out));
  /* The messages of a limit need no arena: the name is a literal. */
  femu_slice_t text;
  out->has_limit = femu_rtdb_param(params, "limitToFirst", &text);
  if (out->has_limit) {
    int64_t value;
    if (!femu_rtdb_parse_i64(text.ptr, text.len, &value)) return refuse(refusal, 400U, "limitToFirst must be an integer");
    out->limit = femu_rtdb_limit_clamp(value);
    if (out->limit == 0U) return refuse(refusal, 400U, "limitToFirst must be positive");
  }
  for (size_t i = 0U; i < sizeof(k_refused) / sizeof(k_refused[0]); i++) {
    if (has_param(params, k_refused[i].name)) return refuse(refusal, 400U, k_refused[i].message);
  }
  out->has_start_after = femu_rtdb_param(params, "startAfter", &out->start_after);
  out->present = out->has_limit || out->has_start_after;
  return true;
}

bool femu_rtdb_required_index(const femu_rtdb_query_t *query, char *out, size_t cap) {
  if (query->order == FEMU_RTDB_ORDER_VALUE) {
    if (cap < 7U) return false;
    memcpy(out, ".value", 7U);
    return true;
  }
  if (query->order != FEMU_RTDB_ORDER_CHILD) return false;
  size_t len = femu_rtdb_path_byte_len(&query->child);
  if (cap <= len) return false;
  if (len > 0U) memcpy(out, query->child.text, len);
  out[len] = '\0';
  return true;
}

/* --- `timeout` --- */

/* The duration units Scala's `Duration` knows, as conditions on the `n` bytes at `u` (byte values, for the contracts):
 * each family is its short names and its long name with an optional plural `s`. */
#define FEMU_RTDB_UNIT_DAY(u, n)                                                                                    \
  ((n == 1 && u[0] == 100) ||                                                                                       \
   ((n == 3 || n == 4) && u[0] == 100 && u[1] == 97 && u[2] == 121 && (n == 3 || u[3] == 115)))
#define FEMU_RTDB_UNIT_HOUR(u, n)                                                                                   \
  ((n == 1 && u[0] == 104) || ((n == 2 || n == 3) && u[0] == 104 && u[1] == 114 && (n == 2 || u[2] == 115)) ||      \
   ((n == 4 || n == 5) && u[0] == 104 && u[1] == 111 && u[2] == 117 && u[3] == 114 && (n == 4 || u[4] == 115)))
#define FEMU_RTDB_UNIT_MINUTE(u, n)                                                                                 \
  ((n == 1 && u[0] == 109) ||                                                                                       \
   ((n == 3 || n == 4) && u[0] == 109 && u[1] == 105 && u[2] == 110 && (n == 3 || u[3] == 115)) ||                  \
   ((n == 6 || n == 7) && u[0] == 109 && u[1] == 105 && u[2] == 110 && u[3] == 117 && u[4] == 116 && u[5] == 101 &&  \
    (n == 6 || u[6] == 115)))
#define FEMU_RTDB_UNIT_SECOND(u, n)                                                                                 \
  ((n == 1 && u[0] == 115) ||                                                                                       \
   ((n == 3 || n == 4) && u[0] == 115 && u[1] == 101 && u[2] == 99 && (n == 3 || u[3] == 115)) ||                   \
   ((n == 6 || n == 7) && u[0] == 115 && u[1] == 101 && u[2] == 99 && u[3] == 111 && u[4] == 110 && u[5] == 100 &&   \
    (n == 6 || u[6] == 115)))
#define FEMU_RTDB_UNIT_MILLI(u, n)                                                                                  \
  ((n == 2 && u[0] == 109 && u[1] == 115) ||                                                                        \
   ((n == 5 || n == 6) && u[0] == 109 && u[1] == 105 && u[2] == 108 && u[3] == 108 && u[4] == 105 &&                 \
    (n == 5 || u[5] == 115)) ||                                                                                     \
   ((n == 11 || n == 12) && u[0] == 109 && u[1] == 105 && u[2] == 108 && u[3] == 108 && u[4] == 105 &&               \
    u[5] == 115 && u[6] == 101 && u[7] == 99 && u[8] == 111 && u[9] == 110 && u[10] == 100 && (n == 11 || u[11] == 115)))
#define FEMU_RTDB_UNIT_MICRO(u, n)                                                                                  \
  ((n == 3 && u[0] == 194 && u[1] == 181 && u[2] == 115) ||                                                         \
   ((n == 5 || n == 6) && u[0] == 109 && u[1] == 105 && u[2] == 99 && u[3] == 114 && u[4] == 111 &&                  \
    (n == 5 || u[5] == 115)) ||                                                                                     \
   ((n == 11 || n == 12) && u[0] == 109 && u[1] == 105 && u[2] == 99 && u[3] == 114 && u[4] == 111 &&                \
    u[5] == 115 && u[6] == 101 && u[7] == 99 && u[8] == 111 && u[9] == 110 && u[10] == 100 && (n == 11 || u[11] == 115)))
#define FEMU_RTDB_UNIT_NANO(u, n)                                                                                   \
  ((n == 2 && u[0] == 110 && u[1] == 115) ||                                                                        \
   ((n == 4 || n == 5) && u[0] == 110 && u[1] == 97 && u[2] == 110 && u[3] == 111 && (n == 4 || u[4] == 115)) ||    \
   ((n == 10 || n == 11) && u[0] == 110 && u[1] == 97 && u[2] == 110 && u[3] == 111 && u[4] == 115 &&                \
    u[5] == 101 && u[6] == 99 && u[7] == 111 && u[8] == 110 && u[9] == 100 && (n == 10 || u[10] == 115)))
/* The nanoseconds of the unit `u` names, 0 when it names none. */
#define FEMU_RTDB_UNIT_NANOS(u, n)                                                                                  \
  (FEMU_RTDB_UNIT_DAY(u, n) ? 86400000000000                                                                        \
   : FEMU_RTDB_UNIT_HOUR(u, n) ? 3600000000000                                                                      \
   : FEMU_RTDB_UNIT_MINUTE(u, n) ? 60000000000                                                                      \
   : FEMU_RTDB_UNIT_SECOND(u, n) ? 1000000000                                                                       \
   : FEMU_RTDB_UNIT_MILLI(u, n) ? 1000000                                                                           \
   : FEMU_RTDB_UNIT_MICRO(u, n) ? 1000                                                                              \
   : FEMU_RTDB_UNIT_NANO(u, n) ? 1                                                                                  \
   : 0)

/* `d`, `day`, `days`. */
static bool unit_is_day(_array const uint8_t *u, size_t n)
  _requires(u._length == n)
  _ensures(return == FEMU_RTDB_UNIT_DAY(u, u._length))
{
  if (n == 1U) return u[0] == 'd';
  if (n != 3U && n != 4U) return false;
  if (u[0] != 'd' || u[1] != 'a' || u[2] != 'y') return false;
  return n == 3U || u[3] == 's';
}

/* `h`, `hr`, `hrs`, `hour`, `hours`. */
static bool unit_is_hour(_array const uint8_t *u, size_t n)
  _requires(u._length == n)
  _ensures(return == FEMU_RTDB_UNIT_HOUR(u, u._length))
{
  if (n == 0U || u[0] != 'h') return false;
  if (n == 1U) return true;
  if (n == 2U || n == 3U) return u[1] == 'r' && (n == 2U || u[2] == 's');
  if (n != 4U && n != 5U) return false;
  return u[1] == 'o' && u[2] == 'u' && u[3] == 'r' && (n == 4U || u[4] == 's');
}

/* `m`, `min`, `mins`, `minute`, `minutes`. */
static bool unit_is_minute(_array const uint8_t *u, size_t n)
  _requires(u._length == n)
  _ensures(return == FEMU_RTDB_UNIT_MINUTE(u, u._length))
{
  if (n == 0U || u[0] != 'm') return false;
  if (n == 1U) return true;
  if (n < 3U || u[1] != 'i' || u[2] != 'n') return false;
  if (n == 3U || n == 4U) return n == 3U || u[3] == 's';
  if (n != 6U && n != 7U) return false;
  return u[3] == 'u' && u[4] == 't' && u[5] == 'e' && (n == 6U || u[6] == 's');
}

/* `s`, `sec`, `secs`, `second`, `seconds`. */
static bool unit_is_second(_array const uint8_t *u, size_t n)
  _requires(u._length == n)
  _ensures(return == FEMU_RTDB_UNIT_SECOND(u, u._length))
{
  if (n == 0U || u[0] != 's') return false;
  if (n == 1U) return true;
  if (n < 3U || u[1] != 'e' || u[2] != 'c') return false;
  if (n == 3U || n == 4U) return n == 3U || u[3] == 's';
  if (n != 6U && n != 7U) return false;
  return u[3] == 'o' && u[4] == 'n' && u[5] == 'd' && (n == 6U || u[6] == 's');
}

/* `ms`, `milli`, `millis`, `millisecond`, `milliseconds`. */
static bool unit_is_milli(_array const uint8_t *u, size_t n)
  _requires(u._length == n)
  _ensures(return == FEMU_RTDB_UNIT_MILLI(u, u._length))
{
  if (n == 2U) return u[0] == 'm' && u[1] == 's';
  if (n < 5U || u[0] != 'm' || u[1] != 'i' || u[2] != 'l' || u[3] != 'l' || u[4] != 'i') return false;
  if (n == 5U || n == 6U) return n == 5U || u[5] == 's';
  if (n != 11U && n != 12U) return false;
  return u[5] == 's' && u[6] == 'e' && u[7] == 'c' && u[8] == 'o' && u[9] == 'n' && u[10] == 'd' &&
         (n == 11U || u[11] == 's');
}

/* `µs` (U+00B5 in UTF-8), `micro`, `micros`, `microsecond`, `microseconds`. */
static bool unit_is_micro(_array const uint8_t *u, size_t n)
  _requires(u._length == n)
  _ensures(return == FEMU_RTDB_UNIT_MICRO(u, u._length))
{
  if (n == 3U) return u[0] == 0xC2U && u[1] == 0xB5U && u[2] == 's';
  if (n < 5U || u[0] != 'm' || u[1] != 'i' || u[2] != 'c' || u[3] != 'r' || u[4] != 'o') return false;
  if (n == 5U || n == 6U) return n == 5U || u[5] == 's';
  if (n != 11U && n != 12U) return false;
  return u[5] == 's' && u[6] == 'e' && u[7] == 'c' && u[8] == 'o' && u[9] == 'n' && u[10] == 'd' &&
         (n == 11U || u[11] == 's');
}

/* `ns`, `nano`, `nanos`, `nanosecond`, `nanoseconds`. */
static bool unit_is_nano(_array const uint8_t *u, size_t n)
  _requires(u._length == n)
  _ensures(return == FEMU_RTDB_UNIT_NANO(u, u._length))
{
  if (n == 2U) return u[0] == 'n' && u[1] == 's';
  if (n < 4U || u[0] != 'n' || u[1] != 'a' || u[2] != 'n' || u[3] != 'o') return false;
  if (n == 4U || n == 5U) return n == 4U || u[4] == 's';
  if (n != 10U && n != 11U) return false;
  return u[4] == 's' && u[5] == 'e' && u[6] == 'c' && u[7] == 'o' && u[8] == 'n' && u[9] == 'd' &&
         (n == 10U || u[10] == 's');
}

/* The nanoseconds of a duration unit Scala's `Duration` knows; 0 for any other text. */
static int64_t unit_nanos(_array const uint8_t *unit, size_t len)
  _requires(unit._length == len)
  _ensures(return == FEMU_RTDB_UNIT_NANOS(unit, unit._length))
{
  if (unit_is_day(unit, len)) return 86400000000000LL;
  if (unit_is_hour(unit, len)) return 3600000000000LL;
  if (unit_is_minute(unit, len)) return 60000000000LL;
  if (unit_is_second(unit, len)) return 1000000000LL;
  if (unit_is_milli(unit, len)) return 1000000LL;
  if (unit_is_micro(unit, len)) return 1000LL;
  if (unit_is_nano(unit, len)) return 1LL;
  return 0;
}

/* Java's `Character.isWhitespace` at `text[at]`: the width of the character when it is white space, else 0. Unlike
 * Rust's, it takes the separators U+001C..U+001F and leaves out the no-break spaces and U+0085. */
static size_t java_space_width(_array const uint8_t *text, size_t len, size_t at)
  _requires(text._length == len && at < len)
  _ensures((_specint)return == FEMU_RTDB_REQ_JAVA_SPACE(text, len, at))
{
  uint8_t b = text[at];
  if ((b >= 0x09U && b <= 0x0DU) || (b >= 0x1CU && b <= 0x1FU) || b == 0x20U) return 1U;
  if (len - at < 3U) return 0U;
  uint8_t c = text[at + 1U], d = text[at + 2U];
  if (b == 0xE1U && c == 0x9AU && d == 0x80U) return 3U; /* U+1680 */
  if (b == 0xE2U && c == 0x80U && ((d >= 0x80U && d <= 0x8AU && d != 0x87U) || d == 0xA8U || d == 0xA9U)) return 3U;
  if (b == 0xE2U && c == 0x81U && d == 0x9FU) return 3U; /* U+205F */
  if (b == 0xE3U && c == 0x80U && d == 0x80U) return 3U; /* U+3000 */
  return 0U;
}

static bool is_digit(uint8_t b)
  _ensures(return == (b >= 48 && b <= 57))
{
  return b >= (uint8_t)'0' && b <= (uint8_t)'9';
}

static bool is_alpha(uint8_t b)
  _ensures(return == ((b >= 97 && b <= 122) || (b >= 65 && b <= 90)))
{
  return (b >= (uint8_t)'a' && b <= (uint8_t)'z') || (b >= (uint8_t)'A' && b <= (uint8_t)'Z');
}

/* Rust's `f64::from_str` grammar for an unsigned decimal, as a function for the contract of decimal_grammar: 1 when the
 * whole text is digits with an optional point (a digit on at least one side) and an optional exponent with digits. */
_include_pulse(RtdbRequestDecimal,
  module S = FStar.Seq
  let ch (s: S.seq FStar.UInt8.t) (j: nat) : int = if j < S.length s then FStar.UInt8.v (S.index s j) else (-1)
  let digit (c: int) = 48 <= c && c <= 57
  let rec digits_end (s: S.seq FStar.UInt8.t) (i: nat)
    : Tot (r: nat{i <= r /\ (i <= S.length s ==> r <= S.length s)}) (decreases (if i < S.length s then S.length s - i else 0)) =
    if i < S.length s && digit (ch s i) then digits_end s (i + 1) else i
  let after_fraction (s: S.seq FStar.UInt8.t) : nat =
    let a = digits_end s 0 in if a < S.length s && ch s a = 46 then digits_end s (a + 1) else a
  let digit_count (s: S.seq FStar.UInt8.t) : int =
    let a = digits_end s 0 in if a < S.length s && ch s a = 46 then a + (digits_end s (a + 1) - (a + 1)) else a
  let accepted (s: S.seq FStar.UInt8.t) : nat =
    let n = S.length s in
    let b = after_fraction s in
    if digit_count s = 0 then 0
    else if b < n && (ch s b = 101 || ch s b = 69) then
      (let c = if b + 1 < n && (ch s (b + 1) = 43 || ch s (b + 1) = 45) then b + 2 else b + 1 in
       let d = digits_end s c in
       if d = c then 0 else if d = n then 1 else 0)
    else if b = n then 1 else 0
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The end of the ASCII digits of `text` from `i`. */
static size_t digits_end(_array const uint8_t *text, size_t len, size_t i)
  _requires(text._length == len && i <= len)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) = RtdbRequestDecimal.digits_end (reveal val_text) (SizeT.v $(i))))
  _ensures(i <= return && return <= len)
{
  size_t at = i;
  while (at < len && is_digit(text[at]))
    _invariant(i <= at && at <= len && text._length == len)
    _invariant((_Bool)_inline_pulse(RtdbRequestDecimal.digits_end (reveal val_text) (SizeT.v $(i)) =
                                    RtdbRequestDecimal.digits_end (reveal val_text) (SizeT.v $(at))))
    _decreases(len - at)
  {
    at++;
  }
  return at;
}

/* Rust's `f64::from_str` grammar for an unsigned ASCII text without letters other than the exponent's: digits with
 * an optional point (a digit on at least one side) and an optional exponent. */
static bool decimal_grammar(_array const uint8_t *text, size_t len)
  _requires(text._length == len)
  _ensures(return == (_Bool)_inline_pulse(RtdbRequestDecimal.accepted (reveal val_text) = 1))
{
  size_t whole = digits_end(text, len, 0U);
  size_t i = whole;
  size_t digits = whole;
  if (i < len && text[i] == (uint8_t)'.') {
    size_t end = digits_end(text, len, i + 1U);
    digits = whole + (end - (i + 1U));
    i = end;
  }
  if (digits == 0U) return false;
  if (i < len && (text[i] == (uint8_t)'e' || text[i] == (uint8_t)'E')) {
    size_t sign = i + 1U;
    size_t start = sign < len && (text[sign] == (uint8_t)'+' || text[sign] == (uint8_t)'-') ? sign + 1U : sign;
    size_t exponent_end = digits_end(text, len, start);
    if (exponent_end == start) return false;
    i = exponent_end;
  }
  return i == len;
}

/* `hex_double`: a hexadecimal number with its binary exponent, as Java reads it: the first 15 significant digits are
 * kept with a sticky bit for any non-zero digit after them, and the exponent is applied in steps. */
static bool hex_double(const uint8_t *hex, size_t len, double *out) {
  size_t p = 0U;
  while (p < len && hex[p] != (uint8_t)'p' && hex[p] != (uint8_t)'P') p++;
  if (p == len) return false;
  size_t point = 0U;
  while (point < p && hex[point] != (uint8_t)'.') point++;
  size_t whole_len = point, fraction_len = point < p ? p - point - 1U : 0U;
  if (whole_len == 0U && fraction_len == 0U) return false;
  const uint8_t *exponent = hex + p + 1U;
  size_t exponent_len = len - p - 1U;
  bool negative = exponent_len > 0U && exponent[0] == (uint8_t)'-';
  if (exponent_len > 0U && (exponent[0] == (uint8_t)'+' || exponent[0] == (uint8_t)'-')) exponent++, exponent_len--;
  if (exponent_len == 0U) return false;
  int64_t shift = 0;
  for (size_t i = 0U; i < exponent_len; i++) {
    if (!is_digit(exponent[i])) return false;
    shift = shift * 10 + (int64_t)(exponent[i] - (uint8_t)'0');
    if (shift > ((int64_t)1 << 40)) shift = (int64_t)1 << 40; /* far beyond any double: saturate */
  }
  if (negative) shift = -shift;
  /* The digits of the mantissa, the point skipped; any other character fails. */
  uint64_t bits = 0U;
  size_t significant = 0U, kept = 0U;
  bool started = false;
  for (size_t i = 0U; i < p; i++) {
    if (i == point) continue;
    int value = femu_rtdb_percent_value((uint8_t)'0', hex[i]);
    if (value < 0) return false;
    if (!started && value == 0) continue;
    started = true;
    significant++;
    if (kept < 15U) {
      bits = bits * 16U + (uint64_t)value;
      kept++;
    } else if (value != 0) {
      bits |= 1U;
    }
  }
  if (!started) {
    *out = 0.0;
    return true;
  }
  int64_t power = shift + 4 * ((int64_t)(significant - kept) - (int64_t)fraction_len);
  double value = (double)bits;
  while (power != 0 && value != 0.0 && isfinite(value)) {
    int64_t step = power > 1000 ? 1000 : (power < -1000 ? -1000 : power);
    value *= ldexp(1.0, (int)step);
    power -= step;
  }
  *out = value;
  return true;
}

/* Java's `Double.parseDouble` for a text without trailing letters: trimmed of characters up to U+0020, an optional
 * sign, then a decimal number with an optional exponent, or a hexadecimal one with its binary exponent. */
static bool java_parse_double(const uint8_t *text, size_t len, double *out) {
  while (len > 0U && text[0] <= 0x20U) text++, len--;
  while (len > 0U && text[len - 1U] <= 0x20U) len--;
  bool negative = false;
  if (len > 0U && (text[0] == (uint8_t)'-' || text[0] == (uint8_t)'+')) {
    negative = text[0] == (uint8_t)'-';
    text++, len--;
  }
  double magnitude;
  if (len >= 2U && text[0] == (uint8_t)'0' && (text[1] == (uint8_t)'x' || text[1] == (uint8_t)'X')) {
    if (!hex_double(text + 2U, len - 2U, &magnitude)) return false;
  } else {
    if (!decimal_grammar(text, len)) return false; /* a second sign fails here too */
    if (!femu_parse_f64(text, len, &magnitude)) return false;
  }
  *out = negative ? -magnitude : magnitude;
  return true;
}

/* Where the unit of a compacted duration starts: its trailing letters, the ASCII letters and the micro sign (C2 B5),
 * read from the end, as functions for the contracts below. */
_include_pulse(RtdbDurationUnit,
  module S = FStar.Seq
  let b (s: S.seq FStar.UInt8.t) (j: nat) : int = if j < S.length s then FStar.UInt8.v (S.index s j) else 256
  let alpha (c: int) = (97 <= c && c <= 122) || (65 <= c && c <= 90)
  let step (s: S.seq FStar.UInt8.t) (e: nat) : nat =
    if e > 0 && alpha (b s (e - 1)) then 1
    else if e > 1 && b s (e - 2) = 194 && b s (e - 1) = 181 then 2
    else 0
  let rec unit_start (s: S.seq FStar.UInt8.t) (e: nat) : Tot nat (decreases e) =
    if step s e > 0 && step s e <= e then unit_start s (e - step s e) else e
  let scale_bound (w p m: int) : Lemma (requires p > 0 /\ m >= 0) (ensures (w > m / p <==> w * p > m)) =
    FStar.Math.Lemmas.euclidean_division_definition m p;
    if w > m / p then FStar.Math.Lemmas.lemma_mult_le_right p (m / p + 1) w
    else FStar.Math.Lemmas.lemma_mult_le_right p w (m / p)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* How many bytes the unit takes back from the end `at`: 1 for an ASCII letter, 2 for the micro sign, 0 for neither. */
static size_t duration_unit_step(_array const uint8_t *compact, size_t at)
  _requires(at <= compact._length)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == RtdbDurationUnit.step (reveal val_compact) (SizeT.v $(at))))
{
  if (at > 0U) {
    if (is_alpha(compact[at - 1U])) return 1U;
  }
  if (at > 1U) {
    if (compact[at - 2U] == 0xC2U && compact[at - 1U] == 0xB5U) return 2U;
  }
  return 0U;
}

/* The start of the unit in the first `n` bytes of `compact`: before it there is neither a letter nor a micro sign. */
static size_t duration_unit_start(_array const uint8_t *compact, size_t n)
  _requires(n <= compact._length)
  _ensures(return <= n)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == RtdbDurationUnit.unit_start (reveal val_compact) (SizeT.v $(n))))
{
  size_t at = n;
  size_t w = duration_unit_step(compact, at);
  while (w > 0U && w <= at)
    _invariant(at <= n && n <= compact._length)
    _invariant((_Bool)_inline_pulse(SizeT.v $(w) == RtdbDurationUnit.step (reveal val_compact) (SizeT.v $(at))))
    _invariant((_Bool)_inline_pulse(RtdbDurationUnit.unit_start (reveal val_compact) (SizeT.v $(at)) ==
                                    RtdbDurationUnit.unit_start (reveal val_compact) (SizeT.v $(n))))
    _decreases(at)
  {
    at = at - w;
    w = duration_unit_step(compact, at);
  }
  return at;
}

/* `new FiniteDuration(whole, unit)` in nanoseconds when it is within 2^63 - 1 ns either way: true with the product in
 * `*out`; false (with `*out` 0) beyond it. */
static bool duration_whole_nanos(int64_t whole, int64_t per, _out int64_t *out)
  _requires(per > 0)
  _ensures(return == ((_specint)whole * (_specint)per <= 9223372036854775807 &&
                      (_specint)whole * (_specint)per >= -9223372036854775807))
  _ensures(return ==> (_specint)*out == (_specint)whole * (_specint)per)
  _ensures(!return ==> *out == 0)
{
  *out = 0;
  int64_t bound = INT64_MAX / per;
  _ghost_stmt(RtdbDurationUnit.scale_bound (Int64.v $(whole)) (Int64.v $(per)) 9223372036854775807);
  _ghost_stmt(RtdbDurationUnit.scale_bound (- (Int64.v $(whole))) (Int64.v $(per)) 9223372036854775807);
  if (whole > bound || whole < -bound) return false;
  *out = whole * per;
  return true;
}

femu_rtdb_duration_err_t femu_rtdb_duration_nanos(const uint8_t *text, size_t len, int64_t *out) {
  /* The largest magnitude a double reads exactly (2^53); Scala reads a longer length as a long. */
  static const double k_max_precise = 9007199254740992.0;
  static const double k_two63 = 9223372036854775808.0;
  uint8_t stack[128];
  uint8_t *compact = len <= sizeof(stack) ? stack : (uint8_t *)malloc(len);
  if (compact == NULL) return FEMU_RTDB_DURATION_FORMAT;
  size_t n = 0U;
  for (size_t i = 0U; i < len;) {
    size_t space = java_space_width(text, len, i);
    if (space > 0U) {
      i += space;
    } else {
      compact[n++] = text[i++];
    }
  }
  femu_rtdb_duration_err_t result = FEMU_RTDB_DURATION_FORMAT;
  /* The unit: the trailing letters. Of the letters beyond ASCII only the micro sign spells a unit, so any other
   * character beyond ASCII ends in a format error whichever side of the split it falls on. */
  size_t unit_start = duration_unit_start(compact, n);
  int64_t per = unit_nanos(compact + unit_start, n - unit_start);
  double value;
  if (per != 0 && java_parse_double(compact, unit_start, &value)) {
    if (value >= -k_max_precise && value <= k_max_precise) {
      /* `fromNanos(unit.toNanos(1) * length)`: rounded half up, refused beyond a long. */
      double nanos = (double)per * value;
      if (nanos > k_two63) {
        result = FEMU_RTDB_DURATION_RANGE;
      } else {
        double floor_nanos = floor(nanos);
        double half_up = nanos - floor_nanos >= 0.5 ? floor_nanos + 1.0 : floor_nanos;
        if (half_up <= -k_two63) {
          result = FEMU_RTDB_DURATION_RANGE; /* Scala's durations stop at -(2^63 - 1) ns */
        } else {
          *out = half_up >= k_two63 ? INT64_MAX : (int64_t)half_up;
          result = FEMU_RTDB_DURATION_OK;
        }
      }
    } else {
      /* A long length: `new FiniteDuration(length, unit)`, bounded by 2^63 - 1 ns. */
      int64_t whole;
      if (femu_rtdb_parse_i64(compact, unit_start, &whole)) {
        int64_t nanos = 0;
        if (!duration_whole_nanos(whole, per, &nanos)) {
          result = FEMU_RTDB_DURATION_RANGE;
        } else {
          *out = nanos;
          result = FEMU_RTDB_DURATION_OK;
        }
      }
    }
  }
  if (compact != stack) free(compact);
  return result;
}

bool femu_rtdb_check_timeout(const femu_rtdb_params_t *params, femu_rtdb_refusal_t *refusal) {
  femu_slice_t text;
  int64_t nanos = 0;
  if (!femu_rtdb_param(params, "timeout", &text)) return true;
  switch (femu_rtdb_duration_nanos(text.ptr, text.len, &nanos)) {
    case FEMU_RTDB_DURATION_FORMAT:
      return refuse(refusal, 400U,
                    "timeout must contain length and unit (s/seconds/min/minutes), such as 1s, 2seconds, or 3min");
    case FEMU_RTDB_DURATION_RANGE: return refuse(refusal, 500U, "Unexpected server error");
    case FEMU_RTDB_DURATION_OK: break;
  }
  switch (femu_rtdb_timeout_class(nanos)) {
    case 1: return refuse(refusal, 400U, "timeout must be positive");
    case 2: return refuse(refusal, 400U, "timeout must not be longer than 15 minutes");
    default: return true;
  }
}

/* --- JSONP --- */

bool femu_rtdb_callback_is_safe(_array const uint8_t *name, size_t len) {
  if (len == 0U || len > 128U) return false;
  bool start = true;
  bool ok = true;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && name._length == len)
    _invariant((ok && start) ==> (_Bool)_inline_pulse(RtdbRequestScan.callback_ok (reveal val_name) (SizeT.v $(len)) 0 1 = RtdbRequestScan.callback_ok (reveal val_name) (SizeT.v $(len)) (SizeT.v $(i)) 1))
    _invariant((ok && !start) ==> (_Bool)_inline_pulse(RtdbRequestScan.callback_ok (reveal val_name) (SizeT.v $(len)) 0 1 = RtdbRequestScan.callback_ok (reveal val_name) (SizeT.v $(len)) (SizeT.v $(i)) 0))
    _invariant(!ok ==> (_Bool)_inline_pulse(RtdbRequestScan.callback_ok (reveal val_name) (SizeT.v $(len)) 0 1 = 0))
    _decreases(len - i)
  {
    uint8_t b = name[i];
    if (b == (uint8_t)'.') {
      if (start) {
        ok = false;
        i = len; /* stops the scan */
      } else {
        start = true;
        i = i + 1U;
      }
    } else if (is_alpha(b) || b == (uint8_t)'_' || b == (uint8_t)'$' || (is_digit(b) && !start)) {
      start = false;
      i = i + 1U;
    } else {
      ok = false;
      i = len; /* stops the scan */
    }
  }
  return ok && !start;
}
