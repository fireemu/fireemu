#ifndef FEMU_STORAGE_REQUESTS_H
#define FEMU_STORAGE_REQUESTS_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"

/* Decisions over Storage requests (femu_storage.c): list items, name limits, upload sizes, routing. */

_include_pulse(FemuStorageRequests,
  (* How many of the first n bytes start a UTF-8 character (are no continuation byte). *)
  let rec starts (s: Seq.seq FStar.UInt8.t) (n: nat) : Tot nat (decreases n) =
    if n = 0 || n > Seq.length s then 0
    else starts s (n - 1) + (if FStar.UInt8.v (Seq.index s (n - 1)) / 64 = 2 then 0 else 1)

  let starts_step (s: Seq.seq FStar.UInt8.t) (n: nat)
    : Lemma (requires n < Seq.length s)
            (ensures starts s (n + 1) == starts s n + (if FStar.UInt8.v (Seq.index s n) / 64 = 2 then 0 else 1)) = ()
)

#define FEMU_STORAGE_STARTS(s, n) ((_specint)_inline_pulse(FemuStorageRequests.starts (reveal val_##s) $((_specint)(n))))

/* The item of a comma list that starts at `at`, without the spaces and tabs around it: its first byte in `lo`, its end
 * in `hi`. Returns the comma after it, or `len`. */
static inline size_t femu_storage_list_item(_array const uint8_t *s, size_t at, size_t len, _out size_t *lo, _out size_t *hi)
  _requires(at <= len && len <= s._length)
  _ensures(at <= *lo && *lo <= *hi && *hi <= return && return <= len)
  _ensures(return < len ==> s[return] == 44)
  _ensures(_forall(size_t j, (at <= j && j < return) ==> s[j] != 44))
  _ensures(_forall(size_t j, ((at <= j && j < *lo) || (*hi <= j && j < return)) ==> FEMU_SVC_BLANK(s[j])))
  _ensures(*lo < *hi ==> (!FEMU_SVC_BLANK(s[*lo]) && !FEMU_SVC_BLANK(s[*hi - 1])))
{
  size_t comma = femu_svc_find(s, at, len, 44U);
  size_t first = femu_svc_blank_end(s, at, comma);
  *lo = first;
  *hi = femu_svc_blank_start(s, first, comma);
  return comma;
}

/* The longest start of `s` that holds at most `most` characters and ends where one does. */
static inline size_t femu_storage_utf8_prefix(_array const uint8_t *s, size_t len, size_t most)
  _requires(len <= s._length)
  _ensures(return <= len && FEMU_STORAGE_STARTS(s, return) <= (_specint)most)
  _ensures(return < len ==> (FEMU_STORAGE_STARTS(s, return) == (_specint)most && s[return] / 64 != 2))
{
  size_t i = 0U;
  size_t count = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length && count <= most && count <= i)
    _invariant((_specint)count == FEMU_STORAGE_STARTS(s, i))
    _decreases(len - i)
  {
    _ghost_stmt(FemuStorageRequests.starts_step (reveal val_s) (SizeT.v $(i)));
    uint8_t c = s[i];
    if (c / 64U != 2U) {
      if (count == most) return i;
      count++;
    }
    i++;
  }
  return len;
}

/* `s` is `a` followed by `b`. */
static inline bool femu_storage_joined(_array const uint8_t *s, size_t len, _array const uint8_t *a, size_t a_len,
                                       _array const uint8_t *b, size_t b_len)
  _requires(len <= s._length && a_len <= a._length && b_len <= b._length)
  _ensures(return == ((_specint)len == (_specint)a_len + b_len && _forall(size_t j, j < a_len ==> s[j] == a[j]) &&
                      _forall(size_t j, j < b_len ==> s[a_len + j] == b[j])))
{
  if (a_len > len) return false;
  if (len - a_len != b_len) return false;
  if (!femu_svc_prefix(s, len, a, a_len)) return false;
  size_t i = 0U;
  while (i < b_len)
    _invariant(i <= b_len && len <= s._length && a_len <= a._length && b_len <= b._length)
    _invariant((_specint)len == (_specint)a_len + b_len)
    _invariant(_forall(size_t j, j < a_len ==> s[j] == a[j]))
    _invariant(_forall(size_t j, j < i ==> s[a_len + j] == b[j]))
    _decreases(b_len - i)
  {
    if (s[a_len + i] != b[i]) return false;
    i++;
  }
  return true;
}

/* An object path from `at`: a bucket, `/o`, and then nothing (1) or `/` and the object (2); 0 for any other.
 * `bucket_end` is where the bucket ends. */
static inline uint32_t femu_storage_bucket_path(_array const uint8_t *s, size_t at, size_t len, _out size_t *bucket_end)
  _requires(at <= len && len <= s._length)
  _ensures(at <= *bucket_end && *bucket_end <= len)
  _ensures(*bucket_end < len ==> s[*bucket_end] == 47)
  _ensures(_forall(size_t j, (at <= j && j < *bucket_end) ==> s[j] != 47))
  _ensures(return == ((*bucket_end > at && len - *bucket_end >= 2 && s[*bucket_end + 1] == 111)
                          ? (len - *bucket_end == 2 ? 1 : s[*bucket_end + 2] == 47 ? 2 : 0) : 0))
{
  size_t end = femu_svc_find(s, at, len, 47U);
  *bucket_end = end;
  if (end == at || len - end < 2U) return 0U;
  if (s[end + 1U] != 111U) return 0U;
  if (len - end == 2U) return 1U;
  return s[end + 2U] == 47U ? 2U : 0U;
}

/* A body against a signed `x-goog-content-length-range`: 0 within it, 1 no valid range, 2 too large, 3 too small. */
static inline uint32_t femu_storage_length_verdict(bool parsed, uint64_t least, uint64_t most, uint64_t length)
  _ensures(return == ((!parsed || least > most) ? 1 : length > most ? 2 : length < least ? 3 : 0))
{
  if (!parsed || least > most) return 1U;
  if (length > most) return 2U;
  return length < least ? 3U : 0U;
}

/* The capacity of an upload buffer that must hold `need` bytes: doubled from the current one (4096 for none) until it
 * holds them, at most `most`. */
static inline size_t femu_storage_upload_capacity(size_t cap, size_t need, size_t most)
  _requires(cap < need && need <= most && most >= 4096)
  _ensures(need <= return && return <= most && return >= cap)
  _ensures(return == most || (_specint)return < 2 * (_specint)need || (cap == 0 && return == 4096))
{
  size_t next = cap == 0U ? 4096U : cap;
  while (next < need)
    _invariant(next > 0 && next <= most && next >= cap && need <= most && most >= 4096)
    _invariant((_specint)next < 2 * (_specint)need || (cap == 0 && next == 4096))
    _decreases(most - next)
  {
    if (next > most / 2U) return most;
    next = next * 2U;
  }
  return next;
}

/* A `...Match` and a `...NotMatch` precondition on the same field. */
static inline bool femu_storage_guards_conflict(bool generation, bool generation_not, bool metageneration,
                                                bool metageneration_not)
  _ensures(return == ((generation && generation_not) || (metageneration && metageneration_not)))
{
  return (generation && generation_not) || (metageneration && metageneration_not);
}

/* How Rust's `{:?}` writes an ASCII character of a string: 0 itself, 1 after a backslash, 2 `\0`, 3 `\t`, 4 `\n`,
 * 5 `\r`, 6 as `\u{..}`. */
static inline uint32_t femu_storage_debug_class(uint8_t c)
  _ensures(return == ((c == 34 || c == 92) ? 1 : c == 0 ? 2 : c == 9 ? 3 : c == 10 ? 4 : c == 13 ? 5
                                                                        : (c < 32 || c == 127) ? 6 : 0))
{
  if (c == 34U || c == 92U) return 1U;
  if (c == 0U) return 2U;
  if (c == 9U) return 3U;
  if (c == 10U) return 4U;
  if (c == 13U) return 5U;
  return c < 32U || c == 127U ? 6U : 0U;
}

/* A name within a listing's `startOffset` (included) and `endOffset` (excluded), from its order against each. */
static inline bool femu_storage_in_offsets(bool has_start, int start_order, bool has_end, int end_order)
  _ensures(return == ((!has_start || start_order >= 0) && (!has_end || end_order < 0)))
{
  if (has_start && start_order < 0) return false;
  return !has_end || end_order < 0;
}

/* Whether a request needs the storage handler (with spilled bodies and attachments): 0 no, 1 yes, 2 when its object has
 * an attachment. Explicit generation selectors need the handler even for inline objects and invalid values.
 * Methods: 1 GET, 2 PATCH, 3 DELETE, 4 POST, 5 PUT, 0 any other. Paths are `st_path_kind_t`: 2 the
 * Firebase API, 3 a JSON API object, 4 an upload, 5 a download. `large`: bodies spill, or this one is over the limit. */
static inline uint32_t femu_storage_handler_kind(uint32_t method, uint32_t path, bool unnamed, bool large, bool selected)
  _ensures(return == ((method == 0 || method > 5) ? 0
                      : (method == 3 && path == 4 && unnamed) ? 1
                      : (method >= 4 && (path == 2 || (path == 4 && unnamed))) ? (large ? 1 : 0)
                      : unnamed ? 0
                      : (selected && (path == 3 || (path == 5 && method < 4))) ? 1
                      : (path == 3 || (method < 4 && (path == 2 || path == 5))) ? 2 : 0))
{
  if (method == 0U || method > 5U) return 0U;
  if (method == 3U && path == 4U && unnamed) return 1U;
  if (method >= 4U && (path == 2U || (path == 4U && unnamed))) return large ? 1U : 0U;
  if (unnamed) return 0U;
  if (path == 3U) return selected ? 1U : 2U;
  if (method < 4U && path == 5U && selected) return 1U;
  return method < 4U && (path == 2U || path == 5U) ? 2U : 0U;
}

/* The delimiter of a multipart body at `at` closes it: two dashes follow. */
static inline bool femu_storage_closing_delimiter(_array const uint8_t *s, size_t at, size_t len)
  _requires(at <= len && len <= s._length)
  _ensures(return == (len - at >= 2 && s[at] == 45 && s[at + 1] == 45))
{
  if (len - at < 2U) return false;
  return s[at] == 45U && s[at + 1U] == 45U;
}

#endif
