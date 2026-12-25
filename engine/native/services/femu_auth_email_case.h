#ifndef FEMU_AUTH_EMAIL_CASE_H
#define FEMU_AUTH_EMAIL_CASE_H

#include "femu_slice.h"

/* The Rust probe checks the maximum expansion for each scalar. Reserve the index prefix
 * and at most one additional byte per two input bytes, returning zero on overflow. */
static inline size_t femu_auth_email_capacity(size_t length, bool ascii, size_t limit)
  _requires(limit >= 6)
  _ensures(return == 0 || (return <= limit && return >= length + 6))
  _ensures(ascii ==> ((return == 0) == (length > limit - 6)))
  _ensures(!ascii ==> ((return == 0) == (length + length / 2 > limit - 6)))
  _ensures(return != 0 && ascii ==> return == length + 6)
  _ensures(return != 0 && !ascii ==> return == length + length / 2 + 6)
{
  size_t extra = ascii ? 0U : length / 2U;
  if (length > limit - 6U || extra > limit - 6U - length) return 0U;
  return 6U + length + extra;
}

/* Locate the first inclusive upper bound at or above this UTF-8 key. */
static inline uint32_t femu_auth_email_bound(_array const uint32_t *ends, uint32_t count, uint32_t key)
  _requires(ends._length == count)
  _requires(_forall(uint32_t i, _forall(uint32_t j, (i < j && j < count) ==> ends[i] <= ends[j])))
  _ensures(return <= count)
  _ensures(_forall(uint32_t k, k < return ==> ends[k] < key))
  _ensures(_forall(uint32_t k, (return <= k && k < count) ==> ends[k] >= key))
{
  uint32_t lo = 0U, hi = count;
  while (lo < hi)
    _invariant(lo <= hi && hi <= count && ends._length == count)
    _invariant(_forall(uint32_t k, k < lo ==> ends[k] < key))
    _invariant(_forall(uint32_t k, (hi <= k && k < count) ==> ends[k] >= key))
    _decreases(hi - lo)
  {
    uint32_t mid = lo + (hi - lo) / 2U;
    _assert(lo <= mid && mid < hi);
    if (ends[mid] < key) {
      _assert(_forall(uint32_t k, k <= mid ==> ends[k] < key));
      lo = mid + 1U;
    } else {
      _assert(_forall(uint32_t k, (mid <= k && k < count) ==> ends[k] >= key));
      hi = mid;
    }
  }
  return lo;
}

#define FEMU_EMAIL_CASED 1U
#define FEMU_EMAIL_IGNORED 2U

static inline bool femu_auth_email_context(bool previous, uint8_t role)
  _ensures(return == (role == 1 || (role == 2 && previous)))
{
  if (role == FEMU_EMAIL_IGNORED) return previous;
  return role == FEMU_EMAIL_CASED;
}

static inline bool femu_auth_email_final_sigma(bool before, bool after)
  _ensures(return == (before && !after))
{
  return before && !after;
}

#ifndef C2PULSE
#include "femu_auth_extra_scan.h"

typedef struct {
  uint32_t first;
  uint8_t role;
  uint8_t length;
  uint8_t lower[4];
} femu_email_entry_t;

#include "femu_auth_email_table.h"

#define FEMU_EMAIL_COUNT (sizeof(femu_email_ends) / sizeof(femu_email_ends[0]))
_Static_assert(FEMU_EMAIL_COUNT == sizeof(femu_email_entries) / sizeof(femu_email_entries[0]), "email table size");

/* UTF-8 preserves scalar order. Search on the encoded bytes and copy replacements directly. */
static inline const femu_email_entry_t *femu_email_entry(femu_slice_t input, size_t at, size_t *width) {
  if (input.ptr[at] < 128U) {
    *width = 1U;
    return &femu_email_entries[input.ptr[at]];
  }
  *width = femu_utf8_step(input.ptr, input.len, at);
  uint32_t key = femu_auth_email_key_bytes(input.ptr + at, *width);
  uint32_t i = femu_auth_email_bound(femu_email_ends, FEMU_EMAIL_COUNT, key);
  uint32_t first = i < FEMU_EMAIL_COUNT ? femu_email_entries[i].first : 0U;
  return femu_auth_email_in_range(i, FEMU_EMAIL_COUNT, first, key) ? &femu_email_entries[i] : NULL;
}

/* Each ignored run is scanned ahead at most once, as another sigma ends the run. */
static inline bool femu_email_followed_by_cased(femu_slice_t input, size_t at) {
  while (at < input.len) {
    size_t width;
    const femu_email_entry_t *entry = femu_email_entry(input, at, &width);
    uint8_t role = femu_auth_email_look(width, entry != NULL ? entry->role : 0U);
    if (role != FEMU_EMAIL_IGNORED) return role == FEMU_EMAIL_CASED;
    at += width;
  }
  return false;
}

typedef struct {
  femu_slice_t input;
  size_t at;
  bool cased;
  femu_slice_t pending;
} femu_email_cursor_t;

/* The iterator emits a byte, 256 at end of input, or 257 on invalid UTF-8. It compares
 * expansions such as U+0130 with an equivalent sequence of two input scalars. */
static inline uint32_t femu_email_next(femu_email_cursor_t *cursor) {
  if (cursor->pending.len == 0U) {
    size_t at = cursor->at, width;
    if (at == cursor->input.len) return 256U;
    const femu_email_entry_t *entry = femu_email_entry(cursor->input, at, &width);
    if (width == 0U) return 257U;
    cursor->at += width;
    uint32_t first = entry != NULL ? entry->first : 0U;
    bool final = first == 0xCEA3U && femu_auth_email_final_sigma(cursor->cased, femu_email_followed_by_cased(cursor->input, cursor->at));
    uint8_t form = femu_auth_email_form(first, entry != NULL ? entry->length : 0U, final);
    if (form == FEMU_EMAIL_FINAL) {
      cursor->pending = femu_slice_from_cstr("\xCF\x82");
    } else if (form == FEMU_EMAIL_LOWER) {
      cursor->pending = femu_slice_from_bytes(entry->lower, entry->length);
    } else {
      cursor->pending = femu_slice_from_bytes(cursor->input.ptr + at, width);
    }
    cursor->cased = femu_auth_email_context(cursor->cased, entry == NULL ? 0U : entry->role);
  }
  cursor->pending.len--;
  return *cursor->pending.ptr++;
}

static inline bool femu_auth_email_equal(femu_slice_t left, femu_slice_t right) {
  femu_email_cursor_t a = {.input = left}, b = {.input = right};
  for (;;) {
    uint32_t x = femu_email_next(&a);
    uint8_t result = femu_auth_email_step(x, femu_email_next(&b));
    if (result != FEMU_EMAIL_CONTINUE) return result == FEMU_EMAIL_SAME;
  }
}

#endif
#endif
