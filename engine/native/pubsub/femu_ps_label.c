#include "femu_ps_label.h"

/* --- C-with-PAL kernel (scripts/verify-pal.sh) --- */

bool femu_ps_ranges_contain(_array const uint32_t *first, _array const uint32_t *last, uint32_t n, uint32_t scalar)
{
  uint32_t lo = 0U;
  uint32_t hi = n;
  while (lo < hi)
    _invariant(lo <= hi && hi <= n && n <= first._length && n <= last._length)
    _invariant(FEMU_PS_ORDERED_RANGES(first, last, n) ==> _forall(uint32_t j, j < lo ==> last[j] < scalar))
    _invariant(FEMU_PS_ORDERED_RANGES(first, last, n) ==> _forall(uint32_t j, hi <= j && j < n ==> scalar < first[j]))
    _decreases(hi - lo)
  {
    uint32_t mid = lo + (hi - lo) / 2U;
    if (last[mid] < scalar) {
      lo = mid + 1U;
    } else if (first[mid] > scalar) {
      hi = mid;
    } else {
      return true;
    }
  }
  return false;
}

#ifndef C2PULSE

#include "femu_ps_core_rules.h"

bool femu_ps_is_lowercase_or_other_letter(uint32_t scalar) {
  return femu_ps_ranges_contain(femu_ps_letter_first, femu_ps_letter_last, femu_ps_letter_count, scalar);
}

bool femu_ps_is_lowercase_other_letter_or_number(uint32_t scalar) {
  return femu_ps_ranges_contain(femu_ps_letter_or_number_first, femu_ps_letter_or_number_last,
                                femu_ps_letter_or_number_count, scalar);
}

bool femu_ps_is_label_value_char(uint32_t scalar) {
  return femu_ps_label_value_char(scalar, false) || femu_ps_is_lowercase_other_letter_or_number(scalar);
}

static const char kInvalidPrefix[] =
    "You have passed an invalid argument to the service (argument=Invalid labels: Invalid field \"labels";

/* Number of scalars in valid UTF-8. */
static size_t scalar_count(femu_slice_t s) { return femu_ps_scalar_count(s.ptr, s.len); }

bool femu_ps_label_validate(femu_slice_t key, femu_slice_t value, femu_ps_error_t *err) {
  if (!femu_utf8_validate(key.ptr, key.len) || !femu_utf8_validate(value.ptr, value.len)) {
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "label is not valid UTF-8");
  }
  femu_ps_buf_t b;
  femu_ps_buf_init(&b);
  size_t first_len = 0U;
  uint32_t first = key.len > 0U ? femu_ps_utf8_scalar_at(key.ptr, key.len, 0U, &first_len) : 0U;
  if (key.len == 0U || !femu_ps_is_lowercase_or_other_letter(first)) {
    femu_ps_buf_str(&b, kInvalidPrefix);
    femu_ps_buf_str(&b, "\"; key \"");
    femu_ps_buf_slice(&b, key);
    femu_ps_buf_str(&b, "\" does not conform to regular expression \"[\\p{Ll}\\p{Lo}][\\p{Ll}\\p{Lo}\\p{N}_-]{0,62}\"; "
                        "first character \"");
    femu_ps_buf_bytes(&b, key.ptr, first_len);
    femu_ps_buf_str(&b, "\" is not a non-uppercased letter (Unicode character class Ll or Lo)).");
    return femu_ps_fail_buf(err, FEMU_PS_INVALID_ARGUMENT, &b);
  }
  size_t key_chars = scalar_count(key);
  if (key_chars > FEMU_PS_LABEL_MAX_CHARS) {
    femu_ps_buf_str(&b, kInvalidPrefix);
    femu_ps_buf_str(&b, "\"; key \"");
    femu_ps_buf_slice(&b, key);
    femu_ps_buf_str(&b, "\" exceeds maximum character length 63 with a length of ");
    femu_ps_buf_u64(&b, (uint64_t)key_chars);
    femu_ps_buf_str(&b, ").");
    return femu_ps_fail_buf(err, FEMU_PS_INVALID_ARGUMENT, &b);
  }
  for (size_t at = 0U; at < key.len;) {
    size_t step = 0U;
    uint32_t c = femu_ps_utf8_scalar_at(key.ptr, key.len, at, &step);
    if (!femu_ps_is_label_value_char(c)) {
      femu_ps_buf_str(&b, "Invalid label key: ");
      femu_ps_buf_slice(&b, key);
      femu_ps_buf_str(&b, ".");
      return femu_ps_fail_buf(err, FEMU_PS_INVALID_ARGUMENT, &b);
    }
    at += step;
  }
  size_t value_chars = scalar_count(value);
  if (value_chars > FEMU_PS_LABEL_MAX_CHARS) {
    femu_ps_buf_str(&b, kInvalidPrefix);
    femu_ps_buf_str(&b, ".");
    femu_ps_buf_slice(&b, key);
    femu_ps_buf_str(&b, "\"; value \"");
    femu_ps_buf_slice(&b, value);
    femu_ps_buf_str(&b, "\" exceeds maximum value length 63 with a length of ");
    femu_ps_buf_u64(&b, (uint64_t)value_chars);
    femu_ps_buf_str(&b, ").");
    return femu_ps_fail_buf(err, FEMU_PS_INVALID_ARGUMENT, &b);
  }
  size_t position = 0U;
  for (size_t at = 0U; at < value.len; position++) {
    size_t step = 0U;
    uint32_t c = femu_ps_utf8_scalar_at(value.ptr, value.len, at, &step);
    if (!femu_ps_is_label_value_char(c)) {
      femu_ps_buf_str(&b, kInvalidPrefix);
      femu_ps_buf_str(&b, ".");
      femu_ps_buf_slice(&b, key);
      femu_ps_buf_str(&b, "\"; value \"");
      femu_ps_buf_slice(&b, value);
      femu_ps_buf_str(&b, "\" does not conform to regular expression \"[\\p{Ll}\\p{Lo}\\p{N}_-]{0,63}\"; character \"");
      femu_ps_buf_bytes(&b, value.ptr + at, step);
      femu_ps_buf_str(&b, "\" at position ");
      femu_ps_buf_u64(&b, (uint64_t)position);
      femu_ps_buf_str(&b, " is not a non-uppercased letter (Unicode character class Ll or Lo), digit, hyphen, or "
                          "underscore).");
      return femu_ps_fail_buf(err, FEMU_PS_INVALID_ARGUMENT, &b);
    }
    at += step;
  }
  return true;
}

bool femu_ps_label_admit(const femu_ps_options_t *opts, femu_slice_t key, femu_slice_t value, femu_ps_error_t *err) {
  if (!opts->enforce_labels) {
    return true;
  }
  return femu_ps_label_validate(key, value, err);
}

#endif /* !C2PULSE */
