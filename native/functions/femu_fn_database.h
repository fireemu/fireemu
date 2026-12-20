#ifndef FEMU_FN_DATABASE_H
#define FEMU_FN_DATABASE_H

#include <stdbool.h>
#include <string.h>
#include "femu_fn_database_event.h"
#include "femu_fn_core_ident.h"

/* The first `*` of `pattern[0..n)`, or `n`. */
static inline size_t fn_database_star(_array const char *pattern, size_t n)
  _requires(n <= pattern._length)
  _ensures(return <= n && (return == n || pattern[return] == 42))
  _ensures(_forall(size_t k, k < return ==> pattern[k] != 42))
{
#if !defined(C2PULSE) && !defined(FEMU_SCALAR_SCANS)
  /* Same result as the loop below, which is what the proof covers. */
  const char *star = (const char *)memchr(pattern, '*', n);
  return star == NULL ? n : (size_t)(star - pattern);
#else
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= pattern._length)
    _invariant(_forall(size_t k, k < i ==> pattern[k] != 42))
    _decreases(n - i)
  {
    if (pattern[i] == 42) return i;
    i++;
  }
  return n;
#endif
}

/* Whether `a[at..at + n)` and `b[bt..bt + n)` are the same bytes. */
static inline bool fn_database_tail(_array const char *a, size_t at, _array const char *b, size_t bt, size_t n)
  _requires(at <= a._length && n <= a._length - at && bt <= b._length && n <= b._length - bt)
  _ensures(return == _forall(_specint k, (0 <= k && k < n) ==> a[at + k] == b[bt + k]))
{
#if !defined(C2PULSE) && !defined(FEMU_SCALAR_SCANS)
  /* Same result as the loop below, which is what the proof covers. */
  return memcmp(a + at, b + bt, n) == 0;
#else
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && at <= a._length && n <= a._length - at && bt <= b._length && n <= b._length - bt)
    _invariant(_forall(_specint k, (0 <= k && k < i) ==> a[at + k] == b[bt + k]))
    _decreases(n - i)
  {
    if (a[at + i] != b[bt + i]) return false;
    i++;
  }
  return true;
#endif
}

/* Whether `key[0..len)` matches `pattern[0..n)`, whose first star (if any) stands for any bytes, also none: without a
 * star the texts are equal; with one at `s` the key starts with the `s` bytes before it and ends with the bytes after
 * it, and the two parts do not overlap. */
static inline bool fn_database_glob(_array const char *pattern, size_t n, _array const char *key, size_t len)
  _requires(n <= pattern._length && len <= key._length)
  _ensures(_forall(size_t k, k < n ==> pattern[k] != 42) ==>
           return == (n == len && _forall(_specint k, (0 <= k && k < n) ==> pattern[k] == key[k])))
  _ensures(_forall(size_t s, (s < n && pattern[s] == 42 && _forall(size_t k, k < s ==> pattern[k] != 42)) ==>
                   return == (s <= len && n - s - 1 <= len - s &&
                              _forall(_specint k, (0 <= k && k < s) ==> pattern[k] == key[k]) &&
                              _forall(_specint k, (0 <= k && k < n - s - 1) ==> pattern[(s + 1) + k] == key[(len - (n - s - 1)) + k]))))
{
  size_t star = fn_database_star(pattern, n);
  if (star == n) {
    if (n != len) return false;
    return fn_database_tail(pattern, 0U, key, 0U, n);
  }
  size_t after = star + 1U;
  size_t suffix = n - after;
  if (!femu_fn_database_fits(len, star, suffix)) return false;
  if (!fn_database_tail(pattern, 0U, key, 0U, star)) return false;
  return fn_database_tail(pattern, after, key, len - suffix, suffix);
}

/* Whether `s[0..len)` is a literal or wildcard part of a Realtime Database pattern: not empty, without braces and with
 * at most one star. */
static inline bool fn_database_part(_array const char *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len > 0 && _forall(size_t k, k < len ==> (s[k] != 123 && s[k] != 125)) &&
                      _forall(size_t i, _forall(size_t j, (i < j && j < len) ==> !(s[i] == 42 && s[j] == 42)))))
{
  if (len == 0U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t k, k < i ==> s[k] != 123))
    _invariant(_forall(size_t k, k < i ==> s[k] != 125))
    _decreases(len - i)
  {
    if (s[i] == 123) return false;
    if (s[i] == 125) return false;
    i++;
  }
  size_t star = fn_database_star(s, len);
  if (star == len) return true;
  size_t at = star + 1U;
  while (at < len)
    _invariant(star < at && at <= len && len <= s._length && s[star] == 42)
    _invariant(_forall(size_t k, k < len ==> s[k] != 123))
    _invariant(_forall(size_t k, k < len ==> s[k] != 125))
    _invariant(_forall(size_t k, k < star ==> s[k] != 42))
    _invariant(_forall(size_t k, (star < k && k < at) ==> s[k] != 42))
    _decreases(len - at)
  {
    if (s[at] == 42) return false;
    at++;
  }
  return true;
}

#ifndef C2PULSE
static inline bool fn_database_pattern(const char *ref) {
  const char *names[32];
  size_t lengths[32] = {0}, count = 0, depth = 0;
  while (*ref == '/') ref++;
  while (*ref) {
    if (++depth > 32) return false;
    size_t n = strcspn(ref, "/");
    const char *next = ref + n;
    if (ref[0] == '{') {
      ref++;
      size_t len = femu_fn_database_capture((const uint8_t *)ref, n - 1U);
      if (!len) return false;
      for (size_t i = 0; i < count; i++)
        if (lengths[i] == len && !memcmp(names[i], ref, len)) return false;
      names[count] = ref;
      lengths[count++] = len;
      if (ref[len] == '=') {
        ref += len + 1;
        n = (size_t)(next - 1 - ref);
      } else {
        ref = "*";
        n = 1;
      }
    }
    if (!fn_database_part(ref, n)) return false;
    ref = *next ? next + 1 : next;
  }
  return true;
}
#endif
#endif
