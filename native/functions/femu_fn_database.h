#ifndef FEMU_FN_DATABASE_H
#define FEMU_FN_DATABASE_H

#include <stdbool.h>
#include <string.h>
#include "femu_fn_database_event.h"

/* A single star may consume zero bytes, but its two anchors cannot overlap. */
static inline bool fn_database_glob(const char *pattern, size_t n, const char *key, size_t len) {
  const char *star = memchr(pattern, '*', n);
  if (!star) return n == len && !memcmp(pattern, key, n);
  size_t prefix = (size_t)(star - pattern), suffix = n - prefix - 1;
  return femu_fn_database_fits(len, prefix, suffix) && !memcmp(pattern, key, prefix) && !memcmp(star + 1, key + len - suffix, suffix);
}

static inline bool fn_database_pattern(const char *ref) {
  const char *names[32];
  size_t lengths[32] = {0}, count = 0, depth = 0;
  while (*ref == '/') ref++;
  while (*ref) {
    if (++depth > 32) return false;
    size_t n = strcspn(ref, "/");
    const char *next = ref + n;
    if (ref[0] == '{') {
      if (ref[n - 1] != '}') return false;
      ref++;
      size_t len = strspn(ref, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_");
      if (!len || (ref[len] != '=' && ref + len != next - 1)) return false;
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
    if (!n || memchr(ref, '{', n) || memchr(ref, '}', n)) return false;
    const char *star = memchr(ref, '*', n);
    if (star && memchr(star + 1, '*', n - (size_t)(star - ref) - 1)) return false;
    ref = *next ? next + 1 : next;
  }
  return true;
}
#endif
