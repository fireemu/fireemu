#ifndef FEMU_SCOPE_KEYS_H
#define FEMU_SCOPE_KEYS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"

#define FEMU_SCOPE_PROJECTS(s) ((s)[0] == 112 && (s)[1] == 114 && (s)[2] == 111 && (s)[3] == 106 && (s)[4] == 101 && (s)[5] == 99 && (s)[6] == 116 && (s)[7] == 115 && (s)[8] == 47)

/* The first component of a Firestore key is exactly "projects". */
static inline bool femu_scope_project_prefix(_array const uint8_t *key, size_t len)
  _requires(len <= key._length)
  _ensures(return == (len >= 9 && FEMU_SCOPE_PROJECTS(key)))
{
  if (len < 9U) return false;
  return key[0] == 112U && key[1] == 114U && key[2] == 111U && key[3] == 106U && key[4] == 101U &&
         key[5] == 99U && key[6] == 116U && key[7] == 115U && key[8] == 47U;
}

/* Firestore requires a slash after the project. Storage takes a nonempty bucket, even at the end. */
static inline bool femu_scope_owner(_array const uint8_t *key, size_t len, bool firestore, _out size_t *start, _out size_t *end)
  _requires(len <= key._length)
  _ensures(*start <= *end && *end <= len)
  _ensures(firestore ==> (*start == 9) == (len >= 9 && FEMU_SCOPE_PROJECTS(key)))
  _ensures(!firestore && *start == 0 ==> _forall(size_t j, j < len ==> key[j] != 47))
  _ensures(*start > 0 ==> key[*start - 1] == 47)
  _ensures(!firestore && *start > 0 ==> _forall(size_t j, j + 1 < *start ==> key[j] != 47))
  _ensures(*start > 0 && *end < len ==> key[*end] == 47)
  _ensures(_forall(size_t j, (*start <= j && j < *end) ==> key[j] != 47))
  _ensures(return == (*start > 0 && (firestore ? *end < len : *start < *end)))
{
  *start = 0U;
  *end = 0U;
  size_t lo;
  if (firestore) {
    if (!femu_scope_project_prefix(key, len)) return false;
    lo = 9U;
  } else {
    size_t slash = femu_svc_find(key, 0U, len, 47U);
    if (slash == len) return false;
    lo = slash + 1U;
  }
  size_t hi = femu_svc_find(key, lo, len, 47U);
  *start = lo;
  *end = hi;
  return firestore ? hi < len : hi > lo;
}

/* For a single Firestore project, scan from "projects/<project>/" up to "projects/<project>0". */
static inline size_t femu_scope_range(bool firestore, size_t project, _out size_t *separator)
  _ensures((return > 0) == (firestore && project > 0 && project <= 63))
  _ensures(return == 0 ==> *separator == 0)
  _ensures(return > 0 ==> (*separator == 9 + project && return == *separator + 1 && return <= 73))
{
  if (!firestore || project == 0U || project > 63U) {
    *separator = 0U;
    return 0U;
  }
  *separator = project + 9U;
  return project + 10U;
}

/* A callback appends one slice. The caller supplies the largest representable slice count. */
static inline bool femu_scope_reserve(size_t used, size_t capacity, size_t limit, _out size_t *next)
  _requires(used <= capacity && capacity <= limit)
  _ensures(return == (used < capacity || (capacity == 0 ? limit >= 64 : 2 * (_specint)capacity <= (_specint)limit)))
  _ensures(return ==> (used < *next && *next <= limit))
  _ensures(!return ==> *next == 0)
  _ensures(return ==> (_specint)*next == (used < capacity ? (_specint)capacity : capacity == 0 ? 64 : 2 * (_specint)capacity))
{
  if (used < capacity) {
    *next = capacity;
    return true;
  }
  *next = 0U;
  if (capacity == 0U) {
    if (limit < 64U) return false;
    *next = 64U;
    return true;
  }
  if (capacity > limit - capacity) return false;
  *next = capacity + capacity;
  return true;
}

#define FEMU_SCOPE_PROVIDER(s) (((s)[0] == 111 && (s)[1] == 105 && (s)[2] == 100 && (s)[3] == 99) || ((s)[0] == 100 && (s)[1] == 105 && (s)[2] == 100 && (s)[3] == 112) || ((s)[0] == 115 && (s)[1] == 97 && (s)[2] == 109 && (s)[3] == 108))
#define FEMU_SCOPE_SEQ(s) ((s)[4] == 115 && (s)[5] == 101 && (s)[6] == 113)
#define FEMU_SCOPE_CFG(s) ((s)[0] == 99 && (s)[1] == 102 && (s)[2] == 103 && (s)[3] == 47)
#define FEMU_SCOPE_MFA(s) ((s)[4] == 109 && (s)[5] == 102 && (s)[6] == 97)

/* The prefixes oidc/, didp/ and saml/ and their exact sequence counters describe live provider settings. */
static inline bool femu_scope_provider(_array const uint8_t *key, size_t len)
  _requires(len <= key._length)
  _ensures(return == (len >= 5 && FEMU_SCOPE_PROVIDER(key) && (key[4] == 47 || (len == 7 && FEMU_SCOPE_SEQ(key)))))
{
  if (len < 5U) return false;
  if (key[4] != 47U && (len != 7U || key[4] != 115U || key[5] != 101U || key[6] != 113U)) return false;
  return (key[0] == 111U && key[1] == 105U && key[2] == 100U && key[3] == 99U) ||
         (key[0] == 100U && key[1] == 105U && key[2] == 100U && key[3] == 112U) ||
         (key[0] == 115U && key[1] == 97U && key[2] == 109U && key[3] == 108U);
}

/* Reset drops accounts, tokens, codes and tenants. Only a declared seed overrides cfg/mfa. */
static inline bool femu_scope_keep_auth(_array const uint8_t *key, size_t len, bool unset)
  _requires(len <= key._length)
  _ensures(return == ((len >= 4 && FEMU_SCOPE_CFG(key) && (len != 7 || !FEMU_SCOPE_MFA(key) || unset)) ||
                     (len >= 5 && FEMU_SCOPE_PROVIDER(key) && (key[4] == 47 || (len == 7 && FEMU_SCOPE_SEQ(key))))))
{
  if (len < 4U) return false;
  if (key[0] == 99U && key[1] == 102U && key[2] == 103U && key[3] == 47U) {
    if (len == 7U && key[4] == 109U && key[5] == 102U && key[6] == 97U) return unset;
    return true;
  }
  return femu_scope_provider(key, len);
}

#endif
