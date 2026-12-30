#ifndef FEMU_RTDB_REST_ROUTE_H
#define FEMU_RTDB_REST_ROUTE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

static inline bool rest_publish_rules(bool dry_run, bool accepted)
  _ensures(return == (accepted && !dry_run))
{
  return accepted && !dry_run;
}

static inline bool rest_query_override(bool post, bool header)
  _ensures(return == (post && !header))
{
  return post && !header;
}

static inline int rest_effective_method(bool override, int operation)
  _ensures(return == (override && operation != 2 && operation != 4 && operation != 5 ? 0 : operation))
{
  if (override && operation != 2 && operation != 4 && operation != 5) return 0;
  return operation;
}

static inline bool rest_patch_etag(int method, bool etag)
  _ensures(return == (method == 2 && etag))
{
  return method == 2 && etag;
}

/* Normalize just the ASCII letters of the method, including an override supplied by a header. */
#define FEMU_RTDB_METHOD_BYTE(c) ((c) >= 97 && (c) <= 122 ? (c) - 32 : (c))
static inline void rest_method_upper(_array const uint8_t *input, size_t len, _array uint8_t *out)
  _requires(len <= input._length && len <= out._length)
  _ensures(out._length == _old(out._length))
  _ensures(_forall(size_t k, k < len ==> out[k] == FEMU_RTDB_METHOD_BYTE(input[k])))
  _ensures(_forall(size_t k, (len <= k && k < out._length) ==> out[k] == _old(out[k])))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= input._length && len <= out._length && out._length == _old(out._length))
    _invariant(_forall(size_t k, k < i ==> out[k] == FEMU_RTDB_METHOD_BYTE(input[k])))
    _invariant(_forall(size_t k, (i <= k && k < out._length) ==> out[k] == _old(out[k])))
    _decreases(len - i)
  {
    uint8_t c = input[i];
    out[i] = c >= 'a' && c <= 'z' ? (uint8_t)(c - 32U) : c;
    i++;
  }
}
#undef FEMU_RTDB_METHOD_BYTE

/* Keep the request method classification consistent across conditional checks and final dispatch. */
static inline int rest_method(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n == 3 && s[0] == 71 && s[1] == 69 && s[2] == 84 ? 1 :
                     (n == 3 && s[0] == 80 && s[1] == 85 && s[2] == 84 ? 2 :
                     (n == 4 && s[0] == 80 && s[1] == 79 && s[2] == 83 && s[3] == 84 ? 3 :
                     (n == 5 && s[0] == 80 && s[1] == 65 && s[2] == 84 && s[3] == 67 && s[4] == 72 ? 4 :
                     (n == 6 && s[0] == 68 && s[1] == 69 && s[2] == 76 && s[3] == 69 && s[4] == 84 && s[5] == 69 ? 5 :
                     (n == 7 && s[0] == 79 && s[1] == 80 && s[2] == 84 && s[3] == 73 && s[4] == 79 && s[5] == 78 && s[6] == 83 ? 6 : 0)))))))
{
  if (n == 3U && s[0] == 'G' && s[1] == 'E' && s[2] == 'T') return 1;
  if (n == 3U && s[0] == 'P' && s[1] == 'U' && s[2] == 'T') return 2;
  if (n == 4U && s[0] == 'P' && s[1] == 'O' && s[2] == 'S' && s[3] == 'T') return 3;
  if (n == 5U && s[0] == 'P' && s[1] == 'A' && s[2] == 'T' && s[3] == 'C' && s[4] == 'H') return 4;
  if (n == 6U && s[0] == 'D' && s[1] == 'E' && s[2] == 'L' && s[3] == 'E' && s[4] == 'T' && s[5] == 'E') return 5;
  if (n == 7U && s[0] == 'O' && s[1] == 'P' && s[2] == 'T' && s[3] == 'I' && s[4] == 'O' && s[5] == 'N' && s[6] == 'S') return 6;
  return 0;
}

/* Refuse unsupported conditional headers in request order, then prefer If-Match if both are accepted. */
static inline int rest_condition(int method, bool match, bool none)
  _ensures(return == (match && (method == 1 || method == 3 || method == 4) ? -1 :
                      (none && (method == 5 || method == 3 || method == 4) ? -2 : (match ? 1 : (none ? 2 : 0)))))
{
  if (match && (method == 1 || method == 3 || method == 4)) return -1;
  if (none && (method == 5 || method == 3 || method == 4)) return -2;
  if (match) return 1;
  return none ? 2 : 0;
}

/* The source buffer must contain every byte reported by snprintf, plus the terminating NUL. */
static inline uint64_t rest_diagnostic_size(int written, uint64_t capacity)
  _ensures(return <= capacity)
  _ensures((_specint)return == (written > 0 && (_specint)written < capacity ? (_specint)written + 1 : 0))
{
  if (written <= 0 || (uint64_t)written >= capacity) return 0U;
  return (uint64_t)written + 1U;
}

/* If-None-Match with PUT is the exception to the silent-response restriction. Check it before write/query conflicts. */
static inline int rest_parameter_conflict(bool writing, bool put, bool match, bool none, bool silent, bool shallow, bool query)
  _ensures(return == ((match || none) && ((silent && !(put && none)) || (!writing && (shallow || query))) ? 1 :
                      (writing && query ? 2 : 0)))
{
  bool refused = silent && !(put && none);
  if ((match || none) && (refused || (!writing && (shallow || query)))) return 1;
  return writing && query ? 2 : 0;
}

/* A stream with ordering alone is checked and served like an unfiltered stream. */
static inline bool rest_keep_query(bool streaming, bool start, bool end, bool limited)
  _ensures(return == (!streaming || start || end || limited))
{
  return !streaming || start || end || limited;
}

static inline uint32_t rest_read_kind(bool streaming, bool shallow)
  _ensures(return == (streaming ? 1 : (shallow ? 2 : 0)))
{
  if (streaming) return 1U;
  return shallow ? 2U : 0U;
}

/* Check the rules route for remote peers before considering malformed target escapes. */
static inline int rest_entry(bool remote, bool settings, bool escaped)
  _ensures(return == (remote && settings ? 403 : (escaped ? 0 : 400)))
{
  if (remote && settings) return 403;
  return escaped ? 0 : 400;
}

/* Count header occurrences, including duplicates, without exceeding the number of entries visited. */
static inline size_t rest_authorizations(size_t prior, size_t i, size_t count, bool matches)
  _requires(prior <= i && i < count)
  _ensures(return == (matches ? prior + 1 : prior) && return <= i + 1 && return <= count)
{
  (void)i;
  (void)count;
  return matches ? prior + 1U : prior;
}

#endif
