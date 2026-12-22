#ifndef FEMU_CLI_CONFIG_SCAN_H
#define FEMU_CLI_CONFIG_SCAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Return the first delimiter in [start, len), or the end of the bounded input. */
static inline size_t cli_config_end(_array const char *text, size_t len, size_t start, char delimiter)
  _requires(start <= len && len <= text._length)
  _ensures(start <= return && return <= len)
  _ensures(return < len ==> text[return] == delimiter)
  _ensures(_forall(size_t k, (start <= k && k < return) ==> text[k] != delimiter))
{
  size_t i = start;
  while (i < len)
    _invariant(start <= i && i <= len && len <= text._length)
    _invariant(_forall(size_t k, (start <= k && k < i) ==> text[k] != delimiter))
    _decreases(len - i)
  {
    if (text[i] == delimiter) return i;
    i++;
  }
  return i;
}

static inline bool cli_config_prefix(_array const char *prefix, size_t n, _array const char *key, size_t len)
  _requires(n <= prefix._length && len <= key._length)
  _ensures(return == (n <= len && _forall(size_t k, (k < n && k < len) ==> prefix[k] == key[k])))
{
  if (n > len) return false;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= len && len <= key._length && n <= prefix._length)
    _invariant(_forall(size_t k, k < i ==> prefix[k] == key[k]))
    _decreases(n - i)
  {
    if (prefix[i] != key[i]) return false;
    i++;
  }
  return true;
}

/* A trailing .* retains the dot in the required prefix. An unsuffixed entry must match the entire key. */
#define CLI_ALLOW_WILDCARD(entry, n) (n >= 2 && entry[n - 2] == 46 && entry[n - 1] == 42)
static inline bool covers(_array const char *entry, size_t n, _array const char *key, size_t len)
  _requires(n <= entry._length && len <= key._length)
  _ensures(CLI_ALLOW_WILDCARD(entry, n) ==> (return == (n - 1 <= len && _forall(size_t k, (k < n - 1 && k < len) ==> entry[k] == key[k]))))
  _ensures(!CLI_ALLOW_WILDCARD(entry, n) ==> (return == (n == len && _forall(size_t k, (k < n && k < len) ==> entry[k] == key[k]))))
{
  if (n >= 2U && entry[n - 2U] == '.' && entry[n - 1U] == '*')
    return cli_config_prefix(entry, n - 1U, key, len);
  return n == len && cli_config_prefix(entry, n, key, len);
}

/* JSON member names may contain zero bytes. Compare the full slice against exactly one schema component. */
static inline bool cli_config_component(_array const uint8_t *child, size_t n, _array const uint8_t *name, size_t len)
  _requires(n <= child._length && len <= name._length)
  _ensures(return == (n == len && _forall(size_t k, (k < n && k < len) ==> child[k] == name[k])))
{
  if (n != len) return false;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n == len && n <= child._length && len <= name._length)
    _invariant(_forall(size_t k, k < i ==> child[k] == name[k]))
    _decreases(n - i)
  {
    if (child[i] != name[i]) return false;
    i++;
  }
  return true;
}

static inline size_t cli_allow_bom(_array const uint8_t *data, size_t len)
  _requires(len <= data._length)
  _ensures(return == (len >= 3 && data[0] == 239 && data[1] == 187 && data[2] == 191 ? 3 : 0))
  _ensures(return <= len)
{
  return len >= 3U && data[0] == 0xefU && data[1] == 0xbbU && data[2] == 0xbfU ? 3U : 0U;
}

/* Return the next line's start and expose the content up to the first comment, newline or end of file. */
static inline size_t cli_allow_line(_array const char *data, size_t len, size_t start, _out size_t *content)
  _requires(start < len && len <= data._length)
  _ensures(start < return && return <= len && start <= *content && *content <= return)
  _ensures(*content < len ==> data[*content] == 35 || data[*content] == 10)
  _ensures(return < len ==> data[return - 1] == 10)
  _ensures(_forall(size_t k, (start <= k && k < return - 1) ==> data[k] != 10))
  _ensures(_forall(size_t k, (start <= k && k < *content) ==> data[k] != 35 && data[k] != 10))
{
  size_t end = cli_config_end(data, len, start, '\n');
  *content = cli_config_end(data, end, start, '#');
  return end < len ? end + 1U : len;
}

static inline size_t cli_schema_basename(_array const char *path, size_t len)
  _requires(len <= path._length)
  _ensures(return <= len)
  _ensures(return > 0 ==> path[return - 1] == 47)
  _ensures(_forall(size_t k, (return <= k && k < len) ==> path[k] != 47))
{
  size_t start = len;
  while (start > 0U)
    _invariant(start <= len && len <= path._length)
    _invariant(_forall(size_t k, (start <= k && k < len) ==> path[k] != 47))
    _decreases(start)
  {
    if (path[start - 1U] == '/') return start;
    start--;
  }
  return start;
}

/* Copy the reversed seconds into the duration buffer while preserving space for the fractional suffix. */
static inline size_t cli_duration_digits(_array const char *reverse, size_t count, _array char *out, size_t cap)
  _requires(count <= reverse._length && count <= cap && cap <= out._length)
  _ensures(return == count && return <= cap && out._length == _old(out._length))
  _ensures(_forall(size_t k, k < count ==> out[k] == reverse[count - k - 1]))
  _ensures(_forall(size_t k, (count <= k && k < out._length) ==> out[k] == _old(out[k])))
{
  (void)cap;
  size_t i = 0U;
  while (i < count)
    _invariant(i <= count && count <= reverse._length && count <= cap && cap <= out._length)
    _invariant(out._length == _old(out._length))
    _invariant(_forall(size_t k, k < i ==> out[k] == reverse[count - k - 1]))
    _invariant(_forall(size_t k, (i <= k && k < out._length) ==> out[k] == _old(out[k])))
    _decreases(count - i)
  {
    out[i] = reverse[count - i - 1U];
    i++;
  }
  return i;
}

#endif
