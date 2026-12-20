#include "femu_rtdb_path.h"
#include "femu_rtdb_bytes.h"

#include "femu_rtdb_key.h"
#include "femu_rtdb_path_scan.h"

/* --- C-with-PAL verified kernel --- */

uint64_t femu_rtdb_path_joined_bytes(uint64_t key_bytes, uint64_t depth)
  _requires(key_bytes <= 4294967296 && depth <= 4294967296)
  _ensures(depth == 0 ==> return == key_bytes)
  _ensures(depth > 0 ==> return == key_bytes + depth - 1)
{
  if (depth == 0U) {
    return key_bytes;
  }
  return key_bytes + depth - 1U;
}

uint32_t femu_rtdb_path_suffix_offset(uint16_t prefix_bytes)
  _ensures(prefix_bytes == 0 ==> return == 0)
  _ensures(prefix_bytes > 0 ==> return == prefix_bytes + 1)
{
  return prefix_bytes == 0U ? 0U : (uint32_t)prefix_bytes + 1U;
}

/* The next non-empty segment of `text` at or after `*at`: it starts at `*start` and is `*seg_len` bytes long, and
 * `*at` moves past it; false, with `*at` at the end and the others untouched, when only slashes are left. */
static bool next_segment(_array const uint8_t *text, size_t len, size_t *at, size_t *start, size_t *seg_len)
  _requires(text._length == len && *at <= len)
  _ensures(return ==> (_old(*at) <= *start && *start < len && text[*start] != 47 && *seg_len >= 1 &&
                       *at == *start + *seg_len && *at <= len))
  _ensures(return ==> _forall(size_t k, (_old(*at) <= k && k < *start) ==> text[k] == 47))
  _ensures(return ==> _forall(size_t k, (*start <= k && k < *at) ==> text[k] != 47))
  _ensures(return ==> (*at < len ==> text[*at] == 47))
  _ensures(!return ==> (*at == len && *start == _old(*start) && *seg_len == _old(*seg_len)))
  _ensures(!return ==> _forall(size_t k, (_old(*at) <= k && k < len) ==> text[k] == 47))
{
  size_t first;
  size_t count;
  size_t next;
  bool found = femu_rtdb_path_next_segment(text, len, *at, &first, &count, &next);
  *at = next;
  if (found) {
    *start = first;
    *seg_len = count;
  }
  return found;
}

int femu_rtdb_path_cmp(const femu_rtdb_path_t *a, const femu_rtdb_path_t *b) {
  /* No key holds `/` or a byte below 0x20, so reading the separator as 0 orders the joined texts as key sequences. */
  size_t common = a->len < b->len ? a->len : b->len;
  for (size_t i = 0U; i < common; i++)
    _invariant(i <= common && common == (a->len < b->len ? a->len : b->len))
    _invariant(_forall(size_t j, j < i ==> FEMU_RTDB_PATH_UNIT(a->text[j]) == FEMU_RTDB_PATH_UNIT(b->text[j])))
  {
    uint8_t x = a->text[i] == '/' ? 0U : a->text[i];
    uint8_t y = b->text[i] == '/' ? 0U : b->text[i];
    if (x != y) {
      return x < y ? -1 : 1;
    }
  }
  if (a->len == b->len) {
    return 0;
  }
  return a->len < b->len ? -1 : 1;
}

void femu_rtdb_path_root(femu_rtdb_path_t *out) {
  out->len = 0U;
  out->depth = 0U;
}

/* Where the last key of `path` starts: after the last `/`, or 0. */
static size_t last_key_start(const femu_rtdb_path_t *path)
  _requires(path->len <= 1537)
  _ensures(return <= path->len && (return == 0 || path->text[return - 1] == 47))
  _ensures(_forall(size_t j, (return <= j && j < path->len) ==> path->text[j] != 47))
{
  size_t i = path->len;
  while (i > 0U && path->text[i - 1U] != '/')
    _invariant(i <= path->len && path->len <= 1537)
    _invariant(_forall(size_t j, (i <= j && j < path->len) ==> path->text[j] != 47))
    _decreases(i)
  {
    i--;
  }
  return i;
}



bool femu_rtdb_path_contains(const femu_rtdb_path_t *ancestor, const femu_rtdb_path_t *path)
  _requires(ancestor->len <= 1537 && path->len <= 1537)
  _ensures(return == (ancestor->len <= path->len &&
                      _forall(size_t j, j < ancestor->len ==> ancestor->text[j] == path->text[j]) &&
                      (ancestor->len == 0 || ancestor->len == path->len || path->text[ancestor->len] == 47)))
{
  if (ancestor->len > path->len) {
    return false;
  }
  size_t n = ancestor->len;
  if (n != 0U && n != path->len && path->text[n] != '/') {
    return false;
  }
  /* The last byte first: the paths of one collection share their start, so a difference shows there. */
  if (n != 0U && ancestor->text[n - 1U] != path->text[n - 1U]) {
    return false;
  }
  /* No early exit, so the compiler can compare many bytes at a time. */
  bool same = true;
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && n == ancestor->len && n <= path->len && path->len <= 1537)
    _invariant(same == _forall(size_t j, j < i ==> ancestor->text[j] == path->text[j]))
    _invariant(n == 0 || n == path->len || path->text[n] == 47)
  {
    if (ancestor->text[i] != path->text[i]) {
      same = false;
    }
  }
  return same;
}

bool femu_rtdb_path_is_priority(const femu_rtdb_path_t *path)
  _requires(path->len <= 1537)
  _ensures(return == (path->depth != 0 && path->len >= 9 &&
                      (path->len == 9 || path->text[path->len - 10] == 47) &&
                      FEMU_RTDB_PATH_PRIORITY_AT(path->text, path->len - 9)))
{
  /* The last key is the bytes after the last `/`; `.priority` holds no `/`, so it is the last key exactly when the
   * text ends in it right after the start or a `/`. */
  if (path->depth == 0U || path->len < 9U) {
    return false;
  }
  size_t at = (size_t)path->len - 9U;
  if (at > 0U && path->text[at - 1U] != '/') {
    return false;
  }
  return path->text[at] == '.' && path->text[at + 1U] == 'p' && path->text[at + 2U] == 'r' &&
         path->text[at + 3U] == 'i' && path->text[at + 4U] == 'o' && path->text[at + 5U] == 'r' &&
         path->text[at + 6U] == 'i' && path->text[at + 7U] == 't' && path->text[at + 8U] == 'y';
}

/* The number of `/` bytes the text starts with. */
static size_t leading_slashes(const femu_rtdb_path_t *path)
  _requires(path->len <= 1537)
  _ensures(return <= path->len && _forall(size_t j, j < return ==> path->text[j] == 47))
  _ensures(return < path->len ==> path->text[return] != 47)
{
  size_t n = path->len;
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && n == path->len && n <= 1537)
    _invariant(_forall(size_t j, j < i ==> path->text[j] == 47))
  {
    if (path->text[i] != '/') {
      return i;
    }
  }
  return n;
}

bool femu_rtdb_path_is_info(const femu_rtdb_path_t *path)
  _requires(path->len <= 1537)
  _ensures(return == _exists(size_t s, s + 5 <= path->len && _forall(size_t j, j < s ==> path->text[j] == 47) &&
                                       FEMU_RTDB_PATH_INFO_AT(path->text, s) &&
                                       (s + 5 == path->len || path->text[s + 5] == 47)))
{
  /* The first key starts after the leading slashes and ends at the next `/`; `.info` holds no `/`. */
  size_t n = path->len;
  size_t s = leading_slashes(path);
  if (n - s < 5U) {
    return false;
  }
  if (n - s > 5U && path->text[s + 5U] != '/') {
    return false;
  }
  return path->text[s] == '.' && path->text[s + 1U] == 'i' && path->text[s + 2U] == 'n' &&
         path->text[s + 3U] == 'f' && path->text[s + 4U] == 'o';
}

size_t femu_rtdb_path_format(const femu_rtdb_path_t *path, _array char *buf, size_t cap)
  _requires(path->len <= 1537 && buf._length == cap)
  _ensures(cap < path->len + 2 ==> return == 0)
  _ensures(cap >= path->len + 2 ==> (return == path->len + 1 && buf[0] == 47 && buf[path->len + 1] == 0))
  _ensures(cap >= path->len + 2 ==> _forall(size_t k, k < path->len ==> buf[k + 1] == (char)path->text[k]))
  _ensures(_forall(size_t k, (k < cap && (cap < path->len + 2 || k > path->len + 1)) ==> buf[k] == _old(buf[k])))
{
  size_t len = path->len;
  size_t n = len + 1U;
  if (cap < n + 1U) {
    return 0U;
  }
  buf[0] = '/';
  for (size_t i = 0U; i < len; i++)
    _invariant(i <= len && len == path->len && len <= 1537 && n == len + 1 && cap >= len + 2 && buf._length == cap)
    _invariant(buf[0] == 47 && _forall(size_t k, k < i ==> buf[k + 1] == (char)path->text[k]))
    _invariant(_forall(size_t k, (k > i && k < cap) ==> buf[k] == _old(buf[k])))
  {
    buf[i + 1U] = (char)path->text[i];
  }
  buf[n] = '\0';
  return n;
}

#ifndef C2PULSE

#include "femu_rtbdata_path.h"

#include <stdlib.h>
#include <string.h>

bool femu_rtdb_path_equal(const femu_rtdb_path_t *a, const femu_rtdb_path_t *b) {
  return a->len == b->len && memcmp(a->text, b->text, a->len) == 0;
}



femu_rtdb_err_t femu_rtdb_path_parse(const uint8_t *text, size_t len, const femu_rtdb_limits_t *limits,
                                     femu_rtdb_path_t *out) {
  if (text == NULL || len == 0U) {
    femu_rtdb_path_root(out);
    return FEMU_RTDB_OK;
  }
  /* The keys are checked in order before the length (path.rs:31-54), so count them first to know the last one. */
  size_t key_bytes;
  size_t count = rtbdata_path_measure(text, len, &key_bytes);
  size_t at = 0U, start = 0U, seg_len = 0U, index = 0U;
  while (next_segment(text, len, &at, &start, &seg_len)) {
    const uint8_t *key = text + start;
    bool ordinary;
    femu_rtdb_err_t placement = rtbdata_path_reserved(key, seg_len, index == 0U, index + 1U == count, &ordinary);
    if (placement != FEMU_RTDB_OK) return placement;
    if (ordinary) {
      femu_rtdb_err_t err = femu_rtdb_validate_key(key, seg_len);
      if (err != FEMU_RTDB_OK) {
        return err;
      }
    }
    index++;
  }
  if (!rtbdata_path_fits(key_bytes, count, limits->max_path_bytes)) {
    return FEMU_RTDB_ERR_PATH_TOO_LONG;
  }
  size_t n = 0U;
  at = 0U;
  while (next_segment(text, len, &at, &start, &seg_len)) {
    if (n > 0U) {
      out->text[n++] = '/';
    }
    memcpy(out->text + n, text + start, seg_len);
    n += seg_len;
  }
  out->len = (uint16_t)n;
  out->depth = (uint16_t)count;
  return FEMU_RTDB_OK;
}

femu_rtdb_err_t femu_rtdb_path_join_parse(const femu_rtdb_path_t *base, const uint8_t *relative, size_t relative_len,
                                          const femu_rtdb_limits_t *limits, femu_rtdb_path_t *out) {
  femu_rtdb_path_t rel;
  femu_rtdb_err_t err = femu_rtdb_path_parse(relative, relative_len, limits, &rel);
  if (err != FEMU_RTDB_OK) {
    return err;
  }
  /* `rel` is parsed (at most the limit); `base` may be a built path of up to the capacity. */
  uint8_t joined[FEMU_RTDB_PATH_CAP_BYTES + 1U + FEMU_RTDB_MAX_PATH_BYTES];
  size_t start, n;
  if (!rtbdata_join_plan(base->len, rel.len, sizeof(joined), &start, &n)) return FEMU_RTDB_ERR_PATH_TOO_LONG;
  memcpy(joined, base->text, base->len);
  if (start > base->len) joined[base->len] = '/';
  memcpy(joined + start, rel.text, rel.len);
  return femu_rtdb_path_parse(joined, n, limits, out);
}

bool femu_rtdb_path_key(const femu_rtdb_path_t *path, size_t index, const uint8_t **key, size_t *key_len) {
  size_t start = rtbdata_path_key_start(path->text, path->len, index);
  if (start == path->len) return false;
  size_t end = femu_rtdb_path_segment_end(path->text, path->len, start);
  *key = path->text + start;
  *key_len = end - start;
  return true;
}

/* The offset of the last key's first byte (0 for a single key). */

bool femu_rtdb_path_last(const femu_rtdb_path_t *path, const uint8_t **key, size_t *key_len) {
  if (path->depth == 0U) {
    return false;
  }
  size_t start = last_key_start(path);
  *key = path->text + start;
  *key_len = path->len - start;
  return true;
}

bool femu_rtdb_path_parent(const femu_rtdb_path_t *path, femu_rtdb_path_t *out) {
  if (path->depth == 0U) {
    return false;
  }
  size_t start = last_key_start(path);
  size_t n = start > 0U ? start - 1U : 0U;
  if (out != path) {
    memcpy(out->text, path->text, n);
  }
  out->len = (uint16_t)n;
  out->depth = (uint16_t)(path->depth - 1U);
  return true;
}

femu_rtdb_err_t femu_rtdb_path_child(const femu_rtdb_path_t *path, const uint8_t *key, size_t key_len,
                                     femu_rtdb_path_t *out) {
  size_t start, total;
  if (key == NULL || key_len == 0U || !rtbdata_join_plan(path->len, key_len, FEMU_RTDB_PATH_CAP_BYTES, &start, &total) ||
      femu_rtdb_path_segment_end(key, key_len, 0U) != key_len) {
    return FEMU_RTDB_ERR_PATH_TOO_LONG;
  }
  if (out != path) memcpy(out->text, path->text, path->len);
  if (start > path->len) out->text[path->len] = '/';
  memmove(out->text + start, key, key_len);
  out->len = (uint16_t)total;
  out->depth = (uint16_t)(path->depth + 1U);
  return FEMU_RTDB_OK;
}

femu_rtdb_err_t femu_rtdb_path_join(const femu_rtdb_path_t *path, const femu_rtdb_path_t *relative,
                                    femu_rtdb_path_t *out) {
  uint8_t joined[FEMU_RTDB_PATH_CAP_BYTES];
  size_t start, total;
  if (!rtbdata_join_plan(path->len, relative->len, sizeof(joined), &start, &total)) return FEMU_RTDB_ERR_PATH_TOO_LONG;
  memcpy(joined, path->text, path->len);
  if (start > path->len) joined[path->len] = '/';
  memcpy(joined + start, relative->text, relative->len);
  memcpy(out->text, joined, total);
  out->len = (uint16_t)total;
  out->depth = (uint16_t)(path->depth + relative->depth);
  return FEMU_RTDB_OK;
}

static int cmp_path_ptrs(const void *x, const void *y) {
  return femu_rtdb_path_cmp(*(const femu_rtdb_path_t *const *)x, *(const femu_rtdb_path_t *const *)y);
}

femu_rtdb_err_t femu_rtdb_paths_check_disjoint(const femu_rtdb_path_t **paths, size_t count) {
  if (count < 2U) {
    return FEMU_RTDB_OK;
  }
  qsort((void *)paths, count, sizeof(paths[0]), cmp_path_ptrs);
  /* In key-sequence order every descendant of a path follows it before any other path, so neighbours suffice. */
  for (size_t i = 1U; i < count; i++) {
    if (femu_rtdb_path_contains(paths[i - 1U], paths[i])) {
      return FEMU_RTDB_ERR_OVERLAPPING_UPDATE;
    }
  }
  return FEMU_RTDB_OK;
}

#endif
