#include "femu_rtdb_path.h"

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



#ifndef C2PULSE

#include <stdlib.h>
#include <string.h>

static bool bytes_equal(const uint8_t *a, size_t a_len, const char *lit) {
  size_t n = strlen(lit);
  return a_len == n && memcmp(a, lit, n) == 0;
}

bool femu_rtdb_path_contains(const femu_rtdb_path_t *ancestor, const femu_rtdb_path_t *path) {
  if (ancestor->len > path->len || memcmp(ancestor->text, path->text, ancestor->len) != 0) {
    return false;
  }
  return ancestor->len == 0U || ancestor->len == path->len || path->text[ancestor->len] == '/';
}

bool femu_rtdb_path_equal(const femu_rtdb_path_t *a, const femu_rtdb_path_t *b) {
  return a->len == b->len && memcmp(a->text, b->text, a->len) == 0;
}



femu_rtdb_err_t femu_rtdb_path_parse(const uint8_t *text, size_t len, const femu_rtdb_limits_t *limits,
                                     femu_rtdb_path_t *out) {
  if (text == NULL) {
    len = 0U;
  }
  /* The keys are checked in order before the length (path.rs:31-54), so count them first to know the last one. */
  size_t count = 0U;
  size_t key_bytes = 0U;
  size_t at = 0U, start = 0U, seg_len = 0U;
  while (next_segment(text, len, &at, &start, &seg_len)) {
    count++;
    key_bytes += seg_len;
  }
  size_t index = 0U;
  at = 0U;
  while (next_segment(text, len, &at, &start, &seg_len)) {
    const uint8_t *key = text + start;
    bool info = bytes_equal(key, seg_len, FEMU_RTDB_INFO_KEY);
    bool priority = bytes_equal(key, seg_len, FEMU_RTDB_PRIORITY_KEY);
    bool special = (index == 0U && info) || (index + 1U == count && priority);
    if (!special) {
      if (info || priority) {
        return FEMU_RTDB_ERR_INVALID_PATH;
      }
      femu_rtdb_err_t err = femu_rtdb_validate_key(key, seg_len);
      if (err != FEMU_RTDB_OK) {
        return err;
      }
    }
    index++;
  }
  uint64_t bytes = femu_rtdb_path_joined_bytes((uint64_t)key_bytes, (uint64_t)count);
  uint32_t limit = limits->max_path_bytes < FEMU_RTDB_MAX_PATH_BYTES ? limits->max_path_bytes : FEMU_RTDB_MAX_PATH_BYTES;
  if (!femu_rtdb_within_limit(bytes, limit)) {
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
  size_t n = base->len;
  memcpy(joined, base->text, n);
  if (n > 0U && rel.len > 0U) {
    joined[n++] = '/';
  }
  memcpy(joined + n, rel.text, rel.len);
  n += rel.len;
  return femu_rtdb_path_parse(joined, n, limits, out);
}

bool femu_rtdb_path_key(const femu_rtdb_path_t *path, size_t index, const uint8_t **key, size_t *key_len) {
  size_t at = 0U, start = 0U, seg_len = 0U, i = 0U;
  while (next_segment(path->text, path->len, &at, &start, &seg_len)) {
    if (i == index) {
      *key = path->text + start;
      *key_len = seg_len;
      return true;
    }
    i++;
  }
  return false;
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
  if (key == NULL || key_len == 0U || memchr(key, '/', key_len) != NULL) {
    return FEMU_RTDB_ERR_PATH_TOO_LONG;
  }
  size_t sep = path->len > 0U ? 1U : 0U;
  if (key_len > FEMU_RTDB_PATH_CAP_BYTES || path->len + sep + key_len > FEMU_RTDB_PATH_CAP_BYTES) {
    return FEMU_RTDB_ERR_PATH_TOO_LONG;
  }
  size_t n = path->len;
  if (out != path) {
    memcpy(out->text, path->text, n);
  }
  if (sep != 0U) {
    out->text[n++] = '/';
  }
  memmove(out->text + n, key, key_len);
  out->len = (uint16_t)(n + key_len);
  out->depth = (uint16_t)(path->depth + 1U);
  return FEMU_RTDB_OK;
}

femu_rtdb_err_t femu_rtdb_path_join(const femu_rtdb_path_t *path, const femu_rtdb_path_t *relative,
                                    femu_rtdb_path_t *out) {
  size_t sep = path->len > 0U && relative->len > 0U ? 1U : 0U;
  size_t total = (size_t)path->len + sep + relative->len;
  if (total > FEMU_RTDB_PATH_CAP_BYTES) {
    return FEMU_RTDB_ERR_PATH_TOO_LONG;
  }
  uint8_t joined[FEMU_RTDB_PATH_CAP_BYTES];
  size_t n = path->len;
  memcpy(joined, path->text, n);
  if (sep != 0U) {
    joined[n++] = '/';
  }
  memcpy(joined + n, relative->text, relative->len);
  memcpy(out->text, joined, total);
  out->len = (uint16_t)total;
  out->depth = (uint16_t)(path->depth + relative->depth);
  return FEMU_RTDB_OK;
}


bool femu_rtdb_path_is_priority(const femu_rtdb_path_t *path) {
  const uint8_t *key;
  size_t key_len;
  return femu_rtdb_path_last(path, &key, &key_len) && bytes_equal(key, key_len, FEMU_RTDB_PRIORITY_KEY);
}

bool femu_rtdb_path_is_info(const femu_rtdb_path_t *path) {
  const uint8_t *key;
  size_t key_len;
  return femu_rtdb_path_key(path, 0U, &key, &key_len) && bytes_equal(key, key_len, FEMU_RTDB_INFO_KEY);
}



size_t femu_rtdb_path_format(const femu_rtdb_path_t *path, char *buf, size_t cap) {
  size_t n = (size_t)path->len + 1U;
  if (cap < n + 1U) {
    return 0U;
  }
  buf[0] = '/';
  memcpy(buf + 1, path->text, path->len);
  buf[n] = '\0';
  return n;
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
