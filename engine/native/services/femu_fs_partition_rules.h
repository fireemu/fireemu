#ifndef FEMU_FS_PARTITION_RULES_H
#define FEMU_FS_PARTITION_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Comparisons passed to qsort retain the position in the original sequence as the final tie-breaker. */
static inline int femu_fs_partition_index_cmp(size_t left, size_t right)
  _ensures(return == (left < right ? -1 : left > right ? 1 : 0))
{
  if (left == right) return 0;
  return left < right ? -1 : 1;
}

static inline int femu_fs_partition_priority_cmp(uint64_t left, size_t a, uint64_t right, size_t b)
  _ensures((return == -1) == (left < right || (left == right && a < b)))
  _ensures((return == 1) == (left > right || (left == right && a > b)))
  _ensures((return == 0) == (left == right && a == b))
  _ensures(return >= -1 && return <= 1)
{
  if (left != right) return left < right ? -1 : 1;
  return femu_fs_partition_index_cmp(a, b);
}

/* A document is sampled using its relative path, independently of the requested number of cursors. */
static inline bool femu_fs_partition_sample(uint64_t hash)
  _ensures(return == (hash % 141 == 0))
{
  return hash % 141U == 0U;
}

#define FEMU_FS_PARTITION_NAME(s, off) \
  ((s)[off] == 95 && (s)[off + 1] == 95 && (s)[off + 2] == 110 && (s)[off + 3] == 97 && \
   (s)[off + 4] == 109 && (s)[off + 5] == 101 && (s)[off + 6] == 95 && (s)[off + 7] == 95)

/* The sole admissible field for an explicit partition order is __name__, optionally quoted with backticks. */
static inline bool fs_partition_key(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == ((n == 8 && FEMU_FS_PARTITION_NAME(s, 0)) ||
                      (n == 10 && s[0] == 96 && s[9] == 96 && FEMU_FS_PARTITION_NAME(s, 1))))
{
  if (n == 8U) return FEMU_FS_PARTITION_NAME(s, 0);
  if (n != 10U) return false;
  return s[0] == '`' && s[9] == '`' && FEMU_FS_PARTITION_NAME(s, 1);
}

#undef FEMU_FS_PARTITION_NAME

#define FEMU_FS_PARTITION_EMPTY 0U
#define FEMU_FS_PARTITION_DIRECT_ONLY 1U
#define FEMU_FS_PARTITION_LIMIT 2U
#define FEMU_FS_PARTITION_OFFSET 3U
#define FEMU_FS_PARTITION_MASK 4U
#define FEMU_FS_PARTITION_START 5U
#define FEMU_FS_PARTITION_END 6U
#define FEMU_FS_PARTITION_CHECK_ORDER 7U

/* An empty collection group never produces a split. A regular group checks the projection only under production semantics. */
static inline uint32_t femu_fs_partition_shape(bool kindless, bool descendants, bool limit, uint32_t offset,
                                               bool production, bool select_present, bool start, bool end, size_t orders)
  _ensures(return == (!descendants ? 1 : kindless ? 0 : limit ? 2 : offset != 0 ? 3 :
                      production && select_present ? 4 : start ? 5 : end ? 6 : orders == 0 ? 0 : 7))
{
  if (kindless && descendants) return FEMU_FS_PARTITION_EMPTY;
  if (!descendants) return FEMU_FS_PARTITION_DIRECT_ONLY;
  if (limit) return FEMU_FS_PARTITION_LIMIT;
  if (offset != 0U) return FEMU_FS_PARTITION_OFFSET;
  if (production && select_present) return FEMU_FS_PARTITION_MASK;
  if (start) return FEMU_FS_PARTITION_START;
  if (end) return FEMU_FS_PARTITION_END;
  return orders ? FEMU_FS_PARTITION_CHECK_ORDER : FEMU_FS_PARTITION_EMPTY;
}

/* A non-key field comparison supplies the diagnostic before a unary filter. Equal kinds break ties by canonical field path. */
static inline bool femu_fs_partition_prefer(bool found, uint32_t candidate, uint32_t previous, int field_cmp)
  _ensures(return == (!found || candidate < previous || (candidate == previous && field_cmp < 0)))
{
  if (!found || candidate < previous) return true;
  return candidate == previous && field_cmp < 0;
}

/* Adjacent equal fields after sorting identify repetitions. Report the earliest repeated position in request order. */
static inline size_t femu_fs_partition_duplicate(size_t earliest, size_t position, bool adjacent_equal)
  _ensures(return == (adjacent_equal && position < earliest ? position : earliest))
  _ensures(return <= earliest)
{
  if (position >= earliest) return earliest;
  return adjacent_equal ? position : earliest;
}

/* The first unreturned cursor, or the end when a zero page size requests the entire remainder. An offset outside the snapshot is invalid. */
static inline bool femu_fs_partition_page_end(uint64_t start, uint64_t count, uint64_t page_size, _out uint64_t *end)
  _ensures(return == (start <= count))
  _ensures(!return ==> *end == 0)
  _ensures(return ==> (start <= *end && *end <= count))
  _ensures((return && (page_size == 0 || (_specint)start + (_specint)page_size >= count)) ==> *end == count)
  _ensures((return && page_size > 0 && (_specint)start + (_specint)page_size < count) ==> (_specint)*end == (_specint)start + (_specint)page_size)
{
  *end = 0U;
  if (start > count) return false;
  *end = count;
  if (page_size != 0U && page_size < count - start) *end = start + page_size;
  return true;
}

/* The fingerprint and continuation each include formatted integers. Never expose the terminator or a truncated prefix as token bytes. */
static inline size_t femu_fs_partition_text_len(int written, size_t capacity)
  _ensures((written > 0 && (_specint)written < (_specint)capacity) ==> (_specint)return == (_specint)written)
  _ensures((written <= 0 || (_specint)written >= (_specint)capacity) ==> return == 0)
{
  if (written <= 0 || (uint32_t)written >= capacity) return 0U;
  return (size_t)written;
}

#define FEMU_FS_PARTITION_COUNT_PARSE 1U
#define FEMU_FS_PARTITION_COUNT_REJECT 2U

/* The emulator rejects double-valued counts before the transcoder considers whether the number is integral. */
static inline uint32_t femu_fs_partition_count_mode(bool present, bool production, bool floating)
  _ensures(return == (!present ? 0 : floating && !production ? 2 : 1))
{
  if (!present) return 0U;
  return !production && floating ? FEMU_FS_PARTITION_COUNT_REJECT : FEMU_FS_PARTITION_COUNT_PARSE;
}

/* A specific refusal takes precedence over the service status. Only the unsupported-query case maps to 501. */
static inline uint32_t femu_fs_partition_refusal_status(bool refusal, bool unsupported)
  _ensures(return == (!refusal ? 0 : unsupported ? 501 : 400))
{
  if (!refusal) return 0U;
  return unsupported ? 501U : 400U;
}

#endif
