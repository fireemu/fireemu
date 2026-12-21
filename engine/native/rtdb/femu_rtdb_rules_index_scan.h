#ifndef FEMU_RTDB_RULES_INDEX_SCAN_H
#define FEMU_RTDB_RULES_INDEX_SCAN_H

#include "femu_rtdb_rules_file_scan.h"

#define FEMU_RTDB_FILE_BAD 0U
#define FEMU_RTDB_FILE_EOF 1U
#define FEMU_RTDB_FILE_CLOSE 2U
#define FEMU_RTDB_FILE_SKIP 3U
#define FEMU_RTDB_FILE_NAME 4U
#define FEMU_RTDB_FILE_OPEN 5U

/* Object members and array index entries admit commas between items, including a trailing comma. */
static inline uint8_t femu_rtdb_file_next_item(_array const uint32_t *s, size_t n, size_t i, bool array)
  _requires(s._length == n && i <= n)
  _ensures(return == (i == n ? 1 : s[i] == (array ? 93 : 125) ? 2 : s[i] == 44 ? 3 : s[i] == 34 ? 4 : 0))
{
  if (i == n) return FEMU_RTDB_FILE_EOF;
  uint32_t c = s[i];
  if (c == (array ? ']' : '}')) return FEMU_RTDB_FILE_CLOSE;
  if (c == ',') return FEMU_RTDB_FILE_SKIP;
  if (c == '"') return FEMU_RTDB_FILE_NAME;
  return FEMU_RTDB_FILE_BAD;
}

/* The outer index value is a string or a list. At EOF it has the same diagnostic as any other invalid outer value. */
static inline uint8_t femu_rtdb_file_index_form(_array const uint32_t *s, size_t n, size_t i)
  _requires(s._length == n && i <= n)
  _ensures(return == (i == n ? 0 : s[i] == 34 ? 4 : s[i] == 91 ? 5 : 0))
{
  if (i == n) return FEMU_RTDB_FILE_BAD;
  if (s[i] == '[') return FEMU_RTDB_FILE_OPEN;
  return s[i] == '"' ? FEMU_RTDB_FILE_NAME : FEMU_RTDB_FILE_BAD;
}

/* After a member the file needs a comma or closing brace. The single top-level rules property may also have one trailing comma. */
static inline uint8_t femu_rtdb_file_separator(_array const uint32_t *s, size_t n, size_t i)
  _requires(s._length == n && i <= n)
  _ensures(return == (i == n ? 1 : s[i] == 125 ? 2 : s[i] == 44 ? 3 : 0))
{
  if (i == n) return FEMU_RTDB_FILE_EOF;
  if (s[i] == '}') return FEMU_RTDB_FILE_CLOSE;
  return s[i] == ',' ? FEMU_RTDB_FILE_SKIP : FEMU_RTDB_FILE_BAD;
}

/* The four slots have distinct duplicate checks. A name outside them goes through the sibling table. */
static inline bool femu_rtdb_file_duplicate(uint8_t kind, bool read, bool write, bool validate, bool index)
  _ensures(return == ((kind == 1 && read) || (kind == 2 && write) || (kind == 3 && validate) || (kind == 4 && index)))
{
  if (kind == FEMU_RTDB_FILE_READ) return read;
  if (kind == FEMU_RTDB_FILE_WRITE) return write;
  if (kind == FEMU_RTDB_FILE_VALIDATE) return validate;
  return kind == FEMU_RTDB_FILE_INDEX && index;
}

/* The reader and the compiler bound their depth independently. Zero reports failure without incrementing the counter. */
static inline size_t femu_rtdb_file_enter(size_t depth, size_t maximum)
  _ensures(return == (depth < maximum ? depth + 1 : 0))
  _ensures(return <= maximum)
{
  return depth < maximum ? depth + 1U : 0U;
}

/* For a child without a name binding the old prefix is the whole scope. The caller restores it after descent. */
static inline size_t femu_rtdb_file_scope(size_t count, size_t capacity, bool wildcard)
  _requires(count <= capacity)
  _ensures(return == (wildcard && count < capacity ? count + 1 : count))
  _ensures(return <= capacity)
{
  if (!wildcard || count == capacity) return count;
  return count + 1U;
}

#define FEMU_RTDB_FILE_SIBLING_OK 0U
#define FEMU_RTDB_FILE_SIBLING_INVALID 1U
#define FEMU_RTDB_FILE_SIBLING_DEFAULT 2U
#define FEMU_RTDB_FILE_SIBLING_UNMATCHABLE 3U

/* An invalid key wins over a second wildcard. Only named children with lone surrogates get an unmatchable key. */
static inline uint8_t femu_rtdb_file_sibling(bool valid, bool wildcard, bool prior, size_t lone)
  _ensures(return == (!valid ? 1 : wildcard && prior ? 2 : !wildcard && lone != 0 ? 3 : 0))
{
  if (!valid) return FEMU_RTDB_FILE_SIBLING_INVALID;
  if (wildcard && prior) return FEMU_RTDB_FILE_SIBLING_DEFAULT;
  if (!wildcard && lone > 0U) return FEMU_RTDB_FILE_SIBLING_UNMATCHABLE;
  return FEMU_RTDB_FILE_SIBLING_OK;
}

/* Keep the open-addressing table at most half full. The caller supplies its element limit, after accounting for the slot width. */
static inline size_t femu_rtdb_file_slots(size_t count, size_t slots, size_t limit)
  _requires(slots <= limit)
  _ensures(2 * ((_specint)count + 1) <= (_specint)slots ==> return == slots)
  _ensures(2 * ((_specint)count + 1) > (_specint)slots && slots == 0 ==> return == (limit < 16 ? 0 : 16))
  _ensures(2 * ((_specint)count + 1) > (_specint)slots && slots != 0 ==> (_specint)return == (2 * (_specint)slots > limit ? 0 : 2 * (_specint)slots))
  _ensures(return <= limit)
{
  if (count < slots / 2U) return slots;
  if (slots == 0U) return limit < 16U ? 0U : 16U;
  return slots > limit / 2U ? 0U : slots + slots;
}

/* Linear probing wraps at the end of the slot array, without an overflowing increment. */
static inline size_t femu_rtdb_file_next_slot(size_t slot, size_t count)
  _requires(slot < count)
  _ensures(return < count && return == (slot + 1 == count ? 0 : slot + 1))
{
  if (slot == count - 1U) return 0U;
  return slot + 1U;
}

/* Derive the per-load sibling table seed from the three observations supplied by the system adapter. */
static inline uint64_t femu_rtdb_file_seed(uint64_t address, uint64_t ticks, uint64_t seconds)
  _ensures((_Bool)_inline_pulse($(return) == FStar.UInt64.logxor (FStar.UInt64.logxor $(address) (Pulse.Lib.C.UInt64.mul_wrap $(ticks) 11400714819323198485uL)) (FStar.UInt64.shift_left $(seconds) 20ul)))
{
  return address ^ (ticks * 0x9E3779B97F4A7C15ULL) ^ (seconds << 20U);
}

/* A duplicate wildcard diagnostic joins two names with seven separator bytes and leaves room for a NUL. */
static inline size_t femu_rtdb_file_pair_cap(size_t first, size_t second, size_t limit)
  _ensures((return == 0) == ((_specint)first + (_specint)second + 8 > limit))
  _ensures(return != 0 ==> (return <= limit && (_specint)return == (_specint)first + (_specint)second + 8))
{
  if (limit < 8U || first > limit - 8U || second > limit - 8U - first) return 0U;
  return first + second + 8U;
}

/* The identity suffix has an embedded NUL before the digits and a terminator after them. Reject a failed or truncated conversion. */
static inline size_t femu_rtdb_file_suffix_end(size_t key, int written, size_t limit)
  _ensures((return == 0) == (written <= 0 || written >= 23 || (_specint)key + (_specint)written + 1 >= limit))
  _ensures(return != 0 ==> (return < limit && (_specint)return == (_specint)key + (_specint)written + 1))
{
  if (written <= 0 || written >= 23) return 0U;
  size_t digits = (size_t)written;
  if (key >= limit || digits + 1U >= limit - key) return 0U;
  return key + digits + 1U;
}

/* A child array is nonempty and must fit the target independently of the temporary sibling representation. */
static inline size_t femu_rtdb_file_array_bytes(size_t count, size_t width, size_t limit)
  _requires(width > 0)
  _ensures((return == 0) == (count == 0 || (_specint)count * (_specint)width > limit))
  _ensures(return != 0 ==> (return <= limit && (_specint)return == (_specint)count * (_specint)width))
{
  if (count > limit / width) return 0U;
  return count * width;
}

#define FEMU_RTDB_FILE_SEARCH_LEFT 0U
#define FEMU_RTDB_FILE_SEARCH_RIGHT 1U
#define FEMU_RTDB_FILE_SEARCH_HIT 2U
#define FEMU_RTDB_FILE_SEARCH_DEFAULT 3U

/* A name that equals the wildcard's spelling or an unmatchable surrogate key must not win the exact-match branch. */
static inline uint8_t femu_rtdb_file_search(int order, bool wildcard, bool unmatchable)
  _ensures(return == (order < 0 ? 1 : order > 0 ? 0 : wildcard || unmatchable ? 3 : 2))
{
  if (order < 0) return FEMU_RTDB_FILE_SEARCH_RIGHT;
  if (order > 0) return FEMU_RTDB_FILE_SEARCH_LEFT;
  if (wildcard || unmatchable) return FEMU_RTDB_FILE_SEARCH_DEFAULT;
  return FEMU_RTDB_FILE_SEARCH_HIT;
}

#define FEMU_RTDB_FILE_OOM 0U
#define FEMU_RTDB_FILE_REJECT 1U
#define FEMU_RTDB_FILE_COMPILE 2U

/* An early failure can still produce a located error. A missing tree without any diagnostic is always treated as OOM. */
static inline uint8_t femu_rtdb_file_read_result(bool oom, bool tree, bool error)
  _ensures(return == (oom || (!tree && !error) ? 0 : tree ? 2 : 1))
{
  if (oom || (!tree && !error)) return FEMU_RTDB_FILE_OOM;
  return tree ? FEMU_RTDB_FILE_COMPILE : FEMU_RTDB_FILE_REJECT;
}

#define FEMU_RTDB_FILE_ERROR_KEEP 0U
#define FEMU_RTDB_FILE_ERROR_FIRST 1U
#define FEMU_RTDB_FILE_ERROR_OOM 2U

/* Keep the first checker diagnostic, except that an allocation failure overrides any previous refusal. */
static inline uint8_t femu_rtdb_file_check_result(bool previous, bool retained)
  _ensures(return == (!retained ? 2 : previous ? 0 : 1))
{
  if (!retained) return FEMU_RTDB_FILE_ERROR_OOM;
  return previous ? FEMU_RTDB_FILE_ERROR_KEEP : FEMU_RTDB_FILE_ERROR_FIRST;
}

/* Expression and error budgets are checked only for a present rule, before charging it. */
static inline bool femu_rtdb_file_diagnostic_stop(size_t checked, size_t found)
  _ensures(return == (checked >= 4096 || found >= 64))
{
  return checked >= FEMU_RTDB_RULES_DIAG_MAX_EXPRESSIONS || found >= FEMU_RTDB_RULES_DIAG_MAX_ERRORS;
}

#define FEMU_RTDB_FILE_GROUP_DROP 0U
#define FEMU_RTDB_FILE_GROUP_NAMED 1U
#define FEMU_RTDB_FILE_GROUP_WILDCARD 2U

/* A wildcard group always goes last. Empty named groups never occupy a sort slot. */
static inline uint8_t femu_rtdb_file_diag_group(bool wildcard, size_t found, size_t groups)
  _ensures(return == (wildcard ? 2 : found != 0 && groups < 65 ? 1 : 0))
{
  if (wildcard) return FEMU_RTDB_FILE_GROUP_WILDCARD;
  if (found == 0U || groups >= FEMU_RTDB_RULES_DIAG_MAX_ERRORS + 1U) return FEMU_RTDB_FILE_GROUP_DROP;
  return FEMU_RTDB_FILE_GROUP_NAMED;
}

/* An error line has the decimal location, the exact message bytes and a final newline. Reserve no output on a formatting error. */
static inline size_t femu_rtdb_file_detail_end(size_t at, int prefix, size_t message, size_t limit)
  _ensures((return == 0) == (prefix <= 0 || prefix >= 32 || (_specint)at + (_specint)prefix + (_specint)message + 1 > limit))
  _ensures(return != 0 ==> (return <= limit && (_specint)return == (_specint)at + (_specint)prefix + (_specint)message + 1))
{
  if (prefix <= 0 || prefix >= 32) return 0U;
  if (at >= limit || (size_t)prefix >= limit - at) return 0U;
  size_t next = at + (size_t)prefix;
  if (message >= limit - next) return 0U;
  return next + message + 1U;
}

#define FEMU_RTDB_FILE_DETAIL_NONE 0U
#define FEMU_RTDB_FILE_DETAIL_FIRST 1U
#define FEMU_RTDB_FILE_DETAIL_LIST 2U

/* A rejected file has either the initial syntax diagnostic or the ordered checker diagnostics. OOM and successful loads expose neither. */
static inline uint8_t femu_rtdb_file_detail_mode(bool loaded, bool accepted, bool error, size_t count)
  _ensures(return == (!loaded || accepted || !error ? 0 : count == 0 ? 1 : 2))
{
  if (!loaded || accepted || !error) return FEMU_RTDB_FILE_DETAIL_NONE;
  return count == 0U ? FEMU_RTDB_FILE_DETAIL_FIRST : FEMU_RTDB_FILE_DETAIL_LIST;
}

/* Both the rules shell and its private owner must be allocated before starting the loader thread. */
static inline bool femu_rtdb_file_load_ready(bool has_rules, bool has_owner)
  _ensures(return == (has_rules && has_owner))
{
  return has_rules && has_owner;
}

#endif
