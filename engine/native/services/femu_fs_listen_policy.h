#ifndef FEMU_FS_LISTEN_POLICY_H
#define FEMU_FS_LISTEN_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

static inline bool femu_fs_listen_probe(bool rules_disabled, bool web, size_t header, bool arena)
  _ensures(return == (!rules_disabled && !web && header != 0 && arena))
{
  return !rules_disabled && !web && header != 0U && arena;
}

static inline bool femu_fs_listen_deadline(bool rules_disabled, bool enabled, bool end_user, bool opened)
  _ensures(return == (!rules_disabled && enabled && end_user && opened))
{
  return !rules_disabled && enabled && end_user && opened;
}

/* A oneof rejects switching arms, while a repeated instance of the same arm is permitted. */
static inline bool femu_fs_listen_id_conflict(uint32_t field, bool add, bool remove)
  _ensures(return == ((field == 2 && remove) || (field == 3 && add)))
{
  if (field == 2U) return remove;
  return field == 3U && add;
}

static inline bool femu_fs_listen_conflict(uint32_t field, bool documents, bool query, bool token, bool time)
  _ensures(return == ((field == 2 && documents) || (field == 3 && query) || (field == 4 && time) || (field == 11 && token)))
{
  if (field == 2U) return documents;
  if (field == 3U) return query;
  if (field == 4U) return time;
  return field == 11U && token;
}

/* A new automatic ID uses a bitmap indexed from zero. Larger explicit IDs cannot affect the first gap. */
static inline uint32_t femu_fs_listen_occupied(bool automatic, int32_t id, uint32_t capacity)
  _ensures(return <= capacity)
  _ensures((return < capacity) == (automatic && id > 0 && (_specint)id <= (_specint)capacity))
  _ensures(return < capacity ==> (_specint)return + 1 == (_specint)id)
{
  if (!automatic || id <= 0 || (uint32_t)id > capacity) return capacity;
  return (uint32_t)id - 1U;
}

/* Protobuf int32 values sign-extend into the 64-bit varint representation. */
static inline uint64_t femu_fs_listen_varint(int32_t id)
  _ensures(id >= 0 ==> (_specint)return == (_specint)id)
  _ensures(id < 0 ==> (_specint)return == 18446744073709551615 + ((_specint)id + 1))
{
  if (id >= 0) return (uint64_t)id;
  return UINT64_MAX - (uint64_t)(-1LL - (int64_t)id);
}

/* Recover signed seconds without converting an out-of-range unsigned value to int64_t. */
static inline int64_t femu_fs_listen_signed(uint64_t raw)
  _ensures(raw <= 9223372036854775807 ==> (_specint)return == (_specint)raw)
  _ensures(raw > 9223372036854775807 ==> (_specint)return == (_specint)raw - 18446744073709551615 - 1)
{
  if (raw <= INT64_MAX) return (int64_t)raw;
  return -1LL - (int64_t)(UINT64_MAX - raw);
}

static inline void femu_fs_listen_pack_length(_array uint8_t *dst, uint32_t length)
  _requires(dst._length == 4)
  _ensures(dst[0] == length / 16777216 && dst[1] == (length / 65536) % 256)
  _ensures(dst[2] == (length / 256) % 256 && dst[3] == length % 256)
{
  dst[0] = (uint8_t)(length / 16777216U);
  dst[1] = (uint8_t)((length / 65536U) % 256U);
  dst[2] = (uint8_t)((length / 256U) % 256U);
  dst[3] = (uint8_t)(length % 256U);
}

static inline bool femu_fs_listen_rebind(bool active, uint64_t saved, uint64_t generation)
  _ensures(return == (active && saved != generation))
{
  return active && saved != generation;
}

/* A field override applies to filters even without explicit ordering. */
static inline bool femu_fs_listen_index_gate(bool strict, bool ordered, bool filtered)
  _ensures(return == (strict && (ordered || filtered)))
{
  return strict && (ordered || filtered);
}

/* Explicit ordering has additional validation before the index gate. */
static inline bool femu_fs_listen_ordered_query(bool strict, size_t order_count)
  _ensures(return == (strict && order_count != 0))
{
  return strict && order_count != 0U;
}

/* Missing-index errors on WebChannel queries follow admission, so ADD must precede REMOVE. */
static inline bool femu_fs_listen_admitted(bool web, bool documents, bool precondition)
  _ensures(return == (web && !documents && precondition))
{
  return web && !documents && precondition;
}

#define FEMU_FS_LISTEN_WEB 1U
#define FEMU_FS_LISTEN_DOC_TOKEN 2U
#define FEMU_FS_LISTEN_QUERY_TOKEN 3U
#define FEMU_FS_LISTEN_READ_TIME 4U
/* A read time resumes a target on either transport. The parser refuses one next to a token, so the token never loses. */
static inline uint32_t femu_fs_listen_resume(bool web, bool documents, bool token, bool time)
  _ensures(return == (time && !token ? 4 : web ? 1 : documents && token ? 2 : token ? 3 : 0))
{
  if (time && !token) return FEMU_FS_LISTEN_READ_TIME;
  if (web) return FEMU_FS_LISTEN_WEB;
  if (token) return documents ? FEMU_FS_LISTEN_DOC_TOKEN : FEMU_FS_LISTEN_QUERY_TOKEN;
  return 0U;
}

/* Whether the token of an answer that names no target is the database's. A gRPC client gives that token to every target
 * it listens to, so only a stream of one target may carry the target's own. WebChannel always sends the database's in a
 * format of its own. */
static inline bool femu_fs_listen_shared_token(bool web, size_t active)
  _ensures(return == (web || active != 1))
{
  return web || active != 1U;
}

#define FEMU_FS_LISTEN_NO_CHANGE 1U
#define FEMU_FS_LISTEN_FILTER 2U
static inline uint32_t femu_fs_listen_marker(bool web, bool documents, bool skip, bool token, bool time)
  _ensures(return == ((web || documents) && skip ? 1 : !web && !documents && (token || time) ? 2 : 0))
{
  if (web || documents) return skip ? FEMU_FS_LISTEN_NO_CHANGE : 0U;
  return token || time ? FEMU_FS_LISTEN_FILTER : 0U;
}

#define FEMU_FS_LISTEN_REMOVE 1U
#define FEMU_FS_LISTEN_PROJECT 2U
#define FEMU_FS_LISTEN_FULL_DOCUMENT 3U
/* A document leaving a query may only carry its fields when authorization still allows the read. */
static inline uint32_t femu_fs_listen_departure(bool readable, bool documents, bool select_present, size_t paths)
  _ensures(return == (!readable ? 1 : !documents && (select_present || paths > 0) ? 2 : 3))
{
  if (!readable) return FEMU_FS_LISTEN_REMOVE;
  if (!documents && (select_present || paths > 0U)) return FEMU_FS_LISTEN_PROJECT;
  return FEMU_FS_LISTEN_FULL_DOCUMENT;
}

/* Zero selects the linear fallback. Otherwise the table is at most half full. */
static inline uint64_t femu_fs_listen_capacity(uint64_t count, uint64_t incoming)
  _ensures(((return == 0) == (count == 0 || incoming == 0 || (count < 32 && incoming < 32) || (_specint)count >= 1152921504606846976)))
  _ensures(return != 0 ==> (_specint)return >= 2 * (_specint)count && (_specint)return <= 4 * (_specint)count)
{
  if (!count || !incoming || (count < 32U && incoming < 32U) || count >= 1152921504606846976ULL) return 0U;
  uint64_t cap = 2U;
  while (cap / 2U < count)
    _invariant(cap >= 2 && (_specint)cap <= 4 * (_specint)count)
    _decreases(4 * (_specint)count - cap)
  {
    cap = cap + cap;
  }
  return cap;
}

#define FEMU_FS_LISTEN_EMPTY 1U
#define FEMU_FS_LISTEN_COMPARE 2U
/* Only compare buffers of equal, nonzero length. Empty names or values need no memory access. */
static inline uint32_t femu_fs_listen_match(bool eligible, size_t current, size_t previous)
  _ensures(return == (!eligible || current != previous ? 0 : current == 0 ? 1 : 2))
  _ensures(return == 2 ==> current == previous && current > 0)
{
  if (!eligible || current != previous) return 0U;
  return current == 0U ? FEMU_FS_LISTEN_EMPTY : FEMU_FS_LISTEN_COMPARE;
}

/* Security Rules receive the query's exact limit and offset for LIST and no query bounds for GET. */
static inline void femu_fs_listen_query_context(bool documents, bool limited, uint32_t limit, uint32_t offset,
                                               _out bool *has_limit, _out int64_t *limit_value,
                                               _out bool *has_offset, _out int64_t *offset_value)
  _ensures(*has_limit == (!documents && limited))
  _ensures(*has_offset == (!documents && offset > 0))
  _ensures((*limit_value == (documents ? 0 : limit)) && (*offset_value == (documents ? 0 : offset)))
{
  *has_limit = !documents && limited;
  *has_offset = !documents && offset != 0U;
  *limit_value = documents ? 0LL : (int64_t)limit;
  *offset_value = documents ? 0LL : (int64_t)offset;
}

/* The fixed token body is followed by exactly eight bytes of scope, after the protocol domain separator. */
static inline void femu_fs_listen_token_suffix(_array uint8_t *dst, _array const uint8_t *body, _array const uint8_t *scope)
  _requires(dst._length == 40 && body._length == 32 && scope._length == 8)
  _ensures(_forall(size_t j, j < 32 ==> dst[j] == body[j]))
  _ensures(_forall(size_t j, j < 8 ==> dst[32 + j] == scope[j]))
{
  size_t i = 0U;
  while (i < 32U)
    _invariant(i <= 32 && dst._length == 40 && body._length == 32 && scope._length == 8)
    _invariant(_forall(size_t j, j < i ==> dst[j] == body[j]))
    _decreases(32 - i)
  {
    dst[i] = body[i];
    ++i;
  }
  size_t k = 0U;
  while (k < 8U)
    _invariant(k <= 8 && dst._length == 40 && body._length == 32 && scope._length == 8)
    _invariant(_forall(size_t j, j < 32 ==> dst[j] == body[j]))
    _invariant(_forall(size_t j, j < k ==> dst[32 + j] == scope[j]))
    _decreases(8 - k)
  {
    dst[32U + k] = scope[k];
    ++k;
  }
}

#endif
