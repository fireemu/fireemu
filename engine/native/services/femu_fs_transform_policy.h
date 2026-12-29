#ifndef FEMU_FS_TRANSFORM_POLICY_H
#define FEMU_FS_TRANSFORM_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* No work, allocate the result vector, or reject a batch over the transform limit. */
static inline uint32_t femu_fs_transform_state(size_t count)
  _ensures(return == (count == 0 ? 0 : count > 500 ? 2 : 1))
  _ensures(return == 1 ==> (count >= 1 && count <= 500))
{
  if (count == 0U) return 0U;
  return count <= 500U ? 1U : 2U;
}

/* The limit is expressed in units of one destination element. No pointer is advanced on failure. */
static inline bool femu_fs_bounded_growth(size_t used, size_t amount, size_t limit, _out size_t *total)
  _ensures(return == ((_specint)used + (_specint)amount <= (_specint)limit))
  _ensures(return ==> (*total <= limit && (_specint)*total == (_specint)used + (_specint)amount))
  _ensures(!return ==> *total == 0)
{
  *total = 0U;
  if (used > limit || amount > limit - used) return false;
  *total = used + amount;
  return true;
}

/* An array transform over the base array: appending keeps every element, removing only those no operand equals. */
static inline bool femu_fs_array_keeps(bool append, bool listed)
  _ensures(return == (append || !listed))
{
  return append || !listed;
}

/* Of the operands equal to each other the first is appended, unless the base array has one already. */
static inline bool femu_fs_array_appends(bool first_of_equals, bool present)
  _ensures(return == (first_of_equals && !present))
{
  return first_of_equals && !present;
}

/* Array transforms add one level to the number of parent maps. */
static inline size_t femu_fs_transform_depth(size_t segments, bool array)
  _ensures(return == (segments == 0 || array ? segments : segments - 1))
  _ensures(return <= segments)
{
  if (segments == 0U || array) return segments;
  return segments - 1U;
}

/* Invalid operand, replace a non-number, saturating integer addition, or floating-point addition. */
static inline uint32_t femu_fs_increment_mode(uint32_t previous, uint32_t operand)
  _ensures(return == (operand != 2 && operand != 3 ? 0 : previous != 2 && previous != 3 ? 1 :
                      previous == 2 && operand == 2 ? 2 : 3))
{
  if (operand != 2U && operand != 3U) return 0U;
  if (previous != 2U && previous != 3U) return 1U;
  return previous == 2U && operand == 2U ? 2U : 3U;
}

/* Invalid operand, take operand, retain previous NaN, or compare numeric values. */
static inline uint32_t femu_fs_extremum_mode(uint32_t previous, uint32_t operand, bool previous_nan, bool operand_nan)
  _ensures(return == (operand != 2 && operand != 3 ? 0 : previous != 2 && previous != 3 ? 1 :
                      previous_nan ? 2 : operand_nan ? 1 : 3))
{
  if (operand != 2U && operand != 3U) return 0U;
  if (previous != 2U && previous != 3U) return 1U;
  if (previous_nan) return 2U;
  return operand_nan ? 1U : 3U;
}

/* Absent or empty, wrong type, allocation would wrap, or materialize values. */
static inline uint32_t femu_fs_array_payload(bool present, bool array, size_t count, size_t capacity)
  _ensures(return == (!present ? 0 : !array ? 1 : count == 0 ? 0 : count > capacity ? 2 : 3))
  _ensures(return == 3 ==> (present && array && count > 0 && count <= capacity))
{
  if (!present) return 0U;
  if (!array) return 1U;
  if (count == 0U) return 0U;
  return count > capacity ? 2U : 3U;
}

/* Missing fields are empty only for an empty document or one containing just a name. */
static inline uint32_t femu_fs_document_encoding(bool fields, bool object, size_t members, bool name)
  _ensures(return == (fields ? (object ? 1 : 2) : members == 0 || (members == 1 && name) ? 0 : 3))
{
  if (fields) return object ? 1U : 2U;
  return members == 0U || (members == 1U && name) ? 0U : 3U;
}

static inline uint32_t femu_fs_document_body(bool empty, bool object)
  _ensures(return == (empty ? 1 : object ? 2 : 0))
{
  if (empty) return 1U;
  return object ? 2U : 0U;
}

/* Preserve the first matching query key and reject an exists/updateTime conflict in either order. */
static inline uint32_t femu_fs_mask_target(bool mask, bool exists, bool time, bool prior_exists, bool prior_time)
  _ensures(return == (mask ? 1 : exists ? (prior_time ? 4 : 2) : time ? (prior_exists ? 4 : 3) : 0))
{
  if (mask) return 1U;
  if (exists) return prior_time ? 4U : 2U;
  if (time) return prior_exists ? 4U : 3U;
  return 0U;
}

/* Strict write query parameter table selector: 0 none, 1 CreateDocument, 2 UpdateDocument, 3 DeleteDocument. */
static inline uint32_t femu_fs_write_query_kind(bool strict, bool collection_route, bool post, bool patch, bool del)
  _ensures(return == (!strict ? 0 : (collection_route && post) ? 1 : (!collection_route && patch) ? 2 : (!collection_route && del) ? 3 : 0))
{
  if (!strict) return 0U;
  if (collection_route && post) return 1U;
  if (!collection_route && patch) return 2U;
  if (!collection_route && del) return 3U;
  return 0U;
}

/* A CreateDocument document_id must be a single path segment (no '/', and neither "." nor ".."). */
static inline bool femu_fs_doc_id_segment_ok(_array const uint8_t *buf, size_t len)
  _requires(buf._length == len)
  _ensures(return == (!(len == 1 && buf[0] == 46) && !(len == 2 && buf[0] == 46 && buf[1] == 46) &&
                      _forall(size_t k, k < len ==> buf[k] != 47)))
{
  if (len == 1U && buf[0] == 46U) return false;
  if (len == 2U && buf[0] == 46U && buf[1] == 46U) return false;
  for (size_t i = 0U; i < len; i++)
    _invariant(i <= len)
    _invariant(_forall(size_t k, k < i ==> buf[k] != 47))
    _decreases(len - i)
  {
    if (buf[i] == 47U) return false;
  }
  return true;
}

/* A oneof conflict precedes either type error. The final two cases permit reading the matching union member. */
static inline uint32_t femu_fs_precondition_case(bool exists, bool boolean, bool time, bool text)
  _ensures(return == (exists && time ? 1 : exists ? (boolean ? 4 : 2) : time ? (text ? 5 : 3) : 0))
  _ensures(return == 4 ==> (exists && boolean && !time))
  _ensures(return == 5 ==> (!exists && time && text))
{
  if (exists && time) return 1U;
  if (exists) return boolean ? 4U : 2U;
  if (time) return text ? 5U : 3U;
  return 0U;
}

/* `REQUEST_TIME` (`FieldValue.serverTimestamp()`) has millisecond precision and is never later than `commit_ts`
 * (`write.proto` and `spec/compatibility/observations/2026-12-29-firestore-request-time-and-key-order.json`). */
static inline uint32_t femu_fs_request_time_nanos(uint32_t commit_nanos)
  _requires(commit_nanos < 1000000000)
  _ensures(return <= commit_nanos && return < 1000000000 && return % 1000000 == 0 && commit_nanos - return < 1000000)
{
  return (commit_nanos / 1000000U) * 1000000U;
}

/* Empty maps need no storage. Each entry must have space for both a key pair and its value. */
static inline uint32_t femu_fs_parallel_extent(size_t count, size_t entries, size_t values)
  _ensures(return == (count == 0 ? 0 : count > entries || count > values ? 2 : 1))
  _ensures(return == 1 ==> (count > 0 && count <= entries && count <= values))
{
  if (count == 0U) return 0U;
  return count <= entries && count <= values ? 1U : 2U;
}

#endif
