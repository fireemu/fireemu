#ifndef FEMU_FS_TX_POLICY_H
#define FEMU_FS_TX_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "femu_clock.h"
#include "pal.h"

/* A signed upper limb and an unsigned lower limb represent one mathematical nanosecond count. */
#define FEMU_FS_NS(hi, lo) ((_specint)(hi) * ((_specint)18446744073709551615ULL + 1) + (_specint)(lo))
#define FEMU_FS_DUE(now, start, budget) (FEMU_FS_NS((start).hi, (start).lo) + (budget) > FEMU_FS_NS(9223372036854775807LL, 18446744073709551615ULL) || FEMU_FS_NS((now).hi, (now).lo) >= FEMU_FS_NS((start).hi, (start).lo) + (budget))

/* An unrepresentable deadline expires immediately, just as a failed checked addition does. */
static inline bool femu_fs_deadline_reached(femu_i128_t now, femu_i128_t start, uint64_t budget)
  _ensures(return == FEMU_FS_DUE(now, start, budget))
{
  uint64_t room = 18446744073709551615ULL - start.lo;
  if (budget <= room) return now.hi > start.hi || (now.hi == start.hi && now.lo >= start.lo + budget);
  if (start.hi == 9223372036854775807LL) return true;
  if (now.hi <= start.hi) return false;
  return now.hi > start.hi + 1LL || now.lo >= budget - room - 1ULL;
}

static inline bool tx_entry_is_expired(femu_i128_t now, femu_i128_t created, femu_i128_t used, bool strict)
  _ensures(return == (FEMU_FS_DUE(now, created, 270000000000ULL) || (strict ? FEMU_FS_DUE(now, used, 120000000000ULL) : FEMU_FS_DUE(now, used, 60000000000ULL))))
{
  if (femu_fs_deadline_reached(now, created, 270000000000ULL)) return true;
  if (strict) return femu_fs_deadline_reached(now, used, 120000000000ULL);
  return femu_fs_deadline_reached(now, used, 60000000000ULL);
}

#undef FEMU_FS_DUE
#undef FEMU_FS_NS

/* A duplicate rollback is idempotent. Only a new ID replaces the head and advances it. */
static inline size_t tx_remember_rolled_back(_array uint64_t *ids, size_t head, uint64_t id)
  _requires(ids._length == 256 && head < 256)
  _ensures(return < 256)
  _ensures((return != head) == _forall(size_t j, j < 256 ==> _old(ids[j]) != id))
  _ensures(return != head ==> (ids[head] == id && return == (head == 255 ? 0 : head + 1)))
  _ensures(_forall(size_t j, (j < 256 && (return == head || j != head)) ==> ids[j] == _old(ids[j])))
{
  size_t i = 0U;
  while (i < 256U)
    _invariant(i <= 256 && head < 256 && ids._length == 256)
    _invariant(_forall(size_t j, j < i ==> ids[j] != id))
    _invariant(_forall(size_t j, j < 256 ==> ids[j] == _old(ids[j])))
    _decreases(256 - i)
  {
    if (ids[i] == id) return head;
    i++;
  }
  ids[head] = id;
  return head == 255U ? 0U : head + 1U;
}

static inline bool tx_was_rolled_back(_array const uint64_t *ids, uint64_t id)
  _requires(ids._length == 256)
  _ensures(return == (id != 0 && !_forall(size_t j, j < 256 ==> ids[j] != id)))
{
  if (id == 0ULL) return false;
  size_t i = 0U;
  while (i < 256U)
    _invariant(i <= 256 && ids._length == 256 && id != 0)
    _invariant(_forall(size_t j, j < i ==> ids[j] != id))
    _decreases(256 - i)
  {
    if (ids[i] == id) return true;
    i++;
  }
  return false;
}

/* Compare creation instants first. IDs are issued in begin order and break an exact tie. */
static inline bool tx_is_older(int32_t time_order, uint64_t first_id, uint64_t second_id)
  _ensures(return == (time_order < 0 || (time_order == 0 && first_id < second_id)))
{
  if (time_order != 0) return time_order < 0;
  return first_id < second_id;
}

/* No committed snapshot, the current tree, or a search in retained history. */
static inline uint32_t femu_fs_history_source(bool committed, int32_t order)
  _ensures(return == (!committed ? 0 : order >= 0 ? 1 : 2))
{
  if (!committed) return 0U;
  return order >= 0 ? 1U : 2U;
}

/* Select a newer eligible entry, retaining the first match for equal timestamps. */
static inline bool femu_fs_history_better(bool valid, int32_t against_request, bool selected, int32_t against_best)
  _ensures(return == (valid && against_request <= 0 && (!selected || against_best > 0)))
{
  if (!valid || against_request > 0) return false;
  return !selected || against_best > 0;
}

/* Future and pre-creation timestamps take precedence over the retention error. The creation instant refuses every time
 * before it only when it is the database's own (`exact`: configured, or `productionExact`). Otherwise it is when this
 * process started, and a time before it that is still retained reads the initial state. */
static inline uint32_t femu_fs_read_window(int32_t against_now, bool created, bool exact, int32_t against_creation,
                                           bool retained, int32_t against_oldest)
  _ensures(return == (against_now > 0 ? 1
                      : (created && against_creation < 0 && (exact || (retained && against_oldest < 0))) ? 2
                      : (retained && against_oldest < 0) ? 3 : 0))
{
  if (against_now > 0) return 1U;
  bool expired = retained && against_oldest < 0;
  if (created && against_creation < 0 && (exact || expired)) return 2U;
  return expired ? 3U : 0U;
}

/* A big-endian encoding of the pair writes the project length before the database length. */
static inline uint64_t femu_fs_database_frame(uint32_t project, uint32_t database)
  _ensures((_specint)return == (_specint)project * 4294967296ULL + (_specint)database)
{
  return (uint64_t)project * 4294967296ULL + (uint64_t)database;
}

/* The token contains three 8-byte fields followed by the 8-byte tag. */
static inline bool femu_fs_tx_token_kind(size_t length, bool present)
  _ensures(return == (length == 32 && present))
  _ensures(return ==> length >= 24 + 8)
{
  return present && length == 32U;
}

/* A zero transaction ID or another database is invalid even if the incarnation has changed. */
static inline uint32_t femu_fs_tx_identity(uint64_t id, uint64_t database, uint64_t expected, bool current)
  _ensures(return == (id == 0 || database != expected ? 2 : current ? 0 : 6))
{
  if (id == 0ULL || database != expected) return 2U;
  return current ? 0U : 6U;
}

static inline bool femu_fs_tx_slot_matches(uint32_t state, uint64_t id, uint64_t wanted)
  _ensures(return == (state != 0 && id == wanted))
{
  return state != 0U && id == wanted;
}

/* Values that own variable data require a slice, vector, array or map clone. */
static inline uint32_t femu_fs_clone_kind(uint32_t kind)
  _ensures(return == (kind == 5 || kind == 6 || kind == 7 ? 1 : kind == 10 ? 2 : kind == 9 ? 3 : kind == 11 ? 4 : 0))
{
  if (kind == 5U || kind == 6U || kind == 7U) return 1U;
  if (kind == 10U) return 2U;
  if (kind == 9U) return 3U;
  return kind == 11U ? 4U : 0U;
}

/* Value operand, empty composite, owned subfilters, or a composite too large to allocate. */
static inline uint32_t femu_fs_filter_clone(uint32_t kind, size_t count, size_t limit)
  _ensures(return == (kind == 0 ? 1 : kind == 2 || kind == 3 ? (count == 0 ? 2 : count > limit ? 4 : 3) : 0))
  _ensures(return == 3 ==> (count > 0 && count <= limit))
{
  if (kind == 0U) return 1U;
  if (kind != 2U && kind != 3U) return 0U;
  if (count == 0U) return 2U;
  return count <= limit ? 3U : 4U;
}

/* Skip absent or empty data. A nonempty array owns exactly count elements. */
static inline uint32_t femu_fs_clone_count(bool present, size_t count, size_t limit)
  _ensures(return == (!present || count == 0 ? 0 : count > limit ? 2 : 1))
  _ensures(return == 1 ==> (count > 0 && count <= limit))
{
  if (!present || count == 0U) return 0U;
  return count <= limit ? 1U : 2U;
}

static inline bool femu_fs_tx_access(bool requested_read_only, bool admin, bool allow_end_users)
  _ensures(return == (requested_read_only || admin || allow_end_users))
{
  return requested_read_only || admin || allow_end_users;
}

/* Free slots have priority over terminal slots. Only active entries can expire. */
static inline uint32_t femu_fs_tx_slot_kind(uint32_t state)
  _ensures(return == (state == 0 ? 1 : state == 3 || state == 4 ? 2 : state == 1 || state == 2 ? 3 : 0))
{
  if (state == 0U) return 1U;
  if (state == 3U || state == 4U) return 2U;
  return state == 1U || state == 2U ? 3U : 0U;
}

/* Pin the latest or a historical snapshot only for a read-only transaction. */
static inline uint32_t femu_fs_pin_policy(bool read_only, bool historical)
  _ensures(return == (!read_only ? 0 : historical ? 2 : 1))
{
  if (!read_only) return 0U;
  return historical ? 2U : 1U;
}

/* A refused commit remains eligible for rollback after termination. */
static inline uint32_t femu_fs_rollback_action(bool found, uint32_t state, bool refused)
  _ensures(return == (found && refused ? 1 : !found || state == 4 ? 2 : state == 3 ? 3 : 0))
{
  if (!found) return 2U;
  if (refused) return 1U;
  if (state == 4U) return 2U;
  return state == 3U ? 3U : 0U;
}

/* What `beginTransaction` does with the transaction its `retryTransaction` names: 0 begin the new attempt, 1 refuse a token
 * this database never issued, 2 refuse a read-only transaction, whether or not it is over, 3 roll the named attempt back
 * and then begin. The client that retries a live attempt gave it up, so its locks must not hold up the attempts of others
 * or the new one. An issued token whose slot was reused names an attempt that is over. */
static inline uint32_t femu_fs_retry_action(bool issued, bool found, bool read_only, bool live)
  _ensures(return == (!issued ? 1 : found && read_only ? 2 : found && live ? 3 : 0))
{
  if (!issued) return 1U;
  if (!found) return 0U;
  if (read_only) return 2U;
  return live ? 3U : 0U;
}

/* A read must distinguish a refused commit, a deadlock victim and an ordinary missing or inactive slot. */
static inline uint32_t femu_fs_read_tx_error(bool found, uint32_t state, bool refused, bool victim)
  _ensures(return == (found && refused ? 2 : !found || (state != 1 && state != 2) ? (found && victim ? 12 : 6) : 0))
{
  if (!found) return 6U;
  if (refused) return 2U;
  if (state == 1U || state == 2U) return 0U;
  return victim ? 12U : 6U;
}

/* Grow the parallel key arrays and query array without wrapping a byte count. Zero means no usable capacity. */
static inline size_t femu_fs_tx_read_capacity(size_t capacity, size_t initial, size_t limit)
  _ensures(return <= limit)
  _ensures((_specint)return == (capacity == 0 ? (initial <= limit ? initial : 0) :
                                (_specint)capacity * 2 <= (_specint)limit ? (_specint)capacity * 2 : 0))
  _ensures(return != 0 ==> return > capacity)
{
  if (capacity == 0U) return initial <= limit ? initial : 0U;
  if (capacity > limit || capacity > limit - capacity) return 0U;
  return capacity + capacity;
}

/* Only a read-write slot records reads. All required fields must fit in the retained query. */
static inline uint32_t femu_fs_tx_record_mode(bool found, uint32_t state, size_t required)
  _ensures(return == (!found || state != 1 ? 0 : required > 5 ? 2 : 1))
  _ensures(return == 1 ==> required <= 5)
{
  if (!found || state != 1U) return 0U;
  return required <= 5U ? 1U : 2U;
}

static inline bool femu_fs_lock_accepts(bool decoded, bool oom, bool matched)
  _ensures(return == (!decoded || oom || matched))
{
  return !decoded || oom || matched;
}

/* A malformed path and transformations in scope conservatively match. Only a scoped filter needs evaluation. */
static inline uint32_t femu_fs_lock_scope(bool parsed, bool in_scope, bool filter, bool transformed)
  _ensures(return == (!parsed ? 1 : !in_scope ? 0 : !filter || transformed ? 1 : 2))
{
  if (!parsed) return 1U;
  if (!in_scope) return 0U;
  return !filter || transformed ? 1U : 2U;
}

static inline bool femu_fs_tx_wait_kind(uint64_t owner, size_t count, size_t limit)
  _ensures(return == (owner != 0 && count > 0 && count <= limit))
{
  return owner != 0ULL && count > 0U && count <= limit;
}

static inline bool femu_fs_tx_wait_copy(bool name, bool has_after, bool after)
  _ensures(return == (name && (!has_after || after)))
{
  return name && (!has_after || after);
}

/* TransactionOptions uses 0 for inheritance, 1 for optimistic and 2 for pessimistic. */
static inline bool femu_fs_tx_optimistic(uint32_t requested, bool database)
  _ensures(return == (requested == 1 || (requested == 0 && database)))
{
  return requested == 1U || (requested == 0U && database);
}

static inline bool femu_fs_tx_mode_valid(uint64_t mode)
  _ensures(return == (mode <= 2))
{
  return mode <= 2U;
}

static inline bool femu_fs_tx_field_valid(bool canonical, bool alias, bool allow_null, bool null_value)
  _ensures(return == (!(canonical && alias) && (allow_null || !null_value)))
{
  return !(canonical && alias) && (allow_null || !null_value);
}

static inline bool femu_fs_tx_holder(bool self, bool optimistic, uint32_t state, uint64_t database, uint64_t expected)
  _ensures(return == (!self && !optimistic && state == 1 && database == expected))
{
  return !self && !optimistic && state == 1U && database == expected;
}

/* A 2 marks an older holder in a cycle, a 1 a younger holder in a cycle, and a 0 an unrelated wait. A self-abort precedes any release of younger holders. */
static inline uint32_t femu_fs_lock_resolution(_array const uint8_t *relation, size_t count)
  _requires(count <= relation._length)
  _ensures(return <= 2)
  _ensures((return == 2) == !_forall(size_t j, j < count ==> relation[j] != 2))
  _ensures((return == 0) == _forall(size_t j, j < count ==> relation[j] == 1))
{
  bool wait = false;
  size_t i = 0U;
  while (i < count)
    _invariant(i <= count && count <= relation._length)
    _invariant(_forall(size_t j, j < i ==> relation[j] != 2))
    _invariant(!wait == _forall(size_t j, j < i ==> relation[j] == 1))
    _decreases(count - i)
  {
    if (relation[i] == 2U) return 2U;
    if (relation[i] != 1U) wait = true;
    i++;
  }
  return wait ? 1U : 0U;
}

static inline uint32_t femu_fs_tx_options(bool ro, bool ro_object, bool rw, bool rw_object)
  _ensures(return == (ro && rw ? 3 : ro ? (ro_object ? 1 : 3) : rw ? (rw_object ? 2 : 3) : 0))
{
  if (ro && rw) return 3U;
  if (ro) return ro_object ? 1U : 3U;
  if (rw) return rw_object ? 2U : 3U;
  return 0U;
}

/* Decode failures other than OOM need a field-specific error message. */
static inline uint32_t femu_fs_tx_decode(uint32_t status)
  _ensures(return == (status == 0 ? 0 : status == 1 ? 1 : 2))
{
  if (status == 0U) return 0U;
  return status == 1U ? 1U : 2U;
}

static inline uint32_t femu_fs_selector_case(bool transaction, bool begin, bool time)
  _ensures(return == ((transaction && begin) || (transaction && time) || (begin && time) ? 4 :
                      transaction ? 1 : begin ? 2 : time ? 3 : 0))
{
  if (transaction) return begin || time ? 4U : 1U;
  if (begin) return time ? 4U : 2U;
  return time ? 3U : 0U;
}

/* Validate a timestamp before reporting a missing database. No other selector may acquire a missing database. */
static inline uint32_t femu_fs_read_route(uint32_t selector, bool missing)
  _ensures(return == (selector == 3 ? 3 : missing ? 4 : selector == 1 ? 1 : selector == 2 ? 2 : 0))
{
  if (selector == 3U) return 3U;
  if (missing) return 4U;
  if (selector == 1U) return 1U;
  return selector == 2U ? 2U : 0U;
}

/* Null and empty retry tokens do not start a byte decode. A present non-string is invalid. */
static inline uint32_t femu_fs_retry_token_action(bool present, bool null_value, bool string, size_t length)
  _ensures(return == (!present || null_value ? 0 : !string ? 1 : length == 0 ? 0 : 2))
  _ensures(return == 2 ==> (present && !null_value && string && length > 0))
{
  if (!present || null_value) return 0U;
  if (!string) return 1U;
  return length == 0U ? 0U : 2U;
}

#endif
