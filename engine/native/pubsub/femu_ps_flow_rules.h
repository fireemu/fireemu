#ifndef FEMU_PS_FLOW_RULES_H
#define FEMU_PS_FLOW_RULES_H

/* Pub/Sub publish, service admission, streaming pull and pusher decisions over scalars and bytes
 * (femu_ps_publish.c, femu_ps_service.c, femu_ps_stream.c, femu_ps_pusher.c, femu_ps_push.c), proved with
 * C-with-PAL (scripts/verify-pal.sh). The callers keep the registry, buffers and sockets; every choice they make is
 * one of these. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

_include_pulse(PsFlow,
  let rec grow (c need: int) : Tot int (decreases (if c > 0 && c < need then need - c else 0)) =
    if c <= 0 || c >= need then c else grow (2 * c) need
)

/* --- Publication (femu_ps_publish.c) --- */

/* A name is echoed in "<kind> <name> not found" only when it is nonempty and every byte is printable ASCII other
 * than the space (0x21..0x7e). */
static inline bool femu_ps_name_printable(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n > 0 && _forall(size_t i, i < n ==> (s[i] > 32 && s[i] < 127))))
{
  if (n == 0U) return false;
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t k, k < i ==> (s[k] > 32 && s[k] < 127)))
  {
    if (s[i] <= 32U || s[i] >= 127U) return false;
  }
  return true;
}

/* At most 1000 messages in one publish (state.rs:2147). */
static inline bool femu_ps_publish_count_ok(uint64_t count)
  _ensures(return == (count <= 1000))
{
  return count <= 1000U;
}

/* The next broker message counter: refused once `counter` reached the identifier space `span`, else one more. */
static inline bool femu_ps_message_counter_next(uint64_t counter, uint64_t span, _out uint64_t *next)
  _ensures(return == (counter < span))
  _ensures(return ==> *next == counter + 1)
  _ensures(!return ==> *next == counter)
{
  *next = counter;
  if (counter >= span) return false;
  *next = counter + 1U;
  return true;
}

/* Chosen message ids (state.rs:2120): 1 refused (an empty id), 0 accepted at once (fewer than two ids, so none can
 * repeat), 2 refused because `count` ids of `unit` bytes do not fit in memory, 3 sort them to look for a repeat. */
static inline uint32_t femu_ps_chosen_ids_plan(bool any_empty, uint64_t count, uint64_t unit)
  _requires(unit > 0)
  _ensures(any_empty ==> return == 1)
  _ensures(!any_empty && count < 2 ==> return == 0)
  _ensures(!any_empty && count >= 2 && (_specint)count * (_specint)unit > 18446744073709551615 ==> return == 2)
  _ensures(!any_empty && count >= 2 && (_specint)count * (_specint)unit <= 18446744073709551615 ==> return == 3)
{
  if (any_empty) return 1U;
  if (count < 2U) return 0U;
  if (count > 18446744073709551615ULL / unit) return 2U;
  return 3U;
}

/* A prepared publication is still current: the topic was not recreated and no other publication took a message
 * number since (state.rs:2215). */
static inline bool femu_ps_publication_current(uint64_t incarnation, uint64_t prepared_incarnation, uint64_t counter,
                                               uint64_t initial_counter)
  _ensures(return == (incarnation == prepared_incarnation && counter == initial_counter))
{
  return incarnation == prepared_incarnation && counter == initial_counter;
}

/* A subscription is in a topic's set (`topic_subs`): attached, and its topic is that one. */
static inline bool femu_ps_topic_member(bool attached, bool same_topic)
  _ensures(return == (attached && same_topic))
{
  return attached && same_topic;
}

/* A member of the topic takes the messages itself unless a Cloud Function owns it. */
static inline bool femu_ps_fans_out(bool member, bool function_owned)
  _ensures(return == (member && !function_owned))
{
  return member && !function_owned;
}

/* A subscription's filter admits a message: no filter, or the filter matched. */
static inline bool femu_ps_filter_admits(bool has_filter, bool matches)
  _ensures(return == (!has_filter || matches))
{
  return !has_filter || matches;
}

/* The publish instant of a commit: that of the first prepared message, `now` for an empty publication. */
static inline int64_t femu_ps_publish_time(uint64_t count, int64_t first, int64_t now)
  _ensures(return == (count > 0 ? first : now))
{
  return count > 0U ? first : now;
}

/* The `at`-th member seen at commit matches the admission: there were that many members, and the name is the same. */
static inline bool femu_ps_admission_name(uint64_t at, uint64_t recorded, bool same_name)
  _ensures(return == (at < recorded && same_name))
{
  return at < recorded && same_name;
}

/* The admission is unchanged in size: as many members and snapshots as recorded. */
static inline bool femu_ps_admission_counts(uint64_t members, uint64_t recorded_members, uint64_t snapshots,
                                            uint64_t recorded_snapshots)
  _ensures(return == (members == recorded_members && snapshots == recorded_snapshots))
{
  return members == recorded_members && snapshots == recorded_snapshots;
}

/* The bytes to allocate for `len` (at least 1, so an empty copy is not a NULL result). */
static inline uint64_t femu_ps_alloc_size(uint64_t len)
  _ensures(return == (len > 0 ? len : 1))
{
  return len > 0U ? len : 1U;
}

/* --- Service admission (femu_ps_service.c, admission.rs) --- */

/* An acknowledge or deadline change names no ack id. */
static inline bool femu_ps_no_ack_ids(uint64_t count)
  _ensures(return == (count == 0))
{
  return count == 0U;
}

/* The labels of a wire topic that `validate_labels` checks: all of them under strict, none otherwise. */
static inline uint64_t femu_ps_labels_to_check(bool strict, uint64_t count)
  _ensures(return == (strict ? count : 0))
{
  return strict ? count : 0U;
}

/* `max_messages` must be positive. */
static inline bool femu_ps_max_messages_ok(int64_t value)
  _ensures(return == (value > 0))
{
  return value > 0;
}

/* An ack deadline of a request: 0 to 600 seconds. */
static inline bool femu_ps_ack_deadline_admits(int64_t value)
  _ensures(return == (value >= 0 && value <= 600))
{
  return value >= 0 && value <= 600;
}

/* `message_count`: 0 admitted (1..=1000), 1 too small, 2 too large. */
static inline uint32_t femu_ps_message_count_check(uint64_t count)
  _ensures(return == (count == 0 ? 1 : (count > 1000 ? 2 : 0)))
{
  if (count == 0U) return 1U;
  return count > 1000U ? 2U : 0U;
}

/* A publish request's size: 0 admitted, 1 past the 10 MiB payload limit, 2 past the 10,000,000-byte request size. */
static inline uint32_t femu_ps_request_size_check(uint64_t bytes)
  _ensures(return == (bytes > 10485760 ? 1 : (bytes > 10000000 ? 2 : 0)))
{
  if (bytes > 10485760U) return 1U;
  return bytes > 10000000U ? 2U : 0U;
}

/* Strict publication checks each message and the ordering keys before the batch rule when the batch could be
 * published at all (at most 1000 messages; the topic's existence is the caller's last test). */
static inline bool femu_ps_strict_batch(bool strict, uint64_t count)
  _ensures(return == (strict && count <= 1000))
{
  return strict && count <= 1000U;
}

/* A streaming frame with neither acks nor deadline changes changes nothing. */
static inline bool femu_ps_frame_empty(uint64_t acks, uint64_t modifies)
  _ensures(return == (acks == 0 && modifies == 0))
{
  return acks == 0U && modifies == 0U;
}

/* The flag of one update-mask path of a topic: 1 labels, 2 kms_key_name, 4 message_storage_policy, 8 its
 * allowed_persistence_regions, 16 its enforce_in_transit, 0 a path the update does not support. */
static inline uint32_t femu_ps_topic_mask_bit(bool labels, bool kms, bool whole, bool regions, bool enforce)
  _ensures(return == (labels ? 1 : (kms ? 2 : (whole ? 4 : (regions ? 8 : (enforce ? 16 : 0))))))
{
  if (labels) return 1U;
  if (kms) return 2U;
  if (whole) return 4U;
  if (regions) return 8U;
  return enforce ? 16U : 0U;
}

/* How a topic update sets its storage policy from the mask's flags (when the update so far succeeded): 0 not at
 * all, 1 the whole requested policy, 2 parts of it over the stored one. */
static inline uint32_t femu_ps_storage_update(bool ok, uint32_t bits)
  _requires(bits < 32)
  _ensures(return == (!ok ? 0 : ((bits / 4) % 2 == 1 ? 1 : ((bits / 8) % 2 == 1 || (bits / 16) % 2 == 1 ? 2 : 0))))
{
  if (!ok) return 0U;
  if ((bits / 4U) % 2U == 1U) return 1U;
  if ((bits / 8U) % 2U == 1U || (bits / 16U) % 2U == 1U) return 2U;
  return 0U;
}

/* Where a partial storage update takes its regions: 1 the request, 2 a copy of the stored ones, 0 none. */
static inline uint32_t femu_ps_regions_source(bool regions, bool stored_has_policy, uint64_t stored_count)
  _ensures(return == (regions ? 1 : (stored_has_policy && stored_count > 0 ? 2 : 0)))
{
  if (regions) return 1U;
  return stored_has_policy && stored_count > 0U ? 2U : 0U;
}

/* `enforce_in_transit` of a partial storage update: the request's when the mask names it (false when the request
 * has no policy), else the stored one's (false when none is stored). */
static inline bool femu_ps_enforce_in_transit(bool enforce, bool requested, bool requested_value, bool stored_has,
                                              bool stored_value)
  _ensures(return == (enforce ? (requested && requested_value) : (stored_has && stored_value)))
{
  if (enforce) return requested && requested_value;
  return stored_has && stored_value;
}

/* --- Streaming pull (femu_ps_stream.c, subscriber.rs) --- */

/* `OutputBudget::try_reserve`: a batch goes out when nothing is queued, or when it fits beside what is. */
static inline bool femu_ps_stream_budget_admits(uint64_t queued, uint64_t bound, uint64_t budget)
  _ensures(return == (queued == 0 || ((_specint)bound <= (_specint)budget &&
                                      (_specint)queued <= (_specint)budget - (_specint)bound)))
{
  if (queued == 0U) return true;
  return bound <= budget && queued <= budget - bound;
}

/* `stream_pull_max`: `batch` without a message credit, else the credit left after the outstanding leases, at most
 * `batch`. */
static inline uint64_t femu_ps_stream_pull_max(bool has_limit, uint64_t limit, uint64_t outstanding, uint64_t batch)
  _ensures(!has_limit ==> return == batch)
  _ensures(has_limit && limit <= outstanding ==> return == 0)
  _ensures(has_limit && limit > outstanding ==> return == (limit - outstanding < batch ? limit - outstanding : batch))
{
  if (!has_limit) return batch;
  uint64_t left = limit > outstanding ? limit - outstanding : 0U;
  return left < batch ? left : batch;
}

/* The capacity of the outstanding-id list once it must hold `need`: 16 or `cap`, doubled until it fits. 0 refuses a
 * need past 2^58 ids (the list's size in bytes would leave 64 bits). */
static inline uint64_t femu_ps_stream_list_cap(uint64_t cap, uint64_t need)
  _requires(cap <= need)
  _ensures(need > 288230376151711744 ==> return == 0)
  _ensures(need <= 288230376151711744 ==> need <= return)
  _ensures(need <= 288230376151711744 ==>
           (_Bool)_inline_pulse(UInt64.v $(return) == PsFlow.grow (if UInt64.v $(cap) = 0 then 16 else UInt64.v $(cap)) (UInt64.v $(need))))
{
  if (need > 288230376151711744ULL) return 0U;
  uint64_t grown = cap == 0U ? 16U : cap;
  while (grown < need)
    _invariant(0 < grown && grown <= 2 * need + 16 && need <= 288230376151711744)
    _invariant((_Bool)_inline_pulse(PsFlow.grow (UInt64.v $(grown)) (UInt64.v $(need)) ==
                                    PsFlow.grow (if UInt64.v $(cap) = 0 then 16 else UInt64.v $(cap)) (UInt64.v $(need))))
    _decreases(need - grown)
  {
    grown = grown + grown;
  }
  return grown;
}

/* A frame's lease for later deliveries: the new one when it gives one, else the one in force. */
static inline uint32_t femu_ps_stream_lease_next(uint32_t current, uint32_t frame)
  _ensures(return == (frame > 0 ? frame : current))
{
  return frame > 0U ? frame : current;
}

/* A lease of `seconds` in nanoseconds (exact: at most 2^32 * 10^9 < 2^63). */
static inline int64_t femu_ps_lease_nanos(uint32_t seconds)
  _ensures((_specint)return == (_specint)seconds * 1000000000)
{
  return (int64_t)seconds * 1000000000LL;
}

/* A strict client that half-closes before anything arrived still gets its delivery. */
static inline bool femu_ps_stream_half_close_delivers(bool strict, bool delivered)
  _ensures(return == (strict && !delivered))
{
  return strict && !delivered;
}

/* The status of an opener that does not decode: INTERNAL (13) for malformed bytes, else RESOURCE_EXHAUSTED (8). */
static inline uint32_t femu_ps_stream_decode_status(bool malformed)
  _ensures(return == (malformed ? 13 : 8))
{
  return malformed ? 13U : 8U;
}

/* A message of `len` bytes is within gRPC's `max` (decoding a request, encoding a response). */
static inline bool femu_ps_grpc_within(uint64_t len, uint64_t max)
  _ensures(return == (len <= max))
{
  return len <= max;
}

/* After a streaming pull: 0 failed, 1 nothing received, 2 remember the leases against the credit then send,
 * 3 send. */
static inline uint32_t femu_ps_stream_after_pull(bool ok, uint64_t received, bool has_limit)
  _ensures(return == (!ok ? 0 : (received == 0 ? 1 : (has_limit ? 2 : 3))))
{
  if (!ok) return 0U;
  if (received == 0U) return 1U;
  return has_limit ? 2U : 3U;
}

/* --- The pusher (femu_ps_pusher.c, push.rs) --- */

/* The deadline of a push request: `now` plus the ack deadline (10 s when the subscription has none) in
 * milliseconds, saturated at 2^64 - 1. */
static inline uint64_t femu_ps_push_deadline_ms(uint64_t now, uint32_t ack_seconds)
  _ensures((_specint)now + (ack_seconds == 0 ? 10000 : (_specint)ack_seconds * 1000) <= 18446744073709551615 ==>
           (_specint)return == (_specint)now + (ack_seconds == 0 ? 10000 : (_specint)ack_seconds * 1000))
  _ensures((_specint)now + (ack_seconds == 0 ? 10000 : (_specint)ack_seconds * 1000) > 18446744073709551615 ==>
           return == 18446744073709551615)
{
  uint64_t wait = ack_seconds == 0U ? 10000U : (uint64_t)ack_seconds * 1000U;
  if (wait > 18446744073709551615ULL - now) return 18446744073709551615ULL;
  return now + wait;
}

/* A request has run past its deadline. */
static inline bool femu_ps_push_expired(uint64_t now, uint64_t deadline)
  _ensures(return == (now >= deadline))
{
  return now >= deadline;
}

/* One `send`: 0 it wrote `n > 0` bytes (go on), 1 the socket is full or interrupted (wait), 2 failed. */
static inline uint32_t femu_ps_send_step(int64_t n, bool retryable)
  _ensures(return == (n > 0 ? 0 : (n < 0 && retryable ? 1 : 2)))
{
  if (n > 0) return 0U;
  return n < 0 && retryable ? 1U : 2U;
}

/* One `recv`: 0 it read `n > 0` bytes, 1 the peer closed, 2 nothing more for now, 3 failed. */
static inline uint32_t femu_ps_recv_step(int64_t n, bool retryable)
  _ensures(return == (n > 0 ? 0 : (n == 0 ? 1 : (retryable ? 2 : 3))))
{
  if (n > 0) return 0U;
  if (n == 0) return 1U;
  return retryable ? 2U : 3U;
}

/* `n` more bytes keep a push response of `len` bytes within `max`. */
static inline bool femu_ps_response_fits(uint64_t len, uint64_t n, uint64_t max)
  _ensures(return == ((_specint)len + (_specint)n <= (_specint)max))
{
  return len <= max && n <= max - len;
}

/* The capacity of a push response buffer that must hold `need` bytes: `first` (the read chunk) or `cap`, doubled
 * until it fits, then at most `max`. */
static inline uint64_t femu_ps_response_cap(uint64_t cap, uint64_t need, uint64_t first, uint64_t max)
  _requires(first > 0 && need <= max && max <= 4611686018427387904)
  _ensures((_Bool)_inline_pulse(UInt64.v $(return) ==
    (let g = PsFlow.grow (if UInt64.v $(cap) = 0 then UInt64.v $(first) else UInt64.v $(cap)) (UInt64.v $(need)) in
     if g > UInt64.v $(max) then UInt64.v $(max) else g)))
  _ensures(need <= return && return <= max)
{
  uint64_t grown = cap == 0U ? first : cap;
  if (grown >= need) return grown > max ? max : grown;
  while (grown < need)
    _invariant(0 < grown && grown < 2 * need && need <= max && max <= 4611686018427387904)
    _invariant((_Bool)_inline_pulse(PsFlow.grow (UInt64.v $(grown)) (UInt64.v $(need)) ==
                                    PsFlow.grow (if UInt64.v $(cap) = 0 then UInt64.v $(first) else UInt64.v $(cap)) (UInt64.v $(need))))
    _decreases(need - grown)
  {
    grown = grown + grown;
  }
  return grown > max ? max : grown;
}

/* How a finished push step ends (`step` 0 wait, 1 acked, 2 failed, 3 gone; `current` whether the worker still owns
 * its subscription): 0 invalidated, nothing is touched; 1 nack the rest and back off; 2 acknowledge and go on. */
static inline uint32_t femu_ps_push_outcome(uint32_t step, bool current)
  _ensures(return == ((step == 3 || !current) ? 0 : (step == 2 ? 1 : 2)))
{
  if (step == 3U || !current) return 0U;
  return step == 2U ? 1U : 2U;
}

/* One more consecutive push failure, saturated at 2^32 - 1. */
static inline uint32_t femu_ps_failures_next(uint32_t failures)
  _ensures(return == (failures < 4294967295 ? failures + 1 : failures))
{
  return failures < 4294967295U ? failures + 1U : failures;
}

/* A subscription's push backoff: 0 none, 1 one of an older generation (drop it), 2 in force at `now`, 3 lapsed. */
static inline uint32_t femu_ps_backoff_state(bool found, bool same_generation, int64_t resume_at, int64_t now)
  _ensures(return == (!found ? 0 : (!same_generation ? 1 : (resume_at > now ? 2 : 3))))
{
  if (!found) return 0U;
  if (!same_generation) return 1U;
  return resume_at > now ? 2U : 3U;
}

/* A push worker still owns its subscription: it exists and has the generation the batch was pulled from. */
static inline bool femu_ps_push_current(bool found, uint64_t generation, uint64_t pulled_generation)
  _ensures(return == (found && generation == pulled_generation))
{
  return found && generation == pulled_generation;
}

/* A push target: a subscription the worker still owns and that still pushes (a nonempty endpoint). */
static inline bool femu_ps_push_target(bool current, uint64_t endpoint_len)
  _ensures(return == (current && endpoint_len > 0))
{
  return current && endpoint_len > 0U;
}

/* A host of `len` bytes fits a buffer of `cap` with its terminator. */
static inline bool femu_ps_host_fits(uint64_t len, uint64_t cap)
  _ensures(return == (len < cap))
{
  return len < cap;
}

/* The scan starts a worker for the `i`-th subscription when there are more and fewer than `max` workers run. */
static inline bool femu_ps_scan_goes_on(uint64_t i, uint64_t count, uint64_t workers, uint64_t max)
  _ensures(return == (i < count && workers < max))
{
  return i < count && workers < max;
}

/* A subscription the scan may start: it pushes to a valid endpoint, has no worker and no backoff in force. */
static inline bool femu_ps_scan_starts(bool pushes, bool has_worker, bool held_back)
  _ensures(return == (pushes && !has_worker && !held_back))
{
  return pushes && !has_worker && !held_back;
}

/* --- The push request (femu_ps_push.c) --- */

/* How `json_escape_into` (push.rs:585) writes byte `c` (`has_next` and `next` the byte after it): 0 as itself,
 * 1 `\"`, 2 `\\`, 3 `\n`, 4 `\r`, 5 `\t`, 6 `\u00XX` of `c` (U+0000..U+001F, U+007F), 7 `\u00XX` of `next` for the
 * two bytes of U+0080..U+009F. */
static inline uint32_t femu_ps_push_escape(uint8_t c, bool has_next, uint8_t next)
  _ensures(return == (c == 34 ? 1 : (c == 92 ? 2 : (c == 10 ? 3 : (c == 13 ? 4 : (c == 9 ? 5 :
                      ((c < 32 || c == 127) ? 6 : ((c == 194 && has_next && next >= 128 && next <= 159) ? 7 : 0))))))))
{
  if (c == 34U) return 1U;
  if (c == 92U) return 2U;
  if (c == 10U) return 3U;
  if (c == 13U) return 4U;
  if (c == 9U) return 5U;
  if (c < 32U || c == 127U) return 6U;
  return c == 194U && has_next && next >= 128U && next <= 159U ? 7U : 0U;
}

/* `value` starts with `http://` (case-sensitive), the only scheme a push endpoint may use. */
static inline bool femu_ps_http_prefix(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n >= 7 && s[0] == 104 && s[1] == 116 && s[2] == 116 && s[3] == 112 && s[4] == 58 &&
                      s[5] == 47 && s[6] == 47))
{
  return n >= 7U && s[0] == 104U && s[1] == 116U && s[2] == 116U && s[3] == 112U && s[4] == 58U && s[5] == 47U &&
         s[6] == 47U;
}

/* The high word of a signed 64-bit value widened to 128 bits (two's complement): -1 for a negative value, else 0. */
static inline int64_t femu_ps_i64_high_word(int64_t v)
  _ensures(return == (v < 0 ? -1 : 0))
{
  return v < 0 ? -1 : 0;
}

/* A second Content-Length header: 0 take it (the first, or the same value again), 1 conflicting. */
static inline uint32_t femu_ps_length_header(bool has_length, uint64_t current, uint64_t parsed)
  _ensures(return == (has_length && current != parsed ? 1 : 0))
{
  return has_length && current != parsed ? 1U : 0U;
}

#endif
