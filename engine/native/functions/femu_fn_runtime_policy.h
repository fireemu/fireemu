#ifndef FEMU_FN_RUNTIME_POLICY_H
#define FEMU_FN_RUNTIME_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Include the trailing NUL in the capacity request. Return 0 for a fit, 1 for growth and 2 for an impossible reservation. */
static inline uint32_t femu_fn_rt_reservation(uint64_t used, uint64_t add, uint64_t capacity, uint64_t limit, _out uint64_t *extra)
  _ensures((_specint)used + (_specint)add + 1 > (_specint)limit ==> (return == 2 && *extra == 0))
  _ensures((_specint)used + (_specint)add + 1 <= (_specint)limit ==>
           ((_specint)*extra == (_specint)add + 1 && return == ((_specint)used + (_specint)add + 1 <= (_specint)capacity ? 0 : 1)))
{
  *extra = 0U;
  if (used >= limit || add >= limit - used) return 2U;
  *extra = add + 1U;
  return used + *extra <= capacity ? 0U : 1U;
}

/* Occupied slots include late events for admission. The status view supplies zero for late events. */
static inline uint32_t rt_running_worker_count(uint32_t running, uint32_t http, uint32_t blocking, uint32_t late)
  _ensures((_specint)return == ((_specint)running + (_specint)http + (_specint)blocking + (_specint)late) % 4294967296)
{
  return running + http + blocking + late;
}

/* Eventarc retention already includes the payload and metadata. */
static inline uint64_t rt_resource_bytes(uint64_t retained, uint64_t payload, uint64_t metadata)
  _ensures(retained != 0 ==> return == retained)
  _ensures(retained == 0 ==> (_specint)return == ((_specint)payload + (_specint)metadata) % 18446744073709551616)
{
  if (retained) return retained;
  return payload + metadata;
}

/* The global limit also counts late results, while per-owner accounting measures only this function. */
static inline bool femu_fn_rt_owner_room(bool parallel, bool known, uint32_t late, uint32_t occupied, uint32_t maximum)
  _ensures(return == ((!parallel && (late == 0 || !known)) || (known && occupied < maximum)))
{
  if (!parallel && late == 0U) return true;
  if (!known) return !parallel;
  return occupied < maximum;
}

/* The two overlapping projections may both receive an invocation, in history-first order. */
static inline uint64_t femu_fn_rt_history_sequence(uint64_t prior, bool history, bool dead_letter, _out uint64_t *first)
  _ensures((_specint)*first == ((_specint)prior + (history ? 1 : 0)) % 18446744073709551616)
  _ensures((_specint)return == ((_specint)prior + (history ? 1 : 0) + (dead_letter ? 1 : 0)) % 18446744073709551616)
{
  *first = history ? prior + 1U : prior;
  return dead_letter ? *first + 1U : *first;
}

/* A full phase log still remembers a terminal event and saturates the dropped count. */
static inline bool femu_fn_rt_phase_slot(uint32_t count, uint32_t limit, bool terminal, bool *finished, uint64_t *dropped)
  _ensures(return == (count < limit))
  _ensures(*finished == (_old(*finished) || terminal))
  _ensures(*dropped == (count < limit || _old(*dropped) == 18446744073709551615 ? _old(*dropped) : _old(*dropped) + 1))
{
  *finished = *finished || terminal;
  if (count < limit) return true;
  if (*dropped != UINT64_MAX) *dropped += 1U;
  return false;
}

/* Insert into the bounded UI list, possibly displacing the last row. The returned length determines the memmove range. */
static inline size_t femu_fn_rt_pending_insert(size_t count, size_t pos, size_t capacity, _out size_t *shift)
  _requires(pos <= count && count <= capacity)
  _ensures(return == (count < capacity ? count + 1 : count))
  _ensures(return <= capacity)
  _ensures(*shift == (pos < capacity ? return - pos - 1 : 0))
  _ensures(pos < capacity ==> (pos < return && pos + 1 + *shift == return))
{
  size_t next = count < capacity ? count + 1U : count;
  *shift = pos < capacity ? next - pos - 1U : 0U;
  return next;
}

/* A running invocation is identified by its attempt. Pending and retrying records retain the outstanding charge. */
static inline uint32_t femu_fn_rt_root_kind(uint32_t state)
  _ensures(return == (state == 2 ? 0 : (state == 3 ? 1 : 2)))
{
  if (state == 2U) return 0U;
  return state == 3U ? 1U : 2U;
}

/* Runtime labels indexed by the proved signature class and by femu_fn_auth_event_t. */
static inline const char *rt_fn_signature_type(uint32_t signature)
  _ensures(signature == 0 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (104y :: 116y :: 116y :: 112y :: 0y :: []))))
  _ensures(signature == 1 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (101y :: 118y :: 101y :: 110y :: 116y :: 0y :: []))))
  _ensures(signature > 1 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (99y :: 108y :: 111y :: 117y :: 100y :: 101y :: 118y :: 101y :: 110y :: 116y :: 0y :: []))))
{
  if (signature == 0U) return "http";
  if (signature == 1U) return "event";
  return "cloudevent";
}

static inline const char *rt_auth_event_type(uint32_t kind)
  _ensures(kind == 1 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (103y :: 111y :: 111y :: 103y :: 108y :: 101y :: 46y :: 102y :: 105y :: 114y :: 101y :: 98y :: 97y :: 115y :: 101y :: 46y :: 97y :: 117y :: 116y :: 104y :: 46y :: 117y :: 115y :: 101y :: 114y :: 46y :: 118y :: 49y :: 46y :: 100y :: 101y :: 108y :: 101y :: 116y :: 101y :: 100y :: 0y :: []))))
  _ensures(kind != 1 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (103y :: 111y :: 111y :: 103y :: 108y :: 101y :: 46y :: 102y :: 105y :: 114y :: 101y :: 98y :: 97y :: 115y :: 101y :: 46y :: 97y :: 117y :: 116y :: 104y :: 46y :: 117y :: 115y :: 101y :: 114y :: 46y :: 118y :: 49y :: 46y :: 99y :: 114y :: 101y :: 97y :: 116y :: 101y :: 100y :: 0y :: []))))
{
  if (kind == 1U) return "google.firebase.auth.user.v1.deleted";
  return "google.firebase.auth.user.v1.created";
}

/* The CloudEvent types 2nd gen `onUserCreated` and `onUserDeleted` functions name. */
static inline const char *rt_auth_v2_event_type(uint32_t kind)
  _ensures(kind == 1 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (103y :: 111y :: 111y :: 103y :: 108y :: 101y :: 46y :: 102y :: 105y :: 114y :: 101y :: 98y :: 97y :: 115y :: 101y :: 46y :: 97y :: 117y :: 116y :: 104y :: 46y :: 117y :: 115y :: 101y :: 114y :: 46y :: 118y :: 50y :: 46y :: 100y :: 101y :: 108y :: 101y :: 116y :: 101y :: 100y :: 0y :: []))))
  _ensures(kind != 1 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (103y :: 111y :: 111y :: 103y :: 108y :: 101y :: 46y :: 102y :: 105y :: 114y :: 101y :: 98y :: 97y :: 115y :: 101y :: 46y :: 97y :: 117y :: 116y :: 104y :: 46y :: 117y :: 115y :: 101y :: 114y :: 46y :: 118y :: 50y :: 46y :: 99y :: 114y :: 101y :: 97y :: 116y :: 101y :: 100y :: 0y :: []))))
{
  if (kind == 1U) return "google.firebase.auth.user.v2.deleted";
  return "google.firebase.auth.user.v2.created";
}

/* A complete head wins over the prefix limit. An incomplete head becomes malformed past 64 KiB. */
static inline int32_t femu_fn_rt_head_prefix(uint64_t len, uint64_t end)
  _ensures(return == (end != 0 ? 1 : (len > 65536 ? -1 : 0)))
{
  if (end != 0U) return 1;
  return len > 65536U ? -1 : 0;
}

/* The empty line terminates the fields. Otherwise the name and its colon must both precede the CRLF. */
static inline int32_t femu_fn_rt_field_shape(size_t start, size_t end, size_t colon)
  _ensures(return == (end == start ? 0 : (start < colon && colon < end ? 1 : -1)))
{
  if (start == end) return 0;
  return start < colon && colon < end ? 1 : -1;
}

/* Repeated Content-Length fields must agree, including a repeated zero. */
static inline bool femu_fn_rt_content_length(bool parsed, bool present, uint64_t previous, uint64_t length)
  _ensures(return == (parsed && (!present || previous == length)))
{
  return parsed && (!present || previous == length);
}

/* Locate the value only when the complete name and the following colon fit in the field. */
static inline bool femu_fn_rt_field_value(_array const uint8_t *buf, size_t start, size_t end, size_t name, _out size_t *value)
  _requires(start <= end && end <= buf._length)
  _ensures(return == (name < end - start && buf[start + name] == 58))
  _ensures(*value == (return ? start + name + 1 : 0))
  _ensures(return ==> (start < *value && *value <= end))
{
  *value = 0U;
  if (name >= end - start) return false;
  if (buf[start + name] != 58U) return false;
  *value = start + name + 1U;
  return true;
}

/* A default type precedes the final CRLF. Reserve space for the whole shifted suffix before reallocating. */
static inline bool femu_fn_rt_type_insert(uint64_t len, uint64_t head, uint64_t add, uint64_t limit, _out uint64_t *at, _out uint64_t *cap)
  _ensures(return == (head >= 2 && head <= len && (_specint)len + (_specint)add <= (_specint)limit))
  _ensures(!return ==> (*at == 0 && *cap == 0))
  _ensures(return ==> (*at == head - 2 && (_specint)*cap == (_specint)len + (_specint)add && *cap <= limit))
  _ensures(return ==> ((_specint)*at + (_specint)add + ((_specint)len - (_specint)*at) == (_specint)*cap))
{
  *at = 0U;
  *cap = 0U;
  if (head < 2U || head > len || len > limit || add > limit - len) return false;
  *at = head - 2U;
  *cap = len + add;
  return true;
}

/* After the head callback the proxy might already have been released or rebound. */
static inline bool femu_fn_rt_relay_owner(bool buffered, bool same_client, size_t head, size_t end)
  _ensures(return == (buffered && same_client && head <= end))
{
  return buffered && same_client && head <= end;
}

/* A close can require an empty final write. Never subtract an offset past the final byte. */
static inline bool femu_fn_rt_relay_span(size_t from, size_t end, bool close_after, _out size_t *length)
  _ensures(return == (from < end || (from == end && close_after)))
  _ensures(*length == (return ? end - from : 0))
  _ensures(return ==> (from <= end && from + *length == end))
{
  *length = 0U;
  if (from > end) return false;
  *length = end - from;
  return *length != 0U || close_after;
}

/* Reject non-identity coding only under the strict stream policy, and choose the corresponding decoded byte budget. */
static inline bool femu_fn_rt_open_stream(bool strict, bool encoded, size_t streamed, size_t buffered, _out size_t *budget)
  _ensures(return == (!strict || !encoded))
  _ensures(*budget == (return ? (strict ? streamed : buffered) : 0))
{
  *budget = 0U;
  if (strict && encoded) return false;
  *budget = strict ? streamed : buffered;
  return true;
}

/* Resume at the first incomplete chunk. The returned window is the entire as-yet unexamined wire suffix. */
static inline bool femu_fn_rt_chunk_window(size_t len, size_t head, size_t done, _out size_t *offset, _out size_t *remaining)
  _ensures(return == ((_specint)head + (_specint)done <= (_specint)len))
  _ensures(return ==> (*offset == head + done && *offset <= len && *remaining == len - *offset))
  _ensures(!return ==> (*offset == 0 && *remaining == 0))
{
  *offset = 0U;
  *remaining = 0U;
  if (head > len || done > len - head) return false;
  *offset = head + done;
  *remaining = len - *offset;
  return true;
}

/* Count the partial chunk toward this read's budget without committing it to the next read's decoded offset. */
static inline bool femu_fn_rt_chunk_progress(size_t done, size_t whole, size_t partial, size_t wire, _out size_t *next, _out size_t *seen)
  _ensures(return == ((_specint)done + (_specint)whole + (_specint)partial <= (_specint)wire))
  _ensures(return ==> (*next == done + whole && *seen == *next + partial && *next <= *seen && *seen <= wire))
  _ensures(!return ==> (*next == 0 && *seen == 0))
{
  *next = 0U;
  *seen = 0U;
  if (done > wire || whole > wire - done || partial > wire - done - whole) return false;
  *next = done + whole;
  *seen = *next + partial;
  return true;
}

#endif
