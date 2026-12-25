#ifndef FEMU_EVENTARC_RULES_H
#define FEMU_EVENTARC_RULES_H

/* Eventarc decisions over scalars and byte arrays (femu_eventarc.c, femu_eventarc_channels.c,
 * femu_eventarc_strict.c, femu_eventarc_port.c, femu_eventarc_ordered.inc), proved with C-with-PAL
 * (scripts/verify-pal.sh). The callers keep the registry, the channel store, the buffers and the JSON trees; every
 * comparison, bound, route and state change they make is one of these. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "pal.h"
#include "femu_eventarc_segments.h"
#include "femu_eventarc_escape.h"
#include "femu_eventarc_text.h"
#include "femu_eventarc_measure.h"
#include "femu_eventarc_wire.h"

/* A string literal as the bytes and length two arguments of a kernel take. */
#define EA_LIT(text) (const uint8_t *)(text), (sizeof(text) - 1U)

/* --- Bytes --- */

/* `a[0..n)` and `b[0..n)` hold the same bytes. */
static inline bool femu_ea_bytes_equal(_array const uint8_t *a, _array const uint8_t *b, size_t n)
  _requires(n <= a._length && n <= b._length)
  _ensures(return == _forall(size_t j, j < n ==> a[j] == b[j]))
{
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && n <= a._length && n <= b._length)
    _invariant(_forall(size_t j, j < i ==> a[j] == b[j]))
  {
    if (a[i] != b[i]) return false;
  }
  return true;
}

/* Two texts are the same: as long, and byte for byte equal. */
static inline bool femu_ea_same_text(_array const uint8_t *a, size_t an, _array const uint8_t *b, size_t bn)
  _requires(an <= a._length && bn <= b._length)
  _ensures(return == (an == bn && _forall(size_t j, j < an ==> a[j] == b[j])))
{
  if (an != bn) return false;
  return femu_ea_bytes_equal(a, b, an);
}

/* `s[0..n)` holds `c1` or `c2`. */
static inline bool femu_ea_has_either(_array const uint8_t *s, size_t n, uint8_t c1, uint8_t c2)
  _requires(n <= s._length)
  _ensures(return == !_forall(size_t k, k < n ==> (s[k] != c1 && s[k] != c2)))
{
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t k, k < i ==> (s[k] != c1 && s[k] != c2)))
  {
    if (s[i] == c1 || s[i] == c2) return true;
  }
  return false;
}

/* A control character at `k` of `s[0..n)`: C0 (below 0x20), DEL, or the UTF-8 encoding 0xC2 0x80..0x9F of a C1
 * control. */
#define FEMU_EA_CONTROL_AT(s, n, k)                                                                                  \
  (s[k] < 32 || s[k] == 127 || (k + 1 < n && s[k] == 194 && s[k + 1] >= 128 && s[k + 1] <= 159))

/* `s[0..n)` holds a control character (Rust's trigger field validation). */
static inline bool femu_ea_has_control(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == !_forall(size_t k, k < n ==> !FEMU_EA_CONTROL_AT(s, n, k)))
{
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t k, k < i ==> !FEMU_EA_CONTROL_AT(s, n, k)))
  {
    if (s[i] < 32U || s[i] == 127U) return true;
    if (s[i] == 194U && n - i > 1U && s[i + 1U] >= 128U && s[i + 1U] <= 159U) return true;
  }
  return false;
}

/* A trigger field (project, trigger name, event type, channel) is valid: 1 to `max` bytes, no control character. */
static inline bool femu_ea_field_valid(_array const uint8_t *s, size_t len, size_t max)
  _requires(len <= s._length)
  _ensures(return == (len > 0 && len <= max && _forall(size_t k, k < len ==> !FEMU_EA_CONTROL_AT(s, len, k))))
{
  if (len == 0U || len > max) return false;
  bool bad = femu_ea_has_control(s, len);
  return !bad;
}

/* --- Trigger registration (femu_eventarc.c) --- */

_include_pulse(EaGrow,
  let rec grow (c need half: int) : Tot int (decreases (if c > 0 && c < need then need - c else 0)) =
    if c <= 0 || c >= need then c else if c > half then need else grow (2 * c) need half
)

/* Room for `extra` more bytes and a NUL after `len` bytes in a buffer of `cap` bytes, sizes below `limit` (SIZE_MAX
 * in the caller): 2 the size does not fit (`len + extra + 1 > limit`), 0 it fits already, 1 it grows to `*ncap`: the
 * capacity (128 when none) doubled until it holds `len + extra + 1`, or exactly that once doubling would pass half
 * the limit. */
static inline uint32_t femu_ea_buf_plan(uint64_t len, uint64_t extra, uint64_t cap, uint64_t limit, _out uint64_t *ncap)
  _requires(len < limit && cap <= limit && limit >= 128)
  _ensures((return == 2) == ((_specint)len + (_specint)extra + 1 > limit))
  _ensures((return == 0) == ((_specint)len + (_specint)extra + 1 <= limit && (_specint)len + (_specint)extra + 1 <= cap))
  _ensures(return != 1 ==> *ncap == cap)
  _ensures(return == 1 ==> (_specint)len + (_specint)extra + 1 <= *ncap && *ncap <= limit)
  _ensures(return == 1 ==> (_Bool)_inline_pulse(UInt64.v $(*ncap) ==
                                   EaGrow.grow (if UInt64.v $(cap) = 0 then 128 else UInt64.v $(cap))
                                               (UInt64.v $(len) + UInt64.v $(extra) + 1) (UInt64.v $(limit) / 2)))
{
  *ncap = cap;
  if (extra > limit - len - 1U) return 2U;
  uint64_t need = len + extra + 1U;
  if (need <= cap) return 0U;
  uint64_t c = cap == 0U ? 128U : cap;
  while (c < need)
    _invariant(c > 0 && need <= limit && (_specint)need == (_specint)len + (_specint)extra + 1 && need > cap)
    _invariant(c <= limit && cap <= limit)
    _invariant((_Bool)_inline_pulse(EaGrow.grow (if UInt64.v $(cap) = 0 then 128 else UInt64.v $(cap))
                                                (UInt64.v $(need)) (UInt64.v $(limit) / 2) ==
                                    EaGrow.grow (UInt64.v $(c)) (UInt64.v $(need)) (UInt64.v $(limit) / 2)))
  {
    if (c > limit / 2U) c = need;
    else c = c + c;
  }
  *ncap = c;
  return 1U;
}

/* The next capacity of a list that doubles from `initial`, refused (false) once it would pass `limit` elements
 * (SIZE_MAX / element size in the caller), so the byte count of the array cannot wrap. */
static inline bool femu_ea_next_cap(uint64_t cap, uint64_t initial, uint64_t limit, _out uint64_t *ncap)
  _ensures(cap == 0 ==> return == (initial <= limit))
  _ensures(cap > 0 ==> return == (2 * (_specint)cap <= limit))
  _ensures(return ==> *ncap == (cap == 0 ? initial : 2 * (_specint)cap))
  _ensures(!return ==> *ncap == cap)
{
  *ncap = cap;
  if (cap == 0U) {
    if (initial > limit) return false;
    *ncap = initial;
    return true;
  }
  if (cap > limit / 2U) return false;
  *ncap = cap + cap;
  return true;
}

/* The registry takes one more trigger of `bytes` bytes: fewer than `max_count` triggers, and the retained bytes stay
 * within `max_bytes`. */
static inline bool femu_ea_registry_admits(uint64_t count, uint64_t max_count, uint64_t bytes, uint64_t max_bytes,
                                           uint64_t retained)
  _ensures(return == (count < max_count && retained <= max_bytes && (_specint)bytes + (_specint)retained <= max_bytes))
{
  if (count >= max_count) return false;
  if (retained > max_bytes) return false;
  return bytes <= max_bytes - retained;
}

/* How a trigger names its channel (Rust's canonical channel): 0 "google", 1 a full name under "projects/", 2 a name
 * under "locations/" made full with the project (only with a project), 3 refused. `google`, `projects` and
 * `locations` say that the channel starts with those words. */
static inline uint32_t femu_ea_channel_form(uint64_t n, bool google, bool projects, bool locations,
                                            bool project_nonempty)
  _ensures(return == ((n == 6 && google) ? 0 : (n >= 9 && projects) ? 1 :
                      (n >= 10 && locations && project_nonempty) ? 2 : 3))
{
  if (n == 6U && google) return 0U;
  if (n >= 9U && projects) return 1U;
  if (n >= 10U && locations && project_nonempty) return 2U;
  return 3U;
}

/* The body with each "${PROJECT_ID}" replaced stays within `max` bytes: `base` bytes outside the placeholders plus
 * `count` copies of the `proj`-byte project; `*len` is that length when it fits. */
static inline bool femu_ea_expansion_fits(uint64_t base, uint64_t count, uint64_t proj, uint64_t max, _out uint64_t *len)
  _requires(base <= max)
  _ensures(return == ((_specint)base + (_specint)count * (_specint)proj <= max))
  _ensures(return ==> *len == (_specint)base + (_specint)count * (_specint)proj)
{
  *len = base;
  if (count == 0U) return true;
  if (proj > (max - base) / count) return false;
  *len = base + count * proj;
  return true;
}

/* A trigger lists at most 128 event filters. */
static inline bool femu_ea_filter_count_ok(uint64_t count)
  _ensures(return == (count <= 128))
{
  return count <= 128U;
}

/* An event filter of the trigger: a key of 1 to `max` bytes and a string value of at most `max` bytes. */
static inline bool femu_ea_filter_ok(uint64_t key_len, bool is_string, uint64_t value_len, uint64_t max)
  _ensures(return == (key_len > 0 && key_len <= max && is_string && value_len <= max))
{
  return key_len > 0U && key_len <= max && is_string && value_len <= max;
}

/* A published event reaches one more function: fewer than `limit` taken so far. */
static inline bool femu_ea_match_takes(uint64_t found, uint64_t limit)
  _ensures(return == (found < limit))
{
  return found < limit;
}

/* ".../projects/{project}/triggers/{trigger}": the separator was found after a nonempty project, the trigger is
 * nonempty, and both fit their buffers. */
static inline bool femu_ea_trigger_path_ok(bool found, uint64_t project_len, uint64_t trigger_len, uint64_t project_cap,
                                           uint64_t trigger_cap)
  _ensures(return == (found && project_len > 0 && trigger_len > 0 && project_len < project_cap &&
                      trigger_len < trigger_cap))
{
  return found && project_len > 0U && trigger_len > 0U && project_len < project_cap && trigger_len < trigger_cap;
}

/* --- Channels (femu_eventarc_channels.c) --- */

/* `a - b`, or 0 when `b` is larger. */
static inline uint64_t femu_ea_sat_sub(uint64_t a, uint64_t b)
  _ensures(return == (a > b ? (_specint)a - (_specint)b : 0))
{
  return a > b ? a - b : 0U;
}

/* The later of two instants. */
static inline uint64_t femu_ea_later(uint64_t a, uint64_t b)
  _ensures(return == (a > b ? a : b))
{
  return a > b ? a : b;
}

/* A channel's phase at `now`: 0 creating (not ready yet), 2 deleting, 1 active. */
static inline uint32_t femu_ea_phase(uint64_t now, uint64_t ready_at, bool deleting)
  _ensures(return == (now < ready_at ? 0 : deleting ? 2 : 1))
{
  if (now < ready_at) return 0U;
  if (deleting) return 2U;
  return 1U;
}

/* The lookup answer of a phase: FEMU_EA_LOOKUP_CREATING (2), _DELETING (3) or _READY (1). */
static inline uint32_t femu_ea_lookup_of(uint32_t phase)
  _ensures(return == (phase == 0 ? 2 : phase == 2 ? 3 : 1))
{
  if (phase == 0U) return 2U;
  if (phase == 2U) return 3U;
  return 1U;
}

/* Deleted channels are swept at `now` when the earliest deletion end has come. */
static inline bool femu_ea_sweep_due(bool has_next, uint64_t now, uint64_t next)
  _ensures(return == (has_next && now >= next))
{
  return has_next && now >= next;
}

/* A deleting channel whose deletion ended by `now` retires. */
static inline bool femu_ea_retires(bool deleting, uint64_t now, uint64_t end)
  _ensures(return == (deleting && now >= end))
{
  return deleting && now >= end;
}

/* The earliest deletion end after seeing a channel: a deleting channel ending at `end` replaces `cur` when there was
 * none or it ends sooner. Returns whether there is one; `*next` is it. */
static inline bool femu_ea_earliest(bool has, uint64_t cur, bool deleting, uint64_t end, _out uint64_t *next)
  _ensures(return == (has || deleting))
  _ensures(*next == ((deleting && (!has || end < cur)) ? end : cur))
{
  *next = cur;
  if (!deleting) return has;
  if (!has || end < cur) *next = end;
  return true;
}

/* Order of channels in a listing: by creation time, then by uid (`uid_order` is strcmp's sign). */
static inline int32_t femu_ea_record_order(uint64_t ta, uint64_t tb, int32_t uid_order)
  _ensures(return == (ta < tb ? -1 : ta > tb ? 1 : uid_order))
{
  if (ta < tb) return -1;
  if (ta > tb) return 1;
  return uid_order;
}

/* A listing after a page token keeps channels created later than the token's, or at the same time with a greater
 * uid (`uid_order` is the sign of strcmp(uid, token uid)). */
static inline bool femu_ea_listing_keeps(bool has_after, uint64_t created, uint64_t after_time, int32_t uid_order)
  _ensures(return == (!has_after || created > after_time || (created == after_time && uid_order > 0)))
{
  if (!has_after) return true;
  if (created != after_time) return created > after_time;
  return uid_order > 0;
}

/* A page shows the first `min(count, limit)` channels; `*more` tells whether some were left. */
static inline uint64_t femu_ea_page_take(uint64_t count, uint64_t limit, _out bool *more)
  _ensures(*more == (count > limit))
  _ensures(return == (count < limit ? count : limit))
{
  *more = count > limit;
  return count < limit ? count : limit;
}

/* The eight checksum bytes of a page token: `v` little endian. */
static inline void femu_ea_le64_put(uint64_t v, _array uint8_t *out)
  _requires(out._length == 8)
  _ensures(out._length == 8)
  _ensures(out[0] == v % 256 && out[1] == (v / 256) % 256 && out[2] == (v / 65536) % 256 &&
           out[3] == (v / 16777216) % 256 && out[4] == (v / 4294967296) % 256 &&
           out[5] == (v / 1099511627776) % 256 && out[6] == (v / 281474976710656) % 256 &&
           out[7] == (v / 72057594037927936) % 256)
{
  out[0] = (uint8_t)(v % 256U);
  out[1] = (uint8_t)((v / 256U) % 256U);
  out[2] = (uint8_t)((v / 65536U) % 256U);
  out[3] = (uint8_t)((v / 16777216U) % 256U);
  out[4] = (uint8_t)((v / 4294967296U) % 256U);
  out[5] = (uint8_t)((v / 1099511627776U) % 256U);
  out[6] = (uint8_t)((v / 281474976710656U) % 256U);
  out[7] = (uint8_t)((v / 72057594037927936U) % 256U);
}

/* --- Strict validation (femu_eventarc_strict.c) --- */

/* A channel id (Eventarc's resource id rule): 2 to 63 bytes of `a-z`, `0-9` and `-`, starting with a letter and not
 * ending with `-`. */
#define FEMU_EA_ID_CHAR(c) ((c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 45)

static inline bool femu_ea_channel_id_ok(_array const uint8_t *id, size_t len)
  _requires(len <= id._length)
  _ensures(return == (len >= 2 && len <= 63 && id[0] >= 97 && id[0] <= 122 && id[len - 1] != 45 &&
                      _forall(size_t k, k < len ==> FEMU_EA_ID_CHAR(id[k]))))
{
  if (len < 2U || len > 63U) return false;
  if (id[0] < 97U || id[0] > 122U) return false;
  if (id[len - 1U] == 45U) return false;
  for (size_t i = 0U; i < len; i++)
    _invariant(i <= len && len >= 2 && len <= 63 && len <= id._length)
    _invariant(_forall(size_t k, k < i ==> FEMU_EA_ID_CHAR(id[k])))
  {
    uint8_t c = id[i];
    if (!FEMU_EA_ID_CHAR(c)) return false;
  }
  return true;
}

/* --- Wire sizes of the strict publish request (femu_eventarc_strict.c) --- */

/* `vbyte v k`: byte `k` of the varint of `v` without its continuation bit. */
_include_pulse(EaVarint,
  let rec vbyte (v: nat) (k: nat) : Tot nat (decreases k) = if k = 0 then v % 128 else vbyte (v / 128) (k - 1)
  let rec vshift (v: nat) (k: nat) : Tot nat (decreases k) = if k = 0 then v else vshift (v / 128) (k - 1)
  let rec vbyte_shift (v: nat) (k: nat) : Lemma (ensures vbyte v k == vshift v k % 128) (decreases k) =
    if k = 0 then () else vbyte_shift (v / 128) (k - 1)
  let rec vshift_step (v: nat) (k: nat) : Lemma (ensures vshift v (k + 1) == vshift v k / 128) (decreases k) =
    if k = 0 then () else vshift_step (v / 128) (k - 1)
)

/* Writes the varint of `val` at `buf[at..)` when it fits before `cap`: `*end` is where it ends, or `at` when it does
 * not fit. Each byte but the last carries the continuation bit. */
static inline bool femu_ea_varint_put(_array uint8_t *buf, size_t cap, size_t at, uint64_t val, _out size_t *end)
  _requires(at <= cap && cap <= buf._length)
  _ensures(buf._length == _old(buf._length))
  _ensures((_Bool)_inline_pulse($(return) == (EaWire.vlen (UInt64.v $(val)) <= SizeT.v $(cap) - SizeT.v $(at))))
  _ensures(!return ==> *end == at)
  _ensures(return ==> (_Bool)_inline_pulse(SizeT.v $(*end) == SizeT.v $(at) + EaWire.vlen (UInt64.v $(val))))
  _ensures(return ==> _forall(size_t k, (at <= k && k < *end) ==>
                                            (_Bool)_inline_pulse(UInt8.v $(buf[k]) ==
                                                                 EaVarint.vbyte (UInt64.v $(val)) (SizeT.v $(k) - SizeT.v $(at)) +
                                                                     (if SizeT.v $(k) + 1 < SizeT.v $(*end) then 128 else 0))))
  _ensures(_forall(size_t k, (k < buf._length && (k < at || k >= *end)) ==> buf[k] == _old(buf[k])))
{
  *end = at;
  uint64_t n64 = femu_ea_varint_len(val);
  size_t room = cap - at;
  if ((uint64_t)room < n64) return false;
  size_t n = (size_t)n64;
  uint64_t v = val;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n >= 1 && n <= 10 && (_specint)n == (_specint)n64 && n <= room && room == cap - at && at <= cap && cap <= buf._length && buf._length == _old(buf._length) && *end == at)
    _invariant((_Bool)_inline_pulse(SizeT.v $(n) == EaWire.vlen (UInt64.v $(val))))
    _invariant((_Bool)_inline_pulse(UInt64.v $(v) == EaVarint.vshift (UInt64.v $(val)) (SizeT.v $(i))))
    _invariant(_forall(size_t k, (at <= k && k < at + i) ==>
                                     (_Bool)_inline_pulse(UInt8.v $(buf[k]) ==
                                                          EaVarint.vbyte (UInt64.v $(val)) (SizeT.v $(k) - SizeT.v $(at)) +
                                                              (if SizeT.v $(k) - SizeT.v $(at) + 1 < SizeT.v $(n) then 128 else 0))))
    _invariant(_forall(size_t k, (k < buf._length && (k < at || k >= at + i)) ==> buf[k] == _old(buf[k])))
    _decreases(n - i)
  {
    _ghost_stmt(EaVarint.vbyte_shift (UInt64.v $(val)) (SizeT.v $(i)));
    _ghost_stmt(EaVarint.vshift_step (UInt64.v $(val)) (SizeT.v $(i)));
    uint8_t b = (uint8_t)(v % 128U);
    if (i + 1U < n) b = (uint8_t)(b + 128U);
    buf[at + i] = b;
    v = v / 128U;
    i++;
  }
  *end = at + n;
  return true;
}

/* Byte `k` of a varint of `v` written after the key byte at `at`, ending at `end`. */
#define FEMU_EA_VARINT_BYTE(byte_, value_, pos_, start_, stop_)                                                      \
  ((_Bool)_inline_pulse(UInt8.v $(byte_) ==                                                                          \
                        EaVarint.vbyte (SizeT.v $(value_)) (SizeT.v $(pos_) - SizeT.v $(start_) - 1) +                \
                            (if SizeT.v $(pos_) + 1 < SizeT.v $(stop_) then 128 else 0)))

/* Writes the head of a length-delimited field at `buf[at..)` when the field fits before `cap`: the key byte `tag`
 * and the varint of `n`; `*body` is where its `n` bytes go, or `at` when it does not fit. */
static inline bool femu_ea_field_head(_array uint8_t *buf, size_t cap, size_t at, uint8_t tag, size_t n, _out size_t *body)
  _requires(at <= cap && cap <= buf._length)
  _ensures(buf._length == _old(buf._length))
  _ensures((_Bool)_inline_pulse($(return) == (1 + EaWire.vlen (SizeT.v $(n)) + SizeT.v $(n) <= SizeT.v $(cap) - SizeT.v $(at))))
  _ensures(!return ==> *body == at)
  _ensures(return ==> (_Bool)_inline_pulse(SizeT.v $(*body) == SizeT.v $(at) + 1 + EaWire.vlen (SizeT.v $(n))))
  _ensures(return ==> *body + n <= cap)
  _ensures(return ==> buf[at] == tag)
  _ensures(return ==> _forall(size_t k, (at + 1 <= k && k < *body) ==> FEMU_EA_VARINT_BYTE(buf[k], n, k, at, *body)))
  _ensures(_forall(size_t k, (k < buf._length && (k < at || k >= *body)) ==> buf[k] == _old(buf[k])))
{
  *body = at;
  uint64_t lenb = femu_ea_varint_len((uint64_t)n);
  size_t room = cap - at;
  if (room < 1U) return false;
  uint64_t left = (uint64_t)(room - 1U);
  if (left < lenb) return false;
  size_t head = 1U + (size_t)lenb;
  if (room - head < n) return false;
  buf[at] = tag;
  size_t start = at + 1U;
  size_t end = start;
  bool ok = femu_ea_varint_put(buf, cap, start, (uint64_t)n, &end);
  *body = end;
  return ok;
}

/* Writes a length-delimited field at `buf[at..)` when it fits before `cap`: key byte, varint of `n`, `data[0..n)`.
 * `*end` is where it ends, or `at` when it does not fit. */
static inline bool femu_ea_field_put(_array uint8_t *buf, size_t cap, size_t at, uint8_t tag,
                                     _array const uint8_t *data, size_t n, _out size_t *end)
  _requires(at <= cap && cap <= buf._length && n <= data._length)
  _ensures(buf._length == _old(buf._length))
  _ensures((_Bool)_inline_pulse($(return) == (1 + EaWire.vlen (SizeT.v $(n)) + SizeT.v $(n) <= SizeT.v $(cap) - SizeT.v $(at))))
  _ensures(!return ==> *end == at)
  _ensures(return ==> (_Bool)_inline_pulse(SizeT.v $(*end) == SizeT.v $(at) + 1 + EaWire.vlen (SizeT.v $(n)) + SizeT.v $(n)))
  _ensures(return ==> buf[at] == tag)
  _ensures(return ==> _forall(size_t k, (at + 1 <= k && k < *end - n) ==> FEMU_EA_VARINT_BYTE(buf[k], n, k, at, *end - n)))
  _ensures(return ==> _forall(size_t k, k < n ==> buf[*end - n + k] == data[k]))
  _ensures(_forall(size_t k, (k < buf._length && (k < at || k >= *end)) ==> buf[k] == _old(buf[k])))
{
  *end = at;
  size_t body = at;
  bool ok = femu_ea_field_head(buf, cap, at, tag, n, &body);
  if (!ok) return false;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= data._length && at + 1 <= body && body + n <= cap && cap <= buf._length && buf._length == _old(buf._length) && *end == at)
    _invariant((_Bool)_inline_pulse(SizeT.v $(body) == SizeT.v $(at) + 1 + EaWire.vlen (SizeT.v $(n))))
    _invariant(buf[at] == tag)
    _invariant(_forall(size_t k, (at + 1 <= k && k < body) ==> FEMU_EA_VARINT_BYTE(buf[k], n, k, at, body)))
    _invariant(_forall(size_t k, k < i ==> buf[body + k] == data[k]))
    _invariant(_forall(size_t k, (k < buf._length && (k < at || k >= body + n)) ==> buf[k] == _old(buf[k])))
    _decreases(n - i)
  {
    buf[body + i] = data[i];
    i++;
  }
  *end = body + n;
  return true;
}

/* Reading a varint from `s[i..e)`, `k` bytes read so far: `vend` is where it ends, or -1 when it runs past the input
 * or ten bytes; `vval` its value with the weights of the bytes read, as 64-bit arithmetic wraps. */
_include_pulse(EaVget,
  module S = FStar.Seq
  module U64 = FStar.UInt64
  let rec vend (s: S.seq FStar.UInt8.t) (e: nat) (i: nat) (k: nat) : Tot int (decreases (if k < 10 then 10 - k else 0)) =
    if k >= 10 || i >= e || i >= S.length s then -1
    else if FStar.UInt8.v (S.index s i) < 128 then i + 1 else vend s e (i + 1) (k + 1)
  let rec vval (s: S.seq FStar.UInt8.t) (e: nat) (i: nat) (k: nat) (acc w: U64.t) : Tot U64.t (decreases (if k < 10 then 10 - k else 0)) =
    if k >= 10 || i >= e || i >= S.length s then acc
    else
      let a = U64.add_mod acc (U64.mul_mod (FStar.Int.Cast.uint8_to_uint64 (FStar.UInt8.rem (S.index s i) 128uy)) w) in
      if FStar.UInt8.v (S.index s i) < 128 then a else vval s e (i + 1) (k + 1) a (U64.mul_mod w 128uL)
)

/* Reads a varint at `s[at..n)`: true with its value and the index after it, or false when it runs past `n` or ten
 * bytes. Weights of the tenth byte beyond bit 0 wrap away, as in the reference decoder. */
static inline bool femu_ea_varint_get(_array const uint8_t *s, size_t n, size_t at, _out uint64_t *val, _out size_t *next)
  _requires(at <= n && n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == (EaVget.vend (reveal val_s) (SizeT.v $(n)) (SizeT.v $(at)) 0 >= 0)))
  _ensures(return ==> (_Bool)_inline_pulse(SizeT.v $(*next) == EaVget.vend (reveal val_s) (SizeT.v $(n)) (SizeT.v $(at)) 0))
  _ensures(return ==> (_Bool)_inline_pulse($(*val) == EaVget.vval (reveal val_s) (SizeT.v $(n)) (SizeT.v $(at)) 0 0uL 1uL))
  _ensures(return ==> (*next > at && *next <= n))
  _ensures(!return ==> (*next == at && *val == 0))
{
  *val = 0U;
  *next = at;
  uint64_t acc = 0U;
  uint64_t w = 1U;
  size_t i = at;
  uint32_t k = 0U;
  while (k < 10U && i < n)
    _invariant(at <= i && i <= n && n <= s._length && k <= 10 && (_specint)i == (_specint)at + (_specint)k && *val == 0 && *next == at)
    _invariant((_Bool)_inline_pulse(EaVget.vend (reveal val_s) (SizeT.v $(n)) (SizeT.v $(at)) 0 ==
                                    EaVget.vend (reveal val_s) (SizeT.v $(n)) (SizeT.v $(i)) (UInt32.v $(k))))
    _invariant((_Bool)_inline_pulse(EaVget.vval (reveal val_s) (SizeT.v $(n)) (SizeT.v $(at)) 0 0uL 1uL ==
                                    EaVget.vval (reveal val_s) (SizeT.v $(n)) (SizeT.v $(i)) (UInt32.v $(k)) $(acc) $(w)))
    _decreases(n - i)
  {
    uint8_t b = s[i];
    acc = acc + (uint64_t)(b % 128U) * w;
    i++;
    if (b < 128U) {
      *val = acc;
      *next = i;
      return true;
    }
    w = w * 128U;
    k = k + 1U;
  }
  return false;
}

/* Reads a length-delimited field with key byte `tag` at `s[at..n)`: its bytes are `s[*body .. *body + *len)`, and
 * they end inside `n`. */
static inline bool femu_ea_field_get(_array const uint8_t *s, size_t n, size_t at, uint8_t tag, _out size_t *body,
                                     _out size_t *len)
  _requires(at <= n && n <= s._length)
  _ensures(return ==> (at < n && s[at] == tag && *body > at + 1 && *body <= n && *len <= n - *body))
  _ensures(return ==> (_Bool)_inline_pulse(SizeT.v $(*body) == EaVget.vend (reveal val_s) (SizeT.v $(n)) (SizeT.v $(at) + 1) 0))
  _ensures(return ==> (_Bool)_inline_pulse(SizeT.v $(*len) ==
                                  UInt64.v (EaVget.vval (reveal val_s) (SizeT.v $(n)) (SizeT.v $(at) + 1) 0 0uL 1uL)))
  _ensures((at < n && s[at] == tag &&
            (_Bool)_inline_pulse(EaVget.vend (reveal val_s) (SizeT.v $(n)) (SizeT.v $(at) + 1) 0 >= 0) &&
            (_Bool)_inline_pulse(UInt64.v (EaVget.vval (reveal val_s) (SizeT.v $(n)) (SizeT.v $(at) + 1) 0 0uL 1uL) <=
                                 SizeT.v $(n) - EaVget.vend (reveal val_s) (SizeT.v $(n)) (SizeT.v $(at) + 1) 0)) ==> return)
  _ensures(!return ==> (*body == at && *len == 0))
{
  *body = at;
  *len = 0U;
  if (at >= n) return false;
  if (s[at] != tag) return false;
  uint64_t v = 0U;
  size_t next = at;
  bool ok = femu_ea_varint_get(s, n, at + 1U, &v, &next);
  if (!ok) return false;
  uint64_t left = (uint64_t)(n - next);
  if (v > left) return false;
  *body = next;
  *len = (size_t)v;
  return true;
}

/* Bytes of a google.protobuf.Any holding a CloudEvent of `inner` bytes: the type URL field (48 bytes,
 * FEMU_EA_CLOUD_EVENT_TYPE_URL) and the value field. */
static inline uint64_t femu_ea_any_size(uint64_t inner)
  _ensures((_Bool)_inline_pulse(UInt64.v $(return) == EaWire.sat (50 + EaWire.field (UInt64.v $(inner)))))
{
  uint64_t url = femu_ea_field_len(48U);
  return femu_ea_sat_add(url, femu_ea_field_len(inner));
}

/* Wire bytes of the seconds of a google.protobuf.Timestamp: none for 0, 11 when negative, else key and varint. */
static inline uint64_t femu_ea_seconds_wire(int64_t sec)
  _ensures((_Bool)_inline_pulse(UInt64.v $(return) == (if Int64.v $(sec) < 0 then 11 else if Int64.v $(sec) = 0 then 0
                                                       else 1 + EaWire.vlen (Int64.v $(sec)))))
  _ensures(return <= 11)
{
  if (sec < 0) return 11U;
  if (sec == 0) return 0U;
  uint64_t v = femu_ea_varint_len((uint64_t)sec);
  return 1U + v;
}

/* Wire bytes of the nanoseconds of a google.protobuf.Timestamp: none for 0, else key and varint. */
static inline uint64_t femu_ea_nanos_wire(uint32_t nsec)
  _ensures((_Bool)_inline_pulse(UInt64.v $(return) == (if UInt32.v $(nsec) = 0 then 0 else 1 + EaWire.vlen (UInt32.v $(nsec)))))
  _ensures(return <= 11)
{
  if (nsec == 0U) return 0U;
  uint64_t v = femu_ea_varint_len((uint64_t)nsec);
  return 1U + v;
}

/* Wire bytes of a CloudEvent attribute value by kind (0 bool, 1 int32, 2 URI text, 3 string, 4 bytes, 5
 * timestamp): a bool is 2, an int32 a key and its varint (10 bytes when negative), text and bytes a field of
 * `len_val` bytes, a string a field of `str_len` bytes, a timestamp a field holding the seconds (11 bytes when
 * negative, none when zero) and the nanoseconds (none when zero). */
static inline uint64_t femu_ea_attr_wire(uint32_t kind, int32_t int_val, uint64_t len_val, uint64_t str_len,
                                         int64_t ts_sec, uint32_t ts_nsec)
  _requires(kind <= 5)
  _ensures(kind == 0 ==> return == 2)
  _ensures((kind == 1 && int_val < 0) ==> return == 11)
  _ensures((_Bool)_inline_pulse((UInt32.v $(kind) = 1 && Int32.v $(int_val) >= 0) ==>
                                UInt64.v $(return) == 1 + EaWire.vlen (Int32.v $(int_val))))
  _ensures((_Bool)_inline_pulse((UInt32.v $(kind) = 2 || UInt32.v $(kind) = 4) ==>
                                UInt64.v $(return) == EaWire.field (UInt64.v $(len_val))))
  _ensures((_Bool)_inline_pulse(UInt32.v $(kind) = 3 ==> UInt64.v $(return) == EaWire.field (UInt64.v $(str_len))))
  _ensures((_Bool)_inline_pulse(UInt32.v $(kind) = 5 ==>
                                UInt64.v $(return) ==
                                EaWire.field ((if Int64.v $(ts_sec) < 0 then 11 else if Int64.v $(ts_sec) = 0 then 0
                                               else 1 + EaWire.vlen (Int64.v $(ts_sec))) +
                                              (if UInt32.v $(ts_nsec) = 0 then 0 else 1 + EaWire.vlen (UInt32.v $(ts_nsec))))))
{
  if (kind == 0U) return 2U;
  if (kind == 1U) {
    if (int_val < 0) return 11U;
    uint64_t iv = femu_ea_varint_len((uint64_t)int_val);
    return 1U + iv;
  }
  if (kind == 2U || kind == 4U) return femu_ea_field_len(len_val);
  if (kind == 3U) return femu_ea_field_len(str_len);
  uint64_t slen = femu_ea_seconds_wire(ts_sec);
  uint64_t nlen = femu_ea_nanos_wire(ts_nsec);
  return femu_ea_field_len(slen + nlen);
}

/* The length of the value of an attribute in the Pub/Sub message the channel would carry: a nonempty string, a
 * timestamp written as "YYYY-MM-DDTHH:MM:SSZ" (`mapped_ts`), and the integer 0 map; anything else (false) does not. */
static inline bool femu_ea_mapped_value_len(uint32_t kind, uint64_t str_len, bool mapped_ts, int32_t int_val,
                                            _out uint64_t *vlen)
  _ensures(return == ((kind == 3 && str_len > 0) || (kind == 5 && mapped_ts) || (kind == 1 && int_val == 0)))
  _ensures(*vlen == ((kind == 3 && str_len > 0) ? str_len : (kind == 5 && mapped_ts) ? str_len :
                     (kind == 1 && int_val == 0) ? 1 : 0))
{
  *vlen = 0U;
  if (kind == 3U && str_len > 0U) {
    *vlen = str_len;
    return true;
  }
  if (kind == 5U && mapped_ts) {
    *vlen = str_len;
    return true;
  }
  if (kind == 1U && int_val == 0) {
    *vlen = 1U;
    return true;
  }
  return false;
}

/* A timestamp attribute maps to Pub/Sub as text when written in whole seconds as "YYYY-MM-DDTHH:MM:SSZ". */
static inline bool femu_ea_mapped_ts(uint32_t nsec, uint64_t len, uint8_t last)
  _ensures(return == (nsec == 0 && len == 20 && last == 90))
{
  return nsec == 0U && len == 20U && last == 90U;
}

/* The request size Pub/Sub would see: 0 accepted, 1 over the 10485760-byte payload limit, 2 over the 10000000
 * request_size limit. */
static inline uint32_t femu_ea_mapped_size_check(uint64_t size)
  _ensures(return == (size > 10485760 ? 1 : size > 10000000 ? 2 : 0))
{
  if (size > 10485760U) return 1U;
  if (size > 10000000U) return 2U;
  return 0U;
}

/* An event carries at most 100 attributes counting the four required ones. */
static inline bool femu_ea_attr_count_ok(uint64_t count)
  _ensures(return == ((_specint)count + 4 <= 100))
{
  return count <= 96U;
}

/* An attribute key, "ce-" and the name, is at most 256 bytes. */
static inline bool femu_ea_attr_key_ok(uint64_t name_len)
  _ensures(return == ((_specint)name_len + 3 <= 256))
{
  return name_len <= 253U;
}

/* The number of events left after dropping empty ones: 0 none, 1 more than 100, 2 accepted. */
static inline uint32_t femu_ea_event_count_check(uint64_t count)
  _ensures(return == (count == 0 ? 0 : count > 100 ? 1 : 2))
{
  if (count == 0U) return 0U;
  if (count > 100U) return 1U;
  return 2U;
}

/* An event of `size` bytes is over the 524288-byte limit. */
static inline bool femu_ea_event_too_large(uint64_t size)
  _ensures(return == (size > 524288))
{
  return size > 524288U;
}

/* A ceInteger value: a signed or unsigned JSON integer within int32. */
static inline bool femu_ea_int32_value(bool is_i64, int64_t i64, bool is_u64, uint64_t u64, _out int32_t *out)
  _ensures(return == ((is_i64 && i64 >= -2147483648 && i64 <= 2147483647) || (!is_i64 && is_u64 && u64 <= 2147483647)))
  _ensures((return && is_i64) ==> *out == i64)
  _ensures((return && !is_i64) ==> *out == u64)
  _ensures(!return ==> *out == 0)
{
  *out = 0;
  if (is_i64) {
    if (i64 < -2147483648LL || i64 > 2147483647LL) return false;
    *out = (int32_t)i64;
    return true;
  }
  if (!is_u64 || u64 > 2147483647U) return false;
  *out = (int32_t)u64;
  return true;
}

/* Where the last segment of a type URL starts: after its last `/`, or 0. */
static inline size_t femu_ea_last_segment(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return <= n)
  _ensures(return == 0 || s[return - 1] == 47)
  _ensures(_forall(size_t k, (return <= k && k < n) ==> s[k] != 47))
{
  size_t t = n;
  while (t > 0U && s[t - 1U] != 47U)
    _invariant(t <= n && n <= s._length)
    _invariant(_forall(size_t k, (t <= k && k < n) ==> s[k] != 47))
    _decreases(t)
  {
    t--;
  }
  return t;
}

/* The page size of a listing from `pageSize`: false for a negative one, else 100 for 0 and at most 1000. */
static inline bool femu_ea_page_size(int64_t v, _out uint64_t *limit)
  _ensures(return == (v >= 0))
  _ensures(*limit == (v <= 0 ? 100 : v > 1000 ? 1000 : v))
{
  *limit = 100U;
  if (v < 0) return false;
  if (v == 0) return true;
  if (v > 1000) {
    *limit = 1000U;
    return true;
  }
  *limit = (uint64_t)v;
  return true;
}

/* --- Credentials (femu_eventarc_strict.c) --- */

/* Every byte of `s[lo..hi)` is visible ASCII (0x21..0x7e). */
static inline bool femu_ea_graphic(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(return == _forall(size_t k, (lo <= k && k < hi) ==> (s[k] >= 33 && s[k] <= 126)))
{
  for (size_t i = lo; i < hi; i++)
    _invariant(lo <= i && i <= hi && hi <= s._length)
    _invariant(_forall(size_t k, (lo <= k && k < i) ==> (s[k] >= 33 && s[k] <= 126)))
  {
    if (s[i] < 33U || s[i] > 126U) return false;
  }
  return true;
}

/* `jwt s i e prev d`: 1 when `s[i..e)` finishes a JWT shape, after `d` dots with `prev` 1 when the last byte was a
 * dot (or nothing was read): three nonempty segments of letters, digits, `-`, `_` and `=`, separated by two dots. */
_include_pulse(EaJwt,
  let jchar (c: FStar.UInt8.t) =
    let v = FStar.UInt8.v c in
    (v >= 48 && v <= 57) || (v >= 65 && v <= 90) || (v >= 97 && v <= 122) || v = 45 || v = 95 || v = 61
  let rec jwt (s: FStar.Seq.seq FStar.UInt8.t) (i e: nat) (prev: int) (d: nat) : Tot int (decreases (if i < e then e - i else 0)) =
    if i >= e || i >= FStar.Seq.length s then (if prev = 1 then 0 else if d = 2 then 1 else 0)
    else if FStar.UInt8.v (FStar.Seq.index s i) = 46 then (if prev = 1 then 0 else jwt s (i + 1) e 1 (d + 1))
    else if jchar (FStar.Seq.index s i) then jwt s (i + 1) e 0 d
    else 0
)

#define FEMU_EA_JWT_CHAR(c) ((c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c == 45 || c == 95 || c == 61)

/* `s[lo..hi)` has the shape of a JWT (femu_ea_classify_token). */
static inline bool femu_ea_jwt_shape(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == (EaJwt.jwt (reveal val_s) (SizeT.v $(lo)) (SizeT.v $(hi)) 1 0 = 1)))
{
  uint8_t prev = 1U;
  size_t dots = 0U;
  size_t i = lo;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length && prev <= 1 && dots <= i - lo)
    _invariant((_Bool)_inline_pulse(EaJwt.jwt (reveal val_s) (SizeT.v $(lo)) (SizeT.v $(hi)) 1 0 ==
                                    EaJwt.jwt (reveal val_s) (SizeT.v $(i)) (SizeT.v $(hi)) (UInt8.v $(prev)) (SizeT.v $(dots))))
    _decreases(hi - i)
  {
    uint8_t c = s[i];
    if (c == 46U) {
      if (prev == 1U) return false;
      prev = 1U;
      dots = dots + 1U;
    } else {
      if (!FEMU_EA_JWT_CHAR(c)) return false;
      prev = 0U;
    }
    i++;
  }
  if (prev == 1U) return false;
  return dots == 2U;
}

/* The kind of a bearer token `s[lo..hi)` already trimmed of white space: 0 missing (empty), 3 an OAuth access token
 * ("ya29." and visible ASCII), 2 a JWT, 1 malformed. */
static inline uint32_t femu_ea_token_kind(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo == hi ==> return == 0)
  _ensures((lo < hi && hi - lo > 5 && s[lo] == 121 && s[lo + 1] == 97 && s[lo + 2] == 50 && s[lo + 3] == 57 &&
            s[lo + 4] == 46 && _forall(size_t k, (lo + 5 <= k && k < hi) ==> (s[k] >= 33 && s[k] <= 126))) ==>
           return == 3)
  _ensures((_Bool)_inline_pulse(SizeT.v $(lo) < SizeT.v $(hi) && UInt32.v $(return) <> 3 ==>
                                UInt32.v $(return) == (if EaJwt.jwt (reveal val_s) (SizeT.v $(lo)) (SizeT.v $(hi)) 1 0 = 1 then 2 else 1)))
  _ensures(return == 3 ==> (hi - lo > 5 && s[lo] == 121 && s[lo + 1] == 97 && s[lo + 2] == 50 && s[lo + 3] == 57 &&
                            s[lo + 4] == 46 && _forall(size_t k, (lo + 5 <= k && k < hi) ==> (s[k] >= 33 && s[k] <= 126))))
{
  if (lo == hi) return 0U;
  if (hi - lo > 5U && s[lo] == 121U && s[lo + 1U] == 97U && s[lo + 2U] == 50U && s[lo + 3U] == 57U && s[lo + 4U] == 46U) {
    bool g = femu_ea_graphic(s, lo + 5U, hi);
    if (g) return 3U;
  }
  bool j = femu_ea_jwt_shape(s, lo, hi);
  if (j) return 2U;
  return 1U;
}

/* --- Strict routes (femu_eventarc_strict.c) --- */

/* The HTTP method: 1 GET, 2 POST, 3 DELETE, 0 another. */
static inline uint32_t femu_ea_method_code(_array const uint8_t *m, size_t n)
  _requires(n <= m._length)
  _ensures(return == ((n == 3 && m[0] == 71 && m[1] == 69 && m[2] == 84) ? 1 :
                      (n == 4 && m[0] == 80 && m[1] == 79 && m[2] == 83 && m[3] == 84) ? 2 :
                      (n == 6 && m[0] == 68 && m[1] == 69 && m[2] == 76 && m[3] == 69 && m[4] == 84 && m[5] == 69) ? 3 : 0))
{
  if (n == 3U) {
    if (m[0] == 71U && m[1] == 69U && m[2] == 84U) return 1U;
    return 0U;
  }
  if (n == 4U) {
    if (m[0] == 80U && m[1] == 79U && m[2] == 83U && m[3] == 84U) return 2U;
    return 0U;
  }
  if (n == 6U) {
    if (m[0] == 68U && m[1] == 69U && m[2] == 76U && m[3] == 69U && m[4] == 84U && m[5] == 69U) return 3U;
    return 0U;
  }
  return 0U;
}

/* ".../operations/{operation}": GET of a nonempty operation id without `/` or `:` that fits its buffer. */
static inline bool femu_ea_strict_operation_ok(uint32_t method, uint64_t len, bool bad, uint64_t cap)
  _ensures(return == (method == 1 && len > 0 && len < cap && !bad))
{
  return method == 1U && len > 0U && len < cap && !bad;
}

/* ".../channels": 3 FEMU_EA_STRICT_ROUTE_LIST_CHANNELS for GET, 4 _CREATE_CHANNEL for POST, else 0. */
static inline uint32_t femu_ea_strict_collection(uint32_t method)
  _ensures(return == (method == 1 ? 3 : method == 2 ? 4 : 0))
{
  if (method == 1U) return 3U;
  if (method == 2U) return 4U;
  return 0U;
}

/* ".../channels/{rest}" of `len` bytes: with the ":publishEvents" suffix (`publish`), POST of a channel id of
 * `id_len` bytes is FEMU_EA_STRICT_ROUTE_PUBLISH (1); without it, GET is _GET_CHANNEL (2) and DELETE
 * _DELETE_CHANNEL (5). Ids are nonempty, hold no `/` or `:` (`bad`), and fit `cap`; anything else is 0. */
static inline uint32_t femu_ea_strict_channel(uint32_t method, uint64_t len, bool publish, uint64_t id_len, bool bad,
                                              uint64_t cap)
  _ensures(return == (len == 0 ? 0 :
                      publish ? ((method == 2 && id_len > 0 && id_len < cap && !bad) ? 1 : 0) :
                      (!bad && len < cap) ? (method == 1 ? 2 : method == 3 ? 5 : 0) : 0))
{
  if (len == 0U) return 0U;
  if (publish) {
    if (method == 2U && id_len > 0U && id_len < cap && !bad) return 1U;
    return 0U;
  }
  if (bad || len >= cap) return 0U;
  if (method == 1U) return 2U;
  if (method == 3U) return 5U;
  return 0U;
}

/* The production credential checks of a strict request: 1 refuse the credential (not an access token), 2 the token
 * is not a configured one, 3 it lacks the cloud-platform scope, 0 go on. */
static inline uint32_t femu_ea_auth_step(bool production, bool well_formed, bool configured, bool found, bool scoped)
  _ensures(return == (!production ? 0 : !well_formed ? 1 : !configured ? 0 : !found ? 2 : !scoped ? 3 : 0))
{
  if (!production) return 0U;
  if (!well_formed) return 1U;
  if (!configured) return 0U;
  if (!found) return 2U;
  if (!scoped) return 3U;
  return 0U;
}

/* A read (GET of a channel or a listing, routes 2 and 3) may name the project by its number. */
static inline bool femu_ea_reads_by_number(uint32_t route, bool has_number, uint64_t number)
  _ensures(return == ((route == 2 || route == 3) && has_number && number > 0))
{
  return (route == 2U || route == 3U) && has_number && number > 0U;
}

/* A page token for another location: 0 it is the same, 1 the listing spans all locations (an invalid pagination
 * token), 2 production answers an internal error. */
static inline uint32_t femu_ea_token_location(bool same, bool all_locations)
  _ensures(return == (same ? 0 : all_locations ? 1 : 2))
{
  if (same) return 0U;
  if (all_locations) return 1U;
  return 2U;
}

/* --- HTTP port (femu_eventarc_port.c) --- */

/* An HTTP header value Rust's HeaderValue::to_str() takes: visible ASCII, spaces and tabs. */
static inline bool femu_ea_header_text(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == _forall(size_t k, k < n ==> ((s[k] >= 32 && s[k] <= 126) || s[k] == 9)))
{
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t k, k < i ==> ((s[k] >= 32 && s[k] <= 126) || s[k] == 9)))
  {
    if ((s[i] < 32U || s[i] > 126U) && s[i] != 9U) return false;
  }
  return true;
}

/* ASCII lower case of a byte. */
#define FEMU_EA_LOWER(c) ((c >= 65 && c <= 90) ? c + 32 : c)

/* `a[0..n)` and `b[0..n)` are equal ignoring ASCII case. */
static inline bool femu_ea_ascii_ieq(_array const uint8_t *a, _array const uint8_t *b, size_t n)
  _requires(n <= a._length && n <= b._length)
  _ensures(return == _forall(size_t k, k < n ==> FEMU_EA_LOWER(a[k]) == FEMU_EA_LOWER(b[k])))
{
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && n <= a._length && n <= b._length)
    _invariant(_forall(size_t k, k < i ==> FEMU_EA_LOWER(a[k]) == FEMU_EA_LOWER(b[k])))
  {
    uint8_t x = a[i];
    uint8_t y = b[i];
    uint32_t lx = (x >= 65U && x <= 90U) ? (uint32_t)x + 32U : (uint32_t)x;
    uint32_t ly = (y >= 65U && y <= 90U) ? (uint32_t)y + 32U : (uint32_t)y;
    if (lx != ly) return false;
  }
  return true;
}

/* The first byte of `s[from..n)` that is not a space or tab, or `n`. */
static inline size_t femu_ea_skip_blank(_array const uint8_t *s, size_t from, size_t n)
  _requires(from <= n && n <= s._length)
  _ensures(from <= return && return <= n)
  _ensures(return < n ==> (s[return] != 32 && s[return] != 9))
  _ensures(_forall(size_t k, (from <= k && k < return) ==> (s[k] == 32 || s[k] == 9)))
{
  size_t i = from;
  while (i < n)
    _invariant(from <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t k, (from <= k && k < i) ==> (s[k] == 32 || s[k] == 9)))
    _decreases(n - i)
  {
    if (s[i] != 32U && s[i] != 9U) return i;
    i++;
  }
  return n;
}

/* Where the run of spaces and tabs that ends `s[lo..n)` starts. */
static inline size_t femu_ea_trim_blank_end(_array const uint8_t *s, size_t lo, size_t n)
  _requires(lo <= n && n <= s._length)
  _ensures(lo <= return && return <= n)
  _ensures(_forall(size_t k, (return <= k && k < n) ==> (s[k] == 32 || s[k] == 9)))
  _ensures(return == lo || (s[return - 1] != 32 && s[return - 1] != 9))
{
  size_t t = n;
  while (t > lo && (s[t - 1U] == 32U || s[t - 1U] == 9U))
    _invariant(lo <= t && t <= n && n <= s._length)
    _invariant(_forall(size_t k, (t <= k && k < n) ==> (s[k] == 32 || s[k] == 9)))
    _decreases(t)
  {
    t--;
  }
  return t;
}

/* The HTTP status of a strict delivery: 0 delivered (200), 1 capacity (429), 2 invalid event (400), else 500. */
static inline uint32_t femu_ea_delivery_status(int32_t rc)
  _ensures(return == (rc == 0 ? 200 : rc == 1 ? 429 : rc == 2 ? 400 : 500))
{
  if (rc == 0) return 200U;
  if (rc == 1) return 429U;
  if (rc == 2) return 400U;
  return 500U;
}

/* The HTTP status of an emulator publish: as a strict delivery, but 400 when an event lacked its type. */
static inline uint32_t femu_ea_emulator_status(int32_t rc, bool refused)
  _ensures(return == (rc == 0 ? (refused ? 400 : 200) : rc == 1 ? 429 : rc == 2 ? 400 : 500))
{
  if (rc == 0) return refused ? 400U : 200U;
  if (rc == 1) return 429U;
  if (rc == 2) return 400U;
  return 500U;
}

/* The reason phrase of an HTTP status, as an index into the port's table: OK, Bad Request, Unauthorized, Forbidden,
 * Not Found, Conflict, Payload Too Large, Too Many Requests, Internal Server Error, Not Implemented, Error. */
static inline uint32_t femu_ea_reason_index(uint32_t status)
  _ensures(return == (status == 200 ? 0 : status == 400 ? 1 : status == 401 ? 2 : status == 403 ? 3 :
                      status == 404 ? 4 : status == 409 ? 5 : status == 413 ? 6 : status == 429 ? 7 :
                      status == 500 ? 8 : status == 501 ? 9 : 10))
{
  if (status == 200U) return 0U;
  if (status == 400U) return 1U;
  if (status == 401U) return 2U;
  if (status == 403U) return 3U;
  if (status == 404U) return 4U;
  if (status == 409U) return 5U;
  if (status == 413U) return 6U;
  if (status == 429U) return 7U;
  if (status == 500U) return 8U;
  if (status == 501U) return 9U;
  return 10U;
}

/* A function trigger the Eventarc registry mirrors: an alert (0) or an Eventarc trigger (1) of the manifest. Alerts
 * and triggers on the "google" channel are first-party. Returns 0 skip, 1 first-party, 2 custom channel. */
static inline uint32_t femu_ea_manifest_trigger(bool alert, bool eventarc, bool google_channel)
  _ensures(return == (alert ? 1 : !eventarc ? 0 : google_channel ? 1 : 2))
{
  if (alert) return 1U;
  if (!eventarc) return 0U;
  if (google_channel) return 1U;
  return 2U;
}

/* --- Ordered JSON reader (femu_eventarc_ordered.inc) --- */

/* The byte that closes the container `c` opens: `}` for `{`, `]` for `[`, 0 for a byte that opens none. */
static inline uint8_t femu_ea_container_end(uint8_t c)
  _ensures(return == (c == 123 ? 125 : c == 91 ? 93 : 0))
{
  if (c == 123U) return 125U;
  if (c == 91U) return 93U;
  return 0U;
}

/* --- CloudEvent conversion (femu_eventarc.c) --- */

/* How an event's content type carries its data: 1 as JSON (application/json), 2 as text (text/plain), 0 refused. */
static inline uint32_t femu_ea_content_form(bool json, bool plain)
  _ensures(return == (json ? 1 : plain ? 2 : 0))
{
  if (json) return 1U;
  return plain ? 2U : 0U;
}

/* An attribute the event already carries as a field of its own: `time`, `datacontenttype` or `subject`, when that
 * field was present. */
static inline bool femu_ea_attribute_taken(bool has_time, bool is_time, bool has_type, bool is_type, bool has_subject,
                                           bool is_subject)
  _ensures(return == ((has_time && is_time) || (has_type && is_type) || (has_subject && is_subject)))
{
  return (has_time && is_time) || (has_type && is_type) || (has_subject && is_subject);
}

/* How an extra attribute is written: 1 a boolean, 2 an integer, 3 a string, 0 refused; a boolean wins over an
 * integer, and an integer over a string. */
static inline uint32_t femu_ea_extra_form(bool is_bool, bool is_integer, bool is_string)
  _ensures(return == (is_bool ? 1 : is_integer ? 2 : is_string ? 3 : 0))
{
  if (is_bool) return 1U;
  if (is_integer) return 2U;
  return is_string ? 3U : 0U;
}

/* Where the value of an attribute taken verbatim stands: 1 in its nested ceString or ceTimestamp, which must be a
 * string, 2 the attribute itself when it is a string, 0 nowhere. */
static inline uint32_t femu_ea_verbatim_source(bool nested, bool nested_string, bool own_string)
  _ensures(return == (nested ? (nested_string ? 1 : 0) : own_string ? 2 : 0))
{
  if (nested) return nested_string ? 1U : 0U;
  return own_string ? 2U : 0U;
}

/* A JavaScript-falsy JSON value by kind (0 null, 1 bool, 2 int64, 3 double, 4 string, 5 array, 6 object, 7 uint64):
 * null, and a scalar that is false, zero or empty (`zero`). */
static inline bool femu_ea_falsy(uint32_t kind, bool zero)
  _ensures(return == (kind == 0 || kind > 7 || (kind != 5 && kind != 6 && zero)))
{
  if (kind == 0U || kind > 7U) return true;
  if (kind == 5U || kind == 6U) return false;
  return zero;
}

/* Item `i` of a sorted list starts a run of equal items. */
static inline bool femu_ea_starts_run(uint64_t i, bool same_as_previous)
  _ensures(return == (i == 0 || !same_as_previous))
{
  return i == 0U || !same_as_previous;
}

/* The number of items after item `i` of `count`. */
static inline uint64_t femu_ea_items_after(uint64_t count, uint64_t i)
  _requires(i < count)
  _ensures((_specint)return == (_specint)count - (_specint)i - 1)
{
  return count - i - 1U;
}

/* Two stored JSON texts compared: 2 memory ran out, 1 both parse to equal values, 0 they differ. */
static inline uint32_t femu_ea_json_same(bool oom, bool parsed, bool equal)
  _ensures(return == (oom ? 2 : (parsed && equal) ? 1 : 0))
{
  if (oom) return 2U;
  return parsed && equal ? 1U : 0U;
}

/* --- Channel store (femu_eventarc_channels.c) --- */

/* The answer of an operation: 0 not finished at `now`, 1 finished with the created channel, 2 finished with an
 * inactive one. */
static inline uint32_t femu_ea_operation_answer(uint64_t now, uint64_t end, bool create, bool has_channel)
  _ensures(return == (now < end ? 0 : (create && has_channel) ? 1 : 2))
{
  if (now < end) return 0U;
  return create && has_channel ? 1U : 2U;
}

/* The update time a channel shows in a phase of femu_ea_phase: its creation while it is created, `moved` while it is
 * deleted, else its stored one. */
static inline uint64_t femu_ea_shown_update(uint32_t phase, uint64_t create_time, uint64_t update_time, uint64_t moved)
  _ensures(return == (phase == 0 ? create_time : phase == 2 ? moved : update_time))
{
  if (phase == 0U) return create_time;
  if (phase == 2U) return moved;
  return update_time;
}

/* The three-digit suffix of a channel's topic, from a random number. */
static inline uint16_t femu_ea_topic_suffix(uint64_t random)
  _ensures(return == random % 1000)
{
  return (uint16_t)(random % 1000U);
}

/* The upper half of a random UUID with its version nibble (bits 12 to 15) set to 4. */
static inline uint64_t femu_ea_uuid_upper(uint64_t random)
  _ensures(return == random / 65536 * 65536 + 16384 + random % 4096)
{
  return random / 65536U * 65536U + 16384U + random % 4096U;
}

/* The lower half of a random UUID with its two top bits set to the RFC 4122 variant, 10. */
static inline uint64_t femu_ea_uuid_lower(uint64_t random)
  _ensures((_specint)return == 9223372036854775808 + (_specint)random % 4611686018427387904)
{
  return 9223372036854775808ULL + random % 4611686018427387904ULL;
}

/* --- Error replies and the port --- */

/* Another item follows item `i` of `count`, so a comma does too. */
static inline bool femu_ea_more_follow(uint64_t i, uint64_t count)
  _ensures(return == ((_specint)i + 1 < (_specint)count))
{
  return i < count && count - i > 1U;
}

/* A rejected value is parsed again, for sorted members, when it was rendered and is an object or an array. */
static inline bool femu_ea_echo_sorted(bool rendered, bool object, bool array)
  _ensures(return == (rendered && (object || array)))
{
  return rendered && (object || array);
}

/* Nanoseconds since the epoch of a clock reading, or false before 1970. They wrap after 2554, as the store's 64-bit
 * times do. */
static inline bool femu_ea_epoch_nanos(int64_t sec, uint32_t nsec, _out uint64_t *out)
  _requires(nsec < 1000000000)
  _ensures(return == (sec >= 0))
  _ensures((return && sec <= 18446744072) ==> (_specint)*out == (_specint)sec * 1000000000 + nsec)
  _ensures(!return ==> *out == 0)
{
  *out = 0U;
  if (sec < 0) return false;
  *out = (uint64_t)sec * 1000000000U + (uint64_t)nsec;
  return true;
}

/* --- Requests and answers --- */

/* A nonempty text of `len` bytes fits a buffer of `cap` bytes with its NUL. */
static inline bool femu_ea_text_fits(uint64_t len, uint64_t cap)
  _ensures(return == (len > 0 && len < cap))
{
  return len > 0U && len < cap;
}

/* A parsed request body: 0 memory ran out, 1 not a JSON object, 2 a JSON object. */
static inline uint32_t femu_ea_body_form(bool oom, bool parsed, bool object)
  _ensures(return == (oom ? 0 : (parsed && object) ? 2 : 1))
{
  if (oom) return 0U;
  return parsed && object ? 2U : 1U;
}

/* An `events` member of a strict publish: 1 null, which is skipped, 2 an array, 0 refused. */
static inline uint32_t femu_ea_events_form(bool null_value, bool array)
  _ensures(return == (null_value ? 1 : array ? 2 : 0))
{
  if (null_value) return 1U;
  return array ? 2U : 0U;
}

/* The first empty one of the four required CloudEvent fields, by length, or 4 when none is empty. */
static inline uint32_t femu_ea_first_empty(uint64_t a, uint64_t b, uint64_t c, uint64_t d)
  _ensures(return == (a == 0 ? 0 : b == 0 ? 1 : c == 0 ? 2 : d == 0 ? 3 : 4))
{
  if (a == 0U) return 0U;
  if (b == 0U) return 1U;
  if (c == 0U) return 2U;
  return d == 0U ? 3U : 4U;
}

/* The location of a strict route (femu_ea_strict_route_kind_t): a publish (1) and no route (0) do not look at it, a
 * listing (3) takes `-` for every location, and every other route needs a plausible one. */
static inline bool femu_ea_location_allowed(uint32_t route, bool plausible, bool all_locations)
  _ensures(return == (route <= 1 || plausible || (route == 3 && all_locations)))
{
  if (route <= 1U || plausible) return true;
  return route == 3U && all_locations;
}

/* The status of a channel creation or deletion from femu_ea_change_t (0 done, 1 conflict, 2 failed): 200, 500 when
 * it failed, and on a conflict 409 for a creation, 404 for a deletion. */
static inline uint32_t femu_ea_change_status(uint32_t change, bool create)
  _ensures(return == (change == 0 ? 200 : change == 1 ? (create ? 409 : 404) : 500))
{
  if (change == 0U) return 200U;
  if (change == 1U) return create ? 409U : 404U;
  return 500U;
}

/* What a listing answers: 0 memory ran out, 1 an invalid page token, 2 an empty object, 3 its channels. */
static inline uint32_t femu_ea_listing_form(bool oom, bool unknown_position, uint64_t count)
  _ensures(return == (oom ? 0 : unknown_position ? 1 : count == 0 ? 2 : 3))
{
  if (oom) return 0U;
  if (unknown_position) return 1U;
  return count == 0U ? 2U : 3U;
}

/* What an emulator route (femu_ea_route_kind_t: 1 get triggers, 2 publish, 3 register, 4 remove) does with a method:
 * 1 to 4 that action, 0 not found; only the listing is a GET, the others are POSTs. */
static inline uint32_t femu_ea_emulator_action(uint32_t route, bool get, bool post)
  _ensures(return == ((route == 1 && get) ? 1 : (route >= 2 && route <= 4 && post) ? route : 0))
{
  if (route == 1U && get) return 1U;
  if (route >= 2U && route <= 4U && post) return route;
  return 0U;
}

/* The OAuth credentials a port keeps: those of the profile when it configures any, else none. */
static inline uint64_t femu_ea_credential_count(bool configured, uint64_t count)
  _ensures(return == (configured ? count : 0))
{
  return configured ? count : 0U;
}

/* A trigger definition of `len` bytes is within the limit `max`. */
static inline bool femu_ea_definition_fits(uint64_t len, uint64_t max)
  _ensures(return == (len <= max))
{
  return len <= max;
}

/* The status of a trigger registration or removal: 200, 500 when memory ran out, else 400. */
static inline uint32_t femu_ea_definition_status(bool ok, bool oom)
  _ensures(return == (ok ? 200 : oom ? 500 : 400))
{
  if (ok) return 200U;
  return oom ? 500U : 400U;
}

/* An event of an emulator publish after its conversion: 0 kept, 1 dropped, 2 memory ran out. */
static inline uint32_t femu_ea_converted(bool ok, bool oom)
  _ensures(return == (ok ? 0 : oom ? 2 : 1))
{
  if (ok) return 0U;
  return oom ? 2U : 1U;
}

/* An answer names the origin it was asked from when the route allows it and the request had a nonempty one. */
static inline bool femu_ea_names_origin(bool allowed, bool present, uint64_t len)
  _ensures(return == (allowed && present && len > 0))
{
  return allowed && present && len > 0U;
}

/* --- Ordered JSON reader, continued --- */

/* What follows a member or item: 0 the closing byte `end`, 1 a comma and so another one, 2 neither. */
static inline uint32_t femu_ea_after_item(uint8_t c, uint8_t end)
  _ensures(return == (c == end ? 0 : c == 44 ? 1 : 2))
{
  if (c == end) return 0U;
  return c == 44U ? 1U : 2U;
}

/* Containers nest at most 64 deep. */
static inline bool femu_ea_depth_ok(uint32_t depth)
  _ensures(return == (depth <= 64))
{
  return depth <= 64U;
}

#endif
