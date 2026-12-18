#ifndef FEMU_STORAGE_BUCKET_NAME_H
#define FEMU_STORAGE_BUCKET_NAME_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Cloud Storage's bucket naming rules (reference `name::bucket_name_violation`), checked in the reference's order.
 * femu_storage_bucket_rule returns which rule a name breaks first (FEMU_STORAGE_BUCKET_RULE_*), 0 when none. */

_include_pulse(FemuStorageBucketName,
  (* Non-dot bytes just before `i`: the length so far of the component `i` is in. *)
  let rec run (s: Seq.seq FStar.UInt8.t) (i: nat) : Tot nat (decreases i) =
    if i = 0 || i > Seq.length s then 0
    else if FStar.UInt8.v (Seq.index s (i - 1)) = 46 then 0 else run s (i - 1) + 1

  (* 1 while every component ended before `i` has 1 to 63 bytes and the current one has at most 63. *)
  let rec comps (s: Seq.seq FStar.UInt8.t) (i: nat) : Tot nat (decreases i) =
    if i = 0 || i > Seq.length s then 1
    else if comps s (i - 1) = 0 then 0
    else if (FStar.UInt8.v (Seq.index s (i - 1)) = 46 && run s (i - 1) = 0) || run s i > 63 then 0
    else 1

  (* The decimal value of the current component digits (Rust u8::from_str), 256 once it is above 255 or a
     byte is not a digit. *)
  let rec dec (s: Seq.seq FStar.UInt8.t) (i: nat) : Tot nat (decreases i) =
    if i = 0 || i > Seq.length s then 0
    else
      let v = FStar.UInt8.v (Seq.index s (i - 1)) in
      if v = 46 then 0
      else if v < 48 || v > 57 then 256
      else
        let d = dec s (i - 1) in
        if d >= 256 then 256 else (if 10 * d + (v - 48) > 255 then 256 else 10 * d + (v - 48))

  let rec dots (s: Seq.seq FStar.UInt8.t) (i: nat) : Tot nat (decreases i) =
    if i = 0 || i > Seq.length s then 0
    else dots s (i - 1) + (if FStar.UInt8.v (Seq.index s (i - 1)) = 46 then 1 else 0)

  (* 1 while every component ended before `i` reads as a `u8`. *)
  let rec bytes (s: Seq.seq FStar.UInt8.t) (i: nat) : Tot nat (decreases i) =
    if i = 0 || i > Seq.length s then 1
    else if bytes s (i - 1) = 0 then 0
    else if FStar.UInt8.v (Seq.index s (i - 1)) = 46 && dec s (i - 1) > 255 then 0
    else 1

  let step (s: Seq.seq FStar.UInt8.t) (i: nat)
    : Lemma (requires i < Seq.length s)
            (ensures (run s (i + 1) == (if FStar.UInt8.v (Seq.index s i) = 46 then 0 else run s i + 1))
                     /\ (comps s (i + 1) == (if comps s i = 0 then 0
                                          else if (FStar.UInt8.v (Seq.index s i) = 46 && run s i = 0) || run s (i + 1) > 63 then 0
                                          else 1))
                     /\ (dots s (i + 1) == dots s i + (if FStar.UInt8.v (Seq.index s i) = 46 then 1 else 0))
                     /\ (bytes s (i + 1) == (if bytes s i = 0 then 0
                                          else if FStar.UInt8.v (Seq.index s i) = 46 && dec s i > 255 then 0
                                          else 1))
                     /\ (dec s (i + 1) == (let v = FStar.UInt8.v (Seq.index s i) in
                                        if v = 46 then 0 else if v < 48 || v > 57 then 256
                                        else if dec s i >= 256 then 256
                                        else if 10 * dec s i + (v - 48) > 255 then 256 else 10 * dec s i + (v - 48))))
    = ()

  let rec run_le (s: Seq.seq FStar.UInt8.t) (i: nat) : Lemma (ensures run s i <= i) (decreases i) =
    if i = 0 || i > Seq.length s then () else run_le s (i - 1)

  let rec dec_le (s: Seq.seq FStar.UInt8.t) (i: nat) : Lemma (ensures dec s i <= 256) (decreases i) =
    if i = 0 || i > Seq.length s then () else dec_le s (i - 1)

  let rec dots_le (s: Seq.seq FStar.UInt8.t) (i: nat) : Lemma (ensures dots s i <= i) (decreases i) =
    if i = 0 || i > Seq.length s then () else dots_le s (i - 1)
)

#define FEMU_STORAGE_BUCKET_RUN(s, i) ((_specint)_inline_pulse(FemuStorageBucketName.run (reveal val_##s) $((_specint)(i))))
#define FEMU_STORAGE_BUCKET_COMPS(s, i) ((_specint)_inline_pulse(FemuStorageBucketName.comps (reveal val_##s) $((_specint)(i))))
#define FEMU_STORAGE_BUCKET_DEC(s, i) ((_specint)_inline_pulse(FemuStorageBucketName.dec (reveal val_##s) $((_specint)(i))))
#define FEMU_STORAGE_BUCKET_DOTS(s, i) ((_specint)_inline_pulse(FemuStorageBucketName.dots (reveal val_##s) $((_specint)(i))))
#define FEMU_STORAGE_BUCKET_BYTES_OK(s, i) ((_specint)_inline_pulse(FemuStorageBucketName.bytes (reveal val_##s) $((_specint)(i))))

/* Lowercase letter or digit; and those with `-`, `_`, `.`. */
#define FEMU_STORAGE_BUCKET_NAME_ALNUM(c) (((c) >= 97 && (c) <= 122) || ((c) >= 48 && (c) <= 57))
#define FEMU_STORAGE_BUCKET_NAME_CHAR(c) (FEMU_STORAGE_BUCKET_NAME_ALNUM(c) || (c) == 45 || (c) == 95 || (c) == 46)
/* "google" at `i`. */
#define FEMU_STORAGE_BUCKET_GOOGLE_AT(s, i)                                                                       \
  ((s)[(i)] == 103 && (s)[(i) + 1] == 111 && (s)[(i) + 2] == 111 && (s)[(i) + 3] == 103 && (s)[(i) + 4] == 108 && \
   (s)[(i) + 5] == 101)

/* The first rule a name breaks. */
#define FEMU_STORAGE_BUCKET_RULE_SHORT 1U      /* fewer than 3 bytes */
#define FEMU_STORAGE_BUCKET_RULE_LONG 2U       /* more than 222 bytes */
#define FEMU_STORAGE_BUCKET_RULE_CHARS 3U      /* a byte other than a-z, 0-9, '-', '_', '.' */
#define FEMU_STORAGE_BUCKET_RULE_EDGES 4U      /* starts or ends with something else than a letter or a digit */
#define FEMU_STORAGE_BUCKET_RULE_COMPONENT 5U  /* a dot-separated component is empty or longer than 63 bytes */
#define FEMU_STORAGE_BUCKET_RULE_GOOGLE 6U     /* starts with "goog" or contains "google" */
#define FEMU_STORAGE_BUCKET_RULE_IP 7U         /* four components that each read as a u8 */

/* Every byte is a lowercase letter, a digit, '-', '_' or '.'. */
static inline bool femu_storage_bucket_chars_ok(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == _forall(size_t k, k < len ==> FEMU_STORAGE_BUCKET_NAME_CHAR(s[k])))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t k, k < i ==> FEMU_STORAGE_BUCKET_NAME_CHAR(s[k])))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (!FEMU_STORAGE_BUCKET_NAME_CHAR(c)) return false;
    i++;
  }
  return true;
}

/* Every dot-separated component has 1 to 63 bytes. */
static inline bool femu_storage_bucket_components_ok(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (FEMU_STORAGE_BUCKET_COMPS(s, len) == 1 && FEMU_STORAGE_BUCKET_RUN(s, len) >= 1))
{
  size_t run = 0U;
  bool ok = true;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length && run <= i)
    _invariant((_specint)run == FEMU_STORAGE_BUCKET_RUN(s, i))
    _invariant(ok == (FEMU_STORAGE_BUCKET_COMPS(s, i) == 1))
    _decreases(len - i)
  {
    _ghost_stmt(FemuStorageBucketName.step (reveal val_s) (SizeT.v $(i)));
    uint8_t c = s[i];
    size_t next = c == 46U ? 0U : run + 1U;
    ok = ok && !(c == 46U && run == 0U) && next <= 63U;
    run = next;
    i++;
  }
  return ok && run >= 1U;
}

/* Exactly four components, each of them a u8 in decimal (leading zeros allowed, as Rust's `u8::from_str`). */
static inline bool femu_storage_bucket_ip_shaped(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (FEMU_STORAGE_BUCKET_DOTS(s, len) == 3 && FEMU_STORAGE_BUCKET_BYTES_OK(s, len) == 1 &&
                      FEMU_STORAGE_BUCKET_DEC(s, len) <= 255))
{
  uint32_t value = 0U;
  size_t dots = 0U;
  bool ok = true;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length && dots <= i && value <= 256U)
    _invariant((_specint)value == FEMU_STORAGE_BUCKET_DEC(s, i))
    _invariant((_specint)dots == FEMU_STORAGE_BUCKET_DOTS(s, i))
    _invariant(ok == (FEMU_STORAGE_BUCKET_BYTES_OK(s, i) == 1))
    _decreases(len - i)
  {
    _ghost_stmt(FemuStorageBucketName.step (reveal val_s) (SizeT.v $(i)));
    uint8_t c = s[i];
    ok = ok && !(c == 46U && value > 255U);
    dots = c == 46U ? dots + 1U : dots;
    uint32_t digit = (uint32_t)c - 48U;
    value = c == 46U ? 0U
            : (c < 48U || c > 57U) ? 256U
            : value >= 256U ? 256U
            : value * 10U + digit > 255U ? 256U : value * 10U + digit;
    i++;
  }
  return dots == 3U && ok && value <= 255U;
}

/* Starts with "goog" or contains "google". */
static inline bool femu_storage_bucket_google(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == ((len >= 4 && s[0] == 103 && s[1] == 111 && s[2] == 111 && s[3] == 103) ||
                      _exists(size_t at, (_specint)at + 6 <= (_specint)len && FEMU_STORAGE_BUCKET_GOOGLE_AT(s, at))))
{
  if (len >= 4U) {
    uint8_t c0 = s[0], c1 = s[1], c2 = s[2], c3 = s[3];
    if (c0 == 103U && c1 == 111U && c2 == 111U && c3 == 103U) return true;
  }
  size_t i = 0U;
  while (len - i >= 6U)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t at, at < i && (_specint)at + 6 <= (_specint)len ==> !FEMU_STORAGE_BUCKET_GOOGLE_AT(s, at)))
    _decreases(len - i)
  {
    uint8_t g0 = s[i], g1 = s[i + 1U], g2 = s[i + 2U], g3 = s[i + 3U], g4 = s[i + 4U], g5 = s[i + 5U];
    if (g0 == 103U && g1 == 111U && g2 == 111U && g3 == 103U && g4 == 108U && g5 == 101U) return true;
    i++;
  }
  return false;
}

/* The first bucket naming rule `s` breaks, 0 when it breaks none. */
static inline uint8_t femu_storage_bucket_rule(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return <= 7)
  _ensures((return == 1) == (len < 3))
  _ensures((return == 2) == (len >= 3 && len > 222))
  _ensures((return == 3) == (len >= 3 && len <= 222 && !_forall(size_t k, k < len ==> FEMU_STORAGE_BUCKET_NAME_CHAR(s[k]))))
  _ensures((return == 0 || return >= 4) ==> (len >= 3 && len <= 222 && _forall(size_t k, k < len ==> FEMU_STORAGE_BUCKET_NAME_CHAR(s[k]))))
  _ensures((return == 0 || return >= 4) ==>
           ((return == 4) == !(FEMU_STORAGE_BUCKET_NAME_ALNUM(s[0]) && FEMU_STORAGE_BUCKET_NAME_ALNUM(s[len - 1]))))
  _ensures((return == 0 || return >= 5) ==>
           ((return == 5) == !(FEMU_STORAGE_BUCKET_COMPS(s, len) == 1 && FEMU_STORAGE_BUCKET_RUN(s, len) >= 1)))
  _ensures((return == 0 || return >= 6) ==>
           ((return == 6) == ((len >= 4 && s[0] == 103 && s[1] == 111 && s[2] == 111 && s[3] == 103) ||
                              _exists(size_t at, (_specint)at + 6 <= (_specint)len && FEMU_STORAGE_BUCKET_GOOGLE_AT(s, at)))))
  _ensures((return == 0 || return == 7) ==>
           ((return == 7) == (FEMU_STORAGE_BUCKET_DOTS(s, len) == 3 && FEMU_STORAGE_BUCKET_BYTES_OK(s, len) == 1 &&
                              FEMU_STORAGE_BUCKET_DEC(s, len) <= 255)))
{
  if (len < 3U) return 1U;
  if (len > 222U) return 2U;
  if (!femu_storage_bucket_chars_ok(s, len)) return 3U;
  uint8_t first = s[0], last = s[len - 1U];
  if (!FEMU_STORAGE_BUCKET_NAME_ALNUM(first) || !FEMU_STORAGE_BUCKET_NAME_ALNUM(last)) return 4U;
  if (!femu_storage_bucket_components_ok(s, len)) return 5U;
  if (femu_storage_bucket_google(s, len)) return 6U;
  if (femu_storage_bucket_ip_shaped(s, len)) return 7U;
  return 0U;
}

#endif
