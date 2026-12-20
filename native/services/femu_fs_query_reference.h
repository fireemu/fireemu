#ifndef FEMU_FS_QUERY_REFERENCE_H
#define FEMU_FS_QUERY_REFERENCE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

_include_pulse(FsQueryReference,
  let byte (s: Seq.seq FStar.UInt8.t) (i: nat) : int =
    if i < Seq.length s then FStar.UInt8.v (Seq.index s i) else 0

  (* The fourth slash ends the database prefix before the display budget or control check is applied. *)
  let rec prefix (s: Seq.seq FStar.UInt8.t) (n: nat) (i: nat) (slashes: nat)
    : Tot nat (decreases (if i < n then n - i else 0)) =
    if i >= n then i else
    let c = byte s i in
    if c = 47 && slashes = 3 then i
    else if i >= 160 || c < 32 || c = 127 || (c = 194 && i + 1 < n && byte s (i + 1) < 160) then 161
    else prefix s n (i + 1) (if c = 47 then slashes + 1 else slashes)

  (* A malformed key is described as a collection only with odd slash parity and no empty path element below documents. *)
  let rec collection (s: Seq.seq FStar.UInt8.t) (n: nat) (i: nat) (slashes: nat)
    : Tot int (decreases (if i < n then n - i else 0)) =
    if i >= n then slashes % 2
    else if byte s i <> 47 then collection s n (i + 1) slashes
    else if slashes >= 4 && (i + 1 = n || byte s (i + 1) = 47) then 0
    else collection s n (i + 1) (slashes + 1)
);

#define FEMU_QUERY_REFERENCE_FROM(fun, pos, seen) \
  (_specint)_inline_pulse(FsQueryReference.fun (reveal val_s) (SizeT.v $(n)) (SizeT.v $(pos)) (SizeT.v $(seen)))
#define FEMU_QUERY_REFERENCE_WHOLE(fun) (_specint)_inline_pulse(FsQueryReference.fun (reveal val_s) (SizeT.v $(n)) 0 0)

/* Proof group: reference_scan */

/* A database prefix has at most 160 printable bytes. The value 161 suppresses the entire prefix. */
static inline size_t femu_fs_query_database_end(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_specint)return == FEMU_QUERY_REFERENCE_WHOLE(prefix))
  _ensures(return == 161 || (return <= 160 && return <= n))
{
  size_t i = 0U;
  size_t slashes = 0U;
  uint8_t c = 0U, next = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length && i <= 160 && slashes <= 3)
    _invariant(FEMU_QUERY_REFERENCE_FROM(prefix, i, slashes) == FEMU_QUERY_REFERENCE_WHOLE(prefix))
    _decreases(n - i)
  {
    c = s[i];
    if (c == 47U && slashes == 3U) return i;
    if (i >= 160U || c < 32U || c == 127U) return 161U;
    /* A missing continuation byte cannot start a C1 pair. */
    next = 160U;
    if (c == 194U && i + 1U < n) next = s[i + 1U];
    if (next < 160U) return 161U;
    if (c == 47U) slashes++;
    i++;
  }
  return n;
}

/* Proof group: reference_cursor */

/* This is used only after document parsing fails. */
static inline bool femu_fs_query_cursor_collection(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (FEMU_QUERY_REFERENCE_WHOLE(collection) == 1))
{
  size_t i = 0U;
  size_t slashes = 0U;
  uint8_t c = 0U, next = 0U;
  while (i < n)
    _invariant(slashes <= i && i <= n && n <= s._length)
    _invariant(FEMU_QUERY_REFERENCE_FROM(collection, i, slashes) == FEMU_QUERY_REFERENCE_WHOLE(collection))
    _decreases(n - i)
  {
    c = s[i];
    /* A final slash and two consecutive slashes both introduce an empty segment. */
    next = 47U;
    if (c == 47U && slashes >= 4U && i + 1U < n) next = s[i + 1U];
    if (c == 47U && slashes >= 4U && next == 47U) return false;
    if (c == 47U) slashes++;
    i++;
  }
  return slashes % 2U == 1U;
}

#undef FEMU_QUERY_REFERENCE_FROM
#undef FEMU_QUERY_REFERENCE_WHOLE
#endif
