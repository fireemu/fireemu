#ifndef FEMU_SVC_REFERENCE_H
#define FEMU_SVC_REFERENCE_H

#include "femu_svc_json.h"
#include "femu_svc_names.h"

/* Stored references check only resource shape. The first five components must name the namespace. Descendant pairs may use otherwise reserved IDs. */
_include_pulse(SvcReference,
  let octet (s: Seq.seq FStar.UInt8.t) (i: nat) : nat =
    if i < Seq.length s then FStar.UInt8.v (Seq.index s i) else 0

  let projects (s: Seq.seq FStar.UInt8.t) =
    octet s 0 = 112 && octet s 1 = 114 && octet s 2 = 111 && octet s 3 = 106 &&
    octet s 4 = 101 && octet s 5 = 99 && octet s 6 = 116 && octet s 7 = 115 && octet s 8 = 47

  let marker (s: Seq.seq FStar.UInt8.t) (p k: nat) =
    octet s p = 47 && octet s (p + 1) = 100 && octet s (p + 10) = 47 &&
    (if k = 4 then
       octet s (p + 2) = 111 && octet s (p + 3) = 99 && octet s (p + 4) = 117 &&
       octet s (p + 5) = 109 && octet s (p + 6) = 101 && octet s (p + 7) = 110 &&
       octet s (p + 8) = 116 && octet s (p + 9) = 115
     else
       octet s (p + 2) = 97 && octet s (p + 3) = 116 && octet s (p + 4) = 97 &&
       octet s (p + 5) = 98 && octet s (p + 6) = 97 && octet s (p + 7) = 115 &&
       octet s (p + 8) = 101 && octet s (p + 9) = 115)

  let issue (s: Seq.seq FStar.UInt8.t) (a z k: nat) : nat =
    if k >= 5 then (if a = z then 2 else 0)
    else if k = 1 || k = 3 then (if a = z then 1 else 0)
    else if k = 0 then (if a = 0 && z = 8 && projects s then 0 else 1)
    else if a > 0 && a + 9 = z then (if marker s (a - 1) k then 0 else 1)
    else 1

  let rec begin_at (s: Seq.seq FStar.UInt8.t) (i: nat) : Tot nat (decreases i) =
    if i = 0 then 0 else if octet s (i - 1) = 47 then i else begin_at s (i - 1)

  let rec separators (s: Seq.seq FStar.UInt8.t) (i: nat) : Tot nat (decreases i) =
    if i = 0 then 0 else separators s (i - 1) + (if octet s (i - 1) = 47 then 1 else 0)

  let rec first_issue (s: Seq.seq FStar.UInt8.t) (i: nat) : Tot nat (decreases i) =
    if i = 0 then 0 else
    let p = i - 1 in
    let previous = first_issue s p in
    if previous <> 0 || octet s p <> 47 then previous
    else issue s (begin_at s p) p (separators s p)

  let result (s: Seq.seq FStar.UInt8.t) (n: nat) : nat =
    let k = separators s n in
    let error = first_issue s n in
    if k < 6 || error = 1 then 1
    else if error = 2 || begin_at s n = n || k % 2 = 1 then 2 else 0
)
#define FEMU_SVC_REF_PART(a, z, k) ((_specint)_inline_pulse(SvcReference.issue (reveal val_s) (SizeT.v $(a)) (SizeT.v $(z)) (SizeT.v $(k))))
#define FEMU_SVC_REF_STATE(f, pos) ((_specint)_inline_pulse(SvcReference.f (reveal val_s) (SizeT.v $(pos))))

/* A component ends at the current slash. Only fixed components consult the surrounding bytes. */
static inline uint32_t femu_svc_reference_part(_array const uint8_t *s, size_t n, size_t start, size_t end, size_t index)
  _requires(start <= end && end < n && n <= s._length)
  _ensures(return <= 2 && (_specint)return == FEMU_SVC_REF_PART(start, end, index))
  _ensures((index == 0 && end == 0) ==> return == 1)
{
  bool matches = false;
  if (index == 0U) matches = start == 0U && end == 8U && femu_svc_projects_prefix(s, n) == 9U;
  if ((index == 2U || index == 4U) && start != 0U && end - start == 9U)
    matches = femu_svc_marker_at(s, start - 1U, n, index == 4U);
  return femu_svc_reference_step(index, start == end, matches);
}

/* Missing resource components take precedence over an empty or unpaired descendant. */
static inline uint32_t fs_stored_reference_error(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return <= 2 && (_specint)return == FEMU_SVC_REF_STATE(result, len))
{
  size_t i = 0U;
  size_t start = 0U;
  size_t separators = 0U;
  uint32_t issue = 0U;
  while (i < len)
    _invariant(start <= i && separators <= i && i <= len && len <= s._length && issue <= 2)
    _invariant(i == 0 || separators < i || issue == 1)
    _invariant((_specint)start == FEMU_SVC_REF_STATE(begin_at, i))
    _invariant((_specint)separators == FEMU_SVC_REF_STATE(separators, i))
    _invariant((_specint)issue == FEMU_SVC_REF_STATE(first_issue, i))
    _decreases(len - i)
  {
    if (s[i] == 47U) {
      if (issue == 0U) issue = femu_svc_reference_part(s, len, start, i, separators);
      separators++;
      start = i + 1U;
    }
    i++;
  }
  if (separators < 6U || issue == 1U) return 1U;
  return femu_svc_reference_result(separators + 1U, false, issue == 2U || start == len);
}

#undef FEMU_SVC_REF_STATE
#undef FEMU_SVC_REF_PART
#endif
