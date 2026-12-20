#ifndef FEMU_RTDB_RULES_JAVA_CLASS_H
#define FEMU_RTDB_RULES_JAVA_CLASS_H

/* The Java character classes of the official emulator's reader, false above the Basic Multilingual Plane: a binary
 * search over the generated tables, read in place. Each table is proved sorted and apart once, by running a check
 * over its initialiser in F* (`RtdbUnitRanges.prove_apart`), and the search leans on that fact. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"
#include "femu_rtdb_rules_java_chars.h"

/* Whether `cp` lies in one of the first `count` ranges of `table`. */
#define FEMU_RTDB_RULES_IN_RANGES(table, count, cp) _exists(size_t k, k < count && table[k].lo <= cp && cp <= table[k].hi)

_include_pulse(RtdbUnitRanges,
  open Pulse.Lib.C.Palow.ConstSeq
  open Struct_femu_rtdb_rules_unit_range_t_anon_1
  module L = FStar.List.Tot
  module Seq = FStar.Seq
  module U16 = FStar.UInt16
  let range = struct_femu_rtdb_rules_unit_range_t_anon_1
  let lo (r: range) : nat = U16.v r.fld_lo
  let hi (r: range) : nat = U16.v r.fld_hi
  let apart_list (xs: list range) = (forall (i: nat). i < L.length xs ==> lo (L.index xs i) <= hi (L.index xs i)) /\ (forall (i j: nat). i < j /\ j < L.length xs ==> hi (L.index xs i) < lo (L.index xs j))
  let apart_cons (x: range) (xs: list range)
    : Lemma (requires apart_list xs /\ lo x <= hi x /\ (Cons? xs ==> hi x < lo (L.hd xs)))
            (ensures apart_list (x :: xs))
    = let aux (i j: nat)
        : Lemma (i < j /\ j < L.length (x :: xs) ==> hi (L.index (x :: xs) i) < lo (L.index (x :: xs) j))
        = if i < j && j < L.length (x :: xs) && i = 0 && j > 1
          then (let h0 = L.index xs 0 in let hj = L.index xs (j - 1) in ())
          else ()
      in
      FStar.Classical.forall_intro_2 aux
  let rec compute_apart (xs: list range) : Tot (b: _ { b == (0 = 0) ==> apart_list xs }) =
    match xs with
    | [] -> (0 = 0)
    | x :: rest ->
      let b = lo x <= hi x && (match rest with | [] -> (0 = 0) | y :: _ -> hi x < lo y) && compute_apart rest in
      if b then apart_cons x rest;
      b
  let apart_of_compute (#xs: list range) (h: squash (compute_apart xs == (0 = 0))) : squash (apart_list xs) = ()
  let apart_seq (s: Seq.seq range) = (forall (i: nat). i < Seq.length s ==> lo (Seq.index s i) <= hi (Seq.index s i)) /\ (forall (i j: nat). i < j /\ j < Seq.length s ==> hi (Seq.index s i) < lo (Seq.index s j))
  let apart_seq_of_list (xs: list range) (h: squash (apart_list xs)) : squash (apart_seq (const_seq xs)) = ()
  open FStar.Tactics.V2
  let prove_apart (table: string) : Tac unit =
    norm [delta_only [table; `%const_seq_with_len]];
    apply (`apart_seq_of_list);
    apply (`apart_of_compute);
    compute ();
    trivial ()
); /* (the `;` ends the block for scripts/check-proved-c.py) */

_include_pulse(RtdbJavaIdentifierStartRanges,
  let apart () : squash (RtdbUnitRanges.apart_seq Global_kFemuRtdbRulesJavaIdentifierStart.var_kFemuRtdbRulesJavaIdentifierStart) =
    _ by (RtdbUnitRanges.prove_apart "Global_kFemuRtdbRulesJavaIdentifierStart.var_kFemuRtdbRulesJavaIdentifierStart")
); /* (the `;` ends the block for scripts/check-proved-c.py) */
_include_pulse(RtdbJavaIdentifierPartRanges,
  let apart () : squash (RtdbUnitRanges.apart_seq Global_kFemuRtdbRulesJavaIdentifierPart.var_kFemuRtdbRulesJavaIdentifierPart) =
    _ by (RtdbUnitRanges.prove_apart "Global_kFemuRtdbRulesJavaIdentifierPart.var_kFemuRtdbRulesJavaIdentifierPart")
); /* (the `;` ends the block for scripts/check-proved-c.py) */
_include_pulse(RtdbJavaSpaceSeparatorRanges,
  let apart () : squash (RtdbUnitRanges.apart_seq Global_kFemuRtdbRulesJavaSpaceSeparator.var_kFemuRtdbRulesJavaSpaceSeparator) =
    _ by (RtdbUnitRanges.prove_apart "Global_kFemuRtdbRulesJavaSpaceSeparator.var_kFemuRtdbRulesJavaSpaceSeparator")
); /* (the `;` ends the block for scripts/check-proved-c.py) */
_include_pulse(RtdbJavaFormatRanges,
  let apart () : squash (RtdbUnitRanges.apart_seq Global_kFemuRtdbRulesJavaFormat.var_kFemuRtdbRulesJavaFormat) =
    _ by (RtdbUnitRanges.prove_apart "Global_kFemuRtdbRulesJavaFormat.var_kFemuRtdbRulesJavaFormat")
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The two large tables are proved only once the generator marks them `_pulse_opaque_to_smt`: read transparently, their
 * hundreds of entries time the solver out. Until then these two stay on the legacy list. */
bool femu_rtdb_rules_java_identifier_start(uint32_t cp)
  _ensures(return == FEMU_RTDB_RULES_IN_RANGES(kFemuRtdbRulesJavaIdentifierStart, FEMU_RTDB_RULES_JAVA_IDENTIFIER_START_COUNT, cp));
bool femu_rtdb_rules_java_identifier_part(uint32_t cp)
  _ensures(return == FEMU_RTDB_RULES_IN_RANGES(kFemuRtdbRulesJavaIdentifierPart, FEMU_RTDB_RULES_JAVA_IDENTIFIER_PART_COUNT, cp));
bool femu_rtdb_rules_java_space_separator(uint32_t cp)
  _ensures(return == FEMU_RTDB_RULES_IN_RANGES(kFemuRtdbRulesJavaSpaceSeparator, FEMU_RTDB_RULES_JAVA_SPACE_SEPARATOR_COUNT, cp));
bool femu_rtdb_rules_java_format(uint32_t cp)
  _ensures(return == FEMU_RTDB_RULES_IN_RANGES(kFemuRtdbRulesJavaFormat, FEMU_RTDB_RULES_JAVA_FORMAT_COUNT, cp));

/* The search over one table, the body of each class (the `lemma` states the table sorted and apart). */
#define FEMU_RTDB_RULES_RANGES_SEARCH(table, count, cp)                                                              \
  if (cp > 0xFFFFU) {                                                                                              \
    _assert(_forall(size_t k, k < count ==> table[k].hi <= 65535));                                                \
    return false;                                                                                                  \
  }                                                                                                                \
  size_t lo = 0U;                                                                                                  \
  size_t hi = count;                                                                                               \
  while (lo < hi)                                                                                                  \
    _invariant(lo <= hi && hi <= count)                                                                            \
    _invariant(_forall(size_t k, k < lo ==> table[k].hi < cp))                                                     \
    _invariant(_forall(size_t k, (hi <= k && k < count) ==> cp < table[k].lo))                                     \
    _decreases(hi - lo)                                                                                            \
  {                                                                                                                \
    size_t mid = lo + (hi - lo) / 2U;                                                                              \
    if (table[mid].hi < cp) {                                                                                      \
      lo = mid + 1U;                                                                                               \
    } else if (table[mid].lo > cp) {                                                                               \
      hi = mid;                                                                                                    \
    } else {                                                                                                       \
      return true;                                                                                                 \
    }                                                                                                              \
  }                                                                                                                \
  _assert(_forall(size_t k, k < count ==> (cp < table[k].lo || table[k].hi < cp)));                               \
  return false

#endif
