#ifndef FEMU_RTDB_RULES_CASE_MEASURE_SCAN_H
#define FEMU_RTDB_RULES_CASE_MEASURE_SCAN_H
/* Whether the rules' `toLowerCase` and `toUpperCase` (femu_rtdb_rules_eval.c) change a text as the reference does, and
 * the size of what femu_rtdb_rules_case_map makes of it. Proved with C-with-PAL over the tables passed in. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_rtdb_rules_case_scan.h"
#include "pal.h"

/* `find t c` is the first entry of the case table `t` for `c`, its length when there is none; `in_ranges` likewise
 * says whether a range of `a` holds `c`. `known_at` is 1 when the reference changes the case of the character at `j`
 * (Java 21 and newer Unicode agree on it, and a capital sigma in a lowercase stands between plain neighbours: the
 * ends of the text, a space or a letter that changes case), `known` when it does for the first `i`. `size_of` is how
 * many UTF-8 bytes (UTF-16 units when `utf16` is 1) `c` becomes and `points_of` how many code points; `size` and
 * `points` sum them over the first `i`. */
_include_pulse(RtdbCaseMeasure,
  module S = FStar.Seq
  open Struct_femu_rtdb_rules_case_entry_t_anon_1
  open Struct_femu_rtdb_rules_unit_pair_t_anon_1
  (* (Not the F* keyword, whose name is a C macro.) *)
  let holds_here (p: prop) : Lemma (requires p) (ensures p) = ()
  let entries = S.seq struct_femu_rtdb_rules_case_entry_t_anon_1
  let ranges = S.seq struct_femu_rtdb_rules_unit_pair_t_anon_1
  let text = S.seq FStar.UInt32.t
  let ch (s: text) (j: nat) : int = if j < S.length s then FStar.UInt32.v (S.index s j) else (-1)
  let cp (t: entries) (j: nat{j < S.length t}) : int = FStar.UInt32.v (S.index t j).fld_cp
  let rec find (t: entries) (c: int) (j: nat) : Tot (r: nat{r <= S.length t}) (decreases (if j < S.length t then S.length t - j else 0)) =
    if j >= S.length t then S.length t else if cp t j = c then j else find t c (j + 1)
  let holds (a: ranges) (j: nat{j < S.length a}) (c: int) =
    FStar.UInt16.v (S.index a j).fld_a <= c && c <= FStar.UInt16.v (S.index a j).fld_b
  let rec in_ranges (a: ranges) (c: int) (j: nat) : Tot int (decreases (if j < S.length a then S.length a - j else 0)) =
    if j >= S.length a then 0 else if holds a j c then 1 else in_ranges a c (j + 1)
  let block (c: int) =
    (65 <= c && c <= 90) || (97 <= c && c <= 122) || (192 <= c && c <= 591) || (880 <= c && c <= 1279)
  let plain (a: ranges) (lower upper: entries) (c: int) : int =
    if block c && in_ranges a c 0 = 1 && (find lower c 0 < S.length lower || find upper c 0 < S.length upper) then 1 else 0
  let neighbour (a: ranges) (lower upper: entries) (c: int) : int =
    if c = (-1) || c = 32 || plain a lower upper c = 1 then 1 else 0
  let within (c lo hi: int) = lo <= c && c <= hi
  let differs (c: int) =
    c = 411 || c = 612 || c = 631 || c = 636 || within c 7305 7306 || within c 42955 42959 || within c 42962 42965 ||
    within c 42970 42973 || c = 42978 || within c 43851 43852 || within c 43884 43885 || within c 68944 68965 ||
    within c 68976 68997 || within c 93856 93880 || within c 93883 93907 || within c 122688 122689 ||
    within c 122696 122699 || within c 122701 122702 || within c 122705 122706 || within c 122728 122735 ||
    within c 122738 122751 || c = 122773
  let known_at (a: ranges) (lower upper: entries) (low: int) (s: text) (j: nat) : int =
    if differs (ch s j) then 0
    else if low = 1 && ch s j = 931
    then (if neighbour a lower upper (if j = 0 then (-1) else ch s (j - 1)) = 1 && neighbour a lower upper (ch s (j + 1)) = 1
          then 1 else 0)
    else 1
  let rec known (a: ranges) (lower upper: entries) (low: int) (s: text) (i: nat) : Tot int (decreases i) =
    if i = 0 then 1 else if known_at a lower upper low s (i - 1) = 1 then known a lower upper low s (i - 1) else 0
  let width (utf16: int) (c: int) : r: int{1 <= r /\ r <= 4} =
    if utf16 = 1 then (if c >= 65536 then 2 else 1)
    else if c < 128 then 1 else if c < 2048 then 2 else if c < 65536 then 3 else 4
  let to_size (e: struct_femu_rtdb_rules_case_entry_t_anon_1) (utf16: int) (k: nat) : r: int{0 <= r /\ r <= 12} =
    let w (j: nat{j < 3}) : int = width utf16 (FStar.UInt32.v (S.index e.fld_to j)) in
    if k = 0 then 0 else if k = 1 then w 0 else if k = 2 then w 0 + w 1 else w 0 + w 1 + w 2
  let size_of (t: entries) (low utf16 c: int) : r: int{0 <= r /\ r <= 12} =
    if low = 1 && c = 931 then (if utf16 = 1 then 1 else 2)
    else if find t c 0 < S.length t then to_size (S.index t (find t c 0)) utf16 (FStar.UInt8.v (S.index t (find t c 0)).fld_count)
    else width utf16 c
  let points_of (t: entries) (low c: int) : r: int{0 <= r /\ r <= 255} =
    if low = 1 && c = 931 then 1
    else if find t c 0 < S.length t then FStar.UInt8.v (S.index t (find t c 0)).fld_count
    else 1
  let rec size (t: entries) (low utf16: int) (s: text) (i: nat) : Tot nat (decreases i) =
    if i = 0 then 0 else size t low utf16 s (i - 1) + size_of t low utf16 (ch s (i - 1))
  let rec points (t: entries) (low: int) (s: text) (i: nat) : Tot nat (decreases i) =
    if i = 0 then 0 else points t low s (i - 1) + points_of t low (ch s (i - 1))
  let rec size_grows (t: entries) (low utf16: int) (s: text) (i: nat) (n: nat)
    : Lemma (requires i <= n) (ensures size t low utf16 s i <= size t low utf16 s n) (decreases n) =
    if i = n then () else size_grows t low utf16 s i (n - 1)
  let rec known_stops (a: ranges) (lower upper: entries) (low: int) (s: text) (i: nat) (n: nat)
    : Lemma (requires i < n /\ known_at a lower upper low s i = 0)
            (ensures known a lower upper low s n = 0) (decreases n) =
    if i = n - 1 then () else known_stops a lower upper low s i (n - 1)
  let sized (n: FStar.SizeT.t) (k: nat)
    : Lemma (requires k < FStar.SizeT.v n) (ensures exists (z: FStar.SizeT.t). FStar.SizeT.v z = k) =
    FStar.SizeT.fits_lte k (FStar.SizeT.v n);
    holds_here (FStar.SizeT.v (FStar.SizeT.uint_to_t k) = k)
  let rec find_hit (t: entries) (c: int) (j: nat)
    : Lemma (requires find t c j < S.length t) (ensures cp t (find t c j) = c)
            (decreases (if j < S.length t then S.length t - j else 0)) =
    if j >= S.length t then () else if cp t j = c then () else find_hit t c (j + 1)
  let rec find_some (t: entries) (c: int) (j: nat) (k: nat)
    : Lemma (requires j <= k /\ k < S.length t /\ cp t k = c) (ensures find t c j < S.length t) (decreases (k - j)) =
    if cp t j = c then () else find_some t c (j + 1) k
  let find_has (t: entries) (n: FStar.SizeT.t) (c: int)
    : Lemma (requires S.length t = FStar.SizeT.v n)
            (ensures (exists (k: FStar.SizeT.t). FStar.SizeT.v k < S.length t /\ cp t (FStar.SizeT.v k) = c)
                     <==> find t c 0 < S.length t) =
    let some (k: FStar.SizeT.t)
      : Lemma (requires FStar.SizeT.v k < S.length t /\ cp t (FStar.SizeT.v k) = c) (ensures find t c 0 < S.length t) =
      find_some t c 0 (FStar.SizeT.v k) in
    FStar.Classical.forall_intro (FStar.Classical.move_requires some);
    if find t c 0 < S.length t then begin find_hit t c 0; sized n (find t c 0) end
  (* From the index femu_rtdb_eval_case_index answers to `find`. *)
  let find_is (t: entries) (n: FStar.SizeT.t) (c: FStar.UInt32.t) (at: FStar.SizeT.t)
    : Lemma (requires S.length t = FStar.SizeT.v n /\ FStar.SizeT.v at <= FStar.SizeT.v n
                      /\ (forall (k m: FStar.SizeT.t). (FStar.SizeT.v k < FStar.SizeT.v m /\ FStar.SizeT.v m < S.length t) ==>
                                                        cp t (FStar.SizeT.v k) < cp t (FStar.SizeT.v m))
                      /\ (FStar.SizeT.v at < S.length t ==> cp t (FStar.SizeT.v at) = FStar.UInt32.v c)
                      /\ (FStar.SizeT.v at = FStar.SizeT.v n ==>
                          (forall (k: FStar.SizeT.t). FStar.SizeT.v k < S.length t ==> cp t (FStar.SizeT.v k) <> FStar.UInt32.v c)))
            (ensures find t (FStar.UInt32.v c) 0 = FStar.SizeT.v at) =
    let x = FStar.UInt32.v c in
    find_has t n x;
    if FStar.SizeT.v at < S.length t then begin
      find_some t x 0 (FStar.SizeT.v at);
      let f = find t x 0 in
      find_hit t x 0;
      FStar.SizeT.fits_lte f (FStar.SizeT.v n);
      let z = FStar.SizeT.uint_to_t f in
      holds_here (FStar.SizeT.v z = f);
      if f < FStar.SizeT.v at then holds_here (cp t (FStar.SizeT.v z) < cp t (FStar.SizeT.v at))
      else if f > FStar.SizeT.v at then holds_here (cp t (FStar.SizeT.v at) < cp t (FStar.SizeT.v z))
    end else holds_here (find t x 0 >= S.length t)
  let rec ranges_hit (a: ranges) (c: int) (j: nat)
    : Lemma (requires in_ranges a c j = 1) (ensures exists (k: nat). k < S.length a /\ holds a k c)
            (decreases (if j < S.length a then S.length a - j else 0)) =
    if j >= S.length a then () else if holds a j c then () else ranges_hit a c (j + 1)
  let rec ranges_some (a: ranges) (c: int) (j: nat) (k: nat)
    : Lemma (requires j <= k /\ k < S.length a /\ holds a k c) (ensures in_ranges a c j = 1) (decreases (k - j)) =
    if holds a j c then () else ranges_some a c (j + 1) k
  let ranges_has (a: ranges) (n: FStar.SizeT.t) (c: int)
    : Lemma (requires S.length a = FStar.SizeT.v n)
            (ensures (exists (k: FStar.SizeT.t). FStar.SizeT.v k < S.length a /\ holds a (FStar.SizeT.v k) c)
                     <==> in_ranges a c 0 = 1) =
    let some (k: FStar.SizeT.t)
      : Lemma (requires FStar.SizeT.v k < S.length a /\ holds a (FStar.SizeT.v k) c) (ensures in_ranges a c 0 = 1) =
      ranges_some a c 0 (FStar.SizeT.v k) in
    FStar.Classical.forall_intro (FStar.Classical.move_requires some);
    if in_ranges a c 0 = 1 then begin
      ranges_hit a c 0;
      FStar.Classical.forall_intro (FStar.Classical.move_requires (sized n))
    end
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define CASE_TABLES_PARAMS                                                                                             \
  _array const femu_rtdb_rules_unit_pair_t *alphabetic, size_t alphabetic_count,                                      \
      _array const femu_rtdb_rules_case_entry_t *lowers, size_t lowers_count,                                         \
      _array const femu_rtdb_rules_case_entry_t *uppers, size_t uppers_count
#define CASE_TABLES_OK                                                                                                 \
  (CASE_RANGES_OK(alphabetic, alphabetic_count) && CASE_TABLE_OK(lowers, lowers_count) && CASE_TABLE_OK(uppers, uppers_count))
#define CASE_TABLES alphabetic, alphabetic_count, lowers, lowers_count, uppers, uppers_count
#define CASE_BIT(b) (if $(b) then 1 else 0)

/* Whether a neighbour of a capital sigma is plain: a space or a letter that changes case. */
static inline bool femu_rtdb_rules_case_neighbour(CASE_TABLES_PARAMS, uint32_t c)
  _requires(CASE_TABLES_OK)
  _ensures((_Bool)_inline_pulse(CASE_BIT(return) = RtdbCaseMeasure.neighbour (reveal val_alphabetic) (reveal val_lowers) (reveal val_uppers) (UInt32.v $(c))))
{
  if (c == 32U) return true;
  _ghost_stmt(RtdbCaseMeasure.ranges_has (reveal val_alphabetic) $(alphabetic_count) (UInt32.v $(c)));
  _ghost_stmt(RtdbCaseMeasure.find_has (reveal val_lowers) $(lowers_count) (UInt32.v $(c)));
  _ghost_stmt(RtdbCaseMeasure.find_has (reveal val_uppers) $(uppers_count) (UInt32.v $(c)));
  return femu_rtdb_rules_plain_letter(CASE_TABLES, c);
}

#define CASE_KNOWN(f, k)                                                                                               \
  RtdbCaseMeasure.f (reveal val_alphabetic) (reveal val_lowers) (reveal val_uppers) CASE_BIT(lower) (reveal val_cps) (SizeT.v $(k))

/* Whether the reference changes the case of the code point at `i` of `cps`. */
static inline bool femu_rtdb_rules_case_known_at(CASE_TABLES_PARAMS, _array const uint32_t *cps, size_t n, size_t i, bool lower)
  _requires(CASE_TABLES_OK && cps._length == n && i < n)
  _ensures((_Bool)_inline_pulse(CASE_BIT(return) = CASE_KNOWN(known_at, i)))
{
  uint32_t c = cps[i];
  if (femu_rtdb_eval_case_differs(c)) return false;
  if (!lower) return true;
  if (c != 931U) return true;
  if (i > 0U) {
    if (!femu_rtdb_rules_case_neighbour(CASE_TABLES, cps[i - 1U])) return false;
  }
  if (n - i == 1U) return true;
  return femu_rtdb_rules_case_neighbour(CASE_TABLES, cps[i + 1U]);
}

/* Whether the reference changes the case of the `n` code points `cps`. */
static inline bool femu_rtdb_rules_case_known(CASE_TABLES_PARAMS, _array const uint32_t *cps, size_t n, bool lower)
  _requires(CASE_TABLES_OK && cps._length == n)
  _ensures((_Bool)_inline_pulse(CASE_BIT(return) = CASE_KNOWN(known, n)))
{
  size_t i = 0U;
  while (i < n)
    _invariant(CASE_TABLES_OK && cps._length == n && i <= n)
    _invariant((_Bool)_inline_pulse(CASE_KNOWN(known, i) = 1))
    _decreases(n - i)
  {
    if (!femu_rtdb_rules_case_known_at(CASE_TABLES, cps, n, i, lower)) {
      _ghost_stmt(RtdbCaseMeasure.known_stops (reveal val_alphabetic) (reveal val_lowers) (reveal val_uppers) CASE_BIT(lower) (reveal val_cps) (SizeT.v $(i)) (SizeT.v $(n)));
      return false;
    }
    i++;
  }
  return true;
}

/* The bytes of `c` in UTF-8, or its units in UTF-16 when `utf16`. */
static inline uint32_t femu_rtdb_rules_case_width(uint32_t c, bool utf16)
  _ensures((_Bool)_inline_pulse(UInt32.v $(return) = RtdbCaseMeasure.width CASE_BIT(utf16) (UInt32.v $(c))))
{
  if (utf16) return c >= 65536U ? 2U : 1U;
  return c < 128U ? 1U : c < 2048U ? 2U : c < 65536U ? 3U : 4U;
}

/* How long the case change of `c` is (as femu_rtdb_rules_case_map makes it by `table`), with its code points. */
static inline uint32_t femu_rtdb_rules_case_point(_array const femu_rtdb_rules_case_entry_t *table, size_t count,
                                                  uint32_t c, bool lower, bool utf16, _out uint32_t *points)
  _requires(CASE_TABLE_OK(table, count))
  _requires(_forall(size_t k, k < count ==> (table[k].count >= 1 && table[k].count <= 3)))
  _ensures((_Bool)_inline_pulse(UInt32.v $(return) = RtdbCaseMeasure.size_of (reveal val_table) CASE_BIT(lower) CASE_BIT(utf16) (UInt32.v $(c))))
  _ensures((_Bool)_inline_pulse(UInt32.v $(*points) = RtdbCaseMeasure.points_of (reveal val_table) CASE_BIT(lower) (UInt32.v $(c))))
  _ensures(return <= 12 && *points <= 3)
{
  *points = 1U;
  if (lower && c == 931U) return utf16 ? 1U : 2U;
  size_t at = femu_rtdb_eval_case_index(table, count, c);
  _ghost_stmt(RtdbCaseMeasure.find_is (reveal val_table) $(count) $(c) $(at));
  if (at == count) return femu_rtdb_rules_case_width(c, utf16);
  uint8_t m = table[at].count;
  *points = (uint32_t)m;
  uint32_t first = femu_rtdb_rules_case_width(table[at].to[0], utf16);
  if (m == 1U) return first;
  uint32_t second = femu_rtdb_rules_case_width(table[at].to[1], utf16);
  if (m == 2U) return first + second;
  uint32_t third = femu_rtdb_rules_case_width(table[at].to[2], utf16);
  return first + second + third;
}

#define CASE_SIZE(k)                                                                                                   \
  RtdbCaseMeasure.size (reveal val_table) CASE_BIT(lower) CASE_BIT(utf16) (reveal val_cps) (SizeT.v $(k))
#define CASE_POINTS(k) RtdbCaseMeasure.points (reveal val_table) CASE_BIT(lower) (reveal val_cps) (SizeT.v $(k))

/* `java_case_within` over code points: whether the reference changes the case of `cps` into at most `room` UTF-8 bytes
 * (UTF-16 units when `utf16`); then that size, and the code points of the result. `table` is the case table of
 * `lower`. Both are 0 when it does not. */
static inline bool femu_rtdb_rules_case_measure(CASE_TABLES_PARAMS, _array const femu_rtdb_rules_case_entry_t *table,
                                                size_t count, _array const uint32_t *cps, size_t n, bool lower, uint64_t room,
                                                bool utf16, _out uint64_t *size, _out uint64_t *points)
  _requires(CASE_TABLES_OK && CASE_TABLE_OK(table, count) && cps._length == n)
  _requires(_forall(size_t k, k < count ==> (table[k].count >= 1 && table[k].count <= 3)))
  _requires((_specint)n <= 1152921504606846976 && room <= 1152921504606846976)
  _ensures((_Bool)_inline_pulse($(return) = (CASE_KNOWN(known, n) = 1 && CASE_SIZE(n) <= UInt64.v $(room))))
  _ensures((_Bool)_inline_pulse(UInt64.v $(*size) = (if $(return) then CASE_SIZE(n) else 0)))
  _ensures((_Bool)_inline_pulse(UInt64.v $(*points) = (if $(return) then CASE_POINTS(n) else 0)))
{
  *size = 0U;
  *points = 0U;
  if (!femu_rtdb_rules_case_known(CASE_TABLES, cps, n, lower)) return false;
  uint64_t total = 0U;
  uint64_t many = 0U;
  size_t i = 0U;
  while (i < n)
    _invariant(CASE_TABLE_OK(table, count) && cps._length == n && i <= n && *size == 0 && *points == 0)
    _invariant(_forall(size_t k, k < count ==> (table[k].count >= 1 && table[k].count <= 3)))
    _invariant((_specint)n <= 1152921504606846976 && total <= room && (_specint)many <= 3 * (_specint)i)
    _invariant((_Bool)_inline_pulse(UInt64.v $(total) = CASE_SIZE(i) && UInt64.v $(many) = CASE_POINTS(i)))
    _decreases(n - i)
  {
    uint32_t made;
    uint32_t width = femu_rtdb_rules_case_point(table, count, cps[i], lower, utf16, &made);
    total = total + (uint64_t)width;
    many = many + (uint64_t)made;
    i++;
    if (total > room) {
      _ghost_stmt(RtdbCaseMeasure.size_grows (reveal val_table) CASE_BIT(lower) CASE_BIT(utf16) (reveal val_cps) (SizeT.v $(i)) (SizeT.v $(n)));
      return false;
    }
  }
  *size = total;
  *points = many;
  return true;
}

#endif
