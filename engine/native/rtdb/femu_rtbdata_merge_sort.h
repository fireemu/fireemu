#ifndef FEMU_RTBDATA_MERGE_SORT_H
#define FEMU_RTBDATA_MERGE_SORT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"
#include "femu_rtbdata_merge.h"

/* Arbitrary-length stability, permutation, and sortedness specification and theorem for bottom-up
 * merge sort over index arrays ordered by a uint64_t key table (`keys[a] <= keys[b]`). */
_include_pulse(FemuMergeSortSpec,
  let key_of (keys: FStar.Seq.seq FStar.UInt64.t) (x: FStar.UInt64.t) : nat =
    if FStar.UInt64.v x < FStar.Seq.length keys
    then FStar.UInt64.v (FStar.Seq.index keys (FStar.UInt64.v x))
    else 0

  let sorted_range (s: FStar.Seq.seq FStar.UInt64.t) (keys: FStar.Seq.seq FStar.UInt64.t) (lo hi: nat) : prop =
    forall (p q: nat).
      (lo <= p /\ p < q /\ q < hi /\ q < FStar.Seq.length s)
      ==> key_of keys (FStar.Seq.index s p) <= key_of keys (FStar.Seq.index s q)

  let rec filter_key (s: FStar.Seq.seq FStar.UInt64.t) (keys: FStar.Seq.seq FStar.UInt64.t) (lo hi k: nat)
    : Tot (list FStar.UInt64.t) (decreases (if hi > lo then hi - lo else 0)) =
    if lo >= hi || hi > FStar.Seq.length s then []
    else
      let x = FStar.Seq.index s lo in
      let rest = filter_key s keys (lo + 1) hi k in
      if key_of keys x = k then x :: rest else rest

  let rec count_item (s: FStar.Seq.seq FStar.UInt64.t) (lo hi: nat) (x: FStar.UInt64.t)
    : Tot nat (decreases (if hi > lo then hi - lo else 0)) =
    if lo >= hi || hi > FStar.Seq.length s then 0
    else (if FStar.Seq.index s lo = x then 1 else 0) + count_item s (lo + 1) hi x

  let rec filter_key_split (s: FStar.Seq.seq FStar.UInt64.t) (keys: FStar.Seq.seq FStar.UInt64.t) (lo mid hi k: nat)
    : Lemma
      (requires lo <= mid /\ mid <= hi /\ hi <= FStar.Seq.length s)
      (ensures filter_key s keys lo hi k == FStar.List.Tot.append (filter_key s keys lo mid k) (filter_key s keys mid hi k))
      (decreases (mid - lo)) =
    if lo = mid then ()
    else filter_key_split s keys (lo + 1) mid hi k

  let rec filter_key_upd_outside (s: FStar.Seq.seq FStar.UInt64.t) (keys: FStar.Seq.seq FStar.UInt64.t) (lo hi i: nat) (v: FStar.UInt64.t) (k: nat)
    : Lemma
      (requires lo <= hi /\ hi <= FStar.Seq.length s /\ i < FStar.Seq.length s /\ (i < lo \/ i >= hi))
      (ensures filter_key (FStar.Seq.upd s i v) keys lo hi k == filter_key s keys lo hi k)
      (decreases (hi - lo)) =
    if lo = hi then ()
    else filter_key_upd_outside s keys (lo + 1) hi i v k

  let rec filter_key_empty_above (s: FStar.Seq.seq FStar.UInt64.t) (keys: FStar.Seq.seq FStar.UInt64.t) (lo hi k: nat)
    : Lemma
      (requires lo <= hi /\ hi <= FStar.Seq.length s
             /\ (forall (p: nat). (lo <= p /\ p < hi) ==> key_of keys (FStar.Seq.index s p) > k))
      (ensures filter_key s keys lo hi k == [])
      (decreases (hi - lo)) =
    if lo = hi then ()
    else filter_key_empty_above s keys (lo + 1) hi k

  let rec count_item_split (s: FStar.Seq.seq FStar.UInt64.t) (lo mid hi: nat) (x: FStar.UInt64.t)
    : Lemma
      (requires lo <= mid /\ mid <= hi /\ hi <= FStar.Seq.length s)
      (ensures count_item s lo hi x == count_item s lo mid x + count_item s mid hi x)
      (decreases (mid - lo)) =
    if lo = mid then ()
    else count_item_split s (lo + 1) mid hi x

  let rec count_item_upd_outside (s: FStar.Seq.seq FStar.UInt64.t) (lo hi i: nat) (v x: FStar.UInt64.t)
    : Lemma
      (requires lo <= hi /\ hi <= FStar.Seq.length s /\ i < FStar.Seq.length s /\ (i < lo \/ i >= hi))
      (ensures count_item (FStar.Seq.upd s i v) lo hi x == count_item s lo hi x)
      (decreases (hi - lo)) =
    if lo = hi then ()
    else count_item_upd_outside s (lo + 1) hi i v x

  let rec spec_merge_loop (items acc: FStar.Seq.seq FStar.UInt64.t) (keys: FStar.Seq.seq FStar.UInt64.t)
                          (lo i mid j hi: nat)
    : Tot (r: FStar.Seq.seq FStar.UInt64.t{FStar.Seq.length r == FStar.Seq.length acc})
      (decreases ((if i < mid then mid - i else 0) + (if j < hi then hi - j else 0))) =
    if lo > i || i > mid || mid > j || j > hi || hi > FStar.Seq.length items || hi > FStar.Seq.length acc then acc
    else if i = mid && j = hi then acc
    else
      let at = i + (j - mid) in
      let take_left = (j = hi) || (i < mid && key_of keys (FStar.Seq.index items i) <= key_of keys (FStar.Seq.index items j)) in
      if take_left then
        spec_merge_loop items (FStar.Seq.upd acc at (FStar.Seq.index items i)) keys lo (i + 1) mid j hi
      else
        spec_merge_loop items (FStar.Seq.upd acc at (FStar.Seq.index items j)) keys lo i mid (j + 1) hi

  let rec lemma_merge_loop_sorted
      (items acc: FStar.Seq.seq FStar.UInt64.t) (keys: FStar.Seq.seq FStar.UInt64.t)
      (lo i mid j hi: nat)
    : Lemma
      (requires lo <= i /\ i <= mid /\ mid <= j /\ j <= hi
             /\ hi <= FStar.Seq.length items /\ hi <= FStar.Seq.length acc
             /\ sorted_range items keys lo mid
             /\ sorted_range items keys mid hi
             /\ sorted_range acc keys lo (i + (j - mid))
             /\ (forall (p: nat). (lo <= p /\ p < i + (j - mid) /\ i < mid) ==> key_of keys (FStar.Seq.index acc p) <= key_of keys (FStar.Seq.index items i))
             /\ (forall (p: nat). (lo <= p /\ p < i + (j - mid) /\ j < hi) ==> key_of keys (FStar.Seq.index acc p) <= key_of keys (FStar.Seq.index items j)))
      (ensures (let r = spec_merge_loop items acc keys lo i mid j hi in
                sorted_range r keys lo hi
                /\ (forall (p: nat). (p < lo \/ (hi <= p /\ p < FStar.Seq.length acc)) ==> FStar.Seq.index r p == FStar.Seq.index acc p)
                /\ (forall (p: nat). (lo <= p /\ p < i + (j - mid)) ==> FStar.Seq.index r p == FStar.Seq.index acc p)))
      (decreases ((mid - i) + (hi - j))) =
    if i = mid && j = hi then ()
    else begin
      let at = i + (j - mid) in
      let take_left = (j = hi) || (i < mid && key_of keys (FStar.Seq.index items i) <= key_of keys (FStar.Seq.index items j)) in
      if take_left then
        lemma_merge_loop_sorted items (FStar.Seq.upd acc at (FStar.Seq.index items i)) keys lo (i + 1) mid j hi
      else
        lemma_merge_loop_sorted items (FStar.Seq.upd acc at (FStar.Seq.index items j)) keys lo i mid (j + 1) hi
    end

  let rec lemma_merge_loop_filter
      (items acc: FStar.Seq.seq FStar.UInt64.t) (keys: FStar.Seq.seq FStar.UInt64.t)
      (lo i mid j hi k: nat)
    : Lemma
      (requires lo <= i /\ i <= mid /\ mid <= j /\ j <= hi
             /\ hi <= FStar.Seq.length items /\ hi <= FStar.Seq.length acc
             /\ sorted_range items keys lo mid
             /\ FStar.List.Tot.append (filter_key acc keys lo (i + (j - mid)) k)
                  (FStar.List.Tot.append (filter_key items keys i mid k) (filter_key items keys j hi k))
                == filter_key items keys lo hi k)
      (ensures filter_key (spec_merge_loop items acc keys lo i mid j hi) keys lo hi k == filter_key items keys lo hi k)
      (decreases ((mid - i) + (hi - j))) =
    if i = mid && j = hi then
      FStar.List.Tot.Properties.append_l_nil (filter_key acc keys lo hi k)
    else begin
      let at = i + (j - mid) in
      let take_left = (j = hi) || (i < mid && key_of keys (FStar.Seq.index items i) <= key_of keys (FStar.Seq.index items j)) in
      if take_left then begin
        let v = FStar.Seq.index items i in
        let acc2 = FStar.Seq.upd acc at v in
        filter_key_split acc2 keys lo at (at + 1) k;
        filter_key_upd_outside acc keys lo at at v k;
        FStar.List.Tot.Properties.append_assoc
          (filter_key acc keys lo at k)
          (filter_key acc2 keys at (at + 1) k)
          (FStar.List.Tot.append (filter_key items keys (i + 1) mid k) (filter_key items keys j hi k));
        lemma_merge_loop_filter items acc2 keys lo (i + 1) mid j hi k
      end else begin
        let v = FStar.Seq.index items j in
        let acc2 = FStar.Seq.upd acc at v in
        filter_key_split acc2 keys lo at (at + 1) k;
        filter_key_upd_outside acc keys lo at at v k;
        if key_of keys v = k then begin
          filter_key_empty_above items keys i mid k;
          FStar.List.Tot.Properties.append_assoc
            (filter_key acc keys lo at k)
            (filter_key acc2 keys at (at + 1) k)
            (filter_key items keys (j + 1) hi k)
        end else
          FStar.List.Tot.Properties.append_l_nil (filter_key acc keys lo at k);
        lemma_merge_loop_filter items acc2 keys lo i mid (j + 1) hi k
      end
    end

  let rec lemma_merge_loop_count
      (items acc: FStar.Seq.seq FStar.UInt64.t) (keys: FStar.Seq.seq FStar.UInt64.t)
      (lo i mid j hi: nat) (x: FStar.UInt64.t)
    : Lemma
      (requires lo <= i /\ i <= mid /\ mid <= j /\ j <= hi
             /\ hi <= FStar.Seq.length items /\ hi <= FStar.Seq.length acc
             /\ count_item acc lo (i + (j - mid)) x + count_item items i mid x + count_item items j hi x
                == count_item items lo hi x)
      (ensures count_item (spec_merge_loop items acc keys lo i mid j hi) lo hi x == count_item items lo hi x)
      (decreases ((mid - i) + (hi - j))) =
    if i = mid && j = hi then ()
    else begin
      let at = i + (j - mid) in
      let take_left = (j = hi) || (i < mid && key_of keys (FStar.Seq.index items i) <= key_of keys (FStar.Seq.index items j)) in
      if take_left then begin
        let v = FStar.Seq.index items i in
        let acc2 = FStar.Seq.upd acc at v in
        count_item_split acc2 lo at (at + 1) x;
        count_item_upd_outside acc lo at at v x;
        lemma_merge_loop_count items acc2 keys lo (i + 1) mid j hi x
      end else begin
        let v = FStar.Seq.index items j in
        let acc2 = FStar.Seq.upd acc at v in
        count_item_split acc2 lo at (at + 1) x;
        count_item_upd_outside acc lo at at v x;
        lemma_merge_loop_count items acc2 keys lo i mid (j + 1) hi x
      end
    end

  let lemma_merge_pair_props
      (items acc: FStar.Seq.seq FStar.UInt64.t) (keys: FStar.Seq.seq FStar.UInt64.t)
      (lo mid hi: nat)
    : Lemma
      (requires lo <= mid /\ mid <= hi
             /\ hi <= FStar.Seq.length items /\ hi <= FStar.Seq.length acc
             /\ sorted_range items keys lo mid
             /\ sorted_range items keys mid hi)
      (ensures (let r = spec_merge_loop items acc keys lo lo mid mid hi in
                sorted_range r keys lo hi
                /\ (forall (p: nat). (p < lo \/ (hi <= p /\ p < FStar.Seq.length acc)) ==> FStar.Seq.index r p == FStar.Seq.index acc p)
                /\ (forall (k: nat). filter_key r keys lo hi k == filter_key items keys lo hi k)
                /\ (forall (x: FStar.UInt64.t). count_item r lo hi x == count_item items lo hi x))) =
    lemma_merge_loop_sorted items acc keys lo lo mid mid hi;
    let fk (k: nat) : Lemma (filter_key (spec_merge_loop items acc keys lo lo mid mid hi) keys lo hi k == filter_key items keys lo hi k) =
      filter_key_split items keys lo mid hi k;
      lemma_merge_loop_filter items acc keys lo lo mid mid hi k
    in
    let fc (x: FStar.UInt64.t) : Lemma (count_item (spec_merge_loop items acc keys lo lo mid mid hi) lo hi x == count_item items lo hi x) =
      count_item_split items lo mid hi x;
      lemma_merge_loop_count items acc keys lo lo mid mid hi x
    in
    FStar.Classical.forall_intro fk;
    FStar.Classical.forall_intro fc

  let sorted_runs (s: FStar.Seq.seq FStar.UInt64.t) (keys: FStar.Seq.seq FStar.UInt64.t) (limit w: nat) : prop =
    w > 0 /\ (forall (k: nat).
      k * w < limit
      ==> sorted_range s keys (k * w) (if k * w + w < limit then k * w + w else limit))

  let sorted_runs_at (s: FStar.Seq.seq FStar.UInt64.t) (keys: FStar.Seq.seq FStar.UInt64.t) (limit w k: nat)
    : Lemma
      (requires sorted_runs s keys limit w /\ k * w < limit)
      (ensures sorted_range s keys (k * w) (if k * w + w < limit then k * w + w else limit)) = ()

  let lemma_sorted_runs_extend (acc acc2: FStar.Seq.seq FStar.UInt64.t) (keys: FStar.Seq.seq FStar.UInt64.t)
                               (w q lo hi: nat)
    : Lemma
      (requires w > 0 /\ FStar.Seq.length acc2 == FStar.Seq.length acc
             /\ lo == q * (2 * w) /\ lo < hi /\ hi <= lo + 2 * w /\ hi <= FStar.Seq.length acc
             /\ sorted_runs acc keys lo (2 * w)
             /\ sorted_range acc2 keys lo hi
             /\ (forall (p: nat). p < lo ==> FStar.Seq.index acc2 p == FStar.Seq.index acc p))
      (ensures sorted_runs acc2 keys hi (2 * w)) =
    let step (k: nat)
      : Lemma (requires k * (2 * w) < hi)
              (ensures sorted_range acc2 keys (k * (2 * w)) (if k * (2 * w) + 2 * w < hi then k * (2 * w) + 2 * w else hi)) =
      if k = q then ()
      else if k < q then begin
        FStar.Math.Lemmas.lemma_mult_le_right (2 * w) (k + 1) q;
        FStar.Math.Lemmas.distributivity_add_left k 1 (2 * w);
        sorted_runs_at acc keys lo (2 * w) k
      end else begin
        FStar.Math.Lemmas.lemma_mult_le_right (2 * w) (q + 1) k;
        FStar.Math.Lemmas.distributivity_add_left q 1 (2 * w)
      end
    in
    FStar.Classical.forall_intro (FStar.Classical.move_requires step)

  let rec spec_pass (items acc: FStar.Seq.seq FStar.UInt64.t) (keys: FStar.Seq.seq FStar.UInt64.t) (w lo: nat)
    : Tot (r: FStar.Seq.seq FStar.UInt64.t{FStar.Seq.length r == FStar.Seq.length acc})
      (decreases (if lo < FStar.Seq.length items then FStar.Seq.length items - lo else 0)) =
    let n = FStar.Seq.length items in
    if w = 0 || lo >= n || FStar.Seq.length acc <> n then acc
    else
      let mid = if lo + w < n then lo + w else n in
      let hi = if mid + w < n then mid + w else n in
      let acc2 = spec_merge_loop items acc keys lo lo mid mid hi in
      spec_pass items acc2 keys w hi

  let rec lemma_spec_pass_props
      (items acc: FStar.Seq.seq FStar.UInt64.t) (keys: FStar.Seq.seq FStar.UInt64.t) (w q lo: nat)
    : Lemma
      (requires w > 0 /\ FStar.Seq.length acc == FStar.Seq.length items
             /\ lo <= FStar.Seq.length items
             /\ (lo == FStar.Seq.length items \/ lo == q * (2 * w))
             /\ sorted_runs items keys (FStar.Seq.length items) w
             /\ sorted_runs acc keys lo (2 * w)
             /\ (forall (k: nat). filter_key acc keys 0 lo k == filter_key items keys 0 lo k)
             /\ (forall (x: FStar.UInt64.t). count_item acc 0 lo x == count_item items 0 lo x))
      (ensures (let r = spec_pass items acc keys w lo in
                let n = FStar.Seq.length items in
                sorted_runs r keys n (2 * w)
                /\ (forall (k: nat). filter_key r keys 0 n k == filter_key items keys 0 n k)
                /\ (forall (x: FStar.UInt64.t). count_item r 0 n x == count_item items 0 n x)))
      (decreases (FStar.Seq.length items - lo)) =
    let n = FStar.Seq.length items in
    if lo = n then ()
    else begin
      let mid = if lo + w < n then lo + w else n in
      let hi = if mid + w < n then mid + w else n in
      FStar.Math.Lemmas.paren_mul_right q 2 w;
      FStar.Math.Lemmas.swap_mul q 2;
      FStar.Math.Lemmas.distributivity_add_left (2 * q) 1 w;
      FStar.Math.Lemmas.distributivity_add_left q 1 (2 * w);
      sorted_runs_at items keys n w (2 * q);
      if mid < n then sorted_runs_at items keys n w (2 * q + 1) else ();
      lemma_merge_pair_props items acc keys lo mid hi;
      let acc2 = spec_merge_loop items acc keys lo lo mid mid hi in
      lemma_sorted_runs_extend acc acc2 keys w q lo hi;
      let fk (k: nat) : Lemma (filter_key acc2 keys 0 hi k == filter_key items keys 0 hi k) =
        filter_key_split acc2 keys 0 lo hi k;
        filter_key_split items keys 0 lo hi k;
        let rec eq_prefix (a b: FStar.Seq.seq FStar.UInt64.t) (p hi0: nat)
          : Lemma (requires p <= hi0 /\ hi0 <= FStar.Seq.length a /\ hi0 <= FStar.Seq.length b
                         /\ (forall (t: nat). (p <= t /\ t < hi0) ==> FStar.Seq.index a t == FStar.Seq.index b t))
                  (ensures filter_key a keys p hi0 k == filter_key b keys p hi0 k)
                  (decreases (hi0 - p)) =
          if p = hi0 then () else eq_prefix a b (p + 1) hi0
        in
        eq_prefix acc2 acc 0 lo
      in
      let fc (x: FStar.UInt64.t) : Lemma (count_item acc2 0 hi x == count_item items 0 hi x) =
        count_item_split acc2 0 lo hi x;
        count_item_split items 0 lo hi x;
        let rec eq_prefix_c (a b: FStar.Seq.seq FStar.UInt64.t) (p hi0: nat)
          : Lemma (requires p <= hi0 /\ hi0 <= FStar.Seq.length a /\ hi0 <= FStar.Seq.length b
                         /\ (forall (t: nat). (p <= t /\ t < hi0) ==> FStar.Seq.index a t == FStar.Seq.index b t))
                  (ensures count_item a p hi0 x == count_item b p hi0 x)
                  (decreases (hi0 - p)) =
          if p = hi0 then () else eq_prefix_c a b (p + 1) hi0
        in
        eq_prefix_c acc2 acc 0 lo
      in
      FStar.Classical.forall_intro fk;
      FStar.Classical.forall_intro fc;
      lemma_spec_pass_props items acc2 keys w (q + 1) hi
    end

  let rec spec_sort_loop (items: FStar.Seq.seq FStar.UInt64.t) (keys: FStar.Seq.seq FStar.UInt64.t) (w: pos)
    : Tot (r: FStar.Seq.seq FStar.UInt64.t{FStar.Seq.length r == FStar.Seq.length items})
      (decreases (if w < FStar.Seq.length items then FStar.Seq.length items - w else 0)) =
    let n = FStar.Seq.length items in
    if w >= n then items
    else
      let next_items = spec_pass items items keys w 0 in
      let next_w = if 2 * w < n then 2 * w else n in
      spec_sort_loop next_items keys next_w

  let spec_sort (items: FStar.Seq.seq FStar.UInt64.t) (keys: FStar.Seq.seq FStar.UInt64.t)
    : Tot (r: FStar.Seq.seq FStar.UInt64.t{FStar.Seq.length r == FStar.Seq.length items}) =
    spec_sort_loop items keys 1

  let rec lemma_spec_sort_loop_props (items: FStar.Seq.seq FStar.UInt64.t) (keys: FStar.Seq.seq FStar.UInt64.t) (w: pos)
    : Lemma
      (requires sorted_runs items keys (FStar.Seq.length items) w)
      (ensures (let r = spec_sort_loop items keys w in
                let n = FStar.Seq.length items in
                sorted_range r keys 0 n
                /\ (forall (k: nat). filter_key r keys 0 n k == filter_key items keys 0 n k)
                /\ (forall (x: FStar.UInt64.t). count_item r 0 n x == count_item items 0 n x)))
      (decreases (if w < FStar.Seq.length items then FStar.Seq.length items - w else 0)) =
    let n = FStar.Seq.length items in
    if w >= n then begin
      if n = 0 then () else FStar.Math.Lemmas.mul_zero_left_is_zero w
    end else begin
      lemma_spec_pass_props items items keys w 0 0;
      let next_items = spec_pass items items keys w 0 in
      let next_w = if 2 * w < n then 2 * w else n in
      if 2 * w < n then
        lemma_spec_sort_loop_props next_items keys next_w
      else begin
        FStar.Math.Lemmas.mul_zero_left_is_zero (2 * w);
        lemma_spec_sort_loop_props next_items keys next_w
      end
    end

  (* Main arbitrary-length theorem: spec_sort is sorted, an exact permutation, and stable. *)
  let theorem_spec_sort (items: FStar.Seq.seq FStar.UInt64.t) (keys: FStar.Seq.seq FStar.UInt64.t)
    : Lemma
      (ensures (let r = spec_sort items keys in
                let n = FStar.Seq.length items in
                sorted_range r keys 0 n
                /\ (forall (k: nat). filter_key r keys 0 n k == filter_key items keys 0 n k)
                /\ (forall (x: FStar.UInt64.t). count_item r 0 n x == count_item items 0 n x))) =
    lemma_spec_sort_loop_props items keys 1

  let spec_at (s: FStar.Seq.seq FStar.UInt64.t) (p: nat) : nat =
    if p < FStar.Seq.length s then FStar.UInt64.v (FStar.Seq.index s p) else 0

  let rec spec_merge_steps (items acc: FStar.Seq.seq FStar.UInt64.t) (keys: FStar.Seq.seq FStar.UInt64.t)
                           (lo mid hi t: nat)
    : Tot (r: (nat & nat & FStar.Seq.seq FStar.UInt64.t){FStar.Seq.length r._3 == FStar.Seq.length acc})
      (decreases t) =
    if t = 0 then (lo, mid, acc)
    else
      let (i, j, cur) = spec_merge_steps items acc keys lo mid hi (t - 1) in
      if lo > i || i > mid || mid > j || j > hi || hi > FStar.Seq.length items || hi > FStar.Seq.length cur || (i = mid && j = hi) then
        (i, j, cur)
      else
        let at = i + (j - mid) in
        let take_left = (j = hi) || (i < mid && key_of keys (FStar.Seq.index items i) <= key_of keys (FStar.Seq.index items j)) in
        if take_left then (i + 1, j, FStar.Seq.upd cur at (FStar.Seq.index items i))
        else (i, j + 1, FStar.Seq.upd cur at (FStar.Seq.index items j))

  let rec lemma_merge_steps_to_loop
      (items acc: FStar.Seq.seq FStar.UInt64.t) (keys: FStar.Seq.seq FStar.UInt64.t)
      (lo mid hi t: nat)
    : Lemma
      (requires lo <= mid /\ mid <= hi /\ hi <= FStar.Seq.length items /\ hi <= FStar.Seq.length acc
             /\ t <= hi - lo)
      (ensures (let (i, j, cur) = spec_merge_steps items acc keys lo mid hi t in
                lo <= i /\ i <= mid /\ mid <= j /\ j <= hi
                /\ (i - lo) + (j - mid) == t
                /\ spec_merge_loop items cur keys lo i mid j hi == spec_merge_loop items acc keys lo lo mid mid hi))
      (decreases t) =
    if t = 0 then ()
    else lemma_merge_steps_to_loop items acc keys lo mid hi (t - 1)

  let spec_merge_i (items acc keys: FStar.Seq.seq FStar.UInt64.t) (lo mid hi t: nat) : nat =
    (spec_merge_steps items acc keys lo mid hi t)._1

  let spec_merge_j (items acc keys: FStar.Seq.seq FStar.UInt64.t) (lo mid hi t: nat) : nat =
    (spec_merge_steps items acc keys lo mid hi t)._2

  let spec_merge_seq (items acc keys: FStar.Seq.seq FStar.UInt64.t) (lo mid hi t: nat)
    : Tot (r: FStar.Seq.seq FStar.UInt64.t{FStar.Seq.length r == FStar.Seq.length acc}) =
    (spec_merge_steps items acc keys lo mid hi t)._3

  let lemma_merge_steps_done
      (items acc: FStar.Seq.seq FStar.UInt64.t) (keys: FStar.Seq.seq FStar.UInt64.t)
      (lo mid hi: nat)
    : Lemma
      (requires lo <= mid /\ mid <= hi /\ hi <= FStar.Seq.length items /\ hi <= FStar.Seq.length acc)
      (ensures spec_merge_seq items acc keys lo mid hi (hi - lo) == spec_merge_loop items acc keys lo lo mid mid hi) =
    lemma_merge_steps_to_loop items acc keys lo mid hi (hi - lo)

  let rec lemma_merge_loop_indep_range
      (items acc1 acc2: FStar.Seq.seq FStar.UInt64.t) (keys: FStar.Seq.seq FStar.UInt64.t)
      (lo i mid j hi: nat)
    : Lemma
      (requires lo <= i /\ i <= mid /\ mid <= j /\ j <= hi
             /\ hi <= FStar.Seq.length items
             /\ FStar.Seq.length acc1 == FStar.Seq.length items
             /\ FStar.Seq.length acc2 == FStar.Seq.length items
             /\ (forall (p: nat). (p < i + (j - mid)) ==> FStar.Seq.index acc1 p == FStar.Seq.index acc2 p))
      (ensures (let r1 = spec_merge_loop items acc1 keys lo i mid j hi in
                let r2 = spec_merge_loop items acc2 keys lo i mid j hi in
                forall (p: nat). p < hi ==> FStar.Seq.index r1 p == FStar.Seq.index r2 p))
      (decreases ((mid - i) + (hi - j))) =
    if i = mid && j = hi then ()
    else begin
      let at = i + (j - mid) in
      let take_left = (j = hi) || (i < mid && key_of keys (FStar.Seq.index items i) <= key_of keys (FStar.Seq.index items j)) in
      if take_left then
        lemma_merge_loop_indep_range items (FStar.Seq.upd acc1 at (FStar.Seq.index items i)) (FStar.Seq.upd acc2 at (FStar.Seq.index items i)) keys lo (i + 1) mid j hi
      else
        lemma_merge_loop_indep_range items (FStar.Seq.upd acc1 at (FStar.Seq.index items j)) (FStar.Seq.upd acc2 at (FStar.Seq.index items j)) keys lo i mid (j + 1) hi
    end

  let rec lemma_spec_pass_indep_acc
      (items acc1 acc2: FStar.Seq.seq FStar.UInt64.t) (keys: FStar.Seq.seq FStar.UInt64.t) (w lo: nat)
    : Lemma
      (requires w > 0 /\ lo <= FStar.Seq.length items
             /\ FStar.Seq.length acc1 == FStar.Seq.length items
             /\ FStar.Seq.length acc2 == FStar.Seq.length items
             /\ (forall (p: nat). p < lo ==> FStar.Seq.index acc1 p == FStar.Seq.index acc2 p))
      (ensures spec_pass items acc1 keys w lo == spec_pass items acc2 keys w lo)
      (decreases (FStar.Seq.length items - lo)) =
    let n = FStar.Seq.length items in
    if lo = n then FStar.Seq.lemma_eq_intro acc1 acc2
    else begin
      let mid = if lo + w < n then lo + w else n in
      let hi = if mid + w < n then mid + w else n in
      lemma_merge_loop_indep_range items acc1 acc2 keys lo lo mid mid hi;
      lemma_spec_pass_indep_acc items (spec_merge_loop items acc1 keys lo lo mid mid hi) (spec_merge_loop items acc2 keys lo lo mid mid hi) keys w hi
    end

  let rec spec_pass_steps (items acc keys: FStar.Seq.seq FStar.UInt64.t) (w t: nat)
    : Tot (r: (nat & FStar.Seq.seq FStar.UInt64.t){FStar.Seq.length r._2 == FStar.Seq.length acc})
      (decreases t) =
    if t = 0 then (0, acc)
    else
      let (lo, cur) = spec_pass_steps items acc keys w (t - 1) in
      let n = FStar.Seq.length items in
      if w = 0 || lo >= n || FStar.Seq.length cur <> n then (lo, cur)
      else
        let mid = if lo + w < n then lo + w else n in
        let hi = if mid + w < n then mid + w else n in
        (hi, spec_merge_loop items cur keys lo lo mid mid hi)

  let rec lemma_pass_steps_to_pass (items acc keys: FStar.Seq.seq FStar.UInt64.t) (w t: nat)
    : Lemma
      (requires w > 0 /\ FStar.Seq.length acc == FStar.Seq.length items)
      (ensures (let (lo, cur) = spec_pass_steps items acc keys w t in
                lo <= FStar.Seq.length items
                /\ spec_pass items cur keys w lo == spec_pass items acc keys w 0))
      (decreases t) =
    if t = 0 then ()
    else lemma_pass_steps_to_pass items acc keys w (t - 1)

  let rec spec_sort_steps (items keys: FStar.Seq.seq FStar.UInt64.t) (p: nat)
    : Tot (r: (pos & FStar.Seq.seq FStar.UInt64.t){FStar.Seq.length r._2 == FStar.Seq.length items})
      (decreases p) =
    if p = 0 then (1, items)
    else
      let (w, cur) = spec_sort_steps items keys (p - 1) in
      let n = FStar.Seq.length items in
      if w >= n then (w, cur)
      else
        let next_w = if 2 * w < n then 2 * w else n in
        (next_w, spec_pass cur cur keys w 0)

  let rec lemma_sort_steps_to_sort (items keys: FStar.Seq.seq FStar.UInt64.t) (p: nat)
    : Lemma
      (ensures (let (w, cur) = spec_sort_steps items keys p in
                spec_sort_loop cur keys w == spec_sort items keys))
      (decreases p) =
    if p = 0 then ()
    else lemma_sort_steps_to_sort items keys (p - 1)

  let lemma_sort_steps_succ (items keys: FStar.Seq.seq FStar.UInt64.t) (p: nat)
    : Lemma
      (requires (spec_sort_steps items keys p)._1 < FStar.Seq.length items)
      (ensures (let w = (spec_sort_steps items keys p)._1 in
                let cur = (spec_sort_steps items keys p)._2 in
                let n = FStar.Seq.length items in
                (spec_sort_steps items keys (p + 1))._1 == (if 2 * w < n then 2 * w else n)
                /\ (spec_sort_steps items keys (p + 1))._2 == spec_pass cur cur keys w 0)) = ()

  let lemma_sort_bound (items keys: FStar.Seq.seq FStar.UInt64.t) (p: nat) (n key_cap: FStar.SizeT.t)
    : Lemma
      (requires FStar.Seq.length items == FStar.SizeT.v n
             /\ (forall (q: FStar.SizeT.t). FStar.SizeT.v q < FStar.SizeT.v n
                   ==> FStar.UInt64.v (FStar.Seq.index items (FStar.SizeT.v q)) < FStar.SizeT.v key_cap))
      (ensures (forall (q: nat). q < FStar.Seq.length (spec_sort_steps items keys p)._2
                   ==> spec_at (spec_sort_steps items keys p)._2 q < FStar.SizeT.v key_cap)) =
    let key_cap_v = FStar.SizeT.v key_cap in
    let items_nat (q: nat{q < FStar.Seq.length items}) : Lemma (FStar.UInt64.v (FStar.Seq.index items q) < key_cap_v) =
      FStar.SizeT.fits_lte q (FStar.SizeT.v n);
      let qs = FStar.SizeT.uint_to_t q in ()
    in
    FStar.Classical.forall_intro items_nat;
    let rec aux (t: nat)
      : Lemma (ensures (let (_, cur) = spec_sort_steps items keys t in
                        forall (x: FStar.UInt64.t). count_item cur 0 (FStar.Seq.length cur) x == count_item items 0 (FStar.Seq.length items) x))
              (decreases t) =
      if t = 0 then ()
      else begin
        aux (t - 1);
        let (w, cur) = spec_sort_steps items keys (t - 1) in
        let n = FStar.Seq.length items in
        if w >= n then ()
        else begin
          let rec c_pass (a b: FStar.Seq.seq FStar.UInt64.t) (lo: nat) (x: FStar.UInt64.t)
            : Lemma (requires lo <= FStar.Seq.length a /\ FStar.Seq.length b == FStar.Seq.length a
                           /\ count_item b 0 lo x == count_item a 0 lo x)
                    (ensures count_item (spec_pass a b keys w lo) 0 (FStar.Seq.length a) x == count_item a 0 (FStar.Seq.length a) x)
                    (decreases (FStar.Seq.length a - lo)) =
            let m = FStar.Seq.length a in
            if lo = m then ()
            else begin
              let mid = if lo + w < m then lo + w else m in
              let hi = if mid + w < m then mid + w else m in
              count_item_split a lo mid hi x;
              lemma_merge_loop_count a b keys lo lo mid mid hi x;
              let b2 = spec_merge_loop a b keys lo lo mid mid hi in
              count_item_split b2 0 lo hi x;
              count_item_split a 0 lo hi x;
              let rec same_lo (s1 s2: FStar.Seq.seq FStar.UInt64.t) (lo0 hi0: nat)
                : Lemma (requires lo0 <= hi0 /\ hi0 <= FStar.Seq.length s1 /\ hi0 <= FStar.Seq.length s2
                               /\ (forall (k: nat). (lo0 <= k /\ k < hi0) ==> FStar.Seq.index s1 k == FStar.Seq.index s2 k))
                        (ensures count_item s1 lo0 hi0 x == count_item s2 lo0 hi0 x)
                        (decreases (hi0 - lo0)) =
                  if lo0 = hi0 then () else same_lo s1 s2 (lo0 + 1) hi0
              in
              let rec kept_below (it ac: FStar.Seq.seq FStar.UInt64.t) (l i0 m0 j0 h0: nat)
                : Lemma (requires l <= i0 /\ i0 <= m0 /\ m0 <= j0 /\ j0 <= h0 /\ h0 <= FStar.Seq.length it /\ h0 <= FStar.Seq.length ac)
                        (ensures forall (k: nat). k < l ==> FStar.Seq.index (spec_merge_loop it ac keys l i0 m0 j0 h0) k == FStar.Seq.index ac k)
                        (decreases ((m0 - i0) + (h0 - j0))) =
                  if i0 = m0 && j0 = h0 then ()
                  else
                    let at = i0 + (j0 - m0) in
                    let tl = (j0 = h0) || (i0 < m0 && key_of keys (FStar.Seq.index it i0) <= key_of keys (FStar.Seq.index it j0)) in
                    if tl then kept_below it (FStar.Seq.upd ac at (FStar.Seq.index it i0)) l (i0 + 1) m0 j0 h0
                    else kept_below it (FStar.Seq.upd ac at (FStar.Seq.index it j0)) l i0 m0 (j0 + 1) h0
              in
              kept_below a b lo lo mid mid hi;
              same_lo b2 b 0 lo;
              c_pass a b2 hi x
            end
          in
          let step (x: FStar.UInt64.t) : Lemma (count_item (spec_pass cur cur keys w 0) 0 n x == count_item cur 0 n x) =
            c_pass cur cur 0 x
          in
          FStar.Classical.forall_intro step
        end
      end
    in
    aux p;
    let (_, cur) = spec_sort_steps items keys p in
    let rec pos_has_count (s: FStar.Seq.seq FStar.UInt64.t) (lo hi q: nat)
      : Lemma (requires lo <= q /\ q < hi /\ hi <= FStar.Seq.length s)
              (ensures count_item s lo hi (FStar.Seq.index s q) > 0)
              (decreases (hi - lo)) =
      if lo = q then () else pos_has_count s (lo + 1) hi q
    in
    let rec count_pos_exists (s: FStar.Seq.seq FStar.UInt64.t) (lo hi: nat) (x: FStar.UInt64.t)
      : Lemma (requires lo <= hi /\ hi <= FStar.Seq.length s /\ count_item s lo hi x > 0
                     /\ (forall (q: nat). (lo <= q /\ q < hi) ==> FStar.UInt64.v (FStar.Seq.index s q) < key_cap_v))
              (ensures FStar.UInt64.v x < key_cap_v)
              (decreases (hi - lo)) =
      if FStar.Seq.index s lo = x then () else count_pos_exists s (lo + 1) hi x
    in
    let check (q: nat{q < FStar.Seq.length cur}) : Lemma (FStar.UInt64.v (FStar.Seq.index cur q) < key_cap_v) =
      pos_has_count cur 0 (FStar.Seq.length cur) q;
      count_pos_exists items 0 (FStar.Seq.length items) (FStar.Seq.index cur q)
    in
    FStar.Classical.forall_intro check
  let lemma_seq_eq_from_at (a b: FStar.Seq.seq FStar.UInt64.t) (n: FStar.SizeT.t)
    : Lemma
      (requires FStar.Seq.length a == FStar.SizeT.v n /\ FStar.Seq.length b == FStar.SizeT.v n
             /\ (forall (p: FStar.SizeT.t). FStar.SizeT.v p < FStar.SizeT.v n
                   ==> FStar.UInt64.v (FStar.Seq.index a (FStar.SizeT.v p)) == spec_at b (FStar.SizeT.v p)))
      (ensures FStar.Seq.equal a b)
      [SMTPat (FStar.Seq.equal a b); SMTPat (FStar.SizeT.v n)] =
    let step (p: nat{p < FStar.SizeT.v n}) : Lemma (FStar.Seq.index a p == FStar.Seq.index b p) =
      FStar.SizeT.fits_lte p (FStar.SizeT.v n);
      let ps = FStar.SizeT.uint_to_t p in
      ()
    in
    FStar.Classical.forall_intro step;
    FStar.Seq.lemma_eq_intro a b

  let lemma_seq_eq_from_idx (a b: FStar.Seq.seq FStar.UInt64.t) (n: FStar.SizeT.t)
    : Lemma
      (requires FStar.Seq.length a == FStar.SizeT.v n /\ FStar.Seq.length b == FStar.SizeT.v n
             /\ (forall (p: FStar.SizeT.t). FStar.SizeT.v p < FStar.SizeT.v n
                   ==> FStar.UInt64.v (FStar.Seq.index a (FStar.SizeT.v p)) == FStar.UInt64.v (FStar.Seq.index b (FStar.SizeT.v p))))
      (ensures FStar.Seq.equal a b)
      [SMTPat (FStar.Seq.equal a b); SMTPat (FStar.SizeT.v n)] =
    let step (p: nat{p < FStar.SizeT.v n}) : Lemma (FStar.Seq.index a p == FStar.Seq.index b p) =
      FStar.SizeT.fits_lte p (FStar.SizeT.v n);
      let ps = FStar.SizeT.uint_to_t p in
      ()
    in
    FStar.Classical.forall_intro step;
    FStar.Seq.lemma_eq_intro a b
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* Copies `src[0..count)` into `dst[0..count)` element-for-element. */
static inline void rtbdata_copy_u64(_array uint64_t *dst,
                                    _array const uint64_t *src,
                                    size_t count)
  _requires(dst._length == count && src._length == count)
  _ensures(dst._length == count)
  _ensures(_forall(size_t p, p < count ==> dst[p] == src[p]))
{
  for (size_t p = 0U; p < count; p++)
    _invariant(p <= count && dst._length == count && src._length == count)
    _invariant(_forall(size_t q, q < p ==> dst[q] == src[q]))
    _decreases(count - p)
  {
    dst[p] = src[p];
  }
}

/* Merges two adjacent sorted runs `items[lo..mid)` and `items[mid..hi)` stably into `spare[lo..hi)`,
 * matching `FemuMergeSortSpec.spec_merge_loop` element-for-element. */
static inline void rtbdata_merge_pair_keys(_array const uint64_t *items,
                                           _array uint64_t *spare,
                                           _array const uint64_t *keys,
                                           size_t count,
                                           size_t key_cap,
                                           size_t lo,
                                           size_t mid,
                                           size_t hi)
  _requires(items._length == count && spare._length == count && keys._length == key_cap)
  _requires(lo <= mid && mid <= hi && hi <= count)
  _requires(_forall(size_t p, p < count ==> items[p] < key_cap))
  _ensures(spare._length == count)
  _ensures(_forall(size_t p, p < lo ==> spare[p] == _old(spare[p])))
  _ensures(_forall(size_t p, (lo <= p && p < hi) ==> spare[p] < key_cap))
  _ensures(_forall(size_t p, p < count ==>
    (_specint)spare[p] == (_specint)_inline_pulse(FemuMergeSortSpec.spec_at
      (FemuMergeSortSpec.spec_merge_loop (reveal val_items) (reveal val_spare) (reveal val_keys)
        (SizeT.v $(lo)) (SizeT.v $(lo)) (SizeT.v $(mid)) (SizeT.v $(mid)) (SizeT.v $(hi))) (SizeT.v $(p)))))
{
  (void)count;
  (void)key_cap;
  size_t i = lo;
  size_t j = mid;
  size_t step = 0U;
  while (i < mid || j < hi)
    _invariant(items._length == count && spare._length == count && keys._length == key_cap)
    _invariant(lo <= i && i <= mid && mid <= j && j <= hi && hi <= count)
    _invariant((_specint)step == ((_specint)i - (_specint)lo) + ((_specint)j - (_specint)mid))
    _invariant(_forall(size_t p, p < count ==> items[p] < key_cap))
    _invariant(_forall(size_t p, p < lo ==> spare[p] == _old(spare[p])))
    _invariant(_forall(size_t p, (lo <= p && p < i + (j - mid)) ==> spare[p] < key_cap))
    _invariant((_specint)i == (_specint)_inline_pulse(FemuMergeSortSpec.spec_merge_i (reveal val_items) (reveal val_spare) (reveal val_keys) (SizeT.v $(lo)) (SizeT.v $(mid)) (SizeT.v $(hi)) (SizeT.v $(step))))
    _invariant((_specint)j == (_specint)_inline_pulse(FemuMergeSortSpec.spec_merge_j (reveal val_items) (reveal val_spare) (reveal val_keys) (SizeT.v $(lo)) (SizeT.v $(mid)) (SizeT.v $(hi)) (SizeT.v $(step))))
    _invariant((_Bool)_inline_pulse(FStar.Seq.equal inv_val_spare
      (FemuMergeSortSpec.spec_merge_seq (reveal val_items) (reveal val_spare) (reveal val_keys)
        (SizeT.v $(lo)) (SizeT.v $(mid)) (SizeT.v $(hi)) (SizeT.v $(step)))))
    _decreases((mid - i) + (hi - j))
  {
    bool left_first = i < mid && j < hi && keys[items[i]] <= keys[items[j]];
    size_t at = 0U;
    size_t from = rtbdata_merge_step(mid, hi, left_first, &i, &j, &at);
    spare[at] = items[from];
    step = step + 1U;
  }
  _ghost_stmt(FemuMergeSortSpec.lemma_merge_steps_done (reveal val_items) (reveal val_spare) (reveal val_keys) (SizeT.v $(lo)) (SizeT.v $(mid)) (SizeT.v $(hi)));
}

/* One full bottom-up merge pass of run width `width` from `items` into disjoint `spare`,
 * matching `FemuMergeSortSpec.spec_pass` element-for-element regardless of initial `spare`. */
static inline void rtbdata_merge_pass_keys(_array const uint64_t *items,
                                           _array uint64_t *spare,
                                           _array const uint64_t *keys,
                                           size_t count,
                                           size_t key_cap,
                                           size_t width)
  _requires(items._length == count && spare._length == count && keys._length == key_cap)
  _requires(width >= 1 && width < count)
  _requires(_forall(size_t p, p < count ==> items[p] < key_cap))
  _ensures(spare._length == count)
  _ensures(_forall(size_t p, p < count ==> spare[p] < key_cap))
  _ensures(_forall(size_t p, p < count ==>
    (_specint)spare[p] == (_specint)_inline_pulse(FemuMergeSortSpec.spec_at
      (FemuMergeSortSpec.spec_pass (reveal val_items) (reveal val_items) (reveal val_keys) (SizeT.v $(width)) 0) (SizeT.v $(p)))))
{
  size_t lo = 0U;
  size_t step = 0U;
  while (lo < count)
    _invariant(items._length == count && spare._length == count && keys._length == key_cap)
    _invariant(lo <= count && step <= lo && width >= 1 && width < count)
    _invariant(_forall(size_t p, p < count ==> items[p] < key_cap))
    _invariant(_forall(size_t p, p < lo ==> spare[p] < key_cap))
    _invariant((_specint)lo == (_specint)_inline_pulse((FemuMergeSortSpec.spec_pass_steps (reveal val_items) (reveal val_spare) (reveal val_keys) (SizeT.v $(width)) (SizeT.v $(step)))._1))
    _invariant((_Bool)_inline_pulse(FStar.Seq.equal inv_val_spare
      ((FemuMergeSortSpec.spec_pass_steps (reveal val_items) (reveal val_spare) (reveal val_keys) (SizeT.v $(width)) (SizeT.v $(step)))._2)))
    _decreases(count - lo)
  {
    size_t mid = 0U;
    size_t hi = rtbdata_merge_runs(lo, width, count, &mid);
    rtbdata_merge_pair_keys(items, spare, keys, count, key_cap, lo, mid, hi);
    lo = hi;
    step = step + 1U;
  }
  _ghost_stmt(FemuMergeSortSpec.lemma_pass_steps_to_pass (reveal val_items) (reveal val_spare) (reveal val_keys) (SizeT.v $(width)) (SizeT.v $(step)));
  _ghost_stmt(FemuMergeSortSpec.lemma_spec_pass_indep_acc (reveal val_items) (reveal val_spare) (reveal val_items) (reveal val_keys) (SizeT.v $(width)) 0);
}

/* Arbitrary-length stable bottom-up merge sort of `items[0..count)` using disjoint `spare[0..count)`,
 * ordered by `keys[items[p]] <= keys[items[q]]`. Proves element-for-element equality with
 * `FemuMergeSortSpec.spec_sort` (whose `theorem_spec_sort` proves sortedness, exact permutation,
 * and equal-key stability for arbitrary lengths) as well as direct sortedness. */
static inline void rtbdata_merge_sort_keys(_array uint64_t *items,
                                           _array uint64_t *spare,
                                           _array const uint64_t *keys,
                                           size_t count,
                                           size_t key_cap)
  _requires(items._length == count && spare._length == count && keys._length == key_cap)
  _requires(_forall(size_t p, p < count ==> items[p] < key_cap))
  _ensures(items._length == count && spare._length == count)
  _ensures(_forall(size_t p, p < count ==> items[p] < key_cap))
  _ensures(_forall(size_t p, p < count ==>
    (_specint)items[p] == (_specint)_inline_pulse(FemuMergeSortSpec.spec_at
      (FemuMergeSortSpec.spec_sort (reveal val_items) (reveal val_keys)) (SizeT.v $(p)))))
  _ensures(_forall(size_t p, _forall(size_t q, (p < q && q < count) ==> keys[items[p]] <= keys[items[q]])))
{
  size_t width = 1U;
  size_t pass = 0U;
  while (width < count)
    _invariant(items._length == count && spare._length == count && keys._length == key_cap)
    _invariant(width >= 1 && (count == 0 || width <= count) && pass < width)
    _invariant(_forall(size_t p, p < count ==> items[p] < key_cap))
    _invariant((_specint)width == (_specint)_inline_pulse((FemuMergeSortSpec.spec_sort_steps (reveal val_items) (reveal val_keys) (SizeT.v $(pass)))._1))
    _invariant((_Bool)_inline_pulse(FStar.Seq.equal inv_val_items
      ((FemuMergeSortSpec.spec_sort_steps (reveal val_items) (reveal val_keys) (SizeT.v $(pass)))._2)))
    _decreases(count - width)
  {
    rtbdata_merge_pass_keys(items, spare, keys, count, key_cap, width);
    rtbdata_copy_u64(items, spare, count);
    _ghost_stmt(FemuMergeSortSpec.lemma_sort_steps_succ (reveal val_items) (reveal val_keys) (SizeT.v $(pass)));
    width = rtbdata_merge_width(width, count);
    pass = pass + 1U;
  }
  _ghost_stmt(FemuMergeSortSpec.lemma_sort_steps_to_sort (reveal val_items) (reveal val_keys) (SizeT.v $(pass)));
  _ghost_stmt(FemuMergeSortSpec.theorem_spec_sort (reveal val_items) (reveal val_keys));
}

#endif /* FEMU_RTBDATA_MERGE_SORT_H */
