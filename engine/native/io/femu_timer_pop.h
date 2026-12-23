#ifndef FEMU_TIMER_POP_H
#define FEMU_TIMER_POP_H

#include "femu_clock.h"

#define FEMU_POP_I128_LT(a, b) ((a).hi < (b).hi || ((a).hi == (b).hi && (a).lo < (b).lo))

#define FEMU_TIMER_SAME(x, y) \
  ((x).deadline.hi == (y).deadline.hi && (x).deadline.lo == (y).deadline.lo && \
   (x).seq == (y).seq && (x).timer_id == (y).timer_id && (x).user_tag == (y).user_tag)

static inline bool femu_timer_pop_before(int64_t ahi, uint64_t alo, uint64_t aseq,
                                         int64_t bhi, uint64_t blo, uint64_t bseq)
  _ensures(return == (ahi < bhi || (ahi == bhi && (alo < blo || (alo == blo && aseq < bseq)))))
{
  if (ahi != bhi) return ahi < bhi;
  if (alo != blo) return alo < blo;
  return aseq < bseq;
}

/* Multiset multiplicity, heap-root minimality, and opaque sift-down invariant over a timer-heap prefix. */
_include_pulse(FemuTimerHeap,
  type entry_t = Struct_femu_timer_entry_t_anon_1.struct_femu_timer_entry_t_anon_1

  let timer_eq (u v: entry_t) : nat =
    if FStar.Int64.v u.fld_deadline.fld_hi = FStar.Int64.v v.fld_deadline.fld_hi
       && FStar.UInt64.v u.fld_deadline.fld_lo = FStar.UInt64.v v.fld_deadline.fld_lo
       && FStar.UInt64.v u.fld_seq = FStar.UInt64.v v.fld_seq
       && FStar.UInt64.v u.fld_timer_id = FStar.UInt64.v v.fld_timer_id
       && FStar.UInt64.v u.fld_user_tag = FStar.UInt64.v v.fld_user_tag
    then 1 else 0

  let timer_lt (a b: entry_t) : prop =
    FStar.Int64.v a.fld_deadline.fld_hi < FStar.Int64.v b.fld_deadline.fld_hi
    \/ (FStar.Int64.v a.fld_deadline.fld_hi == FStar.Int64.v b.fld_deadline.fld_hi
        /\ (FStar.UInt64.v a.fld_deadline.fld_lo < FStar.UInt64.v b.fld_deadline.fld_lo
            \/ (FStar.UInt64.v a.fld_deadline.fld_lo == FStar.UInt64.v b.fld_deadline.fld_lo
                /\ FStar.UInt64.v a.fld_seq < FStar.UInt64.v b.fld_seq)))

  let rec count_eq_body (s: FStar.Seq.seq entry_t) (lo hi: nat) (x: entry_t)
    : Tot nat (decreases (if hi > lo then hi - lo else 0)) =
    if lo >= hi || hi > FStar.Seq.length s then 0
    else timer_eq (FStar.Seq.index s lo) x + count_eq_body s (lo + 1) hi x

  [@@"opaque_to_smt"]
  let count_eq (s: FStar.Seq.seq entry_t) (lo hi: nat) (x: entry_t) : Tot nat =
    count_eq_body s lo hi x

  let rec count_eq_body_split (s: FStar.Seq.seq entry_t) (lo mid hi: nat) (x: entry_t)
    : Lemma
      (requires lo <= mid /\ mid <= hi /\ hi <= FStar.Seq.length s)
      (ensures count_eq_body s lo hi x == count_eq_body s lo mid x + count_eq_body s mid hi x)
      (decreases (mid - lo)) =
    if lo = mid then ()
    else count_eq_body_split s (lo + 1) mid hi x

  let rec count_eq_body_upd_outside (s: FStar.Seq.seq entry_t) (lo hi i: nat) (v x: entry_t)
    : Lemma
      (requires lo <= hi /\ hi <= FStar.Seq.length s /\ i < FStar.Seq.length s /\ (i < lo \/ i >= hi))
      (ensures count_eq_body (FStar.Seq.upd s i v) lo hi x == count_eq_body s lo hi x)
      (decreases (hi - lo)) =
    if lo = hi then ()
    else count_eq_body_upd_outside s (lo + 1) hi i v x

  let count_eq_upd (s: FStar.Seq.seq entry_t) (lo hi i: nat) (v x: entry_t)
    : Lemma
      (requires lo <= i /\ i < hi /\ hi <= FStar.Seq.length s)
      (ensures count_eq (FStar.Seq.upd s i v) lo hi x + timer_eq (FStar.Seq.index s i) x
            == count_eq s lo hi x + timer_eq v x) =
    reveal_opaque (`%count_eq) (count_eq (FStar.Seq.upd s i v) lo hi x);
    reveal_opaque (`%count_eq) (count_eq s lo hi x);
    let s2 = FStar.Seq.upd s i v in
    count_eq_body_split s lo i hi x;
    count_eq_body_split s2 lo i hi x;
    count_eq_body_upd_outside s lo i i v x;
    count_eq_body_upd_outside s (i + 1) hi i v x

  let count_eq_empty_one (s1 s2: FStar.Seq.seq entry_t) (x: entry_t)
    : Lemma (ensures count_eq s1 0 0 x == count_eq s2 1 1 x) =
    reveal_opaque (`%count_eq) (count_eq s1 0 0 x);
    reveal_opaque (`%count_eq) (count_eq s2 1 1 x)

  let count_eq_empty (s1 s2: FStar.Seq.seq entry_t)
    : Lemma (ensures forall (x: entry_t). count_eq s1 0 0 x == count_eq s2 1 1 x) =
    FStar.Classical.forall_intro (count_eq_empty_one s1 s2)

  let heap_ordered_nat (s: FStar.Seq.seq entry_t) (n: nat) : prop =
    n <= FStar.Seq.length s
    /\ (forall (k: nat). (0 < k /\ k < n) ==> ~(timer_lt (FStar.Seq.index s k) (FStar.Seq.index s ((k - 1) / 2))))

  [@@"opaque_to_smt"]
  let sift_ord (cur: FStar.Seq.seq entry_t) (n idx: nat) (last: entry_t) : prop =
    0 < n /\ idx < n /\ n <= FStar.Seq.length cur
    /\ (forall (k: nat). (0 < k /\ k < n /\ k <> idx /\ (k - 1) / 2 <> idx)
          ==> ~(timer_lt (FStar.Seq.index cur k) (FStar.Seq.index cur ((k - 1) / 2))))
    /\ (forall (k: nat). (0 < k /\ k < n /\ (k - 1) / 2 = idx /\ idx > 0)
          ==> ~(timer_lt (FStar.Seq.index cur k) (FStar.Seq.index cur ((idx - 1) / 2))))
    /\ (idx > 0 ==> ~(timer_lt last (FStar.Seq.index cur ((idx - 1) / 2))))

  [@@"opaque_to_smt"]
  let sift_cnt (orig cur: FStar.Seq.seq entry_t) (n idx: nat) (last: entry_t) : prop =
    0 < n /\ idx < n /\ n + 1 <= FStar.Seq.length orig /\ FStar.Seq.length cur == FStar.Seq.length orig
    /\ (forall (x: entry_t).
          count_eq cur 0 n x + timer_eq last x == count_eq orig 1 (n + 1) x + timer_eq (FStar.Seq.index cur idx) x)

  let sift_ord_start (orig: FStar.Seq.seq entry_t) (n: FStar.UInt32.t)
    : Lemma
      (requires 0 < FStar.UInt32.v n /\ FStar.UInt32.v n + 1 <= FStar.Seq.length orig
             /\ (forall (j: FStar.UInt32.t). (0 < FStar.UInt32.v j /\ FStar.UInt32.v j < FStar.UInt32.v n + 1)
                 ==> ~(timer_lt (FStar.Seq.index orig (FStar.UInt32.v j)) (FStar.Seq.index orig ((FStar.UInt32.v j - 1) / 2)))))
      (ensures sift_ord orig (FStar.UInt32.v n) 0 (FStar.Seq.index orig (FStar.UInt32.v n))) =
    let nv = FStar.UInt32.v n in
    reveal_opaque (`%sift_ord) (sift_ord orig nv 0 (FStar.Seq.index orig nv));
    let ord_step (k: nat{0 < k /\ k < nv})
      : Lemma (~(timer_lt (FStar.Seq.index orig k) (FStar.Seq.index orig ((k - 1) / 2)))) =
      let ku = FStar.UInt32.uint_to_t k in ()
    in
    FStar.Classical.forall_intro ord_step

  let sift_cnt_start (orig: FStar.Seq.seq entry_t) (n: pos)
    : Lemma
      (requires n + 1 <= FStar.Seq.length orig)
      (ensures sift_cnt orig orig n 0 (FStar.Seq.index orig n)) =
    reveal_opaque (`%sift_cnt) (sift_cnt orig orig n 0 (FStar.Seq.index orig n));
    let cnt_step (x: entry_t)
      : Lemma (count_eq orig 0 n x + timer_eq (FStar.Seq.index orig n) x
               == count_eq orig 1 (n + 1) x + timer_eq (FStar.Seq.index orig 0) x) =
      reveal_opaque (`%count_eq) (count_eq orig 0 n x);
      reveal_opaque (`%count_eq) (count_eq orig 1 (n + 1) x);
      count_eq_body_split orig 0 1 n x;
      count_eq_body_split orig 1 n (n + 1) x
    in
    FStar.Classical.forall_intro cnt_step

  let sift_ord_step (cur: FStar.Seq.seq entry_t) (n idx smallest: nat) (last: entry_t)
    : Lemma
      (requires 0 < n /\ idx < n /\ n <= FStar.Seq.length cur
             /\ sift_ord cur n idx last
             /\ 2 * idx + 1 < n
             /\ (smallest == 2 * idx + 1 \/ (2 * idx + 2 < n /\ smallest == 2 * idx + 2))
             /\ ~(timer_lt (FStar.Seq.index cur (2 * idx + 1)) (FStar.Seq.index cur smallest))
             /\ (2 * idx + 2 < n ==> ~(timer_lt (FStar.Seq.index cur (2 * idx + 2)) (FStar.Seq.index cur smallest)))
             /\ timer_lt (FStar.Seq.index cur smallest) last)
      (ensures sift_ord (FStar.Seq.upd cur idx (FStar.Seq.index cur smallest)) n smallest last) =
    reveal_opaque (`%sift_ord) (sift_ord cur n idx last);
    let child = FStar.Seq.index cur smallest in
    let cur2 = FStar.Seq.upd cur idx child in
    reveal_opaque (`%sift_ord) (sift_ord cur2 n smallest last);
    let c1 (k: nat{0 < k /\ k < n /\ k <> smallest /\ (k - 1) / 2 <> smallest})
      : Lemma (~(timer_lt (FStar.Seq.index cur2 k) (FStar.Seq.index cur2 ((k - 1) / 2)))) =
      if k = idx then ()
      else if (k - 1) / 2 = idx then ()
      else ()
    in
    let c2 (k: nat{0 < k /\ k < n /\ (k - 1) / 2 = smallest})
      : Lemma (~(timer_lt (FStar.Seq.index cur2 k) (FStar.Seq.index cur2 ((smallest - 1) / 2)))) =
      ()
    in
    FStar.Classical.forall_intro c1;
    FStar.Classical.forall_intro c2

  let sift_cnt_step (orig cur: FStar.Seq.seq entry_t) (n idx smallest: nat) (last: entry_t)
    : Lemma
      (requires 0 < n /\ idx < n /\ n + 1 <= FStar.Seq.length orig /\ FStar.Seq.length cur == FStar.Seq.length orig
             /\ sift_cnt orig cur n idx last /\ smallest < n)
      (ensures sift_cnt orig (FStar.Seq.upd cur idx (FStar.Seq.index cur smallest)) n smallest last) =
    reveal_opaque (`%sift_cnt) (sift_cnt orig cur n idx last);
    let child = FStar.Seq.index cur smallest in
    let cur2 = FStar.Seq.upd cur idx child in
    reveal_opaque (`%sift_cnt) (sift_cnt orig cur2 n smallest last);
    let cnt_step (x: entry_t)
      : Lemma (count_eq cur2 0 n x + timer_eq last x
               == count_eq orig 1 (n + 1) x + timer_eq (FStar.Seq.index cur2 smallest) x) =
      count_eq_upd cur 0 n idx child x
    in
    FStar.Classical.forall_intro cnt_step

  let sift_ord_finish (cur: FStar.Seq.seq entry_t) (n idx: nat) (last: entry_t)
    : Lemma
      (requires 0 < n /\ idx < n /\ n <= FStar.Seq.length cur
             /\ sift_ord cur n idx last
             /\ (2 * idx + 1 < n ==> ~(timer_lt (FStar.Seq.index cur (2 * idx + 1)) last))
             /\ (2 * idx + 2 < n ==> ~(timer_lt (FStar.Seq.index cur (2 * idx + 2)) last)))
      (ensures (let fin = FStar.Seq.upd cur idx last in
                forall (k: FStar.UInt32.t). (0 < FStar.UInt32.v k /\ FStar.UInt32.v k < n)
                  ==> ~(timer_lt (FStar.Seq.index fin (FStar.UInt32.v k)) (FStar.Seq.index fin ((FStar.UInt32.v k - 1) / 2))))) =
    reveal_opaque (`%sift_ord) (sift_ord cur n idx last);
    let fin = FStar.Seq.upd cur idx last in
    let step (k: FStar.UInt32.t{0 < FStar.UInt32.v k /\ FStar.UInt32.v k < n})
      : Lemma (~(timer_lt (FStar.Seq.index fin (FStar.UInt32.v k)) (FStar.Seq.index fin ((FStar.UInt32.v k - 1) / 2)))) =
      let kv = FStar.UInt32.v k in
      if kv = idx then ()
      else if (kv - 1) / 2 = idx then (
        if kv = 2 * idx + 1 then ()
        else FStar.Math.Lemmas.lemma_div_mod (kv - 1) 2
      )
      else ()
    in
    FStar.Classical.forall_intro step

  let sift_cnt_finish (orig cur: FStar.Seq.seq entry_t) (n idx: nat) (last: entry_t)
    : Lemma
      (requires 0 < n /\ idx < n /\ n + 1 <= FStar.Seq.length orig /\ FStar.Seq.length cur == FStar.Seq.length orig
             /\ sift_cnt orig cur n idx last)
      (ensures forall (x: entry_t). count_eq (FStar.Seq.upd cur idx last) 0 n x == count_eq orig 1 (n + 1) x) =
    reveal_opaque (`%sift_cnt) (sift_cnt orig cur n idx last);
    let cnt_step (x: entry_t) : Lemma (count_eq (FStar.Seq.upd cur idx last) 0 n x == count_eq orig 1 (n + 1) x) =
      count_eq_upd cur 0 n idx last x
    in
    FStar.Classical.forall_intro cnt_step

  let rec heap_root_le_u32 (s: FStar.Seq.seq entry_t) (n: FStar.UInt32.t) (k: FStar.UInt32.t)
    : Lemma
      (requires FStar.UInt32.v k < FStar.UInt32.v n
             /\ FStar.UInt32.v n <= FStar.Seq.length s
             /\ (forall (j: FStar.UInt32.t). (0 < FStar.UInt32.v j /\ FStar.UInt32.v j < FStar.UInt32.v n)
                 ==> ~(timer_lt (FStar.Seq.index s (FStar.UInt32.v j)) (FStar.Seq.index s ((FStar.UInt32.v j - 1) / 2)))))
      (ensures ~(timer_lt (FStar.Seq.index s (FStar.UInt32.v k)) (FStar.Seq.index s 0)))
      (decreases (FStar.UInt32.v k)) =
    if FStar.UInt32.v k = 0 then ()
    else
      let p = FStar.UInt32.uint_to_t ((FStar.UInt32.v k - 1) / 2) in
      heap_root_le_u32 s n p

  let heap_root_min_u32 (s: FStar.Seq.seq entry_t) (n: FStar.UInt32.t)
    : Lemma
      (requires 0 < FStar.UInt32.v n
             /\ FStar.UInt32.v n <= FStar.Seq.length s
             /\ (forall (j: FStar.UInt32.t). (0 < FStar.UInt32.v j /\ FStar.UInt32.v j < FStar.UInt32.v n)
                 ==> ~(timer_lt (FStar.Seq.index s (FStar.UInt32.v j)) (FStar.Seq.index s ((FStar.UInt32.v j - 1) / 2)))))
      (ensures forall (k: FStar.UInt32.t{FStar.UInt32.v k < FStar.UInt32.v n}).
                 ~(timer_lt (FStar.Seq.index s (FStar.UInt32.v k)) (FStar.Seq.index s 0))) =
    let step (k: FStar.UInt32.t{FStar.UInt32.v k < FStar.UInt32.v n})
      : Lemma (~(timer_lt (FStar.Seq.index s (FStar.UInt32.v k)) (FStar.Seq.index s 0))) =
      heap_root_le_u32 s n k
    in
    FStar.Classical.forall_intro step
); /* (the `;` ends the block for scripts/check-proved-c.py) */

static inline uint32_t femu_timer_pick_smallest(const femu_timer_queue_t *q, uint32_t n, uint32_t left)
  _requires(n <= FEMU_TIMER_QUEUE_MAX_ITEMS)
  _ensures(left >= n ==> return == left)
  _ensures(left < n ==> (return < n && (return == left || (left + 1 < n && return == left + 1))))
  _ensures(left < n ==> !FEMU_TIMER_LT(q->heap[left], q->heap[return]))
  _ensures((left < n && left + 1 < n) ==> !FEMU_TIMER_LT(q->heap[left + 1], q->heap[return]))
{
  if (left >= n) return left;
  if (left + 1U < n) {
    femu_timer_entry_t first = q->heap[left];
    femu_timer_entry_t other = q->heap[left + 1U];
    if (femu_timer_pop_before(other.deadline.hi, other.deadline.lo, other.seq,
                              first.deadline.hi, first.deadline.lo, first.seq)) {
      return left + 1U;
    }
  }
  return left;
}

/* Removes the earliest timer (by `(deadline, seq)`) into `*out_entry` when its deadline is at or before `now`,
 * preserving heap order and all remaining entries; leaves `q` unchanged if empty or not yet due. */
static inline bool femu_timer_queue_pop_due_checked(femu_timer_queue_t *q,
                                                    femu_i128_t now,
                                                    femu_timer_entry_t *out_entry)
  _requires(q->count <= FEMU_TIMER_QUEUE_MAX_ITEMS)
  _requires(FEMU_TIMER_ORDERED(q, q->count))
  _ensures(q->count <= FEMU_TIMER_QUEUE_MAX_ITEMS)
  _ensures(q->next_seq == _old(q->next_seq))
  _ensures(FEMU_TIMER_ORDERED(q, q->count))
  _ensures(return == (_old(q->count) > 0 && !FEMU_POP_I128_LT(now, _old(q->heap[0].deadline))))
  _ensures(!return ==> (q->count == _old(q->count) &&
                        _forall(uint32_t k, k < q->count ==> FEMU_TIMER_SAME(q->heap[k], _old(q->heap[k])))))
  _ensures(return ==> ((_specint)q->count == (_specint)_old(q->count) - 1 &&
                       FEMU_TIMER_SAME(*out_entry, _old(q->heap[0])) &&
                       _forall(uint32_t k, k < _old(q->count) ==> !FEMU_TIMER_LT(_old(q->heap[k]), *out_entry)) &&
                       (_Bool)_inline_pulse(forall x. FemuTimerHeap.count_eq $(q->heap) 0 (UInt32.v $(q->count)) x
                                                   == FemuTimerHeap.count_eq $(_old(q->heap)) 1 (UInt32.v $(_old(q->count))) x)))
{
  if (q->count == 0U) {
    return false;
  }
  if (femu_i128_cmp(q->heap[0].deadline, now) > 0) {
    return false;
  }
  uint32_t old_count = q->count;
  _ghost_stmt(FemuTimerHeap.heap_root_min_u32 $(*q).fld_heap $(old_count));
  *out_entry = q->heap[0];
  q->count = old_count - 1U;
  uint32_t n = q->count;
  if (n == 0U) {
    _ghost_stmt(FemuTimerHeap.count_eq_empty val_q.fld_heap val_q.fld_heap);
    return true;
  }
  _ghost_stmt(FemuTimerHeap.sift_ord_start $(*q).fld_heap $(n));
  _ghost_stmt(FemuTimerHeap.sift_cnt_start $(*q).fld_heap (UInt32.v $(n)));
  femu_timer_entry_t last = q->heap[n];
  uint32_t idx = 0U;
  bool moving = true;
  while (moving)
    _invariant(q->count == n && (_specint)n == (_specint)old_count - 1 && old_count == _old(q->count) && n > 0 && n < FEMU_TIMER_QUEUE_MAX_ITEMS)
    _invariant(q->next_seq == _old(q->next_seq))
    _invariant(idx < n)
    _invariant(FEMU_TIMER_SAME(*out_entry, _old(q->heap[0])))
    _invariant((_Bool)_inline_pulse(FemuTimerHeap.sift_ord $(q->heap) (UInt32.v $(n)) (UInt32.v $(idx)) $(last)))
    _invariant((_Bool)_inline_pulse(FemuTimerHeap.sift_cnt $(_old(q->heap)) $(q->heap) (UInt32.v $(n)) (UInt32.v $(idx)) $(last)))
    _invariant(!moving ==> ((2U * idx + 1U >= n || !FEMU_TIMER_LT(q->heap[2U * idx + 1U], last)) &&
                            (2U * idx + 2U >= n || !FEMU_TIMER_LT(q->heap[2U * idx + 2U], last))))
    _decreases((n - idx) + (moving ? 1 : 0))
  {
    uint32_t left = 2U * idx + 1U;
    uint32_t smallest = femu_timer_pick_smallest(q, n, left);
    if (left >= n) {
      moving = false;
    } else {
      femu_timer_entry_t child = q->heap[smallest];
      if (femu_timer_pop_before(child.deadline.hi, child.deadline.lo, child.seq,
                                last.deadline.hi, last.deadline.lo, last.seq)) {
        _ghost_stmt(FemuTimerHeap.sift_ord_step $(*q).fld_heap (UInt32.v $(n)) (UInt32.v $(idx)) (UInt32.v $(smallest)) $(last));
        _ghost_stmt(FemuTimerHeap.sift_cnt_step val_q.fld_heap $(*q).fld_heap (UInt32.v $(n)) (UInt32.v $(idx)) (UInt32.v $(smallest)) $(last));
        q->heap[idx] = child;
        idx = smallest;
      } else {
        moving = false;
      }
    }
  }
  _ghost_stmt(FemuTimerHeap.sift_ord_finish $(*q).fld_heap (UInt32.v $(n)) (UInt32.v $(idx)) $(last));
  _ghost_stmt(FemuTimerHeap.sift_cnt_finish val_q.fld_heap $(*q).fld_heap (UInt32.v $(n)) (UInt32.v $(idx)) $(last));
  q->heap[idx] = last;
  return true;
}

#endif /* FEMU_TIMER_POP_H */
