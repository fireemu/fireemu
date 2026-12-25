#ifndef FEMU_AUTHCFG_AC_COUNTER_H
#define FEMU_AUTHCFG_AC_COUNTER_H

#include "femu_appcheck.h"
#include "pal.h"

typedef struct {
  uint8_t service;
  uint8_t category;
  bool admitted;
  bool has_function;
  char app_id[FEMU_APPCHECK_MAX_APP_ID_BYTES + 1U];
  char function[FEMU_APPCHECK_MAX_OPERATION_BYTES + 1U];
  uint64_t count;
} ac_counter_t;

_include_pulse(AcCounterSpec,
module Seq = FStar.Seq
module UInt8 = FStar.UInt8
module Int8 = FStar.Int8

let rec str_eq_from (a b: Seq.seq Int8.t) (cap: nat) (pos: nat)
  : Tot nat (decreases (if pos < cap then cap - pos else 0)) =
  if pos >= cap then 1
  else if pos < Seq.length a && pos < Seq.length b && Int8.v (Seq.index a pos) = Int8.v (Seq.index b pos) then
    (if Int8.v (Seq.index a pos) = 0 then 1 else str_eq_from a b cap (pos + 1))
  else 0

let str_eq (a b: Seq.seq Int8.t) (cap: nat) : prop =
  str_eq_from a b cap 0 == 1

let entry_eq (s1 s2 c1 c2: UInt8.t) a1 a2 h1 h2 (app1 app2 fn1 fn2: Seq.seq Int8.t) : prop =
  UInt8.v s1 == UInt8.v s2
  /\ UInt8.v c1 == UInt8.v c2
  /\ a1 == a2
  /\ h1 == h2
  /\ str_eq app1 app2 257
  /\ str_eq fn1 fn2 97

let lemma_step_neq (a b: Seq.seq Int8.t) (cap: nat) (j: nat)
  : Lemma
      (requires
        j < cap
        /\ j < Seq.length a
        /\ j < Seq.length b
        /\ str_eq_from a b cap 0 == str_eq_from a b cap j
        /\ Int8.v (Seq.index a j) <> Int8.v (Seq.index b j))
      (ensures ~(str_eq a b cap))
  = ()

let lemma_step_done (a b: Seq.seq Int8.t) (cap: nat) (j: nat)
  : Lemma
      (requires
        j < cap
        /\ j < Seq.length a
        /\ j < Seq.length b
        /\ str_eq_from a b cap 0 == str_eq_from a b cap j
        /\ Int8.v (Seq.index a j) == Int8.v (Seq.index b j)
        /\ (Int8.v (Seq.index a j) == 0 \/ j + 1 == cap))
      (ensures str_eq a b cap)
  = ()

let lemma_step_cont (a b: Seq.seq Int8.t) (cap: nat) (j: nat)
  : Lemma
      (requires
        j + 1 < cap
        /\ j < Seq.length a
        /\ j < Seq.length b
        /\ str_eq_from a b cap 0 == str_eq_from a b cap j
        /\ Int8.v (Seq.index a j) == Int8.v (Seq.index b j)
        /\ Int8.v (Seq.index a j) <> 0)
      (ensures str_eq_from a b cap 0 == str_eq_from a b cap (j + 1))
  = ()
)

/* Two labels agree through the first terminator. Bytes following it do not participate in the key. */
#define FEMU_AUTHCFG_AC_STRING(a, b, cap) \
  ((_Bool)_inline_pulse(AcCounterSpec.str_eq $(a) $(b) (cap)))

#define FEMU_AUTHCFG_AC_COUNTER(a, key) \
  ((_Bool)_inline_pulse(AcCounterSpec.entry_eq $((a).service) $((key)->service) $((a).category) $((key)->category) $((a).admitted) $((key)->admitted) $((a).has_function) $((key)->has_function) $((a).app_id) $((key)->app_id) $((a).function) $((key)->function)))

static inline size_t ac_counter_find(_array const ac_counter_t *entries, size_t count, const ac_counter_t *key)
  _requires(count <= entries._length)
  _ensures(return <= count)
  _ensures(return < count ==> FEMU_AUTHCFG_AC_COUNTER(entries[return], key))
  _ensures(_forall(size_t k, k < return ==> !FEMU_AUTHCFG_AC_COUNTER(entries[k], key)))
{
  size_t i = 0U;
  size_t phase = 0U;
  size_t j = 0U;
  char a = 0;
  char b = 0;
  while (i < count)
    _invariant(i <= count && count <= entries._length && phase <= 3)
    _invariant(phase <= 1 ==> j == 0)
    _invariant(phase == 1 ==> (i < count &&
                               entries[i].service == key->service && entries[i].category == key->category))
    _invariant(phase == 2 ==> (i < count && j < 257 &&
                               entries[i].service == key->service && entries[i].category == key->category &&
                               entries[i].admitted == key->admitted && entries[i].has_function == key->has_function &&
                               (_specint)_inline_pulse(AcCounterSpec.str_eq_from $(entries[i].app_id) $(key->app_id) 257 0) ==
                               (_specint)_inline_pulse(AcCounterSpec.str_eq_from $(entries[i].app_id) $(key->app_id) 257 (SizeT.v $(j)))))
    _invariant(phase == 3 ==> (i < count && j < 97 &&
                               entries[i].service == key->service && entries[i].category == key->category &&
                               entries[i].admitted == key->admitted && entries[i].has_function == key->has_function &&
                               FEMU_AUTHCFG_AC_STRING(entries[i].app_id, key->app_id, 257) &&
                               (_specint)_inline_pulse(AcCounterSpec.str_eq_from $(entries[i].function) $(key->function) 97 0) ==
                               (_specint)_inline_pulse(AcCounterSpec.str_eq_from $(entries[i].function) $(key->function) 97 (SizeT.v $(j)))))
    _invariant(_forall(size_t k, k < i ==> !FEMU_AUTHCFG_AC_COUNTER(entries[k], key)))
    _decreases(((_specint)count - (_specint)i) * 400 +
               (phase == 0 ? 370 : (phase == 1 ? 360 : (phase == 2 ? 355 - (_specint)j : 97 - (_specint)j))))
  {
    if (phase == 0U) {
      if (entries[i].service != key->service) {
        i++;
      } else if (entries[i].category != key->category) {
        i++;
      } else {
        phase = 1U;
      }
    } else if (phase == 1U) {
      if (entries[i].admitted != key->admitted) {
        i++;
        phase = 0U;
      } else if (entries[i].has_function != key->has_function) {
        i++;
        phase = 0U;
      } else {
        phase = 2U;
        j = 0U;
      }
    } else if (phase == 2U) {
      a = entries[i].app_id[j];
      b = key->app_id[j];
      if (a != b) {
        _ghost_stmt(AcCounterSpec.lemma_step_neq (Seq.index (reveal val_entries) (SizeT.v $(i))).fld_app_id (reveal val_key).fld_app_id 257 (SizeT.v $(j)));
        i++;
        phase = 0U;
        j = 0U;
      } else if (a == 0 || j == 256U) {
        _ghost_stmt(AcCounterSpec.lemma_step_done (Seq.index (reveal val_entries) (SizeT.v $(i))).fld_app_id (reveal val_key).fld_app_id 257 (SizeT.v $(j)));
        phase = 3U;
        j = 0U;
      } else {
        _ghost_stmt(AcCounterSpec.lemma_step_cont (Seq.index (reveal val_entries) (SizeT.v $(i))).fld_app_id (reveal val_key).fld_app_id 257 (SizeT.v $(j)));
        j++;
      }
    } else {
      a = entries[i].function[j];
      b = key->function[j];
      if (a != b) {
        _ghost_stmt(AcCounterSpec.lemma_step_neq (Seq.index (reveal val_entries) (SizeT.v $(i))).fld_function (reveal val_key).fld_function 97 (SizeT.v $(j)));
        i++;
        phase = 0U;
        j = 0U;
      } else if (a == 0 || j == 96U) {
        _ghost_stmt(AcCounterSpec.lemma_step_done (Seq.index (reveal val_entries) (SizeT.v $(i))).fld_function (reveal val_key).fld_function 97 (SizeT.v $(j)));
        return i;
      } else {
        _ghost_stmt(AcCounterSpec.lemma_step_cont (Seq.index (reveal val_entries) (SizeT.v $(i))).fld_function (reveal val_key).fld_function 97 (SizeT.v $(j)));
        j++;
      }
    }
  }
  return count;
}

#endif
