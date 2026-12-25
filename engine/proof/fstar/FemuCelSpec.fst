module FemuCelSpec
#lang-pulse

open Pulse.Lib.Pervasives
module U8 = FStar.UInt8
module U32 = FStar.UInt32

(* Refined CEL 4-valued truth & error tags (`eval.rs:4481-4698`):
   - `0uy`: `Bool(false)`
   - `1uy`: `Bool(true)`
   - `2uy`: `SoftErr` (division by zero, missing map member, type mismatch — absorbed by deciding `||`/`&&`)
   - `3uy`: `HardErr` (request expression/regex budget exhausted — NEVER absorbed!) *)
inline_for_extraction let cel_val_false    : (v:U8.t{U8.v v == 0}) = 0uy
inline_for_extraction let cel_val_true     : (v:U8.t{U8.v v == 1}) = 1uy
inline_for_extraction let cel_val_soft_err : (v:U8.t{U8.v v == 2}) = 2uy
inline_for_extraction let cel_val_hard_err : (v:U8.t{U8.v v == 3}) = 3uy

(* 1. Unary logical negation `!x` *)
let cel_not4 (x:U8.t{U8.v x <= 3})
  : (r:U8.t{
      U8.v r <= 3 /\
      (U8.v x == 0 ==> U8.v r == 1) /\
      (U8.v x == 1 ==> U8.v r == 0) /\
      (U8.v x == 2 ==> U8.v r == 2) /\
      (U8.v x == 3 ==> U8.v r == 3)})
  = if x = 0uy then 1uy
    else if x = 1uy then 0uy
    else x

(* 2. Binary logical disjunction `x || y` with CEL commutative soft-error absorption & hard-error stop *)
let cel_or4 (x:U8.t{U8.v x <= 3}) (y:U8.t{U8.v y <= 3})
  : (r:U8.t{
      U8.v r <= 3 /\
      (U8.v x == 3 ==> U8.v r == 3) /\
      (U8.v x == 1 ==> U8.v r == 1) /\
      (U8.v x <> 3 /\ U8.v x <> 1 /\ U8.v y == 3 ==> U8.v r == 3) /\
      (U8.v x <> 3 /\ U8.v x <> 1 /\ U8.v y == 1 ==> U8.v r == 1) /\
      (U8.v x == 2 /\ U8.v y == 0 ==> U8.v r == 2) /\
      (U8.v x == 0 /\ U8.v y == 2 ==> U8.v r == 2) /\
      (U8.v x == 2 /\ U8.v y == 2 ==> U8.v r == 2) /\
      (U8.v x == 0 /\ U8.v y == 0 ==> U8.v r == 0)})
  = if x = 3uy then 3uy
    else if x = 1uy then 1uy
    else if y = 3uy then 3uy
    else if y = 1uy then 1uy
    else if x = 2uy || y = 2uy then 2uy
    else 0uy

(* 3. Binary logical conjunction `x && y` with CEL commutative soft-error absorption & hard-error stop *)
let cel_and4 (x:U8.t{U8.v x <= 3}) (y:U8.t{U8.v y <= 3})
  : (r:U8.t{
      U8.v r <= 3 /\
      (U8.v x == 3 ==> U8.v r == 3) /\
      (U8.v x == 0 ==> U8.v r == 0) /\
      (U8.v x <> 3 /\ U8.v x <> 0 /\ U8.v y == 3 ==> U8.v r == 3) /\
      (U8.v x <> 3 /\ U8.v x <> 0 /\ U8.v y == 0 ==> U8.v r == 0) /\
      (U8.v x == 2 /\ U8.v y == 1 ==> U8.v r == 2) /\
      (U8.v x == 1 /\ U8.v y == 2 ==> U8.v r == 2) /\
      (U8.v x == 2 /\ U8.v y == 2 ==> U8.v r == 2) /\
      (U8.v x == 1 /\ U8.v y == 1 ==> U8.v r == 1)})
  = if x = 3uy then 3uy
    else if x = 0uy then 0uy
    else if y = 3uy then 3uy
    else if y = 0uy then 0uy
    else if x = 2uy || y = 2uy then 2uy
    else 1uy

(* Theorem 1: Over Kleene 3-valued logic `{False, True, SoftErr}`, `cel_or4` and `cel_and4`
   are strictly commutative, associative, and satisfy De Morgan's laws! *)
let lemma_cel_kleene3_laws
  (a:U8.t{U8.v a <= 2})
  (b:U8.t{U8.v b <= 2})
  (c:U8.t{U8.v c <= 2})
  : Lemma (ensures (
      cel_or4 a b == cel_or4 b a /\
      cel_and4 a b == cel_and4 b a /\
      cel_or4 (cel_or4 a b) c == cel_or4 a (cel_or4 b c) /\
      cel_and4 (cel_and4 a b) c == cel_and4 a (cel_and4 b c) /\
      cel_not4 (cel_and4 a b) == cel_or4 (cel_not4 a) (cel_not4 b) /\
      cel_not4 (cel_or4 a b) == cel_and4 (cel_not4 a) (cel_not4 b)))
  = ()

(* Theorem 2: `HardErr` (budget exhaustion) is never absorbed into `True` or `False` when evaluated *)
let lemma_cel_hard_err_non_absorbable (x:U8.t{U8.v x <= 3})
  : Lemma (ensures (
      cel_or4 cel_val_hard_err x == cel_val_hard_err /\
      cel_and4 cel_val_hard_err x == cel_val_hard_err /\
      (x <> cel_val_true ==> cel_or4 x cel_val_hard_err == cel_val_hard_err) /\
      (x <> cel_val_false ==> cel_and4 x cel_val_hard_err == cel_val_hard_err)))
  = ()

(* 4. Security Rules method bitmask matcher (`eval.rs:47-71`):
      `method_id`: `0=get, 1=list, 2=create, 3=update, 4=delete`;
      `rule_mask`: bit `1 << method_id` (`read = 0x03`, `write = 0x1C`) *)
let cel_rule_covers_method (rule_mask:U8.t) (method_id:U8.t{U8.v method_id <= 4})
  : (r:bool{
      (U8.v method_id == 0 ==> (r <==> (U8.v rule_mask % 2 == 1))) /\
      (U8.v method_id == 1 ==> (r <==> ((U8.v rule_mask / 2) % 2 == 1))) /\
      (U8.v method_id == 2 ==> (r <==> ((U8.v rule_mask / 4) % 2 == 1))) /\
      (U8.v method_id == 3 ==> (r <==> ((U8.v rule_mask / 8) % 2 == 1))) /\
      (U8.v method_id == 4 ==> (r <==> ((U8.v rule_mask / 16) % 2 == 1)))})
  = if method_id = 0uy then U8.rem rule_mask 2uy = 1uy
    else if method_id = 1uy then U8.rem (U8.div rule_mask 2uy) 2uy = 1uy
    else if method_id = 2uy then U8.rem (U8.div rule_mask 4uy) 2uy = 1uy
    else if method_id = 3uy then U8.rem (U8.div rule_mask 8uy) 2uy = 1uy
    else U8.rem (U8.div rule_mask 16uy) 2uy = 1uy

(* 5. Firebase Rules asymmetric UTF-16 string slice validator (`eval.rs:6318-6366`):
      `"abc"[lo:hi]` requires `0 <= lo < len`, `0 < hi <= len`, and `lo <= hi` *)
let cel_valid_utf16_slice (len:U32.t) (lo:U32.t) (hi:U32.t)
  : (r:bool{r <==> (U32.v lo < U32.v len /\ U32.v hi > 0 /\ U32.v hi <= U32.v len /\ U32.v lo <= U32.v hi)})
  = U32.lt lo len && U32.gt hi 0ul && U32.lte hi len && U32.lte lo hi
