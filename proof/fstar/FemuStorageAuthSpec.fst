module FemuStorageAuthSpec
#lang-pulse

open Pulse.Lib.Pervasives
module R = Pulse.Lib.Reference
module U8 = FStar.UInt8
module U64 = FStar.UInt64

inline_for_extraction let u64_max_lit : (v:U64.t{U64.v v == 18446744073709551615}) = 18446744073709551615UL

(* 1. Storage Precondition Evaluation (`fireemu_core_storage::store::Precondition::check`, `store.rs:338-382`):
      Returns:
      - `0uy` = Precondition holds (`OK`)
      - `1uy` = Match failed (`412 Precondition Failed`)
      - `2uy` = Not-match named current generation/metageneration (`304 Not Modified`) *)
let st_check_precond
  (exists_obj:bool)
  (cur_gen:U64.t)
  (cur_meta:U64.t)
  (has_gm:bool)
  (gm:U64.t)
  (has_mm:bool)
  (mm:U64.t)
  (has_gnm:bool)
  (gnm:U64.t)
  (has_mnm:bool)
  (mnm:U64.t)
  : (rc:U8.t{
      U8.v rc <= 2 /\
      ((not exists_obj) ==>
        ((rc == 0uy <==> ((not has_gm \/ U64.v gm == 0) /\ not has_mm /\ not has_gnm /\ not has_mnm)) /\
         (rc <> 0uy ==> rc == 1uy))) /\
      (exists_obj ==>
        ((has_gm /\ U64.v cur_gen <> U64.v gm) ==> rc == 1uy) /\
        ((not (has_gm /\ U64.v cur_gen <> U64.v gm) /\ has_mm /\ U64.v cur_meta <> U64.v mm) ==> rc == 1uy) /\
        ((not (has_gm /\ U64.v cur_gen <> U64.v gm) /\
          not (has_mm /\ U64.v cur_meta <> U64.v mm) /\
          ((has_gnm /\ U64.v cur_gen == U64.v gnm) \/ (has_mnm /\ U64.v cur_meta == U64.v mnm))) ==> rc == 2uy) /\
        ((not (has_gm /\ U64.v cur_gen <> U64.v gm) /\
          not (has_mm /\ U64.v cur_meta <> U64.v mm) /\
          not (has_gnm /\ U64.v cur_gen == U64.v gnm) /\
          not (has_mnm /\ U64.v cur_meta == U64.v mnm)) ==> rc == 0uy))})
  = if not exists_obj then
      if (not has_gm || gm = 0UL) && not has_mm && not has_gnm && not has_mnm then
        0uy
      else
        1uy
    else if has_gm && cur_gen <> gm then
      1uy
    else if has_mm && cur_meta <> mm then
      1uy
    else
      let gnm_hit = has_gnm && cur_gen = gnm in
      let mnm_hit = has_mnm && cur_meta = mnm in
      if gnm_hit || mnm_hit then
        2uy
      else
        0uy

(* 2. Pulse checked `/v0` Resumable Upload chunk append (`X-Goog-Upload-Offset`, `storage.rs:5360-5440`):
      - `0uy` = `OK` (`*out_new_received == received + chunk_len <= max_obj_bytes`)
      - `1uy` = `400 OffsetMismatch` (`offset <> received`)
      - `2uy` = `413 TooLarge` (`received + chunk_len > max_obj_bytes`) *)
fn st_resumable_chunk_step
  (received:U64.t)
  (offset:U64.t)
  (chunk_len:U64.t)
  (max_obj_bytes:U64.t)
  (out_new_received:R.ref U64.t)
  (#v0:Ghost.erased U64.t)
  requires R.pts_to out_new_received v0
  returns rc:U8.t
  ensures (
    exists* vf.
      R.pts_to out_new_received vf **
      pure (
        U8.v rc <= 2 /\
        (U64.v offset <> U64.v received ==> (rc == 1uy /\ U64.v vf == U64.v received)) /\
        ((U64.v offset == U64.v received /\ U64.v received + U64.v chunk_len > U64.v max_obj_bytes) ==>
          (rc == 2uy /\ U64.v vf == U64.v received)) /\
        ((U64.v offset == U64.v received /\ U64.v received + U64.v chunk_len <= U64.v max_obj_bytes) ==>
          (rc == 0uy /\ U64.v vf == U64.v received + U64.v chunk_len))
      )
  )
{
  if (offset <> received) {
    out_new_received := received;
    1uy
  } else if (U64.gt received max_obj_bytes || U64.gt chunk_len (U64.sub max_obj_bytes received)) {
    out_new_received := received;
    2uy
  } else {
    out_new_received := U64.add received chunk_len;
    0uy
  }
}

(* 3. Pulse checked GCS Resumable `Content-Range: bytes start-end/total` chunk step (`storage.rs:7650-7760`):
      - `0uy` = `OK` (`*out_new_received == end_off + 1 <= max_obj_bytes`, `*out_is_final == (has_total && end_off + 1 == total_size)`)
      - `1uy` = `400 InvalidRangeOrOffset`
      - `2uy` = `413 TooLarge` *)
fn st_gcs_range_step
  (received:U64.t)
  (start_off:U64.t)
  (end_off:U64.t)
  (body_len:U64.t)
  (has_total:bool)
  (total_size:U64.t)
  (max_obj_bytes:U64.t)
  (out_new_received:R.ref U64.t)
  (out_is_final:R.ref bool)
  (#vr0:Ghost.erased U64.t)
  (#vf0:Ghost.erased bool)
  requires R.pts_to out_new_received vr0 ** R.pts_to out_is_final vf0
  returns rc:U8.t
  ensures (
    exists* vr vf.
      R.pts_to out_new_received vr **
      R.pts_to out_is_final vf **
      pure (
        let shape_ok =
          U64.v body_len > 0 /\
          U64.v start_off == U64.v received /\
          U64.v end_off >= U64.v start_off /\
          U64.v end_off < 18446744073709551615 /\
          (U64.v end_off - U64.v start_off) + 1 == U64.v body_len /\
          (not has_total \/ U64.v end_off + 1 <= U64.v total_size) in
        let cap_ok =
          U64.v end_off + 1 <= U64.v max_obj_bytes /\
          (not has_total \/ U64.v total_size <= U64.v max_obj_bytes) in
        U8.v rc <= 2 /\
        ((not shape_ok) ==> (rc == 1uy /\ U64.v vr == U64.v received /\ vf == false)) /\
        ((shape_ok /\ not cap_ok) ==> (rc == 2uy /\ U64.v vr == U64.v received /\ vf == false)) /\
        ((shape_ok /\ cap_ok) ==>
          (rc == 0uy /\
           U64.v vr == U64.v end_off + 1 /\
           (vf <==> (has_total /\ U64.v vr == U64.v total_size))))
      )
  )
{
  if (body_len = 0UL ||
      start_off <> received ||
      U64.lt end_off start_off ||
      end_off = u64_max_lit ||
      U64.add (U64.sub end_off start_off) 1UL <> body_len) {
    out_new_received := received;
    out_is_final := false;
    1uy
  } else {
    let next_rec = U64.add end_off 1UL;
    if (has_total && U64.gt next_rec total_size) {
      out_new_received := received;
      out_is_final := false;
      1uy
    } else {
      let total_over = (has_total && U64.gt total_size max_obj_bytes);
      if (U64.gt next_rec max_obj_bytes || total_over) {
        out_new_received := received;
        out_is_final := false;
        2uy
      } else {
        out_new_received := next_rec;
        out_is_final := (has_total && next_rec = total_size);
        0uy
      }
    }
  }
}

(* 4. Pagination `maxResults` clamp (`1..=default_cap`, or `0UL` when caller explicitly passed `0`) *)
let st_clamp_page_max
  (has_param:bool)
  (param_val:U64.t)
  (default_cap:U64.t{U64.v default_cap >= 1 /\ U64.v default_cap <= 1000})
  : (r:U64.t{
      ((has_param /\ U64.v param_val == 0) ==> U64.v r == 0) /\
      ((not has_param) ==> U64.v r == U64.v default_cap) /\
      ((has_param /\ U64.v param_val > 0) ==>
        (U64.v r >= 1 /\ U64.v r <= U64.v default_cap /\
         (U64.v param_val <= U64.v default_cap ==> U64.v r == U64.v param_val) /\
         (U64.v param_val > U64.v default_cap ==> U64.v r == U64.v default_cap)))})
  = if not has_param then
      default_cap
    else if param_val = 0UL then
      0UL
    else if U64.lte param_val default_cap then // tmt:ignore[mach-cmp-boundary@17:lt] equivalent -- when param_val == default_cap, both branches return default_cap
      param_val
    else
      default_cap

(* 5. Single-use OOB code state transition (`state`: `1uy` = Issued, any other = Absent/Consumed):
      Returns:
      - `0uy` = Reject (`INVALID_OOB_CODE`: missing, already consumed, or wrong `requestType`)
      - `1uy` = Allow inspect-only (`resetPassword` without `newPassword`: keeps code `Issued`!)
      - `2uy` = Allow & consume (`Issued -> Consumed`, single-use guaranteed!) *)
let auth_oob_transition
  (state:U8.t)
  (inspect_only:bool)
  (expected_kind:U8.t)
  (actual_kind:U8.t)
  : (rc:U8.t{
      U8.v rc <= 2 /\
      ((state <> 1uy \/ actual_kind <> expected_kind) ==> rc == 0uy) /\
      ((state == 1uy /\ actual_kind == expected_kind /\ inspect_only) ==> rc == 1uy) /\
      ((state == 1uy /\ actual_kind == expected_kind /\ not inspect_only) ==> rc == 2uy)})
  = if state <> 1uy || actual_kind <> expected_kind then
      0uy
    else if inspect_only then
      1uy
    else
      2uy
