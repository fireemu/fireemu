#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
. scripts/verify-lib.sh

if [ -x /usr/bin/clang ]; then
  PATH="/usr/bin:$PATH"
  export PATH
fi

pal=${PAL_EXE:-$(command -v pal 2>/dev/null || echo "$HOME/.local/share/toolchains/pal/target/release/pal")}
pal_root=${PAL_ROOT:-"$HOME/.local/share/toolchains/pal"}
fstar=${FSTAR_EXE:-$(command -v fstar.exe 2>/dev/null || echo "$HOME/.local/bin/fstar.exe")}

if [ ! -x "$pal" ]; then
  echo "pal binary not found" >&2
  exit 1
fi
if [ ! -d "$pal_root/pulse" ]; then
  echo "PAL pulse library directory not found at $pal_root/pulse" >&2
  exit 1
fi

femu_verify_init pal build/pal-proof "$@"

INC="-Inative/runtime -Inative/base -Inative/codec -Inative/codec/generated -Inative/store -Inative/json -Inative/json/generated -Inative/crypto -Inative/crypto/generated -Inative/io -Inative/wire -Inative/wire/generated -Inative/re2 -Inative/re2/generated -Inative/cel -Inative/cel/generated -Inative/services -Inative/services/generated -Inative/functions -Inative/functions/generated -Inative/pubsub -Inative/rtdb -Inative/ui -Inative/hosting"
PAL_CPP="-DC2PULSE -DFEMU_SCALAR_SCANS"
FSTAR_FLAGS="--report_assumes error --z3rlimit 40 --warn_error -241-247-271-288"

# ツール識別子: palバイナリ、PALのPulseサポートライブラリ、F*の版。
TOOL_ID=$(
  {
    cat "$pal" scripts/check-pal-diagnostics.py
    find "$pal_root/pulse" -type f \( -name '*.fst' -o -name '*.fsti' \) -print | LC_ALL=C sort | while IFS= read -r f; do
      echo "$f"
      cat "$f"
    done
    "$fstar" --version 2>/dev/null || true
  } | femu_sha256_stdin
)

KERNEL_TOTAL=0

run_kernel() {
  label=$1
  shift 1
  out="$FEMU_SCRATCH/$label"
  # --no-cache のときは既存の .checked も使わず、空のディレクトリから検証し直す。
  mod_cache="$FEMU_CACHE_DIR/fstar_$label"
  if [ "$FEMU_NO_CACHE" = "1" ]; then
    mod_cache="$FEMU_SCRATCH/checked_$label"
  fi
  mkdir -p "$mod_cache"
  # F* checks only the modules named on its command line and loads their dependencies unchecked. The plan
  # (`check-pal-diagnostics.py --plan`) lists every generated module the kernels depend on, in F*'s order, apart from
  # callees' interfaces that another registered kernel proves; they are checked here first.
  while IFS= read -r module; do
    # shellcheck disable=SC2086
    "$fstar" $FSTAR_FLAGS --include "$pal_root/pulse" --include "$out" \
      --cache_checked_modules --cache_dir "$mod_cache" "$out/$module"
  done < "$out/.dependencies"
  for fn in "$@"; do
    verified=0
    for fst in "$out/Func_${fn}.fst" "$out/FuncImpl_${fn}.fst"; do
      if [ -f "$fst" ]; then
        # shellcheck disable=SC2086
        "$fstar" $FSTAR_FLAGS --include "$pal_root/pulse" --include "$out" \
          --cache_checked_modules --cache_dir "$mod_cache" "$fst"
        verified=1
      fi
    done
    if [ "$verified" -eq 0 ]; then
      echo "[pal] ERROR: no generated .fst found for function '$fn' in $out" >&2
      /bin/ls -la "$out" >&2
      return 1
    fi
  done
  echo "pal-summary: $# kernels"
}

# verify_kernel <label> <src> <fn...>: 翻訳単位ごとに1ジョブ。
# c2pulse変換は数十ミリ秒なので毎回ここで実行し、生成されたPulseモジュールの内容をキャッシュキーにする。
# 同じ翻訳単位のカーネル以外の部分（サービス実装など）を変えてもキーは変わらない。
# F*の .checked はモジュール別の --cache_dir に置き、並列ジョブが同じファイルを書き合わないようにする。
verify_kernel() {
  label=$1
  src=$2
  shift 2
  KERNEL_TOTAL=$((KERNEL_TOTAL + $#))
  out="$FEMU_SCRATCH/$label"
  mkdir -p "$out"
  only_args=""
  for fn in "$@"; do
    only_args="$only_args --only-function $fn"
  done
  # shellcheck disable=SC2086
  "$pal" -q --portable $INC $PAL_CPP $only_args "$src" -o "$out"
  # A hand-written _include_pulse module may not take a name PAL gives its own modules, whose shape the plan trusts.
  # Read the names after the preprocessor, as PAL reads them: no macro, continuation or concatenation hides one.
  # shellcheck disable=SC2086
  clang -E -P $INC $PAL_CPP "$src" > "$out/.preprocessed"
  python3 -I scripts/check-pal-diagnostics.py --include-names "$src" < "$out/.preprocessed"
  # PAL can exit successfully even when a contract was dropped or a body was replaced.
  python3 -I scripts/check-pal-diagnostics.py "$out" "$@"
  if [ "$label" = femu_utf8 ]; then
    cp proof/fstar/Utf16.fst "$out/"
    "$fstar" --report_assumes error "$out/Utf16.fst"
  fi
  printf '%s\t%s\t%s\n' "$label" "$src" "$*" >> "$FEMU_SCRATCH/kernels.tsv"
}

# schedule_kernels: once every kernel is translated, plan what each may depend on (it needs all the translations, to
# find the kernel that proves a callee's contract), then schedule one job per translation unit. The cache key is the
# generated Pulse modules with the plan: what is checked first and which kernels vouch for the callees, so removing
# or changing a callee's registration reruns its callers.
schedule_kernels() {
  dependency_cache="$FEMU_CACHE_DIR/dependencies"
  if [ "$FEMU_NO_CACHE" = "1" ]; then
    dependency_cache="$FEMU_SCRATCH/dependencies"
  fi
  python3 -I scripts/check-pal-diagnostics.py --plan "$FEMU_SCRATCH" "$fstar" "$pal_root/pulse" "$dependency_cache" "$FEMU_JOBS"
  while IFS="$(printf '\t')" read -r label src fns; do
    out="$FEMU_SCRATCH/$label"
    digest=$(
      {
        printf 'tool=%s\nflags=%s\ncpp=%s\nlabel=%s\nsrc=%s\nfns=%s\n' "$TOOL_ID" "$FSTAR_FLAGS" "$PAL_CPP" "$label" "$src" "$fns"
        for fst in "$out"/*.fst "$out"/*.fsti "$out/.dependencies" "$out/.trust"; do
          [ -f "$fst" ] || continue
          basename "$fst"
          cat "$fst"
        done
      } | femu_sha256_stdin
    )
    # shellcheck disable=SC2086
    femu_schedule "$label" "$digest" run_kernel "$label" $fns
  done < "$FEMU_SCRATCH/kernels.tsv"
}

FEMU_SUMMARY_RE='^pal-summary:'
# femu-registry-begin: この行から femu-registry-end までは検証項目の登録だけ。各項目のキャッシュキーが自分の引数と入力を含むので、スクリプトIDからは外す（項目を1つ足しても他の項目の証跡は使える）。

verify_kernel "femu_wire_scalar" "native/wire/femu_wire.c" ascii_tolower host_hexdig host_reg_char is_tchar hex_digit_value hex_val http1_skip_ows http1_token_end wire_append_10 wire_append_16 wire_delimiter ipv6_group_end ipv4_append percent_pair
verify_kernel "femu_ps_pb_wire_scalar" "native/pubsub/femu_ps_pb_wire.c" kind_is_varint kind_wire card_is_list kind_is_bytes kind_is_number kind_is_message pb_field_end
verify_kernel "femu_json_esf_scalar" "native/json/femu_json_esf.c" fs_js_is_alnum
verify_kernel "femu_json_scalar" "native/json/femu_json.c" map_escape_status scan_json_plain_run
verify_kernel "femu_unicode_scalar" "native/base/femu_unicode.h" fu_ignore fu_line fu_letter fu_mid fu_group
verify_kernel "femu_order_key_scalar" "native/codec/femu_order_key.c" map_wire_status raw_f64_is_nan stuff_byte
verify_kernel "femu_crypto_scalar" "native/crypto/femu_crypto.c" sha1_rotl32
verify_kernel "femu_pwhash_scalar" "native/crypto/femu_pwhash_scan.h" pw_rotr64 pw_rotl32 pw_base64_value
verify_kernel "femu_re2_scalar" "native/re2/femu_re2.c" is_ascii_punct_cp re2_is_pair posix_contains_ascii re2_class_ascii_item
verify_kernel "femu_re2_search" "native/re2/femu_re2.c" uni_in uni_fold_next
verify_kernel "femu_re2_utf8" "native/re2/femu_re2.c" decode_utf8_cp encode_utf8_cp re2_lone_unit_at
verify_kernel "femu_re2_escape" "native/re2/femu_re2.c" parse_hex_digit re2_hex_step re2_scalar re2_octal_step re2_digits_end
verify_kernel "femu_re2_parser" "native/re2/femu_re2.c" re2_repeat_step re2_posix_name_end
verify_kernel "femu_serde_position" "native/json/femu_serde_position.h" femu_serde_peek_position
verify_kernel "femu_json_esf" "native/json/femu_json_esf.c" femu_json_esf_caret_begin femu_json_esf_hex_nibble femu_json_esf_bare_letter femu_json_esf_digit femu_json_esf_frontend_ws femu_json_esf_caret_end femu_json_esf_invalid_utf8_prefix
verify_kernel "femu_stream_initial" "native/io/femu_product_port.c" \
  femu_stream_initial_next femu_stream_initial_trailer femu_stream_initial_fits femu_h2_can_pull femu_write_wait_for_end femu_write_attach_terminal femu_write_poll_buffered_end

verify_kernel "femu_stream_keepalive" "native/io/femu_product_port.c" \
  femu_stream_keepalive_due femu_stream_keepalive_mark femu_stream_keepalive_admit

verify_kernel "femu_remote_config" "native/services/femu_remote_config.h" femu_rc_slot femu_rc_hex_append

verify_kernel "femu_http_drain" "native/io/femu_server.c" \
  femu_http_drain_take femu_defer_control_request

verify_kernel "femu_wc_listen_policy" "native/services/femu_fs_webchannel.c" femu_wc_backchannel_cursor femu_wc_continue
verify_kernel "femu_cel_diagnostic" "native/cel/femu_cel.h" femu_cel_primary_is_semicolon femu_cel_function_start
verify_kernel "femu_fs_rest_json_syntax" "native/services/femu_fs_rest_json_syntax.h" \
  femu_fs_json_bare_letter femu_fs_json_digit femu_fs_json_frontend_ws femu_fs_json_missing_first_colon femu_fs_json_caret_start femu_fs_json_caret_end femu_fs_json_invalid_utf8_prefix
verify_kernel "femu_fs_rest_transaction" "native/services/femu_services.c" femu_fs_rest_selectors_conflict femu_fs_rest_cancel_owned
verify_kernel "femu_rtdb_root" "native/rtdb/femu_rtdb_root.h" femu_rtdb_root_key_fits
verify_kernel "femu_cli_reload" "tools/femu_cli_reload.h" femu_reload_delay femu_reload_warn femu_reload_stable
verify_kernel "femu_wc_document_resume_policy" "native/services/femu_services.c" femu_wc_resume_action
verify_kernel "femu_wc_resume" "native/services/femu_fs_webchannel_server.c" \
  femu_wc_resume_next_slot

# 1. femu_arena.{h,c} (6 kernels)
verify_kernel "femu_arena" "native/base/femu_arena.c" \
  femu_align_up_u64 femu_arena_next_chunk_cap femu_ckpt_keep_on_rollback femu_ckpt_keep_on_rebaseline femu_arena_zero_range \
  femu_arena_blocks_next_cap

# 2. femu_slice.h + femu_utf8.c
verify_kernel "femu_utf8" "native/base/femu_utf8.c" \
  femu_utf8_step femu_utf8_validate femu_utf8_count_utf16_units femu_utf8_utf16_units femu_is_dunder_reserved \
  femu_utf8_control_byte femu_utf8_c1_pair femu_utf8_has_control femu_utf8_has_byte femu_kebab_byte femu_kebab_id \
  femu_bytes_at femu_bytes_find femu_path_segments_next

# 3. femu_order_key.{h,c} (6 kernels)
verify_kernel "femu_order_key" "native/codec/femu_order_key.c" \
  femu_f64_order_bits femu_write_be64 femu_write_be16 femu_escaped_bytes_bound femu_checked_add_u64 femu_checked_vector_key_bytes

# 4. femu_cow_btree.{h,c} (3 kernels)
verify_kernel "femu_cow_btree" "native/store/femu_cow_btree.c" \
  femu_btree_key_prefix_be64 femu_btree_is_valid_snap_name femu_btree_prefix_lower_bound

# 5. femu_json.{h,c} (4 kernels)
verify_kernel "femu_json" "native/json/femu_json.c" \
  femu_json_is_ws femu_json_utf8_scalar_len femu_json_skip_ws femu_json_decimal_append

# 6. femu_crypto.{h,c} (6 kernels)
verify_kernel "femu_crypto" "native/crypto/femu_crypto.c" \
  femu_b64url_encoded_len femu_b64url_decoded_len femu_sha256_rotr32 femu_crc32c_byte_sw rsa_quarter

# 7. femu_clock.{h,c} (5 kernels)
verify_kernel "femu_clock" "native/io/femu_clock.c" \
  femu_i128_cmp_limbs femu_u128_checked_add_limbs femu_is_leap_year_u32 femu_days_in_month_u32 femu_valid_rfc3339_fields femu_clock_extended_target clock_pair

# 8. femu_event_loop.{h,c} (1 kernel)
verify_kernel "femu_event_loop" "native/io/femu_event_loop.c" \
  femu_ev_mask_is_valid

# 9. femu_wire.{h,c} (5 kernels)
verify_kernel "femu_wire" "native/wire/femu_wire.c" \
  femu_wire_has_strict_ctl femu_wire_has_header_ctl femu_wire_is_h2_preface24 femu_h2_write_frame_header femu_grpc_write_frame_header

verify_kernel "femu_storage_http_budget" "native/io/femu_server.c" femu_storage_http_budget_target
verify_kernel "femu_http1_unsupported" "native/wire/femu_wire.c" femu_http1_unsupported_coding femu_http1_host_slot
verify_kernel "femu_storage_chunk_progress" "native/wire/femu_wire.c" femu_http1_chunked_payload_progress

verify_kernel "femu_wire_unary_metadata" "native/wire/femu_wire.c" \
  femu_grpc_unary_metadata_cap femu_grpc_unary_add_metadata

verify_kernel "femu_grpc_read_nanos" "native/wire/femu_wire.c" femu_grpc_read_nanos_class

verify_kernel "femu_config_release_number" "native/io/femu_config.c" femu_config_release_number femu_config_zone_input femu_config_scheduler_refusal

# 10. femu_re2.{h,c} (6 kernels)
verify_kernel "femu_re2" "native/re2/femu_re2.c" \
  femu_re2_bitset256_test femu_re2_bitset256_set femu_re2_repeat_bounds_valid femu_re2_can_emit_states femu_re2_bitset256_invert femu_re2_digit_fits

# 11. femu_cel.{h,c} (7 kernels)
verify_kernel "femu_cel" "native/cel/femu_cel.c" \
  femu_cel_count_hit femu_cel_budget_charge femu_cel_i64_div_safe femu_cel_i64_neg_safe femu_cel_rules_limits_valid femu_cel_stack_can_push femu_cel_step_kleene_binop

# Pipeline scan-order path suffix bounds.
verify_kernel "femu_fs_index_charge" "native/services/femu_fs_index_charge.h" femu_fs_charge_add femu_fs_charge_mul femu_fs_entry_limit femu_fs_indexed_value_bytes femu_fs_entry_bytes femu_fs_usage_add femu_fs_usage_finish femu_fs_commit_charge femu_fs_route_sums_commit_charges femu_fs_delete_threshold femu_fs_delete_charge
verify_kernel "femu_fs_document_name" "native/services/femu_fs_document_name.h" femu_fs_document_name_quotable femu_fs_document_segment_is_collection femu_fs_document_root_slash
verify_kernel "femu_fs_batch_write" "native/services/femu_fs_batch_write.h" femu_fs_batch_zone_missing
verify_kernel "femu_fs_map_key_policy" "native/codec/femu_map_key_policy.h" femu_fs_map_key_case
verify_kernel "femu_fs_query_cardinality" "native/services/femu_fs_query_cardinality.h" femu_fs_query_cardinality_error
verify_kernel "femu_fs_rest_mask" "native/services/femu_fs_rest_mask.h" femu_fs_rest_mask_length_allowed femu_fs_field_control_byte
verify_kernel "femu_fs_rest_write_shape" "native/services/femu_fs_rest_write_shape.h" femu_fs_rest_oneof_count femu_fs_value_member_present
verify_kernel "femu_fs_rest_precondition" "native/services/femu_fs_rest_precondition.h" femu_fs_rest_precondition_kind
verify_kernel "femu_fs_json_container" "native/services/femu_fs_json_container.h" femu_fs_json_container_keys
verify_kernel "femu_fs_reference_diagnostic" "native/services/femu_fs_reference_diagnostic.h" femu_fs_reference_error_kind
verify_kernel "femu_fs_sum" "native/services/femu_fs_sum_pal.h" femu_fs_sum_add femu_fs_sum_fits_i64
verify_kernel "femu_storage_glob_cursor" "native/services/femu_storage_glob_cursor.h" femu_storage_glob_cursor
verify_kernel "femu_storage_mpu" "native/services/femu_storage_mpu_pal.h" femu_mpu_number femu_mpu_follows
verify_kernel "femu_storage_marker" "native/services/femu_storage_marker_pal.h" femu_storage_marker_resume femu_storage_marker_span femu_storage_marker_slot
verify_kernel "femu_fs_create_bytes" "native/services/femu_fs_create_bytes.h" femu_fs_create_bytes_step
verify_kernel "femu_fs_create_collection" "native/services/femu_fs_create_collection_path.h" femu_fs_create_collection_slash_eligible
verify_kernel "femu_pipeline" "native/services/femu_pipeline_pal.c" femu_pipeline_boundary femu_pipeline_last_segment femu_pipeline_batch_cut femu_pipeline_sat_add femu_pipeline_plain_name femu_pipeline_rows_fit femu_pipeline_week_offset

# 12. femu_tx_pal.h + femu_storage_pal.h + femu_services.c (12 kernels)
verify_kernel "femu_services" "native/services/femu_services.c" \
  femu_tx_pack_u64_be femu_tx_unpack_u64_be femu_agg_is_zero_count femu_agg_clamp_up_to femu_find_nearest_valid_limit femu_tx_incarnation_matches \
  femu_storage_boundary_len_valid femu_storage_rules_list_version_ok femu_storage_fb_prefix_valid femu_storage_next_metageneration femu_auth_query_slice_window \
  femu_storage_first_unfolded_index femu_storage_patch_blank_position femu_storage_replay_prefix

verify_kernel "femu_auth_phone_digits" "native/services/femu_services.c" femu_auth_phone_digits

verify_kernel "femu_storage_hex" "native/services/femu_storage_xml.c" femu_storage_hex_matches
verify_kernel "femu_storage_targets" "native/services/femu_services.c" femu_storage_target_midpoint femu_storage_bucket_char
verify_kernel "femu_storage_spill_bounds" "native/services/femu_services.c" \
  femu_storage_spill_range_ok femu_storage_spill_budget_admits

# 13. femu_functions_pal.h + femu_functions.c (6 kernels)
verify_kernel "femu_functions_storage_endpoint" "native/functions/femu_functions_runtime.c" femu_fn_worker_storage_port
verify_kernel "femu_functions_schedule_order" "native/functions/femu_functions_runtime.c" femu_fn_schedule_chunk femu_fn_schedule_before femu_fn_schedule_pick
verify_kernel "femu_functions_activity" "native/functions/femu_functions_activity.h" femu_fn_outbox_event_count
verify_kernel "femu_functions" "native/functions/femu_functions.c" \
  femu_fn_outbox_can_admit femu_fn_is_doc_pattern_arity femu_fn_dotenv_user_key_shaped femu_fn_dotenv_space_width femu_fn_blocking_claims_size_ok femu_fn_ring_slot_index

verify_kernel "femu_logging" "native/services/femu_logging_emulator.c" log_control log_first

# 14. femu_ws.{h,c} (2 kernels)
verify_kernel "femu_ws" "native/wire/femu_ws.c" \
  femu_ws_unmask femu_ws_encode_header

# 15. femu_ps_name.{h,c} + femu_ps_filter.{h,c} + femu_ps_label.{h,c}: Pub/Sub ID shape, filter lexer classes, range lookup (7 kernels)
verify_kernel "femu_ps_name" "native/pubsub/femu_ps_name.c" \
  femu_ps_is_id_byte femu_ps_id_shape
verify_kernel "femu_ps_filter" "native/pubsub/femu_ps_filter.c" \
  femu_ps_filter_is_ident_start femu_ps_filter_is_ident_byte femu_ps_filter_is_space femu_ps_filter_ident_end
verify_kernel "femu_ps_label" "native/pubsub/femu_ps_label.c" \
  femu_ps_ranges_contain

# 15b. femu_ps_pb_wire.{h,c} + femu_ps_pb_resource.{h,c}: protobuf key split, varint length and writer, length check, int32 narrowing, time split and duration/deadline ranges and byte capacity (9 kernels)
verify_kernel "femu_pb_diag" "native/codec/femu_pb_diag.c" femu_pb_wire_matches
verify_kernel "femu_ps_pb_wire" "native/pubsub/femu_ps_pb_wire.c" \
  femu_ps_pb_key_split femu_ps_pb_varint_len femu_ps_pb_varint_put femu_ps_pb_len_fits femu_ps_pb_int32_from_varint rust_byte_capacity
verify_kernel "femu_ps_pb_resource" "native/pubsub/femu_ps_pb_resource.c" \
  femu_ps_pb_time_from_nanos femu_ps_pb_duration_is_canonical femu_ps_pb_strict_ack_deadline_ok

# 15c. femu_ps_registry.{h,c} + femu_ps_pb_delivery.{h,c}: page size and window, duration order and bounds, policy counters, base64 alphabets, stream lease and deadline ranges and snapshot accounting (13 kernels)
verify_kernel "femu_ps_registry" "native/pubsub/femu_ps_registry.c" \
  femu_ps_page_size_ok femu_ps_page_limit femu_ps_page_end femu_ps_duration_cmp femu_ps_retention_in_bounds femu_ps_backoff_in_bounds \
  femu_ps_policy_next_incarnation femu_ps_policy_next_revision femu_ps_base64_char scope_bytes_add femu_ps_reset_action
verify_kernel "femu_ps_pb_delivery" "native/pubsub/femu_ps_pb_delivery.c" \
  femu_ps_pb_stream_lease_seconds femu_ps_pb_ack_deadline_admitted femu_ps_pb_base64url_value femu_ps_b64url_digit duration_of femu_ps_ack_token_encode

# 15d. femu_ps_snapshot.{h,c}: the reference's string and snapshot reference estimates, the 64 MiB budget (3 kernels)
verify_kernel "femu_ps_snapshot" "native/pubsub/femu_ps_snapshot.c" \
  femu_ps_snapshot_string_bytes femu_ps_snapshot_reference_bytes femu_ps_snapshot_budget_fits sat_add sat_sub

# 15d. femu_ps_clock.{h,c} + femu_ps_delivery.{h,c}: saturating time arithmetic, backoff doubling and its step bound, retention lapse, delivery clock offset, ack id generator step, retention room, ack index capacity, constant-time compare (12 kernels)
verify_kernel "femu_ps_clock" "native/pubsub/femu_ps_clock.c" \
  femu_ps_time_add femu_ps_time_sub femu_ps_seconds_to_nanos femu_ps_backoff_double femu_ps_backoff_steps femu_ps_retention_lapsed \
  femu_ps_clock_offset_add femu_ps_clock_delivery_at
verify_kernel "femu_ps_delivery" "native/pubsub/femu_ps_delivery.c" \
  femu_ps_splitmix_next_state femu_ps_retention_fits femu_ps_index_capacity femu_ps_ct_equal
verify_kernel "femu_ps_rest_unsigned" "native/pubsub/femu_ps_rest.c" femu_ps_rest_unsigned_fits
verify_kernel "femu_ps_clock_poll" "native/pubsub/femu_ps_clock_poll.h" femu_ps_clock_poll_due
# 15e. femu_ps_dead_letter.{h,c}: the attempt limit, the fraction digits of the strict publish-time attribute, the project number check (3 kernels)
verify_kernel "femu_ps_dead_letter" "native/pubsub/femu_ps_dead_letter.c" \
  femu_ps_dead_letter_exhausted femu_ps_fraction_digits femu_ps_project_number_ok

# 15. Realtime Database: femu_rtdb_key, femu_rtdb_path (+ femu_rtdb_limits.h), femu_rtdb_push_id (10 kernels)
INC="$INC -Inative/rtdb"
verify_kernel "femu_rtdb_regex_optional" "native/rtdb/femu_rtdb_rules_regex.c" femu_rtdb_rules_regex_optional_subsets femu_rtdb_rules_regex_finite_subsets femu_rtdb_rules_regex_run_target femu_rtdb_rules_regex_run_aligned femu_rtdb_rules_regex_tail_source femu_rtdb_regex_contains
verify_kernel "femu_rtdb_key" "native/rtdb/femu_rtdb_key.c" \
  femu_rtdb_key_byte_forbidden femu_rtdb_key_find_forbidden femu_rtdb_key_int_value femu_rtdb_int_key_cmp femu_rtdb_utf16_rank decode_at char_start order_at femu_rtdb_utf16_cmp
verify_kernel "femu_rtdb_path" "native/rtdb/femu_rtdb_path.c" \
  femu_rtdb_path_joined_bytes femu_rtdb_within_limit femu_rtdb_path_suffix_offset
verify_kernel "femu_rtdb_push_id" "native/rtdb/femu_rtdb_push_id.c" \
  femu_rtdb_push_id_increment_random femu_rtdb_push_id_stamp_digits
# 16. Realtime Database tree keys: femu_rtdb_tree (4 kernels)
verify_kernel "femu_rtdb_tree" "native/rtdb/femu_rtdb_tree.c" \
  femu_rtdb_tree_lead_encode femu_rtdb_tree_lead_decode femu_rtdb_tree_int_bias femu_rtdb_tree_key_bound
# 17. Realtime Database node hashes and queries: femu_rtdb_hash, femu_rtdb_query (7 kernels)
verify_kernel "femu_rtdb_hash" "native/rtdb/femu_rtdb_hash.c" \
  femu_rtdb_hash_hex_char femu_rtdb_hash_b64_char
verify_kernel "femu_rtdb_query" "native/rtdb/femu_rtdb_query.c" \
  femu_rtdb_rank_cmp femu_rtdb_order_then femu_rtdb_bound_key_tie femu_rtdb_bound_admits key_prefix_complete
# 17. Realtime Database JSON: Java double layout and member union (3 kernels)
verify_kernel "femu_rtdb_json" "native/rtdb/femu_rtdb_json.c" \
  femu_rtdb_java_double_is_plain femu_rtdb_java_double_length femu_rtdb_union_width

# 18. Realtime Database REST: namespace names, percent escapes, timeouts, limits, access without rules (6 kernels)
verify_kernel "femu_rtdb_namespace" "native/rtdb/femu_rtdb_namespace.c" \
  femu_rtdb_namespace_byte_ok
verify_kernel "femu_rtdb_request" "native/rtdb/femu_rtdb_request.c" \
  femu_rtdb_percent_value femu_rtdb_timeout_class femu_rtdb_limit_clamp param_count_step
verify_kernel "femu_rtdb_ws" "native/rtdb/femu_rtdb_ws.h" femu_rtdb_ws_fits
verify_kernel "femu_rtdb_lp" "native/rtdb/femu_rtdb_lp.h" femu_rtdb_lp_fits
verify_kernel "femu_rtdb_rest" "native/rtdb/femu_rtdb_rest.c" \
  femu_rtdb_access_allowed femu_rtdb_access_administers
# 19. Realtime Database rules reader: UTF-16 widths, columns, escapes (4 kernels)
verify_kernel "femu_rtdb_rules_file" "native/rtdb/femu_rtdb_rules_file.c" \
  femu_rtdb_rules_utf16_len femu_rtdb_rules_column_advance femu_rtdb_rules_surrogate_pair femu_rtdb_rules_hex_value

# 19. Realtime Database regular-expression admission, the second implementation the tests hold the product against: femu_rtdb_regex_admission (3 kernels)
verify_kernel "femu_rtdb_regex_admission" "test/rtdb12b/femu_rtdb_regex_admission.c" \
  femu_rtdb_regex_guard_exceeded femu_rtdb_regex_count_push femu_rtdb_regex_adjacent

# RTDB rule evaluation: work and coverage budgets (2 kernels)
verify_kernel "femu_rtdb_rules_eval" "native/rtdb/femu_rtdb_rules_eval.c" femu_rtdb_rules_charge_fits femu_rtdb_coverage_fits

# Bounded certificate text for strict inbound SAML provider configuration.
verify_kernel "femu_auth_saml_config" "native/services/femu_auth_saml_config.c" saml_certificate_text_ok

# Bounded space accounting for stored OIDC refresh sessions.
verify_kernel "femu_auth_mfa_import_display" "native/services/femu_auth_mfa_import_display.h" femu_auth_mfa_import_error
verify_kernel "femu_ui_selection" "native/ui/femu_ui_selection.h" femu_ui_service_port femu_ui_auth_uses_control femu_ui_database_method
verify_kernel "femu_hosting_policy" "native/hosting/femu_hosting_policy.h" femu_hosting_redirect femu_hosting_copy_failed
verify_kernel "femu_fs_override_policy" "native/services/femu_fs_override_policy.h" femu_fs_override_missing_mode
verify_kernel "femu_hub_policy" "native/io/femu_hub_policy.h" femu_hub_best_effort femu_hub_requires_token femu_hub_trusted_directory femu_hub_acl_entry_allowed
verify_kernel "femu_ui_index" "native/ui/femu_ui_index.h" femu_ui_use_config_index
verify_kernel "femu_ui_bytes" "native/ui/femu_ui_bytes.h" femu_ui_hex_value femu_ui_alnum femu_ui_has_control_byte femu_ui_token_valid femu_ui_ps_id femu_ui_header_value femu_ui_target_safe femu_ui_db_name
verify_kernel "femu_ui_scan" "native/ui/femu_ui_scan.h" femu_ui_find_byte femu_ui_token_start femu_ui_trim_end femu_ui_host_bytes femu_ui_decode_byte
verify_kernel "femu_ui_labels" "native/ui/femu_ui_labels.h" femu_ui_reason femu_ui_appcheck_mode femu_ui_bucket_setting femu_ui_missing_indexes femu_ui_console_limit
verify_kernel "femu_ui_console" "native/ui/femu_ui_console.h" femu_ui_alert_byte femu_ui_target_byte femu_ui_inline_bytes
verify_kernel "femu_storage_copy_empty" "native/services/femu_storage_copy_empty.h" femu_storage_empty_header
verify_kernel "femu_storage_optional_text" "native/services/femu_storage_optional_text.h" femu_storage_optional_text
verify_kernel "femu_fn_subscription" "native/functions/femu_fn_subscription.h" femu_fn_subscription_generation
verify_kernel "femu_ps_provision" "native/pubsub/femu_ps_provision.h" femu_ps_provision_action
verify_kernel "femu_ps_schedule" "native/pubsub/femu_ps_schedule.h" femu_ps_schedule_resources
verify_kernel "femu_ps_schedule_id" "native/pubsub/femu_ps_schedule_id.h" femu_ps_schedule_next
verify_kernel "femu_ps_event_bridge" "native/pubsub/femu_ps_event_bridge.h" femu_ps_stage_events femu_ps_event_metadata
verify_kernel "femu_fn_event_format" "native/functions/femu_fn_event_format.h" femu_fn_event_binary
verify_kernel "femu_fs_segment" "native/services/femu_fs_segment.h" femu_fs_segment_escape
verify_kernel "femu_wc_target_order" "native/services/femu_wc_target_order.h" femu_wc_insert_target femu_wc_refresh_boundary
verify_kernel "femu_stream_epoch" "native/services/femu_stream_epoch.h" femu_listen_skip_refresh femu_tx_replaced femu_listen_is_end_user_grpc
verify_kernel "femu_functions_zone" "native/functions/femu_functions.h" femu_fn_schedule_default_pacific
verify_kernel "femu_fn_schedule_limits" "native/functions/femu_fn_schedule_limits.h" femu_fn_schedule_refusal
verify_kernel "femu_fn_schedule_retry" "native/functions/femu_fn_schedule_retry.h" femu_fn_schedule_millis femu_fn_schedule_attempts femu_fn_schedule_extend
verify_kernel "femu_fs_aggregation_order" "native/services/femu_fs_aggregation_order.h" femu_fs_fold_scan_order femu_fs_path_byte_less femu_fs_aggregate_cursor_fits
verify_kernel "femu_functions_task_run_now" "native/functions/femu_functions_pal.h" femu_fn_choose_python femu_python_clock_supported femu_fn_task_can_release femu_fn_task_waits_for_schedule
verify_kernel "femu_functions_task_lookup" "native/functions/femu_functions_task_lookup.h" femu_fn_task_leaf_offset femu_fn_task_queue_end femu_fn_task_key_size
verify_kernel "femu_functions_task_route" "native/functions/femu_functions_task_route.h" femu_fn_task_run_name_size
verify_kernel "femu_functions_control_view" "native/functions/femu_functions_control_view.h" femu_fn_control_matches
verify_kernel "femu_auth_email_case" "native/services/femu_auth_email_case.h" femu_auth_email_capacity femu_auth_email_bound femu_auth_email_context femu_auth_email_final_sigma
verify_kernel "femu_fn_selected_hosts" "native/functions/femu_functions_runtime.c" femu_fn_worker_keep_dotenv_host
verify_kernel "femu_project_selection" "native/io/femu_project_selection.h" femu_project_source femu_project_fits femu_project_file_action
verify_kernel "femu_wc_target_capacity" "native/services/femu_wc_target_capacity.h" femu_wc_next_target_capacity femu_wc_target_width_fits
verify_kernel "femu_listen_backlog" "native/io/femu_listen_backlog.h" femu_listen_block_full femu_listen_record_fits femu_listen_defer_refresh
verify_kernel "femu_listen_ids" "native/services/femu_listen_ids.h" femu_listen_first_gap femu_listen_admission
verify_kernel "femu_listen_query" "native/services/femu_listen_query.h" femu_listen_query_scope
verify_kernel "femu_listen_filter" "native/services/femu_listen_filter.h" femu_listen_filter_operator femu_listen_unary_operator femu_rest_unary_member femu_rest_enum_upper
verify_kernel "femu_auth_query" "native/services/femu_auth_query.h" femu_auth_query_mode
verify_kernel "femu_auth_artifact_defaults" "native/services/femu_auth_artifact_defaults.h" femu_auth_artifact_since femu_auth_artifact_after_creation femu_auth_attributes_input femu_auth_attributes_name femu_auth_attributes_original femu_auth_attributes_parse
verify_kernel "femu_auth_artifact_providers" "native/services/femu_auth_artifact_providers.h" femu_auth_artifact_provider
verify_kernel "femu_auth_settings" "native/services/femu_auth_settings_pal.h" femu_auth_settings_envelope femu_auth_settings_members
verify_kernel "femu_fn_clock" "native/functions/femu_fn_clock.h" femu_fn_clock_outbox_ms
verify_kernel "femu_calendar_duration" "native/io/femu_calendar_duration.h" femu_calendar_digit_fits femu_calendar_clamp_day femu_calendar_next_month femu_calendar_can_rewind femu_clock_delta_unit femu_calendar_outcome
verify_kernel "femu_auth_totp" "native/io/femu_auth_totp.h" femu_auth_totp_digits_ok femu_auth_totp_window_ok
verify_kernel "femu_firestore_location" "native/io/femu_firestore_location.h" femu_firestore_location_cp_ok
verify_kernel "femu_fs_query_limits" "native/services/femu_fs_query_limits.h" femu_fs_query_limit_refuses femu_fs_query_not_in_ok femu_fs_query_inequality_ok femu_fs_query_components_ok femu_fs_sat_add_u64 femu_fs_sat_mul_u64 femu_fs_dnf_and_comps
verify_kernel "femu_auth_quota" "native/io/femu_auth_quota.h" femu_auth_quota_per_hour_ok femu_auth_quota_buckets_ok femu_auth_quota_int64_digit_ok femu_auth_quota_duration_fits_i128
verify_kernel "femu_auth_signup_quota" "native/services/femu_auth_signup_quota.h" femu_auth_quota_decision femu_auth_quota_bucket_has_room femu_auth_quota_peer_byte_ok femu_auth_quota_sat_inc
verify_kernel "femu_auth_blocking" "native/io/femu_auth_blocking.h" femu_auth_blocking_forward_ok femu_auth_blocking_token_allowed
verify_kernel "femu_auth_overrides" "native/io/femu_auth_overrides.h" femu_auth_override_id_byte_ok femu_auth_override_config_nonempty femu_auth_override_duplicates_root femu_auth_pw_override_ambiguous
verify_kernel "femu_auth_tenant_seed" "native/io/femu_auth_tenant_seed.h" femu_auth_tenant_readable_id_len_ok femu_auth_tenant_readable_id_first_ok femu_auth_tenant_readable_id_byte_ok femu_auth_tenant_gen_suffix_byte_ok femu_auth_tenant_ascii_lower femu_auth_tenants_allow_ok
verify_kernel "femu_auth_provider_seeds" "native/io/femu_auth_provider_seeds.h" femu_auth_provider_name_byte_ok femu_auth_provider_seed_kind_ok femu_auth_provider_seed_present
verify_kernel "femu_config_number" "native/io/femu_config_number.h" femu_config_number_issue
verify_kernel "cli_toml_number" "native/io/femu_toml_number.h" femu_toml_digit femu_toml_digits_end femu_toml_append
verify_kernel "femu_toml_text" "native/io/femu_toml_text.h" femu_toml_quote_content femu_toml_escape_digits femu_toml_break_width femu_toml_comment_byte
verify_kernel "femu_toml_datetime" "native/io/femu_toml_datetime.h" femu_toml_leap_year femu_toml_month_days femu_toml_digit_run
verify_kernel "femu_source_display" "native/io/femu_source_display.h" femu_source_from_document femu_function_workers femu_function_timer_rows femu_function_wait_recovery femu_function_alive femu_function_limit femu_codebase_byte
verify_kernel "femu_auth_signin_config" "native/io/femu_auth_signin_config.h" femu_auth_test_phone_count_ok femu_auth_e164_valid femu_auth_e164_runtime_valid
verify_kernel "femu_auth_domain" "native/io/femu_auth_domain.h" femu_auth_domain_char_ok femu_auth_domain_label_ok
verify_kernel "femu_auth_password_policy" "native/io/femu_auth_password_policy.h" femu_auth_password_min_len_ok femu_auth_password_max_len_ok
verify_kernel "femu_storage_event" "native/services/femu_storage_event.h" femu_storage_event_previous femu_storage_event_default_disposition femu_storage_event_text femu_storage_public_firebase
verify_kernel "femu_json_attributes" "native/json/femu_json_attributes.h" femu_attributes_fixed_fraction femu_attributes_tie_candidate
verify_kernel "femu_gson_scan" "native/services/femu_gson_scan.h" femu_gson_hex femu_gson_literal femu_gson_word_end femu_gson_digits_end femu_gson_comment_end femu_gson_line_end femu_gson_line_start femu_gson_newlines femu_gson_units femu_gson_width femu_gson_short_escape femu_gson_unescape femu_gson_encode femu_gson_keyword femu_gson_control femu_gson_control_at femu_gson_c1_at femu_gson_printable femu_gson_number
verify_kernel "femu_auth_stored_json" "native/services/femu_auth_stored_json.h" femu_auth_stored_depth
verify_kernel "femu_fs_partition_policy" "native/services/femu_fs_partition_policy.h" femu_fs_partition_precheck
verify_kernel "femu_partition_grpc" "native/services/femu_partition_grpc.h" femu_partition_grpc_scope femu_partition_grpc_order femu_partition_unary_key
verify_kernel "femu_config_notes" "native/io/femu_config.c" femu_config_note_next
verify_kernel "functions_await_options" "native/functions/femu_fn_await_options.h" femu_fn_await_error femu_fn_await_push_blocks femu_fn_await_listed femu_fn_await_before femu_fn_await_reason femu_fn_await_excluded
verify_kernel "functions_named_wait" "native/functions/femu_fn_await_scope.h" femu_fn_await_owns femu_fn_await_project_fits
verify_kernel "femu_functions_event_trace" "native/functions/femu_functions_event_trace.h" femu_fn_event_trace_enabled femu_fn_event_trace_nonzero femu_fn_event_trace_object
verify_kernel "femu_appcheck_text" "native/io/femu_appcheck_text.h" femu_appcheck_escape_scalar femu_appcheck_hex_value femu_appcheck_ttl_valid femu_appcheck_binding_problem
verify_kernel "femu_cli_exec" "tools/femu_cli_exec.h" femu_exec_group_failed femu_exec_refuse femu_exec_status femu_exec_seed_completed femu_inspector_port_valid
verify_kernel "femu_cli_only" "native/io/femu_cli_only.h" femu_only_qualifier femu_only_space_width femu_only_startable
verify_kernel "femu_control_diagnostics" "native/io/femu_control_diagnostics.h" femu_control_suffix_offset femu_control_function_action femu_fault_action_allowed femu_fault_occurrence femu_resources_quiet
verify_kernel "femu_appcheck_fields" "native/io/femu_appcheck_fields.h" femu_appcheck_field_problem femu_appcheck_service_problem
verify_kernel "femu_storage_upload_type" "native/services/femu_storage_upload_type.h" femu_storage_upload_name_end femu_storage_upload_txt femu_storage_default_content_type femu_storage_multipart_typed femu_storage_content_type_fits femu_storage_debug_c1 femu_storage_header_text
verify_kernel "femu_storage_version_target" "native/services/femu_storage_version_target.h" femu_storage_retry_live
verify_kernel "femu_storage_shared_put" "native/services/femu_storage_shared_put.h" femu_storage_shared_put
verify_kernel "femu_storage_entry" "native/services/femu_storage_entry.h" femu_storage_entry_length
verify_kernel "femu_auth_accounts_document" "native/services/femu_auth_accounts_document.h" femu_auth_accounts_shape
verify_kernel "femu_auth_factor_year" "native/services/femu_auth_factor_year.h" femu_auth_factor_edge
verify_kernel "femu_fn_message_data" "native/functions/femu_fn_message_data.h" femu_fn_use_json femu_fn_data_length femu_fn_order_key
verify_kernel "femu_functions_retry_defaults" "native/functions/femu_functions_pal.h" femu_fn_task_attempts femu_fn_task_retry_gap femu_fn_unserved_refused femu_fn_timer_budget femu_fn_timer_success femu_fn_remote_ready femu_fn_remote_fields femu_fn_remote_metadata
verify_kernel "femu_auth_artifact_diagnostic" "native/services/femu_auth_artifact_diagnostic.h" femu_auth_artifact_diagnostic
verify_kernel "femu_pipeline_remove" "native/services/femu_pipeline_remove_pal.c" femu_pipeline_empty_map femu_pipeline_remove_target femu_pipeline_remove_due femu_pipeline_source_status femu_pipeline_envelope_status femu_pipeline_option_error femu_pipeline_option_spelling femu_pipeline_transaction_action femu_pipeline_stream_action
verify_kernel "femu_fn_remote_config" "native/functions/femu_fn_remote_config.h" femu_fn_remote_safe femu_fn_remote_length
verify_kernel "femu_pipeline_value_wire" "native/services/femu_pipeline_value_wire_pal.c" femu_pipeline_digit
verify_kernel "femu_pipeline_option_names" "native/services/femu_pipeline_option_names_pal.c" femu_pipeline_index_mode femu_pipeline_stage_option_refusal
verify_kernel "femu_pipeline_sort_name" "native/services/femu_pipeline_sort_name_pal.c" femu_pipeline_stable_order femu_pipeline_project_before_sort
verify_kernel "femu_storage_list_cursor" "native/services/femu_storage_list_cursor.h" femu_storage_page_limit femu_storage_empty_cursor
verify_kernel "femu_fn_database_event" "native/functions/femu_fn_database_event.h" femu_fn_database_fits femu_fn_database_accepts
verify_kernel "femu_fn_message_ids" "native/functions/femu_fn_message_ids.h" femu_fn_message_advance femu_fn_message_counter
verify_kernel "femu_cli_hub_clients" "tools/femu_cli_hub_clients.h" femu_hub_response_fits
verify_kernel "femu_config_show_filter" "tools/femu_config_show_filter.h" femu_config_show_keep femu_config_show_origin femu_config_show_exact femu_config_lint_refuse
verify_kernel "femu_cli_doctor" "tools/femu_cli_doctor.h" femu_doctor_ok
verify_kernel "femu_cli_init" "tools/femu_cli_init.h" femu_init_reference_only
verify_kernel "femu_win32_poll_policy" "native/os/femu_win32_poll_policy.h" femu_win_pipe_events
verify_kernel "femu_hosting_scan" "native/hosting/femu_hosting_scan.h" femu_hosting_action femu_hosting_digits femu_hosting_upper_bound femu_hosting_repetition femu_hosting_braced_escape femu_hosting_braces femu_hosting_syntax femu_hosting_depth femu_hosting_group_at femu_hosting_open_groups femu_hosting_unopened femu_hosting_open_class femu_hosting_clip femu_hosting_columns
verify_kernel "femu_listener_policy" "native/io/femu_listener_policy.h" femu_control_port_match femu_peer_loopback femu_next_unconfigured_port
verify_kernel "femu_cli_port_parser" "native/io/femu_cli_port_parser.h" femu_cli_port_step
verify_kernel "femu_auth_mfa_batch" "native/services/femu_auth_mfa_batch.h" femu_auth_mfa_batch_error femu_auth_batch_shape_error femu_auth_batch_byte_count femu_auth_account_json_issue
verify_kernel "femu_auth_batch_sanity" "native/services/femu_auth_batch_sanity.h" femu_auth_batch_check_key femu_auth_batch_earlier_repeat femu_auth_batch_provider_fits femu_auth_batch_email_mode femu_auth_owner_change femu_auth_batch_provider_issue femu_auth_batch_error_size femu_auth_batch_profile_issue femu_auth_batch_byte_mode femu_auth_batch_ignore_option_error
verify_kernel "femu_appcheck_runtime_id" "native/services/femu_appcheck_runtime_id.h" femu_appcheck_id_zero
verify_kernel "femu_functions_task_manual_state" "native/functions/femu_functions_pal.h" femu_fn_trigger_enabled femu_fn_filter_future_tasks femu_fn_dispatch_turn femu_fn_task_retry_deferred
verify_kernel "femu_config_port_source" "native/io/femu_config_port_source.h" femu_config_port_source femu_config_overlay_port femu_storage_configured_port femu_selected_port
verify_kernel "femu_appcheck_metadata" "native/services/femu_appcheck_metadata_pal.h" femu_appcheck_metadata_size
verify_kernel "femu_oidc_refresh_budget" "native/services/femu_oidc_refresh_budget.h" femu_oidc_refresh_budget_fits
verify_kernel "femu_auth_api_key_policy" "native/services/femu_auth_api_key_policy.h" femu_auth_api_key_refused
verify_kernel "femu_fs_ttl" "native/services/femu_fs_ttl.h" femu_fs_ttl_before
verify_kernel "femu_fs_bulk_delete" "native/services/femu_fs_bulk_delete.h" femu_fs_bulk_delete_filter_valid femu_fs_bulk_delete_last_collection
verify_kernel "femu_events_config" "native/io/femu_events_config.h" femu_events_max_attempts_clamp
verify_kernel "femu_host_guard" "native/io/femu_host_guard.h" femu_host_port_ok femu_host_run_end femu_host_octet_ok femu_host_is_ipv4 femu_host_normalize_name
verify_kernel "femu_fs_managed_export" "native/services/femu_fs_managed_export.h" femu_leveldb_mask_crc femu_fs_managed_collection_limit_ok femu_fs_managed_parse_gcs femu_fs_managed_output_name_local

verify_kernel "femu_grpc_diag" "native/wire/femu_grpc_diag.c" grpc_header_bytes femu_grpc_end_class femu_grpc_tonic_escape femu_grpc_encoding_valid
verify_kernel "femu_pb_binary" "native/codec/femu_pb_binary.c" femu_pb_scalar
verify_kernel "femu_decimal_scan" "native/base/femu_decimal_scan.h" femu_decimal_end
verify_kernel "femu_dec2flt_arith" "native/base/femu_dec2flt_scan.h" femu_dec2flt_pow2 femu_dec2flt_mul femu_dec2flt_normalize femu_dec2flt_power femu_dec2flt_product femu_dec2flt_cut femu_dec2flt_subnormal femu_dec2flt_lemire
verify_kernel "femu_dec2flt_text" "native/base/femu_dec2flt_scan.h" femu_dec2flt_digits_end femu_dec2flt_special femu_dec2flt_exponent femu_dec2flt_push femu_dec2flt_trim femu_dec2flt_fold femu_dec2flt_decimal femu_dec2flt_frac_end femu_dec2flt_tail
verify_kernel "femu_dec2flt_shift" "native/base/femu_dec2flt_scan.h" femu_dec2flt_digit_count femu_dec2flt_right_shift femu_dec2flt_left_shift femu_dec2flt_round_up femu_dec2flt_round femu_dec2flt_shift_for femu_dec2flt_left_by femu_dec2flt_slow
verify_kernel "femu_dec2flt_bits" "native/base/femu_dec2flt_scan.h" femu_dec2flt_clear femu_dec2flt_fast femu_dec2flt_value femu_dec2flt_pack femu_dec2flt_bits
verify_kernel "femu_request_method" "native/io/femu_server.c" request_method_end
verify_kernel "femu_toml_scan" "native/toml/femu_toml_scan.h" femu_toml_key_end hex_value
verify_kernel "femu_wire_scan" "native/wire/femu_wire_scan.h" wire_authority_end
verify_kernel "femu_server_scan" "native/io/femu_server_scan.h" hdr_name_prefix
# Lane prove-rtdb: Realtime Database rules (keys, regex shape and anchors, counts, path keys, text), stored keys, JSON integers and keys, REST header and token checks
verify_kernel "femu_rtdb_rules_file_lane" "native/rtdb/femu_rtdb_rules_file.c" is_ascii_control valid_key is_continuation utf8_len utf8_put is_whitespace clamp_u32 index_segment_forbidden
verify_kernel "femu_rtdb_rules_parse_lane" "native/rtdb/femu_rtdb_rules_parse.c" is_line_terminator is_ascii_digit is_ascii_alpha is_octal_digit shape_is shape_class_char_end shape_range_end shape_class_member_end shape_digits_end shape_count_end shape_repetition_end shape_repetitions_end shape_names_whitespace regex_trailing_backslashes regex_anchor_misplaced
verify_kernel "femu_rtdb_rules_regex_lane" "native/rtdb/femu_rtdb_rules_regex.c" femu_rtdb_rules_regex_count
verify_kernel "femu_rtdb_rules_eval_lane" "native/rtdb/femu_rtdb_rules_eval.c" utf8_width utf8_put utf16_units_of_byte utf16_count has_astral units_cmp is_priority_key increment_count key_end key_at
verify_kernel "femu_rtdb_tree_lane" "native/rtdb/femu_rtdb_tree.c" tree_decode_int_key tree_decode_text_bytes tree_decode_key seg_length sat_add array_index
verify_kernel "femu_rtdb_json_lane" "native/rtdb/femu_rtdb_json.c" bytes_cmp integer_value array_index
verify_kernel "femu_rtdb_rest_scan" "native/rtdb/femu_rtdb_rest_scan.h" femu_rtdb_rest_fold femu_rtdb_rest_name_is femu_rtdb_rest_matches_at femu_rtdb_rest_contains femu_rtdb_rest_b64_value femu_rtdb_rest_token_dots femu_rtdb_rest_opaque_token_shape
# lane prove-pubsub-cel: Pub/Sub REST and registry names, CEL's lexer, TOML's scalars, config value checks
verify_kernel "femu_ps_rest_scan" "native/pubsub/femu_ps_rest_scan.h" femu_ps_hex_value femu_ps_percent_escape_at femu_ps_percent_byte femu_ps_byte_end femu_ps_decimal_step femu_ps_signed_i32 femu_ps_zeros_end femu_ps_parse_i32 femu_ps_lower_equals femu_ps_bearer_matches
verify_kernel "femu_ps_registry_scan" "native/pubsub/femu_ps_registry_scan.h" femu_ps_projects_prefix femu_ps_snapshots_separator femu_ps_whole_seconds
verify_kernel "femu_ps_pb_wire_key" "native/pubsub/femu_ps_pb_wire.c" key_len
verify_kernel "femu_cel_lex" "native/cel/femu_cel_lex.h" femu_cel_hex_val femu_cel_string_stop femu_cel_hex_step femu_cel_escape_width femu_cel_simple_escape femu_cel_ident_end femu_cel_digit_after femu_cel_number_end femu_cel_int_step femu_cel_line_end femu_cel_block_end femu_cel_punct_len femu_cel_lone_unit_at femu_cel_lone_unit_value femu_cel_utf8_put femu_cel_surrogate_pair femu_cel_ends_with_high_unit femu_cel_lower femu_cel_method_mask femu_cel_digits_end
verify_kernel "femu_toml_lex" "native/toml/femu_toml_lex.h" femu_toml_atom_char femu_toml_atom_start femu_toml_atom_end femu_toml_blank_end femu_toml_line_end femu_toml_scalar_step femu_toml_scalar_end femu_toml_space_at femu_toml_scalar_is_datetime femu_toml_dt_number
verify_kernel "femu_config_scan" "native/io/femu_config_scan.h" femu_config_text_alpha femu_config_limit_id femu_config_override_id femu_config_https_url femu_config_ends_with_toml femu_config_first femu_config_iam_at femu_config_appspot_at femu_config_service_account femu_config_digits femu_config_duration_shape femu_config_utf8_value
# lane prove-firestore: Firestore ids, field paths, value and request limits
verify_kernel "femu_fs_ids" "native/services/femu_fs_ids.h" femu_fs_reserved_name femu_fs_dot_name femu_fs_lower_id_bytes femu_fs_lowercase_id femu_fs_default_database femu_fs_database_id femu_fs_creatable_database_id femu_fs_slash_at femu_fs_collection_refusal femu_fs_collection_group_id femu_fs_simple_ident femu_fs_base64_text
verify_kernel "femu_fs_field_path" "native/services/femu_fs_field_path.h" femu_fs_fp_ident_end femu_fs_fp_quoted_token femu_fs_fp_control_at femu_fs_fp_note_control femu_fs_fp_quoted_scan femu_fs_fp_dot_at femu_fs_fp_segment femu_fs_fp_fits femu_fs_fp_unescape femu_fs_echo_len
verify_kernel "femu_fs_value_limits" "native/services/femu_fs_value_limits.h" femu_fs_timestamp_seconds_ok femu_fs_value_bytes_ok femu_fs_value_depth_ok femu_fs_container_ok femu_fs_document_fits femu_fs_name_charge femu_fs_page_size femu_fs_int32_ok femu_fs_pb_int32 femu_fs_nanos_below_micros femu_fs_in_values_overfull femu_fs_space_width femu_fs_lower femu_fs_bool_param femu_fs_byte_at femu_fs_all_zeros femu_fs_long_fraction femu_fs_timestamp_text_problem femu_fs_ascii_ieq
verify_kernel "femu_fs_number" "native/services/femu_fs_number.h" femu_fs_is_digit femu_fs_digit_value femu_fs_decimal_fits femu_fs_decimal_next femu_fs_decimal_value femu_fs_signed femu_fs_parse_int
verify_kernel "femu_fs_pipeline_args" "native/services/femu_fs_pipeline_args.h" femu_fs_arity_problem femu_fs_two_digits femu_fs_gmt_offset
verify_kernel "femu_fs_admin_text" "native/services/femu_fs_admin_text.h" femu_fs_trim_start femu_fs_trim_end femu_fs_last_segment_start
verify_kernel "femu_fs_partition_token" "native/services/femu_fs_partition_token.h" femu_fs_partition_token
# lane prove-base-all: JSON, wire, RE2, crypto, codec, store, base, os, runtime and hosting
verify_kernel "femu_json_grammar_lane" "native/json/femu_json.c" json_escape_step json_plain_skip json_close_step json_string_close json_digits_end json_exponent json_is_exponent_mark json_number_scan json_digits_value json_word_at json_item_follow encode_utf8_scalar json_short_escape json_escape_text json_grown_capacity
verify_kernel "femu_serde_json_lane" "native/json/femu_serde_json.c" sj_ws_end sj_hex sj_hex4_value sj_simple_escape sj_unit_width sj_ident_byte sj_ident_rest sj_digits_end sj_fraction sj_exponent_digits sj_after_fraction sj_number_scan sj_utf8_width sj_utf8_valid_up_to sj_newlines_before sj_line_begin
verify_kernel "femu_json_esf_lane" "native/json/femu_json_esf.c" fs_js_token_at fs_js_nibble fs_js_hex4_value fs_js_escape_decode fs_js_encode_utf8 fs_js_escape_byte fs_js_alnum_end fs_js_number_end fs_js_parse_strict_u64 fs_js_digits_end fs_js_sign_end fs_js_fraction_end fs_js_valid_rust_decimal_float
verify_kernel "femu_json_text_scan" "native/json/femu_json_text_scan.h" femu_text_grown_capacity femu_utf8_cut femu_text_fit femu_text_json_escape
verify_kernel "femu_wire_http1_lane" "native/wire/femu_wire.c" hex_digit_value hex_val wire_ows_end wire_token_end wire_qs_step http1_quoted_string_end wire_param_step http1_parameters_valid wire_crlf_line wire_hex_end wire_chunk_size wire_digits_end wire_decimal_u64 origin_port_ok wire_ows_trim_end wire_ascii_ieq wire_octet_value wire_ipv4_octet wire_ipv4_ok wire_all_hex wire_ipv6_group_end wire_ipv6_final wire_ipv6_step is_strict_ipv6 wire_ipv6_text_is_one is_ipv6_loopback_literal wire_find wire_reg_or_colon wire_ipvfuture_ok wire_reg_name_step wire_port_tail_ok wire_reg_host_ok wire_bracket_host_ok wire_host_syntax_ok wire_guard_bracket wire_guard_name wire_host_guard_literal wire_is_localhost wire_loopback_bracket wire_loopback_name authority_is_loopback_strict wire_no_path wire_scheme_end wire_origin_loopback wire_prefix_matches wire_sniff_proto wire_field_value_ok wire_trailer_line_ok wire_back_find wire_path_byte wire_is_chunked wire_coding_ok wire_uri_too_long wire_error_status wire_chunk_resume_line
verify_kernel "femu_ws_lane" "native/wire/femu_ws.c" femu_ws_close_code_for ws_key_bytes_ok ws_trim_start ws_trim_end ws_frame_end ws_data_frame_status ws_grow_cap
verify_kernel "femu_grpc_diag_lane" "native/wire/femu_grpc_diag.c" grpc_failure_cause grpc_raw_code
verify_kernel "femu_simd_scalar_lane" "native/runtime/femu_simd_scan.h" femu_scalar_first_non_ascii16 femu_scalar_first_zero16 femu_scalar_first_zero_or_slash16 femu_scalar_first_json_special16
verify_kernel "femu_hosting_date_lane" "native/hosting/femu_hosting_date.h" hosting_http_year hosting_year_ok
verify_kernel "femu_hosting_request_scan_lane" "native/hosting/femu_hosting_request_scan.h" hosting_hex_value hosting_token_ok hosting_field_ok hosting_plain_host hosting_range_resolve hosting_seg_elem hosting_seg_dots hosting_find_byte hosting_skip_blank hosting_trim_blank hosting_trim_space hosting_etag_unweak hosting_etag_is hosting_lang_named hosting_is_q_param hosting_name_char
verify_kernel "femu_pwhash_scan_lane" "native/crypto/femu_pwhash_scan.h" pw_le32 pw_put_le32 pw_le64 pw_put_le64 pw_be64 pw_put_be32 pw_put_be64 pw_bla pw_sha512_sig0 pw_sha512_sig1 pw_sha512_schedule
verify_kernel "femu_re2_posix_lane" "native/re2/femu_re2.c" posix_class_width_cps re2_posix_kind re2_surrogate_halves re2_class_body_start re2_nest_next re2_nest_depth re2_nest_deep re2_nest_in_class re2_nest_first re2_nesting_too_deep check_pattern_nesting_cps re2_escape_kind re2_escape_control re2_escape_assert re2_count_run re2_repeat_clamp re2_group_opener re2_flag_kind re2_class_dash re2_dfs_room re2_caps_at re2_list_admits re2_seeds re2_run_over re2_match_action re2_filter_due re2_filter_width
verify_kernel "femu_arena_lane" "native/base/femu_arena.c" is_valid_align arena_product_fits arena_chunk_fit
verify_kernel "femu_pwhash_lane" "native/crypto/femu_pwhash.c" femu_pwhash_digest_len pw_xtime
verify_kernel "femu_pb_groups_lane" "native/codec/femu_pb_groups.h" femu_pb_group_field
verify_kernel "femu_crypto_scan_lane" "native/crypto/femu_crypto_scan.h" rsa_select_into rsa_limbs_equal
verify_kernel "femu_wire_hpack_lane" "native/wire/femu_wire.c" hpack_opcode hpack_prefix_bits hpack_index_kind hpack_entry_fit hpack_drop_bytes h2_list_admits h2_name_lowercase h2_name_token h2_pseudo_kind h2_hop_kind h2_call_kind h2_is_trailers hpack_huff_top hpack_huff_find hpack_huff_padding_ok hpack_write_int7 wire_dec_len wire_write_dec
verify_kernel "femu_cow_btree_lane" "native/store/femu_cow_btree.c" btree_prefixes_insert btree_split_mid btree_rebalance_plan btree_merge_separator btree_underfull btree_removed_source btree_child_slots btree_frame_step btree_first_free
verify_kernel "femu_crypto_lane" "native/crypto/femu_crypto.c" femu_sha256_sig0 femu_sha256_sig1 femu_sha256_schedule femu_sha256_be_word femu_sha256_load femu_sha256_bs0 femu_sha256_bs1 femu_sha256_ch femu_sha256_maj femu_sha256_rounds femu_sha256_add_words femu_sha256_compress_block
verify_kernel "femu_server_io_lane" "native/io/femu_server.c" server_project_id_ok buf_projected_cap h2_priority_stream h2_gap_low h2_gap_next h2_sid_in_gap grpc_content_type_rest_ok server_write_limit server_rbuf_after
verify_kernel "femu_appcheck_text_lane" "native/io/femu_appcheck_text.h" femu_appcheck_colon_at femu_appcheck_digits
verify_kernel "femu_toml_text_lane" "native/io/femu_toml_text.h" femu_toml_quotes
verify_kernel "femu_toml_datetime_lane" "native/io/femu_toml_datetime.h" femu_toml_fraction_step
verify_kernel "femu_product_stream_policy_lane" "native/io/femu_product_stream_policy.h" femu_product_stream_policy
verify_kernel "femu_clock_i128_lane" "native/io/femu_clock.h" femu_i128_cmp_limbs femu_i128_zero femu_i128_from_i64 femu_i128_cmp femu_i128_eq
verify_kernel "femu_fault_plan_lane" "native/io/femu_fault_plan.c" femu_fault_increment femu_fault_slot femu_fault_action_kind
verify_kernel "femu_clock_euclid_lane" "native/io/femu_clock.c" u64_to_i64_bits div_euclid_i64 rem_euclid_i64
verify_kernel "femu_control_sessions_lane" "native/io/femu_control_sessions.c" session_id_ok session_api_key_ok session_bucket_bad_at
verify_kernel "femu_config_decide_lane" "native/io/femu_config_decide.h" femu_config_item_refusal femu_config_same femu_config_no_nul femu_config_i64_within femu_config_u64_within femu_config_kind_phrase femu_config_user_text_ok femu_config_catalog_id femu_config_scope_ok femu_config_auth_project_ok femu_config_positive_decimal femu_config_lower_hex femu_config_hex_value femu_config_rsa_oversized femu_config_rsa_short femu_config_idp_key_long femu_config_toml_style femu_config_toml_escape femu_config_text_issue femu_config_quote_escape femu_config_quote_room femu_config_mode_refusal femu_config_idp_assertions_refusal femu_config_api_key_ok femu_config_bare_key femu_config_read_cap femu_config_read_issue femu_config_loopback_bind femu_config_edition_query_refusal
verify_kernel "femu_server_decide_r8_5_lane" "native/io/femu_server_decide.h" srv_control_post_error
verify_kernel "femu_cli_port_parser_r8_1_lane" "native/io/femu_cli_port_parser.h" femu_cli_port_bytes
verify_kernel "femu_hosting_range_r8_1_lane" "native/hosting/femu_hosting_range.h" hosting_range_number hosting_range_head hosting_range_parse hosting_byte_range
verify_kernel "femu_wire_r8_1_lane" "native/wire/femu_wire.c" wire_status_reason femu_hpack_table_init
verify_kernel "femu_server_decide_r8_4_lane" "native/io/femu_server_decide.h" srv_route_table_slot srv_next_slash srv_snapshots_route
verify_kernel "femu_server_decide_r8_3_lane" "native/io/femu_server_decide.h" srv_storage_head srv_body_wanted srv_storage_reserve srv_body_overhead srv_udata_in_pool
verify_kernel "femu_server_decide_r8_2_lane" "native/io/femu_server_decide.h" srv_v0_at srv_b_at srv_storage_b_at srv_upload_b_at srv_download_b_at
verify_kernel "femu_server_decide_r8_1_lane" "native/io/femu_server_decide.h" srv_sessions_head srv_observations_tail srv_snapshots_at srv_restore_at
verify_kernel "femu_product_port_decide_r8_2_lane" "native/io/femu_product_port_decide.h" femu_pp_name_plain femu_pp_header_ok
verify_kernel "femu_product_port_decide_r8_1_lane" "native/io/femu_product_port_decide.h" femu_pp_or_default_u64 femu_pp_or_default_size femu_pp_max_body femu_pp_room femu_pp_chunk_plan
verify_kernel "femu_clock_r8_1_lane" "native/io/femu_clock.c" expect_byte parse_digits_u32 write_ndigits u64_mul_u32 femu_timer_before
verify_kernel "femu_clock_r8_2_lane" "native/io/femu_clock.c" femu_i128_checked_add femu_i128_checked_sub femu_days_from_civil femu_civil_doy femu_civil_month_day
verify_kernel "femu_clock_r8_3_lane" "native/io/femu_clock.c" femu_civil_parts femu_timer_queue_init femu_timer_queue_schedule femu_timer_queue_peek_deadline timer_smaller_child
verify_kernel "femu_clock_r8_4_lane" "native/io/femu_clock.c" i64_scaled femu_i128_from_sec_nanos femu_i128_from_millis_checked vclock_narrow
verify_kernel "femu_re2_r8_1_lane" "native/re2/femu_re2.c" re2_step_elem re2_encode_elem parse_posix_name re2_finish_ascii_bits
verify_kernel "femu_re2_r8_2_lane" "native/re2/femu_re2.c" re2_span_kind re2_validate_wtf8 re2_class_push_range re2_perl_space
verify_kernel "femu_order_key_r8_1_lane" "native/codec/femu_order_key_decide.h" femu_pow2_u64 femu_i64_key
verify_kernel "femu_unicode_r8_1_lane" "native/base/femu_unicode.h" fu_encode fu_decode fu_next fu_lookup
verify_kernel "femu_bytes_r8_1_lane" "native/base/femu_bytes_decide.h" femu_u64_min
verify_kernel "femu_win32_r8_1_lane" "native/os/femu_win32_decide.h" femu_win_code_index femu_win_month
verify_kernel "femu_product_registry_r8_1_lane" "native/io/femu_product_registry_decide.h" femu_product_row femu_product_slot_or_zero femu_product_starts_choice femu_product_pick_port femu_cli_trim_span
verify_kernel "femu_config_runner_conflict" "native/io/femu_config_setting_decide.h" femu_config_runner_conflict
verify_kernel "femu_config_setting_r9_1_lane" "native/io/femu_config_setting_decide.h" femu_config_member_state femu_config_flag femu_config_word femu_config_word_refusal femu_config_task_name_hold
verify_kernel "femu_config_setting_r9_2_lane" "native/io/femu_config_setting_decide.h" femu_config_clock_entry femu_config_digest32 femu_config_leading_zeros femu_config_same_namespace femu_config_eventarc_credentials
verify_kernel "femu_config_setting_r9_3_lane" "native/io/femu_config_setting_decide.h" femu_config_jwk_refusal femu_config_daemon_clock
verify_kernel "femu_base64_r9_1_lane" "native/crypto/femu_base64_scan.h" femu_b64_decode_group femu_b64_decode_tail femu_b64_decode
verify_kernel "femu_base64_r9_2_lane" "native/crypto/femu_base64_scan.h" femu_b64_encode_group femu_b64_encode_tail femu_b64_encode
verify_kernel "femu_base64_r9_3_lane" "native/crypto/femu_base64_skip.h" femu_b64_join femu_b64_skip_step femu_b64_decode_skipping
verify_kernel "femu_base64_r9_4_lane" "native/crypto/femu_base32_scan.h" femu_byte_or_zero femu_put4 femu_b32_group femu_b32_encode
verify_kernel "femu_jwt_r9_1_lane" "native/crypto/femu_crypto_decide.h" femu_crypto_jwt_crit femu_crypto_jwt_verdict
verify_kernel "femu_json_r9_1_lane" "native/json/femu_json.c" json_value_start json_seek json_after_item json_open_string_error json_missing_error
verify_kernel "femu_json_r9_2_lane" "native/json/femu_json.c" json_integer_kind json_decimal_width json_integer_text
verify_kernel "femu_pwhash_step_r9_1_lane" "native/crypto/femu_pwhash_step.h" pw_argon2_geometry pw_pbkdf2_params_ok pw_bcrypt_shape_ok pw_bcrypt_key pw_lower_hex
verify_kernel "femu_pwhash_step_r9_2_lane" "native/crypto/femu_pwhash_step.h" pw_xor_pad pw_xor_bytes pw_xor_block
verify_kernel "femu_pwhash_step_r9_3_lane" "native/crypto/femu_pwhash_step.h" pw_load_u32 pw_store_word pw_load_block pw_store_block
verify_kernel "femu_json_esf_r9_1_lane" "native/json/femu_json_esf.c" fs_js_number_class fs_js_signed_value
verify_kernel "femu_wire_emit_r9_1_lane" "native/wire/femu_wire_emit.h" wire_reply_stream_ok wire_length_rule wire_status_index wire_status_field wire_lower_copy
verify_kernel "femu_wire_emit_r9_2_lane" "native/wire/femu_wire_emit.h" wire_fragment_limit wire_fragmented_size wire_fragment wire_grpc_reply_room wire_hpack_step
verify_kernel "femu_wire_emit_r9_3_lane" "native/wire/femu_wire_emit.h" wire_pct_escaped wire_pct_put wire_pct_len wire_pct_write
verify_kernel "femu_ws_r9_1_lane" "native/wire/femu_ws.c" ws_frame_action
verify_kernel "femu_wire_r9_1_lane" "native/wire/femu_wire.c" hpack_huff_step
verify_kernel "femu_product_port_decide_r9_1_lane" "native/io/femu_product_port_decide.h" femu_pp_sse_data_size femu_pp_retain_body femu_pp_ws_sendable
verify_kernel "femu_fault_plan_r9_1_lane" "native/io/femu_fault_plan.c" femu_fault_break_kind femu_fault_effect femu_fault_ring_add femu_fault_http_code
verify_kernel "femu_hosting_path_r9_1_lane" "native/hosting/femu_hosting_path.h" hosting_path_printable hosting_path_start hosting_segment_end hosting_has_dot_segment hosting_pop_segment
verify_kernel "femu_hosting_path_r9_2_lane" "native/hosting/femu_hosting_path.h" hosting_segment_byte hosting_put_segment hosting_dot_step hosting_dot_normalize hosting_single_slashes
verify_kernel "femu_hosting_path_r9_3_lane" "native/hosting/femu_hosting_path.h" hosting_ends_html hosting_ends_index hosting_static_answer hosting_static_kinds
verify_kernel "femu_hosting_glob_r9_1_lane" "native/hosting/femu_hosting_glob.h" hosting_glob_kind hosting_name_end hosting_byte_or_zero hosting_glob_token_end hosting_glob_fits
verify_kernel "femu_hosting_glob_r9_2_lane" "native/hosting/femu_hosting_glob.h" hosting_glob_prefix hosting_glob_text_from hosting_same_at hosting_digit_group
verify_kernel "femu_hosting_glob_r9_3_lane" "native/hosting/femu_hosting_glob.h" hosting_copy_fits hosting_lang_entry hosting_reference_width
verify_kernel "femu_hosting_text_r9_1_lane" "native/hosting/femu_hosting_text.h" hosting_kept_run hosting_html_run hosting_session_value hosting_head_line
verify_kernel "femu_stream_flow_r9_1_lane" "native/io/femu_stream_flow.h" flow_be32 flow_next_data flow_message_size flow_message_left
verify_kernel "femu_stream_flow_r9_2_lane" "native/io/femu_stream_flow.h" flow_next_input flow_kept_capacity flow_released flow_earlier_deadline flow_input_end
verify_kernel "femu_stream_flow_r9_3_lane" "native/io/femu_stream_flow.h" flow_output_place flow_may_grow flow_room
verify_kernel "femu_control_decide_r9_1_lane" "native/io/femu_control_decide.h" femu_ctl_hidden_at femu_ctl_text_ok femu_ctl_name_end
verify_kernel "femu_hosting_text_r9_2_lane" "native/hosting/femu_hosting_text.h" hosting_decode_byte hosting_decode_path
verify_kernel "femu_process_group_decide_lane" "native/base/femu_process_group_decide.h" femu_pg_after_query
verify_kernel "femu_clock_expect_lane" "native/io/femu_clock.c" clock_field_range clock_offset_expect clock_resume_target
verify_kernel "femu_unicode_compose_lane" "native/base/femu_unicode.h" fu_hangul_compose fu_may_compose
verify_kernel "femu_pb_binary_emit_lane" "native/codec/femu_pb_binary.c" pb_number_width pb_room pb_emit_kind pb_key
verify_kernel "femu_order_key_decide_lane" "native/codec/femu_order_key_decide.h" femu_ok_value_class femu_ok_timestamp_ok femu_ok_vector_dim femu_ok_emit_outcome
verify_kernel "femu_json_esf_step_lane" "native/json/femu_json_esf.c" fs_js_after_entry fs_js_close_refused fs_js_visit_type fs_js_reserved_key
verify_kernel "femu_wire_frame_lane" "native/wire/femu_wire.c" wire_grpc_frame wire_hpack_string_inside wire_h2_request_complete
verify_kernel "femu_serde_json_step_lane" "native/json/femu_serde_json.c" sj_list_step sj_after_comma sj_nest_room
verify_kernel "femu_hosting_decide_lane" "native/hosting/femu_hosting_decide.h" hosting_ieq hosting_bytes_eq hosting_field_slot hosting_skip_any hosting_find_either hosting_cookie_is hosting_session_name hosting_html_escape hosting_custom_skip hosting_status_reason hosting_respond_headers hosting_gzip_candidate hosting_buffer_body hosting_not_modified hosting_lenient_not_modified hosting_plus_json hosting_type_choice hosting_stream_file hosting_lang_candidate hosting_fits hosting_ignore_verdict hosting_ignore_skips hosting_query_joiner hosting_redirect_keeps hosting_head_end hosting_target_ok hosting_room hosting_site_count hosting_root_failed hosting_skip_dot_slash hosting_chunk_want hosting_read_step hosting_open_path_ok hosting_dot_part hosting_ext_at hosting_mid hosting_pct_decode hosting_rule_ready hosting_tag_bytes hosting_gzip_smaller hosting_generated_policy hosting_skip_space
verify_kernel "femu_win32_decide_lane" "native/os/femu_win32_decide.h" femu_win_quote_run femu_win_fcntl_kind femu_win_open_access femu_win_open_action femu_win_open_refused femu_win_child_matches femu_win_exit_status femu_win_pipe_take femu_win_line_next femu_win_verbatim_drive femu_win_leaf femu_win_forward_slashes femu_win_env_add
verify_kernel "femu_event_loop_decide_lane" "native/io/femu_event_loop_decide.h" femu_evl_mask femu_evl_cap femu_evl_timeout_ns femu_ready_path_ok femu_ready_same_file
verify_kernel "femu_hub_decide_lane" "native/io/femu_hub_decide.h" femu_hub_next_comma femu_hub_trim femu_hub_ci_eq femu_hub_cors_step femu_hub_locator_trusted femu_hub_pid_plausible femu_hub_locator_stale femu_hub_export_refused femu_hub_export_path femu_hub_storage_lost
verify_kernel "femu_product_port_decide_lane" "native/io/femu_product_port_decide.h" femu_pp_ascii_ieq femu_pp_origin_refused femu_pp_keep_reading femu_pp_read_outcome femu_pp_oversize_action femu_pp_grow_cap femu_pp_readable_route femu_pp_hub_export_head_only femu_pp_database_body femu_pp_parse_action femu_pp_send_continue femu_pp_verdict_consistent femu_pp_can_answer femu_pp_refusal_outcome femu_pp_printed_fits femu_pp_elapsed femu_pp_http1_since femu_pp_hold_still_expired femu_pp_stream_ticks femu_pp_stream_tick_action femu_pp_drained_action femu_pp_stream_idle femu_pp_no_line_break femu_pp_line_end femu_pp_line_next
verify_kernel "femu_crypto_decide_lane" "native/crypto/femu_crypto_decide.h" femu_crypto_block_take femu_crypto_block_direct femu_crypto_md_tail_len femu_crypto_b64_pad femu_crypto_b64_decoded_len femu_crypto_b32_fits femu_crypto_b32_value femu_crypto_trim_end femu_crypto_hmac_key_mode femu_crypto_hmac_sha256_sizes_ok femu_crypto_jwt_split femu_crypto_jwt_alg femu_crypto_jwt_part_error femu_crypto_read_step femu_crypto_small_prime_free femu_crypto_prime_worth_testing femu_crypto_hs256_secret_ok femu_crypto_jwt_token_fits femu_crypto_simd_blocks
verify_kernel "femu_pwhash_decide_lane" "native/crypto/femu_pwhash_decide.h" pw_name_code pw_argon2_refusal pw_count_ok pw_hmac_key_missing pw_scrypt_params_ok pw_log2_exact pw_concat_fits pw_ctr_take pw_token_at pw_blowfish_in_p pw_argon2_independent pw_argon2_xor_into pw_select_mask pw_argon2_previous pw_argon2_ref_lane pw_argon2_ref_index
verify_kernel "femu_re2_decide_lane" "native/re2/femu_re2_decide.h" re2_assertion_holds re2_cp_is re2_seq_end re2_atom_kind re2_anchor re2_leaf_op re2_save_slot re2_split_first re2_split_second re2_ascii_name_ok re2_append_fits re2_grow_cap re2_capped_digit re2_group_ref re2_span_ok re2_next_pos re2_match_overlaps re2_group_span_ok re2_iter_args_ok re2_copies_ok
verify_kernel "femu_firebase_json_decide_lane" "native/io/femu_firebase_json_decide.h" femu_fbj_section femu_fbj_loopback femu_fbj_product femu_fbj_host_text femu_fbj_bind_ok femu_fbj_join femu_fbj_target_link femu_fbj_scope_name femu_fbj_discovery
verify_kernel "femu_bytes_decide_lane" "native/base/femu_bytes_decide.h" femu_bytes_eq femu_bytes_prefix femu_bytes_suffix femu_bytes_common femu_bytes_order femu_bytes_has_control femu_u64_sat_add femu_u64_within femu_bytes_first_set femu_bytes_contains femu_text_fits femu_bytes_find_byte femu_cap_grow femu_bytes_ieq_lower femu_bytes_budget_fits
verify_kernel "femu_server_decide_lane" "native/io/femu_server_decide.h" srv_method_code srv_clock_op srv_event_route srv_grpc_unary_refusal srv_grpc_frame_refusal srv_clock_refusal srv_clock_resume_refusal srv_send_outcome srv_read_outcome srv_hosting_chunk srv_drained_closes srv_conn_mask srv_poll_action srv_size_add_overflows srv_frames_limit srv_http1_limit srv_queue_compacts srv_output_large srv_or_default srv_accept_admits srv_accept_http1 srv_pool_limits_ok srv_product_port_ok srv_echo_origin_ok srv_port_in_pass srv_error_charset srv_headers_merge srv_grpc_production_scope srv_env_name_ok srv_formatted_fits srv_affixed srv_observations_refusal srv_admission srv_bytes_eq srv_set_rules_gate srv_firestore_h2 srv_bidi_abortable srv_abort_drops_output srv_resume_conn srv_resume_stream srv_listen_expirable srv_live_h2 srv_rc_stream_stale srv_h2_rest_refusal srv_privileged_route srv_appcheck_development srv_appcheck_key_missing srv_capability_published srv_data_request srv_token_len_ok srv_product_h2 srv_stream_notified srv_resume_drains srv_resume_flushes srv_stream_replenishes srv_listen_output srv_rest_json_checked srv_clear_batch_full srv_clamp srv_first_free srv_ipv4_wildcard srv_ipv6_unspecified
verify_kernel "femu_control_decide_lane" "native/io/femu_control_decide.h" femu_ctl_method femu_ctl_bucket_key femu_ctl_reason femu_ctl_snapshot_outcome femu_ctl_history_overhead femu_ctl_list_present femu_ctl_snapshot_gauges
# lane prove-pubsub-all: Pub/Sub protobuf values and REST text, CEL, TOML
verify_kernel "femu_ps_pb_wire_values" "native/pubsub/femu_ps_pb_wire.c" pb_le64 pb_le64_put pb_varint_scalar pb_scalar_is_default pb_slot_room pb_fixed_len pb_key_value pb_spare pb_order pb_common_len
verify_kernel "femu_ps_pb_wire_shapes" "native/pubsub/femu_ps_pb_wire.c" pb_field_present pb_body_state pb_input_fits pb_nested_walk pb_last_of_key pb_put_mode
verify_kernel "femu_ps_rest_text" "native/pubsub/femu_ps_rest_text.h" femu_ps_starts_with femu_ps_fraction_nanos
verify_kernel "femu_toml_value" "native/toml/femu_toml_value.h" femu_toml_magnitude femu_toml_signed femu_toml_radix femu_toml_decimal_end femu_toml_float_mark femu_toml_bad_digit femu_toml_bad_separator femu_toml_digit_group femu_toml_simple_escape femu_toml_unicode_digits femu_toml_scalar_value femu_toml_utf8_put femu_toml_next_column femu_toml_line_col
verify_kernel "femu_cel_text" "native/cel/femu_cel_text.h" femu_cel_trivia_at femu_cel_line_col femu_cel_node_depth femu_cel_deeper femu_cel_block_resume femu_cel_decimal_value femu_cel_hex_digits femu_cel_lone_unit_find femu_cel_split_pair_at femu_cel_split_pair_find femu_cel_cut_unit femu_cel_day_split femu_cel_document_path_count femu_cel_kleene4_of femu_cel_joins_high
verify_kernel "femu_ps_clock_readings" "native/pubsub/femu_ps_clock.c" femu_ps_time_add femu_ps_backoff_double femu_ps_backoff_steps femu_ps_times femu_ps_times_logical femu_ps_times_at femu_ps_stamp_now femu_ps_stamp_after femu_ps_stamp_due femu_ps_stamp_on femu_ps_stamp_eq femu_ps_retry_backoff femu_ps_delivery_clock_init femu_ps_delivery_clock_observe femu_ps_delivery_clock_offset femu_ps_delivery_clock_times
verify_kernel "femu_ps_delivery_config" "native/pubsub/femu_ps_delivery.c" duration_nanos femu_ps_lease_clock_of femu_ps_redelivery_backoff_of femu_ps_retention_window femu_ps_ack_stream_seed
verify_kernel "femu_ps_push_backoff" "native/pubsub/femu_ps_push.c" femu_ps_push_is_ack femu_ps_push_backoff_nanos
verify_kernel "femu_ps_registry_durations" "native/pubsub/femu_ps_registry.c" femu_ps_duration_parts femu_ps_fraction_digits seconds_of duration_cmp femu_ps_resolved_retention_of
verify_kernel "femu_ps_numbers" "native/pubsub/femu_ps_numbers.h" femu_ps_i64_magnitude femu_ps_ack_deadline_value
verify_kernel "femu_ps_filter_chars" "native/pubsub/femu_ps_filter.c" is_unicode_whitespace femu_ps_filter_init_always
verify_kernel "femu_cel_decisions" "native/cel/femu_cel_text.h" femu_cel_type_word_0 femu_cel_type_word_1 femu_cel_type_word_2 femu_cel_type_word_3 femu_cel_type_word_4 femu_cel_type_word_5 femu_cel_type_word_6 femu_cel_type_word_7 femu_cel_type_word_8 femu_cel_type_word_9 femu_cel_type_word_10 femu_cel_type_word_11 femu_cel_type_word_12 femu_cel_is_type_code femu_cel_order_class femu_cel_i64_order femu_cel_sign femu_cel_key_class femu_cel_abstract_pos femu_cel_grown_cap
verify_kernel "femu_toml_datetime_checks" "native/toml/femu_toml_value.h" femu_toml_fraction9 femu_toml_time_check femu_toml_offset_value femu_toml_date_check femu_toml_comment_stop femu_toml_dt_kind
verify_kernel "femu_toml_reader" "native/toml/femu_toml.c" toml_byte_at toml_break_at dt_token_at
verify_kernel "femu_ps_delivery_entries" "native/pubsub/femu_ps_delivery.c" femu_ps_lease_stamp_of femu_ps_entry_due femu_ps_lease_clock_of
verify_kernel "femu_ps_snapshot_lifetime" "native/pubsub/femu_ps_numbers.h" femu_ps_snapshot_lifetime
verify_kernel "femu_ps_rest_numbers" "native/pubsub/femu_ps_rest.c" femu_ps_rest_natural femu_ps_rest_ack_seconds
verify_kernel "femu_ps_registry_alloc" "native/pubsub/femu_ps_registry.c" alloc_allowed
verify_kernel "femu_ps_push_scan" "native/pubsub/femu_ps_push_scan.h" femu_ps_digit_of femu_ps_append_digit femu_ps_parse_unsigned femu_ps_ows_start femu_ps_ows_end femu_ps_name_eq femu_ps_status_code femu_ps_term_at femu_ps_find_term femu_ps_rescan_from femu_ps_after_informational femu_ps_length_step femu_ps_chunk_step
verify_kernel "femu_ps_push_whitespace" "native/pubsub/femu_ps_push.c" whitespace_at whitespace_from whitespace_before
verify_kernel "femu_ps_table_sizes" "native/pubsub/femu_ps_numbers.h" femu_ps_vec_grown femu_ps_vec_target femu_ps_align_up femu_ps_earlier_deadline femu_ps_nonnegative_nanos femu_ps_resume_at femu_ps_ipv4_is_loopback femu_ps_bisect_mid femu_ps_bisect_step femu_ps_blob_span femu_ps_next_cap
verify_kernel "femu_ps_query_step" "native/pubsub/femu_ps_rest_text.h" femu_ps_query_step
verify_kernel "femu_ps_rest_rules_text" "native/pubsub/femu_ps_rest_rules.h" femu_ps_text_equals femu_ps_digits_end femu_ps_upper_count femu_ps_snake_write femu_ps_snake_equals femu_ps_json_name_segment femu_ps_duration_suffix femu_ps_duration_seconds femu_ps_duration_overflow femu_ps_bad_escape femu_ps_json_string_end femu_ps_json_stop femu_ps_json_next_depth femu_ps_json_next_ins femu_ps_json_value_end
verify_kernel "femu_ps_rest_rules_choices" "native/pubsub/femu_ps_rest_rules.h" femu_ps_wire_slack femu_ps_ack_i32 femu_ps_dead_letter_attempts femu_ps_retention_from_ttl femu_ps_policy_version_fits femu_ps_requested_policy_version femu_ps_body_fits femu_ps_filter_position_fits femu_ps_page_param_action femu_ps_rest_status_of femu_ps_rest_route femu_ps_route_rest femu_ps_collection_route femu_ps_topic_listing femu_ps_topic_action femu_ps_subscription_action femu_ps_snapshot_action femu_ps_policy_action femu_ps_seek_target femu_ps_pull_may_wait femu_ps_auth_outcome femu_ps_auth_count femu_ps_recorded_method femu_ps_route_page femu_ps_html_escape femu_ps_full_name_len femu_ps_slots_plus_one femu_ps_slots_nonzero femu_ps_page_fields femu_ps_policy_fields femu_ps_message_fields femu_ps_topic_fields femu_ps_subscription_fields
verify_kernel "femu_cel_float_text" "native/cel/femu_cel_text.h" femu_cel_float_render_fraction femu_cel_float_render_integer femu_cel_float_render_point femu_cel_trim_zeros femu_cel_float_tie_candidate
verify_kernel "femu_key_index" "native/cel/femu_key_index.h" femu_key_index_hash femu_key_index_room femu_key_index_slot
verify_kernel "femu_cel_positions" "native/cel/femu_cel.c" compute_line_col append_wtf8_cp
verify_kernel "femu_ps_backoff_table" "native/pubsub/femu_ps_backoff_table.h" femu_ps_bytes_order
verify_kernel "femu_ps_registry_tokens" "native/pubsub/femu_ps_registry.c" femu_ps_base64_char femu_ps_base64_nopad femu_ps_policy_etag femu_ps_clock_parts femu_ps_page_token femu_key_index_hash
verify_kernel "femu_ps_grpc_time" "native/pubsub/femu_ps_grpc.c" timestamp_nanos
verify_kernel "femu_cel_compile_steps" "native/cel/femu_cel_text.h" femu_cel_doubled_cap femu_cel_node_charge femu_cel_arity_over femu_cel_code_full femu_cel_call_form femu_cel_regex_operand femu_cel_resolved
verify_kernel "femu_ps_ack_hash" "native/pubsub/femu_ps_delivery.c" femu_key_index_hash fnv1a
verify_kernel "femu_ps_port_numbers" "native/pubsub/femu_ps_numbers.h" femu_ps_i128_clamp femu_ps_same_conn
verify_kernel "femu_ps_registry_rules" "native/pubsub/femu_ps_registry_rules.h" femu_ps_order_of femu_ps_same_bytes femu_ps_has_prefix femu_ps_context_under femu_ps_config_check femu_ps_ack_deadline_in_range femu_ps_expiration_applies femu_ps_ttl_check femu_ps_label_next femu_ps_duration_layout femu_ps_set_policy_check femu_ps_create_topic_check femu_ps_create_subscription_check femu_ps_expiration_ttl_flag femu_ps_page_start femu_ps_page_next femu_ps_page_records femu_ps_page_has_boundary femu_ps_update_checks_labels femu_ps_page_total_fits femu_ps_doubled_cap femu_ps_boundary_forget femu_ps_snapshot_counter_next femu_ps_snapshot_admit femu_ps_snapshot_expire_at femu_ps_expiry_due femu_ps_expiry_step femu_ps_retained_rest femu_ps_rust_string_grow femu_ps_name_parts femu_ps_sat_mul femu_ps_bit_of femu_ps_scope_external femu_ps_merge_fits femu_ps_merge_restored_first femu_ps_scope_incoming femu_ps_scope_outgoing femu_ps_snapshot_of_topic
verify_kernel "femu_ps_delivery_rules" "native/pubsub/femu_ps_delivery_rules.h" femu_ps_home_slot femu_ps_next_slot femu_ps_probe_stays femu_ps_key_set_capacity femu_ps_ack_id_fits femu_ps_ack_len_clamp femu_ps_lease_bound femu_ps_index_searchable femu_ps_entries_fit femu_ps_entries_countable femu_ps_entries_step femu_ps_room femu_ps_enqueue_check femu_ps_enqueue_reclaims femu_ps_seek_after femu_ps_seek_replays femu_ps_before_time femu_ps_entry_stamped femu_ps_entry_pending femu_ps_entry_converts femu_ps_retention_drops femu_ps_entry_unacked femu_ps_entry_outstanding femu_ps_same_key_unacked femu_ps_forward_of femu_ps_keyed femu_ps_attempt_next femu_ps_all_leased femu_ps_leases_may_lapse femu_ps_uniform_next femu_ps_pull_revokes femu_ps_pull_empty femu_ps_pull_has_limit femu_ps_unkeyed_ready femu_ps_pull_action femu_ps_deadline_ends_lease
verify_kernel "femu_ps_push_body" "native/pubsub/femu_ps_push_scan.h" femu_ps_push_body_mode
verify_kernel "femu_toml_diagnostic_steps" "native/toml/femu_toml_value.h" femu_toml_printed femu_toml_index_step
verify_kernel "femu_ps_pb_delivery_rules" "native/pubsub/femu_ps_pb_delivery_rules.h" femu_ps_uri_char femu_ps_bytes_equal femu_ps_find_byte femu_ps_has_byte femu_ps_last_byte femu_ps_authority_end femu_ps_path_query_ok femu_ps_push_scheme femu_ps_push_is_https femu_ps_push_http_uri femu_ps_u16_text femu_ps_loopback_host femu_ps_local_clean femu_ps_local_authority femu_ps_push_local femu_ps_push_endpoint_ok femu_ps_ack_id_seed femu_ps_b64url_digit femu_ps_ack_wire_seed femu_ps_labels_path femu_ps_dead_letter_attempts femu_ps_nonnegative_u32 femu_ps_pull_admission femu_ps_modify_deadline_ok femu_ps_ack_id_action femu_ps_frame_pairs femu_ps_int32_or femu_ps_retention_takes_ttl femu_ps_ack_ids_missing femu_ps_positive_u64 femu_ps_seek_target femu_ps_flag_value femu_ps_filter_kept femu_ps_mask_is_empty femu_ps_rotl64 femu_ps_ack_payload_byte
verify_kernel "femu_ps_grpc_rules" "native/pubsub/femu_ps_grpc_rules.h" femu_ps_grpc_service_of femu_ps_grpc_name0 femu_ps_grpc_name1 femu_ps_grpc_name2 femu_ps_grpc_name3 femu_ps_grpc_name4 femu_ps_grpc_name5 femu_ps_grpc_name6 femu_ps_grpc_name7 femu_ps_grpc_name8 femu_ps_grpc_name9 femu_ps_grpc_name10 femu_ps_grpc_name11 femu_ps_grpc_name12 femu_ps_grpc_name13 femu_ps_grpc_name14 femu_ps_grpc_name15 femu_ps_grpc_name16 femu_ps_grpc_name17 femu_ps_grpc_name18 femu_ps_grpc_name19 femu_ps_grpc_name20 femu_ps_grpc_name21 femu_ps_grpc_name22 femu_ps_grpc_name23 femu_ps_grpc_method_of femu_ps_grpc_topic_path0 femu_ps_grpc_topic_path1 femu_ps_grpc_topic_path2 femu_ps_grpc_topic_path3 femu_ps_grpc_topic_path4 femu_ps_grpc_topic_path femu_ps_grpc_status_of femu_ps_grpc_auth_status femu_ps_grpc_project_shape femu_ps_grpc_topic_update_supported femu_ps_grpc_decode_limit femu_ps_grpc_decode_status femu_ps_grpc_encoded_fits femu_ps_grpc_failed_status femu_ps_grpc_pull_may_wait femu_ps_grpc_topic_subscriptions_action femu_ps_grpc_topic_snapshots_read femu_ps_grpc_adds_version femu_ps_grpc_failure_is_core femu_ps_grpc_message_slots femu_ps_grpc_renders_kms
verify_kernel "femu_ps_port_rules" "native/pubsub/femu_ps_port_rules.h" femu_ps_port_reason femu_ps_neg_alive femu_ps_subscriptions_at femu_ps_neg_sub_path femu_ps_neg_key_fits femu_ps_neg_method femu_ps_neg_looks_up femu_ps_neg_record femu_ps_neg_evicts femu_ps_pull_tick femu_ps_hold_due femu_ps_pull_keeps_waiting femu_ps_stream_sends femu_ps_copy_size femu_ps_hold_keeps_header femu_ps_pull_open_allocated femu_ps_port_strict femu_ps_find_byte femu_ps_has_byte
verify_kernel "femu_toml_buffer_steps" "native/toml/femu_toml_value.h" femu_toml_buf_capacity femu_toml_json_escape femu_toml_hex_lower
verify_kernel "femu_toml_bare_key" "native/toml/femu_toml_buffer.h" is_bare_key_char
verify_kernel "femu_toml_structure" "native/toml/femu_toml_rules.h" femu_toml_walk_step femu_toml_dotted_clash femu_toml_define_step femu_toml_append_step femu_toml_line_close femu_toml_header_close femu_toml_resolves femu_toml_failure_wins femu_toml_list_open femu_toml_list_after femu_toml_container_step femu_toml_string_skip femu_toml_zero_run femu_toml_field_kind femu_toml_private_class femu_toml_float_word
verify_kernel "femu_cel_value_forms" "native/cel/femu_cel_rules.h" femu_cel_equal_route femu_cel_strict_form femu_cel_stringify_form femu_cel_found_form femu_cel_printed femu_cel_printable
verify_kernel "femu_cel_parse_steps" "native/cel/femu_cel_rules.h" femu_cel_nest_ok femu_cel_min_int_literal femu_cel_binop_at femu_cel_chain_ok femu_cel_arg_room femu_cel_probe_verdict femu_cel_slot_verdict femu_cel_seg_shape femu_cel_rec_wildcard femu_cel_literal_end femu_cel_slash_end femu_cel_path_len_add femu_cel_array_bytes
verify_kernel "femu_cel_graph_steps" "native/cel/femu_cel_rules.h" femu_cel_visit femu_cel_graph_verdict femu_cel_deeper_root femu_cel_on_deepest femu_cel_room
verify_kernel "femu_cel_walk_steps" "native/cel/femu_cel_rules.h" femu_cel_take_bounds femu_cel_bind_room femu_cel_allow_outcome femu_cel_allow_needs_code femu_cel_budget_or femu_cel_service_result femu_cel_decision_of
verify_kernel "femu_cel_int_text" "native/cel/femu_cel_rules.h" femu_cel_int_text
verify_kernel "femu_ps_flow_rules_1" "native/pubsub/femu_ps_flow_rules.h" femu_ps_name_printable femu_ps_publish_count_ok femu_ps_message_counter_next femu_ps_chosen_ids_plan femu_ps_publication_current femu_ps_topic_member femu_ps_fans_out
verify_kernel "femu_ps_flow_rules_2" "native/pubsub/femu_ps_flow_rules.h" femu_ps_filter_admits femu_ps_publish_time femu_ps_admission_name femu_ps_admission_counts femu_ps_alloc_size femu_ps_no_ack_ids femu_ps_labels_to_check
verify_kernel "femu_ps_flow_rules_3" "native/pubsub/femu_ps_flow_rules.h" femu_ps_max_messages_ok femu_ps_ack_deadline_admits femu_ps_message_count_check femu_ps_request_size_check femu_ps_strict_batch femu_ps_frame_empty femu_ps_topic_mask_bit
verify_kernel "femu_ps_flow_rules_4" "native/pubsub/femu_ps_flow_rules.h" femu_ps_storage_update femu_ps_regions_source femu_ps_enforce_in_transit femu_ps_stream_budget_admits femu_ps_stream_pull_max femu_ps_stream_list_cap femu_ps_stream_lease_next
verify_kernel "femu_ps_flow_rules_5" "native/pubsub/femu_ps_flow_rules.h" femu_ps_lease_nanos femu_ps_stream_half_close_delivers femu_ps_stream_decode_status femu_ps_grpc_within femu_ps_stream_after_pull femu_ps_push_deadline_ms femu_ps_push_expired
verify_kernel "femu_ps_flow_rules_6" "native/pubsub/femu_ps_flow_rules.h" femu_ps_send_step femu_ps_recv_step femu_ps_response_fits femu_ps_response_cap femu_ps_push_outcome femu_ps_failures_next femu_ps_backoff_state
verify_kernel "femu_ps_flow_rules_7" "native/pubsub/femu_ps_flow_rules.h" femu_ps_push_current femu_ps_push_target femu_ps_host_fits femu_ps_scan_goes_on femu_ps_scan_starts femu_ps_push_escape femu_ps_http_prefix
verify_kernel "femu_ps_flow_rules_8" "native/pubsub/femu_ps_flow_rules.h" femu_ps_i64_high_word femu_ps_length_header
verify_kernel "femu_ps_json_rules_1" "native/pubsub/femu_ps_json_rules.h" femu_ps_b64_std_value femu_ps_b64_pad_count femu_ps_b64_last_invalid femu_ps_b64_quads femu_ps_b64_suffix_action femu_ps_b64_suffix_check femu_ps_b64_tail_clean
verify_kernel "femu_ps_json_rules_2" "native/pubsub/femu_ps_json_rules.h" femu_ps_duration_carry femu_ps_json_fraction_width femu_ps_split_nanos femu_ps_split_day femu_ps_json_escape_kind femu_ps_hex_lower femu_ps_json_depth_ok
verify_kernel "femu_ps_json_rules_3" "native/pubsub/femu_ps_json_rules.h" femu_ps_members_on_heap
verify_kernel "femu_ps_diff_rules_1" "native/pubsub/femu_ps_diff_rules.h" femu_ps_diff_hex femu_ps_diff_unhex femu_ps_diff_field_room femu_ps_diff_route femu_ps_diff_seconds_nanos femu_ps_diff_below femu_ps_diff_gen_plan
verify_kernel "femu_ps_diff_rules_2" "native/pubsub/femu_ps_diff_rules.h" femu_ps_diff_class_bits femu_ps_diff_pending femu_ps_diff_expiration_form femu_ps_diff_separated femu_ps_diff_find
verify_kernel "femu_ps_core_rules_1" "native/pubsub/femu_ps_core_rules.h" femu_ps_code_slot femu_ps_buf_target femu_ps_debug_escape femu_ps_hex_char femu_ps_hex_width femu_ps_utf8_put femu_ps_goog_prefix femu_ps_attribute_check
verify_kernel "femu_ps_core_rules_2" "native/pubsub/femu_ps_core_rules.h" femu_ps_message_check femu_ps_message_tail_check femu_ps_label_value_char femu_ps_scalar_count femu_ps_is_control femu_ps_project_shape femu_ps_core_find femu_ps_name_split_at
verify_kernel "femu_ps_core_rules_3" "native/pubsub/femu_ps_core_rules.h" femu_ps_filter_lex_action femu_ps_filter_punct femu_ps_filter_escape_ok femu_ps_filter_word_is femu_ps_filter_leaf_match femu_ps_filter_line_col femu_ps_id_table_room femu_ps_capture_room
verify_kernel "femu_ps_core_rules_4" "native/pubsub/femu_ps_core_rules.h" femu_ps_floor_div femu_ps_fraction_value femu_ps_subscription_unsupported femu_ps_topic_path_verdict femu_ps_topic_unstored femu_ps_subscription_path_verdict femu_ps_list_mark femu_ps_hex_digit
verify_kernel "femu_ps_core_words_1" "native/pubsub/femu_ps_core_words.h" femu_ps_word_ack_deadline_seconds femu_ps_word_push_config femu_ps_word_labels femu_ps_word_expiration_policy femu_ps_word_retain_acked_messages femu_ps_word_message_retention_duration femu_ps_word_retry_policy femu_ps_word_dead_letter_policy
verify_kernel "femu_ps_core_words_2" "native/pubsub/femu_ps_core_words.h" femu_ps_word_name femu_ps_word_topic femu_ps_word_enable_message_ordering femu_ps_word_filter femu_ps_word_state femu_ps_word_bigquery_config femu_ps_word_cloud_storage_config femu_ps_word_bigtable_config
verify_kernel "femu_ps_core_words_3" "native/pubsub/femu_ps_core_words.h" femu_ps_word_detached femu_ps_word_enable_exactly_once_delivery femu_ps_word_topic_message_retention_duration femu_ps_word_analytics_hub_subscription_info femu_ps_word_message_transforms femu_ps_word_tags femu_ps_word_satisfies_pzs femu_ps_word_schema_settings
verify_kernel "femu_ps_core_words_4" "native/pubsub/femu_ps_core_words.h" femu_ps_word_ingestion_data_source_settings femu_ps_word_message_storage_policy femu_ps_word_kms_key_name femu_ps_word_message_storage_policy_allowed_persistence_regions femu_ps_word_message_storage_policy_enforce_in_transit femu_ps_word_CloudPubSubDeadLetterSourceSubscription femu_ps_word_CloudPubSubDeadLetterSourceSubscriptionProject femu_ps_word_CloudPubSubDeadLetterSourceDeliveryCount
verify_kernel "femu_ps_core_words_5" "native/pubsub/femu_ps_core_words.h" femu_ps_word_CloudPubSubDeadLetterSourceTopicPublishTime femu_ps_op_clear femu_ps_op_iam femu_ps_op_grants femu_ps_op_num femu_ps_op_auth femu_ps_op_pull femu_ps_op_pend
verify_kernel "femu_ps_core_words_6" "native/pubsub/femu_ps_core_words.h" femu_ps_op_retry femu_ps_op_held femu_ps_op_res femu_ps_op_state femu_ps_op_c femu_ps_op_g femu_ps_op_u femu_ps_op_d
verify_kernel "femu_ps_core_words_7" "native/pubsub/femu_ps_core_words.h" femu_ps_op_l femu_ps_op_t femu_ps_op_s femu_ps_op_big femu_ps_subscription_field_kind femu_ps_topic_field_kind femu_ps_topic_policy_member femu_ps_dead_letter_source_attribute
verify_kernel "femu_ps_core_words_8" "native/pubsub/femu_ps_core_words.h" femu_ps_dlt_command femu_ps_snp_command
verify_kernel "femu_ps_error_scalar" "native/pubsub/femu_ps_error.c" femu_ps_utf8_scalar_at
verify_kernel "femu_ps_options" "native/pubsub/femu_ps_options.h" femu_ps_options_init
verify_kernel "femu_ps_message_id_mix" "native/pubsub/femu_ps_numbers.h" femu_ps_message_id_mix
# lane prove-pubsub-all end
# lane prove-rtdb-all: Realtime Database rules reader (white space, comments, format characters, lookahead), evaluator (UTF-8 decoding, case exceptions, methods), REST (array indexes, WebSocket fragment counts), request numbers
verify_kernel "femu_rtdb_lex_scan" "native/rtdb/femu_rtdb_rules_lex_scan.h" femu_rtdb_lex_is_format femu_rtdb_lex_is_line_terminator femu_rtdb_lex_is_space femu_rtdb_lex_past_format femu_rtdb_lex_line_end femu_rtdb_lex_closes_at femu_rtdb_lex_close_star femu_rtdb_lex_digit_ahead femu_rtdb_lex_after_lookahead femu_rtdb_lex_next_is femu_rtdb_lex_space_step femu_rtdb_lex_space_end \
  femu_rtdb_lex_quoted_end
verify_kernel "femu_rtdb_rules_parse_all" "native/rtdb/femu_rtdb_rules_parse.c" femu_rtdb_rules_java_space_separator femu_rtdb_rules_java_format is_radix_digit has_char fail_oom past_format skip_format peek_digit after_lookahead lex_next_is femu_rtdb_lex_past_format femu_rtdb_lex_digit_ahead femu_rtdb_lex_after_lookahead femu_rtdb_lex_next_is
verify_kernel "femu_rtdb_rules_eval_scan" "native/rtdb/femu_rtdb_rules_eval_scan.h" femu_rtdb_eval_utf8_next femu_rtdb_eval_case_differs femu_rtdb_eval_is_string_method femu_rtdb_eval_is_snapshot_method femu_rtdb_eval_takes_arguments femu_rtdb_eval_case_index femu_rtdb_eval_decimal_digit femu_rtdb_eval_url_kept femu_rtdb_eval_unit_point femu_rtdb_eval_hex_upper femu_rtdb_eval_equal_mode
verify_kernel "femu_rtdb_rest_scan_all" "native/rtdb/femu_rtdb_rest_scan.h" femu_rtdb_rest_decimal_step femu_rtdb_rest_index_key femu_rtdb_rest_array_length femu_rtdb_ws_fragment_count femu_rtdb_rest_is_bearer
verify_kernel "femu_rtdb_request_all" "native/rtdb/femu_rtdb_request.c" is_digit is_alpha digits_end decimal_grammar femu_rtdb_escapes_well_formed unicode_space_width java_space_width femu_rtdb_parse_i64 femu_rtdb_callback_is_safe
verify_kernel "femu_rtdb_rules_file_all" "native/rtdb/femu_rtdb_rules_file.c" index_name_trimmed_end index_name_segment_start index_name_is_priority valid_index_name lossy_lead_bits lossy_byte_ok lossy_scalar_at decode_lossy place_before has fail_oom at_char
verify_kernel "femu_rtdb_key_all" "native/rtdb/femu_rtdb_key.c" femu_rtdb_key_int32 femu_rtdb_name_compare femu_rtdb_validate_key
verify_kernel "femu_rtdb_json_scan" "native/rtdb/femu_rtdb_json_scan.h" femu_rtdb_json_hex_digit femu_rtdb_json_hex4 femu_rtdb_json_simple_escape femu_rtdb_json_low_at femu_rtdb_json_escape femu_rtdb_json_put_scalar femu_rtdb_json_position \
  femu_rtdb_json_digits_end femu_rtdb_json_number_scan femu_rtdb_json_string_end femu_rtdb_json_lone_action
verify_kernel "femu_rtdb_body_all" "native/rtdb/femu_rtdb_body.c" is_continuation femu_rtdb_body_malformed_len decimal_digits
verify_kernel "femu_rtdb_request_scan" "native/rtdb/femu_rtdb_request_scan.h" femu_rtdb_utf8_error_len
verify_kernel "femu_rtdb_path_scan" "native/rtdb/femu_rtdb_path_scan.h" femu_rtdb_path_slashes_end femu_rtdb_path_segment_end femu_rtdb_path_next_segment
verify_kernel "femu_rtdb_rules_unit_scan" "native/rtdb/femu_rtdb_rules_unit_scan.h" femu_rtdb_unit_pair_find femu_rtdb_unit_mapped \
  femu_rtdb_unit_pair_lower femu_rtdb_unit_chain_end femu_rtdb_unit_run_end
verify_kernel "femu_rtdb_scala_scan" "native/rtdb/femu_rtdb_scala_scan.h" femu_rtdb_scala_point femu_rtdb_scala_mix femu_rtdb_scala_mix_point
verify_kernel "femu_rtdb_rest_all" "native/rtdb/femu_rtdb_rest.c" femu_rtdb_scala_hash femu_rtdb_scala_improve
verify_kernel "femu_rtdb_lp_all" "native/rtdb/femu_rtdb_lp.h" femu_rtdb_lp_base64 femu_rtdb_lp_padding femu_rtdb_lp_unsigned
verify_kernel "femu_rtdb_tree_all" "native/rtdb/femu_rtdb_tree.c" femu_rtdb_tree_decode_key tree_encode_text tree_encode_int is_object femu_rtdb_tree_is_empty \
  put_u64 get_u64 tree_index_digits tree_index_key ancestor_lengths tree_rec_size \
  tree_rec_prio_tag tree_rec_node_tag tree_rec_prio_kind tree_rec_leaf_kind tree_put_u32 tree_get_u32 tree_rec_compare_mode \
  tree_priority_action tree_render_choice tree_array_bytes tree_merge_span tree_fits tree_merge_take_left tree_prio_compare_mode \
  tree_children_priority tree_existing_number
verify_kernel "femu_rtdb_script_all" "native/rtdb/femu_rtdb_script.h" femu_rtdb_script_hex
verify_kernel "femu_rtdb_json_script_all" "native/rtdb/femu_rtdb_json_script.h" femu_rtdb_json_script_nibble
verify_kernel "femu_rtdb_rules_store_all" "native/rtdb/femu_rtdb_rules_store.c" femu_rtdb_claim_is_reserved
verify_kernel "femu_rtdb_path_all" "native/rtdb/femu_rtdb_path.c" next_segment
verify_kernel "femu_rtdb_limits_all" "native/rtdb/femu_rtdb_limits.h" femu_rtdb_limits_production femu_rtdb_check_path_bytes femu_rtdb_check_depth femu_rtdb_check_string_bytes
verify_kernel "femu_rtdb_path_h_all" "native/rtdb/femu_rtdb_path.h" femu_rtdb_path_byte_len femu_rtdb_path_depth femu_rtdb_path_is_root
verify_kernel "femu_rtdb_path_order" "native/rtdb/femu_rtdb_path.c" femu_rtdb_path_cmp femu_rtdb_path_root last_key_start
verify_kernel "femu_rtdb_rules_check_types" "native/rtdb/femu_rtdb_rules_check.c" types_of types_method types_is types_meets types_union
verify_kernel "femu_rtdb_query_all" "native/rtdb/femu_rtdb_query.c" bound_kind_fits femu_rtdb_query_limit_to_first femu_rtdb_query_limit_to_last
verify_kernel "femu_rtdb_number_all" "native/rtdb/femu_rtdb_number.c" femu_rtdb_number_int i64_add_fits
verify_kernel "femu_rtdb_rest_access" "native/rtdb/femu_rtdb_rest.c" response_within_limit rules_mode_allows bypasses range_is_ranged start_selects_all requester_of coverage_over
verify_kernel "femu_rtdb_sse_query_all" "native/rtdb/femu_rtdb_sse_query.h" femu_rtdb_sse_bound_key_len
verify_kernel "femu_rtdb_push_id_all" "native/rtdb/femu_rtdb_push_id.c" femu_rtdb_split_mix femu_rtdb_push_id_init fresh_random
# rtdb round 11 lane A (rules)
verify_kernel "femu_rtdb_r11_case_letter" "native/rtdb/femu_rtdb_rules_case_scan.h" femu_rtdb_rules_plain_letter
verify_kernel "femu_rtdb_r11_case_map" "native/rtdb/femu_rtdb_rules_case_scan.h" femu_rtdb_rules_case_map
verify_kernel "femu_rtdb_r11_java_int" "native/rtdb/femu_rtdb_rules_java_int_scan.h" femu_rtdb_rules_java_int_digits
verify_kernel "femu_rtdb_r11_rules_anchors" "native/rtdb/femu_rtdb_rules_parse.c" regex_check_anchors
# rtdb round 11 lane B (request, hash, store)
verify_kernel "femu_rtdb_r11_b_sv" "native/rtdb/femu_rtdb_server_value.c" femu_rtdb_sv_sibling_allowed
verify_kernel "femu_rtdb_r11_b_unit" "native/rtdb/femu_rtdb_request.c" unit_is_day unit_is_hour unit_is_minute unit_is_second unit_is_milli unit_is_micro unit_is_nano
verify_kernel "femu_rtdb_r11_b_unit_nanos" "native/rtdb/femu_rtdb_request.c" unit_nanos
verify_kernel "femu_rtdb_r11_b_b64" "native/rtdb/femu_rtdb_hash.c" b64_quad digest_base64
verify_kernel "femu_rtdb_r11_b_fnv" "native/rtdb/femu_rtdb_rules_file.c" hash_bytes
verify_kernel "femu_rtdb_r11_b_duration" "native/rtdb/femu_rtdb_request.c" duration_unit_step duration_unit_start duration_whole_nanos
verify_kernel "femu_rtdb_r11_b_lossy" "native/rtdb/femu_rtdb_rules_store.c" lossy_bad lossy_put_fffd lossy_copy lossy_width lossy_step lossy_fill
# rtdb round 11 lane C (key, query)
verify_kernel "femu_rtdb_text_cap" "native/rtdb/femu_rtdb_text_cap.h" femu_rtdb_text_grown_cap
verify_kernel "femu_rtdb_options_all" "native/rtdb/femu_rtdb_options.h" femu_rtdb_options_init
verify_kernel "femu_rtdb_ws_order" "native/rtdb/femu_rtdb_ws_order.h" femu_rtdb_ws_order
verify_kernel "femu_rtdb_regex_guard" "native/rtdb/femu_rtdb_rules_regex.c" guard_exceeded word_exceeds_guard strings_adjacent_at_end u32_unique
verify_kernel "femu_rtdb_ws_index" "native/rtdb/femu_rtdb_ws_index.h" femu_rtdb_ws_index_room femu_rtdb_ws_index_capacity femu_rtdb_ws_index_next femu_rtdb_ws_index_home femu_rtdb_ws_probe_step femu_rtdb_ws_journal_room femu_rtdb_ws_journal_grow femu_rtdb_ws_hashed_after_add femu_rtdb_ws_hash_ordered femu_rtdb_ws_keys_room femu_rtdb_ws_window_full femu_rtdb_ws_window_holds femu_rtdb_ws_window_end_moves femu_rtdb_ws_place_step femu_rtdb_ws_forget_untouched femu_rtdb_ws_forget_spreads
verify_kernel "femu_rtdb_ws_hash" "native/rtdb/femu_rtdb_ws_hash.h" femu_rtdb_sip_rotl13 femu_rtdb_sip_rotl16 femu_rtdb_sip_rotl17 femu_rtdb_sip_rotl21 femu_rtdb_sip_rotl32 femu_rtdb_sip_add femu_rtdb_sip_round femu_rtdb_sip_absorb femu_rtdb_sip_le64 femu_rtdb_sip_last
verify_kernel "femu_rtdb_bytes" "native/rtdb/femu_rtdb_bytes.h" femu_rtdb_bytes_is
verify_kernel "femu_rtdb_sorted" "native/rtdb/femu_rtdb_sorted.h" femu_rtdb_sorted_common femu_rtdb_sorted_then femu_rtdb_bisect_mid femu_rtdb_bisect_lo femu_rtdb_bisect_hi femu_rtdb_first_repeat_step femu_rtdb_credentials_ambiguous femu_rtdb_last_match_step
verify_kernel "femu_rtdb_json_kinds" "native/rtdb/femu_rtdb_json.c" is_container
# rtdb round 12 lane D (rules)
verify_kernel "femu_rtdb_r12_token_end" "native/rtdb/femu_rtdb_rules_token_scan.h" femu_rtdb_rules_run_end femu_rtdb_rules_token_end
verify_kernel "femu_rtdb_r12_case_measure" "native/rtdb/femu_rtdb_rules_case_measure_scan.h" femu_rtdb_rules_case_neighbour femu_rtdb_rules_case_known_at femu_rtdb_rules_case_known femu_rtdb_rules_case_width femu_rtdb_rules_case_point femu_rtdb_rules_case_measure
verify_kernel "femu_rtdb_r12_error_place" "native/rtdb/femu_rtdb_rules_parse_scan.h" femu_rtdb_rules_line_start femu_rtdb_rules_terminator_start femu_rtdb_rules_counted_from femu_rtdb_rules_units_between femu_rtdb_rules_unit_char femu_rtdb_rules_error_place
verify_kernel "femu_rtdb_r12_puncts" "native/rtdb/femu_rtdb_rules_punct_scan.h" femu_rtdb_rules_punct_assigns femu_rtdb_rules_punct_level femu_rtdb_rules_punct_ends_alone
verify_kernel "femu_rtdb_r12_ranges" "native/rtdb/femu_rtdb_rules_range_scan.h" femu_rtdb_rules_in_ranges
verify_kernel "femu_rtdb_r12_methods" "native/rtdb/femu_rtdb_rules_method_scan.h" femu_rtdb_rules_is_val femu_rtdb_rules_is_child femu_rtdb_rules_is_parent femu_rtdb_rules_is_has_child femu_rtdb_rules_is_has_children femu_rtdb_rules_is_exists femu_rtdb_rules_is_get_priority femu_rtdb_rules_is_is_number femu_rtdb_rules_is_is_string femu_rtdb_rules_is_is_boolean femu_rtdb_rules_is_contains femu_rtdb_rules_is_begins_with femu_rtdb_rules_is_ends_with femu_rtdb_rules_is_replace femu_rtdb_rules_is_to_lower_case femu_rtdb_rules_is_to_upper_case femu_rtdb_rules_is_matches femu_rtdb_rules_is_is_order_by_child femu_rtdb_rules_is_encode_url femu_rtdb_rules_snapshot_method femu_rtdb_rules_string_method femu_rtdb_rules_method_named
verify_kernel "femu_rtdb_r12_unit_escape" "native/rtdb/femu_rtdb_rules_read_scan.h" femu_rtdb_rules_read_hex femu_rtdb_rules_unit_escape
verify_kernel "femu_rtdb_r12_slot_take" "native/rtdb/femu_rtdb_rules_read_scan.h" femu_rtdb_rules_slot_take
verify_kernel "femu_rtdb_r12_read_char" "native/rtdb/femu_rtdb_rules_read_scan.h" femu_rtdb_rules_read_char
verify_kernel "femu_rtdb_r12_lex_hex" "native/rtdb/femu_rtdb_rules_parse_scan.h" femu_rtdb_lex_hex_digit femu_rtdb_lex_hex
verify_kernel "femu_rtdb_r12_radix_value" "native/rtdb/femu_rtdb_rules_parse_scan.h" femu_rtdb_rules_radix_value
verify_kernel "femu_rtdb_r12_assignable" "native/rtdb/femu_rtdb_rules_parse_scan.h" femu_rtdb_rules_assignable
verify_kernel "femu_rtdb_r12_prefix_len" "native/rtdb/femu_rtdb_rules_eval.c" prefix_len
# rtdb round 12 lane E (request, rest, json, hash, server)
verify_kernel "femu_rtdb_r12_e_put" "native/rtdb/femu_rtdb_put_scan.h" femu_rtdb_put_char
verify_kernel "femu_rtdb_r12_e_path" "native/rtdb/femu_rtdb_path.c" femu_rtdb_path_contains femu_rtdb_path_is_priority leading_slashes femu_rtdb_path_is_info
verify_kernel "femu_rtdb_r12_e_path_format" "native/rtdb/femu_rtdb_path.c" femu_rtdb_path_format
verify_kernel "femu_rtdb_r12_e_etag" "native/rtdb/femu_rtdb_hash.c" put_null_etag as_etag
verify_kernel "femu_rtdb_r12_e_json_peek" "native/rtdb/femu_rtdb_json.c" peek_is
verify_kernel "femu_rtdb_r12_e_pairs" "native/rtdb/femu_rtdb_request.c" byte_end ampersands_end next_pair param_capacity
verify_kernel "femu_rtdb_r12_e_location" "native/rtdb/femu_rtdb_request.c" strip_json_suffix first_segment_is_settings
verify_kernel "femu_rtdb_r12_e_stream" "native/rtdb/femu_rtdb_stream_scan.h" femu_rtdb_stream_event_path
verify_kernel "femu_rtdb_r12_e_jd_parts" "native/rtdb/femu_rtdb_json.c" digit_or_zero layout_whole put_digits layout_fraction layout_exponent
verify_kernel "femu_rtdb_r12_e_jd" "native/rtdb/femu_rtdb_json.c" layout_power layout_scientific end_whole end_fraction end_scientific exponent_magnitude layout_plain layout_unsigned femu_rtdb_java_double_layout
# rtdb round 12 lane C (key, excuses)
verify_kernel "femu_rtdb_r12_c_namespace" "native/rtdb/femu_rtdb_namespace.c" name_lower without_port first_dot is_numeric host_label femu_rtdb_namespace_project_len
verify_kernel "femu_rtdb_r12_c_push_next" "native/rtdb/femu_rtdb_push_id.c" push_char femu_rtdb_push_id_from_state femu_rtdb_push_id_current femu_rtdb_push_id_next
# Auth and Storage request checks (lane prove-auth-storage).
verify_kernel "femu_svc_decimal" "native/services/femu_svc_decimal.h" femu_svc_decimal_bounded femu_svc_decimal_i64
verify_kernel "femu_svc_ascii" "native/services/femu_svc_ascii.h" femu_svc_lower femu_svc_ieq femu_svc_prefix femu_svc_find femu_svc_after_last femu_svc_blank_end femu_svc_blank_start
verify_kernel "femu_storage_scan" "native/services/femu_storage_scan.h" femu_storage_bucket_name_ok femu_storage_header_safe femu_storage_empty_segment femu_storage_unreadable_name femu_storage_no_control femu_storage_object_name_ok femu_storage_object_name_violation femu_storage_plus_decimal femu_storage_range_window femu_storage_range femu_storage_star femu_storage_any_case_unit femu_storage_declared_total femu_storage_span femu_storage_content_spec femu_storage_content_range femu_storage_open_range femu_storage_csv_count
verify_kernel "femu_auth_scan" "native/services/femu_auth_scan.h" auth_is_ascii_space auth_sat_add_i64 auth_sat_sub_i64 auth_millis_whole_second auth_keypad_digit femu_auth_phone_byte auth_js_space_len femu_auth_control_at femu_auth_has_control femu_auth_utf8_chars femu_auth_utf16_units femu_auth_uid_refusal femu_auth_password_refusal femu_auth_email_identifier femu_auth_http_uri femu_auth_scheme_rest femu_auth_uri_absolute femu_auth_refresh_number femu_auth_key_at femu_auth_query_has_key
# lane rtdb-regex-neon
verify_kernel "femu_rtdb_regex_cmp" "native/rtdb/femu_rtdb_regex_cmp.h" femu_rtdb_regex_cmp_u32 femu_rtdb_regex_cmp_pair femu_rtdb_regex_cmp_u32_range femu_rtdb_regex_cmp_edge_by_unit femu_rtdb_regex_cmp_triple femu_rtdb_regex_range_intersect femu_rtdb_regex_range_mode femu_rtdb_regex_edge_can_join
verify_kernel "femu_rtdb_regex_edges" "native/rtdb/femu_rtdb_regex_edges.h" femu_rtdb_regex_edges_target femu_rtdb_regex_edges_covered femu_rtdb_regex_edges_disjoint femu_rtdb_regex_edges_chain_ok femu_rtdb_regex_edges_aligned femu_rtdb_regex_u16_eq femu_rtdb_regex_u32_eq
verify_kernel "femu_rtdb_regex_edges_algo" "native/rtdb/femu_rtdb_regex_edges.h" femu_rtdb_regex_edges_merge_sorted femu_rtdb_regex_remap_edges femu_rtdb_regex_next_gap femu_rtdb_regex_product_next_overlap
verify_kernel "femu_rtdb_regex_algo_det" "native/rtdb/femu_rtdb_regex_algo.h" femu_rtdb_regex_events_sorted_prefix femu_rtdb_regex_event_step femu_rtdb_regex_compact_held femu_rtdb_regex_run_clip femu_rtdb_regex_radix_prefix
verify_kernel "femu_rtdb_regex_algo_refine" "native/rtdb/femu_rtdb_regex_algo.h" femu_rtdb_regex_incoming_run femu_rtdb_regex_sig_group_end femu_rtdb_regex_split_analyze
verify_kernel "femu_rtdb_regex_algo_dead" "native/rtdb/femu_rtdb_regex_algo.h" femu_rtdb_regex_prefix_sum femu_rtdb_regex_mark_predecessors femu_rtdb_regex_build_live_map femu_rtdb_regex_run_starts_admit femu_rtdb_regex_edge_hi_next
verify_kernel "femu_rtdb_regex_alloc" "native/rtdb/femu_rtdb_regex_alloc.h" femu_rtdb_regex_reserve_cap femu_rtdb_regex_block_size_fits femu_rtdb_regex_block_next_cap femu_rtdb_regex_interner_grow femu_rtdb_regex_hash_slot femu_rtdb_regex_probe_next femu_rtdb_regex_sort_work femu_rtdb_regex_sat_add_work femu_rtdb_regex_state_limit_ok femu_rtdb_regex_edge_limit_ok femu_rtdb_regex_product_limit_ok femu_rtdb_regex_complement_limit_ok femu_rtdb_regex_interval_hi femu_rtdb_regex_radix_byte femu_rtdb_regex_leading_wildcard
verify_kernel "femu_rtdb_regex_logic_counted" "native/rtdb/femu_rtdb_regex_logic.h" femu_rtdb_regex_is_optional_range femu_rtdb_regex_sig_pack femu_rtdb_regex_counted_shortcut femu_rtdb_regex_counted_init_key femu_rtdb_regex_counted_root_accepts femu_rtdb_regex_counted_indexed_accepts femu_rtdb_regex_counted_root_next femu_rtdb_regex_counted_copy_action femu_rtdb_regex_counted_nullable_restart femu_rtdb_regex_counted_pair_source
verify_kernel "femu_rtdb_regex_logic_reader" "native/rtdb/femu_rtdb_regex_logic.h" femu_rtdb_regex_mode_range_end femu_rtdb_regex_ast_is_simple femu_rtdb_regex_ast_concat_action femu_rtdb_regex_ast_arity femu_rtdb_regex_string_ends_pool femu_rtdb_regex_shorthand_kind femu_rtdb_regex_class_range_bad femu_rtdb_regex_classify_atom femu_rtdb_regex_expr_stops femu_rtdb_regex_units_buf_fits femu_rtdb_regex_encode_scalar femu_rtdb_regex_encode_pattern
verify_kernel "femu_rtdb_regex_ops_graph" "native/rtdb/femu_rtdb_regex_ops.h" femu_rtdb_regex_init_seen femu_rtdb_regex_next_unseen_edge femu_rtdb_regex_swap_remove femu_rtdb_regex_shift_u32s femu_rtdb_regex_shift_edge_target femu_rtdb_regex_zero_u32s femu_rtdb_regex_interner_span femu_rtdb_regex_copy_units
verify_kernel "femu_rtdb_regex_ops_auto" "native/rtdb/femu_rtdb_regex_ops.h" femu_rtdb_regex_concat_words_step femu_rtdb_regex_concat_optional_match femu_rtdb_regex_is_empty_word_state femu_rtdb_regex_union_step_action femu_rtdb_regex_optional_plan femu_rtdb_regex_fail_transition femu_rtdb_regex_count_in_edges femu_rtdb_regex_scatter_sources femu_rtdb_regex_push_compile_tasks
verify_kernel "femu_rtdb_regex_ops_ast" "native/rtdb/femu_rtdb_regex_ops.h" femu_rtdb_regex_ast_init_literal femu_rtdb_regex_ast_init_range femu_rtdb_regex_ast_leaf_step femu_rtdb_regex_stack_pop femu_rtdb_regex_frame_can_join femu_rtdb_regex_next_unit femu_rtdb_regex_class_step femu_rtdb_regex_take_unit
verify_kernel "femu_rtdb_regex_direct" "native/rtdb/femu_rtdb_rules_regex.c" hash_words graph_merge_runs femu_rtdb_regex_pairs_dedup femu_rtdb_regex_parse_repeat
verify_kernel "femu_rtdb_regex_steps_loops" "native/rtdb/femu_rtdb_regex_steps.h" femu_rtdb_regex_emit_events femu_rtdb_regex_drain_held femu_rtdb_regex_radix_count femu_rtdb_regex_radix_scatter femu_rtdb_regex_remap_targets
verify_kernel "femu_rtdb_regex_steps_scalar" "native/rtdb/femu_rtdb_regex_steps.h" femu_rtdb_regex_peek_is femu_rtdb_regex_counted_exceeds_guard femu_rtdb_regex_ast_can_alloc femu_rtdb_regex_pool_can_join femu_rtdb_regex_plus_runs_eligible femu_rtdb_regex_product_step femu_rtdb_regex_runs_init_state femu_rtdb_regex_counted_nullable_pair_accepts
# Firestore and Storage request, index, quota and routing decisions.
verify_kernel "femu_fs_segment_lane" "native/services/femu_fs_segment.h" femu_fs_segment_simple femu_fs_segment_escapes femu_fs_quote_segment
verify_kernel "femu_fs_aggregation_order_lane" "native/services/femu_fs_aggregation_order.h" femu_fs_path_order_bytes
verify_kernel "femu_fs_create_bytes_lane" "native/services/femu_fs_create_bytes.h" femu_fs_create_bytes_text
verify_kernel "femu_pipeline_value_wire_lane" "native/services/femu_pipeline_value_wire.h" femu_pipeline_unpadded femu_pipeline_first_kind femu_pipeline_digits_valid
verify_kernel "femu_storage_quota_scan" "native/services/femu_storage_quota_scan.h" femu_storage_quota_admits femu_storage_quota_key_at femu_storage_quota_key_find femu_storage_quota_digits_end femu_storage_quota_size_value femu_storage_quota_counted
verify_kernel "femu_storage_pal_lane" "native/services/femu_storage_pal.h" femu_storage_bucket_problem
verify_kernel "femu_fs_json_syntax_lane" "native/services/femu_fs_json_syntax.h" femu_fs_json_syntax_ends_with
verify_kernel "femu_storage_form_scan" "native/services/femu_storage_form_scan.h" femu_storage_form_space_len femu_storage_form_last_char_start femu_storage_form_char_len femu_storage_form_malformed_len femu_storage_form_lead_end femu_storage_form_trail_start femu_storage_form_at femu_storage_form_find
verify_kernel "femu_storage_versions_scan" "native/services/femu_storage_versions_scan.h" femu_storage_fields_next_depth femu_storage_fields_comma femu_storage_vs_blank_end femu_storage_vs_blank_start femu_storage_version_key_shape
verify_kernel "femu_storage_multipart_scan" "native/services/femu_storage_multipart_scan.h" femu_storage_delim_candidate femu_storage_mp_blank_end femu_storage_delim_tail
verify_kernel "femu_fs_index_lane" "native/services/femu_fs_index.c" fsi_mode_ordered fsi_map_op fsi_map_uop fsi_mode_for fsi_production_rules fsi_assumes_missing
verify_kernel "femu_fs_webchannel_lane" "native/services/femu_fs_webchannel.c" code_index
verify_kernel "femu_storage_config_lane" "native/services/femu_storage_config.c" sc_is_space sr_hex sr_is_json_api
verify_kernel "femu_storage_xml_lane" "native/services/femu_storage_xml.c" sx_is_space sx_nibble sx_sat_add
verify_kernel "femu_storage_md5" "native/services/femu_storage_md5.h" st_md5_init
verify_kernel "femu_storage_name_hash" "native/services/femu_storage_name_hash.h" femu_storage_name_hash
verify_kernel "femu_cow_btree_sat_add" "native/store/femu_cow_btree.h" femu_btree_sat_add
verify_kernel "femu_storage_cors_text" "native/services/femu_storage_cors_text.h" femu_storage_cors_method_ok femu_storage_cors_origin_ok femu_storage_cors_header_ok
verify_kernel "femu_storage_escape_scan" "native/services/femu_storage_escape_scan.h" femu_storage_escapes_ok
verify_kernel "femu_fs_text_scan" "native/services/femu_fs_text_scan.h" femu_fs_export_segment_ok femu_fs_admin_id_ok femu_fs_proper_suffix
verify_kernel "femu_fs_webchannel_utf16" "native/services/femu_fs_webchannel.c" femu_wc_utf16_units femu_wc_decimal_digits
verify_kernel "femu_storage_bytes_order" "native/services/femu_storage_bytes_order.h" femu_storage_bytes_cmp
verify_kernel "femu_fs_utf16" "native/services/femu_fs_utf16.h" femu_fs_utf16_units
verify_kernel "femu_storage_bucket_name" "native/services/femu_storage_bucket_name.h" femu_storage_bucket_chars_ok femu_storage_bucket_components_ok femu_storage_bucket_ip_shaped femu_storage_bucket_google femu_storage_bucket_rule
verify_kernel "femu_fs_scalar" "native/services/femu_fs_scalar.h" femu_fs_splitmix64 femu_fs_decimal_digits femu_fs_budget_raise
verify_kernel "femu_fs_index_id" "native/services/femu_fs_index_id.h" femu_fs_index_id_ok
verify_kernel "femu_storage_glob_scan" "native/services/femu_storage_glob_scan.h" femu_storage_glob_member
verify_kernel "femu_fs_duration" "native/services/femu_fs_duration.h" femu_fs_duration_parse
verify_kernel "femu_storage_boundary_scan" "native/services/femu_storage_boundary_scan.h" femu_storage_param_end femu_storage_boundary_text_ok femu_storage_boundary_value
verify_kernel "femu_storage_path_scan" "native/services/femu_storage_path_scan.h" femu_storage_slashes_end femu_storage_segment_end femu_storage_host_port_ok
verify_kernel "femu_storage_base64" "native/services/femu_storage_base64.h" femu_storage_b64_char femu_storage_b64_or_pad femu_storage_base64
verify_kernel "femu_storage_varint" "native/services/femu_storage_varint.h" femu_storage_varint_put
verify_kernel "femu_storage_digest_text" "native/services/femu_storage_digest_text.h" femu_storage_hex_digest_eq
verify_kernel "femu_fs_language_tag" "native/services/femu_fs_language_tag.h" femu_fs_language_tag_ok
verify_kernel "femu_fs_collection_scan" "native/services/femu_fs_collection_scan.h" femu_fs_last_collection
verify_kernel "femu_storage_part_split" "native/services/femu_storage_part_split.h" femu_storage_part_bare femu_storage_blank_line femu_storage_part_content_end
verify_kernel "femu_storage_conditions" "native/services/femu_storage_conditions.h" femu_storage_precondition femu_storage_spool_limit femu_storage_before_cursor femu_storage_rules_apply femu_storage_slot_open femu_storage_ac_json femu_storage_ac_operation femu_storage_be32_put
verify_kernel "femu_storage_base64_loose" "native/services/femu_storage_base64_loose.h" femu_storage_loose_bits femu_storage_loose_end femu_storage_loose_decode
verify_kernel "femu_storage_percent" "native/services/femu_storage_percent.h" femu_storage_unreserved femu_storage_rfc5987_keeps femu_storage_percent_put femu_storage_bare_word
verify_kernel "femu_fs_admin_scalar" "native/services/femu_fs_admin_scalar.h" femu_fs_cooldown_seconds femu_fs_next_capacity femu_fs_span_over femu_fs_composite_refusal femu_fs_dimension_value femu_fs_field_covers femu_fs_digits_end femu_fs_all_zeros femu_fs_uuid_high femu_fs_uuid_low femu_fs_index_number
verify_kernel "femu_fs_index_scalar" "native/services/femu_fs_index_scalar.h" femu_fs_count_order femu_fs_index_mode_same femu_fs_implied_source
verify_kernel "femu_fs_webchannel_scan" "native/services/femu_fs_webchannel_scan.h" femu_wc_line_end femu_wc_token_end femu_wc_head_path femu_wc_map_key femu_wc_decimal_put femu_wc_array_fits femu_wc_batch_fits femu_wc_session_keeps femu_wc_poll_wait femu_wc_discard_first femu_wc_discard_after
verify_kernel "femu_svc_text_out" "native/services/femu_svc_text_out.h" femu_svc_url_char femu_svc_sextet femu_svc_base64url femu_svc_hex_char femu_svc_hex femu_svc_copy_text femu_svc_lower_copy
verify_kernel "femu_fs_index_rules" "native/services/femu_fs_index_rules.h" femu_fs_filter_role femu_fs_equality_refusal femu_fs_ordered_composite femu_fs_refusal_recorded femu_fs_name_at femu_fs_name_descending femu_fs_array_equalities_ok femu_fs_database_state femu_fs_be64_get
verify_kernel "femu_storage_requests" "native/services/femu_storage_requests.h" femu_storage_list_item femu_storage_utf8_prefix femu_storage_joined femu_storage_bucket_path femu_storage_length_verdict femu_storage_upload_capacity femu_storage_guards_conflict femu_storage_debug_class femu_storage_in_offsets femu_storage_handler_kind femu_storage_closing_delimiter
verify_kernel "femu_fs_merge_rules" "native/services/femu_fs_merge_rules.h" femu_fs_explicit_name femu_fs_atom_role femu_fs_merge_shape femu_fs_merge_stage femu_fs_name_direction_ok femu_fs_automatic_mode femu_fs_descending_pair femu_fs_mode_member femu_fs_parent_bytes femu_fs_ordinary
verify_kernel "femu_svc_split" "native/services/femu_svc_split.h" femu_svc_split_next femu_svc_buffer_capacity femu_svc_token_middle
verify_kernel "femu_storage_routes" "native/services/femu_storage_routes.h" femu_storage_ac_firebase femu_storage_ac_resource femu_storage_ac_xml femu_storage_ac_profile femu_storage_bucket_request femu_storage_entry_order
verify_kernel "femu_storage_route_words" "native/services/femu_storage_routes.h" femu_storage_method_code femu_storage_end_user femu_storage_cors_header femu_storage_hash_name femu_storage_millis
verify_kernel "femu_fs_webchannel_form" "native/services/femu_fs_webchannel_form.h" femu_wc_key_fits femu_wc_json_escape femu_wc_project_end femu_wc_ack_verdict femu_wc_sid_present femu_wc_silence_due
# Storage response and MD5 kernels, shared comparison and WebChannel session checks.
verify_kernel "femu_md5_steps" "native/crypto/femu_md5_block.h" femu_md5_rotl femu_md5_word femu_md5_step_f femu_md5_step_g femu_md5_step_h femu_md5_step_i femu_md5_add
verify_kernel "femu_md5_rounds" "native/crypto/femu_md5_block.h" femu_md5_round1 femu_md5_round2 femu_md5_round3 femu_md5_round4
verify_kernel "femu_md5_message" "native/crypto/femu_md5_block.h" femu_md5_block femu_md5_blocks femu_md5_bits_byte femu_md5_pad_byte femu_md5_pad femu_md5_last femu_md5_put femu_md5_finish femu_md5_digest
verify_kernel "femu_svc_same" "native/services/femu_svc_same.h" femu_svc_same femu_svc_text_is femu_svc_u64
verify_kernel "femu_storage_answers" "native/services/femu_storage_answers.h" femu_storage_status_has_text femu_storage_bucket_cors_applies femu_storage_label_kind_ok femu_storage_zero_retention femu_storage_xml_byte femu_storage_rollback_due femu_storage_token_verdict femu_storage_checksum_fault
verify_kernel "femu_storage_places" "native/services/femu_storage_answers.h" femu_storage_draw_generation femu_storage_spills femu_storage_append_place femu_storage_names_any femu_storage_note_step femu_storage_span_held
verify_kernel "femu_fs_webchannel_session" "native/services/femu_fs_webchannel_session.h" femu_wc_session_reach femu_wc_long_poll_wait femu_wc_request_kind femu_wc_form_field
# Auth settings, parsing, formatting and tenant administration.
verify_kernel "femu_oidc_refresh_split" "native/services/femu_oidc_refresh_budget.h" femu_oidc_refresh_auth_time femu_oidc_refresh_field_ok
verify_kernel "femu_auth_oidc_scan" "native/services/femu_auth_oidc_scan.h" oidc_authority_len
verify_kernel "femu_auth_token_scan" "native/services/femu_auth_token_scan.h" femu_auth_jwt_shape femu_auth_jwt_dots femu_auth_text_is femu_auth_session_sign_mode femu_auth_service_account_kind femu_auth_signer_key_tried
verify_kernel "femu_auth_import_scan" "native/services/femu_auth_import_scan.h" femu_auth_hash_text_imported femu_auth_imported_number_ok femu_auth_imported_step
verify_kernel "femu_auth_tenant_scan" "native/services/femu_auth_tenant_scan.h" femu_auth_tenant_id_ok femu_auth_record_readable femu_auth_view_account_verdict
verify_kernel "femu_bearer_scan" "native/services/femu_bearer_scan.h" femu_bearer_expired_at femu_bearer_expiry_verdict femu_bearer_issuer_ok femu_bearer_plain femu_bearer_tenant_route femu_bearer_account_verdict
verify_kernel "femu_auth_project_scan" "native/services/femu_auth_project_scan.h" femu_auth_project_scoped
verify_kernel "femu_auth_text_scan" "native/services/femu_auth_text_scan.h" femu_auth_prefixed_id_ok femu_auth_plain_text_ok femu_appcheck_header_value_ok femu_appcheck_port_ok femu_auth_config_phone_ok femu_auth_path_under femu_auth_readable_tenant_id_ok
verify_kernel "femu_appcheck_scan" "native/services/femu_appcheck_scan.h" femu_appcheck_hex_digit femu_appcheck_debug_token femu_appcheck_digest femu_appcheck_rest_operation femu_appcheck_text_ok femu_appcheck_octet_end femu_appcheck_octet_ok femu_appcheck_ipv4 femu_appcheck_bad_escape
verify_kernel "femu_auth_value_scan" "native/services/femu_auth_value_scan.h" femu_auth_i64_text femu_auth_totp_digits femu_auth_totp_int_ok femu_auth_generated_tenant_id femu_auth_cmp_optional_i64
verify_kernel "femu_auth_field_scan" "native/services/femu_auth_field_scan.h" femu_auth_session_seq femu_auth_email_storable femu_auth_region_code femu_auth_duration_text
verify_kernel "femu_auth_seen_set" "native/services/femu_auth_seen_set.h" femu_auth_seen_slots femu_auth_seen_add
verify_kernel "femu_auth_route_scan" "native/services/femu_auth_route_scan.h" femu_auth_route_end_user femu_auth_route_v2_mfa femu_auth_route_project_method femu_auth_route_admin_config femu_auth_route_client femu_auth_route_admin
verify_kernel "femu_auth_byte_scan" "native/services/femu_auth_byte_scan.h" femu_auth_phone_e164 femu_auth_authorized_domain femu_auth_visible_from femu_auth_valid_url femu_auth_stored_seq femu_auth_digits_end femu_auth_u64_at femu_auth_saml_row_ok femu_auth_tenant_refresh_split
verify_kernel "femu_appcheck_text_out" "native/services/femu_appcheck_text_out.h" femu_appcheck_hex femu_appcheck_copy_label
verify_kernel "femu_auth_text_out" "native/services/femu_auth_text_out.h" femu_auth_uri_comp_plain femu_auth_css_url_safe femu_auth_html_escape femu_auth_debug_escape femu_auth_owner_prefix_text femu_auth_uuid4_text femu_auth_base62_char femu_auth_base62_id femu_auth_imported_password_code
verify_kernel "femu_auth_pair_scan" "native/services/femu_auth_pair_scan.h" femu_auth_query_pair femu_auth_pct_at femu_auth_query_name_is femu_auth_query_last
verify_kernel "femu_auth_shape_scan" "native/services/femu_auth_shape_scan.h" femu_auth_millis_at femu_auth_pending_credential_dot femu_auth_ascii_upper_copy femu_auth_dot_segments
verify_kernel "femu_appcheck_labels" "native/services/femu_appcheck_labels.h" femu_appcheck_service_label femu_appcheck_mode_label femu_appcheck_category_label femu_appcheck_http_reason femu_appcheck_failure_code femu_appcheck_admin_rejection femu_appcheck_effective_mode
verify_kernel "femu_auth_labels" "native/services/femu_auth_labels.h" femu_auth_password_refusal_text femu_auth_uid_refusal_text femu_auth_mfa_state_name
verify_kernel "femu_profile_labels" "native/services/femu_profile_labels.h" femu_profile_name femu_profile_banner_line femu_profile_switch_text femu_profile_setup_default
verify_kernel "femu_auth_name_scan" "native/services/femu_auth_name_scan.h" femu_auth_name_here femu_auth_name_find femu_auth_key_text femu_auth_tenant_name_ok femu_auth_space3 femu_auth_space_at femu_auth_wide_space femu_auth_wipe
verify_kernel "femu_auth_time_scan" "native/services/femu_auth_time_scan.h" femu_auth_refresh_epoch femu_auth_expired femu_auth_custom_token_times_ok femu_auth_page_size femu_auth_totp_enabled femu_auth_hour_start femu_auth_instant_order femu_auth_totp_step femu_oidc_pending_size femu_auth_splitmix
# Auth profile defaults, bearer results, and configuration keys.
verify_kernel "femu_authcfg_profile_rules" "native/services/femu_authcfg_profile_rules.h" femu_profile_default_mode femu_profile_debug_mode femu_profile_email_privacy femu_profile_explicit_key femu_profile_source_text femu_profile_mfa_text femu_profile_tenant_text femu_profile_bucket_text femu_profile_task_text
verify_kernel "femu_authcfg_profile_values" "native/services/femu_authcfg_profile_values.h" femu_profile_binary_text
verify_kernel "femu_authcfg_profile_append" "native/services/femu_authcfg_profile_append.h" femu_profile_append
verify_kernel "femu_authcfg_bearer_rules" "native/services/femu_authcfg_bearer_rules.h" femu_bearer_unsigned_header femu_bearer_scope_required femu_bearer_time_valid femu_bearer_message_capacity femu_bearer_fixed_refusal
verify_kernel "femu_authcfg_policy" "native/services/femu_authcfg_policy.h" cfg_policy_default
verify_kernel "femu_authcfg_store_keys" "native/services/femu_authcfg_store_keys.h" auth_config_store_key_count auth_config_store_key_at
verify_kernel "femu_authcfg_bearer_result" "native/services/femu_authcfg_bearer_result.h" bearer_refuse bearer_take_payload
# Firestore pipeline source, shape, and gRPC argument checks.
verify_kernel "femu_pipeline_source_decisions" "native/services/femu_pipeline_source_decisions.h" femu_src_path_start femu_src_segment femu_src_path_end femu_src_group_error femu_src_nested_problem femu_src_nested_supported femu_src_check_literal femu_src_duplicate femu_src_argument femu_src_path_action femu_src_early_arity femu_src_registry_arity femu_src_check_ids femu_src_read_refs femu_src_plan
verify_kernel "femu_pipeline_shape_decisions" "native/services/femu_pipeline_shape_decisions.h" femu_shape_singleton femu_shape_map_fits femu_shape_text femu_shape_call_fields femu_shape_args femu_shape_search_args femu_shape_envelope femu_shape_candidate
verify_kernel "femu_pipeline_grpc_decisions" "native/services/femu_pipeline_grpc_decisions.h" femu_pg_message femu_pg_subfield fs_pg_supported_value femu_pg_extended_value femu_pg_atom_kind femu_pg_integer_size femu_pg_stream_done femu_pg_frame_fits femu_pg_exact_array femu_pg_recorded_entry femu_pg_request_field femu_pg_commit_error femu_pg_empty_result femu_pg_text_size femu_pg_status
# Managed Firestore export buffers, wire encoding, and journal partitions.
verify_kernel "femu_fs_buffer_plan" "native/services/femu_fs_managed_wire.h" femu_fs_buffer_target femu_fs_record_capacity
verify_kernel "femu_fs_proto_key" "native/services/femu_fs_managed_wire.h" femu_fs_proto_key femu_fs_proto_split femu_fs_proto_window femu_fs_proto_payload femu_fs_proto_skip
verify_kernel "femu_fs_managed_bytes" "native/services/femu_fs_managed_wire.h" femu_fs_managed_get64 femu_fs_managed_put64 femu_fs_journal_header femu_fs_journal_unpack
verify_kernel "femu_fs_journal_plan" "native/services/femu_fs_managed_decide.h" femu_fs_journal_room femu_fs_journal_pad femu_fs_journal_zeroes femu_fs_journal_payload femu_fs_journal_kind femu_fs_journal_problem femu_fs_journal_step
verify_kernel "femu_fs_managed_partition" "native/services/femu_fs_managed_decide.h" femu_fs_export_partitions femu_fs_export_files femu_fs_export_kind femu_fs_export_match femu_fs_import_kind femu_fs_import_prefix
verify_kernel "femu_fs_managed_paths" "native/services/femu_fs_managed_decide.h" femu_fs_import_parent femu_fs_import_project
verify_kernel "femu_fs_managed_schema" "native/services/femu_fs_managed_values.h" me_prop_add_code femu_fs_schema_code femu_fs_property_meaning femu_fs_schema_walk femu_fs_entity_writable
verify_kernel "femu_fs_managed_entity" "native/services/femu_fs_managed_values.h" femu_fs_property_field femu_fs_property_value femu_fs_embedded_kind femu_fs_reference_complete femu_fs_vector_slot femu_fs_vector_numeric
verify_kernel "femu_fs_managed_time" "native/services/femu_fs_managed_values.h" femu_fs_entity_micros femu_fs_entity_seconds
# Suite import path handling and RTDB artifact parsing.
verify_kernel "femu_cli_suite_path" "tools/femu_cli_suite_policy.h" suite_path_bytes suite_leaf_fits suite_parent_at suite_relative
verify_kernel "femu_cli_suite_budgets" "tools/femu_cli_suite_policy.h" suite_ttl_offset suite_object_fits suite_charge_blob suite_add_totals suite_partition_matches
verify_kernel "femu_cli_suite_products" "tools/femu_cli_suite_policy.h" suite_manifest_shape suite_field_path_fits suite_fields_supported suite_named_count suite_first_run suite_bucket_mode suite_file_action suite_reply suite_selected_product
verify_kernel "femu_cli_rtdb_ops" "tools/femu_cli_rtdb_policy.h" rtdb_line_end rtdb_oracle_operation rtdb_kind_letter rtdb_number_radix rtdb_increment_form
verify_kernel "femu_cli_rtdb_rules" "tools/femu_cli_rtdb_policy.h" rtdb_hex_capacity rtdb_case_option rtdb_rules_result rtdb_rules_prefix_len
# Storage glob cursors and object version admission.
verify_kernel "femu_storage_glob_decode" "native/services/femu_storage_glob_rules.h" sg_next_char sg_first_class sg_class_start sg_class_close sg_after_stars
verify_kernel "femu_storage_glob_compile" "native/services/femu_storage_glob_rules.h" sg_plain_kind sg_workspace_fits sg_program_fits sg_directory sg_emit
verify_kernel "femu_storage_glob_match" "native/services/femu_storage_glob_rules.h" sg_clear sg_visit sg_steps
verify_kernel "femu_storage_version_flags" "native/services/femu_storage_version_rules.h" vs_tri vs_bucket_known vs_metageneration vs_key_capacity vs_label_action vs_grown vs_mask_index
verify_kernel "femu_storage_version_masks" "native/services/femu_storage_version_rules.h" vs_name_end vs_group_length vs_child_action vs_projection vs_selection vs_hash_base
# femu-registry-end
# femu-registry-begin (option check only; kept out of the cache key, as it cannot change a result)
for arg in "$@"; do
  case "$arg" in
    --no-cache|--force) ;;
    *) echo "Unknown option: $arg (supported: --no-cache, --force)" >&2; exit 2 ;;
  esac
done
# femu-registry-end
schedule_kernels
femu_finish "All ${KERNEL_TOTAL} C-with-PAL kernels verified (unbounded separation-logic & arithmetic proofs, zero assumes)"
