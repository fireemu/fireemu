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
verify_kernel "femu_rtdb_json_scalar" "native/rtdb/femu_rtdb_json.c" hex_value
verify_kernel "femu_unicode_scalar" "native/base/femu_unicode.h" fu_ignore fu_line fu_letter fu_mid fu_group
verify_kernel "femu_order_key_scalar" "native/codec/femu_order_key.c" map_wire_status raw_f64_is_nan stuff_byte
verify_kernel "femu_crypto_scalar" "native/crypto/femu_crypto.c" md5_rotl32 sha1_rotl32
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
  femu_b64url_encoded_len femu_b64url_decoded_len femu_sha256_rotr32 femu_crc32c_byte_sw femu_sha256_compress_block rsa_quarter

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
  femu_ps_pb_stream_lease_seconds femu_ps_pb_ack_deadline_admitted femu_ps_pb_base64url_value

# 15d. femu_ps_snapshot.{h,c}: the reference's string and snapshot reference estimates, the 64 MiB budget (3 kernels)
verify_kernel "femu_ps_snapshot" "native/pubsub/femu_ps_snapshot.c" \
  femu_ps_snapshot_string_bytes femu_ps_snapshot_reference_bytes femu_ps_snapshot_budget_fits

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
  femu_rtdb_key_byte_forbidden femu_rtdb_key_find_forbidden femu_rtdb_key_int_value femu_rtdb_int_key_cmp femu_rtdb_utf16_rank decode_at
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
verify_kernel "femu_calendar_duration" "native/io/femu_calendar_duration.h" femu_calendar_digit_fits femu_calendar_clamp_day femu_calendar_next_month femu_calendar_can_rewind femu_clock_delta_unit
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
verify_kernel "femu_host_guard" "native/io/femu_host_guard.h" femu_host_port_ok femu_host_is_ipv4 femu_host_normalize_name
verify_kernel "femu_fs_managed_export" "native/services/femu_fs_managed_export.h" femu_leveldb_mask_crc femu_fs_managed_collection_limit_ok femu_fs_managed_parse_gcs femu_fs_managed_output_name_local

verify_kernel "femu_grpc_diag" "native/wire/femu_grpc_diag.c" grpc_header_bytes femu_grpc_end_class femu_grpc_tonic_escape femu_grpc_encoding_valid
verify_kernel "femu_pb_binary" "native/codec/femu_pb_binary.c" femu_pb_scalar
verify_kernel "femu_decimal_scan" "native/base/femu_decimal_scan.h" femu_decimal_end
verify_kernel "femu_request_method" "native/io/femu_server.c" request_method_end
verify_kernel "femu_toml_scan" "native/toml/femu_toml_scan.h" femu_toml_key_end hex_value
verify_kernel "femu_rtdb_key_scan" "native/rtdb/femu_rtdb_key_scan.h" rtdb_char_start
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
verify_kernel "femu_cel_lex" "native/cel/femu_cel_lex.h" femu_cel_hex_val femu_cel_hex_step femu_cel_escape_width femu_cel_simple_escape femu_cel_ident_end femu_cel_digit_after femu_cel_number_end femu_cel_int_step femu_cel_line_end femu_cel_block_end femu_cel_punct_len femu_cel_lone_unit_at femu_cel_lone_unit_value femu_cel_utf8_put femu_cel_surrogate_pair femu_cel_ends_with_high_unit femu_cel_lower femu_cel_method_mask femu_cel_digits_end femu_cel_word_tail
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
# Auth and Storage request checks (lane prove-auth-storage).
verify_kernel "femu_svc_decimal" "native/services/femu_svc_decimal.h" femu_svc_decimal_bounded femu_svc_decimal_i64
verify_kernel "femu_svc_ascii" "native/services/femu_svc_ascii.h" femu_svc_lower femu_svc_ieq femu_svc_prefix femu_svc_find femu_svc_after_last femu_svc_blank_end femu_svc_blank_start
verify_kernel "femu_storage_scan" "native/services/femu_storage_scan.h" femu_storage_bucket_name_ok femu_storage_header_safe femu_storage_empty_segment femu_storage_unreadable_name femu_storage_no_control femu_storage_object_name_ok femu_storage_object_name_violation femu_storage_plus_decimal femu_storage_range_window femu_storage_range femu_storage_star femu_storage_any_case_unit femu_storage_declared_total femu_storage_span femu_storage_content_spec femu_storage_content_range femu_storage_open_range femu_storage_csv_count
verify_kernel "femu_auth_scan" "native/services/femu_auth_scan.h" auth_is_ascii_space auth_sat_add_i64 auth_sat_sub_i64 auth_millis_whole_second auth_keypad_digit femu_auth_phone_byte auth_js_space_len femu_auth_control_at femu_auth_has_control femu_auth_utf8_chars femu_auth_utf16_units femu_auth_uid_refusal femu_auth_password_refusal femu_auth_email_identifier femu_auth_http_uri femu_auth_scheme_rest femu_auth_uri_absolute femu_auth_refresh_number femu_auth_key_at femu_auth_query_has_key
# lane prove-services-store: Firestore and Storage decisions moved out of glue (index charges, segments, path order, base64 text, quota records, bucket names)
verify_kernel "femu_fs_index_charge" "native/services/femu_fs_index_charge.h" femu_fs_charge_add femu_fs_charge_mul femu_fs_entry_limit femu_fs_indexed_value_bytes femu_fs_entry_bytes femu_fs_usage_add femu_fs_usage_finish femu_fs_commit_charge femu_fs_route_sums_commit_charges femu_fs_delete_threshold femu_fs_delete_charge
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
verify_kernel "femu_storage_route_words" "native/services/femu_storage_routes.h" femu_storage_method_code femu_storage_end_user femu_storage_cors_header femu_storage_hash_name
verify_kernel "femu_storage_route_bytes" "native/services/femu_storage_routes.h" femu_storage_millis femu_storage_le32_get femu_storage_le32_put femu_storage_md5_padded femu_storage_md5_whole
verify_kernel "femu_fs_webchannel_form" "native/services/femu_fs_webchannel_form.h" femu_wc_key_fits femu_wc_json_escape femu_wc_project_end femu_wc_ack_verdict femu_wc_sid_present femu_wc_silence_due
# end lane prove-services-store
# femu-registry-end
schedule_kernels
femu_finish "All ${KERNEL_TOTAL} C-with-PAL kernels verified (unbounded separation-logic & arithmetic proofs, zero assumes)"
