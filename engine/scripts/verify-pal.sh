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

INC="-Inative/runtime -Inative/base -Inative/codec -Inative/codec/generated -Inative/store -Inative/json -Inative/json/generated -Inative/crypto -Inative/crypto/generated -Inative/io -Inative/os -Inative/wire -Inative/wire/generated -Inative/re2 -Inative/re2/generated -Inative/cel -Inative/cel/generated -Inative/services -Inative/services/generated -Inative/functions -Inative/functions/generated -Inative/pubsub -Inative/rtdb -Inative/ui -Inative/hosting"
PAL_CPP="-DC2PULSE -DFEMU_SCALAR_SCANS"
FSTAR_FLAGS="--report_assumes error --z3rlimit 40 --warn_error -241-247-271-288"

# Tool identity: pal binary, PAL Pulse support library, and F* version.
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
  # Under --no-cache, ignore existing .checked files and reverify from an empty directory.
  mod_cache="$FEMU_CACHE_DIR/fstar_$label"
  if [ "$FEMU_NO_CACHE" = "1" ]; then
    mod_cache="$FEMU_SCRATCH/checked_$label"
  fi
  mkdir -p "$mod_cache"
  check_pal_modules() {
    # shellcheck disable=SC2086
    "$fstar" $FSTAR_FLAGS --include "$pal_root/pulse" --include "$out" \
      --cache_checked_modules --cache_dir "$mod_cache" "$@"
  }

  # F* can load dependencies without verifying them. Check each module explicitly in the order from the plan.
  while IFS= read -r module; do
    check_pal_modules "$out/$module"
  done < "$out/.dependencies"

  # The loop expands the original names once. Append the batch paths after them.
  kernels=$#
  for fn in "$@"; do
    found=0
    for fst in "$out/Func_${fn}.fst" "$out/FuncImpl_${fn}.fst"; do
      if [ -f "$fst" ]; then
        found=1
        if [ -f "${fst}i" ]; then
          # Keep an implementation with an interface separate from its callers.
          # Combining them would require F* to expose the implementation.
          check_pal_modules "$fst"
        else
          set -- "$@" "$fst"
        fi
      fi
    done
    if [ "$found" -eq 0 ]; then
      echo "[pal] ERROR: no generated .fst found for function '$fn' in $out" >&2
      /bin/ls -la "$out" >&2
      return 1
    fi
  done
  shift "$kernels"
  if [ "$#" -eq 1 ]; then
    check_pal_modules "$1"
  elif [ "$#" -gt 1 ]; then
    # Use F*'s static dependency scanner for multiple inputs, as in --dep full.
    # Require a successful process and explicit confirmation of each implementation.
    check_pal_modules --ext fly_deps=false "$@" > "$out/.batch-log" || {
      rc=$?
      cat "$out/.batch-log"
      return "$rc"
    }
    cat "$out/.batch-log"
    printf '%s\n' "$@" | awk '
      NR == FNR {
        sub(/^.*\//, "")
        sub(/\.fst$/, "")
        pending["Verified module: " $0] = $0
        next
      }
      { delete pending[$0] }
      END {
        for (line in pending) {
          print "[pal] ERROR: F* did not report checking " pending[line] ".fst"
          exit 1
        }
      }
    ' - "$out/.batch-log" >&2 || return 1
  fi
  echo "pal-summary: $kernels kernels"
}

# verify_kernel <label> <src> <fn...>: one job per translation unit.
# c2pulse takes tens of milliseconds, so always run it and key the cache on the generated Pulse modules.
# Changes outside the kernel (e.g., service code) in the same translation unit leave the key unchanged.
# Put F* .checked files in a per-module --cache_dir so parallel jobs never contend on the same file.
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
  # A caller also needs the module named by the imported UTF-8 contract.
  if [ "$label" = femu_utf8 ] || [ -f "$out/Func_femu_utf8_validate.fsti" ] ||
     [ -f "$out/Func_femu_utf8_utf16_units.fsti" ] || [ -f "$out/Func_femu_rtdb_validate_key.fsti" ]; then
    cp proof/fstar/Utf16.fst "$out/"
    "$fstar" --report_assumes error "$out/Utf16.fst"
  fi
  if [ "$label" = femu_slice_cmp ] || [ -f "$out/Func_femu_bytes_cmp.fsti" ]; then
    cp proof/fstar/FemuOrderSpec.fst "$out/"
    "$fstar" --report_assumes error "$out/FemuOrderSpec.fst"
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
# femu-registry-begin: Between here and femu-registry-end is only verification registration. Each entry's cache key includes its own args and inputs, so this block is excluded from the script ID (adding one entry preserves other stamps).

verify_kernel "femu_dx" "native/base/femu_dx.h" femu_dx_hidden_venv femu_dx_earlier femu_dx_seconds femu_dx_rc_step
verify_kernel "femu_rtdb_namespace_hints" "native/rtdb/femu_rtdb_rest_scan.h" femu_rtdb_namespace_hints
verify_kernel "femu_exec_node_entry" "tools/femu_cli_exec_plan_rules.h" femu_exec_node_entry
verify_kernel "femu_exec_check_env" "tools/femu_cli_exec_plan_rules.h" femu_exec_check_env femu_exec_missing_index_refused femu_exec_assertion_env_allowed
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

verify_kernel "femu_stream_keepalive" "native/io/femu_stream_keepalive.h" \
  femu_stream_keepalive_due femu_stream_keepalive_mark femu_stream_keepalive_admit

verify_kernel "femu_remote_config" "native/services/femu_remote_config.h" femu_rc_slot femu_rc_hex_append

verify_kernel "femu_http_drain" "native/io/femu_server.c" \
  femu_http_drain_take femu_defer_control_request femu_http_should_close_drain femu_http_close_drain_continue femu_http_close_drain_want

verify_kernel "femu_wc_listen_policy" "native/services/femu_fs_webchannel.c" femu_wc_backchannel_cursor femu_wc_continue femu_wc_window_open
verify_kernel "femu_cel_program" "native/cel/femu_cel_program.h" femu_cel_program_can_share
verify_kernel "femu_cel_diagnostic" "native/cel/femu_cel.h" femu_cel_primary_is_semicolon femu_cel_function_start
verify_kernel "femu_fs_rest_json_syntax" "native/services/femu_fs_rest_json_syntax.h" \
  femu_fs_json_bare_letter femu_fs_json_digit femu_fs_json_frontend_ws femu_fs_json_missing_first_colon femu_fs_json_caret_start femu_fs_json_caret_end femu_fs_json_invalid_utf8_prefix
verify_kernel "femu_fs_rest_transaction" "native/services/femu_services.c" femu_fs_rest_selectors_conflict femu_fs_rest_cancel_owned
verify_kernel "femu_rtdb_root" "native/rtdb/femu_rtdb_root.h" femu_rtdb_root_key_fits
verify_kernel "femu_cli_diagnostic" "tools/femu_cli_diagnostic.h" femu_capture_stream femu_forward_ready
verify_kernel "femu_cli_reload" "tools/femu_cli_reload.h" femu_reload_delay femu_reload_warn femu_reload_stable
verify_kernel "femu_wc_document_resume_policy" "native/services/femu_wc_document_resume_policy.h" femu_wc_resume_action
verify_kernel "femu_wc_resume" "native/services/femu_fs_webchannel_server.c" \
  femu_wc_resume_next_slot

# 1. femu_arena.{h,c} (7 kernels)
verify_kernel "femu_arena" "native/base/femu_arena.c" \
  femu_align_up_u64 femu_arena_next_chunk_cap femu_ckpt_keep_on_rollback femu_ckpt_keep_on_rebaseline femu_arena_zero_range \
  femu_arena_blocks_next_cap femu_arena_can_extend_in_place

# 2. femu_slice.h + femu_utf8.c + femu_slice_cmp.h
verify_kernel "femu_slice_cmp" "native/base/femu_slice_cmp.h" \
  femu_bytes_cmp_prefix femu_bytes_cmp
verify_kernel "femu_utf8" "native/base/femu_utf8.c" \
  femu_utf8_step femu_utf8_validate femu_utf8_count_utf16_units femu_utf8_utf16_units femu_is_dunder_reserved \
  femu_utf8_control_byte femu_utf8_c1_pair femu_utf8_has_control_scalar femu_utf8_has_byte femu_kebab_byte femu_kebab_id \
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

verify_kernel "femu_storage_http_budget" "native/io/femu_storage_http_budget.h" femu_storage_http_budget_target
verify_kernel "femu_http1_unsupported" "native/wire/femu_wire.c" femu_http1_unsupported_coding femu_http1_host_slot
verify_kernel "femu_storage_chunk_progress" "native/wire/femu_wire.c" femu_http1_chunked_payload_progress

verify_kernel "femu_wire_unary_metadata" "native/wire/femu_wire.c" \
  femu_grpc_unary_metadata_cap femu_grpc_unary_add_metadata

verify_kernel "femu_grpc_read_nanos" "native/wire/femu_wire.c" femu_grpc_read_nanos_class

verify_kernel "femu_config_release_number" "native/io/femu_config.c" femu_config_identifier_byte femu_config_release_number femu_config_zone_input femu_config_scheduler_refusal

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
verify_kernel "femu_storage_mpu" "native/services/femu_storage_mpu_pal.h" femu_mpu_number femu_mpu_follows
verify_kernel "femu_storage_marker" "native/services/femu_storage_marker_pal.h" femu_storage_marker_resume femu_storage_marker_span femu_storage_marker_slot
verify_kernel "femu_fs_create_bytes" "native/services/femu_fs_create_bytes.h" femu_fs_create_bytes_step
verify_kernel "femu_fs_create_collection" "native/services/femu_fs_create_collection_path.h" femu_fs_create_collection_slash_eligible
verify_kernel "femu_pipeline" "native/services/femu_pipeline_pal.c" femu_pipeline_boundary femu_pipeline_reference_scan femu_pipeline_last_segment femu_pipeline_batch_cut femu_pipeline_sat_add femu_pipeline_plain_name femu_pipeline_rows_fit femu_pipeline_week_offset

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

# 13. femu_functions_pal.h + femu_functions.c
verify_kernel "femu_functions_storage_endpoint" "native/functions/femu_fn_worker_endpoints.h" femu_fn_worker_storage_port femu_fn_worker_names_pubsub femu_fn_worker_blocking_jwt femu_fn_worker_marker femu_fn_worker_allow_host
verify_kernel "femu_functions_schedule_order" "native/functions/femu_functions_runtime.c" femu_fn_schedule_chunk femu_fn_schedule_before femu_fn_schedule_pick
verify_kernel "femu_functions_activity" "native/functions/femu_functions_pal.h" femu_fn_outbox_event_count
verify_kernel "femu_functions_outbox" "native/functions/femu_functions_pal.h" femu_fn_outbox_can_admit
verify_kernel "femu_functions" "native/functions/femu_functions.c" \
  femu_fn_is_doc_pattern_arity femu_fn_dotenv_user_key_shaped femu_fn_dotenv_space_width femu_fn_blocking_claims_size_ok femu_fn_ring_slot_index

verify_kernel "femu_logging" "native/services/femu_logging_emulator.c" log_control log_first

# 14. femu_ws.{h,c} (2 kernels)
verify_kernel "femu_ws" "native/wire/femu_ws.c" \
  femu_ws_unmask_scalar femu_ws_encode_header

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
verify_kernel "femu_ps_clock_poll" "native/pubsub/femu_ps_clock_poll.h" femu_ps_forward_due femu_ps_stream_heartbeat femu_ps_keepalive_due femu_ps_clock_poll_due femu_ps_pull_wake_spacing femu_ps_pull_wake_due femu_ps_pull_wake_ms femu_ps_pull_tick
# 15e. femu_ps_dead_letter.{h,c}: the attempt limit, the fraction digits of the strict publish-time attribute, the project number check (3 kernels)
verify_kernel "femu_ps_dead_letter" "native/pubsub/femu_ps_dead_letter.c" \
  femu_ps_dead_letter_exhausted femu_ps_fraction_digits femu_ps_project_number_ok femu_ps_forward_uses_bridge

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
verify_kernel "femu_ps_port_values" "native/pubsub/femu_ps_port_values.h" i128_to_i64 same_conn ps_neg_alive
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
verify_kernel "femu_saml_crypto" "native/crypto/femu_auth_saml_crypto_rules.h" saml_der_fits saml_hash_supported saml_positive_integer saml_sha2_arc saml_pem_space
verify_kernel "femu_auth_saml_xml_rules" "native/services/femu_auth_saml_xml_rules.h" sx_space sx_scalar sx_room sx_limits sx_name_byte sx_searchable sx_xml_prefix sx_canonical_size sx_escape_index
verify_kernel "femu_auth_saml_conditions_rules" "native/services/femu_auth_saml_conditions_rules.h" saml_subject_email saml_time_refused saml_correlation saml_condition_failure saml_attribute_array
verify_kernel "femu_auth_saml_verify" "native/services/femu_auth_saml_verify_rules.h" saml_size_ok saml_space saml_live saml_expiry saml_selection saml_bits saml_methods saml_config_text saml_block_size

# Bounded space accounting for stored OIDC refresh sessions.
verify_kernel "femu_auth_action_rules" "native/services/femu_auth_action_rules.h" femu_auth_replace_link femu_auth_action_kind femu_auth_retire_link femu_auth_challenge_due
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
verify_kernel "femu_storage_copy_empty" "native/services/femu_storage_copy_empty.h" femu_storage_empty_header femu_storage_patch_empty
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
verify_kernel "femu_fn_profile" "native/functions/femu_fn_profile.h" femu_fn_public_mode femu_fn_refused_filter femu_fn_numeric_month_end femu_fn_single_end femu_fn_weekday_length femu_fn_period_next femu_fn_reload_time femu_fn_impossible_day
verify_kernel "femu_fn_schedule_limits" "native/functions/femu_fn_schedule_limits.h" femu_fn_schedule_refusal
verify_kernel "femu_fn_schedule_retry" "native/functions/femu_fn_schedule_retry.h" femu_fn_schedule_millis femu_fn_schedule_attempts femu_fn_schedule_extend
verify_kernel "femu_fs_aggregation_order" "native/services/femu_fs_aggregation_order.h" femu_fs_fold_scan_order femu_fs_fold_mode femu_fs_path_byte_less femu_fs_aggregate_cursor_fits
verify_kernel "femu_functions_task_run_now" "native/functions/femu_functions_pal.h" femu_fn_choose_python femu_python_clock_supported femu_fn_task_can_release femu_fn_task_waits_for_schedule
verify_kernel "femu_fn_task_timeout" "native/functions/femu_fn_task_timeout.h" femu_fn_task_budget_ms femu_fn_task_watchdog_deadline_ms
verify_kernel "femu_functions_task_lookup" "native/functions/femu_functions_task_lookup.h" femu_fn_task_leaf_offset femu_fn_task_queue_end femu_fn_task_key_size
verify_kernel "femu_fn_manifest_name" "native/functions/femu_fn_manifest_name.h" femu_fn_manifest_name_ok
verify_kernel "femu_text_fit" "native/base/femu_text_fit.h" femu_text_fit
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
verify_kernel "femu_fs_assertion_gate" "native/services/femu_fs_assertion_gate.h" femu_fs_assertion_rpc femu_fs_assertion_wait femu_fs_assertion_shared_storage femu_fs_assertion_method femu_fs_assertion_rest femu_fs_assertion_field femu_fs_assertion_read femu_fs_assertion_index femu_fs_assertion_mode femu_fs_assertion_restart femu_fs_assertion_cancel femu_fs_assertion_form femu_fs_assertion_route femu_fs_assertion_handshake femu_fs_assertion_sid femu_fs_assertion_listen femu_fs_assertion_wc_oversized
verify_kernel "femu_fs_query_limits" "native/services/femu_fs_query_limits.h" femu_fs_query_limit_refuses femu_fs_query_not_in_ok femu_fs_query_inequality_ok femu_fs_query_components_ok femu_fs_sat_add_u64 femu_fs_sat_mul_u64 femu_fs_dnf_and_comps
verify_kernel "femu_auth_quota" "native/io/femu_auth_quota.h" femu_auth_quota_per_hour_ok femu_auth_quota_buckets_ok femu_auth_quota_int64_digit_ok femu_auth_quota_duration_fits_i128
verify_kernel "femu_auth_signup_quota" "native/services/femu_auth_signup_quota.h" femu_auth_quota_decision femu_auth_quota_bucket_has_room femu_auth_quota_peer_byte_ok femu_auth_quota_sat_inc
verify_kernel "femu_auth_blocking" "native/io/femu_auth_blocking.h" femu_auth_blocking_forward_ok femu_auth_blocking_token_allowed femu_auth_default_idp_denied femu_auth_api_token femu_auth_validate_profile_handler femu_auth_api_target femu_auth_token_selected femu_auth_selection_error femu_auth_sms_denied femu_auth_sms_hook_available femu_auth_sms_action femu_auth_sms_type_code
verify_kernel "femu_auth_overrides" "native/io/femu_auth_overrides.h" femu_auth_override_id_byte_ok femu_auth_override_config_nonempty femu_auth_override_duplicates_root femu_auth_pw_override_ambiguous
verify_kernel "femu_auth_tenant_seed" "native/io/femu_auth_tenant_seed.h" femu_auth_tenant_readable_id_len_ok femu_auth_tenant_readable_id_first_ok femu_auth_tenant_readable_id_byte_ok femu_auth_tenant_gen_suffix_byte_ok femu_auth_tenant_ascii_lower femu_auth_tenants_allow_ok
verify_kernel "femu_auth_provider_seeds" "native/io/femu_auth_provider_seeds.h" femu_auth_provider_name_byte_ok femu_auth_provider_seed_kind_ok femu_auth_provider_seed_present
verify_kernel "femu_config_number" "native/io/femu_config_number.h" femu_config_number_issue
verify_kernel "cli_toml_number" "native/io/femu_toml_number.h" femu_toml_digit femu_toml_digits_end femu_toml_append
verify_kernel "femu_format_directive" "native/base/femu_format.h" femu_format_directive
verify_kernel "femu_format_put" "native/base/femu_format.h" femu_format_put
verify_kernel "femu_format_put_visible" "native/base/femu_format.h" femu_format_put_visible
verify_kernel "femu_visible_copy" "native/base/femu_format.h" femu_visible_copy
verify_kernel "femu_diagnostic_escape" "native/io/femu_diagnostic_escape.h" femu_diagnostic_escape
verify_kernel "femu_toml_text" "native/io/femu_toml_text.h" femu_toml_quote_content femu_toml_escape_digits femu_toml_break_width femu_toml_comment_byte
verify_kernel "femu_toml_datetime" "native/io/femu_toml_datetime.h" femu_toml_leap_year femu_toml_month_days femu_toml_digit_run
verify_kernel "femu_source_display" "native/io/femu_source_display.h" femu_source_from_document femu_function_workers femu_function_timer_rows femu_function_wait_recovery femu_function_alive femu_function_limit femu_codebase_byte
verify_kernel "femu_auth_signin_config" "native/io/femu_auth_signin_config.h" femu_auth_test_phone_count_ok femu_auth_e164_valid femu_auth_e164_runtime_valid
verify_kernel "femu_auth_domain" "native/io/femu_auth_domain.h" femu_auth_domain_char_ok femu_auth_domain_label_ok
verify_kernel "femu_auth_password_policy" "native/io/femu_auth_password_policy.h" femu_auth_password_min_len_ok femu_auth_password_max_len_ok
verify_kernel "femu_storage_event" "native/services/femu_storage_event.h" femu_storage_event_previous femu_storage_event_default_disposition femu_storage_event_text femu_storage_public_firebase
verify_kernel "femu_json_attributes" "native/json/femu_json_attributes.h" femu_attributes_fixed_fraction femu_attributes_tie_candidate
verify_kernel "femu_json_comment" "native/json/femu_json_comment.h" femu_json_comment_at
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
verify_kernel "femu_diag_redact_1" "native/io/femu_diag_redact.h" femu_diag_opaque femu_diag_index_end femu_diag_runs femu_diag_separated femu_diag_letter femu_diag_named
verify_kernel "femu_diag_redact_2" "native/io/femu_diag_redact.h" femu_diag_listed femu_diag_bearer femu_diag_coded femu_diag_passed femu_diag_basic femu_diag_user femu_diag_url femu_diag_secret femu_diag_cut
verify_kernel "femu_diag_redact_3" "native/io/femu_diag_redact.h" femu_diag_marker femu_diag_markers femu_diag_carry femu_diag_elapsed femu_diag_log_list femu_diag_listing femu_diag_withheld femu_diag_index_left femu_diag_value_form femu_diag_refusal
verify_kernel "femu_diag_log" "native/services/femu_diag_log.h" femu_diag_slot femu_diag_kept femu_diag_repeats
verify_kernel "femu_control_diagnostics" "native/io/femu_control_diagnostics.h" femu_control_suffix_offset femu_control_function_action femu_fault_action_allowed femu_fault_occurrence femu_resources_quiet
verify_kernel "femu_appcheck_fields" "native/io/femu_appcheck_fields.h" femu_appcheck_field_problem femu_appcheck_service_problem femu_appcheck_parse_mode
verify_kernel "femu_storage_upload_type" "native/services/femu_storage_upload_type.h" femu_storage_upload_name_end femu_storage_upload_txt femu_storage_default_content_type femu_storage_multipart_typed femu_storage_query_encoding femu_storage_session_tail femu_storage_content_type_fits femu_storage_debug_c1 femu_storage_header_text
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
verify_kernel "femu_listener_policy" "native/io/femu_listener_policy.h" femu_control_port_match femu_peer_loopback femu_next_unconfigured_port femu_companion_wanted femu_companion_tag femu_listener_pick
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

verify_kernel "femu_text_control" "native/io/femu_text_control.h" text_control_route text_build_allowed text_build_progress text_short_reply text_entry_change text_target text_reset_change text_restore_live text_restore_saved text_generation_floor text_reload_keep text_file_admitted text_reload_refusal text_request_index
verify_kernel "femu_grpc_policy" "native/wire/femu_grpc_policy.h" grpc_encoding_kind grpc_inflate_result grpc_encoded_frame grpc_decode_status grpc_error_detail grpc_inflate_more grpc_encoding_refusal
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
verify_kernel "femu_ps_schema_rules" "native/pubsub/femu_ps_schema_rules.h" femu_ps_schema_details_fit femu_ps_schema_id_byte femu_ps_schema_id_size femu_ps_schema_wire femu_ps_schema_zigzag femu_ps_schema_int femu_ps_schema_reserved femu_ps_schema_local
verify_kernel "femu_ps_registry_scan" "native/pubsub/femu_ps_registry_scan.h" femu_ps_projects_prefix femu_ps_snapshots_separator femu_ps_whole_seconds
verify_kernel "femu_ps_pb_wire_key" "native/pubsub/femu_ps_pb_wire.c" key_len
verify_kernel "femu_cel_lex" "native/cel/femu_cel_lex.h" femu_cel_hex_val femu_cel_string_stop femu_cel_hex_step femu_cel_escape_width femu_cel_simple_escape femu_cel_ident_end femu_cel_digit_after femu_cel_number_end femu_cel_int_step femu_cel_line_end femu_cel_block_end femu_cel_punct_len femu_cel_lone_unit_at femu_cel_lone_unit_value femu_cel_utf8_put femu_cel_surrogate_pair femu_cel_ends_with_high_unit femu_cel_lower femu_cel_method_mask femu_cel_digits_end
verify_kernel "femu_toml_lex" "native/toml/femu_toml_lex.h" femu_toml_atom_char femu_toml_atom_start femu_toml_atom_end femu_toml_blank_end femu_toml_line_end femu_toml_scalar_step femu_toml_scalar_end femu_toml_space_at femu_toml_scalar_is_datetime femu_toml_dt_number
verify_kernel "femu_config_scan" "native/io/femu_config_scan.h" femu_config_text_alpha femu_config_limit_id femu_config_override_id femu_config_https_url femu_config_ends_with_toml femu_config_first femu_config_iam_at femu_config_appspot_at femu_config_service_account femu_config_digits femu_config_duration_shape femu_config_utf8_value
# lane prove-firestore: Firestore ids, field paths, value and request limits
verify_kernel "femu_fs_ids" "native/services/femu_fs_ids.h" femu_fs_reserved_name femu_fs_dot_name femu_fs_lower_id_bytes femu_fs_lowercase_id femu_fs_default_database femu_fs_database_id femu_fs_uuid_id femu_fs_alias_error femu_fs_creatable_database_id femu_fs_slash_at femu_fs_collection_refusal femu_fs_collection_group_id femu_fs_simple_ident femu_fs_base64_text
verify_kernel "femu_fs_field_path" "native/services/femu_fs_field_path.h" femu_fs_fp_ident_end femu_fs_fp_quoted_token femu_fs_fp_control_at femu_fs_fp_note_control femu_fs_fp_quoted_scan femu_fs_fp_dot_at femu_fs_fp_segment femu_fs_fp_fits femu_fs_fp_unescape femu_fs_echo_len
verify_kernel "femu_fs_value_limits" "native/services/femu_fs_value_limits.h" femu_fs_request_nanos femu_fs_timestamp_seconds_ok femu_fs_value_bytes_ok femu_fs_value_depth_ok femu_fs_container_ok femu_fs_document_fits femu_fs_name_charge femu_fs_page_size femu_fs_int32_ok femu_fs_pb_int32 femu_fs_nanos_below_micros femu_fs_in_values_overfull femu_fs_space_width femu_fs_lower femu_fs_bool_param femu_fs_byte_at femu_fs_all_zeros femu_fs_long_fraction femu_fs_timestamp_text_problem femu_fs_ascii_ieq
verify_kernel "femu_fs_number" "native/services/femu_fs_number.h" femu_fs_is_digit femu_fs_digit_value femu_fs_decimal_fits femu_fs_decimal_next femu_fs_decimal_value femu_fs_signed femu_fs_parse_int
verify_kernel "femu_fs_pipeline_args" "native/services/femu_fs_pipeline_args.h" femu_fs_arity_problem femu_fs_two_digits femu_fs_gmt_offset
verify_kernel "femu_fs_admin_text" "native/services/femu_fs_admin_text.h" femu_fs_trim_start femu_fs_trim_end femu_fs_last_segment_start
verify_kernel "femu_fs_partition_token" "native/services/femu_fs_partition_token.h" femu_fs_partition_token
# lane prove-base-all: JSON, wire, RE2, crypto, codec, store, base, os, runtime and hosting
verify_kernel "femu_json_grammar_lane" "native/json/femu_json.c" json_escape_step json_plain_skip json_close_step json_string_close json_digits_end json_exponent json_is_exponent_mark json_number_scan json_digits_value json_word_at json_item_follow encode_utf8_scalar json_short_escape json_escape_text json_grown_capacity
verify_kernel "femu_serde_json_lane" "native/json/femu_serde_json.c" sj_ws_end sj_hex sj_hex4_value sj_simple_escape sj_unit_width sj_ident_byte sj_ident_rest sj_digits_end sj_fraction sj_exponent_digits sj_after_fraction sj_number_scan sj_utf8_width sj_utf8_valid_up_to sj_newlines_before sj_line_begin
verify_kernel "femu_json_esf_lane" "native/json/femu_json_esf.c" fs_js_token_at fs_js_nibble fs_js_hex4_value fs_js_escape_decode fs_js_encode_utf8 fs_js_escape_byte fs_js_alnum_end fs_js_number_end fs_js_parse_strict_u64 fs_js_digits_end fs_js_sign_end fs_js_fraction_end fs_js_valid_rust_decimal_float
verify_kernel "femu_json_text_scan" "native/json/femu_json_text_scan.h" femu_text_grown_capacity femu_utf8_cut femu_text_fit femu_text_json_escape
verify_kernel "femu_wire_http1_lane" "native/wire/femu_wire.c" hex_digit_value hex_val wire_ows_end wire_token_end wire_qs_step http1_quoted_string_end wire_param_step http1_parameters_valid wire_crlf_line_from wire_hex_end wire_chunk_size wire_digits_end wire_decimal_u64 origin_port_ok wire_ows_trim_end wire_ascii_ieq wire_octet_value wire_ipv4_octet wire_ipv4_ok wire_all_hex wire_ipv6_group_end wire_ipv6_final wire_ipv6_step is_strict_ipv6 wire_ipv6_text_is_one is_ipv6_loopback_literal wire_find wire_reg_or_colon wire_ipvfuture_ok wire_reg_name_step wire_port_tail_ok wire_reg_host_ok wire_bracket_host_ok wire_host_syntax_ok wire_guard_bracket wire_guard_name wire_host_guard_literal wire_is_localhost wire_loopback_bracket wire_loopback_name authority_is_loopback_strict wire_no_path wire_scheme_end wire_origin_loopback wire_prefix_matches wire_sniff_proto wire_field_value_ok wire_trailer_line_ok wire_back_find wire_path_byte wire_is_chunked wire_coding_ok wire_uri_too_long wire_error_status wire_chunk_resume_line wire_target_over femu_http1_target_over
verify_kernel "femu_ws_lane" "native/wire/femu_ws.c" femu_ws_close_code_for ws_key_bytes_ok ws_trim_start ws_trim_end ws_frame_end ws_data_frame_status ws_grow_cap
verify_kernel "femu_grpc_diag_lane" "native/wire/femu_grpc_diag.c" grpc_failure_cause grpc_raw_code
verify_kernel "femu_simd_scalar_lane" "native/runtime/femu_simd_scan.h" femu_scalar_first_authority_end16 femu_scalar_first_cr_or_lf16 femu_scalar_any_ctl_or_non_ascii16 femu_scalar_first_non_ascii16 femu_scalar_first_zero16 femu_scalar_first_zero_or_slash16 femu_scalar_first_json_special16 femu_scalar_any_strict_ctl16 femu_scalar_any_header_ctl16 femu_scalar_any_json_ascii_special16
verify_kernel "femu_hosting_date_lane" "native/hosting/femu_hosting_date.h" hosting_http_year hosting_year_ok
verify_kernel "femu_hosting_request_scan_lane" "native/hosting/femu_hosting_request_scan.h" hosting_hex_value hosting_token_ok hosting_field_ok hosting_plain_host hosting_range_resolve hosting_seg_elem hosting_seg_dots hosting_find_byte hosting_skip_blank hosting_trim_blank hosting_trim_space hosting_etag_unweak hosting_etag_is hosting_lang_named hosting_is_q_param hosting_name_char
verify_kernel "femu_pwhash_scan_lane" "native/crypto/femu_pwhash_scan.h" pw_le32 pw_put_le32 pw_le64 pw_put_le64 pw_be64 pw_put_be32 pw_put_be64 pw_bla pw_sha512_sig0 pw_sha512_sig1 pw_sha512_schedule
verify_kernel "femu_re2_posix_lane" "native/re2/femu_re2.c" posix_class_width_cps re2_posix_kind re2_surrogate_halves re2_class_body_start re2_nest_next re2_nest_depth re2_nest_deep re2_nest_in_class re2_nest_first re2_nesting_too_deep check_pattern_nesting_cps re2_escape_kind re2_escape_control re2_escape_assert re2_count_run re2_repeat_clamp re2_group_opener re2_flag_kind re2_class_dash re2_dfs_room re2_caps_at re2_list_admits re2_seeds re2_run_over re2_match_action re2_filter_due re2_filter_width
verify_kernel "femu_arena_lane" "native/base/femu_arena.c" is_valid_align arena_product_fits arena_chunk_fit
verify_kernel "femu_pwhash_lane" "native/crypto/femu_pwhash.c" femu_pwhash_digest_len pw_xtime
verify_kernel "femu_pb_groups_lane" "native/codec/femu_pb_groups.h" femu_pb_group_field
verify_kernel "femu_crypto_scan_lane" "native/crypto/femu_crypto_scan.h" rsa_select_into rsa_limbs_equal
verify_kernel "femu_rsa_top_lane" "native/crypto/femu_crypto_scan.h" rsa_limb_top rsa_top_limb
verify_kernel "femu_hpack_storage" "native/wire/femu_wire.h" hpack_storage_advance hpack_storage_span
verify_kernel "femu_wire_hpack_lane" "native/wire/femu_wire.c" hpack_opcode hpack_prefix_bits hpack_index_kind hpack_entry_fit hpack_drop_bytes hpack_ring_slot hpack_ring_push h2_list_admits h2_name_lowercase h2_name_token h2_pseudo_kind h2_hop_kind h2_call_kind h2_is_trailers hpack_huff_padding_ok hpack_write_int7 wire_dec_len wire_write_dec
verify_kernel "femu_cow_btree_lane" "native/store/femu_cow_btree.c" btree_prefixes_insert btree_split_mid btree_rebalance_plan btree_merge_separator btree_underfull btree_removed_source btree_child_slots btree_frame_step btree_first_free
verify_kernel "femu_crc32c_slice_lane" "native/crypto/femu_crypto.c" crc32c_index crc32c_entry crc32c_block8 crc32c_sliced
verify_kernel "femu_crypto_lane" "native/crypto/femu_crypto.c" femu_sha256_sig0 femu_sha256_sig1 femu_sha256_schedule femu_sha256_be_word femu_sha256_load femu_sha256_bs0 femu_sha256_bs1 femu_sha256_ch femu_sha256_maj femu_sha256_rounds femu_sha256_add_words femu_sha256_compress_block
verify_kernel "femu_server_io_lane" "native/io/femu_server.c" server_project_id_ok buf_projected_cap h2_priority_stream h2_gap_low h2_gap_next h2_sid_in_gap grpc_content_type_rest_ok server_write_limit server_rbuf_after server_rbuf_append_action
verify_kernel "femu_appcheck_text_lane" "native/io/femu_appcheck_text.h" femu_appcheck_colon_at femu_appcheck_digits
verify_kernel "femu_toml_text_lane" "native/io/femu_toml_text.h" femu_toml_quotes
verify_kernel "femu_toml_datetime_lane" "native/io/femu_toml_datetime.h" femu_toml_fraction_step
verify_kernel "femu_product_stream_policy_lane" "native/io/femu_product_stream_policy.h" femu_product_stream_policy
verify_kernel "femu_clock_i128_lane" "native/io/femu_clock.h" femu_i128_cmp_limbs femu_i128_zero femu_i128_from_i64 femu_i128_cmp femu_i128_eq
verify_kernel "femu_fault_timing" "native/io/femu_fault_plan.c" femu_fault_delay_sum femu_fault_clock_seconds femu_fault_commit_time femu_fault_first_match
verify_kernel "femu_storage_rules_trace" "native/cel/femu_cel.c" femu_cel_storage_trace
verify_kernel "femu_fault_plan_lane" "native/io/femu_fault_plan.c" femu_fault_increment femu_fault_slot femu_fault_action_kind
verify_kernel "femu_clock_euclid_lane" "native/io/femu_clock.c" u64_to_i64_bits div_euclid_i64 rem_euclid_i64
verify_kernel "femu_control_sessions_lane" "native/io/femu_control_sessions.c" session_id_ok session_api_key_ok session_bucket_bad_at
verify_kernel "femu_config_decide_lane" "native/io/femu_config_decide.h" femu_config_item_refusal femu_config_same femu_config_no_nul femu_config_i64_within femu_config_u64_within femu_config_kind_phrase femu_config_user_text_ok femu_config_catalog_id femu_config_scope_ok femu_config_auth_project_ok femu_config_positive_decimal femu_config_lower_hex femu_config_hex_value femu_config_rsa_oversized femu_config_rsa_short femu_config_idp_key_long femu_config_toml_style femu_config_toml_escape femu_config_text_issue femu_config_quote_escape femu_config_quote_room femu_config_mode_refusal femu_config_idp_assertions_refusal femu_config_api_key_ok femu_config_bare_key femu_config_read_cap femu_config_read_issue femu_config_loopback_bind femu_config_edition_query_refusal
verify_kernel "femu_server_decide_r8_5_lane" "native/io/femu_server_decide.h" srv_control_post_error
verify_kernel "femu_cli_port_parser_r8_1_lane" "native/io/femu_cli_port_parser.h" femu_cli_port_bytes
verify_kernel "femu_hosting_range_r8_1_lane" "native/hosting/femu_hosting_range.h" hosting_range_number hosting_range_head hosting_range_parse hosting_byte_range
verify_kernel "femu_wire_r8_1_lane" "native/wire/femu_wire.c" wire_status_reason femu_hpack_table_init
verify_kernel "femu_server_decide_r8_4_lane" "native/io/femu_server_decide.h" srv_route_table_slot srv_next_slash srv_snapshots_route
verify_kernel "femu_server_decide_r8_3_lane" "native/io/femu_server_decide.h" srv_storage_target srv_storage_head srv_body_wanted srv_storage_reserve srv_body_overhead srv_udata_in_pool srv_prefix_at srv_body_limit srv_target_refused
verify_kernel "femu_server_decide_r8_2_lane" "native/io/femu_server_decide.h" srv_v0_at srv_b_at srv_storage_b_at srv_upload_b_at srv_download_b_at
verify_kernel "femu_server_decide_r8_1_lane" "native/io/femu_server_decide.h" srv_sessions_head srv_observations_tail srv_snapshots_at srv_restore_at
verify_kernel "femu_product_port_decide_r8_2_lane" "native/io/femu_product_port_decide.h" femu_pp_name_plain femu_pp_header_ok
verify_kernel "femu_product_port_decide_r8_1_lane" "native/io/femu_product_port_decide.h" femu_pp_or_default_u64 femu_pp_or_default_size femu_pp_max_body femu_pp_room femu_pp_chunk_plan
verify_kernel "femu_clock_r8_1_lane" "native/io/femu_clock.c" expect_byte parse_digits_u32 write_ndigits write_2digits u64_mul_u32 femu_timer_before
verify_kernel "femu_clock_r8_2_lane" "native/io/femu_clock.c" femu_i128_checked_add femu_i128_checked_sub femu_days_from_civil femu_civil_doy femu_civil_month_day
verify_kernel "femu_clock_r8_3_lane" "native/io/femu_clock.c" femu_civil_parts femu_timer_queue_init femu_timer_queue_schedule femu_timer_queue_peek_deadline timer_smaller_child
verify_kernel "femu_clock_pop_lane" "native/io/femu_timer_pop.h" femu_timer_pop_before femu_timer_pick_smallest femu_timer_queue_pop_due_checked
verify_kernel "femu_clock_r8_4_lane" "native/io/femu_clock.c" i64_scaled femu_i128_from_sec_nanos femu_i128_from_millis_checked vclock_narrow
verify_kernel "femu_re2_r8_1_lane" "native/re2/femu_re2.c" re2_step_elem re2_encode_elem parse_posix_name re2_finish_ascii_bits
verify_kernel "femu_re2_r8_2_lane" "native/re2/femu_re2.c" re2_span_kind re2_validate_wtf8 re2_class_push_range re2_perl_space
verify_kernel "femu_order_key_r8_1_lane" "native/codec/femu_order_key_decide.h" femu_pow2_u64 femu_i64_key
verify_kernel "femu_unicode_r8_1_lane" "native/base/femu_unicode.h" fu_encode fu_decode fu_next fu_lookup
verify_kernel "femu_bytes_r8_1_lane" "native/base/femu_bytes_decide.h" femu_u64_min
verify_kernel "femu_win32_r8_1_lane" "native/os/femu_win32_decide.h" femu_win_code_index femu_win_month
verify_kernel "femu_product_registry_r8_1_lane" "native/io/femu_product_registry_decide.h" femu_product_row femu_product_slot_or_zero femu_product_starts_choice femu_product_pick_port femu_cli_trim_span
verify_kernel "femu_config_runner_conflict" "native/io/femu_config_setting_decide.h" femu_config_runner_conflict
verify_kernel "femu_config_setting_r9_1_lane" "native/io/femu_config_setting_decide.h" femu_config_member_state femu_config_flag femu_config_word femu_config_word_refusal femu_config_task_name_hold femu_config_event_mode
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
verify_kernel "femu_wire_huffman_lane" "native/wire/femu_wire.c" hpack_huff_top hpack_huff_window hpack_huff_short hpack_huff_long hpack_huff_find
verify_kernel "femu_wire_r9_1_lane" "native/wire/femu_wire.c" hpack_huff_step
verify_kernel "femu_product_port_decide_r9_1_lane" "native/io/femu_product_port_decide.h" femu_pp_sse_data_size femu_pp_retain_body femu_pp_ws_sendable
verify_kernel "femu_fault_plan_r9_1_lane" "native/io/femu_fault_plan.c" femu_fault_break_kind femu_fault_effect femu_fault_ring_add femu_fault_http_code
verify_kernel "femu_hosting_path_r9_1_lane" "native/hosting/femu_hosting_path.h" hosting_path_printable hosting_path_start hosting_segment_end hosting_has_dot_segment hosting_pop_segment
verify_kernel "femu_hosting_path_r9_2_lane" "native/hosting/femu_hosting_path.h" hosting_segment_byte hosting_put_segment hosting_dot_step hosting_dot_normalize hosting_single_slashes
verify_kernel "femu_hosting_path_r9_3_lane" "native/hosting/femu_hosting_path.h" hosting_ends_html hosting_ends_index hosting_static_answer hosting_static_kinds
verify_kernel "femu_hosting_glob_r9_1_lane" "native/hosting/femu_hosting_glob.h" hosting_glob_kind hosting_name_end hosting_byte_or_zero hosting_glob_token_end hosting_glob_fits hosting_glob_fragment_width
verify_kernel "femu_hosting_glob_r9_2_lane" "native/hosting/femu_hosting_glob.h" hosting_glob_prefix hosting_glob_text_from hosting_same_at hosting_digit_group
verify_kernel "femu_hosting_glob_r9_3_lane" "native/hosting/femu_hosting_glob.h" hosting_copy_fits hosting_lang_entry hosting_reference_width
verify_kernel "femu_hosting_glob_names" "native/hosting/femu_hosting_glob.h" hosting_named_group
verify_kernel "femu_hosting_text_r9_1_lane" "native/hosting/femu_hosting_text.h" hosting_html_run hosting_session_value hosting_vary_token hosting_head_line
verify_kernel "femu_stream_flow_r9_1_lane" "native/io/femu_stream_flow.h" flow_be32 flow_next_data flow_message_size flow_message_left
verify_kernel "femu_stream_flow_r9_2_lane" "native/io/femu_stream_flow.h" flow_kept_capacity flow_released flow_earlier_deadline flow_input_end
verify_kernel "femu_stream_flow_r9_3_lane" "native/io/femu_stream_flow.h" flow_output_place flow_may_grow flow_room
verify_kernel "femu_control_decide_r9_1_lane" "native/io/femu_control_decide.h" femu_ctl_hidden_at femu_ctl_text_ok femu_ctl_name_end
verify_kernel "femu_hosting_text_r9_2_lane" "native/hosting/femu_hosting_text.h" hosting_decode_byte hosting_decode_path
verify_kernel "femu_process_group_decide_lane" "native/base/femu_process_group_decide.h" femu_pg_after_query
verify_kernel "femu_clock_expect_lane" "native/io/femu_clock.c" clock_field_range clock_offset_expect clock_resume_target
verify_kernel "femu_unicode_compose_lane" "native/base/femu_unicode.h" fu_hangul_compose fu_may_compose fu_pair_key fu_pair_value
verify_kernel "femu_pb_binary_emit_lane" "native/codec/femu_pb_binary.c" pb_number_width pb_room pb_emit_kind pb_key pb_should_grow pb_probe_next pb_add_capped
verify_kernel "femu_order_key_numeric_id" "native/codec/femu_order_key_decide.h" femu_ok_numeric_id femu_ok_numeric_id_end
verify_kernel "femu_order_key_decide_lane" "native/codec/femu_order_key_decide.h" femu_ok_value_class femu_ok_timestamp_ok femu_ok_vector_dim femu_ok_emit_outcome
verify_kernel "femu_json_esf_step_lane" "native/json/femu_json_esf.c" fs_js_after_entry fs_js_close_refused fs_js_visit_type fs_js_reserved_key
verify_kernel "femu_wire_frame_lane" "native/wire/femu_wire.c" wire_grpc_frame wire_hpack_string_inside wire_h2_request_complete
verify_kernel "femu_serde_json_step_lane" "native/json/femu_serde_json.c" sj_list_step sj_after_comma sj_nest_room
verify_kernel "femu_sdk_path" "native/hosting/femu_sdk_path.h" hosting_sdk_component hosting_sdk_filename hosting_sdk_notice
verify_kernel "femu_hosting_decide_lane" "native/hosting/femu_hosting_decide.h" hosting_ieq hosting_bytes_eq hosting_field_slot hosting_skip_any hosting_find_either hosting_cookie_is hosting_session_name hosting_html_escape hosting_custom_skip hosting_status_reason hosting_respond_headers hosting_gzip_candidate hosting_buffer_body hosting_not_modified hosting_lenient_not_modified hosting_plus_json hosting_type_choice hosting_stream_file hosting_lang_candidate hosting_fits hosting_ignore_verdict hosting_ignore_skips hosting_query_joiner hosting_redirect_keeps hosting_head_end hosting_target_ok hosting_room hosting_site_count hosting_root_failed hosting_skip_dot_slash hosting_chunk_want hosting_read_step hosting_open_path_ok hosting_dot_part hosting_ext_at hosting_mid hosting_pct_decode hosting_rule_ready hosting_tag_bytes hosting_gzip_smaller hosting_generated_policy hosting_skip_space
verify_kernel "femu_win32_decide_lane" "native/os/femu_win32_decide.h" femu_win_quote_run femu_win_fcntl_kind femu_win_open_access femu_win_open_action femu_win_open_refused femu_win_child_matches femu_win_exit_status femu_win_pipe_take femu_win_line_next femu_win_verbatim_drive femu_win_leaf femu_win_forward_slashes femu_win_env_add
verify_kernel "femu_event_loop_decide_lane" "native/io/femu_event_loop_decide.h" femu_wake_peer_matches femu_evl_mask femu_evl_cap femu_evl_timeout_ns femu_ready_path_ok femu_ready_same_file
verify_kernel "femu_hub_decide_lane" "native/io/femu_hub_decide.h" femu_hub_next_comma femu_hub_trim femu_hub_ci_eq femu_hub_cors_step femu_hub_locator_trusted femu_hub_pid_plausible femu_hub_locator_stale femu_hub_export_refused femu_hub_export_path femu_hub_storage_lost femu_hub_providers_lost
verify_kernel "femu_import_limits" "native/io/femu_import_limits.h" femu_import_limit femu_import_exceeded
verify_kernel "femu_product_port_browser" "native/io/femu_product_port_browser.h" femu_pp_browser_refused
verify_kernel "femu_product_port_decide_lane" "native/io/femu_product_port_decide.h" femu_pp_ascii_ieq femu_pp_origin_refused femu_pp_keep_reading femu_pp_read_outcome femu_pp_oversize_action femu_pp_grow_cap femu_pp_readable_route femu_pp_hub_export_head_only femu_pp_database_body femu_pp_parse_action femu_pp_send_continue femu_pp_verdict_consistent femu_pp_can_answer femu_pp_refusal_outcome femu_pp_printed_fits femu_pp_elapsed femu_pp_http1_since femu_pp_hold_still_expired femu_pp_stream_ticks femu_pp_stream_tick_action femu_pp_drained_action femu_pp_stream_idle femu_pp_no_line_break femu_pp_line_end femu_pp_line_next
verify_kernel "femu_crypto_decide_lane" "native/crypto/femu_crypto_decide.h" femu_crypto_block_take femu_crypto_block_direct femu_crypto_md_tail_len femu_crypto_b64_pad femu_crypto_b64_decoded_len femu_crypto_b32_fits femu_crypto_b32_value femu_crypto_trim_end femu_crypto_hmac_key_mode femu_crypto_hmac_sha256_sizes_ok femu_crypto_jwt_split femu_crypto_jwt_alg femu_crypto_jwt_part_error femu_crypto_read_step femu_crypto_small_prime_free femu_crypto_prime_worth_testing femu_crypto_hs256_secret_ok femu_crypto_jwt_token_fits femu_crypto_simd_blocks
verify_kernel "femu_pwhash_decide_lane" "native/crypto/femu_pwhash_decide.h" pw_name_code pw_argon2_refusal pw_count_ok pw_hmac_key_missing pw_scrypt_params_ok pw_log2_exact pw_concat_fits pw_ctr_take pw_token_at pw_blowfish_in_p pw_argon2_independent pw_argon2_xor_into pw_select_mask pw_argon2_previous pw_argon2_ref_lane pw_argon2_ref_index
verify_kernel "femu_re2_decide_lane" "native/re2/femu_re2_decide.h" re2_assertion_holds re2_cp_is re2_seq_end re2_atom_kind re2_anchor re2_leaf_op re2_save_slot re2_split_first re2_split_second re2_ascii_name_ok re2_append_fits re2_grow_cap re2_ref_extends re2_group_ref re2_span_ok re2_next_pos re2_match_overlaps re2_group_span_ok re2_iter_args_ok re2_copies_ok re2_count_written re2_name_end re2_ascii_other_case re2_meta_cp re2_set_operator re2_flags_recorded re2_property_recorded re2_ast_capacity re2_folds_when re2_pipeline_outcome re2_copy_name
verify_kernel "femu_cel_java_long" "native/cel/femu_cel_java.h" femu_cel_signed_i64 femu_cel_fraction_to_i64 femu_cel_scaled_to_i64 femu_cel_f64_to_i64
verify_kernel "femu_cel_java_text" "native/cel/femu_cel_java.h" femu_cel_trim_start femu_cel_trim_end femu_cel_order_holds femu_cel_digit_run femu_cel_hex_float femu_cel_java_double_kind femu_cel_java_suffix_start
verify_kernel "femu_cel_java_hex" "native/cel/femu_cel_java.h" femu_cel_hex_append femu_cel_hex_excess femu_cel_nearest_even femu_cel_hex_digit femu_cel_exponent_append
verify_kernel "femu_fbj_template" "native/io/femu_firebase_json_decide.h" femu_fbj_relative_template
verify_kernel "femu_firebase_json_decide_lane" "native/io/femu_firebase_json_decide.h" femu_fbj_step femu_fbj_mask femu_fbj_section femu_fbj_loopback femu_fbj_product femu_fbj_host_text femu_fbj_bind_ok femu_fbj_join femu_fbj_target_link femu_fbj_scope_name femu_fbj_discovery
verify_kernel "femu_bytes_decide_lane" "native/base/femu_bytes_decide.h" femu_bytes_eq femu_bytes_prefix femu_bytes_suffix femu_bytes_common femu_bytes_order femu_bytes_has_control femu_u64_sat_add femu_u64_within femu_bytes_first_set femu_bytes_contains femu_text_fits femu_bytes_find_byte femu_cap_grow femu_bytes_ieq_lower femu_bytes_budget_fits
verify_kernel "femu_idle_pressure" "native/io/femu_server_decide.h" srv_idle_precedes
verify_kernel "femu_server_quota_note" "native/io/femu_server_decide.h" srv_quota_note_due
verify_kernel "femu_referer" "native/io/femu_referer.h" srv_referer_end srv_referer_host
verify_kernel "femu_h2_pool_rules" "native/io/femu_h2_pool_rules.h" h2_pool_next h2_auth_storage h2_credit_due h2_next_slot
verify_kernel "femu_server_close" "native/io/femu_server_decide.h" srv_drop_request srv_close_action srv_h2_flush_action
verify_kernel "femu_server_wipe" "native/io/femu_server_decide.h" srv_wipe_bytes
verify_kernel "femu_local_wipe" "native/io/femu_server_decide.h" srv_local_wipe
verify_kernel "femu_pool_asset_rules" "native/io/femu_pool_asset_rules.h" femu_pool_can_extend femu_asset_complete femu_listen_counted femu_pool_cursor
verify_kernel "femu_server_decide_lane" "native/io/femu_server_decide.h" srv_method_code srv_clock_op srv_clock_note_due srv_event_route srv_grpc_unary_refusal srv_grpc_frame_refusal srv_clock_refusal srv_clock_resume_refusal srv_send_outcome srv_read_outcome srv_hosting_chunk srv_drained_closes srv_conn_mask srv_poll_action srv_size_add_overflows srv_frames_limit srv_http1_limit srv_queue_compacts srv_output_large srv_or_default srv_accept_admits srv_accept_http1 srv_pool_limits_ok srv_product_port_ok srv_echo_origin_ok srv_port_in_pass srv_error_charset srv_headers_merge srv_grpc_production_scope srv_env_name_ok srv_formatted_fits srv_affixed srv_observations_refusal srv_admission srv_bytes_eq srv_set_rules_gate srv_firestore_h2 srv_bidi_abortable srv_abort_drops_output srv_resume_conn srv_resume_stream srv_listen_expirable srv_live_h2 srv_rc_stream_stale srv_h2_rest_refusal srv_privileged_route srv_appcheck_development srv_appcheck_key_missing srv_capability_published srv_data_request srv_token_len_ok srv_product_h2 srv_stream_notified srv_resume_drains srv_resume_flushes srv_stream_replenishes srv_listen_output srv_rest_json_checked srv_clear_batch_full srv_clamp srv_first_free srv_ipv4_wildcard srv_ipv6_unspecified
verify_kernel "femu_ctl_allowed" "native/io/femu_control_decide.h" femu_ctl_allowed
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
verify_kernel "femu_ps_parity" "native/pubsub/femu_ps_parity.h" femu_ps_escape_digits femu_ps_escape_scalar femu_ps_boolean_chain femu_ps_minus femu_ps_wrapper_mode femu_ps_history_full femu_ps_history_admits femu_ps_header_byte femu_ps_effective_window
verify_kernel "femu_ps_rest_rules_text" "native/pubsub/femu_ps_rest_rules.h" femu_ps_text_equals femu_ps_digits_end femu_ps_upper_count femu_ps_snake_write femu_ps_snake_equals femu_ps_json_name_segment femu_ps_duration_suffix femu_ps_duration_seconds femu_ps_duration_overflow femu_ps_bad_escape femu_ps_json_string_end femu_ps_json_stop femu_ps_json_next_depth femu_ps_json_next_ins femu_ps_json_value_end
verify_kernel "femu_ps_rest_rules_choices" "native/pubsub/femu_ps_rest_rules.h" femu_ps_wire_slack femu_ps_ack_i32 femu_ps_dead_letter_attempts femu_ps_retention_from_ttl femu_ps_policy_version_fits femu_ps_requested_policy_version femu_ps_body_fits femu_ps_filter_position_fits femu_ps_page_param_action femu_ps_rest_status_of femu_ps_rest_route femu_ps_route_rest femu_ps_collection_route femu_ps_topic_listing femu_ps_topic_action femu_ps_subscription_action femu_ps_snapshot_action femu_ps_policy_action femu_ps_seek_target femu_ps_pull_may_wait femu_ps_auth_outcome femu_ps_auth_count femu_ps_recorded_method femu_ps_route_page femu_ps_html_escape femu_ps_full_name_len femu_ps_slots_plus_one femu_ps_slots_nonzero femu_ps_page_fields femu_ps_policy_fields femu_ps_message_fields femu_ps_topic_fields femu_ps_subscription_fields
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
verify_kernel "femu_ps_port_rules" "native/pubsub/femu_ps_port_rules.h" femu_ps_port_reason femu_ps_neg_alive femu_ps_subscriptions_at femu_ps_neg_sub_path femu_ps_neg_key_fits femu_ps_neg_method femu_ps_neg_looks_up femu_ps_neg_record femu_ps_neg_evicts femu_ps_pull_keeps_waiting femu_ps_stream_sends femu_ps_copy_size femu_ps_hold_keeps_header femu_ps_pull_open_allocated femu_ps_port_strict femu_ps_find_byte femu_ps_has_byte
verify_kernel "femu_toml_buffer_steps" "native/toml/femu_toml_value.h" femu_toml_buf_capacity femu_toml_json_escape femu_toml_hex_lower
verify_kernel "femu_toml_bare_key" "native/toml/femu_toml_buffer.h" is_bare_key_char
verify_kernel "femu_toml_structure" "native/toml/femu_toml_rules.h" femu_toml_walk_step femu_toml_dotted_clash femu_toml_define_step femu_toml_append_step femu_toml_line_close femu_toml_header_close femu_toml_resolves femu_toml_failure_wins femu_toml_list_open femu_toml_list_after femu_toml_container_step femu_toml_string_skip femu_toml_zero_run femu_toml_field_kind femu_toml_private_class femu_toml_float_word
verify_kernel "femu_cel_value_forms" "native/cel/femu_cel_rules.h" femu_cel_equal_route femu_cel_strict_form femu_cel_stringify_form femu_cel_found_form femu_cel_printed femu_cel_printable
verify_kernel "femu_cel_abstract" "native/cel/femu_cel_abstract.h" femu_cel_abstract_kind femu_cel_bound_form femu_cel_bound_side femu_cel_bound_answer femu_cel_mirrored femu_cel_bound_type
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
verify_kernel "femu_ps_core_rules_2" "native/pubsub/femu_ps_core_rules.h" femu_ps_attribute_limit femu_ps_message_check femu_ps_message_tail_check femu_ps_label_value_char femu_ps_scalar_count femu_ps_is_control femu_ps_project_shape femu_ps_core_find femu_ps_name_split_at
verify_kernel "femu_ps_core_rules_3" "native/pubsub/femu_ps_core_rules.h" femu_ps_filter_lex_action femu_ps_filter_punct femu_ps_filter_escape_ok femu_ps_filter_word_is femu_ps_filter_leaf_match femu_ps_filter_line_col femu_ps_id_table_room femu_ps_capture_room
verify_kernel "femu_ps_iac" "native/pubsub/femu_ps_core_rules.h" femu_ps_option_default femu_ps_sink_path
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
verify_kernel "femu_capacity" "native/services/femu_capacity.h" femu_capacity_next
verify_kernel "femu_svc_decimal" "native/services/femu_svc_decimal.h" femu_svc_decimal_bounded femu_svc_decimal_i64
verify_kernel "femu_svc_ascii" "native/services/femu_svc_ascii.h" femu_svc_lower femu_svc_ieq femu_svc_prefix femu_svc_find femu_svc_after_last femu_svc_blank_end femu_svc_blank_start
verify_kernel "femu_storage_scan" "native/services/femu_storage_scan.h" femu_storage_bucket_name_ok femu_storage_header_safe femu_storage_empty_segment femu_storage_unreadable_name femu_storage_no_control femu_storage_object_name_ok femu_storage_object_name_violation femu_storage_plus_decimal femu_storage_range_window femu_storage_range femu_storage_star femu_storage_any_case_unit femu_storage_declared_total femu_storage_span femu_storage_content_spec femu_storage_content_range femu_storage_open_range femu_storage_csv_count
verify_kernel "femu_storage_names_refused" "native/services/femu_storage_names.h" femu_storage_names_refused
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
verify_kernel "femu_storage_fields" "native/services/femu_storage_fields.h" femu_storage_pap_valid femu_storage_field_token femu_storage_fields_valid
verify_kernel "femu_storage_versions_scan" "native/services/femu_storage_versions_scan.h" femu_storage_fields_next_depth femu_storage_fields_comma femu_storage_vs_blank_end femu_storage_vs_blank_start femu_storage_version_key_shape
verify_kernel "femu_storage_multipart_scan" "native/services/femu_storage_multipart_scan.h" femu_storage_delim_candidate femu_storage_mp_blank_end femu_storage_delim_tail
verify_kernel "femu_fs_index_lane" "native/services/femu_fs_index.c" fsi_mode_ordered fsi_map_op fsi_map_uop fsi_mode_for fsi_production_rules fsi_assumes_missing
verify_kernel "femu_fs_webchannel_lane" "native/services/femu_fs_webchannel.c" code_index
verify_kernel "femu_storage_config_lane" "native/services/femu_storage_config.c" sc_is_space sr_hex sr_is_json_api
verify_kernel "femu_storage_xml_lane" "native/services/femu_storage_xml.c" sx_is_space sx_nibble sx_sat_add
verify_kernel "femu_storage_md5" "native/services/femu_storage_md5.h" st_md5_init
verify_kernel "femu_storage_name_hash" "native/services/femu_storage_name_hash.h" femu_storage_name_hash
verify_kernel "femu_cow_btree_sat_add" "native/store/femu_cow_btree.h" femu_btree_sat_add
verify_kernel "femu_btree_prefix_at" "native/store/femu_cow_btree.h" femu_btree_byte_or_zero femu_btree_pack_be64 femu_btree_load_be64 femu_btree_key_prefix_at_be64
verify_kernel "femu_btree_prefix" "native/store/femu_btree_prefix.h" femu_btree_key_word femu_btree_shared_words femu_btree_common_prefix_len femu_btree_key_order femu_btree_target_before femu_btree_tail_matches
verify_kernel "femu_btree_slot_shift" "native/store/femu_btree_slots.h" femu_btree_prefixes_copy femu_btree_prefixes_open femu_btree_prefixes_close femu_btree_prefixes_remove
verify_kernel "femu_btree_slots" "native/store/femu_btree_slots.h" femu_btree_slice_ok femu_btree_split_right_count femu_btree_merged_count femu_btree_bound_slot femu_btree_child_known femu_btree_range_empty femu_btree_scan_take femu_btree_edge_slot femu_btree_next_child femu_btree_scan_slot
verify_kernel "femu_btree_search" "native/store/femu_btree_search.h" femu_btree_prefix_span femu_btree_leaf_bsearch_step femu_btree_leaf_search_cmps femu_btree_internal_search_cmps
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
verify_kernel "femu_storage_conditions" "native/services/femu_storage_conditions.h" femu_storage_precondition femu_storage_before_cursor femu_storage_rules_apply femu_storage_slot_open femu_storage_ac_json femu_storage_ac_operation femu_storage_be32_put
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
verify_kernel "femu_storage_route_words" "native/services/femu_storage_routes.h" femu_storage_method_code femu_storage_end_user femu_storage_cors_header femu_storage_hash_name femu_storage_millis femu_storage_override_code femu_storage_override_route
verify_kernel "femu_fs_webchannel_form" "native/services/femu_fs_webchannel_form.h" femu_wc_key_fits femu_wc_json_escape femu_wc_project_end femu_wc_ack_verdict femu_wc_sid_present femu_wc_silence_due
# Storage response and MD5 kernels, shared comparison and WebChannel session checks.
verify_kernel "femu_md5_steps" "native/crypto/femu_md5_block.h" femu_md5_rotl femu_md5_word femu_md5_step_f femu_md5_step_g femu_md5_step_h femu_md5_step_i femu_md5_add
verify_kernel "femu_md5_rounds" "native/crypto/femu_md5_block.h" femu_md5_round1 femu_md5_round2 femu_md5_round3 femu_md5_round4
verify_kernel "femu_md5_message" "native/crypto/femu_md5_block.h" femu_md5_block femu_md5_blocks femu_md5_bits_byte femu_md5_pad_byte femu_md5_pad femu_md5_last femu_md5_put femu_md5_finish femu_md5_digest
verify_kernel "femu_svc_same" "native/services/femu_svc_same.h" femu_svc_same femu_svc_text_is femu_svc_u64
verify_kernel "femu_storage_answers" "native/services/femu_storage_answers.h" femu_storage_status_has_text femu_storage_bucket_cors_applies femu_storage_label_kind_ok femu_storage_zero_retention femu_storage_retention_period femu_storage_xml_byte femu_storage_rollback_due femu_storage_token_verdict femu_storage_checksum_fault
verify_kernel "femu_storage_places" "native/services/femu_storage_answers.h" femu_storage_draw_generation femu_storage_spills femu_storage_append_place femu_storage_names_any femu_storage_note_step femu_storage_span_held
verify_kernel "femu_fs_webchannel_session" "native/services/femu_fs_webchannel_session.h" femu_wc_session_reach femu_wc_long_poll_wait femu_wc_request_kind femu_wc_form_field
# Auth settings, parsing, formatting and tenant administration.
verify_kernel "femu_oidc_refresh_split" "native/services/femu_oidc_refresh_budget.h" femu_oidc_refresh_auth_time femu_oidc_refresh_field_ok
verify_kernel "femu_auth_oidc_scan" "native/services/femu_auth_oidc_scan.h" oidc_authority_len
verify_kernel "femu_auth_token_scan" "native/services/femu_auth_token_scan.h" femu_auth_jwt_shape femu_auth_jwt_dots femu_auth_text_is femu_auth_session_sign_mode femu_auth_service_account_kind femu_auth_signer_key_tried
verify_kernel "femu_auth_import_scan" "native/services/femu_auth_import_scan.h" femu_auth_hash_text_imported femu_auth_imported_number_ok femu_auth_imported_step
verify_kernel "femu_auth_tenant_scan" "native/services/femu_auth_tenant_scan.h" femu_auth_tenant_id_ok femu_auth_record_readable femu_auth_view_account_verdict
verify_kernel "femu_auth_keys" "native/services/femu_auth_keys.h" femu_auth_jwks_extent femu_auth_pem_line femu_auth_cert_route
verify_kernel "femu_bearer_scan" "native/services/femu_bearer_scan.h" femu_bearer_expired_at femu_bearer_expiry_verdict femu_bearer_issuer_ok femu_bearer_plain femu_bearer_tenant_route femu_bearer_account_verdict femu_bearer_revoked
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
verify_kernel "femu_appcheck_labels" "native/services/femu_appcheck_labels.h" femu_authcfg_ac_service_rank femu_appcheck_service_label femu_appcheck_mode_label femu_appcheck_category_label femu_appcheck_http_reason femu_appcheck_failure_code femu_appcheck_admin_rejection femu_appcheck_effective_mode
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
# Functions discovery, runtime and Eventarc request validation.
verify_kernel "femu_fn_r11_runtime_bytes_1" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_clip femu_fn_rt_find_byte femu_fn_rt_skip_byte femu_fn_rt_skip_ows femu_fn_rt_trim_ows femu_fn_rt_bytes_eq femu_fn_rt_ascii_ieq femu_fn_rt_field_text
verify_kernel "femu_fn_r11_runtime_bytes_2" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_origin_ok
verify_kernel "femu_fn_r11_runtime_upstream_http_response_rfc_1" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_head_end femu_fn_rt_line_scan femu_fn_rt_field_line_end femu_fn_rt_status_code femu_fn_rt_crlf_scan femu_fn_rt_hex_digit femu_fn_rt_hex_end femu_fn_rt_hex_size
verify_kernel "femu_fn_r11_runtime_upstream_http_response_rfc_2" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_chunk_ext_ok femu_fn_rt_crlf_at femu_fn_rt_chunk_room
verify_kernel "femu_fn_r11_runtime_framing_relayed_answer_1" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_no_body femu_fn_rt_framing femu_fn_rt_length_frame femu_fn_rt_eof_completes femu_fn_rt_close_after femu_fn_rt_head_relayable femu_fn_rt_wire_len femu_fn_rt_stream_step
verify_kernel "femu_fn_r11_runtime_buffers_descriptors_1" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_grow_cap femu_fn_rt_write_step femu_fn_rt_read_step
verify_kernel "femu_fn_r11_runtime_counters_rings_formatted_text_1" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_sat_inc femu_fn_rt_ring_slot femu_fn_rt_causal_probe femu_fn_rt_printed femu_fn_rt_printed_len femu_fn_rt_swap_remove femu_fn_rt_json_escape femu_fn_rt_diag_end
verify_kernel "femu_fn_r11_runtime_counters_rings_formatted_text_2" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_trim_byte femu_fn_rt_frac_cut femu_fn_rt_frac_digit
verify_kernel "femu_fn_emulator_timeout" "native/functions/femu_fn_runtime_rules.h" femu_fn_timeout_override_ms femu_fn_rt_timeout_digits femu_fn_rt_emulator_timeout_ms
verify_kernel "femu_fn_discovery_timeout" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_discovery_ms femu_fn_rt_outer_startup_ms femu_fn_rt_startup_ms
verify_kernel "femu_fn_r11_runtime_worker_supervision_1" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_abort_plan femu_fn_rt_worker_group femu_fn_rt_pid_live femu_fn_rt_drain_due femu_fn_rt_manifest_class femu_fn_rt_blocking_choice femu_fn_rt_secret_hint femu_fn_rt_blocking_same femu_fn_rt_attempts_override
verify_kernel "femu_fn_r11_runtime_worker_supervision_2" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_appcheck_report femu_fn_rt_attempt_form femu_fn_rt_outcome_form femu_fn_rt_settle_plan femu_fn_rt_delay_until femu_fn_rt_signature femu_fn_rt_owner_index femu_fn_rt_snapshot_name_ok
verify_kernel "femu_fn_tail" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_tail_keep
verify_kernel "femu_fn_r11_runtime_worker_supervision_3" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_port_value femu_fn_rt_activation femu_fn_rt_resume femu_fn_rt_restart_plan femu_fn_rt_stderr_byte femu_fn_rt_hello_wait femu_fn_rt_hello_failure femu_fn_rt_mask_step femu_fn_rt_items_fit femu_fn_rt_startup_err_copy_len
verify_kernel "femu_fn_r11_runtime_worker_supervision_4" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_frame_admits femu_fn_rt_copy_staged femu_fn_rt_has_prefix femu_fn_rt_key_has_generation femu_fn_rt_kind_is
verify_kernel "femu_fn_event_dispatch" "native/functions/femu_fn_event_dispatch.h" femu_fn_rt_dispatch_gate femu_fn_rt_event_cap femu_fn_rt_event_room femu_fn_rt_live_limit femu_fn_rt_instances femu_fn_rt_slots femu_fn_rt_key_ready femu_fn_rt_exclusive_room
verify_kernel "femu_fn_r11_runtime_scheduling_dispatch_1" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_bisect femu_fn_rt_cursor_passed femu_fn_rt_counts_busy femu_fn_rt_overlap_mode femu_fn_rt_overlap_refusal femu_fn_rt_task_slot femu_fn_rt_turn_distance
verify_kernel "femu_fn_r11_runtime_scheduling_dispatch_2" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_task_waiting femu_fn_rt_capacity_use femu_fn_rt_attempt_expired femu_fn_rt_fault_due femu_fn_rt_proxy_tick femu_fn_rt_pipe_tag femu_fn_rt_blocking_wait
verify_kernel "femu_fn_r11_runtime_stored_events_1" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_merge_side femu_fn_rt_ends_after femu_fn_rt_database_served femu_fn_rt_deliveries_fit femu_fn_rt_hold_event femu_fn_rt_storage_instant femu_fn_rt_event_type_ok femu_fn_rt_add_bytes
verify_kernel "femu_fn_r11_runtime_stored_events_2" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_quota_admits femu_fn_rt_channel_form femu_fn_rt_is_http
verify_kernel "femu_fn_r11_runtime_tasks_1" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_name_expired femu_fn_rt_name_hold femu_fn_rt_retire_mode femu_fn_rt_name_evicts femu_fn_rt_task_stat femu_fn_rt_rpc_code femu_fn_rt_status_index femu_fn_rt_frac_form
verify_kernel "femu_fn_r11_runtime_tasks_2" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_violations femu_fn_rt_id_fits femu_fn_rt_releases_name femu_fn_rt_body_verdict femu_fn_rt_task_shape femu_fn_rt_task_deadline femu_fn_rt_floor_rem femu_fn_rt_task_attempts
verify_kernel "femu_fn_r11_runtime_tasks_3" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_name_conflict femu_fn_rt_tasks_path femu_fn_rt_tasks_media femu_fn_rt_enqueue_plan
verify_kernel "femu_fn_r11_runtime_console_startup_1" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_first_cursor femu_fn_rt_log_resume femu_fn_rt_resync femu_fn_rt_await_scope femu_fn_rt_conn_waits femu_fn_rt_message_step femu_fn_rt_runner_arg femu_fn_rt_supervises
verify_kernel "femu_fn_r11_runtime_console_startup_2" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_codebases_refused femu_fn_rt_source_runner femu_fn_rt_clamp_instant femu_fn_rt_varint_byte femu_fn_rt_hex_char femu_fn_rt_default_type femu_fn_rt_whole_or_none femu_fn_rt_hold_drains
verify_kernel "femu_fn_r11_runtime_console_startup_3" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_stored_oidc femu_fn_rt_has_room femu_fn_rt_json_run
verify_kernel "femu_fn_r11_runtime_wait" "native/functions/femu_functions_runtime.c" femu_fn_blocking_wait_ms femu_fn_rt_blocking_wait
verify_kernel "femu_fn_r11_runtime_mix" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_message_mix
verify_kernel "femu_fn_r11_core_rules_01" "native/functions/femu_fn_core_rules.h" femu_fn_dotenv_ws_byte femu_fn_dotenv_key_byte femu_fn_ascii_ieq femu_fn_digits_u32 femu_fn_quote_end femu_fn_div_euclid femu_fn_rem_euclid
verify_kernel "femu_fn_r11_core_rules_02" "native/functions/femu_fn_core_rules.h" femu_fn_leap_year femu_fn_days_in_month femu_fn_sat_add femu_fn_saturating_time femu_fn_bit_set femu_fn_bit_next femu_fn_day_matches femu_fn_be32
verify_kernel "femu_fn_r11_core_rules_03" "native/functions/femu_fn_core_rules.h" femu_fn_be32s femu_fn_be64s femu_fn_tzif_counts_ok femu_fn_tzif_block femu_fn_tzif_index femu_fn_jiff_clamp femu_fn_in_dst femu_fn_mwd_day
verify_kernel "femu_fn_r11_core_rules_04" "native/functions/femu_fn_core_rules.h" femu_fn_trailing_s_end femu_fn_deadline_seconds femu_fn_task_id_ok femu_fn_groc_time femu_fn_every_ms femu_fn_bad_utf8_prefix femu_fn_dotenv_unit femu_fn_dotenv_room femu_fn_ring_at
verify_kernel "femu_fn_r11_core_rules_05" "native/functions/femu_fn_core_rules.h" femu_fn_parent_cut femu_fn_python_runtime femu_fn_node_runtime femu_fn_crlf2_at femu_fn_crlf2_step femu_fn_task_backoff femu_fn_digit_end
verify_kernel "femu_fn_r11_core_rules_06" "native/functions/femu_fn_core_rules.h" femu_fn_version_part femu_fn_version_ok femu_fn_path_absolute femu_fn_dotenv_space femu_fn_dotenv_skip femu_fn_find_byte femu_fn_trim_byte_end
verify_kernel "femu_fn_r11_core_rules_07" "native/functions/femu_fn_core_rules.h" femu_fn_word_start femu_fn_word_end femu_fn_cron_range_ok femu_fn_text_room femu_fn_capture_shape femu_fn_skip_byte
verify_kernel "femu_fn_r11_core_rules_08" "native/functions/femu_fn_core_rules.h" femu_fn_civil_days femu_fn_era_year femu_fn_month_day femu_fn_civil_date femu_fn_next_month femu_fn_local_to_utc femu_fn_offset_known femu_fn_interval_next
verify_kernel "femu_fn_r11_core_rules_09" "native/functions/femu_fn_core_rules.h" femu_fn_sunday_zero femu_fn_few_digits_end femu_fn_sixty femu_fn_minutes_seconds femu_fn_posix_hms femu_fn_posix_name_end femu_fn_posix_day femu_fn_posix_month_rule
verify_kernel "femu_fn_r11_core_rules_10" "native/functions/femu_fn_core_rules.h" femu_fn_event_backoff femu_fn_next_cap femu_fn_grown_cap femu_fn_total_up femu_fn_sub_floor femu_fn_log_full
# Deployment limits depend on generation and trigger, independently of the blocking runtime deadline.
verify_kernel "femu_fn_trigger_timeout" "native/functions/femu_fn_core_rules.h" femu_fn_timeout_limit femu_fn_timeout_invalid femu_fn_timeout_ms
verify_kernel "femu_fn_r11_core_rules_11" "native/functions/femu_fn_core_rules.h" femu_fn_task_expired femu_fn_counts_execution femu_fn_retry_due femu_fn_stat_expired femu_fn_rate_shift femu_fn_rate_significand femu_fn_concurrency femu_fn_max_instances femu_fn_max_instances_refused
verify_kernel "femu_fn_r11_core_rules_12" "native/functions/femu_fn_core_rules.h" femu_fn_memory_mb femu_fn_config_size_ok femu_fn_starts_with femu_fn_same_text femu_fn_last_byte femu_fn_base_name femu_fn_ascii_lower
verify_kernel "femu_fn_r11_core_rules_13" "native/functions/femu_fn_core_rules.h" femu_fn_fnv femu_fn_nanos femu_fn_probe_timed_out femu_fn_search_mid femu_fn_event_on_worker femu_fn_event_clock femu_fn_catch_up_window femu_fn_probe_within
verify_kernel "femu_fn_r11_core_rules_14" "native/functions/femu_fn_core_rules.h" femu_fn_civil_time femu_fn_day_utc femu_fn_transition_utc femu_fn_stream_seed femu_fn_stream_mix femu_fn_floor_to
verify_kernel "femu_fn_r11_core_rules_15" "native/functions/femu_fn_core_rules.h" femu_fn_next_minute femu_fn_seconds_ms femu_fn_zone_source femu_fn_cron_bit femu_fn_cron_sum femu_fn_cron_mask femu_fn_schedule_delays femu_fn_task_extended
verify_kernel "femu_fn_r11_core_rules_16" "native/functions/femu_fn_core_rules.h" femu_fn_may_retry femu_fn_completion_action femu_fn_retired_total femu_fn_task_cancellable femu_fn_generation femu_fn_default_concurrency femu_fn_concurrency_refusal
verify_kernel "femu_fn_r11_core_rules_17" "native/functions/femu_fn_core_rules.h" femu_fn_app_check_on femu_fn_zone_choice femu_fn_has_suffix femu_fn_segment_shape femu_fn_tzif_second
verify_kernel "femu_fn_r11_core_functions" "native/functions/femu_functions.c" femu_fn_http_interim_head_len femu_fn_task_strict_id femu_fn_pattern_is_document femu_fn_retry_policy_disabled femu_fn_retry_policy_enabled_default femu_fn_retry_backoff_for_failure
verify_kernel "femu_fn_r11_core_event_trace" "native/functions/femu_functions_event_trace.h" femu_fn_event_trace_prefix
verify_kernel "femu_fn_r11_core_control_view" "native/functions/femu_functions_control_view.h" femu_fn_control_view
verify_kernel "femu_fn_r11_core_database" "native/functions/femu_fn_database.h" fn_database_star fn_database_tail fn_database_glob fn_database_part
verify_kernel "femu_fn_r11_eventarc_bytes_1" "native/functions/femu_eventarc_rules.h" femu_ea_bytes_equal femu_ea_same_text femu_ea_has_either femu_ea_has_control
verify_kernel "femu_fn_r11_eventarc_bytes_2" "native/functions/femu_eventarc_rules.h" femu_ea_field_valid
verify_kernel "femu_fn_r11_eventarc_trigger_registration_1" "native/functions/femu_eventarc_rules.h" femu_ea_buf_plan femu_ea_next_cap femu_ea_registry_admits femu_ea_channel_form femu_ea_expansion_fits femu_ea_filter_count_ok femu_ea_filter_ok
verify_kernel "femu_fn_r11_eventarc_trigger_registration_2" "native/functions/femu_eventarc_rules.h" femu_ea_match_takes femu_ea_trigger_path_ok
verify_kernel "femu_fn_r11_eventarc_channels_femueventarcchannels_1" "native/functions/femu_eventarc_rules.h" femu_ea_sat_sub femu_ea_later femu_ea_phase femu_ea_lookup_of femu_ea_sweep_due femu_ea_retires femu_ea_earliest
verify_kernel "femu_fn_r11_eventarc_channels_femueventarcchannels_2" "native/functions/femu_eventarc_rules.h" femu_ea_record_order femu_ea_listing_keeps femu_ea_page_take femu_ea_le64_put
verify_kernel "femu_fn_r11_eventarc_strict_validation_1" "native/functions/femu_eventarc_rules.h" femu_ea_channel_id_ok
verify_kernel "femu_fn_r11_eventarc_wire_sizes_1" "native/functions/femu_eventarc_rules.h" femu_ea_varint_put femu_ea_field_head femu_ea_field_put femu_ea_varint_get femu_ea_field_get femu_ea_any_size
verify_kernel "femu_fn_r11_eventarc_wire_sizes_2" "native/functions/femu_eventarc_rules.h" femu_ea_seconds_wire femu_ea_nanos_wire femu_ea_attr_wire femu_ea_mapped_value_len femu_ea_mapped_ts femu_ea_mapped_size_check femu_ea_attr_count_ok femu_ea_attr_key_ok
verify_kernel "femu_fn_r11_eventarc_wire_sizes_3" "native/functions/femu_eventarc_rules.h" femu_ea_event_count_check femu_ea_event_too_large femu_ea_int32_value femu_ea_last_segment femu_ea_page_size
verify_kernel "femu_fn_r11_eventarc_credentials_femueventarcstrict_1" "native/functions/femu_eventarc_rules.h" femu_ea_graphic femu_ea_jwt_shape femu_ea_token_kind
verify_kernel "femu_fn_r11_eventarc_strict_routes_1" "native/functions/femu_eventarc_rules.h" femu_ea_method_code femu_ea_strict_operation_ok femu_ea_strict_collection femu_ea_strict_channel femu_ea_auth_step femu_ea_reads_by_number femu_ea_token_location
verify_kernel "femu_fn_r11_eventarc_http_port_1" "native/functions/femu_eventarc_rules.h" femu_ea_header_text femu_ea_ascii_ieq femu_ea_skip_blank femu_ea_trim_blank_end femu_ea_delivery_status femu_ea_emulator_status femu_ea_reason_index femu_ea_manifest_trigger
verify_kernel "femu_fn_r11_eventarc_base64_and_1" "native/functions/femu_eventarc_text.h" femu_ea_base64_size femu_ea_ts_chars femu_ea_ts_layout femu_ea_date_ok femu_ea_civil_days femu_ea_ts_seconds femu_ea_ts_zone femu_ea_ts_fraction
verify_kernel "femu_fn_r11_eventarc_base64_and_2" "native/functions/femu_eventarc_text.h" femu_ea_ts_day femu_ea_ts_time femu_ea_ts_parse
verify_kernel "femu_fn_r11_eventarc_ordered_json_1" "native/functions/femu_eventarc_rules.h" femu_ea_container_end
verify_kernel "femu_fn_r11_eventarc_cloudevent_conversion_1" "native/functions/femu_eventarc_rules.h" femu_ea_content_form femu_ea_attribute_taken femu_ea_extra_form femu_ea_verbatim_source femu_ea_falsy femu_ea_starts_run femu_ea_items_after femu_ea_json_same
verify_kernel "femu_fn_r11_eventarc_channel_store_1" "native/functions/femu_eventarc_rules.h" femu_ea_operation_answer femu_ea_shown_update femu_ea_topic_suffix femu_ea_uuid_upper femu_ea_uuid_lower
verify_kernel "femu_fn_r11_eventarc_error_replies_1" "native/functions/femu_eventarc_rules.h" femu_ea_more_follow femu_ea_echo_sorted femu_ea_epoch_nanos
verify_kernel "femu_fn_r11_eventarc_requests_and_1" "native/functions/femu_eventarc_rules.h" femu_ea_text_fits femu_ea_body_form femu_ea_events_form femu_ea_first_empty femu_ea_location_allowed femu_ea_change_status femu_ea_listing_form femu_ea_emulator_action
verify_kernel "femu_fn_r11_eventarc_requests_and_2" "native/functions/femu_eventarc_rules.h" femu_ea_credential_count femu_ea_definition_fits femu_ea_definition_status femu_ea_converted femu_ea_names_origin
verify_kernel "femu_fn_r11_eventarc_base64url_groups_1" "native/functions/femu_eventarc_token.h" femu_ea_b64url_val femu_ea_b64url_char femu_ea_b64_digit femu_ea_b64_byte
verify_kernel "femu_fn_r11_eventarc_ordered_json_2" "native/functions/femu_eventarc_rules.h" femu_ea_after_item femu_ea_depth_ok
verify_kernel "femu_fn_r11_eventarc_remote_1" "native/functions/femu_fn_remote_config.h" femu_fn_remote_counted femu_fn_remote_members femu_fn_remote_number_ok femu_fn_remote_optional_ok femu_fn_remote_text_ok femu_fn_remote_named
verify_kernel "femu_fn_blocking_depth" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_blocking_refusal
verify_kernel "femu_fn_r11_runtime_blocking_call" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_blocking_ready femu_fn_rt_blocking_woken femu_fn_rt_concurrency_hint femu_fn_rt_run_refusal femu_fn_rt_timeout_action femu_fn_rt_blocking_failure femu_fn_rt_body_window femu_fn_rt_overrides_fit
verify_kernel "femu_fn_r11_runtime_worker_frame_values" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_hello_port femu_fn_rt_find_group femu_fn_rt_pid_value femu_fn_rt_group_update femu_fn_rt_port_update femu_fn_rt_task_code
verify_kernel "femu_fn_r11_runtime_admission_1" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_join_room femu_fn_rt_route_split femu_fn_rt_jwt_dots femu_fn_rt_media_span femu_fn_rt_html_entity
verify_kernel "femu_fn_r11_runtime_admission_2" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_invoker_refusal femu_fn_rt_stream_ask femu_fn_rt_drop_on_fin femu_fn_rt_relay femu_fn_rt_forward_https femu_fn_rt_credential_verdict femu_fn_rt_app_check_refusal
verify_kernel "femu_fn_r11_runtime_control" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_drain_refusal femu_fn_rt_text_within femu_fn_rt_week_seconds femu_fn_rt_floor_seconds femu_fn_rt_clock_ms
verify_kernel "femu_fn_node_start" "native/functions/femu_fn_node_start.h" femu_fn_rt_node_direct femu_fn_rt_node_verdict
verify_kernel "femu_fn_r11_runtime_spawn" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_worker_program femu_fn_rt_worker_command femu_fn_rt_worker_mode
verify_kernel "femu_fn_r11_runtime_change_events" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_change_kind femu_fn_rt_change_wanted femu_fn_rt_write_author femu_fn_rt_database_author femu_fn_rt_text_at femu_fn_rt_find_text
verify_kernel "femu_fn_r11_runtime_sweep" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_sweep_kind femu_fn_rt_sweep_repeats femu_fn_rt_sweep_step
verify_kernel "femu_fn_r11_runtime_reports_topics_tasks" "native/functions/femu_fn_runtime_rules.h" femu_fn_rt_root_section femu_fn_rt_push_state femu_fn_rt_base64_text femu_fn_rt_topic_source femu_fn_rt_tasks_action femu_fn_rt_queue_action femu_fn_rt_name_lookup
# Functions manifest, paths, clocks and environment parsing.
verify_kernel "femu_fn_zero_core_tzcount" "native/functions/femu_tzdb_bundle.c" femu_tzdb_zone_count
verify_kernel "femu_fn_zero_core_trim" "native/functions/femu_fn_core_paths.h" femu_fn_space_start femu_fn_space_end trim_line
verify_kernel "femu_fn_zero_core_join" "native/functions/femu_fn_core_paths.h" femu_fn_needs_slash join
verify_kernel "femu_fn_zero_core_state_name" "native/functions/femu_functions.c" femu_fn_event_state_name
verify_kernel "femu_fn_zero_core_recent" "native/functions/femu_fn_core_recent.h" femu_fn_count_down femu_fn_past_window femu_fn_loop_warns fn_outbox_check_loop_rate
verify_kernel "femu_fn_zero_core_env" "native/functions/femu_fn_core_env.h" femu_fn_dotenv_escape fn_unescape_dotenv_val
verify_kernel "femu_fn_zero_core_bytes" "native/functions/femu_fn_core_bytes.h" append_metadata femu_fn_relative_start
verify_kernel "femu_fn_zero_core_ident" "native/functions/femu_fn_core_ident.h" femu_fn_capture_ident_byte femu_fn_ident_end femu_fn_database_capture
verify_kernel "femu_fn_zero_core_stats" "native/functions/femu_fn_core_stats.h" femu_fn_wide_add femu_fn_wide_sub fn_task_stat_remove_oldest femu_fn_stat_increment femu_fn_tally_activity
verify_kernel "femu_fn_zero_core_dispatch" "native/functions/femu_fn_core_dispatch.h" fn_outbox_dec_counter fn_outbox_inc_counter femu_fn_history_push femu_fn_stage_payload
verify_kernel "femu_fn_zero_core_log_layout" "native/functions/femu_fn_core_dispatch.h" femu_fn_worker_log_layout femu_fn_worker_repair_room
verify_kernel "femu_fn_zero_core_decimal" "native/functions/femu_fn_core_text.h" femu_fn_decimal_width fn_append_u64_dec fn_format_invocation_id
verify_kernel "femu_fn_zero_core_tzif" "native/functions/femu_fn_core_schedule.h" femu_fn_tzif_header_at femu_fn_tzif_sections femu_fn_tzif_valid_indices femu_fn_tzif_initial_type femu_fn_tzif_footer_end
verify_kernel "femu_fn_zero_core_calendar" "native/functions/femu_fn_core_schedule.h" femu_fn_calendar_fold femu_fn_cron_resume femu_fn_window_match
verify_kernel "femu_fn_zero_core_clock" "native/functions/femu_fn_clock.h" rt_i128_to_epoch_ms femu_fn_clock_manual femu_fn_clock_due
verify_kernel "femu_fn_zero_core_text" "native/functions/femu_fn_core_text.h" fn_append_lit fn_copy_cstr
# Eventarc channel and trigger handling.
verify_kernel "femu_eventarc_zero_segments" "native/functions/femu_eventarc_segments.h" femu_ea_match_at femu_ea_find_byte femu_ea_skip_byte femu_ea_find_text
verify_kernel "femu_eventarc_zero_names" "native/functions/femu_eventarc_segments.h" femu_ea_resource_end femu_ea_name_ends_at femu_ea_delimited query_param parent_of femu_ea_rpc_index
verify_kernel "femu_eventarc_zero_leaf" "native/functions/femu_eventarc_scan.h" ea_peek femu_ea_trim_ws_end femu_ea_quoted_end femu_ea_number_end femu_ea_literal
verify_kernel "femu_eventarc_zero_pack" "native/functions/femu_eventarc_token.h" femu_ea_token_pack femu_ea_token_read
verify_kernel "femu_eventarc_zero_encode" "native/functions/femu_eventarc_token.h" femu_ea_token_encode
verify_kernel "femu_eventarc_zero_decode" "native/functions/femu_eventarc_token.h" femu_ea_token_decode
verify_kernel "femu_eventarc_zero_scope" "native/functions/femu_eventarc_scope.h" in_scope
verify_kernel "femu_eventarc_zero_template" "native/functions/femu_eventarc_template.h" femu_ea_template_count femu_ea_template_piece
# Functions worker input, stream progress and schedule decisions.
verify_kernel "femu_fn_runtime_accounting" "native/functions/femu_fn_runtime_policy.h" femu_fn_rt_reservation rt_running_worker_count rt_resource_bytes
verify_kernel "femu_fn_runtime_history" "native/functions/femu_fn_runtime_policy.h" femu_fn_rt_history_sequence femu_fn_rt_phase_slot femu_fn_rt_pending_insert femu_fn_rt_root_kind
verify_kernel "femu_fn_runtime_labels" "native/functions/femu_fn_runtime_policy.h" rt_fn_signature_type rt_auth_event_type rt_auth_v2_event_type
verify_kernel "femu_fn_runtime_http_head" "native/functions/femu_fn_runtime_policy.h" femu_fn_rt_head_prefix femu_fn_rt_field_shape femu_fn_rt_content_length femu_fn_rt_field_value femu_fn_rt_type_insert
verify_kernel "femu_fn_runtime_http_stream" "native/functions/femu_fn_runtime_policy.h" femu_fn_rt_relay_owner femu_fn_rt_relay_span femu_fn_rt_open_stream femu_fn_rt_chunk_window femu_fn_rt_chunk_progress
verify_kernel "femu_fn_runtime_task_clock" "native/functions/femu_fn_runtime_task_policy.h" femu_fn_rt_task_residue femu_fn_rt_elapsed_ms
verify_kernel "femu_fn_runtime_task_input" "native/functions/femu_fn_runtime_task_policy.h" femu_fn_rt_schedule_input femu_fn_rt_payload_charge femu_fn_rt_task_storage
verify_kernel "femu_fn_runtime_task_retention" "native/functions/femu_fn_runtime_task_policy.h" femu_fn_rt_task_identity femu_fn_rt_retired_charge femu_fn_rt_retired_action femu_fn_rt_retired_pop
verify_kernel "femu_fn_runtime_await" "native/functions/femu_fn_runtime_task_policy.h" femu_fn_rt_push_total femu_fn_rt_push_continue femu_fn_rt_wait_action femu_fn_rt_wait_view femu_fn_rt_task_deferred
verify_kernel "femu_fn_runtime_decimal" "native/functions/femu_fn_runtime_decimal.h" femu_fn_rt_decimal_step rt_format_u128_decimal rt_format_i128_decimal
verify_kernel "femu_fn_runtime_delivery" "native/functions/femu_fn_runtime_delivery.h" femu_fn_rt_record_bytes femu_fn_rt_eventarc_reserve femu_fn_rt_auth_storage rt_auth_delivery_bytes
verify_kernel "femu_fn_auth_event" "native/functions/femu_fn_auth_event.h" femu_fn_auth_tenant_delivers femu_fn_auth_origin_delivers femu_fn_auth_v2_member femu_fn_auth_batch_bytes
verify_kernel "femu_fn_task_batch" "native/functions/femu_fn_task_batch.h" femu_fn_task_method femu_fn_task_queue_id femu_fn_task_request_id femu_fn_task_batch_size femu_fn_task_batch_outcome femu_fn_task_operation_path
verify_kernel "femu_fn_task_url" "native/functions/femu_fn_task_url.h" femu_fn_task_api_version femu_fn_task_part_at femu_fn_url_scheme femu_fn_url_cloud femu_fn_url_functions femu_fn_url_net femu_fn_task_production_url
verify_kernel "femu_fn_startup_text" "native/functions/femu_fn_startup_text.h" femu_fn_text_cannot femu_fn_text_find femu_fn_text_module femu_fn_text_package femu_fn_text_path femu_fn_uninstalled_at femu_fn_uninstalled_package
verify_kernel "femu_fn_task_retry" "native/functions/femu_fn_task_batch.h" femu_fn_task_retry_attempts femu_fn_task_retry_doublings femu_fn_task_retry_ms femu_fn_task_retry_backoff
verify_kernel "femu_fn_runtime_secret_hex" "native/functions/femu_fn_runtime_delivery.h" femu_fn_rt_secret_hex
verify_kernel "femu_fn_runtime_worker_frame" "native/functions/femu_fn_runtime_worker_policy.h" femu_fn_rt_frame_layout femu_fn_rt_advance_write femu_fn_rt_prefix_action femu_fn_rt_frame_fragment
verify_kernel "femu_fn_runtime_worker_state" "native/functions/femu_fn_runtime_worker_policy.h" femu_fn_rt_group_members femu_fn_rt_hello_plan femu_fn_rt_worker_report femu_fn_rt_reported_generation femu_fn_rt_ignored_outcome
verify_kernel "femu_fn_runtime_worker_recovery" "native/functions/femu_fn_runtime_worker_policy.h" femu_fn_rt_clock_sequence femu_fn_rt_clock_settled femu_fn_rt_interrupted femu_fn_rt_completion_cursor femu_fn_rt_log_start
verify_kernel "femu_fn_runtime_token_deadline" "native/functions/femu_fn_runtime_schedule.h" femu_fn_rt_token_delay rt_await_refill
verify_kernel "femu_fn_runtime_schedule_progress" "native/functions/femu_fn_runtime_schedule.h" femu_fn_rt_window_step femu_fn_rt_sweep_budget femu_fn_rt_open_cursor femu_fn_rt_commit_occurrence
verify_kernel "femu_fn_runtime_control_storage" "native/functions/femu_fn_runtime_schedule.h" femu_fn_rt_allocation_hint femu_fn_rt_array_size femu_fn_rt_control_path femu_fn_rt_message_id
# CLI discovery, display, and configuration readers.
verify_kernel "femu_cli_help_policy" "tools/femu_cli_help_policy.h" help_flag cli_help_next cli_help_overall cli_help_write_status cli_help_supervised cli_common_suffix cli_typo_gap cli_typo_better
verify_kernel "femu_cli_banner_policy" "tools/femu_cli_banner_policy.h" banner_totp_note banner_appcheck_note banner_mode banner_firebase_origin banner_storage_source banner_storage_next banner_letters_policy banner_rules_policy banner_session_signing banner_explicit_verifier banner_idp_notice banner_bind_status
verify_kernel "femu_cli_watch_policy" "tools/femu_cli_watch_policy.h" cli_catalog_total cli_search_note cli_watch_destination up_now_ms cli_watch_after cli_watch_due cli_watch_deadline cli_watch_remaining cli_watch_same_error
verify_kernel "femu_cli_oracle_scan" "tools/femu_cli_oracle_scan.h" diff_sec_fits_ms cli_trim_line cli_field_end cli_bench_iterations
verify_kernel "femu_cli_oracle_hex" "tools/femu_cli_oracle_hex.h" hex_nibble cli_hex_pair decode_hex cli_hex_print_digit
verify_kernel "femu_cli_io_policy" "tools/femu_cli_io_policy.h" cli_resume_private cli_json_summary_bits cli_clock_ns cli_reason_capacity cli_first_nul cli_config_read_problem cli_document_kind
verify_kernel "femu_cli_discovery" "tools/femu_cli_discovery.h" cli_owner_scope cli_decimal_uid cli_parent_slash cli_local_config cli_discovery_problem cli_config_is_firebase
# CLI archive and Auth artifact publication.
verify_kernel "femu_cli_export_layout" "tools/femu_cli_export_policy.h" hub_entry_name hub_auth_sidecar hub_database_start hub_document_start hub_named_step hub_section_shape hub_name_slots hub_null_namespace hub_ttl_version
verify_kernel "femu_cli_export_services" "tools/femu_cli_export_policy.h" hub_object_parts hub_object_number hub_entry_kind hub_bucket_action hub_sections hub_export_error
verify_kernel "femu_cli_export_blob" "tools/femu_cli_export_blob.h" hub_blob_step hub_blob_part hub_blob_generation hub_blob_value
verify_kernel "femu_cli_artifact_io" "tools/femu_cli_artifact_io.h" artifact_read_capacity artifact_transfer artifact_finish_write artifact_optional_file
verify_kernel "femu_cli_artifact_config" "tools/femu_cli_artifact_io.h" artifact_manifest_shape artifact_update_flag artifact_copyable artifact_charge artifact_name_matches
verify_kernel "femu_cli_artifact_path" "tools/femu_cli_artifact_path.h" artifact_normalize artifact_drive artifact_trim artifact_leaf artifact_parent_end
verify_kernel "femu_cli_artifact_links" "tools/femu_cli_artifact_path.h" artifact_missing_span artifact_unresolved artifact_skip artifact_link_layout artifact_next_part artifact_ancestor
verify_kernel "femu_cli_artifact_ownership" "tools/femu_cli_artifact_policy.h" artifact_acl_principal artifact_link_owner artifact_directory artifact_identity artifact_parent_step artifact_trust_history
verify_kernel "femu_cli_artifact_publication" "tools/femu_cli_artifact_policy.h" artifact_pin_step artifact_target_action artifact_managed_action artifact_walk_action artifact_snapshot_consistent artifact_publication_result
# CLI client framing, doctor, initialization and child process decisions.
verify_kernel "femu_cliops_ops_1" "tools/femu_cli_ops_rules.h" femu_cli_join_capacity femu_cli_write_action
verify_kernel "femu_cli_gcp" "tools/femu_cli_gcp_rules.h" femu_gcp_project_id_valid femu_gcp_token_valid femu_gcp_status femu_gcp_bucket femu_gcp_secret_key femu_gcp_totp_interval femu_gcp_enforcement femu_gcp_http_code femu_gcp_safe_byte femu_gcp_safe_text
verify_kernel "femu_cliops_init_1" "tools/femu_cli_init_rules.h" femu_init_absolute femu_init_import_options femu_init_assignment femu_init_profile femu_init_interactive femu_init_confirmation femu_init_escape femu_init_literal_allowed
verify_kernel "femu_cliops_init_2" "tools/femu_cli_init_rules.h" femu_init_quote_capacity femu_init_grow femu_init_target femu_init_publication femu_init_parse_reason femu_init_ident_end
verify_kernel "femu_cliops_network_1" "tools/femu_cli_network_rules.h" femu_cli_address_shape femu_cli_ipv4_loopback femu_cli_poll_result femu_cli_connect_result femu_cli_read_result femu_cli_origin_kind
verify_kernel "femu_cliops_network_2" "tools/femu_cli_network_rules.h" femu_cli_skip_current femu_cli_body_extent
verify_kernel "femu_cliops_doctor_1" "tools/femu_cli_doctor_rules.h" femu_doctor_mode femu_doctor_node_status femu_doctor_parent_end femu_doctor_export_end femu_doctor_ancestor femu_doctor_ascent
verify_kernel "femu_cliops_doctor_2" "tools/femu_cli_doctor_rules.h" femu_doctor_missing femu_doctor_link_trusted femu_doctor_target femu_doctor_content femu_doctor_quantity femu_doctor_padding
verify_kernel "femu_cliops_doctor_3" "tools/femu_cli_doctor_rules.h" femu_doctor_poll_delay femu_doctor_grow femu_doctor_token_byte femu_doctor_token femu_doctor_acl_principal femu_doctor_link_length
verify_kernel "femu_cliops_doctor_4" "tools/femu_cli_doctor_rules.h" femu_doctor_entry_matches
verify_kernel "femu_cliops_boundary_1" "tools/femu_cli_boundary_rules.h" femu_cli_reserve_size femu_cli_ipv6_loopback femu_cli_trim_in_place
verify_kernel "femu_cliops_hub_1" "tools/femu_cli_hub_rules.h" femu_hub_config_trust femu_hub_config_choice femu_hub_locator_policy femu_hub_project_source femu_hub_safe_text femu_hub_poll_delay
verify_kernel "femu_cliops_hub_2" "tools/femu_cli_hub_rules.h" femu_hub_host_fits femu_hub_chunk_token femu_hub_chunk_next femu_hub_length_step femu_hub_body_action femu_hub_read_room
verify_kernel "femu_cliops_hub_3" "tools/femu_cli_hub_rules.h" femu_hub_environment_format femu_hub_output_status femu_hub_iso_duration femu_hub_duration_factor femu_hub_duration_amount femu_hub_clock_action
verify_kernel "femu_cliops_hub_4" "tools/femu_cli_hub_rules.h" femu_hub_destination femu_hub_argument femu_hub_control_request femu_hub_status_ok femu_hub_environment_action femu_hub_chunk_end
verify_kernel "femu_cliops_global" "tools/femu_cli_exec_options_rules.h" femu_exec_global_width
verify_kernel "femu_cliops_exec_options_1" "tools/femu_cli_exec_options_rules.h" femu_cli_project_flag femu_cli_verbosity femu_exec_port_issue femu_exec_stop_message femu_exec_separator femu_exec_attach_argument
verify_kernel "femu_cliops_exec_options_2" "tools/femu_cli_exec_options_rules.h" femu_exec_positional femu_exec_missing_value femu_exec_options
verify_kernel "femu_cliops_exec_service_1" "tools/femu_cli_exec_service_rules.h" femu_exec_config_source femu_exec_firebase_source femu_exec_config_port femu_exec_search_functions femu_exec_function_bases femu_exec_optional_product
verify_kernel "femu_cliops_exec_service_2" "tools/femu_cli_exec_service_rules.h" femu_exec_listener femu_exec_reason femu_exec_address_mode femu_exec_authority_start femu_exec_authority_end femu_exec_inherited
verify_kernel "femu_cliops_exec_service_3" "tools/femu_cli_exec_service_rules.h" femu_exec_install_rule femu_exec_route_index femu_exec_route_format femu_exec_disposition
verify_kernel "femu_cliops_exec_plan_1" "tools/femu_cli_exec_plan_rules.h" femu_exec_outside_export femu_exec_import_length femu_exec_section_shape femu_exec_manifest_shape femu_exec_database femu_exec_auth_section
verify_kernel "femu_cliops_exec_plan_2" "tools/femu_cli_exec_plan_rules.h" femu_exec_import_entry femu_exec_manifest_read femu_exec_text_warning femu_exec_text_probe femu_exec_start_requirements femu_exec_outcome
verify_kernel "femu_cliops_exec_plan_3" "tools/femu_cli_exec_plan_rules.h" femu_exec_runner femu_exec_unsupported_source femu_exec_command femu_exec_json_escape
verify_kernel "femu_cliops_exec_run_1" "tools/femu_cli_exec_run_rules.h" femu_exec_repeat_window femu_exec_owner_poll femu_exec_child_wait femu_exec_stop_action femu_exec_deadline_elapsed femu_exec_seed_available
verify_kernel "femu_cliops_exec_run_2" "tools/femu_cli_exec_run_rules.h" femu_exec_seed_capacity femu_exec_ready_status femu_exec_early_exit femu_exec_shutdown_result femu_exec_dump_action femu_exec_assertion_env_install
verify_kernel "femu_cliops_exec_buffer_1" "tools/femu_cli_exec_buffer_rules.h" femu_exec_node_basename femu_exec_append_name
# Auth account masks, claims, hooks and token fields.
verify_kernel "femu_auth_account_fields" "native/services/femu_auth_account_fields.h" femu_auth_millis_remainder femu_auth_refresh_nanos auth_advance_valid_since femu_auth_record_refresh femu_auth_display_time_size femu_auth_stored_empty femu_auth_profile_field femu_auth_positive_version femu_auth_provider_slot femu_auth_factor_source femu_auth_retry_attributes femu_auth_provider_list femu_auth_password_view femu_auth_email_verification femu_auth_since_marked femu_auth_revoke_now femu_auth_report_since
verify_kernel "femu_auth_account_bytes" "native/services/femu_auth_account_bytes.h" femu_auth_record_size femu_auth_email_ascii_end femu_auth_email_ascii_copy femu_auth_email_capacity_step femu_auth_notice_size femu_auth_millis_tail femu_auth_phone_display_byte
verify_kernel "femu_auth_account_view" "native/services/femu_auth_account_view.h" femu_auth_factor_in_order femu_auth_factor_fraction femu_auth_edge_daytime femu_auth_time_components femu_auth_formatted_size femu_auth_factor_phone femu_auth_artifact_pass femu_auth_base32_payload femu_auth_disabled_view femu_auth_attribute_view femu_auth_record_read auth_mfa_production femu_auth_factor_precision femu_auth_label_bytes femu_auth_uid_sequence auth_strict_claim_taken
verify_kernel "femu_auth_refresh_rules" "native/services/femu_auth_refresh_rules.h" femu_auth_refresh_attempt femu_auth_refresh_budget_valid femu_auth_refresh_field_count femu_auth_refresh_charge femu_auth_tombstone_refund femu_auth_ledger_action femu_auth_token_auth_time femu_auth_firebase_claim femu_auth_show_identities femu_auth_store_session_claims femu_auth_event_password_provider femu_auth_refresh_with_claims femu_auth_event_times femu_auth_stage_outcome femu_auth_apply_flags
verify_kernel "femu_auth_refresh_fixture" "native/services/femu_auth_refresh_fixture.h" femu_auth_test_oidc_refresh_limits
verify_kernel "femu_auth_js_rules" "native/services/femu_auth_js_rules.h" femu_auth_js_notation femu_auth_js_digits_len femu_auth_js_digit femu_auth_js_container femu_auth_js_member femu_auth_hook_text
verify_kernel "femu_auth_hook_rules" "native/services/femu_auth_hook_rules.h" femu_auth_mask_trim femu_auth_hook_mask femu_auth_claim_limit femu_auth_hook_refusal femu_auth_hook_status femu_auth_sign_in_result femu_auth_hook_profile_field femu_auth_hook_credential auth_new_account_kept_without_session
verify_kernel "femu_auth_claim_rules" "native/services/femu_auth_claim_rules.h" femu_auth_token_scope auth_wants_legacy_token femu_auth_legacy_fallback femu_auth_whole_times femu_auth_session_result femu_auth_uid_source femu_auth_claim_source femu_auth_js_array femu_auth_scan_grow
verify_kernel "femu_auth_claim_bytes" "native/services/femu_auth_claim_bytes.h" femu_auth_js_base femu_auth_js_value femu_auth_js_decimal femu_auth_issuer
verify_kernel "femu_auth_custom_rules" "native/services/femu_auth_custom_rules.h" femu_auth_custom_profile femu_auth_custom_input femu_auth_unsigned_jwt femu_auth_custom_route femu_auth_token_start femu_auth_json_prefix femu_auth_custom_uid femu_auth_custom_name_error femu_auth_claims_hold femu_auth_custom_clock femu_auth_custom_tenant femu_auth_custom_length
verify_kernel "femu_auth_owner_rules" "native/services/femu_auth_owner_rules.h" femu_auth_selector_total femu_auth_identity_field femu_auth_optional_value femu_auth_optional_bool femu_auth_phone_length femu_auth_phone_step femu_auth_phone_owner femu_auth_owner_removal femu_auth_owner_copy_ok femu_auth_user_indexes
verify_kernel "femu_auth_email_owners" "native/services/femu_auth_email_owners.h" femu_auth_owner_key_shape femu_auth_order_step femu_auth_order_width femu_auth_order_cmp femu_auth_owner_buffer femu_auth_active_state femu_auth_import_owner femu_auth_email_reservation femu_auth_owner_seen femu_auth_owner_suffix
verify_kernel "femu_auth_account_batch" "native/services/femu_auth_account_batch.h" femu_auth_uid_error femu_auth_profile_error femu_auth_config_action femu_auth_message_capacity femu_auth_batch_date femu_auth_batch_order femu_auth_batch_email femu_auth_batch_byte_check femu_auth_batch_split femu_auth_batch_identity
verify_kernel "femu_auth_import_fields" "native/services/femu_auth_import_fields.h" femu_auth_import_profile femu_auth_import_contact femu_auth_import_empty femu_auth_import_slot femu_auth_import_millis femu_auth_marker_span femu_auth_password_source
verify_kernel "femu_auth_import_factors" "native/services/femu_auth_import_factors.h" femu_auth_mfa_import_account femu_auth_mfa_import_source femu_auth_mfa_import_id femu_auth_artifact_factor_list femu_auth_artifact_symbol femu_auth_artifact_key_length femu_auth_artifact_controls
verify_kernel "femu_auth_artifact_rules" "native/services/femu_auth_artifact_rules.h" femu_auth_artifact_activity femu_auth_artifact_register femu_auth_artifact_publish femu_auth_artifact_order femu_auth_artifact_storage femu_auth_artifact_exportable femu_auth_artifact_hex_nibble femu_auth_artifact_sort
verify_kernel "femu_auth_admin_batch" "native/services/femu_auth_admin_batch.h" femu_auth_batch_conflict femu_auth_batch_input femu_auth_batch_factor_result femu_auth_batch_row_result femu_auth_batch_revoked femu_auth_admin_enrollment femu_auth_admin_factor_limit femu_auth_admin_factor_capacity femu_auth_batch_delete_input femu_auth_batch_delete_row
# Auth providers, identity lookup and SAML configuration.
verify_kernel "femu_auth_extra_scan_1" "native/services/femu_auth_extra_scan.h" femu_auth_email_key_bytes femu_auth_email_in_range femu_auth_email_look femu_auth_email_form femu_auth_email_step femu_auth_scope_space
verify_kernel "femu_auth_extra_scan_2" "native/services/femu_auth_extra_scan.h" femu_auth_scope_tail femu_auth_scope_read femu_auth_scope_claim femu_auth_project_limit femu_auth_project_named femu_auth_project_publish
verify_kernel "femu_auth_extra_scan_3" "native/services/femu_auth_extra_scan.h" femu_auth_import_size femu_auth_format_length femu_auth_import_bytes femu_auth_query_desc femu_auth_serial_order
verify_kernel "femu_auth_provider_scan_1" "native/services/femu_auth_provider_scan.h" femu_idp_string femu_idp_boolean femu_idp_apple femu_idp_response_mode femu_idp_valid_config femu_idp_create_check
verify_kernel "femu_auth_provider_scan_2" "native/services/femu_auth_provider_scan.h" femu_idp_route_span femu_idp_collection femu_idp_admission femu_idp_render_flag femu_idp_fields femu_idp_insert_at
verify_kernel "femu_auth_provider_scan_3" "native/services/femu_auth_provider_scan.h" femu_idp_page_start femu_idp_window femu_idp_component_bytes femu_idp_grow femu_idp_document_space femu_idp_page_space
verify_kernel "femu_auth_provider_scan_4" "native/services/femu_auth_provider_scan.h" femu_idp_key_space femu_idp_write_sequence femu_idp_unreserved femu_idp_escape femu_idp_escape_space
verify_kernel "femu_auth_provider_labels_1" "native/services/femu_auth_provider_labels.h" femu_idp_status femu_idp_reason femu_idp_collection_path femu_idp_secret_display femu_idp_seed_key
verify_kernel "femu_auth_provider_decimal_1" "native/services/femu_auth_provider_decimal.h" femu_idp_sequence
verify_kernel "femu_auth_provider_seed_scan_1" "native/services/femu_auth_provider_seed_scan.h" femu_idp_seed_name femu_idp_quoted femu_idp_precision femu_idp_seed_array femu_idp_seed_copies femu_idp_seed_ok
verify_kernel "femu_auth_provider_seed_scan_2" "native/services/femu_auth_provider_seed_scan.h" femu_idp_keys_ready femu_idp_saml_display
verify_kernel "femu_auth_saml_scan_1" "native/services/femu_auth_saml_scan.h" femu_saml_mark femu_saml_patch_parent femu_saml_certificate_count femu_saml_query_key femu_saml_query_slot femu_saml_collect_bytes
verify_kernel "femu_auth_saml_scan_2" "native/services/femu_auth_saml_scan.h" femu_saml_operation femu_saml_create_check femu_saml_parse_result
verify_kernel "femu_auth_oidc_cache_1" "native/services/femu_auth_oidc_cache.h" femu_oidc_reservation femu_oidc_eviction_index femu_oidc_grow femu_oidc_keep femu_oidc_compact femu_oidc_pending_expiry
verify_kernel "femu_auth_oidc_cache_2" "native/services/femu_auth_oidc_cache.h" femu_oidc_charge femu_oidc_pending_room femu_oidc_pending_admitted femu_oidc_scope_known femu_oidc_serial_listed
verify_kernel "femu_auth_oidc_encode_1" "native/services/femu_auth_oidc_encode.h" femu_oidc_digit femu_oidc_symbol femu_oidc_handle
# Storage upload and request routing rules.
verify_kernel "femu_storage_upload_memory" "native/services/femu_storage_lifecycle.h" femu_storage_slot_step femu_storage_remaining_memory femu_storage_final_media femu_storage_start_budget femu_storage_starter_bytes femu_storage_blob_capacity
verify_kernel "femu_storage_retention" "native/services/femu_storage_retention.h" femu_storage_class_token
verify_kernel "femu_clock_age" "native/services/femu_clock_age.h" femu_clock_aged femu_clock_millis_aged
verify_kernel "femu_storage_upload_digests" "native/services/femu_storage_lifecycle.h" femu_storage_finish_place femu_storage_read_place femu_storage_digest_progress femu_storage_append_status
verify_kernel "femu_storage_upload_phase" "native/services/femu_storage_lifecycle.h" femu_storage_query_headers femu_storage_cancel_step femu_storage_fb_resume femu_storage_fb_chunk femu_storage_json_phase femu_storage_probe_finalizes femu_storage_no_308_value
verify_kernel "femu_storage_upload_range" "native/services/femu_storage_lifecycle.h" femu_storage_bad_range femu_storage_chunk_span femu_storage_declared_size femu_storage_end_upload
verify_kernel "femu_storage_upload_commands" "native/services/femu_storage_lifecycle.h" femu_storage_upload_route femu_storage_denied_replay femu_storage_cancel_origin
verify_kernel "femu_storage_patch_modes" "native/services/femu_storage_metadata_plan.h" femu_storage_patch_text_action femu_storage_check_custom_time femu_storage_patch_flags femu_storage_patch_custom femu_storage_custom_wire femu_storage_document_action
verify_kernel "femu_storage_custom_values" "native/services/femu_storage_metadata_plan.h" femu_storage_declared_field femu_storage_inherited_tokens femu_storage_custom_action femu_storage_cel_custom femu_storage_cel_number femu_storage_cel_crc
verify_kernel "femu_storage_custom_sizes" "native/services/femu_storage_metadata_plan.h" femu_storage_digest_source femu_storage_custom_size femu_storage_custom_capacity femu_storage_custom_tail femu_storage_link_size
verify_kernel "femu_storage_restored_values" "native/services/femu_storage_metadata_plan.h" femu_storage_join_token femu_storage_restore_number femu_storage_batch_generation femu_storage_bad_custom_key
verify_kernel "femu_storage_metadata_controls" "native/services/femu_storage_metadata_plan.h" femu_storage_header_source femu_storage_metadata_failure femu_storage_scalar_text femu_storage_session_credential femu_storage_event_member
verify_kernel "femu_storage_checkpoint_data" "native/services/femu_storage_checkpoint.h" femu_storage_checkpoint_words femu_storage_checkpoint_bytes
verify_kernel "femu_storage_head" "native/services/femu_storage_http_plan.h" femu_storage_head_object femu_storage_shared_head
verify_kernel "femu_storage_empty_lifecycle" "native/services/femu_storage_http_plan.h" femu_storage_empty_lifecycle
verify_kernel "femu_storage_reason_index" "native/services/femu_storage_http_plan.h" femu_storage_reason_index
verify_kernel "femu_storage_header_bounds" "native/services/femu_storage_http_plan.h" femu_storage_header_next femu_storage_header_capacity femu_storage_header_kept femu_storage_wire_size
verify_kernel "femu_storage_forward_header" "native/services/femu_storage_http_plan.h" femu_storage_delimiter_next femu_storage_forward_name femu_storage_forward_value
verify_kernel "femu_storage_preflight" "native/services/femu_storage_http_plan.h" femu_storage_accept_host femu_storage_bad_origin femu_storage_preflight_kind femu_storage_preflight_field
verify_kernel "femu_storage_response_cors" "native/services/femu_storage_http_plan.h" femu_storage_note_success femu_storage_frame_policy femu_storage_response_cors femu_storage_exposure femu_storage_bucket_response
verify_kernel "femu_storage_media_selection" "native/services/femu_storage_http_plan.h" femu_storage_media_range femu_storage_media_extent femu_storage_media_disposition femu_storage_media_tag femu_storage_media_type
verify_kernel "femu_diagnostic_policy" "native/io/femu_diagnostic_policy.h" femu_warn_rewind femu_reload_notice femu_storage_log_offset
verify_kernel "femu_storage_fallback_path" "native/services/femu_storage_route_plan.h" femu_storage_reserved_prefix femu_storage_fallback_kind femu_storage_token_retry femu_storage_xml_target femu_storage_resource_base femu_storage_surplus_slashes
verify_kernel "femu_storage_object_path" "native/services/femu_storage_route_plan.h" femu_storage_object_route femu_storage_fb_route femu_storage_transfer_route femu_storage_continuation
verify_kernel "femu_storage_bucket_path" "native/services/femu_storage_route_plan.h" femu_storage_app_route femu_storage_request_shape femu_storage_gate_count femu_storage_bucket_answer femu_storage_bucket_action
verify_kernel "femu_storage_principal_path" "native/services/femu_storage_route_plan.h" femu_storage_name_fault femu_storage_upload_fault femu_storage_app_evidence femu_storage_fault_reply femu_storage_principal_path femu_storage_bearer_check
verify_kernel "femu_storage_claim_path" "native/services/femu_storage_route_plan.h" femu_storage_auth_prefix femu_storage_token_path femu_storage_mock_route femu_storage_anonymous femu_storage_claim_source femu_storage_claim_fields
verify_kernel "femu_storage_rules_path" "native/services/femu_storage_route_plan.h" femu_storage_default_rules femu_storage_list_target femu_storage_denial_kind femu_storage_claim_slots
# Storage multipart and form field handling.
verify_kernel "femu_storage_form_parts" "native/services/femu_storage_form_rules.h" form_lossy_capacity form_line_end form_part_start form_boundary_kind form_text_capacity form_field_start
verify_kernel "femu_storage_form_policy" "native/services/femu_storage_form_rules.h" form_as_u64 form_policy_expired form_condition_kind form_operator form_length_result
verify_kernel "femu_storage_mpu_begin" "native/services/femu_storage_mpu_rules.h" mpu_route mpu_active_slot mpu_class_mode mpu_metadata_ok mpu_header_result mpu_part_size_ok
verify_kernel "femu_storage_mpu_tags" "native/services/femu_storage_mpu_rules.h" mpu_quote_at mpu_escaped_tag
verify_kernel "femu_storage_mpu_finish" "native/services/femu_storage_mpu_rules.h" mpu_has_room mpu_copy_chunk mpu_read_action mpu_total_fits mpu_response_ready mpu_publish_result
verify_kernel "femu_storage_mpu_pages" "native/services/femu_storage_mpu_rules.h" mpu_page_limit mpu_page_step mpu_after_marker mpu_item_before
# Service storage, protobuf encoding, history and value conversion.
verify_kernel "femu_svc_buffer" "native/services/femu_svc_buffer.h" femu_svc_append_action femu_svc_grow femu_svc_finish_size femu_svc_escape_capacity femu_svc_auto_char femu_svc_uuid_octet femu_svc_time_remainder
verify_kernel "femu_svc_query" "native/services/femu_svc_query.h" femu_svc_hex_nibble femu_svc_upper_hex femu_svc_unreserved femu_svc_form_octet femu_svc_form_start femu_svc_form_count
verify_kernel "femu_svc_limits" "native/services/femu_svc_limits.h" femu_svc_object_limit femu_svc_storage_policy femu_svc_storage_unruled
verify_kernel "femu_svc_history" "native/services/femu_svc_history.h" femu_svc_tx_live femu_svc_wait_owned femu_svc_tx_evict femu_svc_timeline_bytes femu_svc_history_index femu_svc_history_drop femu_svc_history_slot femu_svc_history_expired femu_svc_history_scan femu_svc_history_capacity femu_svc_charge_live femu_svc_namespace_prefix femu_svc_live_fits femu_svc_version_action femu_svc_version_floor femu_svc_remaining_bytes femu_svc_clone_slots femu_svc_history_copy femu_svc_view_start femu_svc_reset_mode femu_svc_align_micros femu_svc_bump_clock
verify_kernel "femu_svc_snapshot" "native/services/femu_svc_snapshot.h" femu_svc_name_matches femu_svc_rules_policy femu_svc_named_rules_admit femu_svc_rules_slot femu_svc_install_rules femu_svc_clear_report femu_svc_free_slot femu_svc_restore_sequence femu_svc_seed_after_reset femu_svc_quota_move femu_svc_replace_generation fs_timeline_in_scope
verify_kernel "femu_svc_bytes" "native/services/femu_svc_bytes.h" femu_svc_bytes_capacity femu_svc_sextet femu_svc_bytes_push femu_svc_typed_bytes_problem
verify_kernel "femu_svc_json" "native/services/femu_svc_json.h" femu_svc_leap_retry femu_svc_leap_carry femu_svc_json_number femu_svc_coordinate femu_svc_reference_step femu_svc_reference_result fs_json_null_payload femu_svc_json_items femu_svc_json_too_deep femu_svc_deferred_kind femu_svc_codec_detail
verify_kernel "femu_svc_value" "native/services/femu_svc_value.h" femu_svc_plain_kind femu_svc_integer_input femu_svc_collection_plan femu_svc_typed_value femu_svc_map_payload femu_svc_vector_marker femu_svc_literal_key femu_svc_double_form femu_svc_coordinate_form
verify_kernel "femu_svc_fields" "native/services/femu_svc_fields.h" femu_svc_segment_mode femu_svc_advance_scratch femu_svc_ttl_clock femu_svc_path_edit femu_svc_edit_slots femu_svc_delete_source femu_svc_whole_document femu_svc_field_separator
verify_kernel "femu_svc_wire" "native/services/femu_svc_wire.h" put_varint fs_reverse_tail
verify_kernel "femu_svc_pb" "native/services/femu_svc_pb.h" femu_svc_wire_tag femu_svc_entry_size femu_svc_child_index femu_svc_container_tag femu_svc_timestamp_mask femu_svc_geopoint_mask femu_svc_raw_value_mode femu_svc_value_field femu_svc_doc_member femu_svc_map_member femu_svc_entry_slot femu_svc_document_format femu_svc_document_shape
verify_kernel "femu_svc_names" "native/services/femu_svc_names.h" femu_svc_projects_prefix femu_svc_marker_at fs_after_first femu_svc_document_start femu_svc_document_segments femu_svc_doc_parent femu_svc_segment_fault femu_svc_name_limit
verify_kernel "femu_svc_account" "native/services/femu_svc_account.h" femu_svc_wait_count femu_svc_add_charge femu_svc_scalar_size femu_svc_charge_mode femu_svc_entry_charge femu_svc_vector_fault femu_svc_document_fields femu_svc_doc_tag femu_svc_limit_phase femu_svc_nested_key femu_svc_implied_mode femu_svc_payload_fault
verify_kernel "femu_svc_property" "native/services/femu_svc_property.h" femu_svc_path_capacity femu_svc_quoted_end femu_svc_key_order fs_key_before femu_svc_property_byte fs_prop_put_segment femu_svc_property_room femu_svc_property_cut
verify_kernel "femu_svc_rules" "native/services/femu_svc_rules.h" femu_svc_read_step femu_svc_lookup_tree femu_svc_order_slots femu_svc_order_action femu_svc_parent_slots femu_svc_component_next femu_svc_path_slot femu_svc_rules_resources femu_svc_rules_route femu_svc_rules_verdict
verify_kernel "femu_svc_write" "native/services/femu_svc_write.h" femu_svc_precondition femu_svc_update_method femu_svc_merge_base femu_svc_index_status femu_svc_presence_status femu_svc_delete_phase femu_svc_publication_status
verify_kernel "femu_svc_denial" "native/services/femu_svc_denial.h" fs_cel_method_name femu_svc_diagnostic_hex femu_svc_denial_octet femu_svc_log_prefix
verify_kernel "femu_svc_grouped" "native/services/femu_svc_grouped.h" femu_svc_grouped_digits fs_format_grouped
verify_kernel "femu_svc_request" "native/services/femu_svc_request.h" femu_svc_request_refuse femu_svc_take_failure femu_svc_request_integer
# Filter paths, comparisons, and query shape checks.
verify_kernel "femu_fs_query_comparisons" "native/services/femu_fs_query_decisions.h" fs_val_type_rank femu_fs_query_unary femu_fs_query_comparison femu_fs_query_match femu_fs_query_membership
verify_kernel "femu_fs_query_buffers" "native/services/femu_fs_query_decisions.h" femu_fs_query_name_skip femu_fs_query_key_room femu_fs_query_key_reserve femu_fs_query_grow femu_fs_query_cursor_prefix femu_fs_query_cursor_allows femu_fs_query_endpoint
verify_kernel "femu_fs_query_scope" "native/services/femu_fs_query_decisions.h" femu_fs_query_last_start femu_fs_query_has_child femu_fs_query_scope femu_fs_query_name femu_fs_query_path_tail
verify_kernel "femu_fs_query_rules" "native/services/femu_fs_query_decisions.h" femu_fs_query_twin femu_fs_query_number_walk femu_fs_query_combinations
verify_kernel "femu_fs_query_proof" "native/services/femu_fs_query_decisions.h" femu_fs_query_proof_atom femu_fs_query_proof_expands femu_fs_query_proof_names femu_fs_query_proof_class femu_fs_query_proof_shape femu_fs_query_proof_selects femu_fs_query_proof_twins femu_fs_query_name_decides
verify_kernel "femu_fs_query_order" "native/services/femu_fs_query_decisions.h" femu_fs_query_inequality femu_fs_query_leaf_action femu_fs_query_distance femu_fs_query_vector femu_fs_query_threshold
verify_kernel "femu_fs_query_allocation" "native/services/femu_fs_query_decisions.h" femu_fs_query_key_status femu_fs_query_array_fits femu_fs_query_rule_result
verify_kernel "femu_fs_query_fault" "native/services/femu_fs_query_fault.h" fs_fp_fail
verify_kernel "femu_fs_query_path_faults" "native/services/femu_fs_query_paths.h" femu_fs_query_quote_fault femu_fs_query_segment_fault femu_fs_query_segment_action femu_fs_query_config_path femu_fs_query_mask_action
verify_kernel "femu_fs_query_path_reports" "native/services/femu_fs_query_paths.h" femu_fs_query_mask_message femu_fs_query_path_message femu_fs_query_parent_step femu_fs_query_timestamp_action femu_fs_query_reference_action femu_fs_query_key_bytes femu_fs_query_key_segment
verify_kernel "femu_fs_query_reference_part" "native/services/femu_fs_query_paths.h" femu_fs_query_reference_piece
verify_kernel "femu_fs_query_reference_scan" "native/services/femu_fs_query_reference.h" femu_fs_query_database_end
verify_kernel "femu_fs_query_filter_equality" "native/services/femu_fs_query_shape.h" femu_fs_query_leaf_kind femu_fs_query_timestamp_equal femu_fs_query_tree_action femu_fs_query_operator_slot femu_fs_query_key_walk
verify_kernel "femu_fs_query_filter_operands" "native/services/femu_fs_query_shape.h" femu_fs_query_operand femu_fs_query_census femu_fs_query_conflict femu_fs_query_disjunction femu_fs_query_empty_action
verify_kernel "femu_fs_query_filter_expansion" "native/services/femu_fs_query_shape.h" femu_fs_query_flat_width femu_fs_query_width femu_fs_query_leaf_rows femu_fs_query_remaining femu_fs_query_array_rows
verify_kernel "femu_fs_query_filter_limits" "native/services/femu_fs_query_shape.h" femu_fs_query_key_equality femu_fs_query_expansion_limit femu_fs_query_warning_room
verify_kernel "femu_fs_query_execution_order" "native/services/femu_fs_query_execution.h" femu_fs_query_order_capacity femu_fs_query_key_position femu_fs_query_scan_prefix femu_fs_query_sort femu_fs_query_window femu_fs_fields_after_key
verify_kernel "femu_fs_query_topk" "native/services/femu_fs_query_topk.h" femu_fs_topk_window femu_fs_topk_bounded femu_fs_topk_step femu_fs_topk_scan_more femu_fs_topk_parent femu_fs_topk_children
verify_kernel "femu_fs_raw_row_span" "native/services/femu_fs_raw_row.h" femu_fs_raw_hit femu_fs_raw_width femu_fs_raw_number femu_fs_raw_span femu_fs_raw_entry
verify_kernel "femu_fs_raw_value" "native/services/femu_fs_raw_value.h" femu_fs_raw_integer femu_fs_raw_form femu_fs_raw_doubles
verify_kernel "femu_fs_query_execution_vector" "native/services/femu_fs_query_execution.h" femu_fs_query_projection femu_fs_query_vector_matches femu_fs_query_vector_action femu_fs_query_distance_passes femu_fs_query_distance_projection
verify_kernel "femu_fs_query_execution_aggregation" "native/services/femu_fs_query_execution.h" femu_fs_query_aggregate_operand femu_fs_query_alias_ordinal
verify_kernel "femu_fs_query_index_policy" "native/services/femu_fs_query_index.h" femu_fs_query_explain_mode femu_fs_list_index_required femu_fs_query_index_policy femu_fs_query_index_refusal femu_fs_query_single_index femu_fs_query_index_slot
verify_kernel "femu_fs_query_index_reports" "native/services/femu_fs_query_index.h" femu_fs_query_report_action femu_fs_query_split_step femu_fs_query_member femu_fs_query_served
verify_kernel "femu_fs_query_zigzag" "native/services/femu_fs_query_zigzag.h" femu_fs_query_seek
verify_kernel "femu_fs_query_debug_explain" "native/services/femu_fs_query_debug.h" fs_explain_set_debug
verify_kernel "femu_fs_query_metrics_limits" "native/services/femu_fs_query_metrics.h" femu_fs_query_entry_cap femu_fs_query_entries femu_fs_query_plan_count femu_fs_query_plan_mode femu_fs_query_modeled
verify_kernel "femu_fs_query_metrics_billing" "native/services/femu_fs_query_metrics.h" femu_fs_query_blocks femu_fs_query_vector_reads femu_fs_query_bill femu_fs_query_aggregate_scans
verify_kernel "femu_fs_query_explain_wire" "native/services/femu_fs_query_explain.h" femu_fs_query_clock femu_fs_query_elapsed femu_fs_query_duration femu_fs_query_formatted femu_fs_query_option_tag femu_fs_query_reply_layout
verify_kernel "femu_fs_query_aggregate_values" "native/services/femu_fs_query_explain.h" femu_fs_query_sum_step femu_fs_query_aggregate_result
# Firestore gRPC request and fault handling.
verify_kernel "femu_fs_request_policy_1" "native/services/femu_fs_request_policy.h" femu_fs_bearer_kind femu_fs_jwt_shape femu_fs_unsigned_times femu_fs_credential_result femu_fs_claim_result femu_fs_mock_allowed
verify_kernel "femu_fs_request_policy_2" "native/services/femu_fs_request_policy.h" femu_fs_issuer_span femu_fs_routed_auth femu_fs_note_refusal femu_fs_project_route femu_fs_database_suffix femu_fs_fault_category femu_fs_fault_action
verify_kernel "femu_fs_request_policy_3" "native/services/femu_fs_request_policy.h" femu_fs_other_audience femu_fs_foreign_route
verify_kernel "femu_fs_query_policy_1" "native/services/femu_fs_query_policy.h" fs_json_enum_unspecified femu_fs_filter_depth femu_fs_filter_problem femu_fs_composite_problem femu_fs_cursor_before femu_fs_query_count_source femu_fs_enum_operator
verify_kernel "femu_fs_query_policy_2" "native/services/femu_fs_query_policy.h" femu_fs_query_count_value femu_fs_order_descending femu_fs_nearest_problem femu_fs_wire_distance femu_fs_aggregate_problem femu_fs_aggregate_kind
# Firestore operation parsing and delivery rules.
verify_kernel "femu_fs_listing_hash" "native/services/femu_fs_listing_hash.h" femu_fs_fnv_step femu_fs_fnv_bytes femu_fs_fnv_word fs_fnv1a fs_fnv1a_session fs_partition_key_hash
verify_kernel "femu_fs_listing_token" "native/services/femu_fs_listing_token.h" femu_fs_listing_token_size femu_fs_listing_cursor_size femu_fs_listing_token_frame femu_fs_listing_text_end femu_fs_listing_token_body
verify_kernel "femu_fs_listing_policy" "native/services/femu_fs_listing_policy.h" femu_fs_listing_child femu_fs_listing_child_capacity femu_fs_listing_upper_bound femu_fs_listing_clause_fits femu_fs_listing_missing femu_fs_listing_key_order femu_fs_listing_arity femu_fs_listing_values_fit femu_fs_listing_resume femu_fs_listing_query_cursor femu_fs_listing_local_cursor femu_fs_listing_lookahead femu_fs_listing_groups_fit femu_fs_listing_emit femu_fs_listing_bind femu_fs_listing_detail femu_fs_listing_size_prefix femu_fs_listing_refused femu_fs_listing_spellings femu_fs_listing_query_default
verify_kernel "femu_fs_partition_rules" "native/services/femu_fs_partition_rules.h" femu_fs_partition_index_cmp femu_fs_partition_priority_cmp femu_fs_partition_sample fs_partition_key femu_fs_partition_shape femu_fs_partition_prefer femu_fs_partition_duplicate femu_fs_partition_page_end femu_fs_partition_text_len femu_fs_partition_count_mode femu_fs_partition_refusal_status
verify_kernel "femu_fs_batch_rules" "native/services/femu_fs_batch_rules.h" femu_fs_batch_target femu_fs_batch_response femu_fs_batch_payload femu_fs_batch_scan femu_fs_batch_decode_step femu_fs_batch_diagnostic femu_fs_batch_copy_map femu_fs_batch_conversion femu_fs_batch_decode_count femu_fs_batch_scratch_limit femu_fs_request_first_unknown femu_fs_batch_unknown_kind femu_fs_batch_response_capacity
# Firestore RPC fields and message validation.
verify_kernel "femu_fs_rpc_fields" "native/services/femu_fs_rpc_fields.h" femu_fs_rpc_timestamp_field femu_fs_rpc_nanos femu_fs_rpc_int64 femu_fs_rpc_wrapper femu_fs_rpc_precondition femu_fs_rpc_tx_option femu_fs_rpc_mask_next femu_fs_rpc_transform_field femu_fs_rpc_transform_valid femu_fs_rpc_write_field femu_fs_rpc_write_selected femu_fs_rpc_write_valid femu_fs_rpc_document_transform femu_fs_rpc_array_slots
verify_kernel "femu_fs_rpc_query" "native/services/femu_fs_rpc_query.h" femu_fs_rpc_cursor_field femu_fs_rpc_filter_field femu_fs_rpc_filter_member femu_fs_rpc_filter_issue femu_fs_rpc_query_field femu_fs_rpc_selector_field femu_fs_rpc_nearest_field femu_fs_rpc_nearest_issue femu_fs_rpc_distance_measure femu_fs_rpc_aggregation_field femu_fs_rpc_aggregation_member femu_fs_rpc_reference_copied
verify_kernel "femu_fs_managed_policy" "native/services/femu_fs_managed_policy.h" femu_fs_project_restricted femu_fs_catalog_action femu_fs_database_available femu_fs_byte_key_matches femu_fs_reference_suffix femu_fs_import_action femu_fs_import_prefix_length femu_fs_import_name_bytes
verify_kernel "femu_fs_routes" "native/services/femu_fs_routes.h" femu_fs_method_candidate fs_is_streaming_custom_method femu_fs_custom_suffix femu_fs_pipeline_edition_refused femu_fs_pipeline_route femu_fs_collection_route femu_fs_defer_missing femu_fs_route_parent femu_fs_route_completion femu_fs_grpc_status femu_fs_frame_action femu_fs_query_detail
verify_kernel "femu_fs_resource_scan" "native/services/femu_fs_resource_scan.h" femu_fs_database_start femu_fs_resource_bound femu_fs_resource_slashes femu_fs_nonempty_segments femu_fs_first_control femu_fs_documents_relative
# Firestore gRPC streaming and wire format.
verify_kernel "femu_fs_grpc_fields" "native/services/femu_fs_grpc_fields.h" femu_fs_grpc_collection_ids_wire femu_fs_grpc_partition_wire femu_fs_grpc_documents_wire femu_fs_grpc_batch_write_wire femu_fs_grpc_range_field femu_fs_grpc_get_field femu_fs_grpc_batch_get_field femu_fs_grpc_query_field femu_fs_grpc_aggregate_field femu_fs_grpc_listen_field femu_fs_grpc_target_field femu_fs_grpc_target_change_field femu_fs_grpc_document_change_field femu_fs_grpc_removal_field
verify_kernel "femu_fs_read_fast" "native/services/femu_fs_read_fast.h" femu_fs_scalar_key femu_fs_default_budget femu_fs_read_raw femu_fs_cache_slot femu_fs_stream_rows femu_fs_pull_end
verify_kernel "femu_fs_grpc_policy" "native/services/femu_fs_grpc_policy.h" femu_fs_grpc_payload_kind femu_fs_grpc_decode_status femu_fs_grpc_bad_id_byte femu_fs_grpc_resource_action femu_fs_grpc_headers femu_fs_grpc_needs_check femu_fs_grpc_partition_detail femu_fs_grpc_query_header femu_fs_grpc_query_metrics femu_fs_grpc_latest_read femu_fs_grpc_unframe femu_fs_grpc_clear_read femu_fs_grpc_hint femu_fs_grpc_name_size femu_fs_grpc_array_bytes
verify_kernel "femu_fs_wc_policy" "native/services/femu_fs_wc_policy.h" femu_fs_wc_request femu_fs_wc_target femu_fs_wc_documents femu_fs_wc_decode femu_fs_wc_filter_tags femu_fs_wc_direction femu_fs_wc_payload femu_fs_wc_defaults femu_fs_wc_append_id
verify_kernel "femu_fs_write_policy" "native/services/femu_fs_write_policy.h" femu_fs_write_operation femu_fs_write_json_status femu_fs_write_json_array femu_fs_write_char femu_fs_write_octet femu_fs_write_terminal femu_fs_write_handshake femu_fs_write_ack femu_fs_write_advance femu_fs_grpc_print_length
verify_kernel "femu_fs_listen_policy" "native/services/femu_fs_listen_policy.h" femu_fs_listen_probe femu_fs_listen_deadline femu_fs_listen_id_conflict femu_fs_listen_conflict femu_fs_listen_occupied femu_fs_listen_varint femu_fs_listen_signed femu_fs_listen_pack_length femu_fs_listen_rebind femu_fs_listen_index_gate femu_fs_listen_ordered_query femu_fs_listen_admitted femu_fs_listen_resume femu_fs_listen_shared_token femu_fs_listen_marker femu_fs_listen_departure femu_fs_listen_match femu_fs_listen_capacity femu_fs_listen_query_context femu_fs_listen_token_suffix
# Prove the signed timestamp reconstruction, form codec and staged service decisions.
verify_kernel "femu_svc_form_codec" "native/services/femu_svc_form_codec.h" femu_svc_decode_form femu_svc_encode_form_byte femu_svc_form_value
verify_kernel "femu_svc_stage" "native/services/femu_svc_stage.h" femu_svc_forget_rules femu_svc_capture_ready femu_svc_restore_status femu_svc_reset_targets
verify_kernel "femu_svc_time" "native/services/femu_services.c" femu_services_i128_to_ts
verify_kernel "femu_svc_clock" "native/services/femu_svc_clock.h" femu_svc_seconds_limb femu_svc_seconds_signed femu_svc_instant_parts
# Integrate the next Auth claim and tenant proof registrations.
verify_kernel "femu_auth_tenant_history_counter" "native/services/femu_auth_tenant.c" femu_auth_tenant_debug_fail_history_write
verify_kernel "femu_auth_oidc_text_1" "native/services/femu_auth_oidc_text.h" femu_oidc_uri_delimiters femu_oidc_upper femu_oidc_email_copy femu_oidc_error_space femu_oidc_response_space femu_oidc_string_kind
verify_kernel "femu_auth_oidc_text_2" "native/services/femu_auth_oidc_text.h" femu_oidc_attribute
verify_kernel "femu_auth_oidc_policy_1" "native/services/femu_auth_oidc_policy.h" femu_oidc_provider_mode femu_oidc_fixture_credential femu_oidc_fixture_saml_valid femu_oidc_issuer_state femu_oidc_local_config femu_oidc_header_ok femu_oidc_id_token_only femu_oidc_audiences
verify_kernel "femu_auth_oidc_policy_2" "native/services/femu_auth_oidc_policy.h" femu_oidc_audience_step femu_oidc_claim_time femu_oidc_nonce_action femu_oidc_uri_check femu_oidc_endpoint
verify_kernel "femu_auth_oidc_resume_1" "native/services/femu_auth_oidc_resume.h" femu_oidc_resume_shape femu_oidc_resume_uri femu_oidc_resume_slots femu_oidc_resume_member femu_oidc_scope_active femu_oidc_scope_matches
verify_kernel "femu_auth_oidc_resume_2" "native/services/femu_auth_oidc_resume.h" femu_oidc_provider_unchanged femu_oidc_response_action
verify_kernel "femu_auth_tenant_numbers_1" "native/services/femu_auth_tenant_numbers.h" femu_tn_decimal femu_tn_suffix_digit femu_tn_named_id
verify_kernel "femu_auth_tenant_page_1" "native/services/femu_auth_tenant_page.h" femu_tn_page_decode femu_tn_page_mode femu_tn_page_cut femu_tn_page_hex
verify_kernel "femu_auth_tenant_bytes_1" "native/services/femu_auth_tenant_bytes.h" femu_tn_concat_space femu_tn_concat femu_tn_scan_bounds femu_tn_row_copied femu_tn_key_suffix femu_tn_answer_ready
verify_kernel "femu_auth_tenant_history_1" "native/services/femu_auth_tenant_history.h" femu_tn_stored_sequence femu_tn_successor femu_tn_seed_incarnation femu_tn_seed_action femu_tn_seed_ready femu_tn_history_next
verify_kernel "femu_auth_tenant_history_2" "native/services/femu_auth_tenant_history.h" femu_tn_history_sequence femu_tn_history_record femu_tn_replacement femu_tn_id_action femu_tn_current femu_tn_transfer
verify_kernel "femu_auth_tenant_routes_1" "native/services/femu_auth_tenant_routes.h" femu_tn_method femu_tn_route_base femu_tn_management femu_tn_project femu_tn_service_route femu_tn_provider_route
verify_kernel "femu_auth_tenant_routes_2" "native/services/femu_auth_tenant_routes.h" femu_tn_user_route femu_tn_normalize
verify_kernel "femu_auth_tenant_policy_1" "native/services/femu_auth_tenant_policy.h" femu_tn_policy_api femu_tn_authenticates femu_tn_disabled femu_tn_signin femu_tn_recovery femu_tn_signup
verify_kernel "femu_auth_tenant_policy_2" "native/services/femu_auth_tenant_policy.h" femu_tn_admin_lookup femu_tn_denial
verify_kernel "femu_auth_tenant_selection_1" "native/services/femu_auth_tenant_selection.h" femu_tn_provider_admission femu_tn_saml_selector femu_tn_saml_body_conflict femu_tn_signed_conflict femu_tn_saml_resolution femu_tn_refresh_marker
verify_kernel "femu_auth_tenant_selection_2" "native/services/femu_auth_tenant_selection.h" femu_tn_refresh_part femu_tn_refresh_scope femu_tn_named_target femu_tn_path_check femu_tn_admin_target femu_tn_download_check femu_tn_missing
verify_kernel "femu_auth_management_reply_1" "native/services/femu_auth_management_reply.h" femu_auth_management_ok femu_auth_management_bad_request
verify_kernel "femu_auth_oidc_indices_1" "native/services/femu_auth_oidc_indices.h" femu_oidc_same_entry femu_oidc_release_at femu_oidc_snapshot_serial femu_oidc_append_pending femu_oidc_invalidate femu_oidc_member_slots
verify_kernel "femu_auth_oidc_requests_1" "native/services/femu_auth_oidc_requests.h" femu_oidc_part femu_oidc_previous_param femu_oidc_signed_prefix femu_oidc_signed_seconds femu_oidc_default_action femu_oidc_scope_step
# Integrate the next Auth claim and tenant proof registrations.
verify_kernel "femu_auth_query_rules" "native/services/femu_auth_query_rules.h" auth_cmp_optional_text femu_auth_query_order auth_query_matches femu_auth_query_scan femu_auth_query_expression femu_auth_query_value femu_auth_query_primary femu_auth_query_sort femu_auth_query_direction femu_auth_query_window femu_auth_query_page
verify_kernel "femu_auth_session_cookie" "native/services/femu_auth_session_cookie.h" femu_auth_cookie_number femu_auth_cookie_rewrite femu_auth_cookie_decoding femu_auth_cookie_refusal
verify_kernel "femu_auth_signin_route" "native/services/femu_auth_signin_route.h" femu_auth_idp_answer femu_auth_sms_number femu_auth_sms_purpose femu_auth_sms_active femu_auth_sms_result femu_auth_method_denial femu_auth_signup_denial femu_auth_link_denial femu_auth_signup_route femu_auth_guard_scope femu_auth_guard_lookup
verify_kernel "femu_auth_uri_host" "native/services/femu_auth_uri_host.h" femu_auth_uri_marker femu_auth_uri_authority_end femu_auth_uri_host_start femu_auth_uri_host_bounds
verify_kernel "femu_auth_pending_rules" "native/services/femu_auth_pending_rules.h" femu_auth_pending_select femu_auth_pending_keep femu_auth_pending_fields femu_auth_pending_count femu_auth_factor_remove femu_auth_factor_append femu_auth_record_source
verify_kernel "femu_auth_factor_rules" "native/services/femu_auth_factor_rules.h" auth_totp_period_secs auth_totp_digits_count auth_totp_ttl_secs femu_auth_factor_window femu_auth_factor_interval femu_auth_factor_match femu_auth_factor_last femu_auth_factor_kind femu_auth_factor_required
# Prove service identity and payload rules, and use a shared timestamp conversion.
verify_kernel "femu_svc_identity" "native/services/femu_svc_identity.h" femu_svc_fill_id femu_svc_uuid_text
verify_kernel "femu_svc_payload" "native/services/femu_svc_payload.h" femu_svc_unpack_bytes femu_svc_before_leap femu_svc_map_control
# Verify decisions in cliconfig and exercise outstanding integration boundaries.
verify_kernel "femu_cli_startup" "tools/femu_cli_startup.h" cli_unruled_report cli_initial_clock cli_storage_plan cli_rule_span cli_trim_trailing_newlines cli_rule_diagnostic cli_database_rules cli_export_plan cli_config_plan cli_firebase_plan cli_skipped_firebase
verify_kernel "femu_cli_index_policy" "tools/femu_cli_index_policy.h" cli_index_member cli_index_advance cli_index_report cli_index_target cli_index_input cli_index_output cli_index_commit
verify_kernel "femu_cli_launch" "tools/femu_cli_launch.h" cli_value_position cli_project_discovered cli_start_database cli_exclusive_mode cli_functions_source cli_codebase_result cli_support_port_pinned cli_launch_port cli_ui_listener cli_export_sections cli_shutdown_status cli_export_prefix
verify_kernel "femu_cli_config_scan" "tools/femu_cli_config_scan.h" cli_config_end cli_config_prefix covers cli_config_component cli_allow_bom cli_allow_line cli_schema_basename cli_duration_digits
verify_kernel "femu_cli_inspection" "tools/femu_cli_inspection.h" cli_inspect_command cli_option_role cli_option_cursor cli_schema_args cli_schema_target cli_schema_progress cli_output_error cli_output_complete cli_print_width
verify_kernel "femu_cli_validation" "tools/femu_cli_validation.h" cli_ignored_check cli_ignored_type cli_visibility_delay cli_choice_problem cross_field_error cli_lint_entry cli_inspection_parent cli_inspection_document
verify_kernel "femu_cli_show_policy" "tools/femu_cli_show_policy.h" cli_appcheck_exchange cli_redactions_fit cli_default_number cli_display_index cli_mfa_display cli_totp_display cli_function_origin cli_provider_field cli_response_types
verify_kernel "femu_cli_schema_view" "tools/femu_cli_schema_view.h" cli_priority_source cli_text_value cli_function_default cli_field_fallback cli_schema_source cli_totp_field cli_row_source cli_ordered_slot cli_render_outcome
# Verify decisions in fsindex and exercise outstanding integration boundaries.
verify_kernel "femu_wc_dispatch" "native/services/femu_wc_dispatch.h" femu_wc_held_action femu_wc_resume_booking femu_wc_can_resume femu_wc_ticket_current femu_wc_header_progress femu_wc_dispatch_reply femu_wc_discard_action femu_wc_discard_due femu_wc_body_start
verify_kernel "femu_wc_listen_checks" "native/services/femu_wc_listen_checks.h" femu_wc_bytes_limit femu_wc_frame_next femu_wc_copy_initial_token femu_wc_bind_app femu_wc_access_stage femu_wc_replacement_valid femu_wc_listen_error femu_wc_preserve_queue femu_wc_schedule_write
verify_kernel "femu_fs_json_decisions" "native/services/femu_fs_json_decisions.h" femu_fs_js_rest_plan femu_fs_js_enclosing_depth femu_fs_js_rfc_accept
verify_kernel "femu_fs_pipeline_chain" "native/services/femu_fs_pipeline_chain.h" femu_fs_observed_depth femu_fs_pipeline_index fs_js_is_recorded_pipeline_raw_chain fs_js_is_recorded_pipeline_raw_body
verify_kernel "femu_fs_create_scan" "native/services/femu_fs_create_scan.h" femu_fs_collection_boundary
verify_kernel "femu_wc_transfer" "native/services/femu_wc_transfer.h" femu_wc_format_ok femu_wc_time_ms femu_wc_appcheck_result femu_wc_drain_remaining femu_wc_pending_after femu_wc_poll_work femu_wc_headers_fit femu_wc_handshake_version
verify_kernel "femu_wc_map_checks" "native/services/femu_wc_map_checks.h" femu_wc_key_choice femu_wc_map_id femu_wc_map_verdict femu_wc_map_find femu_wc_drain_action femu_wc_map_tail femu_wc_waiting_bytes
verify_kernel "femu_wc_reply_checks" "native/services/femu_wc_reply_checks.h" femu_wc_commit_aid femu_wc_can_deliver femu_wc_next_aid femu_wc_outbound_size femu_wc_error_capacity femu_wc_text_end femu_wc_batch_end femu_wc_batch_size femu_wc_terminal_action femu_wc_detach femu_wc_wrap_error
verify_kernel "femu_fsi_segment_reader" "native/services/femu_fsi_segment_reader.h" femu_fsi_dot_count femu_fsi_segment_step femu_fsi_segment_next
verify_kernel "femu_fsi_capacity" "native/services/femu_fsi_capacity.h" femu_fsi_array_slots femu_fsi_dnf_union femu_fsi_dnf_product
verify_kernel "femu_fsi_filter_plan" "native/services/femu_fsi_filter_plan.h" femu_fsi_filter_stage femu_fsi_has_operand femu_fsi_flatten femu_fsi_dnf_stage
verify_kernel "femu_fsi_match" "native/services/femu_fsi_match.h" femu_fsi_same_index femu_fsi_override_candidate femu_fsi_filter_comparison
verify_kernel "femu_fs_syntax_reply" "native/services/femu_fs_syntax_reply.h" femu_fs_message_capacity femu_fs_status_digits
verify_kernel "femu_wc_session_steps" "native/services/femu_wc_session_steps.h" femu_wc_stream_close femu_wc_visit_live femu_wc_hold_deadline femu_wc_release_bytes femu_wc_held_transition
# Verify remote configuration, session selection, logging and reporting decisions.
verify_kernel "femu_misc_log_bus" "native/services/femu_log_policy.h" femu_log_sum femu_log_key_action femu_log_slot femu_log_live_slot
verify_kernel "femu_misc_log_text" "native/services/femu_log_policy.h" femu_log_read femu_log_filter
verify_kernel "femu_misc_log_head" "native/services/femu_log_handshake.h" femu_log_head_end femu_log_head_action femu_log_frame_action femu_log_grow
verify_kernel "femu_misc_log_send" "native/services/femu_log_handshake.h" femu_log_send_action femu_log_stalled femu_log_request_status femu_log_upgrade_action femu_log_accept_action
verify_kernel "femu_misc_report_trace" "native/services/femu_report_policy.h" femu_report_composite femu_report_order femu_report_value femu_report_trace_allowed femu_report_trace_slot
verify_kernel "femu_misc_report_output" "native/services/femu_report_policy.h" femu_report_html_span femu_report_slots femu_report_field_action femu_report_coverage_action femu_report_project
verify_kernel "femu_misc_report_control" "native/services/femu_report_policy.h" femu_report_replay_user femu_report_replay_status femu_report_control_status femu_report_clear
verify_kernel "femu_misc_report_path" "native/services/femu_report_scan.h" femu_report_needs_prefix femu_report_prefix_span
verify_kernel "femu_misc_pretty_scan" "native/services/femu_pretty_scan.h" femu_pretty_fits femu_pretty_kind femu_pretty_escape_at femu_pretty_indent_chunk
verify_kernel "femu_misc_report_text" "native/services/femu_report_text.h" femu_report_boolean femu_report_method femu_report_reason femu_pretty_replacement
verify_kernel "femu_misc_report_decisions" "native/services/femu_report_decisions.h" femu_report_error femu_report_reason_fields femu_report_path_start femu_report_timestamp femu_report_expression
verify_kernel "femu_misc_report_validation" "native/services/femu_report_decisions.h" femu_report_claim_bytes femu_report_operation femu_report_finish femu_report_database
verify_kernel "femu_misc_log_authority" "native/services/femu_log_limits.h" femu_log_authority femu_log_host_end femu_log_port
verify_kernel "femu_misc_log_limits" "native/services/femu_log_limits.h" femu_log_take_slot femu_log_poll femu_log_meta_layout femu_log_millis femu_log_deadline
verify_kernel "femu_misc_log_json" "native/services/femu_log_json.h" femu_log_object femu_log_string
verify_kernel "femu_misc_scope_access" "native/services/femu_session_scope.c" femu_session_snap_name femu_session_snap_clock femu_session_snap_bytes femu_session_snap_has_appcheck
verify_kernel "femu_misc_scope_epoch" "native/services/femu_scope_epoch.h" femu_scope_token_serial femu_scope_epoch_layout femu_scope_epoch_claim femu_scope_store_switch femu_scope_project_status
verify_kernel "femu_misc_scope_names" "native/services/femu_scope_snapshots.h" femu_scope_search femu_scope_insert
verify_kernel "femu_misc_scope_slots" "native/services/femu_scope_snapshots.h" femu_scope_drop femu_scope_budget femu_scope_clock
verify_kernel "femu_misc_scope_owner" "native/services/femu_scope_keys.h" femu_scope_project_prefix femu_scope_owner
verify_kernel "femu_misc_scope_range" "native/services/femu_scope_keys.h" femu_scope_range femu_scope_reserve
verify_kernel "femu_misc_scope_config" "native/services/femu_scope_keys.h" femu_scope_provider femu_scope_keep_auth
verify_kernel "femu_misc_scope_stage" "native/services/femu_scope_stage.h" femu_scope_stage femu_scope_publish femu_scope_capture
verify_kernel "femu_misc_scope_recovery" "native/services/femu_scope_stage.h" femu_scope_listener femu_scope_carry femu_scope_storage_view
verify_kernel "femu_misc_rc_lifecycle" "native/services/femu_rc_lifecycle.h" femu_rc_ownership femu_rc_visible femu_rc_page_limit femu_rc_history_action
verify_kernel "femu_misc_rc_shapes" "native/services/femu_rc_fields.h" femu_rc_optional_kind femu_rc_template_problem femu_rc_condition_problem femu_rc_parameter_problem femu_rc_item_problem
verify_kernel "femu_misc_rc_semantics" "native/services/femu_rc_fields.h" femu_rc_parameter_type femu_rc_quotas femu_rc_condition_text femu_rc_value_fields femu_rc_literal_action
verify_kernel "femu_misc_rc_signal_text" "native/services/femu_rc_signal.h" femu_rc_signal_space femu_rc_trim_start femu_rc_trim_end
verify_kernel "femu_misc_rc_signal_op" "native/services/femu_rc_signal.h" femu_rc_operator femu_rc_compare femu_rc_signal_action
verify_kernel "femu_misc_rc_reply" "native/services/femu_rc_reply.h" femu_rc_tag_style femu_rc_user_fields femu_rc_parameter_field femu_rc_template_parts
verify_kernel "femu_misc_rc_fetch" "native/services/femu_rc_reply.h" femu_rc_format femu_rc_emit_value femu_rc_fetch_state femu_rc_fetch_number
verify_kernel "femu_misc_rc_layout" "native/services/femu_rc_output.h" femu_rc_array_slots femu_rc_cdata femu_rc_escape_close
verify_kernel "femu_misc_rc_app" "native/services/femu_rc_output.h" femu_rc_web_tail femu_rc_web_app
verify_kernel "femu_misc_rc_stamp" "native/services/femu_rc_output.h" femu_rc_native_app femu_rc_trim_stamp
verify_kernel "femu_misc_rc_tokens" "native/services/femu_rc_lex.h" femu_rc_numeric_end femu_rc_token_kind femu_rc_token_span
verify_kernel "femu_misc_rc_pattern" "native/services/femu_rc_lex.h" femu_rc_pattern femu_rc_version_target
verify_kernel "femu_misc_rc_groups" "native/services/femu_rc_lex.h" femu_rc_groups femu_rc_can_unwrap
verify_kernel "femu_misc_rc_number" "native/services/femu_rc_template.h" femu_rc_number_end
verify_kernel "femu_rc_client" "native/services/femu_rc_client.h" femu_rc_digits femu_rc_component_order femu_rc_locale_size femu_rc_boolean femu_rc_prerelease_order femu_rc_zero_prefix femu_rc_note_byte femu_rc_component_more
verify_kernel "femu_misc_rc_string" "native/services/femu_rc_payload.h" femu_rc_string_byte femu_rc_escape femu_rc_nest femu_rc_comma
verify_kernel "femu_misc_rc_native" "native/services/femu_rc_payload.h" femu_rc_payload_token femu_rc_identifier femu_rc_hex_kind
verify_kernel "femu_misc_rc_mantissa" "native/services/femu_rc_payload.h" femu_rc_mantissa
verify_kernel "femu_misc_rc_decode" "native/services/femu_rc_payload.h" femu_rc_body_kind femu_rc_inflate_status femu_rc_web_payload
verify_kernel "femu_misc_rc_precondition" "native/services/femu_rc_publish.h" femu_rc_source femu_rc_stale_reason femu_rc_precondition femu_rc_next_version
verify_kernel "femu_misc_rc_publish" "native/services/femu_rc_publish.h" femu_rc_precision femu_rc_publication femu_rc_stream_cursor
verify_kernel "femu_misc_rc_project" "native/services/femu_rc_route.h" femu_rc_number_for_id femu_rc_client_route
verify_kernel "femu_misc_rc_head" "native/services/femu_rc_route.h" femu_rc_line_start femu_rc_segment_end femu_rc_publish_tail
verify_kernel "femu_misc_rc_authority" "native/services/femu_rc_route.h" femu_rc_authority
verify_kernel "femu_misc_rc_access" "native/services/femu_rc_route.h" femu_rc_access femu_rc_project_allowed femu_rc_body_limit femu_rc_request_problem
verify_kernel "femu_misc_rc_route" "native/services/femu_rc_route.h" femu_rc_method femu_rc_option femu_rc_integer_alphabet femu_rc_version_request
verify_kernel "femu_misc_rc_scan" "native/services/femu_rc_scan.h" femu_rc_take_at femu_rc_word_end
verify_kernel "femu_misc_rc_keys" "native/services/femu_rc_scan.h" femu_rc_key femu_rc_installation_id
verify_kernel "femu_misc_rc_encoding" "native/services/femu_rc_encoding.h" femu_rc_quality femu_rc_negotiate femu_rc_gzip_allowed femu_rc_wire_plan
verify_kernel "femu_misc_rc_decimal_parse" "native/services/femu_rc_validation.h" femu_rc_decimal_micro femu_rc_parse_percentage
verify_kernel "femu_misc_rc_lists" "native/services/femu_rc_validation.h" femu_rc_percent_range femu_rc_list_count femu_rc_country femu_rc_term
verify_kernel "femu_misc_rc_strict" "native/services/femu_rc_validation.h" femu_rc_logic femu_rc_server_problem
verify_kernel "femu_misc_rc_description" "native/services/femu_rc_template.h" femu_rc_description_fits
verify_kernel "femu_misc_rc_text" "native/services/femu_rc_text.h" femu_rc_reason femu_rc_update_type
verify_kernel "femu_misc_rc_percent_message" "native/services/femu_rc_text.h" femu_rc_percent_message
verify_kernel "femu_misc_rc_decimal" "native/services/femu_rc_percent.h" femu_rc_whole femu_rc_fraction femu_rc_scaled
verify_kernel "femu_misc_rc_percent" "native/services/femu_rc_percent.h" femu_rc_rollout femu_rc_rollout_match
# Verify decisions in rtbdata and exercise outstanding integration boundaries.
verify_kernel "femu_rtbdata_storage" "native/rtdb/femu_rtbdata_storage.h" rtbdata_grow_array rtbdata_array_bytes rtbdata_spare_slots
verify_kernel "femu_rtbdata_index" "native/rtdb/femu_rtdb_query.c" bound_key_parts node_index_kind bound_index_kind
verify_kernel "femu_rtbdata_heap" "native/rtdb/femu_rtdb_query.c" drops_first heap_parent heap_children query_window
verify_kernel "femu_rtbdata_path_scan" "native/rtdb/femu_rtbdata_path.h" rtbdata_path_measure rtbdata_path_key_start
verify_kernel "femu_rtbdata_path_parts" "native/rtdb/femu_rtbdata_path.h" rtbdata_path_reserved rtbdata_path_fits rtbdata_join_plan
verify_kernel "femu_rtbdata_reader_path" "native/rtdb/femu_rtbdata_reader.h" rtbdata_frame_label enter
verify_kernel "femu_rtbdata_reader_scan" "native/rtdb/femu_rtbdata_reader.h" rtbdata_json_token rtbdata_json_separator rtbdata_json_raw_span
verify_kernel "femu_rtbdata_reader_mode" "native/rtdb/femu_rtbdata_reader.h" rtbdata_json_status rtbdata_json_iat rtbdata_json_policy
verify_kernel "femu_rtbdata_member_names" "native/rtdb/femu_rtbdata_members.h" rtbdata_member_name may_be_priority is_placeholder
verify_kernel "femu_rtbdata_member_state" "native/rtdb/femu_rtbdata_members.h" rtbdata_last_flags rtbdata_official_step rtbdata_official_keep
verify_kernel "femu_rtbdata_union" "native/rtdb/femu_rtbdata_union.h" rtbdata_union_plan rtbdata_union_capacity rtbdata_union_next rtbdata_union_span rtbdata_union_pair
verify_kernel "femu_rtbdata_lookup" "native/rtdb/femu_rtbdata_lookup.h" rtbdata_lookup_source rtbdata_priority_tag
verify_kernel "femu_rtbdata_walk" "native/rtdb/femu_rtbdata_walk.h" rtbdata_walk_next
# Verify decisions in rtbrules and exercise outstanding integration boundaries.
verify_kernel "femu_rtbrules_release" "native/rtdb/femu_rtdb_rules_state_scan.h" femu_rtdb_rules_release
verify_kernel "femu_rtbrules_state_1" "native/rtdb/femu_rtdb_rules_state_scan.h" femu_rtdb_rules_grow femu_rtdb_rules_terminated femu_rtdb_rules_plus_three femu_rtdb_rules_lossy_cap femu_rtdb_rules_observation_action femu_rtdb_rules_valid_claims
verify_kernel "femu_rtbrules_output_1" "native/rtdb/femu_rtdb_rules_output_scan.h" femu_rtdb_report_fits femu_rtdb_report_utf8_cap femu_rtdb_report_raw_end femu_rtdb_report_code femu_rtdb_report_hex femu_rtdb_report_escape
verify_kernel "femu_rtbrules_output_2" "native/rtdb/femu_rtdb_rules_output_scan.h" femu_rtdb_report_span femu_rtdb_report_nested femu_rtdb_report_prefix femu_rtdb_rules_printed
verify_kernel "femu_rtbrules_method_text" "native/rtdb/femu_rtdb_rules_check.c" femu_rtdb_rules_method_name
verify_kernel "femu_rtbrules_sizing_1" "native/rtdb/femu_rtdb_rules_sizing_scan.h" femu_rtdb_rules_buffer_cap
verify_kernel "femu_rtbrules_dump_1" "native/rtdb/femu_rtdb_rules_dump_scan.h" op_symbol femu_rtdb_rules_level_name femu_rtdb_rules_type_letter femu_rtdb_rules_dump_mode
verify_kernel "femu_rtbrules_check_1" "native/rtdb/femu_rtdb_rules_check_scan.h" femu_rtdb_check_receiver femu_rtdb_check_literal_type femu_rtdb_check_index_error femu_rtdb_check_order_equality femu_rtdb_check_order_operand femu_rtdb_check_call_offset
verify_kernel "femu_rtbrules_check_2" "native/rtdb/femu_rtdb_rules_check_scan.h" femu_rtdb_check_binary_mask binary_operand femu_rtdb_check_binary_type femu_rtdb_check_arguments femu_rtdb_check_method_type call_arity
verify_kernel "femu_rtbrules_name_1" "native/rtdb/femu_rtdb_rules_name_scan.h" femu_rtdb_rules_order_name femu_rtdb_rules_limit_name femu_rtdb_rules_bound_name femu_rtdb_rules_variable_name femu_rtdb_rules_query_name femu_rtdb_rules_variable_type
# Verify decisions in storage and exercise outstanding integration boundaries.
verify_kernel "femu_storage_list_capacity" "native/services/femu_storage_list_plan.h" femu_storage_listing_growth femu_storage_fold_span femu_storage_live_head femu_storage_declared_next
verify_kernel "femu_storage_list_interval" "native/services/femu_storage_list_plan.h" femu_storage_page_window femu_storage_page_token femu_storage_page_restart femu_storage_cursor_skip
verify_kernel "femu_storage_list_modes" "native/services/femu_storage_list_plan.h" femu_storage_cursor_kind femu_storage_list_limit_phase femu_storage_trailing_mode femu_storage_merge_source
verify_kernel "femu_storage_list_bytes" "native/services/femu_storage_list_plan.h" femu_storage_cached_query femu_storage_normalize_cursor femu_storage_list_next femu_storage_prefix_shape
verify_kernel "femu_storage_batch" "native/services/femu_storage_batch.h" femu_storage_batch_status femu_storage_batch_target_text femu_storage_batch_path femu_storage_batch_call
verify_kernel "femu_storage_json_guards" "native/services/femu_storage_parity.h" femu_storage_tag_matches femu_storage_bad_rewrite femu_storage_listing_cursor
verify_kernel "femu_storage_parity" "native/services/femu_storage_parity.h" femu_storage_json_bad_chunk femu_storage_chunk_prefix femu_storage_v0_bad_chunk femu_storage_rewrite_limit femu_storage_select_generation femu_storage_skip_key femu_storage_bad_folders femu_storage_framed_end
verify_kernel "femu_storage_holds" "native/services/femu_storage_store_plan.h" femu_storage_hold femu_storage_patch_hold femu_storage_initial_hold femu_storage_bucket_class femu_storage_lifecycle_rule
verify_kernel "femu_fs_pitr" "native/services/femu_fs_admin_catalog_decide.h" femu_fs_pitr_unsupported
verify_kernel "femu_storage_store_events" "native/services/femu_storage_store_plan.h" femu_storage_record_step femu_storage_event_metadata femu_storage_replaced_action femu_storage_event_slots
verify_kernel "femu_storage_store_writes" "native/services/femu_storage_store_plan.h" femu_storage_batch_signal femu_storage_generation_advance femu_storage_quota_mode femu_storage_delete_target
verify_kernel "femu_storage_managed_scope" "native/services/femu_storage_store_plan.h" femu_storage_managed_read femu_storage_managed_scope femu_storage_managed_item femu_storage_batch_finish femu_storage_write_order
verify_kernel "femu_storage_store_buckets" "native/services/femu_storage_store_plan.h" femu_storage_bucket_operation femu_storage_bucket_field femu_storage_bucket_enabled femu_storage_bucket_patch femu_storage_ubla_time
verify_kernel "femu_storage_restore_copy" "native/services/femu_storage_store_plan.h" femu_storage_restore_copy
# Verify decisions in cel and exercise outstanding integration boundaries.
# Check pipeline expression types, spelling, alias and quoting decisions.
verify_kernel "femu_pipeline_unquote_decisions" "native/services/femu_pipeline_unquote_decisions.h" fs_unquote_path
verify_kernel "femu_pipeline_spelling_decisions" "native/services/femu_pipeline_spelling_decisions.h" fs_is_source fs_is_alias_stage femu_alias_name_kind
verify_kernel "femu_pipeline_alias_decisions" "native/services/femu_pipeline_alias_decisions.h" femu_alias_rewrite_fits femu_alias_db_terminator femu_alias_argument femu_alias_identity femu_alias_recorded femu_alias_name_assignment femu_alias_fault femu_alias_combined femu_alias_overlap femu_alias_quote_conflict femu_alias_select_shape femu_alias_shared femu_alias_empty femu_alias_index_problem femu_alias_add_action femu_alias_shared_count femu_alias_unnest_problem
verify_kernel "femu_pipeline_check_decisions" "native/services/femu_pipeline_check_decisions.h" femu_check_count_problem femu_check_detail femu_check_unrecorded femu_check_option_arity femu_check_option_mode femu_check_sort_arity femu_check_registry_input femu_check_window_unsupported femu_check_registry_error femu_check_search_action femu_check_replace_mode femu_check_has_arguments femu_check_union_take femu_check_later_stages femu_check_deferred femu_check_window_action femu_check_stage_group femu_check_operand_status femu_check_distance_error femu_check_rest_action
# Prove transaction, transform and response decisions.
verify_kernel "femu_fs_response_policy_1" "native/services/femu_fs_response_policy.h" femu_fs_header_fits femu_fs_response_span femu_fs_error_detail femu_fs_use_name_error femu_fs_request_error_http femu_fs_storage_result
verify_kernel "femu_fs_response_policy_2" "native/services/femu_fs_response_policy.h" femu_fs_rules_file_issue femu_fs_rules_load_outcome
verify_kernel "femu_fs_transform_policy_1" "native/services/femu_fs_transform_policy.h" femu_fs_transform_state femu_fs_bounded_growth femu_fs_transform_depth femu_fs_increment_mode femu_fs_extremum_mode femu_fs_array_keeps femu_fs_array_appends femu_fs_request_time_nanos
verify_kernel "femu_fs_transform_policy_2" "native/services/femu_fs_transform_policy.h" femu_fs_array_payload femu_fs_document_encoding femu_fs_document_body femu_fs_mask_target femu_fs_write_query_kind femu_fs_doc_id_segment_ok femu_fs_precondition_case femu_fs_parallel_extent
verify_kernel "femu_fs_tx_policy_1" "native/services/femu_fs_tx_policy.h" femu_fs_deadline_reached tx_entry_is_expired tx_remember_rolled_back tx_was_rolled_back tx_is_older femu_fs_history_source
verify_kernel "femu_fs_tx_index" "native/services/femu_fs_tx_index.h" femu_tx_hint femu_tx_append femu_tx_remove
verify_kernel "femu_fs_tx_policy_2" "native/services/femu_fs_tx_policy.h" femu_fs_history_better femu_fs_read_window femu_fs_database_frame femu_fs_tx_token_kind femu_fs_tx_identity femu_fs_tx_slot_matches
verify_kernel "femu_fs_tx_policy_3" "native/services/femu_fs_tx_policy.h" femu_fs_clone_kind femu_fs_filter_clone femu_fs_clone_count femu_fs_tx_access femu_fs_tx_slot_kind femu_fs_pin_policy
verify_kernel "femu_fs_tx_policy_4" "native/services/femu_fs_tx_policy.h" femu_fs_rollback_action femu_fs_read_tx_error femu_fs_tx_read_capacity femu_fs_tx_record_mode femu_fs_lock_accepts femu_fs_lock_scope
verify_kernel "femu_fs_tx_modes" "native/services/femu_fs_tx_policy.h" femu_fs_tx_optimistic femu_fs_tx_mode_valid femu_fs_tx_field_valid
verify_kernel "femu_fs_tx_policy_5" "native/services/femu_fs_tx_policy.h" femu_fs_tx_wait_kind femu_fs_tx_wait_copy femu_fs_tx_holder femu_fs_lock_resolution femu_fs_tx_options femu_fs_tx_decode
verify_kernel "femu_fs_tx_policy_6" "native/services/femu_fs_tx_policy.h" femu_fs_selector_case femu_fs_read_route femu_fs_retry_token_action femu_fs_retry_action
# Verify decisions in authmain and exercise outstanding integration boundaries.
verify_kernel "femu_auth_instant" "native/services/femu_auth_instant.h" auth_instant_millis auth_factor_time auth_totp_step
verify_kernel "femu_auth_session_retention" "native/services/femu_auth_session_retention.h" femu_auth_enrollment_room femu_auth_enrollment_arrays femu_auth_enrollment_victim femu_auth_enrollment_tail femu_auth_enrollment_delay femu_auth_enrollment_remaining femu_auth_enrollment_display
verify_kernel "femu_auth_mfa_start" "native/services/femu_auth_mfa_start.h" femu_auth_mfa_published femu_auth_mfa_subject femu_auth_mfa_account femu_auth_mfa_enroll femu_auth_mfa_reserve femu_auth_mfa_log femu_auth_mfa_consume
# Verify decisions in cliops and exercise outstanding integration boundaries.
verify_kernel "femu_cliops_http_1" "tools/femu_cli_http_rules.h" femu_cli_http_separator femu_cli_chunked_token
verify_kernel "femu_cliops_exec_writer_1" "tools/femu_cli_exec_writer_rules.h" femu_exec_writer_step
# Verify decisions in eventarc and exercise outstanding integration boundaries.
verify_kernel "femu_eventarc_zero_measure" "native/functions/femu_eventarc_measure.h" femu_ea_registry_charge
verify_kernel "femu_eventarc_zero_wire" "native/functions/femu_eventarc_wire.h" femu_ea_sat_add femu_ea_varint_len femu_ea_field_len femu_ea_entry_size femu_ea_mapped_message
verify_kernel "femu_eventarc_zero_registry" "native/functions/femu_eventarc_registry_impl.h" femu_ea_registry_init
verify_kernel "femu_eventarc_zero_project" "native/functions/femu_eventarc_store_impl.h" femu_ea_project_number_of femu_ea_project_number
verify_kernel "femu_eventarc_zero_timing" "native/functions/femu_eventarc_store_impl.h" femu_ea_channel_store_set_timing
verify_kernel "femu_eventarc_zero_optional" "native/functions/femu_fn_remote_config.h" femu_fn_remote_optional
verify_kernel "femu_eventarc_zero_escape" "native/functions/femu_eventarc_escape.h" femu_ea_json_escape femu_ea_json_piece
verify_kernel "femu_eventarc_zero_text" "native/functions/femu_eventarc_text.h" femu_ea_trim_end femu_ea_days_in_month femu_ea_two_digits
verify_kernel "femu_eventarc_zero_adapters" "native/functions/femu_eventarc_text_impl.h" femu_ea_base64_len femu_ea_parse_rfc3339_ts
# Verify decisions in fsindex and exercise outstanding integration boundaries.
verify_kernel "femu_fsi_filter_steps" "native/services/femu_fsi_filter_steps.h" femu_fsi_value_action femu_fsi_timestamp_equal femu_fsi_conjunction_step femu_fsi_field_op femu_fsi_unary_op femu_fsi_scan_count fsi_count_only femu_fsi_recorded_equality
verify_kernel "femu_fsi_order_steps" "native/services/femu_fsi_order_steps.h" femu_fsi_extend_order femu_fsi_order_slots femu_fsi_aggregation femu_fsi_vector_dimensions femu_fsi_vector_field femu_fsi_composite_prefix femu_fsi_order_match femu_fsi_aggregate_shift
verify_kernel "femu_fsi_merge_select" "native/services/femu_fsi_merge_select.h" femu_fsi_merge_possible femu_fsi_merge_carries femu_fsi_merge_separate femu_fsi_merge_candidate femu_fsi_merge_adds femu_fsi_merge_complete femu_fsi_member_allowed femu_fsi_recorded_possible femu_fsi_carrier_probe femu_fsi_pick_carrier femu_fsi_merge_result femu_fsi_plan_shape femu_fsi_replay_carrier
verify_kernel "femu_fsi_merge_replay" "native/services/femu_fsi_merge_replay.h" femu_fsi_array_probe femu_fsi_blocks_array_first femu_fsi_shared_mode femu_fsi_array_member femu_fsi_array_prefix femu_fsi_merge_source femu_fsi_reversed_slot
verify_kernel "femu_fsi_planning" "native/services/femu_fsi_planning.h" femu_fsi_plan_input femu_fsi_query_type femu_fsi_scan_action femu_fsi_scan_length femu_fsi_finish_plan femu_fsi_required_slots
verify_kernel "femu_fsi_recorded_rules" "native/services/femu_fsi_recorded_rules.h" femu_fsi_group_refusal femu_fsi_recorded_pair femu_fsi_singleton_decision femu_fsi_array_operand femu_fsi_equality_match femu_fsi_link_header femu_fsi_link_stage
# Verify decisions in storage and exercise outstanding integration boundaries.
verify_kernel "femu_storage_object_response" "native/services/femu_storage_object_plan.h" femu_storage_validator_prefix femu_storage_ui_guard femu_storage_guard_kind femu_storage_guard_reply femu_storage_object_method femu_storage_object_reply
verify_kernel "femu_storage_object_permissions" "native/services/femu_storage_object_plan.h" femu_storage_patch_outcome femu_storage_patch_next femu_storage_acl_public femu_storage_acl_verdict femu_storage_acl_mutation
verify_kernel "femu_storage_object_copy" "native/services/femu_storage_object_plan.h" femu_storage_copy_access femu_storage_copy_empty femu_storage_copy_metadata femu_storage_copy_reset femu_storage_copy_reply
verify_kernel "femu_storage_epoch_floor" "native/services/femu_storage_clock_plan.h" femu_storage_whole_seconds femu_storage_unix_seconds
verify_kernel "femu_storage_wall_decision" "native/services/femu_storage_clock_plan.h" femu_storage_wall_parts femu_storage_clock_recheck femu_storage_clock_result
verify_kernel "femu_storage_xml_object" "native/services/femu_storage_xml_plan.h" femu_storage_xml_start femu_storage_xml_source femu_storage_xml_matches femu_storage_xml_condition
verify_kernel "femu_storage_xml_admission" "native/services/femu_storage_xml_plan.h" femu_storage_xml_access femu_storage_xml_verify femu_storage_xml_verdict femu_storage_xml_upload_status femu_storage_xml_transfer
verify_kernel "femu_storage_xml_form_bounds" "native/services/femu_storage_xml_plan.h" femu_storage_xml_extra femu_storage_policy_status femu_storage_form_part femu_storage_form_space
verify_kernel "femu_storage_form_metadata" "native/services/femu_storage_xml_plan.h" femu_storage_form_header femu_storage_form_insert femu_storage_form_limit
verify_kernel "femu_storage_xml_etag" "native/services/femu_storage_xml_plan.h" femu_storage_etag_digit femu_storage_etag_hex
# Verify decisions in cel and exercise outstanding integration boundaries.
verify_kernel "femu_cel_index" "native/cel/femu_cel_index.h" fn_key_hash str_key_hash cel_index_place
verify_kernel "femu_cel_scan" "native/cel/femu_cel_scan.h" cel_text_step cel_text_utf16_units cel_text_has_lone_unit
verify_kernel "femu_cel_parser" "native/cel/femu_cel_parser.h" tok_is_punct tok_is_ident parser_line_col cel_req_seg_form
verify_kernel "femu_cel_state" "native/cel/femu_cel.c" p_fail method_to_str
verify_kernel "femu_cel_timestamp" "native/cel/femu_cel_timestamp.h" femu_cel_day_digit split_timestamp_utc femu_cel_epoch_units femu_cel_calendar_second femu_cel_time_parts femu_cel_calendar_shift
verify_kernel "femu_cel_pairs" "native/cel/femu_cel_pairs.h" femu_cel_pair_units
verify_kernel "femu_cel_trivia" "native/cel/femu_cel_trivia.h" femu_cel_trivia_end
# Verify decisions in authextra and exercise outstanding integration boundaries.
verify_kernel "femu_auth_provider_actions_1" "native/services/femu_auth_provider_actions.h" femu_idp_supported_operation femu_idp_operation femu_idp_target femu_idp_create_input femu_idp_insert_result femu_idp_next_collection
verify_kernel "femu_auth_provider_records_1" "native/services/femu_auth_provider_records.h" femu_idp_collect_entry femu_idp_move_rows femu_idp_range_lengths femu_idp_page_cursor femu_idp_document_range
verify_kernel "femu_auth_provider_fields_1" "native/services/femu_auth_provider_fields.h" femu_idp_append_component femu_idp_mask_part femu_idp_seed_key_ok femu_idp_raw_positions femu_idp_string_edit
verify_kernel "femu_auth_default_idps_supported" "native/services/femu_auth_default_idps.c" auth_default_idp_reply_supported
# Verify decisions in cliimport and exercise outstanding integration boundaries.
verify_kernel "femu_cli_rtdb_probe" "tools/femu_rtdb_regex_probe.h" rt12b_name rt12b_scalar_slots rt12b_scalars
# Verify decisions in authextra and exercise outstanding integration boundaries.
verify_kernel "femu_auth_tenant_state_1" "native/services/femu_auth_tenant_state.h" femu_tn_install_identity femu_tn_range_width femu_tn_data_key femu_tn_scan_slot femu_tn_token_known
verify_kernel "femu_auth_tenant_selector_1" "native/services/femu_auth_tenant_selector.h" femu_tn_escaped_selector femu_tn_selector_step femu_tn_selector_result femu_tn_saml_verb femu_tn_refresh_lengths
verify_kernel "femu_auth_tenant_access_1" "native/services/femu_auth_tenant_access.h" femu_tn_page_request femu_tn_page_after femu_tn_item_action femu_tn_missing_reason femu_tn_official_admin
# Verify decisions in authmain and exercise outstanding integration boundaries.
verify_kernel "femu_auth_mfa_finish" "native/services/femu_auth_mfa_finish.h" femu_auth_mfa_provider femu_auth_mfa_limits femu_auth_mfa_expiration femu_auth_mfa_name femu_auth_mfa_room femu_auth_mfa_enrollment_reply femu_auth_mfa_binding femu_auth_mfa_withdraw
verify_kernel "femu_auth_mfa_requests" "native/services/femu_auth_mfa_requests.h" femu_auth_mfa_required_pair femu_auth_mfa_loaded femu_auth_mfa_phone_identity femu_auth_mfa_challenge femu_auth_mfa_replay femu_auth_mfa_uses_project_sms femu_auth_mfa_route femu_auth_mfa_error
verify_kernel "femu_auth_redemption" "native/services/femu_auth_redemption.h" femu_auth_redemption_account femu_auth_redemption_record femu_auth_redemption_issued femu_auth_redemption_authority femu_auth_redemption_material
verify_kernel "femu_auth_redemption_scan" "native/services/femu_auth_redemption_scan.h" femu_auth_redemption_start femu_auth_redemption_field
verify_kernel "femu_auth_sms_rules" "native/services/femu_auth_sms_rules.h" auth_sms_factors_enabled femu_auth_sms_supplied femu_auth_sms_signin femu_auth_temporary_shape femu_auth_temporary_valid femu_auth_temporary_size femu_auth_signup_display femu_auth_service femu_auth_project_route
verify_kernel "femu_auth_code_limits" "native/services/femu_auth_code_limits.h" femu_auth_code_standing femu_auth_codes_full femu_auth_code_older femu_auth_code_number
verify_kernel "femu_auth_key_rules" "native/services/femu_auth_key_rules.h" femu_auth_key_piece femu_auth_key_header femu_auth_key_pair femu_auth_key_value femu_auth_key_choice femu_auth_key_payload femu_auth_key_form femu_auth_key_json_result femu_auth_key_tenant_start femu_auth_key_selector femu_auth_key_segment
verify_kernel "femu_auth_caller_rules" "native/services/femu_auth_caller_rules.h" femu_auth_key_preflight femu_auth_key_unknown femu_auth_key_unregistered femu_auth_key_check_json femu_auth_key_required femu_auth_key_caller femu_auth_key_admin femu_auth_key_documents
verify_kernel "femu_auth_key_scan" "native/services/femu_auth_key_scan.h" femu_auth_key_skip femu_auth_key_marker femu_auth_key_refresh
# Verify decisions in fsadmin and exercise outstanding integration boundaries.
verify_kernel "femu_fs_grpc_names" "native/services/femu_fs_grpc_resource.h" ga_noun femu_fs_grpc_shape femu_fs_grpc_segment
verify_kernel "femu_fs_grpc_route" "native/services/femu_fs_grpc_resource.h" ga_routing_safe femu_fs_grpc_mask_step femu_fs_grpc_service_end femu_fs_grpc_holder femu_fs_grpc_embedded femu_fs_grpc_param femu_fs_grpc_text_size
verify_kernel "femu_fs_grpc_json" "native/services/femu_fs_grpc_decide.h" femu_fs_grpc_quote femu_fs_grpc_number_source femu_fs_grpc_enum_number femu_fs_grpc_emit_string femu_fs_grpc_bool_payload femu_fs_grpc_encode_message
verify_kernel "femu_fs_grpc_wire" "native/services/femu_fs_grpc_decide.h" femu_fs_grpc_occurrence femu_fs_grpc_wire_fits femu_fs_grpc_enum_index femu_fs_grpc_separator femu_fs_grpc_time_field
verify_kernel "femu_fs_grpc_time" "native/services/femu_fs_grpc_decide.h" femu_fs_grpc_time_valid femu_fs_grpc_magnitude femu_fs_grpc_floor_time femu_fs_grpc_time_parts
verify_kernel "femu_fs_grpc_reply" "native/services/femu_fs_grpc_decide.h" ga_refuse femu_fs_grpc_reply femu_fs_grpc_encode_reply femu_fs_grpc_status_number
# Keep the complete decimal grammar and prove quality parameter offsets.
verify_kernel "femu_misc_rc_json" "native/services/femu_rc_json.h" rc_count rc_text
# Verify decisions in gson and exercise outstanding integration boundaries.
verify_kernel "femu_gson_decisions" "native/services/femu_gson_decisions.h" femu_gson_output_capacity femu_gson_path_capacity femu_gson_can_append femu_gson_position gson_scalar femu_gson_step_action femu_gson_raw_control femu_gson_surrogate femu_gson_disposition
verify_kernel "femu_gson_cursor" "native/services/femu_gson_cursor.h" femu_gson_frames femu_gson_origin gson_skip_guard gson_locate femu_gson_comment_tail femu_gson_trivia_end gson_skip_space gson_word femu_gson_separator femu_gson_null_document femu_gson_trailing femu_gson_plain_end femu_gson_escape_end gson_unicode gson_escape femu_gson_quote
# Verify decisions in rtbdata and exercise outstanding integration boundaries.
verify_kernel "femu_rtbdata_merge" "native/rtdb/femu_rtbdata_merge.h" rtbdata_merge_width rtbdata_merge_runs rtbdata_merge_step rtbdata_merge_workspace rtbdata_merge_rank
verify_kernel "femu_rtbdata_merge_sort" "native/rtdb/femu_rtbdata_merge_sort.h" rtbdata_copy_u64 rtbdata_merge_pair_keys rtbdata_merge_pass_keys rtbdata_merge_sort_keys
verify_kernel "femu_rtbdata_update" "native/rtdb/femu_rtbdata_update.h" rtbdata_update_take rtbdata_update_emit rtbdata_update_segment rtbdata_update_below
verify_kernel "femu_rtbdata_script_fields" "native/rtdb/femu_rtbdata_script.h" rtbdata_script_capacity rtbdata_script_path_kind rtbdata_script_tree_header rtbdata_script_update_pairs rtbdata_script_pair_at
verify_kernel "femu_rtbdata_script_bytes" "native/rtdb/femu_rtbdata_script.h" rtbdata_script_escape_width rtbdata_script_decode rtbdata_script_hex_pair rtbdata_script_hex_byte
verify_kernel "femu_rtbdata_script_query" "native/rtdb/femu_rtbdata_columns.h" rtbdata_script_order rtbdata_script_endpoint rtbdata_script_reverse rtbdata_script_window
verify_kernel "femu_rtbdata_script_json" "native/rtdb/femu_rtbdata_columns.h" rtbdata_script_json_command rtbdata_script_flags rtbdata_script_method
verify_kernel "femu_rtbdata_render_text" "native/rtdb/femu_rtbdata_render.h" rtbdata_json_literal rtbdata_json_escape
verify_kernel "femu_rtbdata_render_layout" "native/rtdb/femu_rtbdata_render.h" rtbdata_render_open rtbdata_render_separator rtbdata_render_capacity
verify_kernel "femu_rtbdata_answers" "native/rtdb/femu_rtbdata_answers.h" rtbdata_answer_member rtbdata_answer_tree rtbdata_answer_bound rtbdata_answer_extent
verify_kernel "femu_rtbdata_resolve" "native/rtdb/femu_rtbdata_resolve.h" rtbdata_resolve_kind rtbdata_resolve_copy rtbdata_echo_kind
# Preserve decimal parsing and verify request and event stream decisions.
verify_kernel "femu_rtdb_zr_lp_plan_0" "native/rtdb/femu_rtdb_lp_plan.h" lp_delivery lp_send_plan lp_branch lp_replacement lp_same_connection lp_next_reap
verify_kernel "femu_rtdb_zr_lp_plan_1" "native/rtdb/femu_rtdb_lp_plan.h" lp_idle lp_octet lp_write_byte lp_segment_plan lp_batch lp_reserve_segment
verify_kernel "femu_rtdb_zr_lp_plan_2" "native/rtdb/femu_rtdb_lp_plan.h" lp_sample lp_password_ok lp_frame_sign lp_frame_number lp_callback lp_poll_plan
verify_kernel "femu_rtdb_zr_lp_plan_3" "native/rtdb/femu_rtdb_lp_plan.h" lp_route
verify_kernel "femu_rtdb_zr_payload_plan_0" "native/rtdb/femu_rtdb_payload_plan.h" namespace_source namespace_fallback sv_timestamp sv_increment body_special_key body_decode_status
verify_kernel "femu_rtdb_zr_payload_plan_1" "native/rtdb/femu_rtdb_payload_plan.h" body_reread body_order_fits body_walk body_member_widths body_push_budget sse_bound_fits
verify_kernel "femu_rtdb_zr_payload_plan_2" "native/rtdb/femu_rtdb_payload_plan.h" sse_compare_plan
verify_kernel "femu_rtdb_zr_sse_text" "native/rtdb/femu_rtdb_sse_query.h" femu_rtdb_sse_bound_text_len
verify_kernel "femu_rtdb_zr_request_number_0" "native/rtdb/femu_rtdb_request_number.h" req_trim_start req_trim_end req_number_sign req_hex_prefix req_hex_exponent req_exponent_digit
verify_kernel "femu_rtdb_zr_request_number_1" "native/rtdb/femu_rtdb_request_number.h" req_mantissa req_binary_step
verify_kernel "femu_rtdb_zr_request_plan_0" "native/rtdb/femu_rtdb_request_plan.h" req_separators req_lookup_plan req_mark_group req_repeat_result req_inspect req_path_result
verify_kernel "femu_rtdb_zr_request_plan_1" "native/rtdb/femu_rtdb_request_plan.h" req_print req_write_size req_trigger_option req_order_name req_json_result req_constraint_key req_bounds
verify_kernel "femu_rtdb_zr_request_plan_2" "native/rtdb/femu_rtdb_request_plan.h" req_conflicts req_limit_side req_formatted
verify_kernel "femu_rtdb_zr_request_index_0" "native/rtdb/femu_rtdb_request_index.h" req_index_write
# Verify decisions in storage and exercise outstanding integration boundaries.
verify_kernel "femu_storage_firebase_token" "native/services/femu_storage_firebase_plan.h" femu_storage_token_add femu_storage_token_request femu_storage_token_change femu_storage_fb_read_path
verify_kernel "femu_storage_firebase_read" "native/services/femu_storage_firebase_plan.h" femu_storage_fb_read_reply femu_storage_fb_delete_reply femu_storage_fb_patch_map femu_storage_commit_place
verify_kernel "femu_storage_firebase_commit" "native/services/femu_storage_firebase_plan.h" femu_storage_commit_finish femu_storage_commit_permission femu_storage_session_fields
verify_kernel "femu_storage_firebase_upload" "native/services/femu_storage_firebase_plan.h" femu_storage_fb_post_route femu_storage_fb_multipart femu_storage_fb_type_source
verify_kernel "femu_storage_rule_values" "native/services/femu_storage_rule_values.h" se_cel_str se_cel_opt_str se_cel_time se_storage_class
verify_kernel "femu_storage_stored_decimal" "native/services/femu_storage_control_plan.h" femu_storage_saved_number femu_storage_condition_number
verify_kernel "femu_storage_rule_update" "native/services/femu_storage_control_plan.h" femu_storage_rule_action femu_storage_rule_body femu_storage_rule_files femu_storage_rule_text femu_storage_rule_status
verify_kernel "femu_storage_bucket_resource" "native/services/femu_storage_control_plan.h" femu_storage_bucket_config femu_storage_bucket_labels femu_storage_bucket_generation
verify_kernel "femu_storage_compose" "native/services/femu_storage_compose_rules.h" compose_count compose_add compose_fits compose_matches compose_retained compose_delete
verify_kernel "femu_storage_init_record" "native/services/femu_storage_record.h" femu_storage_init_record femu_storage_patch_class
verify_kernel "femu_storage_response_slot" "native/services/femu_storage_response_slot.h" push_extra_hdr
verify_kernel "femu_storage_compatibility_route" "native/services/femu_storage_compat_plan.h" femu_storage_compat_entry femu_storage_compat_route femu_storage_compat_command femu_storage_compat_upload femu_storage_compat_approval
verify_kernel "femu_storage_compatibility_session" "native/services/femu_storage_compat_plan.h" femu_storage_compat_starter femu_storage_compat_query femu_storage_compat_chunk femu_storage_compat_length femu_storage_compat_complete
verify_kernel "femu_storage_compatibility_range" "native/services/femu_storage_compat_plan.h" femu_storage_compat_method femu_storage_compat_response femu_storage_compat_whole femu_storage_compat_remember femu_storage_compat_progress
verify_kernel "femu_storage_compatibility_object" "native/services/femu_storage_compat_plan.h" femu_storage_compat_patch femu_storage_compat_slots femu_storage_compat_token femu_storage_format_length femu_storage_compat_media
# Verify decisions in base and exercise outstanding integration boundaries.
verify_kernel "femu_base_hosting_location" "native/hosting/femu_hosting_location.h" hosting_location_capacity hosting_location_byte put_location
verify_kernel "femu_base_unicode_word" "native/base/femu_unicode.h" fu_word_connects fu_word_step fu_word_lookahead
verify_kernel "femu_base_serde_escape" "native/json/femu_serde_json.c" sj_hex4 sj_escape
verify_kernel "femu_base_stream_tick" "native/io/femu_stream_keepalive.h" femu_stream_keepalive_tick
verify_kernel "femu_base_calendar" "native/io/femu_calendar_duration.h" femu_calendar_number femu_calendar_unit femu_calendar_part femu_calendar_scan
verify_kernel "femu_base_anchor" "native/io/femu_calendar_duration.h" femu_calendar_anchor
# Verify decisions in authmain and exercise outstanding integration boundaries.
verify_kernel "femu_auth_lookup_set" "native/services/femu_auth_lookup_set.h" auth_lookup_first_time
verify_kernel "femu_auth_owner_index" "native/services/femu_auth_owner_index.h" auth_stored_email auth_phone_index auth_provider_index
verify_kernel "femu_auth_activity" "native/services/femu_auth_activity.h" auth_mark_created auth_mark_password_set auth_mark_token_issued auth_mark_signed_in
verify_kernel "femu_auth_constant_replies" "native/services/femu_auth_constant_replies.h" auth_reply_not_found auth_reply_backend_error auth_reply_quota_unavailable
verify_kernel "femu_auth_quota_window" "native/services/femu_auth_quota_window.h" auth_quota_temp_active
verify_kernel "femu_auth_quota_rules" "native/services/femu_auth_quota_rules.h" femu_auth_quota_compact femu_auth_quota_return femu_auth_quota_consume femu_auth_quota_claim femu_auth_quota_current femu_auth_quota_scan femu_auth_quota_capacity femu_auth_quota_usage femu_auth_quota_peer_valid femu_auth_quota_project
verify_kernel "femu_auth_widget_query" "native/services/femu_auth_widget_query.h" femu_auth_widget_decode
verify_kernel "femu_triage_rules" "native/io/femu_triage_rules.h" femu_triage_record femu_triage_total femu_triage_should_emit_summary femu_triage_category_active femu_triage_classification_kind
verify_kernel "femu_auth_dispatch_rules" "native/services/femu_auth_dispatch_rules.h" femu_auth_idp_note femu_auth_dispatch_size femu_auth_dispatch_finish femu_auth_mint_candidate femu_auth_widget_route
verify_kernel "femu_auth_widget_escape" "native/services/femu_auth_widget_escape.h" femu_auth_widget_entity auth_widget_put_css_url_html auth_widget_put_uri_comp
# Verify decisions in miscsvc and exercise outstanding integration boundaries.
verify_kernel "femu_misc_rc_hex" "native/services/femu_rc_hex.h" femu_rc_hex_digits
# Verify decisions in rtbrules and exercise outstanding integration boundaries.
verify_kernel "femu_rtbrules_name_2" "native/rtdb/femu_rtdb_rules_name_scan.h" femu_rtdb_rules_query_type
# Verify decisions in svc2 and exercise outstanding integration boundaries.
verify_kernel "femu_fs_query_reference_cursor" "native/services/femu_fs_query_reference.h" femu_fs_query_cursor_collection
# Prove Firestore staging decisions and preserve integrated precondition and JSON paths.
verify_kernel "femu_fs_staging_policy_1" "native/services/femu_fs_staging_policy.h" femu_fs_stored_bits femu_fs_stored_case femu_fs_precondition_text femu_fs_commit_tx_mode femu_fs_snapshot_result femu_fs_commit_keeps_clock
verify_kernel "femu_fs_staging_policy_2" "native/services/femu_fs_staging_policy.h" femu_fs_rules_order femu_fs_stage_write_kind femu_fs_stage_precondition femu_fs_nonupdate_action femu_fs_stage_terminates femu_fs_transform_refusal femu_fs_check_deleted femu_fs_deleted_target
verify_kernel "femu_fs_staging_policy_3" "native/services/femu_fs_staging_policy.h" femu_fs_rule_is_update femu_fs_rules_payload femu_fs_trigger_image femu_fs_transform_tag femu_fs_server_value femu_fs_mask_storage
verify_kernel "femu_fs_staging_policy_4" "native/services/femu_fs_staging_policy.h" femu_fs_write_selector femu_fs_write_shape_issue femu_fs_mask_action femu_fs_sort_order femu_fs_partition_step femu_fs_write_result_parts
# Verify decisions in pubcore and exercise outstanding integration boundaries.
verify_kernel "femu_ps_pubcore_error_text" "native/pubsub/femu_ps_error.c" femu_ps_code_name femu_ps_error_message
verify_kernel "femu_ps_pubcore_filter_text" "native/pubsub/femu_ps_filter.c" tok_debug_name femu_ps_filter_source
verify_kernel "femu_ps_pubcore_service_text" "native/pubsub/femu_ps_service.c" femu_ps_missing_seek_target femu_ps_service_times
verify_kernel "femu_ps_pubcore_stream_view" "native/pubsub/femu_ps_stream.c" femu_ps_stream_subscription
verify_kernel "femu_ps_pubcore_worker_view" "native/pubsub/femu_ps_pusher.c" worker_name
verify_kernel "femu_ps_pubcore_broker_view" "native/pubsub/femu_ps_registry.c" femu_ps_registry_broker
# Verify decisions in cel and exercise outstanding integration boundaries.
verify_kernel "femu_cel_values" "native/cel/femu_cel.c" make_soft_err make_hard_err make_bool_val make_int_val make_float_val make_str_val make_fragment_val val_to_kleene4 kleene4_to_val
verify_kernel "femu_cel_accessors" "native/cel/femu_cel_accessors_impl.h" femu_cel_get_rules_version femu_cel_coverage
verify_kernel "femu_cel_u32_cmp" "native/cel/femu_cel.c" cel_u32_cmp
verify_kernel "femu_cel_arithmetic" "native/cel/femu_cel_arithmetic.h" femu_cel_product femu_cel_integer_calc femu_cel_duration_scale femu_cel_duration_time
verify_kernel "femu_cel_graph" "native/cel/femu_cel_graph.h" femu_cel_close_component
verify_kernel "femu_cel_source" "native/cel/femu_cel_source.h" femu_cel_control_at femu_cel_utf16_edge
verify_kernel "femu_cel_document" "native/cel/femu_cel_document.h" cel_is_request_database_document
# Apply service field policies using the integrated clock and byte validators.
verify_kernel "femu_svc_frame" "native/services/femu_svc_frame.h" femu_svc_frame_copy femu_svc_lookup_name femu_svc_write_stamp femu_svc_read_stamp femu_svc_point_payload femu_svc_time_payload
verify_kernel "femu_svc_scalar" "native/services/femu_svc_scalar.h" femu_svc_value_header femu_svc_bytes_fault femu_svc_timestamp_fault femu_svc_defer_timestamp femu_svc_reference_message femu_svc_storage_walk
verify_kernel "femu_svc_selection" "native/services/femu_svc_selection.h" femu_svc_load_outcome femu_svc_write_mode femu_svc_document_message femu_svc_parent_message
verify_kernel "femu_svc_spelling" "native/services/femu_svc_spelling.h" femu_svc_field_plan femu_svc_canonical_step
verify_kernel "femu_svc_reference" "native/services/femu_svc_reference.h" femu_svc_reference_part fs_stored_reference_error
# authcfg-c10
verify_kernel "femu_authcfg_store_rules" "native/services/femu_authcfg_store_rules.h" femu_authcfg_read_flags femu_authcfg_write_flags femu_authcfg_read_mfa femu_authcfg_write_mfa femu_authcfg_seed_mfa femu_authcfg_provider_enabled femu_authcfg_client_disabled
verify_kernel "femu_authcfg_json_rules" "native/services/femu_authcfg_json_rules.h" femu_authcfg_array_bytes femu_authcfg_text_bytes femu_authcfg_member_edit femu_authcfg_put_action femu_authcfg_content femu_authcfg_skip_member
verify_kernel "femu_authcfg_value_rules" "native/services/femu_authcfg_value_rules.h" cfg_fail femu_authcfg_diagnostic femu_authcfg_bool_word femu_authcfg_integer_fits femu_authcfg_unsigned femu_authcfg_coercion
verify_kernel "femu_authcfg_password_scan" "native/services/femu_authcfg_password_scan.h" femu_authcfg_password_symbol femu_authcfg_password_scan
verify_kernel "femu_authcfg_policy_rules" "native/services/femu_authcfg_policy_rules.h" femu_authcfg_seed_policy femu_authcfg_version femu_authcfg_length_error femu_authcfg_policy_update femu_authcfg_sms_denied femu_authcfg_dynamic_unavailable femu_authcfg_checks_password femu_authcfg_violations femu_authcfg_password_verdict
verify_kernel "femu_authcfg_policy_text" "native/services/femu_authcfg_policy_text.h" femu_authcfg_policy_label femu_authcfg_missing_requirement
verify_kernel "femu_authcfg_mfa_rules" "native/services/femu_authcfg_mfa_rules.h" cfg_mfa_shape femu_authcfg_mfa_state femu_authcfg_mfa_provider femu_authcfg_mfa_window femu_authcfg_set_totp femu_authcfg_mfa_seed femu_authcfg_update_state
verify_kernel "femu_authcfg_config_text" "native/services/femu_authcfg_config_text.h" femu_authcfg_mfa_error_text femu_authcfg_quota_mode_text
verify_kernel "femu_authcfg_quota_rules" "native/services/femu_authcfg_quota_rules.h" femu_authcfg_quota_mode femu_authcfg_stored_quota femu_authcfg_same_quota femu_authcfg_quota_generation femu_authcfg_quota_plan femu_authcfg_quota_artifact femu_authcfg_temporary_artifact
verify_kernel "femu_authcfg_quota_time" "native/services/femu_authcfg_quota_time.h" femu_authcfg_seconds_room femu_authcfg_fraction femu_authcfg_period_fits femu_authcfg_subsecond femu_authcfg_start_source femu_authcfg_seconds_text
verify_kernel "femu_authcfg_civil" "native/services/femu_authcfg_civil.h" femu_authcfg_days femu_authcfg_era femu_authcfg_year_of_era femu_authcfg_calendar_date
# authmain-c10
verify_kernel "femu_auth_route_match" "native/services/femu_auth_route_match.h" femu_auth_client_form femu_auth_cookie_slash femu_auth_account_endpoint
verify_kernel "femu_auth_refusal_bytes" "native/services/femu_auth_refusal_bytes.h" femu_auth_debug_byte
verify_kernel "femu_auth_session_age" "native/services/femu_auth_session_age.h" femu_auth_totp_expired
verify_kernel "femu_auth_lookup_budget" "native/services/femu_auth_lookup_budget.h" femu_auth_lookup_allocation
verify_kernel "femu_auth_update_values" "native/services/femu_auth_update_values.h" femu_auth_valid_since_text femu_auth_update_password
verify_kernel "femu_auth_outbound_uri" "native/services/femu_auth_outbound_uri.h" femu_auth_idp_parts femu_auth_oob_uri_byte femu_auth_action_matches
verify_kernel "femu_auth_key_replies" "native/services/femu_auth_key_replies.h" auth_reply_unregistered auth_reply_invalid_api_key auth_reply_emulator_missing_api_key
# cel-c10
verify_kernel "femu_cel_constants" "native/cel/femu_cel_constants.h" const_with_str
# pipeline-c10
verify_kernel "femu_pipeline_row_decisions" "native/services/femu_pipeline_row_decisions.h" fs_source_parent femu_row_scan_order fs_value_children femu_row_take femu_row_timestamps femu_row_options femu_row_width fs_pipeline_apply_window femu_row_removal femu_row_path_mode femu_row_parent femu_row_missing
verify_kernel "femu_pipeline_path_decisions" "native/services/femu_pipeline_path_decisions.h" femu_path_raw_end femu_path_next femu_path_key_matches
verify_kernel "femu_pipeline_envelope_decisions" "native/services/femu_pipeline_envelope_decisions.h" femu_envelope_details femu_envelope_overlap femu_envelope_root femu_envelope_structured femu_envelope_step femu_envelope_argument femu_envelope_reply femu_envelope_literal femu_envelope_retry femu_envelope_coordinate femu_envelope_vector_shape femu_envelope_vector_observed femu_envelope_vector_error
verify_kernel "femu_pipeline_operand_decisions" "native/services/femu_pipeline_operand_decisions.h" femu_operand_depth femu_operand_nested femu_operand_pair femu_operand_container femu_operand_stage femu_operand_member femu_operand_start femu_operand_amount femu_operand_number femu_operand_arity_format femu_operand_reference femu_operand_scope femu_operand_bad_alias femu_operand_deferred femu_operand_fallback femu_operand_wrong_output
verify_kernel "femu_pipeline_stage_decisions" "native/services/femu_pipeline_stage_decisions.h" femu_stage_limit femu_stage_inputs femu_stage_recording femu_stage_wrong_count femu_stage_wrong_sample femu_stage_sample_shape femu_stage_validate_arguments femu_stage_nearest femu_stage_mode femu_stage_pipeline_arg femu_stage_recorded_type femu_stage_quantity femu_stage_search_key femu_stage_commit femu_stage_tx_error femu_stage_sort_fit
verify_kernel "femu_pipeline_echo_decisions" "native/services/femu_pipeline_echo_decisions.h" femu_operand_ellipsis femu_operand_cut
# rtbrest-c10
verify_kernel "femu_rtdb_zr_rest_tables_0" "native/rtdb/femu_rtdb_rest_tables.h" rest_limits rest_grow rest_shift_slots rest_snapshot_count rest_identity rest_scala_workspace rest_scala_leaf
verify_kernel "femu_rtdb_zr_rest_tables_1" "native/rtdb/femu_rtdb_rest_tables.h" rest_scala_bucket rest_scala_prefix rest_scala_take
verify_kernel "femu_rtdb_zr_rest_response_0" "native/rtdb/femu_rtdb_rest_response.h" rest_header_equal rest_refusal rest_path_end rest_content rest_attachment_size rest_attachment_step
verify_kernel "femu_rtdb_zr_rest_response_1" "native/rtdb/femu_rtdb_rest_response.h" rest_attachment_finish rest_etag rest_reply
verify_kernel "femu_rtdb_zr_rest_access_0" "native/rtdb/femu_rtdb_rest_access.h" rest_token_result rest_bearer_span rest_administrator rest_override rest_named_user rest_failure_route
verify_kernel "femu_rtdb_zr_rest_access_1" "native/rtdb/femu_rtdb_rest_access.h" rest_read_refusal rest_trial_verdict rest_admission rest_conditional_verdict
verify_kernel "femu_rtdb_zr_rest_read_0" "native/rtdb/femu_rtdb_rest_read.h" rest_selection_slots rest_selected_index rest_shallow_priority rest_shallow_keep rest_shallow_count rest_read_mode
verify_kernel "femu_rtdb_zr_rest_read_1" "native/rtdb/femu_rtdb_rest_read.h" rest_selected_shape rest_stream_view rest_prepare_stream rest_read_tag rest_stream_expired
verify_kernel "femu_rtdb_zr_rest_write_0" "native/rtdb/femu_rtdb_rest_write.h" rest_write_problem rest_written_shape rest_write_condition rest_observe_write rest_push_time rest_patch_route
verify_kernel "femu_rtdb_zr_rest_write_1" "native/rtdb/femu_rtdb_rest_write.h" rest_patch_trial rest_patch_ready rest_patch_commit rest_body_action rest_trim_slashes rest_settings_action
verify_kernel "femu_rtdb_zr_rest_write_2" "native/rtdb/femu_rtdb_rest_write.h" rest_rules_result
verify_kernel "femu_rtdb_zr_rest_coverage_0" "native/rtdb/femu_rtdb_rest_coverage.h" rest_html_escape rest_json_run rest_json_escape rest_coverage_result rest_inspector rest_listing_size
verify_kernel "femu_rtdb_zr_rest_coverage_1" "native/rtdb/femu_rtdb_rest_coverage.h" rest_listing_nodes
verify_kernel "femu_rtdb_rest_parity" "native/rtdb/femu_rtdb_rest_route.h" rest_publish_rules rest_query_override rest_effective_method rest_patch_etag
verify_kernel "femu_rtdb_zr_rest_route_0" "native/rtdb/femu_rtdb_rest_route.h" rest_method_upper rest_method rest_condition rest_diagnostic_size rest_parameter_conflict rest_keep_query
verify_kernel "femu_rtdb_zr_rest_route_1" "native/rtdb/femu_rtdb_rest_route.h" rest_read_kind rest_entry rest_authorizations
# storage-c10
verify_kernel "femu_storage_slot_text" "native/services/femu_storage_slot_text.h" se_slot_set_text
verify_kernel "femu_storage_route_gate" "native/services/femu_storage_route_gate.h" se_gate
verify_kernel "femu_storage_guard_record" "native/services/femu_storage_guard_record.h" se_pre_check
verify_kernel "femu_storage_delimiter" "native/services/femu_storage_delimiter.h" se_find_delimiter
verify_kernel "femu_storage_entry_fold" "native/services/femu_storage_fold.h" se_fold
verify_kernel "femu_storage_request_trim" "native/services/femu_storage_trim.h" trim_ascii_ws
# storageextra-c10
verify_kernel "femu_storage_production_dates" "native/services/femu_storage_production_rules.h" st_split_day st_weekday st_calendar_era st_era_year st_calendar_month
verify_kernel "femu_storage_production_layout" "native/services/femu_storage_production_rules.h" st_formatted st_body_capacity st_layout_mode st_value_kind st_member_rule
verify_kernel "femu_storage_production_headers" "native/services/femu_storage_production_rules.h" st_istarts st_charset st_media_mode st_plan st_is_replaced st_header_count
verify_kernel "femu_storage_xml_sizes" "native/services/femu_storage_xml_rules.h" sx_cells sx_field_end sx_grow sx_slots
verify_kernel "femu_storage_xml_decode" "native/services/femu_storage_xml_rules.h" sx_form_spaces sx_percent_step sx_decode sx_unhex sx_run_end
verify_kernel "femu_storage_xml_dates" "native/services/femu_storage_xml_rules.h" sx_wall_time sx_date_shape sx_expand_date sx_signed_time sx_expiry
verify_kernel "femu_storage_xml_fields" "native/services/femu_storage_xml_rules.h" sx_signature_missing sx_occurrence sx_header_mode sx_signature_fields
verify_kernel "femu_storage_config_path" "native/services/femu_storage_config_routes.h" sr_trim_end sr_has_prefix_segment sr_method sr_fallback sr_resource_tail
verify_kernel "femu_storage_config_route" "native/services/femu_storage_config_routes.h" sr_transfer sr_kind sr_target sr_names_bucket
verify_kernel "femu_storage_config_lists" "native/services/femu_storage_config_rules.h" sc_next_slot sc_list sc_name_match sc_array_status sc_max_age
verify_kernel "femu_storage_config_cors" "native/services/femu_storage_config_rules.h" sc_join_capacity sc_rule_mode sc_wanted_action sc_header_mode
verify_kernel "femu_storage_config_quote" "native/services/femu_storage_config_rules.h" sc_debug_piece sc_debug_key
verify_kernel "femu_storage_config_der" "native/services/femu_storage_config_encoding.h" sc_der_take sc_der_uint sc_strip sc_rsa_algorithm
verify_kernel "femu_storage_config_containers" "native/services/femu_storage_config_encoding.h" sc_key_fields sc_key_wrapper
verify_kernel "femu_storage_config_octets" "native/services/femu_storage_config_encoding.h" sc_exponent sc_key_from sc_starts sc_pem_data sc_padding_start
verify_kernel "femu_storage_config_files" "native/services/femu_storage_config_encoding.h" sc_account_name sc_key_error sc_errno_kind sc_file_limit
verify_kernel "femu_storage_config_buffers" "native/services/femu_storage_config_encoding.h" sc_b64url sc_wipe
verify_kernel "femu_storage_config_suffix" "native/services/femu_storage_config.h" sc_app_suffix
verify_kernel "femu_storage_inflate_plan" "native/services/femu_storage_inflate_plan.h" femu_storage_gzip_body femu_storage_inflate_limit femu_storage_inflate_room femu_storage_inflate_feed femu_storage_inflate_step
verify_kernel "femu_storage_bucket_place" "native/services/femu_storage_bucket_place.h" femu_storage_place_char femu_storage_place_word femu_storage_place_upper femu_storage_place_copy femu_storage_region_form femu_storage_location_type
verify_kernel "femu_storage_form_separators" "native/services/femu_storage_form_separators.h" form_trim_matches form_find form_find_delimiter
# svc3-c10
verify_kernel "femu_fs_timeline_policy" "native/services/femu_fs_timeline_policy.h" fs_timeline_now fs_timeline_rewound fs_note_request_time fs_restore_tick fs_restore_request_time
verify_kernel "femu_fs_path_policy" "native/services/femu_fs_path_policy.h" http_request_is_firestore
# svc4-c10
verify_kernel "femu_fs_listing_order" "native/services/femu_fs_listing_order.h" femu_fs_listing_order_slots femu_fs_listing_record_error
verify_kernel "femu_fs_query_debug" "native/services/femu_fs_query_debug.h" fs_rust_debug_escapes femu_fs_debug_codepoint femu_fs_debug_escape
verify_kernel "femu_fs_query_input" "native/services/femu_fs_query_input.h" femu_fs_qinput_name femu_fs_query_optional femu_fs_query_path femu_fs_query_limits femu_fs_query_integer femu_fs_query_value_error femu_fs_query_items femu_fs_query_enum femu_fs_query_fold_unary femu_fs_query_direction femu_fs_qinput_vector femu_fs_qinput_threshold femu_fs_query_collection femu_fs_query_filter femu_fs_query_aggregate femu_fs_query_body
verify_kernel "femu_fs_transcoder_rules" "native/services/femu_fs_transcoder_rules.h" femu_fs_tc_literal_size femu_fs_tc_echo_item femu_fs_tc_push_depth fs_tc_full femu_fs_tc_commit femu_fs_tc_diagnostic femu_fs_tc_group femu_fs_tc_join
verify_kernel "femu_fs_transcoder_shape" "native/services/femu_fs_transcoder_shape.h" femu_fs_tc_key femu_fs_tc_underlying femu_fs_tc_integer_source femu_fs_tc_integer_range femu_fs_tc_scalar femu_fs_tc_boolean_text femu_fs_tc_nonfinite_text femu_fs_tc_visit femu_fs_tc_unwrap femu_fs_tc_field femu_fs_tc_repetition fs_tc_kind_name
verify_kernel "femu_fs_transcoder_reply" "native/services/femu_fs_transcoder_reply.h" femu_fs_tc_response femu_fs_tc_unary femu_fs_tc_recheck femu_fs_tc_query_refusal femu_fs_tc_partition_refusal femu_fs_tc_parent femu_fs_tc_segment femu_fs_tc_normalize femu_fs_tc_cursor_error femu_fs_tc_foreign
verify_kernel "femu_fs_partition_request" "native/services/femu_fs_partition_request.h" fs_partition_precheck
verify_kernel "femu_fs_transcoder_path" "native/services/femu_fs_transcoder_path.h" fs_tc_push
verify_kernel "femu_fs_transcoder_time" "native/services/femu_fs_transcoder_time.h" fs_tc_timestamp_problem
verify_kernel "femu_fs_listing_names" "native/services/femu_fs_listing_names.h" fs_list_known_parameter
verify_kernel "femu_fs_listing_span" "native/services/femu_fs_listing_span.h" femu_fs_listing_span
verify_kernel "femu_fs_transcoder_echo" "native/services/femu_fs_transcoder_echo.h" fs_tc_bounded_puts
verify_kernel "femu_fs_query_null" "native/services/femu_fs_query_null.h" fs_jnull
# pipeline-c11
verify_kernel "femu_pipeline_plan_decisions" "native/services/femu_pipeline_plan_decisions.h" femu_plan_map_key femu_plan_order_shape femu_plan_direction femu_plan_order_problem femu_plan_sort femu_plan_inputs femu_plan_alias_kind femu_plan_width femu_plan_pop femu_plan_document_count femu_plan_order femu_plan_load
verify_kernel "femu_pipeline_result_decisions" "native/services/femu_pipeline_result_decisions.h" femu_result_budget femu_result_options femu_result_structure femu_result_skip femu_result_outer femu_result_database femu_result_local femu_result_selector femu_result_timed_error femu_result_failure femu_result_wrong_type femu_result_fields femu_result_document
verify_kernel "femu_pipeline_expr_decisions" "native/services/femu_pipeline_expr_decisions.h" femu_expr_fields femu_expr_stage femu_expr_projection femu_expr_key_error femu_expr_case femu_expr_regex femu_expr_regex_compiled femu_expr_grow
verify_kernel "femu_pipeline_math_decisions" "native/services/femu_pipeline_math_decisions.h" comparable femu_math_sum femu_math_division femu_math_zero
verify_kernel "femu_pipeline_time_decisions" "native/services/femu_pipeline_time_decisions.h" femu_time_zone femu_time_remainder femu_time_quarter femu_time_fraction femu_time_utc femu_time_arguments femu_time_scale
verify_kernel "femu_pipeline_value_decisions" "native/services/femu_pipeline_value_decisions.h" integer real boolean numeric string_value
verify_kernel "femu_pipeline_week_decisions" "native/services/femu_pipeline_week_decisions.h" week_start
verify_kernel "femu_pipeline_list_decisions" "native/services/femu_pipeline_list_decisions.h" femu_list_kind femu_list_edit femu_list_sample femu_list_rank
verify_kernel "femu_pipeline_round_decisions" "native/services/femu_pipeline_round_decisions.h" femu_float_format femu_float_exp femu_float_log femu_float_base femu_round_mode femu_round_unit femu_round_adjust
verify_kernel "femu_pipeline_signature_decisions" "native/services/femu_pipeline_signature_decisions.h" femu_signature_midpoint accepts
verify_kernel "femu_pipeline_text_decisions" "native/services/femu_pipeline_text_decisions.h" femu_text_match femu_text_next femu_text_default femu_text_trim femu_text_size
verify_kernel "femu_pipeline_arguments_decisions" "native/services/femu_pipeline_arguments_decisions.h" femu_args_parameter femu_args_null femu_args_concat femu_args_unit femu_args_direction femu_args_join femu_args_pair femu_args_float
verify_kernel "femu_pipeline_policy_decisions" "native/services/femu_pipeline_policy_decisions.h" femu_policy_issue femu_policy_literal femu_policy_constant femu_policy_width
verify_kernel "femu_pipeline_binary_decisions" "native/services/femu_pipeline_binary_decisions.h" femu_binary_index femu_binary_compare femu_binary_pattern femu_binary_id femu_binary_mixed
verify_kernel "femu_pipeline_evaluate_decisions" "native/services/femu_pipeline_evaluate_decisions.h" femu_eval_member femu_eval_constant femu_eval_map_key femu_eval_reference femu_eval_callback femu_eval_take
verify_kernel "femu_pipeline_logic_decisions" "native/services/femu_pipeline_logic_decisions.h" femu_logic_error femu_logic_operand femu_logic_finish femu_logic_result
verify_kernel "femu_pipeline_unary_decisions" "native/services/femu_pipeline_unary_decisions.h" femu_unary_reference femu_unary_seconds femu_unary_ascii
verify_kernel "femu_pipeline_seed" "native/services/femu_pipeline_seed_impl.h" femu_sample_seed femu_pipeline_expression_seed
verify_kernel "femu_pipeline_bucket_decisions" "native/services/femu_pipeline_bucket_decisions.h" femu_bucket_capacity femu_bucket_next
verify_kernel "femu_pipeline_group_decisions" "native/services/femu_pipeline_group_decisions.h" femu_group_projection femu_group_assign femu_group_initial femu_group_arity femu_group_item femu_group_unique femu_group_expand femu_group_scalar_stage femu_group_scalar_fits
verify_kernel "femu_pipeline_sample_decisions" "native/services/femu_pipeline_sample_decisions.h" femu_sample_count femu_sample_type femu_sample_value femu_sample_message femu_sample_candidate femu_sample_measure
verify_kernel "femu_pipeline_lexical_decisions" "native/services/femu_pipeline_lexical_decisions.h" femu_lexical_ideograph femu_query_word femu_query_alias
verify_kernel "femu_pipeline_match_decisions" "native/services/femu_pipeline_match_decisions.h" femu_match_ready femu_match_fail femu_match_span femu_match_record
verify_kernel "femu_pipeline_geo_decisions" "native/services/femu_pipeline_geo_decisions.h" femu_geo_radius femu_geo_operand femu_geo_leaf femu_geo_shape femu_geo_access femu_geo_match femu_geo_point
verify_kernel "femu_pipeline_query_decisions" "native/services/femu_pipeline_query_decisions.h" femu_query_index femu_query_score femu_query_clause femu_query_context femu_query_order femu_query_option femu_query_sort femu_query_newest
verify_kernel "femu_pipeline_render_decisions" "native/services/femu_pipeline_render_decisions.h" search_text_put femu_render_name femu_render_node
verify_kernel "femu_pipeline_dml" "native/services/femu_pipeline_dml.h" femu_dml_terminal femu_dml_target femu_dml_signature femu_dml_needs_transaction femu_dml_shape femu_dml_create_only femu_dml_fits femu_dml_id_type
verify_kernel "femu_fs_pipeline_dml_rules" "native/services/femu_fs_pipeline_dml_rules.h" femu_dml_problem femu_dml_named femu_array_unwrap femu_dml_masked femu_dml_reject femu_dml_diagnostic
verify_kernel "femu_pipeline_transform_decisions" "native/services/femu_pipeline_transform_decisions.h" femu_transform_append femu_transform_window femu_transform_start femu_transform_query femu_transform_where femu_transform_keep femu_transform_replace
# fsadmin-c11
verify_kernel "femu_fs_realtime" "native/services/femu_fs_realtime.h" femu_fs_realtime_number femu_fs_realtime_create femu_fs_realtime_admit
verify_kernel "femu_fs_catalog_clock" "native/services/femu_fs_admin_catalog_clock.h" fsa_add_ns femu_fs_catalog_elapsed femu_fs_catalog_ready femu_fs_catalog_mono femu_fs_catalog_earliest femu_fs_catalog_start
verify_kernel "femu_fs_catalog_ops" "native/services/femu_fs_admin_catalog_decide.h" femu_fs_catalog_next femu_fs_catalog_origin femu_fs_catalog_observe_op femu_fs_catalog_tail femu_fs_catalog_match_op femu_fs_catalog_op_lengths
verify_kernel "femu_fs_catalog_outputs" "native/services/femu_fs_admin_catalog_decide.h" femu_fs_catalog_echo_size femu_fs_catalog_prefix_size femu_fs_catalog_upper femu_fs_catalog_relative femu_fs_catalog_collect femu_fs_catalog_drop_batch femu_fs_catalog_def_header femu_fs_catalog_field_kind
verify_kernel "femu_fs_catalog_db" "native/services/femu_fs_admin_catalog_decide.h" femu_fs_catalog_access femu_fs_catalog_show_deleted femu_fs_catalog_create_fields femu_fs_catalog_create_options femu_fs_catalog_defaults femu_fs_catalog_mask_path femu_fs_catalog_patch femu_fs_catalog_probe_documents femu_fs_catalog_delete
verify_kernel "femu_fs_catalog_names" "native/services/femu_fs_admin_catalog_names.h" fsa_type_name fsa_edition_name fsa_concurrency_name fsa_reason femu_fs_catalog_http_status
verify_kernel "femu_fs_admin_index_view" "native/services/femu_fs_admin_indexes.h" femu_fs_admin_view_capacity femu_fs_admin_compact_index femu_fs_admin_withdrawal femu_fs_admin_runtime_index femu_fs_admin_configured_index femu_fs_admin_latest_index
verify_kernel "femu_fs_admin_index_input" "native/services/femu_fs_admin_indexes.h" femu_fs_admin_field_slots femu_fs_admin_query_scope femu_fs_admin_mode_conflict femu_fs_admin_field_mode fsa_mode_json
verify_kernel "femu_fs_admin_index_routes" "native/services/femu_fs_admin_indexes.h" femu_fs_admin_index_route femu_fs_admin_create_index femu_fs_admin_index_lookup
verify_kernel "femu_fs_admin_operations" "native/services/femu_fs_admin_operations.h" femu_fs_admin_op_route femu_fs_admin_op_visibility femu_fs_admin_op_split femu_fs_admin_op_filter femu_fs_admin_op_source femu_fs_admin_op_result femu_fs_admin_op_progress
verify_kernel "femu_fs_admin_snapshot" "native/services/femu_fs_admin_snapshot.h" femu_fs_admin_restored_rows
verify_kernel "femu_fs_admin_reply" "native/services/femu_fs_admin_reply.h" fsa_ok fsa_not_found_text
verify_kernel "femu_fs_admin_truth" "native/services/femu_fs_admin_reply.h" femu_fs_admin_truth
verify_kernel "femu_fs_admin_batch_alloc" "native/services/femu_fs_admin_batch.h" femu_fs_batch_bytes femu_fs_batch_append femu_fs_batch_bucket femu_fs_batch_join
verify_kernel "femu_fs_admin_batch_filters" "native/services/femu_fs_admin_batch.h" femu_fs_batch_filter femu_fs_batch_filter_item femu_fs_batch_scan femu_fs_batch_match femu_fs_batch_load
verify_kernel "femu_fs_admin_batch_limits" "native/services/femu_fs_admin_batch.h" femu_fs_batch_read_limit femu_fs_batch_read femu_fs_batch_document_room femu_fs_batch_publish
verify_kernel "femu_fs_admin_batch_time" "native/services/femu_fs_admin_batch_time.h" femu_fs_batch_minute_digit femu_fs_batch_snapshot_delay femu_fs_batch_export_micros
verify_kernel "femu_fs_admin_batch_status" "native/services/femu_fs_admin_batch_status.h" femu_fs_batch_admission femu_fs_batch_stage_error femu_fs_batch_stage_message
verify_kernel "femu_fs_admin_ttl" "native/services/femu_fs_admin_ttl.h" femu_fs_ttl_edit femu_fs_ttl_admit femu_fs_ttl_position femu_fs_sweep_remaining femu_fs_sweep_result
verify_kernel "femu_fs_admin_overlay" "native/services/femu_fs_admin_ttl.h" femu_fs_field_overlay femu_fs_field_latest femu_fs_field_storage
verify_kernel "femu_fs_admin_fields" "native/services/femu_fs_admin_fields.h" femu_fs_field_supported femu_fs_field_method femu_fs_field_unique femu_fs_field_resource femu_fs_field_mask femu_fs_field_target femu_fs_field_value
verify_kernel "femu_fs_admin_page" "native/services/femu_fs_admin_fields.h" femu_fs_field_filter femu_fs_field_token_digit femu_fs_field_page_end
verify_kernel "femu_fs_admin_routes" "native/services/femu_fs_admin_routes.h" femu_fs_admin_separator femu_fs_admin_action femu_fs_admin_route
verify_kernel "femu_fs_admin_http" "native/services/femu_fs_admin_routes.h" femu_fs_admin_access femu_fs_admin_database_method femu_fs_admin_location_count femu_fs_admin_text_reply
verify_kernel "femu_fs_admin_modes" "native/services/femu_fs_admin_modes.h" fsa_has_mode femu_fs_mode_insert femu_fs_mode_scope femu_fs_mode_value
verify_kernel "femu_fs_admin_config" "native/services/femu_fs_admin_config.h" femu_fs_config_field femu_fs_config_search femu_fs_config_vector femu_fs_config_override
verify_kernel "femu_fs_admin_config_limits" "native/services/femu_fs_admin_config.h" femu_fs_config_ttl_error femu_fs_config_truncated femu_fs_config_slot femu_fs_config_definition
verify_kernel "femu_fs_admin_uid" "native/services/femu_fs_admin_ids.h" fsa_next_uid
verify_kernel "femu_fs_admin_index_id" "native/services/femu_fs_admin_ids.h" fsa_encode_index_id
verify_kernel "femu_fs_admin_digest" "native/services/femu_fs_admin_ids.h" femu_fs_admin_digest_chunk
verify_kernel "femu_fs_admin_offset" "native/services/femu_fs_admin_field_input.h" femu_fs_admin_offset
verify_kernel "femu_fs_admin_inheritance" "native/services/femu_fs_admin_field_input.h" femu_fs_admin_mode_choice
verify_kernel "femu_fs_admin_shape" "native/services/femu_fs_admin_field_input.h" femu_fs_admin_index_field
# rtbrules-c11
verify_kernel "femu_rtbrules_file_1" "native/rtdb/femu_rtdb_rules_file_scan.h" femu_rtdb_file_trivia femu_rtdb_file_comment_end femu_rtdb_file_literal_byte femu_rtdb_file_literal_end femu_rtdb_file_word_status femu_rtdb_file_escape
verify_kernel "femu_rtbrules_file_2" "native/rtdb/femu_rtdb_rules_file_scan.h" femu_rtdb_file_unit_prefix femu_rtdb_file_unit_kind femu_rtdb_file_flat_column femu_rtdb_file_find_second femu_rtdb_file_root_key femu_rtdb_file_key_kind
verify_kernel "femu_rtbrules_index_1" "native/rtdb/femu_rtdb_rules_index_scan.h" femu_rtdb_file_next_item femu_rtdb_file_index_form femu_rtdb_file_separator femu_rtdb_file_duplicate femu_rtdb_file_enter femu_rtdb_file_scope
verify_kernel "femu_rtbrules_index_2" "native/rtdb/femu_rtdb_rules_index_scan.h" femu_rtdb_file_sibling femu_rtdb_file_slots femu_rtdb_file_next_slot femu_rtdb_file_seed femu_rtdb_file_pair_cap femu_rtdb_file_suffix_end
verify_kernel "femu_rtbrules_index_3" "native/rtdb/femu_rtdb_rules_index_scan.h" femu_rtdb_file_array_bytes femu_rtdb_file_search femu_rtdb_file_read_result femu_rtdb_file_check_result femu_rtdb_file_diagnostic_stop femu_rtdb_file_diag_group
verify_kernel "femu_rtbrules_index_4" "native/rtdb/femu_rtdb_rules_index_scan.h" femu_rtdb_file_detail_end femu_rtdb_file_detail_mode femu_rtdb_file_load_ready
verify_kernel "femu_rtbrules_parser_1" "native/rtdb/femu_rtdb_rules_parser_scan.h" femu_rtdb_parser_refusal femu_rtdb_parser_peek femu_rtdb_parser_punct femu_rtdb_parser_regex_next femu_rtdb_parser_attribute femu_rtdb_parser_property
verify_kernel "femu_rtbrules_parser_2" "native/rtdb/femu_rtdb_rules_parser_scan.h" femu_rtdb_parser_member femu_rtdb_parser_postfix femu_rtdb_parser_unary femu_rtdb_parser_binary femu_rtdb_parser_terminator femu_rtdb_parser_label
verify_kernel "femu_rtbrules_parser_3" "native/rtdb/femu_rtdb_rules_parser_scan.h" femu_rtdb_parser_attach femu_rtdb_parser_enter femu_rtdb_parser_child_depth femu_rtdb_parser_script femu_rtdb_parser_measured femu_rtdb_parser_result
verify_kernel "femu_rtbrules_parser_4" "native/rtdb/femu_rtdb_rules_parser_scan.h" update_operand_message starting_at femu_rtdb_parser_text_kind
verify_kernel "femu_rtbrules_lexer_1" "native/rtdb/femu_rtdb_rules_lexer_scan.h" femu_rtdb_lexer_pool_need femu_rtdb_lexer_utf8 femu_rtdb_lexer_split femu_rtdb_lexer_units femu_rtdb_lexer_bad_octal femu_rtdb_lexer_octal_step
verify_kernel "femu_rtbrules_lexer_2" "native/rtdb/femu_rtdb_rules_lexer_scan.h" femu_rtdb_lexer_string_step femu_rtdb_lexer_token femu_rtdb_lexer_name_step femu_rtdb_lexer_punct femu_rtdb_lexer_name_hex
verify_kernel "femu_rtbrules_shape_1" "native/rtdb/femu_rtdb_rules_shape_scan.h" femu_rtdb_shape_atom femu_rtdb_shape_follow femu_rtdb_shape_body femu_rtdb_shape_slots femu_rtdb_shape_step femu_rtdb_shape_flag
verify_kernel "femu_rtbrules_access_1" "native/rtdb/femu_rtdb_rules_access_scan.h" node_at_index femu_rtdb_access_path femu_rtdb_access_parent femu_rtdb_access_info femu_rtdb_access_join femu_rtdb_access_priority
verify_kernel "femu_rtbrules_access_2" "native/rtdb/femu_rtdb_rules_access_scan.h" femu_rtdb_access_value femu_rtdb_access_type femu_rtdb_access_key_capacity femu_rtdb_access_surrogate
verify_kernel "femu_rtbrules_transforms_1" "native/rtdb/femu_rtdb_rules_transforms_scan.h" femu_rtdb_transform_unit_slots femu_rtdb_transform_fits femu_rtdb_transform_size femu_rtdb_transform_room femu_rtdb_transform_pieces femu_rtdb_transform_starts
verify_kernel "femu_rtbrules_transforms_2" "native/rtdb/femu_rtdb_rules_transforms_scan.h" femu_rtdb_transform_bytes_edge femu_rtdb_transform_units_edge femu_rtdb_transform_strict_escape femu_rtdb_transform_emulator femu_rtdb_transform_posix femu_rtdb_transform_url_width
verify_kernel "femu_rtbrules_transforms_3" "native/rtdb/femu_rtdb_rules_transforms_scan.h" femu_rtdb_transform_url_byte
verify_kernel "femu_rtbrules_values_1" "native/rtdb/femu_rtdb_rules_values_scan.h" femu_rtdb_value_json femu_rtdb_value_auth femu_rtdb_value_leaf femu_rtdb_value_children femu_rtdb_value_stack femu_rtdb_value_cost
verify_kernel "femu_rtbrules_values_2" "native/rtdb/femu_rtdb_rules_values_scan.h" femu_rtdb_value_item femu_rtdb_value_order femu_rtdb_value_relation femu_rtdb_value_add femu_rtdb_value_key femu_rtdb_value_split
verify_kernel "femu_rtbrules_flow_1" "native/rtdb/femu_rtdb_rules_flow_scan.h" femu_rtdb_flow_loaded femu_rtdb_flow_bindings femu_rtdb_flow_bind femu_rtdb_flow_cascade femu_rtdb_flow_descendants femu_rtdb_flow_validation
verify_kernel "femu_rtbrules_flow_2" "native/rtdb/femu_rtdb_rules_flow_scan.h" femu_rtdb_flow_items femu_rtdb_flow_observed_unit femu_rtdb_flow_charge femu_rtdb_flow_entry femu_rtdb_flow_commit
verify_kernel "femu_rtbrules_match_1" "native/rtdb/femu_rtdb_rules_match_scan.h" femu_rtdb_match_bytes_step femu_rtdb_match_bytes_table search_bytes femu_rtdb_match_units_step femu_rtdb_match_units_table search_units
verify_kernel "femu_rtbrules_location_1" "native/rtdb/femu_rtdb_rules_location_scan.h" femu_rtdb_location_priority valid_location
verify_kernel "femu_rtbrules_attempt_1" "native/rtdb/femu_rtdb_rules_attempt_scan.h" alloc_allowed
verify_kernel "femu_rtbrules_space" "native/rtdb/femu_rtdb_rules_parse.c" skip_space
verify_kernel "femu_rtbrules_rhino" "native/rtdb/femu_rtdb_rules_parse.c" rhino_end
verify_kernel "femu_rtbrules_decisions_1" "native/rtdb/femu_rtdb_rules_decisions_scan.h" femu_rtdb_decision_default femu_rtdb_decision_order femu_rtdb_decision_bound femu_rtdb_decision_limit femu_rtdb_decision_snapshot femu_rtdb_decision_identity
verify_kernel "femu_rtbrules_decisions_2" "native/rtdb/femu_rtdb_rules_decisions_scan.h" femu_rtdb_decision_callable femu_rtdb_decision_chain femu_rtdb_decision_grants
verify_kernel "femu_rtbrules_datum_1" "native/rtdb/femu_rtdb_rules_datum_scan.h" node_text
# rtbrest-c11
verify_kernel "femu_rtdb_server_tokens" "native/rtdb/femu_rtdb_server_profile.h" port_has_accounts port_mock_fallback
verify_kernel "femu_rtdb_zr_server_profile_0" "native/rtdb/femu_rtdb_server_profile.h" port_scope_selected port_delete_suffix port_profile port_token_capacity port_token_result port_copy_name
verify_kernel "femu_rtdb_zr_server_stream_0" "native/rtdb/femu_rtdb_server_stream.h" port_set_action port_child_action port_stream_action port_patch_effect port_member_slot port_patch_update
verify_kernel "femu_rtdb_zr_server_stream_1" "native/rtdb/femu_rtdb_server_stream.h" port_patch_route port_observers
verify_kernel "femu_rtdb_zr_server_dispatch_0" "native/rtdb/femu_rtdb_server_dispatch.h" port_begin_finish port_drain_action port_message_action port_upgrade port_route port_take_header
verify_kernel "femu_rtdb_zr_server_dispatch_1" "native/rtdb/femu_rtdb_server_dispatch.h" port_subscription_serial port_initial
verify_kernel "femu_rtdb_zr_ws_wire_0" "native/rtdb/femu_rtdb_ws_wire.h" ws_wire_characters ws_wire_frames ws_wire_split ws_wire_fragment ws_wire_json ws_wire_push
verify_kernel "femu_rtdb_zr_ws_params_0" "native/rtdb/femu_rtdb_ws_params.h" ws_param_bound ws_param_key ws_param_order ws_param_limit ws_param_view ws_param_result
verify_kernel "femu_rtdb_zr_ws_params_1" "native/rtdb/femu_rtdb_ws_params.h" ws_param_cancel
verify_kernel "femu_rtdb_zr_ws_listen_0" "native/rtdb/femu_rtdb_ws_listen.h" ws_listen_tag ws_listen_query ws_listen_index ws_listen_initial ws_listen_hashed ws_listen_holds ws_listen_matches
verify_kernel "femu_rtdb_zr_ws_window_plan_0" "native/rtdb/femu_rtdb_ws_window_plan.h" ws_window_size ws_window_keep ws_window_add ws_window_complete ws_window_peer ws_window_member
verify_kernel "femu_rtdb_zr_ws_window_plan_1" "native/rtdb/femu_rtdb_ws_window_plan.h" ws_window_delete ws_window_single
verify_kernel "femu_rtdb_zr_ws_notify_plan_0" "native/rtdb/femu_rtdb_ws_notify_plan.h" ws_write_depth ws_notify_refresh ws_notify_change ws_notify_group ws_notify_target ws_notify_kind
verify_kernel "femu_rtdb_zr_ws_write_plan_0" "native/rtdb/femu_rtdb_ws_write_plan.h" ws_write_lookup ws_write_reply ws_patch_key ws_edit_plan ws_edit_member ws_edit_shape
verify_kernel "femu_rtdb_zr_ws_write_plan_1" "native/rtdb/femu_rtdb_ws_write_plan.h" ws_clean_append ws_vanish_step ws_write_operation ws_write_path_issue ws_overlap_capacity ws_write_validation
verify_kernel "femu_rtdb_zr_ws_write_plan_2" "native/rtdb/femu_rtdb_ws_write_plan.h" ws_write_cleanup
verify_kernel "femu_rtdb_zr_ws_request_plan_0" "native/rtdb/femu_rtdb_ws_request_plan.h" ws_admin_role ws_auth_result ws_auth_expiry ws_app_payload ws_app_header ws_request_header
verify_kernel "femu_rtdb_zr_ws_request_plan_1" "native/rtdb/femu_rtdb_ws_request_plan.h" ws_request_stats ws_request_operation ws_request_path
verify_kernel "femu_rtdb_zr_ws_pending_plan_0" "native/rtdb/femu_rtdb_ws_pending_plan.h" ws_pending_sum ws_pending_member ws_pending_tables ws_pending_output ws_pending_bytes
# authcfg-c11
verify_kernel "femu_authcfg_mask" "native/services/femu_authcfg_mask.h" femu_authcfg_mask_byte femu_authcfg_mask_path femu_authcfg_mask_insert
verify_kernel "femu_authcfg_schema" "native/services/femu_authcfg_schema.h" femu_authcfg_path_step femu_authcfg_message_field femu_authcfg_trigger_key femu_authcfg_trigger_fields
verify_kernel "femu_authcfg_member_rules" "native/services/femu_authcfg_member_rules.h" femu_authcfg_member_source femu_authcfg_member_leaf femu_authcfg_phone_defaults
verify_kernel "femu_authcfg_member_text" "native/services/femu_authcfg_member_text.h" femu_authcfg_initial_text
verify_kernel "femu_authcfg_validation" "native/services/femu_authcfg_validation.h" femu_authcfg_domain_problem femu_authcfg_managed_rule femu_authcfg_recaptcha_problem
verify_kernel "femu_authcfg_mask_member" "native/services/femu_authcfg_mask_member.h" femu_authcfg_mask_member
verify_kernel "femu_authcfg_signin" "native/services/femu_authcfg_signin.h" cfg_strict femu_authcfg_signin_edit femu_authcfg_providers femu_authcfg_emulator_members
verify_kernel "femu_authcfg_seeds" "native/services/femu_authcfg_seeds.h" femu_authcfg_seed_tenant femu_authcfg_permission_values femu_authcfg_seed_providers femu_authcfg_seed_options
verify_kernel "femu_authcfg_import" "native/services/femu_authcfg_import.h" femu_authcfg_permission_slot femu_authcfg_export_field femu_authcfg_import_flags femu_authcfg_import_plan
verify_kernel "femu_authcfg_session" "native/services/femu_authcfg_session.h" femu_authcfg_copy_index femu_authcfg_session_privacy femu_authcfg_seed_work femu_authcfg_session_document femu_authcfg_document_source
verify_kernel "femu_authcfg_metadata" "native/services/femu_authcfg_metadata.h" femu_authcfg_metadata_mask femu_authcfg_written_options femu_authcfg_restore_members
verify_kernel "femu_authcfg_tenant_write" "native/services/femu_authcfg_tenant_write.h" femu_authcfg_tenant_mode femu_authcfg_implicit_field femu_authcfg_tenant_touch femu_authcfg_tenant_checks femu_authcfg_tenant_edit
verify_kernel "femu_authcfg_tenant_seed" "native/services/femu_authcfg_tenant_seed.h" femu_authcfg_tenant_rows femu_authcfg_tenant_precision
verify_kernel "femu_authcfg_tenant_text" "native/services/femu_authcfg_tenant_text.h" femu_authcfg_tenant_marker femu_authcfg_tenant_entry_error femu_authcfg_tenant_switch femu_authcfg_privacy_text
verify_kernel "femu_authcfg_tenant_view" "native/services/femu_authcfg_tenant_view.h" femu_authcfg_tenant_privacy femu_authcfg_parent_privacy femu_authcfg_tenant_policy femu_authcfg_tenant_members
verify_kernel "femu_authcfg_project_patch" "native/services/femu_authcfg_project_patch.h" femu_authcfg_mfa_target femu_authcfg_region_end femu_authcfg_target_part femu_authcfg_project_switch femu_authcfg_client_permissions femu_authcfg_after_write
verify_kernel "femu_authcfg_admin_guard" "native/services/femu_authcfg_admin_guard.h" femu_authcfg_method femu_authcfg_admin_action femu_authcfg_admin_status femu_authcfg_emulator_flags
verify_kernel "femu_authcfg_client_read" "native/services/femu_authcfg_client_read.h" femu_authcfg_emulator_route femu_authcfg_client_domains femu_authcfg_recaptcha_query
verify_kernel "femu_authcfg_client_text" "native/services/femu_authcfg_client_text.h" femu_authcfg_enforcement_key femu_authcfg_provider_name
verify_kernel "femu_authcfg_reply" "native/services/femu_authcfg_reply.h" femu_authcfg_reply_capacity
verify_kernel "femu_authcfg_project_text" "native/services/femu_authcfg_project_text.h" femu_authcfg_stored_member femu_authcfg_implicit_name femu_authcfg_template_name femu_authcfg_phone_key
verify_kernel "femu_authcfg_notification" "native/services/femu_authcfg_notification.h" femu_authcfg_translation femu_authcfg_member_view
verify_kernel "femu_authcfg_projection" "native/services/femu_authcfg_projection.h" femu_authcfg_implicit_path femu_authcfg_policy_view femu_authcfg_option_list
verify_kernel "femu_authcfg_keypad" "native/services/femu_authcfg_keypad.h" femu_authcfg_keypad_byte femu_authcfg_keypad
verify_kernel "femu_authcfg_ac_ids" "native/services/femu_authcfg_ac_ids.h" femu_authcfg_ac_registration_id_ok femu_authcfg_ac_source_id_ok femu_authcfg_ac_same_app femu_authcfg_ac_copy_id
verify_kernel "femu_authcfg_ac_number" "native/services/femu_authcfg_ac_number.h" femu_authcfg_ac_digits femu_authcfg_ac_project_number femu_authcfg_ac_delimiter femu_authcfg_ac_segments
verify_kernel "femu_authcfg_ac_storage" "native/services/femu_authcfg_ac_storage.h" femu_authcfg_ac_extent femu_authcfg_ac_capacity femu_authcfg_ac_digest_offset femu_authcfg_ac_diagnostic_part
verify_kernel "femu_authcfg_ac_registration" "native/services/femu_authcfg_ac_registration.h" femu_authcfg_ac_registration femu_authcfg_ac_prepared femu_authcfg_ac_owner
verify_kernel "femu_authcfg_ac_register_text" "native/services/femu_authcfg_ac_register_text.h" femu_authcfg_ac_registration_error femu_authcfg_ac_binding_error
verify_kernel "femu_authcfg_ac_selection" "native/services/femu_authcfg_ac_selection.h" femu_authcfg_ac_modes femu_authcfg_ac_selection femu_authcfg_ac_selected_mode
verify_kernel "femu_authcfg_ac_fields" "native/services/femu_authcfg_ac_fields.h" femu_database_mode femu_authcfg_ac_service_slot femu_authcfg_ac_service_mode femu_authcfg_ac_setting
verify_kernel "femu_authcfg_ac_field_text" "native/services/femu_authcfg_ac_field_text.h" femu_authcfg_ac_field_error
verify_kernel "femu_authcfg_ac_config" "native/services/femu_authcfg_ac_config.h" femu_authcfg_ac_root femu_authcfg_ac_app_field femu_authcfg_ac_section
verify_kernel "femu_authcfg_ac_errors" "native/services/femu_authcfg_ac_errors.h" femu_authcfg_ac_row_error femu_authcfg_ac_view_error
verify_kernel "femu_authcfg_ac_capture" "native/services/femu_authcfg_ac_capture.h" femu_authcfg_ac_capture_action femu_authcfg_ac_copy_size femu_authcfg_ac_capture_step
verify_kernel "femu_authcfg_ac_restore" "native/services/femu_authcfg_ac_restore.h" femu_authcfg_ac_restore_match femu_authcfg_ac_snapshot_charge
verify_kernel "femu_authcfg_ac_epoch" "native/services/femu_authcfg_ac_epoch.h" ac_install_project_epoch
verify_kernel "femu_authcfg_ac_compact" "native/services/femu_authcfg_ac_compact.h" femu_authcfg_ac_removal femu_authcfg_ac_reset_next femu_authcfg_ac_reset_task
verify_kernel "femu_authcfg_ac_observation" "native/services/femu_authcfg_ac_observation.h" femu_authcfg_ac_lru femu_authcfg_ac_ring_at femu_authcfg_ac_ring_append femu_authcfg_ac_app_label
verify_kernel "femu_authcfg_ac_counter" "native/services/femu_authcfg_ac_counter.h" ac_counter_find
verify_kernel "femu_authcfg_ac_order" "native/services/femu_authcfg_ac_order.h" femu_authcfg_ac_label_order femu_authcfg_ac_counter_order
verify_kernel "femu_authcfg_ac_decimal" "native/services/femu_authcfg_ac_decimal.h" ac_put_u64
verify_kernel "femu_authcfg_ac_admission" "native/services/femu_authcfg_ac_admission.h" femu_authcfg_ac_header_check femu_authcfg_ac_admission
verify_kernel "femu_authcfg_ac_auth_route" "native/services/femu_authcfg_ac_auth_route.h" femu_authcfg_ac_auth_word femu_authcfg_ac_auth_gate
verify_kernel "femu_authcfg_ac_http_fields" "native/services/femu_authcfg_ac_http_fields.h" femu_authcfg_ac_header_step femu_authcfg_ac_error_fields
verify_kernel "femu_authcfg_ac_gate_text" "native/services/femu_authcfg_ac_gate_text.h" femu_authcfg_ac_rest_label femu_authcfg_ac_public_reason femu_authcfg_ac_denial_text
verify_kernel "femu_authcfg_ac_loopback" "native/services/femu_authcfg_ac_loopback.h" femu_authcfg_ac_ipv6_group_end femu_authcfg_ac_ipv6_group_val femu_authcfg_ac_ipv6_expand_loopback femu_authcfg_ac_authority_split femu_authcfg_ac_auth_scheme_firebase
verify_kernel "femu_authcfg_ac_storage_gate" "native/services/femu_authcfg_ac_storage_gate.h" femu_authcfg_ac_browser_evidence_hit femu_authcfg_ac_storage_server_shape femu_authcfg_ac_storage_http1_bypass femu_authcfg_ac_capability_auth_len femu_authcfg_ac_b64_digit femu_authcfg_ac_capability_check femu_authcfg_ac_storage_req_bypass femu_authcfg_ac_storage_should_bind femu_authcfg_ac_storage_may_continue
verify_kernel "femu_authcfg_ac_jwt" "native/services/femu_authcfg_ac_jwt.h" femu_authcfg_ac_jwt_dots femu_authcfg_ac_jwt_header_check femu_authcfg_ac_jwt_time_check femu_authcfg_ac_jwt_issuer_check femu_authcfg_ac_jwt_app_check femu_authcfg_ac_concat_eq
verify_kernel "femu_authcfg_ac_admin" "native/services/femu_authcfg_ac_admin.h" femu_authcfg_ac_admin_verify_precheck femu_authcfg_ac_admin_frame_check
verify_kernel "femu_authcfg_ac_key" "native/services/femu_authcfg_ac_key.h" femu_authcfg_ac_prewarm_action femu_authcfg_ac_ensure_key_action femu_authcfg_ac_sign_buf_cap femu_authcfg_ac_synthetic_project_num femu_authcfg_ac_digest_slot_kind
verify_kernel "femu_authcfg_ac_route" "native/services/femu_authcfg_ac_route.h" femu_authcfg_ac_last_colon femu_authcfg_ac_route_prefix femu_authcfg_ac_parse_emulator_route femu_authcfg_ac_parse_v1_route
verify_kernel "femu_authcfg_ac_endpoints" "native/services/femu_authcfg_ac_endpoints.h" femu_authcfg_ac_exchange_key_ok femu_authcfg_ac_exchange_field_check femu_authcfg_ac_exchange_outcome femu_authcfg_ac_consume femu_authcfg_ac_replay_valid femu_authcfg_ac_jwks_action femu_authcfg_ac_create_key_kind femu_authcfg_ac_create_mode femu_authcfg_ac_uuidv4_stamp femu_authcfg_ac_token_capacity_ok femu_authcfg_ac_debug_tokens_method femu_authcfg_ac_unknown_msg_len
# rtbdata-c12
verify_kernel "femu_rtbdata_write_phase" "native/rtdb/femu_rtbdata_write.h" rtbdata_write_next rtbdata_ancestor_action rtbdata_prune_next
verify_kernel "femu_rtbdata_write_error" "native/rtdb/femu_rtbdata_write.h" rtbdata_write_component rtbdata_oversize_child rtbdata_unstored_write
verify_kernel "femu_rtbdata_build_path" "native/rtdb/femu_rtbdata_build.h" rtbdata_child_bytes rtbdata_child_done rtbdata_build_kind
verify_kernel "femu_rtbdata_build_leaf" "native/rtdb/femu_rtbdata_build.h" member_priority rtbdata_leaf_type rtbdata_value_action
verify_kernel "femu_rtbdata_tree_keys" "native/rtdb/femu_rtdb_tree.c" rtbdata_tree_encode_key key_push
verify_kernel "femu_rtbdata_range" "native/rtdb/femu_rtbdata_range.h" rtbdata_range_limit rtbdata_range_resume rtbdata_range_rebase rtbdata_walk_segment
verify_kernel "femu_rtbdata_charge" "native/rtdb/femu_rtdb_tree.c" rtbdata_retain_node rtbdata_retain_child rtbdata_deepest_child
verify_kernel "femu_rtbdata_literal" "native/rtdb/femu_rtbdata_literal.h" expect rtbdata_string_step
verify_kernel "femu_rtbdata_escape" "native/rtdb/femu_rtbdata_literal.h" read_escape rtbdata_string_append
verify_kernel "femu_rtbdata_mantissa" "native/rtdb/femu_rtbdata_decimal.h" rtbdata_digit_end rtbdata_decimal_digits rtbdata_decimal_trim
verify_kernel "femu_rtbdata_exponent" "native/rtdb/femu_rtbdata_decimal.h" rtbdata_read_exponent rtbdata_java_exponent
verify_kernel "femu_rtbdata_format" "native/rtdb/femu_rtbdata_format.h" rtbdata_format_reserve rtbdata_format_next rtbdata_number_hex
verify_kernel "femu_rtbdata_compact" "native/rtdb/femu_rtbdata_compact.h" rtbdata_compact_last rtbdata_compact_name rtbdata_insert_shift
verify_kernel "femu_rtbdata_integer" "native/rtdb/femu_rtbdata_integer.h" rtbdata_integer_magnitude rtbdata_integer_text
verify_kernel "femu_rtbdata_spacing" "native/rtdb/femu_rtbdata_spacing.h" rtbdata_escape_end rtbdata_indent_chunk rtbdata_member_colon rtbdata_object_tail
verify_kernel "femu_rtbdata_position" "native/rtdb/femu_rtbdata_position.h" position
verify_kernel "femu_rtbdata_text_init" "native/rtdb/femu_rtdb_hash.c" text_init
verify_kernel "femu_rtbdata_scalar" "native/rtdb/femu_rtbdata_scalar.h" rtbdata_priority_leaf rtbdata_leaf_json
# ui-c12
verify_kernel "femu_ui_asset_scan" "native/ui/femu_ui_asset_scan.h" femu_ui_relative_offset femu_ui_dot_pair femu_ui_file_only
verify_kernel "femu_ui_asset_path" "native/ui/femu_ui_assets.c" femu_ui_is_index femu_ui_is_marker femu_ui_path_classify
verify_kernel "femu_ui_asset_type" "native/ui/femu_ui_asset_type.h" femu_ui_extension_start femu_ui_extension_type femu_ui_asset_cache_header
verify_kernel "femu_ui_asset_render" "native/ui/femu_ui_asset_render.h" femu_ui_inflate_fits femu_ui_inflate_complete femu_ui_index_length femu_ui_config_escapes femu_ui_script_offset femu_ui_append_section
verify_kernel "femu_ui_request" "native/ui/femu_ui_request.h" femu_ui_output_size femu_ui_query_field femu_ui_literal_end
verify_kernel "femu_ui_capacity" "native/ui/femu_ui_capacity.h" femu_ui_receive_capacity femu_ui_config_capacity femu_ui_service_capacity femu_ui_decode_capacity
verify_kernel "femu_ui_fields" "native/ui/femu_ui_fields.h" femu_ui_alert_text femu_ui_bearer_text femu_ui_database_path femu_ui_escapes_valid femu_ui_reason_text
verify_kernel "femu_ui_dispatch" "native/ui/femu_ui_dispatch.h" femu_ui_functions_status femu_ui_resource_method femu_ui_resource_action femu_ui_nested_listing femu_ui_appcheck_size
verify_kernel "femu_ui_encoding" "native/ui/femu_ui_encoding.h" femu_ui_sextet femu_ui_method_letter femu_ui_uri_width
verify_kernel "femu_ui_delivery" "native/ui/femu_ui_delivery.h" femu_ui_answer_route femu_ui_relay_mode femu_ui_transport_error femu_ui_send_result femu_ui_receive_result femu_ui_payload_mode femu_ui_response_field
verify_kernel "femu_ui_routing" "native/ui/femu_ui_routing.h" femu_ui_page_route femu_ui_service_prefix femu_ui_data_prefix femu_ui_admin_prefix femu_ui_functions_route femu_ui_appcheck_route femu_ui_storage_route femu_ui_auth_route
verify_kernel "femu_ui_admission" "native/ui/femu_ui_admission.h" femu_ui_json_policy femu_ui_body_source femu_ui_invoke_field femu_ui_trigger_status femu_ui_access_policy femu_ui_target_policy femu_ui_stream_policy
verify_kernel "femu_ui_database" "native/ui/femu_ui_database.h" femu_ui_database_action femu_ui_database_target femu_ui_discovery_route femu_ui_discovery_reply femu_ui_parameter_policy femu_ui_service_status
verify_kernel "femu_ui_spans" "native/ui/femu_ui_spans.h" femu_ui_name_slots femu_ui_alert_size femu_ui_action_size femu_ui_milliseconds femu_ui_residual_bits femu_ui_compact_end
verify_kernel "femu_ui_wire" "native/ui/femu_ui_wire.h" femu_ui_chunk_next femu_ui_same_field femu_ui_project_present femu_ui_status_prefix
verify_kernel "femu_ui_response" "native/ui/femu_ui_response.h" femu_ui_response_end femu_ui_value_start femu_ui_status_code femu_ui_decimal_step
verify_kernel "femu_ui_chunk" "native/ui/femu_ui_chunk.h" femu_ui_line_end femu_ui_chunk_digits_end femu_ui_chunk_digit femu_ui_chunk_fits
verify_kernel "femu_ui_forward" "native/ui/femu_ui_forward.h" femu_ui_forward_valid
verify_kernel "femu_ui_http_rules" "native/ui/femu_ui_http_rules.h" femu_ui_final_status femu_ui_decimal_byte femu_ui_control_octet femu_ui_length_width femu_ui_no_payload femu_ui_copy_type femu_ui_header_room femu_ui_ows femu_ui_bad_separator femu_ui_token_room
verify_kernel "femu_ui_route_rules" "native/ui/femu_ui_route_rules.h" femu_ui_session_route femu_ui_database_route femu_ui_runner_framing femu_ui_service_relay femu_ui_console_oversize femu_ui_expired femu_ui_matching_conn femu_ui_poll_pending femu_ui_heartbeat_due femu_ui_resync_due
verify_kernel "femu_ui_output_rules" "native/ui/femu_ui_output_rules.h" femu_ui_skip_append femu_ui_needs_growth femu_ui_session_before femu_ui_query_full femu_ui_query_candidate femu_ui_inline_truncated femu_ui_alert_length femu_ui_bad_method_width femu_ui_add_json_type femu_ui_invoke_oversize
verify_kernel "femu_ui_request_rules" "native/ui/femu_ui_request_rules.h" femu_ui_token_width femu_ui_json_oversize femu_ui_root_overflow femu_ui_app_filter femu_ui_list_arguments femu_ui_unexpected_body femu_ui_empty_operand femu_ui_cors_width femu_ui_origin_duplicate femu_ui_mint_has_id
# tail-c12
verify_kernel "femu_tail_json_value" "native/services/femu_tail_json_value.h" femu_tail_value_tag_kind femu_tail_effective_key_step femu_tail_vector_sentinel_shape femu_tail_json_int_problem femu_tail_json_ref_defer_action femu_tail_json_ts_leap_action femu_tail_json_double_problem_action femu_tail_json_container_dispatch femu_tail_json_vector_unwrap femu_tail_json_child_depth femu_tail_typed_bytes_dispatch femu_tail_typed_bytes_items_ok femu_tail_typed_bytes_alloc_size femu_tail_json_decode_array_check femu_tail_json_decode_vector_elem femu_tail_json_decode_vector_alloc femu_tail_json_decode_double_mode femu_tail_pipeline_literal_result femu_tail_plain_json_dispatch
verify_kernel "femu_tail_sbuf_qparam" "native/services/femu_tail_sbuf_qparam.h" femu_tail_sbuf_init_cap femu_tail_sbuf_arena_dup_bytes femu_tail_qparam_value_slice femu_tail_qparam_loop_action femu_tail_qparam_lookup_step femu_tail_varint_wire_len femu_tail_tag_len_header_bytes femu_tail_fmt_alloc_bytes femu_tail_write_json_kind_dispatch femu_tail_write_json_vector_sep femu_tail_sbuf_put_json_result femu_tail_percent_encode_step
verify_kernel "femu_tail_paths_ttl" "native/services/femu_tail_paths_ttl.h" femu_tail_field_seg_action femu_tail_split_scratch_room femu_tail_split_loop_guard femu_tail_lookup_node_action femu_tail_ttl_field_ready femu_tail_ttl_sweep_step femu_tail_ttl_batch_action femu_tail_map_set_guard femu_tail_map_child_outcome femu_tail_projection_write_action femu_tail_timestamp_micros_split femu_tail_stored_container_alloc femu_tail_cut_micros_action femu_tail_scalar_charge_length femu_tail_doc_size_exceeded femu_tail_doc_name_charge_bounds femu_tail_cmp_key_sign
verify_kernel "femu_tail_pb_codec" "native/services/femu_tail_pb_codec.h" femu_tail_tree_node_dispatch femu_tail_tree_map_key_index femu_tail_tree_span_len femu_tail_tree_close_action femu_tail_tree_child_prefix femu_tail_pb_ts_active_lens femu_tail_pb_raw_container_kind femu_tail_pb_value_encode_kind femu_tail_pb_vector_items_bytes femu_tail_pb_doc_limit_u32 femu_tail_pb_delim_span femu_tail_pb_entry_decode_status femu_tail_pb_decode_detail_action femu_tail_pb_stored_magic femu_tail_pb_doc_ts_emit femu_tail_pb_roundtrip_step
verify_kernel "femu_tail_validation" "native/services/femu_tail_validation.h" femu_tail_write_vector_issue_kind femu_tail_map_key_refusal_action femu_tail_doc_name_seg_advance femu_tail_doc_name_coll_too_long femu_tail_prop_chain_push femu_tail_prop_sep_action femu_tail_prop_copy_advance femu_tail_value_refusal_precheck femu_tail_value_refusal_ts_range femu_tail_value_refusal_kind_step femu_tail_prop_child_bytes femu_tail_fields_refused_phase femu_tail_charge_gate femu_tail_charge_outcome femu_tail_precond_refusal_route femu_tail_error_detail_mode
# fsindex-c12
verify_kernel "femu_fsi_index_text" "native/services/femu_fsi_index_text.h" fsi_is_name_cstr femu_fsi_name_capacity femu_fsi_blob_next
verify_kernel "femu_fsi_display" "native/services/femu_fsi_display.h" femu_fsi_command_mode femu_fsi_console_mode femu_fsi_property_step femu_fsi_property_tail femu_fsi_summary_count
verify_kernel "femu_fsi_billing" "native/services/femu_fsi_billing.h" fsu_stored_bytes fsu_add
verify_kernel "femu_fsi_fee_rules" "native/services/femu_fsi_fee_rules.h" femu_fsi_scope femu_fsi_descend femu_fsi_charge_action femu_fsi_canonical_step femu_fsi_parent_offsets femu_fsi_refusal_capacity femu_fsi_answer_result
verify_kernel "femu_fsi_catalog_steps" "native/services/femu_fsi_catalog_steps.h" femu_fsi_key_order femu_fsi_filter_result femu_fsi_stable_slot femu_fsi_touch femu_fsi_prefix_field femu_fsi_answers_scope femu_fsi_prefix_covers femu_fsi_carrier_swapped femu_fsi_single_tail femu_fsi_catalog_mode
verify_kernel "femu_fsi_plan_buffers" "native/services/femu_fsi_plan_buffers.h" femu_fsi_terms femu_fsi_rotated femu_fsi_vector_choice femu_fsi_plan_slots femu_fsi_missing_step
verify_kernel "femu_fsi_text_end" "native/services/femu_fsi_text_end.h" femu_fsi_text_length femu_fsi_text_equal
verify_kernel "femu_fsi_extra_steps" "native/services/femu_fsi_extra_steps.h" femu_fsi_delete_charge_verdict femu_fsi_usage_finish_verdict femu_fsi_composite_step femu_fsi_plan_outcome femu_fsi_flatten_cap
# promote-c13
verify_kernel "femu_stream_queue" "native/io/femu_stream_queue.h" femu_stream_queue_tick
verify_kernel "femu_pwhash_promote" "native/crypto/femu_pwhash.c" pw_argon2_index_alpha
verify_kernel "femu_ps_error_promote" "native/pubsub/femu_ps_error.c" femu_ps_error_init femu_ps_buf_init
verify_kernel "femu_ps_pusher_promote" "native/pubsub/femu_ps_pusher.c" femu_ps_pusher_active femu_ps_pusher_take_rescan
verify_kernel "femu_ps_stream_promote" "native/pubsub/femu_ps_stream.c" femu_ps_stream_opened
verify_kernel "femu_ps_delivery_promote" "native/pubsub/femu_ps_delivery.c" femu_ps_broker_init femu_ps_broker_reset femu_ps_sub_entry_count femu_ps_sub_outstanding_count femu_ps_sub_push_minimum femu_ps_sub_retained_bytes femu_ps_sub_set_push_minimum is_push entry_deliverable replay_entry ack_slot
verify_kernel "femu_ps_registry_promote" "native/pubsub/femu_ps_registry.c" femu_ps_registry_topic_count femu_ps_registry_subscription_count femu_ps_registry_snapshot_count femu_ps_snapshot_retained_bytes femu_ps_subscription_resolved_retention is_push
verify_kernel "femu_ps_registry_extra" "native/pubsub/femu_ps_registry.c" femu_ps_scope_snapshot_retained_bytes sub_ref
verify_kernel "femu_ps_push_promote" "native/pubsub/femu_ps_push.c" push_informational push_chunk_data
verify_kernel "femu_ref_rules" "native/base/femu_ref_rules.h" femu_ref_is_last femu_weight_encode femu_weight_decode
verify_kernel "femu_spawn_rules" "native/os/femu_spawn_rules.h" femu_spawn_close_last femu_spawn_record_ok femu_spawn_name_end femu_spawn_fd_digit femu_spawn_should_close femu_spawn_flags femu_spawn_move_source femu_spawn_reset_signal
verify_kernel "femu_appcheck_pool_rules" "native/services/femu_appcheck_pool_rules.h" femu_ac_pool_start femu_ac_pool_refill femu_ac_pool_slot
verify_kernel "femu_thread_rules" "native/os/femu_thread_rules.h" femu_thread_args_ok femu_effective_cpus femu_world_shard_count
verify_kernel "femu_event_hub_rules" "native/io/femu_event_hub_rules.h" femu_ev_token_pack femu_ev_token_gen femu_ev_token_slot femu_ev_reg_matches femu_ev_next_gen femu_ev_poll_index femu_ev_poll_resume
verify_kernel "femu_shard_depth" "native/io/femu_shard.h" femu_shard_next_depth
verify_kernel "femu_spsc_rules" "native/io/femu_spsc_rules.h" femu_spsc_capacity femu_spsc_mask femu_spsc_count femu_spsc_is_empty femu_spsc_is_full femu_shard_prefer femu_wake_missed
verify_kernel "femu_world_clone_rules" "native/io/femu_world_clone_rules.h" femu_worlds_effective_max femu_world_functions_mode femu_world_runs_functions femu_world_admit femu_world_admit_status femu_world_descriptors femu_world_publish femu_world_may_yield femu_world_drain femu_world_may_free femu_world_may_run femu_world_next_generation femu_world_handle_live femu_world_handle_spent femu_world_free_row femu_world_turn_row femu_world_timeout femu_world_unwatched_timeout femu_world_part femu_world_route femu_world_name_ok femu_world_link_host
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
