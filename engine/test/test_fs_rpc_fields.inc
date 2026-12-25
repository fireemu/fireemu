#include "femu_fs_routes.h"
#include "femu_fs_resource_scan.h"
#include "femu_fs_managed_policy.h"
#include "femu_fs_rpc_fields.h"
#include "femu_fs_rpc_query.h"

static FEMU_TEST_NOINLINE void test_fs_rpc_fields(void) {
  FILE *table = fopen("verification/pict/firestore-rpc-fields.tsv", "r");
  CHECK(table != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Field\tWire\tPrior\tCount\tAvailable\tNanos\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    unsigned f, w, prior, count, remaining;
    unsigned long long raw;
    CHECK(sscanf(line, "%u%u%u%u%u%llu", &f, &w, &prior, &count, &remaining, &raw) == 6);
    bool first = prior == 1U || prior == 3U, second = prior >= 2U;
    CHECK(femu_fs_rpc_timestamp_field(f, w) == (w == 0U && (f == 1U || f == 2U) ? f : 0U));
    CHECK(femu_fs_rpc_nanos(raw, first) == (first || raw < 1000000000ULL ? (uint32_t)raw : 4294967296ULL));
    CHECK(femu_fs_rpc_int64(raw) == (int64_t)raw);
    CHECK(femu_fs_rpc_wrapper(f, w, first, remaining) ==
          (f != 1U || w != (first ? 1U : 0U) ? 0U : first && remaining < 8U ? 2U : 1U));
    unsigned precondition = f == 1U ? (w != 0U || second ? 3U : 1U) : f == 2U ? (w != 2U || first ? 3U : 2U) : 0U;
    CHECK(femu_fs_rpc_precondition(f, w, first, second) == precondition);
    unsigned mode = w != 2U ? 0U : f == 2U ? (second ? 1U : 2U) : f == 3U ? (first ? 1U : 3U) : 0U;
    CHECK(femu_fs_rpc_tx_option(f, w, first, second) == mode);
    CHECK(femu_fs_rpc_mask_next(count) == (count < 32U ? count + 1U : count));
    CHECK(femu_fs_rpc_transform_field(f, w) == (w == 2U && f == 1U ? 1U : w == 0U && f == 2U ? 2U :
                                               w == 2U && f >= 3U && f <= 5U ? 3U : w == 2U && (f == 6U || f == 7U) ? 6U : 0U));
    CHECK(femu_fs_rpc_transform_valid(remaining, count) == (remaining > 0U && count == 1U));
    bool operation = f == 1U || f == 2U || f == 5U || f == 6U;
    CHECK(femu_fs_rpc_write_field(f, w, true) == (w == 2U && (operation || f == 7U) ? f : 0U));
    CHECK(femu_fs_rpc_write_field(f, w, false) == (w == 2U && f >= 1U && f <= 7U ? f : 0U));
    CHECK(femu_fs_rpc_write_selected(f, prior, remaining) == (!operation || prior == remaining));
    CHECK(femu_fs_rpc_write_valid(remaining, count, first) == (remaining > 0U && count <= 500U && (!first || count == 0U)));
    CHECK(femu_fs_rpc_document_transform(remaining, count) == (remaining > 0U && count > 0U && count <= 500U));
    CHECK(femu_fs_rpc_array_slots(count, remaining) == ((count ? count : 1U) > remaining ? 0U : count ? count : 1U));
    CHECK(femu_fs_rpc_cursor_field(f, w) == (f == 1U && w == 2U ? 1U : f == 2U && w == 0U ? 2U : 0U));
    CHECK(femu_fs_rpc_filter_field(f, w) == (w == 2U && (f == 1U || f == 2U || f == 3U) ? f : 0U));
    CHECK(femu_fs_rpc_query_field(f, w) == (f >= 1U && f <= 9U && w == (f == 6U ? 0U : 2U) ? f : 0U));
    CHECK(femu_fs_rpc_nearest_field(f, w) == (f >= 1U && f <= 6U && w == (f == 3U ? 0U : 2U) ? f : 0U));
    CHECK(femu_fs_rpc_nearest_issue(remaining, first, count, second) ==
          (remaining == 0U ? 1U : !first ? 2U : count == 0U ? 3U : !second ? 4U : 0U));
    CHECK(femu_fs_rpc_aggregation_field(f, w, count) == (w != 2U ? 0U : f == 1U ? 1U : f != 3U ? 0U : count >= 5U ? 2U : 3U));
    CHECK(femu_fs_rpc_aggregation_member(f, w) == (w == 2U && (f == 1U || f == 2U || f == 3U || f == 7U) ? f : 0U));
    CHECK(femu_fs_rpc_filter_member(f, w, true) ==
          (f == 1U && w == 2U ? 1U : f == 2U && w == 0U ? 2U : f == 3U && w == 2U ? 3U : 0U));
    CHECK(femu_fs_rpc_filter_member(f, w, false) == (f == 1U && w == 0U ? 1U : f == 2U && w == 2U ? 2U : 0U));
    CHECK(femu_fs_rpc_filter_issue(count) == (count == 0U ? 1U : count == 1U ? 0U : 2U));
    CHECK(femu_fs_rpc_selector_field(f, w) == (f == 2U && w == 2U ? 2U : f == 3U && w == 0U ? 3U : 0U));
    CHECK(femu_fs_rpc_distance_measure(count) == (count < 1U || count > 3U ? 0U : count));
    CHECK(femu_fs_rpc_distance_measure(raw) == (raw < 1ULL || raw > 3ULL ? 0U : raw));
    CHECK(femu_fs_rpc_reference_copied(prior, count, remaining, first) ==
          (prior <= count && count <= remaining && (prior == count || first)));
    rows++;
  }
  CHECK(feof(table) && fclose(table) == 0 && rows > 0U);
  CHECK(femu_fs_rpc_distance_measure(3U) == 3U);
  CHECK(femu_fs_rpc_int64(UINT64_C(1) << 63) == INT64_MIN);
  CHECK(femu_fs_rpc_int64((UINT64_C(1) << 63) - 1U) == INT64_MAX);
  CHECK(femu_fs_rpc_array_slots(SIZE_MAX, SIZE_MAX) == SIZE_MAX);
  CHECK(femu_fs_rpc_array_slots(SIZE_MAX, SIZE_MAX / 2U) == 0U);
  CHECK(femu_fs_rpc_mask_next(SIZE_MAX) == SIZE_MAX);
  table = fopen("verification/pict/firestore-rpc-managed.tsv", "r");
  CHECK(table != NULL && fgets(line, sizeof(line), table) != NULL);
  rows = 0U;
  while (fgets(line, sizeof(line), table)) {
    unsigned state, mode, declared, implicit, timeline, valid, strict, refuse, project, kind, depth;
    int written;
    CHECK(sscanf(line, "%u%u%u%u%u%u%u%u%u%u%u%d", &state, &mode, &declared, &implicit, &timeline, &valid,
                 &strict, &refuse, &project, &kind, &depth, &written) == 12);
    CHECK(femu_fs_project_restricted(strict, refuse, project) == (strict && refuse && project > 0U));
    unsigned action = state;
    if (state == 2U && !declared) action = 0U;
    if (state >= 3U && !mode) action = 1U;
    CHECK(femu_fs_catalog_action(state, mode, declared) == action);
    CHECK(femu_fs_database_available(valid, declared, implicit, timeline, true) == (valid && (declared || (implicit && timeline))));
    CHECK(femu_fs_database_available(valid, declared, implicit, timeline, false) == (valid && (declared || implicit)));
    CHECK(femu_fs_import_action(kind, depth) == (depth <= 20U && (kind == 7U || kind == 9U || kind == 11U) ? kind : 0U));
    CHECK(femu_fs_import_prefix_length(written) == (written > 0 && written < 320 ? (size_t)written : 0U));
    size_t prefix = project, tail = depth, cap = written > 0 ? (size_t)written : 0U;
    size_t required = prefix + tail + 1U + mode;
    CHECK(femu_fs_import_name_bytes(prefix, tail, mode, cap) == (required <= cap ? required : 0U));
    rows++;
  }
  CHECK(feof(table) && fclose(table) == 0 && rows > 0U);
  CHECK(femu_fs_import_name_bytes(1U, SIZE_MAX - 3U, true, SIZE_MAX) == SIZE_MAX);
  CHECK(femu_fs_import_name_bytes(1U, SIZE_MAX - 2U, true, SIZE_MAX) == 0U);
  CHECK(femu_fs_import_name_bytes(SIZE_MAX, 0U, false, SIZE_MAX) == 0U);
  CHECK(femu_fs_import_name_bytes(SIZE_MAX - 1U, 0U, false, SIZE_MAX) == SIZE_MAX);
  const uint8_t reference[] = "projects/demo/documents/a/b";
  const uint8_t root[] = "projects/demo/documents";
  CHECK(femu_fs_reference_suffix(reference, sizeof(reference) - 1U, root, sizeof(root) - 1U) == 4U);
  CHECK(femu_fs_reference_suffix(reference, sizeof(reference) - 1U, root, sizeof(root) - 2U) == 0U);
  CHECK(femu_fs_reference_suffix(reference, sizeof(root) - 1U, root, sizeof(root) - 1U) == 0U);

  static const char *const methods[] = {"", "commit", "batchWrite", "batchGet", "beginTransaction", "rollback", "runQuery",
                                         "runAggregationQuery", "listCollectionIds", "partitionQuery", "executePipeline"};
  static const uint32_t codes[] = {0, 13, 3, 5, 6, 9, 10, 7, 16, 8, 12, 10, 10, 13};
  table = fopen("verification/pict/firestore-rpc-routes.tsv", "r");
  CHECK(table != NULL && fgets(line, sizeof(line), table) != NULL);
  rows = 0U;
  while (fgets(line, sizeof(line), table)) {
    unsigned id, segments, post, get, strict, enterprise, valid, tail, mode, error;
    CHECK(sscanf(line, "%u%u%u%u%u%u%u%u%u%u", &id, &segments, &post, &get, &strict, &enterprise, &valid, &tail, &mode, &error) == 10);
    CHECK(id <= 10U && error <= 13U);
    size_t n = strlen(methods[id]);
    CHECK(femu_fs_method_candidate(n, n > 1U ? (uint8_t)methods[id][1] : 0U) == id);
    bool stream = id == 3U || id == 6U || id == 7U;
    CHECK(fs_is_streaming_custom_method(id) == stream);
    CHECK(femu_fs_custom_suffix(id, strict, segments, tail) ==
          !(strict && (id == 6U || id == 7U || id == 9U) && segments == 7U && tail));
    CHECK(femu_fs_pipeline_route(segments, strict, enterprise, post) ==
          (enterprise && segments == 6U && post ? 1U : segments != 6U || (!enterprise && !strict) ? 2U : 0U));
    bool collection = id == 0U && segments % 2U == 1U;
    CHECK(femu_fs_collection_route(id, segments, post, valid) == (!collection ? 0U : post && valid ? 2U : 1U));
    CHECK(femu_fs_defer_missing(id, segments, get) == ((id == 0U && segments > 6U && get) || (stream && (segments == 6U || id != 3U))));
    CHECK(femu_fs_route_parent(segments) == (segments == 6U || (segments >= 8U && (segments - 6U) % 2U == 0U)));
    bool active = mode == 2U || (mode == 1U && valid && tail);
    CHECK(femu_fs_route_completion(mode, valid, tail, segments, 32U) == (active ? (segments >= 32U ? 0U : 2U) : mode));
    CHECK(femu_fs_grpc_status(error) == codes[error]);
    CHECK(femu_fs_frame_action(segments, valid, 32U) == (valid && segments > 27U ? 1U : 0U));
    CHECK(femu_fs_query_detail(valid, tail) == (valid ? 1U : tail ? 2U : 0U));
    rows++;
  }
  CHECK(feof(table) && fclose(table) == 0 && rows > 0U);
  CHECK(femu_fs_frame_action(4294967296ULL, true, 32U) == 2U);
  CHECK(femu_fs_frame_action(4294967295ULL, false, 32U) == 0U);
  CHECK(femu_fs_database_start(22U, 9U) == 0U);
  CHECK(femu_fs_database_start(21U, 10U) == 0U);
  CHECK(femu_fs_database_start(22U, 10U) == 21U);
  CHECK(femu_fs_database_start(SIZE_MAX, SIZE_MAX - 11U) == 0U);
  CHECK(femu_fs_database_start(SIZE_MAX, SIZE_MAX - 12U) == SIZE_MAX - 1U);
  CHECK(femu_fs_resource_bound(22U, 1U, 1U, false) == 22U);
  CHECK(femu_fs_resource_bound(23U, 1U, 1U, false) == 0U);
  CHECK(femu_fs_resource_bound(35U, 1U, 1U, true) == 32U);
  CHECK(femu_fs_resource_bound(SIZE_MAX, SIZE_MAX - 30U, 1U, true) == 0U);
  CHECK(femu_fs_resource_bound(SIZE_MAX, SIZE_MAX - 31U, 1U, true) == SIZE_MAX);
  const uint8_t controls[] = {'a', 194, 160, 194, 159, 0, 127};
  CHECK(femu_fs_first_control(controls, 4U) == 4U);
  CHECK(femu_fs_first_control(controls, sizeof(controls)) == 3U);
  CHECK(femu_fs_first_control(controls + 4U, 3U) == 1U);
  const uint8_t path[] = "/documents/a/documents/b";
  CHECK(femu_fs_documents_relative(path, 10U) == 0U);
  CHECK(femu_fs_documents_relative(path, sizeof(path) - 1U) == 11U);
  CHECK(femu_fs_documents_relative(path + 1U, sizeof(path) - 2U) == 22U);
  CHECK(femu_fs_resource_slashes(path, sizeof(path) - 1U) == 4U);
  CHECK(femu_fs_nonempty_segments(path + 1U, sizeof(path) - 2U));
  CHECK(!femu_fs_nonempty_segments(path, sizeof(path) - 1U));
  CHECK(!femu_fs_nonempty_segments(path + 1U, 10U));
  CHECK(!femu_fs_nonempty_segments((const uint8_t *)"a//b", 4U));
}
