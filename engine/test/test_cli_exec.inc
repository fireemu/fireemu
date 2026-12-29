#include "../native/os/femu_win32_decide.h"
#include "../tools/femu_cli_exec_run_rules.h"
#include "../tools/femu_cli_exec_service_rules.h"
#include "../tools/femu_cli_exec.h"
#include "../tools/femu_cli_exec_writer_rules.h"
#include "femu_config.h"
#include "femu_firebase_json.h"

static void test_cli_exec(void) {
  FILE *writer_rows = fopen("verification/pict/cliops-writer.tsv", "r");
  assert(writer_rows);
  char writer_line[96];
  assert(fgets(writer_line, sizeof writer_line, writer_rows));
  unsigned writer_cases = 0;
  while (fgets(writer_line, sizeof writer_line, writer_rows)) {
    int depth, empty;
    char event[8];
    assert(sscanf(writer_line, "%d%d%7s", &depth, &empty, event) == 3);
    bool close = !strcmp(event, "close"), open = !strcmp(event, "open");
    assert(close || open || !strcmp(event, "value"));
    int32_t next_depth;
    bool next_empty, comma;
    uint32_t kind = open ? FEMU_EXEC_WRITER_OPEN : close ? FEMU_EXEC_WRITER_CLOSE : FEMU_EXEC_WRITER_VALUE;
    int32_t indent = femu_exec_writer_step(depth, empty, kind, &next_depth, &next_empty, &comma);
    assert(next_depth == depth + open - close && next_empty == open);
    assert(comma == (!empty && !close));
    assert(indent == (close ? (empty ? -1 : 2 * (depth - 1)) : (depth ? 2 * depth : -1)));
    writer_cases++;
  }
  assert(!ferror(writer_rows) && writer_cases);
  fclose(writer_rows);

  assert(!femu_exec_group_failed(true, true));
  assert(femu_exec_group_failed(true, false));
  assert(!femu_exec_group_failed(false, false));
  assert(!femu_exec_group_failed(false, true));
  const char *specs[] = {"[{}]", "[]", "[{\"indexType\":\"OTHER\"}]", "[{},{}]", "[{\"matchType\":\"OTHER\"}]"};
  for (size_t i = 0; i < sizeof(specs) / sizeof(*specs); i++) {
    char json[512];
    snprintf(json, sizeof(json), "{\"schemaVersion\":1,\"indexes\":[{\"name\":\"projects/demo/databases/(default)/collectionGroups/c/indexes/title\","
             "\"fields\":[{\"fieldPath\":\"title\",\"searchConfig\":{\"textSpec\":{\"indexSpecs\":%s}}}]}]}", specs[i]);
    femu_arena_t scratch;
    assert(femu_arena_init(&scratch, 4096));
    const femu_json_val_t *entries;
    assert((femu_config_text_indexes(femu_slice_from_cstr(json), &scratch, &entries) == NULL) == (i == 0));
    femu_arena_destroy(&scratch);
  }
  for (unsigned count = 25; count <= 26; count++) {
    char json[4096];
    size_t used = (size_t)snprintf(json, sizeof(json), "{\"schemaVersion\":1,\"indexes\":[{\"index\":{\"name\":\"projects/demo/databases/(default)/collectionGroups/c/indexes/i\",\"fields\":[");
    for (unsigned j = 0; j < count; j++) {
      used += (size_t)snprintf(json + used, sizeof(json) - used, "%s{\"fieldPath\":\"field%u\",\"searchConfig\":{\"textSpec\":{\"indexSpecs\":[{}]}}}", j ? "," : "", j);
      assert(used < sizeof(json));
    }
    snprintf(json + used, sizeof(json) - used, "]},\"xFirebaseTestd\":{\"state\":\"READY\"}}]}");
    femu_arena_t scratch;
    assert(femu_arena_init(&scratch, 4096));
    const femu_json_val_t *entries;
    assert((femu_config_text_indexes(femu_slice_from_cstr(json), &scratch, &entries) == NULL) == (count == 25));
    femu_arena_destroy(&scratch);
  }
  {
    /* An empty index file is a JSON error, not an allocation failure or a zero-byte copy. */
    femu_arena_t scratch;
    assert(femu_arena_init(&scratch, 4096));
    femu_json_val_t out;
    char diagnostic[128] = {0};
    const char *why = femu_config_file_text_indexes(femu_slice_from_bytes(NULL, 0), femu_slice_from_cstr("demo"), "(default)",
                                                    false, &scratch, &out, diagnostic);
    assert(why && strcmp(why, "the file does not parse as JSON") == 0);
    femu_arena_destroy(&scratch);
  }
  bool quiet;
  assert(femu_cli_verbosity("quiet", &quiet) && quiet);
  assert(femu_cli_verbosity("SILENT", &quiet) && quiet);
  assert(femu_cli_verbosity("Info", &quiet) && !quiet);
  assert(femu_cli_verbosity("debug", &quiet) && !quiet);
  assert(!femu_cli_verbosity("verbose", &quiet));
  assert(!femu_cli_verbosity("", &quiet));
  femu_i128_t start;
  size_t at;
  assert(femu_cli_clock_start("1970-01-01T01:00:00.000000001+01:00", &start, &at));
  assert(femu_i128_eq(start, femu_i128_from_sec_nanos(0, 1)));
  assert(!femu_cli_clock_start("not-a-date", &start, &at));
  assert(femu_cli_project_flag("-P") && femu_cli_project_flag("--project"));
  assert(!femu_cli_project_flag("-p"));
  char dir[] = "/tmp/femu_test_world_XXXXXX";
  assert(mkdtemp(dir));
  char path[128], err[256];
  snprintf(path, sizeof(path), "%s/world.TOML", dir);
  FILE *file = fopen(path, "wb");
  assert(file && fputs("schemaVersion = 1\ncustom = true\n", file) >= 0 && fclose(file) == 0);
  femu_arena_t arena;
  femu_json_val_t document;
  assert(femu_arena_init(&arena, 4096U));
  assert(femu_config_read_raw_cli(path, &arena, &document));
  assert(document.u.object_val.count == 2);
  assert(femu_json_object_get(&document, femu_slice_from_cstr("custom"))->u.bool_val);
  const char *args[] = {"femu_cli", "__test-world-config", path, NULL};
  char out[256];
  assert(ci_run_cli(args, out, sizeof(out), err, sizeof(err)) == 0 && strstr(out, "\"custom\":true"));
  file = fopen(path, "wb");
  assert(file && fputs("custom = true\n", file) >= 0 && fclose(file) == 0);
  assert(ci_run_cli(args, out, sizeof(out), err, sizeof(err)) == 1 && strstr(err, "must set schemaVersion"));
  assert(unlink(path) == 0 && rmdir(dir) == 0);
  assert(femu_json_parse(femu_slice_from_cstr("{\"daemon\":{}}"), &arena, &document) == FEMU_JSON_OK);
  assert(!femu_firebase_json_check_keys(&document, "world", err, sizeof(err)));
  assert(strstr(err, "daemon requires"));
  femu_arena_destroy(&arena);
  femu_config_t cfg;
  assert(femu_config_parse(femu_slice_from_cstr("{\"schemaVersion\":1,\"daemon\":{\"clock\":\"realtime\"}}"),
                           false, "world", &cfg, NULL, NULL, err, sizeof(err)));
  assert(cfg.clock_realtime && !cfg.clock_frozen);
  assert(cfg.ttl_sweep_seconds == 86400 && cfg.history_bytes == 1073741824 && !cfg.history_versions);
  femu_config_destroy(&cfg);
  assert(femu_config_parse(femu_slice_from_cstr("{\"schemaVersion\":1,\"hosting\":{\"cacheControl\":\"production\",\"clientCountry\":\"ignored\"},"
                                               "\"firestore\":{\"edition\":\"enterprise\",\"apiMode\":\"mongodb-compatible\",\"textIndexDefinitionFile\":\"text.json\","
                                               "\"ttlSweepIntervalSeconds\":259200,\"history\":{\"maxBytes\":1048576,\"maxVersionsPerPath\":1}}}"),
                           false, "world", &cfg, NULL, NULL, err, sizeof(err)));
  assert(cfg.profile.hosting_cache_control_production && cfg.profile.hosting_client_country_ignored);
  assert(cfg.firestore_mongodb && !strcmp(cfg.firestore_text_index_file, "text.json"));
  assert(cfg.ttl_sweep_seconds == 259200 && cfg.history_bytes == 1048576 && cfg.history_versions == 1);
  femu_config_destroy(&cfg);
  for (unsigned mask = 0; mask < 8; ++mask)
    assert(femu_exec_refuse(mask & 1, mask & 2, mask & 4) == (mask == 1));
  const uint32_t codes[] = {0, 1, 255, 256, 257, 512, INT32_MAX, UINT32_MAX};
  for (size_t i = 0; i < sizeof codes / sizeof codes[0]; ++i) {
    uint32_t status = femu_exec_status(femu_win_exit_status(codes[i]), 0);
    assert(status == (codes[i] > INT32_MAX ? 1U : codes[i]));
    assert(femu_exec_seed_completed(false, true, status) == (codes[i] == 0));
    assert(femu_exec_dump_action(true, (int32_t)status, true) == (codes[i] ? FEMU_EXEC_DUMP : FEMU_EXEC_NO_DUMP));
    assert(femu_exec_status(codes[i], 15) == 143);
  }
  for (unsigned mask = 0; mask < 32; ++mask)
    assert(femu_exec_search_functions(mask & 8, mask & 16, mask & 2, mask & 4, mask & 1) == (mask == 0));
  for (unsigned sig = 0; sig < 128; ++sig)
    assert(femu_exec_status(37, sig) == (sig ? 128 + sig : 37));
}
