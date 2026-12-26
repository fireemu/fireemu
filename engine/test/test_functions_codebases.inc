#include "femu_fn_worker_endpoints.h"
#include "femu_firebase_json.h"
#include "femu_firebase_json_decide.h"

static void test_functions_codebases(void) {
  CHECK(!femu_fn_worker_names_pubsub(0U));
  CHECK(femu_fn_worker_names_pubsub(1U));
  CHECK(femu_fn_worker_names_pubsub(UINT16_MAX));
  CHECK(femu_fn_worker_blocking_jwt(false, false, false, false));
  CHECK(!femu_fn_worker_blocking_jwt(false, false, false, true));
  CHECK(femu_fn_worker_blocking_jwt(true, false, false, true));
  CHECK(femu_fn_worker_blocking_jwt(false, true, false, true));
  CHECK(femu_fn_worker_blocking_jwt(false, false, true, true));
  /* Sentinels make reads past a shorter logical slice observable. */
  uint8_t bom[] = {239, 187, 191, 47, 47};
  CHECK(femu_fbj_mask(bom, 2) == 0 && bom[0] == 239);
  CHECK(femu_fbj_mask(bom, 3) == 0 && bom[0] == 32 && bom[1] == 32 && bom[2] == 32);
  CHECK(femu_fbj_mask(bom + 3, 1) == 0 && bom[3] == 47);
  uint8_t line[] = {47, 47, 65, 0};
  CHECK(femu_fbj_mask(line, 2) == 3 && line[0] == 32 && line[1] == 32 && line[2] == 65);
  static femu_firebase_json_t fb;
  char error[512];
  const char *json = "{\"functions\":[{\"source\":\"api\",\"codebase\":\"api-1_2\",\"runtime\":\"nodejs22\"},"
                     "{\"source\":\"jobs\",\"ignore\":[\"*.tmp\"]}]}";
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr(json), "firebase.json", "/project", &fb, NULL, NULL, error, sizeof error));
  CHECK(fb.has_functions && fb.codebase_count == 2);
  CHECK(!strcmp(fb.functions_source, "/project/jobs") && !strcmp(fb.codebases[0].source, "/project/api") && !strcmp(fb.codebases[0].name, "api-1_2"));
  CHECK(!strcmp(fb.codebases[0].runtime, "nodejs22") && !*fb.codebases[0].ignore);
  CHECK(!strcmp(fb.codebases[1].source, "/project/jobs") && !strcmp(fb.codebases[1].name, "default"));
  CHECK(!strcmp(fb.codebases[1].ignore, "[\"*.tmp\"]") && !*fb.codebases[1].runtime);
  const char *invalid[] = {
      "{\"source\":\"a\",\"codebase\":\"api\"}", "{\"source\":\"b\",\"codebase\":\"lastX\"}",
      "{\"source\":\"b\",\"codebase\":\"\"}", "{\"source\":\"b\",\"codebase\":5}",
      "{\"source\":\"b\",\"ignore\":[0]}", "{\"source\":\"b\",\"runtime\":1}",
      "{\"source\":false}", "null"};
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"functions\":[{\"codebase\":\"api\"},{\"source\":\"jobs\"}]}"),
                                 "firebase.json", "root", &fb, NULL, NULL, error, sizeof error));
  CHECK(fb.codebases[0].default_source && !strcmp(fb.codebases[0].source, "root/functions"));
  CHECK(!fb.codebases[1].default_source);
  char doc[256];
  for (size_t i = 0; i < sizeof invalid / sizeof *invalid; ++i) {
    snprintf(doc, sizeof doc, "{\"functions\":[{\"source\":\"a\",\"codebase\":\"api\"},%s]}", invalid[i]);
    CHECK(!femu_firebase_json_parse(femu_slice_from_cstr(doc), "firebase.json", ".", &fb, NULL, NULL, error, sizeof error));
    CHECK(fb.codebase_count == 0);
  }
  for (int n = 1; n <= 64; ++n) {
    snprintf(doc, sizeof doc, "{\"functions\":{\"source\":\"x\",\"codebase\":\"%0*d\"}}", n, 0);
    CHECK(femu_firebase_json_parse(femu_slice_from_cstr(doc), "firebase.json", ".", &fb, NULL, NULL, error, sizeof error) == (n <= 63));
  }
  femu_product_selection_t sel;
  CHECK(femu_product_selection_parse("auth,functions:jobs ,storage:data", &sel, error, sizeof error));
  CHECK(femu_slice_eq(sel.functions_codebase, femu_slice_from_cstr("jobs")));
  CHECK(femu_product_selection_parse("functions", &sel, error, sizeof error) && !sel.functions_codebase.len);
}
