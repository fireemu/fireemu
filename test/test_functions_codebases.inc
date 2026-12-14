#include "femu_firebase_json.h"

static void test_functions_codebases(void) {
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
      "{\"source\":\"b\",\"typo\":true}", "{\"codebase\":\"missing\"}", "null"};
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
