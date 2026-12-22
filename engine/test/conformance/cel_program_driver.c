#include "femu_cel.h"
#include <stdio.h>
#include <string.h>

/* One complete file on stdin. NUL-delimited fields keep multiline displays intact. */
int main(int argc, char **argv) {
  static uint8_t source[FEMU_CEL_MAX_SOURCE_BYTES];
  if (argc == 2 && strcmp(argv[1], "bounds") == 0) {
    if (femu_cel_function_start(7) != 0 || femu_cel_function_start(8) != 0) return 3;
    femu_cel_report_t r;
    femu_cel_ruleset_t *rs = NULL;
    const char *version = "rules_version='";
    size_t prefix = strlen(version);
    memcpy(source, version, prefix);
    size_t count = sizeof r.message - strlen("unsupported rules_version ``");
    memset(source + prefix, 'x', count);
    source[prefix + count] = 39;
    femu_slice_t input = femu_slice_from_bytes(source, prefix + count + 1);
    if (femu_cel_compile_report(input, false, &rs, &r) != FEMU_CEL_ERR_UNSUPPORTED_VERSION || r.complete) return 3;
    const char *oversize = "service cloud.firestore ";
    prefix = strlen(oversize);
    memcpy(source, oversize, prefix);
    count = sizeof r.message - strlen("expected `{`, found identifier ``");
    memset(source + prefix, 'x', count);
    input.len = prefix + count;
    if (femu_cel_compile_report(input, false, &rs, &r) != FEMU_CEL_ERR_SYNTAX || r.complete) return 3;
    const char *escaped[] = {"rules_version='x\\u001f'", "rules_version='x\\u007f'"};
    for (size_t i = 0; i < 2; i++) {
      if (femu_cel_compile_report(femu_slice_from_cstr(escaped[i]), false, &rs, &r) != FEMU_CEL_ERR_UNSUPPORTED_VERSION ||
          r.complete) return 3;
    }
    return 0;
  }
  size_t n = fread(source, 1, sizeof source, stdin);
  if (argc != 2 || ferror(stdin) || n == sizeof source) return 2;
  femu_cel_ruleset_t *rules = NULL;
  femu_cel_report_t report;
  femu_cel_err_t err = femu_cel_compile_report(femu_slice_from_bytes(source, n),
                                               strcmp(argv[1], "strict") == 0, &rules, &report);
  if (err != FEMU_CEL_OK) {
    char display[640], official[640];
    if (!femu_cel_render_report(&report, false, display, sizeof display) ||
        !femu_cel_render_report(&report, true, official, sizeof official)) return 2;
    char exact[640];
    size_t length = strlen(display);
    if (femu_cel_render_report(&report, false, exact, length) ||
        !femu_cel_render_report(&report, false, exact, length + 1) || strcmp(display, exact)) return 3;
    printf("%s%c%u%c%u%c%zu%c%s%c%s%c%s", report.stage, 0, report.line, 0, report.column, 0,
           report.offset, 0, report.message, 0, display, 0, official);
    return 0;
  }
  femu_slice_t path[] = {femu_slice_from_cstr("databases"), femu_slice_from_cstr("(default)"),
                         femu_slice_from_cstr("documents"), femu_slice_from_cstr("items"),
                         femu_slice_from_cstr("doc1")};
  femu_cel_eval_req_t req = {.service = FEMU_CEL_SERVICE_FIRESTORE, .method = FEMU_CEL_METHOD_GET,
                             .path_segs = path, .path_seg_count = 5};
  femu_arena_t arena;
  femu_arena_init(&arena, 8192);
  femu_cel_eval_res_t res;
  err = femu_cel_evaluate(rules, &req, &arena, &res);
  femu_cel_destroy(rules);
  femu_arena_destroy(&arena);
  if (err != FEMU_CEL_OK) return 2;
  printf("%s%c%s", report.stage, 0, res.decision == FEMU_CEL_DECISION_ALLOW ? "ALLOW" :
         res.decision == FEMU_CEL_DECISION_DENY ? "DENY" :
         res.decision == FEMU_CEL_DECISION_SOFT_ERROR ? "SOFT_ERR" : "HARD_ERR");
  printf("%c%u%c%u%c%d", 0, res.expressions_evaluated, 0, res.max_call_depth, 0, res.absent_resource_used);
  return 0;
}
