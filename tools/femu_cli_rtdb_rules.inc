/* `femu_cli diff-rtdb`, the rules lines (RTDB-12): tools/femu_cli_rtdb.inc includes this file.

     !<rules text, hex>   -> `ok`, `oom`, or `err <the 400's text, hex> <the load error as line:column: message, hex>`
     !?                   -> `peaks <steps> <states> <edges>`: the most any regular expression has needed so far

   The answers are compared with the reference's `rules_file::compile` and `rules_file::diagnostics`
   (tools/diff-oracle/src/rtdb_rules.rs). */

#include "femu_rtdb_rules.h"

static int rtdb_rules_line(const char *hex) {
  if (strcmp(hex, "?") == 0) {
    uint64_t peaks[3];
    femu_rtdb_rules_regex_debug_peaks(peaks);
    printf("peaks\t%llu\t%llu\t%llu\n", (unsigned long long)peaks[0], (unsigned long long)peaks[1],
           (unsigned long long)peaks[2]);
    return 0;
  }
  size_t hex_len = strlen(hex);
  size_t capacity = rtdb_hex_capacity(hex_len);
  uint8_t *text = (uint8_t *)calloc(capacity, 1U);
  size_t len = 0U;
  if (text == NULL || !decode_hex(hex, hex_len, text, capacity, &len)) {
    free(text);
    return 2;
  }
  femu_rtdb_rules_t *rules = femu_rtdb_rules_load(text, len);
  free(text);
  char *detail = NULL;
  size_t detail_len = 0U;
  bool loaded = rules && rules->status == FEMU_RTDB_OK;
  uint32_t result = rtdb_rules_result(loaded, loaded && rules->ok);
  if (result == 0) {
    printf("oom\n");
  } else if (result == 1) {
    printf("ok\n");
  } else if (!femu_rtdb_rules_error_detail(rules, &detail, &detail_len)) {
    printf("oom\n");
  } else {
    char place[32];
    int place_len = snprintf(place, sizeof(place), "%u:%u: ", (unsigned)rules->error->line,
                             (unsigned)rules->error->column);
    printf("err\t");
    print_hex((const uint8_t *)detail, detail_len);
    printf("\t");
    print_hex((const uint8_t *)place, rtdb_rules_prefix_len(place_len, sizeof(place)));
    print_hex((const uint8_t *)rules->error->message, rules->error->message_len);
    printf("\n");
    free(detail);
  }
  femu_rtdb_rules_free(rules);
  return 0;
}
