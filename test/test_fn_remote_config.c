#include <stdlib.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "femu_fn_remote_config.h"

#define TIME_TEXT "\"2026-01-02T03:04:05Z\""
#define V1 ",\"v1Context\":{\"eventId\":\"one\",\"timestamp\":" TIME_TEXT ",\"eventType\":\"google.firebase.remoteconfig.update\",\"resource\":{\"service\":\"firebaseremoteconfig.googleapis.com\",\"name\":\"projects/demo\"}}"
#define V2 ",\"v2Context\":{\"id\":\"two\",\"time\":" TIME_TEXT ",\"specversion\":\"1.0\",\"type\":\"google.firebase.remoteconfig.remoteConfig.v1.updated\",\"source\":\"//firebaseremoteconfig.googleapis.com/projects/demo\""
#define FULL ",\"updateUser\":{\"name\":\"\",\"email\":\"x\",\"imageUrl\":\"\"},\"description\":\"\",\"updateOrigin\":\"\",\"updateType\":\"\",\"rollbackSource\":9007199254740991"

static void check(const char *input, bool expected) {
  femu_arena_t arena;
  femu_json_val_t body;
  assert(femu_arena_init(&arena, 4096));
  assert(femu_json_parse_preserve_number_kinds(femu_slice_from_cstr(input), &arena, &body) == FEMU_JSON_OK);
  if (femu_fn_remote_valid(&body, "demo") != expected) {
    fprintf(stderr, "Expected %s for %s\n", expected ? "accept" : "reject", input);
    abort();
  }
  femu_arena_destroy(&arena);
}

int main(void) {
  FILE *f = fopen("verification/pict/functions_remote_config_validation.tsv", "r");
  char line[256], json[2048], contexts[32], version[32], details[32];
  assert(f && fgets(line, sizeof line, f));
  unsigned rows = 0;
  while (fgets(line, sizeof line, f)) {
    assert(sscanf(line, "%31s %31s %31s", contexts, version, details) == 3);
    bool both = !strcmp(contexts, "both");
    const char *number = !strcmp(version, "zero") ? "0" : !strcmp(version, "max") ? "9007199254740991" :
                         !strcmp(version, "overflow") ? "9007199254740992" : !strcmp(version, "negative") ? "-1" :
                         !strcmp(version, "minusZero") ? "-0" : !strcmp(version, "float") ? "1.0" : "\"1\"";
    const char *extra = !strcmp(details, "none") ? "" : !strcmp(details, "full") ? FULL :
                        !strcmp(details, "badEmail") ? ",\"updateUser\":{\"email\":\"\"}" : ",\"rollbackSource\":9007199254740992";
    int n = snprintf(json, sizeof json, "{\"data\":{\"versionNumber\":%s,\"updateTime\":" TIME_TEXT "%s}%s%s}", number, extra,
                     both || !strcmp(contexts, "v1") ? V1 : "", both || !strcmp(contexts, "v2") ? V2 "}" : "");
    assert(n > 0 && (size_t)n < sizeof json);
    check(json, (!strcmp(version, "zero") || !strcmp(version, "max")) && strncmp(details, "bad", 3));
    ++rows;
  }
  assert(rows && feof(f));
  fclose(f);
  return 0;
}
