#define _POSIX_C_SOURCE 200809L
#include "toml_lines.h"
#include "../../native/toml/femu_toml.h"

static void string(const char *s) {
  putchar('"');
  for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
    if (*p < 32) printf("\\u%04x", (unsigned)*p);
    else {
      if (*p == '"' || *p == '\\') putchar('\\');
      putchar(*p);
    }
  }
  putchar('"');
}

static void range(femu_toml_span_t s) {
  if (s.present) printf("[%zu,%zu]", s.start, s.end);
  else fputs("null", stdout);
}

static void structure(const femu_toml_diag_t *d) {
  if (d->stage == FEMU_TOML_NONE) {
    fputs("{\"ok\":true}", stdout);
    return;
  }
  fputs("{\"ok\":false,\"description\":", stdout);
  string(d->description);
  fputs(",\"expected\":", stdout);
  if (!d->has_expected) fputs("null", stdout);
  else {
    putchar('[');
    for (size_t i = 0; i < d->count; ++i) {
      if (i) putchar(',');
      printf("{\"%s\":", d->expected[i].literal ? "literal" : "description");
      string(d->expected[i].text);
      putchar('}');
    }
    putchar(']');
  }
  fputs(",\"unexpected\":", stdout);
  range(d->unexpected);
  fputs(",\"context\":", stdout);
  range(d->context);
  putchar('}');
}

static bool run(const char *id, femu_slice_t input) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 65536U)) return false;
  femu_toml_result_t r;
  femu_toml_status_t status = femu_toml_parse(input, &arena, false, &r);
  femu_arena_destroy(&arena);
  if (status == FEMU_TOML_OOM) return false;
  fputs("{\"id\":", stdout);
  string(id);
  if (status == FEMU_TOML_INVALID_UTF8) {
    puts(",\"utf8\":false,\"structure\":null,\"document\":null}");
    return true;
  }
  fputs(",\"utf8\":true,\"structure\":", stdout);
  structure(&r.structure);
  fputs(",\"document\":", stdout);
  const femu_toml_diag_t *d = femu_toml_diagnostic(&r);
  if (!d) puts("{\"ok\":true}}");
  else {
    char message[512];
    femu_toml_message(d, message, sizeof(message));
    const char *stage = d->stage == FEMU_TOML_STRUCTURE ? "structure" : d->stage == FEMU_TOML_TABLE ? "table" : "value";
    printf("{\"ok\":false,\"stage\":\"%s\",\"message\":", stage);
    string(message);
    fputs(",\"span\":", stdout);
    range(d->unexpected);
    puts("}}");
  }
  return true;
}

int main(void) { return toml_lines(run); }
