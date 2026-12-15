#define _POSIX_C_SOURCE 200809L
#include "toml_lines.h"
#include <inttypes.h>
#include "../../native/toml/femu_toml.h"

static void quoted(femu_slice_t bytes) {
  putchar('"');
  for (size_t i = 0; i < bytes.len; ++i) {
    unsigned char c = bytes.ptr[i];
    if (c < 32) printf("\\u%04x", (unsigned)c);
    else {
      if (c == '"' || c == '\\') putchar('\\');
      putchar(c);
    }
  }
  putchar('"');
}

static void datetime(const femu_toml_datetime_t *d) {
  if (d->has_date) printf("%04u-%02u-%02u", d->year, d->month, d->day);
  if (d->has_date && d->has_time) putchar('T');
  if (d->has_time) printf("%02u:%02u:%02u", d->hour, d->minute, d->second);
  if (d->nanosecond) printf(".%09u", d->nanosecond);
  if (d->zulu) putchar('Z');
  else if (d->has_offset) {
    int minutes = abs(d->offset_minutes);
    printf("%c%02d:%02d", d->offset_minutes < 0 ? '-' : '+', minutes / 60, minutes % 60);
  }
}

static void typed(const toml_node_t *node) {
  bool array = node->value_kind == TOML_V_ARRAY;
  if (array || node->value_kind == TOML_V_TABLE) {
    putchar(array ? '[' : '{');
    for (const toml_node_t *n = node->first; n; n = n->next) {
      if (n != node->first) putchar(',');
      if (!array) {
        quoted(n->key);
        putchar(':');
      }
      typed(n);
    }
    putchar(array ? ']' : '}');
    return;
  }
  const femu_toml_datetime_t *d = &node->as.datetime;
  static const char *const names[] = {"string", "integer", "float", "bool"};
  const char *name = node->value_kind != TOML_V_DATETIME ? names[node->value_kind] :
      d->has_offset ? "datetime" : !d->has_date ? "time-local" : !d->has_time ? "date-local" : "datetime-local";
  printf("{\"type\":\"%s\",\"value\":", name);
  if (node->value_kind == TOML_V_STRING) quoted(node->as.string);
  else {
    putchar('"');
    switch (node->value_kind) {
      case TOML_V_INTEGER: printf("%" PRId64, node->as.integer); break;
      case TOML_V_FLOAT: printf("%.17g", node->as.floating.number); break;
      case TOML_V_BOOLEAN: fputs(node->as.boolean ? "true" : "false", stdout); break;
      case TOML_V_DATETIME: datetime(d); break;
      default: abort();
    }
    putchar('"');
  }
  putchar('}');
}

static void string(const char *s) { quoted(femu_slice_from_cstr(s)); }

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
  femu_toml_status_t status = femu_toml_parse(input, &arena, &r);
  if (status != FEMU_TOML_OK) femu_arena_destroy(&arena);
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
  if (!d) {
    fputs("{\"ok\":true,\"value\":", stdout);
    typed(r.root);
    puts("}}");
    femu_arena_destroy(&arena);
  }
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
