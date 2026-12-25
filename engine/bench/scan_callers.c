/* The callers of the 16-byte scans on inputs of the product, not the scans alone: a faster scan that has to look for
   its hit again made ordinary JSON 50% slower. scripts/superopt.sh bench compares two builds of this program. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "femu_json.h"
#include "femu_slice.h"
#include "femu_order_key.h"
#ifndef CLOCK_UPTIME_RAW
#define CLOCK_UPTIME_RAW CLOCK_MONOTONIC
#endif
static double now(void) { struct timespec t; clock_gettime(CLOCK_UPTIME_RAW, &t); return t.tv_sec * 1e9 + t.tv_nsec; }
static femu_arena_t arena;
static void report(const char *name, int kind, const uint8_t *p, size_t n) {
  femu_slice_t s = femu_slice_from_bytes(p, n), key;
  femu_value_t v; memset(&v, 0, sizeof(v)); v.kind = kind == 2 ? FEMU_VAL_STRING : FEMU_VAL_REFERENCE; v.u.slice_val = s;
  double best = 1e30;
  for (int r = 0; r < 25; ++r) {
    int loops = (int)(400000 / (n + 60)) + 1; double t = now();
    for (int i = 0; i < loops; ++i) {
      femu_json_val_t root; size_t units; bool ok;
      if (kind == 0) { ok = femu_json_parse(s, &arena, &root) == FEMU_JSON_OK; }
      else if (kind == 1) ok = femu_utf8_validate(p, n);
      else if (kind == 4) ok = femu_utf8_utf16_units(p, n, &units);
      else ok = femu_encode_order_key(&v, &arena, &key) == FEMU_CODEC_OK;
      if (!ok) { fprintf(stderr, "%s failed\n", name); exit(1); }
      if (kind != 1 && kind != 4) femu_arena_reset_state(&arena);
    }
    t = (now() - t) / loops; if (t < best) best = t;
  }
  printf("%s %.1f\n", name, best);
}
static uint8_t buf[1 << 20];
static size_t fill(const char *unit, size_t total) { size_t u = strlen(unit), n = 0; while (n + u <= total) { memcpy(buf + n, unit, u); n += u; } return n; }
int main(void) {
  femu_arena_init(&arena, 8U << 20);
  size_t n = 0; buf[n++] = '[';
  for (int i = 0; i < 200; ++i) n += (size_t)sprintf((char *)buf + n, "%s{\"name\":\"projects/demo-n/databases/(default)/documents/users/u%05d\",\"fields\":{\"email\":{\"stringValue\":\"user%d@example.com\"},\"age\":{\"integerValue\":\"%d\"},\"active\":{\"booleanValue\":true},\"city\":{\"stringValue\":\"Tokyo\"}},\"createTime\":\"2026-01-01T00:00:00.000000Z\"}", i ? "," : "", i, i, i % 90);
  buf[n++] = ']'; report("json_firestore_docs", 0, buf, n);
  n = 0; buf[n++] = '"'; memset(buf + n, 'a', 4000); n += 4000; buf[n++] = '"'; report("json_one_4k_string", 0, buf, n);
  n = 0; buf[n++] = '['; for (int i = 0; i < 1000; ++i) n += (size_t)sprintf((char *)buf + n, "%s\"key%d\"", i ? "," : "", i); buf[n++] = ']'; report("json_short_strings", 0, buf, n);
  n = fill("The quick brown fox jumps over the lazy dog. ", 4096); report("utf8_ascii_4k", 1, buf, n);
  n = fill("The quick brown fox. ", 24); report("utf8_ascii_24", 1, buf, n);
  n = fill("日本語の文章です。", 4096); report("utf8_japanese_4k", 1, buf, n);
  n = fill("user name: 山田 (Tokyo office) ", 4096); report("utf8_mixed_4k", 1, buf, n);
  n = fill("caf\xc3\xa9 and na\xc3\xafve words in a sentence ", 4096); report("utf8_latin_4k", 1, buf, n);
  n = fill("user name: 山田 (Tokyo office) ", 4096); report("units_mixed_4k", 4, buf, n);
  n = fill("The quick brown fox jumps over the lazy dog. ", 1024); report("key_string_1k", 2, buf, n);
  n = fill("alice@example.com", 17); report("key_string_17", 2, buf, n);
  n = (size_t)sprintf((char *)buf, "projects/demo-n/databases/(default)/documents/users/u00001/posts/p0001"); report("key_reference", 3, buf, n);
  return 0;
}
