#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "femu_pb_diag.h"
#include "proto_schema.inc"

int main(void) {
  char line[65536], text[16384];
  uint8_t data[32768];
  femu_pb_diag d;
  assert(femu_pb_diagnose(fields, roots[0].root, NULL, (uint64_t)UINT32_MAX + 1, &d) == PB_RESOURCE);
  assert(femu_pb_render(&d, text, sizeof(text)));
  assert(!strcmp(text, "protobuf message exceeds the decoder's memory bound"));
  static const femu_pb_field probe[] = {
    {0}, {1,0,2,true,false,false,"Probe.s"}, {2,0,0,false,false,true,"Probe.n"},
    {3,0,5,false,false,true,"Probe.f"}, {4,1,2,false,true,false,"Probe.map"}, {0}
  };
  const uint8_t bad[] = {10, 1, 255};
  assert(femu_pb_diagnose(probe, 1, bad, sizeof(bad), &d) == PB_UTF8 && d.offset == 2);
  assert(femu_pb_render(&d, text, sizeof(text)));
  size_t full = strlen(text);
  for (size_t cap = 0; cap <= full; ++cap) {
    memset(text, '!', full + 2);
    assert(!femu_pb_render(&d, text, cap));
    for (size_t i = cap; i < full + 2; ++i) assert(text[i] == '!');
  }
  const uint8_t wrong[] = {10, 0, 17};
  assert(femu_pb_diagnose(probe, 1, wrong, sizeof(wrong), &d) == PB_MISMATCH && d.offset == 2);
  assert(d.actual == 1 && d.expected == 0);
  const uint8_t unpacked[] = {29, 0, 0, 0, 0};
  assert(femu_pb_diagnose(probe, 1, unpacked, sizeof(unpacked), &d) == PB_OK);
  assert(femu_pb_render(&d, text, 1) && !text[0]);
  /* Consume exactly 100 nested map entries, leaving a scalar that needs no further recursion. */
  size_t start = sizeof(data) - 2;
  data[start] = 10;
  data[start + 1] = 0;
  for (unsigned level = 0; level < 100; ++level) {
    size_t size = sizeof(data) - start;
    if (size >= 128) data[--start] = (uint8_t)(size >> 7);
    data[--start] = (uint8_t)((size & 127) | (size >= 128 ? 128 : 0));
    data[--start] = 34;
  }
  assert(femu_pb_diagnose(probe, 1, data + start, sizeof(data) - start, &d) == PB_OK);
  const uint8_t packed[] = {18, 2, 1, 2, 16, 3};
  assert(femu_pb_diagnose(probe, 1, packed, sizeof(packed), &d) == PB_OK && d.offset == sizeof(packed));
  const uint8_t short_fixed[] = {26, 1, 0};
  assert(femu_pb_diagnose(probe, 1, short_fixed, sizeof(short_fixed), &d) == PB_SHORT);
  const uint8_t crossed[] = {26, 1, 0, 0, 0, 0};
  assert(femu_pb_diagnose(probe, 1, crossed, sizeof(crossed), &d) == PB_LENGTH);
  const uint8_t truncated[] = {18, 1, 128};
  assert(femu_pb_diagnose(probe, 1, truncated, sizeof(truncated), &d) == PB_VARINT && d.offset == 2);
  const uint8_t map[] = {32, 0};
  assert(femu_pb_diagnose(probe, 1, map, sizeof(map), &d) == PB_OK);
  while (fgets(line, sizeof(line), stdin)) {
    char *hex = strchr(line, ' ');
    if (!hex || !strchr(hex, '\n')) return 2;
    *hex++ = 0;
    size_t n = strcspn(hex, "\n");
    if (n % 2) return 2;
    for (size_t i = 0; i < n; i += 2)
      if (sscanf(hex + i, "%2hhx", &data[i / 2]) != 1) return 2;
    unsigned root = 0;
    for (size_t i = 0; i < sizeof(roots) / sizeof(*roots); ++i)
      if (!strcmp(roots[i].rpc, line)) root = roots[i].root;
    if (!root) return 2;
    femu_pb_diagnose(fields, root, data, n / 2, &d);
    assert(d.offset <= n / 2);
    if (d.cause == PB_OK) {
      puts("OK");
      continue;
    }
    assert(d.cause != PB_RESOURCE);
    assert(femu_pb_description(&d, text, sizeof(text)));
    printf("DecodeError { description: \"%s\", stack: [", text);
    for (unsigned i = 0; i < d.count; ++i) {
      const char *label = d.stack[i];
      const char *dot = strchr(label, '.');
      assert(dot);
      printf("%s(\"%.*s\", \"%s\")", i ? ", " : "", (int)(dot - label), label, dot + 1);
    }
    assert(femu_pb_render(&d, text, sizeof(text)));
    size_t needed = strlen(text);
    assert(!femu_pb_render(&d, text, needed));
    assert(femu_pb_render(&d, text, needed + 1));
    printf("] }\t%s\n", text);
  }
  return ferror(stdin);
}
