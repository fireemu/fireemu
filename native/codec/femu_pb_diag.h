#ifndef FEMU_PB_DIAG_H
#define FEMU_PB_DIAG_H
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "pal.h"

bool femu_pb_wire_matches(uint8_t actual, uint8_t expected, bool map, bool packed)
  _ensures(return == (map || actual == expected || (packed && actual == 2)));

#ifndef C2PULSE
/* Trusted descriptor table. Each message is a zero-tag terminated list. Nested offsets are absolute,
 * zero denotes a scalar, and synthetic map members have empty labels. */
typedef struct {
  uint32_t tag, nested;
  uint8_t wire;
  bool string, map, packed;
  const char *label;
} femu_pb_field;

typedef enum {
  PB_OK, PB_RESOURCE, PB_VARINT, PB_KEY, PB_WIRE, PB_TAG, PB_MISMATCH,
  PB_DEPTH, PB_SHORT, PB_END_GROUP, PB_LENGTH, PB_UTF8
} femu_pb_cause;

typedef struct {
  femu_pb_cause cause;
  uint32_t offset; /* Start of the failing read or field, or the first byte past a crossed delimiter. */
  uint64_t key;
  uint8_t actual, expected;
  unsigned count;
  const char *stack[101]; /* Borrowed Message.field labels, innermost first. */
} femu_pb_diag;

femu_pb_cause femu_pb_diagnose(const femu_pb_field *fields, unsigned root, const uint8_t *data,
                               uint64_t size, femu_pb_diag *diag);
bool femu_pb_description(const femu_pb_diag *diag, char *out, size_t capacity);
bool femu_pb_render(const femu_pb_diag *diag, char *out, size_t capacity);
#endif
#endif
