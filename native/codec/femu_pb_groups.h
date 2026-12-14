#ifndef FEMU_PB_GROUPS_H
#define FEMU_PB_GROUPS_H

#include <stdint.h>
#include "pal.h"

static inline uint32_t femu_pb_group_field(uint64_t number)
  _ensures(return <= 536870911)
  _ensures(number <= 536870911 ==> return == number)
  _ensures(number > 536870911 ==> return == 0)
{
  return number > 536870911ULL ? 0U : (uint32_t)number;
}

#ifndef C2PULSE
#include "FemuPbWire.h"

#define FEMU_PB_GROUP_MISMATCH 6U

/* The extracted scalar reader rejects both group tags. Consume a complete group
 * here, retaining its field number so known fields still check their wire type. */
static inline uint8_t femu_pb_tag(uint8_t *buf, uint32_t size, uint32_t pos, uint32_t limit,
                                  uint32_t *field, uint8_t *wire, uint32_t *next) {
  uint8_t status = FemuPbWire_pb_read_tag(buf, size, pos, limit, field, wire, next);
  if (status != 3U) return status;
  uint32_t stack[100];
  uint32_t depth = 0U;
  do {
    uint64_t key;
    if (FemuPbWire_pb_read_varint64(buf, size, pos, limit, &key, &pos)) return 3U;
    uint32_t number = femu_pb_group_field(key >> 3);
    if (number == 0U) return 3U;
    uint8_t type = (uint8_t)(key & 7U);
    if (type == 3U) {
      if (depth == 100U) return 3U;
      stack[depth++] = number;
    } else if (type == 4U) {
      if (!depth) return 3U;
      if (stack[--depth] != number) return FEMU_PB_GROUP_MISMATCH;
    } else if (!depth || FemuPbWire_pb_skip_payload(buf, size, type, pos, limit, &pos)) {
      return 3U;
    }
  } while (depth);
  *field = stack[0];
  *wire = 3U;
  *next = pos;
  return 0U;
}

static inline uint8_t femu_pb_skip(uint8_t *buf, uint32_t size, uint8_t wire, uint32_t pos,
                                   uint32_t limit, uint32_t *next) {
  if (wire != 3U) return FemuPbWire_pb_skip_payload(buf, size, wire, pos, limit, next);
  *next = pos;
  return 0U;
}
#endif
#endif
