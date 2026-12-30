#ifndef FEMU_PS_MESSAGE_H
#define FEMU_PS_MESSAGE_H

/* The published-message bounds (`fireemu_core_pubsub::message`, message.rs): data and attributes are bounded in size
 * and count, and NUL is refused in attribute keys, attribute values and ordering keys (a local hardening the
 * reference records as a documented divergence from the official emulator, so a NUL never reaches a trace, a JSON
 * document, a log line or a function payload). */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_ps_error.h"
#include "femu_slice.h"

#define FEMU_PS_MAX_DATA_BYTES 10000000U
#define FEMU_PS_MAX_TOTAL_BYTES 10000000U
#define FEMU_PS_MAX_ATTRIBUTES 100U
#define FEMU_PS_DEAD_LETTER_ATTRIBUTES 4U
#define FEMU_PS_MAX_FORWARDED_ATTRIBUTES (FEMU_PS_MAX_ATTRIBUTES + FEMU_PS_DEAD_LETTER_ATTRIBUTES)
#define FEMU_PS_MAX_ATTR_KEY_BYTES 256U
#define FEMU_PS_MAX_ATTR_VALUE_BYTES 1024U
#define FEMU_PS_MAX_ORDERING_KEY_BYTES 1024U

/* Only the dead-letter publisher can attach the four source fields. */
typedef enum { FEMU_PS_USER_PUBLISH, FEMU_PS_DLQ_FORWARD } femu_ps_publish_origin_t;

/* One string attribute (a view into the caller's bytes). */
typedef struct {
  femu_slice_t key;
  femu_slice_t value;
} femu_ps_attr_t;

/* A message as received for publication. The attribute keys are distinct (a protobuf map or JSON object decoded with
 * last-wins); their order does not matter. */
typedef struct {
  femu_slice_t data;
  const femu_ps_attr_t *attrs;
  size_t attr_count;
  femu_slice_t ordering_key;
  uint64_t reference_wire_slack; /* Spare Rust decoder capacity, used only for retained snapshot estimates. */
} femu_ps_message_t;

/* `PubsubMessage::validate`: empty message, data size, attribute count, each attribute in key byte order (empty key,
 * key size, value size, strict-only goog prefix, NUL in key, NUL in value), total size, then the ordering key (size, NUL).
 * Keys, values and the ordering key that are not UTF-8 (a proto string never is) are refused with local diagnostics
 * that do not echo the bytes. */
bool femu_ps_message_validate(const femu_ps_message_t *msg, bool emulator, femu_ps_publish_origin_t origin,
                              femu_ps_error_t *err);

/* Finds the attribute `key` (NULL when absent). */
const femu_ps_attr_t *femu_ps_attr_find(const femu_ps_attr_t *attrs, size_t count, femu_slice_t key);

#endif
