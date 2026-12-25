#ifndef FEMU_UI_DELIVERY_H
#define FEMU_UI_DELIVERY_H

#include <stdint.h>
#include <stdbool.h>
#include "pal.h"

#define FEMU_UI_ANSWER_RELAY 0U
#define FEMU_UI_ANSWER_CONFIG 1U
#define FEMU_UI_ANSWER_INVALID 2U
#define FEMU_UI_ANSWER_LARGE 3U
#define FEMU_UI_ANSWER_DISCOVER 4U
#define FEMU_UI_ANSWER_INVOKE 5U

/* Configuration falls back on parse failure. Other replies must pass framing and size checks before dispatch. */
static inline uint32_t femu_ui_answer_route(uint32_t kind, bool parsed, bool oversize)
  _requires(kind <= 10)
  _ensures(return == (kind >= 8 ? 1 : (!parsed ? 2 : (oversize ? 3 : (kind == 3 ? 4 : (kind == 5 ? 5 : 0))))))
{
  if (kind >= 8) return FEMU_UI_ANSWER_CONFIG;
  if (!parsed) return FEMU_UI_ANSWER_INVALID;
  if (oversize) return FEMU_UI_ANSWER_LARGE;
  if (kind == 3) return FEMU_UI_ANSWER_DISCOVER;
  if (kind == 5) return FEMU_UI_ANSWER_INVOKE;
  return FEMU_UI_ANSWER_RELAY;
}

#define FEMU_UI_RELAY_JSON 0U
#define FEMU_UI_RELAY_SERVICE 1U
#define FEMU_UI_RELAY_STORAGE 2U
#define FEMU_UI_RELAY_NO_STORE 3U

/* Separate service headers, storage metadata and JSON cache policy. */
static inline uint32_t femu_ui_relay_mode(uint32_t kind)
  _requires(kind <= 10)
  _ensures(return == (kind == 2 || kind == 4 ? 1 : (kind == 6 || kind == 7 ? 2 : (kind == 1 ? 3 : 0))))
{
  if (kind == 2 || kind == 4) return FEMU_UI_RELAY_SERVICE;
  if (kind == 6 || kind == 7) return FEMU_UI_RELAY_STORAGE;
  if (kind == 1) return FEMU_UI_RELAY_NO_STORE;
  return FEMU_UI_RELAY_JSON;
}

#define FEMU_UI_TRANSPORT_PUBSUB 1U
#define FEMU_UI_TRANSPORT_DATABASE 2U
#define FEMU_UI_TRANSPORT_READ 3U
#define FEMU_UI_TRANSPORT_WRITE 4U

/* Select the error text for Pub/Sub, uncertain database writes, read failures and write failures. */
static inline uint32_t femu_ui_transport_error(uint32_t kind, bool reading)
  _requires(kind <= 10)
  _ensures(return == (kind == 2 ? 1 : (kind == 3 || kind == 4 ? 2 : (reading ? 3 : 4))))
{
  if (kind == 2) return FEMU_UI_TRANSPORT_PUBSUB;
  if (kind == 3 || kind == 4) return FEMU_UI_TRANSPORT_DATABASE;
  if (reading) return FEMU_UI_TRANSPORT_READ;
  return FEMU_UI_TRANSPORT_WRITE;
}

#define FEMU_UI_SEND_ERROR 0U
#define FEMU_UI_SEND_ADVANCE 1U
#define FEMU_UI_SEND_RETRY 2U

/* Positive writes advance the cursor. Only transient errors and a pending connection allow a retry. */
static inline uint32_t femu_ui_send_result(int64_t count, bool transient, bool pending)
  _requires(count >= -1)
  _ensures(return == (count > 0 ? 1 : (count < 0 && (transient || pending) ? 2 : 0)))
{
  if (count > 0) return FEMU_UI_SEND_ADVANCE;
  if (count < 0 && (transient || pending)) return FEMU_UI_SEND_RETRY;
  return FEMU_UI_SEND_ERROR;
}

#define FEMU_UI_RECEIVE_ERROR 0U
#define FEMU_UI_RECEIVE_ADVANCE 1U
#define FEMU_UI_RECEIVE_FINISH 2U
#define FEMU_UI_RECEIVE_RETRY 3U

/* A reset terminates an answer only after at least one byte arrived. */
static inline uint32_t femu_ui_receive_result(int64_t count, bool transient, bool reset, bool buffered)
  _requires(count >= -1)
  _ensures(return == (count > 0 ? 1 : (count == 0 ? 2 : (transient ? 3 : (reset && buffered ? 2 : 0)))))
{
  if (count > 0) return FEMU_UI_RECEIVE_ADVANCE;
  if (count == 0) return FEMU_UI_RECEIVE_FINISH;
  if (transient) return FEMU_UI_RECEIVE_RETRY;
  if (reset && buffered) return FEMU_UI_RECEIVE_FINISH;
  return FEMU_UI_RECEIVE_ERROR;
}

#define FEMU_UI_PAYLOAD_REST 0U
#define FEMU_UI_PAYLOAD_EMPTY 1U
#define FEMU_UI_PAYLOAD_CHUNKED 2U
#define FEMU_UI_PAYLOAD_SHORT 3U
#define FEMU_UI_PAYLOAD_FIXED 4U

/* Suppressed bodies take precedence over chunking and advertised length. */
static inline uint32_t femu_ui_payload_mode(bool suppressed, bool chunked, bool declared, uint64_t length, uint64_t available)
  _requires(!declared || length <= 999999999999)
  _ensures(return == (suppressed ? 1 : (chunked ? 2 : (!declared ? 0 : (length > available ? 3 : 4)))))
{
  if (suppressed) return FEMU_UI_PAYLOAD_EMPTY;
  if (chunked) return FEMU_UI_PAYLOAD_CHUNKED;
  if (!declared) return FEMU_UI_PAYLOAD_REST;
  if (length > available) return FEMU_UI_PAYLOAD_SHORT;
  return FEMU_UI_PAYLOAD_FIXED;
}

#define FEMU_UI_FIELD_DROP 0U
#define FEMU_UI_FIELD_LENGTH 1U
#define FEMU_UI_FIELD_MIME 2U
#define FEMU_UI_FIELD_SAVE 3U

/* Classify framing, captured MIME type, retained headers and excess fields. */
static inline uint32_t femu_ui_response_field(bool length, bool mime, bool invoke, uint64_t used, uint64_t cap)
  _requires(used <= cap && !(length && mime))
  _ensures(return == (length ? 1 : (mime && !invoke ? 2 : (used < cap ? 3 : 0))))
{
  if (length) return FEMU_UI_FIELD_LENGTH;
  if (mime && !invoke) return FEMU_UI_FIELD_MIME;
  if (used < cap) return FEMU_UI_FIELD_SAVE;
  return FEMU_UI_FIELD_DROP;
}

#endif
