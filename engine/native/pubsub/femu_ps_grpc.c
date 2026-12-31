#include "femu_ps_schema.h"
#include "femu_ps_schema_rules.h"
#include "femu_ps_rest_text.h"
#include "femu_ps_grpc.h"

#include <stdio.h>
#include "femu_ps_rest_json.h"
#include <stdlib.h>
#include <string.h>

#include "femu_arena.h"
#include "femu_ps_filter.h"
#include "femu_ps_grpc_rules.h"
#include "femu_ps_core_words.h"
#include "femu_ps_name.h"
#include "femu_ps_pb_delivery.h"
#include "femu_ps_pb_resource.h"
#include "femu_ps_pb_wire.h"
#include "femu_ps_rest.h"
#include "generated/femu_ps_pb_schema.h"

void femu_ps_grpc_reply_init(femu_ps_grpc_reply_t *reply) {
  reply->status = FEMU_PS_GRPC_OK;
  femu_ps_buf_init(&reply->message);
  femu_ps_buf_init(&reply->details);
  femu_ps_buf_init(&reply->response);
  reply->keepalive = false;
  reply->may_wait = false;
}

void femu_ps_grpc_reply_free(femu_ps_grpc_reply_t *reply) {
  femu_ps_buf_free(&reply->message);
  femu_ps_buf_free(&reply->details);
  femu_ps_buf_free(&reply->response);
  femu_ps_grpc_reply_init(reply);
}

#define PUBLISHER_PREFIX "/google.pubsub.v1.Publisher/"
#define SUBSCRIBER_PREFIX "/google.pubsub.v1.Subscriber/"

bool femu_ps_grpc_is_service_path(femu_slice_t path) {
  static const uint8_t prefix[] = "/google.pubsub.v1.SchemaService/";
  return femu_ps_grpc_service_of(path.ptr, path.len) != 0U ||
         femu_ps_starts_with(path.ptr, path.len, prefix, sizeof(prefix) - 1U);
}

/* --- Call context --- */

typedef struct {
  femu_ps_service_t *svc;
  femu_ps_reading_t at;
  bool strict;
  femu_arena_t arena;
  femu_ps_grpc_reply_t *reply;
  femu_ps_pb_msg_t *response; /* set by a handler that succeeds */
  bool encoded;               /* the handler already wrote `reply->response` (Pull, whose response borrows) */
} call_t;

/* tonic's "Error, {en,de}coded message length too large" (codec/decode.rs:188, encode.rs:189), OUT_OF_RANGE. */
void femu_ps_grpc_too_large(femu_ps_grpc_reply_t *reply, const char *which, uint64_t found, uint64_t limit) {
  reply->status = FEMU_PS_GRPC_OUT_OF_RANGE;
  femu_ps_buf_str(&reply->message, "Error, ");
  femu_ps_buf_str(&reply->message, which);
  femu_ps_buf_str(&reply->message, " message length too large: found ");
  femu_ps_buf_u64(&reply->message, found);
  femu_ps_buf_str(&reply->message, " bytes, the limit is: ");
  femu_ps_buf_u64(&reply->message, limit);
  femu_ps_buf_str(&reply->message, " bytes");
}

static bool fail_text(call_t *c, uint32_t status, const char *message) {
  c->reply->status = status;
  femu_ps_buf_str(&c->reply->message, message);
  return false;
}

static bool fail_oom(call_t *c) { return fail_text(c, FEMU_PS_GRPC_RESOURCE_EXHAUSTED, "out of memory"); }

/* Any.value is length-delimited, so the encoder can write ErrorInfo directly into it. */
static const uint16_t detail_order[] = {0, 1, 2};
#define DETAIL_FIELD(tag, kind, card, name, sub) \
  {tag, FEMU_PS_PB_KIND_##kind, FEMU_PS_PB_CARD_##card, 0, 0, #name, #name, #name, sub}
static const femu_ps_pb_field_t info_fields[] = {
    DETAIL_FIELD(1, STRING, SINGULAR, reason, NULL), DETAIL_FIELD(2, STRING, SINGULAR, domain, NULL),
    DETAIL_FIELD(3, STRING, MAP, metadata, NULL)};
static const femu_ps_pb_desc_t info_desc = {"google.rpc.ErrorInfo", "ErrorInfo", info_fields, detail_order, 3};
static const femu_ps_pb_field_t any_fields[] = {
    DETAIL_FIELD(1, STRING, SINGULAR, type_url, NULL), DETAIL_FIELD(2, MESSAGE, OPTIONAL, value, &info_desc)};
static const femu_ps_pb_desc_t any_desc = {"google.protobuf.Any", "Any", any_fields, detail_order, 2};
static const femu_ps_pb_field_t status_fields[] = {
    DETAIL_FIELD(1, INT32, SINGULAR, code, NULL), DETAIL_FIELD(2, STRING, SINGULAR, message, NULL),
    DETAIL_FIELD(3, MESSAGE, REPEATED, details, &any_desc)};
static const femu_ps_pb_desc_t status_desc = {"google.rpc.Status", "Status", status_fields, detail_order, 3};
#undef DETAIL_FIELD

static void schema_details(femu_ps_grpc_reply_t *reply, const femu_ps_error_t *err) {
  femu_arena_t arena;
  if (reply->message.failed || !femu_arena_init(&arena, 2048)) return;
  femu_ps_pb_msg_t *status = femu_ps_pb_new(&arena, &status_desc);
  femu_ps_pb_msg_t *any = status ? femu_ps_pb_add_sub(&arena, status, 2) : NULL;
  femu_ps_pb_msg_t *info = any ? femu_ps_pb_mut_sub(&arena, any, 1) : NULL;
  bool ok = info && femu_ps_pb_set_i64(status, 0, reply->status) &&
      femu_ps_pb_set_str(status, 1, femu_slice_from_bytes((uint8_t *)reply->message.ptr, reply->message.len)) &&
      femu_ps_pb_set_str(any, 0, femu_slice_from_cstr("type.googleapis.com/google.rpc.ErrorInfo")) &&
      femu_ps_pb_set_str(info, 0, femu_slice_from_cstr(err->schema_reason)) &&
      femu_ps_pb_set_str(info, 1, femu_slice_from_cstr("pubsub.googleapis.com"));
  char tag[32], pos[32];
#define METADATA(key, value) femu_ps_pb_map_put_str(&arena, info, 2, femu_slice_from_cstr(key), femu_slice_from_cstr(value))
  if (err->position) {
    snprintf(tag, sizeof tag, "%zu", err->tag_position);
    snprintf(pos, sizeof pos, "%zu", err->position);
    ok = ok && METADATA("error_type", "UNKNOWN_FIELD") && METADATA("position", pos) && METADATA("tag_position", tag);
  }
  if (err->revision_info)
    ok = ok && METADATA("message", "Message failed schema validation") && METADATA("revisionInfo", err->revision_info);
#undef METADATA
  femu_ps_buf_t wire;
  femu_ps_buf_init(&wire);
  if (ok && femu_ps_pb_encode(status, &wire) && !wire.failed && femu_ps_schema_details_fit(wire.len))
    femu_ps_base64_std((uint8_t *)wire.ptr, wire.len, &reply->details);
  femu_ps_buf_free(&wire);
  femu_arena_destroy(&arena);
}

/* `convert::status` (convert.rs:20): the class maps one to one; the message is `wire_error_message`. */
void femu_ps_grpc_fail(femu_ps_grpc_reply_t *reply, femu_ps_error_t *err) {
  if (err->out_of_memory) {
    femu_ps_error_reset(err);
    reply->status = FEMU_PS_GRPC_RESOURCE_EXHAUSTED;
    femu_ps_buf_str(&reply->message, "out of memory");
    return;
  }
  reply->status = femu_ps_grpc_status_of((uint32_t)err->code, false);
  femu_ps_pb_wire_error_message(err, &reply->message);
  if (err->schema_reason) schema_details(reply, err);
  femu_ps_error_reset(err);
}

static bool fail_core(call_t *c, femu_ps_error_t *err) {
  femu_ps_grpc_fail(c->reply, err);
  return false;
}

/* Encodes a successful response into `reply->response`, or refuses one past the 10 MiB bound the way tonic's encoder
 * does (the whole call fails; nothing is sent). */
static bool encode_response(call_t *c, femu_ps_pb_msg_t *response) {
  femu_ps_pb_normalize(response);
  uint64_t size = femu_ps_pb_encoded_len(response);
  if (!femu_ps_grpc_encoded_fits(size)) {
    femu_ps_grpc_too_large(c->reply, "encoded", size, FEMU_PS_GRPC_MAX_MESSAGE_BYTES);
    return false;
  }
  if (!femu_ps_pb_encode(response, &c->reply->response) || c->reply->response.failed) {
    femu_ps_buf_free(&c->reply->response);
    femu_ps_buf_init(&c->reply->response);
    return fail_oom(c);
  }
  return true;
}

static femu_ps_pb_msg_t *new_msg(call_t *c, const femu_ps_pb_desc_t *desc) {
  femu_ps_pb_msg_t *m = femu_ps_pb_new(&c->arena, desc);
  if (m == NULL) fail_oom(c);
  return m;
}

static bool empty_reply(call_t *c) {
  c->response = new_msg(c, FEMU_PS_PB_DESC_SEEK_RESPONSE); /* any empty message encodes to no bytes */
  return c->response != NULL;
}

/* `project_of` (publisher.rs:31, subscriber.rs:126). */
static bool project_of(call_t *c, femu_slice_t resource, femu_slice_t *project) {
  if (femu_ps_grpc_project_shape(resource.ptr, resource.len)) {
    *project = femu_slice_from_bytes(resource.ptr + 9U, resource.len - 9U);
    return true;
  }
  return fail_text(c, FEMU_PS_GRPC_INVALID_ARGUMENT, "project must be projects/{project}");
}

/* `{prefix}/{suffix}` in the arena. */
static femu_slice_t join(call_t *c, const char *prefix, femu_slice_t middle, const char *suffix) {
  size_t a = strlen(prefix), b = strlen(suffix);
  uint8_t *p = (uint8_t *)femu_arena_alloc_aligned(&c->arena, a + middle.len + b + 1U, 1U);
  if (p == NULL) return femu_slice_from_bytes(NULL, 0U);
  memcpy(p, prefix, a);
  if (middle.len > 0U) memcpy(p + a, middle.ptr, middle.len);
  memcpy(p + a + middle.len, suffix, b);
  return femu_slice_from_bytes(p, a + middle.len + b);
}

static femu_slice_t copy_slice(call_t *c, femu_slice_t s) {
  if (s.len == 0U) return s;
  uint8_t *p = (uint8_t *)femu_arena_alloc_aligned(&c->arena, s.len, 1U);
  if (p == NULL) return femu_slice_from_bytes(NULL, 0U);
  memcpy(p, s.ptr, s.len);
  return femu_slice_from_bytes(p, s.len);
}

/* Pages `names` for `context`, then appends either the names (`render` NULL) or what `render` makes of each. */
typedef femu_ps_pb_msg_t *(*render_fn_t)(call_t *c, femu_slice_t name, femu_ps_error_t *err);

static bool paged(call_t *c, const femu_ps_pb_desc_t *desc, uint32_t items_field, uint32_t token_field,
                  femu_slice_t context, const femu_slice_t *names, size_t count, int32_t page_size,
                  femu_slice_t page_token, render_fn_t render) {
  femu_ps_page_t page;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  if (context.ptr == NULL) return fail_oom(c);
  if (!femu_ps_registry_paginate(c->svc->reg, context, names, count, page_size, page_token, c->strict, &page, &err)) {
    return fail_core(c, &err);
  }
  femu_ps_pb_msg_t *response = new_msg(c, desc);
  if (response == NULL) return false;
  for (size_t i = 0U; i < page.count; i++) {
    femu_slice_t name = names[page.first + i];
    if (render == NULL) {
      if (!femu_ps_pb_add_str(&c->arena, response, items_field, copy_slice(c, name))) return fail_oom(c);
      continue;
    }
    femu_ps_pb_msg_t *item = render(c, name, &err);
    if (item == NULL) return femu_ps_grpc_failure_is_core((uint32_t)err.code) ? fail_core(c, &err) : fail_oom(c);
    femu_ps_pb_msg_t *slot = femu_ps_pb_add_sub(&c->arena, response, items_field);
    if (slot == NULL) return fail_oom(c);
    *slot = *item;
  }
  if (page.next_page_token.len > 0U &&
      !femu_ps_pb_set_str(response, token_field, copy_slice(c, page.next_page_token))) {
    return fail_oom(c);
  }
  c->response = response;
  return true;
}

/* --- Topics --- */

/* `stored_topic` (publisher.rs:39). */
static femu_ps_pb_msg_t *stored_topic(call_t *c, femu_slice_t name, femu_ps_error_t *err) {
  femu_ps_topic_t view;
  if (!femu_ps_registry_get_topic(c->svc->reg, name, &view, err)) return NULL;
  femu_arena_t *a = &c->arena;
  femu_ps_pb_msg_t *topic = femu_ps_pb_topic_new(a, copy_slice(c, view.name), view.labels, view.label_count);
  if (topic == NULL) return NULL;
  if (view.schema.name.len) {
    femu_ps_pb_msg_t *m = femu_ps_pb_mut_sub(a, topic, FEMU_PS_PB_TOPIC__SCHEMA_SETTINGS);
    if (!m || !femu_ps_pb_set_str(m, 0, copy_slice(c, view.schema.name)) ||
        !femu_ps_pb_set_i64(m, 1, view.schema.encoding) ||
        !femu_ps_pb_set_str(m, 2, copy_slice(c, view.schema.first)) ||
        !femu_ps_pb_set_str(m, 3, copy_slice(c, view.schema.last))) return NULL;
  }
  if (view.has_message_retention) {
    femu_ps_pb_msg_t *d = femu_ps_pb_mut_sub(a, topic, FEMU_PS_PB_TOPIC__MESSAGE_RETENTION_DURATION);
    if (d == NULL || !femu_ps_pb_set_i64(d, FEMU_PS_PB_DURATION__SECONDS, view.message_retention.seconds) ||
        !femu_ps_pb_set_i64(d, FEMU_PS_PB_DURATION__NANOS, view.message_retention.nanos)) {
      return NULL;
    }
  }
  if (view.has_storage_policy) {
    femu_ps_pb_msg_t *p = femu_ps_pb_mut_sub(a, topic, FEMU_PS_PB_TOPIC__MESSAGE_STORAGE_POLICY);
    if (p == NULL) return NULL;
    for (size_t i = 0U; i < view.region_count; i++) {
      if (!femu_ps_pb_add_str(a, p, FEMU_PS_PB_MESSAGE_STORAGE_POLICY__ALLOWED_PERSISTENCE_REGIONS,
                              copy_slice(c, view.allowed_persistence_regions[i]))) {
        return NULL;
      }
    }
    if (!femu_ps_pb_set_i64(p, FEMU_PS_PB_MESSAGE_STORAGE_POLICY__ENFORCE_IN_TRANSIT, view.enforce_in_transit ? 1 : 0)) {
      return NULL;
    }
  }
  if (femu_ps_grpc_renders_kms(view.kms_key_name.len) &&
      !femu_ps_pb_set_str(topic, FEMU_PS_PB_TOPIC__KMS_KEY_NAME, copy_slice(c, view.kms_key_name))) {
    return NULL;
  }
  for (size_t i = 0U; i < view.tag_count; i++) {
    if (!femu_ps_pb_map_put_str(a, topic, FEMU_PS_PB_TOPIC__TAGS, copy_slice(c, view.tags[i].key),
                                copy_slice(c, view.tags[i].value))) {
      return NULL;
    }
  }
  return topic;
}

/* `stored_topic(..).unwrap_or_default()` (publisher.rs:181): a listed topic always renders. */
static femu_ps_pb_msg_t *listed_topic(call_t *c, femu_slice_t name, femu_ps_error_t *err) {
  femu_ps_pb_msg_t *topic = stored_topic(c, name, err);
  if (topic != NULL) return topic;
  femu_ps_error_reset(err);
  return femu_ps_pb_new(&c->arena, FEMU_PS_PB_DESC_TOPIC);
}

static bool reply_topic(call_t *c, femu_slice_t name) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  c->response = stored_topic(c, name, &err);
  if (c->response == NULL) return femu_ps_grpc_failure_is_core((uint32_t)err.code) ? fail_core(c, &err) : fail_oom(c);
  return true;
}

static bool parse_topic(call_t *c, femu_slice_t name, femu_ps_name_t *out) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  return femu_ps_topic_name_parse(name, out, &err) || fail_core(c, &err);
}

static bool parse_subscription(call_t *c, femu_slice_t name, femu_ps_name_t *out) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  return femu_ps_subscription_name_parse(name, out, &err) || fail_core(c, &err);
}

/* `create_topic` (publisher.rs:59). */
static bool create_topic(call_t *c, femu_ps_pb_msg_t *request) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_topic_t options;
  if (!femu_ps_topic_from_pb(&c->arena, request, c->strict, &options, &err)) return fail_core(c, &err);
  if (!femu_ps_registry_create_topic(c->svc->reg, &options, &err)) return fail_core(c, &err);
  femu_ps_service_retry_dead_letters(c->svc, c->at);
  return reply_topic(c, options.name);
}

/* `TopicUpdatePaths::from_mask` (convert.rs:464) accepts only these paths, and at least one. */
static bool topic_mask_supported(const femu_ps_pb_msg_t *mask) {
  uint32_t n = femu_ps_pb_count(mask, FEMU_PS_PB_FIELD_MASK__PATHS);
  uint32_t known = 0U;
  while (known < n) {
    femu_slice_t path = femu_ps_pb_item_str(mask, FEMU_PS_PB_FIELD_MASK__PATHS, known);
    if (!femu_ps_schema_mask(path) && !femu_ps_grpc_topic_path(path.ptr, path.len) && !femu_ps_word_message_retention_duration(path.ptr, path.len)) break;
    known++;
  }
  return femu_ps_grpc_topic_update_supported(true, n, known, true);
}

/* `update_topic` (publisher.rs:97). */
static bool update_topic(call_t *c, femu_ps_pb_msg_t *request) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  if (!femu_ps_pb_validate_topic_update_options(request, c->strict, &err)) return fail_core(c, &err);
  const femu_ps_pb_msg_t *mask = femu_ps_pb_sub(request, FEMU_PS_PB_UPDATE_TOPIC_REQUEST__UPDATE_MASK);
  const femu_ps_pb_msg_t *topic = femu_ps_pb_sub(request, FEMU_PS_PB_UPDATE_TOPIC_REQUEST__TOPIC);
  if (!femu_ps_grpc_topic_update_supported(mask != NULL, 1U, 1U, topic != NULL) || !topic_mask_supported(mask)) {
    return fail_text(c, FEMU_PS_GRPC_UNIMPLEMENTED, "UpdateTopic is not supported by the Pub/Sub emulator");
  }
  femu_slice_t name = femu_ps_pb_str(topic, FEMU_PS_PB_TOPIC__NAME);
  femu_ps_name_t parsed;
  if (!parse_topic(c, name, &parsed)) return false;
  femu_ps_topic_update_t update;
  bool supported;
  if (!femu_ps_topic_update_from_mask(&c->arena, c->svc->reg, name, topic, mask, &update, &supported, &err)) {
    return fail_core(c, &err);
  }
  update.logical_now = c->at.logical;
  if (!femu_ps_registry_update_topic(c->svc->reg, name, &update, c->strict, &err)) return fail_core(c, &err);
  return reply_topic(c, name);
}

/* `publish` (publisher.rs:138). */
static bool publish(call_t *c, femu_ps_pb_msg_t *request) {
  femu_slice_t topic = femu_ps_pb_str(request, FEMU_PS_PB_PUBLISH_REQUEST__TOPIC);
  femu_ps_name_t parsed;
  if (!parse_topic(c, topic, &parsed)) return false;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  uint32_t count = femu_ps_pb_count(request, FEMU_PS_PB_PUBLISH_REQUEST__MESSAGES);
  if (c->strict) {
    femu_ps_pb_normalize(request);
    if (!femu_ps_admit_publish_request_size(femu_ps_pb_encoded_len(request), &err) ||
        !femu_ps_admit_message_count(count, &err)) {
      return fail_core(c, &err);
    }
  }
  /* Exactly `count` slots (one when there are none), on the heap so an overrun is visible to ASan. */
  femu_ps_message_t *messages =
      (femu_ps_message_t *)calloc(femu_ps_grpc_message_slots(count), sizeof(femu_ps_message_t));
  if (messages == NULL) return fail_oom(c);
  for (uint32_t i = 0U; i < count; i++) {
    const femu_ps_pb_msg_t *m = femu_ps_pb_item_sub(request, FEMU_PS_PB_PUBLISH_REQUEST__MESSAGES, i);
    if (!femu_ps_pb_message_read(&c->arena, m, &messages[i])) {
      free(messages);
      return fail_oom(c);
    }
  }
  femu_ps_published_t published;
  femu_ps_published_init(&published);
  bool accepted = femu_ps_service_publish(c->svc, topic, messages, count, c->at, &published, &err);
  free(messages);
  if (!accepted) {
    femu_ps_published_free(&published);
    return fail_core(c, &err);
  }
  femu_ps_service_retry_dead_letters(c->svc, c->at);
  femu_ps_pb_msg_t *response = new_msg(c, FEMU_PS_PB_DESC_PUBLISH_RESPONSE);
  bool ok = response != NULL;
  for (size_t i = 0U; i < published.count && ok; i++) {
    ok = femu_ps_pb_add_str(&c->arena, response, FEMU_PS_PB_PUBLISH_RESPONSE__MESSAGE_IDS,
                            copy_slice(c, published.messages[i]->message_id));
  }
  femu_ps_published_free(&published);
  if (!ok) return fail_oom(c);
  c->response = response;
  return true;
}

static bool get_topic(call_t *c, femu_ps_pb_msg_t *request) {
  femu_slice_t name = femu_ps_pb_str(request, FEMU_PS_PB_GET_TOPIC_REQUEST__TOPIC);
  femu_ps_name_t parsed;
  return parse_topic(c, name, &parsed) && reply_topic(c, name);
}

/* `list_topics` (publisher.rs:171). */
static bool list_topics(call_t *c, femu_ps_pb_msg_t *request) {
  femu_slice_t project;
  if (!project_of(c, femu_ps_pb_str(request, FEMU_PS_PB_LIST_TOPICS_REQUEST__PROJECT), &project)) return false;
  femu_ps_names_t names = {NULL, 0U};
  if (!femu_ps_registry_list_topics(c->svc->reg, project, &names)) return fail_oom(c);
  bool ok = paged(c, FEMU_PS_PB_DESC_LIST_TOPICS_RESPONSE, FEMU_PS_PB_LIST_TOPICS_RESPONSE__TOPICS,
                  FEMU_PS_PB_LIST_TOPICS_RESPONSE__NEXT_PAGE_TOKEN, join(c, "projects/", project, "/topics"),
                  names.items, names.count, (int32_t)femu_ps_pb_i64(request, FEMU_PS_PB_LIST_TOPICS_REQUEST__PAGE_SIZE),
                  femu_ps_pb_str(request, FEMU_PS_PB_LIST_TOPICS_REQUEST__PAGE_TOKEN), listed_topic);
  femu_ps_names_free(&names);
  return ok;
}

/* `list_topic_subscriptions` (publisher.rs:199). */
static bool list_topic_subscriptions(call_t *c, femu_ps_pb_msg_t *request) {
  femu_slice_t topic = femu_ps_pb_str(request, FEMU_PS_PB_LIST_TOPIC_SUBSCRIPTIONS_REQUEST__TOPIC);
  femu_ps_name_t parsed;
  if (!parse_topic(c, topic, &parsed)) return false;
  bool exists = femu_ps_registry_topic_exists(c->svc->reg, topic);
  uint32_t action = femu_ps_grpc_topic_subscriptions_action(exists, c->strict);
  if (action == 0U) {
    c->reply->status = FEMU_PS_GRPC_NOT_FOUND;
    femu_ps_buf_str(&c->reply->message, "Resource not found (resource=");
    femu_ps_buf_slice(&c->reply->message, parsed.id);
    femu_ps_buf_str(&c->reply->message, ").");
    return false;
  }
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_names_t names = {NULL, 0U};
  if (action == 1U && !femu_ps_registry_topic_subscriptions(c->svc->reg, topic, &names, &err)) return fail_core(c, &err);
  bool ok = paged(c, FEMU_PS_PB_DESC_LIST_TOPIC_SUBSCRIPTIONS_RESPONSE,
                  FEMU_PS_PB_LIST_TOPIC_SUBSCRIPTIONS_RESPONSE__SUBSCRIPTIONS,
                  FEMU_PS_PB_LIST_TOPIC_SUBSCRIPTIONS_RESPONSE__NEXT_PAGE_TOKEN, join(c, "", topic, "/subscriptions"),
                  names.items, names.count,
                  (int32_t)femu_ps_pb_i64(request, FEMU_PS_PB_LIST_TOPIC_SUBSCRIPTIONS_REQUEST__PAGE_SIZE),
                  femu_ps_pb_str(request, FEMU_PS_PB_LIST_TOPIC_SUBSCRIPTIONS_REQUEST__PAGE_TOKEN), NULL);
  femu_ps_names_free(&names);
  return ok;
}

/* `list_topic_snapshots` (publisher.rs:229). */
static bool list_topic_snapshots(call_t *c, femu_ps_pb_msg_t *request) {
  femu_slice_t topic = femu_ps_pb_str(request, FEMU_PS_PB_LIST_TOPIC_SNAPSHOTS_REQUEST__TOPIC);
  femu_ps_name_t parsed;
  if (!parse_topic(c, topic, &parsed)) return false;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_names_t names = {NULL, 0U};
  if (femu_ps_grpc_topic_snapshots_read(femu_ps_registry_topic_exists(c->svc->reg, topic), c->strict) &&
      !femu_ps_registry_list_topic_snapshots(c->svc->reg, topic, c->at.logical, &names, &err)) {
    return fail_core(c, &err);
  }
  bool ok = paged(c, FEMU_PS_PB_DESC_LIST_TOPIC_SNAPSHOTS_RESPONSE, FEMU_PS_PB_LIST_TOPIC_SNAPSHOTS_RESPONSE__SNAPSHOTS,
                  FEMU_PS_PB_LIST_TOPIC_SNAPSHOTS_RESPONSE__NEXT_PAGE_TOKEN, join(c, "", topic, "/snapshots"),
                  names.items, names.count,
                  (int32_t)femu_ps_pb_i64(request, FEMU_PS_PB_LIST_TOPIC_SNAPSHOTS_REQUEST__PAGE_SIZE),
                  femu_ps_pb_str(request, FEMU_PS_PB_LIST_TOPIC_SNAPSHOTS_REQUEST__PAGE_TOKEN), NULL);
  femu_ps_names_free(&names);
  return ok;
}

/* `delete_topic` (publisher.rs:262). */
static bool delete_topic(call_t *c, femu_ps_pb_msg_t *request) {
  femu_slice_t topic = femu_ps_pb_str(request, FEMU_PS_PB_DELETE_TOPIC_REQUEST__TOPIC);
  femu_ps_name_t parsed;
  if (!parse_topic(c, topic, &parsed)) return false;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  if (!femu_ps_registry_delete_topic(c->svc->reg, topic, &err)) return fail_core(c, &err);
  femu_ps_service_retry_dead_letters(c->svc, c->at);
  return empty_reply(c);
}

static bool detach_subscription(call_t *c, femu_ps_pb_msg_t *request) {
  (void)request;
  return fail_text(c, FEMU_PS_GRPC_UNIMPLEMENTED, "DetachSubscription is not supported by the Pub/Sub emulator");
}

/* --- Subscriptions --- */

/* `subscription_proto` (subscriber.rs:112), with strict's `x-goog-version` push attribute when `version` says. */
static bool reply_subscription(call_t *c, femu_slice_t name, bool always_version) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_pb_msg_t *sub = femu_ps_pb_subscription_of(&c->arena, c->svc->reg, name, c->strict, &err);
  if (sub == NULL) return femu_ps_grpc_failure_is_core((uint32_t)err.code) ? fail_core(c, &err) : fail_oom(c);
  {
    const femu_ps_pb_msg_t *push = femu_ps_pb_sub(sub, FEMU_PS_PB_SUBSCRIPTION__PUSH_CONFIG);
    bool has_endpoint = push != NULL && femu_ps_pb_str(push, FEMU_PS_PB_PUSH_CONFIG__PUSH_ENDPOINT).len > 0U;
    if (femu_ps_grpc_adds_version(c->strict, always_version, has_endpoint)) {
      femu_ps_pb_msg_t *slot = femu_ps_pb_mut_sub(&c->arena, sub, FEMU_PS_PB_SUBSCRIPTION__PUSH_CONFIG);
      if (slot == NULL || !femu_ps_pb_map_put_str(&c->arena, slot, FEMU_PS_PB_PUSH_CONFIG__ATTRIBUTES,
                                                  femu_slice_from_cstr("x-goog-version"), femu_slice_from_cstr("v1"))) {
        return fail_oom(c);
      }
    }
  }
  c->response = sub;
  return true;
}

/* `create_subscription` (subscriber.rs:261). */
static bool create_subscription(call_t *c, femu_ps_pb_msg_t *request) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_subscription_config_t config;
  if (!femu_ps_pb_subscription_read_with_policy(&c->arena, request, c->strict, &config, &err)) {
    return fail_core(c, &err);
  }
  if (!femu_ps_registry_create_subscription(c->svc->reg, &config, &err)) return fail_core(c, &err);
  femu_ps_service_retry_dead_letters(c->svc, c->at);
  return reply_subscription(c, config.name, false);
}

static bool get_subscription(call_t *c, femu_ps_pb_msg_t *request) {
  femu_slice_t name = femu_ps_pb_str(request, FEMU_PS_PB_GET_SUBSCRIPTION_REQUEST__SUBSCRIPTION);
  femu_ps_name_t parsed;
  if (!parse_subscription(c, name, &parsed)) return false;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_pb_msg_t *sub = femu_ps_pb_subscription_of(&c->arena, c->svc->reg, name, c->strict, &err);
  if (sub == NULL) return femu_ps_grpc_failure_is_core((uint32_t)err.code) ? fail_core(c, &err) : fail_oom(c);
  c->response = sub;
  return true;
}

/* `update_subscription` (subscriber.rs:303). */
static bool update_subscription(call_t *c, femu_ps_pb_msg_t *request) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_slice_t name;
  femu_ps_subscription_update_t update;
  if (!femu_ps_pb_subscription_update_read(&c->arena, c->svc->reg, request, c->strict, &name, &update, &err)) {
    return fail_core(c, &err);
  }
  if (!femu_ps_registry_update_subscription(c->svc->reg, name, &update, c->strict, &err)) return fail_core(c, &err);
  femu_ps_service_after_mode_change(c->svc, name, c->at);
  return reply_subscription(c, name, true);
}

static femu_ps_pb_msg_t *listed_subscription(call_t *c, femu_slice_t name, femu_ps_error_t *err) {
  return femu_ps_pb_subscription_of(&c->arena, c->svc->reg, name, c->strict, err);
}

/* `list_subscriptions` (subscriber.rs:409). */
static bool list_subscriptions(call_t *c, femu_ps_pb_msg_t *request) {
  femu_slice_t project;
  if (!project_of(c, femu_ps_pb_str(request, FEMU_PS_PB_LIST_SUBSCRIPTIONS_REQUEST__PROJECT), &project)) return false;
  femu_ps_names_t names = {NULL, 0U};
  if (!femu_ps_registry_list_subscriptions(c->svc->reg, project, &names)) return fail_oom(c);
  bool ok = paged(c, FEMU_PS_PB_DESC_LIST_SUBSCRIPTIONS_RESPONSE, FEMU_PS_PB_LIST_SUBSCRIPTIONS_RESPONSE__SUBSCRIPTIONS,
                  FEMU_PS_PB_LIST_SUBSCRIPTIONS_RESPONSE__NEXT_PAGE_TOKEN,
                  join(c, "projects/", project, "/subscriptions"), names.items, names.count,
                  (int32_t)femu_ps_pb_i64(request, FEMU_PS_PB_LIST_SUBSCRIPTIONS_REQUEST__PAGE_SIZE),
                  femu_ps_pb_str(request, FEMU_PS_PB_LIST_SUBSCRIPTIONS_REQUEST__PAGE_TOKEN), listed_subscription);
  femu_ps_names_free(&names);
  return ok;
}

/* `delete_subscription` (subscriber.rs:440). */
static bool delete_subscription(call_t *c, femu_ps_pb_msg_t *request) {
  femu_slice_t name = femu_ps_pb_str(request, FEMU_PS_PB_DELETE_SUBSCRIPTION_REQUEST__SUBSCRIPTION);
  femu_ps_name_t parsed;
  if (!parse_subscription(c, name, &parsed)) return false;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  if (!femu_ps_registry_delete_subscription(c->svc->reg, name, &err)) return fail_core(c, &err);
  femu_ps_service_retry_dead_letters(c->svc, c->at);
  return empty_reply(c);
}

/* `modify_ack_deadline` (subscriber.rs:455). */
static bool modify_ack_deadline(call_t *c, femu_ps_pb_msg_t *request) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_pb_ack_t ack;
  if (!femu_ps_pb_modify_ack_deadline_request_read(&c->arena, request, c->strict, &ack, &err) ||
      !femu_ps_service_modify_ack_deadline(c->svc, ack.subscription, ack.ack_ids, ack.ack_id_count,
                                           ack.ack_deadline_seconds, c->at, &err)) {
    return fail_core(c, &err);
  }
  return empty_reply(c);
}

/* `acknowledge` (subscriber.rs:476). */
static bool acknowledge(call_t *c, femu_ps_pb_msg_t *request) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_pb_ack_t ack;
  if (!femu_ps_pb_acknowledge_request_read(&c->arena, request, c->strict, &ack, &err) ||
      !femu_ps_service_acknowledge(c->svc, ack.subscription, ack.ack_ids, ack.ack_id_count, c->at, &err)) {
    return fail_core(c, &err);
  }
  return empty_reply(c);
}

/* `pull` (subscriber.rs:493) with `pull_unary` (lib.rs:1101): a strict Pull that finds nothing and may wait is marked
 * for the caller to poll again. */
static bool pull(call_t *c, femu_ps_pb_msg_t *request) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_pb_pull_t req;
  if (!femu_ps_pb_pull_request_read(c->svc->reg, request, c->strict, &req, &err)) return fail_core(c, &err);
  femu_ps_pull_result_t result;
  femu_ps_pull_result_init(&result);
  bool report = false;
  femu_ps_pull_request_t plan = {.max = req.max_messages, .separate_unkeyed = c->strict,
                                 .grpc = true, .grpc_strict = c->strict};
  if (!femu_ps_service_pull_admitted(c->svc, req.subscription, &plan, c->at, &result, &report, &err)) {
    femu_ps_pull_result_free(&result);
    return fail_core(c, &err);
  }
  femu_ps_pb_received_t *received = (femu_ps_pb_received_t *)femu_arena_calloc(
      &c->arena, result.received_count + 1U, sizeof(femu_ps_pb_received_t));
  bool ok = received != NULL;
  for (size_t i = 0U; i < result.received_count && ok; i++) {
    const femu_ps_received_t *r = &result.received[i];
    received[i].ack_id = copy_slice(c, femu_slice_from_bytes((const uint8_t *)r->ack_id, r->ack_id_len));
    received[i].message = &r->message->message;
    received[i].message_id = r->message->message_id;
    received[i].publish_time_nanos = r->message->publish_nanos;
    received[i].delivery_attempt = r->delivery_attempt;
  }
  femu_ps_pb_msg_t *response =
      ok ? femu_ps_pb_pull_response_new(&c->arena, received, result.received_count, report, c->strict) : NULL;
  if (response == NULL) {
    femu_ps_pull_result_free(&result);
    return fail_oom(c);
  }
  /* The response borrows the stored messages: encode it before the result lets them go. */
  bool encoded = encode_response(c, response);
  c->reply->may_wait = femu_ps_grpc_pull_may_wait(c->strict, req.return_immediately, result.received_count);
  femu_ps_pull_result_free(&result);
  if (!encoded) return false;
  c->response = response;
  c->encoded = true;
  return true;
}

/* `modify_push_config` (subscriber.rs:690). */
static bool modify_push_config(call_t *c, femu_ps_pb_msg_t *request) {
  femu_slice_t name = femu_ps_pb_str(request, FEMU_PS_PB_MODIFY_PUSH_CONFIG_REQUEST__SUBSCRIPTION);
  femu_ps_name_t parsed;
  if (!parse_subscription(c, name, &parsed)) return false;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_subscription_update_t change = {.set_push_config = true};
  if (!femu_ps_pb_push_config_read(&c->arena, femu_ps_pb_sub(request, FEMU_PS_PB_MODIFY_PUSH_CONFIG_REQUEST__PUSH_CONFIG),
                                   c->strict, &change.push_endpoint, &change.push_attributes, &change.push_attribute_count,
                                   &change.wrapper_mode, &err) ||
      !femu_ps_registry_update_subscription(c->svc->reg, name, &change, false, &err)) {
    return fail_core(c, &err);
  }
  femu_ps_service_after_mode_change(c->svc, name, c->at);
  return empty_reply(c);
}

/* --- Snapshots --- */

static femu_ps_pb_msg_t *snapshot_pb(call_t *c, const femu_ps_snapshot_t *view) {
  return femu_ps_pb_snapshot_new(&c->arena, copy_slice(c, view->name), copy_slice(c, view->topic),
                                 view->expire_at_nanos, view->labels, view->label_count);
}

static bool reply_snapshot(call_t *c, const femu_ps_snapshot_t *view) {
  c->response = snapshot_pb(c, view);
  return c->response != NULL || fail_oom(c);
}

static femu_ps_pb_msg_t *listed_snapshot(call_t *c, femu_slice_t name, femu_ps_error_t *err) {
  femu_ps_snapshot_t view;
  if (!femu_ps_registry_get_snapshot(c->svc->reg, name, c->at.logical, &view, err)) return NULL;
  return snapshot_pb(c, &view);
}

static bool get_snapshot(call_t *c, femu_ps_pb_msg_t *request) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_snapshot_t view;
  if (!femu_ps_registry_get_snapshot(c->svc->reg, femu_ps_pb_str(request, FEMU_PS_PB_GET_SNAPSHOT_REQUEST__SNAPSHOT),
                                     c->at.logical, &view, &err)) {
    return fail_core(c, &err);
  }
  return reply_snapshot(c, &view);
}

/* `list_snapshots` (subscriber.rs:725). */
static bool list_snapshots(call_t *c, femu_ps_pb_msg_t *request) {
  femu_slice_t project;
  if (!project_of(c, femu_ps_pb_str(request, FEMU_PS_PB_LIST_SNAPSHOTS_REQUEST__PROJECT), &project)) return false;
  femu_ps_names_t names = {NULL, 0U};
  if (!femu_ps_registry_list_snapshots(c->svc->reg, project, c->at.logical, &names)) return fail_oom(c);
  bool ok = paged(c, FEMU_PS_PB_DESC_LIST_SNAPSHOTS_RESPONSE, FEMU_PS_PB_LIST_SNAPSHOTS_RESPONSE__SNAPSHOTS,
                  FEMU_PS_PB_LIST_SNAPSHOTS_RESPONSE__NEXT_PAGE_TOKEN, join(c, "projects/", project, "/snapshots"),
                  names.items, names.count,
                  (int32_t)femu_ps_pb_i64(request, FEMU_PS_PB_LIST_SNAPSHOTS_REQUEST__PAGE_SIZE),
                  femu_ps_pb_str(request, FEMU_PS_PB_LIST_SNAPSHOTS_REQUEST__PAGE_TOKEN), listed_snapshot);
  femu_ps_names_free(&names);
  return ok;
}

/* `create_snapshot` (subscriber.rs:753). */
static bool create_snapshot(call_t *c, femu_ps_pb_msg_t *request) {
  femu_slice_t subscription = femu_ps_pb_str(request, FEMU_PS_PB_CREATE_SNAPSHOT_REQUEST__SUBSCRIPTION);
  femu_ps_name_t parsed;
  if (!parse_subscription(c, subscription, &parsed)) return false;
  femu_slice_t name = femu_ps_pb_str(request, FEMU_PS_PB_CREATE_SNAPSHOT_REQUEST__NAME);
  const femu_ps_attr_t *labels;
  size_t label_count;
  if (!femu_ps_pb_map_attrs(&c->arena, request, FEMU_PS_PB_CREATE_SNAPSHOT_REQUEST__LABELS, &labels, &label_count)) {
    return fail_oom(c);
  }
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_snapshot_t view;
  if (!femu_ps_create_snapshot(c->svc->reg, name, subscription, labels, label_count, c->at.logical, &view, &err)) {
    femu_ps_pb_snapshot_creation_error(name, c->strict, &err);
    return fail_core(c, &err);
  }
  return reply_snapshot(c, &view);
}

/* `update_snapshot` (subscriber.rs:778). */
static bool update_snapshot(call_t *c, femu_ps_pb_msg_t *request) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_slice_t name;
  const femu_ps_attr_t *labels;
  size_t label_count;
  femu_ps_snapshot_t view;
  if (!femu_ps_pb_update_snapshot_request_read(&c->arena, request, &name, &labels, &label_count, &err) ||
      !femu_ps_registry_update_snapshot(c->svc->reg, name, labels, label_count, c->at.logical, &view, &err)) {
    return fail_core(c, &err);
  }
  return reply_snapshot(c, &view);
}

static bool delete_snapshot(call_t *c, femu_ps_pb_msg_t *request) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  if (!femu_ps_registry_delete_snapshot(c->svc->reg, femu_ps_pb_str(request, FEMU_PS_PB_DELETE_SNAPSHOT_REQUEST__SNAPSHOT),
                                        c->at.logical, &err)) {
    return fail_core(c, &err);
  }
  return empty_reply(c);
}

/* `from_timestamp` (convert.rs) as i64 nanoseconds; an instant past the broker's range saturates (it is past every
 * stored stamp). */
/* A timestamp in nanoseconds: past the range of whole seconds that fit, the bound on that side; otherwise
 * `seconds * 10^9 + nanos`, saturating at both ends. */
static int64_t timestamp_nanos(int64_t seconds, int32_t nanos)
  _ensures(seconds > 9223372036 ==> return == 9223372036854775807)
  _ensures(seconds < -9223372036 ==> return == -9223372036854775807 - 1)
  _ensures((-9223372036 <= seconds && seconds <= 9223372036) ==>
           (_specint)return == ((_specint)seconds * 1000000000 + nanos > 9223372036854775807 ? 9223372036854775807 :
                                ((_specint)seconds * 1000000000 + nanos < -9223372036854775808 ? -9223372036854775808 :
                                 (_specint)seconds * 1000000000 + nanos)))
{
  if (seconds > 9223372036LL) return INT64_MAX;
  if (seconds < -9223372036LL) return INT64_MIN;
  int64_t scaled = seconds * 1000000000LL;
  if (nanos > 0 && scaled > INT64_MAX - nanos) return INT64_MAX;
  if (nanos < 0 && scaled < INT64_MIN - nanos) return INT64_MIN;
  return scaled + nanos;
}

/* `seek` (subscriber.rs:823). */
static bool seek(call_t *c, femu_ps_pb_msg_t *request) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_pb_seek_t target;
  if (!femu_ps_pb_seek_request_read(request, c->strict, &target, &err)) return fail_core(c, &err);
  bool ok = target.to_snapshot
                ? femu_ps_service_seek_to_snapshot(c->svc, target.subscription, target.snapshot, c->at, &err)
                : femu_ps_service_seek_to_time(c->svc, target.subscription, timestamp_nanos(target.time.seconds, target.time.nanos), c->at, &err);
  if (!ok) return fail_core(c, &err);
  return empty_reply(c);
}

/* --- Dispatch --- */

typedef bool (*handler_fn_t)(call_t *c, femu_ps_pb_msg_t *request);

typedef struct {
  const char *path;
  const femu_ps_pb_desc_t *request;
  handler_fn_t handler;
} method_t;

/* SchemaService is separate from the Publisher/Subscriber descriptor set. Fields are in wire tag order. */
#define SC_FIELD(tag, kind, card, group, name, sub) \
  {tag, FEMU_PS_PB_KIND_##kind, FEMU_PS_PB_CARD_##card, group, 0, #name, #name, #name, sub}
#define SC_VALUE(tag, kind, name) SC_FIELD(tag, kind, SINGULAR, 0, name, NULL)
#define SC_DESC(id, type, ...) \
  static const femu_ps_pb_field_t id##_fields[] = { __VA_ARGS__ }; \
  static const femu_ps_pb_desc_t id = {"google.pubsub.v1." #type, #type, id##_fields, schema_order, \
                                       sizeof(id##_fields) / sizeof(id##_fields[0])}
static const uint16_t schema_order[] = {0, 1, 2, 3, 4};
SC_DESC(sc_schema, Schema, SC_VALUE(1, STRING, name), SC_VALUE(2, ENUM, type), SC_VALUE(3, STRING, definition),
        SC_VALUE(4, STRING, revision_id), SC_FIELD(6, MESSAGE, OPTIONAL, 0, revision_create_time, FEMU_PS_PB_DESC_TIMESTAMP));
SC_DESC(sc_create, CreateSchemaRequest, SC_VALUE(1, STRING, parent), SC_FIELD(2, MESSAGE, OPTIONAL, 0, schema, &sc_schema),
        SC_VALUE(3, STRING, schema_id));
SC_DESC(sc_get, GetSchemaRequest, SC_VALUE(1, STRING, name), SC_VALUE(2, ENUM, view));
SC_DESC(sc_list, ListSchemasRequest, SC_VALUE(1, STRING, parent), SC_VALUE(2, ENUM, view),
        SC_VALUE(3, INT32, page_size), SC_VALUE(4, STRING, page_token));
SC_DESC(sc_page, ListSchemasResponse, SC_FIELD(1, MESSAGE, REPEATED, 0, schemas, &sc_schema), SC_VALUE(2, STRING, next_page_token));
SC_DESC(sc_delete, DeleteSchemaRequest, SC_VALUE(1, STRING, name));
SC_DESC(sc_validate, ValidateSchemaRequest, SC_VALUE(1, STRING, parent), SC_FIELD(2, MESSAGE, OPTIONAL, 0, schema, &sc_schema));
SC_DESC(sc_message, ValidateMessageRequest, SC_VALUE(1, STRING, parent), SC_FIELD(2, STRING, ONEOF, 1, name, NULL),
        SC_FIELD(3, MESSAGE, ONEOF, 1, schema, &sc_schema), SC_VALUE(4, BYTES, message), SC_VALUE(5, ENUM, encoding));
#undef SC_DESC
#undef SC_VALUE
#undef SC_FIELD

static bool schema_grpc(call_t *c, femu_ps_pb_msg_t *request) {
  const femu_ps_pb_desc_t *d = request->desc;
  ps_request q = {.action = d == &sc_create ? SC_CREATE : d == &sc_get ? SC_GET : d == &sc_list ? SC_LIST :
                            d == &sc_delete ? SC_DELETE : d == &sc_validate ? SC_VALIDATE : SC_MESSAGE};
  femu_slice_t target = femu_ps_pb_str(request, 0);
  if (q.action == SC_GET || q.action == SC_DELETE) {
    q.name = target;
    if (!femu_ps_name_split(target, "schemas", &q.project, &q.id))
      return fail_text(c, FEMU_PS_GRPC_INVALID_ARGUMENT, "Invalid schema name");
  } else if (!project_of(c, target, &q.project)) return false;
  if (q.action == SC_GET || q.action == SC_LIST) {
    int64_t view = femu_ps_pb_i64(request, 1);
    q.full = view == 2 || (view == 0 && q.action == SC_GET);
  }
  if (q.action == SC_LIST) {
    q.size = (int32_t)femu_ps_pb_i64(request, 2);
    q.token = femu_ps_pb_str(request, 3);
  }
  if (q.action == SC_CREATE) q.id = femu_ps_pb_str(request, 2);
  if (q.action == SC_MESSAGE) {
    q.name = femu_ps_pb_str(request, 1);
    q.message = femu_ps_pb_str(request, 3);
    q.encoding = (int)femu_ps_pb_i64(request, 4);
  }
  if (q.action == SC_CREATE || q.action == SC_VALIDATE || (q.action == SC_MESSAGE && !q.name.len)) {
    const femu_ps_pb_msg_t *schema = femu_ps_pb_sub(request, q.action == SC_MESSAGE ? 2 : 1);
    if (!schema) return fail_text(c, FEMU_PS_GRPC_INVALID_ARGUMENT, "Missing schema");
    q.type = (int)femu_ps_pb_i64(schema, 1);
    q.definition = femu_ps_pb_str(schema, 2);
  }
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  ps_result r;
  if (!femu_ps_schema_call(c->svc->reg, q, c->at.logical, &r, &err)) return fail_core(c, &err);
  bool list = q.action == SC_LIST;
  if (!list && !r.count) return empty_reply(c);
  c->response = new_msg(c, list ? &sc_page : &sc_schema);
  if (!c->response) return false;
  if (r.token.len && !femu_ps_pb_set_str(c->response, 1, r.token)) return fail_oom(c);
  ps_schema *s = r.first;
  for (size_t i = 0; i < r.count; i++, s = s->next) {
    femu_ps_pb_msg_t *m = list ? femu_ps_pb_add_sub(&c->arena, c->response, 0) : c->response;
    if (!m || !femu_ps_pb_set_str(m, 0, s->name) || !femu_ps_pb_set_i64(m, 1, s->type) ||
        ((q.full || q.action == SC_CREATE) && !femu_ps_pb_set_str(m, 2, s->definition)) ||
        !femu_ps_pb_set_str(m, 3, s->revision)) return fail_oom(c);
    femu_ps_pb_msg_t *time = femu_ps_pb_mut_sub(&c->arena, m, 4);
    if (!time) return fail_oom(c);
    femu_ps_pb_time_t stamp;
    femu_ps_pb_time_from_nanos(s->created, &stamp);
    femu_ps_pb_time_write(time, stamp);
  }
  return true;
}

static const method_t *find_method(femu_slice_t path) {
  static const method_t schemas[] = {
      {"/google.pubsub.v1.SchemaService/CreateSchema", &sc_create, schema_grpc},
      {"/google.pubsub.v1.SchemaService/GetSchema", &sc_get, schema_grpc},
      {"/google.pubsub.v1.SchemaService/ListSchemas", &sc_list, schema_grpc},
      {"/google.pubsub.v1.SchemaService/DeleteSchema", &sc_delete, schema_grpc},
      {"/google.pubsub.v1.SchemaService/ValidateSchema", &sc_validate, schema_grpc},
      {"/google.pubsub.v1.SchemaService/ValidateMessage", &sc_message, schema_grpc},
  };
  static const method_t k_methods[] = {
      {PUBLISHER_PREFIX "CreateTopic", FEMU_PS_PB_DESC_TOPIC, create_topic},
      {PUBLISHER_PREFIX "UpdateTopic", FEMU_PS_PB_DESC_UPDATE_TOPIC_REQUEST, update_topic},
      {PUBLISHER_PREFIX "Publish", FEMU_PS_PB_DESC_PUBLISH_REQUEST, publish},
      {PUBLISHER_PREFIX "GetTopic", FEMU_PS_PB_DESC_GET_TOPIC_REQUEST, get_topic},
      {PUBLISHER_PREFIX "ListTopics", FEMU_PS_PB_DESC_LIST_TOPICS_REQUEST, list_topics},
      {PUBLISHER_PREFIX "ListTopicSubscriptions", FEMU_PS_PB_DESC_LIST_TOPIC_SUBSCRIPTIONS_REQUEST,
       list_topic_subscriptions},
      {PUBLISHER_PREFIX "ListTopicSnapshots", FEMU_PS_PB_DESC_LIST_TOPIC_SNAPSHOTS_REQUEST, list_topic_snapshots},
      {PUBLISHER_PREFIX "DeleteTopic", FEMU_PS_PB_DESC_DELETE_TOPIC_REQUEST, delete_topic},
      {PUBLISHER_PREFIX "DetachSubscription", FEMU_PS_PB_DESC_DETACH_SUBSCRIPTION_REQUEST, detach_subscription},
      {SUBSCRIBER_PREFIX "CreateSubscription", FEMU_PS_PB_DESC_SUBSCRIPTION, create_subscription},
      {SUBSCRIBER_PREFIX "GetSubscription", FEMU_PS_PB_DESC_GET_SUBSCRIPTION_REQUEST, get_subscription},
      {SUBSCRIBER_PREFIX "UpdateSubscription", FEMU_PS_PB_DESC_UPDATE_SUBSCRIPTION_REQUEST, update_subscription},
      {SUBSCRIBER_PREFIX "ListSubscriptions", FEMU_PS_PB_DESC_LIST_SUBSCRIPTIONS_REQUEST, list_subscriptions},
      {SUBSCRIBER_PREFIX "DeleteSubscription", FEMU_PS_PB_DESC_DELETE_SUBSCRIPTION_REQUEST, delete_subscription},
      {SUBSCRIBER_PREFIX "ModifyAckDeadline", FEMU_PS_PB_DESC_MODIFY_ACK_DEADLINE_REQUEST, modify_ack_deadline},
      {SUBSCRIBER_PREFIX "Acknowledge", FEMU_PS_PB_DESC_ACKNOWLEDGE_REQUEST, acknowledge},
      {SUBSCRIBER_PREFIX "Pull", FEMU_PS_PB_DESC_PULL_REQUEST, pull},
      {SUBSCRIBER_PREFIX "ModifyPushConfig", FEMU_PS_PB_DESC_MODIFY_PUSH_CONFIG_REQUEST, modify_push_config},
      {SUBSCRIBER_PREFIX "GetSnapshot", FEMU_PS_PB_DESC_GET_SNAPSHOT_REQUEST, get_snapshot},
      {SUBSCRIBER_PREFIX "ListSnapshots", FEMU_PS_PB_DESC_LIST_SNAPSHOTS_REQUEST, list_snapshots},
      {SUBSCRIBER_PREFIX "CreateSnapshot", FEMU_PS_PB_DESC_CREATE_SNAPSHOT_REQUEST, create_snapshot},
      {SUBSCRIBER_PREFIX "UpdateSnapshot", FEMU_PS_PB_DESC_UPDATE_SNAPSHOT_REQUEST, update_snapshot},
      {SUBSCRIBER_PREFIX "DeleteSnapshot", FEMU_PS_PB_DESC_DELETE_SNAPSHOT_REQUEST, delete_snapshot},
      {SUBSCRIBER_PREFIX "Seek", FEMU_PS_PB_DESC_SEEK_REQUEST, seek},
  };
  /* The table is in the order of femu_ps_grpc_method_of's indexes. */
  uint32_t k = femu_ps_grpc_method_of(path.ptr, path.len);
  if (k < sizeof(k_methods) / sizeof(k_methods[0])) return &k_methods[k];
  for (size_t i = 0; i < sizeof(schemas) / sizeof(schemas[0]); i++)
    if (femu_slice_eq(path, femu_slice_from_cstr(schemas[i].path))) return &schemas[i];
  return NULL;
}

bool femu_ps_grpc_unary(femu_ps_service_t *svc, femu_slice_t path, const femu_slice_t *authorization,
                        size_t authorization_count, bool api_key, femu_slice_t request, femu_ps_reading_t at,
                        femu_ps_grpc_reply_t *reply) {
  uint32_t service = femu_ps_grpc_service_of(path.ptr, path.len);
  if (service == 0U && !femu_ps_grpc_is_service_path(path)) return false;
  reply->status = FEMU_PS_GRPC_OK;
  reply->may_wait = false;
  /* authentication.rs: before routing, so an unknown method is refused the same way. */
  uint32_t denied = femu_ps_grpc_auth_status(
      (uint32_t)femu_ps_authenticate(svc, authorization, authorization_count, api_key, femu_slice_from_bytes(NULL, 0U)));
  if (denied != FEMU_PS_GRPC_OK) {
    reply->status = denied;
    femu_ps_buf_str(&reply->message, denied == FEMU_PS_GRPC_PERMISSION_DENIED ? FEMU_PS_MISSING_CREDENTIAL_MESSAGE
                                                                               : FEMU_PS_INVALID_CREDENTIAL_MESSAGE);
    return true;
  }
  const method_t *method = find_method(path);
  if (method == NULL) {
    reply->status = FEMU_PS_GRPC_UNIMPLEMENTED;
    return true;
  }
  /* lib.rs:2127: the strict Publisher decodes one byte past the bound. */
  uint64_t limit = femu_ps_grpc_decode_limit(svc->strict, service);
  if (request.len > limit) {
    femu_ps_grpc_too_large(reply, "decoded", request.len, limit);
    return true;
  }
  call_t c;
  memset(&c, 0, sizeof(c));
  c.svc = svc;
  c.at = at;
  c.strict = svc->strict;
  c.reply = reply;
  if (!femu_arena_init(&c.arena, 4096U)) {
    fail_oom(&c);
    return true;
  }
  femu_ps_pb_error_t perr;
  femu_ps_pb_msg_t *decoded = femu_ps_pb_decode(&c.arena, method->request, request.ptr, request.len, &perr);
  if (decoded == NULL) {
    /* prost's `DecodeError` display as tonic reports it (codec/prost.rs:144). */
    reply->status = femu_ps_grpc_decode_status((uint32_t)perr.status);
    femu_ps_pb_error_format(&perr, &reply->message);
  } else if (method->handler(&c, decoded)) {
    if (!c.encoded) (void)encode_response(&c, c.response);
  } else if (femu_ps_grpc_failed_status(reply->status) != reply->status) {
    fail_oom(&c);
  }
  if (reply->status != FEMU_PS_GRPC_OK) {
    femu_ps_buf_free(&reply->response);
    femu_ps_buf_init(&reply->response);
    reply->may_wait = false;
  }
  femu_arena_destroy(&c.arena);
  return true;
}
