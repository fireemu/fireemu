#ifndef FEMU_PS_REGISTRY_H
#define FEMU_PS_REGISTRY_H

/* The Pub/Sub registry (`fireemu_core_pubsub::state::PubSubState`, state.rs, without the delivery state machine):
 * topics, subscriptions and snapshots by full resource name, their limits, list pagination with the strict profile's
 * issued cursors (pagination.rs, state.rs:498-548), resource IAM policies with compare-and-swap etags (iam.rs) and the
 * validation of a subscription's configuration (subscription.rs:139-207, configuration.rs).
 *
 * One registry serves every project: names are project-qualified, a list only returns the resources of the project it
 * names, and a snapshot must live in its subscription's project. Like the reference, the limits count the whole
 * registry.
 *
 * Every function that takes a topic or subscription name parses it first (`TopicName::parse` /
 * `SubscriptionName::parse`), so NUL, control characters, `/` and overlong names never become keys. Strings handed in
 * are copied; views handed out point into the registry and stay valid until the next mutating call.
 *
 * A mutating call either completes or leaves the registry exactly as it was: every allocation happens before the first
 * change. When memory runs out the call fails with FEMU_PS_RESOURCE_EXHAUSTED and `out_of_memory` set (the reference
 * aborts instead).
 *
 * Each subscription carries its delivery state (the message log and leases, femu_ps_delivery.h), created and freed
 * with the entry, and the registry holds the broker-wide message counter and ack id stream.
 *
 * Not here: dead-letter forwarding (PS-5), the messages a snapshot captures and its byte budget (PS-6). */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_ps_error.h"
#include "femu_ps_filter.h"
#include "femu_ps_message.h"
#include "femu_slice.h"
#include "pal.h"

/* state.rs:29-39 */
#define FEMU_PS_MAX_TOPICS 10000U
#define FEMU_PS_MAX_SUBSCRIPTIONS 10000U
#define FEMU_PS_MAX_SNAPSHOTS 10000U
#define FEMU_PS_SNAPSHOT_TTL_SECONDS 604800LL
#define FEMU_PS_MIN_SNAPSHOT_TTL_SECONDS 3600LL
/* subscription.rs:20-32 */
#define FEMU_PS_DEFAULT_ACK_DEADLINE_SECONDS 10U
#define FEMU_PS_MIN_ACK_DEADLINE_SECONDS 10U
#define FEMU_PS_MAX_ACK_DEADLINE_SECONDS 600U
#define FEMU_PS_MIN_DEAD_LETTER_ATTEMPTS 5U
#define FEMU_PS_MAX_DEAD_LETTER_ATTEMPTS 100U
#define FEMU_PS_DEFAULT_RETRY_MINIMUM_BACKOFF_SECONDS 10LL
#define FEMU_PS_MAX_RETRY_BACKOFF_SECONDS 600LL
/* pagination.rs:44 */
#define FEMU_PS_MAX_PAGE_SIZE 1000

/* An opaque page token is 26 characters, a policy etag 4 (fresh) or 12 (after a write). */
#define FEMU_PS_PAGE_TOKEN_LEN 26U
#define FEMU_PS_ETAG_MAX_LEN 12U

/* A signed duration: `seconds * 10^9 + nanos` nanoseconds with `nanos` in [0, 999999999] (the reference keeps an
 * i128 count of nanoseconds; every value a protobuf `Duration` can carry fits here). */
typedef struct {
  int64_t seconds;
  int32_t nanos;
} femu_ps_duration_t;

/* --- C-with-PAL kernels (scripts/verify-pal.sh) --- */

/* Project reset keeps (0), removes (1), or detaches (2) a subscription. */
uint32_t femu_ps_reset_action(bool owned, bool loses_topic)
  _ensures(owned ==> return == 1)
  _ensures((!owned && loses_topic) ==> return == 2)
  _ensures((!owned && !loses_topic) ==> return == 0);
/* Whether `page_size` is admitted: strict takes 0..=1000, the emulator anything (pagination.rs:43-61). */
bool femu_ps_page_size_ok(bool strict, int32_t page_size)
  _ensures(return == (!strict || (page_size >= 0 && page_size <= 1000)));
/* Resources per page: strict 0 means all (4294967295 here), the emulator reads 0 and negatives as 1000. */
uint32_t femu_ps_page_limit(bool strict, int32_t page_size)
  _ensures(return >= 1)
  _ensures((strict && page_size <= 0) ==> return == 4294967295U)
  _ensures((!strict && page_size <= 0) ==> return == 1000);
/* The end of the page that starts at `start`: `min(start + limit, count)` without overflow. */
uint32_t femu_ps_page_end(uint32_t start, uint32_t limit, uint32_t count)
  _requires(start <= count)
  _ensures(return >= start && return <= count)
  _ensures(return - start <= limit);
/* Orders two durations: -1, 0 or 1. */
int32_t femu_ps_duration_cmp(int64_t a_seconds, int32_t a_nanos, int64_t b_seconds, int32_t b_nanos)
  _requires(a_nanos >= 0 && a_nanos <= 999999999 && b_nanos >= 0 && b_nanos <= 999999999)
  _ensures(return >= -1 && return <= 1)
  _ensures((a_seconds == b_seconds && a_nanos == b_nanos) ==> return == 0)
  _ensures(a_seconds < b_seconds ==> return == -1)
  _ensures(a_seconds > b_seconds ==> return == 1)
  _ensures((a_seconds == b_seconds && a_nanos < b_nanos) ==> return == -1)
  _ensures((a_seconds == b_seconds && a_nanos > b_nanos) ==> return == 1);
/* `validate_retention` (configuration.rs:71): 10 minutes ..= 31 days. */
bool femu_ps_retention_in_bounds(int64_t seconds, int32_t nanos)
  _requires(nanos >= 0 && nanos <= 999999999)
  _ensures(return == (seconds >= 600 && (seconds < 2678400 || (seconds == 2678400 && nanos == 0))));
/* A retry backoff (subscription.rs:162): 0 ..= 10 minutes. */
bool femu_ps_backoff_in_bounds(int64_t seconds, int32_t nanos)
  _requires(nanos >= 0 && nanos <= 999999999)
  _ensures(return == (seconds >= 0 && (seconds < 600 || (seconds == 600 && nanos == 0))));
/* The next policy incarnation (state.rs:377): 1..=16777215, or 0 when the space is exhausted. */
uint32_t femu_ps_policy_next_incarnation(uint32_t current)
  _ensures(current < 16777215U ==> return == current + 1)
  _ensures(current >= 16777215U ==> return == 0);
/* The next policy revision (iam.rs:65): below 2^48, or 0 when the space is exhausted. */
uint64_t femu_ps_policy_next_revision(uint64_t current)
  _ensures(current < 281474976710655ULL ==> return == current + 1)
  _ensures(current >= 281474976710655ULL ==> return == 0);
/* One character of the URL-safe (`-_`) or standard (`+/`) base64 alphabet for a 6-bit value. */
#define FEMU_PS_BASE64_CHAR(v, url) \
  ((_specint)v < 26 ? 65 + (_specint)v : ((_specint)v < 52 ? 71 + (_specint)v : \
   ((_specint)v < 62 ? (_specint)v - 4 : ((_specint)v == 62 ? (url ? 45 : 43) : (url ? 95 : 47)))))
uint8_t femu_ps_base64_char(uint32_t six_bits, bool url_safe)
  _requires(six_bits < 64)
  _ensures(return == FEMU_PS_BASE64_CHAR(six_bits, url_safe));

/* The characters unpadded base64 gives `len` bytes: four per whole chunk of three, n + 1 for a trailing chunk of n. */
#define FEMU_PS_BASE64_LEN(len) ((_specint)(len) / 3 * 4 + ((len) % 3 == 0 ? 0 : (len) % 3 + 1))
/* Unpadded base64 of `len` bytes into `out` (room for FEMU_PS_BASE64_LEN(len) + 1), terminated. Returns the length. */
size_t femu_ps_base64_nopad(_array const uint8_t *bytes, size_t len, bool url_safe, _array char *out)
  _requires(len <= bytes._length && FEMU_PS_BASE64_LEN(len) < out._length)
  _ensures(out._length == _old(out._length))
  _ensures(return == FEMU_PS_BASE64_LEN(len) && out[return] == 0);

/* --- Durations and configuration checks --- */

/* `human_duration` (configuration.rs:9): "1h2m3.5s", "0s", "-1m". */
void femu_ps_human_duration(femu_ps_buf_t *out, femu_ps_duration_t d);
/* `validate_retention` with the reference's message. */
bool femu_ps_validate_retention(femu_ps_duration_t d, femu_ps_error_t *err);

/* A subscription's configuration (`SubscriptionConfig`, subscription.rs:108). As an argument the slices are borrowed
 * from the caller and the maps may be in any order with distinct keys; as a result they point into the registry and
 * the maps are sorted by key. */
typedef _plain struct {
  femu_slice_t name;  /* projects/{p}/subscriptions/{s} */
  femu_slice_t topic; /* projects/{p}/topics/{t}, or `_deleted-topic_` */
  uint32_t ack_deadline_seconds;
  const femu_ps_attr_t *labels;
  size_t label_count;
  bool has_expiration_policy;
  bool has_expiration_ttl; /* a policy without a TTL never expires */
  femu_ps_duration_t expiration_ttl;
  bool retain_acked_messages;
  bool has_message_retention;
  femu_ps_duration_t message_retention;
  bool enable_message_ordering;
  femu_slice_t filter; /* the filter source; empty matches everything */
  bool has_dead_letter_policy;
  femu_slice_t dead_letter_topic;
  uint32_t max_delivery_attempts;
  bool has_retry_policy;
  femu_ps_duration_t retry_minimum_backoff;
  femu_ps_duration_t retry_maximum_backoff;
  femu_slice_t push_endpoint; /* empty: a pull subscription */
  const femu_ps_attr_t *push_attributes;
  size_t push_attribute_count;
  uint32_t wrapper_mode;
  femu_ps_duration_t topic_retention; /* Internal, refreshed on topic updates. */
} femu_ps_subscription_config_t;

/* `SubscriptionConfig::validate` (subscription.rs:139): ack deadline 1..=600, retention, dead-letter attempts, retry
 * backoffs, in that order. */
bool femu_ps_subscription_config_validate(const femu_ps_subscription_config_t *config, femu_ps_error_t *err);
/* `validate_production_configuration` (subscription.rs:185): ack deadline 10..=600, labels, expiration TTL of at least
 * a day, retention no longer than the TTL. */
bool femu_ps_subscription_config_validate_production(const femu_ps_subscription_config_t *config,
                                                     femu_ps_error_t *err);
/* `resolved_retention`: the requested window, or seven days. */
femu_ps_duration_t femu_ps_subscription_resolved_retention(const femu_ps_subscription_config_t *config)
  _ensures(return.seconds == (config->has_message_retention ? config->message_retention.seconds : 604800))
  _ensures(return.nanos == (config->has_message_retention ? config->message_retention.nanos : 0));

/* The fields one `UpdateSubscription` replaces (`SubscriptionUpdate`, subscription.rs:88). A field whose `set_*` is
 * false keeps its stored value. */
typedef struct {
  bool set_ack_deadline;
  uint32_t ack_deadline_seconds;
  bool set_labels;
  const femu_ps_attr_t *labels;
  size_t label_count;
  bool set_retain_acked_messages;
  bool retain_acked_messages;
  bool set_message_retention;
  bool has_message_retention;
  femu_ps_duration_t message_retention;
  bool set_expiration_policy;
  bool has_expiration_policy;
  bool has_expiration_ttl;
  femu_ps_duration_t expiration_ttl;
  bool set_retry_policy;
  bool has_retry_policy;
  femu_ps_duration_t retry_minimum_backoff;
  femu_ps_duration_t retry_maximum_backoff;
  bool set_dead_letter_policy;
  bool has_dead_letter_policy;
  femu_slice_t dead_letter_topic;
  uint32_t max_delivery_attempts;
  bool set_push_config;
  femu_slice_t push_endpoint;
  const femu_ps_attr_t *push_attributes;
  size_t push_attribute_count;
  uint32_t wrapper_mode;
} femu_ps_subscription_update_t;

/* A topic (`TopicEntry`, state.rs:120, and `TopicOptions`). */
typedef struct {
  femu_slice_t name, first, last;
  int encoding;
} femu_ps_schema_settings_t;

typedef struct {
  femu_slice_t name; /* projects/{p}/topics/{t} */
  const femu_ps_attr_t *labels;
  size_t label_count;
  uint64_t incarnation; /* result only: distinguishes a re-created topic from the one deleted */
  bool has_message_retention;
  femu_ps_duration_t message_retention;
  bool has_storage_policy;
  const femu_slice_t *allowed_persistence_regions; /* request order, repeats kept */
  size_t region_count;
  bool enforce_in_transit;
  femu_slice_t kms_key_name;
  const femu_ps_attr_t *tags;
  size_t tag_count;
  femu_ps_schema_settings_t schema;
} femu_ps_topic_t;

/* The topic fields one `UpdateTopic` replaces (`TopicUpdate`, configuration.rs:60). */
typedef struct {
  bool set_labels;
  const femu_ps_attr_t *labels;
  size_t label_count;
  bool set_message_retention;
  bool has_message_retention;
  femu_ps_duration_t message_retention;
  bool set_kms_key_name;
  femu_slice_t kms_key_name;
  bool set_storage_policy;
  bool has_storage_policy; /* false removes the policy */
  const femu_slice_t *allowed_persistence_regions;
  size_t region_count;
  bool enforce_in_transit;
  int64_t logical_now;
  bool set_schema;
  femu_ps_schema_settings_t schema;
} femu_ps_topic_update_t;

/* A snapshot's registration (`Snapshot`, state.rs:45, without the captured messages). */
typedef struct {
  femu_slice_t name; /* projects/{p}/snapshots/{s} */
  femu_slice_t owner_project;
  femu_slice_t topic;
  uint64_t topic_incarnation;
  int64_t created_at_nanos;
  int64_t expire_at_nanos;
  const femu_ps_attr_t *labels;
  size_t label_count;
} femu_ps_snapshot_t;

/* One role binding and a policy (`PolicyBinding`, `ResourcePolicy`, iam.rs). */
typedef struct {
  femu_slice_t role;
  const femu_slice_t *members;
  size_t member_count;
} femu_ps_binding_t;

typedef struct {
  bool has_version; /* a policy never written has no version; a written one has version 1 */
  uint32_t version;
  const femu_ps_binding_t *bindings;
  size_t binding_count;
  femu_slice_t etag;
} femu_ps_policy_t;

/* --- Pagination --- */

/* `opaque_token` (pagination.rs:107): 26 characters of `[A-Za-z0-9_-]` plus a terminator. */
void femu_ps_page_token(_array const uint8_t *name, size_t len, _array char *out)
  _requires(len <= name._length && FEMU_PS_PAGE_TOKEN_LEN < out._length)
  _ensures(out._length == _old(out._length) && out[FEMU_PS_PAGE_TOKEN_LEN] == 0);
/* `etag` (iam.rs:92) of an incarnation alone (`revised` false, 4 characters) or with a revision (12). */
void femu_ps_policy_etag(uint32_t incarnation, uint64_t revision, bool revised, _array char *out)
  _requires(FEMU_PS_ETAG_MAX_LEN < out._length)
  _ensures(out._length == _old(out._length) && out[revised ? 12 : 4] == 0);

typedef struct {
  size_t first; /* index of the first selected name */
  size_t count; /* selected names */
  femu_slice_t next_page_token; /* empty on exhaustion; points at `token` or at one of the names */
  char token[FEMU_PS_PAGE_TOKEN_LEN + 1U];
} femu_ps_page_t;

/* `paginate_after` (pagination.rs:34) over names in ascending byte order. `issued_boundary` (NULL: none) is the name
 * a strict cursor was issued after, used when no current name carries the token. */
bool femu_ps_paginate(const femu_slice_t *names, size_t count, int32_t page_size, femu_slice_t page_token, bool strict,
                      const femu_slice_t *issued_boundary, femu_ps_page_t *out, femu_ps_error_t *err);

/* --- The registry --- */

typedef struct femu_ps_registry femu_ps_registry_t;

/* NULL when memory runs out. */
femu_ps_registry_t *femu_ps_registry_new(void);
void femu_ps_registry_free(femu_ps_registry_t *reg);

/* `PubSubState::paginate` (state.rs:498): pages `names` and, in the strict profile, remembers the cursor it issued
 * for `context` (e.g. "projects/p/topics") so the cursor still works after its resource is deleted. */
bool femu_ps_registry_paginate(femu_ps_registry_t *reg, femu_slice_t context, const femu_slice_t *names, size_t count,
                               int32_t page_size, femu_slice_t page_token, bool strict, femu_ps_page_t *out,
                               femu_ps_error_t *err);

/* A list of names owned by the caller (`femu_ps_names_free`); the strings belong to the registry. */
typedef struct {
  femu_slice_t *items;
  size_t count;
} femu_ps_names_t;

void femu_ps_names_free(femu_ps_names_t *names);

/* `clear` (state.rs:679), `clear_project` (700) and `clear_projects_where` (735). */
void femu_ps_registry_clear(femu_ps_registry_t *reg);
void femu_ps_registry_clear_project(femu_ps_registry_t *reg, femu_slice_t project);
typedef bool (*femu_ps_project_pred_t)(void *ctx, femu_slice_t project);
/* The predicate must be stable for the duration of the call. The sweep now allocates nothing and always succeeds. */
bool femu_ps_registry_clear_projects_where(femu_ps_registry_t *reg, femu_ps_project_pred_t matches, void *ctx);

typedef struct femu_ps_scope_snapshot femu_ps_scope_snapshot_t;

/* Captures resource state selected by `owns` (a stable predicate for the duration of the call). The caller serializes access to the registry. Returns NULL on allocation failure. */
femu_ps_scope_snapshot_t *femu_ps_registry_capture_scope(const femu_ps_registry_t *reg, femu_ps_project_pred_t owns,
                                                         void *ctx, femu_ps_error_t *err);
/* The 64-bit Rust reference's estimate for the captured Pub/Sub state, for session admission and reporting. */
uint64_t femu_ps_scope_snapshot_retained_bytes(const femu_ps_scope_snapshot_t *capture)
  _ensures(return == capture->retained_bytes);
void femu_ps_scope_snapshot_free(femu_ps_scope_snapshot_t *capture);

/* A deep copy of every project's resources with the counters that name and date them, for a test world
 * (`femu_world_clone.h`). It shares nothing with `reg`, and holds no project numbers: the caller sets its own. Without
 * `keep_function_subscriptions` the subscriptions the Functions runtime owns stay behind, as a world without Functions
 * would never drain them. NULL: out of memory. */
femu_ps_registry_t *femu_ps_registry_clone(const femu_ps_registry_t *reg, bool keep_function_subscriptions,
                                           femu_ps_error_t *err);

typedef struct femu_ps_scope_restore femu_ps_scope_restore_t;

/* Stages a reusable capture from this registry for the current scope. The caller serializes all access to the registry through commit or free. */
femu_ps_scope_restore_t *femu_ps_registry_prepare_scope_restore(femu_ps_registry_t *reg, const femu_ps_scope_snapshot_t *capture,
                                                                femu_ps_project_pred_t owns, void *ctx, femu_ps_error_t *err);
/* Consumes the prepared restore and installs it without allocation. */
void femu_ps_scope_restore_commit(femu_ps_scope_restore_t *restore);
/* Abandons a prepared restore without changing the live registry. Accepts NULL. */
void femu_ps_scope_restore_free(femu_ps_scope_restore_t *restore);

#if defined(FEMU_TEST_ALLOC_COUNTERS) && !defined(C2PULSE)
femu_ps_registry_t *femu_ps_scope_snapshot_debug_registry(femu_ps_scope_snapshot_t *capture);
uint64_t femu_ps_scope_snapshot_debug_external_topic(const femu_ps_scope_snapshot_t *capture, femu_slice_t subscription);
#endif

/* Topics. `create` reads name, labels, retention, storage policy, key name and tags of `topic`
 * (`create_topic_with_options`, state.rs:1117). */
bool femu_ps_registry_create_topic(femu_ps_registry_t *reg, const femu_ps_topic_t *topic, femu_ps_error_t *err);
/* False with NOT_FOUND ("topic ... not found") when absent. */
bool femu_ps_registry_get_topic(const femu_ps_registry_t *reg, femu_slice_t name, femu_ps_topic_t *out,
                                femu_ps_error_t *err);
bool femu_ps_registry_topic_exists(const femu_ps_registry_t *reg, femu_slice_t name);
/* `update_topic` (state.rs:1198); `strict` validates new labels first. */
bool femu_ps_registry_update_topic(femu_ps_registry_t *reg, femu_slice_t name, const femu_ps_topic_update_t *update,
                                   bool strict, femu_ps_error_t *err);
/* `delete_topic` (state.rs:1269): its subscriptions survive and report `_deleted-topic_` from then on. */
bool femu_ps_registry_delete_topic(femu_ps_registry_t *reg, femu_slice_t name, femu_ps_error_t *err);
/* `list_topics`: the topic names of `project` in name order. False only when memory runs out. */
bool femu_ps_registry_list_topics(const femu_ps_registry_t *reg, femu_slice_t project, femu_ps_names_t *out);
/* `topic_subscriptions` (state.rs:1290): names of the subscriptions attached to the topic (none when it is absent). */
bool femu_ps_registry_topic_subscriptions(const femu_ps_registry_t *reg, femu_slice_t topic, femu_ps_names_t *out,
                                          femu_ps_error_t *err);
femu_slice_t femu_ps_registry_topic_name_at(const femu_ps_registry_t *reg, size_t index);
size_t femu_ps_registry_topic_count(const femu_ps_registry_t *reg)
  _ensures(return == reg->topics.count);

/* Subscriptions. `create_subscription` (state.rs:1300). */
bool femu_ps_registry_create_subscription(femu_ps_registry_t *reg, const femu_ps_subscription_config_t *config,
                                          femu_ps_error_t *err);
/* `subscription_config`: the stored configuration; its `topic` is `_deleted-topic_` once the topic was deleted. */
bool femu_ps_registry_get_subscription(const femu_ps_registry_t *reg, femu_slice_t name,
                                       femu_ps_subscription_config_t *out, femu_ps_error_t *err);
/* The parsed filter of a subscription (NULL: it matches everything, or the subscription is absent). */
const femu_ps_filter_t *femu_ps_registry_subscription_filter(const femu_ps_registry_t *reg, femu_slice_t name);
/* `reported_topic` (state.rs:2716): the configured topic while it exists, else `_deleted-topic_`; empty when the
 * subscription is absent. */
femu_slice_t femu_ps_registry_reported_topic(const femu_ps_registry_t *reg, femu_slice_t name);
bool femu_ps_registry_delete_subscription(femu_ps_registry_t *reg, femu_slice_t name, femu_ps_error_t *err);
/* `update_ack_deadline` (state.rs:1517): 10..=600. */
bool femu_ps_registry_update_ack_deadline(femu_ps_registry_t *reg, femu_slice_t name, uint32_t seconds,
                                          femu_ps_error_t *err);
/* `update_push_config` (state.rs:1533). */
bool femu_ps_registry_update_push_config(femu_ps_registry_t *reg, femu_slice_t name, femu_slice_t endpoint,
                                         const femu_ps_attr_t *attributes, size_t attribute_count,
                                         femu_ps_error_t *err);
/* `update_subscription_configuration` (state.rs:1569): every selected field is checked on a candidate before any of
 * them is stored. */
bool femu_ps_registry_update_subscription(femu_ps_registry_t *reg, femu_slice_t name,
                                          const femu_ps_subscription_update_t *update, bool strict,
                                          femu_ps_error_t *err);
bool femu_ps_registry_list_subscriptions(const femu_ps_registry_t *reg, femu_slice_t project, femu_ps_names_t *out);
/* `push_subscriptions` (state.rs:1480): the push subscriptions attached to the topic. */
bool femu_ps_registry_push_subscriptions(const femu_ps_registry_t *reg, femu_slice_t topic, femu_ps_names_t *out,
                                         femu_ps_error_t *err);
/* `mark_function_subscription` (state.rs:1345) and its reader. */
bool femu_ps_registry_mark_function_subscription(femu_ps_registry_t *reg, femu_slice_t name, femu_ps_error_t *err);
bool femu_ps_registry_is_function_subscription(const femu_ps_registry_t *reg, femu_slice_t name);
size_t femu_ps_registry_subscription_count(const femu_ps_registry_t *reg)
  _ensures(return == reg->subs.count);

/* What the delivery state knows about the source subscription when a snapshot is taken. */
typedef struct {
  bool has_oldest_unacked; /* the subscription has an unacknowledged message */
  int64_t oldest_unacked_publish_nanos;
} femu_ps_snapshot_source_t;

/* Snapshots. Every call first drops the snapshots that expired at or before `now_nanos`.
 * `create_snapshot` (state.rs:1822): an empty `requested_name` gets `projects/{p}/snapshots/snapshot-{n}`. `source`
 * may be NULL (no unacknowledged message). */
bool femu_ps_registry_create_snapshot(femu_ps_registry_t *reg, femu_slice_t requested_name, femu_slice_t subscription,
                                      const femu_ps_attr_t *labels, size_t label_count, int64_t now_nanos,
                                      const femu_ps_snapshot_source_t *source, femu_ps_snapshot_t *out,
                                      femu_ps_error_t *err);
bool femu_ps_registry_get_snapshot(femu_ps_registry_t *reg, femu_slice_t name, int64_t now_nanos,
                                   femu_ps_snapshot_t *out, femu_ps_error_t *err);
bool femu_ps_registry_update_snapshot(femu_ps_registry_t *reg, femu_slice_t name, const femu_ps_attr_t *labels,
                                      size_t label_count, int64_t now_nanos, femu_ps_snapshot_t *out,
                                      femu_ps_error_t *err);
bool femu_ps_registry_delete_snapshot(femu_ps_registry_t *reg, femu_slice_t name, int64_t now_nanos,
                                      femu_ps_error_t *err);
bool femu_ps_registry_list_snapshots(femu_ps_registry_t *reg, femu_slice_t project, int64_t now_nanos,
                                     femu_ps_names_t *out);
/* `list_topic_snapshots` (state.rs:1940): the snapshots of this incarnation of the topic, whoever owns them. */
bool femu_ps_registry_list_topic_snapshots(femu_ps_registry_t *reg, femu_slice_t topic, int64_t now_nanos,
                                           femu_ps_names_t *out, femu_ps_error_t *err);
femu_slice_t femu_ps_snapshot_resource_at(const femu_ps_registry_t *reg, size_t index, size_t *count, uint64_t *bytes);
size_t femu_ps_registry_snapshot_count(const femu_ps_registry_t *reg)
  _ensures(return == reg->snapshots.count);
/* Drops the snapshots that expired at or before `now_nanos` (`remove_expired_snapshots`, state.rs:1997), as every
 * snapshot call does first. Never allocates. */
void femu_ps_registry_expire_snapshots(femu_ps_registry_t *reg, int64_t now_nanos);

/* IAM. `resource` is the full name of a live topic or subscription (`get_resource_policy`, state.rs:355). */
bool femu_ps_registry_get_policy(const femu_ps_registry_t *reg, femu_slice_t resource, femu_ps_policy_t *out,
                                 femu_ps_error_t *err);
/* `set_resource_policy` (state.rs:363, iam.rs:49): replaces the policy only when `etag` is the current one. The
 * checks run in the reference's order: etag, version (absent, 0, 1 or 3), revision space. */
bool femu_ps_registry_set_policy(femu_ps_registry_t *reg, femu_slice_t resource, femu_slice_t etag, bool has_version,
                                 uint32_t version, const femu_ps_binding_t *bindings, size_t binding_count,
                                 femu_ps_policy_t *out, femu_ps_error_t *err);
/* `PolicyState::grants`: whether `member` holds `role` on `resource` (false when the resource is absent). */
bool femu_ps_registry_policy_grants(const femu_ps_registry_t *reg, femu_slice_t resource, femu_slice_t role,
                                    femu_slice_t member);

/* --- The hooks of the delivery state (femu_ps_delivery.h) --- */

struct femu_ps_sub_state;
struct femu_ps_broker;

/* One subscription as the delivery code sees it. The pointers stay valid until the next call that creates, updates or
 * deletes a subscription. */
typedef _plain struct {
  const femu_ps_subscription_config_t *config;
  const femu_ps_filter_t *filter; /* NULL: matches everything */
  struct femu_ps_sub_state *state;
  /* Which creation this is: every subscription created gets the next one, never given out again (not across a
   * reset either), so a deleted subscription and one created after it under the same name (whose `state` may sit at
   * the same address) are told apart. Hold this, not `state`, across calls. */
  uint64_t generation;
  bool attached; /* still a member of its topic's set (false once that topic was deleted) */
  bool function_owned;
} femu_ps_sub_ref_t;

/* The subscription `name` (not parsed here); false when absent. */
bool femu_ps_registry_sub_ref(const femu_ps_registry_t *reg, femu_slice_t name, femu_ps_sub_ref_t *out);
/* The `index`th subscription in name order (`index` below `femu_ps_registry_subscription_count`). */
void femu_ps_registry_sub_ref_at(const femu_ps_registry_t *reg, size_t index, femu_ps_sub_ref_t *out);
/* The broker-wide counters; `femu_ps_registry_clear` restarts them. */
struct femu_ps_broker *femu_ps_registry_broker(const femu_ps_registry_t *reg)
  _ensures(return == &reg->broker);
/* The allocator every Pub/Sub state allocation goes through, so one test hook can fail any of them. */
void *femu_ps_alloc(size_t size);
void *femu_ps_realloc(void *ptr, size_t size);

#if defined(FEMU_TEST_ALLOC_COUNTERS) && !defined(C2PULSE)
/* Test hooks. The `n`th allocation of the registry from now on fails (1 is the next one); 0 disarms the hook.
 * `debug_allocs` counts the allocations since the hook was last set. */
void femu_ps_registry_debug_fail_at(size_t n);
size_t femu_ps_registry_debug_allocs(void);
/* Moves the counters behind policy incarnations and one resource's revision, to reach their limits in a test. */
void femu_ps_registry_debug_set_policy_incarnation(femu_ps_registry_t *reg, uint32_t value);
bool femu_ps_registry_debug_set_policy_revision(femu_ps_registry_t *reg, femu_slice_t resource, uint64_t value);
void femu_ps_registry_debug_set_snapshot_counter(femu_ps_registry_t *reg, uint64_t value);
/* Reserves room for `extra` more topics, as creating them would; false when the room cannot be had. */
bool femu_ps_registry_debug_reserve_topics(femu_ps_registry_t *reg, size_t extra);
#endif

#endif
