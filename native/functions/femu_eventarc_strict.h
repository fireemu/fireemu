#ifndef FEMU_EVENTARC_STRICT_H
#define FEMU_EVENTARC_STRICT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_eventarc.h"
#include "femu_eventarc_channels.h"

#define FEMU_EA_STRICT_MAX_EVENTS 100U
#define FEMU_EA_STRICT_MAX_ATTRIBUTES 100U
#define FEMU_EA_STRICT_MAX_ATTR_KEY_BYTES 256U
#define FEMU_EA_STRICT_MAX_EVENT_BYTES 524288U
#define FEMU_EA_CLOUD_EVENT_TYPE_URL "type.googleapis.com/io.cloudevents.v1.CloudEvent"

typedef enum {
  FEMU_EA_STRICT_ROUTE_NONE = 0,
  FEMU_EA_STRICT_ROUTE_PUBLISH,
  FEMU_EA_STRICT_ROUTE_GET_CHANNEL,
  FEMU_EA_STRICT_ROUTE_LIST_CHANNELS,
  FEMU_EA_STRICT_ROUTE_CREATE_CHANNEL,
  FEMU_EA_STRICT_ROUTE_DELETE_CHANNEL,
  FEMU_EA_STRICT_ROUTE_GET_OPERATION
} femu_ea_strict_route_kind_t;

typedef struct {
  femu_ea_strict_route_kind_t kind;
  char project[128];
  char location[128];
  char channel[256];
  char operation[256];
} femu_ea_strict_route_t;

bool femu_ea_strict_route(const char *method, const char *path, femu_ea_strict_route_t *out);

typedef enum {
  FEMU_EA_CRED_MISSING = 0,
  FEMU_EA_CRED_MALFORMED,
  FEMU_EA_CRED_JWT,
  FEMU_EA_CRED_WELL_FORMED
} femu_ea_cred_t;

femu_ea_cred_t femu_ea_classify_token(const char *token);

typedef struct {
  uint8_t digest[32];
  bool has_cloud_platform;
} femu_ea_oauth_entry_t;

typedef struct {
  bool configured;
  const femu_ea_oauth_entry_t *entries;
  size_t count;
} femu_ea_oauth_catalog_t;

typedef struct {
  bool has_project_number;
  uint64_t project_number;
  bool auth_production;
  femu_ea_oauth_catalog_t oauth;
} femu_ea_strict_ctx_t;

typedef struct {
  const femu_ea_strict_route_t *route;
  const char *query;  /* nullable, without '?' */
  const char *bearer; /* nullable */
  const uint8_t *body;
  size_t body_len;
} femu_ea_strict_input_t;

typedef struct {
  const char *project;
  const char *request_id; /* 16 hex chars */
  const femu_ea_registry_t *registry;
  femu_ea_channel_store_t *channels;
  uint64_t now_ns;
} femu_ea_strict_world_t;

typedef enum {
  FEMU_EA_OUTCOME_ANSWER = 0,
  FEMU_EA_OUTCOME_DELIVER
} femu_ea_outcome_kind_t;

typedef struct {
  femu_ea_outcome_kind_t kind;
  uint16_t status;
  char *body;
  size_t body_len;
  const char *www_authenticate; /* static string or NULL */
  /* For DELIVER: channel name and array of compact JSON event strings */
  char channel[512];
  char **events_json;
  size_t event_count;
} femu_ea_strict_outcome_t;

void femu_ea_strict_outcome_free(femu_ea_strict_outcome_t *o);

void femu_ea_strict_failure(uint16_t status, const char *canonical, const char *message,
                            femu_ea_strict_outcome_t *out);

void femu_ea_strict_evaluate(const femu_ea_strict_input_t *input, const femu_ea_strict_world_t *world,
                             const femu_ea_strict_ctx_t *ctx, femu_ea_strict_outcome_t *out);

/* Helpers exposed for unit tests */
size_t femu_ea_varint_len(uint64_t value);
size_t femu_ea_field_len(size_t payload);
bool femu_ea_base64_len(const char *text, size_t len, size_t *out_len);
bool femu_ea_parse_rfc3339_ts(const char *text, size_t len, int64_t *out_sec, uint32_t *out_nsec);

#endif
