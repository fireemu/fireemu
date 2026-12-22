#ifndef FEMU_EVENTARC_H
#define FEMU_EVENTARC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_json.h"
#include "femu_slice.h"
#include "pal.h"

/* Limits matching Rust fireemu-adapter-functions/src/eventarc.rs */
#define FEMU_EA_MAX_REGISTERED_TRIGGERS 4096U
#define FEMU_EA_MAX_REGISTERED_TRIGGER_BYTES (16U * 1024U * 1024U)
#define FEMU_EA_MAX_TRIGGER_DEFINITION_BYTES (256U * 1024U)
#define FEMU_EA_MAX_PROJECT_ID_BYTES 63U
#define FEMU_EA_MAX_TRIGGER_NAME_BYTES (8U * 1024U)
#define FEMU_EA_MAX_EVENT_TYPE_BYTES 1024U
#define FEMU_EA_MAX_CHANNEL_BYTES (8U * 1024U)
#define FEMU_EA_MAX_EVENT_FILTERS 128U
#define FEMU_EA_MAX_EVENT_FILTER_FIELD_BYTES 1024U

#define FEMU_EA_GOOGLE_CHANNEL "google"

typedef struct {
  char *buf;
  size_t len;
  size_t cap;
  bool oom;
} femu_ea_buf_t;

void femu_ea_buf_init(femu_ea_buf_t *b, size_t initial_cap);
void femu_ea_buf_free(femu_ea_buf_t *b);
void femu_ea_buf_put_bytes(femu_ea_buf_t *b, const void *data, size_t n);
void femu_ea_buf_puts(femu_ea_buf_t *b, const char *s);
void femu_ea_buf_putc(femu_ea_buf_t *b, char c);
void femu_ea_buf_printf(femu_ea_buf_t *b, const char *fmt, ...);
void femu_ea_buf_put_json_str(femu_ea_buf_t *b, const char *s, size_t n);
void femu_ea_buf_put_json_val(femu_ea_buf_t *b, const femu_json_val_t *v);

typedef struct {
  char *key;
  size_t key_len;
  char *val;
  size_t val_len;
} femu_ea_kv_t;

typedef struct {
  char *event_type;
  size_t event_type_len;
  femu_ea_kv_t *attrs;
  size_t attr_count;
  size_t attr_cap;
  char *event_json;
  size_t event_json_len;
  char *raw_data; /* non-NULL only for strict JSON custom-event delivery */
} femu_ea_published_event_t;

void femu_ea_published_event_free(femu_ea_published_event_t *ev);

typedef enum {
  FEMU_EA_ROUTE_NONE = 0,
  FEMU_EA_ROUTE_GET_TRIGGERS,
  FEMU_EA_ROUTE_PUBLISH,
  FEMU_EA_ROUTE_REGISTER,
  FEMU_EA_ROUTE_REMOVE
} femu_ea_route_kind_t;

typedef struct {
  femu_ea_route_kind_t kind;
  char project[128];
  char trigger[FEMU_EA_MAX_TRIGGER_NAME_BYTES + 1U];
  char channel[FEMU_EA_MAX_CHANNEL_BYTES + 1U];
  bool has_project;
} femu_ea_route_t;

bool femu_ea_route_emulator(const char *path, femu_ea_route_t *out);

typedef struct {
  char *event_trigger_json; /* canonical JSON string of eventTrigger object */
  char *event_type;
  char *display_key;
  char *match_key;
  char *match_channel;
  femu_ea_kv_t *filters;
  size_t filter_count;
} femu_ea_parsed_trigger_t;

void femu_ea_parsed_trigger_free(femu_ea_parsed_trigger_t *p);

bool femu_ea_parse_trigger(const char *project, const char *trigger, const uint8_t *body, size_t body_len,
                           femu_ea_parsed_trigger_t *out, char *err, size_t err_cap);

typedef struct femu_ea_reg_entry {
  char *project_id;
  char *trigger_name;
  char *event_trigger_json;
  char *event_type;
  char *display_key;
  char *match_key;
  char *match_channel;
  char *function_name; /* nullable */
  char function_region[64]; /* empty when unspecified */
  femu_ea_kv_t *filters;
  size_t filter_count;
  size_t retained_bytes;
} femu_ea_reg_entry_t;

typedef struct {
  _nullable _array femu_ea_reg_entry_t *entries;
  size_t count;
  size_t cap;
  size_t retained_bytes;
  size_t max_count;
  size_t max_bytes;
} femu_ea_registry_t;

void femu_ea_registry_init(_out femu_ea_registry_t *reg, size_t max_count, size_t max_bytes)
  _ensures(reg->entries == NULL && reg->count == 0 && reg->cap == 0 && reg->retained_bytes == 0)
  _ensures(reg->max_count == (max_count == 0 ? 4096 : max_count))
  _ensures(reg->max_bytes == (max_bytes == 0 ? (size_t)16777216 : max_bytes));
void femu_ea_registry_destroy(femu_ea_registry_t *reg);
void femu_ea_registry_clear(femu_ea_registry_t *reg);

/* Takes ownership of parsed's heap pointers on success (zeros *parsed). */
bool femu_ea_registry_register_parsed(femu_ea_registry_t *reg, const char *project, const char *trigger,
                                      femu_ea_parsed_trigger_t *parsed, const char *function_name,
                                      char *err, size_t err_cap);
bool femu_ea_registry_remove_parsed(femu_ea_registry_t *reg, const char *project, const char *trigger,
                                    const femu_ea_parsed_trigger_t *parsed, char *err, size_t err_cap);

/* Build /google/getTriggers JSON object string. Caller frees *out_json. */
bool femu_ea_registry_as_json(const femu_ea_registry_t *reg, char **out_json, size_t *out_len);

bool femu_ea_registry_declares_channel(const femu_ea_registry_t *reg, const char *channel);

/* Returns sorted unique full channel names matching project/location ("-" for all). Caller frees each string & array. */
bool femu_ea_registry_declared_channels_in(const femu_ea_registry_t *reg, const char *project, const char *location,
                                           char ***out_names, size_t *out_count);

/* Match registered functions for (channel, event_type, attributes).
 * Returns false with *limit_exceeded=true if limit is exceeded. Caller frees *out_fns array (strings are borrowed). */
bool femu_ea_registry_match(const femu_ea_registry_t *reg, const char *channel, const char *event_type,
                            size_t event_type_len, const femu_ea_kv_t *attrs, size_t attr_count, size_t limit,
                            const char ***out_fns, const char ***out_regions, size_t *out_count, bool *limit_exceeded);

bool femu_ea_missing_type(const femu_json_val_t *event);
bool femu_ea_convert(const femu_json_val_t *proto, bool strict, femu_ea_published_event_t *out,
                     bool *oom, char *err, size_t err_cap);
bool femu_ea_accept_verbatim(const femu_json_val_t *event, femu_ea_published_event_t *out,
                             bool *oom, char *err, size_t err_cap);

#endif
