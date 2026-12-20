#ifndef FEMU_EVENTARC_CHANNELS_H
#define FEMU_EVENTARC_CHANNELS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_eventarc.h"
#include "pal.h"

#define FEMU_EA_NANOS_PER_SECOND 1000000000ULL
#define FEMU_EA_NANOS_PER_MILLI 1000000ULL

#define FEMU_EA_DEFAULT_CREATE_NS 5381000000ULL
#define FEMU_EA_DEFAULT_DELETE_NS 3880000000ULL

typedef struct {
  uint64_t create_ns;
  uint64_t delete_ns;
} femu_ea_timing_t;

typedef enum {
  FEMU_EA_LOOKUP_ABSENT = 0,
  FEMU_EA_LOOKUP_READY,
  FEMU_EA_LOOKUP_CREATING,
  FEMU_EA_LOOKUP_DELETING
} femu_ea_lookup_kind_t;

typedef struct {
  char name[512];
  char uid[64];
  uint64_t create_time;
  uint64_t update_time;
  char pubsub_topic[512];
  bool active;
} femu_ea_channel_view_t;

typedef struct {
  femu_ea_lookup_kind_t kind;
  femu_ea_channel_view_t view;
} femu_ea_lookup_t;

typedef struct {
  char location[128];
  uint64_t project_number;
  /* A declared channel ID can occupy the entire final segment of a stored name. */
  char id[sizeof(((femu_ea_channel_view_t *)0)->name)];
  char uid[64];
} femu_ea_position_t;

typedef struct {
  femu_ea_channel_view_t *items;
  size_t count;
  bool more;
  bool unknown_position;
  bool oom;
} femu_ea_listing_t;

void femu_ea_listing_free(femu_ea_listing_t *listing);

typedef struct femu_ea_channel_store femu_ea_channel_store_t;

femu_ea_channel_store_t *femu_ea_channel_store_create(void);
void femu_ea_channel_store_destroy(femu_ea_channel_store_t *store);
void femu_ea_channel_store_set_timing(femu_ea_channel_store_t *store, femu_ea_timing_t timing)
  _ensures(store->timing.create_ns == timing.create_ns && store->timing.delete_ns == timing.delete_ns)
  _ensures(store->now == _old(store->now) && store->next_deletion == _old(store->next_deletion) &&
           store->has_next_deletion == _old(store->has_next_deletion))
  _ensures(store->channel_count == _old(store->channel_count) && store->retired_count == _old(store->retired_count) &&
           store->op_count == _old(store->op_count));

void femu_ea_rfc3339(uint64_t nanos, char out[40]);
uint64_t femu_ea_project_number(_array const char *project)
  _requires(_exists(size_t p, p < project._length && project[p] == 0))
  _ensures(return >= 100000000000 && return < 1000000000000)
  _ensures(_forall(size_t p, (p < project._length && project[p] == 0 && _forall(size_t j, j < p ==> project[j] != 0)) ==>
                              (_Bool)_inline_pulse(UInt64.v $(return) == 100000000000 +
                                UInt64.v (KeyIndex.fnv (seq_map FStar.Int.Cast.int8_to_uint8 (reveal val_project)) 0 (SizeT.v $(p)) 14695981039346656037uL) % 900000000000)));
void femu_ea_channel_view_write_pretty(femu_ea_buf_t *b, const femu_ea_channel_view_t *v, bool typed, int indent);

bool femu_ea_position_encode(const femu_ea_position_t *pos, char *out, size_t out_cap);
bool femu_ea_position_parse(const char *token, femu_ea_position_t *out);

femu_ea_lookup_t femu_ea_channels_lookup(femu_ea_channel_store_t *store, const char *name, uint64_t now);
bool femu_ea_channels_declare(femu_ea_channel_store_t *store, const char *name, uint64_t now);

/* The answer of a channel create or delete: DONE (op_name filled); CONFLICT, the channel exists (create, 409) or
 * is absent or already deleting (delete, 404); FAILED, memory or the random source failed and nothing changed. */
typedef enum { FEMU_EA_CHANGE_DONE, FEMU_EA_CHANGE_CONFLICT, FEMU_EA_CHANGE_FAILED } femu_ea_change_t;

femu_ea_change_t femu_ea_channels_create(femu_ea_channel_store_t *store, const char *name, uint64_t now,
                                         char *op_name, size_t op_cap);

femu_ea_change_t femu_ea_channels_delete(femu_ea_channel_store_t *store, const char *name, uint64_t now,
                                         char *op_name, size_t op_cap);

/* Writes pretty-printed operation JSON (no trailing newline) into b. Returns false if operation not found. */
bool femu_ea_channels_operation_pretty(femu_ea_channel_store_t *store, const char *op_name, uint64_t now,
                                       femu_ea_buf_t *b);

femu_ea_listing_t femu_ea_channels_list(femu_ea_channel_store_t *store, const char *project, const char *location,
                                        const femu_ea_position_t *after, size_t limit, uint64_t now);

#endif
