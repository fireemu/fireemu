#ifndef FEMU_EVENTARC_STORE_IMPL_H
#define FEMU_EVENTARC_STORE_IMPL_H

/* Private channel store layout and timing override, included by femu_eventarc_channels.c. */
#include "femu_key_index.h"
#include "femu_eventarc_channels.h"

typedef enum {
  EA_VERB_CREATE = 0,
  EA_VERB_DELETE
} ea_verb_t;

typedef struct {
  char name[512];
  char uid[64];
  uint16_t suffix;
  uint64_t create_time;
  uint64_t ready_at;
  uint64_t update_time;
  bool deleting;
  uint64_t delete_start;
  uint64_t delete_end;
} ea_ch_record_t;

typedef struct {
  char uid[64];
  uint64_t create_time;
} ea_retired_t;

typedef struct {
  char name[512];
  ea_verb_t verb;
  char target[512];
  uint64_t create_time;
  uint64_t end_time;
  bool has_create_resp;
  femu_ea_channel_view_t create_resp;
} ea_op_t;

struct femu_ea_channel_store {
  femu_ea_timing_t timing;
  uint64_t now;
  bool has_next_deletion;
  uint64_t next_deletion;
  _nullable _array ea_ch_record_t *channels;
  size_t channel_count;
  size_t channel_cap;
  _nullable _array ea_retired_t *retired;
  size_t retired_count;
  size_t retired_cap;
  _nullable _array ea_op_t *ops;
  size_t op_count;
  size_t op_cap;
};

/* Ids and operation names come from the operating system's CSPRNG (femu_crypto_random_bytes), as every other
 * random value of the server does. When it fails, the change that needed them is refused and nothing is kept. */
void femu_ea_channel_store_set_timing(femu_ea_channel_store_t *store, femu_ea_timing_t timing) {
  store->timing = timing;
}

#define EA_FNV_OFFSET 0xcbf29ce484222325ULL

/* The project number of a project id: 12 digits from its FNV-1a hash. */
static inline uint64_t femu_ea_project_number_of(uint64_t hash)
  _ensures(return == 100000000000 + hash % 900000000000)
{
  return 100000000000ULL + hash % 900000000000ULL;
}

uint64_t femu_ea_project_number(_array const char *project)
{
  size_t n = 0U;
  while (project[n] != 0)
    _invariant(n < project._length)
    _invariant(_exists(size_t p, n <= p && p < project._length && project[p] == 0))
    _invariant(_forall(size_t j, j < n ==> project[j] != 0))
    _decreases(project._length - n)
  {
    n++;
  }
  _assert(_forall(size_t p, (p < project._length && project[p] == 0 && _forall(size_t j, j < p ==> project[j] != 0)) ==> p == n));
  uint64_t hash = femu_key_index_hash(EA_FNV_OFFSET, (const uint8_t *)project, n);
  return femu_ea_project_number_of(hash);
}

#endif
