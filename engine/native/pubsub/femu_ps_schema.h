#ifndef FEMU_PS_SCHEMA_H
#define FEMU_PS_SCHEMA_H
#include "femu_ps_registry.h"
#include "femu_arena.h"

typedef struct ps_node ps_node;
typedef struct ps_schema {
  struct ps_schema *next;
  femu_arena_t arena;
  femu_slice_t project, name, definition, revision, cursor;
  int64_t created;
  uint64_t generation;
  int type;
  ps_node *root;
} ps_schema;

typedef enum { SC_CREATE, SC_GET, SC_LIST, SC_DELETE, SC_VALIDATE, SC_MESSAGE } ps_action;
typedef struct {
  ps_action action;
  femu_slice_t project, id, name, definition, message, token;
  int type, encoding, size;
  bool full;
} ps_request;
typedef struct {
  ps_schema *first;
  size_t count;
  femu_slice_t token;
} ps_result;
void femu_ps_schema_detach(femu_ps_registry_t *reg, femu_slice_t name);
ps_schema **femu_ps_schemas(femu_ps_registry_t *reg);
void femu_ps_schema_clear(femu_ps_registry_t *reg, femu_ps_project_pred_t match, void *ctx);
bool femu_ps_schema_call(femu_ps_registry_t *reg, ps_request q, int64_t now, ps_result *out, femu_ps_error_t *err);
bool femu_ps_schema_reference(femu_ps_registry_t *reg, femu_ps_schema_settings_t settings, uint64_t *generation, femu_ps_error_t *err);
bool femu_ps_schema_publish(femu_ps_registry_t *reg, femu_ps_schema_settings_t settings, const femu_ps_message_t *messages,
                            size_t count, femu_slice_t *revision, femu_ps_error_t *err);
#endif
