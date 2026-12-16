#ifndef FEMU_EVENTARC_ORDERED_H
#define FEMU_EVENTARC_ORDERED_H

#include "femu_json.h"
#include "femu_serde_json.h"

typedef enum {
  EA_OK, EA_TOKEN, EA_QUOTE, EA_COLON, EA_ARRAY_END, EA_OBJECT_END, EA_STRING,
  EA_DEPTH, EA_TRAILING, EA_LEAF, EA_OOM
} femu_ea_ordered_error_t;

typedef struct {
  femu_ea_ordered_error_t kind;
  femu_serde_diag_t leaf; /* Only leaf diagnostics have a position, relative to the token. */
} femu_ea_ordered_diag_t;

/* Members keep input order and duplicates. Never use femu_json_object_get on these trees. */
femu_ea_ordered_diag_t femu_ea_ordered_parse(femu_slice_t input, femu_arena_t *arena, femu_json_val_t *out);
void femu_ea_ordered_render(const femu_ea_ordered_diag_t *diag, char text[FEMU_SERDE_MESSAGE_SIZE]);

#endif
