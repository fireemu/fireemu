#ifndef FEMU_RTDB_SSE_QUERY_H
#define FEMU_RTDB_SSE_QUERY_H

#include <stdlib.h>
#include <string.h>

#include "femu_rtdb_query.h"
#include "femu_rtdb_payload_plan.h"
#include "femu_wire.h"

typedef struct {
  femu_rtdb_query_t query;
  femu_rtdb_json_t values[2];
  uint8_t bytes[];
} femu_rtdb_sse_query_t;

static inline size_t femu_rtdb_sse_bound_text_len(uint32_t kind, size_t length)
  _ensures(return == (kind == FEMU_RTDB_JSON_STRING ? length : 0))
{
  return kind == FEMU_RTDB_JSON_STRING ? length : 0U;
}

static inline size_t femu_rtdb_sse_bound_key_len(const femu_rtdb_bound_t *bound)
  _ensures(return == (bound->key_kind == FEMU_RTDB_BOUND_KEY_NAME ? bound->key_len : 0))
{
  return bound->key_kind == FEMU_RTDB_BOUND_KEY_NAME ? bound->key_len : 0U;
}

/* Copy only the scalar fields validated by the query planner. The two descriptors may share request storage. */
static inline femu_rtdb_sse_query_t *femu_rtdb_query_copy_bounded(const femu_rtdb_query_t *query, size_t limit) {
  const femu_rtdb_bound_t *bounds[] = {&query->start, &query->end};
  size_t size = sizeof(femu_rtdb_sse_query_t);
  for (size_t i = 0U; i < 2U; i++) {
    if (!bounds[i]->present) continue;
    size_t text_len = femu_rtdb_sse_bound_text_len(bounds[i]->value->kind, bounds[i]->value->text_len);
    size_t key_len = femu_rtdb_sse_bound_key_len(bounds[i]);
    if (!sse_bound_fits(size, limit, text_len, key_len, SIZE_MAX)) return NULL;
    size += text_len + key_len;
  }
  femu_rtdb_sse_query_t *owned = (femu_rtdb_sse_query_t *)malloc(size);
  if (owned == NULL) return NULL;
  owned->query = *query;
  femu_rtdb_bound_t *destinations[] = {&owned->query.start, &owned->query.end};
  uint8_t *next = owned->bytes;
  for (size_t i = 0U; i < 2U; i++) {
    const femu_rtdb_bound_t *source = bounds[i];
    femu_rtdb_bound_t *destination = destinations[i];
    *destination = (femu_rtdb_bound_t){0};
    if (!source->present) continue;
    *destination = *source;
    const femu_rtdb_json_t *v = source->value;
    femu_rtdb_json_t *value = &owned->values[i];
    *value = (femu_rtdb_json_t){.kind = v->kind, .number = v->number, .boolean = v->boolean};
    destination->value = value;
    size_t text_len = femu_rtdb_sse_bound_text_len(v->kind, v->text_len);
    size_t key_len = femu_rtdb_sse_bound_key_len(source);
    if (text_len != 0U) memcpy(next, v->text, text_len);
    value->text = next;
    value->text_len = text_len;
    next += text_len;
    if (key_len != 0U) memcpy(next, source->key, key_len);
    destination->key = next;
    destination->key_len = key_len;
    next += key_len;
  }
  return owned;
}

static inline femu_rtdb_sse_query_t *femu_rtdb_sse_query_copy(const femu_rtdb_query_t *query) {
  return femu_rtdb_query_copy_bounded(query, FEMU_HTTP1_MAX_HEADER_BYTES);
}

#endif
