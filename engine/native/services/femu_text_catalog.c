#include "femu_text_catalog.h"

#include <stdlib.h>
#include <string.h>

#include "femu_firestore_admin.h"
#include "femu_services_internal.h"
#include "femu_text_control.h"

static const femu_json_val_t *text_field(const femu_json_val_t *v, const char *name) {
  return v != NULL ? femu_json_object_get(v, femu_slice_from_cstr(name)) : NULL;
}

static femu_slice_t text_string(const femu_json_val_t *v, const char *name) {
  const femu_json_val_t *s = text_field(v, name);
  return s != NULL && s->kind == FEMU_JSON_STRING ? s->u.str_val : (femu_slice_t){0};
}

const femu_json_val_t *femu_text_index_of(const femu_json_val_t *entry) {
  const femu_json_val_t *index = text_field(entry, "index");
  return index != NULL ? index : entry;
}

bool femu_text_index_name(const femu_json_val_t *entry, femu_text_name_t *out) {
  femu_slice_t path = text_string(femu_text_index_of(entry), "name");
  femu_slice_t *parts[] = {&out->project, &out->database, &out->group, &out->id};
  size_t at = 0U;
  for (size_t i = 0U; i < 8U; i++) {
    if (at > path.len) return false;
    size_t end = femu_svc_find(path.ptr, at, path.len, '/');
    if (i % 2U == 1U) *parts[i / 2U] = femu_slice_from_bytes(path.ptr + at, end - at);
    at = end + 1U;
  }
  return at == path.len + 1U;
}

femu_slice_t femu_text_index_state(const femu_json_val_t *entry) {
  const femu_json_val_t *local = text_field(entry, "xFirebaseTestd");
  femu_slice_t state = text_string(local, "state");
  if (state.len > 0U) return state;
  bool manual = femu_slice_eq(text_string(local, "buildPolicy"), femu_slice_from_cstr("manual"));
  return femu_slice_from_cstr(manual ? "CREATING" : "READY");
}

bool femu_text_same_index(const femu_text_name_t *a, const femu_text_name_t *b) {
  return femu_slice_eq(a->id, b->id) && femu_slice_eq(a->database, b->database) && femu_slice_eq(a->project, b->project);
}

/* --- The live catalog --- */

static femu_text_item_t text_item(const femu_json_val_t *entries, const femu_text_build_t *builds, size_t i) {
  femu_text_item_t item = {.entry = &entries->u.array_val.items[i]};
  if (builds != NULL) item.build = builds[i];
  else item.build = (femu_text_build_t){.generation = i + 1U, .file = true};
  return item;
}

/* The published catalog, unless the services still borrow the startup definitions. */
static const femu_fs_text_catalog_t *text_live(const femu_services_t *svc) {
  const femu_fs_text_catalog_t *cat = svc->fs_text_catalog;
  return cat != NULL && svc->fs_text_indexes == &cat->catalog ? cat : NULL;
}

size_t femu_text_catalog_count(const femu_services_t *svc) {
  return svc->fs_text_indexes != NULL ? svc->fs_text_indexes->u.array_val.count : 0U;
}

femu_text_item_t femu_text_catalog_at(const femu_services_t *svc, size_t i) {
  const femu_fs_text_catalog_t *cat = text_live(svc);
  return text_item(svc->fs_text_indexes, cat != NULL ? cat->builds : NULL, i);
}

uint64_t femu_text_catalog_generation(const femu_services_t *svc) {
  const femu_fs_text_catalog_t *cat = text_live(svc);
  return cat != NULL ? cat->generation : femu_text_catalog_count(svc);
}

uint64_t femu_text_catalog_file_loads(const femu_services_t *svc) {
  const femu_fs_text_catalog_t *cat = text_live(svc);
  return cat != NULL ? cat->file_loads : 0U;
}

/* --- Building the next one --- */

static bool text_put_json(femu_sbuf_t *json, const femu_json_val_t *v) {
  femu_slice_t encoded;
  if (femu_json_write(v, json->arena, &encoded) != FEMU_JSON_OK) return false;
  femu_sbuf_put(json, encoded.ptr, encoded.len);
  return true;
}

static void text_put_policy(femu_sbuf_t *json, const femu_json_val_t *local, const char *key) {
  femu_slice_t value = text_string(local, key);
  if (value.len == 0U) return;
  femu_sbuf_puts(json, ",");
  femu_sbuf_put_json_str(json, femu_slice_from_cstr(key));
  femu_sbuf_puts(json, ":");
  femu_sbuf_put_json_str(json, value);
}

static bool text_put_item(femu_sbuf_t *json, const femu_text_item_t *item) {
  if (item->state.len == 0U) return text_put_json(json, item->entry);
  const femu_json_val_t *local = text_field(item->entry, "xFirebaseTestd");
  femu_sbuf_puts(json, "{\"index\":");
  if (!text_put_json(json, femu_text_index_of(item->entry))) return false;
  femu_sbuf_puts(json, ",\"xFirebaseTestd\":{\"state\":");
  femu_sbuf_put_json_str(json, item->state);
  text_put_policy(json, local, "buildPolicy");
  text_put_policy(json, local, "languageOverride");
  femu_sbuf_puts(json, "}}");
  return true;
}

static bool text_put_items(femu_sbuf_t *json, const femu_text_item_t *items, size_t count) {
  femu_sbuf_puts(json, "[");
  for (size_t i = 0U; i < count; i++) {
    if (i > 0U) femu_sbuf_puts(json, ",");
    if (!text_put_item(json, &items[i])) return false;
  }
  return femu_sbuf_puts(json, "]");
}

static bool text_own(femu_arena_t *arena, femu_slice_t *text) {
  if (text->len == 0U) return true;
  uint8_t *copy = femu_arena_alloc(arena, text->len);
  if (copy == NULL) return false;
  memcpy(copy, text->ptr, text->len);
  text->ptr = copy;
  return true;
}

/* Serialize into the new arena before parsing: unescaped strings borrow their input. */
static bool text_fill(femu_fs_text_catalog_t *cat, const femu_text_item_t *items, size_t count) {
  cat->builds = femu_arena_calloc(&cat->arena, count, sizeof(*cat->builds));
  if (count > 0U && cat->builds == NULL) return false;
  for (size_t i = 0U; i < count; i++) {
    cat->builds[i] = items[i].build;
    if (!text_own(&cat->arena, &cat->builds[i].failure)) return false;
  }
  femu_sbuf_t json;
  femu_sbuf_init(&json, &cat->arena, 1024U);
  femu_slice_t bytes;
  return text_put_items(&json, items, count) && femu_sbuf_finish_arena(&json, &bytes) && femu_json_parse(bytes, &cat->arena, &cat->catalog) == FEMU_JSON_OK;
}

femu_fs_text_catalog_t *femu_text_catalog_make(const femu_text_item_t *items, size_t count, uint64_t generation,
                                               uint64_t file_loads) {
  femu_fs_text_catalog_t *cat = calloc(1U, sizeof(*cat));
  if (cat == NULL || !femu_arena_init(&cat->arena, 65536U)) {
    free(cat);
    return NULL;
  }
  femu_ref_init(&cat->refs, 1U);
  cat->generation = generation;
  cat->file_loads = file_loads;
  if (text_fill(cat, items, count)) return cat;
  femu_fs_text_catalog_release(cat);
  return NULL;
}

void femu_text_catalog_publish(femu_services_t *svc, femu_fs_text_catalog_t *next) {
  if (next == NULL) return;
  femu_fs_text_catalog_t *prev = svc->fs_text_catalog;
  svc->fs_text_catalog = next;
  svc->fs_text_indexes = &next->catalog;
  femu_fs_text_catalog_release(prev);
}

uint64_t femu_text_catalog_bytes(const femu_fs_text_catalog_t *cat) {
  return cat != NULL ? sizeof(*cat) + cat->arena.total_used : 0U;
}

/* --- What a session owns --- */

static bool text_owned(const femu_json_val_t *entry, femu_text_owner_fn_t owns, void *ctx) {
  femu_text_name_t name;
  return femu_text_index_name(entry, &name) && owns(ctx, name.project);
}

/* Room for `count` items; never a zero-byte allocation. */
static femu_text_item_t *text_items(size_t count) {
  return calloc(count > 0U ? count : 1U, sizeof(femu_text_item_t));
}

bool femu_text_catalog_capture(const femu_services_t *svc, femu_text_owner_fn_t owns, void *ctx, femu_fs_text_catalog_t **out) {
  *out = NULL;
  if (svc->fs_text_indexes == NULL) return true;
  size_t live = femu_text_catalog_count(svc), count = 0U;
  femu_text_item_t *items = text_items(live);
  if (items == NULL) return false;
  for (size_t i = 0U; i < live; i++) {
    items[count] = femu_text_catalog_at(svc, i);
    count += text_owned(items[count].entry, owns, ctx);
  }
  *out = femu_text_catalog_make(items, count, femu_text_catalog_generation(svc), femu_text_catalog_file_loads(svc));
  free(items);
  return *out != NULL;
}

bool femu_text_catalog_prepare_reset(const femu_services_t *svc, femu_text_owner_fn_t owns, void *ctx, femu_fs_text_catalog_t **out) {
  *out = NULL;
  size_t live = femu_text_catalog_count(svc), count = 0U;
  if (live == 0U) return true;
  femu_text_item_t *items = text_items(live);
  if (items == NULL) return false;
  uint64_t generation = femu_text_catalog_generation(svc);
  bool changed = false;
  for (size_t i = 0U; i < live; i++) {
    femu_text_item_t item = femu_text_catalog_at(svc, i);
    uint8_t change = text_reset_change(text_owned(item.entry, owns, ctx), item.build.file, item.build.declared != NULL);
    changed = changed || change != 0U;
    if (change == 1U) continue;
    if (change == 2U) {
      item.state = femu_slice_from_cstr(item.build.declared);
      item.build = (femu_text_build_t){.generation = ++generation, .file = true};
    }
    items[count++] = item;
  }
  if (changed) *out = femu_text_catalog_make(items, count, generation, femu_text_catalog_file_loads(svc));
  free(items);
  return !changed || *out != NULL;
}

/* Whether the control API's entry of the same name is among the captured ones. */
static bool text_saved_has(const femu_fs_text_catalog_t *saved, const femu_json_val_t *entry) {
  femu_text_name_t name, other;
  if (!femu_text_index_name(entry, &name)) return false;
  for (size_t i = 0U; i < saved->catalog.u.array_val.count; i++) {
    femu_text_item_t item = text_item(&saved->catalog, saved->builds, i);
    if (!item.build.file && femu_text_index_name(item.entry, &other) && femu_text_same_index(&name, &other)) return true;
  }
  return false;
}

bool femu_text_catalog_prepare_restore(const femu_services_t *svc, const femu_fs_text_catalog_t *saved, femu_text_owner_fn_t owns,
                                       void *ctx, femu_fs_text_catalog_t **out) {
  *out = NULL;
  size_t live = femu_text_catalog_count(svc), count = 0U;
  size_t held = saved != NULL ? saved->catalog.u.array_val.count : 0U;
  if (held > SIZE_MAX - live) return false;
  if (live == 0U && held == 0U) return true;
  femu_text_item_t *items = text_items(live + held);
  if (items == NULL) return false;
  uint64_t loads = femu_text_catalog_file_loads(svc);
  bool same_files = loads == (saved != NULL ? saved->file_loads : 0U);
  for (size_t i = 0U; i < live; i++) {
    femu_text_item_t item = femu_text_catalog_at(svc, i);
    bool owned = text_owned(item.entry, owns, ctx);
    if (!text_restore_live(owned, item.build.file, same_files)) continue;
    if (owned && saved != NULL && text_saved_has(saved, item.entry)) continue;
    items[count++] = item;
  }
  for (size_t i = 0U; i < held; i++) {
    femu_text_item_t item = text_item(&saved->catalog, saved->builds, i);
    if (text_restore_saved(text_owned(item.entry, owns, ctx), item.build.file, same_files)) items[count++] = item;
  }
  uint64_t generation = text_generation_floor(femu_text_catalog_generation(svc), saved != NULL ? saved->generation : 0U);
  *out = femu_text_catalog_make(items, count, generation, loads);
  free(items);
  return *out != NULL;
}

/* --- Index files --- */

#define TEXT_FILE_ID "file-text-"

static bool text_file_id(femu_slice_t id) {
  return id.len >= sizeof(TEXT_FILE_ID) - 1U && memcmp(id.ptr, TEXT_FILE_ID, sizeof(TEXT_FILE_ID) - 1U) == 0;
}

bool femu_text_catalog_prepare_reload(const femu_services_t *svc, femu_slice_t project, femu_slice_t database,
                                      const femu_json_val_t *file, femu_fs_text_catalog_t **out, size_t *skipped) {
  *out = NULL;
  *skipped = 0U;
  size_t live = femu_text_catalog_count(svc), fresh = file->u.array_val.count, count = 0U;
  if (fresh > SIZE_MAX - live) return false;
  femu_text_item_t *items = text_items(live + fresh);
  if (items == NULL) return false;
  femu_text_name_t name;
  uint64_t held = 0U;
  for (size_t i = 0U; i < live; i++) {
    femu_text_item_t item = femu_text_catalog_at(svc, i);
    bool same = femu_text_index_name(item.entry, &name) && femu_slice_eq(name.project, project) &&
                femu_slice_eq(name.database, database);
    if (!text_reload_keep(item.build.file, same, same && text_file_id(name.id))) continue;
    if (same) held++;
    items[count++] = item;
  }
  size_t kept = count;
  uint64_t generation = femu_text_catalog_generation(svc);
  for (size_t i = 0U; i < fresh; i++) {
    const femu_json_val_t *entry = &file->u.array_val.items[i];
    bool taken = !femu_text_index_name(entry, &name);
    for (size_t j = 0U; j < kept && !taken; j++) {
      femu_text_name_t other;
      taken = femu_text_index_name(items[j].entry, &other) && femu_text_same_index(&name, &other);
    }
    if (!text_file_admitted(taken, held, FEMU_FS_MAX_COMPOSITE_INDEXES)) {
      ++*skipped;
      continue;
    }
    held++;
    items[count++] = (femu_text_item_t){.entry = entry, .build = {.generation = ++generation, .file = true}};
  }
  *out = femu_text_catalog_make(items, count, generation, femu_text_catalog_file_loads(svc) + 1U);
  free(items);
  return *out != NULL;
}
