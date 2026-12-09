#include "femu_firebase_json.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_json.h"

/* Reference `crates/fireemu/src/config.rs`: `FIRESTORE_ENTRY_KEYS` (3227), `apply_firebase_json` (3956),
 * `apply_firestore` (4172), `apply_functions` (4543); `main.rs` `firebase_json_document` (2340) and `project_dir`
 * (2360); `daemon.rs` 2532-2545 (the strict id check); `fireemu-adapter-grpc/src/admin/rest.rs` `valid_database_id`. */

typedef struct {
  femu_firebase_json_t *out;
  const char *base_dir;
  char *err;
  size_t err_cap;
  femu_firebase_json_note_fn_t note;
  void *note_ctx;
} fbj_ctx_t;

static bool fbj_fail(fbj_ctx_t *c, const char *fmt, ...) {
  if (c->err != NULL && c->err_cap > 0U) {
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(c->err, c->err_cap, fmt, ap);
    va_end(ap);
  }
  return false;
}

static void fbj_note(fbj_ctx_t *c, const char *fmt, ...) {
  if (c->note == NULL) return;
  char text[1400];
  va_list ap;
  va_start(ap, fmt);
  (void)vsnprintf(text, sizeof(text), fmt, ap);
  va_end(ap);
  c->note(c->note_ctx, text);
}

static const femu_json_val_t *fbj_member(const femu_json_val_t *obj, const char *name) {
  return femu_json_object_get(obj, femu_slice_from_cstr(name));
}

static bool fbj_has_control(femu_slice_t s) {
  for (size_t i = 0U; i < s.len; i++) {
    if (s.ptr[i] < 0x20U || s.ptr[i] == 0x7FU) return true;
  }
  return false;
}

/* `base.join(value)` (`Path::join`): an absolute value stands; otherwise it follows `base` and one separator. */
static bool fbj_join(const char *base, femu_slice_t value, char *out, size_t cap) {
  size_t n = 0U;
  if (value.len == 0U || value.ptr[0] != '/') {
    size_t bl = strlen(base);
    if (bl >= cap) return false;
    memcpy(out, base, bl);
    n = bl;
    if (n > 0U && out[n - 1U] != '/') {
      if (n + 1U >= cap) return false;
      out[n++] = '/';
    }
  }
  if (n + value.len >= cap) return false;
  if (value.len > 0U) memcpy(out + n, value.ptr, value.len);
  out[n + value.len] = '\0';
  return true;
}

/* A path an entry names (`{key}` labels it): a string without control characters that fits once joined. */
static bool fbj_path(fbj_ctx_t *c, const femu_json_val_t *v, const char *key, char out[FEMU_FIREBASE_JSON_MAX_PATH]) {
  if (v->kind != FEMU_JSON_STRING) return fbj_fail(c, "firebase.json: %s must be a string", key);
  if (fbj_has_control(v->u.str_val)) return fbj_fail(c, "firebase.json: %s must be a path without control characters", key);
  if (!fbj_join(c->base_dir, v->u.str_val, out, FEMU_FIREBASE_JSON_MAX_PATH)) {
    return fbj_fail(c, "firebase.json: %s is longer than %u bytes", key, FEMU_FIREBASE_JSON_MAX_PATH - 1U);
  }
  return true;
}

static const char *const k_firestore_entry_keys[] = {"database", "rules", "indexes", "index", "predeploy", "postdeploy",
                                                      NULL};

static bool fbj_firestore_entry(fbj_ctx_t *c, const femu_json_val_t *entry, const char *label) {
  for (size_t i = 0U; i < entry->u.object_val.count; i++) {
    femu_slice_t key = entry->u.object_val.members[i].key;
    bool known = false;
    for (const char *const *k = k_firestore_entry_keys; *k != NULL; k++) {
      if (femu_slice_eq(key, femu_slice_from_cstr(*k))) known = true;
    }
    if (!known) {
      return fbj_fail(c, "firebase.json: unknown key %s.%.*s", label, (int)(key.len > 200U ? 200U : key.len),
                      (const char *)key.ptr);
    }
  }
  femu_firebase_json_database_t db;
  memset(&db, 0, sizeof(db));
  const femu_json_val_t *name = fbj_member(entry, "database");
  if (name == NULL) {
    memcpy(db.database, "(default)", sizeof("(default)"));
  } else {
    if (name->kind != FEMU_JSON_STRING) return fbj_fail(c, "firebase.json: %s.database must be a string", label);
    femu_slice_t s = name->u.str_val;
    if (s.len == 0U) return fbj_fail(c, "firebase.json: %s.database must not be empty", label);
    if (fbj_has_control(s)) return fbj_fail(c, "firebase.json: %s.database must be a name without control characters", label);
    if (s.len >= FEMU_FIREBASE_JSON_DATABASE_MAX) {
      return fbj_fail(c, "firebase.json: %s.database is longer than %u bytes", label, FEMU_FIREBASE_JSON_DATABASE_MAX - 1U);
    }
    memcpy(db.database, s.ptr, s.len);
    db.database[s.len] = '\0';
  }
  if (femu_firebase_json_database(c->out, db.database) != NULL) {
    return fbj_fail(c, "firebase.json: firestore declares the database %s twice", db.database);
  }
  char key[96];
  const femu_json_val_t *rules = fbj_member(entry, "rules");
  if (rules != NULL) {
    (void)snprintf(key, sizeof(key), "%s.rules", label);
    if (!fbj_path(c, rules, key, db.rules)) return false;
  }
  const femu_json_val_t *indexes = fbj_member(entry, "indexes");
  if (indexes == NULL) indexes = fbj_member(entry, "index");
  if (indexes != NULL) {
    (void)snprintf(key, sizeof(key), "%s.indexes", label);
    if (!fbj_path(c, indexes, key, db.indexes)) return false;
  }
  if (c->out->database_count >= FEMU_FIREBASE_JSON_MAX_DATABASES) {
    return fbj_fail(c, "firebase.json: firestore declares more than %u databases, more than femu_cli holds",
                    FEMU_FIREBASE_JSON_MAX_DATABASES);
  }
  if (db.rules[0] != '\0' && strcmp(db.database, "(default)") != 0) {
    fbj_note(c, "%s.rules (database %s) is not read: femu_cli holds one Firestore ruleset, the (default) database's", label,
             db.database);
  }
  c->out->databases[c->out->database_count++] = db;
  return true;
}

static bool fbj_firestore(fbj_ctx_t *c, const femu_json_val_t *section) {
  if (section == NULL) return true;
  if (section->kind == FEMU_JSON_OBJECT) return fbj_firestore_entry(c, section, "firestore");
  if (section->kind != FEMU_JSON_ARRAY) return fbj_fail(c, "firebase.json: firestore must be an object or an array");
  /* The reference checks every element's shape before it reads any entry. */
  for (size_t i = 0U; i < section->u.array_val.count; i++) {
    if (section->u.array_val.items[i].kind != FEMU_JSON_OBJECT) {
      return fbj_fail(c, "firebase.json: firestore[%zu] must be an object", i);
    }
  }
  for (size_t i = 0U; i < section->u.array_val.count; i++) {
    char label[32];
    (void)snprintf(label, sizeof(label), "firestore[%zu]", i);
    if (!fbj_firestore_entry(c, &section->u.array_val.items[i], label)) return false;
  }
  return true;
}

/* The default codebase's source (the entry without `codebase` or with `"default"`, else the first). Two entries of
 * the default codebase are refused (reference `config.rs` `apply_functions`, "declares the codebase ... twice"). The
 * rest of the section belongs to the Functions configuration, which this build reads elsewhere. */
static bool fbj_functions(fbj_ctx_t *c, const femu_json_val_t *section) {
  if (section == NULL) return true;
  const femu_json_val_t *chosen = NULL;
  const char *label = "functions";
  char item_label[40];
  if (section->kind == FEMU_JSON_OBJECT) {
    chosen = section;
  } else if (section->kind == FEMU_JSON_ARRAY) {
    const femu_json_val_t *default_entry = NULL;
    size_t default_index = 0U;
    for (size_t i = 0U; i < section->u.array_val.count; i++) {
      const femu_json_val_t *e = &section->u.array_val.items[i];
      if (e->kind != FEMU_JSON_OBJECT) return fbj_fail(c, "firebase.json: functions[%zu] must be an object", i);
      const femu_json_val_t *cb = fbj_member(e, "codebase");
      bool is_default = cb == NULL || (cb->kind == FEMU_JSON_STRING && femu_slice_eq(cb->u.str_val, femu_slice_from_cstr("default")));
      if (is_default && default_entry != NULL) {
        return fbj_fail(c, "firebase.json: functions declares the codebase \"default\" twice");
      }
      if (is_default) {
        default_entry = e;
        default_index = i;
      }
    }
    if (default_entry == NULL && section->u.array_val.count > 0U) default_entry = &section->u.array_val.items[0];
    if (default_entry != NULL) {
      chosen = default_entry;
      (void)snprintf(item_label, sizeof(item_label), "functions[%zu]", default_index);
      label = item_label;
    }
  } else {
    return fbj_fail(c, "firebase.json: functions must be an object or an array");
  }
  if (chosen == NULL) return true;
  const femu_json_val_t *source = fbj_member(chosen, "source");
  if (source == NULL) return true;
  char key[64];
  (void)snprintf(key, sizeof(key), "%s.source", label);
  return fbj_path(c, source, key, c->out->functions_source);
}

/* One `emulators.<name>` entry of a product with its own port (`emulator_addr`). */
static bool fbj_emulator_port(fbj_ctx_t *c, const femu_json_val_t *entry, const char *name, bool *has, bool *has_port,
                              uint16_t *port) {
  if (entry->kind != FEMU_JSON_OBJECT) return fbj_fail(c, "firebase.json: emulators.%s must be an object", name);
  const femu_json_val_t *host = fbj_member(entry, "host");
  if (host != NULL && host->kind != FEMU_JSON_STRING) {
    return fbj_fail(c, "firebase.json: emulators.%s.host must be a string", name);
  }
  const femu_json_val_t *p = fbj_member(entry, "port");
  if (p != NULL) {
    if (p->kind != FEMU_JSON_INT64 || p->u.int64_val < 0 || p->u.int64_val > 65535) {
      return fbj_fail(c, "firebase.json: emulators.%s.port must be an integer from 0 to 65535", name);
    }
    *has_port = true;
    *port = (uint16_t)p->u.int64_val;
  }
  *has = true;
  return true;
}

static bool fbj_emulators(fbj_ctx_t *c, const femu_json_val_t *section) {
  if (section == NULL) return true;
  if (section->kind != FEMU_JSON_OBJECT) return fbj_fail(c, "firebase.json: emulators must be an object");
  for (size_t i = 0U; i < section->u.object_val.count; i++) {
    femu_slice_t key = section->u.object_val.members[i].key;
    const femu_json_val_t *entry = section->u.object_val.members[i].value;
    if (femu_slice_eq(key, femu_slice_from_cstr("database"))) {
      if (!fbj_emulator_port(c, entry, "database", &c->out->has_database, &c->out->has_database_port,
                             &c->out->database_port)) {
        return false;
      }
    } else if (femu_slice_eq(key, femu_slice_from_cstr("pubsub"))) {
      if (!fbj_emulator_port(c, entry, "pubsub", &c->out->has_pubsub, &c->out->has_pubsub_port, &c->out->pubsub_port)) {
        return false;
      }
    } else {
      fbj_note(c, "emulators.%.*s in firebase.json is not read by femu_cli and is ignored",
               (int)(key.len > 200U ? 200U : key.len), (const char *)key.ptr);
    }
  }
  return true;
}

bool femu_firebase_json_parse(femu_slice_t text,
                              const char *label,
                              const char *base_dir,
                              femu_firebase_json_t *out,
                              femu_firebase_json_note_fn_t note,
                              void *note_ctx,
                              char *err,
                              size_t err_cap) {
  memset(out, 0, sizeof(*out));
  fbj_ctx_t c = {out, base_dir, err, err_cap, note, note_ctx};
  if (text.len > FEMU_FIREBASE_JSON_MAX_BYTES) {
    return fbj_fail(&c, "%s: is larger than %u bytes", label, FEMU_FIREBASE_JSON_MAX_BYTES);
  }
  if (text.len > 0U && memchr(text.ptr, '\0', text.len) != NULL) return fbj_fail(&c, "%s: holds a NUL byte", label);
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 65536U)) return fbj_fail(&c, "%s: out of memory", label);
  femu_json_val_t root;
  femu_json_parse_opts_t opts = {32U, false};
  bool ok = true;
  if (femu_json_parse_ex(text, &arena, opts, &root, NULL) != FEMU_JSON_OK) {
    ok = fbj_fail(&c, "%s: firebase.json does not parse", label);
  } else if (root.kind == FEMU_JSON_OBJECT && fbj_member(&root, "schemaVersion") != NULL) {
    ok = fbj_fail(&c,
                  "%s: this is a fireemu canonical configuration (it has schemaVersion), not a firebase.json; pass it "
                  "with --config",
                  label);
  } else if (root.kind != FEMU_JSON_OBJECT) {
    ok = fbj_fail(&c, "%s: firebase.json must be an object", label);
  } else {
    ok = fbj_firestore(&c, fbj_member(&root, "firestore")) && fbj_functions(&c, fbj_member(&root, "functions")) &&
         fbj_emulators(&c, fbj_member(&root, "emulators"));
    for (size_t i = 0U; ok && i < root.u.object_val.count; i++) {
      femu_slice_t key = root.u.object_val.members[i].key;
      if (femu_slice_eq(key, femu_slice_from_cstr("firestore")) || femu_slice_eq(key, femu_slice_from_cstr("functions")) ||
          femu_slice_eq(key, femu_slice_from_cstr("emulators"))) {
        continue;
      }
      fbj_note(&c, "%.*s in firebase.json is not read by femu_cli and is ignored", (int)(key.len > 200U ? 200U : key.len),
               (const char *)key.ptr);
    }
  }
  femu_arena_destroy(&arena);
  if (!ok) memset(out, 0, sizeof(*out));
  return ok;
}

bool femu_firebase_json_load(const char *path,
                             femu_firebase_json_t *out,
                             femu_firebase_json_note_fn_t note,
                             void *note_ctx,
                             char *err,
                             size_t err_cap) {
  memset(out, 0, sizeof(*out));
  fbj_ctx_t c = {out, ".", err, err_cap, note, note_ctx};
  char base[FEMU_FIREBASE_JSON_MAX_PATH];
  const char *slash = strrchr(path, '/');
  if (slash == NULL) {
    memcpy(base, ".", 2U);
  } else {
    size_t n = slash == path ? 1U : (size_t)(slash - path);
    if (n >= sizeof(base)) return fbj_fail(&c, "%s: the path is too long", path);
    memcpy(base, path, n);
    base[n] = '\0';
  }
  FILE *fp = fopen(path, "rb");
  if (fp == NULL) return fbj_fail(&c, "%s: cannot read: %s", path, strerror(errno));
  char *buf = (char *)malloc((size_t)FEMU_FIREBASE_JSON_MAX_BYTES + 1U);
  if (buf == NULL) {
    fclose(fp);
    return fbj_fail(&c, "%s: out of memory", path);
  }
  size_t n = fread(buf, 1U, (size_t)FEMU_FIREBASE_JSON_MAX_BYTES + 1U, fp);
  bool read_failed = ferror(fp) != 0;
  fclose(fp);
  bool ok = read_failed ? fbj_fail(&c, "%s: cannot read: I/O error", path)
                        : femu_firebase_json_parse(femu_slice_from_bytes((const uint8_t *)buf, n), path, base, out, note,
                                                   note_ctx, err, err_cap);
  free(buf);
  return ok;
}

bool femu_firestore_database_id_creatable(femu_slice_t id) { return femu_fs_database_id_creatable(id); }

bool femu_firebase_json_check_profile(const femu_firebase_json_t *fb,
                                      femu_profile_kind_t profile,
                                      char *err,
                                      size_t err_cap) {
  if (profile != FEMU_PROFILE_STRICT) return true;
  for (size_t i = 0U; i < fb->database_count; i++) {
    const char *db = fb->databases[i].database;
    if (!femu_firestore_database_id_creatable(femu_slice_from_cstr(db))) {
      /* The name holds no control character or quote-breaking byte that matters here: the parser refused control
       * characters, and `"`/`\` cannot pass the id rule, so the quoting is Rust's `{:?}`. */
      if (err != NULL && err_cap > 0U) {
        (void)snprintf(err, err_cap, "firebase.json: the Firestore database \"%s\" cannot exist in production: %s", db,
                       FEMU_FIRESTORE_DATABASE_ID_RULE);
      }
      return false;
    }
  }
  return true;
}

bool femu_firebase_json_declare(const femu_firebase_json_t *fb, femu_services_t *svc, char *err, size_t err_cap) {
  for (size_t i = 0U; i < fb->database_count; i++) {
    const char *db = fb->databases[i].database;
    if (strcmp(db, "(default)") == 0) continue;
    if (!femu_services_declare_database(svc, femu_slice_from_cstr(db))) {
      if (err != NULL && err_cap > 0U) {
        (void)snprintf(err, err_cap,
                       "firebase.json: the Firestore database \"%s\" cannot be declared: femu_cli takes database ids of "
                       "1-63 characters of [a-z0-9-] without a leading or trailing hyphen",
                       db);
      }
      return false;
    }
  }
  return true;
}

const femu_firebase_json_database_t *femu_firebase_json_database(const femu_firebase_json_t *fb, const char *database) {
  for (size_t i = 0U; i < fb->database_count; i++) {
    if (strcmp(fb->databases[i].database, database) == 0) return &fb->databases[i];
  }
  return NULL;
}

bool femu_firebase_json_join(const char *config_path, const char *reference, char *out, size_t cap) {
  char base[FEMU_FIREBASE_JSON_MAX_PATH];
  const char *slash = strrchr(config_path, '/');
  if (slash == NULL) {
    memcpy(base, ".", 2U);
  } else {
    size_t n = slash == config_path ? 1U : (size_t)(slash - config_path);
    if (n >= sizeof(base)) return false;
    memcpy(base, config_path, n);
    base[n] = '\0';
  }
  return fbj_join(base, femu_slice_from_cstr(reference), out, cap);
}
