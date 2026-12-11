/* The ordinary Auth slice of the local Emulator Suite artifact format. */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/fs.h>
#include <sys/syscall.h>
#endif

#define AUTH_ARTIFACT_MAX_FILE (128U * 1024U)

static const char k_artifact_manifest[] = "firebase-export-metadata.json";
static const char k_artifact_auth[] = "auth_export";
static const char k_artifact_accounts[] = "accounts.json";
static const char k_artifact_config[] = "config.json";
static const char k_artifact_settings[] = "fireemu-auth-settings.json";
static const char k_artifact_manifest_json[] = "{\"auth\":{\"path\":\"auth_export\",\"version\":\"15.28.2\"},\"version\":\"15.28.2\"}";
static bool artifact_write_project_json(const femu_auth_artifact_project_t *project, char *buf, size_t cap) {
  const char *literal[] = {"false", "true"};
  int n = snprintf(buf, cap, "{\"client\":{\"permissions\":{\"disabledUserDeletion\":%s,\"disabledUserSignup\":%s}},"
                   "\"emailPrivacyConfig\":{\"enableImprovedEmailPrivacy\":%s},\"signIn\":{\"allowDuplicateEmails\":%s}}",
                   literal[project->disable_deletion.enabled], literal[project->disable_signup.enabled],
                   literal[project->email_privacy.enabled], literal[project->duplicate_emails.enabled]);
  return n > 0 && (size_t)n < cap;
}

static bool artifact_default_auth_settings(const char *project, char *out, size_t cap) {
  int n = snprintf(out, cap, "{\"namespaces\":[],\"project\":{\"configMembers\":{\"multiTenant\":{\"allowTenants\":true}}},\"projectId\":\"%s\",\"version\":2}", project);
  return n > 0 && (size_t)n < cap;
}

/* Read one owned bounded regular file. The caller holds the containing directory open. */
static char *artifact_read_at(int parent, const char *name, femu_slice_t *out) {
  int fd = openat(parent, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return NULL;
  struct stat st;
  char *data = NULL;
  if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= 0 && st.st_size <= AUTH_ARTIFACT_MAX_FILE) {
    size_t cap = (size_t)st.st_size + 1U, used = 0U;
    data = (char *)malloc(cap);
    if (data != NULL) {
      while (used < cap) {
        ssize_t n = read(fd, data + used, cap - used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
          if (n == 0) *out = femu_slice_from_bytes((const uint8_t *)data, used);
          break;
        }
        used += (size_t)n;
      }
      if (out->ptr == NULL) {
        free(data);
        data = NULL;
      }
    }
  }
  (void)close(fd);
  return data;
}

static bool artifact_canonical_file_matches(int parent, const char *file, const char *expected,
                                            femu_arena_t *arena) {
  femu_slice_t text = {0}, canonical;
  char *data = artifact_read_at(parent, file, &text);
  if (data == NULL) return false;
  femu_json_val_t json;
  bool matches = femu_json_parse(text, arena, &json) == FEMU_JSON_OK &&
                 femu_json_write(&json, arena, &canonical) == FEMU_JSON_OK &&
                 femu_slice_eq(canonical, femu_slice_from_cstr(expected));
  free(data);
  return matches;
}

static bool artifact_read_manifest(int root, femu_arena_t *arena) {
  femu_slice_t text = {0};
  char *data = artifact_read_at(root, k_artifact_manifest, &text);
  if (data == NULL) return false;
  femu_json_val_t json;
  bool valid = femu_json_parse(text, arena, &json) == FEMU_JSON_OK && json.kind == FEMU_JSON_OBJECT &&
               json.u.object_val.count == 2U;
  if (valid) {
    const femu_json_val_t *version = femu_json_object_get(&json, femu_slice_from_cstr("version"));
    const femu_json_val_t *auth = femu_json_object_get(&json, femu_slice_from_cstr("auth"));
    valid = version != NULL && version->kind == FEMU_JSON_STRING &&
            auth != NULL && auth->kind == FEMU_JSON_OBJECT && auth->u.object_val.count == 2U;
    if (valid) {
      const femu_json_val_t *path = femu_json_object_get(auth, femu_slice_from_cstr("path"));
      const femu_json_val_t *auth_version = femu_json_object_get(auth, femu_slice_from_cstr("version"));
      valid = auth_version != NULL && auth_version->kind == FEMU_JSON_STRING &&
              path != NULL && path->kind == FEMU_JSON_STRING &&
              femu_slice_eq(path->u.str_val, femu_slice_from_cstr(k_artifact_auth));
    }
  }
  free(data);
  return valid;
}

static bool artifact_entries_known(int fd, const char *first, const char *second, const char *third) {
  int copy = openat(fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (copy < 0) return false;
  DIR *directory = fdopendir(copy);
  if (directory == NULL) {
    (void)close(copy);
    return false;
  }
  bool known = true;
  for (;;) {
    errno = 0;
    struct dirent *entry = readdir(directory);
    if (entry == NULL) {
      known = errno == 0;
      break;
    }
    const char *name = entry->d_name;
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0 ||
        (first != NULL && strcmp(name, first) == 0) || (second != NULL && strcmp(name, second) == 0) ||
        (third != NULL && strcmp(name, third) == 0)) {
      continue;
    }
    known = false;
    break;
  }
  (void)closedir(directory);
  return known;
}

typedef struct {
  femu_auth_artifact_project_t project;
  bool has_settings;
} artifact_auth_config_t;

/* An optional config object may omit known members. Never drop an unfamiliar member. */
static bool artifact_config_keys(const femu_json_val_t *object, const char *first,
                                 const char *second, const char *third) {
  if (object == NULL) return true;
  if (object->kind != FEMU_JSON_OBJECT) return false;
  for (size_t i = 0U; i < object->u.object_val.count; i++) {
    femu_slice_t key = object->u.object_val.members[i].key;
    if (!femu_slice_eq(key, femu_slice_from_cstr(first)) &&
        (second == NULL || !femu_slice_eq(key, femu_slice_from_cstr(second))) &&
        (third == NULL || !femu_slice_eq(key, femu_slice_from_cstr(third)))) return false;
  }
  return true;
}

static bool artifact_config_flag(const femu_json_val_t *object, const char *name, femu_auth_artifact_flag_t *flag) {
  const femu_json_val_t *value = femu_json_object_get(object, femu_slice_from_cstr(name));
  if (value == NULL) return true;
  if (value->kind != FEMU_JSON_BOOL) return false;
  *flag = (femu_auth_artifact_flag_t){true, value->u.bool_val};
  return true;
}

static bool artifact_load_config_at(int auth, femu_arena_t *arena, artifact_auth_config_t *config) {
  struct stat st;
  if (fstatat(auth, k_artifact_config, &st, AT_SYMLINK_NOFOLLOW) < 0) return errno == ENOENT;
  if (!S_ISREG(st.st_mode)) return false;
  femu_slice_t text = {0};
  char *data = artifact_read_at(auth, k_artifact_config, &text);
  if (data == NULL) return false;
  femu_json_val_t root;
  bool ok = femu_json_parse(text, arena, &root) == FEMU_JSON_OK &&
            artifact_config_keys(&root, "client", "emailPrivacyConfig", "signIn");
  if (ok) {
    const femu_json_val_t *client = femu_json_object_get(&root, femu_slice_from_cstr("client"));
    const femu_json_val_t *permissions = femu_json_object_get(client, femu_slice_from_cstr("permissions"));
    const femu_json_val_t *privacy = femu_json_object_get(&root, femu_slice_from_cstr("emailPrivacyConfig"));
    const femu_json_val_t *sign_in = femu_json_object_get(&root, femu_slice_from_cstr("signIn"));
    ok = artifact_config_keys(client, "permissions", NULL, NULL) &&
         artifact_config_keys(permissions, "disabledUserDeletion", "disabledUserSignup", NULL) &&
         artifact_config_keys(privacy, "enableImprovedEmailPrivacy", NULL, NULL) &&
         artifact_config_keys(sign_in, "allowDuplicateEmails", NULL, NULL) &&
         artifact_config_flag(permissions, "disabledUserDeletion", &config->project.disable_deletion) &&
         artifact_config_flag(permissions, "disabledUserSignup", &config->project.disable_signup) &&
         artifact_config_flag(privacy, "enableImprovedEmailPrivacy", &config->project.email_privacy) &&
         artifact_config_flag(sign_in, "allowDuplicateEmails", &config->project.duplicate_emails);
  }
  free(data);
  return ok;
}

static char *artifact_load_auth_at(int root, const char *project, femu_slice_t *accounts,
                                  artifact_auth_config_t *config) {
  int auth = openat(root, k_artifact_auth, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  char *data = NULL;
  femu_arena_t arena;
  if (auth >= 0 && femu_arena_init(&arena, 4096U)) {
    struct stat settings;
    config->has_settings = fstatat(auth, k_artifact_settings, &settings, AT_SYMLINK_NOFOLLOW) == 0;
    char expected[512];
    if (artifact_entries_known(root, k_artifact_manifest, k_artifact_auth, NULL) &&
        artifact_entries_known(auth, k_artifact_accounts, k_artifact_config, k_artifact_settings) &&
        artifact_read_manifest(root, &arena) && artifact_load_config_at(auth, &arena, config) &&
        (!config->has_settings || (artifact_default_auth_settings(project, expected, sizeof(expected)) &&
                                   artifact_canonical_file_matches(auth, k_artifact_settings, expected, &arena)))) {
      config->project.restore_allow_tenants = config->has_settings;
      data = artifact_read_at(auth, k_artifact_accounts, accounts);
    }
    femu_arena_destroy(&arena);
  }
  if (auth >= 0) (void)close(auth);
  return data;
}

static bool artifact_write_at(int parent, const char *name, femu_slice_t text) {
  int fd = openat(parent, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0) return false;
  size_t sent = 0U;
  while (sent < text.len) {
    ssize_t n = write(fd, text.ptr + sent, text.len - sent);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) break;
    sent += (size_t)n;
  }
  bool complete = sent == text.len;
  if (complete) complete = fsync(fd) == 0;
  int failure = complete ? 0 : errno;
  if (close(fd) != 0 && complete) return false;
  if (!complete) errno = failure == 0 ? EIO : failure;
  return complete;
}

typedef struct {
  int parent;
  char name[NAME_MAX + 1U];
  char missing_parents[PATH_MAX];
  bool present;
  struct stat expected;
} artifact_destination_t;

/* Capture the nearest existing parent and record the remaining components without creating them. */
static int artifact_open_parent(const char *path, char name[NAME_MAX + 1U], char missing[PATH_MAX]) {
  char text[PATH_MAX];
  size_t length = strlen(path);
  if (length == 0U || length >= sizeof(text)) { errno = EINVAL; return -1; }
  memcpy(text, path, length + 1U);
  while (length > 1U && text[length - 1U] == '/') text[--length] = '\0';
  char *slash = strrchr(text, '/');
  const char *leaf = slash == NULL ? text : slash + 1;
  size_t size = strlen(leaf);
  if (size == 0U || size > NAME_MAX || strcmp(leaf, ".") == 0 || strcmp(leaf, "..") == 0) {
    errno = EINVAL;
    return -1;
  }
  memcpy(name, leaf, size + 1U);
  missing[0] = '\0';
  if (slash == NULL) return open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (slash == text) return open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  *slash = '\0';
  for (;;) {
    int fd = open(text, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd >= 0 || errno != ENOENT) return fd;
    size_t n = strlen(text);
    while (n > 1U && text[n - 1U] == '/') text[--n] = '\0';
    slash = strrchr(text, '/');
    leaf = slash == NULL ? text : slash + 1;
    size = strlen(leaf);
    size_t previous = strlen(missing);
    if (size == 0U || size > NAME_MAX || size + previous + 2U > PATH_MAX ||
        strcmp(leaf, ".") == 0 || strcmp(leaf, "..") == 0) {
      errno = EINVAL;
      return -1;
    }
    memmove(missing + size + (previous != 0U), missing, previous + 1U);
    memcpy(missing, leaf, size);
    if (previous != 0U) missing[size] = '/';
    if (slash == NULL) return open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (slash == text) return open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    *slash = '\0';
  }
}

static int artifact_make_parents(int anchor, const char *missing) {
  int parent = dup(anchor);
  while (parent >= 0 && *missing != '\0') {
    size_t n = strcspn(missing, "/");
    char component[NAME_MAX + 1U];
    memcpy(component, missing, n);
    component[n] = '\0';
    int next = mkdirat(parent, component, 0700) == 0
                   ? openat(parent, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
    int failure = errno;
    (void)close(parent);
    if (next < 0) errno = failure;
    parent = next;
    missing += n + (missing[n] == '/');
  }
  return parent;
}

static bool artifact_open_same_identity(int directory, const char *name, const struct stat *expected) {
  struct stat current;
  return fstatat(directory, name, &current, AT_SYMLINK_NOFOLLOW) == 0 &&
         S_ISDIR(current.st_mode) && current.st_dev == expected->st_dev && current.st_ino == expected->st_ino;
}

static bool artifact_target_allowed(int root, const char *project) {
  if (artifact_entries_known(root, NULL, NULL, NULL)) return true;
  femu_slice_t accounts = {0};
  artifact_auth_config_t config = {0};
  char *data = artifact_load_auth_at(root, project, &accounts, &config);
  bool accepted = false;
  femu_arena_t arena;
  if (data != NULL && femu_arena_init(&arena, 4096U)) {
    accepted = femu_auth_artifact_check_accounts(accounts, &arena) == NULL;
    femu_arena_destroy(&arena);
  }
  free(data);
  return accepted;
}

static bool artifact_prepare_destination(artifact_destination_t *target, const char *path,
                                         const char *project) {
  target->parent = artifact_open_parent(path, target->name, target->missing_parents);
  if (target->parent < 0) return false;
  if (target->missing_parents[0] != '\0') return true;
  if (fstatat(target->parent, target->name, &target->expected, AT_SYMLINK_NOFOLLOW) != 0) return errno == ENOENT;
  target->present = true;
  if (!S_ISDIR(target->expected.st_mode)) { errno = ENOTDIR; return false; }
  char current[PATH_MAX], resolved[PATH_MAX];
  if (getcwd(current, sizeof(current)) == NULL || realpath(path, resolved) == NULL) return false;
  size_t n = strlen(resolved);
  if (strcmp(resolved, "/") == 0 || (strncmp(resolved, current, n) == 0 && (current[n] == '/' || current[n] == '\0'))) {
    errno = EINVAL;
    return false;
  }
  int root = openat(target->parent, target->name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (root < 0) return false;
  bool allowed = artifact_target_allowed(root, project);
  (void)close(root);
  if (!allowed) errno = EEXIST;
  return allowed;
}

/* An empty source is a first run. A missing source is a first run only when the exit export names it. */
static bool artifact_load_auth(const char *path, const char *project, const artifact_destination_t *target,
                               femu_slice_t *accounts, char **data, artifact_auth_config_t *config) {
  char name[NAME_MAX + 1U], missing[PATH_MAX];
  int parent = artifact_open_parent(path, name, missing);
  if (parent < 0) return false;
  int root = missing[0] == '\0' ? openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
  if (missing[0] != '\0') errno = ENOENT;
  bool allowed = false;
  if (root >= 0) {
    allowed = artifact_entries_known(root, NULL, NULL, NULL);
    if (!allowed) {
      *data = artifact_load_auth_at(root, project, accounts, config);
      allowed = *data != NULL;
    }
    (void)close(root);
  } else if (errno == ENOENT && target->parent >= 0 && !target->present &&
             strcmp(name, target->name) == 0 && strcmp(missing, target->missing_parents) == 0) {
    struct stat source_parent, target_parent;
    allowed = fstat(parent, &source_parent) == 0 && fstat(target->parent, &target_parent) == 0 &&
              source_parent.st_dev == target_parent.st_dev && source_parent.st_ino == target_parent.st_ino;
  }
  (void)close(parent);
  return allowed;
}

static bool artifact_unlink_if_present(int parent, const char *name, int flags) {
  return unlinkat(parent, name, flags) == 0 || errno == ENOENT;
}

static bool artifact_remove_known_tree(int parent, const char *name) {
  int root = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (root < 0) return errno == ENOENT;
  int auth = openat(root, k_artifact_auth, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  bool ok = auth >= 0 ? artifact_unlink_if_present(auth, k_artifact_accounts, 0) &&
                        artifact_unlink_if_present(auth, k_artifact_config, 0) &&
                        artifact_unlink_if_present(auth, k_artifact_settings, 0) : errno == ENOENT;
  int failure = errno;
  if (auth >= 0) (void)close(auth);
  if (ok) {
    ok = artifact_unlink_if_present(root, k_artifact_auth, AT_REMOVEDIR) &&
         artifact_unlink_if_present(root, k_artifact_manifest, 0);
    failure = errno;
  }
  (void)close(root);
  if (!ok) errno = failure;
  return ok && artifact_unlink_if_present(parent, name, AT_REMOVEDIR);
}

static bool artifact_atomic_publish(int parent, const char *stage, const char *name, bool exchange) {
#if defined(__APPLE__)
  return renameatx_np(parent, stage, parent, name, exchange ? RENAME_SWAP : RENAME_EXCL) == 0;
#elif defined(__linux__) && defined(SYS_renameat2)
  return syscall(SYS_renameat2, parent, stage, parent, name, exchange ? RENAME_EXCHANGE : RENAME_NOREPLACE) == 0;
#else
  (void)parent;
  (void)stage;
  (void)name;
  (void)exchange;
  errno = ENOTSUP;
  return false;
#endif
}

static bool artifact_fill_stage(int parent, const char *stage, const char *project,
                                bool write_settings, const femu_auth_artifact_project_t *settings_values, femu_slice_t accounts) {
  int root = openat(parent, stage, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (root < 0) return false;
  int auth = mkdirat(root, k_artifact_auth, 0700) == 0
                 ? openat(root, k_artifact_auth, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
  char settings[512], config_json[256];
  bool ok = auth >= 0 && artifact_write_project_json(settings_values, config_json, sizeof(config_json)) &&
            artifact_write_at(auth, k_artifact_accounts, accounts) &&
            artifact_write_at(auth, k_artifact_config, femu_slice_from_cstr(config_json)) &&
            (!write_settings || (artifact_default_auth_settings(project, settings, sizeof(settings)) &&
                         artifact_write_at(auth, k_artifact_settings, femu_slice_from_cstr(settings)))) &&
            artifact_write_at(root, k_artifact_manifest, femu_slice_from_cstr(k_artifact_manifest_json));
  int failure = errno;
  if (auth >= 0) (void)close(auth);
  (void)close(root);
  if (!ok) errno = failure == 0 ? EIO : failure;
  return ok;
}

static void artifact_report_stage_error(const char *operation, const char *path, const char *stage, int failure) {
  fprintf(stderr, "femu_cli up: %s beside '%s' at '%s': %s\n", operation, path, stage, strerror(failure));
}

static void artifact_discard_work_stage(int parent, const char *stage, const char *path) {
  if (!artifact_remove_known_tree(parent, stage)) {
    artifact_report_stage_error("cannot remove the private Auth artifact stage", path, stage, errno);
  }
}

/* Write privately, then either reserve the destination or exchange it atomically with the captured target. */
static bool artifact_publish_auth_at(const artifact_destination_t *target, int parent, const char *path,
                                     const char *project, bool write_settings, const femu_auth_artifact_project_t *settings_values,
                                     femu_slice_t accounts,
                                     const char **operation) {
  if (target->present) {
    if (!artifact_open_same_identity(parent, target->name, &target->expected)) { errno = ESTALE; return false; }
    int root = openat(parent, target->name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (root < 0) return false;
    bool allowed = artifact_target_allowed(root, project);
    (void)close(root);
    if (!allowed) { errno = EEXIST; return false; }
  }
  uint64_t nonce;
  if (!femu_crypto_random_bytes((uint8_t *)&nonce, sizeof(nonce))) { errno = EIO; return false; }
  char stage[64];
  (void)snprintf(stage, sizeof(stage), ".femu-auth-artifact-%016" PRIx64, nonce);
  if (mkdirat(parent, stage, 0700) != 0) return false;
  if (!artifact_fill_stage(parent, stage, project, write_settings, settings_values, accounts) ||
      !artifact_atomic_publish(parent, stage, target->name, target->present)) {
    int failure = errno;
    artifact_discard_work_stage(parent, stage, path);
    errno = failure;
    return false;
  }
  if (target->present && !artifact_open_same_identity(parent, stage, &target->expected)) {
    /* A replacement appeared between the identity check and exchange. Leave the displaced directory if rollback fails. */
    if (artifact_atomic_publish(parent, stage, target->name, true)) {
      artifact_discard_work_stage(parent, stage, path);
    } else {
      artifact_report_stage_error("cannot restore the Auth artifact after an unexpected exchange", path, stage, errno);
    }
    errno = ESTALE;
    return false;
  }
  if (target->present && !artifact_remove_known_tree(parent, stage)) {
    int failure = errno;
    artifact_report_stage_error("cannot remove the displaced Auth artifact", path, stage, failure);
    *operation = "cleanup after publishing the new Auth artifact";
    errno = failure;
    return false;
  }
  return true;
}

static bool artifact_export_auth(const femu_server_t *srv, const artifact_destination_t *target,
                                 const char *path, bool preserve_settings) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096U)) {
    fprintf(stderr, "femu_cli up: cannot export Auth accounts to '%s': out of memory\n", path);
    return false;
  }
  femu_slice_t accounts;
  femu_auth_artifact_project_t settings_values;
  const char *refusal = femu_auth_artifact_export_project(&srv->services, &arena, preserve_settings, &settings_values);
  if (refusal == NULL) refusal = femu_auth_artifact_export_accounts(&srv->services, &arena, &accounts);
  bool ok = false;
  const char *operation = NULL;
  if (refusal == NULL) {
    int parent = artifact_make_parents(target->parent, target->missing_parents);
    if (parent >= 0) {
      const femu_profile_t *profile = &srv->services.profile;
      ok = artifact_publish_auth_at(target, parent, path, srv->project_id,
                                    preserve_settings || profile->kind == FEMU_PROFILE_STRICT,
                                    &settings_values, accounts, &operation);
      int failure = errno;
      (void)close(parent);
      errno = failure;
    }
  }
  if (!ok) fprintf(stderr, "femu_cli up: cannot export Auth accounts to '%s': %s%s%s\n",
                   path, operation != NULL ? operation : "", operation != NULL ? ": " : "",
                   refusal != NULL ? refusal : strerror(errno));
  femu_arena_destroy(&arena);
  return ok;
}
