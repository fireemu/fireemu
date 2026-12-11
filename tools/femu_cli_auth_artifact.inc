/* The ordinary Auth slice of the local Emulator Suite artifact format. */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#define AUTH_ARTIFACT_MAX_FILE (128U * 1024U)

static const char k_artifact_manifest[] = "firebase-export-metadata.json";
static const char k_artifact_auth[] = "auth_export";
static const char k_artifact_accounts[] = "accounts.json";
static const char k_artifact_config[] = "config.json";
static const char k_artifact_settings[] = "fireemu-auth-settings.json";
static const char k_artifact_manifest_json[] = "{\"auth\":{\"path\":\"auth_export\",\"version\":\"15.28.2\"},\"version\":\"15.28.2\"}";
static const char k_auth_config_emulator[] = "{\"client\":{\"permissions\":{\"disabledUserDeletion\":false,\"disabledUserSignup\":false}},\"emailPrivacyConfig\":{\"enableImprovedEmailPrivacy\":false},\"signIn\":{\"allowDuplicateEmails\":false}}";
static const char k_auth_config_strict[] = "{\"client\":{\"permissions\":{\"disabledUserDeletion\":false,\"disabledUserSignup\":false}},\"emailPrivacyConfig\":{\"enableImprovedEmailPrivacy\":true},\"signIn\":{\"allowDuplicateEmails\":false}}";

static const char *artifact_default_auth_config(bool strict) {
  return strict ? k_auth_config_strict : k_auth_config_emulator;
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
  int copy = dup(fd);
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
        strcmp(name, first) == 0 || strcmp(name, second) == 0 ||
        (third != NULL && strcmp(name, third) == 0)) {
      continue;
    }
    known = false;
    break;
  }
  (void)closedir(directory);
  return known;
}

static char *artifact_load_auth(const char *path, const char *project, bool strict, femu_slice_t *accounts) {
  int root = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (root < 0) return NULL;
  int auth = openat(root, k_artifact_auth, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  char *data = NULL;
  femu_arena_t arena;
  if (auth >= 0 && femu_arena_init(&arena, 4096U)) {
    struct stat settings;
    bool no_settings = fstatat(auth, k_artifact_settings, &settings, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT;
    char expected[512];
    if (artifact_entries_known(root, k_artifact_manifest, k_artifact_auth, NULL) &&
        artifact_entries_known(auth, k_artifact_accounts, k_artifact_config, strict ? k_artifact_settings : NULL) &&
        artifact_read_manifest(root, &arena) &&
        artifact_canonical_file_matches(auth, k_artifact_config, artifact_default_auth_config(strict), &arena) &&
        (no_settings || (strict && artifact_default_auth_settings(project, expected, sizeof(expected)) &&
                         artifact_canonical_file_matches(auth, k_artifact_settings, expected, &arena)))) {
      data = artifact_read_at(auth, k_artifact_accounts, accounts);
    }
    femu_arena_destroy(&arena);
  }
  if (auth >= 0) (void)close(auth);
  (void)close(root);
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
  return close(fd) == 0 && sent == text.len;
}

/* A fresh directory is reserved exclusively. The manifest is installed only after both account files close. */
static bool artifact_publish_auth(const char *path, const char *project, bool strict, femu_slice_t accounts) {
  const char *pending_manifest = ".firebase-export-metadata.tmp";
  if (mkdir(path, 0700) != 0) return false;
  int root = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  int auth = root >= 0 && mkdirat(root, k_artifact_auth, 0700) == 0
                 ? openat(root, k_artifact_auth, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
  char settings[512];
  bool ok = auth >= 0 &&
            artifact_write_at(auth, k_artifact_accounts, accounts) &&
            artifact_write_at(auth, k_artifact_config, femu_slice_from_cstr(artifact_default_auth_config(strict))) &&
            (!strict || (artifact_default_auth_settings(project, settings, sizeof(settings)) &&
                         artifact_write_at(auth, k_artifact_settings, femu_slice_from_cstr(settings)))) &&
            artifact_write_at(root, pending_manifest, femu_slice_from_cstr(k_artifact_manifest_json)) &&
            renameat(root, pending_manifest, root, k_artifact_manifest) == 0;
  if (!ok && root >= 0) {
    if (auth >= 0) {
      (void)unlinkat(auth, k_artifact_accounts, 0);
      (void)unlinkat(auth, k_artifact_config, 0);
      (void)unlinkat(auth, k_artifact_settings, 0);
    }
    (void)unlinkat(root, k_artifact_auth, AT_REMOVEDIR);
    (void)unlinkat(root, pending_manifest, 0);
  }
  if (auth >= 0) (void)close(auth);
  if (root >= 0) (void)close(root);
  if (!ok) (void)rmdir(path);
  return ok;
}

static bool artifact_export_auth(const femu_server_t *srv, const char *path) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096U)) return false;
  femu_slice_t accounts;
  const char *refusal = femu_auth_artifact_export_accounts(&srv->services, &arena, &accounts);
  bool ok = refusal == NULL && artifact_publish_auth(path, srv->project_id,
                srv->services.profile.kind == FEMU_PROFILE_STRICT, accounts);
  if (!ok) fprintf(stderr, "femu_cli up: cannot export Auth accounts: %s\n",
                   refusal != NULL ? refusal : "cannot publish the artifact at the new destination");
  femu_arena_destroy(&arena);
  return ok;
}
