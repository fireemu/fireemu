/* The ordinary Auth slice of the local Emulator Suite artifact format. */

#include "femu_auth_artifact_settings.h"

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

/* Read one owned bounded regular file. The caller holds the containing directory open. */
static char *artifact_read_limited(int parent, const char *name, femu_slice_t *out, size_t limit) {
  int fd = openat(parent, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return NULL;
  struct stat st;
  char *data = NULL;
  if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= 0 && (uintmax_t)st.st_size <= limit) {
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

static char *artifact_read_at(int parent, const char *name, femu_slice_t *out) {
  return artifact_read_limited(parent, name, out, AUTH_ARTIFACT_MAX_FILE);
}

static bool artifact_load_settings_at(int auth, const char *project, femu_arena_t *arena,
                                      femu_auth_artifact_project_t *out) {
  struct stat st;
  if (fstatat(auth, k_artifact_settings, &st, AT_SYMLINK_NOFOLLOW) < 0) return errno == ENOENT;
  if (!S_ISREG(st.st_mode)) return false;
  femu_slice_t text = {0};
  char *data = artifact_read_at(auth, k_artifact_settings, &text);
  if (data == NULL) return false;
  bool valid = femu_auth_artifact_read_settings(femu_slice_from_cstr(project), text, arena, out);
  free(data);
  return valid;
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
  femu_arena_t arena;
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
  if (auth >= 0 && femu_arena_init(&config->arena, 4096U)) {
    if (artifact_entries_known(auth, k_artifact_accounts, k_artifact_config, k_artifact_settings) &&
        artifact_read_manifest(root, &config->arena) && artifact_load_config_at(auth, &config->arena, config) &&
        artifact_load_settings_at(auth, project, &config->arena, &config->project)) {
      data = artifact_read_at(auth, k_artifact_accounts, accounts);
    }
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
  const char *path;
  bool present;
  bool below_shared;
  unsigned sections;
  const char *auth_project;
  struct stat expected;
} artifact_destination_t;

enum { ART_AUTH = 1, ART_FIRESTORE = 2, ART_STORAGE = 4, ART_DATABASE = 8 };

#ifdef __APPLE__
#include <membership.h>
#include <sys/acl.h>
#include <sys/mount.h>

/* A deny entry grants nothing. Only individual users already trusted by the parent walk may have allows. */
static bool artifact_acl_ok(int fd, bool empty) {
  acl_t acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED);
  if (!acl) return errno == ENOENT;
  acl_entry_t entry;
  int status = acl_get_entry(acl, ACL_FIRST_ENTRY, &entry);
  while (status == 0) {
    bool trusted = false;
    acl_tag_t tag;
    if (acl_get_tag_type(entry, &tag)) break;
    if (!empty && tag == ACL_EXTENDED_ALLOW) {
      void *uuid = acl_get_qualifier(entry);
      id_t id;
      int type;
      trusted = uuid && !mbr_uuid_to_id(uuid, &id, &type) && type == ID_TYPE_UID &&
                     (id == 0 || id == geteuid());
      if (uuid) acl_free(uuid);
    }
    if (!femu_hub_acl_entry_allowed(empty, tag == ACL_EXTENDED_DENY, tag == ACL_EXTENDED_ALLOW, trusted)) break;
    status = acl_get_entry(acl, ACL_NEXT_ENTRY, &entry);
  }
  bool ok = status == -1 && errno == EINVAL;
  acl_free(acl);
  if (!ok) errno = EPERM;
  return ok;
}
#endif

static bool artifact_parent_access(int fd) {
#ifdef __APPLE__
  struct statfs volume;
  if (fstatfs(fd, &volume)) return false;
  if (volume.f_flags & MNT_IGNORE_OWNERSHIP) { errno = EPERM; return false; }
  return artifact_acl_ok(fd, false);
#else
  (void)fd;
  return true;
#endif
}

/* Read back even after a failed clear. Some volumes cannot store an ACL at all. */
static bool artifact_private_directory(int fd) {
#ifdef __APPLE__
  acl_t empty = acl_init(0);
  if (empty) {
    (void)acl_set_fd_np(fd, empty, ACL_TYPE_EXTENDED);
    acl_free(empty);
  }
  return artifact_acl_ok(fd, true);
#else
  (void)fd;
  return true;
#endif
}

static bool artifact_parent_trusted(int fd, bool *below_shared);
static bool artifact_trusted(const struct stat *st, bool parent);

/* Keep the walked trust history even when an absolute link or ".." leaves a shared directory. */
static int artifact_walk_parent(char *text, char *missing, bool *shared) {
  const int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
  char *part = text;
#ifdef _WIN32
  char drive_root[4] = {0};
  int fd = -1;
  if (((text[0] >= 'A' && text[0] <= 'Z') || (text[0] >= 'a' && text[0] <= 'z')) &&
      text[1] == ':' && (text[2] == '/' || text[2] == '\0')) {
    drive_root[0] = text[0];
    drive_root[1] = ':';
    drive_root[2] = '/';
    fd = open(drive_root, flags);
    part = text + (text[2] == '/' ? 3 : 2);
  } else {
    fd = open(*text == '/' ? "/" : ".", flags);
  }
#else
  int fd = open(*text == '/' ? "/" : ".", flags);
#endif
  if (fd < 0) return -1;
  if (!artifact_parent_trusted(fd, shared)) goto fail;
  unsigned links = 0;
  /* Only the original suffix may contain parents that need to be created. */
  char *original = part;
  for (;;) {
    part += strspn(part, "/");
    if (!*part) return fd;
    char *rest = part + strcspn(part, "/");
    if (*rest) *rest++ = 0;
    if (strlen(part) > NAME_MAX) { errno = ENAMETOOLONG; goto fail; }
    if (!strcmp(part, ".")) { part = rest; continue; }
    struct stat st;
    if (*missing || fstatat(fd, part, &st, AT_SYMLINK_NOFOLLOW)) {
      if (part < original || (!*missing && errno != ENOENT)) goto fail;
      if (!strcmp(part, "..")) { errno = EINVAL; goto fail; }
      size_t used = strlen(missing);
      if (used + (used != 0) + strlen(part) >= PATH_MAX) { errno = ENAMETOOLONG; goto fail; }
      if (used) missing[used++] = '/';
      strcpy(missing + used, part);
    } else if (S_ISLNK(st.st_mode)) {
      struct stat holder;
      if (++links > 40) { errno = ELOOP; goto fail; }
      if (fstat(fd, &holder)) goto fail;
      if (st.st_uid != 0 && (st.st_uid != geteuid() || (holder.st_mode & 022))) { errno = EACCES; goto fail; }
      char link[PATH_MAX];
      ssize_t n = readlinkat(fd, part, link, sizeof(link));
      if (n < 0) goto fail;
      if (!n) { errno = EINVAL; goto fail; }
      if (part >= original) {
        const char *next = rest + strspn(rest, "/");
        while (next[0] == '.' && next[1] == '/') next += 2 + strspn(next + 2, "/");
        if (!strncmp(next, "..", 2) && (!next[2] || next[2] == '/')) { errno = EINVAL; goto fail; }
      }
      size_t tail = strlen(rest);
      if ((size_t)n + tail + 2 > PATH_MAX) { errno = ENAMETOOLONG; goto fail; }
      original = text + n + 1 + (rest < original ? original - rest : 0);
      memmove(text + n + 1, rest, tail + 1);
      memcpy(text, link, (size_t)n);
      text[n] = '/';
      if (*text == '/') {
        int root = open("/", flags);
        if (root < 0) goto fail;
        if (!artifact_parent_access(root)) { close(root); goto fail; }
        close(fd);
        fd = root;
      }
      part = text;
      continue;
    } else {
      int next = openat(fd, part, flags);
      if (next < 0) goto fail;
      close(fd);
      fd = next;
      if (fstat(fd, &st) || !artifact_parent_access(fd) || !artifact_trusted(&st, true)) goto fail;
      *shared |= (st.st_mode & 022) != 0;
    }
    part = rest;
  }
fail: {
    int error = errno;
    close(fd);
    errno = error;
    return -1;
  }
}

/* Capture the nearest existing parent and record the remaining components without creating them. */
static int artifact_open_parent(const char *path, char name[NAME_MAX + 1U], char missing[PATH_MAX], bool *shared) {
  char text[PATH_MAX];
  size_t length = strlen(path);
  if (length == 0U || length >= sizeof(text)) { errno = EINVAL; return -1; }
  memcpy(text, path, length + 1U);
#ifdef _WIN32
  for (size_t i = 0U; i < length; ++i)
    if (text[i] == '\\') text[i] = '/';
  bool has_drive = ((text[0] >= 'A' && text[0] <= 'Z') || (text[0] >= 'a' && text[0] <= 'z')) && text[1] == ':';
  size_t min_root = has_drive ? 3U : 1U;
  while (length > min_root && text[length - 1U] == '/') text[--length] = '\0';
#else
  while (length > 1U && text[length - 1U] == '/') text[--length] = '\0';
#endif
  char *slash = strrchr(text, '/');
  const char *leaf = slash == NULL ? text : slash + 1;
  size_t size = strlen(leaf);
  if (size == 0U || size > NAME_MAX || strcmp(leaf, ".") == 0 || strcmp(leaf, "..") == 0) {
    errno = EINVAL;
    return -1;
  }
  memcpy(name, leaf, size + 1U);
  missing[0] = '\0';
  if (shared) {
    if (!slash) text[0] = 0;
    else if (slash == text) text[1] = 0;
#ifdef _WIN32
    else if (has_drive && slash == text + 2) text[3] = 0;
#endif
    else *slash = 0;
    return artifact_walk_parent(text, missing, shared);
  }
  /* Read-only imports retain normal filesystem path resolution. */
  if (slash == NULL) return open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (slash == text) return open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
#ifdef _WIN32
  if (has_drive && slash == text + 2) {
    char root_dir[4] = {text[0], ':', '/', '\0'};
    return open(root_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  }
#endif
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

static bool artifact_same_directory(int a, int b) {
  struct stat left, right;
  return !fstat(a, &left) && !fstat(b, &right) && left.st_dev == right.st_dev && left.st_ino == right.st_ino;
}

/* A pinned descriptor remains usable after a rename. Check that the configured path still reaches it. */
static bool artifact_anchor_current(const artifact_destination_t *dest) {
  if (!dest || dest->parent < 0 || !dest->path || !dest->path[0]) return true;
  char name[NAME_MAX + 1U], missing[PATH_MAX];
  bool shared = false;
  int current = artifact_open_parent(dest->path, name, missing, &shared);
  if (current < 0) return false;
  bool ok = !strcmp(name, dest->name) && !strcmp(missing, dest->missing_parents) &&
            artifact_same_directory(current, dest->parent);
  close(current);
  return ok;
}

static bool artifact_parent_current(const char *path, const char *expected_name, int parent) {
  if (!path || !path[0] || parent < 0) return true;
  char name[NAME_MAX + 1U], missing[PATH_MAX];
  bool shared = false;
  int current = artifact_open_parent(path, name, missing, &shared);
  if (current < 0) return false;
  bool ok = missing[0] == '\0' && !strcmp(name, expected_name) && artifact_same_directory(current, parent);
  close(current);
  return ok;
}

static int artifact_make_parents(int anchor, const char *missing, artifact_destination_t *on_exit) {
  int parent = dup(anchor);
  while (parent >= 0 && *missing != '\0') {
    size_t n = strcspn(missing, "/");
    char component[NAME_MAX + 1U];
    memcpy(component, missing, n);
    component[n] = '\0';
    int next = mkdirat(parent, component, 0700) == 0
                   ? openat(parent, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
    if (next >= 0 && !artifact_private_directory(next)) { close(next); next = -1; }
    /* Advance only through components created here, including a partial common prefix. */
    if (next >= 0 && on_exit && on_exit->parent >= 0 &&
        strcspn(on_exit->missing_parents, "/") == n && !memcmp(on_exit->missing_parents, component, n) &&
        artifact_same_directory(parent, on_exit->parent)) {
      int pinned = fcntl(next, F_DUPFD_CLOEXEC, 0);
      if (pinned < 0) {
        close(next);
        next = -1;
      } else {
        close(on_exit->parent);
        on_exit->parent = pinned;
        char *rest = on_exit->missing_parents + n;
        if (*rest) ++rest;
        memmove(on_exit->missing_parents, rest, strlen(rest) + 1);
      }
    }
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

static bool artifact_trusted(const struct stat *st, bool parent) {
  bool sticky = parent && st->st_uid == 0 && (st->st_mode & S_ISVTX);
  bool owner = st->st_uid == geteuid() || st->st_uid == 0;
  if (S_ISDIR(st->st_mode) && femu_hub_trusted_directory(owner, (st->st_mode & 022) != 0, sticky)) return true;
  errno = EACCES;
  return false;
}

static bool artifact_parent_trusted(int fd, bool *below_shared) {
  if (below_shared) *below_shared = false;
  int cur = dup(fd);
  if (cur < 0) return false;
  struct stat prev = {0};
  bool have_prev = false;
  for (size_t hops = 0U; hops < 256U; hops++) {
    struct stat st;
    if (fstat(cur, &st) != 0 || !artifact_parent_access(cur) || !artifact_trusted(&st, true)) {
      int err = errno;
      (void)close(cur);
      errno = err;
      return false;
    }
    if (below_shared && (st.st_mode & 022) != 0) *below_shared = true;
    if (have_prev && st.st_dev == prev.st_dev && st.st_ino == prev.st_ino) {
      (void)close(cur);
      return true;
    }
    prev = st;
    have_prev = true;
    int up = openat(cur, "..", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    int err = errno;
    (void)close(cur);
    if (up < 0) {
      errno = err;
      return false;
    }
    cur = up;
  }
  (void)close(cur);
  errno = ELOOP;
  return false;
}

static bool artifact_target_allowed(int root, const char *auth_project) {
  if (artifact_entries_known(root, NULL, NULL, NULL)) return true;
  struct stat manifest;
  if (fstatat(root, k_artifact_manifest, &manifest, AT_SYMLINK_NOFOLLOW) || !S_ISREG(manifest.st_mode)) return false;
  if (!auth_project) return true;
  /* The Auth-only CLI must still refuse to overwrite accounts that it cannot represent. */
  femu_slice_t accounts = {0};
  artifact_auth_config_t config = {0};
  char *data = artifact_load_auth_at(root, auth_project, &accounts, &config);
  bool valid = data && !femu_auth_artifact_check_accounts(accounts, &config.arena);
  free(data);
  femu_arena_destroy(&config.arena);
  return valid;
}

static bool artifact_prepare_destination(artifact_destination_t *target, const char *path) {
  target->path = path;
  target->parent = artifact_open_parent(path, target->name, target->missing_parents, &target->below_shared);
  if (target->parent < 0) return false;
  if (target->missing_parents[0] != '\0') return true;
  if (fstatat(target->parent, target->name, &target->expected, AT_SYMLINK_NOFOLLOW) != 0) return errno == ENOENT;
  target->present = true;
  if (!S_ISDIR(target->expected.st_mode)) { errno = ENOTDIR; return false; }
  if (target->below_shared && !artifact_trusted(&target->expected, false)) return false;
  char current[PATH_MAX], resolved[PATH_MAX];
  if (getcwd(current, sizeof(current)) == NULL || realpath(path, resolved) == NULL) return false;
  size_t n = strlen(resolved);
  if (strcmp(resolved, "/") == 0 || (strncmp(resolved, current, n) == 0 && (current[n] == '/' || current[n] == '\0'))) {
    errno = EINVAL;
    return false;
  }
  int root = openat(target->parent, target->name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (root < 0) return false;
  bool allowed = artifact_target_allowed(root, target->auth_project);
  (void)close(root);
  if (!allowed) errno = EEXIST;
  return allowed;
}

static bool artifact_managed(int root, const char *name, unsigned sections) {
  if (!strcmp(name, k_artifact_manifest)) return true;
  if (!strcmp(name, k_artifact_auth)) return sections & ART_AUTH;
  if (!strcmp(name, "storage_export")) return sections & ART_STORAGE;
  if (!strcmp(name, "database_export")) return sections & ART_DATABASE;
  if (!(sections & ART_FIRESTORE)) return false;
  if (!strcmp(name, "firestore_export") || !strcmp(name, "fireemu-firestore-field-config.json")) return true;
  if (strncmp(name, "firestore_export_", 17)) return false;
  int db = openat(root, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (db < 0) return false;
  struct stat st;
  bool managed = !fstatat(db, "firestore_export.overall_export_metadata", &st, AT_SYMLINK_NOFOLLOW) && S_ISREG(st.st_mode);
  close(db);
  return managed;
}

typedef struct {
  size_t entries;
  uint64_t bytes;
  unsigned sections;
} artifact_budget_t;

static bool artifact_copy_file(int source, int dest, const char *name, artifact_budget_t *budget) {
  int in = openat(source, name, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
  if (in < 0) return false;
  struct stat st;
  int out = fstat(in, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 1 &&
            st.st_size >= 0 && (uint64_t)st.st_size <= budget->bytes
      ? openat(dest, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600) : -1;
  bool ok = out >= 0;
  uint8_t buf[16384];
  uint64_t copied = 0;
  while (ok) {
    ssize_t n = read(in, buf, sizeof(buf));
    if (n < 0 && errno == EINTR) continue;
    if (!n) break;
    if (n < 0 || (uint64_t)n > budget->bytes) { ok = false; break; }
    budget->bytes -= (uint64_t)n;
    copied += (uint64_t)n;
    for (ssize_t sent = 0; sent < n;) {
      ssize_t w = write(out, buf + sent, (size_t)(n - sent));
      if (w < 0 && errno == EINTR) continue;
      if (w <= 0) { ok = false; break; }
      sent += w;
    }
  }
  close(in);
  if (ok && (copied != (uint64_t)st.st_size || fsync(out))) ok = false;
  if (out >= 0 && close(out)) ok = false;
  return ok;
}

/* With a destination, copy only unmanaged trees. Without one, unlink a private, identity-checked stage. */
static bool artifact_walk(int source, int dest, unsigned depth, artifact_budget_t *budget) {
  if (depth > 64) { errno = ELOOP; return false; }
  struct stat parent;
  if (fstat(source, &parent)) return false;
  int fd = openat(source, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (fd < 0) return false;
  DIR *dir = fdopendir(fd);
  if (!dir) { close(fd); return false; }
  bool ok = true, manifest = false;
  while (ok) {
    errno = 0;
    struct dirent *entry = readdir(dir);
    if (!entry) { ok = !errno; break; }
    const char *name = entry->d_name;
    if (!strcmp(name, ".") || !strcmp(name, "..")) continue;
    struct stat st;
    if (fstatat(source, name, &st, AT_SYMLINK_NOFOLLOW)) { ok = false; break; }
    if (dest < 0 && !depth && !strcmp(name, k_artifact_manifest) && S_ISREG(st.st_mode)) {
      manifest = true;
      continue;
    }
    if (dest >= 0) {
      if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) { errno = EINVAL; ok = false; break; }
      if (!depth && artifact_managed(source, name, budget->sections)) continue;
      if (!budget->entries) { errno = EFBIG; ok = false; break; }
      --budget->entries;
    }
    if (S_ISDIR(st.st_mode)) {
      if (st.st_dev != parent.st_dev) { errno = EXDEV; ok = false; break; }
      int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
      int sub = openat(source, name, flags);
      int copy = dest >= 0 && !mkdirat(dest, name, 0700) ? openat(dest, name, flags) : -1;
      struct stat opened;
      ok = sub >= 0 && (dest < 0 || copy >= 0) && !fstat(sub, &opened) && opened.st_dev == st.st_dev &&
           opened.st_ino == st.st_ino && artifact_walk(sub, copy, depth + 1, budget);
      if (copy >= 0) close(copy);
      if (sub >= 0) close(sub);
      if (ok && dest < 0) ok = !unlinkat(source, name, AT_REMOVEDIR);
    } else {
      ok = dest < 0 ? !unlinkat(source, name, 0) : artifact_copy_file(source, dest, name, budget);
    }
  }
  closedir(dir);
  return ok && (!manifest || unlinkat(source, k_artifact_manifest, 0) == 0);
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

static bool artifact_check_target(int parent, const artifact_destination_t *target, bool *below_shared_out) {
  bool below_shared = false;
  if (!artifact_parent_trusted(parent, &below_shared)) return false;
  below_shared |= target->below_shared;
  if (below_shared_out) *below_shared_out = below_shared;
  if (!target->present) return true;
  struct stat st;
  return !fstatat(parent, target->name, &st, AT_SYMLINK_NOFOLLOW) &&
         (!below_shared || artifact_trusted(&st, false)) &&
         st.st_dev == target->expected.st_dev && st.st_ino == target->expected.st_ino;
}

typedef const char *(*artifact_writer_t)(int root, void *ctx);

static const char *artifact_publish(const artifact_destination_t *target, artifact_writer_t writer, void *ctx,
                                    artifact_destination_t *on_exit) {
  if (!artifact_anchor_current(target) || !artifact_anchor_current(on_exit)) return "the export parent changed";
  bool same = false;
  if (on_exit && on_exit->parent >= 0 && !strcmp(target->name, on_exit->name) &&
      !strcmp(target->missing_parents, on_exit->missing_parents)) {
    struct stat a, b;
    if (fstat(target->parent, &a) || fstat(on_exit->parent, &b)) return "cannot inspect export parents";
    same = a.st_dev == b.st_dev && a.st_ino == b.st_ino;
    if (same && (target->present != on_exit->present ||
                 (target->present && (target->expected.st_dev != on_exit->expected.st_dev ||
                                      target->expected.st_ino != on_exit->expected.st_ino))))
      return "the export destination changed";
  }
  if (!artifact_parent_trusted(target->parent, NULL)) return "untrusted export parent directory";
  int parent = artifact_make_parents(target->parent, target->missing_parents, on_exit);
  if (parent < 0) return "cannot create the export parent directory";
  int previous = -1, root = -1;
  char stage[64];
  struct stat identity;
  int failure = 0;
  const char *error = "the export destination changed or is not trusted";
  bool below_shared = false;
  if (!artifact_check_target(parent, target, &below_shared)) goto done;
  if (target->present) {
    previous = openat(parent, target->name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat opened;
    if (previous < 0 || fstat(previous, &opened) || opened.st_dev != target->expected.st_dev ||
        opened.st_ino != target->expected.st_ino || (below_shared && !artifact_trusted(&opened, false)) ||
        !artifact_target_allowed(previous, target->auth_project)) goto done;
  }
  error = "cannot create the private export stage";
  uint64_t nonce;
  if (!femu_crypto_random_bytes((uint8_t *)&nonce, sizeof(nonce))) goto done;
  snprintf(stage, sizeof(stage), ".femu-export-%016" PRIx64, nonce);
  if (mkdirat(parent, stage, 0700)) goto done;
  root = openat(parent, stage, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (root < 0 || fstat(root, &identity)) { (void)unlinkat(parent, stage, AT_REMOVEDIR); goto done; }
  if (!artifact_private_directory(root)) goto discard;
  artifact_budget_t budget = {25000, UINT64_C(1073741824), target->auth_project ? ART_AUTH : target->sections};
  error = "cannot preserve unmanaged export entries";
  if (previous >= 0 && !artifact_walk(previous, root, 0, &budget)) goto discard;
  errno = 0;
  error = writer(root, ctx);
  if (error) goto discard;
  error = "cannot publish the staged export";
  if (!artifact_anchor_current(on_exit) || !artifact_parent_current(target->path, target->name, parent) ||
      !artifact_check_target(parent, target, NULL) ||
      !artifact_open_same_identity(parent, stage, &identity) ||
      !artifact_atomic_publish(parent, stage, target->name, target->present)) goto discard;
  if (target->present && !artifact_open_same_identity(parent, stage, &target->expected)) {
    error = "the export target changed during publication";
    if (!artifact_atomic_publish(parent, stage, target->name, true)) goto done;
    goto discard;
  }
  error = NULL;
  if (previous >= 0 && (!artifact_walk(previous, -1, 0, NULL) || unlinkat(parent, stage, AT_REMOVEDIR) != 0))
    error = target->auth_project ? "cannot remove the displaced Auth artifact" : "cannot remove the displaced export";
  if (!error && same) {
    /* Keep the verified stage identity even if another process replaces the published name. */
    close(on_exit->parent);
    on_exit->parent = parent;
    parent = -1;
    on_exit->missing_parents[0] = '\0';
    on_exit->present = true;
    on_exit->expected = identity;
  }
  goto done;
discard:
  failure = errno;
  if (artifact_open_same_identity(parent, stage, &identity) && artifact_walk(root, -1, 0, NULL))
    (void)unlinkat(parent, stage, AT_REMOVEDIR);
done:
  if (error && !failure) failure = errno;
  if (root >= 0) close(root);
  if (previous >= 0) close(previous);
  if (parent >= 0) close(parent);
  errno = failure;
  return error;
}
