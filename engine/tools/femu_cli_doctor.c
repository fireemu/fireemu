#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "femu_version.h"
#include "femu_cli_doctor.h"
#include "femu_cli_exec.h"
#include "femu_cli_doctor_rules.h"
#include "femu_cli_doctor_values.h"
#include "femu_cli_ops_rules.h"
#include "femu_cli_boundary_rules.h"
#include "femu_cli_http_rules.h"
#include "femu_svc_ascii.h"
#include "femu_svc_decimal.h"
#include "femu_decimal_scan.h"
#include "femu_cli_loopback.h"
#include "femu_functions_discovery.h"
#include "femu_cli_ops_json.h"
#include "femu_ps_rest_json.h"
#include "femu_ui_assets.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#ifndef _WIN32
#include <netdb.h>
#include <poll.h>
#endif
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#ifndef _WIN32
#include <sys/socket.h>
#endif
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <membership.h>
#include <sys/acl.h>
#include <sys/mount.h>
#define OS "darwin"
#elif defined(_WIN32)
#define OS "win32"
#else
#define OS "linux"
#endif
#if defined(__aarch64__)
#define ARCH "arm64"
#elif defined(__x86_64__)
#define ARCH "x64"
#else
#define ARCH "unknown"
#endif

static bool join(char *out, const char *base, const char *name) {
  int n = snprintf(out, PATH_MAX, "%s%s%s", base, *base && base[strlen(base) - 1] != '/' ? "/" : "", name);
  return n >= 0 && n < PATH_MAX;
}

static bool regular(const char *p, bool executable) {
  struct stat st;
  return !stat(p, &st) && S_ISREG(st.st_mode) && (!executable || (st.st_mode & 0111));
}

static bool absolute_path(char *out, const char *path) {
  if (*path == '/')
    return join(out, "", path);
  char cwd[PATH_MAX];
  path += femu_cli_skip_current((const uint8_t *)path, strlen(path));
  return getcwd(cwd, sizeof cwd) && join(out, cwd, path);
}

static bool majors(const femu_runner_location_t *r) {
  char dir[PATH_MAX], file[PATH_MAX];
  strcpy(dir, r->path);
  dir[femu_doctor_parent_end((const uint8_t *)dir, strlen(dir))] = 0;
  if (!join(file, dir, r->native ? "femu_callable_app_check.mjs" : "callable-app-check.mjs") ||
      !regular(file, false))
    return false;
  FILE *f = fopen(file, "r");
  if (!f)
    return false;
  char *line = NULL;
  size_t cap = 0;
  bool found = false;
  while (getline(&line, &cap, f) >= 0) {
    if (strncmp(line + femu_cli_trim_in_place((uint8_t *)line, strlen(line)), "const SUPPORTED_MAJORS", 22))
      continue;
    size_t length = strlen(line);
    const uint8_t *text = (const uint8_t *)line;
    size_t open = femu_svc_find(text, 0, length, '[');
    if (open == length) break;
    size_t close = femu_svc_find(text, open + 1U, length, ']');
    if (close == length) break;
    line[close] = 0;
    char *save = NULL;
    for (char *m = strtok_r(line + open + 1U, ",", &save); m; m = strtok_r(NULL, ",", &save)) {
      m = m + femu_cli_trim_in_place((uint8_t *)m, strlen(m));
      size_t digits = strlen(m);
      if (!digits || femu_decimal_end((const uint8_t *)m, digits, 0) != digits)
        continue;
      printf("%s%s", found ? ", " : "ok firebase-functions support  majors ", m);
      found = true;
    }
    break;
  }
  free(line);
  fclose(f);
  if (found)
    putchar('\n');
  return found;
}

static int node(void) {
  femu_node_location_t found;
  bool available = femu_find_node(&found);
  const char *env = !available && !found.failures ? getenv("FIREEMU_NODE") : NULL;
  uint32_t status = femu_doctor_node_status(available, !available && found.failures != 0, env != NULL);
  if (available) {
    printf(
        "ok node                        v%s at %s (selected by %s; a codebase's runtime or engines.node can select another installed Node, which `fireemu up --plan` shows per codebase)\n",
        found.version, found.path, found.source);
    return status;
  }
  if (!found.failures) {
    if (env) {
      printf("!! node                        unusable: FIREEMU_NODE names %s, which is not an executable file\n",
             env);
      return status;
    }
    puts("-- node                        not found on PATH");
    return status;
  }
  printf("!! node                        unusable: Node: %s", found.errors[0]);
  for (size_t i = 1; i < found.failures; i++)
    printf("; %s", found.errors[i]);
  puts("; install Node, set FIREEMU_NODE, or configure functions.runner explicitly");
  return status;
}

static bool report(void) {
  puts(
      "ok fireemu                     " FEMU_VERSION "\nok target                      " OS "-" ARCH
      "\nok vendored googleapis commit  1f38da6aa7661cf22e17247ad33d2d566a2c356e"
      "\nok limit catalogs              firebase-auth-2026-08-30, firebase-rules-2026-08-25, firestore-enterprise-native-2026-08-27, firestore-standard-2026-08-25, firestore-standard-query-2026-08-25");
  bool ui = femu_ui_bundle_file_count != 0;
  puts(ui ? "ok ui bundle                   bundled"
          : "-- ui bundle                   not bundled (placeholder page)");
  femu_runner_location_t r = {0};
  femu_find_runner(&r, false);
  bool support = false;
  if (r.source) {
    printf("ok functions runner            %s (%s)\n", r.path, r.source);
    support = majors(&r);
    if (!support)
      puts("!! firebase-functions support  unknown");
  } else
    puts("!! functions runner            not found\n-- firebase-functions support  unknown (no runner)");
  int status = node();
  puts(
      "ok python                      per codebase: the venv inside each Python codebase's source (`fireemu up --plan` probes it)\nok java                        not required (fireemu runs no JVM emulator)");
  if (!ui || !support || status != FEMU_DOCTOR_NODE_OK)
    putchar('\n');
  if (!ui)
    puts(
        "ui bundle: this binary was compiled without the single-page app. A release build embeds it; from a source tree run `pnpm -C ui install && pnpm -C ui build` and rebuild");
  if (!r.source) {
    const char *env = getenv("FIREEMU_RUNNER_NODE");
    const char *key = env ? "FIREEMU_RUNNER_NODE" : "FIREEMU_RUNNER_SCRIPT";
    if (!env)
      env = getenv(key);
    if (env && *env)
      printf("functions runner: %s names %s, which is not a readable file", key, env);
    else
      printf(
          "functions runner: the bundled Node runner (runner-node/index.mjs) was not found; tried %s, %s. Set FIREEMU_RUNNER_NODE to an index.mjs, or reinstall the platform package that ships it",
          r.beside[0], r.beside[1]);
    printf(
        ". Functions (`--functions <dir>`) cannot start without it; every other service works\nfirebase-functions support: looked in: %s%s%s, %s%s%s\n",
        env ? env : "", env ? ", " : "", r.beside[0], r.beside[1], r.workspace ? ", " : "",
        r.workspace ? r.path : "");
  } else if (!support)
    puts(
        "firebase-functions support: the runner beside this binary does not declare SUPPORTED_MAJORS; its callable-app-check.mjs is missing or truncated. Reinstall the platform package");
  if (status == FEMU_DOCTOR_NODE_ABSENT)
    puts(
        "node: Node is needed only to run a Functions codebase; install Node 20 or newer if you use `--functions`");
  if (status == FEMU_DOCTOR_NODE_PROBLEM)
    puts(
        "node: the Node that Functions would run on cannot be used; fix FIREEMU_NODE (an absolute path to an executable Node) or the Node on PATH");
  return femu_doctor_ok(r.source != NULL, support, status == FEMU_DOCTOR_NODE_PROBLEM);
}

static const char *export_path;
static bool refusal(const char *fmt, ...) {
  if (export_path)
    fprintf(stderr, "export destination: %s: ", export_path);
  else
    fputs("!! connect  ", stderr);
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  return false;
}

typedef struct {
  int fd;
  char path[PATH_MAX];
  const char *original;
  unsigned hops;
  bool missing, shared;
} Walk;

#ifdef __APPLE__
static bool ownership(int fd, const char *path) {
  struct statfs mount;
  if (fstatfs(fd, &mount))
    return refusal("cannot inspect the volume of export namespace ancestor %s: %s (os error %d)", path,
                   strerror(errno), errno);
  if (mount.f_flags & MNT_IGNORE_OWNERSHIP)
    return refusal(
        "export namespace ancestor %s is on the volume mounted at %s, which ignores ownership, so the owner and mode of its directories do not show who can change them and staged cleanup cannot be made safe; choose a destination on a volume that enforces it",
        path, mount.f_mntonname);
  return true;
}

static bool trusted_acl(const Walk *w) {
  acl_t acl = acl_get_fd_np(w->fd, ACL_TYPE_EXTENDED);
  if (!acl)
    return errno == ENOENT || refusal("cannot inspect the ACL on export namespace ancestor %s: %s (os error %d)",
                                      w->path, strerror(errno), errno);
  acl_entry_t entry;
  bool safe = true;
  for (int which = ACL_FIRST_ENTRY; acl_get_entry(acl, which, &entry) == 0; which = ACL_NEXT_ENTRY) {
    acl_tag_t tag;
    if (acl_get_tag_type(entry, &tag)) {
      safe = false;
      break;
    }
    if (tag == ACL_EXTENDED_DENY)
      continue;
    void *uuid = acl_get_qualifier(entry);
    id_t id;
    int type;
    bool resolved = uuid && !mbr_uuid_to_id(uuid, &id, &type);
    bool user = resolved && type == ID_TYPE_UID;
    safe = femu_doctor_acl_principal(resolved, user, user && id == 0, user && id != 0 && id == geteuid());
    if (uuid)
      acl_free(uuid);
    if (!safe)
      break;
  }
  acl_free(acl);
  return safe ||
         refusal(
             "export namespace ancestor %s has an extended ACL entry that may let another principal change it, so staged cleanup cannot be made safe; remove the entry (`chmod -a`), or export to a directory whose ancestors carry no allow entry, for example one under $TMPDIR",
             w->path);
}
#endif

static bool judge(Walk *w) {
  struct stat st;
  if (fstat(w->fd, &st))
    return refusal("cannot inspect the export parent: %s (os error %d)", strerror(errno), errno);
#ifdef __APPLE__
  if (!ownership(w->fd, w->path))
    return false;
#endif
  uint32_t policy = femu_doctor_ancestor(st.st_uid == 0, st.st_uid && st.st_uid == geteuid(),
                                         (st.st_mode & 0022) != 0, (st.st_mode & 01000) != 0);
  if (policy == FEMU_DOCTOR_FOREIGN)
    return refusal(
        "export namespace ancestor %s is not owned by the current user or root; on a shared machine another user can take a name first (in /tmp too), so choose another name or a directory of your own",
        w->path);
  if (policy == FEMU_DOCTOR_WRITABLE)
    return refusal(
          "export namespace ancestor %s is writable by other users, so staged cleanup cannot be made safe; use a directory that only you (or root) can write, or a root-owned directory with the sticky bit such as /tmp",
          w->path);
  if (policy == FEMU_DOCTOR_SHARED)
    w->shared = true;
#ifdef __APPLE__
  if (!trusted_acl(w))
    return false;
#endif
  return true;
}

#if defined(__APPLE__) && defined(O_SEARCH)
#define ANCESTOR_ACCESS O_SEARCH
#elif defined(__linux__) && defined(O_PATH)
#define ANCESTOR_ACCESS O_PATH
#else
#define ANCESTOR_ACCESS O_RDONLY
#endif

/* Expand link targets one hop at a time. Keep the last existing directory open even when the remaining path is
 * absent. */
static bool walk(Walk *w, char *path, bool own) {
  if (*path == '/') {
    close(w->fd);
    w->fd = open("/", ANCESTOR_ACCESS | O_DIRECTORY | O_CLOEXEC);
    strcpy(w->path, "/");
    w->shared = false;
    if (!judge(w))
      return false;
  }
  char *save = NULL;
  bool linked = false;
  for (char *name = strtok_r(path, "/", &save); name; name = strtok_r(NULL, "/", &save)) {
    if (!strcmp(name, "."))
      continue;
    char next[PATH_MAX];
    if (!join(next, w->path, name))
      return refusal("the export path is too long");
    bool up = !strcmp(name, "..");
    if (up) {
      uint32_t ascent = femu_doctor_ascent(w->missing, own, linked);
      if (ascent == FEMU_DOCTOR_UP_MISSING)
        return refusal("cannot create the export parent through `..` or from the root");
      if (ascent == FEMU_DOCTOR_UP_LINKED)
        return refusal("the export path %s has `..` right after a symlink; name the directory itself",
                       w->original);
      strcpy(next, w->path);
      next[femu_doctor_parent_end((const uint8_t *)next, strlen(next))] = 0;
    }
    linked = false;
    struct stat st;
    if (w->missing || fstatat(w->fd, name, &st, AT_SYMLINK_NOFOLLOW)) {
      uint32_t missing = femu_doctor_missing(w->missing, !w->missing && errno == ENOENT, own);
      if (missing == FEMU_DOCTOR_STAT_FAILED)
        return refusal("cannot inspect the export parent %s: %s (os error %d)", next, strerror(errno), errno);
      if (missing == FEMU_DOCTOR_DANGLING)
        return refusal("the export path goes through a symlink whose target %s does not exist", next);
      strcpy(w->path, next);
      w->missing = true;
      continue;
    }
    if (S_ISLNK(st.st_mode)) {
      struct stat holder;
      if (++w->hops > 40)
        return refusal("the export path %s goes through more than 40 symlinks", w->original);
      if (fstat(w->fd, &holder))
        return refusal("cannot inspect the export parent");
      if (!femu_doctor_link_trusted(st.st_uid == 0, st.st_uid && st.st_uid == geteuid(), (holder.st_mode & 0022) != 0))
        return refusal(
            "the export path goes through the symlink %s, which %s; an export follows a symlink only when root owns it, or when you own it in a directory only you (or root) can write; use the directory it points to, or a directory of your own",
            next,
            st.st_uid == geteuid()
                ? "is yours but sits in a directory other users can write, where anyone can make such a link"
                : "belongs to another user");
      char target[PATH_MAX];
      ssize_t n = readlinkat(w->fd, name, target, sizeof target);
      size_t length = (size_t)femu_doctor_link_length(n, sizeof target);
      if (!length)
        return refusal("the symlink %s changed while it was checked", next);
      target[length] = 0;
      if (!walk(w, target, false))
        return false;
      linked = true;
      continue;
    }
    if (!S_ISDIR(st.st_mode))
      return refusal("the export parent %s is not a directory", next);
    int fd = openat(w->fd, name, ANCESTOR_ACCESS | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
      return refusal("cannot open the export parent %s: %s (os error %d)", next, strerror(errno), errno);
    close(w->fd);
    w->fd = fd;
    strcpy(w->path, next);
    if (!judge(w))
      return false;
  }
  return true;
}

static bool destination(Walk *w, const char *name) {
  char full[PATH_MAX];
  struct stat st;
  if (!join(full, w->path, name))
    return refusal("the export path is too long");
  bool present = !w->missing && !fstatat(w->fd, name, &st, AT_SYMLINK_NOFOLLOW);
  if (!present && !w->missing && errno != ENOENT)
    return refusal("cannot inspect the export target: %s (os error %d)", strerror(errno), errno);
  if (present) {
    bool foreign = w->shared && S_ISDIR(st.st_mode) && st.st_uid && st.st_uid != geteuid();
    uint32_t kind = femu_doctor_target(S_ISLNK(st.st_mode), S_ISDIR(st.st_mode), w->shared, foreign, (st.st_mode & 0022) != 0);
    if (kind == FEMU_DOCTOR_SYMLINK)
      return refusal("the export target is a symlink, which an export never follows");
    if (kind == FEMU_DOCTOR_NON_DIR)
      return refusal("the export target is not a directory");
    if (kind == FEMU_DOCTOR_OWNER)
      return refusal(
          "the export directory %s belongs to another user, so an export neither reads nor replaces it: in a directory other users can write, such as /tmp, another user can take a name first; remove or rename it, or choose a directory of your own",
          full);
    if (kind == FEMU_DOCTOR_MODE)
      return refusal(
          "the export directory %s is writable by other users in a directory other users can write, such as /tmp; make it private (chmod 700) or choose a directory of your own",
          full);
  }
  struct stat parent_stat;
  if (present && fstat(w->fd, &parent_stat))
    return refusal("cannot inspect the export parent: %s (os error %d)", strerror(errno), errno);
  bool mount_root = present && st.st_dev != parent_stat.st_dev;
  if (!mount_root && faccessat(w->fd, ".", W_OK | X_OK, AT_EACCESS))
    return refusal("cannot create an export below %s: %s (os error %d)", full, strerror(errno), errno);
  if (!present)
    return true;
  int fd = openat(w->fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  struct stat opened;
  bool inspected = fd >= 0 && !fstat(fd, &opened);
  if (fd >= 0 && !femu_doctor_entry_matches(inspected, inspected && opened.st_dev == st.st_dev, inspected && opened.st_ino == st.st_ino)) {
    close(fd);
    return refusal("the export target changed while it was inspected");
  }
  if (fd >= 0 && mount_root) {
    Walk target = {.fd = fd};
    strcpy(target.path, full);
    if (!judge(&target)) {
      close(fd);
      return false;
    }
    if (faccessat(fd, ".", W_OK | X_OK, AT_EACCESS)) {
      int err = errno;
      close(fd);
      return refusal("cannot create an export below %s: %s (os error %d)", full, strerror(err), err);
    }
  }
#ifdef __APPLE__
  if (fd >= 0 && !mount_root && !ownership(fd, full)) {
    close(fd);
    return false;
  }
#endif
  DIR *dir = fd < 0 ? NULL : fdopendir(fd);
  if (!dir) {
    if (fd >= 0)
      close(fd);
    return refusal("cannot inspect %s: %s (os error %d)", full, strerror(errno), errno);
  }
  bool empty = true, interrupted = false;
  struct dirent *entry;
  errno = 0;
  while ((entry = readdir(dir))) {
    const char *s = entry->d_name;
    if (!strcmp(s, ".") || !strcmp(s, ".."))
      continue;
    empty = false;
    if (!strncmp(s, ".fireemu-displaced-", 19))
      interrupted = true;
  }
  int err = errno;
  bool manifest = !fstatat(fd, "firebase-export-metadata.json", &st, AT_SYMLINK_NOFOLLOW) && S_ISREG(st.st_mode);
  closedir(dir);
  if (err)
    return refusal("cannot inspect %s: %s (os error %d)", full, strerror(err), err);
  uint32_t content = femu_doctor_content(empty, manifest, interrupted);
  return content == FEMU_DOCTOR_ACCEPT ||
         refusal(
             "%s is not empty and holds no firebase-export-metadata.json, so it is not an export directory; choose an empty or dedicated directory%s",
             full,
             content == FEMU_DOCTOR_DISPLACED
                 ? "; it holds a .fireemu-displaced-* directory, the previous export an interrupted export left there: move its contents back, or empty the directory"
                 : "");
}

static bool preflight(const char *path) {
  char buf[PATH_MAX];
  if (!*path)
    return refusal("cannot resolve the export path: cannot make an empty path absolute");
  if (!absolute_path(buf, path))
    return refusal("cannot resolve the export path: path too long");
  size_t n = femu_doctor_export_end((const uint8_t *)buf, strlen(buf));
  buf[n] = 0;
  if (n == 1)
    return refusal("the export path has no parent directory");
  char name[PATH_MAX];
  strcpy(name, buf + femu_svc_after_last((const uint8_t *)buf, 0, n, '/'));
  if (!strcmp(name, ".."))
    return refusal("the export path has no directory name");
  buf[femu_doctor_parent_end((const uint8_t *)buf, n)] = 0;
  char original[PATH_MAX];
  strcpy(original, buf);
  Walk w = {.fd = -1, .original = original};
  bool ok = walk(&w, buf, true) && destination(&w, name);
  if (w.fd >= 0)
    close(w.fd);
  return ok;
}

typedef femu_json_val_t Json;
static void value(const Json *v, femu_arena_t *arena) {
  femu_slice_t text;
  if (v && femu_json_write(v, arena, &text) == FEMU_JSON_OK)
    fwrite(text.ptr, 1, text.len, stdout);
  else
    fputs("null", stdout);
}
static void label(const Json *v, size_t width) {
  femu_slice_t s = v && v->kind == FEMU_JSON_STRING ? v->u.str_val : femu_slice_from_cstr("?");
  fwrite(s.ptr, 1, s.len, stdout);
  for (size_t i = 0; width && i < s.len; i++)
    width = femu_doctor_padding(width, s.ptr[i]);
  while (width--)
    putchar(' ');
}
static void service_report(const Json *s, femu_arena_t *arena) {
  const Json *name = field(s, "service"), *gauges = field(s, "gauges"), *refusals = field(s, "refusals"),
             *roots = field(s, "roots"), *items = field(roots, "items");
  for (size_t i = 0; i < count(gauges); i++) {
    const Json *g = &gauges->u.array_val.items[i], *limit = field(g, "limit"), *reclaim = field(g, "reclaimable");
    label(name, 10);
    putchar(' ');
    label(field(g, "id"), 34);
    putchar(' ');
    label(field(g, "measure"), 8);
    putchar(' ');
    value(field(g, "current"), arena);
    if (limit && femu_doctor_quantity(limit->kind == FEMU_JSON_UINT64, limit->kind == FEMU_JSON_INT64, 0U,
                                       limit->kind == FEMU_JSON_INT64 ? limit->u.int64_val : 0, false)) {
      printf(" / ");
      value(limit, arena);
    }
    if (positive(reclaim)) {
      printf(" (reclaimable ");
      value(reclaim, arena);
      putchar(')');
    }
    putchar('\n');
  }
  for (size_t i = 0; i < count(refusals); i++) {
    const Json *r = &refusals->u.array_val.items[i], *n = field(r, "count");
    if (!positive(n))
      continue;
    label(name, 10);
    printf(" refused ");
    label(field(r, "reason"), 0);
    printf(" x");
    value(n, arena);
    putchar('\n');
  }
  for (size_t i = 0; i < count(items); i++) {
    const Json *r = &items->u.array_val.items[i];
    if (!yes(field(r, "outstanding")))
      continue;
    label(name, 10);
    printf(" outstanding ");
    label(field(r, "kind"), 0);
    putchar(' ');
    label(field(r, "id"), 0);
    printf(" (");
    value(field(r, "count"), arena);
    printf(" items, ");
    value(field(r, "bytes"), arena);
    puts(" bytes)");
  }
  if (yes(field(roots, "truncated"))) {
    label(name, 10);
    printf(" root list truncated (%zu of ", count(items));
    value(field(roots, "total"), arena);
    puts(")");
  }
}

#define RESOURCE_PATH "/v1/sessions/default/resources"
static bool response(const char *url, char *raw, size_t length) {
  size_t offset = femu_cli_http_separator((const uint8_t *)raw, 0, length, true);
  size_t body_len;
  if (!femu_cli_body_extent(offset < length && raw[offset] != 0, offset, length, &body_len))
    return refusal("the control API answered without a header block");
  raw[offset] = 0;
  char *body = raw + offset + 4U;
  char *save = NULL;
  strtok_r(raw, " \r\n\t", &save);
  char *status = strtok_r(NULL, " \r\n\t", &save);
  if (!status || strcmp(status, "200"))
    return refusal("GET " RESOURCE_PATH " answered HTTP %s: %s", status ? status : "", body + femu_cli_trim_in_place((uint8_t *)body, strlen(body)));
  femu_arena_t arena;
  Json root;
  if (!femu_arena_init(&arena, 65536))
    return refusal("out of memory");
  femu_slice_t input = femu_slice_from_bytes((const uint8_t *)body, body_len);
  femu_json_parse_opts_t options = {FEMU_PS_SERDE_MAX_DEPTH, false};
  if (femu_json_parse_unsigned(input, &arena, options, &root) != FEMU_JSON_OK) {
    femu_arena_destroy(&arena);
    femu_ps_buf_t message;
    femu_ps_buf_init(&message);
    if (!femu_ps_serde_json_check(input, &message) && !message.failed)
      refusal("the resource report is not JSON: %.*s", (int)message.len, message.ptr);
    else
      refusal("cannot parse the resource report");
    femu_ps_buf_free(&message);
    return false;
  }
  printf("\nconnected to %s\n", url);
  if (!yes(field(&root, "complete"))) {
    printf("!! incomplete report: ");
    value(field(&root, "errors"), &arena);
    putchar('\n');
  }
  const Json *services = field(&root, "services");
  for (size_t i = 0; i < count(services); i++)
    service_report(&services->u.array_val.items[i], &arena);
  femu_arena_destroy(&arena);
  return true;
}

static bool wait_socket(int fd, short events, const struct timespec *deadline) {
  struct pollfd p = {.fd = fd, .events = events};
  for (;;) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now))
      return false;
    int64_t ns = (deadline->tv_sec - now.tv_sec) * INT64_C(1000000000) + deadline->tv_nsec - now.tv_nsec;
    uint64_t delay = femu_doctor_poll_delay(ns);
    if (!delay) {
      errno = ETIMEDOUT;
      return false;
    }
    int ready = poll(&p, 1, (int)delay);
    uint32_t action = femu_cli_poll_result(ready, ready < 0 && errno == EINTR);
    if (action != FEMU_CLI_POLL_AGAIN)
      return action == FEMU_CLI_READY;
  }
}

static bool connect_socket(int fd, const struct addrinfo *it, const struct timespec *deadline) {
  if (fcntl(fd, F_SETFL, O_NONBLOCK) < 0)
    return false;
  int result = connect(fd, it->ai_addr, it->ai_addrlen);
  uint32_t action = femu_cli_connect_result(result, result && errno == EINPROGRESS);
  if (action == FEMU_CLI_CONNECTED)
    return true;
  if (action != FEMU_CLI_CONNECT_WAIT || !wait_socket(fd, POLLOUT, deadline))
    return false;
  int error;
  socklen_t size = sizeof error;
  if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size))
    return false;
  if (error)
    errno = error;
  return !error;
}

static bool exchange(int fd, const char *host, const char *url, const struct timespec *deadline) {
  const char *t = getenv("FIREEMU_CONTROL_TOKEN");
  if (!t || !femu_doctor_token((const uint8_t *)t, strlen(t)))
    t = "";
  char *request = NULL, *raw = NULL;
  int error;
  int len = asprintf(&request, "GET " RESOURCE_PATH " HTTP/1.1\r\nHost: %s\r\n%s%s%sConnection: close\r\n\r\n", host,
                     *t ? "Authorization: Bearer " : "", t, *t ? "\r\n" : "");
  if (len < 0)
    return refusal("out of memory");
  size_t sent = 0;
  while (sent < (size_t)len) {
    if (!wait_socket(fd, POLLOUT, deadline))
      goto failed;
    ssize_t n = send(fd, request + sent, (size_t)len - sent, 0);
    uint32_t action = femu_cli_write_action(n, n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR));
    if (action == FEMU_CLI_RETRY)
      continue;
    if (!n)
      errno = EPIPE;
    if (action == FEMU_CLI_WRITE_ERROR)
      goto failed;
    sent += (size_t)n;
  }
  free(request);
  request = NULL;
  const size_t limit = 16 * 1024 * 1024;
  size_t used = 0, cap = 0;
  for (;;) {
    if (!wait_socket(fd, POLLIN, deadline))
      goto failed;
    if (used == cap) {
      size_t next = femu_doctor_grow((uint32_t)cap);
      char *tmp = realloc(raw, next);
      if (!tmp) {
        free(raw);
        return refusal("out of memory");
      }
      raw = tmp;
      cap = next;
    }
    ssize_t n = recv(fd, raw + used, cap - used, 0);
    uint32_t action = femu_cli_read_result(n, n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR));
    if (action == FEMU_CLI_READ_AGAIN)
      continue;
    if (action == FEMU_CLI_READ_ERROR)
      goto failed;
    if (action == FEMU_CLI_EOF)
      break;
    used += (size_t)n;
    if (used > limit) {
      free(raw);
      return refusal("the control response exceeds 16 MiB");
    }
  }
  raw[used] = 0;
  bool ok = femu_utf8_validate((const uint8_t *)raw, used) ? response(url, raw, used)
                                                           : refusal("stream did not contain valid UTF-8");
  free(raw);
  return ok;

failed:
  error = errno;
  free(request);
  free(raw);
  return refusal("%s (os error %d)", strerror(error), error);
}

static bool control(const char *url) {
  const char *reason = NULL;
  char host[16] = {0};
  unsigned port = 0;
  if (strncmp(url, "http://", 7))
    reason = "an origin must start with http://";
  else {
    const char *a = url + 7;
    size_t end = strcspn(a, "/");
    size_t p = femu_svc_after_last((const uint8_t *)a, 0, end, ':');
    if (!p)
      reason = "the origin must name a port";
    else {
      size_t len = p - 1U;
      if (len < sizeof host)
        memcpy(host, a, len);
      if (femu_cli_origin_kind(!strcmp(host, "localhost"), !strcmp(host, "127.0.0.1"), !strcmp(host, "[::1]")) == FEMU_CLI_REMOTE)
        reason = "only a loopback origin is contacted";
      else {
        if (p < end && a[p] == '+')
          p++;
        uint64_t number;
        if (!femu_svc_decimal_bounded((const uint8_t *)a, p, end, 65535U, &number))
          reason = "the port is not a number";
        else
          port = (unsigned)number;
      }
    }
  }
  if (reason)
    return refusal("%s: %s (only a loopback control API can be inspected)", url, reason);
  char service[6];
  snprintf(service, sizeof service, "%u", port);
  struct addrinfo hints = {.ai_socktype = SOCK_STREAM}, *list = NULL;
  int err = getaddrinfo(host[0] == '[' ? "::1" : host, service, &hints, &list);
  if (err)
    return refusal("cannot connect to %s: %s", url, gai_strerror(err));
  for (struct addrinfo *it = list; it; it = it->ai_next) {
    if (!femu_cli_loopback(it->ai_addr, it->ai_addrlen) || it->ai_family != it->ai_addr->sa_family) {
      freeaddrinfo(list);
      return refusal("only a loopback control API can be inspected");
    }
  }
  struct timespec deadline;
  if (clock_gettime(CLOCK_MONOTONIC, &deadline)) {
    int error = errno;
    freeaddrinfo(list);
    return refusal("%s (os error %d)", strerror(error), error);
  }
  deadline.tv_sec += 30;
  int fd = -1, last = ECONNREFUSED;
  for (struct addrinfo *it = list; it; it = it->ai_next) {
    fd = socket(it->ai_family, SOCK_STREAM, 0);
    if (fd >= 0 && connect_socket(fd, it, &deadline))
      break;
    last = errno;
    if (fd >= 0)
      close(fd);
    fd = -1;
    if (last == ETIMEDOUT)
      break;
  }
  freeaddrinfo(list);
  if (fd < 0)
    return refusal("cannot connect to %s: %s (os error %d)", url, strerror(last), last);
  bool ok = exchange(fd, host, url, &deadline);
  close(fd);
  return ok;
}

int femu_cli_doctor(int argc, char **argv) {
  uint32_t mode = femu_doctor_mode(argc, argc == 4 && !strcmp(argv[2], "--export-dir"), argc >= 3 && !strcmp(argv[2], "--connect"));
  const char *url = argc == 4 ? argv[3] : getenv("FIREEMU_CONTROL_URL");
  if (mode == FEMU_DOCTOR_CONNECT && argc == 3 && (!url || !*url)) {
    fputs("error: --connect requires a URL. Try fireemu doctor --connect http://127.0.0.1:9099 or set FIREEMU_CONTROL_URL.\n", stderr);
    return 2;
  }
  if (mode == FEMU_DOCTOR_EXPORT) {
    export_path = argv[3];
    if (preflight(argv[3])) {
      printf("export destination: %s (preflight passed; checked again when exporting)\n", argv[3]);
      return 0;
    }
    fputs(
        "\nChoose a dedicated directory whose ancestors are owned by you or root and are not group/world writable; for example, a private directory below your home. This check does not change permissions.\n",
        stderr);
    return 1;
  }
  if (mode == FEMU_DOCTOR_USAGE) {
    fputs(
        "error: usage: fireemu doctor [--connect http://127.0.0.1:<control port> | --export-dir <path>] (run `fireemu doctor --help` for the options)\n",
        stderr);
    return 2;
  }
  char *plan[] = {argv[0], "up", "--plan", NULL};
  femu_migration_notes_t notes = {0};
  if (femu_cli_exec(3, plan, &notes, NULL)) return 1;
  puts("ok configuration               up --plan passed");
  if (notes.firestore_rules)
    puts(notes.canonical_only ? "note: firestore.rules          Set rules.source in the active Fireemu configuration or link firebase.json with firebaseJson." :
         notes.firestore_array ? "note: firestore.rules          strict refuses unauthenticated and client SDK requests without rules (Admin SDK unaffected). Add \"rules\": \"firestore.rules\" to the database entry in the \"firestore\" array in firebase.json." :
         "note: firestore.rules          strict refuses unauthenticated and client SDK requests without rules (Admin SDK unaffected). Add \"firestore\": {\"rules\": \"firestore.rules\"} to firebase.json.");
  if (notes.storage_rules)
    puts(notes.canonical_only ? "note: storage.rules          Set storage.rules in the active Fireemu configuration or link firebase.json with firebaseJson." :
         "note: storage.rules            strict refuses end-user requests without rules (400). Add \"storage\": {\"rules\": \"storage.rules\"} to firebase.json.");
  if (notes.firestore_indexes)
    puts("note: firestore.indexes        Use --write-missing-indexes on the first strict run to generate missing composite indexes as queries run.");
  if (notes.functions)
    puts("note: functions                Background handlers can run concurrently across functions and up to each declared concurrency. To isolate races in tests assuming serial execution, set functions.eventConcurrency = \"serial\".");
  if (notes.pubsub)
    puts("note: pubsub                   For Terraform or other Bearer owner clients in strict, set pubsub.authentication.localBearerToken = \"owner\".");
  bool ok = report();
  if (mode == FEMU_DOCTOR_CONNECT) {
    export_path = NULL;
    fflush(stdout);
#ifdef SIGPIPE
    signal(SIGPIPE, SIG_IGN);
#endif
    if (!control(url)) {
      fputc('\n', stderr);
      return 1;
    }
  }
  return ok ? 0 : 1;
}
