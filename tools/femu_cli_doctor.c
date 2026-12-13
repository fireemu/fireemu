#include "femu_cli_doctor.h"
#include "femu_json.h"
#include "femu_ps_rest_json.h"
#include "femu_ui_assets.h"
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#include <membership.h>
#include <sys/acl.h>
#include <sys/mount.h>
#define OS "darwin"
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

static char *trim(char *s) {
  while (isspace((unsigned char)*s))
    s++;
  size_t n = strlen(s);
  while (n && isspace((unsigned char)s[n - 1]))
    s[--n] = 0;
  return s;
}

static bool join(char *out, const char *base, const char *name) {
  int n = snprintf(out, PATH_MAX, "%s%s%s", base, *base && base[strlen(base) - 1] != '/' ? "/" : "", name);
  return n >= 0 && n < PATH_MAX;
}

static bool regular(const char *p, bool executable) {
  struct stat st;
  return !stat(p, &st) && S_ISREG(st.st_mode) && (!executable || (st.st_mode & 0111));
}

static void parent(char *path) {
  char *p = strrchr(path, '/');
  if (p)
    p[p == path] = 0;
  else
    *path = 0;
}

static bool absolute_path(char *out, const char *path) {
  if (*path == '/')
    return join(out, "", path);
  char cwd[PATH_MAX];
  while (!strncmp(path, "./", 2))
    path += 2;
  return getcwd(cwd, sizeof cwd) && join(out, cwd, path);
}

typedef struct {
  char path[PATH_MAX], beside[2][PATH_MAX];
  const char *source;
  bool native, workspace;
} Runner;

static void locate(Runner *r) {
  const char *env = getenv("FIREEMU_RUNNER_NODE");
  char exe[PATH_MAX], dir[PATH_MAX];
#ifdef __APPLE__
  uint32_t size = sizeof exe;
  if (_NSGetExecutablePath(exe, &size))
    return;
#else
  ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
  if (n < 0)
    return;
  exe[n] = 0;
#endif
  if (!realpath(exe, dir))
    return;
  parent(dir);
  for (int i = 0; i < 2; i++) {
    join(r->beside[i], dir, "runner-node/index.mjs");
    if (!env && regular(r->beside[i], false)) {
      strcpy(r->path, r->beside[i]);
      r->source = "bundled beside the binary";
      return;
    }
    parent(dir);
  }
  if (env && regular(env, false) && absolute_path(r->path, env)) {
    r->source = "FIREEMU_RUNNER_NODE";
    return;
  }
  if (!realpath(exe, dir))
    return;
  for (int i = 0; i < 8; i++) {
    parent(dir);
    char cargo[PATH_MAX];
    if (join(cargo, dir, "Cargo.toml") && regular(cargo, false) &&
        join(r->path, dir, "tools/runner-node/index.mjs") && regular(r->path, false)) {
      r->workspace = true;
      if (!env)
        r->source = "workspace source tree";
      return;
    }
    if (join(r->path, dir, "tools/runner-node/femu_runner.mjs") && regular(r->path, false)) {
      r->workspace = true;
      if (!env)
        r->source = "workspace source tree";
      r->native = true;
      return;
    }
    if (!strcmp(dir, "/"))
      break;
  }
}

static bool majors(const Runner *r) {
  char dir[PATH_MAX], file[PATH_MAX];
  strcpy(dir, r->path);
  parent(dir);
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
    if (strncmp(trim(line), "const SUPPORTED_MAJORS", 22))
      continue;
    char *p = strchr(line, '['), *end = p ? strchr(p, ']') : NULL;
    if (!end)
      break;
    *end = 0;
    char *save = NULL;
    for (char *m = strtok_r(p + 1, ",", &save); m; m = strtok_r(NULL, ",", &save)) {
      m = trim(m);
      if (!*m || m[strspn(m, "0123456789")])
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

static bool probe(const char *program, bool feature, char *out, char *error) {
  const char *label = feature ? "loader feature probe" : "--version";
  int fd[2];
  if (pipe(fd))
    goto failed;
  pid_t pid;
  posix_spawn_file_actions_t actions;
  posix_spawnattr_t attributes;
  char *const args[] = {(char *)program, feature ? "-p" : "--version",
                        feature ? "String(process.features?.require_module === true)" : NULL, NULL};
  char *const env[] = {NULL};
  int err = posix_spawn_file_actions_init(&actions);
  if (!err) {
    err = posix_spawnattr_init(&attributes);
    if (!err) {
      if (!(err = posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETPGROUP)) &&
          !(err = posix_spawnattr_setpgroup(&attributes, 0)) &&
          !(err = posix_spawn_file_actions_addclose(&actions, fd[0])) &&
          !(err = posix_spawn_file_actions_adddup2(&actions, fd[1], STDOUT_FILENO)) &&
          !(err = posix_spawn_file_actions_addclose(&actions, fd[1])) &&
          !(err = posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0)) &&
          !(err = posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0)))
        err = posix_spawn(&pid, program, &actions, &attributes, args, env);
      posix_spawnattr_destroy(&attributes);
    }
    posix_spawn_file_actions_destroy(&actions);
  }
  close(fd[1]);
  if (err) {
    close(fd[0]);
    errno = err;
    goto failed;
  }
  int status = 0;
  size_t used = 0;
  bool done = false, eof = false;
  fcntl(fd[0], F_SETFL, O_NONBLOCK);
  struct timespec start, now;
  clock_gettime(CLOCK_MONOTONIC, &start);
  for (;;) {
    if (!eof) {
      ssize_t n = read(fd[0], out + used, 257 - used);
      if (n > 0)
        used += (size_t)n;
      eof = n == 0 || used == 257;
    }
    if (!done)
      done = waitpid(pid, &status, WNOHANG) == pid;
    if (done && eof)
      break;
    clock_gettime(CLOCK_MONOTONIC, &now);
    if (now.tv_sec - start.tv_sec > 2 || (now.tv_sec - start.tv_sec == 2 && now.tv_nsec >= start.tv_nsec)) {
      kill(-pid, SIGKILL);
      if (!done) {
        kill(pid, SIGKILL);
        while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {
        }
      }
      close(fd[0]);
      snprintf(error, 256, "Node %s timed out", label);
      return false;
    }
    nanosleep(&(struct timespec){0, 10000000}, NULL);
  }
  close(fd[0]);
  if (!WIFEXITED(status))
    snprintf(error, 256, "Node %s exited with signal: %d", label, WTERMSIG(status));
  else if (WEXITSTATUS(status))
    snprintf(error, 256, "Node %s exited with exit status: %d", label, WEXITSTATUS(status));
  else if (used > 256)
    snprintf(error, 256, "Node %s output exceeded 256 bytes", label);
  else {
    out[used] = 0;
    return true;
  }
  return false;
failed:
  snprintf(error, 256, "could not start Node %s: %s (os error %d)", label, strerror(errno), errno);
  return false;
}

static bool version_valid(const char *p) {
  for (int i = 0; i < 3; i++) {
    if (*p == '+')
      p++;
    if (!isdigit((unsigned char)*p))
      return false;
    char *end;
    errno = 0;
    if (strtoul(p, &end, 10) > UINT32_MAX || errno)
      return false;
    if (i == 2)
      return !*end || *end == '-' || *end == '.';
    if (*end != '.')
      return false;
    p = end + 1;
  }
  return false;
}

typedef struct {
  char paths[16][PATH_MAX];
  size_t count;
} Candidates;

static void candidate(Candidates *c, const char *path) {
  if (c->count == 16 || !regular(path, true))
    return;
  char real[PATH_MAX], other[PATH_MAX];
  if (realpath(path, real)) {
    for (size_t i = 0; i < c->count; i++)
      if (realpath(c->paths[i], other) && !strcmp(real, other))
        return;
  }
  strcpy(c->paths[c->count++], path);
}

static int by_name(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

static bool discover(Candidates *c) {
  const char *path = getenv("PATH"), *home = getenv("VOLTA_HOME");
  char buf[PATH_MAX], root[PATH_MAX];
  char *copy = path ? strdup(path) : NULL, *save = NULL;
  int count = 0;
  if (copy) {
    for (char *d = strtok_r(copy, ":", &save); d && !c->count; d = strtok_r(NULL, ":", &save)) {
      if (*d != '/')
        continue;
      if (++count > 64)
        break;
      if (join(buf, d, "node"))
        candidate(c, buf);
    }
    free(copy);
  }
  bool first = c->count > 0;
  if (home && *home == '/' && join(root, home, "tools/image/node")) {
    DIR *dir = opendir(root);
    if (!dir)
      return first;
    char *names[64];
    size_t n = 0;
    struct dirent *e;
    while (n < 64 && (e = readdir(dir))) {
      if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
        continue;
      if ((names[n] = strdup(e->d_name)))
        n++;
    }
    closedir(dir);
    qsort(names, n, sizeof *names, by_name);
    for (size_t i = 0; i < n; i++) {
      char sub[PATH_MAX];
      if (join(sub, root, names[i]) && join(buf, sub, "bin/node"))
        candidate(c, buf);
      free(names[i]);
    }
  }
  return first;
}

enum { OK, ABSENT, PROBLEM };
static int node(void) {
  const char *env = getenv("FIREEMU_NODE");
  Candidates c = {0};
  bool first = false;
  if (env) {
    if (*env != '/' || strlen(env) >= PATH_MAX || !regular(env, true)) {
      printf("!! node                        unusable: FIREEMU_NODE names %s, which is not an executable file\n",
             env);
      return PROBLEM;
    }
    candidate(&c, env);
  } else
    first = discover(&c);
  if (!c.count) {
    puts("-- node                        not found on PATH");
    return ABSENT;
  }
  char errors[16][256];
  for (size_t i = 0; i < c.count; i++) {
    char out[258], feature[258];
    if (!probe(c.paths[i], false, out, errors[i]))
      continue;
    char *version = trim(out);
    if (*version == 'v')
      version++;
    if (!version_valid(version)) {
      strcpy(errors[i], "Node --version returned an unrecognised version");
      continue;
    }
    if (!probe(c.paths[i], true, feature, errors[i]))
      continue;
    char *flag = trim(feature);
    if (strcmp(flag, "true") && strcmp(flag, "false")) {
      strcpy(errors[i], "Node loader feature probe returned an unrecognised value");
      continue;
    }
    printf(
        "ok node                        v%s at %s (selected by %s; a codebase's runtime or engines.node can select another installed Node, which `fireemu up --plan` shows per codebase)\n",
        version, c.paths[i],
        env           ? "FIREEMU_NODE"
        : first && !i ? "first node on PATH"
                      : "VOLTA_HOME");
    return OK;
  }
  printf("!! node                        unusable: Node: %s", errors[0]);
  for (size_t i = 1; i < c.count; i++)
    printf("; %s", errors[i]);
  puts("; install Node, set FIREEMU_NODE, or configure functions.runner explicitly");
  return PROBLEM;
}

static bool report(void) {
  puts(
      "ok fireemu                     0.79.3\nok target                      " OS "-" ARCH
      "\nok vendored googleapis commit  1f38da6aa7661cf22e17247ad33d2d566a2c356e"
      "\nok limit catalogs              firebase-auth-2026-08-30, firebase-rules-2026-08-25, firestore-enterprise-native-2026-08-27, firestore-standard-2026-08-25, firestore-standard-query-2026-08-25");
  bool ui = femu_ui_bundle_file_count != 0;
  puts(ui ? "ok ui bundle                   bundled"
          : "-- ui bundle                   not bundled (placeholder page)");
  Runner r = {0};
  locate(&r);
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
  if (!ui || !support || status != OK)
    putchar('\n');
  if (!ui)
    puts(
        "ui bundle: this binary was compiled without the single-page app. A release build embeds it; from a source tree run `pnpm -C ui install && pnpm -C ui build` and rebuild");
  if (!r.source) {
    const char *env = getenv("FIREEMU_RUNNER_NODE");
    if (env)
      printf("functions runner: FIREEMU_RUNNER_NODE names %s, which is not a readable file", env);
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
  if (status == ABSENT)
    puts(
        "node: Node is needed only to run a Functions codebase; install Node 20 or newer if you use `--functions`");
  if (status == PROBLEM)
    puts(
        "node: the Node that Functions would run on cannot be used; fix FIREEMU_NODE (an absolute path to an executable Node) or the Node on PATH");
  return femu_doctor_ok(r.source != NULL, support, status == PROBLEM);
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
    safe = uuid && !mbr_uuid_to_id(uuid, &id, &type) && type == ID_TYPE_UID && (id == 0 || id == geteuid());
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
  if (st.st_uid && st.st_uid != geteuid())
    return refusal(
        "export namespace ancestor %s is not owned by the current user or root; on a shared machine another user can take a name first (in /tmp too), so choose another name or a directory of your own",
        w->path);
  if (st.st_mode & 0022) {
    if (st.st_uid || !(st.st_mode & 01000))
      return refusal(
          "export namespace ancestor %s is writable by other users, so staged cleanup cannot be made safe; use a directory that only you (or root) can write, or a root-owned directory with the sticky bit such as /tmp",
          w->path);
    w->shared = true;
  }
#ifdef __APPLE__
  if (!trusted_acl(w))
    return false;
#endif
  return true;
}

/* Expand link targets one hop at a time. Keep the last existing directory open even when the remaining path is
 * absent. */
static bool walk(Walk *w, char *path, bool own) {
  if (*path == '/') {
    close(w->fd);
    w->fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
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
      if (w->missing)
        return refusal("cannot create the export parent through `..` or from the root");
      if (own && linked)
        return refusal("the export path %s has `..` right after a symlink; name the directory itself",
                       w->original);
      strcpy(next, w->path);
      parent(next);
    }
    linked = false;
    struct stat st;
    if (w->missing || fstatat(w->fd, name, &st, AT_SYMLINK_NOFOLLOW)) {
      if (!w->missing && errno != ENOENT)
        return refusal("cannot inspect the export parent %s: %s (os error %d)", next, strerror(errno), errno);
      if (!own)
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
      if (st.st_uid && (st.st_uid != geteuid() || (holder.st_mode & 0022)))
        return refusal(
            "the export path goes through the symlink %s, which %s; an export follows a symlink only when root owns it, or when you own it in a directory only you (or root) can write; use the directory it points to, or a directory of your own",
            next,
            st.st_uid == geteuid()
                ? "is yours but sits in a directory other users can write, where anyone can make such a link"
                : "belongs to another user");
      char target[PATH_MAX];
      ssize_t n = readlinkat(w->fd, name, target, sizeof target);
      if (n <= 0 || (size_t)n >= sizeof target)
        return refusal("the symlink %s changed while it was checked", next);
      target[n] = 0;
      if (!walk(w, target, false))
        return false;
      linked = true;
      continue;
    }
    if (!S_ISDIR(st.st_mode))
      return refusal("the export parent %s is not a directory", next);
    int fd = openat(w->fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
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
    if (S_ISLNK(st.st_mode))
      return refusal("the export target is a symlink, which an export never follows");
    if (!S_ISDIR(st.st_mode))
      return refusal("the export target is not a directory");
    if (w->shared && st.st_uid && st.st_uid != geteuid())
      return refusal(
          "the export directory %s belongs to another user, so an export neither reads nor replaces it: in a directory other users can write, such as /tmp, another user can take a name first; remove or rename it, or choose a directory of your own",
          full);
    if (w->shared && (st.st_mode & 0022))
      return refusal(
          "the export directory %s is writable by other users in a directory other users can write, such as /tmp; make it private (chmod 700) or choose a directory of your own",
          full);
  }
  if (faccessat(w->fd, ".", W_OK | X_OK, AT_EACCESS))
    return refusal("cannot create an export below %s: %s (os error %d)", full, strerror(errno), errno);
  if (!present)
    return true;
  int fd = openat(w->fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  struct stat opened;
  if (fd >= 0 && (fstat(fd, &opened) || opened.st_dev != st.st_dev || opened.st_ino != st.st_ino)) {
    close(fd);
    return refusal("the export target changed while it was inspected");
  }
#ifdef __APPLE__
  if (fd >= 0 && !ownership(fd, full)) {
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
  return empty || manifest ||
         refusal(
             "%s is not empty and holds no firebase-export-metadata.json, so it is not an export directory; choose an empty or dedicated directory%s",
             full,
             interrupted
                 ? "; it holds a .fireemu-displaced-* directory, the previous export an interrupted export left there: move its contents back, or empty the directory"
                 : "");
}

static bool preflight(const char *path) {
  char buf[PATH_MAX];
  if (!*path)
    return refusal("cannot resolve the export path: cannot make an empty path absolute");
  if (!absolute_path(buf, path))
    return refusal("cannot resolve the export path: path too long");
  size_t n = strlen(buf);
  while (n > 1 && (buf[n - 1] == '/' || (buf[n - 1] == '.' && buf[n - 2] == '/')))
    buf[--n] = 0;
  if (n == 1)
    return refusal("the export path has no parent directory");
  char name[PATH_MAX];
  strcpy(name, strrchr(buf, '/') + 1);
  if (!strcmp(name, ".."))
    return refusal("the export path has no directory name");
  parent(buf);
  char original[PATH_MAX];
  strcpy(original, buf);
  Walk w = {.fd = -1, .original = original};
  bool ok = walk(&w, buf, true) && destination(&w, name);
  if (w.fd >= 0)
    close(w.fd);
  return ok;
}

typedef femu_json_val_t Json;
static const Json *field(const Json *v, const char *key) {
  return femu_json_object_get(v, femu_slice_from_cstr(key));
}
static size_t count(const Json *v) { return v && v->kind == FEMU_JSON_ARRAY ? v->u.array_val.count : 0; }
static bool yes(const Json *v) { return v && v->kind == FEMU_JSON_BOOL && v->u.bool_val; }
static bool number(const Json *v) {
  return v && (v->kind == FEMU_JSON_UINT64 || (v->kind == FEMU_JSON_INT64 && v->u.int64_val >= 0));
}
static bool positive(const Json *v) {
  return number(v) && (v->kind == FEMU_JSON_UINT64 ? v->u.uint64_val != 0 : v->u.int64_val != 0);
}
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
    if ((s.ptr[i] & 192) != 128)
      width--;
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
    if (number(limit)) {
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
static bool response(const char *url, char *raw) {
  char *body = strstr(raw, "\r\n\r\n");
  if (!body)
    return refusal("the control API answered without a header block");
  *body = 0;
  body += 4;
  char *save = NULL;
  strtok_r(raw, " \r\n\t", &save);
  char *status = strtok_r(NULL, " \r\n\t", &save);
  if (!status || strcmp(status, "200"))
    return refusal("GET " RESOURCE_PATH " answered HTTP %s: %s", status ? status : "", trim(body));
  femu_arena_t arena;
  Json root;
  if (!femu_arena_init(&arena, 65536))
    return refusal("out of memory");
  femu_slice_t input = femu_slice_from_cstr(body);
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

static bool exchange(int fd, const char *host, const char *url) {
  struct timeval timeout = {30, 0};
  if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout))
    return refusal("%s (os error %d)", strerror(errno), errno);
  const char *t = getenv("FIREEMU_CONTROL_TOKEN");
  if (!t || t[strspn(t, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.")])
    t = "";
  if (dprintf(fd, "GET " RESOURCE_PATH " HTTP/1.1\r\nHost: %s\r\n%s%s%sConnection: close\r\n\r\n", host,
              *t ? "Authorization: Bearer " : "", t, *t ? "\r\n" : "") < 0)
    return refusal("%s (os error %d)", strerror(errno), errno);
  char *raw = NULL;
  size_t used = 0, cap = 0;
  for (;;) {
    if (cap - used < 2) {
      size_t next = cap ? cap * 2 : 8192;
      char *tmp = next > cap ? realloc(raw, next) : NULL;
      if (!tmp) {
        free(raw);
        return refusal("out of memory");
      }
      raw = tmp;
      cap = next;
    }
    ssize_t n = read(fd, raw + used, cap - used - 1);
    if (n < 0 && errno == EINTR)
      continue;
    if (n < 0) {
      free(raw);
      return refusal("%s (os error %d)", strerror(errno), errno);
    }
    if (!n)
      break;
    used += (size_t)n;
  }
  raw[used] = 0;
  bool ok = femu_utf8_validate((const uint8_t *)raw, used) ? response(url, raw)
                                                           : refusal("stream did not contain valid UTF-8");
  free(raw);
  return ok;
}

static bool control(const char *url) {
  const char *reason = NULL;
  char host[16] = {0};
  unsigned port = 0;
  if (strncmp(url, "http://", 7))
    reason = "an origin must start with http://";
  else {
    const char *a = url + 7, *end = a + strcspn(a, "/"), *p = end;
    while (p > a && p[-1] != ':')
      p--;
    if (p == a)
      reason = "the origin must name a port";
    else {
      size_t len = (size_t)(p - a) - 1;
      if (len < sizeof host)
        memcpy(host, a, len);
      if (strcmp(host, "127.0.0.1") && strcmp(host, "localhost") && strcmp(host, "[::1]"))
        reason = "only a loopback origin is contacted";
      else {
        if (p < end && *p == '+')
          p++;
        if (p == end)
          reason = "the port is not a number";
        for (; p < end; p++) {
          if (*p < '0' || *p > '9' || (port = port * 10 + (unsigned)(*p - '0')) > 65535) {
            reason = "the port is not a number";
            break;
          }
        }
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
  int fd = -1, last = ECONNREFUSED;
  for (struct addrinfo *it = list; it; it = it->ai_next) {
    fd = socket(it->ai_family, SOCK_STREAM, 0);
    if (fd >= 0 && !connect(fd, it->ai_addr, it->ai_addrlen))
      break;
    last = errno;
    if (fd >= 0)
      close(fd);
    fd = -1;
  }
  freeaddrinfo(list);
  if (fd < 0)
    return refusal("cannot connect to %s: %s (os error %d)", url, strerror(last), last);
  bool ok = exchange(fd, host, url);
  close(fd);
  return ok;
}

int femu_cli_doctor(int argc, char **argv) {
  if (argc == 4 && !strcmp(argv[2], "--export-dir")) {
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
  if (argc != 2 && (argc != 4 || strcmp(argv[2], "--connect"))) {
    fputs(
        "error: usage: fireemu doctor [--connect http://127.0.0.1:<control port> | --export-dir <path>] (run `fireemu doctor --help` for the options)\n",
        stderr);
    return 2;
  }
  bool ok = report();
  if (argc == 4) {
    export_path = NULL;
    fflush(stdout);
    signal(SIGPIPE, SIG_IGN);
    if (!control(argv[3])) {
      fputc('\n', stderr);
      return 1;
    }
  }
  return ok ? 0 : 1;
}
