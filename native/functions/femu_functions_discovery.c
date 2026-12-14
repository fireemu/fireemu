#include "femu_functions_discovery.h"
#include "femu_functions_pal.h"
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#ifndef _WIN32
#include <spawn.h>
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#ifndef _WIN32
#include <sys/wait.h>
#endif
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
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

static bool absolute(const char *p) {
#ifdef _WIN32
  if (*p == '\\' || (*p && p[1] == ':' && (p[2] == '/' || p[2] == '\\'))) return true;
#endif
  return *p == '/';
}

static bool regular(const char *p, bool executable) {
  struct stat st;
#ifdef _WIN32
  (void)executable;
  return !stat(p, &st) && S_ISREG(st.st_mode) && !access(p, R_OK);
#else
  return !stat(p, &st) && S_ISREG(st.st_mode) && !access(p, executable ? X_OK : R_OK);
#endif
}

bool femu_resolve_custom_runner(const char *program, const char *functions_dir, char path[PATH_MAX]) {
  if (!program || !*program) return false;
#ifdef _WIN32
  if (absolute(program)) return join(path, "", program) && regular(path, true);
  if (strpbrk(program, "/\\")) return join(path, functions_dir, program) && regular(path, true);
  DWORD n = SearchPathA(getenv("PATH"), program, ".exe", PATH_MAX, path, NULL);
  return n && n < PATH_MAX && regular(path, true);
#else
  if (strchr(program, '/'))
    return join(path, *program == '/' ? "" : functions_dir, program) && regular(path, true);

  const char *entry = getenv("PATH");
  if (entry == NULL) entry = "/usr/bin:/bin";
  for (;;) {
    const char *end = strchr(entry, ':');
    size_t length = end == NULL ? strlen(entry) : (size_t)(end - entry);
    int size = length >= PATH_MAX ? -1 : length == 0U
                   ? snprintf(path, PATH_MAX, "%s/%s", functions_dir, program)
                   : snprintf(path, PATH_MAX, "%s%s%.*s/%s",
                              entry[0] == '/' ? "" : functions_dir, entry[0] == '/' ? "" : "/",
                              (int)length, entry, program);
    if (size >= 0 && (size_t)size < PATH_MAX && regular(path, true)) return true;
    if (end == NULL) return false;
    entry = end + 1;
  }
#endif
}

static void parent(char *path) {
  char *p = strrchr(path, '/');
  if (p)
    p[p == path] = 0;
  else
    *path = 0;
}

static bool absolute_path(char *out, const char *path) {
  if (absolute(path))
    return join(out, "", path);
  char cwd[PATH_MAX];
  while (!strncmp(path, "./", 2))
    path += 2;
  return getcwd(cwd, sizeof cwd) && join(out, cwd, path);
}

void femu_find_runner(femu_runner_location_t *r) {
  *r = (femu_runner_location_t){0};
  const char *env = getenv("FIREEMU_RUNNER_NODE");
  const char *source = "FIREEMU_RUNNER_NODE";
  if (!env) {
    env = getenv("FIREEMU_RUNNER_SCRIPT");
    if (env && !*env)
      env = NULL;
    source = "FIREEMU_RUNNER_SCRIPT";
  }
  if (env && regular(env, false) && absolute_path(r->path, env)) {
    r->source = source;
    const char *base = r->path;
    for (const char *p = r->path; *p; ++p)
      if (*p == '/' || *p == '\\') base = p + 1;
    r->native = !strcmp(base, "femu_runner.mjs");
    return;
  }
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
    if (!join(r->beside[i], dir, "runner-node/index.mjs"))
      r->beside[i][0] = 0;
    if (!env && regular(r->beside[i], false)) {
      strcpy(r->path, r->beside[i]);
      r->source = "bundled beside the binary";
      return;
    }
    parent(dir);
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
  if (!env && regular("tools/runner-node/femu_runner.mjs", false) &&
      absolute_path(r->path, "tools/runner-node/femu_runner.mjs")) {
    r->workspace = true;
    r->source = "workspace source tree";
    r->native = true;
  }
}

static bool probe(const char *program, bool feature, char *out, char *error) {
  const char *label = feature ? "loader feature probe" : "--version";
  int fd[2];
  if (pipe(fd))
    goto failed;
  pid_t pid;
#ifndef _WIN32
  posix_spawn_file_actions_t actions;
  posix_spawnattr_t attributes;
#endif
  char *const args[] = {(char *)program, feature ? "-p" : "--version",
                        feature ? "String(process.features?.require_module === true)" : NULL, NULL};
  char *const env[] = {NULL};
#ifdef _WIN32
  pid = femu_win_spawn(program, args, env, NULL, -1, fd[1], -1);
  int err = pid < 0 ? errno : 0;
#else
  int err = posix_spawn_file_actions_init(&actions);
  if (!err) {
    err = posix_spawnattr_init(&attributes);
    if (!err) {
      if (!(err = posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETPGROUP)) &&
          !(err = posix_spawnattr_setpgroup(&attributes, 0)) &&
          (fd[0] == STDOUT_FILENO || !(err = posix_spawn_file_actions_addclose(&actions, fd[0]))) &&
          (fd[1] == STDOUT_FILENO ||
           (!(err = posix_spawn_file_actions_adddup2(&actions, fd[1], STDOUT_FILENO)) &&
            !(err = posix_spawn_file_actions_addclose(&actions, fd[1])))) &&
          !(err = posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0)) &&
          !(err = posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0)))
        err = posix_spawn(&pid, program, &actions, &attributes, args, env);
      posix_spawnattr_destroy(&attributes);
    }
    posix_spawn_file_actions_destroy(&actions);
  }
#endif
  close(fd[1]);
  if (err) {
    close(fd[0]);
    errno = err;
    goto failed;
  }
  int status = 0;
  size_t used = 0;
  bool done = false, eof = false;

  struct timespec start, now;
  if (fcntl(fd[0], F_SETFL, O_NONBLOCK) < 0 || clock_gettime(CLOCK_MONOTONIC, &start))
    goto abort_probe;
  for (;;) {
    if (!eof) {
      ssize_t n = read(fd[0], out + used, 257 - used);
      if (n > 0)
        used += (size_t)n;
      if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
        goto abort_probe;
      eof = n == 0 || used == 257;
    }
    if (!done) {
      pid_t result = waitpid(pid, &status, WNOHANG);
      if (result < 0 && errno != EINTR) {
        done = errno == ECHILD;
        goto abort_probe;
      }
      done = result == pid;
    }
    if (done && eof)
      break;
    if (clock_gettime(CLOCK_MONOTONIC, &now))
      goto abort_probe;
    if (now.tv_sec - start.tv_sec > 2 || (now.tv_sec - start.tv_sec == 2 && now.tv_nsec >= start.tv_nsec)) {
      errno = ETIMEDOUT;
      goto abort_probe;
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
abort_probe:
  err = errno;
  close(fd[0]);
  if (!done || err == ETIMEDOUT)
    kill(-pid, SIGKILL);
  if (!done) {
    kill(pid, SIGKILL);
    pid_t result;
    do {
      result = waitpid(pid, NULL, 0);
    } while (result < 0 && errno == EINTR);
    if (result < 0 && errno != ECHILD)
      err = errno;
  }
  if (err == ETIMEDOUT) {
    snprintf(error, 256, "Node %s timed out", label);
    return false;
  }
  errno = err;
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
  char paths[19][PATH_MAX];
  size_t count;
} Candidates;

static void candidate(Candidates *c, const char *path) {
  if (c->count == sizeof(c->paths) / sizeof(c->paths[0]) || !regular(path, true))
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
#ifdef _WIN32
  DWORD len = SearchPathA(path, "node.exe", NULL, PATH_MAX, buf, NULL);
  if (len && len < PATH_MAX) candidate(c, buf);
#else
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
#endif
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
      if (c->count < 16 && join(sub, root, names[i]) && join(buf, sub, "bin/node"))
        candidate(c, buf);
      free(names[i]);
    }
  }
  return first;
}

static bool find_node(femu_node_location_t *node, bool worker) {
  *node = (femu_node_location_t){0};
  const char *env = getenv("FIREEMU_NODE");
  Candidates c = {0};
  bool first = false;
  if (env) {
    if (!absolute(env) || strlen(env) >= PATH_MAX || !regular(env, true)) {
      return false;
    }
    candidate(&c, env);
  } else
    first = discover(&c);
  size_t fallback = c.count;
  if (worker && !env) {
    candidate(&c, "/opt/homebrew/bin/node");
    candidate(&c, "/usr/local/bin/node");
    candidate(&c, "/usr/bin/node");
  }
  char (*errors)[256] = node->errors;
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
    strcpy(node->path, c.paths[i]);
    strcpy(node->version, version);
    node->source = env ? "FIREEMU_NODE" : i >= fallback ? "system" : first && !i ? "first node on PATH" : "VOLTA_HOME";
    return true;
  }
  node->failures = (unsigned)c.count;
  return false;
}

bool femu_find_node(femu_node_location_t *node) {
  return find_node(node, false);
}

bool femu_find_worker_node(femu_node_location_t *node) {
  return find_node(node, true);
}

static bool python_runtime(const char *runtime) {
  return strlen(runtime) == 9 && !strncmp(runtime, "python31", 8) && runtime[8] >= '0' && runtime[8] <= '4';
}

bool femu_functions_runtime_supported(const char *runtime) {
  return !runtime || !*runtime || python_runtime(runtime) ||
         (!strncmp(runtime, "nodejs", 6) && runtime[6] && !runtime[6 + strspn(runtime + 6, "0123456789")]);
}

bool femu_functions_python(const char *source, const char *runtime) {
  char path[PATH_MAX];
  bool declared = runtime && *runtime;
  bool python = declared && python_runtime(runtime);
  bool package = !declared && join(path, source, "package.json") && !access(path, F_OK);
  bool requirements = !declared && join(path, source, "requirements.txt") && !access(path, F_OK);
  return femu_fn_choose_python(declared, python, package, requirements);
}

bool femu_find_python_runner(char path[PATH_MAX], char *error, size_t cap) {
  snprintf(error, cap, "the bundled Python runner (runner-python/runner.py) was not found");
  const char *override = getenv("FIREEMU_RUNNER_PYTHON");
  if (override) {
    if (regular(override, false) && absolute_path(path, override)) return true;
    snprintf(error, cap, "FIREEMU_RUNNER_PYTHON names %s, which is not a readable file", override);
    return false;
  }
  char exe[PATH_MAX], dir[PATH_MAX];
#ifdef __APPLE__
  uint32_t size = sizeof exe;
  if (_NSGetExecutablePath(exe, &size)) return false;
#else
  ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
  if (n < 0) return false;
  exe[n] = 0;
#endif
  if (!realpath(exe, dir)) return false;
  for (int i = 0; i < 2; i++) {
    parent(dir);
    if (join(path, dir, "runner-python/runner.py") && regular(path, false)) return true;
  }
  if (!realpath(exe, dir)) return false;
  for (int i = 0; i < 8; ++i) {
    parent(dir);
    if (join(path, dir, "tools/runner-python/runner.py") && regular(path, false)) return true;
    if (!strcmp(dir, "/")) break;
  }
  return false;
}
