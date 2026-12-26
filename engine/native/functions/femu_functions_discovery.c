#include "femu_fn_core_paths.h"
#include "femu_fn_core_rules.h"
#include "femu_fn_core_bytes.h"
#include "femu_fn_node_start.h"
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

#ifdef _WIN32
#define FEMU_DISCOVERY_WINDOWS true
#else
#define FEMU_DISCOVERY_WINDOWS false
#endif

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
  if (femu_fn_path_absolute((const uint8_t *)program, strlen(program), FEMU_DISCOVERY_WINDOWS)) return join(path, PATH_MAX, "", 0U, program, strlen(program)) && regular(path, true);
  if (strpbrk(program, "/\\")) return join(path, PATH_MAX, functions_dir, strlen(functions_dir), program, strlen(program)) && regular(path, true);
  DWORD n = SearchPathA(getenv("PATH"), program, ".exe", PATH_MAX, path, NULL);
  return n && n < PATH_MAX && regular(path, true);
#else
  if (strchr(program, '/')) {
    const char *base = femu_fn_path_absolute((const uint8_t *)program, strlen(program), false) ? "" : functions_dir;
    return join(path, PATH_MAX, base, strlen(base), program, strlen(program)) && regular(path, true);
  }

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

static bool absolute_path(char *out, const char *path) {
  size_t len = strlen(path);
  if (femu_fn_path_absolute((const uint8_t *)path, len, FEMU_DISCOVERY_WINDOWS))
    return join(out, PATH_MAX, "", 0U, path, len);
  char cwd[PATH_MAX];
  path += femu_fn_relative_start((const uint8_t *)path, len);
  return getcwd(cwd, sizeof cwd) && join(out, PATH_MAX, cwd, strlen(cwd), path, strlen(path));
}

void femu_find_runner(femu_runner_location_t *r, bool supervised) {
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
    r->native = !strcmp(r->path + femu_fn_base_name((const uint8_t *)r->path, strlen(r->path)), "femu_runner.mjs");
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
  dir[femu_fn_parent_cut((const uint8_t *)dir, strlen(dir))] = 0;
  for (int i = 0; i < 2; i++) {
    if (!join(r->beside[i], PATH_MAX, dir, strlen(dir), "runner-node/index.mjs", strlen("runner-node/index.mjs")))
      r->beside[i][0] = 0;
    if (!env && !supervised && regular(r->beside[i], false)) {
      strcpy(r->path, r->beside[i]);
      r->source = "bundled beside the binary";
      return;
    }
    char native_beside[PATH_MAX];
    if (!env && join(native_beside, PATH_MAX, dir, strlen(dir), "runner-node/femu_runner.mjs", strlen("runner-node/femu_runner.mjs")) &&
        regular(native_beside, false)) {
      strcpy(r->path, native_beside);
      r->source = "bundled beside the binary";
      r->native = true;
      return;
    }
    dir[femu_fn_parent_cut((const uint8_t *)dir, strlen(dir))] = 0;
  }
  if (!realpath(exe, dir))
    return;
  char native_fallback[PATH_MAX];
  native_fallback[0] = 0;
  for (int i = 0; i < 8; i++) {
    dir[femu_fn_parent_cut((const uint8_t *)dir, strlen(dir))] = 0;
    /* A runner is trusted only in a Fireemu checkout. A parent directory that merely holds the runner path is not one. */
    char marker[PATH_MAX];
    bool checkout = join(marker, PATH_MAX, dir, strlen(dir), "engine/Makefile", strlen("engine/Makefile")) && regular(marker, false) &&
        join(marker, PATH_MAX, dir, strlen(dir), "spec/config/fireemu.schema.json", strlen("spec/config/fireemu.schema.json")) && regular(marker, false);
    if (checkout && !supervised &&
        join(r->path, PATH_MAX, dir, strlen(dir), "tools/runner-node/index.mjs", strlen("tools/runner-node/index.mjs")) && regular(r->path, false)) {
      r->workspace = true;
      if (!env)
        r->source = "workspace source tree";
      return;
    }
    const char *native = checkout ? "engine/tools/runner-node/femu_runner.mjs" : "tools/runner-node/femu_runner.mjs";
    char cand[PATH_MAX];
    if (join(cand, PATH_MAX, dir, strlen(dir), native, strlen(native)) && regular(cand, false)) {
      if (supervised || !checkout) {
        strcpy(r->path, cand);
        r->workspace = true;
        if (!env)
          r->source = "workspace source tree";
        r->native = true;
        return;
      }
      if (!native_fallback[0])
        strcpy(native_fallback, cand);
    }
    if (!strcmp(dir, "/"))
      break;
  }
  if (native_fallback[0]) {
    strcpy(r->path, native_fallback);
    r->workspace = true;
    if (!env)
      r->source = "workspace source tree";
    r->native = true;
    return;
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
#ifdef _WIN32
  /* Windows V8/libuv aborts (exit 134) without SystemRoot/WINDIR; keep NODE_OPTIONS stripped. */
  char env_buf[3][PATH_MAX + 32];
  char *env[4];
  size_t env_n = 0;
  static const char *const win_keys[3] = {"SystemRoot", "WINDIR", "SYSTEMDRIVE"};
  for (size_t k = 0; k < 3; k++) {
    const char *v = getenv(win_keys[k]);
    if (v && v[0]) {
      int n = snprintf(env_buf[env_n], sizeof(env_buf[env_n]), "%s=%s", win_keys[k], v);
      if (n > 0 && (size_t)n < sizeof(env_buf[env_n])) {
        env[env_n] = env_buf[env_n];
        env_n++;
      }
    }
  }
  env[env_n] = NULL;
  pid = femu_win_spawn(program, args, env, NULL, -1, fd[1], -1);
  int err = pid < 0 ? errno : 0;
#else
  char *const env[] = {NULL};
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
    if (femu_fn_probe_timed_out(start.tv_sec, start.tv_nsec, now.tv_sec, now.tv_nsec, 2)) {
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

typedef struct {
  char paths[19][PATH_MAX];
  size_t count;
} Candidates;

static void candidate(Candidates *c, const char *path) {
  if (c->count == sizeof(c->paths) / sizeof(c->paths[0]) || !regular(path, true))
    return;
  char real[PATH_MAX], other[PATH_MAX];
  bool resolved = realpath(path, real) != NULL;
  for (size_t i = 0; resolved && i < c->count; i++)
    if (realpath(c->paths[i], other) && !strcmp(real, other))
      return;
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
      if (!femu_fn_path_absolute((const uint8_t *)d, strlen(d), false))
        continue;
      if (++count > 64)
        break;
      if (join(buf, PATH_MAX, d, strlen(d), "node", strlen("node")))
        candidate(c, buf);
    }
    free(copy);
  }
#endif
  bool first = c->count > 0;
  if (home && femu_fn_path_absolute((const uint8_t *)home, strlen(home), false) && join(root, PATH_MAX, home, strlen(home), "tools/image/node", strlen("tools/image/node"))) {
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
      if (c->count < 16 && join(sub, PATH_MAX, root, strlen(root), names[i], strlen(names[i])) && join(buf, PATH_MAX, sub, strlen(sub), "bin/node", strlen("bin/node")))
        candidate(c, buf);
      free(names[i]);
    }
  }
  return first;
}

/* The programs to try, in order. `*fallback` is where the system's own begin. False when FIREEMU_NODE names no program. */
static bool collect(Candidates *c, const char *env, bool worker, bool *first, size_t *fallback) {
  *first = false;
  if (env) {
    if (!femu_fn_path_absolute((const uint8_t *)env, strlen(env), FEMU_DISCOVERY_WINDOWS) || strlen(env) >= PATH_MAX || !regular(env, true)) {
      return false;
    }
    candidate(c, env);
  } else
    *first = discover(c);
  *fallback = c->count;
  if (worker && !env) {
    candidate(c, "/opt/homebrew/bin/node");
    candidate(c, "/usr/local/bin/node");
    candidate(c, "/usr/bin/node");
  }
  return true;
}

static bool node_version(const char *path, char version[258], char error[256]) {
  char out[258];
  if (!probe(path, false, out, error)) return false;
  char *start = out + trim_line((uint8_t *)out, strlen(out)).start;
  if (*start == 'v') start++;
  if (!femu_fn_version_ok((const uint8_t *)start, strlen(start))) {
    strcpy(error, "Node --version returned an unrecognised version");
    return false;
  }
  strcpy(version, start);
  return true;
}

static bool find_node(femu_node_location_t *node, bool worker) {
  *node = (femu_node_location_t){0};
  const char *env = getenv("FIREEMU_NODE");
  Candidates c = {0};
  bool first;
  size_t fallback;
  if (!collect(&c, env, worker, &first, &fallback)) return false;
  char (*errors)[256] = node->errors;
  for (size_t i = 0; i < c.count; i++) {
    char version[258], feature[258];
    if (!node_version(c.paths[i], version, errors[i]))
      continue;
    if (!probe(c.paths[i], true, feature, errors[i]))
      continue;
    char *flag = feature + trim_line((uint8_t *)feature, strlen(feature)).start;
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

/* Whether the file is Node itself, which a worker can start without a check. Version managers copy their shims to
 * node.exe on Windows, so nothing is taken for Node there. */
static bool node_direct(const char *path) {
  char real[PATH_MAX], head[2];
  if (FEMU_DISCOVERY_WINDOWS || !realpath(path, real)) return false;
  FILE *file = fopen(real, "rb");
  if (!file) return false;
  bool read = fread(head, 1U, sizeof head, file) == sizeof head;
  fclose(file);
  size_t len = strlen(real), base = femu_fn_base_name((const uint8_t *)real, len);
  return read && femu_fn_rt_node_direct((const uint8_t *)real + base, len - base, head[0] == '#' && head[1] == '!');
}

bool femu_first_worker_node(char path[PATH_MAX]) {
  Candidates c = {0};
  bool first;
  size_t fallback;
  if (!collect(&c, getenv("FIREEMU_NODE"), true, &first, &fallback)) return false;
  for (size_t i = 0; i < c.count; i++) {
    char version[258], error[256];
    if (!node_direct(c.paths[i]) && !node_version(c.paths[i], version, error)) continue;
    strcpy(path, c.paths[i]);
    return true;
  }
  return false;
}

bool femu_functions_runtime_supported(const char *runtime) {
  if (!runtime || !*runtime) return true;
  size_t len = strlen(runtime);
  return femu_fn_python_runtime((const uint8_t *)runtime, len) || femu_fn_node_runtime((const uint8_t *)runtime, len);
}

bool femu_functions_python(const char *source, const char *runtime) {
  char path[PATH_MAX];
  bool declared = runtime && *runtime;
  bool python = declared && femu_fn_python_runtime((const uint8_t *)runtime, strlen(runtime));
  bool package = !declared && join(path, PATH_MAX, source, strlen(source), "package.json", strlen("package.json")) && !access(path, F_OK);
  bool requirements = !declared && join(path, PATH_MAX, source, strlen(source), "requirements.txt", strlen("requirements.txt")) && !access(path, F_OK);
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
    dir[femu_fn_parent_cut((const uint8_t *)dir, strlen(dir))] = 0;
    if (join(path, PATH_MAX, dir, strlen(dir), "runner-python/runner.py", strlen("runner-python/runner.py")) && regular(path, false)) return true;
  }
  if (!realpath(exe, dir)) return false;
  for (int i = 0; i < 8; ++i) {
    dir[femu_fn_parent_cut((const uint8_t *)dir, strlen(dir))] = 0;
    if (join(path, PATH_MAX, dir, strlen(dir), "engine/tools/runner-python/runner.py", strlen("engine/tools/runner-python/runner.py")) && regular(path, false)) return true;
    if (join(path, PATH_MAX, dir, strlen(dir), "tools/runner-python/runner.py", strlen("tools/runner-python/runner.py")) && regular(path, false)) return true;
    if (!strcmp(dir, "/")) break;
  }
  return false;
}
