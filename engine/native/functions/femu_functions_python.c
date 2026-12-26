#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "femu_dx.h"
#include "femu_fn_core_paths.h"
#include "femu_fn_core_rules.h"
#include "femu_process_group.h"
#include "femu_functions_python.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#ifndef _WIN32
#include <sys/resource.h>
#include <sys/wait.h>
#endif
#include <time.h>
#include <unistd.h>

static const char probe[] =
    "import sys\n"
    "print('%d.%d' % sys.version_info[:2])\n"
    "sys.stdout.flush()\n"
    "import firebase_functions, functions_framework\n"
    "from importlib.metadata import version, PackageNotFoundError\n"
    "print(version('firebase-functions'))\n"
    "try:\n"
    "    print(version('firebase-admin'))\n"
    "except PackageNotFoundError:\n"
    "    print('')\n";

void femu_python_argv(femu_python_env_t *env, char *script, char *source, char *argv[7]) {
  argv[0] = env->interpreter;
  argv[1] = script;
  argv[2] = "--source";
  argv[3] = source;
  argv[4] = "--codebase";
  argv[5] = "default";
  argv[6] = NULL;
}

/* The line without surrounding white space (in place). */
static bool run_probe(const char *source, const char *python, const char *display, FILE *out, FILE *err, int *status,
                      char *error, size_t cap) {
  char sandbox[PATH_MAX] = "/tmp/fireemu-py-probe-XXXXXX";
#ifdef _WIN32
  if (!femu_win_temp(sandbox, sizeof(sandbox))) {
#else
  if (!mkdtemp(sandbox)) {
#endif
    snprintf(error, cap, "cannot create probe credential sandbox: %s", strerror(errno));
    return false;
  }
  char cloud[PATH_MAX + 64], credentials[PATH_MAX + 64];
  snprintf(cloud, sizeof cloud, "CLOUDSDK_CONFIG=%s/gcloud-empty", sandbox);
  snprintf(credentials, sizeof credentials, "GOOGLE_APPLICATION_CREDENTIALS=%s/no-credentials.json", sandbox);
  char *directory = strchr(cloud, '=') + 1;
  static const char *const keys[] = {"PATH", "HOME", "USER", "SHELL", "LANG", "LC_ALL", "LC_CTYPE",
                                     "TZ", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT", "SYSTEMDRIVE", "COMSPEC",
                                     "NODE_PATH", "NODE_EXTRA_CA_CERTS", "NVM_DIR", "NVM_BIN"};
  char *env[sizeof keys / sizeof *keys + 4] = {cloud, credentials, "PYTHONDONTWRITEBYTECODE=1"};
  size_t count = 3;
  bool ok = false;
  int failure[2] = {-1, -1};
  int input = open("/dev/null", O_RDONLY);
  if (input < 0 || mkdir(directory, 0700) || pipe(failure) || fcntl(failure[1], F_SETFD, FD_CLOEXEC) < 0) goto done;
  for (size_t i = 0; i < sizeof keys / sizeof *keys; ++i) {
    const char *value = getenv(keys[i]);
    if (!value) continue;
    if (asprintf(&env[count], "%s=%s", keys[i], value) < 0) goto done;
    ++count;
  }
  int output = fileno(out), diagnostic = fileno(err);
#ifdef _WIN32
  char *args[] = {(char *)python, "-I", "-B", "-c", (char *)probe, NULL};
  pid_t child = femu_win_spawn(python, args, env, source, input, output, diagnostic);
  if (child < 0) goto done;
  ULONGLONG start = GetTickCount64();
  while (femu_fn_probe_within(GetTickCount64() - start, _filelengthi64(output), _filelengthi64(diagnostic))) {
    if (waitpid(child, status, WNOHANG) == child) { ok = true; goto done; }
    Sleep(10);
  }
  kill(-child, SIGKILL);
  waitpid(child, status, 0);
  snprintf(error, cap, "interpreter probe exceeded time or output limit");
#else
  long max_fd = sysconf(_SC_OPEN_MAX);
  struct timespec start, now;
  clock_gettime(CLOCK_MONOTONIC, &start);
  pid_t child = fork();
  if (child < 0) goto done;
  if (!child) {
    const struct rlimit limit = {65536, 65536};
    if (femu_process_group_lead(0) || setrlimit(RLIMIT_FSIZE, &limit)) _exit(126);
    if (dup2(input, 0) < 0 || dup2(output, 1) < 0 || dup2(diagnostic, 2) < 0 || chdir(source)) _exit(126);
    for (int fd = 3; fd < max_fd; ++fd)
      if (fd != failure[1]) close(fd);
    char *args[] = {(char *)python, "-I", "-B", "-c", (char *)probe, NULL};
    execve(python, args, env);
    int code = errno;
    ssize_t written = write(failure[1], &code, sizeof code);
    (void)written;
    _exit(127);
  }
  close(failure[1]);
  failure[1] = -1;
  (void)femu_process_group_lead(child);
  for (;;) {
    siginfo_t info = {0};
    int rc = waitid(P_PID, child, &info, WEXITED | WNOHANG | WNOWAIT);
    if (rc == 0 && info.si_pid == child) {
      /* The interpreter can exit while a descendant still holds the capture files. */
      kill(-child, SIGKILL);
      pid_t reaped;
      do {
        reaped = waitpid(child, status, 0);
      } while (reaped < 0 && errno == EINTR);
      if (reaped != child) break;
      int code;
      if (read(failure[0], &code, sizeof code) == sizeof code)
        snprintf(error, cap, "cannot run %s: %s (os error %d)", display, strerror(code), code);
      else ok = true;
      break;
    }
    if (rc < 0 && errno != EINTR) break;
    clock_gettime(CLOCK_MONOTONIC, &now);
    if (femu_fn_probe_timed_out(start.tv_sec, start.tv_nsec, now.tv_sec, now.tv_nsec, 30)) {
      kill(-child, SIGKILL);
      while (waitpid(child, status, 0) < 0 && errno == EINTR) {}
      snprintf(error, cap, "the interpreter %s did not answer within 30 seconds", display);
      break;
    }
    nanosleep(&(struct timespec){0, 10000000}, NULL);
  }
#endif
done:
  if (!ok && !*error) snprintf(error, cap, "cannot run %s: %s (os error %d)", display, strerror(errno), errno);
  if (input >= 0) close(input);
  if (failure[0] >= 0) close(failure[0]);
  if (failure[1] >= 0) close(failure[1]);
  for (size_t i = 3; i < count; ++i) free(env[i]);
  rmdir(directory);
  rmdir(sandbox);
  return ok;
}

#ifdef _WIN32
#define FEMU_VENV_PYTHON "/Scripts/python.exe"
#else
#define FEMU_VENV_PYTHON "/bin/python"
#endif

bool femu_python_preflight(const char *source, const char *runtime, femu_python_env_t *env, char *error, size_t cap) {
  if (!error || !cap) return false;
  *error = 0;
  *env = (femu_python_env_t){0};
  bool declared = runtime && femu_fn_starts_with((const uint8_t *)runtime, strlen(runtime), (const uint8_t *)"python3", 7);
  char bin[32];
  snprintf(bin, sizeof bin, "python3%s%s", declared ? "." : "", declared ? runtime + 7 : "");
  struct stat st;
  const char *suffix = "/venv";
  bool conventional = snprintf(env->interpreter, PATH_MAX, "%s/venv" FEMU_VENV_PYTHON, source) < PATH_MAX &&
                      !stat(env->interpreter, &st) && S_ISREG(st.st_mode);
  char hidden[PATH_MAX];
  bool fallback = !conventional && snprintf(hidden, PATH_MAX, "%s/.venv" FEMU_VENV_PYTHON, source) < PATH_MAX &&
                  !stat(hidden, &st) && S_ISREG(st.st_mode);
  if (femu_dx_hidden_venv(conventional, fallback)) {
    suffix = "/.venv";
    strcpy(env->interpreter, hidden);
  }
  if (snprintf(env->venv, PATH_MAX, "%s%s", source, suffix) >= PATH_MAX || (!conventional && !fallback)) {
    snprintf(error, cap, "Failed to find location of Firebase Functions SDK: Missing virtual environment in venv or .venv. Did you forget to run '%s -m venv venv'?", bin);
    return false;
  }
#ifndef _WIN32
  if (access(env->interpreter, X_OK)) {
    snprintf(error, cap, "cannot run %s: %s (os error %d)", env->interpreter, strerror(errno), errno);
    return false;
  }
#endif
  char absolute[PATH_MAX], executable[PATH_MAX];
  if (!realpath(source, absolute) || snprintf(executable, PATH_MAX, "%s%s" FEMU_VENV_PYTHON, absolute, suffix) >= PATH_MAX) {
    snprintf(error, cap, "cannot resolve %s", source);
    return false;
  }
  FILE *out = tmpfile(), *err = tmpfile();
  int status = 0;
  bool ok = false;
  if (!out || !err) {
    snprintf(error, cap, "cannot run %s: %s", env->interpreter, strerror(errno));
    goto done;
  }
  if (!run_probe(source, executable, env->interpreter, out, err, &status, error, cap)) goto done;
  rewind(out);
  char *fields[] = {env->version, env->sdk, env->admin};
  char line[2048], detail[2052] = "";
  for (size_t i = 0; i < 3 && fgets(line, sizeof line, out); ++i)
    snprintf(fields[i], sizeof env->version, "%.*s", (int)(sizeof env->version - 1U),
             line + trim_line((uint8_t *)line, strlen(line)).start);
  if (declared && *env->version && strcmp(env->version, bin + 6)) {
    snprintf(error, cap, "the virtual environment %s runs Python %s, but the runtime %s needs Python %s. Recreate it with '%s -m venv %s' and install the requirements again",
             env->venv, env->version, runtime, bin + 6, bin, suffix + 1);
  } else if (!WIFEXITED(status) || WEXITSTATUS(status) || !*env->version || !*env->sdk) {
    rewind(err);
    while (fgets(line, sizeof line, err)) {
      char *s = line + trim_line((uint8_t *)line, strlen(line)).start;
      if (*s) snprintf(detail, sizeof detail, " (%s)", s);
    }
    snprintf(error, cap, "Failed to find location of Firebase Functions SDK. Did you forget to run '. \"%s/bin/activate\" && %s -m pip install -r requirements.txt'?%s",
             env->venv, bin, detail);
  } else {
    if (fallback) fprintf(stderr, "note: Using .venv locally. firebase deploy expects venv.\n");
    strcpy(env->interpreter, executable);
    /* The longer executable path already fit in PATH_MAX. */
    size_t len = strlen(absolute);
    memcpy(env->venv, absolute, len);
    strcpy(env->venv + len, suffix);
    ok = true;
  }
done:
  if (out) fclose(out);
  if (err) fclose(err);
  return ok;
}
