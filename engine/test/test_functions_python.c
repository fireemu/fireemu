#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "femu_functions_discovery.h"
#include "femu_functions_python.h"
#include "femu_functions_pal.h"
#include "femu_firebase_json.h"
#include "femu_functions_control_test.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <time.h>

static void fixture_file(const char *path, const char *text) {
  FILE *file = fopen(path, "w");
  assert(file && fputs(text, file) >= 0 && fclose(file) == 0);
}

/* Run the probe until the script itself started (it leaves `done`): a launch that never reached the script, which
 * load can cause right after the script was rewritten, is retried; a probe that ran is never retried. */
static void probe_until_launched(const char *root, const char *runtime, const char *done, femu_python_env_t *env,
                                 char *error, size_t cap) {
  struct timespec start, now;
  assert(!clock_gettime(CLOCK_MONOTONIC, &start));
  while (true) {
    assert(!femu_python_preflight(root, runtime, env, error, cap));
    if (access(done, F_OK) == 0) break;
    assert(!clock_gettime(CLOCK_MONOTONIC, &now) && now.tv_sec - start.tv_sec < 30);
    nanosleep(&(struct timespec){.tv_sec = 0, .tv_nsec = 10000000L}, NULL);
  }
  assert(!unlink(done));
}

void test_functions_python(void) {
  char tmp[PATH_MAX], root[PATH_MAX], package[PATH_MAX], requirements[PATH_MAX];
  const char *base = getenv("TMPDIR");
  assert(snprintf(tmp, sizeof tmp, "%s/femu-python-XXXXXX", base && *base ? base : "/tmp") < PATH_MAX);
  assert(mkdtemp(tmp) && realpath(tmp, root));
  {
    static const char *const keys[] = {"PATH", "VOLTA_HOME", "FIREEMU_NODE", "FIREEMU_RUNNER_PYTHON"};
    char *saved[4];
    for (size_t i = 0; i < 4; i++) {
      const char *value = getenv(keys[i]);
      saved[i] = value ? strdup(value) : NULL;
      assert(!value || saved[i]);
    }
    char path[PATH_MAX], result[PATH_MAX], diagnostic[PATH_MAX + 120];
    assert(!setenv("FIREEMU_RUNNER_PYTHON", root, 1));
    assert(!femu_find_python_runner(result, diagnostic, sizeof diagnostic));
    assert(strstr(diagnostic, root) && strstr(diagnostic, "not a readable file"));
    assert((size_t)snprintf(path, sizeof path, "%s/runner.py", root) < sizeof path);
    fixture_file(path, "");
    assert(!setenv("FIREEMU_RUNNER_PYTHON", path, 1));
    assert(femu_find_python_runner(result, diagnostic, sizeof diagnostic));
    assert(!strcmp(path, result) && !unlink(path));

    /* Create the later version first. Selection follows the sorted directory names. */
    static const char *const dirs[] = {"tools", "tools/image", "tools/image/node", "tools/image/node/22",
                                       "tools/image/node/22/bin", "tools/image/node/20", "tools/image/node/20/bin"};
    for (size_t i = 0; i < sizeof dirs / sizeof dirs[0]; i++) {
      assert((size_t)snprintf(path, sizeof path, "%s/%s", root, dirs[i]) < sizeof path);
      assert(!mkdir(path, 0700));
    }
    char scripts[2][PATH_MAX];
    for (size_t i = 0; i < 2; i++) {
      assert((size_t)snprintf(scripts[i], sizeof scripts[i], "%s/%s/node", root, dirs[4U + 2U * i]) < sizeof scripts[i]);
      fixture_file(scripts[i], "#!/bin/sh\nif [ \"$1\" = --version ]; then echo v20.0.0; else echo false; fi\n");
      assert(!chmod(scripts[i], 0700));
    }
    assert(!setenv("PATH", root, 1) && !setenv("VOLTA_HOME", root, 1) && !unsetenv("FIREEMU_NODE"));
    femu_node_location_t found;
    assert(femu_find_node(&found) && !strcmp(found.path, scripts[1]));
    /* A worker starts on the first Node: a program of that name as it is, a shim once it tells a version. */
    assert(femu_first_worker_node(result) && !strcmp(result, scripts[1]));
    char node[PATH_MAX], other[PATH_MAX];
    assert((size_t)snprintf(node, sizeof node, "%s/node", root) < sizeof node);
    assert((size_t)snprintf(other, sizeof other, "%s/version-manager", root) < sizeof other);
    static const struct { const char *text; bool link, taken; } firsts[] = {
        {"\177ELF, which nothing runs to find out", false, true}, /* itself, run or not */
        {"\177ELF", true, false},                                /* a link to a shim, which does not run */
        {"#!/bin/sh\nexit 126\n", false, false},                /* a script, which fails */
        {"#!/bin/sh\necho 22\n", false, false},                 /* no version */
        {"#!/bin/sh\n[ $# = 1 ] && echo v22.1.0\n", false, true}, /* a shim that works, asked once */
        {"#", false, false}};                                     /* too short for a program */
    for (size_t i = 0; i < sizeof firsts / sizeof firsts[0]; i++) {
      fixture_file(firsts[i].link ? other : node, firsts[i].text);
      assert(!chmod(firsts[i].link ? other : node, 0700));
      assert(!firsts[i].link || !symlink(other, node));
      assert(femu_first_worker_node(result) && !strcmp(result, firsts[i].taken ? node : scripts[1]));
      /* The full search runs each of them, and takes none. */
      assert(femu_find_worker_node(&found) && !strcmp(found.path, scripts[1]));
      assert(!unlink(node) && (!firsts[i].link || !unlink(other)));
    }
    assert(!setenv("FIREEMU_NODE", "relative/node", 1) && !femu_first_worker_node(result));
    assert(!setenv("FIREEMU_NODE", scripts[0], 1) && femu_first_worker_node(result) && !strcmp(result, scripts[0]));
    assert(!unsetenv("FIREEMU_NODE"));
    assert(!strcmp(found.source, "VOLTA_HOME") && !strcmp(found.version, "20.0.0"));
    for (size_t i = 0; i < 4; i++) {
      assert(!(saved[i] ? setenv(keys[i], saved[i], 1) : unsetenv(keys[i])));
      free(saved[i]);
    }
    assert(!unlink(scripts[0]) && !unlink(scripts[1]));
    for (size_t i = sizeof dirs / sizeof dirs[0]; i > 0U; i--) {
      assert((size_t)snprintf(path, sizeof path, "%s/%s", root, dirs[i - 1U]) < sizeof path);
      assert(!rmdir(path));
    }
  }
  assert((size_t)snprintf(package, sizeof package, "%s/package.json", root) < sizeof package);
  assert((size_t)snprintf(requirements, sizeof requirements, "%s/requirements.txt", root) < sizeof requirements);
  FILE *table = fopen("verification/pict/functions-python.tsv", "r");
  char row[128], runtime[24];
  assert(table && fgets(row, sizeof row, table));
  unsigned count = 0;
  while (fgets(row, sizeof row, table)) {
    int pkg, req;
    assert(sscanf(row, "%23s%d%d", runtime, &pkg, &req) == 3);
    if (pkg) fixture_file(package, "{}");
    if (req) fixture_file(requirements, "");
    bool automatic = !strcmp(runtime, "auto");
    static femu_firebase_json_t config;
    char json[256], diagnostic[512];
    snprintf(json, sizeof json, "{\"functions\":{\"source\":\"functions\",\"runtime\":\"%s\"}}", runtime);
    bool supported = !strcmp(runtime, "nodejs20") || (!strncmp(runtime, "python31", 8) && runtime[8] <= '5');
    if (!automatic) {
      assert(femu_firebase_json_parse(femu_slice_from_cstr(json), "firebase.json", root, &config, NULL, NULL,
                                      diagnostic, sizeof diagnostic));
      assert(!strcmp(config.functions_runtime, runtime));
      assert(femu_functions_runtime_supported(config.functions_runtime) == supported);
    }
    assert(femu_functions_python(root, automatic ? NULL : runtime) ==
           (automatic ? !pkg && req : supported && !strncmp(runtime, "python", 6)));
    if (pkg) assert(!unlink(package));
    if (req) assert(!unlink(requirements));
    ++count;
  }
  assert(count >= 5 && !fclose(table));
  assert(femu_functions_python(root, "python315"));
  assert(!femu_functions_python(root, "python309"));
  assert(!femu_functions_python(root, "python316"));
  assert(!femu_functions_python(root, "python31/"));
  const char *hello[] = {
      "{\"type\":\"hello\",\"clock\":{\"version\":1,\"date\":true,\"timers\":false},\"httpPort\":6001,\"manifest\":{\"functions\":[]}}",
      "{\"type\":\"hello\",\"clock\":{\"version\":1,\"date\":true,\"timers\":false},\"httpPort\":6002,\"manifest\":{\"functions\":[{\"name\":\"extra\",\"trigger\":{\"type\":\"http\"}}]}}",
      "{\"type\":\"hello\",\"clock\":{\"version\":1,\"date\":true,\"timers\":false},\"httpPort\":6003,\"manifest\":{\"functions\":[]}}"};
  femu_fn_test_python_state_t states[8];
  assert(!femu_fn_test_python_hellos(hello, 1, true, false, states));
  const char *activated = "{\"type\":\"python:activated\",\"generation\":1,\"ok\":true}";
  const char *frames[] = {hello[0], activated, hello[1], hello[2],
                          "{\"type\":\"python:activated\",\"generation\":2,\"ok\":false}", hello[2],
                          activated, "{\"type\":\"python:activated\",\"generation\":2,\"ok\":true}"};
  assert(femu_fn_test_python_hellos(frames, 8, false, false, states));
  assert(states[0].port == 0 && states[7].port == 6003);
  for (unsigned i = 1; i < 7; ++i) assert(states[i].port == 6001);
  assert(!states[1].local_jwks);
  const char *clocks[] = {hello[0], activated,
                          "{\"type\":\"clock:ack\",\"invocationId\":\"clk-0\",\"ok\":true}",
                          "{\"type\":\"clock:ack\",\"invocationId\":\"clk-1\",\"ok\":false}",
                          "{\"type\":\"clock:ack\",\"invocationId\":\"clk-1\",\"ok\":true}"};
  assert(femu_fn_test_python_hellos(clocks, 5, false, false, states));
  assert(!states[2].clock_ack);
  assert(states[3].clock_ack && !states[3].clock_ok);
  assert(states[4].clock_ack && states[4].clock_ok);
  const char *isolated[] = {
      "{\"type\":\"hello\",\"clock\":{\"version\":1,\"date\":true,\"timers\":false},\"httpPort\":6002,"
      "\"localJwks\":true,\"ports\":{\"a\":6001,\"b\":6002},\"manifest\":{\"functions\":["
      "{\"name\":\"a\",\"trigger\":{\"type\":\"http\",\"callable\":true}},"
      "{\"name\":\"b\",\"trigger\":{\"type\":\"http\"}}]}}",
      activated,
      "{\"type\":\"worker:state\",\"name\":\"a\",\"alive\":false}",
      "{\"type\":\"worker:state\",\"name\":\"a\",\"alive\":true,\"httpPort\":6003}"};
  assert(femu_fn_test_python_hellos(isolated, 4, false, true, states));
  assert(states[1].local_jwks && states[1].first == 6001 && states[1].second == 6002);
  assert(states[2].first == 0 && states[2].second == 6002);
  assert(states[3].first == 6003 && states[3].second == 6002);
  assert(femu_python_clock_supported(true, true, true, true, true));
  assert(!femu_python_clock_supported(false, true, false, false, false));
  assert(femu_python_clock_supported(true, false, true, true, false));
  assert(!femu_python_clock_supported(true, true, true, true, false));
  assert(!femu_python_clock_supported(true, false, false, true, false));
  assert(!femu_python_clock_supported(true, false, true, false, false));
  assert(femu_python_clock_supported(false, false, false, false, false));
  femu_python_env_t env;
  char error[4096], bin[PATH_MAX], script[PATH_MAX], link[PATH_MAX];
  assert(!femu_python_preflight(root, "python312", &env, error, sizeof error));
  assert(strstr(error, "python3.12 -m venv venv") && strstr(error, ".venv"));
  assert((size_t)snprintf(bin, sizeof bin, "%s/bin", env.venv) < sizeof bin);
  assert((size_t)snprintf(script, sizeof script, "%s/probe", root) < sizeof script);
  strcpy(link, env.interpreter);
  assert(!mkdir(env.venv, 0700) && !mkdir(bin, 0700));
  assert(!symlink("../../probe", link));
  assert(!femu_python_preflight(root, NULL, &env, error, sizeof error));
  assert(strstr(error, "Missing virtual environment"));
  fixture_file(script, "#!/no/such/python\n");
  assert(!chmod(script, 0600));
  assert(!femu_python_preflight(root, NULL, &env, error, sizeof error));
  assert(strstr(error, "Permission denied (os error 13)"));
  assert(!chmod(script, 0700));
  assert(!femu_python_preflight(root, NULL, &env, error, sizeof error));
  assert(strstr(error, "No such file or directory (os error 2)"));
  fixture_file(script, "#!/bin/sh\necho 3.11; echo missing >&2; : > probe.done; exit 1\n");
  assert(!chmod(script, 0700));
  char done[PATH_MAX];
  assert((size_t)snprintf(done, sizeof done, "%s/probe.done", root) < sizeof done);
  for (int declared = 1; declared >= 0; --declared) {
    probe_until_launched(root, declared ? "python312" : NULL, done, &env, error, sizeof error);
    assert(strstr(error, declared ? "runs Python 3.11" : "requirements.txt'? (missing)"));
  }
  fixture_file(script, "#!/bin/sh\n[ \"$1 $2 $3\" = '-I -B -c' ] && [ -d \"$CLOUDSDK_CONFIG\" ] || exit 1\nprintf '3.12\\n1.0\\n2.0\\n'\n");
  assert(femu_python_preflight(root, "python312", &env, error, sizeof error));
  assert(!strcmp(env.sdk, "1.0") && !strcmp(env.admin, "2.0"));
  char hidden[PATH_MAX];
  assert((size_t)snprintf(hidden, sizeof hidden, "%s/.venv", root) < sizeof hidden);
  assert(!rename(env.venv, hidden));
  assert(femu_python_preflight(root, "python312", &env, error, sizeof error));
  assert(!strcmp(env.venv, hidden) && strstr(env.interpreter, "/.venv/bin/python"));
  assert(!femu_python_preflight(root, "python311", &env, error, sizeof error));
  assert(strstr(error, "python3.11 -m venv .venv"));
  char visible[PATH_MAX];
  assert((size_t)snprintf(visible, sizeof visible, "%s/venv", root) < sizeof visible);
  assert(!rename(hidden, visible) && !symlink("venv", hidden));
  assert(femu_python_preflight(root, "python312", &env, error, sizeof error));
  assert(!strcmp(env.venv, visible) && !unlink(hidden));
  char *argv[7];
  femu_python_argv(&env, "runner.py", root, argv);
  assert(!strcmp(argv[0], link) && !strcmp(argv[1], "runner.py") && !strcmp(argv[2], "--source"));
  assert(argv[3] == root && !strcmp(argv[4], "--codebase") && !strcmp(argv[5], "default") && !argv[6]);
  /* Output past the 64 KiB capture limit stops the interpreter (SIGXFSZ), which reads as a failed SDK probe: on
   * standard output with no detail, on standard error with the last line kept (cut wherever the limit fell). */
  char expected[PATH_MAX + 160];
  snprintf(expected, sizeof expected,
           "Failed to find location of Firebase Functions SDK. Did you forget to run '. \"%s/venv/bin/activate\" && "
           "python3.12 -m pip install -r requirements.txt'?",
           root);
  fixture_file(script, "#!/bin/sh\nprintf '3.12\\n1.0\\n'\n: > probe.done\nexec yes output\n");
  probe_until_launched(root, "python312", done, &env, error, sizeof error);
  assert(!strcmp(error, expected));
  fixture_file(script, "#!/bin/sh\nprintf '3.12\\n1.0\\n'\n: > probe.done\nexec yes diagnostic >&2\n");
  probe_until_launched(root, "python312", done, &env, error, sizeof error);
  size_t prefix = strlen(expected), total = strlen(error);
  assert(!strncmp(error, expected, prefix) && !strncmp(error + prefix, " (d", 3) && error[total - 1] == ')');
  assert(!strncmp(error + prefix + 2, "diagnostic", total - prefix - 3));
  assert(!unlink(script) && !unlink(link) && !rmdir(bin) && !rmdir(env.venv) && !rmdir(root));
}
