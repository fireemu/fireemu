#include "../tools/femu_config_show_filter.h"

static void test_config_lint_policy(void) {
  for (unsigned bits = 0; bits < 16; ++bits) {
    assert(femu_config_lint_refuse(bits & 1, bits & 2, bits & 4, bits & 8) ==
           ((bits & 3) == 3 || (bits & 12) == 12));
  }

  char dir[] = "/tmp/femu-config-show-XXXXXX";
  char cwd[PATH_MAX], build[PATH_MAX], out[8192], err[4096];
  CHECK(getcwd(cwd, sizeof(cwd)) && realpath("./build", build));
  CHECK(mkdtemp(dir) && chdir(dir) == 0 && symlink(build, "build") == 0);
  const char *args[] = {"femu_cli", "config", "show", "--explicit", "--json", NULL, NULL, NULL};
  CHECK(ci_run_cli(args, out, sizeof(out), err, sizeof(err)) == 0);
  CHECK(strcmp(out, "[]\n") == 0);

  FILE *file = fopen("firebase.json", "w");
  CHECK(file && fputs("{\"emulators\":{\"ui\":{\"port\":4012}}}", file) >= 0 && fclose(file) == 0);
  CHECK(ci_run_cli(args, out, sizeof(out), err, sizeof(err)) == 0);
  CHECK(strstr(out, "[\n  {\n    \"description\": ") == out);
  CHECK(!strstr(out, "\"key\": \"firebaseJson\"") && strstr(out, "\"value\": 4012"));
  file = fopen("fireemu.json", "w");
  CHECK(file && fputs("{\"schemaVersion\":1,\"daemon\":{\"uiPort\":4013}}", file) >= 0 && fclose(file) == 0);
  CHECK(ci_run_cli(args, out, sizeof(out), err, sizeof(err)) == 0);
  CHECK(strstr(out, "\"value\": 4013") && !strstr(out, "\"value\": 4012"));
  args[5] = "--firebase-json";
  CHECK(ci_run_cli(args, out, sizeof(out), err, sizeof(err)) == 2);
  args[6] = "firebase.json";
  CHECK(ci_run_cli(args, out, sizeof(out), err, sizeof(err)) == 0);
  CHECK(strstr(out, "explicit (--firebase-json)") && strstr(out, "\"value\": 4012") && !strstr(out, "\"value\": 4013"));
  CHECK(unlink("firebase.json") == 0 && unlink("fireemu.json") == 0 && unlink("build") == 0);
  CHECK(chdir(cwd) == 0 && rmdir(dir) == 0);
}
