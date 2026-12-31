#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "femu_process_group.h"
#include "femu_hosting_config.h"
#include "femu_cli_exec.h"
#include "femu_cli_startup.h"
#include "femu_cli_config_scan.h"
#include "femu_cli_boundary_rules.h"
#include "femu_cli_discovery.h"
#include "femu_cli_exec_service_rules.h"
#include "femu_cli_exec_plan_rules.h"
#include "femu_cli_exec_run_rules.h"
#include "femu_cli_exec_buffer_rules.h"
#include "femu_cli_exec_writer_rules.h"
#include "femu_cli_hub_rules.h"
#include "femu_cli_network_rules.h"
#include "femu_cli_ops_rules.h"
#include "femu_svc_ascii.h"
#include "femu_cli_hub_clients.h"
#include "femu_appcheck.h"
#include "femu_cli_display.h"
#include "femu_functions.h"
#include "femu_functions_discovery.h"
#include "femu_functions_python.h"
#include "femu_hub_policy.h"
#include "femu_cli_port_parser.h"
#include "femu_event_loop.h"
#include "femu_config.h"
#include "femu_format.h"
#include "femu_text_fit.h"
#include "femu_config_show.h"
#include "femu_firebase_json.h"
#include "femu_firestore_admin.h"
#include "femu_ui_index.h"
#include "femu_services.h"
#include "femu_profile.h"
#include "femu_regular_file.h"
#include "femu_diagnostic.h"
#include "femu_ps_error.h"
#include "femu_cli_ops_json.h"
#include "femu_product_registry.h"
#include "femu_storage_config.h"
#include <dirent.h>
#ifndef _WIN32
#include <poll.h>
#endif
#include <errno.h>
#include <fcntl.h>
#include <strings.h>
#include <sys/stat.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "femu_cli_exec_wait.h"
#include <time.h>
#include <unistd.h>

enum service { FS, AUTH, STORAGE, FUNCTIONS, HOSTING, EVENTARC, TASKS, PUBSUB, DATABASE,
               APPCHECK, HUB, UI, LOGGING, DATACONNECT };

static const char *const names[] = {"firestore", "auth", "storage", "functions", "hosting", "eventarc",
  "tasks", "pubsub", "database", "appcheck", "hub", "ui", "logging", "dataconnect"};
static const char *const ports[] = {"--firestore-port", "--http-port", "--storage-port", "--functions-port",
  "--hosting-port", "--eventarc-port", "--tasks-port", "--pubsub-port", "--database-port", NULL,
  "--hub-port", "--ui-port", "--logging-port"};
static const struct { const char *key; enum service service; } routes[] = {
  {"FIRESTORE_EMULATOR_HOST", FS}, {"FIREBASE_FIRESTORE_EMULATOR_ADDRESS", FS},
  {"FIREBASE_AUTH_EMULATOR_HOST", AUTH}, {"FIREBASE_STORAGE_EMULATOR_HOST", STORAGE},
  {"STORAGE_EMULATOR_HOST", STORAGE}, {"FIREEMU_FUNCTIONS_HOST", FUNCTIONS},
  {"FIREEMU_HOSTING_HOST", HOSTING}, {"CLOUD_EVENTARC_EMULATOR_HOST", EVENTARC},
  {"CLOUD_TASKS_EMULATOR_HOST", TASKS}, {"PUBSUB_EMULATOR_HOST", PUBSUB},
  {"FIREBASE_DATABASE_EMULATOR_HOST", DATABASE}, {"FIREBASE_EMULATOR_HUB", HUB},
  {"FIREBASE_LOGGING_EMULATOR_HOST", LOGGING}, {"FIREEMU_APP_CHECK_EMULATOR_HOST", APPCHECK},
  {"FIREEMU_APP_CHECK_JWKS_URL", APPCHECK}, {"FIREBASE_DATA_CONNECT_EMULATOR_HOST", DATACONNECT},
  {"DATA_CONNECT_EMULATOR_HOST", DATACONNECT}, {"FIREBASE_DATACONNECT_EMULATOR_HOST", DATACONNECT}
};
#define ROUTES (sizeof(routes) / sizeof(routes[0]))

typedef struct {
  const char *name, *runtime;
  const char *function_source;
  bool missing_function_source, default_source;
  char absolute_source[PATH_MAX];
  femu_python_env_t python;
  bool is_python;
  char *function_error;
  bool uninstalled; /* package.json declares dependencies and no node_modules can hold them. */
  bool unsupported; /* No bundled runner loads this codebase; function_error says why. */
  femu_runner_location_t runner;
  femu_node_location_t node;
} function_plan;

typedef struct {
  char **up, **command, *script, *ready, *project, *only, *functions;
  int count, allowed_count;
  bool up_mode, attach, inspect;
  char *seed, *seed_ready, *write_indexes, *dump;
  bool assertion_port, assertion_env;
  char **allow_list;
  const char *profile;
  const char *config, *firebase, *import_dir, *export_dir;
  char *canonical, *firebase_path;
  struct {
    const char *setting, *path, *database;
    char *resolved;
  } files[4 + 2 * FEMU_FIREBASE_JSON_MAX_DATABASES];
  size_t file_count;
  char description[4096], id[FEMU_MAX_PROJECT_DB_ID_BYTES + 1], source[1200];
  femu_config_t cfg;
  femu_firebase_json_t *fb;
  char numeric[DATACONNECT][6];
  femu_init_warnings_t *init;
  bool owner_stdin, plan, json, deny, quiet, no_discovery, ui;
  bool allowed[ROUTES], denied[ROUTES], started[DATACONNECT + 1];
  char appcheck_note[256];
  const char *port[DATACONNECT], *reason[DATACONNECT], *note[DATACONNECT];
  char address[DATACONNECT][64];
  char *values[ROUTES], *display[ROUTES], *warnings[ROUTES];
  char *resolved, *import_error, *text_file, *text_error, *text_warning;
  char denial[2048];
  function_plan *plans;
  size_t plan_count;
  bool function_error;
  femu_hosting_config_t hosting;
  char hosting_skip[1100];
  const char *hosting_error;
  char discovered_firebase[FEMU_FIREBASE_JSON_MAX_PATH];
} execution;

static int usage(const char *message) {
  fprintf(stderr, "error: %s\n", message);
  return 2;
}

static const char *debug_argument(femu_ps_buf_t *buf, const char *arg) {
  femu_ps_buf_init(buf);
  femu_ps_buf_debug_str(buf, (const uint8_t *)arg, strlen(arg));
  return buf->failed ? "<out of memory>" : buf->ptr;
}

int femu_inspect_port(const char *value, uint16_t *port) {
  *port = 0;
  if (!value || !strcmp(value, "true")) return 0;
  if (femu_cli_parse_port(value, port) && femu_inspector_port_valid(*port)) return 0;
  femu_ps_buf_t quoted;
  fprintf(stderr, "error: %s is not a valid port for debugging, please pass an integer between 1024 and 65535 or true for a dynamic port.\n", debug_argument(&quoted, value));
  femu_ps_buf_free(&quoted);
  return 2;
}

int femu_inspect_runner(char *const *runner) {
  if (!runner) return 0;
  const uint8_t *path = (const uint8_t *)runner[0];
  size_t n = strlen(runner[0]);
  size_t base = femu_svc_after_last(path, 0, n, '/');
  size_t ext = femu_svc_after_last(path, base, n, '.');
  if (femu_exec_node_basename(path, n, base, ext)) return 0;
  femu_ps_buf_t quoted;
  fprintf(stderr, "error: --inspect-functions: the configured functions.runner starts %s, not node, so it takes no --inspect flag; remove functions.runner or drop --inspect-functions\n", debug_argument(&quoted, runner[0]));
  femu_ps_buf_free(&quoted);
  return 1;
}

static char *resolved_output(const char *path) {
  char *resolved = realpath(path, NULL);
  if (resolved) return resolved;
  size_t leaf = femu_svc_after_last((const uint8_t *)path, 0, strlen(path), '/');
  char *dir = leaf ? strndup(path, leaf == 1U ? 1U : leaf - 1U) : strdup(".");
  if (!dir) return NULL;
  char *parent = realpath(dir, NULL);
  free(dir);
  if (!parent) return strdup(path);
  if (asprintf(&resolved, "%s/%s", parent, path + leaf) < 0) resolved = NULL;
  free(parent);
  return resolved;
}

/* The options with a value that `exec` keeps to itself: how many arguments the one at `i` took, 0 when it is another
 * option, or -1 after reporting a mistake. */
static int own_option(execution *x, char **argv, int i, int end) {
  if (!strcmp(argv[i], "--firestore-assertion-env")) {
    if (!femu_exec_assertion_env_allowed(x->up_mode, x->attach)) {
      usage("--firestore-assertion-env exports assertion variables to a child command, so it works with exec, not up");
      return -1;
    }
    x->assertion_env = true;
    return 1;
  }
  if (!strcmp(argv[i], "--firestore-assertion-port")) {
    x->assertion_port = true;
    x->up[x->count++] = argv[i];
    return 1;
  }
  static const struct { const char *name, *missing; } own[] = {
    {"--seed", "--seed needs a command"},
    {"--seed-ready-file", "--seed-ready-file needs a value"},
    {"--dump-on-failure", "--dump-on-failure needs a file"},
  };
  char **slots[] = {&x->seed, &x->seed_ready, &x->dump};
  for (size_t k = 0; k < sizeof own / sizeof *own; ++k) {
    if (strcmp(argv[i], own[k].name)) continue;
    /* An empty seed command is a command; an empty file name is none. */
    size_t length = i + 1 < end ? strlen(argv[i + 1]) + (slots[k] == &x->dump ? 0U : 1U) : 0U;
    if (femu_exec_missing_value(length, false, false, false) != FEMU_EXEC_PRESENT) {
      usage(own[k].missing);
      return -1;
    }
    *slots[k] = argv[i + 1];
    if (x->up_mode && x->dump) {
      usage("--dump-on-failure watches a command, so it works with exec, not up");
      return -1;
    }
    return 2;
  }
  return 0;
}

static int parse(execution *x, int argc, char **argv, bool manifest) {
  bool export_import = false;
  int end = 2;
  while (end < argc && strcmp(argv[end], "--")) ++end;
  x->up_mode = manifest || !strcmp(argv[1], "up") || !strcmp(argv[1], "emulators:start");
  x->ui = x->up_mode;
  for (int i = 2; !x->up_mode && i < end; i++) if (!strcmp(argv[i], "--attach")) x->attach = true;
  uint32_t separator = femu_exec_separator(x->up_mode, x->attach, end < argc, argc - end > 1);
  if (separator == FEMU_EXEC_UP_SEPARATOR) return usage("unknown argument -- (run `fireemu up --help` for the options)");
  if (separator == FEMU_EXEC_EMPTY_ATTACH) return usage("exec --attach needs a command after --");
  if (separator == FEMU_EXEC_EMPTY_COMMAND) return usage("exec needs a command after --");
  if (separator == FEMU_EXEC_COMMAND) x->command = argv + end + 1;
  x->up[x->count++] = argv[0];
  x->up[x->count++] = x->up_mode ? "up" : "__exec-daemon";
  for (int i = 2; i < end; ++i) {
    char *arg = argv[i];
    uint32_t attachment = femu_exec_attach_argument(x->attach, *arg == '-', x->attach && !strcmp(arg, "--attach"),
                                                    x->attach && femu_cli_project_flag(arg), x->attach && !strcmp(arg, "--log-verbosity"));
    if (attachment == FEMU_EXEC_SKIP_ATTACH) continue;
    if (attachment == FEMU_EXEC_INVALID_ATTACH) {
      fprintf(stderr, "error: exec --attach does not accept %s (only --project / -P, --log-verbosity, and --attach)\n", arg);
      return 2;
    }
    int taken = own_option(x, argv, i, end);
    if (taken < 0) return 2;
    if (taken > 0) {
      i += taken - 1;
      continue;
    }
    if (!strcmp(arg, "--profile") || !strncmp(arg, "--profile=", 10)) {
      bool separate = !strcmp(arg, "--profile");
      if (separate && ++i == end) return usage("--profile needs strict or emulator");
      x->profile = separate ? argv[i] : arg + 10;
      femu_profile_kind_t kind;
      if (!femu_profile_parse(femu_slice_from_cstr(x->profile), &kind)) return usage("--profile expects strict or emulator");
      x->up[x->count++] = arg;
      if (separate) x->up[x->count++] = argv[i];
      continue;
    }
    if (!strncmp(arg, "--export-on-exit=", 17)) {
      export_import = false;
      x->export_dir = arg + 17;
      x->up[x->count++] = arg;
      continue;
    }
    if (!strcmp(arg, "--inspect-functions")) {
      const char *value = i + 1 < end && argv[i + 1][0] != '-' ? argv[i + 1] : NULL;
      uint16_t port;
      if (femu_inspect_port(value, &port)) return 2;
      x->inspect = true;
      x->up[x->count++] = arg;
      if (value) x->up[x->count++] = argv[++i];
      continue;
    }
    if (!strcmp(arg, "--write-missing-indexes") || !strncmp(arg, "--write-missing-indexes=", 24)) {
      char *file = strchr(arg, '=');
      if (file && !file[1]) return usage("--write-missing-indexes=<file> requires a non-empty file path");
      x->write_indexes = file ? file + 1 : "true";
      x->up[x->count++] = arg;
      continue;
    }
    if (*arg != '-') {
      uint32_t action = femu_exec_positional(x->up_mode, x->attach, x->script != NULL);
      if (action == FEMU_EXEC_UP_POSITIONAL) { fprintf(stderr, "error: unknown argument %s (run `fireemu up --help` for the options)\n", arg); return 2; }
      if (action == FEMU_EXEC_ATTACH_POSITIONAL) return usage("exec --attach takes one shell command");
      if (action == FEMU_EXEC_EXTRA_POSITIONAL) return usage("emulators:exec takes exactly one positional shell script");
      x->script = arg;
    } else if (!strcmp(arg, "--plan")) x->plan = true;
    else if (!strcmp(arg, "--json")) x->json = true;
    else if (!x->up_mode && !strcmp(arg, "--ui")) x->ui = true;
    else if (!strcmp(arg, "--deny-inherited-emulator-env")) x->deny = true;
    else if (!strcmp(arg, "--allow-inherited-emulator-env")) {
      if (++i == end) return usage("--allow-inherited-emulator-env needs a variable name");
      size_t j = 0;
      while (j < ROUTES && strcmp(argv[i], routes[j].key)) ++j;
      if (j == ROUTES) {
        fprintf(stderr, "error: --allow-inherited-emulator-env %s: not an emulator variable; the names are ", argv[i]);
        for (j = 0; j < ROUTES; ++j) fprintf(stderr, "%s%s", j ? ", " : "", routes[j].key);
        fputc('\n', stderr);
        return 2;
      }
      x->allowed[j] = true;
      x->allow_list[x->allowed_count++] = argv[i];
    } else if (!strcmp(arg, "--owner-stdin")) {
      x->owner_stdin = true;
    } else if (!strcmp(arg, "--no-config-discovery")) {
      x->no_discovery = true;
      x->up[x->count++] = arg;
    } else {
      char *original = arg;
      if (femu_cli_project_flag(arg)) arg = "--project";
      if (!strcmp(arg, "--auth-port")) arg = "--http-port";
      int service = 0;
      while (service < DATACONNECT && (!ports[service] || strcmp(ports[service], arg))) ++service;
      if (service == DATACONNECT && strcmp(arg, "--project") && strcmp(arg, "--only") &&
          strcmp(arg, "--config") && strcmp(arg, "--firebase-json") && strcmp(arg, "--ready-file") &&
          strcmp(arg, "--functions") && strcmp(arg, "--log-verbosity") && strcmp(arg, "--import") &&
          strcmp(arg, "--clock-start") && strcmp(arg, "--export-on-exit")) {
        fprintf(stderr, "error: unknown argument %s (run `fireemu %s --help` for the options)\n", arg, argv[1]);
        return 2;
      }
      if (!strcmp(arg, "--export-on-exit")) export_import = i + 1 == end || argv[i + 1][0] == '-';
      if (!strcmp(arg, "--export-on-exit") && export_import) {
        x->up[x->count++] = arg;
        continue;
      }
      if (++i == end) {
        uint32_t expected = femu_exec_missing_value(0U, !strcmp(arg, "--only"), !strcmp(arg, "--functions"), !strcmp(arg, "--import"));
        fprintf(stderr, "error: %s needs a %s\n", femu_cli_project_flag(original) ? "--project" : original,
                expected == FEMU_EXEC_LIST ? "list" : expected == FEMU_EXEC_DIRECTORY ? "directory" : "value");
        return 2;
      }
      char *value = argv[i];
      if (!strcmp(arg, "--ready-file")) {
        x->ready = value;
        continue;
      }
      if (service < DATACONNECT) {
        uint16_t port;
        bool automatic = service >= HUB && !strcmp(value, "auto");
        if (!automatic && !femu_cli_parse_port(value, &port)) {
          femu_cli_port_error(original, value);
          return 2;
        }
        if (!automatic) {
          snprintf(x->numeric[service], sizeof(x->numeric[service]), "%u", (unsigned)port);
          x->port[service] = x->numeric[service];
        } else x->port[service] = value;
      } else if (!strcmp(arg, "--only")) {
        femu_product_selection_t selection;
        if (!femu_product_selection_cli(value, &selection, "error: ")) return 2;
        x->only = value;
      } else if (!strcmp(arg, "--project")) x->project = value;
      else if (!strcmp(arg, "--functions")) x->functions = value;
      else if (!strcmp(arg, "--config")) x->config = value;
      else if (!strcmp(arg, "--firebase-json")) x->firebase = value;
      else if (!strcmp(arg, "--export-on-exit")) x->export_dir = value;
      else if (!strcmp(arg, "--import")) x->import_dir = value;
      else if (!strcmp(arg, "--log-verbosity")) {
        if (!femu_cli_verbosity(value, &x->quiet)) {
          fprintf(stderr, "error: --log-verbosity \"%s\" is not one of quiet, silent, info, debug\n", value);
          return 2;
        }
      } else if (!strcmp(arg, "--clock-start")) {
        femu_i128_t start;
        size_t at;
        if (!femu_cli_clock_start(value, &start, &at)) {
          fprintf(stderr, "error: --clock-start: invalid RFC 3339 timestamp at byte %zu\n", at);
          return 2;
        }
      }
      x->up[x->count++] = arg;
      x->up[x->count++] = value;
    }
  }
  if (manifest) return 0;
  if (x->config && !x->firebase && femu_config_is_firebase(x->config)) {
    for (int i = 0; i + 1 < x->count; i++)
      if (!strcmp(x->up[i], "--config") && x->up[i + 1] == x->config) x->up[i] = "--firebase-json";
    x->firebase = x->config;
    x->config = NULL;
  }
  uint32_t options = femu_exec_options(export_import, x->import_dir != NULL, x->json, x->plan, x->attach, x->up_mode,
                                        x->command != NULL, x->script != NULL);
  if (options == FEMU_EXEC_NEED_IMPORT)
    return usage("--export-on-exit must be used with --import, or be given a directory of its own");
  if (export_import) x->export_dir = x->import_dir;
  if (options == FEMU_EXEC_NEED_PLAN) return usage("--json prints the plan, so it needs --plan");
  if (options == FEMU_EXEC_ATTACH_MISSING) return usage("exec --attach needs a command");
  if (options == FEMU_EXEC_ATTACH_CONFLICT) return usage("exec --attach cannot combine a shell script with `-- <command...>`");
  if (options == FEMU_EXEC_MISSING) return usage("exec needs a positional shell script or `-- <command...>`");
  if (options == FEMU_EXEC_CONFLICT) return usage("exec cannot combine a positional shell script with `-- <command...>`");
  /* With --ui, let the daemon resolve the configured port and its default. */
  if (x->attach || x->ui) return 0;
  if (!x->up_mode && !x->port[UI]) {
    x->up[x->count++] = "--ui-port";
    x->up[x->count++] = "0";
  }
  return 0;
}

/* Inspect the descriptor whose ownership was checked, including for symlinks. */
static FILE *candidate(const char *name) {
  int fd = open(name, O_RDONLY | O_NONBLOCK | O_NOCTTY);
  if (fd < 0) return NULL;
  struct stat st;
  if (!fstat(fd, &st) && S_ISREG(st.st_mode) &&
      femu_hub_config_trust(false, st.st_uid && st.st_uid == geteuid(), st.st_uid == 0, (st.st_mode & S_IWOTH) != 0) == FEMU_HUB_TRUSTED &&
      femu_trusted_config_file(name, &st)) {
    FILE *f = fdopen(fd, "rb");
    if (f) return f;
  }
  close(fd);
  return NULL;
}

static bool discover(execution *x, const char **config, const char **firebase) {
  struct stat dir;
  if (stat(".", &dir) || (dir.st_mode & S_IWOTH)) return true;
  FILE *toml = candidate("fireemu.toml"), *json = candidate("fireemu.json");
  uint32_t choice = femu_hub_config_choice(toml != NULL, json != NULL);
  if (choice == FEMU_HUB_CONFLICT) {
    fclose(toml);
    fclose(json);
    fprintf(stderr, "error: both fireemu.toml and fireemu.json exist; remove one or select a file with --config\n");
    return false;
  }
  char base[FEMU_FIREBASE_JSON_MAX_PATH];
  FILE *f = choice == FEMU_HUB_TOML ? toml : json;
  if (f) *config = choice == FEMU_HUB_TOML ? "fireemu.toml" : "fireemu.json";
  else {
    f = femu_discover_firebase(x->discovered_firebase, base, sizeof(base));
    if (!f) return true;
    *firebase = x->discovered_firebase;
  }
  const char *name = *config ? *config : *firebase;
  size_t cap = (*config ? FEMU_CONFIG_MAX_BYTES : FEMU_FIREBASE_JSON_MAX_BYTES) + 1U;
  uint8_t *data = malloc(cap);
  char error[1400] = "cannot read configuration";
  bool ok = false;
  if (data) {
    size_t n = fread(data, 1, cap, f);
    femu_slice_t input = femu_slice_from_bytes(data, n);
    if (!ferror(f)) ok = *config ?
      femu_config_parse(input, toml != NULL, toml ? "" : name, &x->cfg, NULL, NULL, error, sizeof(error)) :
      femu_firebase_json_parse_selected(false, &x->hosting, input, name, base, x->fb, x->plan ? print_config_note : NULL, (void *)name, error, sizeof(error));
    free(data);
  }
  fclose(f);
  if (!ok && x->hosting.invalid) fprintf(stderr, "error: %s%s\n", error, femu_discovered_hint);
  else if (!ok) femu_config_discovery_error(name, toml != NULL, error);
  return ok;
}

/* Rust std::path::absolute preserves symlinks, including macOS /var. */
static char *absolute_path(const char *path) {
#ifdef _WIN32
  if (*path == '\\' || (*path && path[1] == ':')) return _fullpath(NULL, path, PATH_MAX);
#endif
  if (*path == '/') return strdup(path);
  char *cwd = getcwd(NULL, 0);
  if (!cwd) return strdup(path);
  path += femu_cli_skip_current((const uint8_t *)path, strlen(path));
  size_t n = femu_cli_join_capacity(strlen(cwd), strlen(path), SIZE_MAX);
  char *result = n ? malloc(n) : NULL;
  if (result) snprintf(result, n, "%s%s%s", cwd, strcmp(cwd, "/") ? "/" : "", path);
  free(cwd);
  return result;
}

static int load_configuration(execution *x) {
  femu_config_t *cfg = &x->cfg;
  x->fb = calloc(1, sizeof(*x->fb));
  if (!x->fb) return 1;
  femu_firebase_json_t *fb = x->fb;
  femu_profile_init(&cfg->profile);
  femu_profile_kind_t kind = FEMU_PROFILE_STRICT;
  if (x->profile) femu_profile_parse(femu_slice_from_cstr(x->profile), &kind);
  femu_profile_set(&cfg->profile, kind);
  femu_profile_set_production_exact(&cfg->profile, false);
  const char *config = x->config, *firebase = x->firebase;
  uint32_t source = femu_exec_config_source(config != NULL, firebase != NULL, x->no_discovery);
  bool implicit = source == FEMU_EXEC_DISCOVER;
  femu_product_selection_t selection;
  femu_product_selection_parse(x->only, &selection, NULL, 0);
  x->hosting.given = selection.given;
  x->hosting.named = selection.hosting;
  if (implicit && !discover(x, &config, &firebase)) return 1;
  char joined[FEMU_FIREBASE_JSON_MAX_PATH], error[1400] = "";
  if (config) {
    if (x->config && !femu_config_load_cli(config, cfg, NULL, NULL, NULL, NULL)) return 1;
    if (x->plan && !x->quiet) {
      char *label = femu_config_display_path(config);
      for (size_t i = 0; i < cfg->ineffective_count; i++)
        fprintf(stderr, "note: %s: %s" FEMU_CONFIG_NO_EFFECT "\n", label ? label : config, cfg->ineffective[i]);
      free(label);
    }
    x->canonical = absolute_path(config);
    if (!firebase && *cfg->firebase_json) {
      if (!femu_firebase_json_join(config, cfg->firebase_json, joined, sizeof(joined))) return 1;
      if (!implicit || femu_linked_firebase_trusted(joined)) firebase = joined;
    }
  }
  uint32_t origin = femu_exec_firebase_source(firebase != NULL, x->firebase != NULL, config != NULL);
  if (origin != FEMU_EXEC_FB_NONE) {
    if (origin != FEMU_EXEC_FB_DISCOVERED && !femu_firebase_json_load_selected(firebase, cfg->allow_non_loopback_hosts, &x->hosting, fb, x->plan ? print_config_note : NULL, (void *)firebase, error, sizeof(error))) {
      fprintf(stderr, "error: %s\n", error);
      return 1;
    }
    if (fb->has_edition && !cfg->firestore_edition_explicit) cfg->profile.firestore_enterprise = fb->enterprise;
    if (x->plan && !x->quiet && *fb->hosting_reason)
      femu_hosting_print_note(firebase, fb->hosting_reason);
    x->firebase_path = absolute_path(firebase);
  }
  const char *found = " (found in the working directory)";
  const char *how = origin == FEMU_EXEC_FB_FLAG ? " (--firebase-json)" : origin == FEMU_EXEC_FB_LINKED ? " (its firebaseJson entry)" : found;
  const char *extra = "";
  struct stat sibling;
  bool beside = config && !firebase && femu_firebase_json_join(config, "firebase.json", joined, sizeof(joined)) &&
                !stat(joined, &sibling) && S_ISREG(sibling.st_mode);
  if (beside) extra = "; firebase.json beside it is not loaded (the canonical configuration has no firebaseJson entry)";
  if (x->plan && !x->quiet && cli_skipped_firebase(x->config != NULL, firebase != NULL, beside))
    femu_diagnostic_line("%s", FEMU_SKIPPED_FIREBASE_NOTE);
  if (config && !firebase && *cfg->firebase_json) extra = "; its firebaseJson entry was skipped (see the warning)";
  snprintf(x->description, sizeof(x->description), "%s%s%s%s%s", config ? config : "",
           config ? (implicit ? found : " (--config)") : "", config && firebase ? "; " : "",
           firebase ? firebase : "", firebase ? how : extra);
  if (!*x->description)
    snprintf(x->description, sizeof(x->description), "%s", x->no_discovery ?
             "none (--no-config-discovery); built-in defaults apply, so no Security Rules are loaded" :
             "none found (no fireemu.toml or fireemu.json in the working directory, no firebase.json in it or the parents the search may enter); built-in defaults apply, so no Security Rules are loaded");
  bool targeted = fb->storage_count && *fb->storage[0].target;
  femu_storage_targets_t *targets = targeted ? calloc(1, sizeof(*targets)) : NULL;
  if (targeted && !targets) return 1;
  bool ok = femu_firebase_json_resolve_project(firebase, fb, implicit,
      x->project, cfg->auth_project, x->id, sizeof(x->id), targets, error, sizeof(error));
  free(targets);
  if (!ok && x->hosting.target_error) {
    fprintf(stderr, "error: %s\n", error);
    return 1;
  }
  if (!ok) return usage(error);
  if (x->project) strcpy(x->source, strcmp(x->project, x->id) ? "--project alias in .firebaserc" : "--project");
  else if (config && cfg->auth_project.len) {
    const char *slash = strrchr(config, '/');
    snprintf(x->source, sizeof(x->source), "daemon.authProject in %s", slash ? slash + 1 : config);
  } else strcpy(x->source, strcmp(x->id, "demo-app") ? ".firebaserc default" : "built-in default");
  return 0;
}

static bool resolve(execution *x) {
  unsigned defaults[] = {8080,9099,9199,5001,5000,9299,9499,8085,9000,0,4400,4000,4500};
  const femu_config_t *cfg = &x->cfg;
  const femu_firebase_json_t *fb = x->fb;
#define APPLY_PORT(index, name) defaults[index] = femu_exec_config_port(defaults[index], cfg->has_##name, cfg->name, fb->has_##name, fb->name)
  APPLY_PORT(FS, firestore_port);
  APPLY_PORT(AUTH, http_port);
  APPLY_PORT(STORAGE, storage_port);
  APPLY_PORT(FUNCTIONS, functions_port);
  APPLY_PORT(HOSTING, hosting_port);
  APPLY_PORT(PUBSUB, pubsub_port);
  APPLY_PORT(DATABASE, database_port);
  APPLY_PORT(TASKS, tasks_port);
  APPLY_PORT(EVENTARC, eventarc_port);
  APPLY_PORT(HUB, hub_port);
  APPLY_PORT(UI, ui_port);
  APPLY_PORT(LOGGING, logging_port);
#undef APPLY_PORT
  femu_product_selection_t sel;
  femu_product_selection_parse(x->only, &sel, NULL, 0);
  unsigned mask = sel.appcheck_targets;
  if (sel.hosting && !fb->has_hosting) x->hosting_error = "--only hosting requires hosting.public in firebase.json";
  x->started[HOSTING] = fb->has_hosting;
  x->started[FS] = mask & FEMU_APPCHECK_TARGET_FIRESTORE;
  x->started[AUTH] = mask & FEMU_APPCHECK_TARGET_AUTH;
  x->started[STORAGE] = mask & FEMU_APPCHECK_TARGET_STORAGE;
  if (mask & FEMU_APPCHECK_TARGET_FUNCTIONS) {
    char message[512];
    const femu_fn_codebase_t *bases = NULL;
    if (femu_exec_search_functions(x->functions != NULL, *cfg->functions_source != 0, x->firebase_path != NULL,
                                   x->no_discovery, x->canonical != NULL) &&
        !femu_load_local_firebase(x->fb, message, sizeof message)) {
      fprintf(stderr, "error: %s\n", message);
      return false;
    }
    uint32_t choice = femu_exec_function_bases(x->functions != NULL, *cfg->functions_source != 0, fb->has_functions);
    if (choice == FEMU_EXEC_SELECT_BASES) {
      if (!femu_firebase_select_functions(fb, sel.functions_codebase, &bases, &x->plan_count, message, sizeof message)) {
        fprintf(stderr, "error: %s\n", message);
        return false;
      }
    } else if (choice == FEMU_EXEC_ONE_BASE) x->plan_count = 1;
    if (x->plan_count > 1 && cfg->has_functions_manifest) {
      fprintf(stderr, "error: functions.manifest requires a single selected codebase\n");
      return false;
    }
    if (x->plan_count) {
      x->plans = calloc(x->plan_count, sizeof *x->plans);
      if (!x->plans) return false;
      for (size_t i = 0; i < x->plan_count; ++i) {
        x->plans[i].name = bases ? bases[i].name : "default";
        x->plans[i].runtime = bases ? bases[i].runtime : "";
        const char *source = bases ? bases[i].source : x->functions ? x->functions : cfg->functions_source;
        if (bases && !x->firebase_path && !strncmp(source, "./", 2)) source += 2;
        if (bases && *x->discovered_firebase && *source != '/' && !femu_functions_python(source, bases[i].runtime)) {
          char *absolute = absolute_path(source);
          if (!absolute || strlen(absolute) >= sizeof x->plans[i].absolute_source) {
            free(absolute);
            return false;
          }
          strcpy(x->plans[i].absolute_source, absolute);
          free(absolute);
          source = x->plans[i].absolute_source;
        }
        x->plans[i].function_source = source;
        x->plans[i].default_source = bases && bases[i].default_source;
      }
      x->started[FUNCTIONS] = true;
    }
  }
  x->started[EVENTARC] = x->started[TASKS] = x->started[FUNCTIONS];
  femu_appcheck_t *appcheck = femu_appcheck_create();
  if (!appcheck) return false;
  char error[512] = "";
  if (cfg->appcheck_json && !femu_appcheck_configure(appcheck, femu_slice_from_cstr(cfg->appcheck_json), error, sizeof(error))) {
    fprintf(stderr, "error: %s\n", error);
    femu_appcheck_destroy(appcheck);
    return false;
  }
  femu_appcheck_select(appcheck, mask, cfg->profile.kind == FEMU_PROFILE_STRICT);
  x->started[APPCHECK] = femu_appcheck_is_served(appcheck);
  snprintf(x->appcheck_note, sizeof(x->appcheck_note),
           "shares the Auth or control listener; appCheck.services: auth=%s, firestore=%s, storage=%s, database=%s (REST/SSE only); "
           "limited-use token replay protection is supported",
           cli_mode_names[banner_mode(femu_appcheck_selected_mode(appcheck, FEMU_APPCHECK_SVC_AUTH))],
           cli_mode_names[banner_mode(femu_appcheck_selected_mode(appcheck, FEMU_APPCHECK_SVC_FIRESTORE))],
           cli_mode_names[banner_mode(femu_appcheck_selected_mode(appcheck, FEMU_APPCHECK_SVC_STORAGE))],
         cli_database_modes[banner_mode(femu_appcheck_selected_mode(appcheck, FEMU_APPCHECK_SVC_DATABASE))]);
  femu_appcheck_destroy(appcheck);
  x->reason[APPCHECK] = "App Check is not available for this selection";
  x->started[PUBSUB] = femu_exec_optional_product(x->only != NULL, sel.named[FEMU_PRODUCT_PUBSUB], x->port[PUBSUB] != NULL,
                                                   cfg->has_pubsub_port, fb->has_pubsub);
  x->started[DATABASE] = femu_exec_optional_product(x->only != NULL, sel.named[FEMU_PRODUCT_DATABASE], x->port[DATABASE] != NULL,
                                                     cfg->has_database_port, fb->has_database);
  x->started[HUB] = femu_exec_listener(x->port[HUB] != NULL, x->port[HUB] && !strcmp(x->port[HUB], "0"), defaults[HUB], true);
  x->started[LOGGING] = femu_exec_listener(x->port[LOGGING] != NULL, x->port[LOGGING] && !strcmp(x->port[LOGGING], "0"), defaults[LOGGING], true);
  x->started[UI] = femu_exec_listener(x->port[UI] != NULL, x->port[UI] && !strcmp(x->port[UI], "0"), defaults[UI],
                                      x->ui && (!fb->has_ui_enabled || fb->ui_enabled));

  x->reason[FUNCTIONS] = "no Functions codebase is configured (functions in firebase.json, or --functions <dir>)";
  snprintf(x->hosting_skip, sizeof(x->hosting_skip), "skipped due to configuration error: %s", fb->hosting_reason);
  static const char *const hosting_missing[] = {"no firebase.json loaded", "firebase.json has no hosting.public"};
  x->reason[HOSTING] = *fb->hosting_reason ? x->hosting_skip : hosting_missing[x->firebase_path != NULL];
  x->reason[EVENTARC] = x->reason[TASKS] = "starts only with a loaded Functions codebase";
  x->reason[PUBSUB] = "not configured (emulators.pubsub in firebase.json, daemon.pubsubPort, or --pubsub-port)";
  x->reason[DATABASE] = "not configured (database.rules or emulators.database in firebase.json, daemon.databasePort, or --database-port)";
  x->reason[HUB] = "--hub-port 0 turns it off";
  x->reason[UI] = "off (exec starts it only with --ui; --ui-port 0 and emulators.ui.port 0 turn it off)";
  x->reason[LOGGING] = "turned off (port 0)";
  bool ui_pinned = x->port[UI] || cfg->has_ui_port || fb->has_ui_port;
  bool logging_pinned = x->port[LOGGING] || cfg->has_logging_port || fb->has_logging;
  unsigned ui_port = x->port[UI] ? (unsigned)strtoul(x->port[UI], NULL, 10) : defaults[UI];
  bool ui_collision = false;
  if (femu_hub_best_effort(x->port[HUB] != NULL, cfg->has_hub_port, fb->has_hub))
    x->note[HUB] = "best effort: a busy default port only disables discovery";
  for (int i = 0; i < DATACONNECT; ++i) {
    uint32_t reason = femu_exec_reason(x->started[i], i == HOSTING && sel.hosting, i < HUB && x->only,
                                       i == EVENTARC || i == TASKS, i == APPCHECK && (mask & FEMU_APPCHECK_TARGET_APPCHECK));
    if (reason == FEMU_EXEC_CLEAR_REASON) x->reason[i] = NULL;
    else if (reason == FEMU_EXEC_HOSTING_ERROR) continue;
    else if (reason == FEMU_EXEC_NOT_SELECTED) x->reason[i] = "not in --only";
    unsigned p = x->port[i] ? (unsigned)strtoul(x->port[i], NULL, 10) : defaults[i];
    ui_collision |= i != UI && x->started[i] && p && p == ui_port;
    uint32_t mode = femu_exec_address_mode(i == APPCHECK, i >= HUB, i == UI, x->started[i], p);
    if (mode == FEMU_EXEC_SKIP_ADDRESS) continue;
    const char *host = i == HOSTING && *fb->hosts.hosting ? fb->hosts.hosting :
                       i == HUB && *fb->hosts.hub ? fb->hosts.hub :
                       i == LOGGING && *fb->logging_host ? fb->logging_host : "127.0.0.1";
    snprintf(x->address[i], sizeof(x->address[i]), strchr(host, ':') ? "[%s]:%u" : "%s:%u", host, p);
    if ((i == UI && !ui_pinned) || (i == LOGGING && !logging_pinned))
      x->note[i] = "best effort unless the port was asked for";
    if (mode == FEMU_EXEC_DYNAMIC_ADDRESS) x->note[i] = "a free port is chosen at start";
  }
  if (x->started[UI] && ui_collision) {
    if (ui_pinned) {
      fprintf(stderr, "error: UI port %u conflicts with another service; choose a different --ui-port\n", ui_port);
      return false;
    }
    if (x->plan) fprintf(stderr, "note: skipping UI because another service uses the default UI port 4000\n");
    x->started[UI] = false;
    x->address[UI][0] = 0;
    x->note[UI] = NULL;
    x->reason[UI] = "another service uses the default UI port 4000";
  }
  if (x->started[APPCHECK]) {
    strcpy(x->address[APPCHECK], x->started[AUTH] ? x->address[AUTH] : "127.0.0.1 (the control listener, a free port)");
    x->note[APPCHECK] = x->appcheck_note;
  }
  return true;
}

/* Never print URL credentials, even in a plan. Keep the original environment intact. */
static char *redacted(const char *value) {
  const uint8_t *text = (const uint8_t *)value;
  size_t n = strlen(value);
  size_t start = femu_exec_authority_start(text, n);
  size_t end = femu_exec_authority_end(text, start, n);
  size_t host = femu_svc_after_last(text, start, end, '@');
  size_t size = femu_cli_reserve_size(n, 5U, SIZE_MAX);
  char *copy = size ? malloc(size) : NULL;
  if (!copy) return NULL;
  if (host == start) memcpy(copy, value, n + 1U);
  else {
    memcpy(copy, value, start);
    memcpy(copy + start, "***@", 4U);
    memcpy(copy + start + 4U, value + host, n - host + 1U);
  }
  return copy;
}

static bool classify(execution *x) {
  char keys[1024] = "", services[256] = "";
  unsigned count = 0;
  for (size_t i = 0; i < ROUTES; ++i) {
    const char *key = routes[i].key, *raw = getenv(key);
    if (!raw) continue;
    x->values[i] = redacted(raw);
    if (!x->values[i]) return false;
    x->display[i] = *x->values[i] ? femu_config_display_path(x->values[i]) : strdup("");
    if (!x->display[i]) return false;
    x->denied[i] = femu_exec_refuse(x->deny, x->started[routes[i].service], x->allowed[i]);
    uint32_t action = femu_exec_inherited(x->denied[i], x->started[routes[i].service], x->plan, routes[i].service == HUB, x->allowed[i]);
    if (action == FEMU_EXEC_DENY) {
      if (!femu_exec_append_name((uint8_t *)keys, sizeof(keys), strlen(keys), (const uint8_t *)key, strlen(key))) return false;
      count++;
    } else if (action == FEMU_EXEC_WARN) {
      size_t size = femu_cli_reserve_size(strlen(x->display[i]), 512U, SIZE_MAX);
      if (!size) return false;
      x->warnings[i] = malloc(size);
      if (!x->warnings[i]) return false;
      snprintf(x->warnings[i], size, "%s=%s is inherited from the environment, but this run does not start %s; the command keeps the value and reaches whatever listens there. Pass --deny-inherited-emulator-env to refuse such a run, or --allow-inherited-emulator-env %s if this is intended",
               key, x->display[i], names[routes[i].service], key);
    }
  }
  if (count) {
    static const enum service sorted[] = {APPCHECK, AUTH, DATABASE, DATACONNECT, EVENTARC, FS, FUNCTIONS,
                                          HOSTING, HUB, LOGGING, PUBSUB, STORAGE, TASKS};
    for (size_t j = 0; j < sizeof(sorted)/sizeof(*sorted); ++j) {
      for (size_t i = 0; i < ROUTES; ++i) {
        if (routes[i].service != sorted[j] || !x->denied[i]) continue;
        const char *name = names[sorted[j]];
        if (!femu_exec_append_name((uint8_t *)services, sizeof(services), strlen(services), (const uint8_t *)name, strlen(name))) return false;
        break;
      }
    }
    const char *object = count == 1 ? "it" : "them";
    snprintf(x->denial, sizeof(x->denial), "%s %s set in the environment for a service this run does not start (%s), so the command would talk to whatever listens there; unset %s, start the service, or keep %s with --allow-inherited-emulator-env <NAME>",
             keys, count == 1 ? "is" : "are", services, object, object);
  }
  return true;
}

static volatile sig_atomic_t pending, forced, first_sec, first_nsec;
#ifndef _WIN32
static const int signals[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT};

#endif
/* All stop signals are masked together while recording the arrival time. */
static void notify(int sig) {
  int saved = errno;
  struct timespec now;
  clock_gettime(CLOCK_MONOTONIC, &now);
  if (!pending) {
    first_sec = (sig_atomic_t)now.tv_sec;
    first_nsec = (sig_atomic_t)now.tv_nsec;
    pending = sig;
  } else if (!forced && femu_exec_repeat_window(now.tv_sec, now.tv_nsec, first_sec, first_nsec)) {
    forced = sig;
  }
  errno = saved;
}

static bool handlers(void (*handler)(int), bool ignore_quit) {
#ifdef _WIN32
  (void)ignore_quit;
  return femu_win_console(handler);
#else
  struct sigaction action = {0};
  sigfillset(&action.sa_mask);
  for (size_t i = 0; i < sizeof(signals)/sizeof(*signals); ++i) {
    action.sa_handler = ignore_quit && signals[i] == SIGQUIT ? SIG_IGN : handler;
    if (sigaction(signals[i], &action, NULL)) {
      perror("error: sigaction");
      return false;
    }
  }
  return true;
#endif
}

static bool owner_closed(const execution *x) {
  if (!x->owner_stdin) return false;
  struct pollfd fd = {STDIN_FILENO, POLLIN, 0};
  int result = poll(&fd, 1, 0);
  uint32_t action = femu_exec_owner_poll(result, result < 0 && errno == EINTR,
                                         (fd.revents & (POLLHUP | POLLERR | POLLNVAL)) != 0, (fd.revents & POLLIN) != 0);
  if (action != FEMU_EXEC_OWNER_READ) return action == FEMU_EXEC_OWNER_CLOSED;
  char bytes[512];
  int flags = fcntl(STDIN_FILENO, F_GETFL);
  if (flags < 0) return true;
  bool restore = !(flags & O_NONBLOCK);
  if (restore && fcntl(STDIN_FILENO, F_SETFL, flags | O_NONBLOCK) < 0) return true;
  ssize_t n = read(STDIN_FILENO, bytes, sizeof(bytes));
  int error = errno;
  if (restore && fcntl(STDIN_FILENO, F_SETFL, flags) < 0) return true;
  uint32_t read_result = femu_cli_read_result(n, error == EINTR || error == EAGAIN);
  return read_result == FEMU_CLI_EOF || read_result == FEMU_CLI_READ_ERROR;
}

#ifndef _WIN32
static void child_setup(bool group) {
  if (group && femu_process_group_lead(0)) {
    perror("error: setpgid");
    _exit(1);
  }
  if (!handlers(SIG_DFL, !group)) _exit(1);
}

#endif
static pid_t collect(pid_t pid, int *status, int flags) {
  pid_t result;
  do result = waitpid(pid, status, flags); while (result < 0 && errno == EINTR);
  return result;
}

static void pause_poll(void) {
  struct timespec delay = {0, 10000000};
  nanosleep(&delay, NULL);
}

static bool install(const char *name, const femu_json_val_t *value, const char *suffix) {
  if (!value || value->kind != FEMU_JSON_STRING) return false;
  femu_slice_t s = value->u.str_val;
  if (femu_text_fit(s.ptr, s.len, 0U) != 0U) return false;
  size_t extra = femu_cli_reserve_size(strlen(suffix), 1U, SIZE_MAX);
  size_t size = extra ? femu_cli_reserve_size(s.len, extra, SIZE_MAX) : 0;
  char *v = size ? malloc(size) : NULL;
  if (!v) return false;
  if (s.len) memcpy(v, s.ptr, s.len);
  strcpy(v + s.len, suffix);
  bool ok = setenv(name, v, 1) == 0;
  free(v);
  return ok;
}

static bool firebase_config(const execution *x, femu_arena_t *arena) {
  if (getenv("FIREBASE_CONFIG")) return true;
  const char *project = getenv("GCLOUD_PROJECT");
  femu_json_val_t id = {.kind = FEMU_JSON_STRING, .u.str_val = femu_slice_from_cstr(project)};
  femu_slice_t quoted;
  if (femu_json_write(&id, arena, &quoted) != FEMU_JSON_OK || quoted.len < 2) return false;
  const char *bucket = femu_storage_default_suffix(x->cfg.storage_settings);
  const char *escaped = (const char *)quoted.ptr + 1;
  int n = (int)quoted.len - 2;
  char *json = NULL;
  if (asprintf(&json, "{\"databaseURL\":\"https://%.*s-default-rtdb.firebaseio.com\",\"projectId\":\"%.*s\",\"storageBucket\":\"%.*s.%s\"}",
               n, escaped, n, escaped, n, escaped, bucket) < 0) return false;
  bool ok = setenv("FIREBASE_CONFIG", json, 0) == 0;
  free(json);
  return ok;
}

static bool clear_assertion_env(void) {
#ifdef _WIN32
  return _putenv_s("FIREEMU_FIRESTORE_ASSERT_HOST", "") == 0 && _putenv_s("FIREEMU_FIRESTORE_ASSERT_TOKEN", "") == 0;
#else
  return unsetenv("FIREEMU_FIRESTORE_ASSERT_HOST") == 0 && unsetenv("FIREEMU_FIRESTORE_ASSERT_TOKEN") == 0;
#endif
}

static bool prepare(const execution *x, femu_slice_t bytes) {
  femu_arena_t arena;
  femu_json_val_t doc;
  if (!femu_arena_init(&arena, 65536)) return false;
  bool ok = femu_json_parse(bytes, &arena, &doc) == FEMU_JSON_OK && doc.kind == FEMU_JSON_OBJECT;
  const femu_json_val_t *env = ok ? field(&doc, "environment") : NULL;
  const char *base = getenv("FIREBASE_REMOTE_CONFIG_URL_BASE");
  const char *outer = getenv("FIREEMU_CONTROL_URL");
  bool auto_base = !base || (*base && outer && strncmp(outer, base, strlen(base)) == 0 &&
                             strcmp(outer + strlen(base), "/v1/") == 0);
  ok = env && env->kind == FEMU_JSON_OBJECT &&
       setenv("METADATA_SERVER_DETECTION", "none", 0) == 0 &&
       install("FIREEMU_CONTROL_TOKEN", field(&doc, "controlToken"), "") &&
       install("FIREEMU_CONTROL_URL", field(&doc, "controlUrl"), "/v1/") &&
       (!auto_base ||
        install("FIREBASE_REMOTE_CONFIG_URL_BASE", field(&doc, "controlUrl"), "")) &&
       install("GCLOUD_PROJECT", field(env, "GCLOUD_PROJECT"), "") &&
       install("GOOGLE_CLOUD_PROJECT", field(env, "GOOGLE_CLOUD_PROJECT"), "") && firebase_config(x, &arena);
  if (ok) ok = clear_assertion_env();
  static const struct { const char *key, *name; } assertions[] = {
    {"firestoreAssertHost", "FIREEMU_FIRESTORE_ASSERT_HOST"},
    {"assertionToken", "FIREEMU_FIRESTORE_ASSERT_TOKEN"},
  };
  for (size_t i = 0; ok && i < sizeof assertions / sizeof *assertions; ++i) {
    const femu_json_val_t *v = field(&doc, assertions[i].key);
    const char *name = assertions[i].name;
    if (femu_exec_assertion_env_install(x->assertion_env, v && v->kind == FEMU_JSON_STRING && v->u.str_val.len))
      ok = install(name, v, "");
  }
  /* The signing session can publish this URL even when only the control listener is bound. */
  const femu_json_val_t *jwks = ok ? field(env, "FIREEMU_AUTH_JWKS_URL") : NULL;
  if (jwks) ok = install("FIREEMU_AUTH_JWKS_URL", jwks, "");
#ifdef _WIN32
  else if (ok) ok = _putenv_s("FIREEMU_AUTH_JWKS_URL", "") == 0;
#else
  else if (ok) ok = unsetenv("FIREEMU_AUTH_JWKS_URL") == 0;
#endif
  for (size_t i = 0; ok && i < ROUTES; ++i) {
    const femu_json_val_t *v = field(env, routes[i].key);
    uint32_t action = femu_exec_install_rule(v != NULL, x->deny, x->values[i] != NULL, x->allowed[i], x->quiet, x->started[routes[i].service]);
    if (action == FEMU_EXEC_INSTALL) ok = install(routes[i].key, v, "");
    else if (action == FEMU_EXEC_REFUSED) {
      fprintf(stderr, "error: %s was not replaced by a bound listener\n", routes[i].key);
      ok = false;
    } else if (action == FEMU_EXEC_UNBOUND) {
      if (x->warnings[i]) fprintf(stderr, "warning: %s\n", x->warnings[i]);
      else fprintf(stderr, "warning: %s was not replaced by a bound listener\n", routes[i].key);
    }
  }
  femu_arena_destroy(&arena);
  return ok;
}

static int run_child(const execution *x, int owner, pid_t *daemon) {
  bool group = !isatty(STDIN_FILENO);
#ifdef _WIN32
  (void)owner;
  char *shell[] = {"cmd.exe", "/d", "/s", "/c", x->script, NULL};
  char **args = x->command ? x->command : shell;
  pid_t child = femu_win_spawn(args[0], args, NULL, NULL, x->owner_stdin ? -1 : 0, 1, 2);
  if (child < 0) { perror("error: start command"); return 1; }
#else
  /* Gate exec until a sibling has joined the command group. Its membership pins the
   * group ID, so an EOF after supervisor death cannot target a recycled group. */
  int gate[2], life[2];
  pid_t guard = -1;
  if (group && pipe(gate)) { perror("error: command gate"); return 1; }
  pid_t child = fork();
  if (child < 0) {
    perror("error: fork command");
    if (group) { close(gate[0]); close(gate[1]); }
    return 1;
  }
  if (!child) {
    if (owner >= 0) close(owner);
    child_setup(group);
    if (group) {
      close(gate[1]);
      char ready;
      ssize_t n;
      do n = read(gate[0], &ready, 1); while (n < 0 && errno == EINTR);
      close(gate[0]);
      if (n != 1) _exit(1);
    }
    if (x->owner_stdin) {
      int input = open("/dev/null", O_RDONLY);
      if (input < 0 || dup2(input, STDIN_FILENO) < 0) {
        perror("error: redirect command stdin");
        _exit(1);
      }
      if (input != STDIN_FILENO) close(input);
    }
    char *shell[] = {"/bin/sh", "-c", x->script, NULL};
    char **args = x->command ? x->command : shell;
    execvp(args[0], args);
    int error = errno;
    fprintf(stderr, "error: cannot start %s: %s (os error %d)\n", args[0], strerror(error), error);
    _exit(1);
  }
  if (group) {
    close(gate[0]);
    if (femu_process_group_lead(child)) {
      int error = errno;
      /* The child also sets its group before exec. Accept EPERM only after confirming that group. */
      bool grouped = error == EPERM && getpgid(child) == child;
      if (femu_exec_group_failed(error != EACCES && error != ESRCH, grouped)) {
        errno = error;
        perror("error: setpgid command");
        close(gate[1]);
        kill(child, SIGKILL);
        collect(child, NULL, 0);
        return 1;
      }
    }
    if (pipe(life)) {
      perror("error: command lifetime pipe");
      close(gate[1]);
      collect(child, NULL, 0);
      return 1;
    }
    guard = fork();
    if (!guard) {
      close(life[1]);
      if (owner >= 0) close(owner);
      if (setpgid(0, child) || !handlers(SIG_IGN, false) || write(gate[1], "1", 1) != 1) {
        perror("error: arm command watchdog");
        _exit(1);
      }
      close(gate[1]);
      char unused;
      while (read(life[0], &unused, 1) < 0 && errno == EINTR) {}
      kill(0, SIGKILL);
      _exit(1);
    }
    int fork_error = errno;
    close(gate[1]);
    close(life[0]);
    if (guard < 0) {
      errno = fork_error;
      perror("error: fork command watchdog");
      close(life[1]);
      collect(child, NULL, 0);
      return 1;
    }
  }
#endif
  pid_t target = group ? -child : child;
  int status;
  struct timespec until = {0};
  for (;;) {
    int dstatus;
    if (*daemon > 0) {
      pid_t dres = collect(*daemon, &dstatus, WNOHANG);
      if (dres != 0) {
        if (dres < 0) perror("error: cannot wait for emulator daemon");
        else fprintf(stderr, "error: emulator daemon exited unexpectedly with status %d while the command was running\n", status_code(dstatus));
        *daemon = -1;
      }
    }
    pid_t result = collect(child, &status, WNOHANG);
    uint32_t action = femu_exec_child_wait(result < 0, result == child, result >= 0 && result != child && forced);
    if (action == FEMU_EXEC_WAIT_ERROR) { status = -1; break; }
    if (action == FEMU_EXEC_REAPED) break;
    if (action == FEMU_EXEC_FORCED) {
      kill(target, SIGKILL);
      if (*daemon > 0) kill(*daemon, SIGKILL);
      if (collect(child, &status, 0) < 0) status = -1;
      break;
    }
    uint32_t trigger = femu_exec_stop_action(until.tv_sec != 0, !until.tv_sec && pending, *daemon < 0);
    if (trigger == FEMU_EXEC_FORWARD || (trigger == FEMU_EXEC_CHECK_OWNER && owner_closed(x))) {
      int sig = pending && pending != SIGINT ? SIGTERM : SIGINT;
      if (group || pending != SIGINT) kill(target, sig);
      clock_gettime(CLOCK_MONOTONIC, &until);
      until.tv_sec += 10;
    }
    if (until.tv_sec) {
      struct timespec now;
      clock_gettime(CLOCK_MONOTONIC, &now);
      if (femu_exec_deadline_elapsed(now.tv_sec, now.tv_nsec, until.tv_sec, until.tv_nsec))
        kill(target, SIGKILL);
    }
    pause_poll();
  }
  if (group) {
    kill(target, SIGKILL);
#ifndef _WIN32
    close(life[1]);
    collect(guard, NULL, 0);
#endif
  }
  return *daemon < 0 || status == -1 ? 1 : status_code(status);
}

static bool run_seed(execution *x, int owner, pid_t *daemon, const uint8_t *data, size_t n,
                     femu_ready_file_t *published) {
  struct stat st;
  bool exists = x->seed_ready && lstat(x->seed_ready, &st) == 0;
  if (!femu_exec_seed_available(x->seed_ready != NULL, exists, x->seed_ready && !exists && errno == ENOENT)) {
    fprintf(stderr, "error: seed ready file already exists or aliases --ready-file; refusing to run seed\n");
    return false;
  }
  if (!x->quiet) {
    printf("  running seed command: %s\n", x->seed);
    fflush(stdout);
  }
  char **command = x->command, *script = x->script;
  x->command = NULL;
  x->script = x->seed;
  int status = run_child(x, owner, daemon);
  x->script = script;
  x->command = command;
  if (!femu_exec_seed_completed(pending || owner_closed(x), *daemon > 0, (uint32_t)status)) {
    if (status) fprintf(stderr, "error: seed command exited with status %d\n", status);
    return false;
  }
  if (!x->quiet) {
    puts("  seed command completed");
    fflush(stdout);
  }
  if (!x->seed_ready) return true;
  /* prepare() has already checked the daemon's JSON object and its nonempty environment. */
  static const char prefix[] = "{\"seed\":{\"status\":\"completed\"},";
  size_t used;
  size_t cap = femu_exec_seed_capacity(sizeof(prefix), n, n && data[0] == '{', SIZE_MAX, &used);
  if (!cap) return false;
  uint8_t *json = malloc(cap);
  if (!json) return false;
  memcpy(json, prefix, sizeof(prefix) - 1);
  memcpy(json + sizeof(prefix) - 1, data + 1, n - 1);
  bool ok = femu_ready_file_publish(published, x->seed_ready, femu_slice_from_bytes(json, used));
  free(json);
  if (!ok) fprintf(stderr, "error: cannot publish ready file %s\n", x->seed_ready);
  return ok;
}

/* Writes the diagnostic bundle of a failed run while the daemon still answers. The run keeps its own exit status. */
static void dump_failure(const execution *x, int rc, bool ready, bool alive) {
  uint32_t action = femu_exec_dump_action(x->dump != NULL, rc, ready && alive && !forced);
  if (action == FEMU_EXEC_DUMP) femu_cli_write_diagnostics(x->dump);
  if (action == FEMU_EXEC_DUMP_LATE)
    fprintf(stderr, "error: no diagnostic bundle was written to %s: the emulators are not running\n", x->dump);
}

static int supervise(execution *x) {
  char directory[PATH_MAX] = "/tmp/femu-exec-XXXXXX", path[PATH_MAX + 16];
  int owner[2], status, rc = 1;
  bool served = false; /* The environment, and with it the control token, is this run's own. */
  femu_ready_file_t published = {0}, seeded = {0};
  if (!handlers(notify, false)) return 1;
#ifdef _WIN32
  if (!femu_win_temp(directory, sizeof(directory))) {
#else
  if (!mkdtemp(directory)) {
#endif
    perror("error: cannot create exec directory");
    return 1;
  }
  snprintf(path, sizeof(path), "%s/ready.json", directory);
  x->up[x->count++] = "--owner-stdin";
  x->up[x->count++] = "--ready-file";
  x->up[x->count++] = path;
  if (pipe(owner)) {
    perror("error: pipe");
    rmdir(directory);
    return 1;
  }
#ifdef _WIN32
  pid_t daemon = femu_win_spawn(x->up[0], x->up, NULL, NULL, owner[0], 1, 2);
  if (daemon < 0) perror("error: start up");
#else
  pid_t daemon = fork();
  if (daemon < 0) perror("error: fork up");
  if (!daemon) {
    child_setup(true);
    close(owner[1]);
    if (dup2(owner[0], STDIN_FILENO) < 0) { perror("error: dup2"); _exit(1); }
    if (owner[0] != STDIN_FILENO) close(owner[0]);
    execvp(x->up[0], x->up);
    perror("cannot start up");
    _exit(1);
  }
#endif
  close(owner[0]);
  while (daemon > 0 && !pending) {
    if (owner_closed(x)) { rc = 0; break; }
    pid_t result = collect(daemon, &status, WNOHANG);
    if (result != 0) {
      fprintf(stderr, "error: emulator startup failed\n");
      rc = femu_exec_early_exit(result > 0, result > 0 ? status_code(status) : 0);
      daemon = -1;
      break;
    }
    FILE *ready = fopen(path, "rb");
    if (!ready) {
      if (errno != ENOENT) { perror("error: open ready.json"); break; }
      pause_poll();
      continue;
    }
    uint8_t data[65536];
    size_t n = fread(data, 1, sizeof(data), ready);
    bool complete = feof(ready) && !ferror(ready);
    fclose(ready);
    bool prepared = complete && prepare(x, femu_slice_from_bytes(data, n));
    bool written = prepared && x->ready && femu_ready_file_publish(&published, x->ready, femu_slice_from_bytes(data, n));
    uint32_t state = femu_exec_ready_status(complete, prepared, x->ready != NULL, written);
    if (state == FEMU_EXEC_INCOMPLETE) fprintf(stderr, "error: cannot read complete ready.json\n");
    else if (state == FEMU_EXEC_BAD_ENV)
      fprintf(stderr, "error: cannot parse ready.json or install command environment\n");
    else if (state == FEMU_EXEC_UNPUBLISHED) {
      int error = errno ? errno : EINVAL;
      fprintf(stderr, "error: ready file: %s (os error %d)\n", strerror(error), error);
    } else if (pending) break;
    else if (owner_closed(x)) rc = 0;
    else {
      served = true;
      if (x->seed && !run_seed(x, owner[1], &daemon, data, n, &seeded)) break;
      if (x->up_mode) {
        rc = 0;
        while (!pending && !owner_closed(x)) {
          pid_t done = collect(daemon, &status, WNOHANG);
          if (done) {
            rc = done < 0 ? 1 : status_code(status);
            daemon = -1;
            break;
          }
          pause_poll();
        }
      } else if (!pending && !owner_closed(x)) {
        if (!x->quiet) {
          puts("  running command");
          fflush(stdout);
        }
        rc = run_child(x, owner[1], &daemon);
      }
      goto shutdown;
    }
    break;
  }
  if (pending) rc = (int)femu_exec_status(0, (uint8_t)pending);
shutdown:
  dump_failure(x, rc, served, daemon > 0);
  if (!x->quiet) femu_cli_announce_stop(pending);
  femu_ready_file_withdraw(&seeded);
  femu_ready_file_withdraw(&published);
  /* EOF is the graceful shutdown request. Wait for export before returning. */
  close(owner[1]);
  while (daemon > 0) {
    if (forced) kill(daemon, SIGKILL);
    pid_t result = collect(daemon, &status, WNOHANG);
    if (result != 0) {
      rc = femu_exec_shutdown_result(rc, result < 0, result < 0 ? 0 : status_code(status));
      break;
    }
    pause_poll();
  }
  if (forced) rc = (int)femu_exec_status(0, (uint8_t)forced);
  unlink(path);
  rmdir(directory);
  return rc;
}

static const char *const default_keys[] = {
  "auth.allowUnsignedCustomTokens",
  "auth.allowUnsignedIdTokens",
  "auth.idpAssertions",
  "eventarc.authentication",
  "firestore.listenStreamLifetime",
  "auth.tenantIdFormat",
  "auth.multiTenant.allowTenants",
  "auth.mfa.state",
  "pubsub.deadLetterAuthorization",
  "appCheck.debugTokens",
  "database.defaultAccess",
  "functions.authBlockingToken",
  "functions.isolation",
  "hosting.cacheControl",
  "hosting.clientCountry",
  "storage.undeclaredBuckets",
  "functions.taskNameReuse",
  "functions.taskDispatchDeadlineSeconds",
  "functions.taskRetryDefaults",
  "functions.taskRetryBackoff",
  "auth.totp.revealCodes",
  "daemon.callerTimes",
};
_Static_assert(sizeof(default_keys)/sizeof(*default_keys) == FEMU_DEVDEF_COUNT, "profile keys");

/* Emit the same two-space indentation and empty containers as serde_json. */
typedef struct { int32_t depth; bool empty; } writer;

static void quote(const char *s) {
  if (!s) {
    fputs("null", stdout);
    return;
  }
  putchar('"');
  for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
    uint32_t escape = femu_exec_json_escape(*p);
    if (escape == 256U) printf("\\u%04x", *p);
    else if (escape) {
      putchar('\\');
      putchar((int)escape);
    } else putchar(*p);
  }
  putchar('"');
}

static void item(writer *w, const char *key, uint32_t event) {
  bool comma;
  int32_t indent = femu_exec_writer_step(w->depth, w->empty, event, &w->depth, &w->empty, &comma);
  if (comma) putchar(',');
  if (indent >= 0) printf("\n%*s", (int)indent, "");
  if (key) printf("\"%s\": ", key);
}

static void begin(writer *w, const char *key, char c) {
  item(w, key, FEMU_EXEC_WRITER_OPEN);
  putchar(c);
}

static void end(writer *w, char c) {
  item(w, NULL, FEMU_EXEC_WRITER_CLOSE);
  putchar(c);
}

static void string(writer *w, const char *key, const char *value) {
  item(w, key, FEMU_EXEC_WRITER_VALUE);
  quote(value);
}

static void boolean(writer *w, const char *key, bool value) {
  item(w, key, FEMU_EXEC_WRITER_VALUE);
  fputs(value ? "true" : "false", stdout);
}

static void override(writer *w, const char *flag, const char *value) {
  if (!value) return;
  if (!w) printf("override:        %s %s\n", flag, value);
  else {
    begin(w, NULL, '{');
    string(w, "flag", flag);
    string(w, "value", value);
    end(w, '}');
  }
}

static void overrides(writer *w, const execution *x) {
  override(w, "--config", x->config);
  override(w, "--firebase-json", x->firebase);
  override(w, "--project", x->project);
  override(w, "--only", x->only);
  for (int i = 0; i < DATACONNECT; ++i) override(w, ports[i], x->port[i]);
  override(w, "--functions", x->functions);
  override(w, "--import", x->import_dir);
  if (x->assertion_port) override(w, "--firestore-assertion-port", "true");
  if (x->assertion_env) override(w, "--firestore-assertion-env", "true");
  override(w, "--write-missing-indexes", x->write_indexes);
}

static void settings(writer *w, const execution *x) {
  for (int s = 0; s < DATACONNECT; ++s) {
    if (!x->started[s] || s == UI) continue;
    const char *address = x->address[s];
    if (w) {
      begin(w, NULL, '{');
      string(w, "address", address);
      begin(w, "names", '[');
      for (size_t i = 0; i < ROUTES; ++i)
        if ((int)routes[i].service == s) string(w, NULL, routes[i].key);
      end(w, ']');
      string(w, "service", names[s]);
      begin(w, "variables", '{');
    } else if (s == FS) {
      printf("  sets FIRESTORE_EMULATOR_HOST, FIREBASE_FIRESTORE_EMULATOR_ADDRESS = %s\n", address);
      continue;
    }
    for (size_t j = 0; j < ROUTES; ++j) {
      size_t i = femu_exec_route_index(j, ROUTES, s == FS);
      if ((int)routes[i].service != s) continue;
      const char *key = routes[i].key;
      char value[96];
      bool jwks = !strcmp(key, "FIREEMU_APP_CHECK_JWKS_URL");
      uint32_t format = femu_exec_route_format(jwks, !strcmp(key, "STORAGE_EMULATOR_HOST"), s == EVENTARC,
                                               x->started[AUTH], jwks && !strcmp(address, "127.0.0.1:0"));
      snprintf(value, sizeof(value), "%s%s%s", format == FEMU_EXEC_HOST ? "" : "http://", address, jwks ? "/v1/jwks" : "");
      if (format == FEMU_EXEC_CONTROL)
        strcpy(value, "http://<control-listener>/v1/jwks (port chosen at start)");
      if (w) string(w, key, value);
      else printf("  sets %s = %s\n", key, value);
    }
    if (w) {
      end(w, '}');
      end(w, '}');
    }
  }
}

static void environment(writer *w, const execution *x) {
  if (w) {
    begin(w, "environment", '{');
    begin(w, "allowed", '[');
    for (int i = 0; i < x->allowed_count; ++i) string(w, NULL, x->allow_list[i]);
    end(w, ']');
    begin(w, "denied", '[');
    for (size_t i = 0; i < ROUTES; ++i) if (x->denied[i]) string(w, NULL, routes[i].key);
    end(w, ']');
    begin(w, "inherited", '[');
  } else {
    puts("\nenvironment");
    settings(NULL, x);
  }
  for (size_t i = 0; i < ROUTES; ++i) {
    if (!x->values[i]) continue;
    uint32_t state = femu_exec_disposition(w != NULL, x->started[routes[i].service], x->allowed[i], !w && x->denied[i]);
    if (w) {
      begin(w, NULL, '{');
      string(w, "disposition", state == FEMU_EXEC_REPLACED ? "overridden" : state == FEMU_EXEC_ALLOWED ? "kept-allowed" : "kept-service-not-started");
      string(w, "name", routes[i].key);
      string(w, "service", names[routes[i].service]);
      string(w, "value", x->values[i]);
      end(w, '}');
    } else {
      const char *what = state == FEMU_EXEC_REPLACED ? "replaced by this run's value" : state == FEMU_EXEC_ALLOWED ? "kept (allowed)" :
        state == FEMU_EXEC_BLOCKED ? "denied: this run does not start the service" : "kept: this run does not start the service";
      printf("  %s=%s (inherited, %s)\n", routes[i].key, x->display[i], what);
    }
  }
  const char *policy = x->deny ? "deny" : "warn";
  if (w) {
    end(w, ']');
    string(w, "policy", policy);
    begin(w, "set", '[');
    settings(w, x);
    end(w, ']');
    end(w, '}');
  } else printf("  inherited emulator variables of services this run does not start: %s\n", policy);
}

static const char *section_problem(const femu_json_val_t *section, const char *name, char *detail, size_t cap) {
  const femu_json_val_t *path = field(section, "path"), *meta = field(section, "metadata_file");
  uint32_t issue = femu_exec_section_shape(section->kind == FEMU_JSON_OBJECT, path && path->kind == FEMU_JSON_STRING,
                                           meta != NULL, meta && meta->kind == FEMU_JSON_STRING);
  const char *why = NULL;
  if (issue == FEMU_EXEC_SECTION_TYPE) why = "is not an object";
  else if (issue == FEMU_EXEC_SECTION_PATH) why = "has no string \"path\"";
  else if (issue == FEMU_EXEC_SECTION_META) why = "has a non-string \"metadata_file\"";
  else {
    bool bad_path = !path->u.str_val.len || femu_exec_outside_export(path->u.str_val.ptr, path->u.str_val.len);
    if (!bad_path && (!meta || !meta->u.str_val.len || !femu_exec_outside_export(meta->u.str_val.ptr, meta->u.str_val.len))) return NULL;
    femu_slice_t value = (bad_path ? path : meta)->u.str_val;
    femu_format_bounded(detail, cap, "the %s section of the export manifest names the %s \"%.*s\", which is not inside the export directory",
             name, bad_path ? "path" : "metadata file", (int)value.len, (const char *)value.ptr);
    return detail;
  }
  snprintf(detail, cap, "the %s section of the export manifest %s", name, why);
  return detail;
}

static const char *manifest_problem(femu_slice_t data, femu_arena_t *arena, char *detail, size_t cap) {
  femu_json_val_t doc;
  bool parsed = femu_json_parse(data, arena, &doc) == FEMU_JSON_OK;
  const femu_json_val_t *version = parsed ? field(&doc, "version") : NULL;
  uint32_t issue = femu_exec_manifest_shape(parsed, parsed && doc.kind == FEMU_JSON_OBJECT, version && version->kind == FEMU_JSON_STRING);
  if (issue == FEMU_EXEC_INVALID_JSON) return "invalid export manifest JSON";
  if (issue == FEMU_EXEC_NOT_OBJECT) return "the export manifest is not a JSON object";
  if (issue == FEMU_EXEC_NO_VERSION) return "the export manifest has no string \"version\"";
  const char *products[] = {"firestore", "auth", "storage", "database", "dataconnect", "fireemu", NULL};
  for (size_t i = 0; products[i]; ++i) {
    const char *name = products[i];
    const femu_json_val_t *section = field(&doc, name);
    if (!section) continue;
    if (strcmp(name, "fireemu")) {
      const char *problem = section_problem(section, name, detail, cap);
      if (problem) return problem;
      if (!strcmp(name, "dataconnect")) return "the export carries a dataconnect (SQL Connect) section, which fireemu cannot import (SQL Connect is deferred), so importing the rest would start a suite holding less state than the artifact records";
      continue;
    }
    if (section->kind != FEMU_JSON_OBJECT) return "the fireemu section of the export manifest is not an object";
    const femu_json_val_t *dbs = field(section, "firestoreDatabases");
    if (!dbs || dbs->kind != FEMU_JSON_ARRAY) continue;
    for (size_t j = 0; j < dbs->u.array_val.count; ++j) {
      const femu_json_val_t *item = &dbs->u.array_val.items[j];
      const femu_json_val_t *db = item->kind == FEMU_JSON_OBJECT ? field(item, "database") : NULL;
      bool string = db && db->kind == FEMU_JSON_STRING;
      uint32_t database = femu_exec_database(string, string ? db->u.str_val.len : 0,
                                              string && femu_slice_eq(db->u.str_val, femu_slice_from_cstr("(default)")));
      if (database == FEMU_EXEC_NO_DATABASE) return "a fireemu.firestoreDatabases entry has no string \"database\"";
      if (database == FEMU_EXEC_DEFAULT_DB) return "the default database belongs in the official firestore section";
      const char *problem = section_problem(item, "firestore", detail, cap);
      if (problem) return problem;
    }
  }
  /* Match artifact_read_manifest in the Auth importer. */
  const femu_json_val_t *auth = field(&doc, "auth");
  const femu_json_val_t *auth_version = field(auth, "version"), *auth_path = field(auth, "path");
  uint32_t state = femu_exec_auth_section(auth != NULL, doc.u.object_val.count, auth ? auth->u.object_val.count : 0,
                                           auth_version && auth_version->kind == FEMU_JSON_STRING,
                                           auth_path && femu_slice_eq(auth_path->u.str_val, femu_slice_from_cstr("auth_export")));
  if (state == FEMU_EXEC_NO_AUTH) return "the export manifest has no auth section";
  if (state == FEMU_EXEC_AUTH_FIELDS) return "expected only version and auth with path and version in the export manifest";
  if (state == FEMU_EXEC_AUTH_VERSION) return "missing string version in the auth section";
  if (state == FEMU_EXEC_AUTH_PATH) return "the auth path must be auth_export";
  return NULL;
}

static bool check_import(execution *x, const char *cwd, const char *dir) {
  if (!cwd) return false;
  x->resolved = !strcmp(x->import_dir, ".") ? strdup(cwd) : absolute_path(x->import_dir);
  if (!x->resolved) return false;
  struct stat st;
  bool exists = !lstat(dir, &st);
  int saved = exists ? 0 : errno;
  uint32_t kind = femu_exec_import_entry(exists, saved == ENOENT, x->export_dir != NULL,
                                         exists && S_ISDIR(st.st_mode), exists && S_ISLNK(st.st_mode));
  if (!exists) {
    if (kind == FEMU_EXEC_CHECK_EXPORT) {
      char *dest = absolute_path(x->export_dir);
      if (!dest) return false;
      bool same = !strcmp(x->resolved, dest);
      free(dest);
      if (same) return true;
    }
    return asprintf(&x->import_error, "import: %s: cannot inspect it: %s (os error %d)", dir, strerror(saved), saved) >= 0;
  }
  if (kind != FEMU_EXEC_IMPORT_DIR)
    return asprintf(&x->import_error, "import: %s: %s", dir, kind == FEMU_EXEC_IMPORT_LINK ?
                    "it is a symlink, which an import never follows" : "it is not a directory") >= 0;
  int root = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
  DIR *entries = root < 0 ? NULL : fdopendir(root);
  if (!entries) {
    int e = errno;
    if (root >= 0) close(root);
    return asprintf(&x->import_error, "import: %s: cannot open it: %s (os error %d)", dir, strerror(e), e) >= 0;
  }
  struct dirent *entry;
  errno = 0;
  while ((entry = readdir(entries)) && (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, ".."))) {}
  if (!entry && !errno) {
    closedir(entries);
    return true;
  }
  const char *file = "firebase-export-metadata.json";
  int fd = openat(root, file, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  int e = errno;
  closedir(entries);
  char detail[256];
  const char *why = NULL;
  if (fd < 0) {
    snprintf(detail, sizeof(detail), "cannot read it without following links: %s (os error %d)", strerror(e), e);
    why = detail;
  } else {
    FILE *stream = fdopen(fd, "rb");
    if (!stream) { close(fd); return false; }
    if (fstat(fd, &st) || !S_ISREG(st.st_mode)) why = "the manifest is not a regular file";
    else {
      size_t cap = 4U * 1024U * 1024U + 1;
      uint8_t *data = malloc(cap);
      femu_arena_t arena;
      if (!data || !femu_arena_init(&arena, 8 * cap)) {
        free(data);
        fclose(stream);
        return false;
      }
      size_t n = fread(data, 1, cap, stream);
      uint32_t read_result = femu_exec_manifest_read(ferror(stream) != 0, n);
      why = read_result == FEMU_EXEC_MANIFEST_IO ? "cannot read the export manifest" :
        read_result == FEMU_EXEC_MANIFEST_TOO_BIG ? "the export manifest exceeds 4 MiB" :
        manifest_problem(femu_slice_from_bytes(data, n), &arena, detail, sizeof(detail));
      femu_arena_destroy(&arena);
      free(data);
    }
    fclose(stream);
  }
  return !why || asprintf(&x->import_error, "import: %s%s%s: %s", dir, *dir && dir[strlen(dir)-1] == '/' ? "" : "/", file, why) >= 0;
}

static bool check_plan_files(execution *x, const char *cwd) {
  if (x->canonical) {
    x->files[x->file_count].setting = "config";
    x->files[x->file_count++].path = x->canonical;
  }
  if (x->firebase_path) {
    x->files[x->file_count].setting = "firebase.json";
    x->files[x->file_count++].path = x->firebase_path;
  }
  const femu_firebase_json_database_t *def = femu_firebase_json_database(x->fb, "(default)");
  bool use_config = femu_ui_use_config_index(*x->cfg.firestore_index_file != 0, def && *def->indexes);
  for (size_t i = 0; x->started[FS] && i <= x->fb->database_count; i++) {
    const femu_firebase_json_database_t *db = i ? &x->fb->databases[i - 1] : NULL;
    const char *database = db ? db->database : "(default)";
    const char *rules = db ? db->rules : x->cfg.rules_source;
    const char *indexes = db ? db->indexes : use_config ? x->cfg.firestore_index_file : "";
    if (*rules) {
      size_t len;
      char *text = read_compiled_rules(rules, &len, false, NULL);
      if (!text) return false;
      free(text);
      x->files[x->file_count].setting = db ? "firestore.rules" : "rules.source";
      x->files[x->file_count].database = database;
      x->files[x->file_count++].path = rules;
    }
    if (*indexes) {
      char detail[1024] = "cannot read the index file";
      char *text = read_regular_config(indexes, NULL, FEMU_CONFIG_MAX_BYTES);
      if (!text && errno == ENOENT) {
        if (femu_exec_missing_index_refused(db != NULL, x->cfg.profile.kind == FEMU_PROFILE_STRICT, x->write_indexes != NULL, x->init != NULL)) {
          femu_diagnostic_line("error: %s: cannot read the index file; create {\"indexes\":[],\"fieldOverrides\":[]}%s", indexes, db ? " or pass --write-missing-indexes" : "");
          return false;
        }
        if (x->init) {
          x->init->missing_indexes = true;
          if (!x->firebase_path || x->canonical)
            femu_diagnostic_line("warning: %s: index file missing; restore it or create {\"indexes\":[],\"fieldOverrides\":[]}", indexes);
        } else {
          femu_diagnostic_line("warning: %s: index file missing; starting with empty indexes", indexes);
        }
        continue;
      }
      femu_services_t *svc = calloc(1, sizeof(*svc));
      if (svc) svc->profile = x->cfg.profile;
      bool ok = svc && text && femu_fs_admin_configure_indexes(svc, femu_slice_from_cstr(database),
          femu_slice_from_cstr(text), indexes, detail, sizeof detail);
      if (svc) femu_fs_admin_destroy(svc->fs_admin);
      free(svc);
      free(text);
      if (!ok) {
        size_t length = strlen(indexes);
        if (cli_config_prefix(indexes, length, detail, strlen(detail)) && detail[length] == ':')
          femu_diagnostic_line("error: %s", detail);
        else
          femu_diagnostic_line("error: %s: %s", indexes, detail);
        return false;
      }
      x->files[x->file_count].setting = db ? "firestore.indexes" : "firestore.indexFile";
      x->files[x->file_count].database = database;
      x->files[x->file_count++].path = indexes;
    }
  }
  for (size_t i = 0; i < x->file_count; i++) {
    x->files[i].resolved = absolute_path(x->files[i].path);
    if (!x->files[i].resolved) return false;
  }
  if (!x->cfg.has_text_index_file) return true;
  const char *path = x->cfg.firestore_text_index_file;
  x->text_file = *path ? absolute_path(path) : strdup("");
  if (!x->text_file) return false;
  const char *slash = x->canonical ? strrchr(x->canonical, '/') : NULL;
  int n = slash ? (int)(slash - x->canonical) : 0;
  bool same = slash && cwd && (size_t)n == strlen(cwd) && !strncmp(cwd, x->canonical, (size_t)n);
  if (femu_exec_text_warning(slash != NULL, *path == '/', cwd != NULL, same)) {
    if (asprintf(&x->text_warning, "firestore.textIndexDefinitionFile is written as %s in %s, which is in %.*s; a path in the canonical configuration resolves against the working directory (%s), so this run reads %s, and a run from %.*s would read %.*s/%s",
                 path, slash + 1, n, x->canonical, cwd, x->text_file, n, x->canonical, n, x->canonical, path) < 0) return false;
  }
  struct stat st;
  bool inspected = x->started[FS] && !stat(path, &st);
  uint32_t probe = femu_exec_text_probe(x->started[FS], inspected, inspected && S_ISREG(st.st_mode));
  if (probe == FEMU_EXEC_SKIP_TEXT) return true;
  if (probe == FEMU_EXEC_TEXT_TYPE) return asprintf(&x->text_error, "text index file %s: not a regular file", path) >= 0;
  if (probe == FEMU_EXEC_OPEN_TEXT) {
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd >= 0) { close(fd); return true; }
  }
  int error = errno;
  return asprintf(&x->text_error, "text index file %s: %s (os error %d)", path, strerror(error), error) >= 0;
}

/* What the plan prints for a service: a codebase that no runner loads stops the run before Functions start. */
static const char *unsupported_functions(const execution *x) {
  for (size_t i = 0; i < x->plan_count; ++i)
    if (x->plans[i].unsupported) return "a Functions codebase has no supported runtime (see its error)";
  return NULL;
}

static void plan_json(const execution *x, const char *cwd) {
  writer output = {0, true}, *w = &output;
  begin(w, NULL, '{');
  string(w, "command", x->up_mode ? "up" : "exec");
  begin(w, "configuration", '{');
  string(w, "canonical", x->canonical);
  string(w, "firebaseJson", x->firebase_path);
  string(w, "summary", x->description);
  string(w, "workingDirectory", cwd);
  end(w, '}');
  begin(w, "developmentDefaults", '[');
  for (int i = 0; i < FEMU_DEVDEF_COUNT; ++i) {
    char scratch[16];
    const char *source = femu_profile_development_default_source(&x->cfg.profile, i);
    begin(w, NULL, '{');
    string(w, "key", default_keys[i]);
    boolean(w, "relaxed", !strcmp(source, "default") && !x->cfg.profile.production_exact);
    string(w, "source", source);
    string(w, "value", femu_profile_development_default_value(&x->cfg.profile, i, scratch));
    end(w, '}');
  }
  end(w, ']');
  environment(w, x);
  begin(w, "errors", '[');
  if (x->hosting_error) string(w, NULL, x->hosting_error);
  for (size_t i = 0; i < x->plan_count; ++i)
    if (x->plans[i].function_error) string(w, NULL, x->plans[i].function_error);
  if (x->text_error) string(w, NULL, x->text_error);
  if (x->import_error) string(w, NULL, x->import_error);
  if (*x->denial) string(w, NULL, x->denial);
  end(w, ']');
  uint32_t command = femu_exec_command(true, x->up_mode, x->script != NULL);
  if (command == FEMU_EXEC_NO_COMMAND) string(w, "exec", NULL);
  else {
    begin(w, "exec", '{');
    if (command == FEMU_EXEC_SHELL) string(w, "script", x->script);
    else {
      begin(w, "argv", '[');
      for (char **p = x->command; *p; ++p) string(w, NULL, *p);
      end(w, ']');
    }
    end(w, '}');
  }
  begin(w, "functions", '[');
  for (size_t k = 0; k < x->plan_count; ++k) {
    const function_plan *plan = &x->plans[k];
    begin(w, NULL, '{');
    string(w, "codebase", plan->name);
    string(w, "source", plan->missing_function_source ? NULL : plan->function_source);
    string(w, "error", plan->function_error);
    string(w, "language", plan->unsupported ? NULL : plan->is_python ? "python" : "node");
    string(w, "declaredRuntime", *plan->runtime ? plan->runtime : NULL);
    begin(w, "notes", '[');
    end(w, ']');
    begin(w, "sdk", '{');
    if (plan->is_python && !plan->function_error) {
      if (*plan->python.admin) string(w, "firebase-admin", plan->python.admin);
      if (*plan->python.sdk) string(w, "firebase-functions", plan->python.sdk);
    }
    end(w, '}');
    begin(w, "runner", '{');
    boolean(w, "override", x->cfg.functions_runner != NULL);
    const char *interpreter = plan->is_python ? plan->python.interpreter : plan->node.path;
    const char *version = plan->is_python ? plan->python.version : plan->node.version;
    string(w, "interpreter", plan->function_error || !*interpreter ? NULL : interpreter);
    string(w, "version", plan->function_error || !*version ? NULL : version);
    if (plan->function_error) string(w, "command", NULL);
    else {
      begin(w, "command", '[');
      if (x->cfg.functions_runner) {
        for (size_t i = 0; x->cfg.functions_runner[i]; ++i)
          string(w, NULL, i ? "[redacted]" : x->cfg.functions_runner[i]);
      } else {
        string(w, NULL, interpreter);
        string(w, NULL, plan->runner.path);
      }
      end(w, ']');
    }
    end(w, '}');
    end(w, '}');
  }
  end(w, ']');
  begin(w, "ineffective", '[');
  for (size_t i = 0; i < x->cfg.ineffective_count; i++) {
    const char *key = x->cfg.ineffective[i];
    char note[160];
    snprintf(note, sizeof(note), "%s" FEMU_CONFIG_NO_EFFECT, key);
    begin(w, NULL, '{');
    string(w, "key", key);
    string(w, "note", note);
    end(w, '}');
  }
  end(w, ']');
  begin(w, "overrides", '[');
  overrides(w, x);
  end(w, ']');
  begin(w, "paths", '[');
  for (size_t i = 0; i < x->file_count; i++) {
    begin(w, NULL, '{');
    string(w, "setting", x->files[i].setting);
    string(w, "resolved", x->files[i].resolved);
    if (x->files[i].database) string(w, "database", x->files[i].database);
    end(w, '}');
  }
  if (x->text_file) {
    begin(w, NULL, '{');
    string(w, "base", "working directory");
    string(w, "baseDirectory", cwd);
    string(w, "error", x->text_error);
    string(w, "resolved", x->text_file);
    string(w, "setting", "firestore.textIndexDefinitionFile");
    string(w, "written", x->cfg.firestore_text_index_file);
    end(w, '}');
  }
  if (x->import_dir) {
    begin(w, NULL, '{');
    string(w, "base", "working directory");
    string(w, "baseDirectory", cwd);
    string(w, "error", x->import_error);
    string(w, "resolved", x->resolved);
    string(w, "setting", "import");
    string(w, "written", x->import_dir);
    end(w, '}');
  }
  end(w, ']');
  item(w, "planVersion", FEMU_EXEC_WRITER_VALUE);
  putchar('1');
  boolean(w, "productionExact", x->cfg.profile.production_exact);
  string(w, "profile", femu_profile_name(x->cfg.profile.kind));
  begin(w, "project", '{');
  string(w, "id", x->id);
  string(w, "source", x->source);
  end(w, '}');
  begin(w, "services", '[');
  for (int i = 0; i < DATACONNECT; ++i) {
    begin(w, NULL, '{');
    const char *refused = i == FUNCTIONS ? unsupported_functions(x) : NULL;
    string(w, "address", *x->address[i] ? x->address[i] : NULL);
    boolean(w, "auxiliary", i >= HUB);
    string(w, "name", names[i]);
    string(w, "note", x->note[i]);
    string(w, "reason", refused ? refused : x->reason[i]);
    boolean(w, "start", !refused && x->started[i]);
    end(w, '}');
  }
  end(w, ']');
  begin(w, "skippedServices", '[');
  end(w, ']');
  begin(w, "warnings", '[');
  if (x->text_warning) string(w, NULL, x->text_warning);
  for (size_t i = 0; i < ROUTES; ++i) if (x->warnings[i]) string(w, NULL, x->warnings[i]);
  end(w, ']');
  end(w, '}');
  putchar('\n');
}

static void display(const char *arg) {
  char *escaped = femu_config_display_path(arg);
  if (escaped) fputs(escaped, stdout);
  free(escaped);
}

/* A table row stays one line when a reason has several. */
static void print_one_line(const char *text) {
  for (; *text; ++text) {
    if (*text == '\n') fputs("\\n", stdout);
    else putchar(*text);
  }
}

static void plan_text(const execution *x, const char *cwd) {
  printf("fireemu plan (%s)\nproject:         %s (%s)\nprofile:         %s%s\nconfiguration:   %s\n",
         x->up_mode ? "up" : "exec", x->id, x->source, femu_profile_name(x->cfg.profile.kind), x->cfg.profile.production_exact ? ", productionExact" : "", x->description);
  if (cwd) printf("working dir:     %s\n", cwd);
  overrides(NULL, x);
  uint32_t command = femu_exec_command(false, x->up_mode, x->script != NULL);
  if (command == FEMU_EXEC_SHELL) {
    fputs("script:          ", stdout);
    display(x->script);
    putchar('\n');
  } else if (command == FEMU_EXEC_ARGV) {
    printf("command:        ");
    for (char **p = x->command; *p; ++p) {
      putchar(' ');
      display(*p);
    }
    putchar('\n');
  }
  puts("\nservices");
  for (int i = 0; i < DATACONNECT; ++i) {
    const char *refused = i == FUNCTIONS ? unsupported_functions(x) : NULL;
    printf("  %-10s %-5s ", names[i], refused ? "unsupported" : x->started[i] ? "start" : "off");
    print_one_line(refused ? refused : x->started[i] ? x->address[i] : x->reason[i]);
    if (x->note[i]) printf(" (%s)", x->note[i]);
    putchar('\n');
  }
  for (size_t k = 0; k < x->plan_count; ++k) {
    const function_plan *plan = &x->plans[k];
    printf("\nFunctions codebase %s: ", plan->name);
    if (plan->default_source) printf("source: functions (default)");
    else display(plan->function_source);
    putchar('\n');
    if (plan->unsupported) puts("  unsupported: no bundled runner loads this codebase (see the error below)");
    if (plan->runner.source) printf("  runner: %s\n", plan->runner.path);
    if (plan->is_python && plan->runner.source) {
      printf("  python %s (%s)\n", plan->python.version, plan->python.interpreter);
      if (*plan->python.admin) printf("      firebase-admin %s\n", plan->python.admin);
      printf("      firebase-functions %s\n", plan->python.sdk);
    } else if (plan->node.source) printf("  Node.js: %s (v%s)\n", plan->node.path, plan->node.version);
  }
  environment(NULL, x);
  if (x->import_dir || x->text_file || x->file_count) puts("\npaths (resolved as the run opens them)");
  for (size_t i = 0; i < x->file_count; i++) {
    printf("  %s: %s\n", x->files[i].setting, x->files[i].resolved);
  }
  if (x->text_file) {
    printf("  firestore.textIndexDefinitionFile: %s (written %s, relative to the working directory %s)\n",
           x->text_file, x->cfg.firestore_text_index_file, cwd);
    if (x->text_error) printf("      error: %s\n", x->text_error);
  }
  if (x->import_dir) {
    printf("  import: %s (written %s, relative to the working directory %s)\n", x->resolved, x->import_dir, cwd);
    if (x->import_error) printf("      error: %s\n", x->import_error);
  }
  puts("\ndevelopment defaults in effect (productionExact switches the relaxed ones to production's value)");
  for (int i = 0; i < FEMU_DEVDEF_COUNT; ++i) {
    char scratch[16];
    const char *source = femu_profile_development_default_source(&x->cfg.profile, i);
    printf("  %s = %s (%s)%s\n", default_keys[i], femu_profile_development_default_value(&x->cfg.profile, i, scratch),
           source, !strcmp(source, "default") && !x->cfg.profile.production_exact ? " relaxed" : "");
  }
  if (x->cfg.ineffective_count) puts("\nsettings accepted but with no effect");
  for (size_t i = 0; i < x->cfg.ineffective_count; i++) printf("  %s" FEMU_CONFIG_NO_EFFECT "\n", x->cfg.ineffective[i]);
  for (size_t i = 0; i < ROUTES; ++i) if (x->warnings[i]) printf("\nwarning: %s\n", x->warnings[i]);
  if (x->text_warning) printf("\nwarning: %s\n", x->text_warning);
  if (x->text_error) printf("\nerror: %s\n", x->text_error);
  if (x->hosting_error) printf("\nerror: %s\n", x->hosting_error);
  for (size_t i = 0; i < x->plan_count; ++i)
    if (x->plans[i].function_error) printf("\nerror: %s\n", x->plans[i].function_error);
  if (x->import_error) printf("\nerror: %s\n", x->import_error);
  if (*x->denial) printf("\nerror: %s\n", x->denial);
  puts("\nNo port was probed and nothing was started; the run binds its ports when it starts.");
}

static bool source_has(const char *source, const char *name) {
  char *path = NULL;
  if (asprintf(&path, "%s/%s", source, name) < 0) return false;
  bool found = !access(path, F_OK);
  free(path);
  return found;
}

/* Resolve the entry without executing user code. Keep the priority in sync with both Node runners. */
static bool declares_packages(const char *dir, char **entry, bool mjs, bool js, bool lib) {
  char path[PATH_MAX + 16];
  struct stat st;
  snprintf(path, sizeof path, "%s/package.json", dir);
  FILE *fp = femu_open_regular(path, &st);
  bool declared = false;
  uint8_t *data = fp ? malloc(FEMU_FIREBASE_JSON_MAX_BYTES) : NULL;
  femu_arena_t arena;
  bool initialized = data && femu_arena_init(&arena, 65536U);
  femu_slice_t main_file = {0}, exports_file = {0};
  if (initialized) {
    femu_json_val_t root;
    size_t n = femu_read_regular(data, FEMU_FIREBASE_JSON_MAX_BYTES, fp);
    if (femu_json_parse(femu_slice_from_bytes(data, n), &arena, &root) == FEMU_JSON_OK && root.kind == FEMU_JSON_OBJECT) {
      const femu_json_val_t *packages = femu_json_object_get(&root, femu_slice_from_cstr("dependencies"));
      declared = packages && packages->kind == FEMU_JSON_OBJECT && packages->u.object_val.count != 0U;
      const femu_json_val_t *main_value = femu_json_object_get(&root, femu_slice_from_cstr("main"));
      const femu_json_val_t *exports_value = femu_json_object_get(&root, femu_slice_from_cstr("exports"));
      if (main_value && main_value->kind == FEMU_JSON_STRING) main_file = main_value->u.str_val;
      if (exports_value && exports_value->kind == FEMU_JSON_STRING) exports_file = exports_value->u.str_val;
    }
  }
  femu_slice_t names[] = {main_file, exports_file, femu_slice_from_cstr("index.mjs"), femu_slice_from_cstr("index.js"),
                          femu_slice_from_cstr("lib/index.js")};
  femu_slice_t name = names[femu_exec_node_entry(main_file.len, exports_file.len, mjs, js, lib)];
  if (!memchr(name.ptr, 0, name.len))
    *entry = strndup((const char *)name.ptr, name.len);
  if (initialized) femu_arena_destroy(&arena);
  free(data);
  if (fp) fclose(fp);
  return declared;
}

/* Whether a Node source declares dependencies that Node cannot find: neither the source nor a parent, as in a workspace that
 * hoists its packages, has node_modules or a Yarn Plug'n'Play file. */
static bool packages_missing(const char *source) {
  char dir[PATH_MAX];
  if (!realpath(source, dir)) return false;
  for (;;) {
    if (source_has(dir, "node_modules") || source_has(dir, ".pnp.cjs")) return false;
    size_t len = strlen(dir), slash = cli_parent_slash(dir, len);
    if (slash == len) return true;
    dir[slash ? slash : 1U] = '\0';
  }
}

static bool check_functions(const execution *run, function_plan *x) {
  const char *runtime = x->runtime;
  if (!femu_functions_runtime_supported(runtime)) {
    fprintf(stderr, "error: the Functions codebase \"%s\": unsupported runtime %s; expected nodejs<major> or python310 to python315\n", x->name, runtime);
    return false;
  }
  const char *original_source = x->function_source;
  x->is_python = femu_functions_python(x->function_source, runtime);
  if (x->is_python && x->function_source != x->absolute_source && realpath(x->function_source, x->absolute_source))
    x->function_source = x->absolute_source;
  struct stat st;
  x->missing_function_source = stat(x->function_source, &st) || !S_ISDIR(st.st_mode);
  uint32_t runner = femu_exec_runner(x->missing_function_source, run->cfg.functions_runner != NULL, x->is_python);
  if (runner == FEMU_EXEC_MISSING_SOURCE)
    return asprintf(&x->function_error, "the Functions codebase \"%s\": source \"%s\" is not a directory", x->name,
                    x->function_source) >= 0;
  char detail[2048] = {0};
  if (femu_exec_check_env(x->is_python, run->cfg.functions_runner != NULL, run->plan_count)) {
    femu_fn_env_t env;
    if (!femu_fn_dotenv_load_dir(x->function_source, run->id, &env, detail, sizeof detail))
      return asprintf(&x->function_error, "the Functions codebase \"%s\": %s", x->name, detail) >= 0;
    femu_fn_env_destroy(&env);
  }
  if (run->cfg.has_functions_manifest) {
    const char *path = run->cfg.functions_manifest;
    char *manifest = read_regular_config(path, NULL, FEMU_FN_MAX_FRAME_BYTES);
    if (!manifest)
      return asprintf(&x->function_error, "the Functions codebase \"%s\": functions manifest %s: %s",
                      x->name, path, strerror(errno)) >= 0;
    femu_fn_registry_t registry;
    femu_fn_registry_init(&registry);
    bool valid = femu_fn_registry_load_worker(&registry, true, run->cfg.profile.functions_task_retry_defaults_production,
                                              run->cfg.profile.kind == FEMU_PROFILE_STRICT, NULL, manifest,
                                              strlen(manifest), "", 0, detail, sizeof detail);
    free(manifest);
    if (!valid) {
      int written = asprintf(&x->function_error, "the Functions codebase \"%s\": functions manifest %s: %s%s%s%s",
                             x->name, path, registry.failed_name[0] ? "function " : "", registry.failed_name,
                             registry.failed_name[0] ? ": " : "", detail);
      femu_fn_registry_destroy(&registry);
      return written >= 0;
    }
    femu_fn_registry_destroy(&registry);
  }
  if (runner == FEMU_EXEC_CUSTOM) {
    char dir[PATH_MAX], executable[PATH_MAX];
    if (realpath(x->function_source, dir) && femu_resolve_custom_runner(run->cfg.functions_runner[0], dir, executable))
      return true;
    return asprintf(&x->function_error, "the Functions codebase \"%s\": functions.runner executable not found or not executable", x->name) >= 0;
  }
  bool js = source_has(x->function_source, "index.js"), mjs = source_has(x->function_source, "index.mjs");
  bool lib = source_has(x->function_source, "lib/index.js");
  uint32_t entry = femu_exec_unsupported_source(source_has(x->function_source, "package.json"),
                                                js || mjs || lib,
                                                source_has(x->function_source, "requirements.txt"),
                                                source_has(x->function_source, "main.py"), source_has(x->function_source, "pubspec.yaml"));
  if (entry != FEMU_EXEC_SOURCE_OK) {
    x->unsupported = true;
    return asprintf(&x->function_error, "the Functions codebase \"%s\": unsupported runtime: %s; fireemu runs Node.js (package.json or index.js) and "
                    "Python (requirements.txt or main.py) codebases. Set functions.runner to run it with your own runner, or leave functions out with --only",
                    x->name, entry == FEMU_EXEC_SOURCE_DART ? "Dart (pubspec.yaml)" : "the source directory has no Node.js or Python entry file") >= 0;
  }
  if (runner == FEMU_EXEC_PYTHON) {
    char error[8192];
    if (!femu_python_preflight(original_source, runtime, &x->python, error, sizeof error))
      return asprintf(&x->function_error, "the Functions codebase \"%s\": %s", x->name, error) >= 0;
    if (!femu_find_python_runner(x->runner.path, error, sizeof error))
      return asprintf(&x->function_error, "the Functions codebase \"%s\": %s", x->name, error) >= 0;
    x->runner.source = "python";
    return true;
  }
  char *name = NULL, *path = NULL;
  x->uninstalled = declares_packages(x->function_source, &name, mjs, js, lib) && packages_missing(x->function_source);
  if (!name)
    return asprintf(&x->function_error, "the Functions codebase \"%s\": cannot read the Node entrypoint", x->name) >= 0;
  if (*name == '/') path = name;
  else {
    int written = asprintf(&path, "%s/%s", x->function_source, name);
    free(name);
    if (written < 0) return false;
  }
  int status = stat(path, &st);
  bool missing = status || !S_ISREG(st.st_mode);
  if (missing) {
    bool directory = !status && S_ISDIR(st.st_mode);
    const char *extensions[] = {".js", ".cjs", ".mjs"};
    for (size_t i = 0; i < sizeof extensions / sizeof extensions[0]; ++i) {
      char *candidate = NULL;
      if (asprintf(&candidate, "%s%s%s", path, directory ? "/index" : "", extensions[i]) < 0) {
        free(path);
        return false;
      }
      missing = stat(candidate, &st) || !S_ISREG(st.st_mode);
      free(candidate);
      if (!missing) break;
    }
  }
  if (missing && run->init) {
    run->init->missing_entry = true;
    if (!run->firebase_path || run->canonical)
      femu_diagnostic_line("warning: Functions entrypoint not found at %s; run npm run build in %s", path, x->function_source);
    free(path);
    return true;
  }
  if (missing) {
    int written = asprintf(&x->function_error, "the Functions codebase \"%s\": entrypoint not found at %s; run npm run build in %s or skip Functions with --only firestore,auth",
                           x->name, path, x->function_source);
    free(path);
    return written >= 0;
  }
  free(path);
  bool declared = femu_exec_function_bases(run->functions != NULL, *run->cfg.functions_source != 0,
                                           run->fb->has_functions) == FEMU_EXEC_SELECT_BASES;
  femu_find_runner(&x->runner, declared || run->cfg.profile.functions_isolation_function);
  if (!x->runner.source) return asprintf(&x->function_error, "the Functions codebase \"%s\": femu_runner.mjs not found", x->name) >= 0;
  else if (!femu_find_worker_node(&x->node)) return asprintf(&x->function_error, "the Functions codebase \"%s\": no usable Node.js found", x->name) >= 0;
  return true;
}

static int execute(execution *x, bool validate_only) {
  if (x->attach) {
    if (femu_cli_attach_environment(x->project) || !handlers(notify, false)) return 1;
    pid_t daemon = 0;
    if (!clear_assertion_env()) return 1;
    return run_child(x, -1, &daemon);
  }
  int result = load_configuration(x);
  if (result) return result;
  if (x->inspect && femu_inspect_runner(x->cfg.functions_runner)) return 1;
  uint32_t requirements = femu_exec_start_requirements(x->write_indexes != NULL, x->cfg.profile.kind == FEMU_PROFILE_STRICT,
                                                        x->seed_ready != NULL, x->seed != NULL, x->ready != NULL);
  if (requirements == FEMU_EXEC_PROFILE_ERROR) {
    fprintf(stderr, "error: --write-missing-indexes requires the strict profile (the emulator profile assumes all composite indexes)\n");
    return 1;
  }
  if (requirements == FEMU_EXEC_SEED_ERROR) return usage("--seed-ready-file requires --seed");
  if (requirements == FEMU_EXEC_COMPARE_FILES) {
    char *a = resolved_output(x->ready), *b = resolved_output(x->seed_ready);
    bool same = a && b && !strcmp(a, b);
    bool failed = !a || !b;
    free(a);
    free(b);
    if (failed) return 1;
    if (same) return usage("--seed-ready-file must be a different path from --ready-file");
  }
  if (!resolve(x) || !classify(x)) return 1;
  if (x->plan) {
    for (size_t i = 0; i < x->plan_count; ++i) {
      if (!check_functions(x, &x->plans[i])) return 1;
      if (x->plans[i].function_error) x->function_error = true;
    }
    char *cwd = getcwd(NULL, 0);
    if (!check_plan_files(x, cwd)) {
      free(cwd);
      return 1;
    }
    bool checked = true;
    if (x->import_dir) {
      size_t length = femu_exec_import_length((const uint8_t *)x->import_dir, strlen(x->import_dir));
      char *dir = strndup(x->import_dir, length);
      checked = dir && check_import(x, cwd, dir);
      free(dir);
    }
    if (!checked) {
      perror("error: cannot inspect import");
      free(cwd);
      return 1;
    }
    if (!validate_only) {
      if (x->json) plan_json(x, cwd);
      else plan_text(x, cwd);
    }
    fflush(stdout);
    free(cwd);
    for (size_t i = 0; i < x->plan_count; ++i)
      if (x->plans[i].uninstalled)
        femu_diagnostic_line("warning: the Functions codebase \"%s\" has no node_modules; run npm install in %s or skip Functions with --only firestore,auth", x->plans[i].name, x->plans[i].function_source);
    if (x->hosting_error) fprintf(stderr, "error: %s\n", x->hosting_error);
    for (size_t i = 0; i < x->plan_count; ++i)
      if (x->plans[i].function_error) fprintf(stderr, "error: %s\n", x->plans[i].function_error);
    if (x->text_error) fprintf(stderr, "error: %s\n", x->text_error);
    if (x->import_error) fprintf(stderr, "error: %s\n", x->import_error);
  }
  uint32_t outcome = femu_exec_outcome(*x->denial != 0, x->plan, x->text_error != NULL, x->hosting_error != NULL,
                                        x->import_error != NULL, x->function_error);
  if (outcome == FEMU_EXEC_REFUSAL) {
    fprintf(stderr, "error: %s\n", x->denial);
    return 1;
  }
  if (outcome == FEMU_EXEC_PLAN_FAILED) return 1;
  if (outcome == FEMU_EXEC_PLAN_OK) return 0;
  if (!x->quiet) {
    for (size_t i = 0; i < ROUTES; ++i)
      if (x->warnings[i] && !x->started[routes[i].service]) fprintf(stderr, "warning: %s\n", x->warnings[i]);
  }
  for (size_t i = 0; i < x->plan_count; ++i) {
    struct stat st;
    const char *source = x->plans[i].function_source;
    if (stat(source, &st) || !S_ISDIR(st.st_mode)) {
      femu_diagnostic_line("error: the Functions codebase \"%s\": Functions source \"%s\" is not an accessible directory. Check the path or use --only to exclude functions (for example, --only auth,firestore).", x->plans[i].name, source);
      return 1;
    }
  }
  return supervise(x);
}

int femu_cli_exec(int argc, char **argv, femu_migration_notes_t *notes, femu_init_warnings_t *init) {
  bool manifest = !strcmp(argv[1], "capabilities");
  execution x = {.init = init};
  size_t capacity = femu_cli_reserve_size((size_t)argc, 8U, SIZE_MAX);
  if (!capacity) return 1;
  x.up = calloc(capacity, sizeof(char *));
  if (!x.up) return 1;
  x.allow_list = calloc((size_t)argc, sizeof(char *));
  int rc = x.allow_list ? parse(&x, argc, argv, manifest) : 1;
  femu_config_cli_profile = x.profile;
  /* The manifest needs only the resolved inspection options. No startup or plan is requested. */
  if (!rc && manifest) {
    x.up[1] = argv[1];
    x.count = 2;
    if (x.no_discovery) x.up[x.count++] = "--no-config-discovery";
    const struct { char *flag; const char *value; } inspection[] = {
      {"--config", x.config}, {"--firebase-json", x.firebase}, {"--profile", x.profile},
      {"--project", x.project}, {"--only", x.only}
    };
    for (size_t j = 0; j < sizeof inspection / sizeof *inspection; ++j) {
      if (!inspection[j].value) continue;
      x.up[x.count++] = inspection[j].flag;
      x.up[x.count++] = (char *)inspection[j].value;
    }
    rc = femu_cli_config_show(x.count, x.up);
  } else if (!rc) rc = execute(&x, notes != NULL || init != NULL);
  if (!rc && notes && x.fb) {
    const femu_firebase_json_t *fb = x.fb;
    const femu_config_t *cfg = &x.cfg;
    bool firestore = fb->firestore_emulator || cfg->firestore_section || cfg->has_firestore_port ||
                     *cfg->rules_source || *cfg->firestore_index_file;
    bool missing_rules = firestore && !fb->database_count && !*cfg->rules_source;
    bool missing_indexes = firestore && !fb->database_count && !*cfg->firestore_index_file;
    for (size_t i = 0; i < fb->database_count; ++i) {
      const femu_firebase_json_database_t *db = &fb->databases[i];
      bool named = strcmp(db->database, "(default)") != 0;
      missing_rules |= !*db->rules && (named || !*cfg->rules_source);
      missing_indexes |= !*db->indexes && (named || !*cfg->firestore_index_file);
    }
    *notes = (femu_migration_notes_t){
        .firestore_array = fb->firestore_array,
        .firestore_rules = missing_rules,
        .firestore_indexes = missing_indexes,
        .storage_rules = (fb->has_storage || cfg->storage_section || cfg->has_storage_port) &&
                         !fb->storage_count && !*cfg->storage_rules,
        .canonical_only = x.canonical && !x.firebase_path,
        .functions = cfg->functions_event_mode != 2U && (fb->has_functions || fb->functions_emulator || cfg->functions_section || cfg->has_functions_port),
        .pubsub = (fb->has_pubsub || cfg->has_pubsub_port) &&
                  (!cfg->pubsub_local_bearer_token || strcmp(cfg->pubsub_local_bearer_token, "owner") != 0)};
  }
  femu_config_cli_profile = NULL;
  for (size_t i = 0; i < ROUTES; ++i) {
    free(x.values[i]);
    free(x.display[i]);
    free(x.warnings[i]);
  }
  femu_config_destroy(&x.cfg);
  free(x.resolved);
  for (size_t i = 0; i < x.file_count; i++) free(x.files[i].resolved);
  free(x.text_error);
  free(x.text_file);
  free(x.text_warning);
  for (size_t i = 0; x.plans && i < x.plan_count; ++i) free(x.plans[i].function_error);
  free(x.plans);
  free(x.import_error);
  femu_arena_destroy(&x.hosting.arena);
  if (x.fb) free(x.fb->databases);
  free(x.fb);
  free(x.canonical);
  free(x.firebase_path);
  free(x.allow_list);
  free(x.up);
  return rc;
}
