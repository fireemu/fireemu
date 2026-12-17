#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "femu_process_group.h"
#include "femu_hosting_config.h"
#include "femu_cli_exec.h"
#include "femu_cli_hub_clients.h"
#include "femu_appcheck.h"
#include "femu_functions_discovery.h"
#include "femu_functions_python.h"
#include "femu_hub_policy.h"
#include "femu_cli_port_parser.h"
#include "femu_event_loop.h"
#include "femu_config.h"
#include "femu_config_show.h"
#include "femu_firebase_json.h"
#include "femu_profile.h"
#include "femu_ps_error.h"
#include "femu_json.h"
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
#ifndef _WIN32
#include <sys/wait.h>
#endif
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
  bool missing_function_source;
  char absolute_source[PATH_MAX];
  femu_python_env_t python;
  bool is_python;
  char *function_error;
  femu_runner_location_t runner;
  femu_node_location_t node;
} function_plan;

typedef struct {
  char **up, **command, *script, *ready, *project, *only, *functions;
  int count, allowed_count;
  bool up_mode, attach, inspect;
  char *seed, *seed_ready, *write_indexes;
  char **allow_list;
  const char *config, *firebase, *import_dir, *export_dir;
  char *canonical, *firebase_path;
  char description[4096], id[FEMU_MAX_PROJECT_DB_ID_BYTES + 1], source[1200];
  femu_config_t cfg;
  femu_firebase_json_t *fb;
  char numeric[DATACONNECT][6];
  bool owner_stdin, plan, json, deny, quiet, no_discovery, ui;
  bool allowed[ROUTES], started[DATACONNECT + 1];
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
  const char *base = strrchr(runner[0], '/');
  base = base ? base + 1 : runner[0];
  const char *ext = strrchr(base, '.');
  if ((ext ? (size_t)(ext - base) : strlen(base)) == 4 && !strncmp(base, "node", 4)) return 0;
  femu_ps_buf_t quoted;
  fprintf(stderr, "error: --inspect-functions: the configured functions.runner starts %s, not node, so it takes no --inspect flag; remove functions.runner or drop --inspect-functions\n", debug_argument(&quoted, runner[0]));
  femu_ps_buf_free(&quoted);
  return 1;
}

static char *resolved_output(const char *path) {
  char *resolved = realpath(path, NULL);
  if (resolved) return resolved;
  const char *slash = strrchr(path, '/');
  char *dir = slash ? strndup(path, slash == path ? 1 : (size_t)(slash - path)) : strdup(".");
  if (!dir) return NULL;
  char *parent = realpath(dir, NULL);
  free(dir);
  if (!parent) return strdup(path);
  if (asprintf(&resolved, "%s/%s", parent, slash ? slash + 1 : path) < 0) resolved = NULL;
  free(parent);
  return resolved;
}

static int parse(execution *x, int argc, char **argv) {
  bool export_import = false;
  int end = 2;
  while (end < argc && strcmp(argv[end], "--")) ++end;
  x->up_mode = !strcmp(argv[1], "up") || !strcmp(argv[1], "emulators:start");
  x->ui = x->up_mode;
  for (int i = 2; !x->up_mode && i < end; i++) if (!strcmp(argv[i], "--attach")) x->attach = true;
  if (x->up_mode && end < argc) return usage("unknown argument -- (run `fireemu up --help` for the options)");
  if (end < argc) {
    if (end + 1 == argc) return usage(x->attach ? "exec --attach needs a command after --" : "exec needs a command after --");
    x->command = argv + end + 1;
  }
  x->up[x->count++] = argv[0];
  x->up[x->count++] = x->up_mode ? "up" : "__exec-daemon";
  for (int i = 2; i < end; ++i) {
    char *arg = argv[i];
    if (x->attach && !strcmp(arg, "--attach")) continue;
    if (x->attach && *arg == '-' && !femu_cli_project_flag(arg) && strcmp(arg, "--log-verbosity")) {
      fprintf(stderr, "error: exec --attach does not accept %s (only --project / -P, --log-verbosity, and --attach)\n", arg);
      return 2;
    }
    if (!strcmp(arg, "--seed") || !strcmp(arg, "--seed-ready-file")) {
      bool seed = !strcmp(arg, "--seed");
      if (++i == end) return usage(seed ? "--seed needs a command" : "--seed-ready-file needs a value");
      if (seed) x->seed = argv[i];
      else x->seed_ready = argv[i];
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
      if (x->up_mode) { fprintf(stderr, "error: unknown argument %s (run `fireemu up --help` for the options)\n", arg); return 2; }
      if (x->attach && x->script) return usage("exec --attach takes one shell command");
      if (x->script) return usage("emulators:exec takes exactly one positional shell script");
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
        fprintf(stderr, "error: %s needs a %s\n", femu_cli_project_flag(original) ? "--project" : original, !strcmp(arg, "--only") ? "list" :
                (!strcmp(arg, "--functions") || !strcmp(arg, "--import")) ? "directory" : "value");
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
  if (export_import && !x->import_dir)
    return usage("--export-on-exit must be used with --import, or be given a directory of its own");
  if (export_import) x->export_dir = x->import_dir;
  if (x->json && !x->plan) return usage("--json prints the plan, so it needs --plan");
  if (x->attach) {
    if (!x->command && !x->script) return usage("exec --attach needs a command");
    if (x->command && x->script) return usage("exec --attach cannot combine a shell script with `-- <command...>`");
    return 0;
  }
  if (!x->up_mode && !x->command && !x->script) return usage("exec needs a positional shell script or `-- <command...>`");
  if (x->command && x->script) return usage("exec cannot combine a positional shell script with `-- <command...>`");
  if (!x->up_mode && !x->port[UI]) {
    x->up[x->count++] = "--ui-port";
    x->up[x->count++] = x->ui ? "4000" : "0";
  }
  return 0;
}

/* Inspect the descriptor whose ownership was checked, including for symlinks. */
static FILE *candidate(const char *name) {
  int fd = open(name, O_RDONLY | O_NONBLOCK | O_NOCTTY);
  if (fd < 0) return NULL;
  struct stat st;
  if (!fstat(fd, &st) && S_ISREG(st.st_mode) && !(st.st_mode & S_IWOTH) &&
      (st.st_uid == 0 || st.st_uid == geteuid())) {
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
  if (toml && json) {
    fclose(toml);
    fclose(json);
    fprintf(stderr, "error: both fireemu.toml and fireemu.json exist; remove one or select a file with --config\n");
    return false;
  }
  char base[FEMU_FIREBASE_JSON_MAX_PATH];
  FILE *f = toml ? toml : json;
  if (f) *config = toml ? "fireemu.toml" : "fireemu.json";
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
      femu_firebase_json_parse_selected(false, &x->hosting, input, name, base, x->fb, NULL, NULL, error, sizeof(error));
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
  while (!strncmp(path, "./", 2)) path += 2;
  size_t n = strlen(cwd) + strlen(path) + 2;
  char *result = malloc(n);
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
  femu_profile_set(&cfg->profile, FEMU_PROFILE_STRICT);
  femu_profile_set_production_exact(&cfg->profile, false);
  const char *config = x->config, *firebase = x->firebase;
  bool implicit = !config && !firebase && !x->no_discovery;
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
      firebase = joined;
    }
  }
  if (firebase) {
    if ((!implicit || config) && !femu_firebase_json_load_selected(firebase, cfg->allow_non_loopback_hosts, &x->hosting, fb, NULL, NULL, error, sizeof(error))) {
      fprintf(stderr, "error: %s\n", error);
      return 1;
    }
    if (x->plan && !x->quiet && *fb->hosting_reason)
      femu_hosting_print_note(firebase, fb->hosting_reason);
    x->firebase_path = absolute_path(firebase);
  }
  const char *found = " (found in the working directory)";
  const char *how = x->firebase ? " (--firebase-json)" : config ? " (its firebaseJson entry)" : found;
  const char *extra = "";
  if (config && !firebase && femu_firebase_json_join(config, "firebase.json", joined, sizeof(joined)) &&
      !access(joined, F_OK))
    extra = "; firebase.json beside it is not loaded (the canonical configuration has no firebaseJson entry)";
  snprintf(x->description, sizeof(x->description), "%s%s%s%s%s", config ? config : "",
           config ? (implicit ? found : " (--config)") : "", config && firebase ? "; " : "",
           firebase ? firebase : "", firebase ? how : extra);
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
#define APPLY_PORT(index, name) do { if (cfg->has_##name) defaults[index] = cfg->name; if (fb->has_##name) defaults[index] = fb->name; } while (0)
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
    if (!x->functions && !*cfg->functions_source && !x->firebase_path && !x->no_discovery &&
        !access("firebase.json", F_OK) && !femu_firebase_json_load_selected("firebase.json", false, &(femu_hosting_config_t){.given = true},
                                          x->fb, NULL, NULL, message, sizeof message)) {
      fprintf(stderr, "error: %s\n", message);
      return false;
    }
    if (!x->functions && fb->has_functions) {
      if (!femu_firebase_select_functions(fb, sel.functions_codebase, &bases, &x->plan_count, message, sizeof message)) {
        fprintf(stderr, "error: %s\n", message);
        return false;
      }
    } else if (x->functions || *cfg->functions_source) x->plan_count = 1;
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
  femu_appcheck_destroy(appcheck);
  x->reason[APPCHECK] = "App Check is not available for this selection";
  x->started[PUBSUB] = x->only ? sel.named[FEMU_PRODUCT_PUBSUB] : x->port[PUBSUB] || cfg->has_pubsub_port || fb->has_pubsub;
  x->started[DATABASE] = x->only ? sel.named[FEMU_PRODUCT_DATABASE] : x->port[DATABASE] || cfg->has_database_port || fb->has_database;
  x->started[HUB] = x->port[HUB] ? strcmp(x->port[HUB], "0") != 0 : defaults[HUB] != 0;
  x->started[LOGGING] = x->port[LOGGING] ? strcmp(x->port[LOGGING], "0") != 0 : defaults[LOGGING] != 0;
  x->started[UI] = x->port[UI] ? strcmp(x->port[UI], "0") != 0 : x->ui && defaults[UI] && (!fb->has_ui_enabled || fb->ui_enabled);
  if (x->started[UI] && !x->port[UI] && !cfg->has_ui_port && !fb->has_ui_port)
    x->note[UI] = "best effort unless the port was asked for";
  x->reason[FUNCTIONS] = "no Functions codebase is configured (functions in firebase.json, or --functions <dir>)";
  snprintf(x->hosting_skip, sizeof(x->hosting_skip), "skipped due to configuration error: %s", fb->hosting_reason);
  x->reason[HOSTING] = *fb->hosting_reason ? x->hosting_skip : "firebase.json has no hosting.public";
  x->reason[EVENTARC] = x->reason[TASKS] = "starts only with a loaded Functions codebase";
  x->reason[PUBSUB] = "not configured (emulators.pubsub in firebase.json, daemon.pubsubPort, or --pubsub-port)";
  x->reason[DATABASE] = "not configured (emulators.database in firebase.json, daemon.databasePort, or --database-port)";
  x->reason[HUB] = "--hub-port 0 turns it off";
  x->reason[UI] = "off (exec starts it only with --ui; --ui-port 0 and emulators.ui.port 0 turn it off)";
  x->reason[LOGGING] = "turned off (port 0)";
  if (femu_hub_best_effort(x->port[HUB] != NULL, cfg->has_hub_port, fb->has_hub))
    x->note[HUB] = "best effort: a busy default port only disables discovery";
  if (x->started[LOGGING] && !x->port[LOGGING] && !cfg->has_logging_port && !fb->has_logging)
    x->note[LOGGING] = "best effort unless the port was asked for";
  for (int i = 0; i < DATACONNECT; ++i) {
    if (x->started[i]) x->reason[i] = NULL;
    else if (i == HOSTING && sel.hosting) continue;
    else if (i < HUB && i != EVENTARC && i != TASKS && x->only &&
             !(i == APPCHECK && (mask & FEMU_APPCHECK_TARGET_APPCHECK))) x->reason[i] = "not in --only";
    if (i == APPCHECK || (i >= HUB && !x->started[i])) continue;
    unsigned p = x->port[i] ? (unsigned)strtoul(x->port[i], NULL, 10) : defaults[i];
    const char *host = i == HOSTING && *fb->hosts.hosting ? fb->hosts.hosting :
                       i == HUB && *fb->hosts.hub ? fb->hosts.hub :
                       i == LOGGING && *fb->logging_host ? fb->logging_host : "127.0.0.1";
    snprintf(x->address[i], sizeof(x->address[i]), strchr(host, ':') ? "[%s]:%u" : "%s:%u", host, p);
    if (x->started[i] && !p && (i < HUB || i == UI)) x->note[i] = "a free port is chosen at start";
  }
  if (x->started[APPCHECK]) {
    strcpy(x->address[APPCHECK], x->started[AUTH] ? x->address[AUTH] : "127.0.0.1 (the control listener, a free port)");
    x->note[APPCHECK] = "shares the Auth or control listener";
  }
  return true;
}

static bool refused(const execution *x, size_t i) {
  return x->values[i] && femu_exec_refuse(x->deny, x->started[routes[i].service], x->allowed[i]);
}

/* Never print URL credentials, even in a plan. Keep the original environment intact. */
static char *redacted(const char *value) {
  const char *scheme = strstr(value, "://");
  const char *authority = scheme ? scheme + 3 : value;
  const char *end = authority + strcspn(authority, "/?#");
  while (end != authority && end[-1] != '@') --end;
  char *copy = malloc(strlen(value) + 5);
  if (!copy) return NULL;
  if (end == authority) strcpy(copy, value);
  else snprintf(copy, strlen(value) + 5, "%.*s***@%s", (int)(authority - value), value, end);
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
    if (refused(x, i)) {
      if (count++) strcat(keys, ", ");
      strcat(keys, key);
    } else if ((!x->started[routes[i].service] || (!x->plan && routes[i].service == HUB)) && !x->allowed[i]) {
      size_t size = strlen(x->display[i]) + 512;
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
        if (routes[i].service != sorted[j] || !refused(x, i)) continue;
        if (*services) strcat(services, ", ");
        strcat(services, names[sorted[j]]);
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
  } else if (!forced && (now.tv_sec - first_sec) * 1000000000LL + now.tv_nsec - first_nsec >= 500000000LL) {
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
  if (result < 0) return errno != EINTR;
  if (fd.revents & (POLLHUP | POLLERR | POLLNVAL)) return true;
  if (!(fd.revents & POLLIN)) return false;
  char bytes[512];
  int flags = fcntl(STDIN_FILENO, F_GETFL);
  if (flags < 0) return true;
  bool restore = !(flags & O_NONBLOCK);
  if (restore && fcntl(STDIN_FILENO, F_SETFL, flags | O_NONBLOCK) < 0) return true;
  ssize_t n = read(STDIN_FILENO, bytes, sizeof(bytes));
  int error = errno;
  if (restore && fcntl(STDIN_FILENO, F_SETFL, flags) < 0) return true;
  return n == 0 || (n < 0 && error != EINTR && error != EAGAIN);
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
static int status_code(int status) {
  return (int)femu_exec_status(WIFEXITED(status) ? WEXITSTATUS(status) : 1,
                               WIFSIGNALED(status) ? WTERMSIG(status) : 0);
}

static pid_t collect(pid_t pid, int *status, int flags) {
  pid_t result;
  do result = waitpid(pid, status, flags); while (result < 0 && errno == EINTR);
  return result;
}

static void pause_poll(void) {
  struct timespec delay = {0, 10000000};
  nanosleep(&delay, NULL);
}

static const femu_json_val_t *field(const femu_json_val_t *obj, const char *key) {
  return femu_json_object_get(obj, femu_slice_from_cstr(key));
}

static bool install(const char *name, const femu_json_val_t *value, const char *suffix) {
  if (!value || value->kind != FEMU_JSON_STRING) return false;
  femu_slice_t s = value->u.str_val;
  char *v = malloc(s.len + strlen(suffix) + 1);
  if (!v) return false;
  memcpy(v, s.ptr, s.len);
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
  const char *bucket = femu_storage_default_suffix(x->cfg.profile.kind == FEMU_PROFILE_STRICT, x->cfg.storage_settings);
  const char *escaped = (const char *)quoted.ptr + 1;
  int n = (int)quoted.len - 2;
  char *json = NULL;
  if (asprintf(&json, "{\"databaseURL\":\"https://%.*s-default-rtdb.firebaseio.com\",\"projectId\":\"%.*s\",\"storageBucket\":\"%.*s.%s\"}",
               n, escaped, n, escaped, n, escaped, bucket) < 0) return false;
  bool ok = setenv("FIREBASE_CONFIG", json, 0) == 0;
  free(json);
  return ok;
}

static bool prepare(const execution *x, femu_slice_t bytes) {
  femu_arena_t arena;
  femu_json_val_t doc;
  if (!femu_arena_init(&arena, 65536)) return false;
  bool ok = femu_json_parse(bytes, &arena, &doc) == FEMU_JSON_OK && doc.kind == FEMU_JSON_OBJECT;
  const femu_json_val_t *env = ok ? field(&doc, "environment") : NULL;
  ok = env && env->kind == FEMU_JSON_OBJECT &&
       install("FIREEMU_CONTROL_TOKEN", field(&doc, "controlToken"), "") &&
       install("FIREEMU_CONTROL_URL", field(&doc, "controlUrl"), "/v1/") &&
       install("GCLOUD_PROJECT", field(env, "GCLOUD_PROJECT"), "") &&
       install("GOOGLE_CLOUD_PROJECT", field(env, "GOOGLE_CLOUD_PROJECT"), "") && firebase_config(x, &arena);
  for (size_t i = 0; ok && i < ROUTES; ++i) {
    const femu_json_val_t *v = field(env, routes[i].key);
    if (v) ok = install(routes[i].key, v, "");
    else if (x->deny && x->values[i] && !x->allowed[i]) {
      fprintf(stderr, "error: %s was not replaced by a bound listener\n", routes[i].key);
      ok = false;
    } else if (!x->quiet && x->started[routes[i].service] && x->values[i] && !x->allowed[i]) {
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
  pid_t child = fork();
  if (child < 0) { perror("error: fork command"); return 1; }
  if (!child) {
    if (owner >= 0) close(owner);
    child_setup(group);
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
  if (group && femu_process_group_lead(child)) {
    int error = errno;
    /* The child also sets its group before exec. Accept EPERM only after confirming that group. */
    bool grouped = error == EPERM && getpgid(child) == child;
    if (femu_exec_group_failed(error != EACCES && error != ESRCH, grouped)) {
      errno = error;
      perror("error: setpgid command");
      kill(child, SIGKILL);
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
    if (result < 0) return 1;
    if (result == child) break;
    if (forced) {
      kill(target, SIGKILL);
      if (*daemon > 0) kill(*daemon, SIGKILL);
      if (collect(child, &status, 0) < 0) return 1;
      break;
    }
    if (!until.tv_sec && (pending || *daemon < 0 || owner_closed(x))) {
      int sig = pending && pending != SIGINT ? SIGTERM : SIGINT;
      if (group || pending != SIGINT) kill(target, sig);
      clock_gettime(CLOCK_MONOTONIC, &until);
      until.tv_sec += 10;
    }
    if (until.tv_sec) {
      struct timespec now;
      clock_gettime(CLOCK_MONOTONIC, &now);
      if (now.tv_sec > until.tv_sec || (now.tv_sec == until.tv_sec && now.tv_nsec >= until.tv_nsec))
        kill(target, SIGKILL);
    }
    pause_poll();
  }
  if (group) kill(target, SIGKILL);
  return *daemon < 0 ? 1 : status_code(status);
}

static bool run_seed(execution *x, int owner, pid_t *daemon, const uint8_t *data, size_t n,
                     femu_ready_file_t *published) {
  struct stat st;
  if (x->seed_ready && (lstat(x->seed_ready, &st) == 0 || errno != ENOENT)) {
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
  if (!n || data[0] != '{') return false;
  uint8_t *json = malloc(sizeof(prefix) + n);
  if (!json) return false;
  memcpy(json, prefix, sizeof(prefix) - 1);
  memcpy(json + sizeof(prefix) - 1, data + 1, n - 1);
  bool ok = femu_ready_file_publish(published, x->seed_ready, femu_slice_from_bytes(json, sizeof(prefix) + n - 2));
  free(json);
  if (!ok) fprintf(stderr, "error: cannot publish ready file %s\n", x->seed_ready);
  return ok;
}

static int supervise(execution *x) {
  char directory[PATH_MAX] = "/tmp/femu-exec-XXXXXX", path[PATH_MAX + 16];
  int owner[2], status, rc = 1;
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
      fprintf(stderr, "error: up stopped before ready.json was available\n");
      if (result > 0 && status_code(status)) rc = status_code(status);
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
    if (!complete) fprintf(stderr, "error: cannot read complete ready.json\n");
    else if (!prepare(x, femu_slice_from_bytes(data, n)))
      fprintf(stderr, "error: cannot parse ready.json or install command environment\n");
    else if (x->ready && !femu_ready_file_publish(&published, x->ready, femu_slice_from_bytes(data, n))) {
      int error = errno ? errno : EINVAL;
      fprintf(stderr, "error: ready file: %s (os error %d)\n", strerror(error), error);
    } else if (pending) break;
    else if (owner_closed(x)) rc = 0;
    else {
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
  if (!x->quiet) femu_cli_announce_stop(pending);
  femu_ready_file_withdraw(&seeded);
  femu_ready_file_withdraw(&published);
  /* EOF is the graceful shutdown request. Wait for export before returning. */
  close(owner[1]);
  while (daemon > 0) {
    if (forced) kill(daemon, SIGKILL);
    pid_t result = collect(daemon, &status, WNOHANG);
    if (result != 0) {
      if ((result < 0 || status_code(status)) && !rc) rc = 1;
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

static const char *summary(const execution *x) {
  if (*x->description) return x->description;
  return x->no_discovery ? "none (--no-config-discovery); built-in defaults apply, so no Security Rules are loaded" :
    "none found (no fireemu.toml or fireemu.json in the working directory, no firebase.json in it or the parents the search may enter); built-in defaults apply, so no Security Rules are loaded";
}

/* Emit the same two-space indentation and empty containers as serde_json. */
typedef struct { int depth; bool empty; } writer;

static void quote(const char *s) {
  if (!s) {
    fputs("null", stdout);
    return;
  }
  putchar('"');
  for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
    switch (*p) {
      case '"': fputs("\\\"", stdout); break;
      case '\\': fputs("\\\\", stdout); break;
      case '\n': fputs("\\n", stdout); break;
      case '\r': fputs("\\r", stdout); break;
      case '\t': fputs("\\t", stdout); break;
      case '\b': fputs("\\b", stdout); break;
      case '\f': fputs("\\f", stdout); break;
      default: if (*p < 32) printf("\\u%04x", *p); else putchar(*p);
    }
  }
  putchar('"');
}

static void item(writer *w, const char *key) {
  if (!w->empty) putchar(',');
  if (w->depth) printf("\n%*s", w->depth * 2, "");
  if (key) printf("\"%s\": ", key);
  w->empty = false;
}

static void begin(writer *w, const char *key, char c) {
  item(w, key);
  putchar(c);
  w->depth++;
  w->empty = true;
}

static void end(writer *w, char c) {
  w->depth--;
  if (!w->empty) printf("\n%*s", w->depth * 2, "");
  putchar(c);
  w->empty = false;
}

static void string(writer *w, const char *key, const char *value) {
  item(w, key);
  quote(value);
}

static void boolean(writer *w, const char *key, bool value) {
  item(w, key);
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
      size_t i = s == FS && j < 2 ? 1 - j : j;
      if ((int)routes[i].service != s) continue;
      const char *key = routes[i].key;
      char value[96];
      bool jwks = !strcmp(key, "FIREEMU_APP_CHECK_JWKS_URL");
      bool http = jwks || !strcmp(key, "STORAGE_EMULATOR_HOST") || s == EVENTARC;
      snprintf(value, sizeof(value), "%s%s%s", http ? "http://" : "", address, jwks ? "/v1/jwks" : "");
      if (jwks && (!x->started[AUTH] || !strcmp(address, "127.0.0.1:0")))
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
    for (size_t i = 0; i < ROUTES; ++i) if (refused(x, i)) string(w, NULL, routes[i].key);
    end(w, ']');
    begin(w, "inherited", '[');
  } else {
    puts("\nenvironment");
    settings(NULL, x);
  }
  for (size_t i = 0; i < ROUTES; ++i) {
    if (!x->values[i]) continue;
    bool replaced = x->started[routes[i].service];
    if (w) {
      begin(w, NULL, '{');
      string(w, "disposition", replaced ? "overridden" : x->allowed[i] ? "kept-allowed" : "kept-service-not-started");
      string(w, "name", routes[i].key);
      string(w, "service", names[routes[i].service]);
      string(w, "value", x->values[i]);
      end(w, '}');
    } else {
      const char *what = replaced ? "replaced by this run's value" : x->allowed[i] ? "kept (allowed)" :
        refused(x, i) ? "denied: this run does not start the service" : "kept: this run does not start the service";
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

static bool outside_export(femu_slice_t path) {
  if (path.len && path.ptr[0] == '/') return true;
  for (size_t i = 0; i + 1 < path.len; ++i)
    if ((!i || path.ptr[i - 1] == '/') && path.ptr[i] == '.' && path.ptr[i + 1] == '.' &&
        (i + 2 == path.len || path.ptr[i + 2] == '/')) return true;
  return false;
}

static const char *section_problem(const femu_json_val_t *section, const char *name, char *detail, size_t cap) {
  const char *why = NULL;
  if (section->kind != FEMU_JSON_OBJECT) why = "is not an object";
  else {
    const femu_json_val_t *path = field(section, "path"), *meta = field(section, "metadata_file");
    if (!path || path->kind != FEMU_JSON_STRING) why = "has no string \"path\"";
    else if (meta && meta->kind != FEMU_JSON_STRING) why = "has a non-string \"metadata_file\"";
    else {
      bool bad_path = !path->u.str_val.len || outside_export(path->u.str_val);
      if (!bad_path && (!meta || !outside_export(meta->u.str_val))) return NULL;
      femu_slice_t value = (bad_path ? path : meta)->u.str_val;
      snprintf(detail, cap, "the %s section of the export manifest names the %s \"%.*s\", which is not inside the export directory",
               name, bad_path ? "path" : "metadata file", (int)value.len, (const char *)value.ptr);
      return detail;
    }
  }
  snprintf(detail, cap, "the %s section of the export manifest %s", name, why);
  return detail;
}

static const char *manifest_problem(femu_slice_t data, femu_arena_t *arena, char *detail, size_t cap) {
  femu_json_val_t doc;
  if (femu_json_parse(data, arena, &doc) != FEMU_JSON_OK) return "invalid export manifest JSON";
  if (doc.kind != FEMU_JSON_OBJECT) return "the export manifest is not a JSON object";
  const femu_json_val_t *version = field(&doc, "version");
  if (!version || version->kind != FEMU_JSON_STRING) return "the export manifest has no string \"version\"";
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
      if (!db || db->kind != FEMU_JSON_STRING) return "a fireemu.firestoreDatabases entry has no string \"database\"";
      if (!db->u.str_val.len || femu_slice_eq(db->u.str_val, femu_slice_from_cstr("(default)")))
        return "the default database belongs in the official firestore section";
      const char *problem = section_problem(item, "firestore", detail, cap);
      if (problem) return problem;
    }
  }
  /* Match artifact_read_manifest in the Auth importer. */
  const femu_json_val_t *auth = field(&doc, "auth");
  if (!auth) return "the export manifest has no auth section";
  if (doc.u.object_val.count != 2 || auth->u.object_val.count != 2)
    return "expected only version and auth with path and version in the export manifest";
  const femu_json_val_t *auth_version = field(auth, "version");
  if (!auth_version || auth_version->kind != FEMU_JSON_STRING) return "missing string version in the auth section";
  if (!femu_slice_eq(field(auth, "path")->u.str_val, femu_slice_from_cstr("auth_export")))
    return "the auth path must be auth_export";
  return NULL;
}

static bool check_import(execution *x, const char *cwd, const char *dir) {
  if (!cwd) return false;
  x->resolved = !strcmp(x->import_dir, ".") ? strdup(cwd) : absolute_path(x->import_dir);
  if (!x->resolved) return false;
  struct stat st;
  if (lstat(dir, &st)) {
    int e = errno;
    if (e == ENOENT && x->export_dir) {
      char *dest = absolute_path(x->export_dir);
      if (!dest) return false;
      bool same = !strcmp(x->resolved, dest);
      free(dest);
      if (same) return true;
    }
    return asprintf(&x->import_error, "import: %s: cannot inspect it: %s (os error %d)", dir, strerror(e), e) >= 0;
  }
  if (!S_ISDIR(st.st_mode))
    return asprintf(&x->import_error, "import: %s: %s", dir, S_ISLNK(st.st_mode) ?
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
      why = ferror(stream) ? "cannot read the export manifest" : n == cap ? "the export manifest exceeds 4 MiB" :
        manifest_problem(femu_slice_from_bytes(data, n), &arena, detail, sizeof(detail));
      femu_arena_destroy(&arena);
      free(data);
    }
    fclose(stream);
  }
  return !why || asprintf(&x->import_error, "import: %s%s%s: %s", dir, *dir && dir[strlen(dir)-1] == '/' ? "" : "/", file, why) >= 0;
}

static bool check_text_file(execution *x, const char *cwd) {
  const char *path = x->cfg.firestore_text_index_file;
  x->text_file = *path ? absolute_path(path) : strdup("");
  if (!x->text_file) return false;
  const char *slash = x->canonical ? strrchr(x->canonical, '/') : NULL;
  if (slash && *path != '/' && cwd) {
    int n = (int)(slash - x->canonical);
    if (((size_t)n != strlen(cwd) || strncmp(cwd, x->canonical, (size_t)n)) &&
        asprintf(&x->text_warning, "firestore.textIndexDefinitionFile is written as %s in %s, which is in %.*s; a path in the canonical configuration resolves against the working directory (%s), so this run reads %s, and a run from %.*s would read %.*s/%s",
                 path, slash + 1, n, x->canonical, cwd, x->text_file, n, x->canonical, n, x->canonical, path) < 0) return false;
  }
  if (!x->started[FS]) return true;
  struct stat st;
  if (!stat(path, &st)) {
    if (!S_ISREG(st.st_mode)) return asprintf(&x->text_error, "text index file %s: not a regular file", path) >= 0;
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd >= 0) { close(fd); return true; }
  }
  int error = errno;
  return asprintf(&x->text_error, "text index file %s: %s (os error %d)", path, strerror(error), error) >= 0;
}

static void plan_json(const execution *x, const char *cwd) {
  writer output = {0, true}, *w = &output;
  begin(w, NULL, '{');
  string(w, "command", x->up_mode ? "up" : "exec");
  begin(w, "configuration", '{');
  string(w, "canonical", x->canonical);
  string(w, "firebaseJson", x->firebase_path);
  string(w, "summary", summary(x));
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
  if (x->up_mode) string(w, "exec", NULL);
  else {
    begin(w, "exec", '{');
    if (x->script) string(w, "script", x->script);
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
    string(w, "language", plan->is_python ? "python" : "node");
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
  item(w, "planVersion");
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
    string(w, "address", *x->address[i] ? x->address[i] : NULL);
    boolean(w, "auxiliary", i >= HUB);
    string(w, "name", names[i]);
    string(w, "note", x->note[i]);
    string(w, "reason", x->reason[i]);
    boolean(w, "start", x->started[i]);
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
         x->up_mode ? "up" : "exec", x->id, x->source, femu_profile_name(x->cfg.profile.kind), x->cfg.profile.production_exact ? ", productionExact" : "", summary(x));
  if (cwd) printf("working dir:     %s\n", cwd);
  overrides(NULL, x);
  if (x->script) {
    fputs("script:          ", stdout);
    display(x->script);
    putchar('\n');
  } else if (!x->up_mode) {
    printf("command:        ");
    for (char **p = x->command; *p; ++p) {
      putchar(' ');
      display(*p);
    }
    putchar('\n');
  }
  puts("\nservices");
  for (int i = 0; i < DATACONNECT; ++i) {
    printf("  %-10s %-5s ", names[i], x->started[i] ? "start" : "off");
    print_one_line(x->started[i] ? x->address[i] : x->reason[i]);
    if (x->note[i]) printf(" (%s)", x->note[i]);
    putchar('\n');
  }
  for (size_t k = 0; k < x->plan_count; ++k) {
    const function_plan *plan = &x->plans[k];
    printf("\nFunctions codebase %s: ", plan->name);
    display(plan->function_source);
    putchar('\n');
    if (plan->runner.source) printf("  runner: %s\n", plan->runner.path);
    if (plan->is_python && plan->runner.source) {
      printf("  python %s (%s)\n", plan->python.version, plan->python.interpreter);
      if (*plan->python.admin) printf("      firebase-admin %s\n", plan->python.admin);
      printf("      firebase-functions %s\n", plan->python.sdk);
    } else if (plan->node.source) printf("  Node.js: %s (v%s)\n", plan->node.path, plan->node.version);
  }
  environment(NULL, x);
  if (x->import_dir || x->text_file) puts("\npaths (resolved as the run opens them)");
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

static bool check_functions(const execution *run, function_plan *x) {
  const char *runtime = x->runtime;
  if (!femu_functions_runtime_supported(runtime)) {
    fprintf(stderr, "error: unsupported runtime %s; expected nodejs<major> or python310 to python314\n", runtime);
    return false;
  }
  const char *original_source = x->function_source;
  x->is_python = femu_functions_python(x->function_source, runtime);
  if (x->is_python && x->function_source != x->absolute_source && realpath(x->function_source, x->absolute_source))
    x->function_source = x->absolute_source;
  struct stat st;
  x->missing_function_source = stat(x->function_source, &st) || !S_ISDIR(st.st_mode);
  if (x->missing_function_source)
    return asprintf(&x->function_error, "the Functions codebase \"%s\": source \"%s\" is not a directory", x->name,
                    x->function_source) >= 0;
  if (run->cfg.functions_runner) {
    char dir[PATH_MAX], executable[PATH_MAX];
    if (realpath(x->function_source, dir) && femu_resolve_custom_runner(run->cfg.functions_runner[0], dir, executable))
      return true;
    return asprintf(&x->function_error, "the Functions codebase \"%s\": functions.runner executable not found or not executable", x->name) >= 0;
  }
  if (x->is_python) {
    char error[8192];
    if (!femu_python_preflight(original_source, runtime, &x->python, error, sizeof error))
      return asprintf(&x->function_error, "the Functions codebase \"%s\": %s", x->name, error) >= 0;
    if (!femu_find_python_runner(x->runner.path, error, sizeof error))
      return asprintf(&x->function_error, "the Functions codebase \"%s\": %s", x->name, error) >= 0;
    x->runner.source = "python";
    return true;
  }
  femu_find_runner(&x->runner);
  if (!x->runner.source) return asprintf(&x->function_error, "the Functions codebase \"%s\": femu_runner.mjs not found", x->name) >= 0;
  else if (!femu_find_worker_node(&x->node)) return asprintf(&x->function_error, "the Functions codebase \"%s\": no usable Node.js found", x->name) >= 0;
  return true;
}

static int execute(execution *x) {
  if (x->attach) {
    if (femu_cli_attach_environment(x->project) || !handlers(notify, false)) return 1;
    pid_t daemon = 0;
    return run_child(x, -1, &daemon);
  }
  int result = load_configuration(x);
  if (result) return result;
  if (x->inspect && femu_inspect_runner(x->cfg.functions_runner)) return 1;
  if (x->write_indexes && x->cfg.profile.kind != FEMU_PROFILE_STRICT) {
    fprintf(stderr, "error: --write-missing-indexes requires the strict profile (the emulator profile assumes all composite indexes)\n");
    return 1;
  }
  if (x->seed_ready && !x->seed) return usage("--seed-ready-file requires --seed");
  if (x->seed_ready && x->ready) {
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
    if (x->cfg.has_text_index_file && !check_text_file(x, cwd)) {
      free(cwd);
      return 1;
    }
    bool checked = true;
    if (x->import_dir) {
      size_t length = strlen(x->import_dir);
      while (length > 1 && x->import_dir[length - 1] == '/') --length;
      char *dir = strndup(x->import_dir, length);
      checked = dir && check_import(x, cwd, dir);
      free(dir);
    }
    if (!checked) {
      perror("error: cannot inspect import");
      free(cwd);
      return 1;
    }
    if (x->json) plan_json(x, cwd);
    else plan_text(x, cwd);
    fflush(stdout);
    free(cwd);
    if (x->hosting_error) fprintf(stderr, "error: %s\n", x->hosting_error);
    for (size_t i = 0; i < x->plan_count; ++i)
      if (x->plans[i].function_error) fprintf(stderr, "error: %s\n", x->plans[i].function_error);
    if (x->text_error) fprintf(stderr, "error: %s\n", x->text_error);
    if (x->import_error) fprintf(stderr, "error: %s\n", x->import_error);
  }
  if (*x->denial) {
    fprintf(stderr, "error: %s\n", x->denial);
    return 1;
  }
  if (x->plan) return x->text_error || x->hosting_error || x->import_error || x->function_error ? 1 : 0;
  if (!x->quiet) {
    for (size_t i = 0; i < ROUTES; ++i)
      if (x->warnings[i] && !x->started[routes[i].service]) fprintf(stderr, "warning: %s\n", x->warnings[i]);
  }
  return supervise(x);
}

int femu_cli_exec(int argc, char **argv) {
  execution x = {0};
  x.up = calloc((size_t)argc + 8, sizeof(char *));
  if (!x.up) return 1;
  x.allow_list = calloc((size_t)argc, sizeof(char *));
  int rc = x.allow_list ? parse(&x, argc, argv) : 1;
  if (!rc) rc = execute(&x);
  for (size_t i = 0; i < ROUTES; ++i) {
    free(x.values[i]);
    free(x.display[i]);
    free(x.warnings[i]);
  }
  femu_config_destroy(&x.cfg);
  free(x.resolved);
  free(x.text_error);
  free(x.text_file);
  free(x.text_warning);
  for (size_t i = 0; x.plans && i < x.plan_count; ++i) free(x.plans[i].function_error);
  free(x.plans);
  free(x.import_error);
  femu_arena_destroy(&x.hosting.arena);
  free(x.fb);
  free(x.canonical);
  free(x.firebase_path);
  free(x.allow_list);
  free(x.up);
  return rc;
}
