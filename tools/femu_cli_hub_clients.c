#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "femu_cli_hub_clients.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <curl/curl.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#include "femu_config.h"
#include "femu_firebase_json.h"
#include "femu_json.h"

typedef struct {
  femu_arena_t arena;
  char project[64];
  femu_json_val_t locator;
  const char *method, *path, *body;
  char *response;
  size_t length;
  long status;
} client_t;

static int error(int code, const char *fmt, ...) {
  va_list args;
  va_start(args, fmt);
  fputs("error: ", stderr);
  vfprintf(stderr, fmt, args);
  va_end(args);
  fputc('\n', stderr);
  return code;
}

static char *format(client_t *c, const char *fmt, ...) {
  va_list args;
  va_start(args, fmt);
  int n = vsnprintf(NULL, 0, fmt, args);
  va_end(args);
  if (n < 0) return NULL;
  char *s = femu_arena_alloc(&c->arena, (size_t)n + 1);
  if (!s) return NULL;
  va_start(args, fmt);
  vsnprintf(s, (size_t)n + 1, fmt, args);
  va_end(args);
  return s;
}

static const femu_json_val_t *field(const femu_json_val_t *v, const char *key) {
  return v && v->kind == FEMU_JSON_OBJECT ? femu_json_object_get(v, femu_slice_from_cstr(key)) : NULL;
}

static char *string(client_t *c, const femu_json_val_t *v) {
  if (!v || v->kind != FEMU_JSON_STRING) return NULL;
  femu_slice_t s = v->u.str_val;
  if (s.len && memchr(s.ptr, 0, s.len)) return NULL;
  return format(c, "%.*s", (int)s.len, s.len ? (const char *)s.ptr : "");
}

static char *quote(client_t *c, const char *s) {
  femu_json_val_t v = {.kind = FEMU_JSON_STRING, .u.str_val = femu_slice_from_cstr(s)};
  femu_slice_t out;
  if (femu_json_write(&v, &c->arena, &out) != FEMU_JSON_OK) return NULL;
  return format(c, "%.*s", (int)out.len, (const char *)out.ptr);
}

static bool trusted(const char *path, bool directory) {
  struct stat st;
  return lstat(path, &st) == 0 && (directory ? S_ISDIR(st.st_mode) : S_ISREG(st.st_mode)) &&
         st.st_uid == geteuid() && !(st.st_mode & 022);
}

static int resolve(client_t *c, const char *requested) {
  char dir[PATH_MAX], err[1400] = {0};
  if (!getcwd(dir, sizeof(dir))) return error(1, "cannot determine working directory");
  const char *config = NULL, *firebase = NULL;
  if (trusted(dir, true)) {
    if (trusted("fireemu.toml", false)) config = "fireemu.toml";
    if (trusted("fireemu.json", false)) {
      if (config) return error(1, "both fireemu.toml and fireemu.json exist; remove one or select a file with --config");
      config = "fireemu.json";
    }
    while (!config && trusted(dir, true)) {
      char *candidate = format(c, "%s/firebase.json", dir);
      if (!candidate) return error(1, "out of memory");
      if (trusted(candidate, false)) {
        firebase = candidate;
        break;
      }
      char *slash = strrchr(dir, '/');
      if (!slash || slash == dir) break;
      *slash = 0;
    }
  }
  femu_config_t *cfg = calloc(1, sizeof(*cfg));
  if (!cfg) return error(1, "out of memory");
  bool ok = !config || femu_config_load_cli(config, cfg, NULL, NULL, NULL, NULL);
  if (ok && cfg->firebase_json[0]) firebase = cfg->firebase_json;
  if (ok) ok = femu_firebase_json_resolve_project(firebase, NULL, true, requested, cfg->auth_project,
                                                  c->project, sizeof(c->project), NULL, err, sizeof(err));
  const char *note = config ? format(c, "%s (found in the working directory)", config) :
                     firebase ? "firebase.json (found in the working directory)" :
                     "none found (no fireemu.toml or fireemu.json in the working directory, no firebase.json in it or the parents the search may enter); built-in defaults apply, so no Security Rules are loaded";
  if (config) femu_config_destroy(cfg);
  free(cfg);
  if (!ok) return *err ? error(1, "%s", err) : 1;
  if (strchr(c->project, '/')) return error(1, "invalid project id");
  const char *tmp = getenv("TMPDIR");
  if (!tmp || !*tmp) tmp = "/tmp";
  char *path = format(c, "%s%shub-%s.json", tmp, tmp[strlen(tmp)-1] == '/' ? "" : "/", c->project);
  if (!path) return error(1, "out of memory");
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) {
    if (errno != ENOENT) return error(1, "%s: %s", path, errno == ELOOP ? "is not a regular file" : strerror(errno));
    const char *source = requested ? "--project" : "default";
    if (requested && strcmp(requested, c->project)) source = format(c, "alias \"%s\" in ./.firebaserc", requested);
    else if (!requested && strcmp(c->project, "demo-app")) source = config ? "daemon.authProject" : "default in ./.firebaserc";
    if (!note) return error(1, "out of memory");
    return error(1, "no running fireemu suite for %s (%s; config: %s) was found: %s does not exist. Start one with `fireemu up --project %s`, or name the project with --project.",
                 c->project, source ? source : "default", note, path, c->project);
  }
  struct stat st;
  const char *why = NULL;
  if (fstat(fd, &st) || !S_ISREG(st.st_mode)) why = "is not a regular file";
  else if (st.st_uid != geteuid()) why = "belongs to another user";
  else if (st.st_mode & 022) why = "is writable by another user";
  else if (st.st_size > 65536) why = "is larger than a locator document";
  uint8_t *data = femu_arena_alloc(&c->arena, 65537);
  if (!data) why = "out of memory";
  size_t n = 0;
  while (!why && n < 65537) {
    ssize_t count = read(fd, data + n, 65537 - n);
    if (count < 0 && errno == EINTR) continue;
    if (count < 0) why = strerror(errno);
    if (count <= 0) break;
    n += (size_t)count;
  }
  close(fd);
  if (n > 65536) why = "is larger than a locator document";
  if (why) return error(1, "%s: %s", path, why);
  if (femu_json_parse(femu_slice_from_bytes(data, n), &c->arena, &c->locator) != FEMU_JSON_OK)
    return error(1, "%s does not parse", path);
  return 0;
}

static bool safe_text(const char *s) {
  if (!s || !*s) return false;
  for (; *s; ++s) if ((unsigned char)*s <= 32 || *s == 127) return false;
  return true;
}

static char *origin_url(client_t *c, char *origin) {
  if (!origin || strncmp(origin, "http://", 7)) return NULL;
  char *host = origin + 7;
  host[strcspn(host, "/")] = 0;
  char *port = strrchr(host, ':');
  if (!port) return NULL;
  *port++ = 0;
  struct in_addr ip;
  if (strcmp(host, "localhost") && strcmp(host, "[::1]") &&
      (inet_pton(AF_INET, host, &ip) != 1 || (ntohl(ip.s_addr) >> 24) != 127)) return NULL;
  if (!*port || port[strspn(port, "0123456789")] || strtoul(port, NULL, 10) > 65535) return NULL;
  return format(c, "http://%s:%s/", host, port);
}

static curl_socket_t loopback_socket(void *ctx, curlsocktype purpose, struct curl_sockaddr *address) {
  (void)ctx;
  if (purpose != CURLSOCKTYPE_IPCXN) return CURL_SOCKET_BAD;
  if (address->family == AF_INET && address->addrlen >= sizeof(struct sockaddr_in)) {
    const struct sockaddr_in *v4 = (const void *)&address->addr;
    if ((ntohl(v4->sin_addr.s_addr) >> 24) != 127) return CURL_SOCKET_BAD;
  } else if (address->family == AF_INET6 && address->addrlen >= sizeof(struct sockaddr_in6)) {
    const struct sockaddr_in6 *v6 = (const void *)&address->addr;
    if (!IN6_IS_ADDR_LOOPBACK(&v6->sin6_addr)) return CURL_SOCKET_BAD;
  } else return CURL_SOCKET_BAD;
  return socket(address->family, address->socktype, address->protocol);
}

/* libcurl delivers body bytes with size == 1. */
static size_t receive(char *data, size_t size, size_t n, void *ctx) {
  client_t *c = ctx;
  if (size != 1 || !femu_hub_response_fits(c->length, n)) return 0;
  memcpy(c->response + c->length, data, n);
  c->length += n;
  c->response[c->length] = 0;
  return n;
}

static CURLcode request(client_t *c, const char *url, const char *token) {
  CURL *curl = curl_easy_init();
  if (!curl) return CURLE_FAILED_INIT;
  struct curl_slist *headers = NULL;
  CURLcode result = CURLE_OUT_OF_MEMORY;
  c->response = femu_arena_alloc(&c->arena, 1048577);
  if (!c->response) goto done;
  c->response[0] = 0;
  if (token) {
    char *auth = format(c, "Authorization: Bearer %s", token);
    if (!auth || !(headers = curl_slist_append(NULL, auth))) goto done;
  }
  if (c->body) {
    struct curl_slist *next = curl_slist_append(headers, "Content-Type: application/json");
    if (!next) goto done;
    headers = next;
  }
#define SET(option, value) do { result = curl_easy_setopt(curl, CURLOPT_##option, value); if (result) goto done; } while (0)
  SET(URL, url);
  SET(PROXY, "");
  SET(OPENSOCKETFUNCTION, loopback_socket);
  SET(TIMEOUT_MS, 5000L);
  SET(HTTP_VERSION, CURL_HTTP_VERSION_1_1);
  SET(HTTPHEADER, headers);
  SET(REQUEST_TARGET, c->path);
  SET(CUSTOMREQUEST, c->method);
  if (c->body) SET(POSTFIELDS, c->body);
  SET(WRITEFUNCTION, receive);
  SET(WRITEDATA, c);
#undef SET
  result = curl_easy_perform(curl);
  if (!result) result = curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &c->status);
done:
  curl_easy_cleanup(curl);
  curl_slist_free_all(headers);
  return result;
}

static char *trim(char *s) {
  while (isspace((unsigned char)*s)) ++s;
  size_t n = strlen(s);
  while (n && isspace((unsigned char)s[n-1])) s[--n] = 0;
  return s;
}

static const char *hub_origin(client_t *c) {
  const femu_json_val_t *a = field(&c->locator, "origins");
  if (!a || a->kind != FEMU_JSON_ARRAY || !a->u.array_val.count) return NULL;
  return origin_url(c, string(c, a->u.array_val.items));
}

/* Keep byte order identical to the reference's BTreeMap. */
static const struct { const char *key, *service; } variables[] = {
  {"CLOUD_EVENTARC_EMULATOR_HOST", "eventarc"},
  {"CLOUD_TASKS_EMULATOR_HOST", "tasks"},
  {"DATA_CONNECT_EMULATOR_HOST", "dataconnect"},
  {"FIREBASE_AUTH_EMULATOR_HOST", "auth"},
  {"FIREBASE_CONFIG", NULL},
  {"FIREBASE_DATABASE_EMULATOR_HOST", "database"},
  {"FIREBASE_DATACONNECT_EMULATOR_HOST", "dataconnect"},
  {"FIREBASE_DATA_CONNECT_EMULATOR_HOST", "dataconnect"},
  {"FIREBASE_EMULATOR_HUB", "hub"},
  {"FIREBASE_FIRESTORE_EMULATOR_ADDRESS", "firestore"},
  {"FIREBASE_LOGGING_EMULATOR_HOST", "logging"},
  {"FIREBASE_STORAGE_EMULATOR_ADMIN_CAPABILITY", NULL},
  {"FIREBASE_STORAGE_EMULATOR_HOST", "storage"},
  {"FIREEMU_APP_CHECK_EMULATOR_HOST", "appcheck"},
  {"FIREEMU_APP_CHECK_JWKS_URL", NULL},
  {"FIREEMU_CONTROL_TOKEN", NULL},
  {"FIREEMU_CONTROL_URL", NULL},
  {"FIREEMU_FUNCTIONS_HOST", "functions"},
  {"FIREEMU_HOSTING_HOST", "hosting"},
  {"FIRESTORE_EMULATOR_HOST", "firestore"},
  {"GCLOUD_PROJECT", NULL},
  {"GOOGLE_CLOUD_PROJECT", NULL},
  {"GOOGLE_CLOUD_QUOTA_PROJECT", NULL},
  {"PUBSUB_EMULATOR_HOST", "pubsub"},
  {"STORAGE_EMULATOR_HOST", "storage"}
};

static int environment(client_t *c, bool json, bool shell) {
  const femu_json_val_t *map = field(&c->locator, "fireemuEnvironment");
  const char *url = hub_origin(c);
  if (field(&c->locator, "origins") && !url) return error(1, "invalid Hub origin");
  c->method = "GET";
  c->path = "/emulators";
  femu_json_val_t services;
  bool live = url && !request(c, url, NULL) && c->status == 200 &&
              femu_json_parse(femu_slice_from_bytes((uint8_t *)c->response, c->length), &c->arena, &services) == FEMU_JSON_OK &&
              services.kind == FEMU_JSON_OBJECT;
  /* The locator preserves per-run overrides and values that /emulators cannot describe. */
  if (map && map->kind != FEMU_JSON_OBJECT) map = NULL;
  if (!map && !live) return error(1, "the running suite locator does not carry fireemuEnvironment (start the suite with a current fireemu build)");
  bool first = true;
  if (json) putchar('{');
  for (size_t i = 0; i < sizeof(variables)/sizeof(*variables); ++i) {
    const char *key = variables[i].key;
    char *value = string(c, field(map, key));
    if (!map && variables[i].service) {
      const femu_json_val_t *service = field(&services, variables[i].service);
      const char *host = string(c, field(service, "host"));
      const femu_json_val_t *port = field(service, "port");
      if (host && port && port->kind == FEMU_JSON_INT64 && port->u.int64_val > 0 && port->u.int64_val <= 65535)
        value = format(c, "%s%s:%d", !strcmp(key, "STORAGE_EMULATOR_HOST") ? "http://" : "", host, (int)port->u.int64_val);
    }
    if (!value) continue;
    if (json) {
      char *quoted = quote(c, value);
      if (!quoted) return error(1, "out of memory");
      printf("%s\n  \"%s\": %s", first ? "" : ",", key, quoted);
    } else if (shell) {
      printf("export %s='", key);
      for (; *value; ++value) {
        if (*value == '\'') fputs("'\\''", stdout);
        else putchar((unsigned char)*value);
      }
      puts("'");
    } else printf("%s=%s\n", key, value);
    first = false;
  }
  if (json) puts(first ? "}" : "\n}");
  return 0;
}

static int duration(client_t *c, const char *raw) {
  char *copy = format(c, "%s", raw);
  if (!copy) return error(1, "out of memory");
  char *s = trim(copy);
  if (*s == 'P' || !strncmp(s, "-P", 2)) {
    char *q = quote(c, s);
    if (!q) return error(1, "out of memory");
    c->body = format(c, "{\"duration\":%s}", q);
    return 0;
  }
  errno = 0;
  char *suffix;
  long long n = strtoll(s, &suffix, 10);
  bool ms = !strcmp(suffix, "ms");
  int factor = !strcmp(suffix, "m") ? 60 : !strcmp(suffix, "h") ? 3600 : 1;
  if (errno || s == suffix || (*suffix && !ms && factor == 1 && strcmp(suffix, "s"))) {
    size_t len = strlen(s);
    return error(2, "invalid duration \"%s\"%s", raw, len && strchr("smh", s[len-1]) ? "" :
                 "; use e.g. 30s, 5m, 2h, 500ms, or ISO 8601 (PT5M)");
  }
  if (n > LLONG_MAX / factor) n = LLONG_MAX;
  else if (n < LLONG_MIN / factor) n = LLONG_MIN;
  else n *= factor;
  c->body = format(c, "{\"%s\":%lld}", ms ? "millis" : "seconds", n);
  return 0;
}

static int clock_args(client_t *c, const char *action, const char *value, bool backwards) {
  c->method = "GET";
  c->path = "/v1/sessions/default";
  if (!action || !strcmp(action, "get")) return 0;
  c->method = "POST";
  if (!strcmp(action, "freeze") || !strcmp(action, "resume")) c->body = "{}";
  else if (!strcmp(action, "advance")) {
    if (!value) return error(2, "clock advance needs a duration (e.g. 5m, 30s, PT5M)");
    int rc = duration(c, value);
    if (rc) return rc;
  } else if (!strcmp(action, "set")) {
    if (!value) return error(2, "clock set needs an ISO-8601 instant");
    char *q = quote(c, value);
    if (!q) return error(1, "out of memory");
    c->body = format(c, "{\"allowBackwards\":%s,\"instant\":%s}", backwards ? "true" : "false", q);
  } else return error(2, "unknown clock action \"%s\" (expected get, advance, freeze, resume, or set)", action);
  c->path = format(c, "/v1/sessions/default/clock:%s", action);
  return c->body && c->path ? 0 : error(1, "out of memory");
}

static int check_destination(const char *path) {
  int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return errno == ENOENT ? 0 : error(1, "cannot inspect %s: %s", path, strerror(errno));
  DIR *dir = fdopendir(fd);
  if (!dir) {
    close(fd);
    return error(1, "cannot inspect %s", path);
  }
  struct stat st;
  bool manifest = !fstatat(fd, "firebase-export-metadata.json", &st, AT_SYMLINK_NOFOLLOW) && S_ISREG(st.st_mode);
  bool empty = true;
  struct dirent *entry;
  errno = 0;
  while ((entry = readdir(dir))) {
    if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) {
      empty = false;
      break;
    }
  }
  int failed = errno;
  closedir(dir);
  if (failed) return error(1, "cannot inspect %s", path);
  if (empty || manifest) return 0;
  return error(1, "%s is not empty and holds no firebase-export-metadata.json, so it is not an export directory; choose an empty or dedicated directory", path);
}

static int export_result(client_t *c, const char *destination) {
  femu_json_val_t doc = {0};
  bool parsed = femu_json_parse(femu_slice_from_bytes((uint8_t *)c->response, c->length), &c->arena, &doc) == FEMU_JSON_OK;
  if (c->status != 200) {
    char *message = parsed ? string(c, field(&doc, "message")) : NULL;
    return error(1, "export failed: %s", message ? message : c->response);
  }
  const femu_json_val_t *warnings = parsed ? field(&doc, "warnings") : NULL;
  if (warnings && warnings->kind == FEMU_JSON_ARRAY) {
    for (size_t i = 0; i < warnings->u.array_val.count; ++i) {
      char *warning = string(c, &warnings->u.array_val.items[i]);
      if (warning) fprintf(stderr, "warning: %s\n", warning);
    }
  }
  printf("exported %s to %s\n", c->project, destination);
  return 0;
}

static int run(client_t *c, int argc, char **argv) {
  bool env = !strcmp(argv[1], "env"), clock = !strcmp(argv[1], "clock"), ctl = !strcmp(argv[1], "ctl");
  bool exporting = !env && !clock && !ctl;
  bool json = false, shell = false, force = false, backwards = false;
  const char *project = NULL, *args[3] = {0};
  int count = 0;
  for (int i = 2; i < argc; ++i) {
    const char *arg = argv[i];
    if (!strcmp(arg, "-P") || !strcmp(arg, "--project")) {
      if (++i == argc) return error(2, "--project needs a value");
      project = argv[i];
    } else if (!strcmp(arg, "--help") || !strcmp(arg, "-h")) {
      printf("usage: fireemu %s [--project <id>] %s\n", argv[1], env ? "[--json | --shell]" :
             ctl ? "<GET|POST|PUT|PATCH|DELETE> <path> [json-body]" :
             clock ? "<get | advance <duration> | freeze | resume | set <iso-instant> [--allow-backwards]>" : "<dir> [--force]");
      return 0;
    } else if (env && !strcmp(arg, "--json")) json = true;
    else if (env && (!strcmp(arg, "--shell") || !strcmp(arg, "--export"))) shell = true;
    else if (clock && !strcmp(arg, "--allow-backwards")) backwards = true;
    else if (exporting && (!strcmp(arg, "-f") || !strcmp(arg, "--force"))) force = true;
    else if (env || (exporting && *arg == '-')) return error(2, "unknown argument %s (run `fireemu %s --help` for the options)", arg, argv[1]);
    else if (exporting && count) return error(2, "emulators:export takes one directory");
    else if (count < 3) args[count++] = arg;
  }
  const char *destination = NULL;
  if (ctl) {
    if (!count) return error(2, "ctl needs an HTTP method (GET, POST, PUT, PATCH, DELETE)");
    char *method = format(c, "%s", args[0]);
    if (!method) return error(1, "out of memory");
    for (char *p = method; *p; ++p) *p = (char)toupper((unsigned char)*p);
    if (strcmp(method, "GET") && strcmp(method, "POST") && strcmp(method, "PUT") &&
        strcmp(method, "PATCH") && strcmp(method, "DELETE")) return error(2, "unsupported HTTP method \"%s\"", method);
    if (!args[1]) return error(2, "ctl needs a Control API path (e.g. /v1/sessions/default)");
    if (*args[1] != '/') return error(2, "ctl path must start with '/'");
    if (!safe_text(args[1])) return error(2, "invalid ctl path");
    c->method = method;
    c->path = args[1];
    c->body = args[2];
  } else if (exporting) {
    if (!count) return error(2, "emulators:export needs a directory");
    if (!force && check_destination(args[0])) return 1;
    char cwd[PATH_MAX];
    if (!getcwd(cwd, sizeof(cwd))) return error(1, "cannot determine working directory");
    destination = args[0];
    if (*destination != '/') {
      while (!strncmp(destination, "./", 2)) destination += 2;
      destination = format(c, "%s/%s", cwd, destination);
    }
    char *q = destination ? quote(c, destination) : NULL;
    c->method = "POST";
    c->path = "/_admin/export";
    if (!q || !(c->body = format(c, "{\"initiatedBy\":\"emulators:export\",\"path\":%s}", q)))
      return error(1, "out of memory");
  }
  if (resolve(c, project)) return 1;
  if (env) return environment(c, json, shell);
  const char *url = exporting ? hub_origin(c) : origin_url(c, string(c, field(&c->locator, "fireemuControlUrl")));
  if (!url) return error(1, "missing or invalid loopback origin for %s", exporting ? "Hub" : "fireemuControlUrl");
  char *token = string(c, field(&c->locator, "fireemuControlToken"));
  if (!safe_text(token)) return error(1, "the running suite locator carries no control token");
  if (clock) {
    int rc = clock_args(c, args[0], args[1], backwards);
    if (rc) return rc;
  }
  CURLcode result = request(c, url, token);
  if (result) return error(1, "request to %s failed: %s", url, curl_easy_strerror(result));
  if (exporting) return export_result(c, destination);
  char *response = trim(c->response);
  if (c->status < 200 || c->status >= 300)
    return error(1, "control API %s %s returned HTTP %ld: %s", c->method, c->path, c->status, response);
  puts(response);
  return 0;
}

int femu_cli_hub_clients(int argc, char **argv) {
  client_t c = {0};
  if (!femu_arena_init(&c.arena, 65536)) return error(1, "out of memory");
  int code = run(&c, argc, argv);
  femu_arena_destroy(&c.arena);
  return code;
}
