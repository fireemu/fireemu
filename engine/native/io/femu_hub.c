#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "femu_version.h"
#include "femu_hub_decide.h"
#include "femu_format.h"
#include "femu_diagnostic.h"
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <sys/stat.h>
#include "femu_hub.h"
#include "femu_hosting.h"
#include "femu_hub_policy.h"
#include "femu_crypto.h"
#include "femu_functions_runtime.h"
#include "femu_json.h"
#include "femu_ps_rest_json.h"
#include "femu_ui.h"
#include "femu_appcheck.h"
#include "femu_ps_port.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

_Static_assert(FEMU_HUB_SLOT < FEMU_SERVER_MAX_PRODUCT_PORTS, "Hub needs a dedicated listener");

static const char *host(const char *bind) {
  const char *const choices[2] = {"127.0.0.1", bind};
  return choices[bind[0] != '\0'];
}

/* Reclaim only a stale locator from this user. Recheck identity and bytes at removal. */
static void reclaim_locator(const char *path) {
  struct stat st;
  if (lstat(path, &st) || !S_ISREG(st.st_mode)) return;
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) return;
  bool stat_ok = fstat(fd, &st) == 0;
  if (!stat_ok || !femu_hub_locator_trusted(S_ISREG(st.st_mode), st.st_uid == geteuid(), (uint32_t)st.st_mode,
                                            (int64_t)st.st_size)) {
    close(fd);
    return;
  }
  femu_ready_file_t old = {.dev = st.st_dev, .ino = st.st_ino, .len = (size_t)st.st_size, .active = true};
  if (strlen(path) >= sizeof(old.path)) { close(fd); return; }
  strcpy(old.path, path);
  old.bytes = malloc(old.len ? old.len : 1);
  bool read_ok = old.bytes && read(fd, old.bytes, old.len) == (ssize_t)old.len;
  close(fd);
  femu_arena_t arena;
  if (read_ok && femu_arena_init(&arena, 4096)) {
    femu_json_val_t root;
    femu_json_err_t parsed = femu_json_parse(femu_slice_from_bytes(old.bytes, old.len), &arena, &root);
    const femu_json_val_t *pid = parsed == FEMU_JSON_OK ? femu_json_object_get(&root, femu_slice_from_cstr("pid")) : NULL;
    bool plausible = femu_hub_pid_plausible(pid != NULL && pid->kind == FEMU_JSON_INT64,
                                            pid != NULL && pid->kind == FEMU_JSON_INT64 ? pid->u.int64_val : 0);
    /* Signal 0 only asks whether the process exists; nothing is sent. */
    bool gone = plausible && parsed != FEMU_JSON_ERR_OOM && kill((pid_t)pid->u.int64_val, 0) < 0 && errno == ESRCH;
    if (femu_hub_locator_stale(parsed == FEMU_JSON_ERR_OOM, plausible, gone)) femu_ready_file_withdraw(&old);
    femu_arena_destroy(&arena);
  }
  free(old.bytes);
}

const char *femu_hub_temp_dir(char *user_tmp, size_t capacity) {
  const char *tmp = getenv("TMPDIR");
#ifdef _WIN32
  if (!tmp || !*tmp) {
    DWORD n = GetTempPathA((DWORD)capacity, user_tmp);
    if (n && n < capacity) tmp = user_tmp;
  }
#elif defined(__APPLE__)
  if (!tmp) {
    size_t n = confstr(_CS_DARWIN_USER_TEMP_DIR, user_tmp, capacity);
    if (n && n <= capacity) tmp = user_tmp;
  }
#else
  (void)user_tmp;
  (void)capacity;
#endif
  if (!tmp || !*tmp) tmp = "/tmp";
  return tmp;
}

static bool locator_path(const char *project, char *path, size_t capacity) {
  char user_tmp[PATH_MAX];
  const char *tmp = femu_hub_temp_dir(user_tmp, sizeof(user_tmp));
  if (!*project) project = "demo-no-project";
  if (strchr(project, '/')) return false;
  int n = snprintf(path, capacity, "%s%shub-%s.json", tmp, tmp[strlen(tmp)-1] == '/' ? "" : "/", project);
  return n >= 0 && (size_t)n < capacity;
}

/* Reads at most `capacity` bytes of a private regular file of this user. 0 stands for any refusal. */
static size_t read_private_file(const char *path, uint8_t *bytes, size_t capacity) {
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) return 0U;
  struct stat st;
  ssize_t got = -1;
  if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() && !(st.st_mode & 022) &&
      st.st_size > 0 && (size_t)st.st_size <= capacity) got = read(fd, bytes, (size_t)st.st_size);
  close(fd);
  return got > 0 ? (size_t)got : 0U;
}

long femu_hub_live_suite(const char *project) {
  char path[1024];
  femu_arena_t arena;
  if (!locator_path(project, path, sizeof(path)) || !femu_arena_init(&arena, 4096)) return 0;
  long live = 0;
  uint8_t *bytes = femu_arena_alloc(&arena, 65536U);
  size_t len = bytes != NULL ? read_private_file(path, bytes, 65536U) : 0U;
  femu_json_val_t root;
  if (len != 0U && femu_json_parse(femu_slice_from_bytes(bytes, len), &arena, &root) == FEMU_JSON_OK) {
    const femu_json_val_t *token = femu_json_object_get(&root, femu_slice_from_cstr("fireemuControlToken"));
    const femu_json_val_t *pid = femu_json_object_get(&root, femu_slice_from_cstr("pid"));
    if (token != NULL && token->kind == FEMU_JSON_STRING && pid != NULL && pid->kind == FEMU_JSON_INT64 &&
        pid->u.int64_val > 0 && pid->u.int64_val <= INT32_MAX &&
        (kill((pid_t)pid->u.int64_val, 0) == 0 || errno == EPERM)) live = (long)pid->u.int64_val;
  }
  femu_arena_destroy(&arena);
  return live;
}

/* Only the private, owner-readable file includes the control capability. */
void femu_hub_publish(femu_server_t *srv, const char *control_host, const char *env) {
  const char *project = *srv->project_id ? srv->project_id : "demo-no-project";
  char path[1024], body[8192], address[64];
  if (!locator_path(project, path, sizeof(path))) return;
  /* `fireemu clock advance` warns when the functions keep reading real time. */
  const char *functions = !srv->fn_rt ? "" : srv->functions_date_virtual ? "\"fireemuFunctionsClockDate\":\"virtual\"," :
                          "\"fireemuFunctionsClockDate\":\"real\",";
  int n = snprintf(body, sizeof(body),
               "{\"version\":\"" FEMU_VERSION "\",\"origins\":[\"http://%s:%u\"],\"pid\":%ld,"
               "\"fireemuControlToken\":\"%s\",\"fireemuControlUrl\":\"http://%s:%u\","
               "%s\"fireemuEnvironment\":{\"GCLOUD_PROJECT\":\"%s\",\"GOOGLE_CLOUD_PROJECT\":\"%s\"%s}}",
               femu_server_connect_host(srv->bind_hosts.hub, address), srv->bound_product_port[FEMU_HUB_SLOT],
               (long)getpid(), srv->control_token, control_host, srv->bound_http_port,
               functions, project, project, env);
  if (femu_text_fits(n, sizeof(body), true)) {
    reclaim_locator(path);
    if (femu_ready_file_publish(&srv->hub_locator, path, femu_slice_from_cstr(body))) return;
    long pid = femu_hub_live_suite(project);
    if (pid != 0)
      femu_diagnostic_line("note: another fireemu instance is already running for project '%s'; pass a distinct --project to run instances in "
                           "parallel. Until then `fireemu env`, `clock` and `ctl` reach that instance (pid %ld), not this one.", project, pid);
    else
      femu_diagnostic_line("note: cannot publish the Hub locator at %s, so `fireemu env`, `clock` and `ctl` cannot find this instance; "
                           "check that the directory is writable, or remove that file if no fireemu is running for project '%s'", path, project);
  }
}

static void emulator(femu_ps_buf_t *out, const char *name, const char *bind, uint16_t port) {
  if (!port) return;
  char entry[512];
  int n = snprintf(entry, sizeof(entry),
                   "%s\"%s\":{\"name\":\"%s\",\"host\":\"%s\",\"port\":%u,\"pid\":%ld,"
                   "\"listen\":[{\"address\":\"%s\",\"family\":\"%s\",\"port\":%u}]}",
                   out->len > 1 ? "," : "", name, name, host(bind), port, (long)getpid(),
                   host(bind), femu_bytes_contains((const uint8_t *)bind, strlen(bind), (uint8_t)':') ? "IPv6" : "IPv4", port);
  if (!femu_text_fits(n, sizeof(entry), false)) out->failed = true;
  else femu_ps_buf_str(out, entry);
}

/* The ports of the Hosting sites after the first, appended to the Hosting object before its closing brace. */
static void reserved_ports(const femu_server_t *srv, femu_ps_buf_t *out) {
  if (!srv->hosting || srv->hosting->count <= 1 || out->failed) return;
  out->len--;
  femu_ps_buf_str(out, ",\"reservedPorts\":[");
  for (size_t i = 1; i < srv->hosting->count; i++) {
    if (i != 1) femu_ps_buf_str(out, ",");
    femu_ps_buf_u64(out, srv->hosting->sites[i].port);
  }
  femu_ps_buf_str(out, "]}");
}

static void running(const femu_server_t *srv, femu_ps_buf_t *out) {
  const femu_bind_hosts_t *h = &srv->bind_hosts;
  femu_ps_buf_str(out, "{");
  emulator(out, "firestore", h->firestore, srv->bound_firestore_port);
  if (!srv->auth_disabled) emulator(out, "auth", h->auth, srv->bound_http_port);
  emulator(out, "storage", h->storage, srv->bound_storage_port);
  emulator(out, "hosting", h->hosting, srv->bound_hosting_port);
  reserved_ports(srv, out);
  emulator(out, "functions", h->functions, srv->bound_functions_port);
  emulator(out, "database", h->database, srv->bound_product_port[FEMU_PRODUCT_DATABASE]);
  emulator(out, "pubsub", h->pubsub, srv->bound_product_port[FEMU_PRODUCT_PUBSUB]);
  emulator(out, "tasks", h->tasks, srv->bound_product_port[FEMU_PRODUCT_TASKS]);
  emulator(out, "eventarc", h->eventarc, srv->bound_product_port[FEMU_PRODUCT_EVENTARC]);
  emulator(out, "logging", srv->logging_addr[0] == '[' ? "::1" : "127.0.0.1", srv->bound_logging_port);
  emulator(out, "ui", "", femu_ui_bound_port(srv));
  emulator(out, "hub", h->hub, srv->bound_product_port[FEMU_HUB_SLOT]);
  femu_ps_buf_str(out, "}");
}

static size_t header(const femu_http1_req_t *req, const char *key, femu_slice_t *value) {
  size_t count = 0;
  for (size_t i = 0; i < req->header_count; ++i) {
    femu_slice_t name = req->headers[i].name;
    if (name.len == strlen(key) && !strncasecmp((const char *)name.ptr, key, name.len)) {
      if (value) *value = req->headers[i].value;
      ++count;
    }
  }
  return count;
}

static bool eq(femu_slice_t s, const char *key) {
  return femu_slice_eq(s, femu_slice_from_cstr(key));
}

static bool authorized(const femu_server_t *srv, const femu_http1_req_t *req) {
  femu_slice_t auth = {0};
  return header(req, "authorization", &auth) == 1 && auth.len == 71 && !memcmp(auth.ptr, "Bearer ", 7) &&
         femu_ct_slice_eq(femu_slice_from_bytes(auth.ptr + 7, 64), femu_slice_from_cstr(srv->control_token));
}

static bool fetch_allowed(const femu_http1_req_t *req) {
  femu_slice_t site = {0}, mode = {0};
  size_t sites = header(req, "sec-fetch-site", &site), modes = header(req, "sec-fetch-mode", &mode);
  return sites <= 1 && modes <= 1 && (!sites || eq(site, "same-origin") || eq(site, "same-site") || eq(site, "none")) &&
         (!modes || eq(mode, "cors"));
}

static void message(femu_ps_buf_t *out, bool error, const char *text) {
  static const char *const opening[2] = {"{\n  \"message\": ", "{\n  \"error\": "};
  femu_ps_buf_str(out, opening[error]);
  femu_ps_jv_t value = {.kind = FEMU_PS_JV_STR, .s = femu_slice_from_cstr(text)};
  bool written = femu_ps_jv_write(&value, false, FEMU_PS_SCHEMA_MAP, out);
  out->failed = out->failed || !written;
  femu_ps_buf_str(out, "\n}");
}

void femu_import_limit_text(uint32_t kind, char *text, size_t capacity) {
  static const char *const units[FEMU_IMPORT_LIMIT_COUNT] = {"document per-file", "byte cumulative", "object",
                                                             "byte cumulative", "byte cumulative", "byte per-file"};
  (void)snprintf(text, capacity, "%" PRIu64 " %s import limit", femu_import_limit(kind), units[kind]);
}

static void storage_warning(const femu_hub_omissions_t *lost, char *text, size_t capacity) {
  const size_t values[] = {lost->noncurrent, lost->versioned, lost->labeled, lost->public_read};
  static const char *const labels[] = {"noncurrent generation(s)", "bucket(s) with versioning configuration",
                                       "bucket(s) with custom bucket metadata/labels", "publicRead object(s)"};
  char list[256] = "";
  size_t used = 0;
  for (size_t i = 0; i < 4; ++i) {
    if (!values[i]) continue;
    int n = snprintf(list + used, sizeof(list) - used, "%s%zu %s", used ? ", " : "", values[i], labels[i]);
    if (!femu_text_fits(n, sizeof(list) - used, false)) break;
    used += (size_t)n;
  }
  (void)snprintf(text, capacity, "storage export preserves live objects and uniformBucketLevelAccess only; omitted %s "
                 "(use Test World checkpoints to preserve historical generations, bucket settings, and publicRead ACLs)", list);
}

static void providers_text(const femu_hub_omissions_t *lost, char *text, size_t capacity) {
  (void)snprintf(text, capacity, "CLI export omits Auth identity provider configurations (%zu OIDC, %zu SAML, %zu default provider(s)); "
                 "declare them in the configuration file or create them again after an import",
                 lost->auth_oidc, lost->auth_saml, lost->auth_default_idps);
}

bool femu_hub_export_warning(const femu_hub_omissions_t *lost, uint32_t *cursor, char *text, size_t capacity) {
  enum { WARN_STORAGE, WARN_TENANTS, WARN_PROVIDERS, WARN_LIMITS };
  while (*cursor < WARN_LIMITS) {
    uint32_t at = (*cursor)++;
    if (at == WARN_STORAGE && femu_hub_storage_lost(lost->noncurrent, lost->versioned, lost->labeled, lost->public_read)) {
      storage_warning(lost, text, capacity);
      return true;
    }
    if (at == WARN_TENANTS && lost->auth_tenants) {
      (void)snprintf(text, capacity, "CLI export omits Auth tenants and their accounts");
      return true;
    }
    if (at == WARN_PROVIDERS && femu_hub_providers_lost(lost->auth_oidc, lost->auth_saml, lost->auth_default_idps)) {
      providers_text(lost, text, capacity);
      return true;
    }
  }
  static const char *const parts[FEMU_IMPORT_LIMIT_COUNT] = {"a Firestore output file", "the Firestore export", "the Storage export",
                                                             "the Storage export", "the Realtime Database export", "accounts.json"};
  uint32_t kind = femu_import_exceeded(lost->measured, *cursor - WARN_LIMITS);
  if (kind == FEMU_IMPORT_LIMIT_COUNT) return false;
  *cursor = WARN_LIMITS + kind + 1U;
  char limit[96];
  femu_import_limit_text(kind, limit, sizeof(limit));
  (void)snprintf(text, capacity, "%s holds %" PRIu64 ", which exceeds the %s; --import refuses this export", parts[kind],
                 lost->measured[kind], limit);
  return true;
}

static void export_report(femu_server_t *srv, femu_ps_buf_t *out, femu_hub_omissions_t lost) {
  femu_ps_service_t *ps = femu_ps_port_service(srv);
  bool tasks = srv->bound_product_port[FEMU_PRODUCT_TASKS] != 0;
  bool appcheck = femu_appcheck_is_served(srv->services.appcheck) && !femu_appcheck_is_implicit(srv->services.appcheck);
  bool storage = femu_hub_storage_lost(lost.noncurrent, lost.versioned, lost.labeled, lost.public_read);
  bool providers = femu_hub_providers_lost(lost.auth_oidc, lost.auth_saml, lost.auth_default_idps);
  bool oversized = femu_import_exceeded(lost.measured, 0U) != FEMU_IMPORT_LIMIT_COUNT;
  if (!ps && !tasks && !appcheck && !storage && !lost.auth_tenants && !providers && !oversized) {
    message(out, false, "OK");
    return;
  }
  femu_ps_buf_str(out, "{\"message\":\"OK\",\"exportedServices\":[");
  const char *names[] = {"firestore", "auth", "storage", "database"};
  bool active[] = {srv->bound_firestore_port != 0, !srv->auth_disabled, !srv->services.storage_disabled,
                   srv->bound_product_port[FEMU_PRODUCT_DATABASE] != 0};
  bool comma = false;
  for (size_t i = 0; i < 4; ++i) {
    if (!active[i]) continue;
    femu_ps_buf_str(out, comma ? ",\"" : "\"");
    femu_ps_buf_str(out, names[i]);
    femu_ps_buf_str(out, "\"");
    comma = true;
  }
  char counts[96] = "";
  if (ps) {
    femu_slice_t project = femu_slice_from_cstr(srv->project_id);
    femu_ps_names_t topics = {0}, subscriptions = {0};
    if (!femu_ps_registry_list_topics(ps->reg, project, &topics) ||
        !femu_ps_registry_list_subscriptions(ps->reg, project, &subscriptions)) out->failed = true;
    snprintf(counts, sizeof(counts), "%zu topic(s), %zu subscription(s)", topics.count, subscriptions.count);
    femu_ps_names_free(&topics);
    femu_ps_names_free(&subscriptions);
  }
  const char *services[] = {"pubsub", "tasks", "appcheck", "auth.tenants", "auth.providers"};
  char provider_reason[320];
  providers_text(&lost, provider_reason, sizeof(provider_reason));
  const char *reasons[] = {
    "CLI export does not include Pub/Sub broker state; use Test World checkpoints to save and restore topics and subscriptions",
    "CLI export does not include tasks state (scheduled tasks and in-flight events are not preserved by CLI exports or Test World checkpoints)",
    "CLI export does not include App Check state (debug token registrations and metrics are not preserved by CLI exports)",
    "CLI export omits Auth tenants and their accounts",
    provider_reason
  };
  bool omitted[] = {ps != NULL, tasks, appcheck, lost.auth_tenants, providers};
  femu_ps_buf_t warnings;
  femu_ps_buf_init(&warnings);
  if (storage) {
    char report[256];
    snprintf(report, sizeof(report), "],\"storageOmitted\":{\"noncurrentGenerations\":%zu,\"versionedBuckets\":%zu,"
             "\"labeledBuckets\":%zu,\"publicReadObjects\":%zu}", lost.noncurrent, lost.versioned, lost.labeled, lost.public_read);
    femu_ps_buf_str(out, report);
    char text[512];
    storage_warning(&lost, text, sizeof(text));
    femu_ps_buf_str(&warnings, "\"");
    femu_ps_buf_str(&warnings, text);
    femu_ps_buf_str(&warnings, "\"");
  } else femu_ps_buf_str(out, "]");
  femu_ps_buf_str(out, ",\"omittedServices\":[");
  comma = false;
  for (size_t i = 0; i < sizeof(omitted) / sizeof(omitted[0]); ++i) {
    if (!omitted[i]) continue;
    if (comma) femu_ps_buf_str(out, ",");
    comma = true;
    if (warnings.len) {
      femu_ps_buf_str(&warnings, ",");
    }
    femu_ps_buf_str(out, "{\"service\":\"");
    femu_ps_buf_str(out, services[i]);
    femu_ps_buf_str(out, "\",\"reason\":\"");
    femu_ps_buf_str(out, reasons[i]);
    if (i == 0) {
      femu_ps_buf_str(out, "\",\"details\":\"");
      femu_ps_buf_str(out, counts);
      femu_ps_buf_str(&warnings, "\"pubsub is running (");
      femu_ps_buf_str(&warnings, counts);
      femu_ps_buf_str(&warnings, ") and is not included in CLI exports; use Test World checkpoints to preserve local broker state\"");
    } else {
      femu_ps_buf_str(&warnings, "\"");
      femu_ps_buf_str(&warnings, services[i]);
      femu_ps_buf_str(&warnings, " is running: ");
      femu_ps_buf_str(&warnings, reasons[i]);
      femu_ps_buf_str(&warnings, "\"");
    }
    femu_ps_buf_str(out, "\"}");
  }
  for (uint32_t kind = femu_import_exceeded(lost.measured, 0U); kind < FEMU_IMPORT_LIMIT_COUNT;
       kind = femu_import_exceeded(lost.measured, kind + 1U)) {
    femu_hub_omissions_t one = {0};
    one.measured[kind] = lost.measured[kind];
    uint32_t cursor = 0U;
    char text[512];
    if (!femu_hub_export_warning(&one, &cursor, text, sizeof(text))) break;
    femu_ps_buf_str(&warnings, warnings.len ? ",\"" : "\"");
    femu_ps_buf_str(&warnings, text);
    femu_ps_buf_str(&warnings, "\"");
  }
  femu_ps_buf_str(out, "],\"warnings\":[");
  if (warnings.failed) out->failed = true;
  else femu_ps_buf_bytes(out, warnings.ptr, warnings.len);
  femu_ps_buf_str(out, "]}");
  femu_ps_buf_free(&warnings);
}

static uint16_t run_export(femu_server_t *srv, const femu_http1_req_t *req, femu_ps_buf_t *out) {
  const femu_hub_export_fn *runner = srv->product_settings[FEMU_HUB_SLOT];
  if (!runner) {
    message(out, false, "No running emulators support import/export.");
    return 400;
  }
  /* The product listener dispatches refused framing with zero consumed bytes and closes after the reply. */
  if (femu_hub_export_refused(req->consumed_bytes, req->body.len, FEMU_HUB_BODY_LIMIT, header(req, "transfer-encoding", NULL))) {
    message(out, false, "the export request body must be at most 65536 bytes");
    return 413;
  }
  femu_ps_buf_t diagnostic;
  femu_ps_buf_init(&diagnostic);
  if (!femu_ps_serde_json_check(req->body, &diagnostic)) {
    char text[512];
    snprintf(text, sizeof(text), "the export request body is not JSON: %s", diagnostic.ptr ? diagnostic.ptr : "");
    message(out, false, text);
    femu_ps_buf_free(&diagnostic);
    return 400;
  }
  femu_ps_buf_free(&diagnostic);
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096)) {
    message(out, false, "out of memory");
    return 500;
  }
  femu_json_val_t root;
  femu_json_err_t parsed = femu_json_parse_unsigned(req->body, &arena, (femu_json_parse_opts_t){127, false}, &root);
  if (parsed != FEMU_JSON_OK) {
    femu_arena_destroy(&arena);
    message(out, false, parsed == FEMU_JSON_ERR_OOM ? "out of memory" : "the export request body is not JSON: invalid value");
    return parsed == FEMU_JSON_ERR_OOM ? 500 : 400;
  }
  const femu_json_val_t *path = femu_json_object_get(&root, femu_slice_from_cstr("path"));
  uint16_t status = 400;
  if (!path || path->kind != FEMU_JSON_STRING) {
    message(out, false, "the export request has no \"path\"");
  } else {
    femu_slice_t s = path->u.str_val;
    char *dest = malloc(s.len + 1);
    status = 500;
    if (!dest) {
      message(out, false, "out of memory");
    } else {
      if (s.len) memcpy(dest, s.ptr, s.len);
      dest[s.len] = 0;
      femu_hub_omissions_t lost = {0};
      static const char *const refusals[] = {NULL, "cannot resolve the export path: cannot make an empty path absolute",
                                             "the export path has no parent directory", "the export path contains a null byte"};
      uint8_t refusal = femu_hub_export_path(s.ptr, s.len);
      const char *why = refusal != 0U ? refusals[refusal] : (*runner)(srv, dest, &lost);
      if (!why) {
        status = 200;
        export_report(srv, out, lost);
      } else {
        const char *shown = femu_visible_text(&arena, s);
        size_t capacity = sizeof("export: : ") + strlen(shown) + strlen(why);
        char *text = malloc(capacity);
        if (text) snprintf(text, capacity, "export: %s: %s", shown, why);
        message(out, false, text ? text : why);
        free(text);
      }
      free(dest);
    }
  }
  femu_arena_destroy(&arena);
  return status;
}

static const char *preflight_headers(femu_slice_t names) {
  static const char *const answers[] = {NULL, "authorization", "content-type", "authorization, content-type",
                                        "content-type, authorization"};
  uint8_t first = 0U;
  size_t pos = 0U;
  for (;;) {
    size_t comma = femu_hub_next_comma(names.ptr, names.len, pos);
    size_t lo = pos, hi = comma;
    femu_hub_trim(names.ptr, names.len, pos, comma, &lo, &hi);
    uint8_t name = femu_hub_ci_eq(names.ptr, names.len, lo, hi, (const uint8_t *)"authorization", 13U)  ? 1U
                   : femu_hub_ci_eq(names.ptr, names.len, lo, hi, (const uint8_t *)"content-type", 12U) ? 2U
                                                                                                         : 0U;
    uint8_t step = femu_hub_cors_step(first, name, comma == names.len);
    if (step != 5U) return answers[step];
    first = name;
    pos = comma + 1U;
  }
}

#define HDR(k,v) (femu_http_header_t){femu_slice_from_cstr(k), femu_slice_from_cstr(v)}

static femu_product_verdict_t respond(femu_server_t *srv, void *ctx, femu_conn_ref_t conn, const femu_http1_req_t *req) {
  (void)ctx;
  femu_slice_t origin = {0}, authority = {0}, path = req->path_raw;
  size_t hosts = header(req, "host", &authority);
  bool local = header(req, "origin", &origin) != 0;
  bool browser = local || header(req, "sec-fetch-site", NULL) || header(req, "sec-fetch-dest", NULL) ||
                 header(req, "referer", NULL) || header(req, "cookie", NULL);
  bool enable = eq(path, "/functions/enableBackgroundTriggers");
  bool toggle = enable || eq(path, "/functions/disableBackgroundTriggers");
  bool export_path = eq(path, "/_admin/export");
  bool put = toggle && eq(req->method, "PUT"), post = export_path && eq(req->method, "POST");
  femu_http_header_t headers[6];
  size_t count = 0;
  headers[count++] = HDR("cache-control", "no-store");
  femu_ps_buf_t out;
  femu_ps_buf_init(&out);
  uint16_t status = 200;
  const char *vary = "Origin";
  if (hosts > 1 || (hosts && !femu_ui_host_is_local(authority))) {
    status = 403;
    local = false;
    message(&out, true, "the Emulator Hub answers loopback Hosts only");
  } else if (eq(req->method, "OPTIONS")) {
    femu_slice_t method = {0}, names = {0}, network = {0};
    const char *wanted = export_path ? "POST" : "PUT";
    const char *allowed = header(req, "access-control-request-headers", &names) == 1 ? preflight_headers(names) : NULL;
    size_t networks = header(req, "access-control-request-private-network", &network);
    if (!toggle && !export_path) {
      status = 404;
      local = false;
      femu_ps_buf_str(&out, "{}");
    } else if (!local || !allowed || header(req, "access-control-request-method", &method) != 1 || !eq(method, wanted) ||
               networks > 1 || (networks && !eq(network, "true")) || !fetch_allowed(req)) {
      status = 403;
      local = false;
      message(&out, true, "the Hub mutation preflight was not admitted");
    } else {
      status = 204;
      count = 0;
      headers[count++] = HDR("access-control-allow-methods", wanted);
      headers[count++] = HDR("access-control-allow-headers", allowed);
      if (networks) headers[count++] = HDR("access-control-allow-private-network", "true");
      vary = "Origin, Access-Control-Request-Method, Access-Control-Request-Headers, Access-Control-Request-Private-Network, Sec-Fetch-Site, Sec-Fetch-Mode";
    }
  } else if (femu_hub_requires_token(post, put, browser) && (!authorized(srv, req) || (local && !fetch_allowed(req)))) {
    status = 403;
    local = false;
    message(&out, true, "Hub mutations require the control capability");
  } else if (post && local) {
    status = 403;
    origin = femu_slice_from_cstr("browser");
    message(&out, false, "Export cannot be triggered by external callers.");
  } else if (post) {
    status = run_export(srv, req, &out);
  } else if (put) {
    vary = "Origin, Sec-Fetch-Site, Sec-Fetch-Mode";
    if (!srv->fn_rt) {
      status = 400;
      message(&out, true, "The Cloud Functions emulator is not running.");
    } else {
      femu_fn_runtime_set_background_triggers(srv->fn_rt, enable);
      femu_ps_buf_str(&out, enable ? "{\"enabled\":true}" : "{\"enabled\":false}");
    }
  } else if (eq(req->method, "GET") && eq(path, "/emulators")) {
    running(srv, &out);
  } else if (eq(req->method, "GET") && eq(path, "/")) {
    char body[512], address[64];
    unsigned port = srv->bound_product_port[FEMU_HUB_SLOT];
    snprintf(body, sizeof(body), "{\"host\":\"%s\",\"port\":%u,\"version\":\"" FEMU_VERSION "\",\"origins\":[\"http://%s:%u\"],\"pid\":%ld}",
             host(srv->bind_hosts.hub), port, femu_server_connect_host(srv->bind_hosts.hub, address), port, (long)getpid());
    femu_ps_buf_str(&out, body);
  } else {
    status = 404;
    femu_ps_buf_t text;
    femu_ps_buf_init(&text);
    femu_ps_buf_slice(&text, req->method);
    femu_ps_buf_str(&text, " ");
    femu_ps_buf_slice(&text, path);
    femu_ps_buf_str(&text, " is not a Emulator Hub route");
    if (!text.failed) message(&out, true, text.ptr);
    femu_ps_buf_free(&text);
  }
  if (local) {
    headers[count++] = (femu_http_header_t){femu_slice_from_cstr("access-control-allow-origin"), origin};
    headers[count++] = HDR("vary", vary);
  }
  if (out.failed) status = 500;
  const char *reason = status == 200 ? "OK" : status == 204 ? "No Content" : status == 400 ? "Bad Request" :
                       status == 403 ? "Forbidden" : status == 404 ? "Not Found" : status == 413 ? "Payload Too Large" : "Internal Server Error";
  femu_product_reply(srv, conn, status, reason, status == 204 ? NULL : "application/json", headers, count,
                     femu_slice_from_bytes((const uint8_t *)out.ptr, out.failed ? 0 : out.len), req->keep_alive);
  femu_ps_buf_free(&out);
  return FEMU_PRODUCT_REPLIED;
}

const femu_product_ops_t femu_hub_ops = {.name = "hub", .max_body_bytes = FEMU_HUB_BODY_LIMIT, .on_request = respond};
