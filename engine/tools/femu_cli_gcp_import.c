#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "femu_cli_gcp_import.h"
#include "femu_cli_gcp_rules.h"
#include "femu_cli_init_rules.h"
#include "femu_cli_ops_rules.h"
#include "femu_config.h"
#include "femu_firebase_json.h"
#include "femu_storage_config.h"
#include "femu_cli_boundary_rules.h"
#include "femu_auth_text_scan.h"
#include "femu_auth_name_scan.h"
#include "femu_auth_byte_scan.h"
#include "femu_json.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include "femu_spawn.h"
#include <poll.h>
#include <time.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

typedef femu_json_val_t Json;
enum { AUTH, OIDC, SAML, TENANTS, FIRESTORE, STORAGE, APPCHECK, COUNT };
#define IDENTITY "https://identitytoolkit.googleapis.com/admin/v2/projects/%s/"
static const struct { const char *key, *url; } endpoints[COUNT] = {
  {"authConfig", IDENTITY "config"},
  {"oidcConfigs", IDENTITY "oauthIdpConfigs"},
  {"samlConfigs", IDENTITY "inboundSamlConfigs"},
  {"tenants", "https://identitytoolkit.googleapis.com/v2/projects/%s/tenants"},
  {"firestoreDatabase", "https://firestore.googleapis.com/v1/projects/%s/databases"},
  {"storageBuckets", "https://storage.googleapis.com/storage/v1/b?project=%s&projection=noAcl&maxResults=1000"},
  {"appCheckServices", "https://firebaseappcheck.googleapis.com/v1/projects/%s/services"},
};
enum { BODY_LIMIT = 16 * 1024 * 1024, TOKEN_LIMIT = 8192 };
typedef struct {
  femu_arena_t arena;
  const Json *bundle, *data[COUNT];
  unsigned status[COUNT];
  const char *id, *local_path;
  const Json *pages[COUNT][10];
  const char *reason[COUNT];
  bool failed, partial;
} Import;

bool femu_gcp_text(const uint8_t *s, size_t n) {
  return femu_utf8_validate(s, n) && femu_gcp_safe_text(s, n);
}

static const Json *get(const Json *obj, const char *key) {
  return femu_json_object_get(obj, femu_slice_from_cstr(key));
}

static const char *str(Import *ctx, const Json *v) {
  if (!v || v->kind != FEMU_JSON_STRING || !v->u.str_val.len) return "";
  femu_slice_t s = v->u.str_val;
  if (!femu_gcp_text(s.ptr, s.len)) return "";
  char *copy = femu_arena_alloc(&ctx->arena, s.len + 1);
  if (!copy) { ctx->failed = true; return ""; }
  memcpy(copy, s.ptr, s.len);
  copy[s.len] = 0;
  return copy;
}

static int64_t number(const Json *v) {
  return v && v->kind == FEMU_JSON_INT64 ? v->u.int64_val : -1;
}

#define EACH(item, list) \
  for (const Json *item##_list = (list), *item = item##_list && item##_list->kind == FEMU_JSON_ARRAY && item##_list->u.array_val.count ? item##_list->u.array_val.items : NULL; \
       item && item != item##_list->u.array_val.items + item##_list->u.array_val.count; ++item)

static const Json *parse_object(Import *ctx, const char *body, size_t len) {
  Json *v = femu_arena_alloc(&ctx->arena, sizeof *v);
  if (!v || !femu_utf8_validate((const uint8_t *)body, len) || femu_json_parse(femu_slice_from_bytes((const uint8_t *)body, len), &ctx->arena, v) != FEMU_JSON_OK ||
      v->kind != FEMU_JSON_OBJECT) return NULL;
  return v;
}

static const char *reason403(Import *ctx, const Json *body) {
  EACH(v, get(get(body, "error"), "details")) {
    const char *reason = str(ctx, get(v, "reason"));
    static const char *const reasons[] = {"SERVICE_DISABLED", "USER_PROJECT_DENIED", "ACCESS_TOKEN_SCOPE_INSUFFICIENT"};
    for (size_t i = 0; i < 3; i++) if (!strcmp(reason, reasons[i])) return reasons[i];
  }
  return "PERMISSION_DENIED";
}

static bool read_bundle(Import *ctx, const char *path) {
  FILE *in = fopen(path, "rb");
  if (!in) return false;
  char *buf = femu_arena_alloc(&ctx->arena, BODY_LIMIT + 1);
  size_t n = buf ? fread(buf, 1, BODY_LIMIT + 1, in) : 0;
  bool ok = n && n <= BODY_LIMIT && !ferror(in);
  fclose(in);
  const Json *root = ok ? parse_object(ctx, buf, n) : NULL;
  if (!root) return false;
  ctx->bundle = root;
  ctx->id = str(ctx, get(root, "projectId"));
  const Json *statuses = get(root, "statuses");
  for (size_t i = 0; i < COUNT; i++) {
    const char *key = endpoints[i].key;
    const Json *v = get(root, key), *status = get(statuses, key);
    int64_t code = number(status);
    ctx->status[i] = !status ? (v ? 200 : 0) : code >= 100 && code <= 599 ? (unsigned)code : 0;
    if (femu_gcp_status(ctx->status[i]) == 1 && v && v->kind == FEMU_JSON_OBJECT) {
      ctx->pages[i][0] = ctx->data[i] = v;
      const Json *token = get(v, "nextPageToken");
      if (i != AUTH && token && (token->kind != FEMU_JSON_STRING || token->u.str_val.len)) {
        ctx->partial = true;
        ctx->reason[i] = "bundle contains nextPageToken";
      }
    } else if (!status && !v) ctx->reason[i] = "absent from bundle";
    else if (ctx->status[i] == 403) ctx->reason[i] = reason403(ctx, v);
  }
  return true;
}

#ifndef _WIN32
extern char **environ;

static char *binary(const char *name) {
  const char *path = getenv("PATH");
  if (!path) return NULL;
  char *dirs = strdup(path), *save = NULL, *result = NULL;
  if (!dirs) return NULL;
  for (char *d = strtok_r(dirs, ":", &save); d; d = strtok_r(NULL, ":", &save)) {
    if (*d != '/' || strstr(d, "/node_modules/.bin")) continue;
    char *dir = realpath(d, NULL);
    if (!dir) continue;
    size_t cap = femu_cli_reserve_size(strlen(dir), strlen(name) + 2, SIZE_MAX);
    if (cap && !strstr(dir, "/node_modules/.bin")) result = malloc(cap);
    if (result) snprintf(result, cap, "%s/%s", dir, name);
    free(dir);
    if (result && !access(result, X_OK)) break;
    free(result);
    result = NULL;
  }
  free(dirs);
  return result;
}

static int64_t millis(void) {
  struct timespec t;
  if (clock_gettime(CLOCK_MONOTONIC, &t)) return -1;
  return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* Distinguish missing ADC (-2) from deadline expiry (-3) and other failures (-1). */
static ssize_t capture(char **args, const char *input, char *out, size_t capacity) {
  char *path = binary(args[0]);
  if (!path) return -1;
  size_t count = 0, used = 0;
  while (environ[count]) ++count;
  char **env = calloc(count + 2, sizeof *env);
  if (!env) { free(path); return -1; }
  for (size_t i = 0; i < count; i++) {
    char *e = environ[i];
    if (strncmp(e, "FIREEMU_GCP_ACCESS_TOKEN=", sizeof "FIREEMU_GCP_ACCESS_TOKEN=" - 1) &&
        strncmp(e, "SSLKEYLOGFILE=", sizeof "SSLKEYLOGFILE=" - 1) &&
        strncmp(e, "CLOUDSDK_CORE_DISABLE_PROMPTS=", sizeof "CLOUDSDK_CORE_DISABLE_PROMPTS=" - 1)) env[used++] = e;
  }
  env[used] = "CLOUDSDK_CORE_DISABLE_PROMPTS=1";
  int pipes[3][2], made = 0;
  while (made < 3 && !femu_spawn_pipe(pipes[made])) made++;
  pid_t pid = made == 3 ? femu_spawn(path, args, env, NULL, pipes[0][0], pipes[1][1], pipes[2][1]) : -1;
  free(env);
  free(path);
  if (pid < 0) {
    for (int i = 0; i < made; i++) { close(pipes[i][0]); close(pipes[i][1]); }
    return -1;
  }
  close(pipes[0][0]); close(pipes[1][1]); close(pipes[2][1]);
  struct pollfd f[3] = {{pipes[0][1], POLLOUT, 0}, {pipes[1][0], POLLIN, 0}, {pipes[2][0], POLLIN, 0}};
  char diagnostic[8192] = {0};
  size_t n = 0, dn = 0, left = strlen(input);
  struct sigaction ignore = {.sa_handler = SIG_IGN}, saved;
  sigemptyset(&ignore.sa_mask);
  bool changed = !sigaction(SIGPIPE, &ignore, &saved);
  bool ok = changed, done = false;
  ssize_t failure = -1;
  for (int i = 0; i < 3; ++i) if (fcntl(f[i].fd, F_SETFL, O_NONBLOCK)) ok = false;
  int status = 0;
  int64_t deadline = millis() + 32000;
  while (ok) {
    if (!left && f[0].fd >= 0) { close(f[0].fd); f[0].fd = -1; }
    int64_t now = millis();
    if (now < 0 || now >= deadline) { failure = -3; break; }
    bool drained = f[1].fd < 0 && f[2].fd < 0;
    if (drained) {
      pid_t r = waitpid(pid, &status, WNOHANG);
      if (r == pid) { done = true; break; }
      if (r < 0 && errno != EINTR) break;
    }
    int timeout = drained ? 5 : (int)(deadline - now);
    if (poll(f, 3, timeout) < 0) { if (errno == EINTR) continue; break; }
    for (int i = 0; i < 3; ++i) {
      if (!f[i].revents) continue;
      ssize_t r = !i ? write(f[i].fd, input, left) :
          i == 1 ? read(f[i].fd, out + n, capacity - n) :
                   read(f[i].fd, diagnostic + dn, sizeof diagnostic - dn - 1);
      if (femu_cli_write_action(r, errno == EAGAIN || errno == EINTR) == FEMU_CLI_RETRY) continue;
      if (r < 0) { ok = false; break; }
      if (!r) { close(f[i].fd); f[i].fd = -1; }
      else if (!i) { left -= (size_t)r; input += r; }
      else if (i == 1) { n += (size_t)r; if (n == capacity) ok = false; }
      else { dn += (size_t)r; if (dn == sizeof diagnostic - 1) ok = false; }
    }
  }
  for (int i = 0; i < 3; ++i) if (f[i].fd >= 0) close(f[i].fd);
  if (changed) sigaction(SIGPIPE, &saved, NULL);
  if (!done) {
    killpg(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    return failure;
  }
  if (!WIFEXITED(status) || left) return -1;
  if (WEXITSTATUS(status) == 0) return (ssize_t)n;
  return WEXITSTATUS(status) == 1 && !n &&
         (strstr(diagnostic, "Your default credentials were not found") ||
          strstr(diagnostic, "Could not automatically determine credentials")) ? -2 : -1;
}

static bool headers(char *config, size_t cap, const char *quota) {
  char token[TOKEN_LIMIT] = {0};
  const char *env = getenv("FIREEMU_GCP_ACCESS_TOKEN");
  char *adc[] = {"gcloud","auth","application-default","print-access-token",NULL};
  char *user[] = {"gcloud","auth","print-access-token",NULL};
  size_t n = env ? strlen(env) : 0;
  if (env && !n) { fputs("error: unset or populate FIREEMU_GCP_ACCESS_TOKEN\n", stderr); return false; }
  if (n >= sizeof token) return false;
  if (n) memcpy(token, env, n);
  for (int i = 0; !n && i < 2; i++) {
    ssize_t r = capture(i ? user : adc, "", token, sizeof token);
    if (!i && r == -2 && !getenv("GOOGLE_APPLICATION_CREDENTIALS")) {
      fputs("ADC missing. Falling back to gcloud auth print-access-token.\n", stderr);
      continue;
    }
    if (r <= 0) { femu_auth_wipe((uint8_t *)token, sizeof token, sizeof token); return false; }
    n = (size_t)r;
    if (token[n-1] == '\n') n--;
    if (n && token[n-1] == '\r') n--;
    break;
  }
  token[n] = 0;
  bool ok = femu_gcp_token_valid((const uint8_t *)token, n);
  if (ok) {
    int written = snprintf(config, cap, "Authorization: Bearer %s\nx-goog-user-project: %s\n", token, quota);
    ok = written > 0 && (size_t)written < cap;
  }
  femu_auth_wipe((uint8_t *)token, sizeof token, sizeof token);
  return ok;
}

static bool fetch(Import *ctx, const char *quota) {
  char config[TOKEN_LIMIT + 128] = {0};
  bool ok = headers(config, sizeof config, quota);
  if (!ok) fputs("error: check FIREEMU_GCP_ACCESS_TOKEN or GOOGLE_APPLICATION_CREDENTIALS, or run gcloud auth application-default login\n", stderr);
  for (size_t i = 0; ok && i < COUNT; i++) {
    char url[256 + TOKEN_LIMIT * 3];
    size_t base = (size_t)snprintf(url, sizeof url, endpoints[i].url, ctx->id);
    const char *seen[10] = {0};
    for (unsigned page = 0; page < 10; page++) {
      char *args[] = {"curl","-q","-sS","--globoff","--max-redirs","0","--proto","=https","--tlsv1.2",
                      "--connect-timeout","10","--max-time","30","-X","GET","-w","\n%{http_code}","--header","@-",url,NULL};
      char *buf = malloc(BODY_LIMIT + 5);
      if (!buf) { ok = false; break; }
      ssize_t n = capture(args, config, buf, BODY_LIMIT + 5);
      if (n == -3) {
        free(buf);
        ctx->partial = true;
        for (size_t k = i; k < COUNT; k++) ctx->reason[k] = "curl exceeded its wall-clock deadline";
        goto finish;
      }
      unsigned code = n >= 4 && buf[n-4] == '\n' ?
        femu_gcp_http_code((uint8_t)buf[n-3], (uint8_t)buf[n-2], (uint8_t)buf[n-1]) : 0;
      ctx->status[i] = code;
      const Json *v = NULL;
      if (code == 403 || femu_gcp_status(code) == 1) {
        char *body = femu_arena_alloc(&ctx->arena, (size_t)n - 4);
        if (body) v = parse_object(ctx, memcpy(body, buf, (size_t)n - 4), (size_t)n - 4);
      }
      free(buf);
      if (!v || femu_gcp_status(code) != 1) {
        ctx->reason[i] = code == 403 ? reason403(ctx, v) : code == 404 ? "unused" :
            !code ? "curl network error, timeout or response limit" : femu_gcp_status(code) == 1 ? "invalid JSON" : "request failed";
        if (page) ctx->partial = true;
        break;
      }
      if (!page) ctx->data[i] = v;
      ctx->pages[i][page] = v;
      if (i == AUTH || !get(v, "nextPageToken")) break;
      const char *token = str(ctx, get(v, "nextPageToken"));
      if (!*token && get(v, "nextPageToken")->kind == FEMU_JSON_STRING && !get(v, "nextPageToken")->u.str_val.len) break;
      bool repeat = false;
      for (unsigned j = 0; j < page; ++j) if (!strcmp(token, seen[j])) repeat = true;
      if (repeat || !*token || strlen(token) > TOKEN_LIMIT || page == 9) {
        ctx->reason[i] = repeat ? "pagination cycle" : page == 9 ? "page limit" : "invalid page token";
        ctx->partial = true;
        break;
      }
      seen[page] = token;
      char *p = url + base;
      p += sprintf(p, "%cpageToken=", i == STORAGE ? '&' : '?');
      for (const unsigned char *t = (const unsigned char *)token; *t; ++t) {
        if (strchr("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~", *t)) *p++ = (char)*t;
        else p += sprintf(p, "%%%02X", (unsigned)*t);
      }
      *p = 0;
    }
  }
finish:
  femu_auth_wipe((uint8_t *)config, sizeof config, sizeof config);
  return ok;
}
#endif

/* Only explicitly mapped fields reach the writer. Never serialize a source object. */
static void quote(FILE *out, const char *s) {
  fputc('"', out);
  for (; *s; s++) {
    unsigned c = (uint8_t)*s, esc = femu_init_escape((uint8_t)c, true);
    if (esc == 256) fprintf(out, "\\u%04x", c);
    else if (esc) fprintf(out, "\\%c", (int)esc);
    else fputc((int)c, out);
  }
  fputc('"', out);
}

#define PAGES(k) for (unsigned page = 0; page < 10 && ctx->pages[k][page]; ++page)
static void boolean(FILE *out, const char *key, const Json *v) {
  if (v && v->kind == FEMU_JSON_BOOL) fprintf(out, "%s = %s\n", key, v->u.bool_val ? "true" : "false");
}

static void strings(Import *ctx, FILE *out, const char *key, const Json *values) {
  if (!values || values->kind != FEMU_JSON_ARRAY) return;
  fprintf(out, "%s = [", key);
  EACH(v, values) {
    const char *s = str(ctx, v);
    quote(out, s); fputc(',', out);
  }
  fputs("]\n", out);
}

static void auth_settings(Import *ctx, FILE *out) {
  const Json disabled = {.kind = FEMU_JSON_BOOL, .u.bool_val = false};
  const Json *a = ctx->data[AUTH], *sign = get(a, "signIn"), *permissions = get(get(a, "client"), "permissions");
  bool local = false;
  const Json *domains = get(a, "authorizedDomains");
  EACH(v, domains) if (!strcmp(str(ctx, v), "localhost")) local = true;
  if (!local) {
    fputs("# Production authorizedDomains = [", out);
    EACH(v, domains) { if (v != domains->u.array_val.items) fputs(", ", out); quote(out, str(ctx, v)); }
    fputs("]. Added localhost for local sendOobCode and OAuth redirects.\n", out);
    fputs("init: added localhost for local sendOobCode and OAuth redirects\n", stderr);
  }
  fputs("auth.authorizedDomains = [", out);
  bool skipped = false;
  EACH(v, domains) {
    const char *domain = str(ctx, v);
    if (femu_auth_authorized_domain((const uint8_t *)domain, strlen(domain))) { quote(out, domain); fputc(',', out); }
    else skipped = true;
  }
  if (skipped) {
    ctx->partial = true;
    fputs("warning: skipped invalid authorizedDomains entries\n", stderr);
  }
  if (!local) quote(out, "localhost");
  fputs("]\n\036", out);
  const Json *allowDuplicateEmails = get(sign, "allowDuplicateEmails");
  boolean(out, "auth.signIn.allowDuplicateEmails", allowDuplicateEmails ? allowDuplicateEmails : &disabled);
  const Json *email = get(get(sign, "email"), "enabled");
  boolean(out, "auth.signIn.email.enabled", email ? email : &disabled);
  const Json *passwordRequired = get(get(sign, "email"), "passwordRequired");
  boolean(out, "auth.signIn.email.passwordRequired", passwordRequired ? passwordRequired : &disabled);
  const Json *anonymous = get(get(sign, "anonymous"), "enabled");
  boolean(out, "auth.signIn.anonymous.enabled", anonymous ? anonymous : &disabled);
  const Json *phoneNumber = get(get(sign, "phoneNumber"), "enabled");
  boolean(out, "auth.signIn.phoneNumber.enabled", phoneNumber ? phoneNumber : &disabled);
  const Json *multiTenant = get(get(a, "multiTenant"), "allowTenants");
  boolean(out, "auth.multiTenant.allowTenants", multiTenant ? multiTenant : &disabled);
  const Json *disabledUserSignup = get(permissions, "disabledUserSignup");
  boolean(out, "auth.client.permissions.disabledUserSignup", disabledUserSignup ? disabledUserSignup : &disabled);
  const Json *disabledUserDeletion = get(permissions, "disabledUserDeletion");
  boolean(out, "auth.client.permissions.disabledUserDeletion", disabledUserDeletion ? disabledUserDeletion : &disabled);
  fputc(30, out);
  const Json *policy = get(a, "passwordPolicyConfig");
  const char *state = str(ctx, get(policy, "passwordPolicyEnforcementState"));
  if (!*state) state = str(ctx, get(policy, "enforcementState"));
  if (policy) {
    fputs("auth.passwordPolicy.enforcementState = ", out);
    quote(out, *state ? state : "OFF");
    fputc('\n', out);
    boolean(out, "auth.passwordPolicy.forceUpgradeOnSignin", get(policy, "forceUpgradeOnSignin"));
    const Json *constraints = get(policy, "constraints");
    EACH(v, get(policy, "passwordPolicyVersions")) {
      constraints = get(v, "customStrengthOptions");
      break;
    }
    if (!constraints) constraints = get(policy, "customStrengthOptions");
    const Json *min = get(constraints, "minPasswordLength"), *max = get(constraints, "maxPasswordLength");
    if (!min) min = get(constraints, "minLength");
    if (!max) max = get(constraints, "maxLength");
    /* Leave range and min/max consistency checks to the schema for this whole section. */
    if (min) fprintf(out, "auth.passwordPolicy.constraints.minLength = %lld\n", (long long)number(min));
    if (max) fprintf(out, "auth.passwordPolicy.constraints.maxLength = %lld\n", (long long)number(max));
    static const struct { const char *source, *target; } options[] = {
      {"containsUppercaseCharacter", "requireUppercase"}, {"containsLowercaseCharacter", "requireLowercase"},
      {"containsNumericCharacter", "requireNumeric"}, {"containsNonAlphanumericCharacter", "requireNonAlphanumeric"}
    };
    for (size_t i = 0; i < sizeof options / sizeof *options; i++) {
      char key[80];
      snprintf(key, sizeof key, "auth.passwordPolicy.constraints.%s", options[i].target);
      const Json *value = get(constraints, options[i].source);
      boolean(out, key, value ? value : get(constraints, options[i].target));
    }
  }
  const Json *blocking = get(a, "blockingFunctions"), *triggers = get(blocking, "triggers");
  if (blocking && blocking->kind == FEMU_JSON_OBJECT && blocking->u.object_val.count) {
    fputs("# Configure a local Functions runtime before enabling auth.blockingFunctions.\n", out);
    const char *events[] = {"beforeCreate", "beforeSignIn"};
    for (size_t i = 0; i < sizeof events / sizeof *events; i++) {
      const Json *trigger = get(triggers, events[i]);
      if (!trigger || trigger->kind != FEMU_JSON_OBJECT || !trigger->u.object_val.count) continue;
      fprintf(out, "# auth.blockingFunctions.triggers.%s.function = \"localFunction\"\n", events[i]);
    }
  }
}

static void mfa_settings(Import *ctx, FILE *out, const Json *mfa, const char *path) {
  fprintf(out, "[%s]\n", path);
  const char *states[] = {"STATE_UNSPECIFIED","DISABLED","ENABLED","MANDATORY"};
  const char *state = str(ctx, get(mfa, "state"));
  if (!*state) state = "DISABLED";
  fputs("state = ", out);
  quote(out, state);
  fputc('\n', out);
  const Json *providers = get(mfa, "enabledProviders");
  if (providers && providers->kind == FEMU_JSON_ARRAY) {
    fputs("enabledProviders = [", out);
    EACH(v, providers) {
      const char *p = str(ctx, v);
      if (!strcmp(p, "PHONE_SMS") || !strcmp(p, "PROVIDER_UNSPECIFIED")) fprintf(out, "\"%s\",", p);
    }
    fputs("]\n", out);
  }
  EACH(v, get(mfa, "providerConfigs")) {
    const Json *totp = get(v, "totpProviderConfig");
    if (!totp) continue;
    state = str(ctx, get(v, "state"));
    for (unsigned i = 0; i < 4; i++) {
      if (strcmp(state, states[i])) continue;
      fprintf(out, "[[%s.providerConfigs]]\nstate = \"%s\"\n", path, state);
      int64_t adj = number(get(totp, "adjacentIntervals"));
      if (femu_gcp_totp_interval(adj)) fprintf(out, "totpProviderConfig.adjacentIntervals = %d\n", (int)adj);
      else fputs("totpProviderConfig = {}\n", out);
    }
  }
}

static const char *resource(Import *ctx, const Json *v) {
  const char *s = str(ctx, get(v, "name")), *slash = strrchr(s, '/');
  return slash ? slash + 1 : s;
}

static void identities(Import *ctx, FILE *out) {
  fputs("# Built-in IdPs (defaultSupportedIdpConfigs such as Google and Apple) are not imported.\n", out);
  PAGES(OIDC) EACH(v, get(ctx->pages[OIDC][page], "oauthIdpConfigs")) {
    fputc(30, out);
    const char *name = resource(ctx, v), *issuer = str(ctx, get(v, "issuer")), *client = str(ctx, get(v, "clientId"));
    const Json *code = get(get(v, "responseType"), "code");
    if (!femu_auth_prefixed_id_ok((const uint8_t *)name, strlen(name), (const uint8_t *)"oidc.", 5, 128) ||
        !*client || strncmp(issuer, "https://", 8) || !issuer[8] || strpbrk(issuer, "@?# ")) {
      ctx->partial = true;
      fputs("warning: skipped invalid OIDC issuer, ID or client ID\n", stderr);
      fputs("# skipped: invalid OIDC issuer, ID or client ID\n", out);
      continue;
    }
    bool plain = femu_auth_plain_text_ok((const uint8_t *)client, strlen(client), 4096);
    bool needs_secret = code && code->kind == FEMU_JSON_BOOL && code->u.bool_val;
    const Json *id_token = get(get(v, "responseType"), "idToken");
    bool implicit = id_token && id_token->kind == FEMU_JSON_BOOL && id_token->u.bool_val;
    if (!implicit && !needs_secret) fputs("# Verify OIDC responseType before enabling.\n", out);
    const char *prefix = needs_secret || !implicit || !plain ? "# " : "";
    if (!plain) {
      ctx->partial = true;
      fputs("warning: skipped OIDC provider with invalid client ID\n", stderr);
      fputs("# Replace the invalid client ID before enabling OIDC.\n", out);
    }
    if (needs_secret) fputs("# Code flow requires a local clientSecret.\n", out);
    fprintf(out, "%s[[auth.providers.oidc]]\n%sname = ", prefix, prefix);
    quote(out, name);
    fprintf(out, "\n%sissuer = ", prefix);
    quote(out, issuer);
    fprintf(out, "\n%sclientId = ", prefix);
    quote(out, client);
    fputc('\n', out);
    if (!*prefix) {
      boolean(out, "enabled", get(v, "enabled"));
      const Json *display = get(v, "displayName");
      const char *label = str(ctx, display);
      if (*label && femu_auth_plain_text_ok((const uint8_t *)label, strlen(label), 4096)) {
        fputs("displayName = ", out);
        quote(out, label);
        fputc('\n', out);
      }
      if (id_token && id_token->kind == FEMU_JSON_BOOL && id_token->u.bool_val)
        fputs("responseType.idToken = true\n", out);
    } else if (needs_secret) fputs("# responseType.code = true\n", out);
  }
  PAGES(SAML) EACH(v, get(ctx->pages[SAML][page], "inboundSamlConfigs")) {
    fputs("# Supply local idpCertificates before enabling this SAML provider.\n# [[auth.providers.saml]]\n# name = ", out);
    quote(out, resource(ctx, v));
    fputc('\n', out);
    const char *keys[] = {"idpEntityId","ssoUrl","spEntityId","callbackUri"};
    for (unsigned i = 0; i < 4; i++) {
      const char *group = i < 2 ? "idpConfig" : "spConfig";
      const char *value = str(ctx, get(get(v, group), keys[i]));
      if (!*value || strpbrk(value, "@?#")) continue;
      fprintf(out, "# %s.%s = ", group, keys[i]);
      quote(out, value);
      fputc('\n', out);
    }
  }
  const Json *allow = get(get(ctx->data[AUTH], "multiTenant"), "allowTenants");
  if (!allow || allow->kind != FEMU_JSON_BOOL || !allow->u.bool_val) {
    if (ctx->data[TENANTS]) {
      if (!ctx->data[AUTH]) {
        ctx->partial = true;
        fputs("warning: skipped tenants (authConfig unavailable; allowTenants unknown)\n", stderr);
      }
      fputs(ctx->data[AUTH] ? "# skipped: tenants because allowTenants is false\n"
                            : "# skipped: tenants (authConfig unavailable; allowTenants unknown)\n", out);
    }
    return;
  }
  PAGES(TENANTS) EACH(v, get(ctx->pages[TENANTS][page], "tenants")) {
    const char *id = resource(ctx, v), *name = str(ctx, get(v, "displayName"));
    if (!*id) id = str(ctx, get(v, "tenantId"));
    fputc(30, out);
    if (!femu_auth_readable_tenant_id_ok((const uint8_t *)id, strlen(id)) ||
        !femu_auth_tenant_name_ok((const uint8_t *)name, strlen(name))) {
      ctx->partial = true;
      fputs("warning: skipped tenant with incompatible ID or display name\n", stderr);
      fputs("# skipped: tenant with incompatible ID or display name\n", out);
      fputs("# [[auth.tenants]]\n# tenantId = ", out);
      quote(out, id);
      fputs("\n# displayName = ", out);
      quote(out, name);
      fputc('\n', out);
      continue;
    }
    fputs("[[auth.tenants]]\ntenantId = ", out);
    quote(out, id);
    fputs("\ndisplayName = ", out);
    quote(out, name);
    fputc('\n', out);
    const char *flags[] = {"allowPasswordSignup", "enableEmailLinkSignin", "enableAnonymousUser", "disableAuth"};
    for (size_t i = 0; i < 4; ++i) boolean(out, flags[i], get(v, flags[i]));
    if (get(v, "mfaConfig")) mfa_settings(ctx, out, get(v, "mfaConfig"), "auth.tenants.mfaConfig");
  }
}

static void products(Import *ctx, FILE *out) {
  PAGES(FIRESTORE) {
    const Json *list = ctx->pages[FIRESTORE][page];
    const Json *unreachable = get(list, "unreachable");
    if (unreachable && unreachable->kind == FEMU_JSON_ARRAY && unreachable->u.array_val.count) {
      ctx->partial = true;
      fputs("warning: Firestore reported unreachable locations\n", stderr);
      EACH(u, unreachable) { fputs("# Firestore unreachable: ", out); quote(out, str(ctx, u)); fputc('\n', out); }
    }
    const Json *dbs = get(list, "databases");
    Json single = {.kind = FEMU_JSON_ARRAY};
    if (!dbs && get(list, "type")) {
      single.u.array_val.items = list;
      single.u.array_val.count = 1;
      dbs = &single;
    }
    EACH(db, dbs) {
      const char *id = resource(ctx, db);
      if (strcmp(id, "(default)") && (*id || dbs != &single)) {
        fputs("# Named Firestore database: ", out); quote(out, id); fputc('\n', out);
        continue;
      }
      const char *edition = str(ctx, get(db, "databaseEdition")), *location = str(ctx, get(db, "locationId"));
      bool enterprise = !strcmp(edition, "DATABASE_EDITION_ENTERPRISE") || !strcmp(edition, "ENTERPRISE");
      const Json *mongo = get(db, "mongodbCompatibleDataAccessMode"), *native = get(db, "firestoreDataAccessMode");
      if (strcmp(str(ctx, get(db, "type")), "FIRESTORE_NATIVE") ||
          (mongo && strcmp(str(ctx, mongo), "DATA_ACCESS_MODE_DISABLED")) ||
          (native && strcmp(str(ctx, native), "DATA_ACCESS_MODE_ENABLED")) ||
          (*edition && !enterprise && strcmp(edition, "STANDARD") && strcmp(edition, "DATABASE_EDITION_STANDARD"))) {
        fputs("# Warning: unsupported Firestore type, edition or MongoDB access mode. Check firebase.json.\n", out);
        continue;
      }
      fprintf(out, "\036firestore.edition = \"%s\"\nfirestore.apiMode = \"native\"\n", enterprise ? "enterprise" : "standard");
      if (*location) { fputs("firestore.location = ", out); quote(out, location); fputc('\n', out); }
    }
  }
  const char *hosts[] = {"firestore.googleapis.com","firebasestorage.googleapis.com","firebasedatabase.googleapis.com","identitytoolkit.googleapis.com"};
  const char *keys[] = {"firestore","storage","database","auth"};
  unsigned modes[4] = {0};
  PAGES(APPCHECK) EACH(v, get(ctx->pages[APPCHECK][page], "services")) {
    const char *host = resource(ctx, v), *mode = str(ctx, get(v, "enforcementMode"));
    for (int i = 0; i < 4; i++)
      if (!strcmp(host, hosts[i])) modes[i] = femu_gcp_enforcement(!strcmp(mode, "ENFORCED"), !strcmp(mode, "UNENFORCED"));
  }
  if (!ctx->data[APPCHECK]) return;
  bool enforced = false;
  for (int i = 0; i < 4; i++) if (modes[i] == 2) enforced = true;
  fputc(30, out);
  if (enforced) fputs("# Remove debugTokens for productionExact. To disable, remove the entire [appCheck] block instead of setting enabled = false.\nappCheck.enabled = true\nappCheck.debugTokens = \"any\"\n", out);
  for (int i = 0; i < 4; i++) {
    if (!enforced || modes[i])
      fprintf(out, "%sappCheck.services.%s = \"%s\"\n", enforced ? "" : "# ", keys[i],
              modes[i] == 2 ? "enforced" : i == 2 ? "metrics" : "unenforced");
  }
}

static void buckets(Import *ctx, FILE *out, bool strict) {
  if (!ctx->data[STORAGE]) return;
  bool modern = false, legacy = false;
  size_t n = strlen(ctx->id);
  char active[256], err[256];
  bool same = femu_firebase_json_resolve_project(ctx->local_path, NULL, false, NULL, (femu_slice_t){0},
                                                 active, sizeof active, NULL, err, sizeof err) && !strcmp(active, ctx->id);
  fputs("\036storage.buckets = [", out);
  PAGES(STORAGE) EACH(v, get(ctx->pages[STORAGE][page], "items")) {
    const char *name = str(ctx, get(v, "name"));
    if (femu_storage_bucket_name_violation(femu_slice_from_cstr(name))) {
      ctx->partial = true;
      fputs("warning: skipped invalid Storage bucket name\n", stderr);
      fputs("\n# skipped: invalid bucket name\n", out);
      continue;
    }
    if (!strncmp(name, ctx->id, n)) {
      bool m = !strcmp(name + n, ".firebasestorage.app"), l = !strcmp(name + n, ".appspot.com");
      modern |= m;
      legacy |= l;
      if ((m || l) && same) continue;
    }
    quote(out, name);
    fputc(',', out);
  }
  fputs("]\n", out);
  const char *defaults[] = {NULL,"firebasestorage.app","appspot.com","both"};
  const char *choice = defaults[femu_gcp_bucket(modern, legacy)];
  if (choice) fprintf(out, "storage.defaultBucket = \"%s\"\n", choice);
  PAGES(STORAGE) EACH(v, get(ctx->pages[STORAGE][page], "items")) {
    const char *name = str(ctx, get(v, "name"));
    if (femu_storage_bucket_name_violation(femu_slice_from_cstr(name))) continue;
    const Json *cors = get(v, "cors");
    if (!cors || cors->kind != FEMU_JSON_ARRAY || !cors->u.array_val.count) {
      fputs("# storage.cors.", out); quote(out, name); fputs(" = [] # Empty disables CORS. Omit for permissive development defaults.\n", out);
    }
    EACH(rule, cors) {
      fputc(30, out);
      if (!strict) { fputs("# skipped: storage.cors requires strict profile\n", out); break; }
      fputs("[[storage.cors.", out);
      quote(out, name);
      fputs("]]\n", out);
      strings(ctx, out, "origin", get(rule, "origin"));
      strings(ctx, out, "method", get(rule, "method"));
      strings(ctx, out, "responseHeader", get(rule, "responseHeader"));
      int64_t age = number(get(rule, "maxAgeSeconds"));
      if (age >= 0 && age <= INT32_MAX) fprintf(out, "maxAgeSeconds = %d\n", (int)age);
    }
  }
}

/* ASCII RS cannot occur in sanitized input. Try the complete document first,
 * then replay section boundaries only when the schema rejects it. */
static bool valid_config(const char *text) {
  femu_config_t cfg;
  char err[512];
  if (!femu_config_parse(femu_slice_from_cstr(text), true, "fireemu.toml", &cfg, NULL, NULL, err, sizeof err)) return false;
  femu_config_destroy(&cfg);
  return true;
}

static char *validated(Import *ctx, char *raw, size_t size) {
  const char *why = "error: generated configuration exceeds 1 MiB";
  char *text = NULL;
  if (size > 2 * FEMU_CONFIG_MAX_BYTES) goto fail;
  text = malloc(FEMU_CONFIG_MAX_BYTES + 1);
  if (!text) { why = "error: out of memory"; goto fail; }
  size_t n = 0;
  for (size_t i = 0; i < size; ++i) {
    if (raw[i] == 30) continue;
    if (n == FEMU_CONFIG_MAX_BYTES) goto fail;
    text[n++] = raw[i];
  }
  text[n] = 0;
  if (valid_config(text)) { free(raw); return text; }
  n = 0;
  /* Bisect rejected batches. A single bad entry in a long list needs logarithmically
   * many parser calls. Always include the accepted prefix for cross-field checks. */
  size_t batch = size;
  for (char *s = raw; *s;) {
    char *end = s;
    size_t len = 0, count = 0;
    while (*end && count < batch) {
      char *next = strchr(end, 30);
      size_t part = next ? (size_t)(next - end) : strlen(end);
      if (!femu_cli_reserve_size(n + len, part + 1, FEMU_CONFIG_MAX_BYTES + 1)) goto fail;
      memcpy(text + n + len, end, part);
      len += part;
      end += part + (next != NULL);
      count++;
    }
    text[n + len] = 0;
    if (valid_config(text)) {
      n += len;
      batch = count * 2;
    } else if (count > 1) {
      batch = count / 2;
      continue;
    } else {
      ctx->partial = true;
      const char msg[] = "# skipped: incompatible with the selected profile or configuration schema\n";
      fputs(msg + 2, stderr);
      if (sizeof msg > FEMU_CONFIG_MAX_BYTES - n) goto fail;
      memcpy(text + n, msg, sizeof msg - 1);
      n += sizeof msg - 1;
      for (size_t i = 0; i < len; ++i) {
        if (FEMU_CONFIG_MAX_BYTES - n < 3) goto fail;
        if (!i || s[i-1] == '\n') { text[n++] = '#'; text[n++] = ' '; }
        text[n++] = s[i];
      }
      text[n] = 0;
    }
    s = end;
  }
  if (valid_config(text)) { free(raw); return text; }
  why = "error: incompatible generated configuration";
fail:
  fprintf(stderr, "%s\n", why);
  free(raw);
  free(text);
  return NULL;
}

static char *render(Import *ctx, const char *profile, const char *firebase) {
  char *text = NULL;
  size_t size = 0;
#ifdef _WIN32
  FILE *out = tmpfile();
#else
  FILE *out = open_memstream(&text, &size);
#endif
  if (!out) return NULL;
  fprintf(out, "# Suggested local configuration for %s\nschemaVersion = 1\nprofile = \"%s\"\n", ctx->id, profile);
  if (firebase) fprintf(out, "firebaseJson = %s\n", firebase);
  const Json *auth = ctx->data[AUTH];
  fputs("# Only public settings are imported. Credentials and private keys are omitted.\n", out);
  if (femu_gcp_secret_key(ctx->data[OIDC] || get(auth, "apiKey") || get(auth, "clientSecret"),
                          ctx->data[SAML] != NULL, get(get(get(auth,"signIn"),"phoneNumber"),"testPhoneNumbers") != NULL))
    fputs("# clientSecret, certificates and test phone numbers omitted for security. Configure locally if needed.\n", out);
  if (ctx->bundle) {
    unsigned shown = 0;
    for (size_t i = 0; i < ctx->bundle->u.object_val.count; ++i) {
      femu_slice_t key = ctx->bundle->u.object_val.members[i].key;
      if (femu_slice_eq(key, femu_slice_from_cstr("projectId")) ||
          femu_slice_eq(key, femu_slice_from_cstr("statuses"))) continue;
      size_t j = 0;
      while (j < COUNT && !femu_slice_eq(key, femu_slice_from_cstr(endpoints[j].key))) ++j;
      if (j < COUNT) continue;
      if (shown == 16) {
        fputs("# note: additional unsupported bundle sections omitted\n", out);
        fputs("note: additional unsupported bundle sections omitted\n", stderr);
        break;
      }
      ++shown;
      static const char *const public_sections[] = {
        "pubsubTopics", "pubsubSubscriptions", "pubsubSchemas", "firestoreIndexes", "remoteConfig",
        "rtdbRules", "storageRules", "hostingSites", "functions", "eventarcChannels",
        "cloudTasksQueues", "firestoreRules", "rtdbInstances", "extensions"
      };
      const char *name = "[redacted]";
      for (size_t k = 0; k < sizeof public_sections / sizeof *public_sections; ++k) {
        if (femu_slice_eq(key, femu_slice_from_cstr(public_sections[k]))) {
          name = public_sections[k];
          break;
        }
      }
      fprintf(out, "# note: unsupported bundle section omitted: %s\n", name);
      fprintf(stderr, "note: omitted unsupported bundle section: %s\n", name);
    }
  }

  static const struct { const char *name, *hint; } auth_fields[] = {
    {"smsRegionConfig", ""},
    {"blockingFunctions", " Configure the Functions source in firebase.json and auth.blockingFunctions in fireemu.toml."},
    {"quota", " Configure auth.quota.signUpQuotaConfig in fireemu.toml."}
  };
  for (size_t i = 0; i < sizeof auth_fields / sizeof *auth_fields; ++i) {
    const Json *value = get(auth, auth_fields[i].name);
    if (!value || value->kind != FEMU_JSON_OBJECT || !value->u.object_val.count) continue;
    fprintf(out, "# note: authConfig.%s is not automatically written to fireemu.toml.%s\n", auth_fields[i].name, auth_fields[i].hint);
    fprintf(stderr, "note: authConfig.%s is not automatically written to fireemu.toml.%s\n", auth_fields[i].name, auth_fields[i].hint);
  }

  static const char *const storage_fields[] = {
    "defaultEventBasedHold", "iamConfiguration.uniformBucketLevelAccess", "retentionPolicy",
    "versioning", "autoclass", "lifecycle.rule"
  };
  bool present[sizeof storage_fields / sizeof *storage_fields] = {false};
  PAGES(STORAGE) EACH(bucket, get(ctx->pages[STORAGE][page], "items")) {
    const Json *iam = get(bucket, "iamConfiguration");
    const struct { const Json *value; bool *seen; } flags[] = {
      {get(bucket, "defaultEventBasedHold"), &present[0]},
      {get(get(iam, "uniformBucketLevelAccess"), "enabled"), &present[1]},
      {get(get(iam, "bucketPolicyOnly"), "enabled"), &present[1]},
      {get(get(bucket, "versioning"), "enabled"), &present[3]},
      {get(get(bucket, "autoclass"), "enabled"), &present[4]}
    };
    for (size_t i = 0; i < sizeof flags / sizeof *flags; ++i) {
      const Json *flag = flags[i].value;
      if (flag && flag->kind == FEMU_JSON_BOOL && flag->u.bool_val) *flags[i].seen = true;
    }
    const Json *policy = get(bucket, "retentionPolicy"), *rules = get(get(bucket, "lifecycle"), "rule");
    present[2] |= policy && policy->kind == FEMU_JSON_OBJECT && policy->u.object_val.count;
    present[5] |= rules && rules->kind == FEMU_JSON_ARRAY && rules->u.array_val.count;
  }
  for (size_t i = 0; i < sizeof storage_fields / sizeof *storage_fields; ++i) {
    if (!present[i]) continue;
    const char *hint = !strcmp(storage_fields[i], "autoclass") ? "" : " Configure via the Storage API.";
    fprintf(out, "# note: storageBuckets.%s is not automatically written to fireemu.toml.%s\n", storage_fields[i], hint);
    fprintf(stderr, "note: storageBuckets.%s is not automatically written to fireemu.toml.%s\n", storage_fields[i], hint);
  }
  unsigned loaded = 0, unauthorized = 0, attempted = 0;
  for (int i = 0; i < COUNT; i++) {
    unsigned code = ctx->status[i];
    if (code) attempted++;
    if (femu_gcp_status(code) == 2) unauthorized++;
    if (ctx->data[i]) loaded++;
    if (ctx->data[i] && !ctx->reason[i]) continue;
    const char *why = ctx->reason[i] ? ctx->reason[i] : code == 404 ? "unused" : "invalid or unavailable response";
    if (code != 404 && strcmp(why, "SERVICE_DISABLED") && strcmp(why, "absent from bundle")) ctx->partial = true;
    const char *label = ctx->data[i] ? "warning: truncated" : "skipped";
    fprintf(out, "# %s: %s (HTTP %u, %s)\n", label, endpoints[i].key, code, why);
    fprintf(stderr, "%s: %s (HTTP %u, %s)\n", label, endpoints[i].key, code, why);
  }
  fprintf(stderr, "init: %u loaded, %u skipped\n", loaded, COUNT - loaded);
  bool denied = attempted && attempted == unauthorized;
  if (denied) fputs("error: authentication failed (HTTP 401). Refresh your Google credentials.\n", stderr);
  if (!loaded) fputs("error: no Google API endpoint succeeded. No configuration generated.\n", stderr);
  products(ctx, out);
  if (auth) { fputc(30, out); auth_settings(ctx, out); }
  buckets(ctx, out, !strcmp(profile, "strict"));
  if (auth) {
    fputc(30, out);
    mfa_settings(ctx, out, get(auth, "mfa"), "auth.mfa");
  }
  identities(ctx, out);
  bool failed = ferror(out);
#ifdef _WIN32
  long end = ftell(out);
  if (end < 0 || fseek(out, 0, SEEK_SET) || !(text = malloc((size_t)end + 1))) failed = true;
  else {
    size = fread(text, 1, (size_t)end, out);
    text[size] = 0;
    if (size != (size_t)end) failed = true;
  }
#endif
  if (fclose(out) || failed || ctx->failed || !loaded) { free(text); return NULL; }
  return validated(ctx, text, size);
}

char *femu_cli_gcp_import(const char *project, const char *bundle, const char *quota,
                          const char *profile, const char *quoted_firebase, const char *local_path, bool *partial) {
  Import ctx = {.id = project, .local_path = local_path};
  if (!femu_arena_init_bounded(&ctx.arena, 65536, 128U * 1024U * 1024U)) return NULL;
  char *result = NULL;
  if (bundle && !read_bundle(&ctx, bundle)) {
    fputs("error: cannot read JSON bundle (expected an object up to 16 MiB)\n", stderr);
    goto done;
  }
  if (project && !quota) quota = getenv("GOOGLE_CLOUD_QUOTA_PROJECT");
  if (!quota) quota = ctx.id;
  if (!femu_gcp_project_id_valid((const uint8_t *)ctx.id, strlen(ctx.id)) ||
      !femu_gcp_project_id_valid((const uint8_t *)quota, strlen(quota))) {
    fputs("error: invalid project ID (expected 6-30 lowercase letters, digits or internal hyphens, starting with a letter)\n", stderr);
    goto done;
  }
  if (project) {
#ifdef _WIN32
    fputs("error: use --from-bundle on Windows\n", stderr);
    goto done;
#else
    if (!fetch(&ctx, quota)) goto done;
#endif
  }
  result = render(&ctx, profile, quoted_firebase);
done:
  *partial = ctx.partial;
  femu_arena_destroy(&ctx.arena);
  return result;
}
