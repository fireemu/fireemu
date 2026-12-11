#include "femu_config_show.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "femu_appcheck.h"
#include "femu_config.h"
#include "femu_product_registry.h"
#include "femu_services_internal.h"

static const char kEnabledDescription[] =
    "true serves App Check with the registered apps and turns on the appCheck.services modes; false written in an "
    "appCheck block turns App Check off. Unset, the strict profile's development default still serves the exchange "
    "and callable enforcement (see debugTokens), so this key alone does not say what is served: fireemu config show "
    "prints the state in effect per surface next to it.";

static const char kEnabledNote[] =
    "appCheck.enabled = true serves App Check with the registered apps and turns on the appCheck.services modes; "
    "false written in an appCheck block turns App Check off. Unset, the strict profile's development default "
    "(appCheck.debugTokens \"any\", when there is no appCheck block) still serves the exchange and callable "
    "enforcement while every appCheck.services mode stays off. \"effective\" shows what this configuration serves for "
    "the selected products (every product, or config show --only).";

static const char kDebugDescription[] =
    "Which debug tokens the exchange accepts. The strict profile's development default is \"any\" when there is no "
    "appCheck block: any well-formed UUIDv4 debug token exchanges for any app with a standard app ID, which is "
    "registered on first use, so an enforceAppCheck callable works without registering apps or computing digests (a "
    "missing or malformed token is still refused). \"registered\" is production's rule, where only apps from apps[] "
    "with a registered digest exchange; it is the default under productionExact, under the emulator profile, and in "
    "any appCheck block that does not set this key.";

static const char kStorageDescription[] =
    "How server-side Cloud Storage JSON API traffic (the Admin SDK, gcloud) passes appCheck.services.storage "
    "\"enforced\". \"loopback\" admits a /storage/v1, /upload/storage/v1 or /download/storage/v1 request from a "
    "loopback peer that addresses a loopback Host (a DNS-rebound name is refused) and carries no browser evidence "
    "(no Origin, Sec-Fetch-Site, Sec-Fetch-Dest, Referer or Cookie header) and no \"Authorization: Firebase <token>\" "
    "client credential, a resumable upload continuation included; fireemu exec then exports the plain "
    "STORAGE_EMULATOR_HOST=http://host:port. Production does not apply App Check to the Admin SDK, which "
    "authenticates with a service account over OAuth, so this is production's behaviour, and productionExact does "
    "not change it. \"capability\" admits only the per-run capability fireemu exec carries as userinfo in "
    "STORAGE_EMULATOR_HOST (http://fireemu:<capability>@host:port), which @google-cloud/storage 8.1 and later "
    "(firebase-admin 14.4 and later) refuse, and which a resumable continuation URL does not carry. The Firebase "
    "Storage API (/v0, the client SDKs) always needs an App Check token under enforcement.";

static const char *const kServices[] = {"auth", "firestore", "storage"};

static const femu_json_val_t *show_member(const femu_json_val_t *value, const char *key) {
  return femu_json_object_get(value, femu_slice_from_cstr(key));
}

static const char *show_source(const femu_json_val_t *object, const char *key) {
  return show_member(object, key) != NULL ? "explicit" : "default";
}

static void show_string(femu_sbuf_t *out, const char *text) {
  (void)femu_sbuf_put_json_str(out, femu_slice_from_cstr(text));
}

static void show_row(femu_sbuf_t *out, const char *path, const char *key, const char *description, const char *source) {
  (void)femu_sbuf_puts(out, "{\"key\":");
  show_string(out, key);
  (void)femu_sbuf_puts(out, ",\"description\":");
  show_string(out, description);
  (void)femu_sbuf_puts(out, ",\"source\":");
  show_string(out, source);
  if (strcmp(source, "explicit") == 0) {
    (void)femu_sbuf_puts(out, ",\"file\":");
    show_string(out, path);
    (void)femu_sbuf_puts(out, ",\"originKey\":");
    show_string(out, key);
  }
  (void)femu_sbuf_puts(out, ",\"value\":");
}

static const char *show_mode(femu_appcheck_mode_t mode) {
  if (mode == FEMU_APPCHECK_MODE_ENFORCED) return "enforced";
  return mode == FEMU_APPCHECK_MODE_UNENFORCED ? "unenforced" : "off";
}

static void show_effective(femu_sbuf_t *out, const femu_appcheck_t *ac, unsigned targets, bool open, size_t count) {
  bool served = femu_appcheck_is_served(ac);
  char apps[64];
  (void)snprintf(apps, sizeof(apps), "on: %zu registered app(s)", count);
  const char *exchange = open ? "on: any well-formed debug token (appCheck.debugTokens \"any\")" : apps;
  (void)femu_sbuf_puts(out, ",\"effective\":{\"exchange\":");
  show_string(out, served ? exchange : "off");
  (void)femu_sbuf_puts(out, ",\"callables\":");
  show_string(out, served && (targets & FEMU_APPCHECK_TARGET_FUNCTIONS) != 0U
                       ? "on: enforceAppCheck is honoured per function" : "off");
  for (unsigned i = 0U; i < 3U; i++) {
    (void)femu_sbuf_put_byte(out, ',');
    show_string(out, kServices[i]);
    (void)femu_sbuf_put_byte(out, ':');
    show_string(out, show_mode(femu_appcheck_selected_mode(ac, (femu_appcheck_service_t)i)));
  }
  (void)femu_sbuf_puts(out, "},\"note\":");
  show_string(out, kEnabledNote);
}

static bool show_apps(femu_sbuf_t *out, const femu_appcheck_t *ac, size_t count) {
  (void)femu_sbuf_put_byte(out, '[');
  for (size_t i = 0U; i < count; i++) {
    femu_appcheck_app_summary_t app;
    if (!femu_appcheck_app_summary(ac, i, &app)) return false;
    if (i != 0U) (void)femu_sbuf_put_byte(out, ',');
    (void)femu_sbuf_puts(out, "{\"appId\":");
    show_string(out, app.app_id);
    (void)femu_sbuf_puts(out, ",\"projectId\":");
    show_string(out, app.project_id);
    (void)femu_sbuf_puts(out, ",\"projectNumber\":");
    show_string(out, app.project_number);
    (void)femu_sbuf_puts(out, app.enabled ? ",\"enabled\":true" : ",\"enabled\":false");
    (void)femu_sbuf_puts(out, ",\"debugTokenSha256\":[");
    for (size_t j = 0U; j < app.static_digest_count; j++) {
      if (j != 0U) (void)femu_sbuf_put_byte(out, ',');
      show_string(out, "[redacted]");
    }
    (void)femu_sbuf_puts(out, "]}");
  }
  return femu_sbuf_put_byte(out, ']');
}

static bool show_appcheck(femu_sbuf_t *out, const char *path, const femu_config_t *cfg,
                          femu_appcheck_t *ac, unsigned targets) {
  femu_json_val_t root = {0};
  const femu_json_val_t *section = NULL;
  if (cfg->appcheck_json != NULL) {
    if (femu_json_parse(femu_slice_from_cstr(cfg->appcheck_json), out->arena, &root) != FEMU_JSON_OK) return false;
    section = show_member(&root, "appCheck");
  }
  const femu_json_val_t *enabled = show_member(section, "enabled");
  const bool implicit = cfg->profile.kind == FEMU_PROFILE_STRICT && !cfg->profile.production_exact;
  const bool open = cfg->profile.appcheck_debug_tokens == FEMU_APPCHECK_DEBUG_TOKENS_ANY;
  femu_appcheck_select(ac, targets, implicit);
  femu_appcheck_summary_t summary = femu_appcheck_summary(ac);
  (void)femu_sbuf_put_byte(out, '[');
  show_row(out, path, "appCheck.enabled", kEnabledDescription, show_source(section, "enabled"));
  (void)femu_sbuf_puts(out, enabled != NULL && enabled->u.bool_val ? "true" : "false");
  show_effective(out, ac, targets, open, summary.app_count);
  (void)femu_sbuf_puts(out, "},");

  show_row(out, path, "appCheck.debugTokens", kDebugDescription,
           femu_profile_development_default_source(&cfg->profile, FEMU_DEVDEF_APPCHECK_DEBUG_TOKENS));
  show_string(out, open ? "any" : "registered");
  (void)femu_sbuf_puts(out, "},");
  const femu_json_val_t *storage = show_member(section, "storageServerRequests");
  show_row(out, path, "appCheck.storageServerRequests", kStorageDescription, show_source(section, "storageServerRequests"));
  (void)femu_sbuf_put_json_str(out, storage != NULL ? storage->u.str_val : femu_slice_from_cstr("loopback"));
  (void)femu_sbuf_puts(out, "},");
  show_row(out, path, "appCheck.tokenSigning", "", show_source(section, "tokenSigning"));
  show_string(out, "instance-rsa");
  (void)femu_sbuf_puts(out, "},");
  show_row(out, path, "appCheck.tokenTtlSeconds", "", show_source(section, "tokenTtlSeconds"));
  char ttl[32];
  (void)snprintf(ttl, sizeof(ttl), "%" PRId64, summary.token_ttl_seconds);
  (void)femu_sbuf_puts(out, ttl);
  (void)femu_sbuf_puts(out, "},");
  show_row(out, path, "appCheck.apps", "", show_source(section, "apps"));
  if (!show_apps(out, ac, summary.app_count)) return false;
  (void)femu_sbuf_put_byte(out, '}');

  const femu_json_val_t *services = show_member(section, "services");
  for (unsigned i = 0U; i < 3U; i++) {
    char key[48];
    (void)snprintf(key, sizeof(key), "appCheck.services.%s", kServices[i]);
    (void)femu_sbuf_put_byte(out, ',');
    show_row(out, path, key, "", show_source(services, kServices[i]));
    show_string(out, show_mode(femu_appcheck_service_mode(ac, (femu_appcheck_service_t)i)));
    (void)femu_sbuf_put_byte(out, '}');
  }
  return femu_sbuf_puts(out, "]\n");
}

int femu_cli_config_show(int argc, char **argv) {
  const char *path = NULL, *only = NULL;
  bool json = false;
  for (int i = 3; i < argc; i++) {
    if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) path = argv[++i];
    else if (strcmp(argv[i], "--only") == 0 && i + 1 < argc) only = argv[++i];
    else if (strcmp(argv[i], "--json") == 0) json = true;
    else {
      fprintf(stderr, "usage: femu_cli config show --config FILE [--only SERVICES] --json\n");
      return 2;
    }
  }
  if (argc < 3 || strcmp(argv[2], "show") != 0 || path == NULL || !json) {
    fprintf(stderr, "usage: femu_cli config show --config FILE [--only SERVICES] --json\n");
    return 2;
  }
  char err[512] = {0};
  femu_product_selection_t selection;
  if (!femu_product_selection_parse(only, &selection, err, sizeof(err))) {
    fprintf(stderr, "error: %s\n", err);
    return 1;
  }
  femu_config_t cfg;
  if (!femu_config_load(path, &cfg, NULL, NULL, err, sizeof(err))) {
    fprintf(stderr, "error: %s: %s\n", path, err);
    return 1;
  }
  femu_appcheck_t *ac = femu_appcheck_create();
  femu_arena_t arena;
  bool ok = false;
  if (ac != NULL && femu_arena_init(&arena, 16384U)) {
    femu_sbuf_t output;
    femu_sbuf_init(&output, &arena, 4096U);
    ok = (cfg.appcheck_json == NULL ||
          femu_appcheck_configure(ac, femu_slice_from_cstr(cfg.appcheck_json), err, sizeof(err))) &&
         show_appcheck(&output, path, &cfg, ac, selection.appcheck_targets) &&
         fwrite(output.buf, 1U, output.len, stdout) == output.len && fflush(stdout) == 0;
    femu_sbuf_free(&output);
    femu_arena_destroy(&arena);
  }
  femu_appcheck_destroy(ac);
  femu_config_destroy(&cfg);
  if (!ok) fprintf(stderr, "error: %s: %s\n", path, err[0] != '\0' ? err : "cannot render configuration");
  else fprintf(stderr, "note: config show currently reports App Check settings only\n");
  return ok ? 0 : 1;
}
