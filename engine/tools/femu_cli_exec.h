#ifndef FEMU_CLI_EXEC_H
#define FEMU_CLI_EXEC_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_SKIPPED_FIREBASE_NOTE "note: --config does not automatically load firebase.json. Add --firebase-json <path> to use both."

static inline bool femu_exec_group_failed(bool denied, bool already_grouped)
  _ensures(return == (denied && !already_grouped))
{
  return denied && !already_grouped;
}

static inline bool femu_exec_refuse(bool deny, bool started, bool allowed)
  _ensures(return == (deny && !started && !allowed))
{
  return deny && !started && !allowed;
}

static inline uint32_t femu_exec_status(uint32_t code, uint8_t sig)
  _ensures(return == (sig == 0 ? code : 128 + sig))
{
  return sig == 0U ? code : 128U + sig;
}

static inline bool femu_exec_seed_completed(bool interrupted, bool alive, uint32_t status)
  _ensures(return == (!interrupted && alive && status == 0))
{
  return !interrupted && alive && status == 0U;
}

static inline bool femu_inspector_port_valid(uint16_t port)
  _ensures(return == (port >= 1024))
{
  return port >= 1024U;
}

#ifndef C2PULSE
#include <stddef.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include "femu_clock.h"
#include "femu_firebase_json.h"
#include "femu_cli_exec_options_rules.h"

static inline bool femu_cli_clock_start(const char *value, femu_i128_t *start, size_t *at) {
  return femu_parse_rfc3339(femu_slice_from_cstr(value), start, at) == FEMU_CLOCK_OK;
}

static inline void femu_cli_port_error(const char *option, const char *value) {
  if (!value) {
    fprintf(stderr, "error: %s needs a value\n", option);
    return;
  }
  uint32_t reason = femu_exec_port_issue((const uint8_t *)value, strlen(value));
  const char *why = reason == FEMU_EXEC_PORT_EMPTY ? "cannot parse integer from empty string" :
    reason == FEMU_EXEC_PORT_SYNTAX ? "invalid digit found in string" : "number too large to fit in target type";
  fprintf(stderr, "error: %s: %s\n", option, why);
}

static inline void femu_cli_announce_stop(int sig) {
#ifdef _WIN32
  bool hangup = false, quit = false;
#else
  bool hangup = sig == SIGHUP, quit = sig == SIGQUIT;
#endif
  uint32_t message = femu_exec_stop_message(sig != 0, sig == SIGINT, hangup, quit, sig == SIGTERM);
  if (message == FEMU_EXEC_NO_MESSAGE) return;
  if (message == FEMU_EXEC_INTERRUPT) puts("shutting down (press Ctrl-C again to stop at once)");
  else if (message == FEMU_EXEC_HANGUP) puts("shutting down (SIGHUP)");
  else if (message == FEMU_EXEC_QUIT) puts("shutting down (SIGQUIT)");
  else if (message == FEMU_EXEC_TERMINATE) puts("shutting down (SIGTERM)");
  fflush(stdout);
}

int femu_inspect_port(const char *value, uint16_t *port);
int femu_inspect_runner(char *const *runner);
bool femu_trusted_config_file(const char *path, const struct stat *st);
FILE *femu_discover_firebase(char *path, char *base, size_t cap);
bool femu_load_local_firebase(femu_firebase_json_t *out, char *error, size_t cap);
bool femu_config_is_firebase(const char *path);
void print_config_note(void *ctx, const char *text);
struct femu_cel_ruleset;
char *read_regular_config(const char *path, struct stat *info, size_t limit);
char *read_compiled_rules(const char *path, size_t *out_len, bool production, struct femu_cel_ruleset **keep);
typedef struct {
  bool missing_indexes;
  bool missing_entry;
} femu_init_warnings_t;

typedef struct {
  bool firestore_array, firestore_rules, firestore_indexes, storage_rules, functions, pubsub, canonical_only;
} femu_migration_notes_t;

int femu_cli_exec(int argc, char **argv, femu_migration_notes_t *notes, femu_init_warnings_t *init);
#endif
#endif
