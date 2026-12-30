#ifndef FEMU_HOSTING_H
#define FEMU_HOSTING_H
#include "femu_server.h"
#include "femu_wire.h"
#include "femu_json.h"
#include "femu_hosting_policy.h"

struct femu_site {
  const femu_json_val_t *config;
  int root, listener;
  int companion; /* The IPv6 listener of a site on `localhost`, or -1. */
  uint16_t port;
  const char *path, *ignore_root, *name_json;
};

#define FEMU_HOSTING_TAG 256U
struct femu_hosting {
  femu_arena_t arena;
  size_t count;
  struct femu_site *sites;
  char url[128];
  const char *project_dir;
  char *descriptor;
  char *ui;
  bool sdk_version_noted;
};
bool femu_hosting_prepare(femu_server_t *, const femu_server_config_t *);
bool femu_hosting_describe(femu_server_t *, const char *);
bool femu_hosting_start(femu_server_t *, const femu_server_config_t *, uint16_t *, size_t);
void femu_hosting_stop(femu_server_t *);
int femu_hosting_listener(const femu_server_t *, size_t);
void femu_hosting_handle(femu_server_t *, femu_conn_t *, const femu_http1_req_t *);
const char *femu_hosting_sessions(femu_arena_t *, const femu_http1_req_t *);
#ifdef FEMU_TEST_ALLOC_COUNTERS
int femu_test_hosting_match(const char *, bool, const char *, const char *, char *, size_t, bool);
#endif
bool femu_hosting_match(const char *, bool, const char *, const char *, char *, size_t);
bool femu_hosting_header_valid(const char *, const char *);
int femu_hosting_open(int, const char *);
const char *femu_hosting_mime(const char *, bool *);
#endif
