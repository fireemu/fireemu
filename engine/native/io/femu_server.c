#include "femu_server_internal.h"

#ifndef C2PULSE
_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "signal stop must be lock-free");
static _Atomic int g_femu_sig_stop = 0;

static bool femu_mt_shared_active(void) {
  return atomic_load_explicit(&g_femu_mt_shared, memory_order_relaxed);
}

static void femu_on_term_signal(int sig) {
  atomic_store_explicit(&g_femu_sig_stop, sig, memory_order_relaxed);
}

femu_i128_t os_monotonic_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return femu_i128_from_sec_nanos((int64_t)ts.tv_sec, (uint32_t)ts.tv_nsec);
}

femu_i128_t os_realtime_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  return femu_i128_from_sec_nanos((int64_t)ts.tv_sec, (uint32_t)ts.tv_nsec);
}

femu_i128_t femu_server_config_clock_start(const femu_server_config_t *cfg) {
  if (cfg->has_clock_start || cfg->pinned_clock || !femu_i128_eq(cfg->clock_start, femu_i128_zero())) {
    return cfg->clock_start;
  }
  return os_realtime_ns();
}

static bool is_rfc3339_representable(femu_i128_t inst) {
  char tmp[FEMU_RFC3339_MAX_BYTES];
  return femu_format_rfc3339(inst, false, tmp, NULL) == FEMU_CLOCK_OK;
}

bool fill_random_token_hex(char out_hex[65]) {
  uint8_t raw[32];
  if (!femu_crypto_random_bytes(raw, sizeof(raw))) return false;
  static const char kHex[] = "0123456789abcdef";
  for (size_t i = 0U; i < 32U; i++) {
    out_hex[2U * i] = kHex[(raw[i] >> 4U) & 0xFU];
    out_hex[2U * i + 1U] = kHex[raw[i] & 0xFU];
  }
  out_hex[64] = '\0';
  return true;
}

void on_timer_fired(const femu_timer_entry_t *entry, void *user_ctx) {
  (void)entry;
  femu_server_t *srv = (femu_server_t *)user_ctx;
  srv->fired_timers_total += 1ULL;
}

/* Count streams before restore aborts them. A WebChannel session may be between polls. */
void warn_listener_rewind(femu_server_t *srv, femu_i128_t before, femu_i128_t after) {
  if (femu_i128_cmp(after, before) >= 0) return;
  before = femu_fs_micros_instant(before);
  after = femu_fs_micros_instant(after);
  size_t count = femu_fs_webchannel_listeners(srv->webchannel);
  for (size_t i = 0U; i < srv->conn_high_water; ++i) {
    const femu_conn_t *conn = &srv->conns[i];
    if (!srv_firestore_h2(conn->active, conn->proto == FEMU_CONN_PROTO_H2C, conn->product_port != 0U)) continue;
    for (size_t j = 0U; j < conn->h2_stream_slots; ++j) {
      const femu_h2_stream_t *stream = &conn->h2_streams[j];
      count += srv_listen_expirable(stream->active, stream->is_bidi, stream->bidi_is_listen,
                                    stream->bidi_close_after_data, stream->listen_state != NULL);
    }
  }
  if (femu_warn_rewind(before.hi, before.lo, after.hi, after.lo, count))
    femu_diagnostic_line("warning: readTime moved backwards with %zu active Firestore listener%s. "
                         "Reload the browser or reconnect SDK listeners and clear IndexedDB persistence if enabled.",
                         count, count == 1U ? "" : "s");
}

/* Publish only representable clock moves and settle the daemon's existing shared timers. */
femu_clock_err_t publish_clock_transition(femu_server_t *srv, femu_vclock_t *trial, femu_i128_t reading,
                                                 char rfc[FEMU_RFC3339_MAX_BYTES], uint32_t *fired, bool *settled) {
  femu_i128_t trial_now = femu_vclock_sample(trial, reading);
  if (femu_format_control_instant(trial_now, rfc) != FEMU_CLOCK_OK) return FEMU_CLOCK_ERR_FORMAT_RANGE;

  femu_i128_t prev_now = femu_vclock_sample(&srv->clock, reading);
  warn_listener_rewind(srv, prev_now, trial_now);
  srv->clock = *trial;
  if (femu_i128_cmp(trial_now, prev_now) < 0) femu_fs_timeline_rewind(&srv->services, trial_now);
  femu_ps_port_clock_changed(srv);
  bool synced = femu_fn_runtime_on_clock_changed(srv->fn_rt, femu_i128_cmp(trial_now, prev_now) > 0);
  if (settled) *settled = synced;
  *fired = femu_timer_queue_run_due(&srv->timers, trial_now, FEMU_TIMER_DEFAULT_BUDGET, on_timer_fired, srv, NULL);
  (void)expire_h2_listen_streams(srv, false, trial_now, NULL);
  return FEMU_CLOCK_OK;
}

/* Dispatch can hold an outbox record or stream slot. Notify observers only after dispatch returns. */
bool femu_server_fault_delay(femu_server_t *srv, int64_t seconds, femu_i128_t *before, femu_i128_t *after) {
  femu_i128_t reading = os_monotonic_ns();
  femu_vclock_t trial = srv->clock;
  char rfc[FEMU_RFC3339_MAX_BYTES];
  *before = *after = femu_vclock_sample(&trial, reading);
  if (seconds > 0 && femu_vclock_advance(&trial, femu_i128_from_sec_nanos(seconds, 0), reading) == FEMU_CLOCK_OK &&
      femu_format_control_instant(femu_vclock_sample(&trial, reading), rfc) == FEMU_CLOCK_OK) {
    srv->clock = trial;
    srv->fault_clock_changed = true;
    *after = femu_vclock_sample(&trial, reading);
    return true;
  }
  return false;
}

femu_clock_err_t femu_server_advance_clock(femu_server_t *srv, femu_i128_t delta, char rfc[FEMU_RFC3339_MAX_BYTES]) {
  femu_i128_t reading = os_monotonic_ns();
  femu_vclock_t trial = srv->clock;
  femu_clock_err_t result = femu_vclock_advance(&trial, delta, reading);
  if (result != FEMU_CLOCK_OK) return result;
  uint32_t fired;
  return publish_clock_transition(srv, &trial, reading, rfc, &fired, NULL);
}

#define PRODUCT_QUOTA_NOTE_INTERVAL_MS 10000U

/* Says on standard error that product port `index` refused a connection at its quota, at most once per interval. The
 * client only sees a closed connection, which an SDK retries in silence. */
static void note_product_quota(femu_server_t *srv, size_t index) {
  srv->product_refused[index]++;
  uint64_t now = tx_wait_now_ms();
  if (!srv_quota_note_due(srv->product_noted[index], now, srv->product_noted_ms[index], PRODUCT_QUOTA_NOTE_INTERVAL_MS)) return;
  fprintf(stderr, "warning: %s: the port holds its limit of %zu connections and refused %" PRIu64 " more; close unused "
                  "clients or raise daemon.maxConnections or FIREEMU_MAX_CONNECTIONS\n",
          srv->product_ops[index]->name, srv->product_max_conns[index], srv->product_refused[index]);
  srv->product_noted[index] = true;
  srv->product_noted_ms[index] = now;
  srv->product_refused[index] = 0U;
}

/* `product_slot` is `1 +` the product port's index, `0` for the shared ports. The shared ports hold at most
 * `shared_max_conns` connections together and each product port its own quota, so long-lived product connections
 * never take the shared ports' slots. At quota, only an idle connection of the same port can make room. */
static void accept_all(femu_server_t *srv, int listen_fd, bool is_control, bool is_functions_port,
                       bool is_storage_port, uint8_t product_slot, size_t hosting_slot) {
  const femu_product_ops_t *ops = product_slot != 0U ? srv->product_ops[product_slot - 1U] : NULL;
  size_t quota = ops != NULL ? srv->product_max_conns[product_slot - 1U] : srv->shared_max_conns;
  for (size_t batch = 0U; batch < 16U; batch++) {
    bool remote;
    int cfd;
#ifdef __APPLE__
    /* Darwin can dequeue the client before reporting EMFILE. Check capacity with CLOEXEC so
     * concurrent worker spawns on other shards cannot inherit the probe descriptor. */
    int probe = fcntl(listen_fd, F_DUPFD_CLOEXEC, 0);
    if (probe < 0) cfd = -1;
    else {
      close(probe);
      cfd = femu_tcp_accept_nonblocking(listen_fd, &remote);
    }
#else
    cfd = femu_tcp_accept_nonblocking(listen_fd, &remote);
#endif
    if (cfd < 0 && errno != EMFILE && errno != ENFILE) break;
    femu_conn_t *slot = NULL;
    size_t in_use = 0U;
    for (size_t i = 0U; i < srv->conn_high_water; i++) {
      if (srv->conns[i].active) {
        if (srv->conns[i].product_port == product_slot) in_use++;
      } else if (slot == NULL) {
        slot = &srv->conns[i];
      }
    }
    if (femu_pool_can_extend(slot != NULL, srv->conn_high_water, srv->max_conns)) slot = &srv->conns[srv->conn_high_water];
    if (cfd < 0 || !srv_accept_admits(slot != NULL, in_use, quota)) {
      femu_conn_t *oldest = NULL;
      for (size_t i = 0; i < srv->conn_high_water; ++i) {
        femu_conn_t *c = &srv->conns[i];
        if (!c->active || (in_use >= quota && c->product_port != product_slot)) continue;
        bool busy = !c->received_input || c->rlen || c->wpos != c->wlen || c->pending_rest_tx || c->paused_tx_lock ||
                    c->paused_fn_proxy || c->paused_await_idle || c->paused_reentrant || c->deferred_control ||
                    c->hosting_remaining || c->is_websocket || c->rc_stream_active || webchannel_input_paused(c) ||
                    c->wc_discard_remaining || c->wc_resume_pending || c->close_after_write || c->close_draining ||
                    c->peer_eof || c->h2_continuation_sid || c->h2_active_rest_stream || c->large_output;
        if (!busy && c->product) {
          femu_product_conn_mode_t mode;
          femu_conn_ref_t ref = {(uint32_t)i, c->gen};
          busy = !femu_product_conn_mode(srv, ref, &mode) || mode != FEMU_PRODUCT_CONN_HTTP1;
        }
        for (size_t j = 0; !busy && j < c->h2_stream_slots; ++j) busy = c->h2_streams[j].active;
        if (!srv_idle_precedes(busy, oldest != NULL, c->last_activity_ms, oldest ? oldest->last_activity_ms : 0U)) continue;
#ifndef _WIN32
        /* Preserve requests already queued in the kernel before this batch of events. */
        char byte;
        if (recv(c->fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT) >= 0 ||
            (errno != EAGAIN && errno != EWOULDBLOCK)) continue;
#endif
        oldest = c;
      }
      if (!oldest) {
        if (cfd >= 0) {
          close(cfd);
          if (ops != NULL && in_use >= quota) note_product_quota(srv, product_slot - 1U);
          continue;
        }
#ifndef _WIN32
        const struct timespec pause = {0, 10000000};
        (void)nanosleep(&pause, NULL);
#endif
        break;
      }
      conn_close(srv, oldest);
      if (cfd < 0) continue;
      slot = oldest;
    }
    memset(slot, 0, sizeof(*slot));
    slot->active = true;
    slot->last_activity_ms = tx_wait_now_ms();
    size_t slot_idx = (size_t)(slot - srv->conns);
    if (slot_idx + 1U > srv->conn_high_water) srv->conn_high_water = slot_idx + 1U;
    slot->fd = cfd;
    slot->remote_peer = remote;
    slot->worker_firestore = listen_fd == srv->worker_firestore_listen_fd;
    slot->assertion_firestore = listen_fd == srv->assert_firestore_listen_fd;
    slot->is_control = is_control;
    /* Hosting shares the Functions HTTP framing, origin forwarding and body limits. */
    slot->hosting_slot = hosting_slot;
    slot->is_functions_port = is_functions_port || hosting_slot != 0;
    slot->is_storage_port = is_storage_port;
    if (is_storage_port) slot->storage_response_cap = (size_t)femu_storage_object_limit(&srv->services.profile);
    slot->proto = srv_accept_http1(is_control, slot->is_functions_port, is_storage_port) ? FEMU_CONN_PROTO_HTTP1
                                                                                     : FEMU_CONN_PROTO_NEED_MORE;
    slot->gen = ++srv->next_conn_gen;
    slot->h2_stream_cap = (uint32_t)srv_or_default(ops != NULL ? ops->h2_max_streams : 0U, srv->h2_max_streams);
    if (ops != NULL) {
      slot->product_port = product_slot;
      if (!femu_product_port_on_accept(srv, slot, product_slot - 1U)) {
        conn_close(srv, slot);
        continue;
      }
    }
    if (!femu_event_loop_add(&srv->loop, cfd, FEMU_EV_READ, slot)) {
      conn_close(srv, slot);
    } else {
      slot->in_event_loop = true;
      slot->registered_ev_mask = FEMU_EV_READ;
    }
  }
}

/* --- Public Server Lifecycle --- */

/* The pool: the shared ports' connections and each enabled product port's quota (all on the heap, so a large pool
 * costs only what its connections touch). False for a limit past its bound or a product port without handlers. */
static bool init_conn_pool(femu_server_t *srv, const femu_server_config_t *cfg) {
  _Static_assert(FEMU_SERVER_MAX_CONNS_LIMIT == 16384U && FEMU_H2_MAX_CONCURRENT_STREAMS_LIMIT == 4096U,
                 "srv_pool_limits_ok spells these limits out");
  size_t shared = (size_t)srv_or_default(cfg->max_conns, FEMU_SERVER_MAX_CONNS);
  uint32_t h2_streams = (uint32_t)srv_or_default(cfg->h2_max_concurrent_streams, FEMU_H2_MAX_CONCURRENT_STREAMS);
  if (cfg->max_active_tx > 16384U || !srv_pool_limits_ok(shared, h2_streams)) return false;
  size_t pool = shared;
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) {
    const femu_server_product_port_t *pp = &cfg->product_ports[i];
    if (!pp->enabled) continue;
    if (!srv_product_port_ok(pp->ops != NULL, pp->ops != NULL && pp->ops->on_request != NULL,
                             pp->ops != NULL ? pp->ops->max_conns : 0U, pp->ops != NULL ? pp->ops->h2_max_streams : 0U)) {
      return false;
    }
    /* A product without a quota of its own follows the configured count, as the shared ports do. */
    srv->product_max_conns[i] =
        (size_t)srv_or_default(pp->ops->max_conns, srv_or_default(cfg->max_conns, FEMU_PRODUCT_DEFAULT_MAX_CONNS));
    pool += srv->product_max_conns[i];
  }
  srv->conns = (femu_conn_t *)calloc(pool, sizeof(femu_conn_t));
  if (srv->conns == NULL) return false;
  srv->max_conns = pool;
  srv->shared_max_conns = shared;
  srv->h2_max_streams = h2_streams;
  return true;
}

/* Opens the enabled product ports after the shared ones (reference `daemon.rs` binds each product's address only
 * when the product is enabled) and makes each product's context. */
static const char *product_host(const femu_server_config_t *cfg, size_t index) {
  /* One slot per product port and an empty one past the last for any other index. */
  const char *hosts[FEMU_HUB_SLOT + 2U] = {
      [FEMU_PRODUCT_DATABASE] = cfg->hosts.database, [FEMU_PRODUCT_PUBSUB] = cfg->hosts.pubsub,
      [FEMU_PRODUCT_TASKS] = cfg->hosts.tasks,       [FEMU_PRODUCT_EVENTARC] = cfg->hosts.eventarc,
      [FEMU_UI_PRODUCT_SLOT] = cfg->hosts.ui,        [FEMU_HUB_SLOT] = cfg->hosts.hub,
  };
  return hosts[srv_clamp(index, FEMU_HUB_SLOT + 1U)];
}

static int hub_ipv6_listener(uint16_t requested, uint16_t *bound) {
  return femu_tcp_listen_host("::1", requested, bound);
}

void femu_server_report_bind(femu_server_t *srv, const char *host, uint16_t port, const char *service, int error) {
  if (host == NULL || !*host) host = "127.0.0.1";
  bool v6 = strchr(host, ':') != NULL;
  srv->bind_failure_reported = true;
  fprintf(stderr, "error: bind %s%s%s:%u", v6 ? "[" : "", host, v6 ? "]" : "", (unsigned)port);
  if (error == 0) {
    fprintf(stderr, ": every ephemeral port offered was a configured one\n");
    return;
  }
  /* Preserve the unnamed bind errors used by the reference CLI. */
  bool automatic = service && (!strcmp(service, "hub") || !strcmp(service, "ui") || !strcmp(service, "logging"));
  if (!service || automatic || !strcmp(service, "eventarc") ||
      !strcmp(service, "tasks") || !strcmp(service, "hosting") || error != EADDRINUSE) {
    fprintf(stderr, ": %s (os error %d)\n", strerror(error), error);
    if (error != EADDRINUSE) return;
  } else {
    fprintf(stderr, " (%s): %s (os error %d) — ", service, strerror(error), error);
    long pid = femu_hub_live_suite(srv->project_id);
    if (pid == 0) fprintf(stderr, "port is already in use by another process\n");
    else fprintf(stderr, "another fireemu suite for project \"%s\" is already running (pid %ld); stop it, pass a different port, or run `fireemu env` / `fireemu exec --attach`\n",
                 srv->project_id, pid);
  }
  if (port && service)
    fprintf(stderr, "hint: In CI, use --%s-port %s to select a free service port.\n", service, automatic ? "auto" : "0");
}

static int listen_service(femu_server_t *srv, const char *service, const char *host, uint16_t port, uint16_t *bound) {
  int fd = femu_tcp_listen_host(host, port, bound);
  if (fd < 0) femu_server_report_bind(srv, host, port, service, errno);
  return fd;
}

int femu_server_listen_upward(femu_server_t *srv, const char *emulator, const char *host, uint16_t port, uint16_t *avoid,
                              size_t avoid_count, uint16_t *bound) {
  /* The reference takes a port that another service is configured on, and that service then fails to start. */
  for (uint32_t candidate = port; candidate <= UINT16_MAX;
       candidate = femu_next_unconfigured_port(avoid, avoid_count, candidate + 1U)) {
    int fd = femu_tcp_listen_host(host, (uint16_t)candidate, bound);
    if (fd < 0) continue;
    if (candidate != port)
      fprintf(stderr, "warning: %s unable to start on port %u, starting on %u instead\n", emulator, (unsigned)port,
              (unsigned)candidate);
    return fd;
  }
  femu_server_report_bind(srv, host, UINT16_MAX, NULL, errno);
  return -1;
}

static int listen_product(femu_server_t *srv, const femu_server_config_t *cfg, size_t i, const char *service,
                          uint16_t *configured, size_t count) {
  const femu_server_product_port_t *pp = &cfg->product_ports[i];
  const char *host = product_host(cfg, i);
  if (pp->relocatable != NULL && pp->port != 0U)
    return femu_server_listen_upward(srv, pp->relocatable, host, pp->port, configured, count, &srv->bound_product_port[i]);
  return listen_service(srv, service, host, pp->port, &srv->bound_product_port[i]);
}

static bool open_hub(femu_server_t *srv, const femu_server_config_t *cfg, uint16_t *configured, size_t count) {
  const femu_server_product_port_t *hub = &cfg->product_ports[FEMU_HUB_SLOT];
  if (!hub->enabled || hub->ops != &femu_hub_ops || hub->best_effort) return true;
  bool v6 = strchr(cfg->hosts.hub, ':') != NULL;
  errno = 0;
  int fd = femu_choose_control_listener(hub->port == 0U, hub->port, configured, count,
                                        &srv->bound_product_port[FEMU_HUB_SLOT],
                                        v6 ? hub_ipv6_listener : femu_tcp_listen_loopback, femu_fd_close_safe);
  if (fd < 0) femu_server_report_bind(srv, v6 ? "::1" : "127.0.0.1", hub->port, "hub", errno);
  srv->product_listen_fd[FEMU_HUB_SLOT] = fd;
  return fd >= 0;
}

static bool open_control(femu_server_t *srv, const femu_server_config_t *cfg, uint16_t *configured, size_t count) {
  if (!cfg->auth_disabled) {
    srv->control_listen_fd = listen_service(srv, "auth", cfg->hosts.auth, cfg->http_port, &srv->bound_http_port);
  } else {
    errno = 0;
    srv->control_listen_fd = femu_choose_control_listener(true, cfg->http_port, configured, count, &srv->bound_http_port,
                                                          femu_tcp_listen_loopback, femu_fd_close_safe);
    if (srv->control_listen_fd < 0) femu_server_report_bind(srv, NULL, 0U, NULL, errno);
  }
  return srv->control_listen_fd >= 0 &&
         femu_event_loop_add(&srv->loop, srv->control_listen_fd, FEMU_EV_READ, TAG_LISTEN_CONTROL);
}

/* A busy port stops the start only when it was asked for. */
static bool open_logging(femu_server_t *srv, const femu_server_config_t *cfg) {
  if (!cfg->logging_enabled) return true;
  char host[64];
  const char *name = femu_server_connect_host(cfg->logging_host, host);
  if (strcmp(name, "127.0.0.1") && strcmp(name, "[::1]")) return false;
  const char *bind = *name == '[' ? "::1" : "127.0.0.1";
  srv->logging_listen_fd = femu_tcp_listen_host(bind, cfg->logging_port, &srv->bound_logging_port);
  if (srv->logging_listen_fd >= 0 || !cfg->logging_pinned) return true;
  femu_server_report_bind(srv, bind, cfg->logging_port, "logging", errno);
  return false;
}

/* Opens every listener that must open, in the reference's order (`bind_listeners_with`), so that of two busy ports both
 * name the same one. An explicit Hub port comes first: no product may obtain it as an ephemeral listener. */
static bool open_listeners(femu_server_t *srv, const femu_server_config_t *cfg, uint16_t *configured, size_t count) {
  if (!fill_random_token_hex(srv->assertion_token)) return false;
  if (!open_hub(srv, cfg, configured, count)) return false;
  if (!cfg->firestore_disabled) {
    srv->firestore_listen_fd = listen_service(srv, "firestore", cfg->hosts.firestore, cfg->firestore_port,
                                              &srv->bound_firestore_port);
    if (srv->firestore_listen_fd < 0 ||
        !femu_event_loop_add(&srv->loop, srv->firestore_listen_fd, FEMU_EV_READ, TAG_LISTEN_FIRESTORE)) return false;
  }
  if (!open_control(srv, cfg, configured, count)) return false;
  if (!cfg->storage_disabled && cfg->storage_port_enabled) {
    srv->storage_listen_fd = listen_service(srv, "storage", cfg->hosts.storage, cfg->storage_port, &srv->bound_storage_port);
    if (srv->storage_listen_fd < 0 ||
        !femu_event_loop_add(&srv->loop, srv->storage_listen_fd, FEMU_EV_READ, TAG_LISTEN_STORAGE)) return false;
  }
  if (!femu_hosting_start(srv, cfg, configured, count)) return false;
  if (cfg->functions_dir != NULL && cfg->functions_dir[0] != '\0') {
    srv->functions_listen_fd = listen_service(srv, "functions", cfg->hosts.functions, cfg->functions_port,
                                              &srv->bound_functions_port);
    if (srv->functions_listen_fd < 0 ||
        !femu_event_loop_add(&srv->loop, srv->functions_listen_fd, FEMU_EV_READ, TAG_LISTEN_FUNCTIONS)) return false;
  }
  const struct { size_t slot; const char *service; } products[] = {
      {FEMU_PRODUCT_EVENTARC, "eventarc"}, {FEMU_PRODUCT_TASKS, "tasks"}, {FEMU_PRODUCT_PUBSUB, "pubsub"},
      {FEMU_PRODUCT_DATABASE, "database"}, {FEMU_UI_PRODUCT_SLOT, "ui"}};
  for (size_t i = 0U; i < sizeof(products) / sizeof(products[0]); i++) {
    size_t slot = products[i].slot;
    if (slot == FEMU_UI_PRODUCT_SLOT && !open_logging(srv, cfg)) return false;
    const femu_server_product_port_t *pp = &cfg->product_ports[slot];
    if (!pp->enabled || pp->best_effort) continue;
    srv->product_listen_fd[slot] = listen_product(srv, cfg, slot, products[i].service, configured, count);
    if (srv->product_listen_fd[slot] < 0) return false;
  }
  /* Root and cloned worlds bind independently, after the configured ports. No IPv6 companion or worker export. */
  if (srv->bound_firestore_port && srv->services.profile.firestore_assertion_port) {
    srv->assert_firestore_listen_fd = listen_service(srv, "firestore", "127.0.0.1", 0, &srv->assert_bound_firestore_port);
    if (srv->assert_firestore_listen_fd < 0 ||
        !femu_event_loop_add(&srv->loop, srv->assert_firestore_listen_fd, FEMU_EV_READ, TAG_ASSERT_FIRESTORE)) return false;
  }
  return true;
}

static bool init_product_ports(femu_server_t *srv, const femu_server_config_t *cfg, bool best_effort_pass) {
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) {
    const femu_server_product_port_t *pp = &cfg->product_ports[i];
    if (!srv_port_in_pass(pp->enabled, pp->best_effort, best_effort_pass)) continue;
    srv->product_ops[i] = pp->ops;
    srv->product_settings[i] = pp->settings;
    if (pp->ops->create != NULL) {
      srv->product_ctx[i] = pp->ops->create(srv);
      if (srv->product_ctx[i] == NULL) return false;
    }
    if (srv->product_listen_fd[i] < 0)
      srv->product_listen_fd[i] = femu_tcp_listen_host(product_host(cfg, i), pp->port, &srv->bound_product_port[i]);
    if (srv->product_listen_fd[i] < 0) {
      if (pp->best_effort) {
        if (pp->ops->destroy != NULL && srv->product_ctx[i] != NULL) pp->ops->destroy(srv->product_ctx[i]);
        srv->product_ctx[i] = NULL;
        srv->product_ops[i] = NULL;
        srv->product_settings[i] = NULL;
        srv->bound_product_port[i] = 0U;
        continue;
      }
      return false;
    }
    if (!femu_event_loop_add(&srv->loop, srv->product_listen_fd[i], FEMU_EV_READ,
                             (void *)(uintptr_t)(TAG_LISTEN_PRODUCT_BASE + i))) {
      return false;
    }
  }
  return true;
}

/* Opens the IPv6 companion of a listener on `localhost`, or answers -1: without ::1, or with its port taken, the service
 * stays on IPv4 alone. A `tag` of 0 is not watched by the server's loop. */
static int listen_companion(femu_server_t *srv, const char *host, uint16_t port, uintptr_t tag) {
  if (!femu_companion_wanted(host != NULL ? strlen(host) : 0U, port)) return -1;
  int fd = femu_tcp_listen_ipv6_loopback(port);
  if (fd >= 0 && tag != 0U &&
      !femu_event_loop_add(&srv->loop, fd, FEMU_EV_READ, (void *)(uintptr_t)(TAG_COMPANION_BASE + tag))) femu_fd_close_safe(&fd);
  return fd;
}

static void open_hosting_companions(femu_server_t *srv, const char *host) {
  if (srv->hosting == NULL) return;
  for (size_t i = 0U; i < srv->hosting->count; i++) {
    struct femu_site *s = &srv->hosting->sites[i];
    s->companion = listen_companion(srv, host, s->port, FEMU_HOSTING_TAG + i);
  }
}

/* Runs after every configured listener is bound, so that no companion takes a port of ::1 that a service asked for. */
static void open_companions(femu_server_t *srv, const femu_server_config_t *cfg) {
  const struct { void *tag; const char *host; uint16_t port; } shared[] = {
      {TAG_LISTEN_CONTROL, cfg->hosts.auth, srv->bound_http_port},
      {TAG_LISTEN_FIRESTORE, cfg->hosts.firestore, srv->bound_firestore_port},
      {TAG_LISTEN_FUNCTIONS, cfg->hosts.functions, srv->bound_functions_port},
      {TAG_LISTEN_STORAGE, cfg->hosts.storage, srv->bound_storage_port}};
  for (size_t i = 0U; i < sizeof(shared) / sizeof(shared[0]); i++) {
    uintptr_t tag = (uintptr_t)shared[i].tag;
    srv->companion_listen_fd[tag] = listen_companion(srv, shared[i].host, shared[i].port, tag);
  }
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) {
    uintptr_t tag = TAG_LISTEN_PRODUCT_BASE + i;
    srv->companion_listen_fd[tag] = listen_companion(srv, product_host(cfg, i), srv->bound_product_port[i], tag);
  }
  open_hosting_companions(srv, cfg->hosts.hosting);
  if (srv->services.logging != NULL)
    femu_log_set_companion(srv->services.logging, listen_companion(srv, cfg->logging_host, srv->bound_logging_port, 0U));
}

/* The `environment` entries of the open product ports that name a variable, each with a leading comma (reference
 * `main.rs` 3388-3398: `PUBSUB_EMULATOR_HOST` and `FIREBASE_DATABASE_EMULATOR_HOST` are a bare `host:port`).
 * `false` when a name is not `[A-Z0-9_]` (it would need escaping) or the text does not fit. */
/* An unspecified bind address is advertised on loopback in the same address family. */
static const char *connectable_host(const char *host, char *buf, size_t cap) {
  if (host == NULL || srv_ipv4_wildcard((const uint8_t *)host, strlen(host))) return "127.0.0.1";
  struct in6_addr ip;
  if (inet_pton(AF_INET6, host, &ip) != 1) return host;
  if (srv_ipv6_unspecified(ip.s6_addr)) return "[::1]";
  char literal[INET6_ADDRSTRLEN];
  if (inet_ntop(AF_INET6, &ip, literal, sizeof(literal)) == NULL) return "[::1]";
  snprintf(buf, cap, "[%.*s]", (int)(cap > 3U ? cap - 3U : 0U), literal);
  return buf;
}

const char *femu_server_connect_host(const char *bind_host, char buf[64]) {
  return connectable_host(bind_host, buf, 64U);
}

const char *femu_server_connect_addr(const char *bind_host, char buf[64]) {
  if (bind_host == NULL || srv_ipv4_wildcard((const uint8_t *)bind_host, strlen(bind_host))) return "127.0.0.1";
  struct in6_addr ip;
  if (inet_pton(AF_INET6, bind_host, &ip) != 1) return bind_host;
  if (srv_ipv6_unspecified(ip.s6_addr)) return "::1";
  if (inet_ntop(AF_INET6, &ip, buf, 64U) == NULL) return "::1";
  return buf;
}

static bool format_product_env(const femu_server_t *srv, const femu_server_config_t *cfg, char *out, size_t cap,
                               char *assertion, size_t assertion_cap) {
  /* This descriptor field must stay outside the environment shared with clients and the Hub. */
  size_t used = 0U;
  if (srv->bound_firestore_port && !srv->services.profile.production_exact) {
    int n = snprintf(assertion, assertion_cap, ",\"assertionToken\":\"%s\"", srv->assertion_token);
    if (!srv_formatted_fits(n, assertion_cap)) return false;
    used = (size_t)n;
  }
  if (srv->assert_bound_firestore_port) {
    assertion_cap -= used;
    int n = snprintf(assertion + used, assertion_cap, ",\"firestoreAssertHost\":\"127.0.0.1:%u\"", (unsigned)srv->assert_bound_firestore_port);
    if (!srv_formatted_fits(n, assertion_cap)) return false;
  }
  size_t len = 0U;
  out[0] = '\0';
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) {
    const char *name = cfg->product_ports[i].ready_env;
    if (srv->bound_product_port[i] == 0U || name == NULL) continue;
    if (!srv_env_name_ok((const uint8_t *)name, strlen(name))) return false;
    char buf[INET6_ADDRSTRLEN + 2];
    const char *prefix = (i == FEMU_PRODUCT_EVENTARC) ? "http://" : "";
    int n = snprintf(out + len, cap - len, ",\"%s\":\"%s%s:%u\"", name, prefix,
                     connectable_host(product_host(cfg, i), buf, sizeof(buf)), (unsigned)srv->bound_product_port[i]);
    if (!srv_formatted_fits((int32_t)n, cap - len)) return false;
    len += (size_t)n;
  }
  return true;
}

bool femu_server_init(femu_server_t *srv, const femu_server_config_t *cfg) {
  return femu_server_init_with_auth_import(srv, cfg, femu_slice_from_bytes(NULL, 0U), NULL);
}

bool femu_server_init_with_auth_import(femu_server_t *srv, const femu_server_config_t *cfg,
                                       femu_slice_t auth_accounts, const femu_auth_artifact_project_t *auth_settings) {
  return femu_server_init_with_suite_import(srv, cfg, auth_accounts, auth_settings, NULL, NULL);
}

static bool server_blocking_key(femu_server_t *srv, uint64_t seed) {
  if (!femu_rsa2048_generate_seeded(&srv->blocking_key, seed ^ 0xB10CU)) return false;
  uint8_t modulus[FEMU_RSA2048_BYTES], digest[FEMU_SHA256_DIGEST_BYTES];
  femu_rsa2048_public_modulus(&srv->blocking_key, modulus);
  femu_slice_t n = femu_slice_from_bytes(modulus, sizeof modulus), encoded;
  femu_sha256(n, digest);
  for (size_t i = 0; i < 8; ++i)
    snprintf(srv->blocking_kid + 2*i, 3, "%02x", (unsigned)digest[i]);
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 512)) return false;
  int len = -1;
  if (femu_base64url_encode(n, &arena, &encoded) == FEMU_CRYPTO_OK)
    len = snprintf(srv->blocking_jwks, sizeof srv->blocking_jwks,
                   "{\"keys\":[{\"alg\":\"RS256\",\"e\":\"AQAB\",\"kid\":\"%s\",\"kty\":\"RSA\",\"n\":\"%.*s\",\"use\":\"sig\"}]}",
                   srv->blocking_kid, (int)encoded.len, (const char *)encoded.ptr);
  femu_arena_destroy(&arena);
  return srv_formatted_fits((int32_t)len, sizeof srv->blocking_jwks);
}

/* --- The parts of a start that the daemon and a test world share --- */

/* An all-zero server names no descriptor: 0 is standard input. */
static void server_clear(femu_server_t *srv, bool root) {
  /* Another root with running shards may still be unwinding from this signal. */
  if (root && !femu_mt_shared_active()) atomic_store_explicit(&g_femu_sig_stop, 0, memory_order_relaxed);
  memset(srv, 0, sizeof(*srv));
  atomic_init(&srv->stop_requested, false);
  srv->tx_contention_wait_ms = FEMU_SERVER_TX_CONTENTION_WAIT_MS;
  srv->loop.backend_fd = -1;
  srv->control_listen_fd = -1;
  srv->worker_firestore_listen_fd = -1;
  srv->assert_firestore_listen_fd = -1;
  srv->firestore_listen_fd = -1;
  srv->functions_listen_fd = -1;
  srv->storage_listen_fd = -1;
  srv->logging_listen_fd = -1;
  srv->owner_stdin_fd = -1;
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) srv->product_listen_fd[i] = -1;
  for (size_t i = 0U; i < FEMU_SERVER_LISTEN_TAGS; i++) srv->companion_listen_fd[i] = -1;
}

/* The arenas, the connection pool and empty stores under secrets of their own. */
static bool server_open_stores(femu_server_t *srv, const femu_server_config_t *cfg) {
  if (!femu_arena_init(&srv->scratch_arena, 65536U) || !femu_arena_init(&srv->product_reply_arena, 2048U) ||
      !init_conn_pool(srv, cfg)) return false;
  femu_btree_init(&srv->store);
  femu_timer_queue_init(&srv->timers);
  return femu_services_init(&srv->services, &srv->store);
}

/* What a test world of this server starts from: no option of the process itself (its signals, standard input, ready
 * file, Hub, UI, log) or of Hosting, and no fixed port or host. The strings of the Functions options stay the caller's,
 * which keeps them while this server runs. */
static bool server_keep_world_config(femu_server_t *srv, const femu_server_config_t *cfg) {
  femu_server_config_t *keep = &srv->world_config;
  keep->auth_disabled = cfg->auth_disabled;
  keep->firestore_disabled = cfg->firestore_disabled;
  keep->storage_disabled = cfg->storage_disabled;
  keep->storage_port_enabled = cfg->storage_port_enabled;
  keep->storage_settings = cfg->storage_settings;
  keep->max_worlds = cfg->max_worlds;
  keep->world_threads = cfg->world_threads;
  keep->world_threads_auto = cfg->world_threads_auto;
  static const char loopback[] = "127.0.0.1";
  memcpy(keep->hosts.firestore, loopback, sizeof(loopback));
  memcpy(keep->hosts.auth, loopback, sizeof(loopback));
  memcpy(keep->hosts.storage, loopback, sizeof(loopback));
  memcpy(keep->hosts.database, loopback, sizeof(loopback));
  memcpy(keep->hosts.pubsub, loopback, sizeof(loopback));
  memcpy(keep->hosts.functions, loopback, sizeof(loopback));
  memcpy(keep->hosts.tasks, loopback, sizeof(loopback));
  memcpy(keep->hosts.eventarc, loopback, sizeof(loopback));
  keep->functions_dir = cfg->functions_dir;
  keep->has_functions_seed = cfg->has_functions_seed;
  keep->functions_seed = cfg->functions_seed;
  keep->codebases = cfg->codebases;
  keep->codebase_count = cfg->codebase_count;
  keep->functions_runtime = cfg->functions_runtime;
  keep->functions_ignore = cfg->functions_ignore;
  keep->functions_runner = cfg->functions_runner;
  keep->functions_runner_script = cfg->functions_runner_script;
  keep->functions_manifest = cfg->functions_manifest;
  keep->max_conns = cfg->max_conns;
  keep->max_active_tx = cfg->max_active_tx;
  keep->h2_max_concurrent_streams = cfg->h2_max_concurrent_streams;
  static const size_t kept_ports[] = {FEMU_PRODUCT_DATABASE, FEMU_PRODUCT_PUBSUB, FEMU_PRODUCT_TASKS, FEMU_PRODUCT_EVENTARC};
  for (size_t i = 0U; i < sizeof(kept_ports) / sizeof(kept_ports[0]); i++) {
    femu_server_product_port_t *pp = &keep->product_ports[kept_ports[i]];
    *pp = cfg->product_ports[kept_ports[i]];
    pp->port = 0U;
    pp->best_effort = false;
  }
  if (cfg->appcheck_targets != NULL) {
    srv->world_appcheck_targets = *cfg->appcheck_targets;
    keep->appcheck_targets = &srv->world_appcheck_targets;
  }
  if (cfg->appcheck_config_json == NULL) return true;
  srv->world_appcheck_json = strdup(cfg->appcheck_config_json);
  keep->appcheck_config_json = srv->world_appcheck_json;
  return srv->world_appcheck_json != NULL;
}

femu_server_config_t femu_server_world_config(const femu_server_t *parent, bool functions) {
  femu_server_config_t cfg = parent->world_config;
  if (functions) return cfg;
  cfg.functions_dir = NULL;
  cfg.codebases = NULL;
  cfg.codebase_count = 0U;
  cfg.product_ports[FEMU_PRODUCT_TASKS].enabled = false;
  cfg.product_ports[FEMU_PRODUCT_EVENTARC].enabled = false;
  return cfg;
}

/* The Firestore port only the Functions worker is told of. */
static bool open_worker_firestore(femu_server_t *srv) {
  if (srv->bound_firestore_port == 0U) return true;
  srv->worker_firestore_listen_fd = listen_service(srv, "firestore", "127.0.0.1", 0, &srv->worker_bound_firestore_port);
  return srv->worker_firestore_listen_fd >= 0 &&
         femu_event_loop_add(&srv->loop, srv->worker_firestore_listen_fd, FEMU_EV_READ, TAG_WORKER_FIRESTORE);
}

bool femu_server_init_with_suite_import(femu_server_t *srv, const femu_server_config_t *cfg,
                                       femu_slice_t auth_accounts, const femu_auth_artifact_project_t *auth_settings,
                                       bool (*restore)(femu_server_t *, void *), void *context) {
  if (srv == NULL || cfg == NULL) return false;
  server_clear(srv, true);
  srv->started_ms = femu_diag_uptime_clock_ms();
#ifdef SIGPIPE
  (void)signal(SIGPIPE, SIG_IGN);
#endif
#ifdef _WIN32
  if (!femu_win_console(femu_on_term_signal)) return false;
#else
  struct sigaction sa_term;
  memset(&sa_term, 0, sizeof(sa_term));
  sa_term.sa_handler = femu_on_term_signal;
  sigemptyset(&sa_term.sa_mask);
  (void)sigaction(SIGTERM, &sa_term, NULL);
  (void)sigaction(SIGINT, &sa_term, NULL);
  (void)sigaction(SIGHUP, &sa_term, NULL);
  (void)sigaction(SIGQUIT, &sa_term, NULL);
#endif
  const char *proj = (cfg->project_id != NULL && cfg->project_id[0] != '\0') ? cfg->project_id
                                                                             : "demo-fireemu";
  size_t plen = strlen(proj);
  if (!is_valid_project_id(proj, plen) || plen >= sizeof(srv->project_id)) {
    return false;
  }
  memcpy(srv->project_id, proj, plen + 1U);
  srv->require_control_auth = cfg->require_control_auth;
  srv->functions_tasks_virtual = cfg->functions_tasks_virtual;
  srv->scheduler = cfg->scheduler;
  srv->functions_event_mode = cfg->functions_event_mode;
  srv->functions_max_running = cfg->functions_max_running == 0U ? FEMU_SERVER_DEFAULT_FUNCTIONS_CONCURRENCY : cfg->functions_max_running;
  srv->functions_date_configured = cfg->functions_date_configured;
  srv->clock_start_pinned = cfg->has_clock_start;
  srv->functions_source = cfg->functions_dir;
  srv->functions_date_virtual = cfg->functions_date_virtual;
  srv->functions_timers_virtual = cfg->functions_timers_virtual;
  srv->functions_task_deadline_seconds = cfg->functions_task_deadline_seconds;
  srv->events_max_attempts = cfg->events_max_attempts != 0U ? cfg->events_max_attempts : 4U;
  srv->functions_task_name_hold_ms = cfg->functions_task_name_hold_ms;
  srv->functions_task_name_hold_configured = cfg->functions_task_name_hold_configured;
  srv->task_clock_only_caller_times = cfg->task_clock_only_caller_times;
  srv->sessions_allow_non_demo_projects = cfg->sessions_allow_non_demo_projects;

  if (cfg->control_token_override != NULL && cfg->control_token_override[0] != '\0') {
    if (strlen(cfg->control_token_override) != 64U) return false;
    for (size_t i = 0U; i < 64U; i++) {
      char ch = cfg->control_token_override[i];
      if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F'))) {
        return false;
      }
    }
    memcpy(srv->control_token, cfg->control_token_override, 65U);
  } else if (!fill_random_token_hex(srv->control_token)) {
    return false;
  }
  if (!server_open_stores(srv, cfg) || !server_keep_world_config(srv, cfg)) {
    femu_server_destroy(srv);
    return false;
  }
  if (cfg->max_active_tx != 0U) srv->services.max_active_tx = cfg->max_active_tx;
  /* The audience an ID token must name on Firestore, Storage and callables. */
  srv->services.project_id = femu_slice_from_cstr(srv->project_id);
  if (cfg->profile != NULL) srv->services.profile = *cfg->profile;
  for (size_t i = 0U; i < srv->services.profile.auth_config_override_count; i++) {
    const femu_auth_config_override_t *ov = &srv->services.profile.auth_config_overrides[i];
    bool bad = (ov->project_id.len > 0U && memchr(ov->project_id.ptr, '\\', ov->project_id.len) != NULL) ||
               (ov->tenant_id.len > 0U && memchr(ov->tenant_id.ptr, '\\', ov->tenant_id.len) != NULL);
    if (bad) {
      if (ov->tenant_id.len > 0U) {
        femu_diagnostic_line("cannot apply auth.configOverrides[%zu] to %.*s/tenants/%.*s", i,
                (int)ov->project_id.len, (const char *)ov->project_id.ptr,
                (int)ov->tenant_id.len, (const char *)ov->tenant_id.ptr);
      } else {
        femu_diagnostic_line("cannot apply auth.configOverrides[%zu] to %.*s", i,
                (int)ov->project_id.len, (const char *)ov->project_id.ptr);
      }
      femu_server_destroy(srv);
      return false;
    }
  }
  for (size_t i = 0U; i < srv->services.profile.auth_pw_override_count; i++) {
    const femu_auth_pw_override_t *ov = &srv->services.profile.auth_pw_overrides[i];
    bool bad = (ov->project_id.len > 0U && memchr(ov->project_id.ptr, '\\', ov->project_id.len) != NULL) ||
               (ov->tenant_id.len > 0U && memchr(ov->tenant_id.ptr, '\\', ov->tenant_id.len) != NULL);
    if (bad) {
      if (ov->tenant_id.len > 0U) {
        femu_diagnostic_line("cannot apply auth.passwordPolicyOverrides[%zu] to %.*s/tenants/%.*s", i,
                (int)ov->project_id.len, (const char *)ov->project_id.ptr,
                (int)ov->tenant_id.len, (const char *)ov->tenant_id.ptr);
      } else {
        femu_diagnostic_line("cannot apply auth.passwordPolicyOverrides[%zu] to %.*s", i,
                (int)ov->project_id.len, (const char *)ov->project_id.ptr);
      }
      femu_server_destroy(srv);
      return false;
    }
  }
  /* Reference `daemon.rs` `contention_for`: production showed a 20 s wait (STRICT_CONTENTION_WAIT). */
  if (srv->services.profile.kind == FEMU_PROFILE_STRICT) srv->tx_contention_wait_ms = FEMU_SERVER_TX_CONTENTION_WAIT_STRICT_MS;
  srv->services.storage_disabled = cfg->storage_disabled;
  srv->services.storage_targets = cfg->storage_targets;
  srv->services.storage_settings = cfg->storage_settings;
  srv->services.storage_bucket_project = server_bucket_project;
  srv->services.fault_server = srv;
  srv->services.storage_bucket_project_ctx = srv;
  /* Rules from the configuration are in force before the ready file says the server is up. */
  uint32_t rules_line = 0U, rules_col = 0U;
  srv->services.rules_disabled = cfg->rules_disabled;
  if ((cfg->firestore_rules.len > 0U &&
       femu_services_set_rules(&srv->services, cfg->firestore_rules, &rules_line, &rules_col) != FEMU_CEL_OK) ||
      (cfg->storage_rules.len > 0U &&
       femu_services_set_storage_rules(&srv->services, cfg->storage_rules, &rules_line, &rules_col) != FEMU_CEL_OK)) {
    femu_server_destroy(srv);
    return false;
  }
  /* Startup publishes generation zero. Subsequent successful loads advance the slot. */
  srv->services.rules_generation = 0;
  if (!init_appcheck(srv, cfg)) {
    femu_server_destroy(srv);
    return false;
  }

  femu_i128_t init_mono = os_monotonic_ns();
  femu_i128_t start = femu_server_config_clock_start(cfg);
  if (!is_rfc3339_representable(start) ||
      (cfg->has_firestore_create_time && femu_i128_cmp(cfg->firestore_create_time, start) > 0)) {
    femu_server_destroy(srv);
    return false;
  }
  if (cfg->pinned_clock) femu_vclock_init_frozen(&srv->clock, start, true);
  else femu_vclock_init_following(&srv->clock, start, init_mono);
  femu_clock_err_t range = cfg->extended_appcheck_clock
      ? femu_vclock_restrict_range(&srv->clock, femu_i128_from_sec_nanos(-62167219200LL, 0U),
                                   femu_i128_from_sec_nanos(9223372036854775LL, 807999999U), init_mono)
      : femu_vclock_restrict_rfc3339_range(&srv->clock, init_mono);
  if (range != FEMU_CLOCK_OK) {
    femu_server_destroy(srv);
    return false;
  }
  srv->baseline_clock = femu_vclock_capture(&srv->clock, init_mono);
  srv->services.has_grpc_fs_created_ns = true;
  srv->services.fs_created_configured = cfg->has_firestore_create_time;
  srv->services.grpc_fs_created_ns = cfg->has_firestore_create_time ? cfg->firestore_create_time
                                                                     : femu_vclock_sample(&srv->clock, init_mono);
  srv->services.auth_seed_clock_ns = start;

  if (!femu_auth_artifact_restore_project(&srv->services, &srv->scratch_arena, auth_settings)) {
    fprintf(stderr, "femu_cli up: cannot restore Auth artifact settings\n");
    femu_server_destroy(srv);
    return false;
  }
  if (auth_accounts.ptr != NULL) {
    const char *refusal = femu_auth_artifact_import_accounts_at(&srv->services, auth_accounts, &srv->scratch_arena, start);
    if (refusal != NULL) {
      femu_diagnostic_line("femu_cli up: cannot import Auth accounts: %s", refusal);
      femu_server_destroy(srv);
      return false;
    }
  }
  if (!femu_auth_seed_tenants(&srv->services, srv->services.project_id, &srv->services.auth_store, start,
                              &srv->scratch_arena)) {
    fprintf(stderr, "femu_cli up: cannot seed Auth tenants\n");
    femu_server_destroy(srv);
    return false;
  }
  if (!femu_auth_seed_providers(&srv->services, &srv->services.auth_store, &srv->scratch_arena)) {
    fprintf(stderr, "femu_cli up: cannot seed Auth providers\n");
    femu_server_destroy(srv);
    return false;
  }
  femu_arena_reset_state(&srv->scratch_arena);

  if (!femu_event_loop_init_direct(&srv->loop)) {
    femu_server_destroy(srv);
    return false;
  }

  uint16_t configured[6U + FEMU_SERVER_MAX_PRODUCT_PORTS] = {
      cfg->http_port, cfg->firestore_port, cfg->storage_port, cfg->functions_port,
      cfg->hosting_port, cfg->logging_port};
  const size_t configured_count = sizeof(configured) / sizeof(configured[0]);
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) configured[6U + i] = cfg->product_ports[i].port;
  srv->bind_hosts = cfg->hosts;
  if (cfg->auth_disabled) srv->bind_hosts.auth[0] = '\0';
  if (!open_listeners(srv, cfg, configured, configured_count)) {
    femu_server_destroy(srv);
    return false;
  }
  srv->ttl_sweep_interval_seconds = 86400U;
  srv->auth_disabled = cfg->auth_disabled;
  if (!init_product_ports(srv, cfg, false)) {
    femu_server_destroy(srv);
    return false;
  }

  /* Let implicit App Check generation overlap Blocking Auth signing key generation. */
  if (femu_appcheck_is_implicit(srv->services.appcheck) && !femu_appcheck_prewarm(srv->services.appcheck)) {
    fprintf(stderr, "femu_server_init: cannot start the App Check key worker\n");
    femu_server_destroy(srv);
    return false;
  }

  if (!cfg->auth_disabled && (cfg->functions_selected || (cfg->functions_dir && *cfg->functions_dir)) &&
      srv->services.profile.kind == FEMU_PROFILE_STRICT && srv->services.profile.functions_auth_blocking_token_production &&
      !server_blocking_key(srv, cfg->has_functions_seed ? cfg->functions_seed : 42U)) {
    fprintf(stderr, "femu_server_init: cannot prepare blocking key\n");
    femu_server_destroy(srv);
    return false;
  }
  if (srv->logging_listen_fd >= 0) {
    char host[64];
    const char *logging_name = connectable_host(cfg->logging_host, host, sizeof(host));
    uint16_t logging_port = srv->bound_logging_port;
    srv->services.logging = femu_log_create();
    if (!srv->services.logging || !femu_log_start(srv->services.logging, srv->logging_listen_fd)) {
      femu_server_destroy(srv);
      return false;
    }
    srv->logging_listen_fd = -1; /* The log owns it now. */
    snprintf(srv->logging_addr, sizeof(srv->logging_addr), "%s:%u", logging_name, (unsigned)logging_port);
    const struct { const char *name, *host; uint16_t port; } started[] = {
      {"firestore", cfg->hosts.firestore, srv->bound_firestore_port},
      {"auth", cfg->hosts.auth, cfg->auth_disabled ? 0 : srv->bound_http_port},
      {"storage", cfg->hosts.storage, srv->bound_storage_port},
      {"functions", cfg->hosts.functions, srv->bound_functions_port},
      {"tasks", cfg->hosts.tasks, srv->bound_product_port[FEMU_PRODUCT_TASKS]},
      {"eventarc", cfg->hosts.eventarc, srv->bound_product_port[FEMU_PRODUCT_EVENTARC]},
      {"pubsub", cfg->hosts.pubsub, srv->bound_product_port[FEMU_PRODUCT_PUBSUB]},
      {"database", cfg->hosts.database, srv->bound_product_port[FEMU_PRODUCT_DATABASE]},
    };
    for (size_t i = 0; i < sizeof(started) / sizeof(started[0]); i++) {
      if (!started[i].port) continue;
      char message[160];
      snprintf(message, sizeof(message), "%s emulator started on %s:%u", started[i].name,
               connectable_host(started[i].host, host, sizeof(host)), (unsigned)started[i].port);
      int64_t ms = (int64_t)(femu_i128_to_native(server_auth_now(srv)) / 1000000);
      femu_log_publish(srv->services.logging, &(femu_log_input_t){"info", femu_slice_from_cstr(message), ms, started[i].name, NULL, false, NULL});
    }
  }
  /* The first Functions worker inherits the bound Hub and Logging addresses. */
  if (!init_product_ports(srv, cfg, true)) {
    femu_server_destroy(srv);
    return false;
  }
  open_companions(srv, cfg);
  if (srv->bound_functions_port) {
    if (!open_worker_firestore(srv)) {
      femu_server_destroy(srv);
      return false;
    }
    srv->functions_max_outbox_records = cfg->functions_max_outbox_records;
    char fn_err[FEMU_FN_STARTUP_ERROR_CAP] = {0};
    srv->fn_rt = femu_fn_runtime_create(
        srv, cfg->functions_dir, cfg->codebases, cfg->codebase_count, cfg->functions_runtime, cfg->functions_ignore, cfg->functions_runner_script, cfg->functions_runner, cfg->functions_manifest,
        cfg->has_functions_seed ? &cfg->functions_seed : NULL, fn_err,
        sizeof(fn_err));
    if (srv->fn_rt == NULL) {
      if (!srv->refused_function_count) {
        if (cfg->codebase_count <= 1)
          femu_diagnostic_line("error: loading Functions codebase \"%s\"", cfg->codebase_count ? cfg->codebases->name : "default");
        const char *p = fn_err[0] ? fn_err : "unknown error";
        size_t len = strcspn(p, "\n");
        femu_diagnostic_line("femu_server_init: failed starting Functions runtime: %.*s", (int)len, p);
        while (p[len] && p[len + 1]) {
          p += len + 1;
          len = strcspn(p, "\n");
          femu_diagnostic_line("  %.*s", (int)len, p);
        }
      }
      femu_server_destroy(srv);
      return false;
    }
  }

  if (cfg->owner_stdin) {
    int fl = fcntl(STDIN_FILENO, F_GETFL, 0);
    if (fl < 0 || fcntl(STDIN_FILENO, F_SETFL, fl | O_NONBLOCK) < 0) {
      femu_server_destroy(srv);
      return false;
    }
    if (!femu_event_loop_add(&srv->loop, STDIN_FILENO, FEMU_EV_READ, TAG_OWNER_STDIN)) {
      /* On Linux `epoll`, `/dev/null` or a regular file returns `EPERM`; if already at EOF, request
       * immediate clean shutdown, otherwise fail closed rather than running unsupervised! */
      uint8_t probe = 0U;
      ssize_t pr = read(STDIN_FILENO, &probe, 1U);
      if (pr == 0) {
        srv->stop_requested = true;
      } else {
        femu_server_destroy(srv);
        return false;
      }
    } else {
      srv->owner_stdin_fd = STDIN_FILENO;
    }
  }

  if (restore && !restore(srv, context)) {
    femu_server_destroy(srv);
    return false;
  }
  bool ready_requested = cfg->ready_file != NULL && cfg->ready_file[0] != '\0';
  bool hub_running = srv->product_ops[FEMU_HUB_SLOT] == &femu_hub_ops;
  if (ready_requested || hub_running) {
    char addresses[4][INET6_ADDRSTRLEN + 2];
    const char *control_host = connectable_host(cfg->auth_disabled ? NULL : cfg->hosts.auth, addresses[0], sizeof(addresses[0]));
    const char *fs_host = connectable_host(cfg->hosts.firestore, addresses[1], sizeof(addresses[1]));
    const char *fn_host = connectable_host(cfg->hosts.functions, addresses[2], sizeof(addresses[2]));
    const char *st_host = srv->bound_storage_port ? connectable_host(cfg->hosts.storage, addresses[3], sizeof(addresses[3])) : fs_host;
    char desc[65536 + 2 * sizeof(srv->project_id) + 64];
    char product_env[FEMU_SERVER_MAX_PRODUCT_PORTS * 96U];
    char assertion[192] = "";
    if (!format_product_env(srv, cfg, product_env, sizeof(product_env), assertion, sizeof(assertion))) {
      wipe_bytes(assertion, sizeof(assertion));
      femu_server_destroy(srv);
      return false;
    }
    char auth_keys[160] = "";
    snprintf(auth_keys, sizeof(auth_keys), ",\"FIREEMU_AUTH_JWKS_URL\":\"http://%s:%u/v1/jwks\"", control_host,
             (unsigned)srv->bound_http_port);
    char appcheck_env[160] = "";
    if (femu_appcheck_is_served(srv->services.appcheck)) {
      unsigned port = (unsigned)srv->bound_http_port;
      int n = snprintf(appcheck_env, sizeof(appcheck_env),
                       ",\"FIREEMU_APP_CHECK_EMULATOR_HOST\":\"%s:%u\","
                       "\"FIREEMU_APP_CHECK_JWKS_URL\":\"http://%s:%u/v1/jwks\"", control_host, port, control_host, port);
      if (n <= 0 || (size_t)n >= sizeof(appcheck_env)) {
        wipe_bytes(assertion, sizeof(assertion));
        femu_server_destroy(srv);
        return false;
      }
    }
    unsigned st_port =
        (unsigned)(srv->bound_storage_port != 0U ? srv->bound_storage_port : srv->bound_firestore_port);
    /* The userinfo of `STORAGE_EMULATOR_HOST`: the only channel the unmodified Google client forwards to a custom
     * endpoint (`http://fireemu:<capability>@host:port`), and empty in every other configuration. */
    char st_userinfo[48] = "";
    if (srv->storage_capability_published) {
      (void)snprintf(st_userinfo, sizeof(st_userinfo), "fireemu:%s@", srv->storage_capability);
    }
    char storage_env[256] = "";
    if (!cfg->storage_disabled) {
      int n = snprintf(storage_env, sizeof(storage_env),
                       ",\"FIREBASE_STORAGE_EMULATOR_HOST\":\"%s:%u\","
                       "\"STORAGE_EMULATOR_HOST\":\"http://%s%s:%u\"", st_host, st_port, st_userinfo, st_host, st_port);
      if (n <= 0 || (size_t)n >= sizeof(storage_env)) {
        wipe_bytes(assertion, sizeof(assertion));
        femu_server_destroy(srv);
        return false;
      }
    }
    char firestore_env[208] = "", auth_env[112] = "", functions_env[112] = "", functions_url[112] = "", ui_url[64] = "null";
    unsigned fs = (unsigned)srv->bound_firestore_port;
    unsigned auth = (unsigned)femu_selected_port(srv->auth_disabled, srv->bound_http_port);
    unsigned fn = (unsigned)srv->bound_functions_port;
    unsigned ui_p = 0U;
    for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) {
      if (srv->product_ops[i] != NULL && srv->product_ops[i]->name != NULL &&
          strcmp(srv->product_ops[i]->name, "ui") == 0 && srv->bound_product_port[i] != 0U) {
        ui_p = (unsigned)srv->bound_product_port[i];
        break;
      }
    }
    int nf = fs ? snprintf(firestore_env, sizeof(firestore_env),
                           ",\"FIRESTORE_EMULATOR_HOST\":\"%s:%u\","
                           "\"FIREBASE_FIRESTORE_EMULATOR_ADDRESS\":\"%s:%u\"", fs_host, fs, fs_host, fs) : 0;
    int na = auth ? snprintf(auth_env, sizeof(auth_env), ",\"FIREBASE_AUTH_EMULATOR_HOST\":\"%s:%u\"", control_host, auth) : 0;
    int ne = fn ? snprintf(functions_env, sizeof(functions_env), ",\"FIREEMU_FUNCTIONS_HOST\":\"%s:%u\"", fn_host, fn) : 0;
    int nu = fn ? snprintf(functions_url, sizeof(functions_url), ",\"functionsUrl\":\"http://%s:%u\"", fn_host, fn) : 0;
    char ui_host[64];
    int nui = ui_p ? snprintf(ui_url, sizeof(ui_url), "\"http://%s:%u/ui/\"",
                              connectable_host(cfg->hosts.ui, ui_host, sizeof(ui_host)), ui_p) : 4;
    /* Each enabled product contributes a leading comma after the two project variables. */
    char log_env[112] = "", log_urls[192] = "";
    if (*srv->logging_addr) {
      snprintf(log_env, sizeof(log_env), ",\"FIREBASE_LOGGING_EMULATOR_HOST\":\"%s\"", srv->logging_addr);
      snprintf(log_urls, sizeof(log_urls), ",\"loggingAddr\":\"%s\",\"loggingUrl\":\"ws://%s\"", srv->logging_addr, srv->logging_addr);
    }
    char discovery[768] = "";
    {
      const char *suffix = femu_storage_default_suffix(cfg->storage_settings);
      int used = snprintf(discovery, sizeof(discovery),
                          ",\"FIREEMU_CONTROL_TOKEN\":\"%s\",\"FIREEMU_CONTROL_URL\":\"http://%s:%u/v1/\"",
                          srv->control_token, control_host, (unsigned)srv->bound_http_port);
      if (used > 0 && (size_t)used < sizeof(discovery) && !getenv("FIREBASE_CONFIG"))
        snprintf(discovery + used, sizeof(discovery) - (size_t)used,
                 ",\"FIREBASE_CONFIG\":\"{\\\"databaseURL\\\":\\\"https://%s-default-rtdb.firebaseio.com\\\","
                 "\\\"projectId\\\":\\\"%s\\\",\\\"storageBucket\\\":\\\"%s.%s\\\"}\"",
                 srv->project_id, srv->project_id, srv->project_id, suffix);
    }
    char hosting_env[128] = "", hosting_host[64];
    if (srv->bound_hosting_port)
      snprintf(hosting_env, sizeof(hosting_env), ",\"FIREEMU_HOSTING_HOST\":\"%s:%u\"",
               connectable_host(cfg->hosts.hosting, hosting_host, sizeof(hosting_host)), srv->bound_hosting_port);
    char env[sizeof(hosting_env) + sizeof(firestore_env) + sizeof(auth_env) + sizeof(storage_env) + sizeof(functions_env) +
             sizeof(product_env) + sizeof(auth_keys) + sizeof(appcheck_env) + sizeof(discovery) + sizeof(log_env)];
    int count = snprintf(env, sizeof(env), "%s%s%.*s%s%s%s%s%s%s%s",
                         firestore_env, auth_env, (int)femu_auth_jwks_extent(femu_bearer_session_signs(&srv->services), sizeof(auth_keys)),
                         auth_keys, storage_env, functions_env, hosting_env, product_env, appcheck_env, discovery, log_env);
    int dn = -1;
    if ((size_t)nf < sizeof(firestore_env) && (size_t)na < sizeof(auth_env) &&
        (size_t)ne < sizeof(functions_env) && (size_t)nu < sizeof(functions_url) &&
        (size_t)nui < sizeof(ui_url) && (size_t)count < sizeof(env)) {
      dn = snprintf(desc, sizeof(desc),
                    "{\"schemaVersion\":1,\"pid\":%ld,\"projectId\":\"%s\",\"hostingUrl\":%s,"
                    "\"hostingSites\":%s,\"uiUrl\":%s%s%s,\"controlUrl\":\"http://%s:%u\","
                    "\"controlToken\":\"%s\"%s,\"environment\":{"
                    "\"GCLOUD_PROJECT\":\"%s\",\"GOOGLE_CLOUD_PROJECT\":\"%s\"%s}}",
                    (long)getpid(), srv->project_id, srv->hosting ? srv->hosting->url : "null",
                    srv->hosting ? srv->hosting->descriptor : "[]", ui_url, functions_url, log_urls, control_host, (unsigned)srv->bound_http_port,
                    srv->control_token, assertion, srv->project_id, srv->project_id, env);
    }
    if (hub_running && dn > 0 && (size_t)dn < sizeof(desc))
      femu_hub_publish(srv, control_host, env);
    wipe_bytes(assertion, sizeof(assertion));
    wipe_bytes(discovery, sizeof(discovery));
    wipe_bytes(env, sizeof(env));
    wipe_bytes(storage_env, sizeof(storage_env));
    wipe_bytes(st_userinfo, sizeof(st_userinfo));
    bool published = !ready_requested;
    if (ready_requested && dn > 0 && (size_t)dn < sizeof(desc)) {
      srv->ready_pending = malloc((size_t)dn);
      if (srv->ready_pending != NULL) {
        memcpy(srv->ready_pending, desc, (size_t)dn);
        srv->ready_pending_len = (size_t)dn;
        published = cfg->defer_ready || femu_server_publish_ready(srv, cfg->ready_file) == 0;
      }
    }
    wipe_bytes(desc, sizeof(desc));
    if (!published) {
      femu_server_destroy(srv);
      return false;
    }
  }

  return true;
}

static void drop_pending_ready(femu_server_t *srv) {
  if (srv->ready_pending != NULL) wipe_bytes(srv->ready_pending, srv->ready_pending_len);
  free(srv->ready_pending);
  srv->ready_pending = NULL;
  srv->ready_pending_len = 0U;
}

int femu_server_publish_ready(femu_server_t *srv, const char *path) {
  if (srv == NULL || srv->ready_pending == NULL) return EINVAL;
  errno = 0;
  bool published = femu_ready_file_publish(&srv->ready_file, path,
                                           femu_slice_from_bytes((const uint8_t *)srv->ready_pending, srv->ready_pending_len));
  int error = published ? 0 : (errno ? errno : EINVAL);
  drop_pending_ready(srv);
  return error;
}

/* Stop watching a descriptor and, when `owned`, close it; -1 means none. */
static void release_watched_fd(femu_server_t *srv, int *fd, bool owned) {
  if (*fd < 0) return;
  femu_event_loop_del(&srv->loop, *fd);
  if (owned) femu_fd_close_safe(fd);
  else *fd = -1;
}

static void release_companions(femu_server_t *srv) {
  for (size_t i = 0U; i < FEMU_SERVER_LISTEN_TAGS; i++) release_watched_fd(srv, &srv->companion_listen_fd[i], true);
}

/* Close product port `i`: its listener, then its state. */
static void release_product_port(femu_server_t *srv, size_t i) {
  release_watched_fd(srv, &srv->product_listen_fd[i], true);
  if (srv->product_ops[i] != NULL && srv->product_ops[i]->destroy != NULL && srv->product_ctx[i] != NULL) {
    srv->product_ops[i]->destroy(srv->product_ctx[i]);
  }
  srv->product_ctx[i] = NULL;
  srv->product_ops[i] = NULL;
  srv->bound_product_port[i] = 0U;
}

void femu_server_close_endpoints(femu_server_t *srv) {
  for (size_t i = 0U; i < srv->conn_high_water; i++) {
    femu_conn_t *c = &srv->conns[i];
    /* A paused handler still borrows request bytes. End its reply now and release its buffers when it unwinds. */
    if (c->paused_reentrant && c->fd >= 0) (void)shutdown(c->fd, SHUT_WR);
    conn_close(srv, c);
  }
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) release_watched_fd(srv, &srv->product_listen_fd[i], true);
  release_companions(srv);
  release_watched_fd(srv, &srv->control_listen_fd, true);
  release_watched_fd(srv, &srv->worker_firestore_listen_fd, true);
  release_watched_fd(srv, &srv->assert_firestore_listen_fd, true);
  release_watched_fd(srv, &srv->firestore_listen_fd, true);
  release_watched_fd(srv, &srv->functions_listen_fd, true);
  release_watched_fd(srv, &srv->storage_listen_fd, true);
}

static void release_fn_runtime(femu_server_t *srv) {
  if (srv->fn_rt == NULL) return;
  femu_fn_runtime_destroy(srv->fn_rt);
  srv->fn_rt = NULL;
}

void femu_server_destroy(femu_server_t *srv) {
  if (srv == NULL) return;
  femu_worlds_destroy(srv); /* before anything a world borrows from this server */
  free(srv->world_appcheck_json);
  srv->world_appcheck_json = NULL;
  drop_pending_ready(srv);
  femu_rc_destroy(srv);
  femu_rc_clear(srv->remote_initial);
  femu_ready_file_withdraw(&srv->ready_file);
  femu_ready_file_withdraw(&srv->hub_locator);
  release_fn_runtime(srv);
  femu_rsa2048_wipe(&srv->blocking_key);
  srv->blocking_kid[0] = 0;
  femu_log_destroy(srv->services.logging);
  srv->services.logging = NULL;
  for (size_t i = 0U; i < srv->conn_high_water; i++) {
    conn_close(srv, &srv->conns[i]);
  }
  free(srv->conns);
  srv->conns = NULL;
  srv->max_conns = 0U;
  femu_host_policy_destroy(&srv->host_policy);
  femu_fs_webchannel_destroy(srv);
  clear_fault_snapshots(srv);
  femu_sessions_destroy(srv->sessions);
  srv->sessions = NULL;
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) release_product_port(srv, i);
  /* stdin is the owner's: only its registration goes (the loop is destroyed below anyway). */
  release_watched_fd(srv, &srv->owner_stdin_fd, false);
  release_companions(srv);
  release_watched_fd(srv, &srv->control_listen_fd, true);
  release_watched_fd(srv, &srv->worker_firestore_listen_fd, true);
  release_watched_fd(srv, &srv->assert_firestore_listen_fd, true);
  release_watched_fd(srv, &srv->firestore_listen_fd, true);
  femu_hosting_stop(srv);
  release_watched_fd(srv, &srv->functions_listen_fd, true);
  femu_fd_close_safe(&srv->logging_listen_fd);
  release_watched_fd(srv, &srv->storage_listen_fd, true);
  femu_event_loop_destroy(&srv->loop);
  femu_appcheck_destroy(srv->services.appcheck);
  srv->services.appcheck = NULL;
  wipe_bytes(srv->storage_capability, sizeof(srv->storage_capability));
  wipe_bytes(srv->assertion_token, sizeof(srv->assertion_token));
  wipe_bytes(srv->control_token, sizeof(srv->control_token));
  srv->storage_capability_published = false;
  femu_services_destroy(&srv->services);
  femu_btree_destroy(&srv->store);
  femu_arena_destroy(&srv->product_reply_arena);
  femu_arena_destroy(&srv->scratch_arena);
}

/* The settings a world's own Functions run under. */
static void inherit_functions(femu_server_t *child, const femu_server_t *parent) {
  child->functions_source = parent->functions_source;
  child->functions_tasks_virtual = parent->functions_tasks_virtual;
  child->scheduler = parent->scheduler;
  child->functions_max_outbox_records = parent->functions_max_outbox_records;
  child->functions_event_mode = parent->functions_event_mode;
  child->functions_max_running = parent->functions_max_running;
  child->functions_date_configured = parent->functions_date_configured;
  child->functions_date_virtual = parent->functions_date_virtual;
  child->functions_timers_virtual = parent->functions_timers_virtual;
  child->functions_task_deadline_seconds = parent->functions_task_deadline_seconds;
  child->events_max_attempts = parent->events_max_attempts;
  child->functions_task_name_hold_ms = parent->functions_task_name_hold_ms;
  child->functions_task_name_hold_configured = parent->functions_task_name_hold_configured;
  child->task_clock_only_caller_times = parent->task_clock_only_caller_times;
  child->blocking_key = parent->blocking_key;
  memcpy(child->blocking_kid, parent->blocking_kid, sizeof(child->blocking_kid));
  memcpy(child->blocking_jwks, parent->blocking_jwks, sizeof(child->blocking_jwks));
  /* The debugger port is taken by the parent's worker. */
  child->services.profile.functions_inspector[0] = '\0';
}

bool femu_server_start_world_functions(femu_server_t *world, char *err, size_t err_cap) {
  const femu_server_config_t *cfg = &world->world_config;
  if (err_cap > 0U) err[0] = '\0';
  if (!open_worker_firestore(world)) {
    (void)snprintf(err, err_cap, "no port for the worker");
    return false;
  }
  world->fn_rt = femu_fn_runtime_create(world, cfg->functions_dir, cfg->codebases, cfg->codebase_count, cfg->functions_runtime,
                                        cfg->functions_ignore, cfg->functions_runner_script, cfg->functions_runner,
                                        cfg->functions_manifest, cfg->has_functions_seed ? &cfg->functions_seed : NULL,
                                        err, err_cap);
  return world->fn_rt != NULL;
}

bool femu_server_init_world(femu_server_t *child, femu_server_t *parent, bool functions, bool *rules_ready) {
  *rules_ready = false;
  server_clear(child, false);
  child->world_parent = parent;
  child->world_config = femu_server_world_config(parent, functions);
  const femu_server_config_t *cfg = &child->world_config;
  child->bind_hosts = cfg->hosts;
  memcpy(child->project_id, parent->project_id, sizeof(child->project_id));
  child->require_control_auth = parent->require_control_auth;
  child->non_loopback_control_auth = parent->non_loopback_control_auth;
  child->sessions_allow_non_demo_projects = parent->sessions_allow_non_demo_projects;
  child->browser_token_warned = parent->browser_token_warned;
  child->started_ms = parent->started_ms;
  child->tx_contention_wait_ms = parent->tx_contention_wait_ms;
  child->firestore_index_file = parent->firestore_index_file;
  child->clock_start_pinned = parent->clock_start_pinned;
  child->auth_disabled = parent->auth_disabled;
  child->remote_generation = parent->remote_generation;

  bool ok = fill_random_token_hex(child->control_token) && server_open_stores(child, cfg) &&
            femu_services_fork(&child->services, &parent->services, femu_slice_from_cstr(child->project_id));
  if (ok) {
    child->services.strict_divergences.daemon = FEMU_DIVERGENCES(&parent->services);
    if (functions) inherit_functions(child, parent);
    child->services.storage_bucket_project = server_bucket_project;
    child->services.storage_bucket_project_ctx = child;
    child->services.fault_server = child;
    /* Instants are the parent's at this reading; from here on each clock moves alone. */
    child->clock = parent->clock;
    child->baseline_clock = parent->baseline_clock;
    child->timers = parent->timers;
    child->ttl_sweep_interval_seconds = parent->ttl_sweep_interval_seconds;
    child->ttl_sweep_initialized = parent->ttl_sweep_initialized;
    child->next_ttl_sweep_ns = parent->next_ttl_sweep_ns;
    child->last_ttl_clock_ns = parent->last_ttl_clock_ns;
    child->sessions = parent->sessions != NULL ? femu_sessions_clone(parent->sessions) : NULL;
    child->services.profile.auth_sessions = child->sessions;
    ok = femu_world_part(parent->sessions != NULL, child->sessions != NULL) != FEMU_WORLD_PART_MISSING;
  }
  ok = ok && femu_rc_copy(child->remote_initial, parent->remote_initial) &&
       femu_rc_copy(child->remote_config, parent->remote_config) &&
       femu_host_policy_clone(&child->host_policy, &parent->host_policy) && init_appcheck(child, cfg);
  uint16_t configured[6U + FEMU_SERVER_MAX_PRODUCT_PORTS] = {0};
  /* Standalone callers may hand the child to a shard explicitly. Inline
   * worlds in an existing set never migrate and need no registration copy. */
  bool migratable = !parent->worlds || parent->world_config.world_threads_auto || parent->world_config.world_threads;
  ok = ok && (migratable ? femu_event_loop_init(&child->loop) : femu_event_loop_init_direct(&child->loop)) &&
       open_listeners(child, cfg, configured, sizeof(configured) / sizeof(configured[0])) &&
       init_product_ports(child, cfg, false);
  /* The listeners queue connections in the kernel by now, and nothing accepts one before the world is published. */
  *rules_ready = ok && femu_rtdb_server_clone_into(femu_server_rtdb_ctx(child), femu_server_rtdb_ctx(parent));
  ok = *rules_ready && femu_ps_port_clone(parent, child);
  if (!ok) {
    femu_server_destroy(child);
    return false;
  }
  if (!child->auth_disabled) {
    (void)snprintf(child->services.auth_link_host, sizeof(child->services.auth_link_host), "127.0.0.1:%u",
                   (unsigned)child->bound_http_port);
  }
  return true;
}

static bool is_valid_conn_udata(const femu_server_t *srv, const void *ud) {
  return srv != NULL && ud != NULL && srv->conns != NULL &&
         srv_udata_in_pool((uint64_t)(uintptr_t)ud, (uint64_t)(uintptr_t)&srv->conns[0],
                           (uint64_t)(uintptr_t)&srv->conns[srv->max_conns], (uint64_t)sizeof(femu_conn_t));
}

/* A different connection can return the shared credit while this stream has no socket events. */
static void resume_budgeted_listeners(femu_server_t *srv) {
  if (srv->listen_backlog_bytes == 0U) return;
  for (size_t ci = 0U; ci < srv->conn_high_water; ci++) {
    femu_conn_t *c = &srv->conns[ci];
    if (!c->active || c->proto != FEMU_CONN_PROTO_H2C) continue;
    for (size_t si = 0U; si < c->h2_stream_slots; si++) {
      femu_h2_stream_t *st = &c->h2_streams[si];
      if (st->active && st->listen_backlog && st->listen_backlog->waiting &&
          femu_stream_initial_fits(srv->inflight_h2_data_bytes, st->listen_backlog->waiting, FEMU_SERVER_MAX_H2_DATA_BYTES)) {
        conn_flush_writes(srv, c);
        break;
      }
    }
  }
}

static void resume_deferred_requests(femu_server_t *srv);

static void server_pump_reentrant(femu_server_t *srv, int timeout_ms, bool ready_only) {
  if (srv == NULL) return;
  if (!srv->world_shard && atomic_load_explicit(&g_femu_sig_stop, memory_order_relaxed) != 0) {
    srv->stop_requested = true;
  }
  if (srv->stop_requested) return;
  femu_arena_t saved_arena = srv->scratch_arena;
  if (!femu_arena_init(&srv->scratch_arena, 32768U)) {
    srv->scratch_arena = saved_arena;
    return;
  }
  bool nested = srv->nested_pump;
  srv->nested_pump = true;
  femu_io_event_t evs[FEMU_EVENT_LOOP_MAX_EVENTS];
  int n = (int)FEMU_EVENT_LOOP_MAX_EVENTS;
  if (!ready_only) {
    bool resumed_webchannel = femu_fs_webchannel_resume_pending(srv);
    int wait_ms = femu_worlds_turn_begin(srv, resumed_webchannel ? 0 : timeout_ms);
    if (srv->stop_requested) {
      n = 0;
    } else if (srv->loop.hub) {
      femu_ev_member_t *member = &srv->loop.hub->members[srv->loop.hub_member];
      if (member->ready_head != FEMU_EV_NONE) wait_ms = 0;
      n = femu_shard_poll(srv->world_shard, wait_ms) < 0 ? -1 : (int)FEMU_EVENT_LOOP_MAX_EVENTS;
    } else {
      n = femu_worlds_wait(srv, evs, FEMU_EVENT_LOOP_MAX_EVENTS, wait_ms);
    }
  }
  if (!srv->world_shard && atomic_load_explicit(&g_femu_sig_stop, memory_order_relaxed) != 0) {
    srv->stop_requested = true;
  }
  if (n < 0) {
    srv->fatal_error = true;
    srv->stop_requested = true;
  }
  for (int i = 0; !srv->stop_requested && i < n; i++) {
    if (srv->loop.hub && femu_event_loop_wait(&srv->loop, &evs[i], 1, 0) <= 0) break;
    uint64_t tag;
    bool ipv6 = femu_companion_tag((uint64_t)(uintptr_t)evs[i].user_data, TAG_COMPANION_BASE, &tag);
    void *ud = (void *)(uintptr_t)tag;
    if (ud == FEMU_WORLD_LOOP_TAG) continue; /* It ended the wait; every world gets its turn after this batch. */
    if (ud == TAG_WORKER_FIRESTORE || ud == TAG_ASSERT_FIRESTORE) {
      int fd = ud == TAG_ASSERT_FIRESTORE ? srv->assert_firestore_listen_fd : srv->worker_firestore_listen_fd;
      if (!srv->admission_closed_for_startup) accept_all(srv, fd, false, false, false, 0U, 0U);
      continue;
    }
    uint8_t route = srv_event_route((uint64_t)(uintptr_t)ud, srv->hosting ? (uint64_t)srv->hosting->count : 0U,
                                    srv->admission_closed_for_startup, srv->functions_listen_fd >= 0,
                                    srv->storage_listen_fd >= 0, srv->auth_disabled);
    if (route == SRV_EV_STDIN) {
      uint8_t sink[64];
      ssize_t r = read(STDIN_FILENO, sink, sizeof(sink));
      if (r == 0 || (evs[i].events & (FEMU_EV_EOF | FEMU_EV_ERROR)) != 0U) {
        srv->stop_requested = true;
        break;
      }
    } else if (route == SRV_EV_SKIP) {
      continue;
    } else if (route == SRV_EV_FIRESTORE) {
      accept_all(srv, femu_listener_pick(ipv6, srv->firestore_listen_fd, srv->companion_listen_fd[tag]), false, false, false, 0U, 0U);
    } else if (route == SRV_EV_HOSTING) {
      size_t site = (size_t)((uintptr_t)ud - FEMU_HOSTING_TAG);
      accept_all(srv, femu_listener_pick(ipv6, femu_hosting_listener(srv, site), srv->hosting->sites[site].companion), false,
                 false, false, 0U, site + 1U);
    } else if (route == SRV_EV_FUNCTIONS) {
      accept_all(srv, femu_listener_pick(ipv6, srv->functions_listen_fd, srv->companion_listen_fd[tag]), false, true, false, 0U, 0U);
    } else if (route == SRV_EV_STORAGE) {
      accept_all(srv, femu_listener_pick(ipv6, srv->storage_listen_fd, srv->companion_listen_fd[tag]), false, false, true, 0U, 0U);
    } else if (route == SRV_EV_PRODUCT) {
      size_t pi = (size_t)((uintptr_t)ud - TAG_LISTEN_PRODUCT_BASE);
      accept_all(srv, femu_listener_pick(ipv6, srv->product_listen_fd[pi], srv->companion_listen_fd[tag]), false, false, false, (uint8_t)(pi + 1U), 0U);
    } else if (route == SRV_EV_CONTROL) {
      accept_all(srv, femu_listener_pick(ipv6, srv->control_listen_fd, srv->companion_listen_fd[tag]), true, false, false, 0U, 0U);
    } else if (srv->fn_rt != NULL &&
               femu_fn_runtime_handle_io_event(srv->fn_rt, ud, evs[i].events)) {
      continue;
    } else if (is_valid_conn_udata(srv, ud) && !((const femu_conn_t *)ud)->paused_reentrant) {
      femu_conn_t *c = (femu_conn_t *)ud;
      if (c->active && (evs[i].events & (FEMU_EV_READ | FEMU_EV_EOF | FEMU_EV_ERROR)) != 0U) {
        on_conn_readable(srv, c);
      }
      if (c->active && !c->close_draining && (evs[i].events & FEMU_EV_WRITE) != 0U) {
        conn_flush_writes(srv, c);
      }
    }
  }
  if (!ready_only) {
    /* Retry lock waiters and expire write tokens while the outer dispatch is still paused. */
    srv->next_write_token_deadline_ms = 0U;
    resume_deferred_requests(srv);
    /* The port layer expires held REST Pulls. Pub/Sub's own tick delivers newly available messages. */
    femu_product_port_tick(srv);
    femu_worlds_turn_end(srv);
  }
  srv->nested_pump = nested;
  femu_arena_destroy(&srv->scratch_arena);
  srv->scratch_arena = saved_arena;
  /* Nor may a world that waits hold up the root, whose only thread it runs on. */
  if (!ready_only) femu_worlds_yield(srv);
}

void femu_server_pump_reentrant_once(femu_server_t *srv, int timeout_ms) {
  server_pump_reentrant(srv, timeout_ms, false);
}

/* A hub member's wait only pops its ready queue. Never poll or yield back to the shard here. */
void femu_server_drain_ready(femu_server_t *srv) {
  if (srv->loop.hub) server_pump_reentrant(srv, 0, true);
}

/* Resume deferred control operations and retry lock waiters. A lock waiter either succeeds, waits or is
 * answered with its refusal. Runs once per reactor turn, which the run loop bounds at 100 ms, so a
 * release (a commit, a rollback, an expiry, a reset) is seen within one turn. */
static void resume_deferred_requests(femu_server_t *srv) {
  size_t limit = srv->conn_high_water < srv->max_conns ? srv->conn_high_water : srv->max_conns;
  for (size_t i = 0U; i < limit && !srv->stop_requested; i++) {
    femu_conn_t *c = &srv->conns[i];
    if (c->close_deferred && srv_close_action(c->active, c->paused_reentrant) == 2U) {
      conn_close(srv, c);
      continue;
    }
    uint8_t action = srv_resume_conn(c->active, c->paused_reentrant, c->deferred_control, srv->nested_pump,
                                     srv->admission_closed_for_startup, c->paused_tx_lock, c->proto == FEMU_CONN_PROTO_H2C);
    if (action == 1U || action == 2U) {
      c->deferred_control = false;
      c->paused_tx_lock = action == 1U && c->paused_tx_lock;
      femu_server_resume_conn(srv, c);
      continue;
    }
    if (action != 3U) continue;
    bool any = false;
    for (size_t s = 0U; s < c->h2_stream_slots && c->active; s++) {
      femu_h2_stream_t *st = &c->h2_streams[s];
      if (st->bidi_abort_due && srv_bidi_abortable(st->active, st->is_bidi, st->bidi_close_after_data)) {
        close_bidi_stream_with_status(srv, c, st, FEMU_GRPC_ABORTED, "the session was reset");
        any = true;
        continue;
      }
      if ((st->listen_expire_due || st->listen_refresh_due) &&
          srv_listen_expirable(st->active, st->is_bidi, st->bidi_is_listen, st->bidi_close_after_data, st->listen_state != NULL)) {
        if (st->listen_expire_due) {
          st->listen_expire_due = st->listen_refresh_due = false;
          close_bidi_stream_with_status(srv, c, st, FEMU_GRPC_INTERNAL, "the stream reached its one-hour lifetime");
          any = true;
          continue;
        }
        if (!femu_listen_defer_refresh(st->resp_wire_pos, st->resp_wire_len, st->listen_backlog != NULL)) {
          any = true;
          if (!settle_listen_refresh(srv, c, st)) continue;
        }
      }
      uint8_t step = srv_resume_stream(st->active, st->paused_tx_lock, st->write_token_deadline_ms != 0U, st->is_bidi,
                                       st->is_rest);
      if (step == 0U) continue;
      st->paused_tx_lock = false;
      if (step == 1U) {
        process_bidi_stream_data(srv, c, st, false);
      } else if (step == 2U) {
        dispatch_h2_rest(srv, c, st);
      } else {
        dispatch_grpc_unary(srv, c, st);
      }
      any = true;
    }
    /* A bidi stream that is no longer held may take input again. */
    if (any && c->active) replenish_h2_recv_windows(srv, c, true);
    if (any && c->active) conn_flush_writes(srv, c);
  }
}

/* A signal stops the daemon, which then destroys its worlds: a world does not read it. */
bool femu_server_stop_signalled(const femu_server_t *srv) {
  return srv->world_parent == NULL && atomic_load_explicit(&g_femu_sig_stop, memory_order_relaxed) != 0;
}

bool femu_server_turn_begin(femu_server_t *srv, int *timeout) {
  int timeout_ms = *timeout;
  if (femu_server_stop_signalled(srv)) {
    srv->stop_requested = true;
  }
  if (srv->stop_requested) {
    return false;
  }
  bool resumed_webchannel = femu_fs_webchannel_resume_pending(srv);
  if (srv->stop_requested) return false;

  /* Fire any virtual timers already due, and clamp `timeout_ms` when following real time */
  femu_i128_t now_pre = femu_vclock_sample(&srv->clock, os_monotonic_ns());
  (void)femu_timer_queue_run_due(
      &srv->timers, now_pre, FEMU_TIMER_DEFAULT_BUDGET, on_timer_fired, srv, NULL);
  (void)expire_h2_listen_streams(srv, false, now_pre, NULL);

  resume_budgeted_listeners(srv);
  int eff_timeout = resumed_webchannel ? 0 : timeout_ms;
  femu_i128_t next_dl;
  if (eff_timeout != 0 && femu_timer_queue_peek_deadline(&srv->timers, &next_dl)) {
    if (femu_i128_cmp(next_dl, now_pre) <= 0) {
      eff_timeout = 0;
    } else if (srv->clock.following) {
      femu_i128_t rem;
      if (femu_i128_checked_sub(next_dl, now_pre, &rem) && rem.hi == 0LL) {
        uint64_t rem_ms = rem.lo / 1000000ULL + ((rem.lo % 1000000ULL) != 0ULL ? 1ULL : 0ULL);
        if (eff_timeout < 0 || rem_ms < (uint64_t)eff_timeout) {
          eff_timeout = rem_ms > 60000ULL ? 60000 : (int)rem_ms;
        }
      }
    }
  }

  if (srv->next_write_token_deadline_ms != 0U) {
    uint64_t clock_ms = tx_wait_now_ms();
    uint64_t deadline = srv->next_write_token_deadline_ms;
    int remaining = deadline <= clock_ms ? 0 : (int)(deadline - clock_ms);
    if (eff_timeout < 0 || remaining < eff_timeout) eff_timeout = remaining;
  }
  if (srv->conn_high_water > 0U) {
    uint64_t now_drain = tx_wait_now_ms();
    size_t limit = srv->conn_high_water < srv->max_conns ? srv->conn_high_water : srv->max_conns;
    for (size_t i = 0U; i < limit; i++) {
      femu_conn_t *c = &srv->conns[i];
      if (!c->active || !c->close_draining) continue;
      if (!femu_http_close_drain_continue(c->close_drain_bytes, FEMU_HTTP_CLOSE_DRAIN_MAX_BYTES,
                                          now_drain, c->close_drain_deadline_ms, false)) {
        conn_close(srv, c);
        continue;
      }
      int remaining = (int)(c->close_drain_deadline_ms - now_drain);
      if (eff_timeout < 0 || remaining < eff_timeout) eff_timeout = remaining;
    }
  }
  *timeout = femu_fs_webchannel_poll_timeout(srv, eff_timeout);
  return true;
}

bool femu_server_turn_end(femu_server_t *srv, int timeout_ms) {
  femu_io_event_t evs[FEMU_EVENT_LOOP_MAX_EVENTS];
  /* Leave unhandled hub events linked so callbacks can cancel later entries in this batch. */
  int n = srv->loop.hub ? (int)FEMU_EVENT_LOOP_MAX_EVENTS
                        : femu_worlds_wait(srv, evs, FEMU_EVENT_LOOP_MAX_EVENTS, timeout_ms);
  if (femu_server_stop_signalled(srv)) {
    srv->stop_requested = true;
    return false;
  }
  if (n < 0) {
    srv->fatal_error = true;
    srv->stop_requested = true;
    return false;
  }
  for (int i = 0; i < n; i++) {
    if (srv->world_parent && srv->stop_requested) return false;
    if (srv->loop.hub && femu_event_loop_wait(&srv->loop, &evs[i], 1, 0) <= 0) break;
    uint64_t tag;
    bool ipv6 = femu_companion_tag((uint64_t)(uintptr_t)evs[i].user_data, TAG_COMPANION_BASE, &tag);
    void *ud = (void *)(uintptr_t)tag;
    if (ud == FEMU_WORLD_LOOP_TAG) continue; /* It ended the wait; every world gets its turn after this batch. */
    if (ud == TAG_WORKER_FIRESTORE || ud == TAG_ASSERT_FIRESTORE) {
      int fd = ud == TAG_ASSERT_FIRESTORE ? srv->assert_firestore_listen_fd : srv->worker_firestore_listen_fd;
      if (!srv->admission_closed_for_startup) accept_all(srv, fd, false, false, false, 0U, 0U);
      continue;
    }
    if (ud == TAG_LISTEN_CONTROL) {
      accept_all(srv, femu_listener_pick(ipv6, srv->control_listen_fd, srv->companion_listen_fd[tag]), true, false, false, 0U, 0U);
    } else if (ud == TAG_LISTEN_FIRESTORE) {
      accept_all(srv, femu_listener_pick(ipv6, srv->firestore_listen_fd, srv->companion_listen_fd[tag]), false, false, false, 0U, 0U);
    } else if (srv->hosting && (uintptr_t)ud - FEMU_HOSTING_TAG < srv->hosting->count) {
      size_t site = (size_t)((uintptr_t)ud - FEMU_HOSTING_TAG);
      if (!srv->admission_closed_for_startup)
        accept_all(srv, femu_listener_pick(ipv6, femu_hosting_listener(srv, site), srv->hosting->sites[site].companion), false,
                   false, false, 0U, site + 1U);
    } else if (ud == TAG_LISTEN_FUNCTIONS && srv->functions_listen_fd >= 0) {
      accept_all(srv, femu_listener_pick(ipv6, srv->functions_listen_fd, srv->companion_listen_fd[tag]), false, true, false, 0U, 0U);
    } else if (ud == TAG_LISTEN_STORAGE && srv->storage_listen_fd >= 0) {
      accept_all(srv, femu_listener_pick(ipv6, srv->storage_listen_fd, srv->companion_listen_fd[tag]), false, false, true, 0U, 0U);
    } else if (TAG_IS_LISTEN_PRODUCT(ud)) {
      size_t pi = (size_t)((uintptr_t)ud - TAG_LISTEN_PRODUCT_BASE);
      accept_all(srv, femu_listener_pick(ipv6, srv->product_listen_fd[pi], srv->companion_listen_fd[tag]), false, false, false, (uint8_t)(pi + 1U), 0U);
    } else if (ud == TAG_OWNER_STDIN) {
      uint8_t sink[64];
      ssize_t r = read(STDIN_FILENO, sink, sizeof(sink));
      if (r == 0 || (evs[i].events & (FEMU_EV_EOF | FEMU_EV_ERROR)) != 0U) {
        srv->stop_requested = true;
        return false;
      }
    } else if (srv->fn_rt != NULL &&
               femu_fn_runtime_handle_io_event(srv->fn_rt, ud, evs[i].events)) {
      continue;
    } else if (is_valid_conn_udata(srv, ud) && !((const femu_conn_t *)ud)->paused_reentrant) {
      femu_conn_t *c = (femu_conn_t *)ud;
      if (c->active && (evs[i].events & (FEMU_EV_READ | FEMU_EV_EOF | FEMU_EV_ERROR)) != 0U) {
        on_conn_readable(srv, c);
      }
      if (c->active && !c->close_draining && (evs[i].events & FEMU_EV_WRITE) != 0U) {
        conn_flush_writes(srv, c);
      }
    }
  }
  if (srv->world_parent && srv->stop_requested) return false;
  if (srv->fault_clock_changed) {
    srv->fault_clock_changed = false;
    femu_ps_port_clock_changed(srv);
    (void)femu_fn_runtime_on_clock_changed(srv->fn_rt, true);
  } else if (srv->fn_rt != NULL) {
    femu_fn_runtime_tick(srv->fn_rt);
  }
  srv->next_write_token_deadline_ms = 0U;
  resume_deferred_requests(srv);
  femu_product_port_tick(srv);
  if (srv->fn_rt == NULL && femu_ps_port_service(srv) != NULL) femu_fn_await_poll(srv);
  femu_fs_webchannel_tick(srv);
  femu_i128_t now_post = femu_vclock_sample(&srv->clock, os_monotonic_ns());
  if (srv->ttl_sweep_interval_seconds > 0U && srv->ttl_sweep_interval_seconds <= (uint64_t)INT64_MAX &&
      srv->bound_firestore_port != 0U) {
    femu_i128_t interval_ns = femu_i128_from_sec_nanos((int64_t)srv->ttl_sweep_interval_seconds, 0U);
    if (!srv->ttl_sweep_initialized || femu_i128_cmp(now_post, srv->last_ttl_clock_ns) < 0) {
      srv->ttl_sweep_initialized = true;
      if (!femu_i128_checked_add(now_post, interval_ns, &srv->next_ttl_sweep_ns)) {
        srv->ttl_sweep_interval_seconds = 0U;
      }
    } else if (femu_i128_cmp(now_post, srv->next_ttl_sweep_ns) >= 0) {
      /* Yield after four full batches. A due deadline resumes work even with a pinned clock. */
      bool changed = false;
      uint32_t batches = 0U, action;
      do {
        size_t swept = 0U;
        bool ok = femu_fs_admin_ttl_sweep(&srv->services, femu_slice_from_cstr(srv->project_id), now_post, &swept);
        changed |= swept > 0U;
        action = femu_tail_ttl_batch_action(ok, swept, FEMU_FS_MAX_SWEEP_DELETES, ++batches);
      } while (action == 1U);
      if (changed) notify_active_h2_listen_streams(srv, NULL);
      if (action == 0U && !femu_i128_checked_add(now_post, interval_ns, &srv->next_ttl_sweep_ns)) {
        srv->ttl_sweep_interval_seconds = 0U;
      }
    }
    srv->last_ttl_clock_ns = now_post;
  }
  (void)femu_timer_queue_run_due(
      &srv->timers, now_post, FEMU_TIMER_DEFAULT_BUDGET, on_timer_fired, srv, NULL);
  return !srv->stop_requested;
}

bool femu_server_step(femu_server_t *srv, int timeout_ms) {
  if (srv == NULL) return false;
  srv->turn_depth++;
  bool running = femu_server_turn_begin(srv, &timeout_ms);
  if (running) {
    timeout_ms = femu_worlds_turn_begin(srv, timeout_ms);
    running = femu_server_turn_end(srv, timeout_ms);
    if (running) {
      femu_worlds_turn_end(srv);
      resume_deferred_requests(srv);
    }
  }
  srv->turn_depth--;
  femu_worlds_reap(srv); /* Nothing of this turn, its event batch included, can reach a freed world. */
  return running;
}

int femu_server_run(femu_server_t *srv) {
  if (srv == NULL) return 1;
  while (!srv->stop_requested) {
    if (!femu_server_step(srv, 100)) {
      break;
    }
  }
  srv->stop_signal = atomic_load_explicit(&g_femu_sig_stop, memory_order_relaxed);
  return (int)srv->fatal_error;
}
#endif /* !C2PULSE */
