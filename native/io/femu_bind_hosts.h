#ifndef FEMU_BIND_HOSTS_H
#define FEMU_BIND_HOSTS_H

/* Numeric literals without brackets. An empty field selects IPv4 loopback. */
typedef char femu_bind_host_t[46];
typedef struct {
  femu_bind_host_t auth, firestore, functions, storage, database, pubsub, tasks, eventarc, hub, hosting, ui;
} femu_bind_hosts_t;

#endif
