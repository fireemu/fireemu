#ifndef FEMU_BIND_HOSTS_H
#define FEMU_BIND_HOSTS_H

/* Numeric literals without brackets. An empty field is `localhost`, the default: the service listens on 127.0.0.1, which
 * is the address it reports, and also on the same port of ::1 when the host has it free. A literal binds that address
 * alone. */
typedef char femu_bind_host_t[46];
typedef struct {
  femu_bind_host_t auth, firestore, functions, storage, database, pubsub, tasks, eventarc, hub, hosting, ui;
} femu_bind_hosts_t;

#endif
