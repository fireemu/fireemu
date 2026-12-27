#ifndef FEMU_EVENT_HUB_H
#define FEMU_EVENT_HUB_H

#include "femu_event_loop.h"

#define FEMU_EV_NONE UINT32_MAX

typedef struct {
  uint32_t gen;
  int32_t fd; /* -1 while free. gen then names the next incarnation. */
  uint32_t interest, ready, member;
  uint32_t prev, next; /* next doubles as the free list link. */
  bool in_ready;
  void *user_data;
} femu_ev_reg_t;

typedef struct {
  bool active;
  uint32_t ready_head, ready_tail;
} femu_ev_member_t;

/* Owned by the shard thread. Indices, including ready links, survive realloc. */
struct femu_event_hub {
  femu_event_loop_t backend;
  femu_ev_reg_t *regs;
  uint32_t *slot_of_fd;
  femu_ev_member_t *members;
  uint32_t reg_cap, reg_free, fd_cap, member_cap;
};

bool femu_event_hub_init(femu_event_hub_t *hub, uint32_t member_cap);
void femu_event_hub_destroy(femu_event_hub_t *hub);
void femu_event_hub_dispatch(femu_event_hub_t *hub, const femu_io_event_t *raw, size_t n);
int femu_event_hub_pop_member(femu_event_hub_t *hub, uint32_t member, femu_io_event_t *out, size_t cap);

/* Called by the logical event loop, including during migration and rollback. */
bool femu_event_hub_add(femu_event_hub_t *hub, uint32_t member, int fd, uint32_t mask, void *data);
bool femu_event_hub_mod(femu_event_hub_t *hub, uint32_t member, int fd, uint32_t mask, void *data);
void femu_event_hub_del(femu_event_hub_t *hub, uint32_t member, int fd);
void femu_event_hub_detach(femu_event_hub_t *hub, uint32_t member);

#endif
