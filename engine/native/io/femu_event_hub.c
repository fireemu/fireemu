#include "femu_event_hub.h"
#include "femu_event_hub_rules.h"
#include "femu_event_loop_decide.h"
#include "femu_capacity.h"

#include <stdlib.h>
#include <string.h>

/* Narrow pointers carry 17 slot bits and 15 generation bits. Retire a slot
 * before its generation could alias a previously issued token. */
#if UINTPTR_MAX < UINT64_MAX
#define EV_SLOT_LIMIT 131072U
#define EV_GEN_LIMIT 32767U
#else
#define EV_SLOT_LIMIT UINT32_MAX
#define EV_GEN_LIMIT UINT32_MAX
#endif

static void *ev_token(uint32_t gen, uint32_t slot) {
#if UINTPTR_MAX < UINT64_MAX
  return (void *)(uintptr_t)(gen * EV_SLOT_LIMIT + slot);
#else
  return (void *)(uintptr_t)femu_ev_token_pack(gen, slot);
#endif
}

bool femu_event_hub_init(femu_event_hub_t *hub, uint32_t member_cap) {
  if (!hub || !member_cap) return false;
  *hub = (femu_event_hub_t){.reg_free = FEMU_EV_NONE, .member_cap = member_cap};
  hub->members = calloc(member_cap, sizeof(*hub->members));
  if (!hub->members || !femu_event_loop_init_direct(&hub->backend)) {
    femu_event_hub_destroy(hub);
    return false;
  }
  return true;
}

void femu_event_hub_destroy(femu_event_hub_t *hub) {
  if (!hub) return;
  femu_event_loop_destroy(&hub->backend);
  free(hub->regs);
  free(hub->slot_of_fd);
  free(hub->members);
  *hub = (femu_event_hub_t){0};
}

static bool ev_reserve_fd(femu_event_hub_t *hub, uint32_t fd) {
  if (fd < hub->fd_cap) return true;
  size_t limit = femu_evl_cap(SIZE_MAX / sizeof(*hub->slot_of_fd), UINT32_MAX);
  if (fd >= limit) return false;
  size_t cap = hub->fd_cap;
  while (cap <= fd) cap = femu_capacity_next(cap, limit);
  uint32_t *map = realloc(hub->slot_of_fd, cap * sizeof(*map));
  if (!map) return false;
  memset(map + hub->fd_cap, 0xff, (cap - hub->fd_cap) * sizeof(*map));
  hub->slot_of_fd = map;
  hub->fd_cap = (uint32_t)cap;
  return true;
}

static bool ev_reserve_slot(femu_event_hub_t *hub) {
  if (hub->reg_free != FEMU_EV_NONE) return true;
  size_t limit = femu_evl_cap(SIZE_MAX / sizeof(*hub->regs), EV_SLOT_LIMIT);
  size_t cap = femu_capacity_next(hub->reg_cap, limit);
  if (cap <= hub->reg_cap) return false;
  femu_ev_reg_t *regs = realloc(hub->regs, cap * sizeof(*regs));
  if (!regs) return false;
  hub->regs = regs;
  for (size_t i = cap; i > hub->reg_cap; i--) {
    regs[i - 1] = (femu_ev_reg_t){.fd = -1, .gen = 1, .next = hub->reg_free};
    hub->reg_free = (uint32_t)(i - 1);
  }
  hub->reg_cap = (uint32_t)cap;
  return true;
}

static uint32_t ev_owned_slot(const femu_event_hub_t *hub, uint32_t member, int fd) {
  if (fd < 0 || (uint32_t)fd >= hub->fd_cap) return FEMU_EV_NONE;
  uint32_t slot = hub->slot_of_fd[fd];
  return slot != FEMU_EV_NONE && hub->regs[slot].member == member ? slot : FEMU_EV_NONE;
}

static void ev_unlink(femu_event_hub_t *hub, femu_ev_reg_t *r) {
  if (!r->in_ready) return;
  femu_ev_member_t *m = &hub->members[r->member];
  if (r->prev == FEMU_EV_NONE) m->ready_head = r->next;
  else hub->regs[r->prev].next = r->next;
  if (r->next == FEMU_EV_NONE) m->ready_tail = r->prev;
  else hub->regs[r->next].prev = r->prev;
  r->in_ready = false;
  r->ready = 0;
}

bool femu_event_hub_add(femu_event_hub_t *hub, uint32_t member, int fd, uint32_t mask, void *data) {
  if (member >= hub->member_cap || !hub->members[member].active || fd < 0 || !femu_ev_mask_is_valid(mask) ||
      !ev_reserve_fd(hub, (uint32_t)fd) || hub->slot_of_fd[fd] != FEMU_EV_NONE || !ev_reserve_slot(hub)) return false;
  uint32_t slot = hub->reg_free;
  femu_ev_reg_t *r = &hub->regs[slot];
  if (!femu_event_loop_add(&hub->backend, fd, mask, ev_token(r->gen, slot))) {
    /* kqueue can install one filter before the other fails. */
    femu_event_loop_del(&hub->backend, fd);
    return false;
  }
  hub->reg_free = r->next;
  hub->slot_of_fd[fd] = slot;
  *r = (femu_ev_reg_t){.gen = r->gen, .fd = fd, .interest = mask, .member = member, .user_data = data};
  return true;
}

bool femu_event_hub_mod(femu_event_hub_t *hub, uint32_t member, int fd, uint32_t mask, void *data) {
  uint32_t slot = ev_owned_slot(hub, member, fd);
  if (slot == FEMU_EV_NONE || !femu_ev_mask_is_valid(mask)) return false;
  femu_ev_reg_t *r = &hub->regs[slot];
  if (!femu_event_loop_mod(&hub->backend, fd, mask, ev_token(r->gen, slot))) return false;
  r->interest = mask;
  r->user_data = data;
  r->ready &= mask | FEMU_EV_EOF | FEMU_EV_ERROR;
  if (!r->ready) ev_unlink(hub, r);
  return true;
}

void femu_event_hub_del(femu_event_hub_t *hub, uint32_t member, int fd) {
  uint32_t slot = ev_owned_slot(hub, member, fd);
  if (slot == FEMU_EV_NONE) return;
  femu_ev_reg_t *r = &hub->regs[slot];
  ev_unlink(hub, r);
  hub->slot_of_fd[fd] = FEMU_EV_NONE;
  femu_event_loop_del(&hub->backend, fd);
  r->fd = -1;
  r->user_data = NULL;
  if (r->gen == EV_GEN_LIMIT) {
    r->gen = 0;
    return;
  }
  r->gen = femu_ev_next_gen(r->gen);
  r->next = hub->reg_free;
  hub->reg_free = slot;
}

void femu_event_hub_detach(femu_event_hub_t *hub, uint32_t member) {
  if (!hub || member >= hub->member_cap) return;
  for (uint32_t i = 0; i < hub->reg_cap; i++) {
    femu_ev_reg_t *r = &hub->regs[i];
    if (r->fd >= 0 && r->member == member) femu_event_hub_del(hub, member, r->fd);
  }
  hub->members[member].active = false;
}

/* Keep the old loop usable until every registration has been copied. */
bool femu_event_loop_attach_hub(femu_event_loop_t *loop, femu_event_hub_t *hub, uint32_t member) {
  if (!hub || member >= hub->member_cap || hub->members[member].active ||
      !loop || !loop->initialized || loop->hub || !loop->migratable) return false;
  hub->members[member] = (femu_ev_member_t){true, FEMU_EV_NONE, FEMU_EV_NONE};
  for (size_t i = 0; i < loop->poll_count; i++) {
    femu_poll_slot_t *s = &loop->poll_slots[i];
    if (!femu_event_hub_add(hub, member, s->fd, s->mask, s->user_data)) {
      femu_event_hub_detach(hub, member);
      return false;
    }
  }
  femu_event_loop_destroy(loop);
  *loop = (femu_event_loop_t){.initialized = true, .backend_fd = -1, .hub = hub, .hub_member = member};
  return true;
}

void femu_event_hub_dispatch(femu_event_hub_t *hub, const femu_io_event_t *raw, size_t n) {
  for (size_t i = 0; i < n; i++) {
    uintptr_t token = (uintptr_t)raw[i].user_data;
#if UINTPTR_MAX < UINT64_MAX
    uint32_t slot = token % EV_SLOT_LIMIT, gen = token / EV_SLOT_LIMIT;
#else
    uint32_t slot = femu_ev_token_slot(token), gen = femu_ev_token_gen(token);
#endif
    /* The wake event carries NULL and cannot match any live generation. */
    if (slot >= hub->reg_cap) continue;
    femu_ev_reg_t *r = &hub->regs[slot];
    if (r->fd < 0 || !femu_ev_reg_matches(r->gen, gen, slot, hub->reg_cap)) continue;
    r->ready |= raw[i].events;
    if (r->in_ready) continue;
    femu_ev_member_t *m = &hub->members[r->member];
    r->prev = m->ready_tail;
    r->next = FEMU_EV_NONE;
    if (m->ready_tail == FEMU_EV_NONE) m->ready_head = slot;
    else hub->regs[m->ready_tail].next = slot;
    m->ready_tail = slot;
    r->in_ready = true;
  }
}

int femu_event_hub_pop_member(femu_event_hub_t *hub, uint32_t member, femu_io_event_t *out, size_t cap) {
  if (member >= hub->member_cap || !hub->members[member].active || !out) return -1;
  femu_ev_member_t *m = &hub->members[member];
  size_t n = 0;
  cap = femu_evl_cap(cap, FEMU_EVENT_LOOP_MAX_EVENTS);
  while (n < cap && m->ready_head != FEMU_EV_NONE) {
    femu_ev_reg_t *r = &hub->regs[m->ready_head];
    out[n++] = (femu_io_event_t){r->fd, r->ready, r->user_data};
    ev_unlink(hub, r);
  }
  return (int)n;
}
