#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#undef memcpy
#undef memmove
#undef memset
#undef snprintf
#undef vsnprintf

#include "femu_functions.h"
#include "femu_fn_task_timeout.h"
#include "FemuFunctionsSpec.c"
#include "femu_functions_pal.h"
#ifdef CBMC_LINK_FUNCTIONS_C
#include "../../native/functions/femu_functions.c"
#endif

uint64_t nondet_u64(void);
uint32_t nondet_u32(void);
uint8_t nondet_u8(void);
bool nondet_bool(void);

/* Decode the shortest UTF-8 spelling and classify its scalar by Unicode White_Space. */
void proof_functions_dotenv_space_width(void) {
  uint8_t a = nondet_u8(), b = nondet_u8(), c = nondet_u8();
  uint32_t scalar = a;
  uint8_t width = 1U;
  if (a >= 128U) {
    scalar = 0U;
    if (b >= 128U && b <= 191U) {
      if (a >= 194U && a <= 223U) {
        scalar = ((uint32_t)(a & 31U) << 6U) | (b & 63U);
        width = 2U;
      } else if (a >= 224U && a <= 239U && c >= 128U && c <= 191U &&
                 (a != 224U || b >= 160U)) {
        scalar = ((uint32_t)(a & 15U) << 12U) | ((uint32_t)(b & 63U) << 6U) | (c & 63U);
        width = 3U;
      }
    }
  }
  bool space = (scalar >= 9U && scalar <= 13U) || scalar == 32U || scalar == 0x85U ||
               scalar == 0xa0U || scalar == 0x1680U || (scalar >= 0x2000U && scalar <= 0x200aU) ||
               scalar == 0x2028U || scalar == 0x2029U || scalar == 0x202fU ||
               scalar == 0x205fU || scalar == 0x3000U;
  assert(femu_fn_dotenv_space_width(a, b, c) == (space ? width : 0U));
}

void proof_functions_outbox_and_pal_kernels(void) {
  const bool strict = nondet_bool(), unset = nondet_bool();
  const uint8_t generation = nondet_u8();
  const bool configured = nondet_bool();
  const bool pacific = femu_fn_schedule_default_pacific(strict, generation, unset, configured);
  assert(pacific == (strict && generation == 1U && unset && !configured));

  /* The console must distinguish implicit UTC from an explicit UTC declaration. */
  const bool declared = nondet_bool();
  const femu_fn_def_t job = {.schedule_tz = "UTC", .has_schedule_tz = declared};
  const char *zone = femu_fn_inventory_schedule_zone(&job);
  if (declared) assert(zone == job.schedule_tz);
  else assert(zone == NULL);

  /* 1. `INV-EVENT-001` Event State Machine: terminal states (`4..=7`) never regress under any action */
  uint8_t st0 = nondet_u8();
  uint32_t att0 = nondet_u32(), max_att = nondet_u32();
  uint8_t act = nondet_u8();
  uint64_t now_ms = nondet_u64(), due_ms = nondet_u64();
  uint64_t ev_ep = nondet_u64(), cur_ep = nondet_u64();
  uint8_t st = st0;
  uint32_t att = att0;

  bool term0 = FemuFunctionsSpec_fn_event_is_terminal(st0);
  assert(term0 == (st0 >= 4U && st0 <= 7U));

  bool ok = FemuFunctionsSpec_fn_event_step(act, max_att, now_ms, due_ms, ev_ep, cur_ep, &st, &att);
  if (st0 >= 4U) {
    assert(!ok && st == st0 && att == att0);
  }
  if (!ok) {
    assert(st == st0 && att == att0);
  } else {
    assert(st <= 7U);
    if (act == 1U) {
      assert(st0 == 1U && att0 < max_att && st == 2U && att == att0 + 1U);
    } else {
      assert(att == att0);
    }
    if (act == 7U) {
      assert(ev_ep < cur_ep && st == 7U);
    }
  }

  /* 2. Retry Backoff Recurrence (`fn_retry_step_ms`) never exceeds `max_ms` and never wraps */
  uint64_t cur_ms = nondet_u64(), max_ms = nondet_u64();
  bool dbl = nondet_bool();
  uint64_t next_ms = FemuFunctionsSpec_fn_retry_step_ms(cur_ms, max_ms, dbl);
  assert(next_ms <= max_ms);
  if (cur_ms >= max_ms) {
    assert(next_ms == max_ms);
  } else if (dbl) {
    if (cur_ms <= max_ms - cur_ms) assert(next_ms == cur_ms + cur_ms);
    else assert(next_ms == max_ms);
  } else {
    if (2000ULL <= max_ms - cur_ms) assert(next_ms == cur_ms + 2000ULL);
    else assert(next_ms == max_ms);
  }

  /* 3. All 17 `HttpsError` HTTP status mappings are valid HTTP codes (`200..=504`) */
  uint8_t cid = nondet_u8();
  uint16_t hst = FemuFunctionsSpec_fn_https_error_http_status(cid);
  assert(hst >= 200U && hst <= 504U);
  if (cid == 0U) assert(hst == 200U);
  if (cid == 1U) assert(hst == 499U);
  if (cid == 8U) assert(hst == 401U);
  if (cid == 13U) assert(hst == 501U);
  if (cid >= 16U) assert(hst == 500U);

  /* 4. `<decimal_byte_len>\n` IPC frame prefix scanner (`16 MiB` cap, `8` digit cap) */
  uint8_t fb = nondet_u8(), fdig = nondet_u8();
  uint32_t flen = nondet_u32();
  uint32_t out_flen = 99U;
  uint8_t out_fdig = 99U;
  uint8_t frc = FemuFunctionsSpec_fn_frame_prefix_step(fb, flen, fdig, &out_flen, &out_fdig);
  assert(frc <= 2U);
  if (frc == 0U) {
    assert(fb >= '0' && fb <= '9' && fdig < 8U && out_flen <= 16777216U && out_fdig == fdig + 1U);
  } else if (frc == 1U) {
    assert(fb == '\n' && fdig >= 1U && fdig <= 8U && flen <= 16777216U && out_flen == flen);
  } else {
    assert(out_flen == 0U && out_fdig == 0U);
  }

  /* 5. Quiescence & PAL Kernels */
  uint32_t qp = nondet_u32(), ql = nondet_u32(), qr = nondet_u32(), qh = nondet_u32(), qw = nondet_u32();
  bool q_all = FemuFunctionsSpec_fn_is_quiescent(true, qp, ql, qr, qh, qw);
  bool q_run = FemuFunctionsSpec_fn_is_quiescent(false, qp, ql, qr, qh, qw);
  if (q_all) assert(q_run && qw == 0U);
  assert(q_run == (qp == 0U && ql == 0U && qr == 0U && qh == 0U));

  uint32_t ar = nondet_u32(), dr = nondet_u32();
  uint64_t ab = nondet_u64(), db = nondet_u64();
  bool adm = femu_fn_outbox_can_admit(ar, dr, ab, db, 0U, false);
  if (adm) {
    assert(ar <= FEMU_FN_MAX_ACTIVE_RECORDS && dr <= FEMU_FN_MAX_ACTIVE_RECORDS &&
           ar + dr <= FEMU_FN_MAX_ACTIVE_RECORDS);
    assert(ab <= FEMU_FN_MAX_ACTIVE_BYTES && db <= FEMU_FN_MAX_ACTIVE_BYTES &&
           ab + db <= FEMU_FN_MAX_ACTIVE_BYTES);
  }

  uint32_t scnt = nondet_u32();
  bool emulti = nondet_bool();
  assert(femu_fn_is_doc_pattern_arity(scnt, emulti) == (scnt >= 1U && (emulti || (scnt % 2U) == 0U)));

  uint8_t kbuf[4] = {nondet_u8(), nondet_u8(), nondet_u8(), nondet_u8()};
  uint32_t klen = nondet_u32();
  __CPROVER_assume(klen <= 4U);
  bool ksh = femu_fn_dotenv_user_key_shaped(kbuf, klen);
  if (klen == 0U) assert(!ksh);
  if (ksh) assert(kbuf[0] == '_' || (kbuf[0] >= 'A' && kbuf[0] <= 'Z'));

  assert(femu_fn_blocking_claims_size_ok(ab) == (ab <= 1000ULL));

  uint32_t rcap = nondet_u32(), rhead = nondet_u32(), roff = nondet_u32();
  __CPROVER_assume(rcap >= 1U && rcap <= 1048576U && rhead < rcap && roff < rcap);
  uint32_t rslot = femu_fn_ring_slot_index(rhead, roff, rcap);
  assert(rslot < rcap);
}

#ifdef CBMC_LINK_FUNCTIONS_C
/* Two-phase atomic Outbox staging (`femu_fn_outbox_tx_t`): bounded scenario proofs, one operation per harness,
 * each starting from a staging state that the harness builds with constant-size heap objects.
 *
 * Why not "call stage_add twice, then abort/commit" in one harness: after the first call returns, CBMC merges
 * its success and OOM paths, so `tx->cap` / `ob->active_cap` become symbolic. The next growth then calls
 * `malloc(ncap * sizeof(record))` with a symbolic size, CBMC models the block as an unbounded array of ~200-byte
 * structs, and propositional reduction does not finish (measured: > 9 min, > 29 GB). `__CPROVER_assume(s1)` does
 * not help because assumptions do not prune symbolic execution.
 *
 * Scope. Everything is compiled with `FEMU_FN_MAX_ACTIVE_RECORDS=2`, `FEMU_FN_TX_INIT_CAP=1`,
 * `FEMU_FN_ACTIVE_INIT_CAP=2`, under `--malloc-may-fail --malloc-fail-null --memory-leak-check`. Each harness
 * checks exactly the listed start state; together they exercise every statement of stage_add / stage_abort /
 * stage_commit / ensure_active_cap at queue sizes 0..2. They are NOT a general induction up to the production
 * limits (65536 records by default, 3+ staged records): the unbounded admission arithmetic is proved separately by the PAL
 * kernel `femu_fn_outbox_can_admit`, and larger queues are covered by the unit / PICT / differential suites.
 *   add_first        : empty tx, empty live queue --stage_add--> count 0 (failed) or 1; live queue untouched; abort
 *   add_grow         : tx{count 1,cap 1} --stage_add--> count 1 (failed, first record intact) or 2 (staging array
 *                      grown, first record preserved); reserves `active_cap >= active_count + tx.count`; abort
 *   add_active_grow  : live queue {count 1,cap 1} + empty tx --stage_add--> live array grown `1 -> 2` with the
 *                      live record preserved, or untouched on OOM
 *   commit           : tx{count 2} + empty live queue with `active_cap 2` --stage_commit--> exact counters / bytes / ids
 *   commit_append    : tx{count 1} + live queue {count 1} --stage_commit--> appended after the live record
 *   cap_boundary     : live count 1 + tx{count 1} at `MAX == 2` --stage_add--> rejected, nothing changes */
static void harness_def(femu_fn_def_t *def) {
  memset(def, 0, sizeof(*def));
  def->name[0] = 'f';
  def->entry_point[0] = 'f';
  def->region[0] = 'u';
  def->generation = 2U;
  def->timeout_ms = 60000U;
  def->retry_policy = femu_fn_retry_policy_disabled();
  def->kind = FEMU_FN_TRIG_FIRESTORE;
}

/* A staged record as `fn_outbox_init_staged_record` leaves it for a 2-byte `{}` payload without params. */
static void harness_record(femu_fn_event_record_t *rec, char event_id) {
  static const femu_fn_event_record_t zero_record;
  *rec = zero_record;
  rec->event_id[0] = event_id;
  rec->function_name[0] = 'f';
  rec->entry_point[0] = 'f';
  rec->trigger_type[0] = 'f';
  rec->state = FEMU_FN_EV_PENDING;
  rec->created_ms = 200ULL;
  rec->next_due_ms = 200ULL;
  char *json = (char *)malloc(3U);
  __CPROVER_assume(json != NULL);
  json[0] = '{';
  json[1] = '}';
  json[2] = '\0';
  rec->event_json = json;
  rec->event_json_len = 2U;
}

/* Live outbox whose active queue already has room for 2 records (the capacity `stage_add` reserves). */
static void harness_outbox_cap2(femu_fn_outbox_t *ob) {
  femu_fn_outbox_init(ob);
  ob->active = (femu_fn_event_record_t *)malloc(2U * sizeof(femu_fn_event_record_t));
  __CPROVER_assume(ob->active != NULL);
  ob->active_cap = 2U;
}

/* 1. First `stage_add` into an empty transaction, for arbitrary prior byte usage (`0 .. 64 MiB`). */
void proof_functions_outbox_stage_add_first(void) {
  femu_fn_def_t def;
  harness_def(&def);

  femu_fn_outbox_t ob;
  femu_fn_outbox_init(&ob);
  uint64_t init_bytes = nondet_u64();
  __CPROVER_assume(init_bytes <= FEMU_FN_MAX_ACTIVE_BYTES);
  ob.active_bytes = init_bytes;

  femu_fn_outbox_tx_t tx;
  femu_fn_outbox_stage_begin(&tx);
  bool ok = femu_fn_outbox_stage_add(&ob, &tx, &def, "f", "a", "{}", 2U, "{}", 2U, 200ULL);

  if (init_bytes > FEMU_FN_MAX_ACTIVE_BYTES - 4ULL) assert(!ok); /* byte budget: 2 + 2 must still fit */
  if (!ok) {
    assert(tx.count == 0U && tx.bytes == 0ULL);
  } else {
    assert(tx.count == 1U && tx.bytes == 4ULL && tx.cap >= 1U && tx.items != NULL);
    assert(ob.active_cap >= ob.active_count + tx.count); /* reservation that makes commit infallible */
    assert(tx.items[0].state == FEMU_FN_EV_PENDING && tx.items[0].attempt == 0U);
    assert(tx.items[0].event_json != NULL && tx.items[0].event_json_len == 2U);
    assert(tx.items[0].event_json[0] == '{' && tx.items[0].event_json[2] == '\0');
    assert(tx.items[0].params_json != NULL && tx.items[0].params_json_len == 2U);
    assert(tx.items[0].function_name[0] == 'f' && tx.items[0].event_id[0] == 'a');
    assert(tx.items[0].created_ms == 200ULL && tx.items[0].generation == 2U);
  }
  /* Staging never touches the live queue, whether it succeeded or ran out of memory at any allocation. */
  assert(ob.active_count == 0U && ob.pending_count == 0U);
  assert(ob.active_bytes == init_bytes && ob.next_seq_id == 1ULL);

  femu_fn_outbox_stage_abort(&tx);
  assert(tx.count == 0U && tx.bytes == 0ULL && tx.cap == 0U && tx.items == NULL);
  assert(ob.active_count == 0U && ob.pending_count == 0U);
  assert(ob.active_bytes == init_bytes && ob.next_seq_id == 1ULL);

  ob.active_bytes = 0ULL;
  femu_fn_outbox_destroy(&ob); /* `--memory-leak-check`: abort + destroy release every allocation */
}

/* 2. Second `stage_add`, which must grow the staging array `1 -> 2` (copy, free old, OOM at any point). */
void proof_functions_outbox_stage_add_grow(void) {
  femu_fn_def_t def;
  harness_def(&def);

  femu_fn_outbox_t ob;
  harness_outbox_cap2(&ob);
  uint64_t init_bytes = nondet_u64();
  __CPROVER_assume(init_bytes <= FEMU_FN_MAX_ACTIVE_BYTES - 2ULL); /* the first staged record was admitted */
  ob.active_bytes = init_bytes;

  femu_fn_outbox_tx_t tx;
  femu_fn_outbox_stage_begin(&tx);
  tx.items = (femu_fn_event_record_t *)malloc(1U * sizeof(femu_fn_event_record_t));
  __CPROVER_assume(tx.items != NULL);
  harness_record(&tx.items[0], 'a');
  tx.count = 1U;
  tx.cap = 1U;
  tx.bytes = 2ULL;
  char *first_json = tx.items[0].event_json;

  bool ok = femu_fn_outbox_stage_add(&ob, &tx, &def, "f", "b", "{}", 2U, NULL, 0U, 200ULL);

  if (init_bytes > FEMU_FN_MAX_ACTIVE_BYTES - 4ULL) assert(!ok);
  /* The already-staged record survives a failed OR successful second add, including the array move. */
  assert(tx.count >= 1U && tx.items != NULL);
  assert(tx.items[0].event_json == first_json && tx.items[0].event_json_len == 2U);
  assert(tx.items[0].event_id[0] == 'a' && tx.items[0].state == FEMU_FN_EV_PENDING);
  if (!ok) {
    assert(tx.count == 1U && tx.bytes == 2ULL);
  } else {
    assert(tx.count == 2U && tx.bytes == 4ULL && tx.cap == 2U);
    assert(ob.active_cap >= ob.active_count + tx.count);
    assert(tx.items[1].event_json != NULL && tx.items[1].event_json != first_json);
    assert(tx.items[1].event_json_len == 2U && tx.items[1].params_json == NULL);
    assert(tx.items[1].event_id[0] == 'b' && tx.items[1].state == FEMU_FN_EV_PENDING);
  }
  assert(ob.active_count == 0U && ob.pending_count == 0U);
  assert(ob.active_bytes == init_bytes && ob.next_seq_id == 1ULL);

  femu_fn_outbox_stage_abort(&tx);
  assert(tx.count == 0U && tx.bytes == 0ULL && tx.cap == 0U && tx.items == NULL);
  assert(ob.active_count == 0U && ob.pending_count == 0U);
  assert(ob.active_bytes == init_bytes && ob.next_seq_id == 1ULL);

  ob.active_bytes = 0ULL;
  femu_fn_outbox_destroy(&ob);
}

/* A broker refusal leaves just the original job, including its payload and accounting. */
void proof_functions_outbox_stage_truncate(void) {
  femu_fn_outbox_tx_t tx;
  femu_fn_outbox_stage_begin(&tx);
  tx.items = (femu_fn_event_record_t *)malloc(2U * sizeof(femu_fn_event_record_t));
  __CPROVER_assume(tx.items != NULL);
  harness_record(&tx.items[0], 'a');
  harness_record(&tx.items[1], 'b');
  uint32_t metadata = nondet_u32();
  __CPROVER_assume(metadata <= FEMU_FN_MAX_ACTIVE_BYTES - 4ULL);
  tx.items[1].retained_metadata_bytes = metadata;
  tx.count = 2U;
  tx.cap = 2U;
  tx.bytes = 4ULL + metadata;
  femu_fn_outbox_stage_truncate(&tx, 1U);
  assert(tx.bytes == 2U && tx.count == 1U && tx.items[0].event_json[0] == '{');
  assert(tx.items[1].event_json == NULL && tx.items[0].event_id[0] == 'a');
  femu_fn_outbox_stage_abort(&tx);
  assert(tx.items == NULL && tx.count == 0U);
}

/* 3. `stage_commit` of 2 staged records: infallible (no allocation for the queue) and exact. */
void proof_functions_outbox_stage_commit(void) {
  femu_fn_outbox_t ob;
  harness_outbox_cap2(&ob);
  uint64_t init_bytes = nondet_u64();
  __CPROVER_assume(init_bytes <= FEMU_FN_MAX_ACTIVE_BYTES - 4ULL); /* both staged records were admitted */
  ob.active_bytes = init_bytes;

  femu_fn_outbox_tx_t tx;
  femu_fn_outbox_stage_begin(&tx);
  tx.items = (femu_fn_event_record_t *)malloc(2U * sizeof(femu_fn_event_record_t));
  __CPROVER_assume(tx.items != NULL);
  harness_record(&tx.items[0], 'a');
  harness_record(&tx.items[1], '\0'); /* no event id: commit derives it from the invocation id */
  tx.count = 2U;
  tx.cap = 2U;
  tx.bytes = 4ULL;
  char *json_a = tx.items[0].event_json;
  char *json_b = tx.items[1].event_json;

  femu_fn_outbox_stage_commit(&ob, &tx);

  assert(tx.count == 0U && tx.bytes == 0ULL && tx.cap == 0U && tx.items == NULL);
  assert(ob.active_count == 2U && ob.pending_count == 2U && ob.active_count <= ob.active_cap);
  assert(ob.active_bytes == init_bytes + 4ULL && ob.active_bytes <= FEMU_FN_MAX_ACTIVE_BYTES);
  assert(ob.next_seq_id == 3ULL);
  assert(ob.active[0].seq_id == 1ULL && ob.active[1].seq_id == 2ULL);
  assert(ob.active[0].epoch == 1ULL && ob.active[1].epoch == 1ULL);
  assert(ob.active[0].event_json == json_a && ob.active[1].event_json == json_b); /* ownership moved */
  assert(ob.active[0].event_id[0] == 'a');
  assert(ob.active[0].invocation_id[0] == 'i' && ob.active[1].invocation_id[6] == '2'); /* "inv-1-2" */
  assert(ob.active[1].event_id[0] == 'i' && ob.active[1].event_id[6] == '2');
  assert(ob.active[0].state == FEMU_FN_EV_PENDING && ob.active[1].state == FEMU_FN_EV_PENDING);

  ob.active_bytes = 0ULL;
  femu_fn_outbox_destroy(&ob);
}

/* 3b. `stage_commit` appends after an existing live record without disturbing it. */
void proof_functions_outbox_stage_commit_append(void) {
  femu_fn_outbox_t ob;
  harness_outbox_cap2(&ob);
  harness_record(&ob.active[0], 's');
  ob.active[0].seq_id = 1ULL;
  ob.active[0].epoch = 1ULL;
  ob.active_count = 1U;
  ob.pending_count = 1U;
  ob.next_seq_id = 2ULL;
  uint64_t init_bytes = nondet_u64();
  __CPROVER_assume(init_bytes >= 2ULL && init_bytes <= FEMU_FN_MAX_ACTIVE_BYTES - 2ULL);
  ob.active_bytes = init_bytes;
  char *live_json = ob.active[0].event_json;

  femu_fn_outbox_tx_t tx;
  femu_fn_outbox_stage_begin(&tx);
  tx.items = (femu_fn_event_record_t *)malloc(1U * sizeof(femu_fn_event_record_t));
  __CPROVER_assume(tx.items != NULL);
  harness_record(&tx.items[0], 'a');
  tx.count = 1U;
  tx.cap = 1U;
  tx.bytes = 2ULL;
  char *staged_json = tx.items[0].event_json;

  femu_fn_outbox_stage_commit(&ob, &tx);

  assert(tx.count == 0U && tx.bytes == 0ULL && tx.cap == 0U && tx.items == NULL);
  assert(ob.active_count == 2U && ob.pending_count == 2U && ob.active_count <= ob.active_cap);
  assert(ob.active_bytes == init_bytes + 2ULL && ob.next_seq_id == 3ULL);
  assert(ob.active[0].seq_id == 1ULL && ob.active[0].event_json == live_json && ob.active[0].event_id[0] == 's');
  assert(ob.active[1].seq_id == 2ULL && ob.active[1].event_json == staged_json && ob.active[1].event_id[0] == 'a');

  ob.active_bytes = 0ULL;
  femu_fn_outbox_destroy(&ob);
}

/* 3c. `stage_add` with a non-empty live queue whose array is full (`count 1, cap 1`): reserving room for the
 *     staged record grows the live array `1 -> 2` and must carry the live record over (or leave it on OOM). */
void proof_functions_outbox_stage_add_active_grow(void) {
  femu_fn_def_t def;
  harness_def(&def);

  femu_fn_outbox_t ob;
  femu_fn_outbox_init(&ob);
  ob.active = (femu_fn_event_record_t *)malloc(1U * sizeof(femu_fn_event_record_t));
  __CPROVER_assume(ob.active != NULL);
  ob.active_cap = 1U;
  harness_record(&ob.active[0], 's');
  ob.active[0].seq_id = 1ULL;
  ob.active[0].epoch = 1ULL;
  ob.active_count = 1U;
  ob.pending_count = 1U;
  ob.active_bytes = 2ULL;
  ob.next_seq_id = 2ULL;
  char *live_json = ob.active[0].event_json;

  femu_fn_outbox_tx_t tx;
  femu_fn_outbox_stage_begin(&tx);
  bool ok = femu_fn_outbox_stage_add(&ob, &tx, &def, "f", "a", "{}", 2U, NULL, 0U, 200ULL);

  if (ok) {
    assert(tx.count == 1U && tx.bytes == 2ULL);
    assert(ob.active_cap >= ob.active_count + tx.count);
  } else {
    assert(tx.count == 0U && tx.bytes == 0ULL);
  }
  /* The live record survives the array move (or the failed attempt), and no live counter changes. */
  assert(ob.active != NULL && ob.active_cap >= 1U);
  assert(ob.active[0].event_json == live_json && ob.active[0].event_json_len == 2U);
  assert(ob.active[0].seq_id == 1ULL && ob.active[0].event_id[0] == 's');
  assert(ob.active_count == 1U && ob.pending_count == 1U);
  assert(ob.active_bytes == 2ULL && ob.next_seq_id == 2ULL);

  femu_fn_outbox_stage_abort(&tx);
  assert(tx.count == 0U && tx.items == NULL);
  femu_fn_outbox_destroy(&ob);
}

/* 4. Record-count boundary at `FEMU_FN_MAX_ACTIVE_RECORDS == 2`: 1 live + 1 staged leaves no room for a third. */
void proof_functions_outbox_stage_cap_boundary(void) {
  femu_fn_def_t def;
  harness_def(&def);

  femu_fn_outbox_t ob;
  harness_outbox_cap2(&ob);
  harness_record(&ob.active[0], 's');
  ob.active[0].seq_id = 1ULL;
  ob.active[0].epoch = 1ULL;
  ob.active_count = 1U;
  ob.pending_count = 1U;
  ob.active_bytes = 2ULL;
  ob.next_seq_id = 2ULL;

  femu_fn_outbox_tx_t tx;
  femu_fn_outbox_stage_begin(&tx);
  tx.items = (femu_fn_event_record_t *)malloc(1U * sizeof(femu_fn_event_record_t));
  __CPROVER_assume(tx.items != NULL);
  harness_record(&tx.items[0], 'a');
  tx.count = 1U;
  tx.cap = 1U;
  tx.bytes = 2ULL;
  femu_fn_event_record_t *items_before = tx.items;

  bool ok = femu_fn_outbox_stage_add(&ob, &tx, &def, "f", "b", "{}", 2U, NULL, 0U, 100ULL);
  assert(!ok); /* 1 + 1 + 1 > 2 */
  assert(tx.count == 1U && tx.bytes == 2ULL && tx.cap == 1U && tx.items == items_before);
  assert(ob.active_count == 1U && ob.pending_count == 1U && ob.active_cap == 2U);
  assert(ob.active_bytes == 2ULL && ob.next_seq_id == 2ULL);

  femu_fn_outbox_stage_abort(&tx);
  assert(tx.count == 0U && tx.items == NULL);
  assert(ob.active_count == 1U && ob.pending_count == 1U);
  assert(ob.active_bytes == 2ULL && ob.next_seq_id == 2ULL);
  femu_fn_outbox_destroy(&ob);
}
#endif

#ifdef CBMC_LINK_FUNCTIONS_C
/* The conversion helpers receive finite JSON numbers, apart from the absent-duration sentinel. */
void proof_functions_task_option_conversions(void) {
  uint8_t sample = nondet_u8();
  __CPROVER_assume(sample < 6U);
  const double durations[] = {-1.0, 0.0, 0.0005, 0.25, 0x1p64, NAN};
  const uint64_t expected_ms[] = {0U, 0U, 1U, 250U, UINT64_MAX, 0U};
  const double counts[] = {-1.0, 0.0, 1.9, 5000.0, 0x1p64, 42.0};
  const uint32_t expected_count[] = {0U, 0U, 1U, 5000U, UINT32_MAX, 42U};
  assert(fn_task_duration_ms(durations[sample]) == expected_ms[sample]);
  assert(fn_task_count(counts[sample]) == expected_count[sample]);
  const double schedule_seconds[] = {-1.0, 0.0, 0.999, 20.5, 0x1p64, 0x1.fffffffffffffp63};
  const uint64_t whole[] = {0U, 0U, 0U, 20U, UINT64_MAX, UINT64_MAX - 2047U};
  assert(fn_schedule_seconds(schedule_seconds[sample]) == whole[sample]);
}
#endif

#ifdef CBMC_LINK_FUNCTIONS_C
void proof_functions_task_rate_refill(void) {
  unsigned int elapsed = nondet_u32();
  __CPROVER_assume(elapsed <= 10U);
  femu_fn_task_rate_t bucket = {.period_nanos = 3U, .budget_nanos = 1U};
  femu_fn_task_rate_refill(&bucket, 2.0, true, elapsed);
  unsigned expected = elapsed > 5U ? 6U : 1U + elapsed;
  assert(bucket.budget_nanos == expected && bucket.last_nanos == elapsed);
  assert(femu_fn_task_rate_ready(&bucket, true) == (expected >= 3U));
  femu_fn_task_rate_take(&bucket, true);
  assert(bucket.budget_nanos == (expected >= 3U ? expected - 3U : expected));
}

static bool task_select_queue_callback(const femu_fn_event_record_t *event, void *context) {
  return event->task_queue_index == *(const uint32_t *)context;
}

void proof_functions_task_lease_selected(void) {
  femu_fn_event_record_t events[2] = {
      {.state = FEMU_FN_EV_PENDING, .retry = {.max_attempts = 1U}, .task_queue_index = 0U},
      {.state = FEMU_FN_EV_PENDING, .retry = {.max_attempts = 1U}, .task_queue_index = 1U},
  };
  uint32_t selected = nondet_u32();
  __CPROVER_assume(selected < 2U);
  events[0].fifo_prev = events[0].fifo_next = 1U;
  femu_fn_outbox_t outbox = {.active_count = 2U, .active = events, .pending_count = 2U};
  femu_fn_event_record_t *leased = femu_fn_outbox_lease_selected(&outbox, 0U, femu_i128_zero(), 0U,
      task_select_queue_callback, &selected);
  assert(leased == &events[selected]);
  assert(events[selected].state == FEMU_FN_EV_RUNNING && events[selected].attempt == 1U);
  assert(events[1U - selected].state == FEMU_FN_EV_PENDING && events[1U - selected].attempt == 0U);
  assert(outbox.running_count == 1U && outbox.pending_count == 1U);
  assert(femu_fn_outbox_lease_selected(&outbox, 0U, femu_i128_zero(), 0U,
      task_select_queue_callback, &selected) == NULL);
}
void proof_functions_task_lease_due(void) {
  int32_t now = (int32_t)nondet_u32();
  int32_t due = (int32_t)nondet_u32();
  femu_fn_event_record_t event = {.state = FEMU_FN_EV_PENDING, .task_has_schedule = true,
                                  .task_schedule = femu_i128_from_i64(due), .retry = {.max_attempts = 1U}};
  femu_fn_outbox_t outbox = {.active_count = 1U, .active = &event, .pending_count = 1U};
  const femu_fn_event_record_t *leased = femu_fn_outbox_lease_and_start_next(&outbox, 0U, femu_i128_from_i64(now));
  assert((leased != NULL) == (now >= due));
  assert(event.state == (now >= due ? FEMU_FN_EV_RUNNING : FEMU_FN_EV_PENDING));
}
#endif

#ifdef CBMC_LINK_FUNCTIONS_C
void proof_functions_task_deadline_ms(void) {
  const uint32_t sample = nondet_u32();
  __CPROVER_assume(sample < 8U);
  const char *const durations[] = {"", "0s", "1s", "+60ss", "1.5s", "-1s", "18446744073709551615s",
                                   "18446744073709551616s"};
  const size_t lengths[] = {0U, 2U, 2U, 5U, 4U, 3U, 21U, 21U};
  const uint64_t expected[] = {60U, 0U, 1U, 60U, 60U, 60U, UINT64_MAX, 60U};
  femu_slice_t duration = femu_slice_from_bytes((const uint8_t *)durations[sample], lengths[sample]);
  assert(femu_fn_task_emulator_deadline_seconds(duration) == expected[sample]);
  assert(femu_fn_task_watchdog_deadline_ms(10U, 2147484U) == 2147494U);
  assert(femu_fn_task_watchdog_deadline_ms(10U, UINT64_MAX) == UINT64_MAX);
  assert(femu_fn_task_watchdog_deadline_ms(UINT64_MAX - 1000U, 1000U) == UINT64_MAX);
}
#endif

#ifdef CBMC_LINK_FUNCTIONS_C
void proof_functions_task_backoff(void) {
  uint32_t min_ms = nondet_u32(), max_ms = nondet_u32();
  uint32_t doubling = nondet_u32(), failed = nondet_u32();
  __CPROVER_assume(min_ms < 128U && max_ms < 1024U && doubling <= 6U && failed <= 6U);
  femu_fn_retry_policy_t policy = {.min_backoff_ms = min_ms, .max_backoff_ms = max_ms, .max_doublings = doubling};
  uint64_t unit = min_ms;
  for (uint32_t i = 0U; i < doubling && i < failed; i++) unit *= 2U;
  uint64_t expected = unit;
  for (uint32_t i = doubling; i < failed; i++) expected += unit;
  if (expected > max_ms) expected = max_ms;
  assert(fn_task_backoff_ms(&policy, failed) == expected);
  policy = (femu_fn_retry_policy_t){.min_backoff_ms = UINT64_MAX - 1U, .max_backoff_ms = UINT64_MAX,
                                   .max_doublings = UINT32_MAX};
  assert(fn_task_backoff_ms(&policy, UINT32_MAX) == UINT64_MAX);
}
#endif

#ifdef CBMC_LINK_FUNCTIONS_C
void proof_functions_task_pending_retry_expires(void) {
  femu_fn_event_record_t event = {.state = FEMU_FN_EV_PENDING, .attempt = 1U, .task_dispatch = true,
                                  .task_attempt_limit = 1U, .task_retry_expiry_ms = 4500U,
                                  .retry = {.max_attempts = 3U}};
  femu_fn_event_record_t history = {0};
  femu_fn_outbox_t outbox = {.active_count = 1U, .active = &event, .pending_count = 1U, .history = &history};
  const femu_fn_event_record_t *leased = femu_fn_outbox_lease_and_start_next_at(
      &outbox, 10000U, femu_i128_zero(), 4501U);
  assert(leased == NULL);
  assert(outbox.active_count == 0U && outbox.pending_count == 0U);
  assert(history.state == FEMU_FN_EV_CANCELLED && history.attempt == 1U);
}
#endif

#ifdef CBMC_LINK_FUNCTIONS_C
void proof_functions_task_retry_ignores_initial_schedule(void) {
  int32_t now = (int32_t)nondet_u32();
  int32_t due = (int32_t)nondet_u32();
  __CPROVER_assume(now < due);
  femu_fn_event_record_t event = {.state = FEMU_FN_EV_PENDING, .attempt = 1U, .task_dispatch = true,
                                  .task_has_schedule = true, .task_schedule = femu_i128_from_i64(due),
                                  .task_attempt_limit = 3U, .retry = {.max_attempts = 3U}};
  femu_fn_outbox_t outbox = {.active_count = 1U, .active = &event, .pending_count = 1U};
  const femu_fn_event_record_t *leased = femu_fn_outbox_lease_and_start_next_at(
      &outbox, 0U, femu_i128_from_i64(now), 42U);
  assert(leased == &event && event.attempt == 2U && event.state == FEMU_FN_EV_RUNNING);
}
#endif

#ifdef CBMC_LINK_FUNCTIONS_C
void proof_functions_task_strict_fields(void) {
  uint32_t choice = nondet_u32();
  __CPROVER_assume(choice < 8U);
  const char *const durations[] = {"15s", "15.5s", "-0.1s", "1800.000000001s", "15.s", "+15s", "1000000000000s", "0s"};
  const size_t lengths[] = {3U, 5U, 5U, 15U, 4U, 4U, 14U, 2U};
  const int64_t sec[] = {15, 15, -1, 1800, 0, 0, 0, 0};
  const uint32_t nanos[] = {0U, 500000000U, 100000000U, 1U, 0U, 0U, 0U, 0U};
  int64_t whole = 0;
  uint32_t frac = 0U;
  bool valid = femu_fn_task_strict_duration(femu_slice_from_bytes((const uint8_t *)durations[choice], lengths[choice]),
                                             &whole, &frac);
  assert(valid == (choice < 4U || choice == 7U));
  if (valid) assert(whole == sec[choice] && frac == nanos[choice]);
  uint64_t id = femu_fn_task_strict_id(nondet_u64(), nondet_u64());
  assert(id >= UINT64_C(1000000000000000000) && id < UINT64_C(9000000000000000000));
}
#endif

#ifdef CBMC_LINK_FUNCTIONS_C
static void observe_task_name_retirement(void *context, const femu_fn_event_record_t *record) {
  uint32_t *calls = context;
  assert(*calls == 0U);
  (*calls)++;
  assert(record->task_finished_ms == 150U && record->task_extended_id != NULL);
  assert(strcmp(record->region, "us-central1") == 0);
}

void proof_functions_task_long_name_transfer(void) {
  const char text[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-task";
  char *name = (char *)malloc(sizeof(text));
  if (name == NULL) return;
  memcpy(name, text, sizeof(text));
  femu_fn_event_record_t event = {.state = FEMU_FN_EV_RUNNING, .attempt = 1U, .seq_id = 1U,
                                  .task_dispatch = true, .region = "us-central1", .task_extended_id = name,
                                  .retry = {.max_attempts = 1U}};
  femu_fn_event_record_t history = {0};
  uint32_t calls = 0U;
  femu_fn_outbox_t outbox = {.active_count = 1U, .active = &event, .running_count = 1U,
                             .active_bytes = sizeof(text), .history = &history,
                             .task_name_retired = observe_task_name_retirement, .task_name_context = &calls};
  assert(femu_fn_outbox_complete_at(&outbox, 1U, true, NULL, 100U, 150U, 0U));
  assert(calls == 1U);
  assert(outbox.active_count == 0U && outbox.active_bytes == 0U && event.task_extended_id == NULL);
  assert(history.task_finished_ms == 150U && history.task_extended_id == name);
  assert(strcmp(history.task_extended_id, text) == 0);
  assert(strcmp(history.region, "us-central1") == 0);
  free(history.task_extended_id);
}
#endif

#ifdef CBMC_LINK_FUNCTIONS_C
void proof_functions_task_cancel_pending(void) {
  const uint32_t selected = nondet_u32();
  __CPROVER_assume(selected < 2U);
  const bool pending = selected == 0U;
  femu_fn_event_record_t event = {.state = pending ? FEMU_FN_EV_PENDING : FEMU_FN_EV_RUNNING,
                                  .attempt = selected, .seq_id = 1U, .task_dispatch = true,
                                  .retry = {.max_attempts = 1U}};
  femu_fn_event_record_t history = {0};
  femu_fn_outbox_t outbox = {.active_count = 1U, .active = &event, .pending_count = pending, .running_count = !pending,
                             .history = &history};
  bool removed = femu_fn_outbox_cancel_pending_task(&outbox, event.seq_id, 100U, 150U, true);
  assert(removed == pending);
  if (removed) {
    assert(outbox.active_count == 0U && outbox.pending_count == 0U && history.state == FEMU_FN_EV_CANCELLED);
    assert(history.attempt == 0U && history.task_name_released);
  } else {
    assert(outbox.active_count == 1U && outbox.running_count == 1U && event.state == FEMU_FN_EV_RUNNING);
  }
}
#endif

#ifdef CBMC_LINK_FUNCTIONS_C
void proof_functions_task_stat_buckets(void) {
  femu_fn_task_stat_bucket_t buckets[FEMU_TASK_STAT_BUCKETS] = {0};
  femu_fn_task_stat_window_t window = {.buckets = buckets};
  const uint64_t duration = 10U;
  assert(FEMU_TASK_STAT_BUCKETS == 4U);
  assert(femu_fn_task_stat_record(&window, (femu_u128_t){.lo = 1U}, duration));
  assert(femu_fn_task_stat_record(&window, (femu_u128_t){.lo = 1U}, duration));
  assert(window.count == 1U && femu_fn_task_stat_count(&window, (femu_u128_t){.lo = 1U}, duration) == 2U);
  for (uint64_t stamp = 2U; stamp <= 5U; stamp++) {
    assert(femu_fn_task_stat_record(&window, (femu_u128_t){.lo = stamp}, duration));
  }
  assert(window.count == 4U && femu_fn_task_stat_count(&window, (femu_u128_t){.lo = 5U}, duration) == 4U);
  assert(femu_fn_task_stat_count(&window, (femu_u128_t){.lo = 12U}, duration) == 3U);
  assert(femu_fn_task_stat_count(&window, (femu_u128_t){.hi = 1U}, duration) == 0U);
}
#endif

#ifdef CBMC_LINK_FUNCTIONS_C
void proof_functions_dotenv_skip(void) {
  char text[3] = {(char)nondet_u8(), (char)nondet_u8(), (char)nondet_u8()};
  size_t end = nondet_u8();
  size_t start = nondet_u8();
  __CPROVER_assume(start <= end && end <= sizeof(text));
  size_t stop = fn_skip_dotenv_space(text, start, end);
  assert(start <= stop && stop <= end);
  assert(stop == end || !fn_dotenv_space_at(text + stop, end - stop));
  if (start < end) {
    size_t width = fn_dotenv_space_at(text + start, end - start);
    assert(width ? stop >= start + width : stop == start);
  }
}
#endif
