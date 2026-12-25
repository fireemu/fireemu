#include <assert.h>
#include <stdbool.h>
#include <stdint.h>

#include "FemuStorageAuthSpec.c"
#include "femu_storage_pal.h"

uint64_t nondet_u64(void);
uint32_t nondet_u32(void);
uint8_t nondet_u8(void);
bool nondet_bool(void);

void proof_storage_spill_bounds(void) {
  uint64_t held = nondet_u64();
  uint64_t extra = nondet_u64();
  bool offset_ok = femu_storage_spill_range_ok(held, extra);
  bool budget_ok = femu_storage_spill_budget_admits(held, extra);
  assert(offset_ok == ((__uint128_t)held + (__uint128_t)extra <= INT64_MAX));
  assert(budget_ok == ((__uint128_t)held + (__uint128_t)extra <= 1073741824ULL));
  if (offset_ok) assert(held + extra <= INT64_MAX);
  if (budget_ok) assert(held + extra <= 1073741824ULL);
}

void proof_storage_replay_prefix(void) {
  uint64_t received = nondet_u64();
  uint64_t offset = nondet_u64();
  uint64_t length = nondet_u64();
  __CPROVER_assume(offset <= received);
  uint64_t prefix = femu_storage_replay_prefix(received, offset, length);
  assert(prefix <= length);
  assert(prefix <= received - offset);
  assert(prefix == length || offset + prefix == received);
  assert(length - prefix == 0U || prefix < length);
}

void proof_storage_patch_blank_position(void) {
  uint8_t bytes[4];
  uint32_t len = nondet_u32();
  __CPROVER_assume(len <= sizeof(bytes));
  for (uint32_t i = 0U; i < len; i++) bytes[i] = nondet_u8();

  bool expected = len > 0U;
  uint32_t lines = 1U;
  for (uint32_t i = 0U; i < len; i++) {
    uint8_t ch = bytes[i];
    expected = expected && (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n');
    if (ch == '\n') lines++;
  }
  uint32_t trailing = 0U;
  while (trailing < len && bytes[len - trailing - 1U] != '\n') trailing++;

  uint32_t line, column;
  bool blank = femu_storage_patch_blank_position(bytes, len, &line, &column);
  assert(blank == expected);
  if (blank) {
    assert(line == lines);
    assert(column == trailing);
  } else {
    assert(line == 1U && column == 0U);
  }
}

void proof_storage_auth_and_pal_kernels(void) {
  /* 1. Storage Precondition (`412` vs `304` vs `OK`) across all nondet inputs */
  bool ex = nondet_bool();
  uint64_t cg = nondet_u64(), cm = nondet_u64();
  bool hgm = nondet_bool(), hmm = nondet_bool(), hgnm = nondet_bool(), hmnm = nondet_bool();
  uint64_t gm = nondet_u64(), mm = nondet_u64(), gnm = nondet_u64(), mnm = nondet_u64();
  uint8_t prc = FemuStorageAuthSpec_st_check_precond(ex, cg, cm, hgm, gm, hmm, mm, hgnm, gnm, hmnm, mnm);
  assert(prc <= 2U);
  if (!ex) {
    assert(prc != 2U);
    assert((prc == 0U) == ((!hgm || gm == 0ULL) && !hmm && !hgnm && !hmnm));
  } else if ((hgm && cg != gm) || (hmm && cm != mm)) {
    assert(prc == 1U);
  } else if ((hgnm && cg == gnm) || (hmnm && cm == mnm)) {
    assert(prc == 2U);
  } else {
    assert(prc == 0U);
  }

  /* 2. Resumable `/v0` chunk append & GCS `Content-Range` chunk bounds */
  uint64_t rec = nondet_u64(), off = nondet_u64(), clen = nondet_u64(), maxb = nondet_u64();
  uint64_t nrec = 0ULL;
  uint8_t rrc = FemuStorageAuthSpec_st_resumable_chunk_step(rec, off, clen, maxb, &nrec);
  assert(rrc <= 2U);
  if (rrc == 0U) {
    assert(off == rec && rec <= maxb && clen <= maxb - rec && nrec == rec + clen);
  } else {
    assert(nrec == rec);
  }

  uint64_t so = nondet_u64(), eo = nondet_u64(), bl = nondet_u64(), tot = nondet_u64();
  bool htot = nondet_bool(), is_fin = true;
  uint64_t gnrec = 0ULL;
  uint8_t grc = FemuStorageAuthSpec_st_gcs_range_step(rec, so, eo, bl, htot, tot, maxb, &gnrec, &is_fin);
  assert(grc <= 2U);
  if (grc == 0U) {
    assert(bl > 0ULL && so == rec && eo >= so && eo < UINT64_MAX);
    assert((eo - so) + 1ULL == bl && gnrec == eo + 1ULL && gnrec <= maxb);
    if (htot) {
      assert(gnrec <= tot && tot <= maxb);
    }
    assert(is_fin == (htot && gnrec == tot));
  } else {
    assert(gnrec == rec && !is_fin);
  }

  /* 3. Pagination `maxResults` clamp (`1..=1000`) & OOB single-use transition */
  bool hp = nondet_bool();
  uint64_t pv = nondet_u64();
  uint64_t clamped = FemuStorageAuthSpec_st_clamp_page_max(hp, pv, 1000ULL);
  if (hp && pv == 0ULL) {
    assert(clamped == 0ULL);
  } else if (!hp) {
    assert(clamped == 1000ULL);
  } else {
    assert(clamped >= 1ULL && clamped <= 1000ULL && clamped <= pv);
  }

  uint8_t ost = nondet_u8(), ek = nondet_u8(), ak = nondet_u8();
  bool insp = nondet_bool();
  uint8_t orc = FemuStorageAuthSpec_auth_oob_transition(ost, insp, ek, ak);
  if (ost != 1U || ek != ak) {
    assert(orc == 0U);
  } else {
    assert(orc == (insp ? 1U : 2U));
  }

  /* 4. PAL kernels: multipart boundary length, rules v2 check, `/v0` prefix, metageneration, query window */
  uint64_t blen = nondet_u64();
  assert(femu_storage_boundary_len_valid(blen) == (blen >= 1ULL && blen <= 70ULL));

  uint8_t rv = nondet_u8();
  assert(femu_storage_rules_list_version_ok(rv) == (rv == 2U));

  uint8_t pbuf[4] = {nondet_u8(), nondet_u8(), nondet_u8(), nondet_u8()};
  uint32_t plen = nondet_u32();
  __CPROVER_assume(plen <= 4U);
  bool pval = femu_storage_fb_prefix_valid(pbuf, plen);
  if (plen == 0U) {
    assert(pval);
  } else if (pbuf[0] == '/' || pbuf[plen - 1U] != '/') {
    assert(!pval);
  }

  uint64_t next_mg = 0ULL;
  bool mg_ok = femu_storage_next_metageneration(cm, &next_mg);
  assert(mg_ok == (cm < UINT64_MAX));
  if (mg_ok) assert(next_mg == cm + 1ULL);

  uint64_t qtot = nondet_u64(), qoff = nondet_u64(), qlim = nondet_u64();
  uint64_t qst = 0ULL, qcnt = 0ULL;
  femu_auth_query_slice_window(qtot, qoff, qlim, &qst, &qcnt);
  assert(qst <= qtot && qcnt <= qtot - qst);
}

void proof_storage_first_unfolded_index(void) {
  bool is_prefix[4] = {nondet_bool(), nondet_bool(), nondet_bool(), nondet_bool()};
  size_t len = nondet_u32(), start = nondet_u32();
  __CPROVER_assume(len <= 4U && start <= len);
  size_t next = femu_storage_first_unfolded_index(is_prefix, len, start);
  assert(start <= next && next <= len);
  if (next < len) assert(!is_prefix[next]);
  for (size_t i = start; i < next; i++) assert(is_prefix[i]);
}
