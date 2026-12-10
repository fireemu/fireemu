#include "femu_rtdb_rules_eval.h"
bool femu_rtdb_rules_can_read(const femu_rtdb_rules_t *r, const femu_rtdb_tree_t *t, const femu_rtdb_path_t *p,
                              const femu_rtdb_query_t *q, femu_rtdb_read_kind_t k, const femu_rtdb_requester_t *w) {
  (void)r; (void)t; (void)p; (void)q; (void)k; (void)w; return false; }
bool femu_rtdb_rules_can_write(const femu_rtdb_rules_t *r, const femu_rtdb_tree_t *b, const femu_rtdb_tree_t *a,
                               const femu_rtdb_path_t *p, size_t c, const femu_rtdb_requester_t *w) {
  (void)r; (void)b; (void)a; (void)p; (void)c; (void)w; return false; }
const femu_rtdb_rules_name_t *femu_rtdb_rules_index_on(const femu_rtdb_rules_t *r, const femu_rtdb_path_t *p, size_t *c) { (void)r; (void)p; *c = 0; return NULL; }
size_t femu_rtdb_rules_number_text(double n, char out[32]) { (void)n; out[0] = 0; return 0; }
bool femu_rtdb_rules_java_case(const uint8_t *t, size_t l, bool lo, size_t r, uint8_t **o, size_t *ol) { (void)t; (void)l; (void)lo; (void)r; (void)o; (void)ol; return false; }
bool femu_rtdb_rules_java_int(const uint8_t *t, size_t l, int32_t *o) { (void)t; (void)l; (void)o; return false; }
bool femu_rtdb_rules_charge_fits(uint64_t w, uint64_t a) { (void)w; (void)a; return false; }
uint64_t femu_rtdb_rules_debug_work_high_water(void) { return 0; }
void femu_rtdb_rules_debug_reset_work_high_water(void) {}
void femu_rtdb_rules_eval_debug_fail_at(size_t n) { (void)n; }
