#include "femu_cel_program.h"
#include "femu_ref.h"
#include "femu_thread.h"

typedef struct {
  femu_cel_ruleset_t *rules;
  pthread_mutex_t *start;
  unsigned requests;
  bool allow;
} cel_worker_t;

static void *cel_shared_worker(void *arg) {
  cel_worker_t *worker = arg;
  femu_cel_ruleset_t *rules = worker->rules;
  femu_cel_coverage_t *c = femu_cel_coverage(rules, FEMU_CEL_SERVICE_STORAGE);
  femu_slice_t path[] = {femu_slice_from_cstr("b"), femu_slice_from_cstr("bucket"), femu_slice_from_cstr("o"),
                         femu_slice_from_cstr(worker->allow ? "abc" : "123")};
  femu_cel_eval_req_t req = {.service = FEMU_CEL_SERVICE_STORAGE, .method = FEMU_CEL_METHOD_GET,
                              .path_segs = path, .path_seg_count = 4U, .coverage = c};
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 8192U));
  CHECK(pthread_mutex_lock(worker->start) == 0);
  CHECK(pthread_mutex_unlock(worker->start) == 0);
  CHECK(femu_cel_coverage_init(c, rules));
  for (unsigned i = 0; i < worker->requests; i++) {
    femu_cel_eval_res_t res;
    femu_arena_reset_state(&arena);
    CHECK(femu_cel_evaluate(rules, &req, &arena, &res) == FEMU_CEL_OK);
    CHECK(res.decision == (worker->allow ? FEMU_CEL_DECISION_ALLOW : FEMU_CEL_DECISION_DENY));
    CHECK(c->serial == i + 1U);
    femu_cel_ruleset_t *extra = femu_cel_ruleset_clone_shared(rules);
    CHECK(extra && extra->program == rules->program);
    femu_cel_destroy(extra);
  }
  femu_arena_destroy(&arena);
  return NULL;
}

static FEMU_TEST_NOINLINE void test_cel_shared_program(void) {
  FILE *fp = fopen("verification/pict/cel-shared.tsv", "r");
  char line[128];
  CHECK(fp && fgets(line, sizeof(line), fp));
  unsigned seen = 0;
  while (fgets(line, sizeof(line), fp)) {
    unsigned program, strict, source;
    CHECK(sscanf(line, "%u%u%u", &program, &strict, &source) == 3);
    CHECK(program <= 1 && strict <= 1 && source <= 1);
    unsigned mask = 4 * program + 2 * strict + source;
    CHECK(femu_cel_program_can_share(program, strict, source) == (mask == 7));
    seen |= 1U << mask;
  }
  CHECK(fclose(fp) == 0 && seen == 255U);

  char text[] = "rules_version = '2'; service firebase.storage { match /b/{bucket}/o/{file} { "
                "function valid(s) { return s.matches('[a-z]+'); } allow get: if valid(file); } }";
  femu_cel_ruleset_t *parent = NULL;
  femu_slice_t source = femu_slice_from_cstr(text);
  CHECK(femu_cel_compile_lone(source, true, &parent, NULL, NULL) == FEMU_CEL_OK);
  CHECK(femu_cel_program_matches(parent, source, true));
  CHECK(!femu_cel_program_matches(parent, source, false));
  text[0] = '!';
  CHECK(!femu_cel_program_matches(parent, source, true));
  pthread_mutex_t start = PTHREAD_MUTEX_INITIALIZER;
  pthread_t threads[2];
  cel_worker_t workers[2] = {{.start = &start, .requests = 101U, .allow = true},
                             {.start = &start, .requests = 203U, .allow = false}};
  femu_cel_coverage_t *coverage[2];
  for (size_t i = 0; i < 2; i++) {
    workers[i].rules = femu_cel_ruleset_clone_shared(parent);
    CHECK(workers[i].rules && workers[i].rules->program == parent->program);
    CHECK(femu_cel_get_rules_version(workers[i].rules) == 2U);
    coverage[i] = femu_cel_coverage(workers[i].rules, FEMU_CEL_SERVICE_STORAGE);
    CHECK(coverage[i]->storage_source.ptr[0] == 'r' && coverage[i]->counts == NULL);
  }
  femu_cel_destroy(parent);
  CHECK(coverage[0] != coverage[1] && coverage[0]->positions == coverage[1]->positions);
  CHECK(coverage[0]->storage_source.ptr == coverage[1]->storage_source.ptr);
  bool previous = g_femu_mt_shared;
  g_femu_mt_shared = true;
  CHECK(pthread_mutex_lock(&start) == 0);
  for (size_t i = 0; i < 2; i++) CHECK(femu_thread_spawn(&threads[i], cel_shared_worker, &workers[i]));
  CHECK(pthread_mutex_unlock(&start) == 0);
  for (size_t i = 0; i < 2; i++) CHECK(pthread_join(threads[i], NULL) == 0);
  CHECK(pthread_mutex_destroy(&start) == 0);
  g_femu_mt_shared = previous;
  CHECK(coverage[0]->counts != coverage[1]->counts);
  for (size_t i = 0; i < 2; i++) {
    CHECK(coverage[i]->serial == workers[i].requests && coverage[i]->observations > 0);
    const femu_cel_observation_t *result = coverage[i]->counts[0].values;
    CHECK(result && !result->next && result->count == workers[i].requests);
    CHECK(result->value.kind == FEMU_CEL_VAL_BOOL && result->value.u.bool_v == workers[i].allow);
  }
  femu_cel_coverage_reset(coverage[0]);
  CHECK(coverage[0]->counts == NULL && coverage[0]->observations == 0 && coverage[0]->serial == 0);
  CHECK(coverage[1]->serial == workers[1].requests && coverage[1]->observations > 0);
  CHECK(coverage[0]->positions == coverage[1]->positions && coverage[0]->size == coverage[1]->size);
  femu_cel_destroy(workers[1].rules);
  text[0] = 'r';
  CHECK(femu_slice_eq(coverage[0]->storage_source, source));
  CHECK(femu_cel_coverage_init(coverage[0], workers[0].rules));
  femu_cel_destroy(workers[0].rules);
}
