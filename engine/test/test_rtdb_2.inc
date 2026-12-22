/* Realtime Database unit 2: nodes, the tree, set, update, priorities and pruning.
   test/test_main.c includes this file after test_rtdb_1.inc; each suite here is listed in FEMU_TEST_SUITES_RTDB_2 and
   in test/suites/101-rtdb-2.suite. Most cases are lines of the script of native/rtdb/femu_rtdb_script.h. */

#include "femu_rtdb_script.h"
#include "femu_rtdb_tree.h"

#define FEMU_TEST_SUITES_RTDB_2(X)        \
  X(test_rtdb_2_lean_node_json_shape)     \
  X(test_rtdb_2_lean_path_merge)          \
  X(test_rtdb_2_tree_reference_cases)     \
  X(test_rtdb_2_key_encoding)             \
  X(test_rtdb_2_scope_and_snapshots)      \
  X(test_rtdb_2_oom_atomicity)            \
  X(test_rtdb_2_limits)                   \
  X(test_rtdb_2_json_helpers)             \
  X(test_rtdb_2_golden_scripts)           \
  X(test_rtdb_2_mutation_boundaries)

/* --- Helpers --- */

typedef struct {
  femu_rtdb_script_t script;
  femu_rtdb_script_out_t out;
} rt2_t;

static void rt2_open(rt2_t *t) {
  memset(t, 0, sizeof(*t));
  CHECK(femu_rtdb_script_init(&t->script));
}

static void rt2_close(rt2_t *t) {
  femu_rtdb_script_destroy(&t->script);
  free(t->out.text);
}

/* Runs one script line and returns its answer (valid until the next line). */
static const char *rt2_run(rt2_t *t, const char *line) {
  char *copy = (char *)malloc(strlen(line) + 1U);
  CHECK(copy != NULL);
  strcpy(copy, line);
  t->out.len = 0U;
  femu_rtdb_script_puts(&t->out, "");
  femu_rtdb_script_line(&t->script, copy, &t->out);
  free(copy);
  CHECK(!t->out.failed && t->out.text != NULL);
  return t->out.text;
}

static void rt2_expect(rt2_t *t, const char *line, const char *want) {
  const char *got = rt2_run(t, line);
  if (strcmp(got, want) != 0) {
    fprintf(stderr, "rtdb-2 script: %.300s\n  want: %.600s\n  got:  %.600s\n", line, want, got);
    CHECK(!"script answer");
  }
}

/* Runs lines given as pairs of a line and its answer. */
static void rt2_expect_all(const char *const cases[][2], size_t count) {
  rt2_t t;
  rt2_open(&t);
  for (size_t i = 0U; i < count; i++) {
    rt2_expect(&t, cases[i][0], cases[i][1]);
  }
  rt2_close(&t);
}

#define RT2_COUNT(a) (sizeof(a) / sizeof((a)[0]))

/* --- O1: lean-rtdb-node-json-shape.corpus --- */

static const char *rt2_shape_children(const char *shape, bool array) {
  static const char *const names[] = {"dense", "sparse", "threshold", "empty", "nulls", "noncanonical", "huge",
                                      "forbidden"};
  static const char *const members[] = {
    "\"0\":1,\"2\":2", "\"0\":1,\"5\":2", "\"0\":1,\"4\":2", "", "\"0\":null,\"1\":2,\"2\":null",
    "\"0\":1,\"01\":2,\"\\xd9\\xa1\":3,\"-1\":4",
    "\"18446744073709551615\":1,\"18446744073709551616\":2", "\"0\":1,\"invalid.key\":null"};
  static const char *const items[] = {"1,2", "1,2", "1,2", "", "null,2,null", "1,2,3,4", "1,2", "1,null"};
  for (size_t i = 0U; i < RT2_COUNT(names); i++) {
    if (strcmp(shape, names[i]) == 0) return array ? items[i] : members[i];
  }
  CHECK(!"unknown shape");
  return "";
}

/* The value of one corpus row, as the reference's replay builds it (rtdb_node_json_shape_lean_corpus.rs:37-75). */
static void rt2_shape_input(const char *container, const char *shape, const char *priority, char *out, size_t cap) {
  char fields[256];
  if (strcmp(container, "array") == 0) {
    snprintf(out, cap, "[%s]", rt2_shape_children(shape, true));
    return;
  }
  if (strcmp(container, "object") == 0) {
    snprintf(fields, sizeof(fields), "%s", rt2_shape_children(shape, false));
  } else if (strcmp(container, "wrapper") == 0) {
    const char *wrapped = strcmp(shape, "empty") == 0 ? "null" : (strcmp(shape, "sparse") == 0 ? "[1]" : "1");
    snprintf(fields, sizeof(fields), "\".value\":%s%s", wrapped,
             strcmp(shape, "forbidden") == 0 ? ",\"sibling\":null" : "");
  } else {
    CHECK(strcmp(container, "server") == 0);
    snprintf(fields, sizeof(fields), "\".sv\":\"timestamp\",\"invalid.key\":null");
  }
  const char *p = "";
  if (strcmp(priority, "number") == 0) p = "\".priority\":2";
  if (strcmp(priority, "string") == 0) p = "\".priority\":\"label\"";
  if (strcmp(priority, "invalid") == 0) p = "\".priority\":true";
  snprintf(out, cap, "{%s%s%s}", fields, fields[0] != '\0' && p[0] != '\0' ? "," : "", p);
}

/* A value in the corpus's notation: `i1`, `d2`, `slabel`, `[..]`, `{key=value,..}`. */
static void rt2_shape_render(const femu_rtdb_json_t *json, char *out, size_t cap) {
  size_t at = strlen(out);
  switch (json->kind) {
    case FEMU_RTDB_JSON_NULL: snprintf(out + at, cap - at, "null"); break;
    case FEMU_RTDB_JSON_NUMBER:
      if (json->number.is_double) {
        snprintf(out + at, cap - at, "d%g", json->number.d);
      } else {
        snprintf(out + at, cap - at, "i%lld", (long long)json->number.i);
      }
      break;
    case FEMU_RTDB_JSON_STRING: snprintf(out + at, cap - at, "s%.*s", (int)json->text_len, (const char *)json->text); break;
    case FEMU_RTDB_JSON_ARRAY:
    case FEMU_RTDB_JSON_OBJECT: {
      bool object = json->kind == FEMU_RTDB_JSON_OBJECT;
      snprintf(out + at, cap - at, object ? "{" : "[");
      for (size_t i = 0U; i < json->count; i++) {
        at = strlen(out);
        if (object) {
          snprintf(out + at, cap - at, "%s%.*s=", i > 0U ? "," : "", (int)json->members[i].key_len,
                   (const char *)json->members[i].key);
          rt2_shape_render(json->members[i].value, out, cap);
        } else {
          snprintf(out + at, cap - at, "%s", i > 0U ? "," : "");
          rt2_shape_render(json->items[i], out, cap);
        }
      }
      at = strlen(out);
      snprintf(out + at, cap - at, object ? "}" : "]");
      break;
    }
    default: CHECK(!"unexpected boolean"); break;
  }
}

static FEMU_TEST_NOINLINE void test_rtdb_2_lean_node_json_shape(void) {
  FILE *fp = rt1_open_corpus("lean-rtdb-node-json-shape.corpus");
  char line[512];
  char *cols[8];
  size_t rows = 0U;
  femu_rtdb_limits_t limits = femu_rtdb_limits_production();
  femu_rtdb_path_t root;
  femu_rtdb_path_root(&root);
  CHECK(fgets(line, sizeof(line), fp) != NULL && line[0] == '#');
  while (fgets(line, sizeof(line), fp) != NULL) {
    char input[512], observed[512];
    femu_arena_t arena;
    femu_rtdb_tree_t node;
    CHECK(split_tsv_cols(line, cols, 8U) == 5U);
    rows++;
    rt2_shape_input(cols[0], cols[1], cols[2], input, sizeof(input));
    CHECK(femu_arena_init(&arena, 4096U) && femu_rtdb_tree_init(&node, &limits));
    const femu_rtdb_json_t *value = femu_rtdb_script_json(&arena, input);
    CHECK(value != NULL);
    femu_rtdb_err_t err = femu_rtdb_node_from_json(value, &root, &limits, &node);
    observed[0] = '\0';
    if (err == FEMU_RTDB_ERR_INVALID_SERVER_VALUE) {
      strcpy(observed, "!server");
    } else if (err == FEMU_RTDB_ERR_INVALID_PRIORITY) {
      strcpy(observed, "!priority");
    } else if (err == FEMU_RTDB_ERR_INVALID_DATA) {
      strcpy(observed, "!data");
    } else if (err == FEMU_RTDB_ERR_INVALID_KEY) {
      strcpy(observed, "!key");
    } else if (femu_rtdb_tree_is_empty(&node)) {
      CHECK(err == FEMU_RTDB_OK);
      strcpy(observed, "absent");
    } else {
      const femu_rtdb_json_t *rendered = NULL;
      CHECK(err == FEMU_RTDB_OK);
      CHECK(femu_rtdb_tree_get_json(&node, &root,
                                    strcmp(cols[3], "export") == 0 ? FEMU_RTDB_FORMAT_EXPORT : FEMU_RTDB_FORMAT_PLAIN,
                                    &arena, &rendered) == FEMU_RTDB_OK);
      rt2_shape_render(rendered, observed, sizeof(observed));
    }
    if (strcmp(observed, cols[4]) != 0) {
      fprintf(stderr, "node-json-shape %s %s %s %s: want %s got %s\n", cols[0], cols[1], cols[2], cols[3], cols[4],
              observed);
      CHECK(!"node-json-shape row");
    }
    femu_rtdb_tree_destroy(&node);
    femu_arena_destroy(&arena);
  }
  fclose(fp);
  CHECK(rows == 256U);
}

/* --- O2: lean-rtdb-path-merge.corpus, with the tree after the update --- */

static const char *rt2_merge_op(const char *kind, int value, char *buf, size_t cap) {
  if (strcmp(kind, "set") == 0) {
    snprintf(buf, cap, "%d", value);
  } else if (strcmp(kind, "delete") == 0) {
    snprintf(buf, cap, "null");
  } else if (strcmp(kind, "increment") == 0) {
    snprintf(buf, cap, "{\".sv\":{\"increment\":%d}}", value);
  } else {
    CHECK(strcmp(kind, "badValue") == 0);
    snprintf(buf, cap, "{\".sv\":\"invalid\"}");
  }
  return buf;
}

/* The root holding `items` (the corpus's `leaf:8`, `branch:a=4,b=7` or `absent`) beside `untouched`. */
static void rt2_merge_root(const char *items, char *out, size_t cap) {
  if (strncmp(items, "leaf:", 5U) == 0) {
    snprintf(out, cap, "{\"items\":%s,\"untouched\":99}", items + 5);
  } else if (strncmp(items, "branch:", 7U) == 0) {
    size_t at = (size_t)snprintf(out, cap, "{\"items\":{");
    for (const char *p = items + 7; *p != '\0';) {
      const char *eq = strchr(p, '=');
      const char *end = strchr(p, ',');
      CHECK(eq != NULL);
      if (end == NULL) end = p + strlen(p);
      at += (size_t)snprintf(out + at, cap - at, "%s\"%.*s\":%.*s", p == items + 7 ? "" : ",", (int)(eq - p), p,
                             (int)(end - eq - 1), eq + 1);
      p = *end == ',' ? end + 1 : end;
    }
    snprintf(out + at, cap - at, "},\"untouched\":99}");
  } else {
    CHECK(strcmp(items, "absent") == 0);
    snprintf(out, cap, "{\"untouched\":99}");
  }
}

static FEMU_TEST_NOINLINE void test_rtdb_2_lean_path_merge(void) {
  static const char *const pair_names[] = {"siblings", "alias", "parent", "reverse", "invalid", "readonly"};
  static const char *const pairs[][2] = {{"items/a", "items/b"}, {"items/a", "/items//a/"}, {"items", "items/a"},
                                         {"items/a", "items"},   {"items/a", "items/b.d"},  {"items/a", ".info/x"}};
  static const char *const statuses[][2] = {{"ok", "Ok"},
                                            {"overlapping", "OverlappingUpdate"},
                                            {"invalidKey", "InvalidKey"},
                                            {"readOnly", "ReadOnlyPath"},
                                            {"invalidValue", "InvalidServerValue"}};
  FILE *fp = rt1_open_corpus("lean-rtdb-path-merge.corpus");
  char line[512];
  char *cols[8];
  size_t rows = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    char before[256], after[256], script[512], first[64], second[64];
    rt2_t t;
    CHECK(split_tsv_cols(line, cols, 8U) == 6U);
    rows++;
    const char *initial = strcmp(cols[0], "branch") == 0 ? "branch:a=4,b=7"
                                                          : (strcmp(cols[0], "scalar") == 0 ? "leaf:8" : "absent");
    CHECK(strcmp(cols[0], "branch") == 0 || strcmp(cols[0], "scalar") == 0 || strcmp(cols[0], "empty") == 0);
    size_t pair = RT2_COUNT(pair_names);
    const char *status = NULL;
    for (size_t i = 0U; i < RT2_COUNT(pair_names); i++) {
      if (strcmp(cols[1], pair_names[i]) == 0) pair = i;
    }
    for (size_t i = 0U; i < RT2_COUNT(statuses); i++) {
      if (strcmp(cols[4], statuses[i][0]) == 0) status = statuses[i][1];
    }
    CHECK(pair < RT2_COUNT(pair_names) && status != NULL);
    rt2_merge_root(initial, before, sizeof(before));
    rt2_merge_root(cols[5], after, sizeof(after));
    rt2_open(&t);
    rt2_expect(&t, "T\t15", "ok");
    snprintf(script, sizeof(script), "W\tp:/\t%s", before);
    CHECK(strncmp(rt2_run(&t, script), "Ok\t", 3U) == 0);
    snprintf(script, sizeof(script), "U\tp:/\t%s\t%s\t%s\t%s", pairs[pair][0],
             rt2_merge_op(cols[2], 2, first, sizeof(first)), pairs[pair][1],
             rt2_merge_op(cols[3], 3, second, sizeof(second)));
    rt2_expect(&t, script, status);
    rt2_expect(&t, "G\tp:/\te", after);
    /* A refusal changes nothing. */
    if (strcmp(status, "Ok") != 0) rt2_expect(&t, "G\tp:/\te", before);
    rt2_close(&t);
  }
  fclose(fp);
  CHECK(rows == 216U);
}

/* --- O3: the reference's tests/tree.rs --- */

#define RT2_D2 "D4000000000000000"
#define RT2_D9 "D4022000000000000"

static FEMU_TEST_NOINLINE void test_rtdb_2_tree_reference_cases(void) {
  static const char *const cases[][2] = {
    /* set_and_get_round_trip_and_absent_reads_null, null_deletes_and_empty_parents_are_pruned */
    {"W\tp:/a/b\t1", "Ok\t1"},
    {"G\tp:/\tp", "{\"a\":{\"b\":1}}"},
    {"G\tp:/a/c\tp", "null"},
    {"I\tp:/a", "children\tnull"},
    {"I\tp:/a/b", "leaf\t1\tnull"},
    {"W\tp:/a/b\tnull", "Ok\tnull"},
    {"G\tp:/\te", "null"},
    {"I\tp:/a", "-"},
    /* null_children_and_empty_objects_store_nothing */
    {"W\tp:/\t{\"a\":{\"b\":null},\"c\":{},\"d\":[]}", "Ok\tnull"},
    {"G\tp:/\te", "null"},
    /* plain_reads_render_dense_index_keys_as_arrays, exports_keep_index_keys_as_objects */
    {"W\tp:/\t{\"l\":[\"a\",\"b\"],\"s\":{\"0\":\"a\",\"5\":\"b\"},\"t\":{\"0\":1,\"4\":2},\"m\":{\"0\":1,\"2\":2},"
     "\"n\":{\"01\":1},\"g\":[null,7]}",
     "Ok\t{\"g\":{\"1\":7},\"l\":{\"0\":\"a\",\"1\":\"b\"},\"m\":{\"0\":1,\"2\":2},\"n\":{\"01\":1},"
     "\"s\":{\"0\":\"a\",\"5\":\"b\"},\"t\":{\"0\":1,\"4\":2}}"},
    {"G\tp:/l\tp", "[\"a\",\"b\"]"},
    {"G\tp:/s\tp", "{\"0\":\"a\",\"5\":\"b\"}"},
    {"G\tp:/t\tp", "{\"0\":1,\"4\":2}"},
    {"G\tp:/m\tp", "[1,null,2]"},
    {"G\tp:/n\tp", "{\"01\":1}"},
    {"G\tp:/g\tp", "[null,7]"},
    {"G\tp:/l\te", "{\"0\":\"a\",\"1\":\"b\"}"},
    {"H\tp:/", "{\"g\":true,\"l\":true,\"m\":true,\"n\":true,\"s\":true,\"t\":true}"},
    {"H\tp:/l/0", "\"a\""},
    {"H\tp:/zz", "null"},
    /* writing_below_a_leaf_replaces_the_leaf, deleting_below_a_leaf_changes_nothing */
    {"N", "ok"},
    {"W\tp:/a\t\"x\"", "Ok\t\"x\""},
    {"W\tp:/a/b/c\tnull", "Ok\tnull"},
    {"G\tp:/\te", "{\"a\":\"x\"}"},
    {"W\tp:/a/b\t1", "Ok\t1"},
    {"G\tp:/\te", "{\"a\":{\"b\":1}}"},
    /* priorities_are_written_with_dot_priority_and_dot_value, setting_dot_priority_changes_only_an_existing_node */
    {"N", "ok"},
    {"T\t100", "ok"},
    {"W\tp:/a\t{\".value\":1,\".priority\":2}", "Ok\t{\".priority\":" RT2_D2 ",\".value\":1}"},
    {"G\tp:/a\tp", "1"},
    {"G\tp:/a/.priority\tp", RT2_D2},
    {"G\tp:/zz/.priority\te", "null"},
    {"W\tp:/a/.priority\t5", "Ok\tnull"},
    {"G\tp:/a\te", "{\".priority\":5,\".value\":1}"},
    {"W\tp:/a/.priority\t\"s\"", "Ok\tnull"},
    {"I\tp:/a", "leaf\t1\t\"s\""},
    {"W\tp:/zz/.priority\t1", "PriorityOnAbsentNode"},
    {"W\tp:/a/.priority\ttrue", "InvalidPriority"},
    {"W\tp:/a/.priority\t{\"x\":1}", "InvalidPriority"},
    {"W\tp:/a/.priority\t[1]", "InvalidPriority"},
    {"W\tp:/a/.priority\t{\".sv\":\"timestamp\",\".priority\":1}", "InvalidPriority"},
    {"W\tp:/a/.priority\t{\".sv\":\"nope\"}", "InvalidServerValue"},
    /* a_priority_placeholder_resolves_against_the_stored_priority */
    {"W\tp:/a/.priority\t{\".sv\":{\"increment\":3}}", "Ok\tnull"},
    {"G\tp:/a/.priority\tp", "3"},
    {"W\tp:/a/.priority\t7", "Ok\tnull"},
    {"W\tp:/a/.priority\t{\".sv\":{\"increment\":3}}", "Ok\tnull"},
    {"G\tp:/a/.priority\tp", "10"},
    {"W\tp:/a/.priority\t{\".sv\":\"timestamp\"}", "Ok\tnull"},
    {"G\tp:/a/.priority\tp", "100"},
    {"W\tp:/a/.priority\tnull", "Ok\tnull"},
    {"G\tp:/a\te", "1"},
    /* overwriting_a_value_drops_its_priority_but_child_writes_keep_it */
    {"N", "ok"},
    {"W\tp:/\t{\"a\":{\"x\":1,\".priority\":2}}", "Ok\t{\"a\":{\".priority\":" RT2_D2 ",\"x\":1}}"},
    {"I\tp:/a", "children\t" RT2_D2},
    {"W\tp:/a/y\t2", "Ok\t2"},
    {"G\tp:/a\te", "{\".priority\":" RT2_D2 ",\"x\":1,\"y\":2}"},
    {"W\tp:/a\t{\"z\":1}", "Ok\t{\"z\":1}"},
    {"G\tp:/a\te", "{\"z\":1}"},
    /* a_priority_disappears_with_the_last_child */
    {"W\tp:/\t{\"a\":{\"x\":1,\".priority\":2}}", "Ok\t{\"a\":{\".priority\":" RT2_D2 ",\"x\":1}}"},
    {"W\tp:/a/x\tnull", "Ok\tnull"},
    {"G\tp:/\te", "null"},
    {"B\tp:/", "0"},
    {"W\tp:/a/x\t1", "Ok\t1"},
    {"G\tp:/a\te", "{\"x\":1}"},
    /* a_leaf_keeps_its_priority_when_a_child_replaces_it */
    {"W\tp:/\t{\"a\":{\".value\":1,\".priority\":9}}", "Ok\t{\"a\":{\".priority\":" RT2_D9 ",\".value\":1}}"},
    {"W\tp:/a/b\t1", "Ok\t1"},
    {"G\tp:/a\te", "{\".priority\":" RT2_D9 ",\"b\":1}"},
    /* a priority on a node with children can be cleared and set */
    {"W\tp:/a/.priority\tnull", "Ok\tnull"},
    {"G\tp:/a\te", "{\"b\":1}"},
    {"W\tp:/a/.priority\t4", "Ok\tnull"},
    {"G\tp:/a\te", "{\".priority\":4,\"b\":1}"},
    /* invalid_priorities_and_value_shapes_are_refused, a_priority_on_an_empty_value_is_refused, info_is_read_only */
    {"W\tp:/x\t{\"a\":1,\".priority\":true}", "InvalidPriority"},
    {"W\tp:/x\t{\"a\":1,\".priority\":{\"x\":1}}", "InvalidPriority"},
    {"W\tp:/x\t{\".value\":1,\"a\":2}", "InvalidData"},
    {"W\tp:/x\t{\"a.b\":1}", "InvalidKey"},
    {"W\tp:/x\t{\".value\":{\"a\":1}}", "InvalidData"},
    {"W\tp:/x\t{\".value\":[1]}", "InvalidData"},
    {"W\tp:/x\t{\".priority\":1}", "InvalidData"},
    {"W\tp:/x\t{\".value\":null,\".priority\":1}", "InvalidData"},
    {"W\tp:/x\t{\"a\":null,\".priority\":1}", "InvalidData"},
    {"W\tp:/x\t{\".value\":null}", "Ok\tnull"},
    {"W\tp:/.info/x\t1", "ReadOnlyPath"},
    {"W\tp:/.info\tnull", "ReadOnlyPath"},
    {"G\tp:/a\te", "{\".priority\":4,\"b\":1}"},
    /* server values */
    {"N", "ok"},
    {"T\t1000", "ok"},
    {"W\tp:/t\t{\".sv\":\"timestamp\"}", "Ok\t1000"},
    {"W\tp:/n\t{\".sv\":{\"increment\":2}}", "Ok\t2"},
    {"W\tp:/n\t{\".sv\":{\"increment\":2}}", "Ok\t4"},
    {"W\tp:/n\t{\".sv\":{\"increment\":D3ff8000000000000}}", "Ok\tD4016000000000000"},
    {"W\tp:/o\t{\"c\":{\".sv\":{\"increment\":1}},\"l\":[{\".sv\":{\"increment\":5}}]}", "Ok\t{\"c\":1,\"l\":{\"0\":5}}"},
    {"W\tp:/o\t{\"c\":{\".sv\":{\"increment\":1}},\"l\":[{\".sv\":{\"increment\":5}}]}", "Ok\t{\"c\":2,\"l\":{\"0\":10}}"},
    {"W\tp:/q\t{\".sv\":\"bogus\"}", "InvalidServerValue"},
    {"W\tp:/q\t{\".sv\":\"timestamp\",\"x\":1}", "InvalidServerValue"},
    {"W\tp:/q\t{\".sv\":{\"increment\":\"x\"}}", "InvalidServerValue"},
    {"W\tp:/q\t{\".sv\":{\"increment\":1,\"more\":2}}", "InvalidServerValue"},
    {"W\tp:/q\t{\"deep\":[{\"x\":{\".sv\":1}}]}", "InvalidServerValue"},
    {"W\tp:/q\t{\".sv\":\"timestamp\",\".priority\":{\".sv\":\"bad\"}}", "InvalidServerValue"},
    {"W\tp:/s\t\"text\"", "Ok\t\"text\""},
    {"W\tp:/s\t{\".sv\":{\"increment\":3}}", "Ok\t3"},
    /* increment_in_a_prioritized_value_uses_the_stored_number */
    {"W\tp:/pv\t{\".value\":5,\".priority\":1}", "Ok\t{\".priority\":D3ff0000000000000,\".value\":5}"},
    {"W\tp:/pv\t{\".value\":{\".sv\":{\"increment\":2}},\".priority\":{\".sv\":{\"increment\":1}}}",
     "Ok\t{\".priority\":" RT2_D2 ",\".value\":7}"},
    {"W\tp:/sp\t{\".sv\":\"timestamp\",\".priority\":3}", "Ok\t{\".priority\":D4008000000000000,\".value\":1000}"},
    {"W\tp:/sp\t{\".sv\":\"timestamp\",\".priority\":null}", "Ok\t1000"},
    {"W\tp:/sp\t{\".sv\":\"timestamp\",\".priority\":true}", "InvalidPriority"},
    {"W\tp:/sp\t{\".sv\":\"timestamp\",\".priority\":{\".sv\":\"timestamp\",\".priority\":1}}", "InvalidPriority"},
    {"W\tp:/sp\t{\".value\":{\".sv\":\"timestamp\",\".priority\":1}}", "InvalidData"},
    {"M\t{\"a\":[1,{\"b\":{\".sv\":\"timestamp\"}}]}", "1"},
    {"M\t{\"a\":[1,{\"b\":{\"sv\":\"timestamp\"}}],\".value\":2}", "0"},
    {"M\t3", "0"},
    {"F\tp:/\t{\".value\":{\".sv\":\"timestamp\"}}", "InvalidData"},
    {"F\tp:/\t{\"a\":1,\".priority\":{\".sv\":\"timestamp\"}}", "InvalidPriority"},
    {"F\tp:/\t{\"a\":[true,null,D3ff8000000000000],\".priority\":\"p\"}",
     "Ok\t{\"a\":[true,null,D3ff8000000000000]}\t{\".priority\":\"p\",\"a\":{\"0\":true,\"2\":D3ff8000000000000}}"},
    /* multipath updates */
    {"N", "ok"},
    {"W\tp:/\t{\"a\":1,\"b\":{\"c\":2}}", "Ok\t{\"a\":1,\"b\":{\"c\":2}}"},
    {"U\tp:/\ta\t5\tb/d\t6", "Ok"},
    {"G\tp:/\te", "{\"a\":5,\"b\":{\"c\":2,\"d\":6}}"},
    {"U\tp:/b\tc\tnull\td\tnull", "Ok"},
    {"G\tp:/\te", "{\"a\":5}"},
    {"U\tp:/\ta\t1\ta/b\t2", "OverlappingUpdate"},
    {"U\tp:/\ta\t1\t/a/\t2", "OverlappingUpdate"},
    {"U\tp:/\ta\t1\tb\t{\".sv\":\"x\"}", "InvalidServerValue"},
    {"U\tp:/\tb\t1\ta.b\t2", "InvalidKey"},
    {"U\tp:/\tb\t1\t.info/x\t2", "ReadOnlyPath"},
    {"G\tp:/\te", "{\"a\":5}"},
    /* update_priorities_need_a_node_that_exists_before_the_update, update_can_set_a_priority */
    {"U\tp:/\tx/.priority\t1", "PriorityOnAbsentNode"},
    {"U\tp:/\tx\t1\tx/.priority\t1", "OverlappingUpdate"},
    {"U\tp:/\tx/y\t1\tx/.priority\t1", "PriorityOnAbsentNode"},
    {"U\tp:/\ta/.priority\t3", "Ok"},
    {"G\tp:/a\te", "{\".priority\":3,\".value\":5}"},
    {"U\tp:/", "Ok"},
    /* the priority goes after the values: the child replaces the leaf first, and a node the update empties keeps none */
    {"U\tp:/\ta/.priority\t8\ta/k\t1", "Ok"},
    {"G\tp:/a\te", "{\".priority\":8,\"k\":1}"},
    {"U\tp:/\ta/.priority\t9\ta/k\tnull", "Ok"},
    {"G\tp:/\te", "null"},
    /* update_server_values_resolve_against_the_tree_before_the_update */
    {"W\tp:/\t{\"n\":1,\"m\":10}", "Ok\t{\"m\":10,\"n\":1}"},
    {"U\tp:/\tn\t{\".sv\":{\"increment\":1}}\tm\t{\".sv\":{\"increment\":1}}", "Ok"},
    {"G\tp:/\te", "{\"m\":11,\"n\":2}"},
    /* rewriting_an_equal_value_keeps_the_stored_form */
    {"N", "ok"},
    {"W\tp:/\t{\"a\":1,\"o\":{\"x\":1}}", "Ok\t{\"a\":1,\"o\":{\"x\":1}}"},
    {"W\tp:/a\tD3ff0000000000000", "Ok\tD3ff0000000000000"},
    {"G\tp:/a\tp", "1"},
    {"W\tp:/a\tD8000000000000000", "Ok\tD8000000000000000"},
    {"W\tp:/a\t0", "Ok\t0"},
    {"G\tp:/a\tp", "D8000000000000000"},
    {"U\tp:/\to\t{\"x\":D3ff0000000000000}", "Ok"},
    {"G\tp:/o\te", "{\"x\":1}"},
    {"W\tp:/o\t{\"x\":D3ff0000000000000,\"y\":2}", "Ok\t{\"x\":D3ff0000000000000,\"y\":2}"},
    {"G\tp:/o\te", "{\"x\":D3ff0000000000000,\"y\":2}"},
    {"O\t{\"a\":D0000000000000000,\"o\":{\"x\":1,\"y\":D4000000000000000}}", "Ok"},
    {"G\tp:/\te", "{\"a\":D8000000000000000,\"o\":{\"x\":D3ff0000000000000,\"y\":2}}"},
    {"O\t{\"a\":true}", "Ok"},
    {"G\tp:/\te", "{\"a\":true}"},
    {"O\tnull", "Ok"},
    {"G\tp:/\te", "null"},
    /* the_retained_bytes_count_nodes_keys_strings_and_priorities, trees_report_their_limits_and_node_depth */
    {"B\tp:/", "0"},
    {"W\tp:/\ttrue", "Ok\ttrue"},
    {"B\tp:/", "56"},
    {"W\tp:/\t\"xyz\"", "Ok\t\"xyz\""},
    {"B\tp:/", "59"},
    {"W\tp:/\t{\"ab\":\"xyz\"}", "Ok\t{\"ab\":\"xyz\"}"},
    {"B\tp:/", "141"},
    {"B\tp:/ab", "59"},
    {"W\tp:/\t{\"ab\":{\".value\":1,\".priority\":\"pp\"}}", "Ok\t{\"ab\":{\".priority\":\"pp\",\".value\":1}}"},
    {"B\tp:/", "140"},
    {"W\tp:/\t{\"a\":{\"b\":{\"c\":1}},\"d\":2}", "Ok\t{\"a\":{\"b\":{\"c\":1}},\"d\":2}"},
    {"Z\tp:/", "3"},
    {"Z\tp:/a", "2"},
    {"Z\tp:/d", "0"},
    {"Z\tp:/zz", "0"},
    {"K\tp:/", "[\"a\",\"d\"]\t2"},
    {"K\tp:/d", "[]\t0"},
    /* a_set_below_a_priority_key_is_an_invalid_path; a built path with an invalid key is refused here */
    {"W\tk:a/.priority/x\t{\"y\":1}", "InvalidPath"},
    {"W\tk:.priority/x\t{\"y\":1}", "InvalidPath"},
    {"W\tk:a.b\t1", "InvalidKey"},
    {"W\tk:a/b$/.priority\t1", "InvalidKey"},
    {"G\tk:a.b\te", "null"},
    {"K\tk:a.b", "[]\t0"},
    {"G\tp:/\te", "{\"a\":{\"b\":{\"c\":1}},\"d\":2}"},
    /* the_push_path_check_reads_server_values_and_special_members_at_their_place (short limits) */
    {"N\t32\t3\t100", "ok"},
    {"L\t0\t0\t{\"abc\":1}", "1"},
    {"L\t0\t0\t{\"abcd\":1}", "0"},
    {"L\t0\t0\t{\"a\":{\"b\":1}}", "1"},
    {"L\t0\t0\t{\"a\":{\"bc\":1}}", "0"},
    {"L\t1\t3\tnull", "1"},
    {"L\t1\t4\tnull", "1"},
    {"L\t1\t4\t1", "0"},
    {"L\t1\t3\t{}", "1"},
    {"L\t1\t3\t{\".sv\":\"timestamp\"}", "1"},
    {"L\t1\t3\t{\".priority\":1,\".value\":2}", "1"},
    {"L\t1\t3\t{\"x\":null}", "0"},
    {"L\t1\t3\t[null]", "0"},
    {"L\t1\t1\t[1]", "1"},
    {"L\t1\t1\t[1,2,3,4,5,6,7,8,9,10,11]", "0"},
    {"L\t1\t0\t[1,2,3,4,5,6,7,8,9,10,11]", "1"},
    {"W\tp:/abc\t\"v\"", "Ok\t\"v\""},
    {"W\tp:/ab\t{\"c\":1}", "PathTooLong"},
    {"W\tp:/a\t[1]", "Ok\t{\"0\":1}"},
  };
  rt2_expect_all(cases, RT2_COUNT(cases));
}

/* --- O4: the key encoding --- */

static int rt2_sign(int x) { return x < 0 ? -1 : (x > 0 ? 1 : 0); }

static FEMU_TEST_NOINLINE void test_rtdb_2_key_encoding(void) {
  /* The encoded segments of every pair of the key-order corpus compare as the keys do. */
  FILE *fp = rt1_open_corpus("lean-rtdb-key-order.corpus");
  static char line[8192];
  static uint8_t a[2048], b[2048], ea[2056], eb[2056], back[2056];
  char *cols[8];
  size_t compared = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    if (split_tsv_cols(line, cols, 8U) != 5U || strcmp(cols[0], "compare") != 0) continue;
    size_t al = rt1_corpus_text(cols[1], a, sizeof(a));
    size_t bl = rt1_corpus_text(cols[2], b, sizeof(b));
    if (al == 0U || bl == 0U || memchr(a, 0, al) != NULL || memchr(b, 0, bl) != NULL) continue;
    size_t el = femu_rtdb_tree_encode_key(a, al, ea);
    size_t fl = femu_rtdb_tree_encode_key(b, bl, eb);
    int order = memcmp(ea, eb, el < fl ? el : fl);
    if (order == 0) order = el < fl ? -1 : (el > fl ? 1 : 0);
    CHECK(rt2_sign(order) == rt1_order(cols[3]));
    size_t back_len = 0U;
    CHECK(femu_rtdb_tree_decode_key(ea, el, back, &back_len) == el && back_len == al && memcmp(back, a, al) == 0);
    compared++;
  }
  fclose(fp);
  CHECK(compared > 500U);

  /* Segment shapes: an integer key carries its value, biased, and its length; text keeps its length. */
  uint8_t seg[64], key[64];
  size_t key_len = 0U;
  CHECK(femu_rtdb_tree_encode_key((const uint8_t *)"-1", 2U, seg) == 10U);
  CHECK(memcmp(seg, "\x01\x7f\xff\xff\xff\x00\x02-1\x00", 10U) == 0);
  CHECK(femu_rtdb_tree_encode_key((const uint8_t *)"2147483647", 10U, seg) == 18U);
  CHECK(memcmp(seg, "\x01\xff\xff\xff\xff\x00\x0a", 7U) == 0 && seg[17] == 0U);
  CHECK(femu_rtdb_tree_encode_key((const uint8_t *)"-2147483648", 11U, seg) == 19U);
  CHECK(memcmp(seg, "\x01\x00\x00\x00\x00\x00\x0b", 7U) == 0);
  CHECK(femu_rtdb_tree_encode_key((const uint8_t *)"2147483648", 10U, seg) == 12U && seg[0] == 2U);
  CHECK(femu_rtdb_tree_encode_key((const uint8_t *)"a\xf0\x9f\x98\x80\xee\x80\x80\xef\xbf\xbf", 11U, seg) == 13U);
  CHECK(memcmp(seg, "\x02" "a\xee\x9f\x98\x80\xf3\x80\x80\xf4\xbf\xbf\x00", 13U) == 0);
  CHECK(femu_rtdb_tree_decode_key(seg, 13U, key, &key_len) == 13U && key_len == 11U);
  CHECK(memcmp(key, "a\xf0\x9f\x98\x80\xee\x80\x80\xef\xbf\xbf", 11U) == 0);
  /* The lead byte map is a bijection that moves only EE..F4. */
  for (unsigned v = 0U; v < 256U; v++) {
    uint8_t e = femu_rtdb_tree_lead_encode((uint8_t)v);
    CHECK(femu_rtdb_tree_lead_decode(e) == v);
    CHECK((v >= 0xEEU && v <= 0xF4U) ? (e != v && e >= 0xEEU && e <= 0xF4U) : e == v);
  }
  CHECK(femu_rtdb_tree_lead_encode(0xF0U) == 0xEEU && femu_rtdb_tree_lead_encode(0xF4U) == 0xF2U);
  CHECK(femu_rtdb_tree_lead_encode(0xEEU) == 0xF3U && femu_rtdb_tree_lead_encode(0xEFU) == 0xF4U);
  CHECK(femu_rtdb_tree_int_bias(0) == 0x80000000U && femu_rtdb_tree_int_bias(-1) == 0x7FFFFFFFU);
  CHECK(femu_rtdb_tree_int_bias(INT32_MIN) == 0U && femu_rtdb_tree_int_bias(INT32_MAX) == 0xFFFFFFFFU);
  CHECK(femu_rtdb_tree_key_bound(0U, 0U) == 1U && femu_rtdb_tree_key_bound(768U, 385U) == FEMU_RTDB_TREE_KEY_CAP - 7U);
  /* Segments that are not whole are refused. */
  CHECK(femu_rtdb_tree_decode_key((const uint8_t *)"\x02" "a", 2U, key, &key_len) == 0U);
  CHECK(femu_rtdb_tree_decode_key((const uint8_t *)"\x02" "ab", 3U, key, &key_len) == 0U);
  CHECK(femu_rtdb_tree_decode_key((const uint8_t *)"\x02\x00\x00", 3U, key, &key_len) == 0U);
  CHECK(femu_rtdb_tree_decode_key((const uint8_t *)"\x03" "a\x00", 3U, key, &key_len) == 0U);
  CHECK(femu_rtdb_tree_decode_key((const uint8_t *)"\x02" "a\x00", 3U, key, &key_len) == 3U && key_len == 1U);
  CHECK(femu_rtdb_tree_decode_key((const uint8_t *)"\x01\x80\x00\x00\x00\x00\x01" "0", 8U, key, &key_len) == 0U);
  CHECK(femu_rtdb_tree_decode_key((const uint8_t *)"\x01\x80\x00\x00\x00\x00\x01" "0\x00", 9U, key, &key_len) == 9U);
  CHECK(key_len == 1U && key[0] == '0');
  CHECK(femu_rtdb_tree_decode_key((const uint8_t *)"\x01\x80\x00\x00\x00\x00\x02" "0\x00", 9U, key, &key_len) == 0U);
  CHECK(femu_rtdb_tree_decode_key((const uint8_t *)"\x01\x80\x00\x00\x00\x00\x00\x00\x00", 9U, key, &key_len) == 0U);
  CHECK(femu_rtdb_tree_decode_key((const uint8_t *)"\x01\x80\x00\x00\x00\x00\x01" "0x", 9U, key, &key_len) == 0U);

  /* Children come back in the key order whatever the order of the writes, and a child's descendants do not show
     up among its siblings. */
  static const char *const cases[][2] = {
    {"W\tp:/\t{\"b\":1,\"10\":{\"z\":1,\"a\":{\"q\":2}},\"9\":1,\"-1\":1,\"00\":1,\"0\":1,\"-0\":1,\"a\":{\"x\":1},"
     "\"ab\":1,\"a b\":1,\"\\xf0\\x9f\\x98\\x80\":1,\"\\xee\\x80\\x80\":1,\"\\xed\\x9f\\xbf\":1,\"2147483648\":1,"
     "\"2147483647\":1,\"-2147483648\":1,\"-2147483649\":1}",
     "Ok\t{\"-0\":1,\"-1\":1,\"-2147483648\":1,\"-2147483649\":1,\"0\":1,\"00\":1,\"10\":{\"a\":{\"q\":2},\"z\":1},"
     "\"2147483647\":1,\"2147483648\":1,\"9\":1,\"a\":{\"x\":1},\"a b\":1,\"ab\":1,\"b\":1,\"\\xed\\x9f\\xbf\":1,"
     "\"\\xee\\x80\\x80\":1,\"\\xf0\\x9f\\x98\\x80\":1}"},
    {"K\tp:/",
     "[\"-2147483648\",\"-1\",\"0\",\"-0\",\"00\",\"9\",\"10\",\"2147483647\",\"-2147483649\",\"2147483648\",\"a\","
     "\"a b\",\"ab\",\"b\",\"\\xed\\x9f\\xbf\",\"\\xf0\\x9f\\x98\\x80\",\"\\xee\\x80\\x80\"]\t17"},
    {"K\tp:/10", "[\"a\",\"z\"]\t2"},
    {"K\tp:/a", "[\"x\"]\t1"},
    {"K\tp:/a/x", "[]\t0"},
    {"K\tp:/nope", "[]\t0"},
    {"W\tp:/a\tnull", "Ok\tnull"},
    {"W\tp:/10/a\tnull", "Ok\tnull"},
    {"K\tp:/10", "[\"z\"]\t1"},
    {"G\tp:/a b\tp", "1"},
    {"G\tp:/ab\tp", "1"},
    {"G\tp:/a\tp", "null"},
  };
  rt2_expect_all(cases, RT2_COUNT(cases));
}

/* --- O5: the before-state of a write, and TestWorld snapshots --- */

static FEMU_TEST_NOINLINE void test_rtdb_2_scope_and_snapshots(void) {
  /* scope_snapshot.rs: every fixture, scope and value; the saved tree reads as the original and restores it. */
  static const char *const fixtures[] = {
    "null",
    "{\".value\":\"ancestor\",\".priority\":\"root-priority\"}",
    "{\"a\":{\".value\":\"leaf\",\".priority\":2},\".priority\":1}",
    "{\"a\":{\"x\":{\".value\":D8000000000000000,\".priority\":3},\".priority\":2},\".priority\":1}",
    "{\"a\":{\"x\":1,\"y\":\"sibling\",\".priority\":2},\"b\":\"unrelated\",\".priority\":1}",
  };
  static const char *const scopes[] = {"/", "/a", "/a/x", "/a/x/deep", "/a/.priority", "/z/deep"};
  static const char *const values[] = {"null", "4", "{\"nested\":true}"};
  static const char *const references[] = {"/", "/a", "/a/x", "/a/x/deep", "/a/y", "/b", "/z"};
  char line[256], original[RT2_COUNT(references)][256], whole[256];
  for (size_t f = 0U; f < RT2_COUNT(fixtures); f++) {
    for (size_t s = 0U; s < RT2_COUNT(scopes); s++) {
      for (size_t v = 0U; v < RT2_COUNT(values); v++) {
        rt2_t t;
        rt2_open(&t);
        snprintf(line, sizeof(line), "W\tp:/\t%s", fixtures[f]);
        CHECK(strncmp(rt2_run(&t, line), "Ok\t", 3U) == 0);
        for (size_t r = 0U; r < RT2_COUNT(references); r++) {
          snprintf(line, sizeof(line), "G\tp:%s\te", references[r]);
          snprintf(original[r], sizeof(original[r]), "%s", rt2_run(&t, line));
        }
        rt2_expect(&t, "S", "ok");
        snprintf(line, sizeof(line), "W\tp:%s\t%s", scopes[s], values[v]);
        snprintf(whole, sizeof(whole), "%s", rt2_run(&t, line));
        for (size_t r = 0U; r < RT2_COUNT(references); r++) {
          snprintf(line, sizeof(line), "V\tp:%s\te", references[r]);
          rt2_expect(&t, line, original[r]);
        }
        /* The write went through unless it was refused: the scope reads what was written. */
        if (strncmp(whole, "Ok\t", 3U) == 0 && s < 4U) {
          snprintf(line, sizeof(line), "G\tp:%s\te", scopes[s]);
          rt2_expect(&t, line, whole + 3);
        }
        rt2_expect(&t, "R", "ok");
        for (size_t r = 0U; r < RT2_COUNT(references); r++) {
          snprintf(line, sizeof(line), "G\tp:%s\te", references[r]);
          rt2_expect(&t, line, original[r]);
        }
        rt2_expect(&t, "R", "?");
        rt2_close(&t);
      }
    }
  }
  /* TestWorld: named checkpoints, the baseline and the reset; a saved tree outlives the reset of the live one. */
  static const char *const cases[][2] = {
    {"W\tp:/\t{\"a\":{\"x\":1,\".priority\":2},\"b\":\"keep\"}", "Ok\t{\"a\":{\".priority\":" RT2_D2 ",\"x\":1},\"b\":\"keep\"}"},
    {"X\tc\tone", "0"},
    {"W\tp:/a/x\tnull", "Ok\tnull"},
    {"U\tp:/\tb\t\"changed\"\tc/d\t3", "Ok"},
    {"X\tc\ttwo", "0"},
    {"S", "ok"},
    {"W\tp:/\tnull", "Ok\tnull"},
    {"G\tp:/\te", "null"},
    {"X\tr\tone", "0"},
    {"G\tp:/\te", "{\"a\":{\".priority\":" RT2_D2 ",\"x\":1},\"b\":\"keep\"}"},
    {"X\tr\ttwo", "0"},
    {"G\tp:/\te", "{\"b\":\"changed\",\"c\":{\"d\":3}}"},
    {"X\tr\tmissing", "4"},
    {"X\tc\tbad name", "3"},
    {"X\td\tone", "0"},
    {"X\tr\tone", "4"},
    /* The reset returns to the empty baseline; after a rebaseline it returns to that state. */
    {"Q\ts", "0"},
    {"G\tp:/\te", "null"},
    {"V\tp:/\te", "{\"b\":\"changed\",\"c\":{\"d\":3}}"},
    {"R", "ok"},
    {"G\tp:/\te", "{\"b\":\"changed\",\"c\":{\"d\":3}}"},
    {"Q\tb", "0"},
    {"W\tp:/c/d\t4", "Ok\t4"},
    {"W\tp:/e\ttrue", "Ok\ttrue"},
    {"Q\ts", "0"},
    {"G\tp:/\te", "{\"b\":\"changed\",\"c\":{\"d\":3}}"},
    /* A failed update leaves the checkpointed and the live tree alike. */
    {"X\tc\tthree", "0"},
    {"U\tp:/\tb\tnull\tc/d\t{\".sv\":\"no\"}", "InvalidServerValue"},
    {"G\tp:/\te", "{\"b\":\"changed\",\"c\":{\"d\":3}}"},
  };
  rt2_expect_all(cases, RT2_COUNT(cases));
  CHECK(femu_btree_debug_live_nodes() == 0U && femu_btree_debug_live_kvs() == 0U);
}

/* --- O6: a write that runs out of memory changes nothing --- */

static FEMU_TEST_NOINLINE void test_rtdb_2_oom_atomicity(void) {
  static const char *const setup =
    "W\tp:/\t{\"a\":{\".value\":\"leaf\",\".priority\":7},\"b\":{\"c\":1,\"d\":{\"e\":2},\".priority\":\"p\"},"
    "\"n\":5,\"big\":\"" "0123456789012345678901234567890123456789012345678901234567890123456789"
    "0123456789012345678901234567890123456789012345678901234567890123456789" "\"}";
  static const char *const writes[] = {
    "W\tp:/a/below/leaf\t{\"x\":1,\"y\":[1,2,3]}",
    "W\tp:/b\tnull",
    "W\tp:/b/d/e\tnull",
    "W\tp:/b\t{\"q\":{\".value\":1,\".priority\":2},\"r\":\"s\"}",
    "W\tp:/\t{\"fresh\":true}",
    "W\tp:/n\t{\".sv\":{\"increment\":2}}",
    "W\tp:/big/.priority\t\"prio\"",
    "W\tp:/b/.priority\tnull",
    "W\tp:/b/d/.priority\t3",
    "C\tp:/b\tpushed\t{\"v\":1}",
    "U\tp:/\ta/k\t1\tb/c\tnull\tb/d\tnull\tn/.priority\t9\tbig\t\"small\"",
    "U\tp:/b\tc/.priority\t1\td/e\t{\".sv\":\"timestamp\"}\tnew/deep/er\t[1,2]",
    "O\t{\"other\":{\"tree\":1}}",
  };
  for (size_t w = 0U; w < RT2_COUNT(writes); w++) {
    char before[1024], bytes[32], answer[1024];
    size_t steps = 0U;
    rt2_t t;
    rt2_open(&t);
    CHECK(strncmp(rt2_run(&t, setup), "Ok\t", 3U) == 0);
    snprintf(before, sizeof(before), "%s", rt2_run(&t, "G\tp:/\te"));
    snprintf(bytes, sizeof(bytes), "%s", rt2_run(&t, "B\tp:/"));
    /* The number of allocating steps of the write, on a copy. */
    rt2_expect(&t, "S", "ok");
    femu_rtdb_tree_debug_fail_at(0U);
    snprintf(answer, sizeof(answer), "%s", rt2_run(&t, writes[w]));
    steps = femu_rtdb_tree_debug_steps();
    CHECK(strncmp(answer, "Ok", 2U) == 0 && steps >= 2U);
    rt2_expect(&t, "R", "ok");
    for (size_t fail = 1U; fail <= steps; fail++) {
      size_t nodes = femu_btree_debug_live_nodes();
      size_t kvs = femu_btree_debug_live_kvs();
      femu_rtdb_tree_debug_fail_at(fail);
      const char *got = rt2_run(&t, writes[w]);
      femu_rtdb_tree_debug_fail_at(0U);
      if (strcmp(got, "OutOfMemory") != 0) {
        fprintf(stderr, "oom: %s failing step %zu of %zu answered %s\n", writes[w], fail, steps, got);
        CHECK(!"a failed step must answer OutOfMemory");
      }
      rt2_expect(&t, "G\tp:/\te", before);
      rt2_expect(&t, "B\tp:/", bytes);
      CHECK(femu_btree_debug_live_nodes() == nodes && femu_btree_debug_live_kvs() == kvs);
    }
    /* Past the last step the write goes through. */
    femu_rtdb_tree_debug_fail_at(steps + 1U);
    rt2_expect(&t, writes[w], answer);
    femu_rtdb_tree_debug_fail_at(0U);
    rt2_close(&t);
  }
  CHECK(femu_btree_debug_live_nodes() == 0U && femu_btree_debug_live_kvs() == 0U);
}

/* --- O7: limits, allowed and refused --- */

/* Appends `count` copies of `unit` to `out`. */
static size_t rt2_repeat(char *out, size_t at, const char *unit, size_t count) {
  size_t n = strlen(unit);
  for (size_t i = 0U; i < count; i++) {
    memcpy(out + at, unit, n);
    at += n;
  }
  out[at] = '\0';
  return at;
}

static FEMU_TEST_NOINLINE void test_rtdb_2_limits(void) {
  static char line[70000], want[70000];
  rt2_t t;
  rt2_open(&t);
  /* Depth: 32 keys hold a value, 33 do not, and a delete is held to the limit too. */
  size_t at = (size_t)snprintf(line, sizeof(line), "W\tp:");
  at = rt2_repeat(line, at, "/k", 32U);
  snprintf(line + at, sizeof(line) - at, "\t1");
  rt2_expect(&t, line, "Ok\t1");
  rt2_expect(&t, "Z\tp:/", "32");
  snprintf(line + at, sizeof(line) - at, "\t{\"deeper\":1}");
  rt2_expect(&t, line, "PathTooDeep");
  snprintf(line + at, sizeof(line) - at, "\t{\"deeper\":null}");
  rt2_expect(&t, line, "PathTooDeep");
  snprintf(line + at, sizeof(line) - at, "\t[null]");
  rt2_expect(&t, line, "PathTooDeep");
  snprintf(line + at, sizeof(line) - at, "/k\t1");
  rt2_expect(&t, line, "PathTooDeep");
  snprintf(line + at, sizeof(line) - at, "/k\tnull");
  rt2_expect(&t, line, "PathTooDeep");
  snprintf(line + at, sizeof(line) - at, "/.priority\t1");
  rt2_expect(&t, line, "Ok\tnull");
  /* Nested data counts from the write's location: 31 levels below the root key fit, 32 do not. */
  at = (size_t)snprintf(line, sizeof(line), "W\tp:/n\t");
  at = rt2_repeat(line, at, "{\"k\":", 31U);
  at = rt2_repeat(line, at, "1", 1U);
  rt2_repeat(line, at, "}", 31U);
  CHECK(strncmp(rt2_run(&t, line), "Ok\t{", 4U) == 0);
  rt2_expect(&t, "Z\tp:/n", "31");
  at = (size_t)snprintf(line, sizeof(line), "W\tp:/n\t");
  at = rt2_repeat(line, at, "[", 32U);
  at = rt2_repeat(line, at, "1", 1U);
  rt2_repeat(line, at, "]", 32U);
  rt2_expect(&t, line, "PathTooDeep");
  /* A value nested deeper than the readers allow: refused before anything recurses without bound. */
  at = (size_t)snprintf(line, sizeof(line), "W\tp:/n\t");
  at = rt2_repeat(line, at, "[", 512U);
  at = rt2_repeat(line, at, "1", 1U);
  rt2_repeat(line, at, "]", 512U);
  rt2_expect(&t, line, "PathTooDeep");
  at = (size_t)snprintf(line, sizeof(line), "W\tp:/n\t");
  at = rt2_repeat(line, at, "[", 514U);
  at = rt2_repeat(line, at, "1", 1U);
  rt2_repeat(line, at, "]", 514U);
  rt2_expect(&t, line, "InvalidData");
  at = (size_t)snprintf(line, sizeof(line), "M\t");
  at = rt2_repeat(line, at, "[", 512U);
  at = rt2_repeat(line, at, "{\".sv\":1}", 1U);
  rt2_repeat(line, at, "]", 512U);
  rt2_expect(&t, line, "1");
  at = (size_t)snprintf(line, sizeof(line), "M\t");
  at = rt2_repeat(line, at, "[", 513U);
  at = rt2_repeat(line, at, "{\".sv\":1}", 1U);
  rt2_repeat(line, at, "]", 513U);
  rt2_expect(&t, line, "0");

  /* Path length: written keys count (a_key_at_the_root_has_no_separator, written_keys_count_towards_the_path_length). */
  rt2_expect(&t, "N", "ok");
  at = (size_t)snprintf(line, sizeof(line), "W\tp:/\t{\"");
  at = rt2_repeat(line, at, "k", 768U);
  snprintf(line + at, sizeof(line) - at, "\":1}");
  CHECK(strncmp(rt2_run(&t, line), "Ok\t{", 4U) == 0);
  rt2_expect(&t, "B\tp:/", "904");
  at = (size_t)snprintf(line, sizeof(line), "W\tp:/\t{\"");
  at = rt2_repeat(line, at, "k", 769U);
  snprintf(line + at, sizeof(line) - at, "\":1}");
  rt2_expect(&t, line, "PathTooLong");
  at = (size_t)snprintf(line, sizeof(line), "W\tp:/x\t{\"");
  at = rt2_repeat(line, at, "k", 383U);
  at += (size_t)snprintf(line + at, sizeof(line) - at, "\":{\"");
  size_t inner = at;
  at = rt2_repeat(line, at, "k", 382U);
  snprintf(line + at, sizeof(line) - at, "\":null}}");
  rt2_expect(&t, line, "Ok\tnull");
  at = rt2_repeat(line, inner, "k", 383U);
  snprintf(line + at, sizeof(line) - at, "\":null}}");
  rt2_expect(&t, line, "PathTooLong");
  /* a_set_beyond_the_path_length_limit_writes_nothing_unless_it_is_a_delete: a built path of 769 bytes. */
  static const char *const beyond[][2] = {{"1", "PathTooLong"},
                                          {"{}", "PathTooLong"},
                                          {"{\"x\":null}", "PathTooLong"},
                                          {"{\".value\":1}", "PathTooLong"},
                                          {"{\".sv\":\"nope\"}", "InvalidServerValue"},
                                          {"null", "Ok\tnull"}};
  for (size_t i = 0U; i < RT2_COUNT(beyond); i++) {
    at = (size_t)snprintf(line, sizeof(line), "W\tk:");
    at = rt2_repeat(line, at, "k", 769U);
    snprintf(line + at, sizeof(line) - at, "\t%s", beyond[i][0]);
    rt2_expect(&t, line, beyond[i][1]);
  }
  at = (size_t)snprintf(line, sizeof(line), "G\tk:");
  at = rt2_repeat(line, at, "k", 769U);
  snprintf(line + at, sizeof(line) - at, "\te");
  rt2_expect(&t, line, "null");
  at = (size_t)snprintf(line, sizeof(line), "W\tk:");
  at = rt2_repeat(line, at, "k", 769U);
  snprintf(line + at, sizeof(line) - at, "/.priority\t1");
  rt2_expect(&t, line, "PriorityOnAbsentNode");
  at = (size_t)snprintf(line, sizeof(line), "W\tk:");
  at = rt2_repeat(line, at, "j", 768U);
  snprintf(line + at, sizeof(line) - at, "\t2");
  rt2_expect(&t, line, "Ok\t2");
  /* A child path beyond the capacity of a path (a push below two long keys): the reference's answers. */
  static const char *const pushes[][3] = {{"pushedkey", "1", "PathTooLong"},
                                          {"pushedkey", "null", "Ok\tnull"},
                                          {"pushedkey", "{\".sv\":0}", "InvalidServerValue"},
                                          {".priority", "1", "PriorityOnAbsentNode"},
                                          {"a/b", "1", "InvalidKey"},
                                          {"", "1", "InvalidKey"}};
  for (size_t i = 0U; i < RT2_COUNT(pushes); i++) {
    at = (size_t)snprintf(line, sizeof(line), "C\tk:");
    at = rt2_repeat(line, at, "a", 768U);
    at = rt2_repeat(line, at, "/", 1U);
    at = rt2_repeat(line, at, "b", 766U);
    snprintf(line + at, sizeof(line) - at, "\t%s\t%s", pushes[i][0], pushes[i][1]);
    rt2_expect(&t, line, pushes[i][2]);
  }
  rt2_expect(&t, "C\tk:.info\tx\t1", "ReadOnlyPath");
  rt2_expect(&t, "C\tk:a\tpushed\t{\"v\":1}", "Ok\t{\"v\":1}");
  rt2_expect(&t, "G\tp:/a\te", "{\"pushed\":{\"v\":1}}");
  at = (size_t)snprintf(line, sizeof(line), "C\tk:.priority/");
  at = rt2_repeat(line, at, "b", 1520U);
  snprintf(line + at, sizeof(line) - at, "\tpushedkey\tnull");
  rt2_expect(&t, line, "InvalidPath");
  /* Depth is checked for a null beyond the path limit as well. */
  rt2_expect(&t, "N\t2\t8\t100", "ok");
  rt2_expect(&t, "W\tk:aaaa/bbbb\tnull", "Ok\tnull");
  rt2_expect(&t, "W\tk:aaaa/bbbb/c\tnull", "PathTooDeep");
  rt2_expect(&t, "W\tk:aaaa/bbbb\t1", "PathTooLong");
  rt2_expect(&t, "W\tk:aaa/bbbb\t1", "Ok\t1");
  rt2_expect(&t, "W\tk:aaa/bbbb\t[1]", "PathTooLong");
  rt2_expect(&t, "W\tk:a/b\t[1]", "PathTooDeep");
  /* Limits that do not fit the path buffer are refused when the tree is made. */
  rt2_expect(&t, "N\t32\t769\t100", "?");

  /* strings_are_limited_in_bytes */
  rt2_expect(&t, "N\t32\t768\t5", "ok");
  rt2_expect(&t, "W\tp:/s\t\"12345\"", "Ok\t\"12345\"");
  rt2_expect(&t, "W\tp:/s\t\"123456\"", "StringTooLong");
  rt2_expect(&t, "W\tp:/s\t{\"in\":{\".value\":\"123456\"}}", "StringTooLong");
  rt2_expect(&t, "W\tp:/s\t{\".value\":1,\".priority\":\"a long priority\"}",
             "Ok\t{\".priority\":\"a long priority\",\".value\":1}");
  rt2_expect(&t, "W\tp:/s/.priority\t\"another long one\"", "Ok\tnull");
  rt2_expect(&t, "G\tp:/s\te", "{\".priority\":\"another long one\",\".value\":1}");

  /* Many children: 5000 written at once, read back in key order, and removed one by one. */
  rt2_expect(&t, "N", "ok");
  at = (size_t)snprintf(line, sizeof(line), "W\tp:/wide\t[");
  size_t want_at = (size_t)snprintf(want, sizeof(want), "[");
  for (unsigned i = 0U; i < 5000U; i++) {
    at += (size_t)snprintf(line + at, sizeof(line) - at, "%s%u", i > 0U ? "," : "", i * 2U);
    want_at += (size_t)snprintf(want + want_at, sizeof(want) - want_at, "%s%u", i > 0U ? "," : "", i * 2U);
  }
  snprintf(line + at, sizeof(line) - at, "]");
  snprintf(want + want_at, sizeof(want) - want_at, "]");
  CHECK(strncmp(rt2_run(&t, line), "Ok\t{\"0\":0,\"1\":2,\"10\":20,", 24U) == 0);
  rt2_expect(&t, "G\tp:/wide\tp", want);
  CHECK(strncmp(rt2_run(&t, "K\tp:/wide"), "[\"0\",\"1\",\"2\",\"3\",\"4\",\"5\",\"6\",\"7\",\"8\",\"9\",\"10\",\"11\"", 50U) == 0);
  CHECK(strstr(rt2_run(&t, "K\tp:/wide"), "\"4999\"]\t5000") != NULL);
  rt2_expect(&t, "W\tp:/wide/4999\tnull", "Ok\tnull");
  rt2_expect(&t, "W\tp:/wide/2500\tnull", "Ok\tnull");
  CHECK(strstr(rt2_run(&t, "K\tp:/wide"), "\"2499\",\"2501\"") != NULL);
  CHECK(strstr(rt2_run(&t, "K\tp:/wide"), "\"4998\"]\t4998") != NULL);
  rt2_expect(&t, "W\tp:/wide\tnull", "Ok\tnull");
  rt2_expect(&t, "G\tp:/\te", "null");
  rt2_close(&t);
  CHECK(femu_btree_debug_live_nodes() == 0U && femu_btree_debug_live_kvs() == 0U);
}

/* --- O10: JSON helpers --- */

static FEMU_TEST_NOINLINE void test_rtdb_2_json_helpers(void) {
  /* Members sort by the bytes of their keys; the last of a repeated key stands. */
  static const femu_rtdb_json_t values[8] = {{.kind = FEMU_RTDB_JSON_NULL}};
  femu_rtdb_member_t members[8] = {
    {(const uint8_t *)"b", 1U, &values[0]},  {(const uint8_t *)"a", 1U, &values[1]},
    {(const uint8_t *)"b", 1U, &values[2]},  {(const uint8_t *)"ab", 2U, &values[3]},
    {(const uint8_t *)"a", 1U, &values[4]},  {(const uint8_t *)"\xff", 1U, &values[5]},
    {(const uint8_t *)"b", 1U, &values[6]},  {(const uint8_t *)"", 0U, &values[7]},
  };
  CHECK(femu_rtdb_json_sort_members(members, 8U) == 5U);
  CHECK(members[0].key_len == 0U && members[0].value == &values[7]);
  CHECK(members[1].key_len == 1U && members[1].key[0] == 'a' && members[1].value == &values[4]);
  CHECK(members[2].key_len == 2U && members[2].value == &values[3]);
  CHECK(members[3].key[0] == 'b' && members[3].value == &values[6]);
  CHECK(members[4].key[0] == 0xFFU && members[4].value == &values[5]);
  CHECK(femu_rtdb_json_sort_members(members, 0U) == 0U);
  CHECK(femu_rtdb_json_sort_members(members, 1U) == 1U && members[0].value == &values[7]);
  /* A repeated key in a written object: the last one is written. */
  static const char *const cases[][2] = {
    {"W\tp:/\t{\"k\":1,\"j\":2,\"k\":3,\"k\":{\"x\":4}}", "Ok\t{\"j\":2,\"k\":{\"x\":4}}"},
    {"G\tp:/\te", "{\"j\":2,\"k\":{\"x\":4}}"},
    {"?", "?"},
    {"W\tp:/", "?"},
    {"W\tp:/\t{bad", "?"},
    {"W\tq:/\t1", "path:InvalidPath"},
    {"G\tp:/a.b\te", "path:InvalidKey"},
    {"V\tp:/\te", "?"},
  };
  rt2_expect_all(cases, RT2_COUNT(cases));
}

/* --- O8, O9: answers of the reference, recorded by the differential oracle --- */

/* test/data/rtdb/tree-scripts.golden: one script line and the reference's answer per row, separated by ` => `. */
static FEMU_TEST_NOINLINE void test_rtdb_2_golden_scripts(void) {
  FILE *fp = rt1_open_corpus("tree-scripts.golden");
  static char line[1 << 16];
  size_t rows = 0U;
  rt2_t t;
  rt2_open(&t);
  while (fgets(line, sizeof(line), fp) != NULL) {
    size_t len = strlen(line);
    while (len > 0U && (line[len - 1U] == '\n' || line[len - 1U] == '\r')) line[--len] = '\0';
    if (len == 0U || line[0] == '#') continue;
    char *want = strstr(line, " => ");
    CHECK(want != NULL);
    *want = '\0';
    rt2_expect(&t, line, want + 4);
    rows++;
  }
  fclose(fp);
  rt2_close(&t);
  CHECK(rows >= 1000U);
  CHECK(femu_btree_debug_live_nodes() == 0U && femu_btree_debug_live_kvs() == 0U);
}

/* --- O11: boundaries the first mutation run left open --- */

/* The allocating steps of one write on a new tree. */
static size_t rt2_write_steps(const char *line) {
  rt2_t t;
  rt2_open(&t);
  femu_rtdb_tree_debug_fail_at(0U);
  CHECK(strncmp(rt2_run(&t, line), "Ok", 2U) == 0);
  size_t steps = femu_rtdb_tree_debug_steps();
  rt2_close(&t);
  return steps;
}

static FEMU_TEST_NOINLINE void test_rtdb_2_mutation_boundaries(void) {
  /* A leaf rewritten with another value of the same kind and length is a change (the unchanged check compares
     bytes, not lengths), and so is a priority string of the same length. */
  static const char *const cases[][2] = {
    {"W\tp:/s\t\"abc\"", "Ok\t\"abc\""},
    {"W\tp:/s\t\"abd\"", "Ok\t\"abd\""},
    {"G\tp:/s\te", "\"abd\""},
    {"W\tp:/t\ttrue", "Ok\ttrue"},
    {"W\tp:/t\tfalse", "Ok\tfalse"},
    {"G\tp:/t\te", "false"},
    {"W\tp:/t\ttrue", "Ok\ttrue"},
    {"G\tp:/t\te", "true"},
    {"W\tp:/q\t{\".value\":1,\".priority\":\"pa\"}", "Ok\t{\".priority\":\"pa\",\".value\":1}"},
    {"W\tp:/q\t{\".value\":1,\".priority\":\"pb\"}", "Ok\t{\".priority\":\"pb\",\".value\":1}"},
    {"G\tp:/q\te", "{\".priority\":\"pb\",\".value\":1}"},
    /* Twenty digits that wrap to 0 in 64 bits, and the byte after '9': neither is an array index. */
    {"W\tp:/a\t{\"18446744073709551616\":1}", "Ok\t{\"18446744073709551616\":1}"},
    {"G\tp:/a\tp", "{\"18446744073709551616\":1}"},
    {"W\tp:/c\t{\"0\":1,\"1\":1,\"2\":1,\"3\":1,\"4\":1,\":\":1}", "Ok\t{\"0\":1,\"1\":1,\"2\":1,\"3\":1,\"4\":1,\":\":1}"},
    {"G\tp:/c\tp", "{\"0\":1,\"1\":1,\"2\":1,\"3\":1,\"4\":1,\":\":1}"},
    /* Deleting below a leaf removes nothing, so no ancestor is pruned. */
    {"W\tp:/l\t1", "Ok\t1"},
    {"W\tp:/l/b/c\tnull", "Ok\tnull"},
    {"G\tp:/l\te", "1"},
  };
  rt2_expect_all(cases, RT2_COUNT(cases));

  /* A record of 128 bytes is written from the stack buffer; one of 129 bytes takes one more allocating step. */
  static char line[4096];
  size_t at = (size_t)snprintf(line, sizeof(line), "W\tp:/x\t\"");
  at = rt2_repeat(line, at, "a", 126U);
  rt2_repeat(line, at, "\"", 1U);
  size_t small = rt2_write_steps(line);
  at = (size_t)snprintf(line, sizeof(line), "W\tp:/x\t\"");
  at = rt2_repeat(line, at, "a", 127U);
  rt2_repeat(line, at, "\"", 1U);
  CHECK(rt2_write_steps(line) == small + 1U);

  /* A built path whose encoding leaves eight bytes of the key buffer: an integer key (nine bytes) does not fit,
     and one that leaves nine does. Both name nothing. */
  rt2_t t;
  rt2_open(&t);
  at = (size_t)snprintf(line, sizeof(line), "G\tk:");
  at = rt2_repeat(line, at, "1/", 427U);
  rt2_repeat(line, at, "ab/7\tp", 1U);
  rt2_expect(&t, line, "null");
  at = (size_t)snprintf(line, sizeof(line), "G\tk:");
  at = rt2_repeat(line, at, "1/", 426U);
  rt2_repeat(line, at, "a/a/a/a/7\tp", 1U);
  rt2_expect(&t, line, "null");
  /* A one-byte key under a path that fills the path buffer: too long, not an invalid key. */
  at = (size_t)snprintf(line, sizeof(line), "C\tk:");
  at = rt2_repeat(line, at, "b", 768U);
  at = rt2_repeat(line, at, "/", 1U);
  at = rt2_repeat(line, at, "b", 768U);
  rt2_repeat(line, at, "\tz\t1", 1U);
  rt2_expect(&t, line, "PathTooLong");

  /* The next child: `after` of exactly the path limit is a key, one byte more is not; the name must fit `cap`. */
  rt2_expect(&t, "W\tp:/n\t{\"zz\":1,\"zzz\":2}", "Ok\t{\"zz\":1,\"zzz\":2}");
  femu_rtdb_path_t root, parent;
  femu_rtdb_path_root(&root);
  CHECK(femu_rtdb_path_child(&root, (const uint8_t *)"n", 1U, &parent) == FEMU_RTDB_OK);
  static uint8_t after[FEMU_RTDB_MAX_PATH_BYTES + 1U];
  uint8_t name[8];
  size_t name_len = 0U;
  memset(after, 'y', sizeof(after));
  CHECK(femu_rtdb_tree_next_child(&t.script.tree, &parent, after, FEMU_RTDB_MAX_PATH_BYTES, name, sizeof(name),
                                  &name_len));
  CHECK(name_len == 2U && memcmp(name, "zz", 2U) == 0);
  CHECK(!femu_rtdb_tree_next_child(&t.script.tree, &parent, after, FEMU_RTDB_MAX_PATH_BYTES + 1U, name,
                                   sizeof(name), &name_len));
  name_len = 0U;
  CHECK(femu_rtdb_tree_next_child(&t.script.tree, &parent, (const uint8_t *)"zz", 2U, name, 3U, &name_len));
  CHECK(name_len == 3U && memcmp(name, "zzz", 3U) == 0);
  memset(name, 0, sizeof(name));
  CHECK(!femu_rtdb_tree_next_child(&t.script.tree, &parent, (const uint8_t *)"zz", 2U, name, 2U, &name_len));
  CHECK(name[0] == 0U);
  rt2_close(&t);

  /* Buffers of the exact size, so that a read or write one past the end is an error under the sanitizers. */
  uint8_t *key = (uint8_t *)malloc(3U);
  uint8_t *seg = (uint8_t *)malloc(5U);
  uint8_t *back = (uint8_t *)malloc(3U);
  CHECK(key != NULL && seg != NULL && back != NULL);
  memcpy(key, "abc", 3U);
  CHECK(femu_rtdb_tree_encode_key(key, 3U, seg) == 5U);
  size_t back_len = 0U;
  CHECK(femu_rtdb_tree_decode_key(seg, 5U, back, &back_len) == 5U && back_len == 3U && memcmp(back, key, 3U) == 0);
  /* Without its terminator the segment is not one. */
  CHECK(femu_rtdb_tree_decode_key(seg, 4U, back, &back_len) == 0U);
  uint8_t *open_seg = (uint8_t *)malloc(4U);
  CHECK(open_seg != NULL);
  memcpy(open_seg, seg, 4U);
  CHECK(femu_rtdb_tree_decode_key(open_seg, 4U, back, &back_len) == 0U);
  free(open_seg);
  free(back);
  free(seg);
  free(key);

  /* An object without the member looked for, its members in a buffer of the exact size. */
  femu_rtdb_json_t one = {0};
  one.kind = FEMU_RTDB_JSON_NUMBER;
  femu_rtdb_member_t *members = (femu_rtdb_member_t *)malloc(sizeof(*members));
  CHECK(members != NULL);
  members[0].key = (const uint8_t *)"a";
  members[0].key_len = 1U;
  members[0].value = &one;
  femu_rtdb_json_t object = {0};
  object.kind = FEMU_RTDB_JSON_OBJECT;
  object.members = members;
  object.count = 1U;
  CHECK(!femu_rtdb_json_has_server_value(&object));
  free(members);

  /* Two and three members out of order are sorted (the last merge pass is not skipped). */
  femu_rtdb_member_t pair[2] = {{(const uint8_t *)"b", 1U, &one}, {(const uint8_t *)"a", 1U, &one}};
  CHECK(femu_rtdb_json_sort_members(pair, 2U) == 2U && pair[0].key[0] == 'a' && pair[1].key[0] == 'b');
  femu_rtdb_member_t three[3] = {
    {(const uint8_t *)"c", 1U, &one}, {(const uint8_t *)"b", 1U, &one}, {(const uint8_t *)"a", 1U, &one}};
  CHECK(femu_rtdb_json_sort_members(three, 3U) == 3U);
  CHECK(three[0].key[0] == 'a' && three[1].key[0] == 'b' && three[2].key[0] == 'c');
  CHECK(femu_btree_debug_live_nodes() == 0U && femu_btree_debug_live_kvs() == 0U);
}
