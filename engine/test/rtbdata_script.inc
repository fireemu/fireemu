/* Exercise the transcript drivers with exact-size command buffers, including one-byte empty commands. */
static void rt4_script_columns(void) {
  FILE *rows = fopen("verification/pict/rtbdata-script.tsv", "r");
  CHECK(rows != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), rows) != NULL);
  femu_rtdb_script_t script;
  CHECK(femu_rtdb_script_init(&script));
  size_t count = 0U;
  while (fgets(line, sizeof(line), rows) != NULL) {
    char *cols[4];
    CHECK(split_tsv_cols(line, cols, 4U) == 4U);
    bool tree = strcmp(cols[0], "tree") == 0;
    bool query = strcmp(cols[0], "query") == 0;
    bool valid = strcmp(cols[1], "valid") == 0;
    bool empty = strcmp(cols[1], "empty") == 0;
    bool exact = strcmp(cols[2], "exact") == 0;
    bool extra = strcmp(cols[2], "extra") == 0;
    bool malformed = strcmp(cols[3], "malformed") == 0;
    bool alternate = strcmp(cols[3], "alternate") == 0;
    CHECK(tree || query || strcmp(cols[0], "json") == 0);
    CHECK(valid || empty || strcmp(cols[1], "doubled") == 0);
    CHECK(exact || extra || strcmp(cols[2], "none") == 0);
    CHECK(malformed || alternate || strcmp(cols[3], "simple") == 0);
    const char *op = tree ? "G" : (query ? "Q" : "R");
    const char *args;
    const char *expected = "?";
    if (tree) {
      args = malformed ? "\t\tp" : (alternate ? "\tk:\te" : "\tp:\tp");
      if (valid && (exact || extra) && malformed) expected = "path:InvalidPath";
      else if (valid && exact) expected = "null";
    } else if (query) {
      args = malformed ? "\tk:\tv\tb:1\t-\t-\t-\t-\tq" :
              (alternate ? "\tk:\tv\t-\t-\tb:1\t-\t-\tr" : "\tk:\tv\tx:1\t-\t-\t-\t-\tq");
      if (valid && exact && !malformed) expected = "Ok\t[]\t-";
    } else {
      args = malformed ? "\tp\tzz" : (alternate ? "\tn\t31" : "\tp\t31");
      if (valid && exact && !malformed) expected = alternate ? "1\t000-\t1\t-" : "1\t----\t1\t-";
    }
    int n = snprintf(line, sizeof(line), "%s%s%s%s", empty ? "" : op, valid || empty ? "" : op,
                     exact || extra ? args : "", extra ? "\t+" : "");
    CHECK(n >= 0 && (size_t)n < sizeof(line));
    char *copy = (char *)malloc((size_t)n + 1U);
    CHECK(copy != NULL);
    memcpy(copy, line, (size_t)n + 1U);
    femu_rtdb_script_out_t out = {0};
    femu_rtdb_json_script_out_t json = {0};
    if (tree) femu_rtdb_script_line(&script, copy, &out);
    else if (query) femu_rtdb_query_script_line(&script, copy, &out);
    else femu_rtdb_json_script_line(copy, &json);
    CHECK(!out.failed && !json.failed);
    const char *answer = tree || query ? out.text : json.text;
    CHECK(answer != NULL && strcmp(answer, expected) == 0);
    free(out.text);
    free(json.text);
    free(copy);
    count++;
  }
  CHECK(count >= 11U);
  femu_rtdb_script_destroy(&script);
  fclose(rows);
}
