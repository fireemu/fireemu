/* Compact report in RTDB key order (integer keys numerically first, then UTF-16 code unit order).
 * Flattened chains are emitted iteratively, preserving the diagnostic binary tree, and bounded by `max_bytes`. */
typedef struct {
  femu_rtdb_text_t *out;
  size_t max_bytes;
  bool too_large;
} cov_sink_t;

static bool cov_append_bytes(cov_sink_t *s, const uint8_t *src, size_t len) {
  if (s->max_bytes > 0U && (len > s->max_bytes || s->out->len > s->max_bytes - len)) {
    s->too_large = true;
    return false;
  }
  return femu_rtdb_text_append(s->out, src, len);
}

static bool cov_append(cov_sink_t *s, const char *str) {
  return cov_append_bytes(s, (const uint8_t *)str, strlen(str));
}

static bool cov_quote(cov_sink_t *s, const uint8_t *text, size_t len) {
  static const char hex[] = "0123456789abcdef";
  if (!cov_append_bytes(s, (const uint8_t *)"\"", 1U)) return false;
  size_t run = 0U;
  for (size_t i = 0U; i < len; i++) {
    uint8_t b = text[i];
    if (b >= 0x20U && b != (uint8_t)'"' && b != (uint8_t)'\\') continue;
    if (i > run && !cov_append_bytes(s, text + run, i - run)) return false;
    char esc[6];
    size_t elen = 2U;
    esc[0] = '\\';
    if (b == (uint8_t)'"') esc[1] = '"';
    else if (b == (uint8_t)'\\') esc[1] = '\\';
    else if (b == (uint8_t)'\b') esc[1] = 'b';
    else if (b == (uint8_t)'\f') esc[1] = 'f';
    else if (b == (uint8_t)'\n') esc[1] = 'n';
    else if (b == (uint8_t)'\r') esc[1] = 'r';
    else if (b == (uint8_t)'\t') esc[1] = 't';
    else {
      esc[1] = 'u'; esc[2] = '0'; esc[3] = '0';
      esc[4] = hex[(b >> 4U) & 0x0fU]; esc[5] = hex[b & 0x0fU];
      elen = 6U;
    }
    if (!cov_append_bytes(s, (const uint8_t *)esc, elen)) return false;
    run = i + 1U;
  }
  if (len > run && !cov_append_bytes(s, text + run, len - run)) return false;
  return cov_append_bytes(s, (const uint8_t *)"\"", 1U);
}

typedef struct {
  const femu_rtdb_rules_rule_t *rule;
  cov_sink_t *sink;
  uint8_t *text;
  struct cov_position {
    uint32_t line, column;
    size_t offset;
  } *positions;
} cov_writer_t;

static bool cov_fields(cov_writer_t *w, uint32_t start, uint32_t end, const histogram_t *h) {
  if (start >= end || end > w->rule->text_len) return false;
  const struct cov_position *a = &w->positions[start], *b = &w->positions[end - 1U];
  char buf[128];
  snprintf(buf, sizeof(buf), "\"location-end\":\"%u:%u\",\"location-start\":\"%u:%u\",\"text\":",
           b->line, b->column + femu_rtdb_rules_utf16_len(w->rule->text[end - 1U]) - 1U, a->line, a->column);
  if (!cov_append(w->sink, buf) || !cov_quote(w->sink, w->text + a->offset, w->positions[end].offset - a->offset) ||
      !cov_append(w->sink, ",\"values\":[")) return false;
  for (coverage_entry_t *e = h->first; e; e = e->next) {
    snprintf(buf, sizeof(buf), "%s{\"count\":%lld,\"value\":", e == h->first ? "" : ",", (long long)e->count);
    if (!cov_append(w->sink, buf)) return false;
    if (e->value.kind == FEMU_RTDB_JSON_STRING) {
      if (!cov_quote(w->sink, e->value.text, e->value.text_len)) return false;
    } else {
      femu_rtdb_text_t prim = {0};
      bool pok = femu_rtdb_json_render(&e->value, FEMU_RTDB_JSON_COMPACT, &prim);
      bool aok = pok && cov_append_bytes(w->sink, prim.bytes, prim.len);
      femu_rtdb_text_free(&prim);
      if (!aok) return false;
    }
    if (!cov_append(w->sink, "}")) return false;
  }
  if (!cov_append(w->sink, "]")) return false;
  if (h->omitted) {
    snprintf(buf, sizeof(buf), ",\"values-omitted\":%lld", (long long)h->omitted);
    if (!cov_append(w->sink, buf)) return false;
  }
  return cov_append(w->sink, "}");
}

static const observation_t *cov_at(const cov_writer_t *w, uint32_t index) {
  static const observation_t empty = {0};
  return w->rule->observations ? &w->rule->observations[index] : &empty;
}

static bool cov_expression(cov_writer_t *w, uint32_t index) {
  const femu_rtdb_rules_expr_t *nodes = w->rule->nodes, *node = &nodes[index];
  const observation_t *obs = cov_at(w, index);
  if (!cov_append(w->sink, "{")) return false;
  if (node->child_count) {
    if (!cov_append(w->sink, "\"children\":[")) return false;
    bool chain = node->kind == FEMU_RTDB_RULES_EXPR_CHAIN;
    if (chain) {
      for (uint32_t i = 2; i < node->child_count; i++)
        if (!cov_append(w->sink, "{\"children\":[")) return false;
    }
    for (uint32_t c = node->first_child; c != FEMU_RTDB_RULES_NONE; c = nodes[c].next_sibling) {
      if (c != node->first_child && !cov_append(w->sink, ",")) return false;
      if (!cov_expression(w, c)) return false;
      if (chain && c != node->first_child && c != node->last_child) {
        if (!cov_append(w->sink, "],") ||
            !cov_fields(w, nodes[c].prefix_start, nodes[c].prefix_end, &cov_at(w, c)->prefix)) return false;
      }
    }
    if (node->kind == FEMU_RTDB_RULES_EXPR_MEMBER &&
        (!cov_append(w->sink, ",{") || !cov_fields(w, node->name_start, node->name_end, &obs->name))) return false;
    if (!cov_append(w->sink, "],")) return false;
  }
  return cov_fields(w, node->diag_start, node->diag_end, &obs->result);
}

static bool cov_rule(cov_sink_t *sink, const femu_rtdb_rules_rule_t *rule, bool require_observations) {
  if (require_observations && rule->node_count > 0U && rule->observations == NULL) return false;
  size_t n = rule->text_len;
  if (sink->max_bytes > 0U && (n > sink->max_bytes || sink->out->len > sink->max_bytes - n)) {
    sink->too_large = true;
    return false;
  }
  if (n > (SIZE_MAX - 1U) / 4U) return false;
  cov_writer_t w = {rule, sink, malloc(n * 4U + 1U), calloc(n + 1U, sizeof(struct cov_position))};
  bool ok = w.text && w.positions;
  if (ok) {
    struct cov_position pos = {rule->anchor.line - 1U, rule->anchor.column - 1U, 0};
    for (size_t i = 0; i < n; i++) {
      w.positions[i] = pos;
      uint32_t cp = rule->text[i];
      pos.offset += utf8_put(w.text + pos.offset, cp);
      if (cp == '\n') {
        pos.line++;
        pos.column = 0;
      } else pos.column += femu_rtdb_rules_utf16_len(cp);
    }
    w.positions[n] = pos;
    ok = cov_expression(&w, rule->root);
  }
  free(w.positions);
  free(w.text);
  return ok;
}

typedef struct {
  const uint8_t *key;
  size_t key_len;
  const femu_rtdb_rules_level_t *child;
  const femu_rtdb_rules_rule_t *rule;
} cov_level_item_t;

static int cov_level_item_cmp(const void *a, const void *b) {
  const cov_level_item_t *ia = (const cov_level_item_t *)a;
  const cov_level_item_t *ib = (const cov_level_item_t *)b;
  return femu_rtdb_name_compare(ia->key, ia->key_len, ib->key, ib->key_len);
}

static bool cov_level(cov_sink_t *sink, const femu_rtdb_rules_level_t *level, bool require_observations) {
  static const char *const names[] = {".read", ".validate", ".write"};
  const femu_rtdb_rules_rule_t *rules[] = {level->read, level->validate, level->write};
  size_t total = level->child_count + 3U;
  cov_level_item_t stack_items[16];
  cov_level_item_t *items = total <= 16U ? stack_items : (cov_level_item_t *)malloc(total * sizeof(*items));
  if (items == NULL) return false;
  size_t count = 0U;
  for (size_t i = 0U; i < level->child_count; i++) {
    items[count].key = level->children[i].key;
    items[count].key_len = level->children[i].key_len;
    items[count].child = level->children[i].level;
    items[count].rule = NULL;
    count++;
  }
  for (size_t i = 0U; i < 3U; i++) {
    if (rules[i] != NULL) {
      items[count].key = (const uint8_t *)names[i];
      items[count].key_len = strlen(names[i]);
      items[count].child = NULL;
      items[count].rule = rules[i];
      count++;
    }
  }
  if (count > 1U) qsort(items, count, sizeof(*items), cov_level_item_cmp);

  bool ok = cov_append(sink, "{");
  for (size_t i = 0U; ok && i < count; i++) {
    if (i > 0U && !cov_append(sink, ",")) { ok = false; break; }
    if (!cov_quote(sink, items[i].key, items[i].key_len) || !cov_append(sink, ":")) { ok = false; break; }
    if (items[i].child != NULL) ok = cov_level(sink, items[i].child, require_observations);
    else ok = cov_rule(sink, items[i].rule, require_observations);
  }
  if (ok) ok = cov_append(sink, "}");
  if (items != stack_items) free(items);
  return ok;
}

bool femu_rtdb_coverage_report(const femu_rtdb_rules_t *rules, femu_slice_t source, bool require_observations,
                               size_t max_bytes, femu_rtdb_text_t *out, bool *out_too_large) {
  if (out_too_large != NULL) *out_too_large = false;
  cov_sink_t sink = {out, max_bytes, false};
  bool ok = rules && rules->ok && cov_append(&sink, "{\"report\":") &&
            cov_level(&sink, rules->root, require_observations) &&
            cov_append(&sink, ",\"rules\":") && cov_quote(&sink, source.ptr, source.len) && cov_append(&sink, "}");
  if (out_too_large != NULL) *out_too_large = sink.too_large;
  return ok;
}
