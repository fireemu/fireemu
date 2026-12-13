/* Compact report in BTreeMap order. Flattened chains are emitted iteratively, preserving the diagnostic binary tree. */
static bool cov_append(femu_rtdb_text_t *out, const char *s) {
  return femu_rtdb_text_append(out, (const uint8_t *)s, strlen(s));
}

static bool cov_quote(femu_rtdb_text_t *out, const uint8_t *text, size_t len) {
  femu_rtdb_json_t value = {.kind = FEMU_RTDB_JSON_STRING, .text = text, .text_len = len};
  return femu_rtdb_json_render(&value, FEMU_RTDB_JSON_COMPACT, out);
}

typedef struct {
  const femu_rtdb_rules_rule_t *rule;
  femu_rtdb_text_t *out;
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
  if (!cov_append(w->out, buf) || !cov_quote(w->out, w->text + a->offset, w->positions[end].offset - a->offset) ||
      !cov_append(w->out, ",\"values\":[")) return false;
  for (coverage_entry_t *e = h->first; e; e = e->next) {
    snprintf(buf, sizeof(buf), "%s{\"count\":%lld,\"value\":", e == h->first ? "" : ",", (long long)e->count);
    if (!cov_append(w->out, buf) || !femu_rtdb_json_render(&e->value, FEMU_RTDB_JSON_COMPACT, w->out) ||
        !cov_append(w->out, "}")) return false;
  }
  if (!cov_append(w->out, "]")) return false;
  if (h->omitted) {
    snprintf(buf, sizeof(buf), ",\"values-omitted\":%lld", (long long)h->omitted);
    if (!cov_append(w->out, buf)) return false;
  }
  return cov_append(w->out, "}");
}

static const observation_t *cov_at(const cov_writer_t *w, uint32_t index) {
  static const observation_t empty = {0};
  return w->rule->observations ? &w->rule->observations[index] : &empty;
}

static bool cov_expression(cov_writer_t *w, uint32_t index) {
  const femu_rtdb_rules_expr_t *nodes = w->rule->nodes, *node = &nodes[index];
  const observation_t *obs = cov_at(w, index);
  if (!cov_append(w->out, "{")) return false;
  if (node->child_count) {
    if (!cov_append(w->out, "\"children\":[")) return false;
    bool chain = node->kind == FEMU_RTDB_RULES_EXPR_CHAIN;
    if (chain) {
      for (uint32_t i = 2; i < node->child_count; i++)
        if (!cov_append(w->out, "{\"children\":[")) return false;
    }
    for (uint32_t c = node->first_child; c != FEMU_RTDB_RULES_NONE; c = nodes[c].next_sibling) {
      if (c != node->first_child && !cov_append(w->out, ",")) return false;
      if (!cov_expression(w, c)) return false;
      if (chain && c != node->first_child && c != node->last_child) {
        if (!cov_append(w->out, "],") ||
            !cov_fields(w, nodes[c].prefix_start, nodes[c].prefix_end, &cov_at(w, c)->prefix)) return false;
      }
    }
    if (node->kind == FEMU_RTDB_RULES_EXPR_MEMBER &&
        (!cov_append(w->out, ",{") || !cov_fields(w, node->name_start, node->name_end, &obs->name))) return false;
    if (!cov_append(w->out, "],")) return false;
  }
  return cov_fields(w, node->diag_start, node->diag_end, &obs->result);
}

static bool cov_rule(femu_rtdb_text_t *out, const femu_rtdb_rules_rule_t *rule) {
  size_t n = rule->text_len;
  if (n > (SIZE_MAX - 1U) / 4U) return false;
  cov_writer_t w = {rule, out, malloc(n * 4U + 1U), calloc(n + 1U, sizeof(struct cov_position))};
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

static bool cov_level(femu_rtdb_text_t *out, const femu_rtdb_rules_level_t *level) {
  static const char *const names[] = {".read", ".validate", ".write"};
  const femu_rtdb_rules_rule_t *rules[] = {level->read, level->validate, level->write};
  if (!cov_append(out, "{")) return false;
  bool comma = false;
  size_t child = 0;
  for (size_t i = 0; i <= 3; i++) {
    while (child < level->child_count) {
      const femu_rtdb_rules_child_t *c = &level->children[child];
      /* A child key cannot contain a dot. */
      if (i < 3 && c->key_len && c->key[0] > '.') break;
      if ((comma && !cov_append(out, ",")) || !cov_quote(out, c->key, c->key_len) ||
          !cov_append(out, ":") || !cov_level(out, c->level)) return false;
      comma = true;
      child++;
    }
    if (i < 3 && rules[i]) {
      if ((comma && !cov_append(out, ",")) || !cov_quote(out, (const uint8_t *)names[i], strlen(names[i])) ||
          !cov_append(out, ":") || !cov_rule(out, rules[i])) return false;
      comma = true;
    }
  }
  return cov_append(out, "}");
}

bool femu_rtdb_coverage_report(const femu_rtdb_rules_t *rules, femu_slice_t source, femu_rtdb_text_t *out) {
  return rules && rules->ok && cov_append(out, "{\"report\":") && cov_level(out, rules->root) &&
         cov_append(out, ",\"rules\":") && cov_quote(out, source.ptr, source.len) && cov_append(out, "}");
}
