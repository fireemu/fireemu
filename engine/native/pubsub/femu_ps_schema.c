#include "femu_ps_rest_scan.h"
#include "femu_ps_rest_rules.h"
#include "femu_ps_schema.h"
#include "femu_ps_schema_rules.h"
#include "femu_ps_name.h"
#include "femu_ps_pb_wire.h"
#include "FemuPbWire.h"
#include "femu_ps_rest_json.h"
#include "femu_json.h"
#include "femu_crypto.h"
#include "femu_eventarc_text.h"
#include <stdlib.h>
#include <stdatomic.h>
#include <float.h>
#include <string.h>
#include <stdio.h>

typedef femu_slice_t span;
typedef femu_json_val_t json;
typedef enum {
  PS_SC_INVALID,
  PS_SC_NIL,
  PS_SC_BOOL,
  PS_SC_INT,
  PS_SC_LONG,
  PS_SC_FLOAT,
  PS_SC_DOUBLE,
  PS_SC_BYTES,
  PS_SC_STRING,
  PS_SC_RECORD,
  PS_SC_ENUM,
  PS_SC_ARRAY,
  PS_SC_MAP,
  PS_SC_UNION,
  PS_SC_UINT,
  PS_SC_ULONG,
  PS_SC_FIX32,
  PS_SC_FIX64,
  PS_SC_SFIX32,
  PS_SC_SFIX64,
  PS_SC_FIXED
} kind;
/* A declaration owns its fields through child/next. References point back to declarations,
 * so recursive types never require expansion or individual frees. All spans belong to the schema arena. */
struct ps_node {
  kind k;
  span name, alias, oneof, type_name;
  ps_node *child, *next, *ref, *named;
  uint32_t tag, last;
  bool repeated, required, map;
};
typedef struct {
  femu_arena_t *arena;
  ps_node *names;
  span input, scope;
  bool proto3;
  size_t nodes;
} parser;
static bool eq(span s, const char *v) { return femu_slice_eq(s, femu_slice_from_cstr(v)); }
static ps_node *node(parser *p, kind k) {
  if (++p->nodes > 4096)
    return NULL;
  ps_node *n = femu_arena_alloc_aligned(p->arena, sizeof(*n), _Alignof(ps_node));
  if (n)
    *n = (ps_node){.k = k};
  return n;
}
static ps_node *lookup(ps_node *list, span name, bool named) {
  for (; list; list = named ? list->named : list->next)
    if (femu_slice_eq(list->name, name))
      return list;
  return NULL;
}
static span str(const json *v) { return v && v->kind == FEMU_JSON_STRING ? v->u.str_val : (span){0}; }
static bool ident(span s) {
  if (!s.len)
    return false;
  for (size_t i = 0; i < s.len; i++) {
    uint8_t c = s.ptr[i];
    if (!femu_ps_filter_is_ident_start(c) && !(i && c >= '0' && c <= '9'))
      return false;
  }
  return true;
}
/* References are stored by full name. A field's own name may change when it joins a record. */
static span qualified(parser *p, span scope, span name) {
  if (!scope.len || !name.len) return name;
  size_t len = scope.len + 1 + name.len;
  uint8_t *buf = femu_arena_alloc_aligned(p->arena, len, 1);
  if (!buf) return (span){0};
  memcpy(buf, scope.ptr, scope.len);
  buf[scope.len] = '.';
  memcpy(buf + scope.len + 1, name.ptr, name.len);
  return femu_slice_from_bytes(buf, len);
}
static span parent_name(span name) {
  name.len = femu_ps_schema_local(name.ptr, name.len);
  if (name.len) name.len--;
  return name;
}
static bool dotted_ident(span name) {
  if (!name.len) return false;
  size_t start = 0;
  for (;;) {
    size_t end = femu_ps_byte_end(name.ptr, name.len, start, '.');
    if (!ident(femu_slice_from_bytes(name.ptr + start, end - start))) return false;
    if (end == name.len) return true;
    start = end + 1;
  }
}
static kind primitive(span s, bool proto) {
  static const char *const av[] = {"", "null", "boolean", "int", "long", "float", "double", "bytes", "string"};
  static const char *const pb[] = {"",       "",       "bool",    "int32",   "int64",    "float",   "double",
                                   "bytes",  "string", "",        "",        "",         "",        "",
                                   "uint32", "uint64", "fixed32", "fixed64", "sfixed32", "sfixed64"};
  if (!s.len)
    return PS_SC_INVALID;
  if (proto && eq(s, "sint32"))
    return PS_SC_INT;
  if (proto && eq(s, "sint64"))
    return PS_SC_LONG;
  for (unsigned i = 1; i <= (proto ? PS_SC_SFIX64 : PS_SC_STRING); i++) {
    const char *word = proto ? pb[i] : av[i];
    if (femu_ps_text_equals(s.ptr, s.len, (const uint8_t *)word, strlen(word)))
      return (kind)i;
  }
  return PS_SC_INVALID;
}
#define GET(v, key) femu_json_object_get(v, femu_slice_from_cstr(key))
typedef struct {
  span field;
  const uint8_t *base;
  size_t tag_position, position;
  const char *reason;
} validation_error;
static bool json_value(ps_node *n, const json *v, bool proto_json, unsigned depth, validation_error *missing);
static ps_node *avro(parser *p, const json *v, span scope) {
  if (!v)
    return NULL;
  bool obj = v->kind == FEMU_JSON_OBJECT;
  span type = str(obj ? GET(v, "type") : v);
  ps_node *n = node(p, primitive(type, false));
  if (!n || n->k)
    return n;
  if (obj && (femu_ps_text_equals(type.ptr, type.len, (const uint8_t *)"array", 5) || eq(type, "map"))) {
    n->alias = type;
    n->k = eq(type, "array") ? PS_SC_ARRAY : PS_SC_MAP;
    n->child = avro(p, GET(v, n->k == PS_SC_ARRAY ? "items" : "values"), scope);
    return n->child ? n : NULL;
  }
  const json *items = v;
  if (v->kind == FEMU_JSON_ARRAY)
    n->k = PS_SC_UNION;
  else if (obj && (eq(type, "record") || eq(type, "enum") || eq(type, "fixed"))) {
    span name = str(GET(v, "name"));
    if (!dotted_ident(name)) return NULL;
    if (!parent_name(name).len) {
      const json *ns = GET(v, "namespace");
      if (ns) {
        scope = str(ns);
        if (ns->kind != FEMU_JSON_STRING || (scope.len && !dotted_ident(scope))) return NULL;
      }
      name = qualified(p, scope, name);
    }
    scope = parent_name(name);
    if (!name.len || lookup(p->names, name, true))
      return NULL;
    n->k = eq(type, "record") ? PS_SC_RECORD : eq(type, "fixed") ? PS_SC_FIXED : PS_SC_ENUM;
    items = GET(v, n->k == PS_SC_RECORD ? "fields" : "symbols");
    ps_node *decl = node(p, n->k);
    if (!decl)
      return NULL;
    n->alias = name;
    decl->name = name;
    decl->ref = n;
    decl->named = p->names;
    p->names = decl;
    if (n->k == PS_SC_FIXED) {
      const json *size = GET(v, "size");
      if (!size || size->kind != FEMU_JSON_INT64 || size->u.int64_val <= 0 || size->u.int64_val > INT32_MAX)
        return NULL;
      n->tag = (uint32_t)size->u.int64_val;
      return n;
    }
  } else {
    if (!parent_name(type).len) type = qualified(p, scope, type);
    ps_node *d = lookup(p->names, type, true);
    if (!d)
      return NULL;
    n->alias = type;
    n->ref = d->ref;
    n->k = d->k;
    return n;
  }
  if (!items || items->kind != FEMU_JSON_ARRAY || (!items->u.array_val.count && n->k != PS_SC_RECORD))
    return NULL;
  ps_node **tail = &n->child;
  for (size_t i = 0; i < items->u.array_val.count; i++) {
    const json *x = &items->u.array_val.items[i];
    if (n->k == PS_SC_RECORD && x->kind != FEMU_JSON_OBJECT)
      return NULL;
    ps_node *f = n->k == PS_SC_ENUM ? node(p, PS_SC_ENUM) : avro(p, n->k == PS_SC_RECORD ? GET(x, "type") : x, scope);
    if (!f)
      return NULL;
    if (n->k != PS_SC_UNION) {
      f->name = str(n->k == PS_SC_ENUM ? x : GET(x, "name"));
      if (!ident(f->name) || lookup(n->child, f->name, false))
        return NULL;
      /* Defaults are reader hints. Pub/Sub still requires the field on the wire. */
      f->required = n->k == PS_SC_RECORD;
    } else {
      if (f->k == PS_SC_UNION)
        return NULL;
      for (ps_node *a = n->child; a; a = a->next)
        if (a->k == f->k && femu_slice_eq(a->alias, f->alias))
          return NULL;
    }
    *tail = f;
    tail = &f->next;
  }
  return n;
}

/* Token spans borrow the immutable definition. */
static span token(parser *p) {
  span s = p->input;
  size_t i = 0;
  while (i < s.len) {
    uint8_t c = s.ptr[i];
    if (femu_ps_filter_is_space(c)) {
      i++;
      continue;
    }
    if (c == '/' && i + 1 < s.len && s.ptr[i + 1] == '/') {
      i = femu_ps_byte_end(s.ptr, s.len, i, '\n');
      continue;
    }
    if (c == '/' && i + 1 < s.len && s.ptr[i + 1] == '*') {
      i += 2;
      while (i + 1 < s.len && (s.ptr[i] != '*' || s.ptr[i + 1] != '/'))
        i++;
      if (i + 1 >= s.len)
        return femu_slice_from_cstr("!");
      i += 2;
      continue;
    }
    break;
  }
  if (i == s.len) {
    p->input.len = 0;
    return (span){0};
  }
  size_t start = i++;
  if (s.ptr[start] == '-' && i < s.len && s.ptr[i] >= '0' && s.ptr[i] <= '9')
    i = femu_ps_digits_end(s.ptr, s.len, i);
  while (i < s.len) {
    uint8_t c = s.ptr[i];
    if (!femu_ps_filter_is_ident_start(c) && !(c >= '0' && c <= '9'))
      break;
    if (i == start + 1 && !femu_ps_filter_is_ident_start(s.ptr[start]) && (s.ptr[start] < '0' || s.ptr[start] > '9'))
      break;
    i++;
  }
  p->input = femu_slice_from_bytes(s.ptr + i, s.len - i);
  return femu_slice_from_bytes(s.ptr + start, i - start);
}
static bool take(parser *p, const char *word) {
  span saved = p->input;
  if (eq(token(p), word))
    return true;
  p->input = saved;
  return false;
}
/* Skip a declaration that does not change the wire layout. Quoted semicolons
 * and aggregate options must not consume the closing brace of the message. */
static bool proto_statement(parser *p, bool option) {
  bool value = false, assigned = false;
  unsigned braces = 0;
  for (;;) {
    span word = token(p);
    if (!word.len || femu_ps_text_equals(word.ptr, word.len, (const uint8_t *)"!", 1))
      return false;
    if (eq(word, ";") && !braces)
      return value && (assigned || !option);
    if (eq(word, "=")) {
      if (!value)
        return false;
      assigned = true;
      value = false;
      continue;
    }
    if (eq(word, "{"))
      braces++;
    if (eq(word, "}")) {
      if (!braces)
        return false;
      braces--;
    }
    if (eq(word, "\"") || eq(word, "'")) {
      size_t i = 0;
      while (i < p->input.len && p->input.ptr[i] != word.ptr[0]) {
        if (p->input.ptr[i] == '\\' && i + 1 < p->input.len)
          i++;
        i++;
      }
      if (i == p->input.len)
        return false;
      p->input = femu_slice_from_bytes(p->input.ptr + i + 1, p->input.len - i - 1);
    }
    value = true;
  }
}
static bool quoted(parser *p, span *value) {
  span quote = token(p);
  if (!eq(quote, "\"") && !eq(quote, "'")) return false;
  span text = p->input;
  size_t start = quote.ptr[0] == '"' ? femu_ps_json_string_end(text.ptr, text.len, 0) : 0;
  for (size_t i = start; i < text.len; i++) {
    if (text.ptr[i] == quote.ptr[0]) {
      *value = femu_slice_from_bytes(text.ptr, i);
      p->input = femu_slice_from_bytes(text.ptr + i + 1, text.len - i - 1);
      return true;
    }
    if (text.ptr[i] == '\\') i++;
  }
  return false;
}
static bool field_options(parser *p, ps_node *f) {
  if (!take(p, "[")) return true;
  do {
    span key = token(p);
    if (!ident(key) || !take(p, "=")) return false;
    if (eq(key, "json_name")) {
      if (f->alias.len || !quoted(p, &f->alias) || !f->alias.len) return false;
    } else if (eq(key, "deprecated") || eq(key, "packed")) {
      if (!take(p, "true") && !take(p, "false")) return false;
    } else {
      span saved = p->input;
      span value = token(p);
      if (eq(value, "\"") || eq(value, "'")) {
        p->input = saved;
        if (!quoted(p, &value)) return false;
      } else {
        if (eq(value, "-") || eq(value, "+")) value = token(p);
        else if (value.len && value.ptr[0] == '-') value = femu_slice_from_bytes(value.ptr + 1, value.len - 1);
        if (!value.len || (!ident(value) && femu_ps_digits_end(value.ptr, value.len, 0) != value.len)) return false;
        if (take(p, ".")) {
          span fraction = token(p);
          if (!fraction.len || femu_ps_digits_end(fraction.ptr, fraction.len, 0) != fraction.len) return false;
        }
      }
    }
  } while (take(p, ","));
  return take(p, "]");
}
static bool reservations(parser *p, ps_node **head, bool enumeration) {
  ps_node *previous = *head;
  int32_t limit = enumeration ? INT32_MAX : 536870911;
  do {
    ps_node *r = node(p, PS_SC_INVALID);
    if (!r) return false;
    span saved = p->input;
    span word = token(p);
    bool named = eq(word, "\"") || eq(word, "'");
    if (*head != previous && named != ((*head)->name.len != 0)) return false;
    if (named) {
      p->input = saved;
      if (!quoted(p, &r->name) || !ident(r->name)) return false;
    } else {
      int32_t first, last;
      if (!femu_ps_parse_i32(word.ptr, word.len, &first) || (!enumeration && first < 1) || first > limit)
        return false;
      last = first;
      if (take(p, "to")) {
        word = token(p);
        if (eq(word, "max")) last = limit;
        else if (!femu_ps_parse_i32(word.ptr, word.len, &last) || last < first || last > limit) return false;
      }
      /* Flip the sign bit to compare signed ranges with the unsigned interval kernel. */
      r->tag = (uint32_t)first ^ 0x80000000U;
      r->last = (uint32_t)last ^ 0x80000000U;
    }
    r->next = *head;
    *head = r;
  } while (take(p, ","));
  return take(p, ";");
}
static span proto_type(parser *p) {
  bool absolute = take(p, ".");
  span first = token(p);
  if (!first.len || !femu_ps_filter_is_ident_start(first.ptr[0])) return (span){0};
  bool more = take(p, ".");
  if (!absolute && !more) return first;
  femu_ps_buf_t name;
  femu_ps_buf_init(&name);
  if (absolute) femu_ps_buf_str(&name, ".");
  femu_ps_buf_slice(&name, first);
  bool valid = true;
  if (more) {
    do {
      span part = token(p);
      if (!ident(part)) { valid = false; break; }
      femu_ps_buf_str(&name, ".");
      femu_ps_buf_slice(&name, part);
    } while (take(p, "."));
  }
  span result = valid && !name.failed ? femu_ps_jv_copy(p->arena, femu_slice_from_bytes((uint8_t *)name.ptr, name.len))
                                      : (span){0};
  femu_ps_buf_free(&name);
  return result;
}
static ps_node *resolve_type(parser *p, span scope, span type) {
  if (type.ptr[0] == '.') return lookup(p->names, femu_slice_from_bytes(type.ptr + 1, type.len - 1), true);
  for (; scope.len; scope = parent_name(scope)) {
    for (ps_node *d = p->names; d; d = d->named)
      if (d->name.len == scope.len + 1 + type.len && d->name.ptr[scope.len] == '.' &&
          femu_ps_text_equals(d->name.ptr, scope.len, scope.ptr, scope.len) &&
          femu_ps_text_equals(d->name.ptr + scope.len + 1, type.len, type.ptr, type.len))
        return d;
  }
  return lookup(p->names, type, true);
}
static bool proto_field_type(parser *p, ps_node *n, ps_node *f, span group) {
  f->oneof = group;
  ps_node *value = f;
  if (!group.len && take(p, "map")) {
    if (!take(p, "<"))
      return false;
    span key_type = token(p);
    if (!key_type.len || !femu_ps_filter_is_ident_start(key_type.ptr[0])) return false;
    kind key = primitive(key_type, true);
    if (!(key == PS_SC_STRING || key == PS_SC_BOOL || key == PS_SC_INT || key == PS_SC_LONG || (key >= PS_SC_UINT && key <= PS_SC_SFIX64)) || !take(p, ","))
      return false;
    ps_node *entry = node(p, PS_SC_RECORD), *key_field = node(p, key);
    value = node(p, PS_SC_INVALID);
    if (!entry || !key_field || !value)
      return false;
    entry->type_name = n->name;
    entry->named = p->names;
    p->names = entry;
    entry->child = key_field;
    key_field->name = femu_slice_from_cstr("key");
    key_field->tag = 1;
    key_field->next = value;
    value->name = femu_slice_from_cstr("value");
    value->tag = 2;
    f->k = PS_SC_RECORD;
    f->ref = entry;
    f->map = true;
  } else if (!group.len) {
    f->repeated = take(p, "repeated");
    f->required = !f->repeated && take(p, "required");
    if (f->required && p->proto3)
      return false;
    if (!f->repeated && !f->required && !take(p, "optional") && !p->proto3)
      return false;
  }
  span type = proto_type(p);
  if (!type.len) return false;
  value->k = primitive(type, true);
  if (!value->k) value->type_name = type;
  if (f->map && !take(p, ">"))
    return false;
  return true;
}
static ps_node *proto_decl(parser *p, kind k, unsigned depth, span scope) {
  if (depth > 48)
    return NULL;
  ps_node *n = node(p, k);
  if (!n)
    return NULL;
  span local = token(p);
  if (!ident(local)) return NULL;
  n->name = qualified(p, scope, local);
  if (!n->name.len || lookup(p->names, n->name, true) || !take(p, "{"))
    return NULL;
  n->named = p->names;
  p->names = n;
  ps_node **tail = &n->child;
  ps_node *reserved = NULL;
  bool allow_alias = false;
  span group = {0};
  ps_node **group_start = NULL;
  for (;;) {
    if (take(p, "}")) {
      if (!group.len)
        break;
      if (tail == group_start)
        return NULL;
      group = (span){0};
      continue;
    }
    bool option = take(p, "option");
    if (option && k == PS_SC_ENUM && take(p, "allow_alias")) {
      if (!take(p, "=")) return NULL;
      allow_alias = take(p, "true");
      if ((!allow_alias && !take(p, "false")) || !take(p, ";")) return NULL;
      continue;
    }
    if (!option && !group.len && take(p, "reserved")) {
      if (!reservations(p, &reserved, k == PS_SC_ENUM)) return NULL;
      continue;
    }
    if (option) {
      if (!proto_statement(p, option))
        return NULL;
      continue;
    }
    if (k == PS_SC_RECORD && !group.len && take(p, "oneof")) {
      group_start = tail;
      group = token(p);
      if (!ident(group) || !take(p, "{"))
        return NULL;
      continue;
    }
    if (k == PS_SC_RECORD) {
      kind nested = take(p, "message") ? PS_SC_RECORD : take(p, "enum") ? PS_SC_ENUM : PS_SC_INVALID;
      if (nested) {
        if (group.len) return NULL;
        if (!proto_decl(p, nested, depth + 1, n->name))
          return NULL;
        continue;
      }
    }
    ps_node *f = node(p, PS_SC_INVALID);
    if (!f)
      return NULL;
    if (k == PS_SC_RECORD && !proto_field_type(p, n, f, group)) return NULL;
    f->name = token(p);
    if (!ident(f->name) || lookup(n->child, f->name, false) || !take(p, "="))
      return NULL;
    int32_t id;
    span num = token(p);
    if (!femu_ps_parse_i32(num.ptr, num.len, &id) || !field_options(p, f) || !take(p, ";"))
      return NULL;
    if (k == PS_SC_RECORD && (id < 1 || id > 536870911 || (id >= 19000 && id <= 19999)))
      return NULL;
    if (k == PS_SC_ENUM && p->proto3 && !n->child && id != 0)
      return NULL;
    f->tag = (uint32_t)id;
    *tail = f;
    tail = &f->next;
  }
  for (ps_node *f = n->child; f; f = f->next) {
    for (ps_node *r = reserved; r; r = r->next)
      if (r->name.len ? femu_slice_eq(r->name, f->name) : femu_ps_schema_reserved(f->tag ^ 0x80000000U, r->tag, r->last))
        return NULL;
    if (!allow_alias)
      for (ps_node *a = n->child; a != f; a = a->next)
        if (a->tag == f->tag) return NULL;
  }
  return k == PS_SC_ENUM && !n->child ? NULL : n;
}
static ps_node *proto(parser *p) {
  if (take(p, "syntax")) {
    if (!take(p, "="))
      return NULL;
    const char *quote = take(p, "\"") ? "\"" : take(p, "'") ? "'" : NULL;
    span syntax = token(p);
    p->proto3 = femu_ps_text_equals(syntax.ptr, syntax.len, (const uint8_t *)"proto3", 6);
    if (!quote || (!p->proto3 && !eq(syntax, "proto2")) || !take(p, quote) || !take(p, ";"))
      return NULL;
  }
  if (take(p, "package")) {
    p->scope = proto_type(p);
    if (!p->scope.len || p->scope.ptr[0] == '.') return NULL;
    if (!take(p, ";"))
      return NULL;
  }
  ps_node *root = NULL;
  while (p->input.len) {
    if (take(p, ";"))
      continue;
    if (take(p, "option")) {
      if (!proto_statement(p, true))
        return NULL;
    } else if (take(p, "enum")) {
      if (!proto_decl(p, PS_SC_ENUM, 0, p->scope))
        return NULL;
    } else if (take(p, "message")) {
      /* The last top-level message is the payload type. */
      if (!(root = proto_decl(p, PS_SC_RECORD, 0, p->scope)))
        return NULL;
    } else if (token(p).len)
      return NULL;
  }
  for (ps_node *d = p->names; d; d = d->named)
    if (d->k == PS_SC_RECORD)
      for (ps_node *f = d->child; f; f = f->next) {
        if (!f->k) {
          f->ref = resolve_type(p, d->name.len ? d->name : d->type_name, f->type_name);
          if (!f->ref)
            return NULL;
          f->k = f->ref->k;
        }
        if (!f->alias.len) {
          uint8_t *buf = femu_arena_alloc_aligned(p->arena, f->name.len, 1);
          if (!buf)
            return NULL;
          size_t len = 0;
          bool upper = false;
          for (size_t i = 0; i < f->name.len; i++) {
            uint8_t c = f->name.ptr[i];
            if (c == '_') {
              upper = true;
              continue;
            }
            buf[len++] = upper && c >= 'a' && c <= 'z' ? c - 32 : c;
            upper = false;
          }
          f->alias = femu_slice_from_bytes(buf, len);
        }
        for (ps_node *a = d->child; a != f; a = a->next)
          if ((f->alias.len && femu_slice_eq(f->alias, a->alias)) ||
              femu_slice_eq(f->alias, a->name) || femu_slice_eq(f->name, a->alias))
            return NULL;
      }
  return root;
}

static bool numeric_value(kind k, const json *v, bool proto_json) {
  if (k == PS_SC_FLOAT || k == PS_SC_DOUBLE) {
    if (proto_json && v->kind == FEMU_JSON_STRING) {
      span text = str(v);
      if (eq(text, "NaN") || eq(text, "Infinity") || eq(text, "-Infinity")) return true;
      /* Only parse numeric candidates, never a nested JSON container. */
      if (!text.len || (text.ptr[0] != '-' && (text.ptr[0] < '0' || text.ptr[0] > '9')) ||
          femu_ps_filter_is_space(text.ptr[text.len - 1])) return false;
      femu_arena_t arena;
      if (!femu_arena_init(&arena, 256)) return false;
      json number;
      bool ok = femu_json_parse(text, &arena, &number) == FEMU_JSON_OK &&
                (number.kind == FEMU_JSON_INT64 || number.kind == FEMU_JSON_UINT64 ||
                 (number.kind == FEMU_JSON_DOUBLE && (k == PS_SC_DOUBLE ||
                  (number.u.double_val >= -FLT_MAX && number.u.double_val <= FLT_MAX))));
      femu_arena_destroy(&arena);
      return ok;
    }
    return v->kind == FEMU_JSON_INT64 || v->kind == FEMU_JSON_UINT64 ||
           (v->kind == FEMU_JSON_DOUBLE &&
            (!proto_json || k == PS_SC_DOUBLE || (v->u.double_val >= -FLT_MAX && v->u.double_val <= FLT_MAX)));
  }
  bool positive = k == PS_SC_UINT || k == PS_SC_ULONG || k == PS_SC_FIX32 || k == PS_SC_FIX64;
  bool narrow = k == PS_SC_INT || k == PS_SC_UINT || k == PS_SC_FIX32 || k == PS_SC_SFIX32;
  if (v->kind == FEMU_JSON_UINT64)
    return positive && !narrow;
  if (proto_json && v->kind == FEMU_JSON_STRING) {
    span s = str(v);
    size_t i = 0;
    uint64_t x = 0;
    bool neg = s.len && s.ptr[0] == '-';
    if (neg)
      i++;
    if (i == s.len || (neg && positive))
      return false;
    for (; i < s.len; i++) {
      unsigned digit = (unsigned)s.ptr[i] - 48U;
      if (digit > 9 || x > (UINT64_MAX - digit) / 10)
        return false;
      x = x * 10 + digit;
    }
    if (narrow)
      return positive ? x <= UINT32_MAX : x <= (uint64_t)INT32_MAX + neg;
    return positive || x <= (uint64_t)INT64_MAX + neg;
  }
  return v->kind == FEMU_JSON_INT64 && femu_ps_schema_int(v->u.int64_val, narrow, positive);
}
static bool fixed_json(ps_node *n, const json *v) {
  /* Avro encodes each byte as one Unicode character in U+0000..U+00FF. */
  span text = str(v);
  size_t count = 0;
  for (size_t i = 0; i < text.len; count++) {
    size_t step;
    if (femu_ps_utf8_scalar_at(text.ptr, text.len, i, &step) > 255 || !step) return false;
    i += step;
  }
  return count == n->tag;
}
static bool json_record(ps_node *n, const json *v, bool proto_json, unsigned depth, validation_error *missing) {
  if (v->kind != FEMU_JSON_OBJECT)
    return false;
  size_t matched = 0;
  for (ps_node *a = n->child; a; a = a->next) {
    const json *field = femu_json_object_get(v, a->name);
    if (!field && proto_json && a->alias.len) field = femu_json_object_get(v, a->alias);
    if (!field) {
      if (a->required) {
        missing->field = a->name;
        return false;
      }
      continue;
    }
    matched++;
    if (proto_json && !a->required && field->kind == FEMU_JSON_NULL)
      continue;
    if (a->oneof.len) {
      for (ps_node *b = n->child; b != a; b = b->next) {
        if (!femu_ps_text_equals(b->oneof.ptr, b->oneof.len, a->oneof.ptr, a->oneof.len))
          continue;
        const json *prior = femu_json_object_get(v, b->name);
        if (!prior && b->alias.len) prior = femu_json_object_get(v, b->alias);
        if (prior && prior->kind != FEMU_JSON_NULL)
          return false;
      }
    }
    if (a->repeated) {
      if (field->kind != FEMU_JSON_ARRAY)
        return false;
      for (size_t i = 0; i < field->u.array_val.count; i++)
        if (!json_value(a, &field->u.array_val.items[i], true, depth + 1, missing))
          return false;
    } else if (!json_value(a, field, proto_json, depth + 1, missing))
      return false;
  }
  return matched == v->u.object_val.count;
}
static bool json_value(ps_node *n, const json *v, bool proto_json, unsigned depth, validation_error *missing) {
  if (depth > 64)
    return false;
  if (proto_json && n->map) {
    if (v->kind != FEMU_JSON_OBJECT)
      return false;
    ps_node *key = n->ref->child;
    for (size_t i = 0; i < v->u.object_val.count; i++) {
      span name = v->u.object_val.members[i].key;
      json text = {.kind = FEMU_JSON_STRING, .u.str_val = name};
      if (key->k == PS_SC_BOOL ? !eq(name, "true") && !eq(name, "false")
                         : key->k != PS_SC_STRING && !numeric_value(key->k, &text, true))
        return false;
      if (!json_value(key->next, v->u.object_val.members[i].value, true, depth + 1, missing))
        return false;
    }
    return true;
  }
  if (n->ref)
    n = n->ref;
  kind k = n->k;
  switch (k) {
  case PS_SC_NIL:
    return v->kind == FEMU_JSON_NULL;
  case PS_SC_BOOL:
    return v->kind == FEMU_JSON_BOOL;
  case PS_SC_STRING:
    return v->kind == FEMU_JSON_STRING;
  case PS_SC_FIXED:
    return fixed_json(n, v);
  case PS_SC_BYTES: {
    size_t decoded;
    return v->kind == FEMU_JSON_STRING &&
           (!proto_json || femu_ea_base64_size(str(v).ptr, str(v).len, &decoded));
  }
  case PS_SC_FLOAT:
  case PS_SC_DOUBLE:
    return numeric_value(k, v, proto_json);
  case PS_SC_ENUM:
    if (v->kind == FEMU_JSON_STRING)
      return lookup(n->child, str(v), false) != NULL;
    if (proto_json && v->kind == FEMU_JSON_INT64 && femu_ps_schema_int(v->u.int64_val, true, false))
      for (ps_node *a = n->child; a; a = a->next)
        if (femu_ps_pb_int32_from_varint(a->tag) == v->u.int64_val)
          return true;
    return false;
  case PS_SC_UNION:
    /* Avro JSON wraps every non-null branch in a single-key object. */
    for (ps_node *a = n->child; a; a = a->next) {
      if (a->k == PS_SC_NIL && v->kind == FEMU_JSON_NULL) return true;
      static const char *const names[] = {"", "", "boolean", "int", "long", "float", "double", "bytes", "string"};
      span branch = a->k <= PS_SC_STRING ? femu_slice_from_cstr(names[a->k]) : a->alias;
      span short_name = branch;
      size_t prefix = femu_ps_schema_local(branch.ptr, branch.len);
      if (prefix) short_name = femu_slice_from_bytes(branch.ptr + prefix, branch.len - prefix);
      if (branch.len && v->kind == FEMU_JSON_OBJECT && v->u.object_val.count == 1 &&
          (femu_slice_eq(v->u.object_val.members[0].key, branch) || femu_slice_eq(v->u.object_val.members[0].key, short_name)))
        return json_value(a, v->u.object_val.members[0].value, false, depth + 1, missing);
    }
    if (v->kind == FEMU_JSON_UINT64 || (v->kind == FEMU_JSON_INT64 && v->u.int64_val >= 0))
      missing->reason = "Invalid data in message: JSON object with type number_unsigned does not match schema which expected object.";
    return false;
  case PS_SC_ARRAY:
    if (v->kind != FEMU_JSON_ARRAY)
      return false;
    for (size_t i = 0; i < v->u.array_val.count; i++)
      if (!json_value(n->child, &v->u.array_val.items[i], proto_json, depth + 1, missing))
        return false;
    return true;
  case PS_SC_MAP:
    if (v->kind != FEMU_JSON_OBJECT)
      return false;
    for (size_t i = 0; i < v->u.object_val.count; i++)
      if (!json_value(n->child, v->u.object_val.members[i].value, false, depth + 1, missing))
        return false;
    return true;
  case PS_SC_RECORD:
    return json_record(n, v, proto_json, depth, missing);
  default:
    return numeric_value(k, v, proto_json);
  }
}
static bool varint(span *s, uint64_t *out) {
  if (!s->len || s->len > UINT32_MAX) return false;
  uint32_t next = 0, size = (uint32_t)s->len;
  if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)s->ptr, size, 0, size, out, &next) != 0) return false;
  s->ptr += next;
  s->len -= next;
  return true;
}
static bool consume(span *s, uint64_t size, span *part) {
  if (s->len > UINT32_MAX || !femu_ps_pb_len_fits(size, 0, (uint32_t)s->len))
    return false;
  *part = femu_slice_from_bytes(s->ptr, (size_t)size);
  if (size)
    s->ptr += size;
  s->len -= size;
  return true;
}
static bool av_binary(ps_node *n, span *s, unsigned depth, size_t *budget) {
  if (depth > 64 || !*budget)
    return false;
  --*budget;
  if (n->ref)
    n = n->ref;
  uint64_t u;
  span part;
  switch (n->k) {
  case PS_SC_FIXED:
    return consume(s, n->tag, &part);
  case PS_SC_NIL:
    return true;
  case PS_SC_BOOL:
    return consume(s, 1, &part) && *part.ptr <= 1;
  case PS_SC_FLOAT:
  case PS_SC_DOUBLE:
    return consume(s, n->k == PS_SC_FLOAT ? 4 : 8, &part);
  case PS_SC_RECORD:
    for (ps_node *a = n->child; a; a = a->next)
      if (!av_binary(a, s, depth + 1, budget))
        return false;
    return true;
  case PS_SC_MAP:
  case PS_SC_ARRAY:
    while (varint(s, &u)) {
      int64_t count = femu_ps_schema_zigzag(u);
      if (!count)
        return true;
      span *block = s;
      if (count < 0) {
        if (count == INT64_MIN || !varint(s, &u) || (u & 1) || !consume(s, u / 2, &part))
          return false;
        count = -count;
        block = &part;
      }
      while (count--) {
        if (n->k == PS_SC_MAP) {
          ps_node key = {.k = PS_SC_STRING};
          if (!av_binary(&key, block, depth + 1, budget))
            return false;
        }
        if (!av_binary(n->child, block, depth + 1, budget))
          return false;
      }
      if (block != s && block->len)
        return false;
    }
    return false;
  default:
    break;
  }
  if (!varint(s, &u))
    return false;
  if (n->k == PS_SC_LONG || n->k == PS_SC_INT)
    return femu_ps_schema_int(femu_ps_schema_zigzag(u), n->k == PS_SC_INT, false);
  if (u & 1)
    return false;
  u /= 2;
  if (n->k == PS_SC_BYTES || n->k == PS_SC_STRING)
    return consume(s, u, &part) && (n->k == PS_SC_BYTES || femu_utf8_validate(part.ptr, part.len));
  ps_node *a = n->child;
  while (a && u) {
    a = a->next;
    u--;
  }
  return a && (n->k == PS_SC_ENUM || av_binary(a, s, depth + 1, budget));
}
static bool pb_binary(ps_node *n, span s, unsigned depth, validation_error *missing) {
  if (depth > 64)
    return false;
  if (n->ref)
    n = n->ref;
  /* A field consumes one of the parser's 4096 nodes. */
  uint8_t seen[512] = {0};
  while (s.len) {
    const uint8_t *tag_start = s.ptr;
    uint64_t key, u;
    uint32_t tag;
    uint8_t actual;
    if (!varint(&s, &key) || femu_ps_pb_key_split(key, &tag, &actual) != 0)
      return false;
    ps_node *a = n->child;
    size_t idx = 0;
    while (a && a->tag != tag) {
      idx++;
      a = a->next;
    }
    if (!a) {
      missing->tag_position = (size_t)(tag_start - missing->base);
      missing->position = (size_t)(s.ptr - missing->base);
      return false;
    }
    seen[idx / 8] |= 1U << (idx % 8);
    kind k = a->k;
    unsigned wire = (k == PS_SC_STRING || k == PS_SC_BYTES || k == PS_SC_RECORD)   ? 2
                    : (k == PS_SC_FLOAT || k == PS_SC_FIX32 || k == PS_SC_SFIX32)  ? 5
                    : (k == PS_SC_DOUBLE || k == PS_SC_FIX64 || k == PS_SC_SFIX64) ? 1
                                                                 : 0;
    if (!femu_ps_schema_wire(wire, actual, a->repeated))
      return false;
    span part;
    if (actual == 2) {
      if (!varint(&s, &u) || !consume(&s, u, &part))
        return false;
      if (k == PS_SC_STRING && !femu_utf8_validate(part.ptr, part.len))
        return false;
      if (k == PS_SC_RECORD && !pb_binary(a, part, depth + 1, missing))
        return false;
      if (wire == 0) {
        while (part.len)
          if (!varint(&part, &u))
            return false;
      }
      if ((wire == 1 && part.len % 8) || (wire == 5 && part.len % 4))
        return false;
    } else if (wire == 0) {
      if (!varint(&s, &u))
        return false;
    } else if (!consume(&s, wire == 1 ? 8 : 4, &part))
      return false;
  }
  size_t idx = 0;
  for (ps_node *a = n->child; a; a = a->next, idx++)
    if (a->required && !(seen[idx / 8] & (1U << (idx % 8))))
      return false;
  return true;
}
static bool accepts(ps_schema *s, int encoding, span data, validation_error *missing) {
  if (encoding == 2) {
    size_t budget = 1000000;
    return s->type == 1 ? pb_binary(s->root, data, 0, missing) : av_binary(s->root, &data, 0, &budget) && !data.len;
  }
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 1024))
    return false;
  json v;
  bool ok = encoding == 1 && femu_json_parse(data, &arena, &v) == FEMU_JSON_OK &&
            json_value(s->root, &v, s->type == 1, 0, missing);
  femu_arena_destroy(&arena);
  return ok;
}

static void release_schema(ps_schema *s) {
  femu_arena_destroy(&s->arena);
  free(s);
}
void femu_ps_schema_clear(femu_ps_registry_t *reg, femu_ps_project_pred_t match, void *ctx) {
  ps_schema **head = femu_ps_schemas(reg);
  while (*head) {
    ps_schema *s = *head;
    if (!match || match(ctx, s->project)) {
      if (match) femu_ps_schema_detach(reg, s->name);
      *head = s->next;
      release_schema(s);
    } else
      head = &s->next;
  }
}
static ps_schema **position(femu_ps_registry_t *reg, span name) {
  ps_schema **l = femu_ps_schemas(reg);
  while (*l && femu_slice_cmp((*l)->name, name) < 0)
    l = &(*l)->next;
  return l;
}
static bool resource_error(femu_ps_error_t *err, span name, bool duplicate) {
  femu_ps_buf_t b;
  femu_ps_buf_init(&b);
  femu_ps_buf_str(&b,
                  duplicate ? "Resource already exists in the project (resource=" : "Resource not found (resource=");
  femu_ps_buf_slice(&b, name);
  femu_ps_buf_str(&b, ").");
  return femu_ps_fail_buf(err, duplicate ? FEMU_PS_ALREADY_EXISTS : FEMU_PS_NOT_FOUND, &b);
}
bool femu_ps_schema_reference(femu_ps_registry_t *reg, femu_ps_schema_settings_t settings,
                              uint64_t *generation, femu_ps_error_t *err) {
  if (generation) *generation = 0;
  span name = settings.name;
  if (!name.len && !settings.first.len && !settings.last.len && !settings.encoding)
    return true;
  if (!name.len || eq(name, "_deleted-schema_") || (settings.encoding != 1 && settings.encoding != 2))
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "Invalid schema settings.");
  ps_schema *s = *position(reg, name);
  if (!s || !femu_slice_eq(name, s->name))
    return resource_error(err, name, false);
  if ((settings.first.len && !femu_slice_eq(settings.first, s->revision)) ||
      (settings.last.len && !femu_slice_eq(settings.last, s->revision)))
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "Invalid schema revision.");
  if (generation) *generation = s->generation;
  return true;
}
#define BAD_DATA "Invalid data in message: Message failed schema validation."
static bool check_message(ps_schema *s, ps_request q, bool publish, femu_ps_error_t *err) {
  validation_error missing = {.base = q.message.ptr};
  if (accepts(s, q.encoding, q.message, &missing))
    return true;
  femu_ps_buf_t b;
  femu_ps_buf_init(&b);
  if (missing.reason)
    femu_ps_buf_str(&b, missing.reason);
  else if (q.encoding == 2 && s->type == 1)
    femu_ps_buf_str(&b, "Invalid data in message: Could not parse binary message.");
  else if (missing.field.len) {
    femu_ps_buf_str(&b, "Invalid data in message: Field was not found in JSON object: ");
    femu_ps_buf_slice(&b, missing.field);
    femu_ps_buf_str(&b, ".");
  } else
    femu_ps_buf_str(&b, BAD_DATA);
  if (publish && err) {
    femu_ps_buf_t info;
    femu_ps_buf_init(&info);
    femu_ps_buf_str(&info, "Could not validate message with any schema revision for schema: ");
    femu_ps_buf_slice(&info, s->name);
    femu_ps_buf_str(&info, ", last checked revision: revision_id=");
    femu_ps_buf_slice(&info, s->revision);
    femu_ps_buf_str(&info, " failed with status: ");
    if (!b.failed) femu_ps_buf_str(&info, b.ptr);
    femu_ps_buf_free(&b);
    femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, BAD_DATA);
    if (info.failed)
      femu_ps_buf_free(&info);
    else
      err->revision_info = info.ptr;
  } else
    femu_ps_fail_buf(err, FEMU_PS_INVALID_ARGUMENT, &b);
  if (err) {
    err->schema_reason = s->type == 1 ? (q.encoding == 2 ? "INVALID_BINARY_PROTO_MESSAGE" : "INVALID_JSON_PROTO_MESSAGE")
                                     : (q.encoding == 2 ? "INVALID_BINARY_AVRO_MESSAGE" : "INVALID_JSON_AVRO_MESSAGE");
    err->tag_position = missing.tag_position;
    err->position = missing.position;
  }
  return false;
}
bool femu_ps_schema_publish(femu_ps_registry_t *reg, femu_ps_schema_settings_t settings, const femu_ps_message_t *messages,
                            size_t count, span *revision, femu_ps_error_t *err) {
  span name = settings.name;
  ps_schema *s = *position(reg, name);
  if (!s || !femu_slice_eq(name, s->name))
    return femu_ps_fail(err, FEMU_PS_NOT_FOUND, "The schema associated with the topic has been deleted.");
  if (!femu_ps_schema_reference(reg, settings, NULL, err))
    return false;
  *revision = s->revision;
  for (size_t i = 0; i < count; i++) {
    ps_request q = {.encoding = settings.encoding, .message = messages[i].data};
    if (!check_message(s, q, true, err))
      return false;
  }
  return true;
}
static bool compile_schema(ps_schema *s, ps_request q, femu_ps_error_t *err) {
  if (femu_ps_byte_end(q.definition.ptr, q.definition.len, 0, 0) < q.definition.len)
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT,
                        q.type == 1 ? "Invalid schema definition: Could not parse schema."
                                    : "AVRO schema definition is not valid: Tried to parse invalid JSON.");
  s->type = q.type;
  s->definition = femu_ps_jv_copy(&s->arena, q.definition);
  if (s->definition.len != q.definition.len)
    return femu_ps_fail_oom(err);
  parser p = {.arena = &s->arena, .input = s->definition};
  if (q.type == 1) {
    s->root = proto(&p);
    return s->root || femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "Invalid schema definition: Could not parse schema.");
  }
  if (q.type != 2)
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "Invalid schema type.");
  json v;
  if (femu_json_parse(s->definition, &s->arena, &v) != FEMU_JSON_OK)
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT,
                        "AVRO schema definition is not valid: Tried to parse invalid JSON.");
  s->root = avro(&p, &v, (span){0});
  if (s->root) return true;
  return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, v.kind == FEMU_JSON_OBJECT && !v.u.object_val.count
                      ? "AVRO schema definition is not valid: Empty string provided for schema: {}"
                      : "AVRO schema definition is not valid: Invalid schema.");
}
bool femu_ps_schema_call(femu_ps_registry_t *reg, ps_request q, int64_t now, ps_result *out, femu_ps_error_t *err) {
  *out = (ps_result){0};
  if (!femu_ps_validate_project(q.project, err))
    return false;
  if (q.action == SC_LIST) {
    if (q.size < 0)
      return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "Invalid page size.");
    size_t limit = q.size ? (size_t)q.size : 100;
    ps_schema *start = *femu_ps_schemas(reg);
    if (q.token.len) {
      femu_arena_t arena;
      span cursor, project, id;
      if (!femu_arena_init(&arena, 1024))
        return femu_ps_fail_oom(err);
      bool valid = q.token.len <= 768 && femu_base64url_decode(q.token, &arena, &cursor) == FEMU_CRYPTO_OK &&
                   femu_ps_name_split(cursor, "schemas", &project, &id) && femu_slice_eq(project, q.project) &&
                   femu_ps_schema_id_size(id.len, id.len >= 4 && !memcmp(id.ptr, "goog", 4));
      for (size_t i = 0; valid && i < id.len; i++)
        valid = femu_ps_schema_id_byte(id.ptr[i], !i);
      if (valid)
        start = *position(reg, cursor);
      femu_arena_destroy(&arena);
      if (!valid)
        return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "Invalid page token.");
    }
    for (ps_schema *s = start; s; s = s->next) {
      if (!femu_slice_eq(s->project, q.project))
        continue;
      if (out->count == limit) {
        out->token = s->cursor;
        break;
      }
      if (!out->count)
        out->first = s;
      out->count++;
    }
    return true;
  }
  if (q.action == SC_GET || q.action == SC_DELETE || (q.action == SC_MESSAGE && q.name.len)) {
    ps_schema **slot = position(reg, q.name), *s = *slot;
    if (!s || !femu_slice_eq(q.name, s->name) || !femu_slice_eq(s->project, q.project))
      return resource_error(err, q.name, false);
    if (q.action == SC_MESSAGE)
      return check_message(s, q, false, err);
    if (q.action == SC_DELETE) {
      femu_ps_schema_detach(reg, s->name);
      *slot = s->next;
      release_schema(s);
    } else {
      out->first = s;
      out->count = 1;
    }
    return true;
  }
  ps_schema *s = calloc(1, sizeof(*s));
  if (!s || !femu_arena_init(&s->arena, 2048)) {
    free(s);
    return femu_ps_fail_oom(err);
  }
  bool ok = compile_schema(s, q, err);
  if (!ok || q.action != SC_CREATE) {
    if (ok && q.action == SC_MESSAGE)
      ok = check_message(s, q, false, err);
    release_schema(s);
    return ok;
  }
  bool valid = femu_ps_schema_id_size(q.id.len, q.id.len >= 4 && !memcmp(q.id.ptr, "goog", 4));
  for (size_t i = 0; valid && i < q.id.len; i++)
    valid = femu_ps_schema_id_byte(q.id.ptr[i], !i);
  if (!valid) {
    release_schema(s);
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "Invalid schema ID.");
  }
  femu_ps_buf_t b;
  femu_ps_buf_init(&b);
  femu_ps_buf_str(&b, "projects/");
  femu_ps_buf_slice(&b, q.project);
  femu_ps_buf_str(&b, "/schemas/");
  femu_ps_buf_slice(&b, q.id);
  if (!b.failed)
    s->name = femu_ps_jv_copy(&s->arena, femu_slice_from_bytes((const uint8_t *)b.ptr, b.len));
  femu_ps_buf_free(&b);
  if (!s->name.len) {
    release_schema(s);
    return femu_ps_fail_oom(err);
  }
  ps_schema **slot = position(reg, s->name);
  if (*slot && femu_slice_eq((*slot)->name, s->name)) {
    release_schema(s);
    return resource_error(err, (*slot)->name, true);
  }
  s->project = femu_slice_from_bytes(s->name.ptr + 9, q.project.len);
  /* A frozen clock can give two distinct creations the same public revision. */
  static _Atomic uint64_t generations;
  s->generation = atomic_fetch_add_explicit(&generations, 1, memory_order_relaxed) + 1;
  s->created = now;
  /* Deterministic at a frozen emulator clock, including after a registry clone. */
  uint32_t hash = (uint32_t)now;
  for (size_t i = 0; i < s->name.len; i++)
    hash = hash * 33U + s->name.ptr[i];
  for (size_t i = 0; i < s->definition.len; i++)
    hash = hash * 33U + s->definition.ptr[i];
  char rev[16];
  snprintf(rev, sizeof rev, "%08x", (unsigned)hash);
  s->revision = femu_ps_jv_copy(&s->arena, femu_slice_from_cstr(rev));
  /* A cursor identifies the next name without relying on revision hash uniqueness. */
  char cursor[768]; /* projects/ + project (255) + /schemas/ + id (255), base64url encoded */
  size_t length = femu_ps_base64_nopad(s->name.ptr, s->name.len, true, cursor);
  s->cursor = femu_ps_jv_copy(&s->arena, femu_slice_from_bytes((const uint8_t *)cursor, length));
  if (!s->revision.len || !s->cursor.len) {
    release_schema(s);
    return femu_ps_fail_oom(err);
  }
  s->next = *slot;
  *slot = s;
  out->first = s;
  out->count = 1;
  return true;
}
