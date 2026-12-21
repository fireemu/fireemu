#include "femu_auth_saml_xml.h"
#include "femu_auth_saml_xml_rules.h"
#include "femu_slice.h"
#include <stdlib.h>

#define XML_URI "http://www.w3.org/XML/1998/namespace"
#define NS_URI "http://www.w3.org/2000/xmlns/"
#define WS " \t\r\n"
typedef struct {
  char *s;
  size_t n, cap;
} buffer;
typedef struct attr {
  char *prefix, *local, *value;
  const char *uri;
  struct attr *next;
} attr;
struct sx {
  enum { ELEMENT, TEXT, COMMENT, PI } kind;
  attr tag;
  sx *parent, *first, *next;
  buffer direct;
  size_t count;
};

static bool append(buffer *b, const char *p, size_t n) {
  if (!sx_room(b->n, n))
    return false;
  if (b->n + n + 1 > b->cap) {
    size_t cap = (b->n + n + 1) * 2;
    char *s = realloc(b->s, cap);
    if (!s)
      return false;
    b->s = s;
    b->cap = cap;
  }
  memcpy(b->s + b->n, p, n);
  b->n += n;
  b->s[b->n] = 0;
  return true;
}
#define PUT(b, s) append((b), (s), strlen(s))

static char *copy_part(const char *p, size_t n) {
  char *s = malloc(n + 1);
  if (s) {
    memcpy(s, p, n);
    s[n] = 0;
  }
  return s;
}

void sx_free(sx *node) {
  while (node) {
    sx *next = node->next;
    sx_free(node->first);
    for (attr *a = &node->tag; a;) {
      attr *tail = a->next;
      free(a->prefix);
      free(a->local);
      free(a->value);
      if (a != &node->tag)
        free(a);
      a = tail;
    }
    free(node->direct.s);
    free(node);
    node = next;
  }
}

bool sx_is(sx *node, const char *ns, const char *local) {
  return node && node->kind == ELEMENT && !strcmp(node->tag.uri, ns) && !strcmp(node->tag.local, local);
}
sx *sx_child(sx *node, const char *ns, const char *local) {
  for (sx *n = node ? node->first : NULL; n; n = n->next)
    if (sx_is(n, ns, local))
      return n;
  return NULL;
}
sx *sx_next(sx *node, const char *ns, const char *local) {
  for (sx *n = node ? node->next : NULL; n; n = n->next)
    if (sx_is(n, ns, local))
      return n;
  return NULL;
}
bool sx_contains(sx *node, const char *ns, const char *local) {
  if (sx_is(node, ns, local))
    return true;
  for (sx *n = node ? node->first : NULL; n; n = n->next)
    if (sx_searchable(n->kind, n->count) && sx_contains(n, ns, local))
      return true;
  return false;
}
const char *sx_text(sx *node) { return !node ? NULL : node->direct.s ? node->direct.s : ""; }
const char *sx_attr(sx *node, const char *name) {
  for (attr *a = node ? node->tag.next : NULL; a; a = a->next)
    if (!*a->prefix && !strcmp(a->local, name))
      return a->value;
  return NULL;
}

/* 参照展開後のUTF-8は元の参照より短い。外部実体とDTDは扱わない。 */
static bool decode(char *s, bool attribute) {
  char *out = s;
  while (*s) {
    if (*s != '&') {
      *out++ = (attribute && sx_space((unsigned char)*s)) ? ' ' : *s;
      s++;
      continue;
    }
    s++;
    if (*s != '#') {
      const char *names[] = {"lt;", "gt;", "amp;", "apos;", "quot;"};
      size_t i = 0;
      while (i < 5 && strncmp(s, names[i], strlen(names[i])))
        i++;
      if (i == 5)
        return false;
      *out++ = "<>&'\""[i];
      s += strlen(names[i]);
      continue;
    }
    s++;
    unsigned base = *s == 'x' ? 16 : 10;
    if (base == 16)
      s++;
    if (*s == ';')
      return false;
    uint32_t cp = 0;
    while (*s != ';') {
      if (!*s)
        return false;
      const char *digits = "0123456789abcdefABCDEF";
      const char *d = strchr(digits, *s++);
      if (!d)
        return false;
      unsigned digit = (unsigned)(d - digits);
      if (digit >= 16)
        digit -= 6;
      if (digit >= base)
        return false;
      cp = cp * base + digit;
      if (cp > 1114111)
        return false;
    }
    s++;
    if (!sx_scalar(cp))
      return false;
    if (cp < 128) {
      *out++ = (char)cp;
      continue;
    }
    unsigned shift = cp < 2048 ? 6 : cp < 65536 ? 12 : 18;
    *out++ = (char)((shift == 6 ? 192 : shift == 12 ? 224 : 240) | (cp >> shift));
    while (shift) {
      shift -= 6;
      *out++ = (char)(128 | ((cp >> shift) & 63));
    }
  }
  *out = 0;
  return true;
}

static bool qname(char **cursor, attr *a) {
  char *p = *cursor, *start = p;
  while (sx_name_byte((unsigned char)*p, p == start))
    p++;
  if (p == start)
    return false;
  a->prefix = copy_part(start, *p == ':' ? (size_t)(p - start) : 0);
  if (*p == ':') {
    start = ++p;
    while (sx_name_byte((unsigned char)*p, p == start))
      p++;
    if (p == start)
      return false;
  }
  a->local = copy_part(start, (size_t)(p - start));
  *cursor = p;
  return a->prefix && a->local;
}

static const char *binding(attr *a) {
  if (!strcmp(a->prefix, "xmlns"))
    return a->local;
  if (!*a->prefix && !strcmp(a->local, "xmlns"))
    return "";
  return NULL;
}
static const char *resolve(sx *node, const char *prefix) {
  if (strlen(prefix) == 3 && sx_xml_prefix((unsigned char)prefix[0], (unsigned char)prefix[1], (unsigned char)prefix[2]))
    return XML_URI;
  for (sx *n = node; n; n = n->parent)
    for (attr *a = n->tag.next; a; a = a->next) {
      const char *key = binding(a);
      if (key && !strcmp(prefix, key))
        return a->value;
    }
  return *prefix ? NULL : "";
}

static bool start_tag(sx *node, char **cursor) {
  if (!qname(cursor, &node->tag))
    return false;
  char *p = *cursor;
  attr *tail = &node->tag;
  while (sx_space((unsigned char)*p)) {
    p += strspn(p, WS);
    if (*p == '/' || *p == '>')
      break;
    tail->next = calloc(1, sizeof(attr));
    tail = tail->next;
    if (!tail || !qname(&p, tail))
      return false;
    p += strspn(p, WS);
    if (*p++ != '=')
      return false;
    p += strspn(p, WS);
    if (*p != '\'' && *p != '"')
      return false;
    char quote = *p++;
    char *end = strchr(p, quote);
    if (!end || memchr(p, '<', (size_t)(end - p)))
      return false;
    tail->value = copy_part(p, (size_t)(end - p));
    if (!tail->value || !decode(tail->value, true))
      return false;
    p = end + 1;
  }
  for (attr *a = &node->tag; a; a = a->next) {
    const char *key = a == &node->tag ? NULL : binding(a);
    if (key) {
      if (!strcmp(key, "xmlns") || (!*a->value && *key) || !strcmp(a->value, NS_URI) ||
          ((!strcmp(key, "xml")) != (!strcmp(a->value, XML_URI))))
        return false;
      a->uri = NS_URI;
    } else {
      a->uri = a != &node->tag && !*a->prefix ? "" : resolve(node, a->prefix);
      if (!a->uri)
        return false;
    }
    for (attr *b = node->tag.next; b && b != a && a != &node->tag; b = b->next)
      if (!strcmp(b->uri, a->uri) && !strcmp(b->local, a->local))
        return false;
  }
  *cursor = p;
  return true;
}

static bool content(sx *node, char **cursor, size_t depth, size_t *count) {
  char *p = *cursor;
  size_t before = *count;
  if (!sx_limits(++*count, depth, 0, 0))
    return false;
  if (*p != '<' || !strncmp(p, "<!--", 4) || !strncmp(p, "<![CDATA[", 9) || !strncmp(p, "<?", 2)) {
    bool raw = *p == '<';
    node->kind = TEXT;
    const char *close = "<";
    if (raw) {
      if (p[1] == '?') {
        node->kind = PI;
        p += 2;
        close = "?>";
      } else if (p[2] == '-') {
        node->kind = COMMENT;
        p += 4;
        close = "-->";
      } else {
        p += 9;
        close = "]]>";
      }
    }
    char *end = strstr(p, close);
    if (!end)
      return false;
    char *text = node->tag.value = copy_part(p, (size_t)(end - p));
    if (!text || (!raw && (strstr(text, "]]>") || !decode(text, false))))
      return false;
    if (node->kind == COMMENT && (strstr(text, "--") || (*text && text[strlen(text) - 1] == '-')))
      return false;
    if (node->kind == TEXT && (!node->parent || !PUT(&node->parent->direct, text)))
      return false;
    *cursor = end + (raw ? strlen(close) : 0);
  } else {
    p++;
    if (!start_tag(node, &p))
      return false;
    if (!strncmp(p, "/>", 2))
      *cursor = p + 2;
    else {
      if (*p++ != '>')
        return false;
      sx **child = &node->first;
      while (*p && strncmp(p, "</", 2)) {
        *child = calloc(1, sizeof(sx));
        if (!*child)
          return false;
        (*child)->parent = node;
        if (!content(*child, &p, depth + 1, count))
          return false;
        child = &(*child)->next;
      }
      if (!*p)
        return false;
      p += 2;
      if (*node->tag.prefix) {
        size_t len = strlen(node->tag.prefix);
        if (strncmp(p, node->tag.prefix, len) || p[len] != ':')
          return false;
        p += len + 1;
      }
      size_t len = strlen(node->tag.local);
      if (strncmp(p, node->tag.local, len))
        return false;
      p += len;
      p += strspn(p, WS);
      if (*p != '>')
        return false;
      *cursor = p + 1;
    }
  }
  node->count = *count - before;
  return true;
}

sx *sx_parse(char *xml) {
  if (!xml || strlen(xml) > 262144 || !femu_utf8_validate((const uint8_t *)xml, strlen(xml)))
    return NULL;
  size_t decl = 0, attrs = 0, nodes = 1;
  char *out = xml;
  for (char *p = xml; *p; p++) {
    if (!strncmp(p, "xmlns", 5))
      decl++;
    if (*p == '=')
      attrs++;
    if ((unsigned char)*p < 32 && !sx_space((unsigned char)*p))
      return NULL;
    if (*p == '\r') {
      *out++ = '\n';
      if (p[1] == '\n')
        p++;
    } else
      *out++ = *p;
  }
  *out = 0;
  if (!sx_limits(nodes, 2, decl, attrs))
    return NULL;
  if (!strncmp(xml, "\xef\xbb\xbf", 3))
    xml += 3;
  sx *root = NULL;
  for (;;) {
    xml += strspn(xml, WS);
    if (!*xml)
      return root;
    sx *n = calloc(1, sizeof(*n));
    if (!n || !content(n, &xml, 2, &nodes) || (n->kind == ELEMENT && root)) {
      sx_free(n);
      sx_free(root);
      return NULL;
    }
    if (n->kind == ELEMENT)
      root = n;
    else
      sx_free(n);
  }
}

static bool escaped(buffer *b, const char *s, bool attribute) {
  for (; *s; s++) {
    static const char *const entities[] = {NULL, "&amp;", "&lt;", "&gt;", "&quot;", "&#x9;", "&#xA;", "&#xD;"};
    const char *entity = entities[sx_escape_index((unsigned char)*s, attribute)];
    if (entity ? !PUT(b, entity) : !append(b, s, 1))
      return false;
  }
  return true;
}
static bool qualified(buffer *b, attr *a) {
  return (!*a->prefix || (PUT(b, a->prefix) && PUT(b, ":"))) && PUT(b, a->local);
}
static int attr_order(const void *x, const void *y) {
  const attr *a = *(attr *const *)x, *b = *(attr *const *)y;
  int cmp = strcmp(a->uri, b->uri);
  return cmp ? cmp : strcmp(a->local, b->local);
}
typedef struct {
  const char *key, *value;
} mapping;
typedef struct {
  buffer b;
  sx *omit;
  bool comments;
  const char *inclusive[64];
  size_t count;
} writer;

static bool render(writer *w, sx *n, const mapping *outer, size_t count) {
  buffer *b = &w->b;
  if (n == w->omit)
    return true;
  char *s = n->tag.value;
  if (n->kind == TEXT)
    return escaped(b, s, false);
  if (n->kind == COMMENT)
    return !w->comments || (PUT(b, "<!--") && PUT(b, s) && PUT(b, "-->"));
  if (n->kind == PI) {
    size_t len = strcspn(s, WS);
    if (!len || !PUT(b, "<?") || !append(b, s, len))
      return false;
    s += len;
    s += strspn(s, WS);
    return (!*s || (PUT(b, " ") && PUT(b, s))) && PUT(b, "?>");
  }
  if (!PUT(b, "<") || !qualified(b, &n->tag))
    return false;
  mapping shown[65];
  if (count)
    memcpy(shown, outer, count * sizeof(*outer));
  size_t num = 0;
  for (attr *a = n->tag.next; a; a = a->next)
    if (!binding(a))
      num++;
  attr **sorted = calloc(num + 1, sizeof(*sorted));
  if (!sorted)
    return false;
  size_t used = 0, total = 0;
  const char *keys[65];
  for (attr *a = &n->tag; a; a = a->next) {
    if (a != &n->tag) {
      if (binding(a))
        continue;
      sorted[total++] = a;
      if (!*a->prefix)
        continue;
    }
    if (!strcmp(a->prefix, "xml"))
      continue;
    size_t i = 0;
    while (i < used && strcmp(keys[i], a->prefix))
      i++;
    if (i == used) {
      if (used == 65)
        goto fail;
      keys[used++] = a->prefix;
    }
  }
  for (size_t j = 0; j < w->count; j++) {
    const char *key = w->inclusive[j];
    if (!resolve(n, key))
      continue;
    size_t i = 0;
    while (i < used && strcmp(keys[i], key))
      i++;
    if (i == used) {
      if (used == 65)
        goto fail;
      keys[used++] = key;
    }
  }
  for (size_t i = 0; i < used; i++) {
    for (size_t j = i + 1; j < used; j++)
      if (strcmp(keys[i], keys[j]) > 0) {
        const char *tmp = keys[i];
        keys[i] = keys[j];
        keys[j] = tmp;
      }
    const char *key = keys[i], *uri = resolve(n, key);
    if (!uri)
      goto fail;
    size_t j = 0;
    while (j < count && strcmp(shown[j].key, key))
      j++;
    if (!strcmp(j < count ? shown[j].value : "", uri))
      continue;
    if (j >= 65)
      goto fail;
    shown[j] = (mapping){key, uri};
    if (j == count)
      count++;
    if (!PUT(b, " xmlns") || (*key && (!PUT(b, ":") || !PUT(b, key))) || !PUT(b, "=\"") || !escaped(b, uri, true) ||
        !PUT(b, "\""))
      goto fail;
  }
  qsort(sorted, total, sizeof(*sorted), attr_order);
  for (size_t i = 0; i < total; i++) {
    attr *a = sorted[i];
    if (!PUT(b, " ") || !qualified(b, a) || !PUT(b, "=\"") || !escaped(b, a->value, true) || !PUT(b, "\""))
      goto fail;
  }
  free(sorted);
  if (!PUT(b, ">"))
    return false;
  for (sx *child = n->first; child; child = child->next)
    if (!render(w, child, shown, count))
      return false;
  return PUT(b, "</") && qualified(b, &n->tag) && PUT(b, ">");
fail:
  free(sorted);
  return false;
}

char *sx_c14n(sx *node, sx *omit, const char *list, bool comments) {
  if (!node || !sx_canonical_size(sx_is(node, "http://www.w3.org/2000/09/xmldsig#", "SignedInfo"), node->count))
    return NULL;
  writer w = {.omit = omit, .comments = comments};
  char *prefixes = copy_part(list ? list : "", list ? strlen(list) : 0);
  if (!prefixes)
    return NULL;
  char *p = prefixes;
  while (*(p += strspn(p, WS))) {
    char *key = p;
    p += strcspn(p, WS);
    if (*p)
      *p++ = 0;
    if (!strcmp(key, "#default"))
      key = "";
    size_t j = 0;
    while (j < w.count && strcmp(w.inclusive[j], key))
      j++;
    if (j == w.count) {
      if (j == 64) {
        free(prefixes);
        return NULL;
      }
      w.inclusive[w.count++] = key;
    }
  }
  bool ok = render(&w, node, NULL, 0);
  free(prefixes);
  if (!ok) {
    free(w.b.s);
    return NULL;
  }
  return w.b.s;
}
