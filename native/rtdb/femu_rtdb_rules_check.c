/* The static check the official emulator runs when rules are loaded: names, members, argument counts and types, and
 * operand types, each refused with its own text (fireemu-core-database/src/rules/check.rs).
 *
 * Types are sets, as there: a ternary has the union of its branches' types, and each check asks either whether a set
 * holds an allowed type (operands of `==`, `<`, `+`, `-`, method arguments, members), or whether it is exactly one
 * type (`!`, `&&`, `||`, a ternary's condition and the rule itself). `auth` and its members may be any JSON value;
 * `val()`, `getPriority()` and the query bounds are values known only at run time.
 *
 * The check recurses once per level of the tree, which the parser bounds at FEMU_RTDB_RULES_MAX_EXPRESSION_DEPTH. */

#include "femu_rtdb_bytes.h"
#include "femu_rtdb_rules.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_rtdb_path.h"

#define T_STR FEMU_RTDB_RULES_T_STR
#define T_NUM FEMU_RTDB_RULES_T_NUM
#define T_BOOL FEMU_RTDB_RULES_T_BOOL
#define T_NULL FEMU_RTDB_RULES_T_NULL
#define T_JSON FEMU_RTDB_RULES_T_JSON
#define T_DATA FEMU_RTDB_RULES_T_DATA
#define T_REGEX FEMU_RTDB_RULES_T_REGEX
#define T_QUERY FEMU_RTDB_RULES_T_QUERY
#define T_HTTP FEMU_RTDB_RULES_T_HTTP
#define T_ORDER_BY FEMU_RTDB_RULES_T_ORDER_BY

/* `auth` and any member of it. */
#define T_AUTH (T_STR | T_NUM | T_BOOL | T_JSON | FEMU_RTDB_RULES_T_EMPTY_OBJECT)
/* `val()` and the query bounds. */
#define T_DATA_VALUE (T_STR | T_NUM | T_BOOL | FEMU_RTDB_RULES_T_SENTINEL | T_NULL)

static const char *const kMethodNames[FEMU_RTDB_RULES_M_COUNT] = {
    "",        "val",        "child",    "parent",  "hasChild",    "hasChildren", "exists",
    "getPriority", "isNumber", "isString", "isBoolean", "contains", "beginsWith",  "endsWith",
    "replace", "toLowerCase", "toUpperCase", "matches", "isOrderByChild", "encodeURL",
};

const char *femu_rtdb_rules_method_name(femu_rtdb_rules_method_t method) {
  return (unsigned)method < (unsigned)FEMU_RTDB_RULES_M_COUNT ? kMethodNames[method] : "";
}

typedef femu_rtdb_rules_types_t types_t;

typedef struct {
  femu_rtdb_rules_rule_t *rule;
  const femu_rtdb_rules_name_t *wildcards;
  size_t wildcard_count;
  femu_rtdb_rules_expr_error_t *error;
  bool oom;
} checker_t;

static types_t types_of(uint16_t values)
  _ensures(return.values == values && return.first_method == 0 && return.methods == 0)
{
  types_t types = {values, (uint8_t)FEMU_RTDB_RULES_M_NONE, 0U};
  return types;
}

static types_t types_method(femu_rtdb_rules_method_t method)
  _requires(method < 20)
  _ensures(return.values == 0 && return.first_method == method && return.methods == (1U << method))
{
  types_t types = {0U, (uint8_t)method, 1U << (unsigned)method};
  return types;
}

/* Whether the set is exactly `value`. */
static bool types_is(types_t types, uint16_t value)
  _ensures(return == (types.values == value && types.methods == 0))
{
  return types.values == value && types.methods == 0U;
}

/* Whether the set holds one of `allowed`. */
static bool types_meets(types_t types, uint16_t allowed)
  _ensures(return == ((types.values & allowed) != 0))
{
  return (types.values & allowed) != 0U;
}

/* The union, in the order built: the first method of `a` stays the first. */
static types_t types_union(types_t a, types_t b)
  _ensures(return.values == (uint16_t)(a.values | b.values) && return.methods == (a.methods | b.methods))
  _ensures(return.first_method == (a.first_method != 0 ? a.first_method : b.first_method))
{
  types_t out = {(uint16_t)(a.values | b.values),
                 a.first_method != (uint8_t)FEMU_RTDB_RULES_M_NONE ? a.first_method : b.first_method,
                 a.methods | b.methods};
  return out;
}

/* Refuses with `prefix`, `len` bytes of `name` and `suffix` at `at`. Always false. */
static bool refuse_named(checker_t *c, uint32_t at, const char *prefix, const uint8_t *name, size_t len,
                         const char *suffix) {
  size_t prefix_len = strlen(prefix), suffix_len = strlen(suffix);
  char *message = (char *)femu_rtdb_rules_alloc(prefix_len + len + suffix_len + 1U);
  if (message == NULL) {
    c->oom = true;
    return false;
  }
  memcpy(message, prefix, prefix_len);
  if (len > 0U) memcpy(message + prefix_len, name, len);
  memcpy(message + prefix_len + len, suffix, suffix_len + 1U);
  c->error->at = at;
  c->error->second_unit = false;
  c->error->message = message;
  c->error->message_len = prefix_len + len + suffix_len;
  return false;
}

static bool refuse_at(checker_t *c, uint32_t at, const char *message) {
  return refuse_named(c, at, message, NULL, 0U, "");
}

#define text_is(c, node, text) \
  femu_rtdb_bytes_is((c)->rule->pool + (node)->text_off, (node)->text_len, FEMU_RTDB_LIT(text))

/* The method among `first..=last` that `node`'s text names, NONE when it names none. */
static femu_rtdb_rules_method_t method_named(const checker_t *c, const femu_rtdb_rules_expr_t *node,
                                             femu_rtdb_rules_method_t first, femu_rtdb_rules_method_t last) {
  for (unsigned m = (unsigned)first; m <= (unsigned)last; m++) {
    const char *name = kMethodNames[m];
    if (femu_rtdb_bytes_is(c->rule->pool + node->text_off, node->text_len, (const uint8_t *)name, strlen(name))) {
      return (femu_rtdb_rules_method_t)m;
    }
  }
  return FEMU_RTDB_RULES_M_NONE;
}

static femu_rtdb_rules_method_t snapshot_method(const checker_t *c, const femu_rtdb_rules_expr_t *node) {
  return method_named(c, node, FEMU_RTDB_RULES_M_VAL, FEMU_RTDB_RULES_M_IS_BOOLEAN);
}

static femu_rtdb_rules_method_t string_method(const checker_t *c, const femu_rtdb_rules_expr_t *node) {
  return method_named(c, node, FEMU_RTDB_RULES_M_CONTAINS, FEMU_RTDB_RULES_M_MATCHES);
}

static bool no_such(checker_t *c, const femu_rtdb_rules_expr_t *node) {
  return refuse_named(c, node->at, "No such method/property '", c->rule->pool + node->text_off, node->text_len, "'.");
}

static bool check_node(checker_t *c, uint32_t index, types_t *out);

/* Whether an operand may stand on the other side of an ordering: an ordering, the literal `null`, or a string
 * literal naming a valid path, which is replaced by the ordering it names (its keys joined by `/`). */
static bool ordering_operand(checker_t *c, femu_rtdb_rules_expr_t *node, types_t types) {
  if (types_is(types, T_ORDER_BY) || node->kind == FEMU_RTDB_RULES_EXPR_NULL) return true;
  if (node->kind != FEMU_RTDB_RULES_EXPR_STR) return false;
  /* As the official emulator reads such a path: segments between slashes, empty ones dropped, each a valid key.
   * `.priority` may end the path there; `.info` may not start it. The joined path is never longer than the text. */
  uint8_t *text = c->rule->pool + node->text_off;
  size_t joined = 0U;
  size_t i = 0U;
  femu_rtdb_path_t *path = (femu_rtdb_path_t *)femu_rtdb_rules_alloc(sizeof(*path));
  if (path == NULL) {
    c->oom = true;
    return false;
  }
  /* The literal is kept as it is unless it names a path: the join is tried on a copy of the lengths first. */
  size_t write = 0U;
  uint8_t *copy = (uint8_t *)femu_rtdb_rules_alloc((size_t)node->text_len + 1U);
  if (copy == NULL) {
    free(path);
    c->oom = true;
    return false;
  }
  while (i < node->text_len) {
    size_t end = i;
    while (end < node->text_len && text[end] != '/') end++;
    if (end > i) {
      if (write > 0U) copy[write++] = (uint8_t)'/';
      memcpy(copy + write, text + i, end - i);
      write += end - i;
    }
    i = end + 1U;
  }
  joined = write;
  femu_rtdb_limits_t limits = femu_rtdb_limits_production();
  bool names_path = femu_rtdb_path_parse(copy, joined, &limits, path) == FEMU_RTDB_OK && !femu_rtdb_path_is_info(path);
  if (names_path) {
    if (joined > 0U) memcpy(text, copy, joined);
    node->text_len = (uint32_t)joined;
    node->kind = (uint8_t)FEMU_RTDB_RULES_EXPR_ORDERING;
  }
  free(copy);
  free(path);
  return names_path;
}

static bool check_variable(checker_t *c, const femu_rtdb_rules_expr_t *node, types_t *out) {
  if (text_is(c, node, "auth")) {
    *out = types_of(T_AUTH);
  } else if (text_is(c, node, "now")) {
    *out = types_of(T_NUM);
  } else if (text_is(c, node, "newData") && c->rule->kind == (uint8_t)FEMU_RTDB_RULES_KIND_READ) {
    return refuse_at(c, node->at, "newData is invalid in .read expressions.");
  } else if (text_is(c, node, "root") || text_is(c, node, "data") || text_is(c, node, "newData")) {
    *out = types_of(T_DATA);
  } else if (text_is(c, node, "query")) {
    *out = types_of(T_QUERY);
  } else if (text_is(c, node, "http")) {
    *out = types_of(T_HTTP);
  } else if (text_is(c, node, "OrderByKey") || text_is(c, node, "OrderByValue") ||
             text_is(c, node, "OrderByPriority")) {
    /* The orderings of a query by key, by value and by priority, as production and the official emulator name them. */
    *out = types_of(T_ORDER_BY);
  } else {
    for (size_t i = 0U; i < c->wildcard_count; i++) {
      if (c->wildcards[i].len == node->text_len &&
          memcmp(c->wildcards[i].text, c->rule->pool + node->text_off, node->text_len) == 0) {
        *out = types_of(T_STR);
        return true;
      }
    }
    return refuse_named(c, node->at, "Unknown variable '", c->rule->pool + node->text_off, node->text_len, "'.");
  }
  return true;
}

/* The member `node` names of a value of type `object`. Any type that may be `auth` takes any member; a snapshot's
 * methods need exactly a snapshot; a string's members need a set that may be a string. */
static bool check_member(checker_t *c, const femu_rtdb_rules_expr_t *node, types_t object, types_t *out) {
  if (types_meets(object, T_JSON)) {
    *out = types_of(T_AUTH);
    femu_rtdb_rules_method_t method = string_method(c, node);
    if (!text_is(c, node, "length") && method != FEMU_RTDB_RULES_M_NONE) *out = types_union(*out, types_method(method));
    return true;
  }
  if (types_is(object, T_DATA)) {
    femu_rtdb_rules_method_t method = snapshot_method(c, node);
    if (method == FEMU_RTDB_RULES_M_NONE) return no_such(c, node);
    *out = types_method(method);
    return true;
  }
  if (types_meets(object, T_STR)) {
    if (text_is(c, node, "length")) {
      *out = types_of(T_NUM);
      return true;
    }
    femu_rtdb_rules_method_t method = string_method(c, node);
    if (method == FEMU_RTDB_RULES_M_NONE) return no_such(c, node);
    *out = types_method(method);
    return true;
  }
  if (types_meets(object, T_QUERY)) {
    /* As production and the official emulator type them. `orderBy` is typed as `orderByChild` is: an ordering. */
    if (text_is(c, node, "orderByChild") || text_is(c, node, "orderBy")) {
      *out = types_of(T_ORDER_BY);
    } else if (text_is(c, node, "orderByKey") || text_is(c, node, "orderByValue") ||
               text_is(c, node, "orderByPriority")) {
      *out = types_of(T_BOOL);
    } else if (text_is(c, node, "limitToFirst") || text_is(c, node, "limitToLast")) {
      *out = types_of(T_NUM);
    } else if (text_is(c, node, "startAt") || text_is(c, node, "endAt") || text_is(c, node, "endBefore") ||
               text_is(c, node, "equalTo")) {
      *out = types_of(T_DATA_VALUE);
    } else if (text_is(c, node, "isOrderByChild")) {
      *out = types_method(FEMU_RTDB_RULES_M_IS_ORDER_BY_CHILD);
    } else {
      return no_such(c, node);
    }
    return true;
  }
  if (types_meets(object, T_HTTP)) {
    if (!text_is(c, node, "encodeURL")) return no_such(c, node);
    *out = types_method(FEMU_RTDB_RULES_M_ENCODE_URL);
    return true;
  }
  return refuse_at(c, node->at, "Invalid property access: target is not an object.");
}

static const char *op_symbol(uint8_t op) {
  static const char *const kSymbols[] = {"+", "-", "*", "/", "%", "==", "!=", "<", "<=", ">", ">=", "&&", "||"};
  return kSymbols[op];
}

/* Refuses unless `types` holds one of `allowed`; the text is `format` with the operator and the side. */
static bool binary_operand(checker_t *c, uint32_t at, types_t types, uint16_t allowed, const char *format,
                           const char *symbol, const char *side) {
  if (types_meets(types, allowed)) return true;
  char message[128];
  snprintf(message, sizeof(message), format, symbol, side);
  return refuse_at(c, at, message);
}

static bool check_binary(checker_t *c, uint32_t at, uint8_t op, types_t l, types_t r, types_t *out) {
  const char *symbol = op_symbol(op);
  char message[96];
  switch ((femu_rtdb_rules_op_t)op) {
    case FEMU_RTDB_RULES_OP_AND:
    case FEMU_RTDB_RULES_OP_OR:
      if (!types_is(l, T_BOOL)) {
        snprintf(message, sizeof(message), "Left operand of %s must be boolean.", symbol);
        return refuse_at(c, at, message);
      }
      if (!types_is(r, T_BOOL)) {
        snprintf(message, sizeof(message), "Right operand of %s must be boolean.", symbol);
        return refuse_at(c, at, message);
      }
      *out = types_of(T_BOOL);
      return true;
    case FEMU_RTDB_RULES_OP_EQ:
      if (!types_meets(l, T_NUM | T_BOOL | T_STR | T_NULL)) {
        return refuse_at(c, at, "Invalid == expression: left operand is not a number, boolean, string, null.");
      }
      if (!types_meets(r, T_NUM | T_BOOL | T_STR | T_NULL)) {
        return refuse_at(c, at, "Invalid == expression: right operand is not a number, boolean, string, or null.");
      }
      *out = types_of(T_BOOL);
      return true;
    case FEMU_RTDB_RULES_OP_NE: {
      const uint16_t allowed = T_NUM | T_BOOL | T_STR | T_ORDER_BY | T_NULL;
      const char *format = "Invalid %s expression: %s operand is not a number, boolean, string, or null.";
      if (!binary_operand(c, at, l, allowed, format, symbol, "left") ||
          !binary_operand(c, at, r, allowed, format, symbol, "right")) {
        return false;
      }
      *out = types_of(T_BOOL);
      return true;
    }
    case FEMU_RTDB_RULES_OP_LT:
    case FEMU_RTDB_RULES_OP_LE:
    case FEMU_RTDB_RULES_OP_GT:
    case FEMU_RTDB_RULES_OP_GE: {
      const char *format = "Invalid %s expression: %s operand must be a number or string.";
      if (!binary_operand(c, at, l, T_NUM | T_STR, format, symbol, "left") ||
          !binary_operand(c, at, r, T_NUM | T_STR, format, symbol, "right")) {
        return false;
      }
      *out = types_of(T_BOOL);
      return true;
    }
    case FEMU_RTDB_RULES_OP_ADD: {
      const char *format = "Invalid %s expression: %s operand is not a number or string.";
      if (!binary_operand(c, at, l, T_NUM | T_STR, format, symbol, "left") ||
          !binary_operand(c, at, r, T_NUM | T_STR, format, symbol, "right")) {
        return false;
      }
      /* A sum is a string when one side is surely one, otherwise a number or a string. */
      *out = types_of(types_is(l, T_STR) || types_is(r, T_STR) ? T_STR : (uint16_t)(T_NUM | T_STR));
      return true;
    }
    case FEMU_RTDB_RULES_OP_SUB:
    case FEMU_RTDB_RULES_OP_MUL:
    case FEMU_RTDB_RULES_OP_DIV:
    case FEMU_RTDB_RULES_OP_REM: {
      const char *format = "Invalid %s expression: %s operand is not a number.";
      if (!binary_operand(c, at, l, T_NUM, format, symbol, "left") ||
          !binary_operand(c, at, r, T_NUM, format, symbol, "right")) {
        return false;
      }
      *out = types_of(T_NUM);
      return true;
    }
  }
  return refuse_at(c, at, "Unsupported javascript syntax.");
}

/* A method call being checked: where it is, the method, and its arguments (a sibling list from `first`). The
 * arguments are checked only once their count is right. */
typedef struct {
  uint32_t at;
  femu_rtdb_rules_method_t method;
  uint32_t first;
  uint32_t count;
} call_site_t;

static bool call_arity(checker_t *c, const call_site_t *site, uint32_t n) {
  if (site->count == n) return true;
  const char *count = n == 0U ? "no arguments" : n == 1U ? "1 argument" : "two arguments";
  char message[96];
  snprintf(message, sizeof(message), "%s() expects %s.", kMethodNames[site->method], count);
  return refuse_at(c, site->at, message);
}

/* The argument `argument` must be able to be a string. */
static bool call_string_argument(checker_t *c, uint32_t argument, const char *message) {
  types_t types;
  if (!check_node(c, argument, &types)) return false;
  if (types_meets(types, T_STR)) return true;
  return refuse_at(c, c->rule->nodes[argument].at, message);
}

static bool check_call_site(checker_t *c, const call_site_t *site, types_t *out) {
  const femu_rtdb_rules_expr_t *nodes = c->rule->nodes;
  const char *name = kMethodNames[site->method];
  char expects_string[96];
  snprintf(expects_string, sizeof(expects_string), "%s() expects a string argument.", name);
  switch (site->method) {
    case FEMU_RTDB_RULES_M_CHILD:
    case FEMU_RTDB_RULES_M_HAS_CHILD:
      if (!call_arity(c, site, 1U) || !call_string_argument(c, site->first, expects_string)) return false;
      *out = types_of(site->method == FEMU_RTDB_RULES_M_CHILD ? T_DATA : T_BOOL);
      return true;
    case FEMU_RTDB_RULES_M_HAS_CHILDREN:
      if (site->count >= 2U) {
        return refuse_at(c, nodes[nodes[site->first].next_sibling].at,
                         "hasChildren() expects only a single argument (containing an array of child names).");
      }
      if (site->count == 1U) {
        if (nodes[site->first].kind != (uint8_t)FEMU_RTDB_RULES_EXPR_ARRAY) {
          return refuse_at(c, nodes[site->first].at, "hasChildren() expects an array of child names.");
        }
        for (uint32_t item = nodes[site->first].first_child; item != FEMU_RTDB_RULES_NONE;
             item = nodes[item].next_sibling) {
          types_t types;
          if (!check_node(c, item, &types)) return false;
          if (!types_meets(types, T_STR)) {
            return refuse_at(c, nodes[item].at, "hasChildren() expects an array of strings.");
          }
        }
      }
      *out = types_of(T_BOOL);
      return true;
    case FEMU_RTDB_RULES_M_PARENT:
      *out = types_of(T_DATA);
      return call_arity(c, site, 0U);
    case FEMU_RTDB_RULES_M_VAL:
      *out = types_of(T_DATA_VALUE);
      return call_arity(c, site, 0U);
    case FEMU_RTDB_RULES_M_GET_PRIORITY:
      *out = types_of(T_STR | T_NUM | T_NULL);
      return call_arity(c, site, 0U);
    case FEMU_RTDB_RULES_M_EXISTS:
    case FEMU_RTDB_RULES_M_IS_NUMBER:
    case FEMU_RTDB_RULES_M_IS_STRING:
    case FEMU_RTDB_RULES_M_IS_BOOLEAN:
      *out = types_of(T_BOOL);
      return call_arity(c, site, 0U);
    case FEMU_RTDB_RULES_M_CONTAINS:
    case FEMU_RTDB_RULES_M_BEGINS_WITH:
    case FEMU_RTDB_RULES_M_ENDS_WITH:
    case FEMU_RTDB_RULES_M_IS_ORDER_BY_CHILD:
      *out = types_of(T_BOOL);
      return call_arity(c, site, 1U) && call_string_argument(c, site->first, expects_string);
    case FEMU_RTDB_RULES_M_REPLACE:
      *out = types_of(T_STR);
      return call_arity(c, site, 2U) &&
             call_string_argument(c, site->first, "Argument 1 of replace() must be a string.") &&
             call_string_argument(c, nodes[site->first].next_sibling, "Argument 2 of replace() must be a string.");
    case FEMU_RTDB_RULES_M_TO_LOWER_CASE:
    case FEMU_RTDB_RULES_M_TO_UPPER_CASE:
      *out = types_of(T_STR);
      return call_arity(c, site, 0U);
    case FEMU_RTDB_RULES_M_ENCODE_URL:
      if (site->count != 1U) return refuse_at(c, site->at, "encodeURL() expects 1 argument (the string to escape).");
      *out = types_of(T_STR);
      return call_string_argument(c, site->first, "Argument 1 of encodeURL() must be a string.");
    case FEMU_RTDB_RULES_M_MATCHES:
    case FEMU_RTDB_RULES_M_NONE:
    case FEMU_RTDB_RULES_M_COUNT:
      break;
  }
  if (site->count != 1U) return refuse_at(c, site->at, "matches() expects 1 regular expression literal argument.");
  types_t types;
  if (!check_node(c, site->first, &types)) return false;
  if (!types_meets(types, T_REGEX)) {
    return refuse_at(c, nodes[site->first].at, "matches() expects a regular expression literal argument.");
  }
  *out = types_of(T_BOOL);
  return true;
}

/* Any callee whose type holds a method may be called, a ternary or a parenthesised member included; the call takes
 * the first method in the type, as there. */
static bool check_call(checker_t *c, uint32_t index, types_t *out) {
  femu_rtdb_rules_expr_t *nodes = c->rule->nodes;
  uint32_t callee = nodes[index].first_child;
  types_t callee_types;
  if (!check_node(c, callee, &callee_types)) return false;
  if (callee_types.first_method == (uint8_t)FEMU_RTDB_RULES_M_NONE) {
    bool member = nodes[callee].kind == (uint8_t)FEMU_RTDB_RULES_EXPR_MEMBER;
    return refuse_at(c, member ? nodes[index].at : nodes[callee].at,
                     "Type error: Function call on target that is not a function.");
  }
  call_site_t site = {nodes[index].at, (femu_rtdb_rules_method_t)callee_types.first_method,
                      nodes[callee].next_sibling, nodes[index].child_count - 1U};
  nodes[index].method = callee_types.first_method;
  return check_call_site(c, &site, out);
}

/* The type of the node `index`, kept in the node; false when it is refused (or memory ran out). */
static bool check_node(checker_t *c, uint32_t index, types_t *out) {
  femu_rtdb_rules_expr_t *nodes = c->rule->nodes;
  femu_rtdb_rules_expr_t *node = &nodes[index];
  uint32_t at = node->at;
  types_t a, b, d;
  switch ((femu_rtdb_rules_expr_kind_t)node->kind) {
    case FEMU_RTDB_RULES_EXPR_BOOL:
      *out = types_of(T_BOOL);
      break;
    case FEMU_RTDB_RULES_EXPR_NUMBER:
      *out = types_of(T_NUM);
      break;
    case FEMU_RTDB_RULES_EXPR_STR:
    case FEMU_RTDB_RULES_EXPR_UNITS:
      *out = types_of(T_STR);
      break;
    case FEMU_RTDB_RULES_EXPR_NULL:
      *out = types_of(T_NULL);
      break;
    case FEMU_RTDB_RULES_EXPR_REGEX:
      *out = types_of(T_REGEX);
      break;
    case FEMU_RTDB_RULES_EXPR_ORDERING:
      *out = types_of(T_ORDER_BY);
      break;
    case FEMU_RTDB_RULES_EXPR_ARRAY:
      return refuse_at(c, at, "Unexpected array literal.");
    case FEMU_RTDB_RULES_EXPR_NAME:
      if (!check_variable(c, node, out)) return false;
      break;
    case FEMU_RTDB_RULES_EXPR_MEMBER:
      if (!check_node(c, node->first_child, &a) || !check_member(c, node, a, out)) return false;
      break;
    case FEMU_RTDB_RULES_EXPR_INDEX:
      if (!check_node(c, node->first_child, &a) || !check_node(c, node->last_child, &b)) return false;
      if (!types_meets(a, T_JSON)) return refuse_at(c, at, "Invalid property access.");
      if (!types_meets(b, T_NUM | T_STR)) return refuse_at(c, at, "Invalid property access on 'auth' object.");
      *out = types_of(T_AUTH);
      break;
    case FEMU_RTDB_RULES_EXPR_CALL:
      if (!check_call(c, index, out)) return false;
      break;
    case FEMU_RTDB_RULES_EXPR_NOT:
      if (!check_node(c, node->first_child, &a)) return false;
      if (!types_is(a, T_BOOL)) return refuse_at(c, at, "! only operates on booleans.");
      *out = types_of(T_BOOL);
      break;
    case FEMU_RTDB_RULES_EXPR_NEG:
      if (!check_node(c, node->first_child, &a)) return false;
      if (!types_meets(a, T_NUM)) return refuse_at(c, at, "- only operates on numbers.");
      *out = types_of(T_NUM);
      break;
    case FEMU_RTDB_RULES_EXPR_BINARY:
      if (!check_node(c, node->first_child, &a) || !check_node(c, node->last_child, &b)) return false;
      if (node->op == (uint8_t)FEMU_RTDB_RULES_OP_EQ && (types_is(a, T_ORDER_BY) || types_is(b, T_ORDER_BY))) {
        /* An equality against an ordering compares a string literal on the other side as a path. */
        if (!ordering_operand(c, &nodes[node->first_child], a)) {
          return !c->oom && refuse_at(c, at,
                                      "Invalid == expression: left operand must be an ordering or string literal when "
                                      "comparing against an ordering.");
        }
        if (!ordering_operand(c, &nodes[node->last_child], b)) {
          return !c->oom && refuse_at(c, at,
                                      "Invalid == expression: right operand must be an ordering or string literal when "
                                      "comparing against an ordering.");
        }
        *out = types_of(T_BOOL);
        break;
      }
      if (!check_binary(c, at, node->op, a, b, out)) return false;
      break;
    case FEMU_RTDB_RULES_EXPR_CHAIN: {
      /* A chain is checked as the left-nested operators it stands for. */
      uint32_t operand = node->first_child;
      if (!check_node(c, operand, &a)) return false;
      for (operand = nodes[operand].next_sibling; operand != FEMU_RTDB_RULES_NONE;
           operand = nodes[operand].next_sibling) {
        if (!check_node(c, operand, &b) || !check_binary(c, at, node->op, a, b, &a)) return false;
      }
      *out = a;
      break;
    }
    case FEMU_RTDB_RULES_EXPR_TERNARY: {
      uint32_t condition = node->first_child;
      uint32_t then = nodes[condition].next_sibling;
      if (!check_node(c, condition, &a) || !check_node(c, then, &b) || !check_node(c, node->last_child, &d)) {
        return false;
      }
      if (!types_is(a, T_BOOL)) return refuse_at(c, at, "condition of ? must be boolean.");
      *out = types_union(b, d);
      break;
    }
  }
  node->types = *out;
  return true;
}

femu_rtdb_err_t femu_rtdb_rules_check(femu_rtdb_rules_rule_t *rule, const femu_rtdb_rules_name_t *wildcards,
                                      size_t wildcard_count, femu_rtdb_rules_expr_error_t *out) {
  memset(out, 0, sizeof(*out));
  checker_t checker = {rule, wildcards, wildcard_count, out, false};
  types_t types;
  if (check_node(&checker, rule->root, &types) && !types_is(types, T_BOOL)) {
    (void)refuse_at(&checker, rule->nodes[rule->root].at, "Expression must evaluate to a boolean.");
  }
  if (checker.oom) {
    free(out->message);
    memset(out, 0, sizeof(*out));
    return FEMU_RTDB_ERR_OOM;
  }
  return FEMU_RTDB_OK;
}
