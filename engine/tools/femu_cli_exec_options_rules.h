#ifndef FEMU_CLI_EXEC_OPTIONS_RULES_H
#define FEMU_CLI_EXEC_OPTIONS_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"

/* Number of arguments occupied by a global option, without crossing the child separator. */
enum { FEMU_GLOBAL_OTHER, FEMU_GLOBAL_SINGLE, FEMU_GLOBAL_PAIR, FEMU_GLOBAL_MISSING };
static inline uint32_t femu_exec_global_width(bool single, bool paired, bool value)
  _ensures(return == (single ? 1 : !paired ? 0 : value ? 2 : 3))
{
  if (single) return FEMU_GLOBAL_SINGLE;
  if (!paired) return FEMU_GLOBAL_OTHER;
  return value ? FEMU_GLOBAL_PAIR : FEMU_GLOBAL_MISSING;
}

/* The borrowed argument includes its terminating NUL. A prefix is not a project flag. */
static inline bool femu_cli_project_flag(_array const char *arg)
  _requires(arg._length > 0 && arg[arg._length - 1] == 0)
  _ensures(return == ((arg._length >= 3 && arg[0] == 45 && arg[1] == 80 && arg[2] == 0) ||
                      (arg._length >= 10 && arg[0] == 45 && arg[1] == 45 && arg[2] == 112 && arg[3] == 114 && arg[4] == 111 &&
                       arg[5] == 106 && arg[6] == 101 && arg[7] == 99 && arg[8] == 116 && arg[9] == 0)))
{
  if (arg[0] != '-') return false;
  if (arg[1] == 'P') return arg[2] == 0;
  return arg[1] == '-' && arg[2] == 'p' && arg[3] == 'r' && arg[4] == 'o' &&
         arg[5] == 'j' && arg[6] == 'e' && arg[7] == 'c' && arg[8] == 't' && arg[9] == 0;
}

#define FEMU_EXEC_LETTER(c, lower) ((c) == (lower) || (c) == (lower) - 32)
#define FEMU_EXEC_QUIET(v, n) ((n) >= 6 && FEMU_EXEC_LETTER((v)[0], 113) && FEMU_EXEC_LETTER((v)[1], 117) && FEMU_EXEC_LETTER((v)[2], 105) && FEMU_EXEC_LETTER((v)[3], 101) && FEMU_EXEC_LETTER((v)[4], 116) && (v)[5] == 0)
#define FEMU_EXEC_SILENT(v, n) ((n) >= 7 && FEMU_EXEC_LETTER((v)[0], 115) && FEMU_EXEC_LETTER((v)[1], 105) && FEMU_EXEC_LETTER((v)[2], 108) && FEMU_EXEC_LETTER((v)[3], 101) && FEMU_EXEC_LETTER((v)[4], 110) && FEMU_EXEC_LETTER((v)[5], 116) && (v)[6] == 0)
#define FEMU_EXEC_INFO(v, n) ((n) >= 5 && FEMU_EXEC_LETTER((v)[0], 105) && FEMU_EXEC_LETTER((v)[1], 110) && FEMU_EXEC_LETTER((v)[2], 102) && FEMU_EXEC_LETTER((v)[3], 111) && (v)[4] == 0)
#define FEMU_EXEC_DEBUG(v, n) ((n) >= 6 && FEMU_EXEC_LETTER((v)[0], 100) && FEMU_EXEC_LETTER((v)[1], 101) && FEMU_EXEC_LETTER((v)[2], 98) && FEMU_EXEC_LETTER((v)[3], 117) && FEMU_EXEC_LETTER((v)[4], 103) && (v)[5] == 0)

/* Match the four accepted ASCII log levels in the C locale, including mixed case. */
static inline bool femu_cli_verbosity(_array const char *value, _out bool *quiet)
  _requires(value._length > 0 && value[value._length - 1] == 0)
  _ensures(*quiet == (FEMU_EXEC_QUIET(value, value._length) || FEMU_EXEC_SILENT(value, value._length)))
  _ensures(return == (*quiet || FEMU_EXEC_INFO(value, value._length) || FEMU_EXEC_DEBUG(value, value._length)))
{
  *quiet = false;
  if (femu_svc_lower((uint8_t)value[0]) == 'q') {
    *quiet = femu_svc_lower((uint8_t)value[1]) == 'u' && femu_svc_lower((uint8_t)value[2]) == 'i' &&
             femu_svc_lower((uint8_t)value[3]) == 'e' && femu_svc_lower((uint8_t)value[4]) == 't' && !value[5];
    return *quiet;
  }
  if (femu_svc_lower((uint8_t)value[0]) == 's') {
    *quiet = femu_svc_lower((uint8_t)value[1]) == 'i' && femu_svc_lower((uint8_t)value[2]) == 'l' &&
             femu_svc_lower((uint8_t)value[3]) == 'e' && femu_svc_lower((uint8_t)value[4]) == 'n' && femu_svc_lower((uint8_t)value[5]) == 't' && !value[6];
    return *quiet;
  }
  if (femu_svc_lower((uint8_t)value[0]) == 'i')
    return femu_svc_lower((uint8_t)value[1]) == 'n' && femu_svc_lower((uint8_t)value[2]) == 'f' && femu_svc_lower((uint8_t)value[3]) == 'o' && !value[4];
  return femu_svc_lower((uint8_t)value[0]) == 'd' && femu_svc_lower((uint8_t)value[1]) == 'e' && femu_svc_lower((uint8_t)value[2]) == 'b' &&
         femu_svc_lower((uint8_t)value[3]) == 'u' && femu_svc_lower((uint8_t)value[4]) == 'g' && !value[5];
}

/* The successful parser has already rejected the value. A syntactically valid decimal is therefore out of range. */
enum { FEMU_EXEC_PORT_EMPTY, FEMU_EXEC_PORT_SYNTAX, FEMU_EXEC_PORT_RANGE };
static inline uint32_t femu_exec_port_issue(_array const uint8_t *value, size_t n)
  _requires(n <= value._length)
  _ensures(return <= 2 && (return == 0) == (n == 0))
  _ensures((return == 2) == (n > 0 && (n != 1 || value[0] != 43) &&
            _forall(size_t j, (j < n && (j != 0 || value[0] != 43)) ==> (value[j] >= 48 && value[j] <= 57))))
{
  if (!n) return FEMU_EXEC_PORT_EMPTY;
  size_t i = value[0] == '+' ? 1U : 0U;
  if (i == n) return FEMU_EXEC_PORT_SYNTAX;
  while (i < n)
    _invariant(i <= n && n <= value._length && n > 0)
    _invariant(n != 1 || value[0] != 43)
    _invariant(i != 0 || value[0] != 43)
    _invariant(_forall(size_t j, (j < i && (j != 0 || value[0] != 43)) ==> value[j] >= 48 && value[j] <= 57))
    _decreases(n - i)
  {
    if (value[i] < '0' || value[i] > '9') return FEMU_EXEC_PORT_SYNTAX;
    i++;
  }
  return FEMU_EXEC_PORT_RANGE;
}

enum { FEMU_EXEC_NO_MESSAGE, FEMU_EXEC_INTERRUPT, FEMU_EXEC_HANGUP, FEMU_EXEC_QUIT, FEMU_EXEC_TERMINATE, FEMU_EXEC_FLUSH };
static inline uint32_t femu_exec_stop_message(bool pending, bool interrupt, bool hangup, bool quit, bool terminate)
  _ensures(return == (!pending ? 0 : interrupt ? 1 : hangup ? 2 : quit ? 3 : terminate ? 4 : 5))
{
  if (!pending) return FEMU_EXEC_NO_MESSAGE;
  if (interrupt) return FEMU_EXEC_INTERRUPT;
  if (hangup) return FEMU_EXEC_HANGUP;
  if (quit) return FEMU_EXEC_QUIT;
  return terminate ? FEMU_EXEC_TERMINATE : FEMU_EXEC_FLUSH;
}

enum { FEMU_EXEC_NO_SEPARATOR, FEMU_EXEC_COMMAND, FEMU_EXEC_UP_SEPARATOR, FEMU_EXEC_EMPTY_ATTACH, FEMU_EXEC_EMPTY_COMMAND };
static inline uint32_t femu_exec_separator(bool up, bool attach, bool separator, bool following)
  _ensures(return == (!separator ? 0 : up ? 2 : following ? 1 : attach ? 3 : 4))
{
  if (!separator) return FEMU_EXEC_NO_SEPARATOR;
  if (up) return FEMU_EXEC_UP_SEPARATOR;
  if (following) return FEMU_EXEC_COMMAND;
  return attach ? FEMU_EXEC_EMPTY_ATTACH : FEMU_EXEC_EMPTY_COMMAND;
}

enum { FEMU_EXEC_PARSE_ARGUMENT, FEMU_EXEC_SKIP_ATTACH, FEMU_EXEC_INVALID_ATTACH };
static inline uint32_t femu_exec_attach_argument(bool attach, bool flag, bool marker, bool project, bool verbosity)
  _ensures(return == (!attach ? 0 : marker ? 1 : flag && !project && !verbosity ? 2 : 0))
{
  if (!attach) return FEMU_EXEC_PARSE_ARGUMENT;
  if (marker) return FEMU_EXEC_SKIP_ATTACH;
  return flag && !project && !verbosity ? FEMU_EXEC_INVALID_ATTACH : FEMU_EXEC_PARSE_ARGUMENT;
}

enum { FEMU_EXEC_SCRIPT, FEMU_EXEC_UP_POSITIONAL, FEMU_EXEC_ATTACH_POSITIONAL, FEMU_EXEC_EXTRA_POSITIONAL };
static inline uint32_t femu_exec_positional(bool up, bool attach, bool duplicate)
  _ensures(return == (up ? 1 : !duplicate ? 0 : attach ? 2 : 3))
{
  if (up) return FEMU_EXEC_UP_POSITIONAL;
  if (!duplicate) return FEMU_EXEC_SCRIPT;
  return attach ? FEMU_EXEC_ATTACH_POSITIONAL : FEMU_EXEC_EXTRA_POSITIONAL;
}

enum { FEMU_EXEC_VALUE, FEMU_EXEC_LIST, FEMU_EXEC_DIRECTORY, FEMU_EXEC_PRESENT };
static inline uint32_t femu_exec_missing_value(size_t length, bool only, bool functions, bool importing)
  _ensures(return == (length > 0 ? 3 : only ? 1 : functions || importing ? 2 : 0))
{
  if (length > 0U) return FEMU_EXEC_PRESENT;
  if (only) return FEMU_EXEC_LIST;
  return functions || importing ? FEMU_EXEC_DIRECTORY : FEMU_EXEC_VALUE;
}

/* An implicit export needs an import. Validate JSON mode before checking command forms. */
enum { FEMU_EXEC_OPTIONS_OK, FEMU_EXEC_NEED_IMPORT, FEMU_EXEC_NEED_PLAN, FEMU_EXEC_ATTACH_MISSING, FEMU_EXEC_ATTACH_CONFLICT, FEMU_EXEC_MISSING, FEMU_EXEC_CONFLICT };
static inline uint32_t femu_exec_options(bool from_import, bool importing, bool json, bool plan, bool attach, bool up, bool command, bool script)
  _ensures(return == (from_import && !importing ? 1 : json && !plan ? 2 :
                      !command && !script ? (attach ? 3 : up ? 0 : 5) : command && script ? (attach ? 4 : 6) : 0))
{
  if (from_import && !importing) return FEMU_EXEC_NEED_IMPORT;
  if (json && !plan) return FEMU_EXEC_NEED_PLAN;
  if (!command && !script && attach) return FEMU_EXEC_ATTACH_MISSING;
  if (!command && !script && !up) return FEMU_EXEC_MISSING;
  if (command && script) return attach ? FEMU_EXEC_ATTACH_CONFLICT : FEMU_EXEC_CONFLICT;
  return FEMU_EXEC_OPTIONS_OK;
}

#endif
