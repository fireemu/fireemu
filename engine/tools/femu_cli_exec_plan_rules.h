#ifndef FEMU_CLI_EXEC_PLAN_RULES_H
#define FEMU_CLI_EXEC_PLAN_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_EXEC_PARENT(s, j, n) ((j == 0 || (s)[j - 1] == 47) && (s)[j] == 46 && (s)[j + 1] == 46 && (j + 2 == (n) || (s)[j + 2] == 47))

/* Relative export paths may use single dots but never a complete parent component. */
static inline bool femu_exec_outside_export(_array const uint8_t *path, size_t n)
  _requires(n <= path._length)
  _ensures(!return == ((n == 0 || path[0] != 47) && _forall(size_t j, (_specint)j + 2 <= (_specint)n ==> !FEMU_EXEC_PARENT(path, j, n))))
{
  if (n && path[0] == '/') return true;
  size_t i = 0U;
  while (n - i >= 2U)
    _invariant(i <= n && n <= path._length && (n == 0 || path[0] != 47))
    _invariant(_forall(size_t j, j < i ==> (_specint)j + 2 <= (_specint)n && !FEMU_EXEC_PARENT(path, j, n)))
    _decreases(n - i)
  {
    if ((!i || path[i - 1U] == '/') && path[i] == '.' && path[i + 1U] == '.' &&
        (i + 2U == n || path[i + 2U] == '/')) return true;
    i++;
  }
  return false;
}

/* Trim the import directory without turning a path made of slashes into the empty string. */
static inline size_t femu_exec_import_length(_array const uint8_t *path, size_t n)
  _requires(n <= path._length)
  _ensures(return <= n && (return == 0) == (n == 0))
  _ensures(return <= 1 || path[return - 1] != 47)
  _ensures(_forall(size_t j, (return <= j && j < n) ==> path[j] == 47))
{
  size_t end = n;
  while (end > 1U)
    _invariant(end <= n && n <= path._length && (end == 0) == (n == 0))
    _invariant(_forall(size_t j, (end <= j && j < n) ==> path[j] == 47))
    _decreases(end)
  {
    if (path[end - 1U] != '/') return end;
    end--;
  }
  return end;
}

enum { FEMU_EXEC_SECTION_OK, FEMU_EXEC_SECTION_TYPE, FEMU_EXEC_SECTION_PATH, FEMU_EXEC_SECTION_META };
static inline uint32_t femu_exec_section_shape(bool object, bool path, bool metadata, bool string)
  _ensures(return == (!object ? 1 : !path ? 2 : metadata && !string ? 3 : 0))
{
  if (!object) return FEMU_EXEC_SECTION_TYPE;
  if (!path) return FEMU_EXEC_SECTION_PATH;
  return metadata && !string ? FEMU_EXEC_SECTION_META : FEMU_EXEC_SECTION_OK;
}

enum { FEMU_EXEC_MANIFEST_OK, FEMU_EXEC_INVALID_JSON, FEMU_EXEC_NOT_OBJECT, FEMU_EXEC_NO_VERSION };
static inline uint32_t femu_exec_manifest_shape(bool parsed, bool object, bool version)
  _ensures(return == (!parsed ? 1 : !object ? 2 : !version ? 3 : 0))
{
  if (!parsed) return FEMU_EXEC_INVALID_JSON;
  if (!object) return FEMU_EXEC_NOT_OBJECT;
  return version ? FEMU_EXEC_MANIFEST_OK : FEMU_EXEC_NO_VERSION;
}

enum { FEMU_EXEC_NAMED_DB, FEMU_EXEC_NO_DATABASE, FEMU_EXEC_DEFAULT_DB };
static inline uint32_t femu_exec_database(bool string, size_t length, bool is_default)
  _ensures(return == (!string ? 1 : length == 0 || is_default ? 2 : 0))
{
  if (!string) return FEMU_EXEC_NO_DATABASE;
  return !length || is_default ? FEMU_EXEC_DEFAULT_DB : FEMU_EXEC_NAMED_DB;
}

enum { FEMU_EXEC_AUTH_OK, FEMU_EXEC_NO_AUTH, FEMU_EXEC_AUTH_FIELDS, FEMU_EXEC_AUTH_VERSION, FEMU_EXEC_AUTH_PATH };
static inline uint32_t femu_exec_auth_section(bool auth, size_t products, size_t fields, bool version, bool path)
  _ensures(return == (!auth ? 1 : products != 2 || fields != 2 ? 2 : !version ? 3 : !path ? 4 : 0))
{
  if (!auth) return FEMU_EXEC_NO_AUTH;
  if (products != 2U || fields != 2U) return FEMU_EXEC_AUTH_FIELDS;
  if (!version) return FEMU_EXEC_AUTH_VERSION;
  return path ? FEMU_EXEC_AUTH_OK : FEMU_EXEC_AUTH_PATH;
}

enum { FEMU_EXEC_IMPORT_DIR, FEMU_EXEC_CHECK_EXPORT, FEMU_EXEC_IMPORT_ERROR, FEMU_EXEC_IMPORT_LINK, FEMU_EXEC_IMPORT_OTHER };
static inline uint32_t femu_exec_import_entry(bool exists, bool missing, bool exporting, bool directory, bool link)
  _ensures(return == (!exists ? (missing && exporting ? 1 : 2) : directory ? 0 : link ? 3 : 4))
{
  if (!exists) return missing && exporting ? FEMU_EXEC_CHECK_EXPORT : FEMU_EXEC_IMPORT_ERROR;
  if (directory) return FEMU_EXEC_IMPORT_DIR;
  return link ? FEMU_EXEC_IMPORT_LINK : FEMU_EXEC_IMPORT_OTHER;
}

/* A one-byte lookahead distinguishes exactly four MiB from a larger manifest. */
enum { FEMU_EXEC_PARSE_MANIFEST, FEMU_EXEC_MANIFEST_IO, FEMU_EXEC_MANIFEST_TOO_BIG };
static inline uint32_t femu_exec_manifest_read(bool failed, size_t length)
  _ensures(return == (failed ? 1 : length > 4194304 ? 2 : 0))
{
  if (failed) return FEMU_EXEC_MANIFEST_IO;
  return length > 4194304U ? FEMU_EXEC_MANIFEST_TOO_BIG : FEMU_EXEC_PARSE_MANIFEST;
}

static inline bool femu_exec_text_warning(bool canonical, bool absolute, bool cwd, bool same_directory)
  _ensures(return == (canonical && !absolute && cwd && !same_directory))
{
  if (!canonical || absolute || !cwd) return false;
  return !same_directory;
}

enum { FEMU_EXEC_SKIP_TEXT, FEMU_EXEC_OPEN_TEXT, FEMU_EXEC_TEXT_ERROR, FEMU_EXEC_TEXT_TYPE };
static inline uint32_t femu_exec_text_probe(bool firestore, bool inspected, bool regular)
  _ensures(return == (!firestore ? 0 : !inspected ? 2 : regular ? 1 : 3))
{
  if (!firestore) return FEMU_EXEC_SKIP_TEXT;
  if (!inspected) return FEMU_EXEC_TEXT_ERROR;
  return regular ? FEMU_EXEC_OPEN_TEXT : FEMU_EXEC_TEXT_TYPE;
}

enum { FEMU_EXEC_CHECKED, FEMU_EXEC_PROFILE_ERROR, FEMU_EXEC_SEED_ERROR, FEMU_EXEC_COMPARE_FILES };
static inline uint32_t femu_exec_start_requirements(bool write_indexes, bool strict, bool seed_ready, bool seed, bool ready)
  _ensures(return == (write_indexes && !strict ? 1 : seed_ready && !seed ? 2 : seed_ready && ready ? 3 : 0))
{
  if (write_indexes && !strict) return FEMU_EXEC_PROFILE_ERROR;
  if (seed_ready && !seed) return FEMU_EXEC_SEED_ERROR;
  return seed_ready && ready ? FEMU_EXEC_COMPARE_FILES : FEMU_EXEC_CHECKED;
}

enum { FEMU_EXEC_RUN, FEMU_EXEC_REFUSAL, FEMU_EXEC_PLAN_OK, FEMU_EXEC_PLAN_FAILED };
static inline uint32_t femu_exec_outcome(bool denied, bool plan, bool text, bool hosting, bool import_error, bool functions)
  _ensures(return == (denied ? 1 : !plan ? 0 : text || hosting || import_error || functions ? 3 : 2))
{
  if (denied) return FEMU_EXEC_REFUSAL;
  if (!plan) return FEMU_EXEC_RUN;
  return text || hosting || import_error || functions ? FEMU_EXEC_PLAN_FAILED : FEMU_EXEC_PLAN_OK;
}

enum { FEMU_EXEC_NODE, FEMU_EXEC_MISSING_SOURCE, FEMU_EXEC_CUSTOM, FEMU_EXEC_PYTHON };
static inline uint32_t femu_exec_runner(bool missing, bool custom, bool python)
  _ensures(return == (missing ? 1 : custom ? 2 : python ? 3 : 0))
{
  if (missing) return FEMU_EXEC_MISSING_SOURCE;
  if (custom) return FEMU_EXEC_CUSTOM;
  return python ? FEMU_EXEC_PYTHON : FEMU_EXEC_NODE;
}

/* Why no bundled runner can load a codebase without a custom runner: 0 one can, 1 it is a Dart package, 2 it holds
 * neither a Node.js nor a Python entry. Node.js accepts package.json, index.js or index.mjs, as the runner does. */
enum { FEMU_EXEC_SOURCE_OK, FEMU_EXEC_SOURCE_DART, FEMU_EXEC_SOURCE_UNKNOWN };
static inline uint32_t femu_exec_unsupported_source(bool package, bool index, bool requirements, bool main, bool pubspec)
  _ensures(return == (package || index || requirements || main ? 0 : pubspec ? 1 : 2))
{
  if (package || index || requirements || main) return FEMU_EXEC_SOURCE_OK;
  return pubspec ? FEMU_EXEC_SOURCE_DART : FEMU_EXEC_SOURCE_UNKNOWN;
}

/* The JSON plan elides the command for up. The text plan renders an explicit script first. */
enum { FEMU_EXEC_ARGV, FEMU_EXEC_NO_COMMAND, FEMU_EXEC_SHELL };
static inline uint32_t femu_exec_command(bool json, bool up, bool script)
  _ensures(return == (json && up ? 1 : script ? 2 : up ? 1 : 0))
{
  if (up && (json || !script)) return FEMU_EXEC_NO_COMMAND;
  return script ? FEMU_EXEC_SHELL : FEMU_EXEC_ARGV;
}

/* Return the byte after a backslash, 256 for a Unicode escape, or zero for a literal byte. */
static inline uint32_t femu_exec_json_escape(uint8_t byte)
  _ensures(return == (byte == 34 || byte == 92 ? byte : byte == 10 ? 110 : byte == 13 ? 114 : byte == 9 ? 116 :
                      byte == 8 ? 98 : byte == 12 ? 102 : byte < 32 ? 256 : 0))
{
  if (byte == '"' || byte == 92U) return byte;
  if (byte == 10U) return 'n';
  if (byte == 13U) return 'r';
  if (byte == 9U) return 't';
  if (byte == 8U) return 'b';
  if (byte == 12U) return 'f';
  return byte < 32U ? 256U : 0U;
}


/* A non-empty manifest entry wins even when the build has not produced that file yet. */
enum { FEMU_ENTRY_MAIN, FEMU_ENTRY_EXPORTS, FEMU_ENTRY_MJS, FEMU_ENTRY_JS, FEMU_ENTRY_LIB };
static inline uint32_t femu_exec_node_entry(size_t main_len, size_t exports_len, bool mjs, bool js, bool lib)
  _ensures(return == (main_len > 0 ? 0 : exports_len > 0 ? 1 : mjs ? 2 : js || !lib ? 3 : 4))
{
  if (main_len > 0U) return FEMU_ENTRY_MAIN;
  if (exports_len > 0U) return FEMU_ENTRY_EXPORTS;
  if (mjs) return FEMU_ENTRY_MJS;
  return js || !lib ? FEMU_ENTRY_JS : FEMU_ENTRY_LIB;
}

static inline bool femu_exec_check_env(bool python, bool custom, size_t sources)
  _ensures(return == (!python || custom || sources > 1))
{
  return !python || custom || sources > 1U;
}

static inline bool femu_exec_missing_index_refused(bool firebase, bool strict, bool write_missing, bool initializing)
  _ensures(return == (!firebase || (strict && !write_missing && !initializing)))
{
  return !firebase || (strict && !write_missing && !initializing);
}

static inline bool femu_exec_assertion_env_allowed(bool up, bool attach)
  _ensures(return == (!up && !attach))
{
  return !up && !attach;
}

#endif
