// The priority suite (owner row 2757): what production answers where fireemu's strict profile follows a conservative choice made
// from the official emulator (firebase-database-emulator 4.11.2) alone (review 2026-12-06, M4, L6, P2 and the member-order follow-up):
//   pp  a POST below `.priority`;
//   lg  a POST whose generated child would lie at or beyond the path-length limit (768 bytes, separators counted), with bodies that add nothing, a null member or a real member below it;
//   mo  a PUT whose object repeats a key or mixes `.value` or `.sv` with other members, each read back as an export;
//   pr  an anonymous read of `<node>/.priority` under six Rules documents that grant reads at, below or nowhere near the node.
// Plain HTTP, no SDK, no browser. Two profiles (r1-priority, r2-priority) run the same table, each under its own scope
// `<prefix>/priority/<profile>`, through the runner of the rules-syntax suite (`runRulesSyntaxProfile` with this table): the admin
// rows run first, under the baseline Rules; then each Rules document is PUT to `.settings/rules.json`, probed at its own ready
// path and its three reads run. Every document denies the root and grants only reads under the prefix; the observer's cleanup
// deletes the prefix and puts the baseline Rules back byte-equal.

export const PRIORITY_PROFILES = ['r1-priority', 'r2-priority'];
export const PRIORITY_AREA = 'priority';
/**
 * The limit the official emulator measures a non-null push against: the path of every location it writes, its keys joined by
 * one separator each (a 20-byte push id below a single parent key of 747 bytes is exactly at the limit).
 */
export const PATH_BYTES = 768;
export const PUSH_ID_BYTES = 20;

/** The seed of one profile scope, one admin PUT. */
export const SEED = { users: { u1: { '.priority': 7, a: { '.value': 1, '.priority': 'p' } } }, pp: { k: 1 } };

/** One Rules document per read rule: `scope` is the Rules of one profile scope. */
export const DOCUMENTS = [
  { id: 'field', scope: { users: { $uid: { $field: { '.read': true } } } } },
  { id: 'uid', scope: { users: { $uid: { '.read': true } } } },
  { id: 'named', scope: { users: { $uid: { $field: { '.read': "$field === '.priority'" } } } } },
  { id: 'value', scope: { users: { $uid: { $field: { '.read': 'data.val() === 7' } } } } },
  { id: 'exists', scope: { users: { $uid: { $field: { '.read': 'data.exists()' } } } } },
  { id: 'closed', scope: { users: { '.read': false } } },
];
/** The three reads made under each document: a node with a priority, a leaf with one, a node that does not exist. */
export const READS = [['u1', '/users/u1/.priority.json'], ['leaf', '/users/u1/a/.priority.json'], ['u2', '/users/u2/.priority.json']];

/** The bodies POSTed below `.priority`. */
export const PRIORITY_POSTS = [['object', '{"a":1}'], ['number', '1'], ['string', '"s"'], ['null', 'null'], ['invalid', '{']];
/**
 * The POSTs at the limit: `[total, id, body]`, where `total` is the path bytes of the generated child. Two bytes under the
 * limit a one-byte member still fits, and a repeated key decides whether the replaced branch (`a/b`, 4 bytes) is measured;
 * at the limit and one byte over it, the bodies that add nothing below the child tell a refusal of the child itself from a
 * refusal of what lies below it.
 */
export const LIMIT_POSTS = [
  [PATH_BYTES - 2, 'member', '{"x":1}'],
  [PATH_BYTES - 2, 'null-member', '{"x":null}'],
  [PATH_BYTES - 2, 'replaced', '{"a":{"b":2},"a":0}'],
  ...[PATH_BYTES, PATH_BYTES + 1].flatMap(total => [
    [total, 'number', '1'], [total, 'null', 'null'], [total, 'empty', '{}'], [total, 'null-member', '{"x":null}'], [total, 'member', '{"x":1}'],
  ]),
];
/** The PUT bodies of the member-order rows. */
export const MEMBER_PUTS = [
  ['dup-leaf', '{"a":1,"a":2}'],
  ['dup-object', '{"a":{"b":1},"a":{"c":2}}'],
  ['dup-object-leaf', '{"a":{".priority":1,"b":2},"a":0}'],
  ['null-then-value', '{"x":null,".value":1}'],
  ['value-then-null', '{".value":1,"x":null}'],
  ['child-then-value', '{"x":1,".value":2}'],
  ['value-then-child', '{".value":2,"x":1}'],
  ['child-then-sv', '{"x":1,".sv":"timestamp"}'],
  ['sv-then-child', '{".sv":"timestamp","x":1}'],
  ['sv-bogus-value', '{".sv":"bogus",".value":7}'],
  ['null-priority-only', '{"c":{".priority":null},"d":1}'],
];

/**
 * The parent key under `<scope>/lg` whose pushed child has a path of `total` bytes. The scope is part of the path, so the key
 * depends on it; `scope` is `<prefix>/priority/<profile>` without the leading slash.
 */
export function limitParent(scope, total) {
  const length = total - Buffer.byteLength(`${scope}/lg//`) - PUSH_ID_BYTES;
  if (!Number.isInteger(length) || length < 1 || length > 746) throw Error('the scope leaves no room for the limit parent');
  return 'k'.repeat(length);
}

/** The case table of one profile, in order. `scope` fixes the parents of the limit rows. */
export function priorityTable(scope) {
  const admin = (id, method, path, body, query = '') => ({ id, doc: null, identity: 'admin', method, path, query, ...(body === undefined ? {} : { body }) });
  return [
    admin('seed', 'PUT', '.json', JSON.stringify(SEED)),
    ...PRIORITY_POSTS.map(([id, body]) => admin(`pp-${id}`, 'POST', '/pp/.priority.json', body)),
    admin('pp-read', 'GET', '/pp.json', undefined, 'format=export'),
    ...LIMIT_POSTS.map(([total, id, body]) => admin(`lg-${total}-${id}`, 'POST', `/lg/${limitParent(scope, total)}.json`, body)),
    admin('lg-read', 'GET', '/lg.json', undefined, 'shallow=true'),
    ...MEMBER_PUTS.flatMap(([id, body]) => [admin(`mo-${id}`, 'PUT', `/mo/${id}.json`, body), admin(`mo-${id}-read`, 'GET', `/mo/${id}.json`, undefined, 'format=export')]),
    ...DOCUMENTS.flatMap(d => [
      { id: `load-${d.id}`, doc: d.id, identity: 'admin', method: 'PUT', path: '/.settings/rules.json', query: '' },
      ...READS.map(([id, path]) => ({ id: `pr-${d.id}-${id}`, doc: d.id, identity: 'anonymous', method: 'GET', path, query: '' })),
    ]),
  ];
}
/** The case ids of a profile (the same for every scope). */
export const PRIORITY_CASES = priorityTable(`p/${PRIORITY_AREA}/${PRIORITY_PROFILES[0]}`).map(x => x.id);

const PREFIX_RE = /^\/[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*$/;
/** The Rules document `docId` of a run under `prefix`: root denied, its own ready path readable, its scope Rules in each profile. */
export function priorityRules(prefix, docId) {
  if (typeof prefix !== 'string' || prefix.length > 256 || !PREFIX_RE.test(prefix)) throw Error('Invalid rules prefix');
  if (prefix.slice(1).split('/').some(part => ['__proto__', 'constructor', 'prototype'].includes(part))) throw Error('Invalid rules prefix');
  const doc = DOCUMENTS.find(d => d.id === docId);
  if (!doc) throw Error(`unknown priority document ${docId}`);
  const rules = { '.read': false, '.write': false }; let target = rules;
  for (const part of prefix.slice(1).split('/')) target = target[part] = {};
  target[PRIORITY_AREA] = { ready: { [doc.id]: { '.read': true } }, ...Object.fromEntries(PRIORITY_PROFILES.map(name => [name, doc.scope])) };
  return { rules };
}
