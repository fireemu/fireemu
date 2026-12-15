// Offline browser pages for exercising real browser-only SDK transports
// (Firestore WebChannel Listen streaming/long-polling & Write/channel, RTDB long-polling, RTDB SSE)
// against a loopback emulator using local firebase@12.18.0 browser bundles.

export const FIRESTORE_WEBCHANNEL_LISTEN_PAGE = `
import { initializeApp } from 'https://www.gstatic.com/firebasejs/12.18.0/firebase-app.js';
import {
  collection,
  connectFirestoreEmulator,
  doc,
  initializeFirestore,
  onSnapshot,
  query,
  terminate,
  where,
} from 'https://www.gstatic.com/firebasejs/12.18.0/firebase-firestore.js';

const params = new URLSearchParams(location.search);
const [host, portStr] = params.get('emu').split(':');
const port = Number(portStr);
const project = params.get('project');
const mode = params.get('mode'); // 'streaming' or 'long-polling'
const prefix = 'wcl_' + mode.replace('-', '_');

function collectSnapshots(target, count, mapSnap, timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    const seen = [];
    const timer = setTimeout(() => {
      unsub();
      reject(new Error('timeout collecting snapshots: got ' + seen.length + ' of ' + count));
    }, timeoutMs);
    const unsub = onSnapshot(
      target,
      (snap) => {
        seen.push(mapSnap(snap));
        if (seen.length >= count) {
          clearTimeout(timer);
          unsub();
          resolve(seen);
        }
      },
      (err) => {
        clearTimeout(timer);
        unsub();
        reject(new Error((err && err.code ? err.code + ': ' : '') + (err && err.message ? err.message : String(err))));
      },
    );
  });
}

(async () => {
  const app = initializeApp({ projectId: project, apiKey: 'fake-api-key' }, 'wcl-' + mode);
  const settings = mode === 'long-polling'
    ? { experimentalForceLongPolling: true }
    : { experimentalForceLongPolling: false, experimentalAutoDetectLongPolling: false };
  const db = initializeFirestore(app, settings);
  connectFirestoreEmulator(db, host, port);

  const out = {};
  const docPath = prefix + '_listen/tracked';
  const trackedRef = doc(db, docPath);

  const initialSnap = await collectSnapshots(trackedRef, 1, (s) => ({
    exists: s.exists(),
    data: s.data() ?? null,
    fromCache: s.metadata.fromCache,
  }));
  out.initialMissing = initialSnap[0];

  const seqPromise = collectSnapshots(trackedRef, 4, (s) => ({
    exists: s.exists(),
    data: s.data() ?? null,
  }));
  await new Promise((r) => setTimeout(r, 250));
  await window.__adminOp('set', docPath, { v: 1, tag: 'init' });
  await window.__adminOp('update', docPath, { v: 2 });
  await window.__adminOp('delete', docPath, null);
  out.docSequence = await seqPromise;

  await window.__adminOp('set', docPath, { v: 3, resumed: true });
  const resumeSnap = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => { unsub(); reject(new Error('timeout waiting for server resume snapshot')); }, 8000);
    const unsub = onSnapshot(
      trackedRef,
      (s) => {
        if (s.metadata.fromCache) return;
        clearTimeout(timer);
        unsub();
        resolve({ exists: s.exists(), data: s.data() ?? null });
      },
      (err) => { clearTimeout(timer); unsub(); reject(err); },
    );
  });
  out.resumeState = resumeSnap;

  const qColName = prefix + '_q';
  const q = query(collection(db, qColName), where('kind', '==', 'watched'));
  const qPromise = collectSnapshots(q, 4, (s) => ({
    ids: s.docs.map((d) => d.id).sort(),
    changes: s.docChanges().map((c) => ({ type: c.type, id: c.doc.id, n: c.doc.data().n })),
  }));
  await new Promise((r) => setTimeout(r, 250));
  await window.__adminOp('set', qColName + '/d1', { kind: 'watched', n: 1 });
  await window.__adminOp('set', qColName + '/d2', { kind: 'watched', n: 2 });
  await window.__adminOp('delete', qColName + '/d1', null);
  out.querySequence = await qPromise;

  await terminate(db);
  window.__result = out;
})().catch((e) => {
  window.__result = { fatal: String((e && e.message) || e) };
});
`;

export const FIRESTORE_WEBCHANNEL_WRITE_PAGE = `
import { initializeApp } from 'https://www.gstatic.com/firebasejs/12.18.0/firebase-app.js';
import {
  collection,
  connectFirestoreEmulator,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  initializeFirestore,
  orderBy,
  query,
  runTransaction,
  setDoc,
  terminate,
  updateDoc,
  writeBatch,
} from 'https://www.gstatic.com/firebasejs/12.18.0/firebase-firestore.js';

const params = new URLSearchParams(location.search);
const [host, portStr] = params.get('emu').split(':');
const port = Number(portStr);
const project = params.get('project');

function withTimeout(promise, ms, label) {
  return Promise.race([
    promise,
    new Promise((_, reject) => setTimeout(() => reject(new Error('timeout: ' + label)), ms)),
  ]);
}

(async () => {
  const app = initializeApp({ projectId: project, apiKey: 'fake-api-key' }, 'wcw-app');
  const db = initializeFirestore(app, { experimentalForceLongPolling: true });
  connectFirestoreEmulator(db, host, port);

  const out = {};
  const r = doc(db, 'wc_write', 'item');
  await withTimeout(setDoc(r, { v: 1, tag: 'init' }), 6000, 'setDoc');
  await withTimeout(updateDoc(r, { v: 2 }), 6000, 'updateDoc');
  const got = await withTimeout(getDoc(r), 6000, 'getDoc');
  out.afterUpdate = got.exists() ? got.data() : null;
  await withTimeout(deleteDoc(r), 6000, 'deleteDoc');
  out.afterDeleteExists = (await withTimeout(getDoc(r), 6000, 'getDoc-after-del')).exists();

  const batch = writeBatch(db);
  batch.set(doc(db, 'wc_batch', 'b1'), { x: 10 });
  batch.set(doc(db, 'wc_batch', 'b2'), { x: 20 });
  await withTimeout(batch.commit(), 6000, 'batch.commit');
  const batchSnap = await withTimeout(getDocs(query(collection(db, 'wc_batch'), orderBy('x'))), 6000, 'getDocs');
  out.batchDocs = batchSnap.docs.map((d) => ({ id: d.id, data: d.data() }));

  const counterRef = doc(db, 'wc_txn', 'counter');
  await withTimeout(setDoc(counterRef, { count: 10 }), 6000, 'txn-seed');
  const txRes = await withTimeout(
    runTransaction(db, async (tx) => {
      const s = await tx.get(counterRef);
      const next = s.data().count + 5;
      tx.update(counterRef, { count: next });
      return next;
    }),
    6000,
    'runTransaction',
  );
  out.transaction = { returned: txRes, stored: (await getDoc(counterRef)).data() };

  await terminate(db);
  window.__result = out;
})().catch((e) => {
  window.__result = { fatal: String((e && e.message) || e) };
});
`;

export const RTDB_LONG_POLLING_PAGE = `
import { initializeApp } from 'https://www.gstatic.com/firebasejs/12.18.0/firebase-app.js';
import * as db from 'https://www.gstatic.com/firebasejs/12.18.0/firebase-database.js';

const params = new URLSearchParams(location.search);
const [host, port] = params.get('emu').split(':');
const ns = params.get('ns');
const events = [];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const norm = (v) =>
  JSON.parse(
    JSON.stringify(v ?? null, (_k, x) =>
      typeof x === 'number' && x > 1.7e12 && x < 2e12 ? '<TS>' : x,
    ),
  );
const record = (...e) => events.push(norm(e));

db.forceLongPolling();
const open = (name) => {
  const app = initializeApp(
    { projectId: 'demo-sdk-interop', databaseURL: 'http://' + host + ':' + port + '?ns=' + ns },
    name,
  );
  const d = db.getDatabase(app);
  db.connectDatabaseEmulator(d, host, Number(port));
  return d;
};
const settle = async (label, fn) => {
  try {
    record(label, await fn());
  } catch (e) {
    record(label, { error: String(e.code || e.message || e) });
  }
};

(async () => {
  const a = open('lp-writer');
  const b = open('lp-reader');
  const r = (d, p) => db.ref(d, p);
  const log = (label) => (snap) => record(label, snap.key, snap.val());

  await settle('set', () => db.set(r(a, 'room'), { a: { n: 1 }, b: { n: 2 }, c: { n: 3 } }).then(() => 'ok'));
  await settle('get', async () => (await db.get(r(a, 'room'))).val());
  await settle('update', () => db.update(r(a, 'room'), { 'a/n': 5, d: { n: 4 } }).then(() => 'ok'));
  await settle('push_len', async () => (await db.push(r(a, 'list'), 'v')).key.length);
  await settle('server_values', () => db.set(r(a, 'sv'), { t: db.serverTimestamp(), n: db.increment(2) }).then(() => 'ok'));
  await settle('get_server_values', async () => (await db.get(r(a, 'sv'))).val());
  await settle('query_first2', async () => (await db.get(db.query(r(a, 'room'), db.orderByKey(), db.limitToFirst(2)))).val());

  const unsubVal = db.onValue(r(b, 'room'), log('value_room'));
  await sleep(600);
  await db.set(r(a, 'room/a/n'), 6);
  await sleep(500);
  await db.runTransaction(r(a, 'room/a/n'), (v) => (v || 0) + 1);
  await sleep(500);
  unsubVal();

  await settle('after_txn', async () => (await db.get(r(b, 'room/a/n'))).val());

  // Offline write and reconnect
  db.goOffline(b);
  await sleep(300);
  await db.set(r(a, 'room/g'), { n: 7 });
  const offlineWrite = db.set(r(b, 'room/h'), { n: 8 });
  db.goOnline(b);
  await offlineWrite;
  await sleep(600);
  await settle('after_reconnect', async () => ({
    g: (await db.get(r(b, 'room/g'))).val(),
    h: (await db.get(r(a, 'room/h'))).val(),
  }));

  // onDisconnect set / remove / update / cancel
  await db.set(r(a, 'presence'), { writer: { state: 'online' }, tmp: 1, x: { z: 2 } });
  await db.onDisconnect(r(a, 'presence/writer')).set({ state: 'offline', at: db.serverTimestamp() });
  await db.onDisconnect(r(a, 'presence/tmp')).remove();
  await db.onDisconnect(r(a, 'presence/x')).update({ y: 1 });
  const cancelled = db.onDisconnect(r(a, 'presence/cancelled'));
  await cancelled.set(1);
  await cancelled.cancel();
  db.goOffline(a);
  await sleep(1000);
  await settle('presence', async () => (await db.get(r(b, 'presence'))).val());

  db.goOffline(b);
  window.__result = events;
})().catch((e) => {
  window.__result = { fatal: String((e && e.stack) || e) };
});
`;

export const RTDB_SSE_PAGE = `
const params = new URLSearchParams(location.search);
const emu = params.get('emu');
const ns = params.get('ns');
const base = 'http://' + emu + '/sse_room.json?ns=' + encodeURIComponent(ns);

(async () => {
  // Seed initial data before opening EventSource
  const seedRes = await fetch(base, {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ a: 1, b: 'init' }),
  });
  if (!seedRes.ok) throw new Error('seed failed: ' + seedRes.status);

  const received = [];
  await new Promise((resolve, reject) => {
    const es = new EventSource(base);
    const timer = setTimeout(() => {
      es.close();
      reject(new Error('SSE timeout; received ' + received.length + ' events'));
    }, 10000);

    const onEvent = (type) => (ev) => {
      received.push({ type, data: JSON.parse(ev.data) });
      if (received.length === 1) {
        // Trigger a live PATCH and a live PUT on a child path
        fetch(base, {
          method: 'PATCH',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ b: 'patched', c: 3 }),
        })
          .then(() =>
            fetch('http://' + emu + '/sse_room/d.json?ns=' + encodeURIComponent(ns), {
              method: 'PUT',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify('added'),
            }),
          )
          .catch((err) => {
            clearTimeout(timer);
            es.close();
            reject(err);
          });
      } else if (received.length >= 3) {
        clearTimeout(timer);
        es.close();
        resolve();
      }
    };

    es.addEventListener('put', onEvent('put'));
    es.addEventListener('patch', onEvent('patch'));
    es.onerror = () => {
      if (received.length < 3) {
        clearTimeout(timer);
        es.close();
        reject(new Error('EventSource error after ' + received.length + ' events'));
      }
    };
  });

  window.__result = { events: received };
})().catch((e) => {
  window.__result = { fatal: String((e && e.stack) || e) };
});
`;
