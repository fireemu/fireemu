#!/usr/bin/env node
// Official Firebase JS SDK (firebase@12.18.0 + firebase-admin@14.3.0) interop runner.
// Runs against any Firebase emulator set via FIRE*_EMULATOR_HOST environment variables
// (typically launched via `femu_cli exec` or `fireemu exec`) and emits one JSON line
// per scenario to stdout.

import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  FIRESTORE_WEBCHANNEL_LISTEN_PAGE,
  FIRESTORE_WEBCHANNEL_WRITE_PAGE,
  RTDB_LONG_POLLING_PAGE,
  RTDB_SSE_PAGE,
} from './browser_pages.mjs';

function parseArgs(argv) {
  let conformanceDir = process.env.FEMU_CONFORMANCE_DIR
    || (process.env.FEMU_REFERENCE_REPO
      ? path.join(process.env.FEMU_REFERENCE_REPO, 'conformance')
      : fileURLToPath(new URL('../../../conformance', import.meta.url)));
  let only = null;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--conformance-dir' && argv[i + 1]) {
      conformanceDir = argv[++i];
    } else if (argv[i] === '--only' && argv[i + 1]) {
      only = new Set(argv[++i].split(',').filter(Boolean));
    }
  }
  return { conformanceDir, only };
}

const { conformanceDir, only } = parseArgs(process.argv.slice(2));
const req = createRequire(path.join(conformanceDir, 'package.json'));

const { initializeApp: initAdminApp, deleteApp: deleteAdminApp } = req('firebase-admin/app');
const { getFirestore: getAdminFirestore, FieldValue, GeoPoint, Timestamp } = req('firebase-admin/firestore');
const { getAuth: getAdminAuth } = req('firebase-admin/auth');
const { getStorage: getAdminStorage } = req('firebase-admin/storage');
const { getDatabase: getAdminDatabase } = req('firebase-admin/database');

const { initializeApp, deleteApp } = req('firebase/app');
const {
  connectAuthEmulator,
  createUserWithEmailAndPassword,
  deleteUser,
  getAuth,
  signInAnonymously,
  signInWithCustomToken,
  signInWithEmailAndPassword,
  signOut,
  updatePassword,
  updateProfile,
} = req('firebase/auth');
const {
  collection,
  connectFirestoreEmulator,
  deleteDoc,
  doc,
  getDoc,
  getFirestore,
  onSnapshot,
  query,
  setDoc,
  terminate: terminateFirestore,
  where,
} = req('firebase/firestore');
const {
  collection: liteCollection,
  connectFirestoreEmulator: connectLiteEmulator,
  deleteDoc: liteDeleteDoc,
  doc: liteDoc,
  getDoc: liteGetDoc,
  getDocs: liteGetDocs,
  getFirestore: getLiteFirestore,
  setDoc: liteSetDoc,
  updateDoc: liteUpdateDoc,
} = req('firebase/firestore/lite');
const {
  connectStorageEmulator,
  deleteObject,
  getBytes,
  getDownloadURL,
  getMetadata,
  getStorage,
  listAll,
  ref: storageRef,
  updateMetadata,
  uploadBytes,
  uploadBytesResumable,
} = req('firebase/storage');
const {
  connectDatabaseEmulator,
  get: dbGet,
  getDatabase,
  goOffline,
  increment: dbIncrement,
  limitToFirst,
  limitToLast,
  onChildAdded,
  onChildChanged,
  onChildRemoved,
  onDisconnect,
  onValue,
  orderByKey,
  push: dbPush,
  query: dbQuery,
  ref: dbRef,
  remove: dbRemove,
  runTransaction: dbRunTransaction,
  serverTimestamp: dbServerTimestamp,
  set: dbSet,
  setWithPriority,
  update: dbUpdate,
} = req('firebase/database');
const { chromium } = req('playwright');

const PROJECT = process.env.GCLOUD_PROJECT || process.env.GOOGLE_CLOUD_PROJECT || 'demo-sdk-interop';
const BUCKET = `${PROJECT}.appspot.com`;

const HOSTS = {
  firestore: process.env.FIRESTORE_EMULATOR_HOST,
  auth: process.env.FIREBASE_AUTH_EMULATOR_HOST,
  storage: process.env.FIREBASE_STORAGE_EMULATOR_HOST,
  database: process.env.FIREBASE_DATABASE_EMULATOR_HOST,
};

for (const [k, v] of Object.entries(HOSTS)) {
  if (!v) {
    console.error(`Missing emulator host env var for ${k}`);
    process.exit(2);
  }
}

function splitHost(hostPort) {
  const idx = hostPort.lastIndexOf(':');
  return [hostPort.slice(0, idx), Number(hostPort.slice(idx + 1))];
}

function sortStrings(arr) {
  return [...arr].sort();
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function normalizeTs(v) {
  return JSON.parse(
    JSON.stringify(v ?? null, (_k, x) => {
      if (typeof x === 'number' && x > 1.7e12 && x < 2e12) return '<TS>';
      return x;
    }),
  );
}

async function captureError(fn) {
  try {
    const value = await fn();
    return { thrown: false, value };
  } catch (err) {
    return {
      thrown: true,
      code: err?.code ?? null,
      message: typeof err?.message === 'string' ? err.message : String(err),
    };
  }
}

const bundlesDir = path.join(conformanceDir, 'node_modules', 'firebase');

async function runBrowserPage(browser, pageJs, queryString, targetHostPort, exposeAdminOp = false) {
  const server = createServer((reqHttp, res) => {
    const url = new URL(reqHttp.url, 'http://127.0.0.1');
    if (url.pathname === '/') {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<!doctype html><html><body><script type="module" src="/page.js"></script></body></html>');
      return;
    }
    res.writeHead(200, { 'content-type': 'text/javascript' });
    res.end(pageJs);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const origin = `127.0.0.1:${server.address().port}`;
  const reqPaths = new Set();
  const pageErrors = [];
  const context = await browser.newContext();
  try {
    const page = await context.newPage();
    page.on('pageerror', (e) => pageErrors.push(String(e)));
    if (exposeAdminOp) {
      await page.exposeFunction('__adminOp', async (op, docPath, data) => {
        const ref = adminFirestore.doc(docPath);
        if (op === 'set') await ref.set(data);
        else if (op === 'update') await ref.update(data);
        else if (op === 'delete') await ref.delete();
        else throw new Error(`unknown admin op: ${op}`);
      });
    }
    await page.route('**/*', async (route) => {
      const url = new URL(route.request().url());
      if (url.host === origin || url.host === targetHostPort) {
        return route.continue();
      }
      if (url.host === 'www.gstatic.com' && url.pathname.startsWith('/firebasejs/12.18.0/')) {
        return route.fulfill({
          contentType: 'text/javascript',
          body: readFileSync(path.join(bundlesDir, path.basename(url.pathname)), 'utf8'),
        });
      }
      return route.abort();
    });
    page.on('request', (request) => {
      const url = new URL(request.url());
      if (url.host === targetHostPort) {
        reqPaths.add(url.pathname);
      }
    });
    await page.goto(`http://${origin}/?${queryString}`);
    await page.waitForFunction(() => window.__result !== undefined, null, { timeout: 60000 });
    const result = await page.evaluate(() => window.__result);
    if (result && result.fatal) {
      throw new Error(result.fatal);
    }
    return {
      result,
      requestPaths: [...reqPaths].sort(),
      pageErrors,
    };
  } finally {
    await context.close();
    server.close();
  }
}

// Create shared SDK apps
const adminApp = initAdminApp(
  {
    projectId: PROJECT,
    storageBucket: BUCKET,
    databaseURL: `http://${HOSTS.database}?ns=${PROJECT}-default-rtdb`,
  },
  'sdk-interop-admin',
);
const adminFirestore = getAdminFirestore(adminApp);
const adminAuth = getAdminAuth(adminApp);
const adminBucket = getAdminStorage(adminApp).bucket();
const adminDatabase = getAdminDatabase(adminApp);

const webApp = initializeApp(
  {
    projectId: PROJECT,
    apiKey: 'fake-api-key',
    storageBucket: BUCKET,
    databaseURL: `http://${HOSTS.database}?ns=${PROJECT}-ws`,
  },
  'sdk-interop-web',
);
const webAuth = getAuth(webApp);
connectAuthEmulator(webAuth, `http://${HOSTS.auth}`, { disableWarnings: true });
const [fsHost, fsPort] = splitHost(HOSTS.firestore);
const webFirestore = getFirestore(webApp);
connectFirestoreEmulator(webFirestore, fsHost, fsPort);
const [stHost, stPort] = splitHost(HOSTS.storage);
const webStorage = getStorage(webApp);
connectStorageEmulator(webStorage, stHost, stPort);
const [dbHost, dbPort] = splitHost(HOSTS.database);
const webDbA = getDatabase(webApp);
connectDatabaseEmulator(webDbA, dbHost, dbPort);

const webAppB = initializeApp(
  {
    projectId: PROJECT,
    apiKey: 'fake-api-key',
    databaseURL: `http://${HOSTS.database}?ns=${PROJECT}-ws`,
  },
  'sdk-interop-web-b',
);
const webDbB = getDatabase(webAppB);
connectDatabaseEmulator(webDbB, dbHost, dbPort);

const liteApp = initializeApp({ projectId: PROJECT, apiKey: 'fake-api-key' }, 'sdk-interop-lite');
const liteFirestore = getLiteFirestore(liteApp);
connectLiteEmulator(liteFirestore, fsHost, fsPort);

let sharedBrowser = null;
async function getBrowser() {
  if (!sharedBrowser) {
    sharedBrowser = await chromium.launch({ headless: true });
  }
  return sharedBrowser;
}

const scenarios = [
  // 1. Firestore WebChannel Listen (long-polling, CI=1)
  {
    name: 'firestore_webchannel_listen_long_polling',
    group: 'firestore',
    transport: 'webchannel-listen-lp',
    async run() {
      const browser = await getBrowser();
      const qs = `emu=${encodeURIComponent(HOSTS.firestore)}&project=${encodeURIComponent(PROJECT)}&mode=long-polling`;
      const { result, requestPaths, pageErrors } = await runBrowserPage(
        browser,
        FIRESTORE_WEBCHANNEL_LISTEN_PAGE,
        qs,
        HOSTS.firestore,
        true,
      );
      const hasListenChannel = requestPaths.some((p) => p.includes('/Listen/channel'));
      return {
        hasListenChannel,
        pageErrors,
        ...result,
      };
    },
  },

  // 2. Firestore WebChannel Listen (streaming, CI=0)
  {
    name: 'firestore_webchannel_listen_streaming',
    group: 'firestore',
    transport: 'webchannel-listen-stream',
    async run() {
      const browser = await getBrowser();
      const qs = `emu=${encodeURIComponent(HOSTS.firestore)}&project=${encodeURIComponent(PROJECT)}&mode=streaming`;
      const { result, requestPaths, pageErrors } = await runBrowserPage(
        browser,
        FIRESTORE_WEBCHANNEL_LISTEN_PAGE,
        qs,
        HOSTS.firestore,
        true,
      );
      const hasListenChannel = requestPaths.some((p) => p.includes('/Listen/channel'));
      return {
        hasListenChannel,
        pageErrors,
        ...result,
      };
    },
  },

  // 3. Firestore WebChannel Write & Transaction (Write/channel)
  {
    name: 'firestore_webchannel_write_and_txn',
    group: 'firestore',
    transport: 'webchannel-write',
    async run() {
      const browser = await getBrowser();
      const qs = `emu=${encodeURIComponent(HOSTS.firestore)}&project=${encodeURIComponent(PROJECT)}`;
      const { result, requestPaths, pageErrors } = await runBrowserPage(
        browser,
        FIRESTORE_WEBCHANNEL_WRITE_PAGE,
        qs,
        HOSTS.firestore,
      );
      const hasWriteChannel = requestPaths.some((p) => p.includes('/Write/channel'));
      return {
        hasWriteChannel,
        pageErrors,
        ...result,
      };
    },
  },

  // 3. Firestore Node Admin: all value types, type ordering, transforms, count, listCollections
  {
    name: 'firestore_node_values_and_ordering',
    group: 'firestore',
    transport: 'grpc-admin',
    async run() {
      const col = adminFirestore.collection('sdk_values');
      await col.doc('all-types').set({
        aNull: null,
        aFalse: false,
        aTrue: true,
        anInteger: -42,
        aDouble: 1.5,
        aNaN: Number.NaN,
        aTimestamp: Timestamp.fromDate(new Date('2020-03-04T05:06:07.008Z')),
        aString: 'hello é 日本語',
        aBytes: Buffer.from([0, 1, 2, 255]),
        aReference: adminFirestore.doc('sdk_values/all-types'),
        aGeoPoint: new GeoPoint(35.68, 139.76),
        anArray: [1, 'two', null, { three: 3 }],
        aMap: { nested: { deeper: [true] } },
      });
      const snap = await col.doc('all-types').get();
      const d = snap.data();
      const readBack = {
        exists: snap.exists,
        aNull: d.aNull,
        aFalse: d.aFalse,
        aTrue: d.aTrue,
        anInteger: d.anInteger,
        aDouble: d.aDouble,
        aNaN: Number.isNaN(d.aNaN) ? 'NaN' : d.aNaN,
        aTimestamp: { seconds: d.aTimestamp.seconds, nanoseconds: d.aTimestamp.nanoseconds },
        aString: d.aString,
        aBytesHex: Buffer.from(d.aBytes).toString('hex'),
        aReference: d.aReference.path,
        aGeoPoint: [d.aGeoPoint.latitude, d.aGeoPoint.longitude],
        anArray: d.anArray,
        aMap: d.aMap,
      };

      const orderCol = adminFirestore.collection('sdk_values_order');
      const samples = [
        ['a-null', null],
        ['b-false', false],
        ['c-true', true],
        ['d-nan', Number.NaN],
        ['e-number', 7],
        ['f-timestamp', Timestamp.fromDate(new Date('2001-02-03T04:05:06Z'))],
        ['g-string', 's'],
        ['h-bytes', Buffer.from([1])],
        ['i-reference', adminFirestore.doc('sdk_values/all-types')],
        ['j-geopoint', new GeoPoint(1, 2)],
        ['k-array', [1]],
        ['l-map', { m: 1 }],
      ];
      for (const [id, v] of samples) {
        await orderCol.doc(id).set({ v });
      }
      const orderSnap = await orderCol.orderBy('v').get();
      const typeOrdering = orderSnap.docs.map((x) => x.id);

      const tRef = col.doc('transforms');
      await tRef.set({ n: 1, tags: ['a'] });
      await tRef.update({
        n: FieldValue.increment(4),
        tags: FieldValue.arrayUnion('b', 'a'),
        at: FieldValue.serverTimestamp(),
      });
      await tRef.update({ tags: FieldValue.arrayRemove('a') });
      const tData = (await tRef.get()).data();
      const transforms = {
        n: tData.n,
        tags: tData.tags,
        hasTimestamp: tData.at instanceof Timestamp,
      };

      const countSnap = await col.count().get();
      const autoRef = await col.add({ auto: true });

      return {
        readBack,
        typeOrdering,
        transforms,
        count: countSnap.data().count,
        autoIdLength: autoRef.id.length,
      };
    },
  },

  // 4. Firestore Node Lite (REST transport)
  {
    name: 'firestore_node_lite_rest',
    group: 'firestore',
    transport: 'rest-lite',
    async run() {
      const r1 = liteDoc(liteFirestore, 'sdk_lite', 'item1');
      await liteSetDoc(r1, { label: 'alpha', count: 1 });
      await liteUpdateDoc(r1, { count: 2 });
      const got = await liteGetDoc(r1);
      const r2 = liteDoc(liteFirestore, 'sdk_lite', 'item2');
      await liteSetDoc(r2, { label: 'beta', count: 3 });
      const all = await liteGetDocs(liteCollection(liteFirestore, 'sdk_lite'));
      await liteDeleteDoc(r2);
      const afterDel = await liteGetDoc(r2);
      return {
        got: got.exists() ? got.data() : null,
        listedIds: sortStrings(all.docs.map((d) => d.id)),
        afterDeleteExists: afterDel.exists(),
      };
    },
  },

  // 5. Firestore Node transactions (read-modify-write + concurrent lock contention + write-before-read)
  {
    name: 'firestore_node_transactions',
    group: 'firestore',
    transport: 'grpc-admin',
    async run() {
      const lockRef = adminFirestore.doc('sdk_txn/lock');
      await lockRef.set({ locked: false, owner: -1 });

      const attempts = [0, 0];
      let firstReads = 0;
      let releaseFirstReads;
      const bothFirstReads = new Promise((resolve) => {
        releaseFirstReads = resolve;
      });

      const acquired = await Promise.all(
        [0, 1].map((participant) =>
          adminFirestore.runTransaction(async (tx) => {
            attempts[participant] += 1;
            const snap = await tx.get(lockRef);
            const locked = snap.data().locked === true;
            if (attempts[participant] === 1) {
              firstReads += 1;
              if (firstReads === 2) releaseFirstReads();
              await bothFirstReads;
            }
            if (locked) return false;
            tx.update(lockRef, { locked: true, owner: participant });
            return true;
          }),
        ),
      );
      const finalLock = (await lockRef.get()).data();
      const writeBeforeRead = await captureError(() =>
        adminFirestore.runTransaction(async (tx) => {
          tx.set(adminFirestore.doc('sdk_txn/early'), { v: 1 });
          await tx.get(lockRef);
        }),
      );
      return {
        acquiredCount: acquired.filter(Boolean).length,
        maxAttempts: Math.max(...attempts),
        finalLocked: finalLock.locked,
        writeBeforeReadThrown: writeBeforeRead.thrown,
      };
    },
  },

  // 6. Firestore Node Web SDK Listen (gRPC)
  {
    name: 'firestore_node_listen',
    group: 'firestore',
    transport: 'grpc-web-node',
    async run() {
      const target = doc(webFirestore, 'sdk_listen/tracked');
      const collect = (refObj, count) =>
        new Promise((resolve, reject) => {
          const seen = [];
          const timer = setTimeout(() => {
            unsub();
            reject(new Error(`timeout: ${seen.length}/${count}`));
          }, 15000);
          const unsub = onSnapshot(
            refObj,
            (snap) => {
              seen.push({ exists: snap.exists(), data: snap.data() ?? null });
              if (seen.length >= count) {
                clearTimeout(timer);
                unsub();
                resolve(seen);
              }
            },
            (err) => {
              clearTimeout(timer);
              unsub();
              reject(err);
            },
          );
        });

      const initial = (await collect(target, 1))[0];
      const seqPromise = collect(target, 4);
      await sleep(250);
      await adminFirestore.doc('sdk_listen/tracked').set({ v: 1 });
      await adminFirestore.doc('sdk_listen/tracked').update({ v: 2 });
      await adminFirestore.doc('sdk_listen/tracked').delete();
      const sequence = await seqPromise;

      await adminFirestore.doc('sdk_listen/tracked').set({ v: 3 });
      const resumed = (await collect(target, 1))[0];

      const q = query(collection(webFirestore, 'sdk_listen_q'), where('kind', '==', 'watched'));
      const qPromise = new Promise((resolve, reject) => {
        const seen = [];
        const timer = setTimeout(() => {
          unsub();
          reject(new Error(`query timeout: ${seen.length}/3`));
        }, 15000);
        const unsub = onSnapshot(
          q,
          (snap) => {
            seen.push({
              size: snap.size,
              changes: snap.docChanges().map((c) => ({ type: c.type, id: c.doc.id })),
            });
            if (seen.length >= 3) {
              clearTimeout(timer);
              unsub();
              resolve(seen);
            }
          },
          (err) => {
            clearTimeout(timer);
            unsub();
            reject(err);
          },
        );
      });
      await sleep(250);
      await setDoc(doc(webFirestore, 'sdk_listen_q/a'), { kind: 'watched' });
      await deleteDoc(doc(webFirestore, 'sdk_listen_q/a'));
      const querySequence = await qPromise;

      return { initial, sequence, resumed, querySequence };
    },
  },

  // 7. RTDB WebSocket v5: CRUD, server values, priority, query
  {
    name: 'rtdb_ws_crud_and_query',
    group: 'rtdb',
    transport: 'websocket-v5',
    async run() {
      await dbSet(dbRef(webDbA, 'crud/room'), { a: { n: 1 }, b: { n: 2 }, c: { n: 3 } });
      const got = (await dbGet(dbRef(webDbA, 'crud/room'))).val();
      await dbUpdate(dbRef(webDbA, 'crud/room'), { 'a/n': 5, d: { n: 4 } });
      const pushed = await dbPush(dbRef(webDbA, 'crud/list'), 'hello');
      await dbSet(dbRef(webDbA, 'crud/sv'), { t: dbServerTimestamp(), n: dbIncrement(3) });
      const sv = normalizeTs((await dbGet(dbRef(webDbA, 'crud/sv'))).val());
      await setWithPriority(dbRef(webDbA, 'crud/prio'), 'v', 3);
      const prioExport = (await dbGet(dbRef(webDbA, 'crud/prio'))).exportVal();
      await dbSet(dbRef(webDbA, 'crud/big'), 'x'.repeat(5000));
      const bigLen = (await dbGet(dbRef(webDbA, 'crud/big'))).val().length;
      const first2 = (await dbGet(dbQuery(dbRef(webDbA, 'crud/room'), orderByKey(), limitToFirst(2)))).val();
      const last2 = (await dbGet(dbQuery(dbRef(webDbA, 'crud/room'), orderByKey(), limitToLast(2)))).val();
      return {
        got,
        pushKeyLength: pushed.key.length,
        sv,
        prioExport,
        bigLen,
        first2,
        last2,
      };
    },
  },

  // 8. RTDB WebSocket v5: onValue, child events, runTransaction
  {
    name: 'rtdb_ws_listen_and_transaction',
    group: 'rtdb',
    transport: 'websocket-v5',
    async run() {
      await dbSet(dbRef(webDbA, 'live/items'), { a: { n: 1 }, b: { n: 2 } });
      const valEvents = [];
      const childEvents = [];
      const unsubVal = onValue(dbRef(webDbB, 'live/items'), (s) => valEvents.push(s.val()));
      const unsubAdd = onChildAdded(dbRef(webDbB, 'live/items'), (s) => childEvents.push(['added', s.key, s.val()]));
      const unsubChg = onChildChanged(dbRef(webDbB, 'live/items'), (s) => childEvents.push(['changed', s.key, s.val()]));
      const unsubRem = onChildRemoved(dbRef(webDbB, 'live/items'), (s) => childEvents.push(['removed', s.key, s.val()]));

      await sleep(300);
      await dbSet(dbRef(webDbA, 'live/items/c'), { n: 3 });
      await sleep(200);
      await dbSet(dbRef(webDbA, 'live/items/a/n'), 10);
      await sleep(200);
      await dbRemove(dbRef(webDbA, 'live/items/b'));
      await sleep(300);

      unsubVal();
      unsubAdd();
      unsubChg();
      unsubRem();

      await dbSet(dbRef(webDbA, 'live/counter'), 5);
      const txCommit = await dbRunTransaction(dbRef(webDbA, 'live/counter'), (cur) => (cur || 0) + 7);
      const txAbort = await dbRunTransaction(dbRef(webDbA, 'live/counter'), () => undefined);
      const finalCounter = (await dbGet(dbRef(webDbB, 'live/counter'))).val();

      return {
        valEvents,
        childEvents,
        txCommitted: txCommit.committed,
        txCommitVal: txCommit.snapshot.val(),
        txAborted: !txAbort.committed,
        finalCounter,
      };
    },
  },

  // 9. RTDB WebSocket v5: onDisconnect (set, remove, update, cancel)
  {
    name: 'rtdb_ws_ondisconnect',
    group: 'rtdb',
    transport: 'websocket-v5',
    async run() {
      const appDis = initializeApp(
        { projectId: PROJECT, apiKey: 'fake-api-key', databaseURL: `http://${HOSTS.database}?ns=${PROJECT}-ws` },
        'sdk-interop-ws-ondisc',
      );
      const dbDis = getDatabase(appDis);
      connectDatabaseEmulator(dbDis, dbHost, dbPort);
      try {
        await dbSet(dbRef(dbDis, 'presence'), { writer: { state: 'online' }, tmp: 1, x: { z: 2 } });
        await onDisconnect(dbRef(dbDis, 'presence/writer')).set({ state: 'offline', at: dbServerTimestamp() });
        await onDisconnect(dbRef(dbDis, 'presence/tmp')).remove();
        await onDisconnect(dbRef(dbDis, 'presence/x')).update({ y: 1 });
        const cancelled = onDisconnect(dbRef(dbDis, 'presence/cancelled'));
        await cancelled.set(1);
        await cancelled.cancel();
        goOffline(dbDis);
        await sleep(800);
        const after = normalizeTs((await dbGet(dbRef(webDbB, 'presence'))).val());
        return { presence: after };
      } finally {
        goOffline(dbDis);
        await deleteApp(appDis);
      }
    },
  },

  // 10. RTDB Browser Long Polling (/.lp)
  {
    name: 'rtdb_long_polling_browser',
    group: 'rtdb',
    transport: 'rtdb-long-polling',
    async run() {
      const browser = await getBrowser();
      const qs = `emu=${encodeURIComponent(HOSTS.database)}&ns=${encodeURIComponent(PROJECT + '-lp')}`;
      const { result, requestPaths, pageErrors } = await runBrowserPage(
        browser,
        RTDB_LONG_POLLING_PAGE,
        qs,
        HOSTS.database,
      );
      return {
        usedLongPolling: requestPaths.includes('/.lp'),
        pageErrors,
        events: result,
      };
    },
  },

  // 11. RTDB Browser SSE (EventSource)
  {
    name: 'rtdb_sse_browser',
    group: 'rtdb',
    transport: 'rtdb-sse',
    async run() {
      const browser = await getBrowser();
      const qs = `emu=${encodeURIComponent(HOSTS.database)}&ns=${encodeURIComponent(PROJECT + '-sse')}`;
      const { result, pageErrors } = await runBrowserPage(
        browser,
        RTDB_SSE_PAGE,
        qs,
        HOSTS.database,
      );
      return {
        pageErrors,
        events: result.events,
      };
    },
  },

  // 12. RTDB Admin SDK
  {
    name: 'rtdb_admin_sdk',
    group: 'rtdb',
    transport: 'websocket-admin',
    async run() {
      const r = adminDatabase.ref('admin_interop');
      await r.set({ a: 1, b: 'two' });
      await r.update({ c: true });
      const snap = await r.once('value');
      const tx = await r.child('a').transaction((cur) => (cur || 0) + 9);
      return {
        val: snap.val(),
        txCommitted: tx.committed,
        txVal: tx.snapshot.val(),
      };
    },
  },

  // 13. Auth Client SDK: sign-up, sign-in, errors, JWT claims
  {
    name: 'auth_client_signup_signin_errors',
    group: 'auth',
    transport: 'http-auth-client',
    async run() {
      const email = 'sdk-interop-primary@example.com';
      const cred = await createUserWithEmailAndPassword(webAuth, email, 'password123');
      const signUp = {
        uidLength: cred.user.uid.length,
        email: cred.user.email,
        emailVerified: cred.user.emailVerified,
        isAnonymous: cred.user.isAnonymous,
        providerId: cred.user.providerData[0]?.providerId ?? null,
      };
      const dupErr = await captureError(() => createUserWithEmailAndPassword(webAuth, email, 'password123'));
      const weakErr = await captureError(() =>
        createUserWithEmailAndPassword(webAuth, 'sdk-interop-weak@example.com', '123'),
      );
      const badEmailErr = await captureError(() =>
        createUserWithEmailAndPassword(webAuth, 'not-an-email', 'password123'),
      );
      const wrongPassErr = await captureError(() =>
        signInWithEmailAndPassword(webAuth, email, 'wrong-password'),
      );
      const unknownErr = await captureError(() =>
        signInWithEmailAndPassword(webAuth, 'sdk-interop-ghost@example.com', 'password123'),
      );

      const signed = await signInWithEmailAndPassword(webAuth, email, 'password123');
      const token = await signed.user.getIdToken();
      const [hPart, pPart] = token.split('.');
      const header = JSON.parse(Buffer.from(hPart, 'base64url').toString('utf8'));
      const claims = JSON.parse(Buffer.from(pPart, 'base64url').toString('utf8'));
      await signOut(webAuth);

      return {
        signUp,
        dupCode: dupErr.code,
        weakCode: weakErr.code,
        badEmailCode: badEmailErr.code,
        wrongPassCode: wrongPassErr.code,
        unknownCode: unknownErr.code,
        tokenShape: {
          headerAlg: header.alg,
          claimKeys: sortStrings(Object.keys(claims)),
          aud: claims.aud,
          iss: claims.iss,
          firebaseSignInProvider: claims.firebase?.sign_in_provider ?? null,
        },
        signedOutUser: webAuth.currentUser,
      };
    },
  },

  // 14. Auth Client SDK: token refresh (securetoken), profile/password update, anonymous, deleteUser
  {
    name: 'auth_client_token_refresh_and_profile',
    group: 'auth',
    transport: 'http-auth-client',
    async run() {
      const email = 'sdk-interop-refresh@example.com';
      const cred = await createUserWithEmailAndPassword(webAuth, email, 'initialPass1');
      const tok1 = await cred.user.getIdToken(false);
      await updateProfile(cred.user, { displayName: 'Interop User' });
      // Force refresh calls securetoken.googleapis.com/v1/token
      const tok2 = await cred.user.getIdToken(true);
      const [, p2] = tok2.split('.');
      const claims2 = JSON.parse(Buffer.from(p2, 'base64url').toString('utf8'));

      await updatePassword(cred.user, 'updatedPass2');
      await signOut(webAuth);
      const oldPassErr = await captureError(() => signInWithEmailAndPassword(webAuth, email, 'initialPass1'));
      const reSigned = await signInWithEmailAndPassword(webAuth, email, 'updatedPass2');
      const displayName = reSigned.user.displayName;
      await deleteUser(reSigned.user);
      const deletedErr = await captureError(() => signInWithEmailAndPassword(webAuth, email, 'updatedPass2'));

      const anon = await signInAnonymously(webAuth);
      const anonInfo = { isAnonymous: anon.user.isAnonymous, uidLength: anon.user.uid.length };
      await signOut(webAuth);

      return {
        bothTokensHave3Parts: tok1.split('.').length === 3 && tok2.split('.').length === 3,
        refreshedHasName: claims2.name === 'Interop User',
        oldPassCode: oldPassErr.code,
        displayName,
        deletedCode: deletedErr.code,
        anonInfo,
      };
    },
  },

  // 15. Auth Admin SDK: CRUD, custom claims, createCustomToken -> client signIn -> verifyIdToken -> revoke
  {
    name: 'auth_admin_lifecycle_and_verify',
    group: 'auth',
    transport: 'http-auth-admin',
    async run() {
      const email = 'sdk-interop-admin@example.com';
      const created = await adminAuth.createUser({
        email,
        password: 'adminPassword1',
        displayName: 'Admin Created',
      });
      const byUid = await adminAuth.getUser(created.uid);
      const byEmail = await adminAuth.getUserByEmail(email);
      await adminAuth.updateUser(created.uid, { displayName: 'Admin Updated' });
      await adminAuth.setCustomUserClaims(created.uid, { role: 'editor', level: 3 });

      const customToken = await adminAuth.createCustomToken(created.uid, { scope: 'interop' });
      const clientCred = await signInWithCustomToken(webAuth, customToken);
      const idToken = await clientCred.user.getIdToken();
      const verified = await adminAuth.verifyIdToken(idToken);
      const forgedErr = await captureError(() => adminAuth.verifyIdToken('not.a.valid-jwt'));

      await adminAuth.revokeRefreshTokens(created.uid);
      // Wait 1s so tokensValidAfterTime is strictly after iat if needed, or verify checkRevoked
      const revokedErr = await captureError(() => adminAuth.verifyIdToken(idToken, true));

      await signOut(webAuth);
      await adminAuth.deleteUser(created.uid);
      const afterDelErr = await captureError(() => adminAuth.getUser(created.uid));

      return {
        uidMatched: byUid.uid === created.uid && byEmail.uid === created.uid,
        verifiedUidMatch: verified.uid === created.uid,
        verifiedEmail: verified.email,
        verifiedClaims: { role: verified.role, level: verified.level, scope: verified.scope },
        forgedCode: forgedErr.code,
        revokedCode: revokedErr.code,
        afterDeleteCode: afterDelErr.code,
      };
    },
  },

  // 16. Storage Client (Firebase protocol) + Admin (JSON API) + Rules
  {
    name: 'storage_client_and_admin',
    group: 'storage',
    transport: 'http-storage',
    async run() {
      // Admin JSON API
      const adminFile = adminBucket.file('conf_public/admin_hello.txt');
      await adminFile.save(Buffer.from('hello admin'), {
        contentType: 'text/plain',
        metadata: { metadata: { origin: 'interop' } },
        resumable: false,
      });
      const [adminDl] = await adminFile.download();
      const [adminMeta] = await adminFile.getMetadata();

      const adminBig = adminBucket.file('conf_public/admin_big.bin');
      await adminBig.save(Buffer.alloc(300_000, 7), {
        contentType: 'application/octet-stream',
        resumable: true,
      });
      const [adminBigMeta] = await adminBig.getMetadata();

      await adminFile.copy(adminBucket.file('conf_public/admin_copy.txt'));
      const [copyExistsBefore] = await adminBucket.file('conf_public/admin_copy.txt').exists();
      await adminBucket.file('conf_public/admin_copy.txt').delete();
      const [copyExistsAfter] = await adminBucket.file('conf_public/admin_copy.txt').exists();
      const adminMissingErr = await captureError(() =>
        adminBucket.file('conf_public/missing.txt').download(),
      );

      // Admin bypasses Rules on closed path
      const adminClosed = adminBucket.file('conf_closed/admin_only.txt');
      await adminClosed.save(Buffer.from('secret'), { contentType: 'text/plain', resumable: false });
      const [adminClosedDl] = await adminClosed.download();

      // Client Firebase Storage protocol
      const clientTarget = storageRef(webStorage, 'conf_public/client/notes.txt');
      await uploadBytes(clientTarget, new TextEncoder().encode('konnichiwa'), {
        contentType: 'text/plain',
        customMetadata: { mood: 'good' },
      });
      const clientBytes = await getBytes(clientTarget);
      const clientMeta = await getMetadata(clientTarget);
      await updateMetadata(clientTarget, {
        cacheControl: 'private, max-age=0',
        customMetadata: { mood: 'great' },
      });
      const clientMetaUpdated = await getMetadata(clientTarget);

      const dlUrl = await getDownloadURL(clientTarget);
      const dlRes = await fetch(dlUrl);
      const dlText = await dlRes.text();

      const resumableRef = storageRef(webStorage, 'conf_public/client/resumable.bin');
      const resumableTask = uploadBytesResumable(resumableRef, new Uint8Array(300_000).fill(5), {
        contentType: 'application/octet-stream',
      });
      const resumableSnap = await resumableTask;

      const listed = await listAll(storageRef(webStorage, 'conf_public'));
      await deleteObject(resumableRef);
      const deletedReadErr = await captureError(() => getMetadata(resumableRef));
      const clientDeniedWriteErr = await captureError(() =>
        uploadBytes(storageRef(webStorage, 'conf_closed/client.txt'), new Uint8Array([1, 2, 3])),
      );
      const clientDeniedReadErr = await captureError(() =>
        getBytes(storageRef(webStorage, 'conf_closed/admin_only.txt')),
      );

      return {
        admin: {
          text: adminDl.toString('utf8'),
          name: adminMeta.name,
          contentType: adminMeta.contentType,
          size: String(adminMeta.size),
          custom: adminMeta.metadata,
          bigSize: String(adminBigMeta.size),
          copyExistsBefore,
          copyExistsAfter,
          missingThrown: adminMissingErr.thrown,
          closedText: adminClosedDl.toString('utf8'),
        },
        client: {
          text: new TextDecoder().decode(clientBytes),
          name: clientMeta.name,
          fullPath: clientMeta.fullPath,
          contentType: clientMeta.contentType,
          size: clientMeta.size,
          custom: clientMeta.customMetadata,
          updatedCacheControl: clientMetaUpdated.cacheControl,
          updatedCustom: clientMetaUpdated.customMetadata,
          downloadUrlStatus: dlRes.status,
          downloadUrlText: dlText,
          resumableState: resumableSnap.state,
          resumableTotalBytes: resumableSnap.totalBytes,
          listedItems: sortStrings(listed.items.map((i) => i.fullPath)),
          listedPrefixes: sortStrings(listed.prefixes.map((p) => p.fullPath)),
          deletedReadCode: deletedReadErr.code,
          deniedWriteCode: clientDeniedWriteErr.code,
          deniedReadCode: clientDeniedReadErr.code,
        },
      };
    },
  },
];

async function main() {
  try {
    for (const s of scenarios) {
      if (only && !only.has(s.name)) continue;
      let record;
      try {
        const result = await s.run();
        record = {
          name: s.name,
          group: s.group,
          transport: s.transport,
          ok: true,
          result,
        };
      } catch (err) {
        record = {
          name: s.name,
          group: s.group,
          transport: s.transport,
          ok: false,
          error: typeof err?.stack === 'string' ? err.stack.split('\n')[0] : String(err),
        };
      }
      process.stdout.write(`${JSON.stringify(record)}\n`);
    }
  } finally {
    if (sharedBrowser) {
      await sharedBrowser.close().catch(() => {});
    }
    goOffline(webDbA);
    goOffline(webDbB);
    await terminateFirestore(webFirestore).catch(() => {});
    await deleteApp(webApp).catch(() => {});
    await deleteApp(webAppB).catch(() => {});
    await deleteApp(liteApp).catch(() => {});
    await adminFirestore.terminate().catch(() => {});
    await deleteAdminApp(adminApp).catch(() => {});
  }
}

main()
  .then(() => process.exit(0))
  .catch((err) => {
    console.error(err);
    process.exit(1);
  });
