// The connection snippets the Overview offers: environment variables for the server SDKs
// and code for the Web SDK. Pure text from the runtime configuration.

import type { StorageDefaultBucket } from "../config";

export type SnippetTarget = {
  project: string;
  firestoreAddr: string | null;
  firestoreEnabled?: boolean;
  httpAddr: string;
  authEnabled?: boolean;
  storageAddr: string | null;
  storageEnabled?: boolean;
  storageDefaultBucket?: StorageDefaultBucket;
  databaseAddr?: string | null;
  databaseEnabled?: boolean;
  pubsubAddr?: string | null;
  pubsubEnabled?: boolean;
  functionsAddr: string | null;
  hostingAddr?: string | null;
};

export type SnippetKind = "dotenv" | "shell" | "web" | "admin";

const hasFirestore = (target: SnippetTarget): target is SnippetTarget & { firestoreAddr: string } =>
  target.firestoreEnabled !== false && Boolean(target.firestoreAddr);

const hasAuth = (target: SnippetTarget): boolean =>
  target.authEnabled !== false && Boolean(target.httpAddr);

const hasStorage = (target: SnippetTarget): target is SnippetTarget & { storageAddr: string } =>
  target.storageEnabled !== false && Boolean(target.storageAddr);

export const defaultStorageBucket = (project: string, setting?: StorageDefaultBucket): string =>
  setting === "firebasestorage.app" ? `${project}.firebasestorage.app` : `${project}.appspot.com`;

/** `KEY=value` lines for a `.env` file. */
export const dotenvSnippet = (target: SnippetTarget): string =>
  [
    ...(hasFirestore(target) ? [`FIRESTORE_EMULATOR_HOST=${target.firestoreAddr}`] : []),
    ...(hasAuth(target) ? [`FIREBASE_AUTH_EMULATOR_HOST=${target.httpAddr}`] : []),
    ...(hasStorage(target)
      ? [
          `FIREBASE_STORAGE_EMULATOR_HOST=${target.storageAddr}`,
          `STORAGE_EMULATOR_HOST=http://${target.storageAddr}`,
        ]
      : []),
    ...(target.databaseEnabled !== false && target.databaseAddr
      ? [`FIREBASE_DATABASE_EMULATOR_HOST=${target.databaseAddr}`]
      : []),
    ...(target.pubsubEnabled !== false && target.pubsubAddr
      ? [`PUBSUB_EMULATOR_HOST=${target.pubsubAddr}`]
      : []),
    ...(target.functionsAddr ? [`FIREEMU_FUNCTIONS_HOST=${target.functionsAddr}`] : []),
    ...(target.hostingAddr ? [`FIREEMU_HOSTING_HOST=${target.hostingAddr}`] : []),
    `GOOGLE_CLOUD_PROJECT=${target.project}`,
    `FIREEMU_CONTROL_URL=http://${target.httpAddr}/v1/`,
  ].join("\n");

/** The same variables as `export` lines for a shell. */
export const shellSnippet = (target: SnippetTarget): string =>
  dotenvSnippet(target)
    .split("\n")
    .map((line) => `export ${line}`)
    .join("\n");

/** `host` and `port` of a `host:port` address (an IPv6 host keeps its brackets). */
export const splitAddress = (addr: string): { host: string; port: number } | null => {
  const at = addr.lastIndexOf(":");
  if (at <= 0) return null;
  const port = Number(addr.slice(at + 1));
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { host: addr.slice(0, at), port };
};

// A JSON string literal is a valid JavaScript string literal, so a project or host name
// can never close the quote it is written into.
const literal = (text: string): string => JSON.stringify(text);

const hostPort = (addr: string): string => {
  const parts = splitAddress(addr);
  return parts ? `${literal(parts.host)}, ${parts.port}` : `${literal(addr)}, 0`;
};

/** Web SDK (modular API) code that points every enabled product at this emulator. */
export const webSdkSnippet = (target: SnippetTarget): string => {
  const fs = hasFirestore(target);
  const auth = hasAuth(target);
  const storage = hasStorage(target);
  const appConfigFields = [
    `projectId: ${literal(target.project)}`,
    `apiKey: "fake-api-key"`,
    ...(storage
      ? [
          `storageBucket: ${literal(defaultStorageBucket(target.project, target.storageDefaultBucket))}`,
        ]
      : []),
  ];
  return [
    `import { initializeApp } from "firebase/app";`,
    ...(fs ? [`import { getFirestore, connectFirestoreEmulator } from "firebase/firestore";`] : []),
    ...(auth ? [`import { getAuth, connectAuthEmulator } from "firebase/auth";`] : []),
    ...(storage ? [`import { getStorage, connectStorageEmulator } from "firebase/storage";`] : []),
    ...(target.functionsAddr
      ? [`import { getFunctions, connectFunctionsEmulator } from "firebase/functions";`]
      : []),
    ``,
    `const app = initializeApp({ ${appConfigFields.join(", ")} });`,
    ...(fs
      ? [`connectFirestoreEmulator(getFirestore(app), ${hostPort(target.firestoreAddr!)});`]
      : []),
    ...(auth
      ? [`connectAuthEmulator(getAuth(app), ${literal(`http://${target.httpAddr}`)});`]
      : []),
    ...(storage
      ? [`connectStorageEmulator(getStorage(app), ${hostPort(target.storageAddr!)});`]
      : []),
    ...(target.functionsAddr
      ? [`connectFunctionsEmulator(getFunctions(app), ${hostPort(target.functionsAddr)});`]
      : []),
  ].join("\n");
};

/** Admin SDK (Node.js) code: the environment set in-process before the app is used. */
export const adminSdkSnippet = (target: SnippetTarget): string => {
  const fs = hasFirestore(target);
  const auth = hasAuth(target);
  const storage = hasStorage(target);
  const envLines = [
    ...(fs ? [`process.env.FIRESTORE_EMULATOR_HOST = ${literal(target.firestoreAddr!)};`] : []),
    ...(auth ? [`process.env.FIREBASE_AUTH_EMULATOR_HOST = ${literal(target.httpAddr)};`] : []),
    ...(storage
      ? [`process.env.FIREBASE_STORAGE_EMULATOR_HOST = ${literal(target.storageAddr!)};`]
      : []),
  ];
  return [
    `import { initializeApp } from "firebase-admin/app";`,
    ...(fs ? [`import { getFirestore } from "firebase-admin/firestore";`] : []),
    ...(envLines.length > 0 ? [``, ...envLines] : []),
    ``,
    `const app = initializeApp({ projectId: ${literal(target.project)} });`,
    ...(fs ? [`const db = getFirestore(app);`] : []),
  ].join("\n");
};

export const snippetFor = (kind: SnippetKind, target: SnippetTarget): string => {
  switch (kind) {
    case "dotenv":
      return dotenvSnippet(target);
    case "shell":
      return shellSnippet(target);
    case "web":
      return webSdkSnippet(target);
    default:
      return adminSdkSnippet(target);
  }
};
