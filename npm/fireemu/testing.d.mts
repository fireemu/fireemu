/// <reference lib="esnext.disposable" />

import type { Environment } from './control.mjs';
export type { Environment } from './control.mjs';

/** Codebase suffixes must match [A-Za-z0-9_-]+; this is checked at runtime. */
export type TestWorldService = 'auth' | 'firestore' | 'storage' | 'functions' | `functions:${string}` | 'pubsub' | 'database' | 'appcheck' | 'hosting';

/**
 * How Functions source trees and dependencies are prepared for a TestWorld. In `'copy'` mode a copy of more
 * than 5,000 files or 100 MiB, or one that takes longer than 2 seconds, prints one warning per process to stderr.
 * - `'copy'`: copy Functions source and Node dependencies into the world snapshot for filesystem isolation (default; Python `venv`/`.venv` directories are symlinked because Python virtual environments embed non-relocatable absolute interpreter paths).
 * - `'symlink-deps'`: copy Functions source files into the snapshot, but symlink `node_modules`, `.venv`, and `venv` directories to avoid duplicating large dependency trees.
 * - `'in-place'`: reference Functions source directories in place without copying.
 */
export type FunctionsSnapshotMode = 'copy' | 'symlink-deps' | 'in-place';

export interface TestWorldSdkConfig {
  readonly projectId: string;
  readonly apiKey: string;
  readonly storageBucket: string;
}

export interface EnvRestore {
  (): void;
  [Symbol.dispose](): void;
}

export interface TestWorldOptions {
  readonly binaryPath?: string;
  readonly tempRoot?: string;
  readonly cwd?: string;
  readonly firebaseJson?: string;
  readonly functionsSource?: string;
  readonly functionsSnapshotMode?: FunctionsSnapshotMode;
  readonly import?: string;
  readonly projectId?: string;
  readonly clockStart?: string;
  /**
   * A path, extensible configuration object, or `false` to disable automatic discovery of
   * `fireemu.toml`, `fireemu.json`, or `firebase.json` in `cwd`. Backend validation remains
   * authoritative.
   *
   * An object holds either a fireemu configuration or firebase.json content. `schemaVersion: 1` is
   * filled in when the object has a setting only fireemu knows, such as `profile` or
   * `firestore.missingIndexes`. An object that also has a firebase.json key, such as
   * `firestore.rules`, is rejected: name that file with `firebaseJson` instead. An object whose keys
   * are all valid in both files, such as `{ storage: { rules } }`, is read as firebase.json content
   * unless it has `schemaVersion: 1`.
   */
  readonly config?: string | false | Readonly<Record<string, unknown>>;
  readonly services?: readonly [TestWorldService, ...TestWorldService[]];
  readonly hub?: boolean;
  readonly ui?: boolean;
  readonly seed?: number;
  readonly startupTimeoutMs?: number;
  /** Time budget for the initial input snapshot and each generation copy. */
  readonly snapshotTimeoutMs?: number;
  readonly shutdownTimeoutMs?: number;
  readonly requestTimeoutMs?: number;
  readonly signal?: AbortSignal;
  readonly nodePathExcludes?: readonly string[];
  readonly env?: Environment;
  readonly clock?: {
    readonly date?: 'real' | 'virtual';
    readonly timers?: 'real' | 'virtual';
    readonly tasks?: 'real' | 'virtual';
  };
}

export interface Endpoint {
  readonly host: string;
  readonly port: number;
  readonly url: string;
}

export interface TestWorldEndpoints {
  readonly control: Endpoint & { readonly origin: string; readonly apiBaseUrl: string };
  readonly firestore?: Endpoint;
  readonly auth?: Endpoint;
  readonly storage?: Endpoint;
  readonly functions?: Endpoint;
  readonly eventarc?: Endpoint;
  readonly tasks?: Endpoint;
  readonly pubsub?: Endpoint;
  readonly database?: Endpoint;
  readonly appcheck?: Endpoint;
  readonly hosting?: Endpoint;
  readonly hub?: Endpoint;
  readonly logging?: Endpoint;
}

export interface ClockState {
  clock: string;
  backwardsSets: number;
}

export interface ClockSession {
  session: string;
  edition: string;
  requireDemoPrefix: boolean;
  clock: ClockState;
}

/** Timer reports follow the bundled Node runner protocol, not arbitrary custom runners. */
export interface RunDueResult {
  codebases: Array<{
    codebase: string;
    timers: {
      executed: number;
      pending: number;
      due: number;
      instantNanos: string;
      elapsedNanos: string;
    };
  }>;
}

/** Calendar units for a clock move; every value an integer of one sign. */
interface CalendarUnitFields {
  readonly years?: number;
  readonly months?: number;
  readonly weeks?: number;
  readonly days?: number;
  readonly hours?: number;
  readonly minutes?: number;
  readonly seconds?: number;
}

export type CalendarUnits = {
  [Unit in keyof CalendarUnitFields]-?: Required<Pick<CalendarUnitFields, Unit>> & CalendarUnitFields;
}[keyof CalendarUnitFields];

export type ClockDuration =
  | number
  | string
  | { readonly seconds: number; readonly millis?: number }
  | { readonly millis: number; readonly seconds?: number }
  | CalendarUnits;

export type ClockAnchor = 'startOfDay' | 'endOfDay' | 'startOfMonth' | 'endOfMonth' | 'startOfNextMonth' | 'startOfYear' | 'endOfYear';

export interface ClockMoveOptions {
  /** IANA zone for ISO 8601 durations, calendar units and anchors. */
  readonly timeZone?: string;
  readonly allowBackwards?: boolean;
}

export interface TestWorldClock {
  readonly get: () => Promise<ClockSession>;
  /** Returns the emulator virtual clock's current instant as a `Date`. */
  readonly now: () => Promise<Date>;
  readonly set: (instant: string, options?: { readonly allowBackwards?: boolean }) => Promise<ClockState>;
  /**
   * A number is milliseconds; `{ seconds }` / `{ millis }` move by exact time as before. An ISO 8601
   * string (`'P1M'`, `'PT36H'`, `'-P3D'`) or calendar units (`{ months: 1 }`) move in a time zone:
   * `options.timeZone`, else `scheduler.defaultTimeZone`, else UTC. A move earlier needs `allowBackwards`.
   * The exact-time number, `{ seconds }` and `{ millis }` forms reject calendar move options.
   */
  readonly advance: (duration: ClockDuration, options?: ClockMoveOptions) => Promise<ClockState>;
  /** `clock:set` to an anchor, after `options.duration` if given; earlier needs `allowBackwards`. */
  readonly to: (anchor: ClockAnchor, options?: ClockMoveOptions & { readonly duration?: string | CalendarUnits }) => Promise<ClockState>;
  readonly advanceTo: (instant: string) => Promise<ClockState>;
  /** The runtime requires an integer budget from 1 through 10000. */
  readonly runDue: (budget?: number) => Promise<RunDueResult>;
  /**
   * Advance the clock, run due virtual timers and wait for idle, in that order. The exact-time
   * number, `{ seconds }` and `{ millis }` forms reject calendar move options. The wait never
   * delays a later clock call. Rejects when the move fails or the wait times out.
   */
  readonly advanceAndSettle: (
    duration: ClockDuration,
    options?: Omit<AwaitIdleOptions, 'failOnError'> & ClockMoveOptions & { readonly failOnFunctionError?: boolean },
  ) => Promise<AdvanceAndSettleResult>;
  /**
   * Repeatedly settles runnable work and advances the clock to the next delayed task or retry
   * until all work drains (or `max` / `maxRounds` is exceeded).
   */
  readonly drain: (options?: {
    readonly max?: number | string;
    readonly timeoutSeconds?: number;
    readonly failOnFunctionError?: boolean;
    readonly maxRounds?: number;
  }) => Promise<{
    readonly rounds: number;
    readonly advancedMs: number;
    readonly idle: { readonly idle: boolean; readonly scope?: 'all' | 'runnable'; readonly [key: string]: unknown };
  }>;
}

/** Cost of one input snapshot or generation copy. */
export interface CopyStats {
  /** Regular files owned by the copy, including generated configuration. */
  readonly files: number;
  readonly directories: number;
  readonly symlinks: number;
  readonly bytes: number;
  /** `clone` when copy-on-write was used for every file, `mixed` for some, `copy` for none. */
  readonly method: 'copy' | 'clone' | 'mixed';
  readonly elapsedMs: number;
}

export interface TestWorldSnapshotStats {
  /** The one-time snapshot of caller inputs. `functions` is `skipped` when no selected service loads Functions. */
  readonly initial: CopyStats & { readonly functions: 'included' | 'skipped' };
  /** One entry per started generation, in order. */
  readonly generations: readonly (CopyStats & { readonly generation: number })[];
}

export interface AwaitIdleOptions {
  /** Reject dead letters and task failures since the last idle status, restore or reset (default false). */
  readonly failOnError?: boolean;
  /** `runnable` excludes future schedules and retry backoff. Defaults to `all` for awaitIdle and `runnable` for advanceAndSettle. */
  readonly scope?: 'all' | 'runnable';
  /** Daemon-side wait budget, 0 through 600 (30 for awaitIdle, 20 for advanceAndSettle). */
  readonly timeoutSeconds?: number;
  /** Run due virtual timers after the move. Defaults to true only when Functions runs with `timers: 'virtual'`; the daemon refuses `runDue` otherwise. */
  readonly runTimers?: boolean;
}

export interface AdvanceAndSettleResult {
  readonly clock: ClockState;
  /** The last `runDue` report, or `undefined` when `runTimers` is false. */
  readonly timers: RunDueResult | undefined;
  /** The `awaitIdle` response; the shape follows the daemon's control API. */
  readonly idle: { readonly idle: boolean; readonly scope?: 'all' | 'runnable'; readonly [key: string]: unknown };
}

export interface RunOptions {
  readonly cwd?: string;
  readonly env?: Environment;
  readonly stdio?: 'pipe' | 'inherit';
  readonly signal?: AbortSignal;
}

export interface RunResult {
  code: number | null;
  signal: string | null;
  stdout: string;
  stderr: string;
}

export interface RunCommandError extends Error {
  readonly code: number | null;
  readonly signal: string | null;
  readonly stdout: string;
  readonly stderr: string;
}

export interface TestWorldHostingSite {
  /** The site ID from firebase.json, its resolved target, or the world's project ID. */
  readonly site: string;
  readonly url: string;
}

export interface ResetOptions {
  /**
   * `'restart'` (the default) retires the daemon process and starts a fresh generation with full
   * process/file/connection isolation. `'state'` rewinds in-memory service state (and virtual
   * clock) to the startup baseline snapshot without restarting the daemon.
   */
  readonly mode?: 'restart' | 'state';
}

export interface SnapshotSummary {
  readonly name: string;
  readonly clock?: string;
  readonly retainedBytes?: number;
  readonly [key: string]: unknown;
}

export interface SnapshotsListResponse {
  readonly session?: string;
  readonly snapshots: readonly SnapshotSummary[];
  readonly retainedBytes?: number;
  readonly [key: string]: unknown;
}

export interface MissingIndexEntry {
  readonly project: string;
  readonly database: string;
  readonly index: Readonly<Record<string, unknown>>;
  readonly refusal?: string;
  readonly [key: string]: unknown;
}

export interface MissingIndexesResponse {
  readonly count: number;
  readonly missingIndexes: readonly MissingIndexEntry[];
  readonly indexesJson: Readonly<Record<string, unknown>>;
  readonly [key: string]: unknown;
}

export interface CheckpointOptions {
  /** Allow capturing a snapshot while background Functions work is still in flight. */
  readonly allowNonQuiescent?: boolean;
}

export interface FunctionInvocationRecord {
  readonly eventId: string;
  readonly function: string;
  readonly attempt: number;
  readonly outcome: unknown;
}

export interface FunctionsHistoryResponse {
  readonly history: readonly FunctionInvocationRecord[];
  readonly deadLetters: readonly FunctionInvocationRecord[];
  readonly [key: string]: unknown;
}

export interface FunctionLogEntry {
  readonly codebase: string;
  readonly line: string;
  readonly invocationId?: string | null;
  readonly function?: string | null;
  readonly truncated?: boolean;
}

export interface FunctionsLogsResponse {
  readonly lines: readonly string[];
  readonly logs: readonly FunctionLogEntry[];
  readonly [key: string]: unknown;
}

export interface TestWorldFunctions {
  readonly invocations: () => Promise<FunctionsHistoryResponse>;
  readonly logs: () => Promise<FunctionsLogsResponse>;
}

export interface TestWorldSnapshots {
  readonly list: () => Promise<SnapshotsListResponse>;
  readonly create: (name: string, options?: CheckpointOptions) => Promise<Readonly<Record<string, unknown>>>;
  readonly restore: (name: string) => Promise<TestWorld>;
  readonly delete: (name: string) => Promise<Readonly<Record<string, unknown>>>;
}

export interface TestWorldFirestore {
  /** Read-only loopback listener for queries without composite indexes. Null when disabled or Firestore is absent. */
  readonly assertAddress: Readonly<{ host: string; port: number }> | null;
  /** Host and port for the current generation, independent of the application endpoint. */
  readonly assertHost: string | null;
  /** Main-port read-only metadata for this generation. Null without Firestore or under productionExact. */
  readonly assertHeaders: Readonly<Record<string, string>> | null;
  /** Throws if the listener is disabled or FIRESTORE_EMULATOR_HOST points elsewhere. */
  readonly assertSettings: () => { host: string; ssl: false };
  /**
   * Lists missing composite indexes recorded under the `strict` profile (both `refuse` and
   * `report` modes). Rejects with HTTP 409 `FAILED_PRECONDITION` under the `emulator` profile
   * or when Firestore is not selected.
   */
  readonly missingIndexes: () => Promise<MissingIndexesResponse>;
  readonly clearMissingIndexes: () => Promise<Readonly<Record<string, unknown>>>;
}

/** gRPC status names a `returnError` fault can return. The daemon ignores their case. */
export type FaultStatusCode =
  | 'CANCELLED' | 'UNKNOWN' | 'INVALID_ARGUMENT' | 'DEADLINE_EXCEEDED' | 'NOT_FOUND' | 'ALREADY_EXISTS'
  | 'PERMISSION_DENIED' | 'RESOURCE_EXHAUSTED' | 'FAILED_PRECONDITION' | 'ABORTED' | 'OUT_OF_RANGE'
  | 'UNIMPLEMENTED' | 'INTERNAL' | 'UNAVAILABLE' | 'DATA_LOSS' | 'UNAUTHENTICATED';

export type FaultFirestoreOperation = 'firestore.commit' | 'firestore.read' | 'firestore.beginTransaction';
export type FaultStorageOperation = 'storage.upload' | 'storage.read' | 'storage.delete' | 'storage.list' | 'storage.request';
export type FaultOperation = FaultFirestoreOperation | FaultStorageOperation | 'functions.invoke' | 'functions.deliver';

/** Fail the operation with a status, given as a string. */
export interface FaultReturnError<Code extends string = FaultStatusCode> {
  readonly type: 'returnError';
  readonly code: Code;
}
/**
 * Advance the virtual clock by `seconds` (an integer from 0 through 31,622,400) without waiting in real
 * time. A background `functions.invoke` attempt is held instead until the virtual clock reaches the delay.
 */
export interface FaultDelay {
  readonly type: 'delay';
  readonly seconds: number;
}
/** Fail with `DEADLINE_EXCEEDED` (HTTP 504) at once; no time passes. */
export interface FaultTimeout {
  readonly type: 'timeout';
}
/** Close the connection without a response. */
export interface FaultDropConnection {
  readonly type: 'dropConnection';
}
/** Fail a write as a conflict: `ABORTED` from Firestore, HTTP 412 from Storage. */
export interface FaultTransactionConflict {
  readonly type: 'transactionConflict';
}
/** Fail the attempt and restart the Functions runner. */
export interface FaultCrashRunner {
  readonly type: 'crashRunner';
}
/** Fail a background attempt without retrying it. */
export interface FaultDeadLetter {
  readonly type: 'deadLetter';
}
/** Deliver an event `count` extra times, an integer from 1 through 100. */
export interface FaultDuplicate {
  readonly type: 'duplicate';
  readonly count: number;
}
export type FaultAction =
  | FaultReturnError<string>
  | FaultDelay
  | FaultTimeout
  | FaultDropConnection
  | FaultTransactionConflict
  | FaultCrashRunner
  | FaultDeadLetter
  | FaultDuplicate;

/** Which occurrences of an operation a rule applies to. */
export interface FaultMatch<Operation extends FaultOperation = FaultOperation> {
  readonly operation: Operation;
  /** Only the nth occurrence, counted from 1 since the plan was installed; every occurrence when omitted. */
  readonly nth?: number;
}
/** With `function`, `nth` counts the occurrences of that function. */
export interface FaultFunctionsMatch<Operation extends 'functions.invoke' | 'functions.deliver'> extends FaultMatch<Operation> {
  readonly function?: string;
  /** Only events of this type. HTTP and callable invocations have no event type and never match. */
  readonly eventType?: string;
}

type FaultCommonAction<Code extends string> = FaultReturnError<Code> | FaultDelay | FaultTimeout | FaultDropConnection;
/** Storage and `functions.invoke` also take an HTTP status, as a string from `'400'` through `'599'`. */
type FaultHttpCode = FaultStatusCode | `${number}`;

/** One rule. The type accepts only the actions the daemon allows for the operation. */
export type FaultRule =
  | { readonly match: FaultMatch<'firestore.commit'>; readonly action: FaultCommonAction<FaultStatusCode> | FaultTransactionConflict }
  | { readonly match: FaultMatch<'firestore.read' | 'firestore.beginTransaction'>; readonly action: FaultCommonAction<FaultStatusCode> }
  | { readonly match: FaultMatch<'storage.upload'>; readonly action: FaultCommonAction<FaultHttpCode> | FaultTransactionConflict }
  | { readonly match: FaultMatch<Exclude<FaultStorageOperation, 'storage.upload'>>; readonly action: FaultCommonAction<FaultHttpCode> }
  | { readonly match: FaultFunctionsMatch<'functions.invoke'>; readonly action: FaultCommonAction<FaultHttpCode> | FaultCrashRunner | FaultDeadLetter }
  | { readonly match: FaultFunctionsMatch<'functions.deliver'>; readonly action: FaultDuplicate };

/** A fault that fired. */
export interface FaultRecord {
  readonly operation: FaultOperation;
  /** Occurrence of the operation, counted from 1. */
  readonly occurrence: number;
  /** Occurrence of the operation for `function`, or `null` when no function was involved. */
  readonly functionOccurrence: number | null;
  readonly function: string | null;
  /** The action as text, such as `returnError ABORTED`, `delay 30s` or `duplicate x2`. */
  readonly action: string;
  /** Virtual clock readings around the combined delay, present on delay records. */
  readonly before?: string | null;
  readonly after?: string | null;
}

export interface FaultReport {
  readonly session: string;
  /** The installed plan with omitted match keys as `null`, or `null` when no plan is installed. */
  readonly plan: {
    readonly seed: number;
    readonly rules: readonly {
      readonly match: {
        readonly operation: FaultOperation;
        readonly nth: number | null;
        readonly function: string | null;
        readonly eventType: string | null;
      };
      readonly action: FaultAction;
    }[];
  } | null;
  /** The newest 1,000 faults that fired, oldest first. */
  readonly fired: readonly FaultRecord[];
  /** Older records dropped from `fired`. */
  readonly droppedFired: number;
  /** Occurrences per operation, and per `operation|function`, since the plan was installed. */
  readonly counters: Readonly<Record<string, number>>;
}

export interface FaultInstallResult {
  readonly session: string;
  readonly installed: boolean;
  /** The number of installed rules. */
  readonly rules: number;
}

export interface TestWorldFaults {
  /** Replace the fault plan and restart its counters. Rejects, keeping the previous plan, when a rule is invalid. */
  readonly set: (rules: readonly FaultRule[]) => Promise<FaultInstallResult>;
  /** Read the installed plan, the faults that fired and the occurrence counters. */
  readonly get: () => Promise<FaultReport>;
  /** Remove the fault plan with its history and counters. */
  readonly clear: () => Promise<void>;
}

export interface CloneWorldOptions {
  /** A label of 1 to 128 bytes for `GET /v1/worlds`; the clone's `id` when omitted. */
  readonly name?: string;
  /**
   * Required when the parent runs Functions. `'isolate'` starts a Functions worker for the clone alone, bound to the
   * clone's endpoints and clock; `'none'` clones the data and Security Rules without one, which is much faster.
   */
  readonly functions?: 'none' | 'isolate';
}

export interface WireBrowserOptions {
  /** Must be non-empty. The names __proto__, constructor and prototype are reserved. */
  readonly globalName?: string;
}

export interface BrowserTarget {
  addInitScript(script: (arg: BrowserInitArgument) => void, arg: BrowserInitArgument): Promise<unknown> | void;
}

export interface BrowserInitArgument {
  name: string;
  payload: Pick<TestWorld, 'endpoints' | 'sdkConfig' | 'projectId'> & { profile: string };
}

/** Frozen world; generation-scoped getters and operations may reject or throw after disposal. */
export interface TestWorld {
  /** Install window.__FIREEMU__ in future documents of a Playwright context or page. */
  readonly wireBrowser: (target: BrowserTarget, options?: WireBrowserOptions) => Promise<void>;
  readonly id: string;
  readonly projectId: string;
  readonly generation: number;
  readonly directory: string;
  readonly uiUrl: string | undefined;
  /** Primary Hosting site origin (without trailing slash) for this generation, or undefined when Hosting is not selected. */
  readonly hostingUrl: string | undefined;
  /** Sites in configuration order for this generation (origins without trailing slash). */
  readonly hostingSites: readonly TestWorldHostingSite[];
  readonly endpoints: TestWorldEndpoints;
  readonly environment: Environment;
  readonly sdkConfig: TestWorldSdkConfig;
  readonly injectEnv: (target?: Record<string, string | undefined>) => EnvRestore;
  readonly clock: TestWorldClock;
  readonly snapshots: TestWorldSnapshots;
  readonly firestore: TestWorldFirestore;
  readonly functions: TestWorldFunctions;
  /**
   * Inject faults into this world's Firestore, Storage and Functions. `resetState()` and `restore()` bring
   * back the plan their snapshot captured, and `reset()` starts without one.
   */
  readonly faults: TestWorldFaults;
  /** Read retained Functions runner log lines and structured log entries. */
  readonly logs: () => Promise<FunctionsLogsResponse>;
  /**
   * Wait until background Functions and Tasks work reaches idle.
   * Defaults: `scope: 'all'` and `timeoutSeconds: 30` (matching `POST /v1/sessions/default:awaitIdle`).
   */
  readonly awaitIdle: (options?: Omit<AwaitIdleOptions, 'runTimers'>) => Promise<{
    readonly idle: boolean;
    readonly scope?: 'all' | 'runnable';
    readonly [key: string]: unknown;
  }>;
  readonly resources: () => Promise<Readonly<Record<string, unknown>>>;
  /** Capture a named in-memory checkpoint (auto-named when omitted) and return its name. */
  readonly checkpoint: (name?: string, options?: CheckpointOptions) => Promise<string>;
  /** Restore a previously captured checkpoint in memory without restarting the daemon. */
  readonly restore: (name: string) => Promise<TestWorld>;
  /** Delete a previously captured checkpoint to free session snapshot budget. */
  readonly deleteCheckpoint: (name: string) => Promise<void>;
  /** Rewind in-memory service state and virtual clock to the startup baseline snapshot. */
  readonly resetState: () => Promise<TestWorld>;
  /** Recapture the startup baseline snapshot from the current emulator state (e.g. after `beforeAll` seeding or Rules setup). */
  readonly rebaseline: (options?: CheckpointOptions) => Promise<TestWorld>;
  readonly snapshotStats: TestWorldSnapshotStats;
  readonly control: (method: string, path: string, body?: unknown) => Promise<unknown>;
  readonly run: (command: string, args?: readonly string[], options?: RunOptions) => Promise<RunResult>;
  /** On a clone, `'restart'` stops its commands and rewinds it to the state it was made with, on the same ports. */
  readonly reset: (options?: ResetOptions) => Promise<TestWorld>;
  /**
   * Make a copy-on-write copy of this world inside its daemon, with its own `id`, ports, clock and credentials.
   * It starts from the current Firestore, Auth, Storage, Realtime Database, Pub/Sub and Security Rules state, and
   * neither side sees the other's later changes. Hosting, the UI, the Hub, named checkpoints and Functions work that is
   * still queued or running are not copied. With `functions: 'isolate'` the clone runs the same Functions in a worker of
   * its own, and `endpoints.functions` and `awaitIdle()` are those of the clone. `dispose()` or a restarting `reset()` of
   * this world also disposes its clones. Rejects with HTTP 409 when called on a clone, when this world runs Functions
   * and `functions` is missing, or when it runs none and `functions` is `'isolate'`.
   */
  readonly clone: (options?: CloneWorldOptions) => Promise<TestWorld>;
  readonly dispose: () => Promise<void>;
  [Symbol.asyncDispose](): Promise<void>;
}

export function createTestWorld(options?: TestWorldOptions): Promise<TestWorld>;
export function withTestWorld<T>(options: TestWorldOptions, callback: (world: TestWorld) => T): Promise<Awaited<T>>;
/** Clone `parent` for the callback, then dispose the clone, also when the callback throws. */
export function withClonedWorld<T>(parent: TestWorld, callback: (world: TestWorld) => T): Promise<Awaited<T>>;
export function withClonedWorld<T>(parent: TestWorld, options: CloneWorldOptions | undefined, callback: (world: TestWorld) => T): Promise<Awaited<T>>;
