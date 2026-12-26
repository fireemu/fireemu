# Fault injection

A fault plan makes chosen Firestore, Storage and Functions operations fail, slow down or repeat, so a test can exercise retry and error handling. Rules fire on a counted occurrence, not at random: the same sequence of operations always hits the same faults. Fault injection is a local testing feature and has no counterpart in production Firebase.

This page is the reference for the operations, match keys and actions. To build a plan interactively, use the recipes on the Runtime page of the [Emulator UI](https://fireemu.github.io/guides/ui/#install-a-fault-plan).

## Quick start

In a [test world](test-worlds.md), use `world.faults`:

```ts
import { withTestWorld } from 'fireemu/testing';

await withTestWorld({ services: ['firestore'] }, async (world) => {
  await world.faults.set([
    { match: { operation: 'firestore.commit', nth: 1 }, action: { type: 'returnError', code: 'UNAVAILABLE' } },
  ]);

  await runTheCodeUnderTest(world); // Its first commit fails, and the next one succeeds.

  const { fired } = await world.faults.get();
  if (fired.length !== 1) throw new Error('The fault did not fire');
  await world.faults.clear();
});
```

Check `fired` in the test. A rule that never matches is not an error, so a test whose fault did not fire can pass without testing anything.

## API

| `world.faults` | Control API | Effect |
| --- | --- | --- |
| `set(rules)` | `PUT /v1/sessions/default/faultPlan` with `{ "rules": [...] }` | Replaces the plan and restarts its counters and history. An invalid rule is refused with HTTP 400, and the previous plan stays installed. |
| `get()` | `GET /v1/sessions/default/faultPlan` | Returns the plan, the faults that fired and the counters. |
| `clear()` | `DELETE /v1/sessions/default/faultPlan` | Removes the plan, its counters and its history. |

`fireemu/testing` exports the types `FaultRule`, `FaultMatch`, `FaultAction`, `FaultReport` and the types they use. `FaultRule` accepts only the operation and action pairs the daemon allows, so a pair that cannot work is a compile error.

Outside a test world, for example under `fireemu exec`, call the control API with [`createControlClient`](test-worlds.md#use-the-shared-control-client) or `curl`:

```sh
curl -sS -X PUT \
  -H "Authorization: Bearer $FIREEMU_CONTROL_TOKEN" -H "Content-Type: application/json" \
  --data '{"rules":[{"match":{"operation":"firestore.read"},"action":{"type":"timeout"}}]}' \
  "$FIREEMU_CONTROL_URL/v1/sessions/default/faultPlan"
```

The body can also have a `seed`, a non-negative integer that `get()` returns. It does not change which rules fire.

A named session has its own plan at `/v1/sessions/<name>/faultPlan`, for the Firestore and Storage operations of its project. A project without a named session uses the default session's plan, and Functions always do.

## Operations

| Operation | Counts |
| --- | --- |
| `firestore.commit` | Each commit, batch write, and single-document create, update or delete, and each message with writes on a write stream. |
| `firestore.read` | Each document get, list, batch get, query, aggregation query, collection ID listing, partition query and pipeline, over REST, gRPC and WebChannel. Adding a target to a listener and refreshing its open targets count too. |
| `firestore.beginTransaction` | Each explicit `BeginTransaction` request. A transaction that starts within its first read counts as `firestore.read`. |
| `storage.upload` | Each upload request and other object write, such as a metadata update. |
| `storage.read` | Each object or metadata read. |
| `storage.delete` | Each object delete. |
| `storage.list` | Each object listing. |
| `storage.request` | Each Storage request that is none of the above, such as a bucket operation. |
| `functions.invoke` | Each attempt to run a function: HTTP and callable requests, background events, scheduled runs and Cloud Tasks. Every retry is a new attempt. |
| `functions.deliver` | Each background event queued for a function, before its first attempt. Scheduled runs are not deliveries. |

One SDK call can be several requests: a resumable upload sends a start request and one or more data requests, and the SDKs retry some errors on their own. Read `counters` from `get()` to see what your code sent. An occurrence is counted only while a plan is installed.

## Match keys

| Key | Meaning |
| --- | --- |
| `operation` | Required. One of the operations above. |
| `nth` | A positive integer: fire only on that occurrence, counted from 1 since the plan was installed. Without it the rule fires on every match. |
| `function` | Functions operations only: the function's name. `nth` then counts the occurrences of that function instead of all functions. |
| `eventType` | Functions operations only: the CloudEvents type, such as `google.cloud.firestore.document.v1.created`. It is for background events: HTTP and callable requests have no event type and never match. Select a scheduled function or a task queue function with `function`. |

`nth` does not count per `eventType`: a rule with `eventType` and `nth: 2` fires when the second occurrence overall, or of its `function`, has that type.

On a Firestore or Storage operation, `function` and `eventType` never match, so the rule never fires. The TypeScript types reject them there.

## Actions

| Action | Parameters | Effect |
| --- | --- | --- |
| `returnError` | `code`: a string | The operation fails with that status and has no effect. |
| `delay` | `seconds`: an integer from 0 through 31,622,400 | Advances the virtual clock. See [Delays](#delays). |
| `timeout` | none | The operation fails at once with `DEADLINE_EXCEEDED` (HTTP 504). No time passes. |
| `dropConnection` | none | The connection closes without a response, and the operation has no effect. On Firestore WebChannel, which web clients use for listeners, the request fails with `UNAVAILABLE` instead. |
| `transactionConflict` | none | A Firestore commit fails with `ABORTED` (HTTP 409); a Storage upload fails with HTTP 412. |
| `crashRunner` | none | The attempt fails and the Functions runner restarts, which loses module state. An HTTP caller receives 503. |
| `deadLetter` | none | The attempt fails and the event is not retried, whatever the function's retry policy. An HTTP caller receives 503. |
| `duplicate` | `count`: an integer from 1 through 100 | Queues the event `count` extra times. |

### Valid pairs

A rule with any other pair is refused with `action does not apply to operation`.

| Operation | `returnError`, `delay`, `timeout`, `dropConnection` | `transactionConflict` | `crashRunner`, `deadLetter` | `duplicate` |
| --- | --- | --- | --- | --- |
| `firestore.commit` | Yes | Yes | No | No |
| `firestore.read`, `firestore.beginTransaction` | Yes | No | No | No |
| `storage.upload` | Yes | Yes | No | No |
| `storage.read`, `storage.delete`, `storage.list`, `storage.request` | Yes | No | No | No |
| `functions.invoke` | Yes | No | Yes | No |
| `functions.deliver` | No | No | No | Yes |

### Error codes

`code` is a gRPC status name, in any letter case: `CANCELLED`, `UNKNOWN`, `INVALID_ARGUMENT`, `DEADLINE_EXCEEDED`, `NOT_FOUND`, `ALREADY_EXISTS`, `PERMISSION_DENIED`, `RESOURCE_EXHAUSTED`, `FAILED_PRECONDITION`, `ABORTED`, `OUT_OF_RANGE`, `UNIMPLEMENTED`, `INTERNAL`, `UNAVAILABLE`, `DATA_LOSS` or `UNAUTHENTICATED`. HTTP answers use the matching status, for example 503 for `UNAVAILABLE`.

The Storage operations and `functions.invoke` also accept an HTTP error status from `"400"` through `"599"`. Write it as a string: `code: '429'`. Do not use an HTTP status for a Firestore operation, which has gRPC statuses only.

### Delays

- For Firestore, Storage, and HTTP or callable functions, `delay` advances the daemon's virtual clock by `seconds` and then runs the operation. Firestore uses the advanced clock for the delayed write itself, including `commitTime`, `updateTime` and `REQUEST_TIME`. The caller does not wait in real time. The move has the effects of any other clock move, such as making scheduled functions due.
- For a background, scheduled or task attempt of `functions.invoke`, `delay` holds the attempt and leaves the clock alone. The attempt runs once the virtual clock has moved by `seconds`, so advance it with `world.clock.advance()`. Until then the attempt counts as running, and `awaitIdle` waits for it.

### Several rules for one occurrence

Rules are checked in order, and every rule that matches applies: delays add up, and so do duplicates. When several rules fail the operation, the first one decides the error, except for `functions.invoke`, where the last one does. For a held background attempt the last delay applies instead of the sum.

## Failed attempts of background functions

`returnError`, `timeout`, `dropConnection` and `crashRunner` fail a background attempt in the same way as an error in the handler. A function deployed with retries runs again after its backoff on the virtual clock; without retries the event goes to the dead letters. Move the clock past the backoff to release the retry, for example with `world.clock.advanceAndSettle({ seconds: 60 })`, and read the outcome from `world.functions.invocations()`. A wait that starts before the backoff has passed, including one with the `runnable` scope, times out, because it counts a background event waiting for its retry as outstanding work.

## Reading the result

`get()` returns:

| Field | Content |
| --- | --- |
| `plan` | `{ seed, rules }`, with omitted match keys as `null`, or `null` without a plan. |
| `fired` | The faults that fired, oldest first: `operation`, `occurrence`, `function`, `functionOccurrence` and `action` as text, such as `returnError ABORTED` or `delay 30s`. Delay records also include virtual clock readings `before` and `after`. When delays add up, each record shows the same interval for the operation. A held background attempt leaves the two readings equal. The newest 1,000 are kept. |
| `droppedFired` | How many older records are no longer in `fired`. |
| `counters` | Occurrences by operation, and by `operation\|function` for Functions, whether or not a rule fired. |

## Resets and checkpoints

A session snapshot includes the plan, its counters and its history.

- `world.resetState()` restores the startup baseline, which has no plan unless you installed one before `world.rebaseline()`.
- `world.restore(name)` restores the plan the checkpoint captured, with its counters.
- `world.reset()` starts a new daemon without a plan.

With `fireemu/vitest` and `fireemu/playwright`, the default state reset between tests therefore removes a plan that a test installed.

## Examples

### Fail the first two commits

```ts
await world.faults.set(
  [1, 2].map((nth) => ({ match: { operation: 'firestore.commit', nth }, action: { type: 'returnError', code: 'UNAVAILABLE' } }) as const),
);
```

### Abort a transaction once

```ts
await world.faults.set([{ match: { operation: 'firestore.commit', nth: 1 }, action: { type: 'transactionConflict' } }]);
```

The Firestore SDKs run a transaction function again after `ABORTED`, so check that the function has no side effects outside the transaction.

### Reject every upload with HTTP 429

```ts
await world.faults.set([{ match: { operation: 'storage.upload' }, action: { type: 'returnError', code: '429' } }]);
```

### Deliver each event twice

Background functions can receive an event more than once in production. This checks that a handler is idempotent:

```ts
await world.faults.set([
  { match: { operation: 'functions.deliver', function: 'onOrderCreated' }, action: { type: 'duplicate', count: 1 } },
]);
```

### Crash the runner, then retry

```ts
await world.faults.set([
  { match: { operation: 'functions.invoke', function: 'onOrderCreated', nth: 1 }, action: { type: 'crashRunner' } },
]);
await createOrder(world);
await world.clock.advanceAndSettle({ seconds: 60 }); // Past the retry backoff.
const { history } = await world.functions.invocations(); // The failed attempt, then the retry.
```

This needs a function deployed with retries.

### Hold an event for 30 seconds of virtual time

```ts
await world.faults.set([
  { match: { operation: 'functions.invoke', function: 'onOrderCreated', nth: 1 }, action: { type: 'delay', seconds: 30 } },
]);
await createOrder(world);
await world.clock.advanceAndSettle({ seconds: 30 });
```
