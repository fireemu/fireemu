# Functions SDK export inventory

What happens to every trigger namespace the `firebase-functions` Node SDK exports when a codebase that uses it is loaded by fireemu. The runner (`tools/runner-node/index.mjs`) discovers a codebase with the SDK's own manifest, then serves each endpoint or reports it as ignored with a scope and a reason; nothing is dropped silently. This table is checked against the installed SDK by `tools/runner-node/inventory.test.mjs`: every trigger namespace the SDK exports must have a row here, and every row must carry one of the statuses below.

Statuses:

- `served`: discovered, registered and invoked by fireemu; the evidence column lists the suite groups, tests, and fixtures that exercise it.
- `deferred`: the product has no emulator in fireemu's active surface yet; the endpoint is reported as ignored with that reason and discovery continues.
- `not-planned`: the product has no local emulator anywhere; reported as ignored with that reason.
- `unsupported`: a shape neither the official emulator nor the runner recognises; reported as ignored (`Unsupported trigger`) exactly as the official emulator does.

Non-trigger exports (`params`, `logger`, `config`, `app`, `onInit`, `runWith`, `region`, `setGlobalOptions`) are not triggers and are not rows: they shape endpoints the rows below describe.

## v1 (`firebase-functions/v1`)

| namespace | status | fireemu trigger | evidence | notes |
| --- | --- | --- | --- | --- |
| `https` (`onRequest`, `onCall`) | served | `http`, `http` callable | `engine/test/suites/90-functions-live-e2e.suite`, `conformance/fixtures/functions/http-routing-cors-and-timeouts.json`, `callable-auth-context.json` | CORS, timeouts, callable auth and App Check context are gated by the conformance fixtures |
| `firestore` (`document().onCreate/onUpdate/onDelete/onWrite`) | served | `firestore` (v1 event types mapped from `google.cloud.firestore.document.v1.*`) | `engine/test/suites/81-functions-triggers.suite`, `conformance/src/corpus/functions.mjs` | Named databases and `withAuthContext` are mapped from the resource |
| `storage` (`object().onFinalize/onDelete/onMetadataUpdate/onArchive`) | served | `storage` | `engine/test/differential/storage_event_data.py`, `conformance/storage-matrix.json#triggers` | `onArchive` / `onObjectArchived` fire when bucket versioning is enabled (`PATCH /storage/v1/b/{bucket}` with `{"versioning":{"enabled":true}}`) and an existing object is overwritten; the archived generation payload includes `timeDeleted` (recorded overwrite case; delivery order relative to finalize is observed rather than guaranteed) |
| `pubsub` (`topic().onPublish`, `schedule()`) | served | `pubsub`, `schedule` | `engine/test/differential/functions_schedule_publish.py`, `conformance/pubsub-matrix.json` | Schedules run on the virtual clock |
| `auth` (`user().onCreate/onDelete`, `beforeCreate`, `beforeSignIn`) | served | `auth`, blocking `auth` | `engine/test/suites/80-functions-blocking.suite` | Blocking functions run synchronously inside the Identity Toolkit request; credential forwarding follows `auth.forwardInboundCredentials` |
| `tasks` (`taskQueue().onDispatch`) | served | `tasks` | `engine/test/differential/tasks_get_lifecycle.py` | Rate limits and retry config are enforced on the virtual clock |
| `database` (`ref().onCreate/onUpdate/onDelete/onWrite`, `instance().ref()`) | served | `database` (`google.firebase.database.ref.v1.*`) | `engine/test/suites/107-functions-database.suite`, `tools/runner-node/database.test.mjs` | Scoped to the project, instance and reference pattern; finite administrator, unauthenticated and email/password-user writes, ancestor and multi-path writes, and failed-invocation redelivery were recorded in production. Broader delivery and timing are unverified; see [Realtime Database](https://fireemu.github.io/products/realtime-database/#local-functions-triggers) |
| `remoteConfig` (`onUpdate`) | served | `remoteConfig` | `engine/test/test_fn_remote_config.c` | Local injection accepts caller-supplied version metadata through the capability-protected control endpoint |
| `analytics` (`event().onLog`) | not-planned | none (`ignored.triggerType: analytics`) | same | Google Analytics triggers have no local emulator |
| `testLab` (`testMatrix().onComplete`) | not-planned | none (`ignored.triggerType: testLab`) | same | Test Lab triggers have no local emulator |

## v2 (`firebase-functions/v2/*`)

| module | status | fireemu trigger | evidence | notes |
| --- | --- | --- | --- | --- |
| `https` (`onRequest`, `onCall`, `onCallGenkit`) | served | `http`, `http` callable | `engine/test/suites/90-functions-live-e2e.suite` | `onCallGenkit` is a callable and is served as one |
| `firestore` (`onDocumentCreated/Updated/Deleted/Written` and the `WithAuthContext` variants) | served | `firestore` | as v1 `firestore` | |
| `storage` (`onObjectFinalized/Deleted/MetadataUpdated/Archived`) | served | `storage` | as v1 `storage` | |
| `pubsub` (`onMessagePublished`) | served | `pubsub` | `engine/test/differential/functions_public_publish.py`, `conformance/pubsub-matrix.json` | |
| `scheduler` (`onSchedule`) | served | `schedule` | as v1 `schedule` | |
| `identity` (`beforeUserCreated`, `beforeUserSignedIn`, `beforeEmailSent`, `beforeSmsSent`) | served for `beforeUserCreated` and `beforeUserSignedIn`; in the strict profile, `beforeEmailSent` and `beforeSmsSent` are both served; in the emulator profile, both are `unsupported` | blocking `auth` | `engine/test/suites/80-functions-blocking.suite` | The strict profile runs `beforeEmailSent` before a password reset or email sign-in mail (AUTH-TENANT-BLOCKING recording 2026-09-28) and runs `beforeSmsSent` (`beforeSendSms`) before `sendVerificationCode`, MFA enrollment, and MFA sign-in SMS codes (bypassing `testPhoneNumbers`, auto-invoking manifest-discovered triggers unless pinned in `fireemu.toml` or overridden via Admin PATCH). The emulator profile reports both as `blocking identity event ... is not served`, as the official emulator does not serve them either |
| `tasks` (`onTaskDispatched`) | served | `tasks` | as v1 `tasks` | |
| `eventarc` (`onCustomEventPublished`) | served | `eventarc` | `engine/test/suites/75-eventarc.suite` | Channels and filters are matched; publication goes through the Eventarc listener |
| `alerts` (`onAlertPublished` and the per-product `onNew*` helpers) | served | `eventarc` (Firebase alerts channel) | `engine/test/suites/75-eventarc.suite`, `ui/e2e/alerts.spec.ts` | Alerts are published through the official `google/publishEvents` mechanism |
| `database` (`onValueCreated/Updated/Deleted/Written`) | served | `database` | as v1 `database` | Local instances are in `us-central1`: a trigger in another region does not fire and is warned about at load |
| `dataconnect` (`onMutationExecuted`) | deferred | none (`ignored.triggerType: dataconnect`) | `DEFERRED_TRIGGER_PRODUCTS` | The Data Connect emulator is not in the active supported surface |
| `ai` (`beforeGenerateContent`, `afterGenerateContent`) | not-planned | none (`ignored.triggerType: ai`) | `DEFERRED_TRIGGER_PRODUCTS` | Firebase AI Logic blocking triggers have no local emulator; the official emulator does not serve them either |
| `remoteConfig` (`onConfigUpdated`) | served | `remoteConfig` | as v1 `remoteConfig` | Local injection accepts caller-supplied CloudEvent metadata |
| `testLab` (`onTestMatrixCompleted`) | not-planned | none | `DEFERRED_TRIGGER_PRODUCTS` | Test Lab has no local emulator |

The [local template administration API](remote-config.md) supports client and server template storage and publishing. A client-template publish or rollback delivers the event shape recorded in production to these handlers. Trigger delivery is verified against production for the recorded cases. Web, Android, and Apple SDK fetch-and-activate and real-time updates are verified for the recorded cases in both profiles. See [Remote Config](remote-config.md) and the [Remote Config compatibility record](../spec/compatibility/closure/REMOTE-CONFIG.json).

## Anything else

An endpoint whose manifest entry has none of `httpsTrigger`, `callableTrigger`, `eventTrigger`, `blockingTrigger`, `scheduleTrigger` or `taskQueueTrigger`, or an event type the tables above do not name, is reported as `unsupported` with the official emulator's own wording (`unsupported function type: expected either an httpsTrigger, eventTrigger, or blockingTrigger`). `GET /v1/sessions/default/functions` lists every ignored export with its trigger type, scope and reason, so a codebase author can see what fireemu declined and why.

## Malformed export graphs and ambiguous names

Own enumerable exports are inspected independently. CommonJS root order and
precedence are retained; missing named ES module exports are then added. The
interop aliases `default` and `module.exports` remain excluded. A property named
`constructor`, `toString`, or `__proto__` is not dropped because of the merger's
prototype. This is a runner discovery rule, not a claim that every such name is
accepted by Firebase deployment or the native manifest parser.

A cyclic group edge, throwing export getter, or uninspectable nested proxy is
reported in the ignored inventory at that name; healthy siblings remain visible.
Shared but acyclic groups are explored at each alias. If separate paths flatten
to the same name (for example `api.user` and `api-user`), there is no first/last
winner: that name is ignored and cannot be dispatched. This is a local defensive
policy rather than verified behavior of the official emulator.

Finite discovery limits and remaining boundaries are documented in
[Node runner export discovery](compatibility/node-runner-export-discovery.md).
