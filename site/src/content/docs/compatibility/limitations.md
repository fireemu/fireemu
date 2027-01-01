---
title: Limitations
description: Check what Fireemu does not support yet and what no local emulator can model before relying on local test results.
---

Fireemu does not reproduce every feature of production Firebase. This page summarizes the main boundaries; for individual APIs, see the [capability manifest](../#capability-manifest) or run:

```sh
npx fireemu capabilities
```

## Unsupported products

App Hosting and Data Connect are not currently supported. Firebase Extensions is not planned.

## Partially supported products

- **Realtime Database**: served and verified against production only for recorded cases ([Production verification](../#production-verification)). Broader production coverage is unverified, and there is no parity claim against the official emulator. See [Realtime Database](../../products/realtime-database/#differences-from-the-official-emulator) and the notes below.

## Unsupported features

### Cloud Firestore

- The Enterprise Pipeline API implements a subset of read operations, terminal `insert`/`upsert`/`update`/`delete` DML stages, and correlated `array(pipelineValue)` subqueries ([Enterprise pipelines](../../products/firestore/#enterprise-pipelines)).
- Enterprise text search supports a bounded set of local lexical queries with explicit index build controls. Analysis and numeric scores are approximate, score ordering follows the recorded production orders, and `productionExact` serves text search with the same limitations.

### Authentication

- Sign-in flows that communicate with external identity providers, hosted authorization-code exchange, and live key discovery/rotation are not supported.
- Local signed OIDC/SAML verification works on the strict signed-assertion path using `auth.idpSigners` public keys or the SAML provider's configured certificates.
- SAML checks cover present status, destination, issuer, audience, and validity fields, plus the `InResponseTo` check on sign-ins that name a session ID issued by `createAuthUri` within the last hour. Missing fields, unparseable timestamps, and other unrecorded combinations remain unobserved.

### Cloud Storage

- Verifying the signature of a V2 signed URL or a POST policy (their expiry and conditions are checked). V4 signed-URL signatures are verified only against keys registered in `storage.signedUrlKeys`, under `strict`.
- Object ACLs other than `allUsers` read, IAM, and bucket-level public access.
- Bucket notification configuration. Object composition (`POST /storage/v1/b/{bucket}/o/{object}/compose`) is supported on the JSON API for 1–32 source objects.
- **Storage CORS under `strict`**: `strict` applies the CORS behavior recorded in `conformance/storage-strictness-obs/recordings/run-2.json` (covering absent, empty, and configured bucket CORS across JSON API metadata, media, bucket, list and UBLA ACL-error responses, upload preflights, resumable initiation, cancellation and cancelled-session reads) without requiring `productionExact`; the `emulator` profile keeps its existing behavior. Mixed-case requested-header preservation, UBLA PATCH/toggles, and applying expose headers to other responses remain unrecorded. Bucket creation accepts recorded region and disabled soft-delete hints without modeling those services; local tests cover UBLA export/import and empty created buckets. See [Bucket CORS](../../products/storage/#bucket-cors).

### Realtime Database

- Verified against production only for recorded cases ([Production verification](../#production-verification)), with no parity claim against the official emulator; official-emulator comparison is limited to recorded cases.
- Documented unsupported rules syntax and evaluation edge cases (including certain regex constructs and case mappings) are rejected at load time or produce rule errors. `query.endBefore`, `query.isOrderByChild()`, `OrderByKey`/`OrderByValue`/`OrderByPriority`, `http.encodeURL()`, method reads without a call, and ternary callees match recorded production behavior.
- The eight regex patterns rejected by the official emulator's determinization limit are also rejected when rules load (including inside unevaluated branches). This does not imply full regex or production equivalence.
- Functions trigger delivery is verified only for a limited set of recorded handlers and writes.
- Behavior adopted from the official emulator where production has not been observed may change as recordings are added.

See [Realtime Database](../../products/realtime-database/#differences-from-the-official-emulator).

### Cloud Functions

- Event triggers for products Fireemu does not deliver events for, such as Data Connect (deferred). Publishing or rolling back a Remote Config client template through local template administration delivers the event shape recorded in production on 2026-11-21 to v1 and v2 handlers. Publishing a server template delivers no event (production delivered none within five minutes in three recordings, 2026-11-24 and 2026-11-25), and duplicate-delivery/ordering guarantees are not established (three bounded recordings saw each event once and in order).
- Dart codebases, and protobuf CloudEvents ingress other than Firestore events (Firestore events reach Python SDK handlers as protobuf, and Node.js 2nd-gen handlers as protobuf under `strict`).
- Exact payload shape of Storage archive events remains unrecorded.
- Python codebases support HTTP, callable, Firestore, Pub/Sub, Storage, Eventarc, Realtime Database, scheduled, task-queue, and Auth blocking functions on macOS and Linux only. Python uses real time by default. Set `functions.clock.date = "virtual"` to advance wall time with the daemon clock. Sleep and timers still use real time. Python runners reload app source files while ignoring `venv` and bytecode caches; restart Fireemu after changing installed packages. Callable App Check tokens are verified by the Python SDK against the App Check emulator's keys (no limited-use consumption, and explicit App Check config refuses startup). See [Cloud Functions (Python)](../../products/functions-python/).

### Cloud Pub/Sub

- Schema revision management APIs (`:commit`, `:rollback`, `listRevisions`, `:deleteRevision`), BigQuery/Cloud Storage subscription delivery, exactly-once delivery, and message transforms. (`AVRO`/`PROTOCOL_BUFFER` schema create/get/list/delete, `:validate`, `:validateMessage`, topic `schemaSettings`, and atomic batch publish validation are supported.)
- `UpdateTopic` supports `labels`, `schemaSettings` (and its sub-masks), and `message_retention_duration` (plus `message_storage_policy` and `kms_key_name` in the `emulator` profile); `DetachSubscription` is not implemented.
- `messageStoragePolicy` is stored as sent and never checked against Google Cloud's regions; the `strict` profile refuses it.
- Topic key names and tags are stored as sent and never validated in the `emulator` profile; the `strict` profile refuses them.

### App Check

- Attestation provider integrations (Play Integrity, App Attest, DeviceCheck, reCAPTCHA). Local debug tokens and limited-use token replay protection (Node Admin SDK and Node callables) are supported.

## Local control limitations

- Sessions within one daemon share the virtual clock, Security Rules, Functions, and admission barrier.
- In-memory snapshots last only for the daemon's lifetime and do not capture outstanding Functions work.
- `awaitIdle` does not wait for Text Index work or establish causal fences across sessions.

## Differences no local emulator removes

A passing local test does not guarantee identical behavior in production. Fireemu does not reproduce real quota accounting, billing, IAM, organization policies, regional/network differences, or service rollouts, and local performance does not predict production latency or throughput.

Security Rules and API behavior are implemented from documentation and production recordings. Upstream Firebase changes or untested edge cases can still introduce unrecorded differences.

## Local limits

Fireemu adds a few local-only bounds to keep memory predictable: [Firestore history limits](../../products/firestore/#transactions-and-history) and the optional [Storage stored-byte limit](../../products/storage/#limit-the-stored-bytes).

## Changes between versions

Configuration keys and runtime behavior may change between releases. See the [CHANGELOG](https://github.com/fireemu/fireemu/blob/main/CHANGELOG.md).

## Related

- [Compatibility tables](../)
- [Profiles and productionExact](../../guides/profiles/)
- [Performance](../performance/)
