---
title: Troubleshooting migration from the Firebase Local Emulator Suite
description: Find the first failing request after switching to Fireemu and check which production rule applies.
---

| Symptom | Why it happens | What to try locally |
| --- | --- | --- |
| Firestore `FAILED_PRECONDITION` | The query needs a composite index. | Run `fireemu exec --write-missing-indexes -- npm test`, review the generated indexes and rerun in strict mode. |
| Firestore `PERMISSION_DENIED` or Storage 400 “bucket has not been set up” | Without deployed rules, client requests are refused. | Set `firestore.rules` and `storage.rules` in `firebase.json`. Use the Admin SDK only for privileged setup. |
| Pub/Sub REST 401 with `Bearer owner` | Strict mode does not trust this local credential by default. | For Terraform and local clients set `pubsub.authentication.localBearerToken = "owner"`. |
| Intermittent Functions failures | Background triggers can run in parallel, even across functions. | Isolate ordering issues with `functions.eventConcurrency = "serial"`. Use `"scaled"` to reproduce contention across instances. |
| Auth rejects an unsigned custom token or a fixture IdP assertion | `productionExact` requires verified signatures. | Enable only the exception you need, `auth.allowUnsignedCustomTokens = true` or `auth.idpAssertions = "fixture"`, respectively. Fixture mode cannot be combined with `auth.idpSigners`. Remove it or keep signed mode and supply matching signer JWKs. |
| RTDB `PATCH` returns 400 with `X-Firebase-ETag` | Production rejects this header on partial updates. | Read the ETag with GET, then use `PUT` with `If-Match`. PUT replaces the entire node. |

Compare the same test in both [profiles](../profiles/). Check the project first, then collect a report on strict failure. The settings above use `fireemu.toml` syntax unless indicated.

```sh
fireemu doctor
fireemu exec --profile strict --dump-on-failure ./fireemu-diag.json -- npm test
fireemu exec --profile emulator -- npm test
```
