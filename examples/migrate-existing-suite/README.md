# Keep your Admin SDK suite

Run this sample with Node.js 22.12+.

```sh
npm install
npm test
npm run compare
```

Both runs should pass. The Admin SDK reads FIRESTORE_EMULATOR_HOST from the launcher. The test refuses to run without a loopback endpoint.

In an existing project with firebase.json and no Fireemu config, install Fireemu and initialize once. This sample already includes the resulting configuration.

```sh
npm install --save-dev fireemu
npx fireemu init --firebase-json firebase.json
```

For a suite previously launched with `firebase emulators:exec --project demo-migration --only firestore "node --test suite.test.mjs"`, keep the child command and project ID.

```sh
npx fireemu exec --project demo-migration --only firestore -- node --test suite.test.mjs
npx fireemu exec --profile emulator --project demo-migration --only firestore -- node --test suite.test.mjs
```

Start with strict for production-like composite index validation. Use emulator to compare against the official emulator's behavior when investigating differences. For example, a filtered query ordered by another field may require an index only in strict. Add the required index to your Firebase project and rerun strict.
