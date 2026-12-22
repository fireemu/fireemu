# Migrating a Firebase project

Run `fireemu doctor` from the project directory to check the startup plan. Use `fireemu up --plan` to see the selected services and Functions directories. A missing Functions source resolves to `functions` beside `firebase.json`. The directory must exist.

The reader accepts a leading UTF-8 BOM and line or block comments in `firebase.json`. Unknown configuration keys can produce startup warnings. Run `fireemu config lint` to catch misspelled keys before committing. The Firestore edition applies to the whole emulator. When several database entries specify an edition, the last explicit value wins. An explicit `emulators.firestore.edition` overrides that value.

## Recording missing Firestore indexes

Run your tests with the strict profile. A query that needs a missing index fails with `FAILED_PRECONDITION`. On exit, `fireemu exec` reports how many queries were rejected, including repeated queries.

To collect the missing definitions, rerun the same tests in recording mode.

```sh
fireemu exec --profile strict --write-missing-indexes -- npm test
```

Recording mode lets those queries run and merges the reported definitions into the configured index file, falling back to `firestore.indexes.json`. Use `--write-missing-indexes=path/to/indexes.json` to select an output file for a specific database. Review the diff and rerun the tests without the flag to verify the indexes under normal strict behavior. Recording does not deploy indexes to Firebase.

## Local migration settings

Enable only the settings your tests need in `fireemu.toml`.

- `functions.passthroughEnv` defaults to `[]`. In strict mode, list host variable names such as `["APP_MODE"]` to forward them before loading dotenv files. Reserved names and credential variables are rejected.
- `functions.allowLocalhostOrigins` defaults to `false`. Set it to `true` to allow HTTP and HTTPS origins on `localhost`, `127.0.0.1` and `[::1]` in strict Node Functions CORS allowlists.
- `auth.allowCrossProjectIdTokens` defaults to `false`. Enable it only for cross-project tests. Firestore, Storage and Realtime Database Security Rules then validate ID tokens against the project in the token's audience even when it differs from the target project.
