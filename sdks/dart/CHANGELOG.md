## 0.2.0

- Fix `awaitIdle` endpoint path (`/v1/sessions/default:awaitIdle`), epoch monotonicity across resets/restores, and extend request timeout to cover long waits.
- Forward daemon warning/note diagnostics and infer configured services from `firebase.json`.
- Support `--clock-start` on startup and npm launcher wrappers where launcher PID differs from daemon PID.
- Add `TestWorldOptions.profile` (`strict` / `emulator`).
- Add `TestWorld.clone({String? functions})` for copy-on-write parallel test isolation via `POST /v1/worlds`.

## 0.1.0

- Initial release of `fireemu_testing`: zero-dependency Dart & Flutter Test World wrapper (`dart:io` only) with `resetState`, `rebaseline`, checkpoints, virtual clock controls, and `awaitIdle`.
