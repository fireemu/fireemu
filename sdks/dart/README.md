# Fireemu Dart & Flutter Test World SDK

Lightweight, zero-dependency Dart & Flutter Test World wrapper (`dart:io` only) for [Fireemu](https://fireemu.github.io/fireemu/).

## Prerequisites

Install the standalone `fireemu` binary (via Homebrew, Shell installer, Nix, or npm) and ensure `fireemu` is on `PATH` (or set `FIREEMU_BINARY_PATH`).

## Usage

```dart
import 'package:fireemu_testing/fireemu_testing.dart';

Future<void> main() async {
  await withTestWorld(
    (world) async {
      final fs = world.endpoints['firestore']!;
      // Point Cloud Firestore emulator host at fs.host and fs.port.
      await world.clockAdvance(const Duration(minutes: 1));
      await world.resetState();
    },
    options: const TestWorldOptions(
      projectId: 'demo-app',
      services: ['auth', 'firestore'],
      clockStart: '2026-01-31T23:59:00Z',
    ),
  );
}
```
