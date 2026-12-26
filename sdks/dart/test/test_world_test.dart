import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:fireemu_testing/fireemu_testing.dart';
import 'package:test/test.dart';

void main() {
  test('invalid FIREEMU_BINARY_PATH is reported without PATH fallback', () async {
    final dir = await Directory.systemTemp.createTemp('fireemu-env-');
    addTearDown(() => dir.delete(recursive: true));
    final binary = File('${dir.path}/invalid-fireemu');
    final probe = File('${dir.path}/probe.dart');
    await probe.writeAsString('''
import 'package:fireemu_testing/fireemu_testing.dart';
Future<void> main() async {
  try {
    await TestWorld.start();
  } on ArgumentError catch (error) {
    print(error);
    return;
  }
  throw StateError('expected invalid binary');
}
''');
    for (final exists in [false, true]) {
      if (exists) await binary.create();
      final result = await Process.run(
        Platform.resolvedExecutable,
        ['--packages=.dart_tool/package_config.json', probe.path],
        environment: {'FIREEMU_BINARY_PATH': binary.path, 'PATH': dir.path},
      );
      expect(result.exitCode, 0, reason: result.stderr.toString());
      expect(result.stdout, contains(binary.path));
    }
  }, skip: Platform.isWindows);

  test('lifecycle, clock, rebaseline, and validation guards with mock daemon', () async {
    if (Platform.isWindows) return;

    final calls = <String>[];
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    server.listen((req) async {
      calls.add('${req.method} ${req.uri.path}');
      req.response
        ..statusCode = 200
        ..headers.contentType = ContentType.json
        ..write('{"ok":true,"idle":true}');
      await req.response.close();
    });

    final tmpDir = await Directory.systemTemp.createTemp('fireemu-dart-test-');
    try {
      final mockBin = File('${tmpDir.path}/fireemu');
      final argsFile = File('${tmpDir.path}/args.txt');
      final descJson = '{"schemaVersion":1,"pid":999999,"projectId":"demo-dart",'
          '"controlUrl":"http://127.0.0.1:${server.port}",'
          '"controlToken":"mock-token",'
          '"environment":{"FIRESTORE_EMULATOR_HOST":"127.0.0.1:18083"}}';
      await mockBin.writeAsString(
        '#!/bin/sh\n'
        'ready=""\n'
        'printf \'%s\\n\' "\$@" > "${argsFile.path}"\n'
        'while [ \$# -gt 0 ]; do\n'
        '  if [ "\$1" = "--ready-file" ]; then ready="\$2"; shift 2; continue; fi\n'
        '  shift\n'
        'done\n'
        'printf \'%s\' \'$descJson\' > "\$ready"\n'
        'cat >/dev/null\n',
      );
      await Process.run('chmod', ['+x', mockBin.path]);

      await withTestWorld(
        (world) async {
          expect(world.endpoints['firestore']?.port, equals(18083));
          await world.rebaseline();
          final cp = await world.checkpoint('before');
          expect(cp, equals('before'));
          await world.clockAdvance(const Duration(seconds: 30));
          await world.clockRunDue(budget: 10);
          await world.awaitIdle(scope: 'runnable', timeoutSeconds: 15);
          await world.restore(cp);
          await world.deleteCheckpoint(cp);
          await world.resetState();

          expect(() => world.clockRunDue(budget: 0), throwsArgumentError);
          expect(() => world.awaitIdle(scope: 'invalid'), throwsArgumentError);
          expect(() => world.control('GET', 'http://evil.example/x'), throwsArgumentError);
        },
        options: TestWorldOptions(
          binaryPath: mockBin.path,
          projectId: 'demo-dart',
          services: const ['firestore'],
          clockStart: '2026-01-31T23:59:00Z',
          noConfigDiscovery: true,
        ),
      );

      final passedArgs = await argsFile.readAsString();
      expect(passedArgs, contains('--clock-start\n2026-01-31T23:59:00Z'));
      expect(calls, isNot(contains('POST /v1/sessions/default/clock:freeze')));
      expect(calls, isNot(contains('POST /v1/sessions/default/clock:set')));
      expect(calls, contains('POST /v1/sessions/default/clock:runDue'));
      expect(calls, contains('POST /v1/sessions/default:awaitIdle'));
    } finally {
      await server.close(force: true);
      if (await tmpDir.exists()) {
        await tmpDir.delete(recursive: true);
      }
    }
  });

  test('awaitIdle outlives the request timeout; other control requests keep it', () async {
    if (Platform.isWindows) return;

    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    server.listen((req) async {
      // Hold the answer as the daemon does while work is outstanding. A zero-second awaitIdle is
      // held past its five-second margin, so only a longer request timeout lets it finish.
      final body = await utf8.decoder.bind(req).join();
      req.response.headers.contentType = ContentType.json;
      if (req.uri.path == '/v1/body') {
        req.response.bufferOutput = false;
        req.response.write(' ');
        await req.response.flush();
        await Future<void>.delayed(const Duration(seconds: 2));
      }
      if (req.uri.path.endsWith(':awaitIdle') || req.uri.path == '/v1/slow') {
        final zero = body.contains('"timeoutSeconds":0');
        await Future<void>.delayed(Duration(seconds: zero ? 6 : 2));
      }
      try {
        req.response.write('{"ok":true,"idle":true}');
        await req.response.close();
      } catch (_) {
        // The client gave up first (the slow request below).
      }
    });

    final tmpDir = await Directory.systemTemp.createTemp('fireemu-dart-test-');
    try {
      final mockBin = File('${tmpDir.path}/fireemu');
      final descJson = '{"schemaVersion":1,"pid":999999,"projectId":"demo-dart",'
          '"controlUrl":"http://127.0.0.1:${server.port}",'
          '"controlToken":"mock-token","environment":{}}';
      await mockBin.writeAsString(
        '#!/bin/sh\n'
        'ready=""\n'
        'while [ \$# -gt 0 ]; do\n'
        '  if [ "\$1" = "--ready-file" ]; then ready="\$2"; shift 2; continue; fi\n'
        '  shift\n'
        'done\n'
        'printf \'%s\' \'$descJson\' > "\$ready"\n'
        'cat >/dev/null\n',
      );
      await Process.run('chmod', ['+x', mockBin.path]);

      await withTestWorld(
        (world) async {
          // The daemon answers a little after its own timeoutSeconds; the request must outlast both.
          final idle = await world.awaitIdle(scope: 'all', timeoutSeconds: 1);
          expect(idle['idle'], isTrue);
          await expectLater(
            world.control('GET', '/v1/body'),
            throwsA(isA<TimeoutException>()),
          );
          await expectLater(
            world.control('GET', '/v1/slow'),
            throwsA(isA<TimeoutException>()),
          );
        },
        options: TestWorldOptions(
          binaryPath: mockBin.path,
          services: const ['firestore'],
          noConfigDiscovery: true,
          requestTimeout: const Duration(seconds: 1),
        ),
      );

      // A request timeout longer than the wait still applies to awaitIdle.
      await withTestWorld(
        (world) async {
          final idle = await world.awaitIdle(scope: 'all', timeoutSeconds: 0);
          expect(idle['idle'], isTrue);
        },
        options: TestWorldOptions(
          binaryPath: mockBin.path,
          services: const ['firestore'],
          noConfigDiscovery: true,
          requestTimeout: const Duration(seconds: 8),
        ),
      );
    } finally {
      await server.close(force: true);
      if (await tmpDir.exists()) {
        await tmpDir.delete(recursive: true);
      }
    }
  });

  test('profile option and clone() lifecycle', () async {
    if (Platform.isWindows) return;

    final calls = <String>[];
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    server.listen((req) async {
      calls.add('${req.method} ${req.uri.path}');
      await utf8.decoder.bind(req).join();
      if (req.method == 'POST' && req.uri.path == '/v1/worlds') {
        req.response
          ..statusCode = 200
          ..headers.contentType = ContentType.json
          ..write(jsonEncode({
            'id': 'clone-1',
            'controlToken': 'clone-token',
            'endpoints': {'control': '127.0.0.1:${server.port}'},
            'environment': {'FIRESTORE_EMULATOR_HOST': '127.0.0.1:28083'},
          }));
      } else {
        req.response
          ..statusCode = 200
          ..headers.contentType = ContentType.json
          ..write('{"ok":true}');
      }
      await req.response.close();
    });

    final tmpDir = await Directory.systemTemp.createTemp('fireemu-dart-clone-');
    try {
      final mockBin = File('${tmpDir.path}/fireemu');
      final argsFile = File('${tmpDir.path}/args.txt');
      final descJson = '{"schemaVersion":1,"pid":999999,"projectId":"demo-dart",'
          '"controlUrl":"http://127.0.0.1:${server.port}",'
          '"controlToken":"mock-token","environment":{}}';
      await mockBin.writeAsString(
        '#!/bin/sh\n'
        'ready=""\n'
        'printf \'%s\\n\' "\$@" > "${argsFile.path}"\n'
        'while [ \$# -gt 0 ]; do\n'
        '  if [ "\$1" = "--ready-file" ]; then ready="\$2"; shift 2; continue; fi\n'
        '  shift\n'
        'done\n'
        'printf \'%s\' \'$descJson\' > "\$ready"\n'
        'cat >/dev/null\n',
      );
      await Process.run('chmod', ['+x', mockBin.path]);

      await withTestWorld(
        (world) async {
          final clone = await world.clone(functions: 'none');
          expect(clone.cloneId, equals('clone-1'));
          expect(clone.endpoints['firestore']?.port, equals(28083));
          await clone.dispose();
        },
        options: TestWorldOptions(
          binaryPath: mockBin.path,
          services: const ['firestore'],
          noConfigDiscovery: true,
          profile: 'emulator',
        ),
      );

      final passedArgs = await argsFile.readAsString();
      expect(passedArgs, contains('--profile\nemulator'));
      expect(calls, contains('POST /v1/worlds'));
      expect(calls, contains('DELETE /v1/worlds/clone-1'));
    } finally {
      await server.close(force: true);
      if (await tmpDir.exists()) {
        await tmpDir.delete(recursive: true);
      }
    }
  });
}
