import 'dart:io';
import 'package:fireemu_testing/fireemu_testing.dart';
import 'package:test/test.dart';

void main() {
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
      expect(calls, contains('POST /v1/sessions/default/functions:awaitIdle'));
    } finally {
      await server.close(force: true);
      if (await tmpDir.exists()) {
        await tmpDir.delete(recursive: true);
      }
    }
  });
}
