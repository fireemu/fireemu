import 'dart:io';
import 'package:test/test.dart';

void main() {
  test('parallel worlds drain diagnostics before disposal', () async {
    final dir = await Directory.systemTemp.createTemp('diagnostics-');
    addTearDown(() => dir.delete(recursive: true));
    for (final name in ['one', 'two', 'fail']) {
      final binary = File('${dir.path}/$name');
      await binary.writeAsString(r'''#!/usr/bin/env python3
import http.server, json, os, sys
from pathlib import Path

def emit(data):
    os.write(2, data)

emit(b'fireemu up\nREADY\n\nprefix warning: hidden\nwarn')
emit(b'ing: start\n')
if sys.argv[0].endswith('fail'):
    emit(b'fatal detail')
    import subprocess
    root = Path(sys.argv[sys.argv.index('--ready-file') + 1]).parent
    subprocess.Popen([sys.executable, '-c',
        'import os,sys,time\nfor _ in range(300):\n if not os.path.isdir(sys.argv[1]): break\n time.sleep(.02)', str(root)],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    sys.exit(2)

emit(b'x' * 200000 + b'warning: hidden\nwarn')
emit(b'ing: ' + b'a' * 200000 + b'\nno')

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        emit(b'te: late\r\n')
        self.reply()

    def do_POST(self):
        emit(b'warning: tail')
        self.reply()

    def reply(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{}')

    def log_message(self, *args):
        pass

server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
ready = Path(sys.argv[sys.argv.index('--ready-file') + 1])
ready.write_text(json.dumps(dict(schemaVersion=1, pid=os.getpid(),
    controlUrl='http://127.0.0.1:%d' % server.server_port, controlToken='test')))
server.serve_forever()
''');
      await Process.run('chmod', ['700', binary.path]);
    }
    final probe = File('${dir.path}/probe.dart');
    await probe.writeAsString(r'''
import 'dart:io';
import 'package:fireemu_testing/fireemu_testing.dart';

Future<void> main(List<String> paths) async {
  Future<void> run(String path) async {
    final world = await TestWorld.start(TestWorldOptions(binaryPath: path));
    await world.dispose();
  }
  await Future.wait(paths.take(2).map(run));
  await stderr.close();
  final timer = Stopwatch()..start();
  try {
    await run(paths.last);
  } on StateError catch (e) {
    if (timer.elapsed.inSeconds >= 4) rethrow;
    if (Directory.systemTemp.listSync().any((f) => f.path.contains('fireemu-dart-world-'))) rethrow;
    if (e.message.contains('fireemu up') && e.message.contains('fatal detail')) return;
    rethrow;
  }
  throw StateError('expected startup failure');
}
''');
    final result = await Process.run(Platform.resolvedExecutable, [
      '--packages=${File('.dart_tool/package_config.json').absolute.path}',
      probe.path,
      for (final name in ['one', 'two', 'fail']) '${dir.path}/$name',
    ], environment: {
      'TMPDIR': dir.path
    });
    expect(result.exitCode, 0, reason: result.stderr.toString());
    expect(
        result.stderr.toString().split('\n'),
        unorderedEquals([
          for (var i = 0; i < 2; i++) ...[
            'warning: start',
            'warning: ${'a' * (128 * 1024 - 9)}',
            'note: late\r',
            'warning: tail'
          ],
          '',
        ]));
  });
}
