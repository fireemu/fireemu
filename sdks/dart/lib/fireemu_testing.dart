/// Lightweight, zero-dependency Dart & Flutter Test World wrapper for Fireemu.
///
/// Speaks the `fireemu up --ready-file ... --owner-stdin` readiness descriptor
/// and Control REST API using only `dart:io` and `dart:convert`.
library fireemu_testing;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

const String _baselineSnapshot = '__fireemu_baseline__';

const Map<String, String> _endpointEnvMap = {
  'firestore': 'FIRESTORE_EMULATOR_HOST',
  'auth': 'FIREBASE_AUTH_EMULATOR_HOST',
  'storage': 'FIREBASE_STORAGE_EMULATOR_HOST',
  'functions': 'FIREEMU_FUNCTIONS_HOST',
  'eventarc': 'CLOUD_EVENTARC_EMULATOR_HOST',
  'tasks': 'CLOUD_TASKS_EMULATOR_HOST',
  'pubsub': 'PUBSUB_EMULATOR_HOST',
  'database': 'FIREBASE_DATABASE_EMULATOR_HOST',
  'appcheck': 'FIREEMU_APP_CHECK_EMULATOR_HOST',
  'hub': 'FIREBASE_EMULATOR_HUB',
  'logging': 'FIREBASE_LOGGING_EMULATOR_HOST',
};

/// Describes a bound emulator service endpoint.
class Endpoint {
  final String host;
  final int port;
  final String url;

  const Endpoint({required this.host, required this.port, required this.url});

  @override
  String toString() => 'Endpoint(host: $host, port: $port, url: $url)';
}

/// Configuration options for launching a Fireemu Test World.
class TestWorldOptions {
  final String? binaryPath;
  final String projectId;
  final List<String> services;
  final String? configPath;
  final String? firebaseJson;
  final bool noConfigDiscovery;
  final String? importDir;
  final String? clockStart;
  final String? profile;
  final bool ui;
  final Duration startupTimeout;
  final Duration requestTimeout;
  final List<String> extraArgs;
  final String? workingDirectory;

  const TestWorldOptions({
    this.binaryPath,
    this.projectId = 'demo-fireemu',
    this.services = const ['auth', 'firestore', 'storage'],
    this.configPath,
    this.firebaseJson,
    this.noConfigDiscovery = false,
    this.importDir,
    this.clockStart,
    this.profile,
    this.ui = false,
    this.startupTimeout = const Duration(seconds: 30),
    this.requestTimeout = const Duration(seconds: 80),
    this.extraArgs = const [],
    this.workingDirectory,
  });
}

/// Isolated Fireemu daemon managed via `--ready-file` and `--owner-stdin`.
class TestWorld {
  final String projectId;
  final String? cloneId;
  final Map<String, Endpoint> endpoints;
  final Map<String, String> environment;
  final String? uiUrl;
  final String? hostingUrl;

  final Directory? _tempDir;
  final Process? _process;
  final Future<void> Function()? _stderrDone;
  final TestWorld? _parent;
  final HttpClient _httpClient;
  final Duration _requestTimeout;
  final Uri _controlOrigin;
  final String _controlToken;

  bool _closed = false;
  bool _hasBaseline;
  Object? _baselineError;
  int _checkpointSeq = 0;

  TestWorld._({
    required this.projectId,
    this.cloneId,
    required this.endpoints,
    required this.environment,
    required this.uiUrl,
    required this.hostingUrl,
    Directory? tempDir,
    Process? process,
    Future<void> Function()? stderrDone,
    TestWorld? parent,
    required HttpClient httpClient,
    required Duration requestTimeout,
    required Uri controlOrigin,
    required String controlToken,
    required bool hasBaseline,
    Object? baselineError,
  })  : _tempDir = tempDir,
        _process = process,
        _stderrDone = stderrDone,
        _parent = parent,
        _httpClient = httpClient,
        _requestTimeout = requestTimeout,
        _controlOrigin = controlOrigin,
        _controlToken = controlToken,
        _hasBaseline = hasBaseline,
        _baselineError = baselineError;

  /// Launches a new Fireemu Test World.
  static Future<TestWorld> start([
    TestWorldOptions options = const TestWorldOptions(),
  ]) async {
    final binary = _resolveBinary(options.binaryPath);
    final tempDir = await Directory.systemTemp.createTemp('fireemu-dart-world-');
    final readyFile = File('${tempDir.path}${Platform.pathSeparator}ready.json');

    final args = <String>[
      'up',
      '--project',
      options.projectId,
      '--only',
      options.services.join(','),
      '--ready-file',
      readyFile.path,
      '--owner-stdin',
      '--log-verbosity',
      'quiet',
      '--firestore-port',
      '0',
      '--http-port',
      '0',
      '--storage-port',
      '0',
      '--functions-port',
      '0',
      '--eventarc-port',
      '0',
      '--tasks-port',
      '0',
      '--pubsub-port',
      '0',
      '--database-port',
      '0',
      '--logging-port',
      '0',
      '--hub-port',
      '0',
      '--ui-port',
      options.ui ? 'auto' : '0',
    ];
    if (options.configPath != null) {
      args.addAll(['--config', options.configPath!]);
    }
    if (options.firebaseJson != null) {
      args.addAll(['--firebase-json', options.firebaseJson!]);
    }
    if (options.noConfigDiscovery) {
      args.add('--no-config-discovery');
    }
    if (options.importDir != null) {
      args.addAll(['--import', options.importDir!]);
    }
    if (options.clockStart != null && options.clockStart!.isNotEmpty) {
      args.addAll(['--clock-start', options.clockStart!]);
    }
    if (options.profile != null && options.profile!.isNotEmpty) {
      args.addAll(['--profile', options.profile!]);
    }
    if (options.services.contains('hosting')) {
      args.addAll(['--hosting-port', '0']);
    }
    args.addAll(options.extraArgs);

    final process = await Process.start(
      binary,
      args,
      workingDirectory: options.workingDirectory,
    );
    final stderrBuf = BytesBuilder();
    final stderrDone = _drainStderr(process, stderrBuf);
    process.stdout.drain<void>();

    int? exitCode;
    process.exitCode.then((code) => exitCode = code);

    final httpClient = HttpClient()..connectionTimeout = const Duration(seconds: 10);

    try {
      final desc = await _waitForReady(
        process: process,
        readyFile: readyFile,
        timeout: options.startupTimeout,
        getExitCode: () => exitCode,
        getStderr: () async {
          await stderrDone();
          return utf8.decode(stderrBuf.takeBytes(), allowMalformed: true);
        },
      );

      final controlUrlStr = (desc['controlUrl'] as String).replaceAll(RegExp(r'/+$'), '');
      final controlOrigin = Uri.parse(controlUrlStr);
      final controlToken = desc['controlToken'] as String;
      final uiUrl = desc['uiUrl'] as String?;
      final hostingUrl = desc['hostingUrl'] as String?;

      final env = <String, String>{};
      final rawEnv = desc['environment'];
      if (rawEnv is Map) {
        for (final entry in rawEnv.entries) {
          if (entry.key != null && entry.value != null) {
            env[entry.key.toString()] = entry.value.toString();
          }
        }
      }

      final endpoints = <String, Endpoint>{
        'control': _parseEndpoint(controlUrlStr),
      };
      for (final entry in _endpointEnvMap.entries) {
        final v = env[entry.value];
        if (v != null && v.isNotEmpty) {
          endpoints[entry.key] = _parseEndpoint(v);
        }
      }
      if (hostingUrl != null && hostingUrl.isNotEmpty) {
        endpoints['hosting'] = _parseEndpoint(hostingUrl);
      }

      final world = TestWorld._(
        projectId: options.projectId,
        endpoints: Map.unmodifiable(endpoints),
        environment: Map.unmodifiable(env),
        uiUrl: uiUrl,
        hostingUrl: hostingUrl,
        tempDir: tempDir,
        process: process,
        stderrDone: stderrDone,
        httpClient: httpClient,
        requestTimeout: options.requestTimeout,
        controlOrigin: controlOrigin,
        controlToken: controlToken,
        hasBaseline: false,
      );

      await world.control('GET', '/health/ready');
      try {
        await world.control(
          'POST',
          '/v1/sessions/default/snapshots',
          body: {'name': _baselineSnapshot},
        );
        world._hasBaseline = true;
      } catch (err) {
        world._hasBaseline = false;
        world._baselineError = err;
      }
      return world;
    } catch (_) {
      httpClient.close(force: true);
      await _stop(process, stderrDone);
      if (await tempDir.exists()) {
        await tempDir.delete(recursive: true);
      }
      rethrow;
    }
  }

  static String _resolveBinary(String? explicit) {
    if (explicit != null && explicit.isNotEmpty) {
      if (!File(explicit).existsSync()) {
        throw ArgumentError('fireemu binary not found: $explicit');
      }
      return explicit;
    }
    final envBin = Platform.environment['FIREEMU_BINARY_PATH'];
    if (envBin != null && envBin.isNotEmpty) {
      final stat = FileStat.statSync(envBin);
      if (stat.type != FileSystemEntityType.file ||
          (!Platform.isWindows && (stat.mode & 0x49) == 0)) {
        throw ArgumentError(
            'FIREEMU_BINARY_PATH not found or not executable: $envBin');
      }
      return envBin;
    }
    final pathEnv = Platform.environment['PATH'] ?? '';
    final sep = Platform.isWindows ? ';' : ':';
    final exe = Platform.isWindows ? 'fireemu.exe' : 'fireemu';
    for (final dir in pathEnv.split(sep)) {
      if (dir.isEmpty) continue;
      final candidate = '$dir${Platform.pathSeparator}$exe';
      if (File(candidate).existsSync()) return candidate;
    }
    throw StateError('fireemu binary not found on PATH or FIREEMU_BINARY_PATH');
  }

  static Future<void> Function() _drainStderr(Process process, BytesBuilder log) {
    // Prevent asynchronous EPIPE/broken-pipe writes to parent stderr from crashing the isolate.
    stderr.done.ignore();
    final done = Completer<void>();
    final pending = <int>[];
    var drop = false;
    bool matches(String line) =>
        line.startsWith('warning:') || line.startsWith('note:');

    void append(List<int> chunk, int start, int end) {
      if (drop) return;
      final head = (start + 8 - pending.length).clamp(start, end);
      pending.addAll(chunk.getRange(start, head));
      if (pending.length < 8) return;
      if (pending.length == 8 && !matches(String.fromCharCodes(pending))) {
        drop = true;
        return;
      }
      final limit = (head + 128 * 1024 - pending.length).clamp(head, end);
      pending.addAll(chunk.getRange(head, limit));
    }

    void forward() {
      final line = utf8.decode(pending, allowMalformed: true);
      if (!drop && matches(line)) {
        try {
          stderr.write('$line\n');
        } catch (_) {
          // A closed diagnostic sink must not obstruct teardown.
        }
      }
      pending.clear();
      drop = false;
    }

    final subscription = process.stderr.listen((chunk) {
      final remaining = 1024 * 1024 - log.length;
      if (remaining > 0) {
        log.add(chunk.length <= remaining ? chunk : chunk.sublist(0, remaining));
      }
      var start = 0;
      for (var i = 0; i < chunk.length; i++) {
        if (chunk[i] != 10) continue;
        append(chunk, start, i);
        forward();
        start = i + 1;
      }
      append(chunk, start, chunk.length);
    }, onError: (Object _) {}, onDone: () {
      forward();
      done.complete();
    });

    Future<void>? wait;
    return () => wait ??= done.future.timeout(const Duration(seconds: 2),
        onTimeout: () {
      forward();
      unawaited(subscription.cancel().catchError((Object _) {}));
    });
  }

  static Future<void> _stop(Process process, Future<void> Function() stderrDone) async {
    try {
      await process.stdin.close();
    } catch (_) {}
    process.kill(ProcessSignal.sigterm);
    try {
      await process.exitCode.timeout(const Duration(seconds: 5));
    } on TimeoutException {
      process.kill(ProcessSignal.sigkill);
      await process.exitCode;
    }
    await stderrDone();
  }

  static Future<Map<String, dynamic>> _waitForReady({
    required Process process,
    required File readyFile,
    required Duration timeout,
    required int? Function() getExitCode,
    required Future<String> Function() getStderr,
  }) async {
    final deadline = DateTime.now().add(timeout);
    while (DateTime.now().isBefore(deadline)) {
      final code = getExitCode();
      if (code != null) {
        throw StateError('fireemu exited before ready ($code): ${await getStderr()}');
      }
      if (await readyFile.exists()) {
        try {
          final parsed = jsonDecode(await readyFile.readAsString());
          if (parsed is Map<String, dynamic> &&
              parsed['schemaVersion'] == 1 &&
              parsed['pid'] is int &&
              (parsed['pid'] as int) > 0 &&
              parsed['controlUrl'] is String &&
              (parsed['controlUrl'] as String).isNotEmpty &&
              parsed['controlToken'] is String &&
              (parsed['controlToken'] as String).isNotEmpty) {
            return parsed;
          }
        } catch (_) {}
      }
      await Future<void>.delayed(const Duration(milliseconds: 10));
    }
    throw TimeoutException('fireemu test world startup timed out', timeout);
  }

  static Endpoint _parseEndpoint(String raw) {
    final target = raw.contains('://') ? raw : 'http://$raw';
    final uri = Uri.parse(target);
    final port = uri.hasPort ? uri.port : (uri.scheme == 'https' ? 443 : 80);
    final host = uri.host.isNotEmpty ? uri.host : '127.0.0.1';
    return Endpoint(host: host, port: port, url: '${uri.scheme}://$host:$port');
  }

  /// How much longer than the requested wait an awaitIdle request may take: the daemon holds
  /// the answer for up to `timeoutSeconds` and then still has to send it.
  static const Duration _awaitIdleRequestMargin = Duration(seconds: 5);

  Future<Map<String, dynamic>> control(
    String method,
    String path, {
    Map<String, dynamic>? body,
  }) =>
      _control(method, path, body, _requestTimeout);

  Future<Map<String, dynamic>> _control(
    String method,
    String path,
    Map<String, dynamic>? body,
    Duration timeout,
  ) async {
    if (_closed) throw StateError('TestWorld is disposed');
    if (!path.startsWith('/') || path.startsWith('//')) {
      throw ArgumentError("control path must start with '/': $path");
    }
    final target = _controlOrigin.resolve(path);
    if (target.scheme != _controlOrigin.scheme ||
        target.host != _controlOrigin.host ||
        target.port != _controlOrigin.port) {
      throw ArgumentError('control path resolves outside control origin: $path');
    }
    final elapsed = Stopwatch()..start();
    Duration remaining() {
      final left = timeout - elapsed.elapsed;
      return left.isNegative ? Duration.zero : left;
    }

    final opening = _httpClient.openUrl(method.toUpperCase(), target);
    final req = await opening.timeout(remaining(), onTimeout: () {
      unawaited(opening.then<void>((lateRequest) => lateRequest.abort(),
          onError: (Object _) {}));
      throw TimeoutException('Opening control request', timeout);
    });
    req.followRedirects = false;
    req.headers.set('Authorization', 'Bearer $_controlToken');
    if (body != null) {
      req.headers.contentType = ContentType.json;
      req.write(jsonEncode(body));
    }
    final resp = await req.close().timeout(remaining(), onTimeout: () {
      req.abort();
      throw TimeoutException('Waiting for control headers', timeout);
    });
    final chunks = StreamIterator(resp.transform(utf8.decoder));
    final buffer = StringBuffer();
    try {
      while (await chunks.moveNext().timeout(remaining())) {
        buffer.write(chunks.current);
      }
    } finally {
      unawaited(chunks.cancel());
    }
    final raw = buffer.toString();
    if (resp.statusCode < 200 || resp.statusCode >= 300) {
      throw HttpException(
        'fireemu control $method $path failed (${resp.statusCode}): $raw',
        uri: target,
      );
    }
    if (raw.isEmpty) return const {};
    final decoded = jsonDecode(raw);
    return decoded is Map<String, dynamic> ? decoded : {'value': decoded};
  }

  Future<void> resetState() async {
    if (!_hasBaseline) {
      throw StateError('startup baseline snapshot was not captured: $_baselineError');
    }
    final encoded = Uri.encodeComponent(_baselineSnapshot);
    await control(
      'POST',
      '/v1/sessions/default/snapshots/$encoded:restore',
      body: {'waitForFunctions': true},
    );
  }

  Future<void> rebaseline() async {
    await control(
      'POST',
      '/v1/sessions/default/snapshots',
      body: {'name': _baselineSnapshot},
    );
    _hasBaseline = true;
    _baselineError = null;
  }

  Future<String> checkpoint([String? name]) async {
    final resolved = (name != null && name.isNotEmpty)
        ? name
        : 'cp-${++_checkpointSeq}-${DateTime.now().microsecondsSinceEpoch}';
    if (resolved == _baselineSnapshot) {
      throw ArgumentError('checkpoint name is reserved');
    }
    await control(
      'POST',
      '/v1/sessions/default/snapshots',
      body: {'name': resolved},
    );
    return resolved;
  }

  Future<void> restore(String name) async {
    if (name.isEmpty) throw ArgumentError('checkpoint name must be non-empty');
    final encoded = Uri.encodeComponent(name);
    await control(
      'POST',
      '/v1/sessions/default/snapshots/$encoded:restore',
      body: {'waitForFunctions': true},
    );
  }

  Future<void> deleteCheckpoint(String name) async {
    if (name.isEmpty || name == _baselineSnapshot) {
      throw ArgumentError('checkpoint name must be non-empty and non-reserved');
    }
    final encoded = Uri.encodeComponent(name);
    await control('DELETE', '/v1/sessions/default/snapshots/$encoded');
  }

  Future<Map<String, dynamic>> clockGet() => control('GET', '/v1/sessions/default');
  Future<Map<String, dynamic>> clockFreeze() => control('POST', '/v1/sessions/default/clock:freeze', body: const {});
  Future<Map<String, dynamic>> clockResume() => control('POST', '/v1/sessions/default/clock:resume', body: const {});
  Future<Map<String, dynamic>> clockSet(String instant, {bool allowBackwards = false}) =>
      control('POST', '/v1/sessions/default/clock:set', body: {'instant': instant, 'allowBackwards': allowBackwards});
  Future<Map<String, dynamic>> clockAdvance(Duration duration) =>
      control('POST', '/v1/sessions/default/clock:advance', body: {'millis': duration.inMilliseconds});
  Future<Map<String, dynamic>> clockAdvanceTo(String instant) =>
      control('POST', '/v1/sessions/default/clock:advanceTo', body: {'instant': instant});

  Future<Map<String, dynamic>> clockRunDue({int budget = 1000}) {
    if (budget < 1 || budget > 10000) {
      throw ArgumentError('budget must be between 1 and 10000');
    }
    return control('POST', '/v1/sessions/default/clock:runDue', body: {'budget': budget});
  }

  Future<Map<String, dynamic>> awaitIdle({
    String scope = 'runnable',
    int timeoutSeconds = 20,
  }) {
    if (scope != 'runnable' && scope != 'all') {
      throw ArgumentError("scope must be 'runnable' or 'all'");
    }
    if (timeoutSeconds < 0 || timeoutSeconds > 600) {
      throw ArgumentError('timeoutSeconds must be between 0 and 600');
    }
    // The daemon holds the answer for up to timeoutSeconds: wait at least that long plus a margin.
    final wait = Duration(seconds: timeoutSeconds) + _awaitIdleRequestMargin;
    return _control(
      'POST',
      '/v1/sessions/default:awaitIdle',
      {'scope': scope, 'timeoutSeconds': timeoutSeconds},
      wait > _requestTimeout ? wait : _requestTimeout,
    );
  }

  /// Creates an isolated copy-on-write clone inside the same daemon via `POST /v1/worlds`.
  Future<TestWorld> clone({String? functions}) async {
    final reqBody = <String, dynamic>{};
    if (functions != null && functions.isNotEmpty) {
      reqBody['functions'] = functions;
    }
    final desc = await control('POST', '/v1/worlds', body: reqBody);
    final id = desc['id'] as String?;
    final token = desc['controlToken'] as String?;
    final rawEndpoints = desc['endpoints'];
    final controlHost = rawEndpoints is Map ? rawEndpoints['control'] as String? : null;
    if (id == null || id.isEmpty || token == null || token.isEmpty || controlHost == null || controlHost.isEmpty) {
      throw StateError('invalid clone descriptor returned by /v1/worlds');
    }
    final controlUrlStr = (controlHost.contains('://') ? controlHost : 'http://$controlHost')
        .replaceAll(RegExp(r'/+$'), '');
    final env = <String, String>{};
    final rawEnv = desc['environment'];
    if (rawEnv is Map) {
      for (final entry in rawEnv.entries) {
        if (entry.key != null && entry.value != null) {
          env[entry.key.toString()] = entry.value.toString();
        }
      }
    }
    final parsedEndpoints = <String, Endpoint>{
      'control': _parseEndpoint(controlUrlStr),
    };
    for (final entry in _endpointEnvMap.entries) {
      final v = env[entry.value];
      if (v != null && v.isNotEmpty) {
        parsedEndpoints[entry.key] = _parseEndpoint(v);
      }
    }
    final child = TestWorld._(
      projectId: projectId,
      cloneId: id,
      endpoints: Map.unmodifiable(parsedEndpoints),
      environment: Map.unmodifiable(env),
      uiUrl: null,
      hostingUrl: null,
      parent: this,
      httpClient: HttpClient()..connectionTimeout = const Duration(seconds: 10),
      requestTimeout: _requestTimeout,
      controlOrigin: Uri.parse(controlUrlStr),
      controlToken: token,
      hasBaseline: false,
    );
    try {
      await child.control(
        'POST',
        '/v1/sessions/default/snapshots',
        body: {'name': _baselineSnapshot},
      );
      child._hasBaseline = true;
    } catch (err) {
      child._hasBaseline = false;
      child._baselineError = err;
    }
    return child;
  }

  Future<void> dispose() async {
    if (_closed) return;
    if (_parent != null && cloneId != null) {
      if (_parent!._closed) {
        _closed = true;
        _httpClient.close(force: true);
        return;
      }
      final encoded = Uri.encodeComponent(cloneId!);
      await _parent!.control('DELETE', '/v1/worlds/$encoded');
      _closed = true;
      _httpClient.close(force: true);
      return;
    }
    _closed = true;
    final proc = _process;
    if (proc != null) {
      await _stop(proc, _stderrDone!);
    }
    _httpClient.close(force: true);
    final dir = _tempDir;
    if (dir != null && await dir.exists()) {
      await dir.delete(recursive: true);
    }
  }
}

/// Runs [fn] with a fresh [TestWorld] and always disposes it afterwards.
Future<T> withTestWorld<T>(
  Future<T> Function(TestWorld world) fn, {
  TestWorldOptions options = const TestWorldOptions(),
}) async {
  final world = await TestWorld.start(options);
  try {
    return await fn(world);
  } finally {
    await world.dispose();
  }
}
