import 'dart:async';
import 'dart:io';

/// Scope process-wide signal handling to a standalone discovery executable.
/// Arm before announcing readiness and keep listening during cleanup, even
/// after a second SIGTERM. The app and library never install signal handlers.
Future<T> withDiscoveryTermination<T>(
  Future<T> Function(Future<void>? terminate) run,
) async {
  if (!Platform.isMacOS) return run(null);
  final request = Completer<void>();
  var failed = false;
  void terminate() {
    if (!request.isCompleted) request.complete();
  }

  final subscription = ProcessSignal.sigterm.watch().listen(
    (_) => terminate(),
    onError: (Object _) {
      failed = true;
      terminate();
    },
  );
  try {
    final result = await run(request.future);
    if (failed) throw StateError('Signal listener unavailable');
    return result;
  } finally {
    await subscription.cancel().timeout(const Duration(seconds: 1));
  }
}
