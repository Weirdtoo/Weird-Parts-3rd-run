// Test-only stand-in for an authenticated native link. This process has no
// access to the running application or its accounts. Never package it.
import 'dart:io';

import 'package:wired_parts/features/desktop_mcp/discovery.dart';

import '../../../../tool/discovery_process.dart';

final class _InProcessLink implements DiscoveryLink {
  final _app = AppDiscovery((appBoot: 'test', connection: 'test'));
  bool _closed = false;

  @override
  DiscoveryBinding? get current => _closed ? null : _app.binding;

  @override
  Future<DiscoveryReply> check(DiscoveryRequest request) async =>
      _app.answer(request);

  @override
  void cancel(DiscoveryRequest request) {}

  @override
  void close() => _closed = true;
}

Future<void> main() async {
  try {
    await withDiscoveryTermination(
      (terminate) => serveDiscovery(
        _InProcessLink(),
        stdin,
        stdout.nonBlocking,
        terminate: terminate,
      ),
    );
  } on StateError {
    // A pipe write can still own a native I/O thread after the bounded
    // exchange has closed its link. Only this standalone test process exits.
    exit(1);
  }
}
