// Developer-only Windows receiver. This target has no DesktopClientPort.
import 'dart:async';
import 'dart:io';

import 'package:flutter/widgets.dart';
import 'package:path/path.dart' as p;
import 'package:wired_parts/features/desktop_mcp/discovery_channel.dart';
import 'package:wired_parts/features/desktop_mcp/windows_pipe.dart';
import 'package:wired_parts/features/installation/installation_security.dart';

import 'nearby_lan_validation.dart'
    show validationApplication, validationInstallationNamespace;
import 'nearby_lan_workspace.dart';
import 'qualified_desktop.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  try {
    final build = await QualifiedDesktop.current(DiscoveryRole.app);
    final log = DiscoveryLog(build);
    final run = 'mcp-${build.run}';
    const role = ValidationRole.receiver;
    final namespace = validationInstallationNamespace(
      run: run,
      roleName: role.name,
    );
    final root = p.join(
      Directory.systemTemp.resolveSymbolicLinksSync(),
      'wired-parts-lan-$run-receiver',
    );
    for (final name in [root, '$root.lock']) {
      if (FileSystemEntity.typeSync(name, followLinks: false) !=
          FileSystemEntityType.notFound) {
        throw StateError('Existing validation workspace');
      }
    }
    const store = NativeInstallationSecureStore();
    if (await store.readState(namespace) != null ||
        await store.readState(companyCustodyNamespace(namespace)) != null) {
      throw StateError('Existing test installation');
    }
    final workspace = ValidationWorkspace.open(run: run, role: role);
    workspace.requireOwnedReceipts();
    if (workspace.initialized) throw StateError('Workspace reused');
    final app = await validationApplication(workspace);
    workspace.markInitialized();
    runApp(app);
    await WidgetsBinding.instance.endOfFrame;
    workspace.requireOwnedReceipts();
    log.event('ready');
    await _answerOnce(build, log);
  } catch (_) {
    stderr.writeln('Discovery validation startup refused.');
    exit(1);
  }
}

Future<void> _answerOnce(QualifiedDesktop build, DiscoveryLog log) async {
  WindowsPipe? pipe;
  try {
    final remaining = build.remaining;
    const max = Duration(seconds: 60);
    pipe = await WindowsPipe.listen(
      build.run,
      remaining < max ? remaining : max,
      onBound: () => log.event('listening'),
    );
    build.requirePeer(pipe.peerPath);
    log.event('connected', {'peerPid': pipe.peerPid});
    await answerDiscovery(
      pipe,
      observe: log.record,
      expiresAt: build.expiresAt,
    );
  } catch (_) {
    // Whether the peer closed, timed out or failed admission, disarm.
    // Only independent observations can establish successful delivery.
    log.event('channelClosed');
  } finally {
    pipe?.close();
    log.event('retired');
  }
}
