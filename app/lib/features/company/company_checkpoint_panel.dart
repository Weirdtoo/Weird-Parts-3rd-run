import 'dart:io';

import 'package:flutter/material.dart';

import '../installation/installation_security.dart';

/// Mounted only for the current authority Owner. Keep refresh inputs separate
/// from the Create and Recover forms, even when the same file picker is used.
class CompanyCheckpointPanel extends StatefulWidget {
  const CompanyCheckpointPanel({
    required this.enrollment,
    required this.owner,
    required this.pickSource,
    required this.pickDestination,
    required this.onClose,
    required this.onSignOut,
    super.key,
  });

  final CompanyEnrollment enrollment;
  final OwnerSession owner;
  final Future<String?> Function() pickSource;
  final Future<String?> Function() pickDestination;
  final VoidCallback onClose;
  final VoidCallback onSignOut;

  @override
  State<CompanyCheckpointPanel> createState() => _CompanyCheckpointPanelState();
}

class _CompanyCheckpointPanelState extends State<CompanyCheckpointPanel> {
  final _current = TextEditingController();
  final _next = TextEditingController();
  final _confirmation = TextEditingController();
  CompanyCheckpoint? _checkpoint;
  String? _source;
  String? _destination;
  String? _error;
  bool _busy = false;
  bool _saved = false;

  bool get _active =>
      mounted &&
      identical(widget.enrollment.currentSession, widget.owner) &&
      widget.owner.identity.isAuthorityOwner;

  @override
  void initState() {
    super.initState();
    _load();
  }

  void _clear() {
    _current.clear();
    _next.clear();
    _confirmation.clear();
    _source = null;
    _destination = null;
  }

  @override
  void dispose() {
    _clear();
    _current.dispose();
    _next.dispose();
    _confirmation.dispose();
    super.dispose();
  }

  Future<void> _run(Future<void> Function() action) async {
    if (_busy || !_active) return;
    setState(() {
      _busy = true;
      _error = null;
      _saved = false;
    });
    try {
      await action();
    } catch (_) {
      if (!_active) return;
      _clear();
      // A publication may have finished before its response was lost.
      _checkpoint = null;
      _error = 'Could not confirm the current recovery package. Keep both files and check the reference again.';
    } finally {
      if (_active) setState(() => _busy = false);
    }
  }

  Future<void> _load() => _run(() async {
    final checkpoint = await widget.enrollment.currentCheckpoint(
      owner: widget.owner,
    );
    if (_active) _checkpoint = checkpoint;
  });

  Future<void> _choose({required bool source}) => _run(() async {
    final path = await (source ? widget.pickSource : widget.pickDestination)();
    if (!_active) return;
    if (source) {
      _source = path;
      _current.clear();
    } else {
      _destination = path;
    }
  });

  Future<void> _refresh() => _run(() async {
    final source = _source;
    final destination = _destination;
    if (source == null ||
        _current.text.isEmpty ||
        destination == null ||
        source == destination) {
      _clear();
      _error = 'Choose the current package, enter its passphrase and select a different, unused destination.';
      return;
    }
    if (_next.text.length < 16 || _next.text != _confirmation.text) {
      _clear();
      _error = 'Use at least 16 characters for the new passphrase and enter it twice exactly.';
      return;
    }
    final operation = widget.enrollment.refreshCheckpoint(
      owner: widget.owner,
      sourceFile: File(source),
      sourcePassphrase: _current.text,
      destination: File(destination),
      newPassphrase: _next.text,
    );
    _clear();
    final verified = await operation;
    if (_active) {
      _checkpoint = verified;
      _saved = true;
    }
  });

  Widget _secret(String key, String label, TextEditingController controller) =>
      TextField(
        key: Key(key),
        controller: controller,
        enabled: !_busy,
        obscureText: true,
        enableSuggestions: false,
        autocorrect: false,
        decoration: InputDecoration(labelText: label),
      );

  @override
  Widget build(BuildContext context) {
    if (!_active) return const SizedBox.shrink();
    final checkpoint = _checkpoint;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (_busy) const LinearProgressIndicator(),
        if (_error != null)
          Text(
            _error!,
            style: TextStyle(color: Theme.of(context).colorScheme.error),
          ),
        if (checkpoint == null && !_busy)
          OutlinedButton(
            onPressed: _load,
            child: const Text('Check current reference'),
          ),
        if (checkpoint != null) ...[
          if (_saved)
            const Text(
              'Replacement verified and registered.',
              key: Key('checkpoint-saved'),
            ),
          Text(
            checkpoint.version == 0 && checkpoint.reference != null
                ? 'Activated recovery package'
                : checkpoint.version == 0
                ? 'Original authority package'
                : 'Recovery checkpoint ${checkpoint.version}',
            style: Theme.of(context).textTheme.titleMedium,
          ),
          if (checkpoint.needsRefresh)
            const Text(
              'The saved package is behind the current authority. Refresh it before relying on it.',
            ),
          if (!checkpoint.needsRefresh &&
              (checkpoint.version == 0 || checkpoint.reference != null)) ...[
            const Text(
              'Save this public reference separately from the encrypted file. Always use the latest reference during recovery.',
            ),
            SelectableText(
              checkpoint.reference ?? checkpoint.digest,
              key: const Key('checkpoint-reference'),
            ),
          ],
          const SizedBox(height: 16),
          const Text(
            'This file restores company authority only. Older copies on offline devices may lack newer revocations.',
          ),
          OutlinedButton(
            key: const Key('checkpoint-source'),
            onPressed: _busy ? null : () => _choose(source: true),
            child: Text(
              _source == null
                  ? 'Open current package'
                  : 'Current package selected',
            ),
          ),
          _secret(
            'checkpoint-current-passphrase',
            'Current package passphrase',
            _current,
          ),
          OutlinedButton(
            key: const Key('checkpoint-destination'),
            onPressed: _busy ? null : () => _choose(source: false),
            child: Text(
              _destination == null
                  ? 'Choose unused destination'
                  : 'Destination selected',
            ),
          ),
          _secret(
            'checkpoint-new-passphrase',
            'New passphrase (at least 16 characters)',
            _next,
          ),
          _secret(
            'checkpoint-confirm',
            'Confirm new passphrase',
            _confirmation,
          ),
          FilledButton(
            key: const Key('checkpoint-refresh'),
            onPressed: _busy ? null : _refresh,
            child: const Text('Refresh recovery package'),
          ),
        ],
        TextButton(
          key: const Key('checkpoint-close'),
          onPressed: _busy ? null : widget.onClose,
          child: const Text('Back to company'),
        ),
        TextButton(
          key: const Key('company-signout'),
          onPressed: widget.onSignOut,
          child: const Text('Sign out'),
        ),
      ],
    );
  }
}
