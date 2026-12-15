import 'dart:io';
import 'dart:typed_data';

import 'package:file_selector/file_selector.dart';
import 'package:flutter/material.dart';
import 'package:path/path.dart' as p;

import '../installation/installation_security.dart';

class CompanyBusinessPicker {
  const CompanyBusinessPicker();

  static const _archives = [
    XTypeGroup(label: 'Wired Parts business archive', extensions: ['wpbiz']),
  ];

  Future<XFile?> photo() => openFile(
    acceptedTypeGroups: const [
      XTypeGroup(label: 'Company photo', extensions: ['jpg', 'jpeg', 'png']),
    ],
  );

  Future<File?> archive({required bool restore}) async {
    final path = restore
        ? (await openFile(acceptedTypeGroups: _archives))?.path
        : (await getSaveLocation(
            suggestedName: 'company-business.wpbiz',
            acceptedTypeGroups: _archives,
          ))?.path;
    return path == null ? null : File(path);
  }
}

class CompanyBusinessPanel extends StatefulWidget {
  const CompanyBusinessPanel({
    required this.enrollment,
    required this.owner,
    required this.picker,
    required this.onClose,
    required this.onSignOut,
    super.key,
  });

  final CompanyEnrollment enrollment;
  final OwnerSession owner;
  final CompanyBusinessPicker picker;
  final VoidCallback onClose;
  final VoidCallback onSignOut;

  @override
  State<CompanyBusinessPanel> createState() => _CompanyBusinessPanelState();
}

class _CompanyBusinessPanelState extends State<CompanyBusinessPanel> {
  final _password = TextEditingController();
  final _confirmation = TextEditingController();
  ({File file, bool restore})? _selection;
  CompanyPhoto? _photo;
  String? _message;
  bool _busy = false;

  bool get _active =>
      mounted &&
      widget.owner.identity.isAuthorityOwner &&
      identical(widget.owner, widget.enrollment.currentSession);

  @override
  void initState() {
    super.initState();
    _run('Could not verify the company photo.', () async {
      final photo = await widget.enrollment.companyPhoto(widget.owner);
      if (_active) _photo = photo;
    });
  }

  void _clear() {
    _password.clear();
    _confirmation.clear();
    _selection = null;
  }

  @override
  void dispose() {
    _clear();
    _password.dispose();
    _confirmation.dispose();
    super.dispose();
  }

  Future<void> _run(
    String failure,
    Future<void> Function() action, {
    bool restore = false,
  }) async {
    if (!_active || _busy) return;
    setState(() {
      _busy = true;
      _message = null;
    });
    var completed = false;
    try {
      await action();
      completed = true;
    } catch (_) {
      if (_active) {
        _clear();
        _message = failure;
      }
    } finally {
      if (_active && !(restore && completed)) {
        setState(() => _busy = false);
      } else if (mounted) {
        if (restore) {
          ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(
              content: Text(
                completed ? 'Restore complete. Sign in again.' : failure,
              ),
            ),
          );
        }
        widget.onSignOut();
      }
    }
  }

  Future<void> _choosePhoto() => _run(
    'Could not save the photo. Choose a JPEG or PNG up to 10 MB.',
    () async {
      final file = await widget.picker.photo();
      if (!_active || file == null) return;
      if (await file.length() > CompanyPhoto.maxInputBytes) {
        throw const FormatException();
      }
      final bytes = BytesBuilder(copy: false);
      await for (final chunk in file.openRead()) {
        if (!_active) return;
        if (bytes.length + chunk.length > CompanyPhoto.maxInputBytes) {
          throw const FormatException();
        }
        bytes.add(chunk);
      }
      if (!_active) return;
      final saved = await widget.enrollment.saveCompanyPhoto(
        widget.owner,
        bytes.takeBytes(),
      );
      if (_active) {
        _photo = saved;
        _message = 'Company photo saved.';
      }
    },
  );

  Future<void> _chooseArchive({required bool restore}) =>
      _run('Could not open the file picker.', () async {
        _clear();
        final file = await widget.picker.archive(restore: restore);
        if (_active && file != null) {
          _selection = (file: file, restore: restore);
        }
      });

  Future<void> _submit() async {
    final selection = _selection;
    if (selection == null || !_active || _busy) return;
    final password = _password.text;
    _password.clear();
    final matches = password == _confirmation.text;
    _confirmation.clear();
    if (password.isEmpty ||
        !selection.restore && (!matches || password.length < 16)) {
      setState(() {
        _message = selection.restore
            ? 'Enter the password for this archive.'
            : 'Use at least 16 characters and enter the same password twice.';
      });
      return;
    }
    if (!selection.restore) {
      await _run(
        'Backup could not be verified. Choose an unused filename.',
        () async {
          await widget.enrollment.exportBusinessArchive(
            widget.owner,
            selection.file,
            password,
          );
          if (_active) {
            _clear();
            _message = 'Encrypted business backup saved.';
          }
        },
      );
      return;
    }
    await _run(
      'Restore could not be confirmed. Check the archive and its password. '
      'If interrupted, keep the original files and reopen Wired Parts.',
      () => widget.enrollment.restoreBusinessArchive(
        widget.owner,
        selection.file,
        password,
      ),
      restore: true,
    );
  }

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
    final selection = _selection;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (_busy) const LinearProgressIndicator(),
        if (_message != null)
          Semantics(liveRegion: true, child: Text(_message!)),
        if (selection == null) ...[
          if (_photo case final photo?)
            Image.memory(
              photo.bytes,
              key: const Key('company-photo-preview'),
              height: 160,
              fit: BoxFit.contain,
              semanticLabel: 'Company photo',
            ),
          OutlinedButton.icon(
            key: const Key('company-photo-pick'),
            icon: const Icon(Icons.photo_outlined),
            onPressed: _busy ? null : _choosePhoto,
            label: Text(
              _photo == null ? 'Choose company photo' : 'Replace company photo',
            ),
          ),
          const SizedBox(height: 20),
          Text(
            'Business backups',
            style: Theme.of(context).textTheme.titleMedium,
          ),
          const Text(
            'Back up Jobs and the company photo for this shop. '
            'Restore only on this installation. '
            'Keep your authority recovery package separately.',
          ),
          FilledButton(
            key: const Key('business-create'),
            onPressed: _busy ? null : () => _chooseArchive(restore: false),
            child: const Text('Choose backup destination'),
          ),
          OutlinedButton(
            key: const Key('business-open'),
            onPressed: _busy ? null : () => _chooseArchive(restore: true),
            child: const Text('Open backup to restore'),
          ),
        ] else ...[
          Text(
            p.basename(selection.file.path),
            style: Theme.of(context).textTheme.titleMedium,
          ),
          Text(
            selection.restore
                ? 'Restoring pauses edits and sync and signs you out. '
                      'If interrupted, keep the original files and reopen Wired Parts.'
                : 'Use at least 16 characters. Keep the password separately.',
          ),
          _secret('business-password', 'Archive password', _password),
          if (!selection.restore)
            _secret(
              'business-confirm-password',
              'Confirm password',
              _confirmation,
            ),
          FilledButton(
            key: const Key('business-submit'),
            onPressed: _busy ? null : _submit,
            child: Text(
              selection.restore
                  ? 'Confirm restore and sign out'
                  : 'Save encrypted backup',
            ),
          ),
          TextButton(
            key: const Key('business-cancel'),
            onPressed: _busy
                ? null
                : () => setState(() {
                    _clear();
                    _message = null;
                  }),
            child: const Text('Cancel'),
          ),
        ],
        TextButton(
          key: const Key('business-close'),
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
