part of '../installation/installation_security.dart';

// Individual signatures authenticate the rows that remain. The protected
// commitment also detects a missing report, reservation or competing decision.
// It belongs to the enrollment, never to a business archive or a remote peer.
const _reviewHeadKey = 'company.job.review.head.v1';
const _reviewDomain = 'wiredpart.job.review.history@1';

final class _ReviewHistory {
  _ReviewHistory._(this.enrollment, this.custody, this.entries);

  final CompanyEnrollment enrollment;
  final _CompanyCustody custody;
  final Map<String, String> entries;
  bool _changed = false;

  // One reservation and report per late arrival, one planned inclusion per
  // admitted Job and at most three decisions per admitted or reported Job.
  static const _maxEntries = 9 * kCompanyJobListLimit;

  String? get _commitment => entries.isEmpty
      ? null
      : _joinDigest([
          _reviewDomain,
          custody.company,
          custody.shop,
          custody.device,
          custody.grant,
          custody.installation,
          custody.generation,
          custody.storeGeneration,
          entries.length,
          entries,
        ]);

  static String _hash(String value) =>
      hashes.sha256.convert(utf8.encode(value)).toString();

  // Never materialize an unbounded or non-text setting as a commitment.
  static Future<String?> _sqlHead(AppDatabase db) async {
    final row = await db
        .customSelect(
          "SELECT CASE WHEN typeof(value) = 'text' AND length(CAST(value AS BLOB)) = 64 "
          "THEN value ELSE '' END AS head FROM app_settings WHERE key = ?",
          variables: [const Variable(_reviewHeadKey)],
        )
        .getSingleOrNull();
    if (row == null) return null;
    final value = row.read<String>('head');
    _joinHash(value);
    return value;
  }

  // Page inside the caller's writer. Keep digests, not full operation bodies.
  static Future<Map<String, String>> _read(AppDatabase db) async {
    final entries = <String, String>{};
    // Reject a malformed local snapshot before asking Drift to copy its values.
    const selector = "key GLOB 'company.job.review.*' AND key <> ?";
    const maximum = 2 * HeldIncomingCreateJob.maximumBytes + 256;
    final size = await db
        .customSelect(
          'SELECT count(*) AS n, max(length(CAST(key AS BLOB))) AS k, '
          'max(length(CAST(value AS BLOB))) AS v, '
          'sum(length(CAST(value AS BLOB))) AS total '
          'FROM app_settings WHERE $selector',
          variables: [const Variable(_reviewHeadKey)],
        )
        .getSingle();
    final count = size.read<int>('n');
    if (count == 0) return entries;
    if (count > _maxEntries ||
        size.read<int>('k') > 192 ||
        size.read<int>('v') > maximum ||
        size.read<int>('total') > kCompanyJobListLimit * (maximum + 8 * 4096)) {
      _invalidReview('Job review history exceeds capacity');
    }
    var cursor = '';
    while (true) {
      final page = await db
          .customSelect(
            'SELECT key, CAST(value AS BLOB) AS bytes FROM app_settings '
            'WHERE $selector AND key > ? ORDER BY key LIMIT 32',
            variables: [const Variable(_reviewHeadKey), Variable(cursor)],
          )
          .get();
      for (final row in page) {
        final key = row.read<String>('key');
        if (key.compareTo(cursor) <= 0 || entries.length >= count) {
          _invalidReview('Job review index differs');
        }
        entries[key] = hashes.sha256
            .convert(row.read<Uint8List>('bytes'))
            .toString();
        cursor = key;
      }
      if (page.length < 32) break;
    }
    if (entries.length != count) _invalidReview('Incomplete Job review index');
    return entries;
  }

  static Future<_ReviewHistory> open(CompanyEnrollment enrollment) async {
    final db = enrollment.db;
    if (!db.hasCallerTransaction) _invalidReview('Expected Job review writer');
    final custody = await enrollment._readCustody();
    final identity = enrollment.installation.identity;
    if (custody == null ||
        custody.status != 'active' ||
        identity == null ||
        custody.installation != identity.id.value ||
        custody.generation != identity.generation.value) {
      _invalidReview('Job review enrollment differs');
    }
    final history = _ReviewHistory._(enrollment, custody, await _read(db));
    final expected = custody.values['jobReview'];
    if (expected != await _sqlHead(db) || expected != history._commitment) {
      _invalidReview('Job review history is incomplete');
    }
    return history;
  }

  Future<void> insert(String key, String value) async {
    if (entries.length >= _maxEntries || entries.containsKey(key)) {
      _invalidReview('Job review entry conflicts or exceeds capacity');
    }
    final db = enrollment.db;
    await db
        .into(db.appSettings)
        .insert(AppSettingsCompanion.insert(key: key, value: value));
    entries[key] = _hash(value);
    _changed = true;
  }

  // Last operation in the writer. A lost reply is success only for the exact
  // revision and bytes we wrote. A later SQL commit failure leaves a mismatch
  // that must stay held, never an invitation to trust a shorter history.
  Future<void> seal(Future<void> Function() authorize) async {
    if (!_changed) return;
    final db = enrollment.db;
    final head = _commitment!;
    final next = custody.change({'jobReview': head});
    final bytes = next.encode();
    if (!next.isMember) {
      // Leave room for the largest existing issuer enrollment reservation.
      final hash = '0' * 64;
      next.change({
        'v': 3,
        'enrollment': {
          'sequence': 128,
          'head': hash,
          'ledger': hash,
          'pending': {
            'request': next.intent,
            'certificate': hash,
            'before': hash,
            'after': hash,
            'priorSequence': 128,
            'priorHead': hash,
            'priorLedger': hash,
          },
        },
      }).encode();
    }
    await db.settingsDao.setSetting(_reviewHeadKey, head);
    if (await _sqlHead(db) != head || !mapEquals(entries, await _read(db))) {
      _invalidReview('Could not verify Job review publication');
    }
    final revision = const Uuid().v4();
    final store = enrollment.installation.store;
    await authorize();
    try {
      await store.compareAndSwapState(
        enrollment._namespace,
        expectedRevision: custody.revision,
        nextRevision: revision,
        bytes: bytes,
      );
    } catch (_) {
      final current = await store.readState(enrollment._namespace);
      if (current?.revision != revision || !listEquals(bytes, current?.bytes)) {
        rethrow;
      }
    }
  }

  Future<void> verifyCommitted() => enrollment.db.transaction(() async {
    // A deferred transaction alone does not exclude a second connection
    // between the protected read and the first SQL read.
    await enrollment._reviewWriter();
    final current = await open(enrollment);
    if (!mapEquals(current.entries, entries)) {
      _invalidReview('Job review changed before confirmation');
    }
  });
}
