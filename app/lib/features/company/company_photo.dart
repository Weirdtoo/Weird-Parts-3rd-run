part of '../installation/installation_security.dart';

const _companyPhotoKey = 'company_shop_photo_v1';
const _companyPhotoDomain = 'wiredpart.company.shop-photo@1:';
const _maxPhotoJpeg = 4 * 1024 * 1024;
const _maxPhotoText = ((_maxPhotoJpeg + 2) ~/ 3) * 4;

Never _photoRefused() =>
    throw const CompanyBootstrapRefusal('Company photo could not be verified');

/// One photo per company shop. Replacing the image advances the revision
/// without changing the photo's permanent ID or its owner.
final class CompanyPhoto {
  CompanyPhoto._(this.id, this.revision, this.sha256, this._bytes);

  static const maxInputBytes = 10 * 1024 * 1024;
  final String id;
  final int revision;
  final String sha256;
  final Uint8List _bytes;
  Uint8List get bytes => Uint8List.fromList(_bytes);
}

Uint8List _prepareCompanyPhoto(Uint8List bytes) {
  const pixels = 24 * 1000 * 1000;
  final decoder = bytes.first == 0xff
      ? img.JpegDecoder(maxPixels: pixels)
      : img.PngDecoder(maxPixels: pixels);
  final info = decoder.startDecode(bytes);
  if (info == null ||
      info.numFrames != 1 ||
      info.width < 1 ||
      info.height < 1 ||
      info.width * info.height > pixels) {
    throw const FormatException('Choose a still JPEG or PNG up to 24 MP.');
  }
  final jpeg = PartPhotoStore.compress(bytes);
  if (jpeg.isEmpty || jpeg.length > _maxPhotoJpeg) _photoRefused();
  return jpeg;
}

Future<CompanyPhoto> _verifyCompanyPhoto(
  String canonical,
  _InstallationRecord record, {
  required String expectedShop,
  required String expectedUser,
  required String expectedDevice,
}) async {
  final trust = record.companyTrust;
  if (trust == null || canonical.length > _maxPhotoText + 2048) {
    _photoRefused();
  }
  final envelope = _joinObject(jsonDecode(canonical), {
    'body',
    'signature',
    'asset',
  });
  final body = _joinObject(envelope['body'], {
    'v',
    'company',
    'shop',
    'user',
    'device',
    'installation',
    'generation',
    'facts',
    'id',
    'revision',
    'sha256',
  });
  final asset = envelope['asset'];
  if (body['v'] is! int ||
      body['v'] != 1 ||
      body['company'] != trust.companyId.value ||
      body['shop'] != expectedShop ||
      body['user'] != expectedUser ||
      body['device'] != expectedDevice ||
      body['installation'] != record.identity.id.value ||
      body['generation'] != record.identity.generation.value ||
      body['facts'] != trust.factsCommitment ||
      asset is! String ||
      asset.isEmpty ||
      asset.length > _maxPhotoText ||
      _securityCanonical(envelope) != canonical) {
    _photoRefused();
  }
  final id = _joinId(body, 'id');
  _joinVersion(body['revision']);
  _joinHash(body['sha256']);
  _userBase64(envelope['signature'], 64);
  await _joinVerify(
    body,
    envelope['signature'],
    base64Encode(record.identity.publicKey),
    _companyPhotoDomain,
  );
  final bytes = base64Decode(asset);
  if (bytes.length > _maxPhotoJpeg ||
      base64Encode(bytes) != asset ||
      hashes.sha256.convert(bytes).toString() != body['sha256']) {
    _photoRefused();
  }
  const edge = PartPhotoStore.maxEdge;
  final image = img.JpegDecoder(maxPixels: edge * edge).decode(bytes);
  if (image == null || image.width > edge || image.height > edge) {
    _photoRefused();
  }
  return CompanyPhoto._(
    id,
    body['revision'] as int,
    body['sha256'] as String,
    bytes,
  );
}

extension CompanyPhotos on CompanyEnrollment {
  Future<CompanyPhoto?> companyPhoto(OwnerSession owner) =>
      _businessWriter(this, owner, () => _readPhoto(owner));

  Future<CompanyPhoto?> _readPhoto(
    OwnerSession owner, {
    String? expected,
  }) async {
    final value = await db.settingsDao.getSetting(_companyPhotoKey);
    if (expected != null && value != expected) _photoRefused();
    if (value == null) return null;
    return _verifyCompanyPhoto(
      value,
      installation._record!,
      expectedShop: owner.identity.shopId,
      expectedUser: owner.identity.userId,
      expectedDevice: owner.identity.deviceId,
    );
  }

  Future<CompanyPhoto> saveCompanyPhoto(
    OwnerSession owner,
    Uint8List bytes,
  ) async {
    if (bytes.isEmpty || bytes.length > CompanyPhoto.maxInputBytes) {
      throw const FormatException('Choose a photo up to 10 MiB.');
    }
    // Decode outside the writer, then recheck the exact session on entry.
    if (!identical(owner, currentSession) || !owner.identity.isAuthorityOwner) {
      _photoRefused();
    }
    final jpeg = await compute(_prepareCompanyPhoto, Uint8List.fromList(bytes));
    return _businessWriter(this, owner, () async {
      final previous = await _readPhoto(owner);
      final record = installation._record!;
      final signed = await _signJoin(installation, {
        'v': 1,
        'company': owner.identity.companyId,
        'shop': owner.identity.shopId,
        'user': owner.identity.userId,
        'device': owner.identity.deviceId,
        'installation': record.identity.id.value,
        'generation': record.identity.generation.value,
        'facts': record.companyTrust!.factsCommitment,
        'id': previous?.id ?? const Uuid().v4(),
        'revision': (previous?.revision ?? 0) + 1,
        'sha256': hashes.sha256.convert(jpeg).toString(),
      }, _companyPhotoDomain);
      // Store the JPEG and its signed metadata in a single atomic row.
      final value = _securityCanonical({
        ...signed,
        'asset': base64Encode(jpeg),
      });
      if (!identical(owner, currentSession)) _photoRefused();
      await db.settingsDao.setSetting(_companyPhotoKey, value);
      return (await _readPhoto(owner, expected: value))!;
    });
  }
}
