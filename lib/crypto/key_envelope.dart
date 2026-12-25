import 'dart:convert';
import 'dart:typed_data';

import '../core/crypto_provider.dart';

/// Versioned wrapped-DEK representation. Category and epoch are authenticated
/// as AAD and are not secret metadata.
class KeyEnvelope {
  const KeyEnvelope({
    required this.formatVersion,
    required this.category,
    required this.keyEpoch,
    required this.nonce,
    required this.wrappedDek,
  });

  final int formatVersion;
  final String category;
  final int keyEpoch;
  final Uint8List nonce;
  final Uint8List wrappedDek;

  Map<String, Object> toJson() => {
    'formatVersion': formatVersion,
    'category': category,
    'keyEpoch': keyEpoch,
    'nonce': base64Encode(nonce),
    'wrappedDek': base64Encode(wrappedDek),
  };

  factory KeyEnvelope.fromJson(Map<String, Object?> json) {
    final version = json['formatVersion'];
    final category = json['category'];
    final epoch = json['keyEpoch'];
    final nonce = json['nonce'];
    final wrapped = json['wrappedDek'];
    if (version is! int ||
        version != 1 ||
        category is! String ||
        category.isEmpty ||
        epoch is! int ||
        epoch < 1 ||
        nonce is! String ||
        wrapped is! String) {
      throw const FormatException('Invalid key envelope metadata.');
    }
    try {
      final nonceBytes = base64Decode(nonce);
      final wrappedBytes = base64Decode(wrapped);
      if (nonceBytes.length != 12 || wrappedBytes.length != 48) {
        throw const FormatException('Invalid key envelope dimensions.');
      }
      return KeyEnvelope(
        formatVersion: version,
        category: category,
        keyEpoch: epoch,
        nonce: nonceBytes,
        wrappedDek: wrappedBytes,
      );
    } on FormatException {
      rethrow;
    } catch (_) {
      throw const FormatException('Invalid key envelope encoding.');
    }
  }
}

/// Creates a fresh random DEK per object and wraps it with the category key.
class KeyEnvelopeService {
  KeyEnvelopeService(this._crypto);
  final CryptoProvider _crypto;

  Future<(Uint8List dek, KeyEnvelope envelope)> create({
    required Uint8List categoryKey,
    required String category,
    required int keyEpoch,
  }) async {
    if (category.isEmpty || keyEpoch < 1 || categoryKey.length != 32) {
      throw ArgumentError('Invalid category-key envelope inputs.');
    }
    final dek = await _crypto.generateDek();
    final nonce = await _crypto.randomBytes(12);
    final wrapped = await _crypto.wrapKey(
      kek: categoryKey,
      nonce: nonce,
      aad: _aad(category, keyEpoch),
      dek: dek,
    );
    return (
      dek,
      KeyEnvelope(
        formatVersion: 1,
        category: category,
        keyEpoch: keyEpoch,
        nonce: nonce,
        wrappedDek: wrapped,
      ),
    );
  }

  Future<Uint8List> unwrap({
    required Uint8List categoryKey,
    required KeyEnvelope envelope,
  }) {
    if (envelope.formatVersion != 1 || categoryKey.length != 32) {
      throw ArgumentError('Unsupported envelope or invalid category key.');
    }
    return _crypto.unwrapKey(
      kek: categoryKey,
      nonce: envelope.nonce,
      aad: _aad(envelope.category, envelope.keyEpoch),
      wrappedDek: envelope.wrappedDek,
    );
  }

  Uint8List _aad(String category, int epoch) => Uint8List.fromList(
    utf8.encode('pvault:key-envelope:v1:$category:$epoch'),
  );
}
