import 'dart:convert';
import 'dart:typed_data';

import '../documents/document_models.dart';

/// A complete ciphertext-only vault payload. The database and document objects
/// are already encrypted independently; the outer backup envelope adds a
/// separate recovery-passphrase encryption layer.
class VaultBackupBundle {
  VaultBackupBundle({
    required this.encryptedDatabaseSnapshot,
    required List<EncryptedDocumentObject> documentObjects,
    this.vaultEnvelope,
  }) : documentObjects = List.unmodifiable(documentObjects) {
    validate();
  }

  static const int formatVersion = 2;
  static const int maxDatabaseBytes = 128 * 1024 * 1024;
  static const int maxDocumentCount = 10000;
  static const int maxDocumentObjectBytes = 100 * 1024 * 1024;
  static const int maxTotalBytes = 90 * 1024 * 1024;

  /// Password/recovery-key wrapped vault envelope. Device-bound credentials are excluded.
  final Map<String, dynamic>? vaultEnvelope;
  final Uint8List encryptedDatabaseSnapshot;
  final List<EncryptedDocumentObject> documentObjects;

  int get totalPayloadBytes => encryptedDatabaseSnapshot.length +
      documentObjects.fold<int>(0, (n, o) => n + o.ciphertext.length);

  void validate() {
    if (encryptedDatabaseSnapshot.isEmpty ||
        encryptedDatabaseSnapshot.length > maxDatabaseBytes ||
        documentObjects.length > maxDocumentCount) {
      throw const FormatException('Invalid vault backup bundle dimensions.');
    }
    final ids = <String>{};
    for (final object in documentObjects) {
      if (!RegExp(r'^[A-Za-z0-9_-]{16,128}$').hasMatch(object.objectId) ||
          !ids.add(object.objectId) ||
          object.keyEpoch < 1 ||
          object.nonce.length != 12 ||
          object.authTag.length != 16 ||
          object.ciphertext.isEmpty ||
          object.ciphertext.length > maxDocumentObjectBytes) {
        throw const FormatException('Invalid or duplicate document object.');
      }
    }
    if (totalPayloadBytes > maxTotalBytes) {
      throw const FormatException('Vault backup bundle exceeds 90 MiB.');
    }
  }

  Uint8List encode() {
    validate();
    final value = <String, Object?>{
      'magic': 'PDV-BUNDLE',
      'version': formatVersion,
      if (vaultEnvelope != null) 'vaultEnvelope': vaultEnvelope,
      'database': base64Encode(encryptedDatabaseSnapshot),
      'documents': documentObjects.map((o) => <String, Object>{
        'id': o.objectId,
        'epoch': o.keyEpoch,
        'nonce': base64Encode(o.nonce),
        'tag': base64Encode(o.authTag),
        'ciphertext': base64Encode(o.ciphertext),
      }).toList(growable: false),
    };
    return Uint8List.fromList(utf8.encode(jsonEncode(value)));
  }

  static VaultBackupBundle decode(Uint8List bytes) {
    if (bytes.isEmpty || bytes.length > maxTotalBytes * 2) {
      throw const FormatException('Invalid vault bundle size.');
    }
    final Object? decoded;
    try {
      decoded = jsonDecode(utf8.decode(bytes));
    } on FormatException {
      throw const FormatException('Vault bundle is not valid UTF-8 JSON.');
    }
    if (decoded is! Map<String, dynamic> ||
        decoded['magic'] != 'PDV-BUNDLE' ||
        decoded['version'] != formatVersion ||
        decoded['database'] is! String ||
        (decoded['vaultEnvelope'] != null && decoded['vaultEnvelope'] is! Map) ||
        decoded['documents'] is! List) {
      throw const FormatException('Unsupported vault backup bundle.');
    }
    Uint8List readBytes(Object? value, String field) {
      if (value is! String) throw FormatException('Invalid $field.');
      try {
        return Uint8List.fromList(base64Decode(value));
      } on FormatException {
        throw FormatException('Invalid base64 in $field.');
      }
    }
    final documents = <EncryptedDocumentObject>[];
    for (final entry in decoded['documents'] as List) {
      if (entry is! Map<String, dynamic> ||
          entry['id'] is! String ||
          entry['epoch'] is! int) {
        throw const FormatException('Invalid document object entry.');
      }
      documents.add(EncryptedDocumentObject(
        objectId: entry['id'] as String,
        keyEpoch: entry['epoch'] as int,
        nonce: readBytes(entry['nonce'], 'nonce'),
        authTag: readBytes(entry['tag'], 'authentication tag'),
        ciphertext: readBytes(entry['ciphertext'], 'ciphertext'),
      ));
    }
    return VaultBackupBundle(
      encryptedDatabaseSnapshot: readBytes(decoded['database'], 'database'),
      documentObjects: documents,
      vaultEnvelope: decoded['vaultEnvelope'] == null
          ? null : Map<String, dynamic>.from(decoded['vaultEnvelope'] as Map),
    );
  }
}
