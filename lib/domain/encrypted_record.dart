/// Persistable encrypted object metadata. Plaintext fields (title, filename,
/// username, tags and payload) must remain inside [ciphertext].
///
/// This type is a wire/storage model, not an encryption implementation.
class EncryptedRecord {
  const EncryptedRecord({
    required this.id,
    required this.category,
    required this.schemaVersion,
    required this.keyEpoch,
    required this.revisionId,
    required this.nonce,
    required this.ciphertext,
    required this.authTag,
    required this.createdAtUtc,
    required this.updatedAtUtc,
    this.deletedAtUtc,
  });

  final String id;
  final String category;
  final int schemaVersion;
  final int keyEpoch;
  final String revisionId;
  final List<int> nonce;
  final List<int> ciphertext;
  final List<int> authTag;
  final DateTime createdAtUtc;
  final DateTime updatedAtUtc;
  final DateTime? deletedAtUtc;

  Map<String, Object?> toJson() => {
    'id': id,
    'category': category,
    'schemaVersion': schemaVersion,
    'keyEpoch': keyEpoch,
    'revisionId': revisionId,
    'nonce': nonce,
    'ciphertext': ciphertext,
    'authTag': authTag,
    'createdAtUtc': createdAtUtc.toUtc().toIso8601String(),
    'updatedAtUtc': updatedAtUtc.toUtc().toIso8601String(),
    'deletedAtUtc': deletedAtUtc?.toUtc().toIso8601String(),
  };

  factory EncryptedRecord.fromJson(Map<String, Object?> json) {
    List<int> bytes(String key) {
      final value = json[key];
      if (value is! List || value.any((e) => e is! int || e < 0 || e > 255)) {
        throw FormatException('Invalid encrypted record field: $key');
      }
      return List<int>.unmodifiable(value.cast<int>());
    }

    final id = json['id'];
    final category = json['category'];
    final schemaVersion = json['schemaVersion'];
    final keyEpoch = json['keyEpoch'];
    final revisionId = json['revisionId'];
    if (id is! String ||
        id.isEmpty ||
        category is! String ||
        category.isEmpty ||
        schemaVersion is! int ||
        schemaVersion < 1 ||
        keyEpoch is! int ||
        keyEpoch < 1 ||
        revisionId is! String ||
        revisionId.isEmpty) {
      throw const FormatException('Invalid encrypted record metadata.');
    }
    final nonce = bytes('nonce');
    final ciphertext = bytes('ciphertext');
    final tag = bytes('authTag');
    if (nonce.length != 12 ||
        tag.length != 16 ||
        ciphertext.length > 64 * 1024 * 1024) {
      throw const FormatException('Invalid encrypted record dimensions.');
    }
    DateTime date(String key) {
      final value = json[key];
      if (value is! String) throw FormatException('Invalid timestamp: $key');
      return DateTime.parse(value).toUtc();
    }

    final deleted = json['deletedAtUtc'];
    if (deleted != null && deleted is! String) {
      throw const FormatException('Invalid deletion timestamp.');
    }
    return EncryptedRecord(
      id: id,
      category: category,
      schemaVersion: schemaVersion,
      keyEpoch: keyEpoch,
      revisionId: revisionId,
      nonce: nonce,
      ciphertext: ciphertext,
      authTag: tag,
      createdAtUtc: date('createdAtUtc'),
      updatedAtUtc: date('updatedAtUtc'),
      deletedAtUtc: deleted == null
          ? null
          : DateTime.parse(deleted as String).toUtc(),
    );
  }
}
