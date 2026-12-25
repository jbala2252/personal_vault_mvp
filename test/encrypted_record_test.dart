import 'package:flutter_test/flutter_test.dart';
import 'package:personal_vault/domain/encrypted_record.dart';

void main() {
  test('encrypted record round trips without plaintext fields', () {
    final record = EncryptedRecord(
      id: 'synthetic-id-001',
      category: 'credential',
      schemaVersion: 1,
      keyEpoch: 1,
      revisionId: 'revision-001',
      nonce: List<int>.filled(12, 1),
      ciphertext: [10, 20, 30],
      authTag: List<int>.filled(16, 2),
      createdAtUtc: DateTime.utc(2026, 1, 1),
      updatedAtUtc: DateTime.utc(2026, 1, 2),
    );
    final json = record.toJson();
    expect(json, isNot(contains('username')));
    expect(json, isNot(contains('password')));
    final restored = EncryptedRecord.fromJson(json);
    expect(restored.id, record.id);
    expect(restored.ciphertext, record.ciphertext);
  });

  test('rejects malformed nonce and authentication tag', () {
    final json = <String, Object?>{
      'id': 'x',
      'category': 'note',
      'schemaVersion': 1,
      'keyEpoch': 1,
      'revisionId': 'r1',
      'nonce': [1],
      'ciphertext': [],
      'authTag': List<int>.filled(16, 0),
      'createdAtUtc': '2026-01-01T00:00:00Z',
      'updatedAtUtc': '2026-01-01T00:00:00Z',
      'deletedAtUtc': null,
    };
    expect(() => EncryptedRecord.fromJson(json), throwsFormatException);
  });
}
