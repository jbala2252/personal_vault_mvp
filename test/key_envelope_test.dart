import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:personal_vault/crypto/key_envelope.dart';

void main() {
  test('key envelope serializes and validates dimensions', () {
    final envelope = KeyEnvelope(
      formatVersion: 1,
      category: 'credentials',
      keyEpoch: 2,
      nonce: Uint8List.fromList(List<int>.generate(12, (i) => i)),
      wrappedDek: Uint8List.fromList(List<int>.generate(48, (i) => i)),
    );
    final restored = KeyEnvelope.fromJson(envelope.toJson());
    expect(restored.category, 'credentials');
    expect(restored.keyEpoch, 2);
    expect(restored.nonce, envelope.nonce);
    expect(restored.wrappedDek, envelope.wrappedDek);
  });

  test('key envelope rejects unsupported format', () {
    expect(
      () => KeyEnvelope.fromJson({
        'formatVersion': 99,
        'category': 'credentials',
        'keyEpoch': 1,
        'nonce': '',
        'wrappedDek': '',
      }),
      throwsFormatException,
    );
  });
}
