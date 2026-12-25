import 'package:flutter_test/flutter_test.dart';
import 'package:personal_vault/security/key_rotation.dart';
import 'package:personal_vault/security/recovery_kit.dart';
import 'package:personal_vault/security/trusted_device.dart';

void main() {
  group('trusted device transitions', () {
    final pending = TrustedDevice(
      deviceId: 'synthetic-device-01',
      displayName: 'Test laptop',
      platform: 'windows',
      publicKeyFingerprint: 'synthetic-fingerprint',
      enrolledAt: DateTime.utc(2026),
      status: DeviceStatus.pending,
    );
    test('requires pending state before trust', () {
      expect(pending.trust().status, DeviceStatus.trusted);
      expect(() => pending.trust().trust(), throwsStateError);
    });
    test('revocation is terminal', () {
      final revoked = pending.trust().revoke(DateTime.utc(2026, 1, 2));
      expect(revoked.status, DeviceStatus.revoked);
      expect(() => revoked.trust(), throwsStateError);
    });
  });

  test('recovery kit must be displayed before verification', () {
    final kit = RecoveryKitRecord(
      kitId: 'synthetic-kit',
      formatVersion: 1,
      keyEpoch: 1,
      createdAt: DateTime.utc(2026),
      status: RecoveryKitStatus.draft,
      verificationAttempts: 0,
    );
    expect(() => kit.recordVerification(passed: true), throwsStateError);
    final verified = kit.markDisplayed().recordVerification(passed: true);
    expect(verified.status, RecoveryKitStatus.verified);
    expect(verified.verificationAttempts, 1);
  });

  test('rotation cannot commit until all objects and safety checks pass', () {
    var rotation = KeyRotation(
      rotationId: 'synthetic-rotation',
      fromEpoch: 1,
      toEpoch: 2,
      status: RotationStatus.planned,
      expectedObjects: 2,
      completedObjects: 0,
    );
    rotation = rotation.start().beginRewrapping().recordRewrappedObject();
    expect(rotation.status, RotationStatus.rewrapping);
    expect(
      () => rotation.commit(integrityVerified: true, allDevicesPrepared: true),
      throwsStateError,
    );
    rotation = rotation.recordRewrappedObject();
    expect(rotation.status, RotationStatus.verifying);
    rotation = rotation.commit(
      integrityVerified: true,
      allDevicesPrepared: true,
    );
    expect(rotation.status, RotationStatus.committed);
  });
}
