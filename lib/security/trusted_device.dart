/// Trusted-device domain model. This is protocol/state-machine groundwork;
/// cryptographic identity creation and OS key storage must be supplied by
/// reviewed native adapters before enrollment is enabled in production.
enum DeviceStatus { pending, trusted, revoked }

class TrustedDevice {
  const TrustedDevice({
    required this.deviceId,
    required this.displayName,
    required this.platform,
    required this.publicKeyFingerprint,
    required this.enrolledAt,
    required this.status,
    this.revokedAt,
  });

  final String deviceId;
  final String displayName;
  final String platform;
  final String publicKeyFingerprint;
  final DateTime enrolledAt;
  final DeviceStatus status;
  final DateTime? revokedAt;

  TrustedDevice trust() {
    if (status != DeviceStatus.pending) {
      throw StateError('Only pending devices can be trusted.');
    }
    return _copy(status: DeviceStatus.trusted);
  }

  TrustedDevice revoke(DateTime at) {
    if (status == DeviceStatus.revoked) return this;
    return _copy(status: DeviceStatus.revoked, revokedAt: at);
  }

  TrustedDevice _copy({DeviceStatus? status, DateTime? revokedAt}) =>
      TrustedDevice(
        deviceId: deviceId,
        displayName: displayName,
        platform: platform,
        publicKeyFingerprint: publicKeyFingerprint,
        enrolledAt: enrolledAt,
        status: status ?? this.status,
        revokedAt: revokedAt ?? this.revokedAt,
      );
}

abstract interface class TrustedDeviceRepository {
  Future<void> save(TrustedDevice device);
  Future<TrustedDevice?> find(String deviceId);
  Future<List<TrustedDevice>> list();
}

/// Enforces explicit approval and prevents a revoked device from being
/// re-trusted. Persistence and cryptographic challenge verification are
/// deliberately injected rather than faked here.
class TrustedDeviceService {
  TrustedDeviceService(this._repository);
  final TrustedDeviceRepository _repository;

  Future<void> registerPending(TrustedDevice device) async {
    if (device.status != DeviceStatus.pending ||
        device.deviceId.isEmpty ||
        device.publicKeyFingerprint.isEmpty) {
      throw ArgumentError(
        'A pending device with a public-key fingerprint is required.',
      );
    }
    if (await _repository.find(device.deviceId) != null) {
      throw StateError('Device identifier already exists.');
    }
    await _repository.save(device);
  }

  Future<TrustedDevice> approve(String deviceId) async {
    final device = await _required(deviceId);
    final trusted = device.trust();
    await _repository.save(trusted);
    return trusted;
  }

  Future<TrustedDevice> revoke(String deviceId, DateTime at) async {
    final device = await _required(deviceId);
    final revoked = device.revoke(at);
    await _repository.save(revoked);
    return revoked;
  }

  Future<TrustedDevice> _required(String id) async =>
      await _repository.find(id) ?? (throw StateError('Unknown device.'));
}
