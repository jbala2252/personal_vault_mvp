import 'dart:convert';
import 'dart:io';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:local_auth/local_auth.dart';

import 'vault_crypto.dart';

/// Device-local convenience unlock. This stores only the random vault data key
/// in the operating system's protected credential store; it never stores the
/// master password and must never be copied to Google Drive or backups.
///
/// Android and Windows authenticate on every enable/unlock attempt. Android
/// allows the system device credential (PIN/pattern/password) as well as
/// enrolled biometrics. Windows delegates to Windows Hello. macOS requires
/// biometric authentication. The vault key is stored only in OS-backed secure
/// storage and is never included in portable backups.
class DeviceUnlock {
  static const _keyName = 'personal_vault.device_wrapped_vault_key.v1';

  final LocalAuthentication _auth = LocalAuthentication();
  // Authentication is performed explicitly through local_auth before any
  // secret is read or written. Use the normal Android Keystore-backed secure
  // storage here to avoid relying on a storage-plugin biometric prompt that
  // may not be invoked consistently across Android versions.
  final FlutterSecureStorage _storage = FlutterSecureStorage(
    aOptions: AndroidOptions(),
  );

  Future<bool> get isSupported async {
    try {
      if (!Platform.isAndroid && !Platform.isWindows && !Platform.isMacOS) {
        return false;
      }
      final supported = await _auth.isDeviceSupported();
      if (!supported) return false;

      // Device-credential fallback (PIN/pattern/password) is permitted on
      // Android and Windows, so do not require a biometric sensor/enrollment.
      if (Platform.isWindows || Platform.isAndroid) return true;

      return await _auth.canCheckBiometrics;
    } catch (_) {
      return false;
    }
  }

  Future<bool> get isEnabled async {
    try {
      return await _storage.containsKey(key: _keyName);
    } catch (_) {
      return false;
    }
  }

  Future<bool> _authenticate(String reason) {
    if (Platform.isWindows || Platform.isAndroid) {
      // Ask the OS to authenticate using biometrics OR the configured device
      // credential. Crucially, this is called on every unlock attempt.
      return _auth.authenticate(
        localizedReason: reason,
        biometricOnly: false,
        persistAcrossBackgrounding: true,
      );
    }
    return _auth.authenticate(
      localizedReason: reason,
      biometricOnly: true,
      persistAcrossBackgrounding: true,
    );
  }

  Future<void> enable(VaultSession session) async {
    if (!await isSupported) {
      throw StateError('Biometric or device authentication is not available.');
    }
    final ok = await _authenticate(
      'Protect Personal Vault on this device',
    );
    if (!ok) throw StateError('Device authentication was cancelled.');
    await _storage.write(
      key: _keyName,
      value: base64UrlEncode(session.vaultKeyBytes),
    );
  }

  Future<List<int>> unlock() async {
    // Never return the stored vault key until the operating system confirms
    // the user's identity for this specific unlock attempt.
    final ok = await _authenticate(
      'Authenticate to unlock Personal Vault',
    );
    if (!ok) throw StateError('Device authentication was cancelled.');
    final encoded = await _storage.read(key: _keyName);
    if (encoded == null) {
      throw StateError('Device unlock has not been enabled.');
    }
    final bytes = base64Url.decode(base64Url.normalize(encoded));
    if (bytes.length != 32) {
      throw const FormatException('Invalid device key data.');
    }
    return bytes;
  }

  Future<void> disable() => _storage.delete(key: _keyName);
}
