import 'dart:convert';
import 'dart:io';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:local_auth/local_auth.dart';

import 'vault_crypto.dart';

/// Device-local convenience unlock. This stores only the random vault data key
/// in the operating system's protected credential store; it never stores the
/// master password and must never be copied to Google Drive or backups.
///
/// Android uses biometric-protected secure storage. macOS and Windows perform
/// native local authentication before reading their OS-protected secret store.
class DeviceUnlock {
  static const _keyName = 'personal_vault.device_wrapped_vault_key.v1';

  final LocalAuthentication _auth = LocalAuthentication();
  final FlutterSecureStorage _storage = FlutterSecureStorage(
    aOptions: AndroidOptions.biometric(
      enforceBiometrics: true,
      biometricPromptTitle: 'Unlock Personal Vault',
    ),
  );

  Future<bool> get isSupported async {
    try {
      if (!Platform.isAndroid && !Platform.isWindows && !Platform.isMacOS) {
        return false;
      }
      final supported = await _auth.isDeviceSupported();
      final biometrics = await _auth.canCheckBiometrics;
      return supported && biometrics;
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

  Future<void> enable(VaultSession session) async {
    if (!await isSupported) {
      throw StateError('Biometric or device authentication is not available.');
    }
    if (!Platform.isAndroid) {
      final ok = await _auth.authenticate(
        localizedReason: 'Protect Personal Vault on this device',
        biometricOnly: true,
        persistAcrossBackgrounding: true,
      );
      if (!ok) throw StateError('Device authentication was cancelled.');
    }
    await _storage.write(
      key: _keyName,
      value: base64UrlEncode(session.vaultKeyBytes),
    );
  }

  Future<List<int>> unlock() async {
    if (!Platform.isAndroid) {
      final ok = await _auth.authenticate(
        localizedReason: 'Authenticate to unlock Personal Vault',
        biometricOnly: true,
        persistAcrossBackgrounding: true,
      );
      if (!ok) throw StateError('Device authentication was cancelled.');
    }
    final encoded = await _storage.read(key: _keyName);
    if (encoded == null) throw StateError('Device unlock has not been enabled.');
    final bytes = base64Url.decode(base64Url.normalize(encoded));
    if (bytes.length != 32) throw const FormatException('Invalid device key data.');
    return bytes;
  }

  Future<void> disable() => _storage.delete(key: _keyName);
}
