import 'dart:convert';
import 'dart:typed_data';

import '../core/crypto_provider.dart';
import '../documents/document_models.dart';
import 'encrypted_backup.dart';
import 'vault_backup_bundle.dart';

/// Portable backup orchestration. The vault envelope contains only the
/// password/recovery-key wrapped vault key; OS/device unlock credentials are
/// deliberately not accepted by this API.
class PortableVaultBackupService {
  PortableVaultBackupService(CryptoProvider crypto)
      : _encrypted = EncryptedBackupService(crypto);

  final EncryptedBackupService _encrypted;

  Future<Uint8List> exportBackup({
    required Map<String, dynamic> vaultEnvelope,
    required Uint8List encryptedDatabaseSnapshot,
    required List<EncryptedDocumentObject> encryptedDocuments,
    required String backupPassphrase,
  }) async {
    final vaultId = vaultEnvelope['vaultId'];
    if (vaultId is! String ||
        !RegExp(r'^[A-Za-z0-9_-]{16,128}$').hasMatch(vaultId)) {
      throw const FormatException('Vault envelope has an invalid identity.');
    }
    _validatePortableEnvelope(vaultEnvelope);
    final bundle = VaultBackupBundle(
      vaultEnvelope: Map<String, dynamic>.from(vaultEnvelope),
      encryptedDatabaseSnapshot: encryptedDatabaseSnapshot,
      documentObjects: encryptedDocuments,
    );
    final bytes = bundle.encode();
    try {
      return await _encrypted.create(
        vaultId: vaultId,
        recoveryPassphrase: backupPassphrase,
        encryptedSnapshot: bytes,
      );
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
  }

  /// Does not require a pre-existing local vault. The returned bundle must be
  /// staged and its SQLCipher database verified after the user unlocks the
  /// included envelope with the master password or recovery key.
  Future<VaultBackupBundle> importBackup({
    required Uint8List backupFile,
    required String backupPassphrase,
    String? expectedVaultId,
  }) async {
    final clear = await _encrypted.restore(
      backupBytes: backupFile,
      expectedVaultId: expectedVaultId,
      recoveryPassphrase: backupPassphrase,
    );
    try {
      final bundle = VaultBackupBundle.decode(clear);
      final envelope = bundle.vaultEnvelope;
      if (envelope == null) {
        throw const FormatException(
          'This backup does not contain a portable vault unlock envelope.',
        );
      }
      _validatePortableEnvelope(envelope);
      if (envelope['vaultId'] != _readVaultIdFromBackup(backupFile)) {
        throw const FormatException('Backup vault identity mismatch.');
      }
      return bundle;
    } finally {
      clear.fillRange(0, clear.length, 0);
    }
  }

  static String _readVaultIdFromBackup(Uint8List bytes) {
    final decoded = jsonDecode(utf8.decode(bytes));
    if (decoded is! Map || decoded['vaultId'] is! String) {
      throw const FormatException('Invalid backup envelope.');
    }
    return decoded['vaultId'] as String;
  }

  static void _validatePortableEnvelope(Map<String, dynamic> envelope) {
    if (envelope['version'] != 2 ||
        envelope['vaultId'] is! String ||
        envelope['kdf'] is! Map ||
        envelope['keyWrap'] is! Map ||
        envelope['recoveryWrap'] is! Map ||
        envelope['payload'] is! Map) {
      throw const FormatException('Invalid portable vault unlock envelope.');
    }
    // Reject fields that could accidentally serialize platform-bound secrets.
    const forbidden = {
      'deviceKey', 'deviceUnlockKey', 'secureStorageKey',
      'biometricKey', 'windowsHelloKey', 'keychainKey',
    };
    if (forbidden.any(envelope.containsKey)) {
      throw const FormatException(
        'Device-bound unlock material must never be exported.',
      );
    }
  }
}
