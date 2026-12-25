import 'dart:io';
import 'dart:typed_data';

import '../storage/sqlcipher_vault_database.dart';
import 'encrypted_backup.dart';

/// Bridges the Phase 6 passphrase-protected envelope to a real SQLCipher
/// database snapshot. Restore requires the database connection to be closed.
class VaultDatabaseBackup {
  VaultDatabaseBackup({required this.database, required this.backupService});

  final SqlCipherVaultDatabase database;
  final EncryptedBackupService backupService;

  Future<Uint8List> createBackup({
    required String vaultId,
    required String recoveryPassphrase,
  }) async {
    final encryptedDatabaseSnapshot = await database.exportEncryptedSnapshot();
    try {
      return await backupService.create(
        vaultId: vaultId,
        recoveryPassphrase: recoveryPassphrase,
        encryptedSnapshot: encryptedDatabaseSnapshot,
      );
    } finally {
      encryptedDatabaseSnapshot.fillRange(
        0,
        encryptedDatabaseSnapshot.length,
        0,
      );
    }
  }

  Future<void> restoreBackup({
    required Uint8List backupFileBytes,
    required String expectedVaultId,
    required String recoveryPassphrase,
    required List<int> databaseKey,
  }) async {
    if (database.isOpen) {
      throw StateError(
        'Close and purge the vault database before restoring a backup.',
      );
    }
    final encryptedDatabaseSnapshot = await backupService.restore(
      backupBytes: backupFileBytes,
      expectedVaultId: expectedVaultId,
      recoveryPassphrase: recoveryPassphrase,
    );
    try {
      await SqlCipherVaultDatabase.restoreEncryptedSnapshot(
        databaseFile: database.databaseFile,
        databaseKey: databaseKey,
        snapshot: encryptedDatabaseSnapshot,
      );
    } finally {
      encryptedDatabaseSnapshot.fillRange(
        0,
        encryptedDatabaseSnapshot.length,
        0,
      );
    }
  }

  /// Writes the already encrypted backup envelope to a user-selected file.
  /// The caller owns the file picker and must not choose a cloud/plaintext temp path.
  Future<void> writeBackupFile({
    required File destination,
    required Uint8List backupBytes,
  }) async {
    await destination.parent.create(recursive: true);
    await destination.writeAsBytes(backupBytes, flush: true);
  }
}
