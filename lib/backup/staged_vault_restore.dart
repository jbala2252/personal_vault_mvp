import 'dart:io';
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import '../documents/document_models.dart';
import 'vault_backup_bundle.dart';

/// Validates and writes a decrypted bundle into a fresh staging directory.
/// It never touches the active vault. The application must provide an
/// integrity verifier and an explicit activation implementation.
class StagedVaultRestoreService {
  StagedVaultRestoreService({required Directory stagingParent})
      : _stagingParent = stagingParent;

  final Directory _stagingParent;

  Future<StagedVaultRestore> stage({
    required Uint8List decryptedBundleBytes,
    required Future<void> Function(File databaseSnapshot) verifyDatabase,
  }) async {
    final bundle = VaultBackupBundle.decode(decryptedBundleBytes);
    await _stagingParent.create(recursive: true);
    final suffix = List<int>.generate(16, (_) => Random.secure().nextInt(256))
        .map((b) => b.toRadixString(16).padLeft(2, '0')).join();
    final staging = Directory('${_stagingParent.path}${Platform.pathSeparator}restore-$suffix');
    await staging.create();
    try {
      final envelope = bundle.vaultEnvelope;
      if (envelope == null) {
        throw const FormatException('Portable backup is missing its unlock envelope.');
      }
      final envelopeFile = File('${staging.path}${Platform.pathSeparator}personal-vault.pvault');
      await envelopeFile.writeAsString(jsonEncode(envelope), flush: true);
      final db = File('${staging.path}${Platform.pathSeparator}vault.db.enc');
      await db.writeAsBytes(bundle.encryptedDatabaseSnapshot, flush: true);
      final docs = Directory('${staging.path}${Platform.pathSeparator}documents');
      final objectsDirectory = Directory('${docs.path}${Platform.pathSeparator}objects');
      await objectsDirectory.create(recursive: true);
      for (final object in bundle.documentObjects) {
        final bytes = _encodeObject(object);
        final file = File('${objectsDirectory.path}${Platform.pathSeparator}${object.objectId}.pvo');
        await file.writeAsBytes(bytes, flush: true);
        bytes.fillRange(0, bytes.length, 0);
      }
      await verifyDatabase(db);
      return StagedVaultRestore._(staging, envelopeFile, db, docs, bundle.documentObjects.length);
    } catch (_) {
      await _deleteTreeBestEffort(staging);
      rethrow;
    }
  }

  static Uint8List _encodeObject(EncryptedDocumentObject object) {
    final header = ByteData(15);
    header.setUint8(0, 0x50); header.setUint8(1, 0x56);
    header.setUint8(2, 0x4f); header.setUint8(3, 0x42);
    header.setUint8(4, 1);
    header.setUint32(5, object.keyEpoch, Endian.big);
    final cipher = object.ciphertext;
    final nonce = object.nonce;
    final tag = object.authTag;
    header.setUint32(9, cipher.length, Endian.big);
    header.setUint8(13, nonce.length); header.setUint8(14, tag.length);
    return Uint8List.fromList([...header.buffer.asUint8List(), ...nonce, ...tag, ...cipher]);
  }

  static Future<void> _deleteTreeBestEffort(Directory directory) async {
    try { if (await directory.exists()) await directory.delete(recursive: true); } catch (_) {}
  }
}

class StagedVaultRestore {
  StagedVaultRestore._(this.directory, this.envelopeFile, this.databaseSnapshot, this.documentDirectory, this.documentCount);
  final Directory directory;
  final File envelopeFile;
  final File databaseSnapshot;
  final Directory documentDirectory;
  final int documentCount;

  /// Call only after user confirmation and successful app-specific validation.
  /// The callback should atomically swap the whole vault root, not individual files.
  Future<void> activate(Future<void> Function(Directory stagedVault) atomicActivator) async {
    await atomicActivator(directory);
  }

  /// Atomically installs the staged vault directory. Existing data is first
  /// renamed to a rollback directory; if activation fails it is restored.
  /// The active and staging directories must reside on the same filesystem.
  Future<void> activateWithRollback({
    required Directory activeVaultDirectory,
    required Future<void> Function(Directory installedVault) verifyInstalled,
  }) async {
    final parent = activeVaultDirectory.parent;
    await parent.create(recursive: true);
    final rollback = Directory('${activeVaultDirectory.path}.rollback');
    if (await rollback.exists()) {
      throw StateError('A previous restore rollback is still present.');
    }
    var movedCurrent = false;
    var installed = false;
    try {
      if (await activeVaultDirectory.exists()) {
        await activeVaultDirectory.rename(rollback.path);
        movedCurrent = true;
      }
      await directory.rename(activeVaultDirectory.path);
      installed = true;
      await verifyInstalled(activeVaultDirectory);
      if (movedCurrent && await rollback.exists()) {
        await rollback.delete(recursive: true);
      }
    } catch (_) {
      if (installed && await activeVaultDirectory.exists()) {
        await activeVaultDirectory.rename(directory.path);
      }
      if (movedCurrent && await rollback.exists()) {
        if (await activeVaultDirectory.exists()) {
          await activeVaultDirectory.delete(recursive: true);
        }
        await rollback.rename(activeVaultDirectory.path);
      }
      rethrow;
    }
  }

  Future<void> discard() async {
    if (await directory.exists()) await directory.delete(recursive: true);
  }
}
