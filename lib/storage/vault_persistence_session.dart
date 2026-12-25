import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:uuid/uuid.dart';

import '../core/crypto_provider.dart';

import '../domain/encrypted_record.dart';
import '../vault_crypto.dart';
import '../security/vault_database_key_deriver.dart';
import 'isolated_sqlcipher_vault_database.dart';

/// Application-facing encrypted entry persistence. The SQLCipher connection
/// remains on its worker isolate; plaintext is only materialized in the UI
/// process for the duration of an unlocked session.
class VaultPersistenceSession {
  VaultPersistenceSession._(this._database, this._vaultRootKey, this._crypto);

  final IsolatedSqlCipherVaultDatabase _database;
  final Uint8List _vaultRootKey;
  final CryptoProvider _crypto;
  bool _closed = false;

  static Future<VaultPersistenceSession> open({
    required File databaseFile,
    required VaultSession session,
    required CryptoProvider cryptoProvider,
  }) async {
    if (!await cryptoProvider.isNativeCoreAvailable ||
        await cryptoProvider.abiVersion != 2) {
      throw StateError(
        'Rust crypto core ABI v2 is required for encrypted record persistence.',
      );
    }
    final key = await VaultDatabaseKeyDeriver().derive(session.vaultKeyBytes);
    final database = IsolatedSqlCipherVaultDatabase(databaseFile: databaseFile);
    try {
      await database.open(databaseKey: key);
      return VaultPersistenceSession._(
        database,
        Uint8List.fromList(session.vaultKeyBytes),
        cryptoProvider,
      );
    } catch (_) {
      key.fillRange(0, key.length, 0);
      await database.closeAndPurge();
      rethrow;
    } finally {
      key.fillRange(0, key.length, 0);
    }
  }

  Future<List<Map<String, dynamic>>> loadEntries() async {
    _ensureOpen();
    final records = await _database.listRecords();
    final entries = <Map<String, dynamic>>[];
    for (final record in records) {
      entries.add(await _decryptRecord(record));
    }
    return entries;
  }

  Future<void> migrateLegacyEntries(List<dynamic> legacyEntries) async {
    _ensureOpen();
    if (legacyEntries.isEmpty) return;
    // Resume safely after an interrupted migration: already committed IDs are
    // skipped, while remaining legacy records continue to be imported.
    for (final raw in legacyEntries) {
      if (raw is! Map) {
        throw const FormatException('Legacy vault entry is malformed.');
      }
      final entry = Map<String, dynamic>.from(raw);
      final id = entry['id']?.toString();
      if (id == null || id.isEmpty) {
        throw const FormatException('Legacy vault entry has no ID.');
      }
      if (await _database.getRecord(id) == null) {
        await upsertEntry(entry);
      }
    }
  }

  Future<void> upsertEntry(Map<String, dynamic> entry) async {
    _ensureOpen();
    final id = entry['id']?.toString();
    final category = entry['category']?.toString();
    if (id == null || id.isEmpty || category == null || category.isEmpty) {
      throw ArgumentError('Entry ID and category are required.');
    }
    final now = DateTime.now().toUtc();
    final previous = await _database.getRecord(id);
    final epoch = previous?.keyEpoch ?? 1;
    final record = await _encryptEntry(
      entry,
      id,
      category,
      epoch,
      previous?.createdAtUtc ?? now,
      now,
    );
    if (previous == null) {
      await _database.insertRecord(record);
    } else {
      await _database.appendRevision(record);
    }
  }

  Future<void> deleteEntry(String id) async {
    _ensureOpen();
    await _database.markDeleted(id, DateTime.now().toUtc());
  }

  Future<void> checkpoint() async {
    _ensureOpen();
    await _database.checkpoint();
  }

  Future<Uint8List> exportEncryptedSnapshot() async {
    _ensureOpen();
    return _database.exportEncryptedSnapshot();
  }

  Future<EncryptedRecord> _encryptEntry(
    Map<String, dynamic> entry,
    String id,
    String category,
    int epoch,
    DateTime created,
    DateTime updated,
  ) async {
    final nonce = await _crypto.randomBytes(12);
    final wrappingNonce = await _crypto.randomBytes(12);
    final categoryKey = await _deriveRecordKey(category);
    final dek = await _crypto.generateDek();
    final aad = _aad(id, category, epoch);
    final plaintext = Uint8List.fromList(utf8.encode(jsonEncode(entry)));
    Uint8List? encrypted;
    try {
      encrypted = await _crypto.encryptAead(
        key: dek,
        nonce: nonce,
        aad: aad,
        plaintext: plaintext,
      );
      if (encrypted.length < 16) {
        throw StateError('Rust crypto returned a truncated AEAD result.');
      }
      final wrappedDek = await _crypto.wrapKey(
        kek: categoryKey,
        nonce: wrappingNonce,
        aad: aad,
        dek: dek,
      );
      if (wrappedDek.length != 48) {
        throw StateError('Rust crypto returned an invalid wrapped DEK.');
      }
      final dataCiphertext = encrypted.sublist(0, encrypted.length - 16);
      final tag = encrypted.sublist(encrypted.length - 16);
      // Store wrapping nonce + wrapped per-object DEK + payload ciphertext.
      // The existing schema keeps the authentication tag in its own column.
      final storedCiphertext =
          Uint8List(12 + wrappedDek.length + dataCiphertext.length)
            ..setRange(0, 12, wrappingNonce)
            ..setRange(12, 12 + wrappedDek.length, wrappedDek)
            ..setRange(
              12 + wrappedDek.length,
              12 + wrappedDek.length + dataCiphertext.length,
              dataCiphertext,
            );
      return EncryptedRecord(
        id: id,
        category: category,
        schemaVersion: 2,
        keyEpoch: epoch,
        revisionId: const Uuid().v4(),
        nonce: nonce,
        ciphertext: storedCiphertext,
        authTag: tag,
        createdAtUtc: created,
        updatedAtUtc: updated,
      );
    } finally {
      categoryKey.fillRange(0, categoryKey.length, 0);
      dek.fillRange(0, dek.length, 0);
      wrappingNonce.fillRange(0, wrappingNonce.length, 0);
      plaintext.fillRange(0, plaintext.length, 0);
      final encryptedBytes = encrypted;
      if (encryptedBytes != null) {
        encryptedBytes.fillRange(0, encryptedBytes.length, 0);
      }
    }
  }

  Future<Map<String, dynamic>> _decryptRecord(EncryptedRecord record) async {
    if (record.schemaVersion != 2) {
      throw const FormatException(
        'Unsupported encrypted record format; explicit migration is required.',
      );
    }
    if (record.ciphertext.length < 60 ||
        record.nonce.length != 12 ||
        record.authTag.length != 16) {
      throw const FormatException(
        'Stored encrypted record has invalid dimensions.',
      );
    }
    final wrappingNonce = Uint8List.fromList(record.ciphertext.sublist(0, 12));
    final wrappedDek = Uint8List.fromList(record.ciphertext.sublist(12, 60));
    final dataCiphertext = Uint8List.fromList(record.ciphertext.sublist(60));
    final categoryKey = await _deriveRecordKey(record.category);
    final aad = _aad(record.id, record.category, record.keyEpoch);
    Uint8List? dek;
    try {
      dek = await _crypto.unwrapKey(
        kek: categoryKey,
        nonce: wrappingNonce,
        aad: aad,
        wrappedDek: wrappedDek,
      );
      final combined = Uint8List(dataCiphertext.length + record.authTag.length)
        ..setRange(0, dataCiphertext.length, dataCiphertext)
        ..setRange(
          dataCiphertext.length,
          dataCiphertext.length + record.authTag.length,
          record.authTag,
        );
      Uint8List? clear;
      try {
        clear = await _crypto.decryptAead(
          key: dek,
          nonce: Uint8List.fromList(record.nonce),
          aad: aad,
          ciphertextAndTag: combined,
        );
        final decoded = jsonDecode(utf8.decode(clear));
        if (decoded is! Map) {
          throw const FormatException('Stored entry payload is malformed.');
        }
        return Map<String, dynamic>.from(decoded);
      } finally {
        combined.fillRange(0, combined.length, 0);
        final clearBytes = clear;
        if (clearBytes != null) clearBytes.fillRange(0, clearBytes.length, 0);
      }
    } finally {
      categoryKey.fillRange(0, categoryKey.length, 0);
      final dekBytes = dek;
      if (dekBytes != null) dekBytes.fillRange(0, dekBytes.length, 0);
      wrappingNonce.fillRange(0, wrappingNonce.length, 0);
      wrappedDek.fillRange(0, wrappedDek.length, 0);
      dataCiphertext.fillRange(0, dataCiphertext.length, 0);
    }
  }

  Future<Uint8List> _deriveRecordKey(String category) =>
      _crypto.deriveCategoryKey(
        vaultKey: _vaultRootKey,
        context: Uint8List.fromList(
          utf8.encode('personal-vault/category-key/$category/v1'),
        ),
      );

  Uint8List _aad(String id, String category, int epoch) => Uint8List.fromList(
    utf8.encode('personal-vault:record:v2:$id:$category:$epoch'),
  );

  void _ensureOpen() {
    if (_closed) throw StateError('Vault persistence session is closed.');
  }

  Future<void> closeAndPurge() async {
    if (_closed) return;
    _closed = true;
    try {
      await _database.closeAndPurge();
    } finally {
      _vaultRootKey.fillRange(0, _vaultRootKey.length, 0);
    }
  }
}
