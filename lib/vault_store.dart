import 'dart:convert';
import 'dart:io';

import 'package:path_provider/path_provider.dart';

/// Stores only the encrypted unlock/recovery envelope in the application's private directory.
/// Entry records live in the SQLCipher database; this file is not a full backup.
class VaultStore {
  static const _fileName = 'personal-vault.pvault';

  Future<File> _vaultFile() async {
    final dir = await getApplicationSupportDirectory();
    await dir.create(recursive: true);
    return File('${dir.path}${Platform.pathSeparator}$_fileName');
  }

  Future<bool> exists() async => (await _vaultFile()).exists();

  Future<Map<String, dynamic>> readEnvelope() async {
    final file = await _vaultFile();
    final decoded = jsonDecode(await file.readAsString());
    if (decoded is! Map) {
      throw const FormatException('Vault file is malformed.');
    }
    return Map<String, dynamic>.from(decoded);
  }

  Future<void> writeEnvelope(Map<String, dynamic> envelope) async {
    final file = await _vaultFile();
    final temp = File('${file.path}.tmp');
    final backup = File('${file.path}.bak');
    await temp.writeAsString(jsonEncode(envelope), flush: true);
    // Keep the last complete file until the replacement is ready. This avoids
    // deleting the only good copy if the process stops during a write.
    if (await backup.exists()) await backup.delete();
    if (await file.exists()) await file.rename(backup.path);
    try {
      await temp.rename(file.path);
      if (await backup.exists()) await backup.delete();
    } catch (_) {
      if (await file.exists()) await file.delete();
      if (await backup.exists()) await backup.rename(file.path);
      rethrow;
    }
  }
}
