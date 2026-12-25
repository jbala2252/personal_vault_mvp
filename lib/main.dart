import 'dart:async';
import 'dart:convert';

import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'dart:io';
import 'dart:math';
import 'package:uuid/uuid.dart';
import 'package:path_provider/path_provider.dart';
import 'package:file_picker/file_picker.dart';

import 'vault_crypto.dart';
import 'device_unlock.dart';
import 'vault_store.dart';
import 'storage/vault_persistence_session.dart';
import 'core/rust_crypto_provider.dart';
import 'backup/portable_vault_backup_service.dart';
import 'backup/staged_vault_restore.dart';
import 'backup/portable_restore_transaction.dart';
import 'backup/portable_restore_credentials_page.dart';
import 'backup/portable_backup_export_page.dart';
import 'storage/encrypted_file_object_store.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const PersonalVaultApp());
}

class PersonalVaultApp extends StatelessWidget {
  const PersonalVaultApp({super.key});
  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'Personal Vault',
    debugShowCheckedModeBanner: false,
    theme: ThemeData(
      colorScheme: ColorScheme.fromSeed(
        seedColor: const Color(0xFF315C78),
        brightness: Brightness.dark,
      ),
      useMaterial3: true,
      scaffoldBackgroundColor: const Color(0xFF101820),
    ),
    home: const VaultHome(),
  );
}

class VaultHome extends StatefulWidget {
  const VaultHome({super.key});
  @override
  State<VaultHome> createState() => _VaultHomeState();
}

class _VaultHomeState extends State<VaultHome> with WidgetsBindingObserver {
  final _crypto = VaultCrypto();
  final _store = VaultStore();
  final _deviceUnlock = DeviceUnlock();
  final _password = TextEditingController();
  final _confirmPassword = TextEditingController();
  final _recovery = TextEditingController();
  VaultSession? _session;
  VaultPersistenceSession? _persistence;
  bool _storageRecoveryBlocked = false;
  List<Map<String, dynamic>> _entries = <Map<String, dynamic>>[];
  bool _hasVault = false;
  bool _busy = true;
  bool _useRecovery = false;
  bool _deviceUnlockEnabled = false;
  String _filter = '';
  String? _error;
  Timer? _clipboardTimer;
  Timer? _idleTimer;
  static const _idleDuration = Duration(minutes: 5);

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _init();
  }

  Future<void> _init() async {
    try {
      final support = await getApplicationSupportDirectory();
      await PortableRestoreTransaction(supportDirectory: support).recoverIfNeeded();
      _hasVault = await _store.exists();
      _deviceUnlockEnabled = _hasVault && await _deviceUnlock.isEnabled;
    } catch (e) {
      _storageRecoveryBlocked = true;
      _error = 'Vault startup recovery did not complete. The app is locked to prevent opening an uncertain vault state. Resolve the recovery issue before proceeding. $e';
    }
    if (mounted) setState(() => _busy = false);
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.paused ||
        state == AppLifecycleState.detached) {
      _lock();
    }
  }

  void _activity() {
    _idleTimer?.cancel();
    if (_session != null) _idleTimer = Timer(_idleDuration, _lock);
  }

  Future<void> _activateSession(VaultSession session) async {
    VaultPersistenceSession? persistence;
    final vaultId = session.envelope['vaultId'];
    if (vaultId is! String ||
        !RegExp(r'^[A-Za-z0-9_-]{16,128}$').hasMatch(vaultId)) {
      final random = Random.secure();
      final newVaultId = base64Url
          .encode(List<int>.generate(24, (_) => random.nextInt(256)))
          .replaceAll('=', '');
      session.envelope = Map<String, dynamic>.from(session.envelope)
        ..['vaultId'] = newVaultId;
      await _store.writeEnvelope(session.envelope);
    }
    try {
      final directory = await getApplicationSupportDirectory();
      persistence = await VaultPersistenceSession.open(
        databaseFile: File(
          '${directory.path}${Platform.pathSeparator}personal-vault.db',
        ),
        session: session,
        cryptoProvider: RustCryptoProvider(),
      );
      final legacy = session.payload['entries'];
      if (legacy != null && legacy is! List) {
        throw const FormatException('Legacy entry payload is malformed.');
      }
      if (legacy is List && legacy.isNotEmpty) {
        await persistence.migrateLegacyEntries(legacy);
      }
      // Read back and authenticate every migrated record before clearing the
      // old payload. If verification fails, the old envelope remains intact.
      _entries = await persistence.loadEntries();
      if (legacy is List && legacy.isNotEmpty) {
        final envelope = await _crypto.savePayload(session, {
          'entries': <dynamic>[],
        });
        await _store.writeEnvelope(envelope);
      }
      _persistence = persistence;
    } catch (_) {
      try {
        await persistence?.closeAndPurge();
      } catch (_) {}
      session.clear();
      rethrow;
    }
  }

  Future<void> _setup() async {
    final pass = _password.text;
    if (pass != _confirmPassword.text) {
      setState(() => _error = 'Master password confirmation does not match.');
      return;
    }
    if (pass.length < 14) {
      setState(
        () => _error = 'Use a master password with at least 14 characters.',
      );
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    File? databaseFile;
    var databaseExistedBeforeSetup = true;
    try {
      databaseFile = await _vaultDatabaseFile();
      databaseExistedBeforeSetup = await databaseFile.exists();
      final creation = await _crypto.createVault(
        password: pass,
        payload: {'entries': <dynamic>[]},
      );
      // Initialize and verify encrypted persistence before publishing the
      // unlock envelope. A failed native/SQLCipher initialization must not
      // leave behind a vault file that makes the next launch look initialized.
      try {
        await _activateSession(creation.session);
        await _store.writeEnvelope(creation.envelope);
      } catch (_) {
        try {
          await _persistence?.closeAndPurge();
        } catch (_) {}
        _persistence = null;
        _entries = <Map<String, dynamic>>[];
        // Remove only database files created by this failed first-run attempt.
        // Never delete a pre-existing database: it may contain recoverable data.
        if (!databaseExistedBeforeSetup) {
          for (final suffix in ['', '-wal', '-shm']) {
            final artifact = File('${databaseFile.path}$suffix');
            if (await artifact.exists()) await artifact.delete();
          }
        }
        creation.session.clear();
        rethrow;
      }
      _hasVault = true;
      _password.clear();
      _confirmPassword.clear();
      _session = creation.session;
      if (!mounted) return;
      setState(() {});
      await _showRecoveryKey(creation.recoveryKey);
      _activity();
    } catch (e, stackTrace) {
      debugPrint('Vault setup failed: $e\n$stackTrace');
      if (mounted) {
        setState(() => _error =
            'Vault setup could not initialize encrypted storage. '
            'Check the native crypto runtime and try again.');
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _showRecoveryKey(String key) async {
    await showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => AlertDialog(
        title: const Text('Save your recovery key'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'This key can recover your vault if you forget the master password. It is shown only once. Write it down and store it offline. Anyone with this key can unlock your vault.',
            ),
            const SizedBox(height: 16),
            SelectableText(
              key,
              style: const TextStyle(
                fontFamily: 'monospace',
                fontWeight: FontWeight.bold,
              ),
            ),
            const SizedBox(height: 12),
            OutlinedButton.icon(
              onPressed: () => Clipboard.setData(ClipboardData(text: key)),
              icon: const Icon(Icons.copy),
              label: const Text('Copy recovery key'),
            ),
          ],
        ),
        actions: [
          FilledButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('I saved it safely'),
          ),
        ],
      ),
    );
  }

  Future<void> _unlock() async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final envelope = await _store.readEnvelope();
      final unlocked = _useRecovery
          ? await _crypto.unlockWithRecoveryKey(
              recoveryKey: _recovery.text,
              envelope: envelope,
            )
          : await _crypto.unlockWithPassword(
              password: _password.text,
              envelope: envelope,
            );
      try {
        await _activateSession(unlocked);
      } catch (e, stackTrace) {
        debugPrint('Vault key accepted but encrypted storage failed: $e\n$stackTrace');
        unlocked.clear();
        if (mounted) {
          setState(() => _error =
              'Password accepted, but encrypted storage could not be opened. '
              'Check that vault_crypto_core.dll is installed beside the application '
              'and that SQLCipher is available.');
        }
        return;
      }
      _session = unlocked;
      _password.clear();
      _recovery.clear();
      if (mounted) setState(() {});
      _activity();
    } catch (e, stackTrace) {
      debugPrint('Vault authentication failed: $e\n$stackTrace');
      if (mounted) {
        setState(
          () => _error =
              'Unable to unlock. Check your credentials or vault file.',
        );
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _unlockWithDevice() async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final envelope = await _store.readEnvelope();
      final key = await _deviceUnlock.unlock();
      try {
        final unlocked = await _crypto.unlockWithDeviceKey(
          vaultKeyBytes: key,
          envelope: envelope,
        );
        await _activateSession(unlocked);
        _session = unlocked;
      } finally {
        for (var i = 0; i < key.length; i++) {
          key[i] = 0;
        }
      }
      if (mounted) setState(() {});
      _activity();
    } catch (_) {
      if (mounted) {
        setState(
          () => _error =
              'Device authentication failed or device unlock is unavailable. Use your master password.',
        );
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _enableDeviceUnlock() async {
    final session = _session;
    if (session == null) return;
    try {
      await _deviceUnlock.enable(session);
      _deviceUnlockEnabled = true;
      if (mounted) {
        setState(() {});
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(
            content: Text(
              'Device unlock enabled on this device. Keep your master password and recovery key.',
            ),
          ),
        );
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Could not enable device unlock: $e')),
        );
      }
    }
  }

  Future<void> _disableDeviceUnlock() async {
    try {
      await _deviceUnlock.disable();
      _deviceUnlockEnabled = false;
      if (mounted) setState(() {});
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Could not disable device unlock: $e')),
        );
      }
    }
  }

  Future<File> _vaultDatabaseFile() async {
    final directory = await getApplicationSupportDirectory();
    return File('${directory.path}${Platform.pathSeparator}personal-vault.db');
  }

  Future<void> _exportEncryptedBackup() async {
    final session = _session;
    final persistence = _persistence;
    if (session == null || persistence == null || _busy) return;
    final saved = await Navigator.of(context).push<bool>(
      MaterialPageRoute(
        fullscreenDialog: true,
        builder: (_) => PortableBackupExportPage(
          createBackup: (passphrase) async {
            Uint8List? snapshot;
            try {
              await persistence.checkpoint();
              snapshot = await persistence.exportEncryptedSnapshot();
              final support = await getApplicationSupportDirectory();
              final objectStore = EncryptedFileObjectStore(
                root: Directory('${support.path}${Platform.pathSeparator}documents'),
              );
              final objects = await objectStore.listAll();
              return await PortableVaultBackupService(RustCryptoProvider()).exportBackup(
                vaultEnvelope: Map<String, dynamic>.from(session.envelope),
                encryptedDatabaseSnapshot: snapshot,
                encryptedDocuments: objects,
                backupPassphrase: passphrase,
              );
            } finally {
              snapshot?.fillRange(0, snapshot.length, 0);
            }
          },
        ),
      ),
    );
    if (!mounted) return;
    if (saved == true) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(
        content: Text('Portable encrypted backup exported. It includes the unlock envelope, SQLCipher database and encrypted document objects. Store the backup passphrase separately.'),
      ));
    }
  }

  Future<void> _importEncryptedBackup() async {
    if (_session != null) await _lockAsync();
    setState(() { _busy = true; _error = null; });
    Uint8List? backupBytes;
    VaultSession? importedSession;
    StagedVaultRestore? staged;
    try {
      final selected = await FilePicker.pickFile(
        type: FileType.custom,
        allowedExtensions: const ['pvbackup'],
      );
      if (selected == null) return;
      final length = await selected.length();
      if (length == null || length < 1 || length > 256 * 1024 * 1024) {
        throw const FormatException('Backup file is empty or exceeds the 256 MiB import limit.');
      }
      backupBytes = await selected.readAsBytes();
      // One managed route owns both credential stages. Do not stack a second
      // dialog immediately after dismissing the first: Android can still be
      // tearing down the previous dialog's inherited-widget dependents.
      if (!mounted) return;
      final credentials = await Navigator.of(context).push<PortableRestoreCredentials>(
        MaterialPageRoute(
          fullscreenDialog: true,
          builder: (_) => PortableRestoreCredentialsPage(
            backupBytes: backupBytes!,
            crypto: _crypto,
          ),
        ),
      );
      if (!mounted || credentials == null) return;
      final bundle = credentials.bundle;
      importedSession = credentials.session;
      // Allow the credential route's reverse transition and overlay teardown
      // to finish before staging or showing the final confirmation dialog.
      await WidgetsBinding.instance.endOfFrame;
      await Future<void>.delayed(const Duration(milliseconds: 120));
      final support = await getApplicationSupportDirectory();
      final stagedParent = Directory('${support.path}${Platform.pathSeparator}.pv-restore-staging');
      final bundleBytes = bundle.encode();
      try {
        staged = await StagedVaultRestoreService(stagingParent: stagedParent).stage(
          decryptedBundleBytes: bundleBytes,
          verifyDatabase: (databaseSnapshot) async {
            final verifier = await VaultPersistenceSession.open(
              databaseFile: databaseSnapshot,
              session: importedSession!,
              cryptoProvider: RustCryptoProvider(),
            );
            try { await verifier.loadEntries(); await verifier.checkpoint(); }
            finally { await verifier.closeAndPurge(); }
          },
        );
      } finally {
        bundleBytes.fillRange(0, bundleBytes.length, 0);
      }
      // Explicit confirmation occurs after the backup has decrypted, the vault
      // password has authenticated, and SQLCipher integrity has been checked.
      if (!mounted) return;
      final confirmed = await showDialog<bool>(
        context: context,
        barrierDismissible: false,
        builder: (ctx) => AlertDialog(
          title: const Text('Replace local vault?'),
          content: const Text('This installs the imported vault on this device, replacing the currently stored vault. A rollback copy is retained until the installed database is verified. Device biometrics must be enrolled again.'),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('Cancel')),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: const Text('Restore vault')),
          ],
        ),
      );
      if (confirmed != true) return;
      await _persistence?.closeAndPurge();
      _persistence = null;
      // Remove any credentials bound to the previous vault on this device.
      try { await _deviceUnlock.disable(); } catch (_) {}
      final transaction = PortableRestoreTransaction(supportDirectory: support);
      await transaction.activate(
        stagedDirectory: staged.directory,
        verifyInstalled: () async {
          // Exercise the same application activation path before committing
          // the journal. Failure triggers startup-equivalent rollback.
          await _activateSession(importedSession!);
        },
      );
      _session = importedSession;
      importedSession = null;
      _hasVault = true;
      _deviceUnlockEnabled = false; // OS-bound credentials are never imported.
      if (mounted) {
        setState(() {});
        ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Portable vault restored and verified. Re-enable device unlock on this device.')));
      }
      _activity();
    } catch (e, stackTrace) {
      debugPrint('Portable restore failed: $e\n$stackTrace');
      if (mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Portable restore failed; existing vault was preserved where rollback was possible: $e')));
    } finally {
      await staged?.discard();
      importedSession?.clear();
      backupBytes?.fillRange(0, backupBytes.length, 0);
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _manageRecoveryKey() async {
    final session = _session;
    if (session == null || !mounted) return;
    final passwordController = TextEditingController();
    final password = await showDialog<String>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => AlertDialog(
        title: const Text('Authenticate to manage recovery key'),
        content: TextField(
          controller: passwordController,
          autofocus: true,
          obscureText: true,
          decoration: const InputDecoration(labelText: 'Current master password'),
          onSubmitted: (value) => Navigator.pop(ctx, value),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('Cancel')),
          FilledButton(onPressed: () => Navigator.pop(ctx, passwordController.text), child: const Text('Continue')),
        ],
      ),
    );
    passwordController.dispose();
    if (password == null || !mounted) return;

    try {
      final authenticated = await _crypto.unlockWithPassword(
        password: password, envelope: session.envelope,
      );
      authenticated.clear();
    } catch (_) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('Master password was not accepted. Recovery key was not changed.')),
        );
      }
      return;
    }

    final rotation = await _crypto.createRecoveryKeyRotation(session: session);
    if (!mounted) return;
    final saved = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => AlertDialog(
        title: const Text('Save your new recovery key'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text('This replaces the previous recovery key only after verification and successful save. Store this key offline. Anyone with it can unlock your vault.'),
            const SizedBox(height: 16),
            SelectableText(rotation.recoveryKey, style: const TextStyle(fontFamily: 'monospace', fontWeight: FontWeight.bold)),
            const SizedBox(height: 12),
            OutlinedButton.icon(
              onPressed: () => Clipboard.setData(ClipboardData(text: rotation.recoveryKey)),
              icon: const Icon(Icons.copy), label: const Text('Copy recovery key'),
            ),
          ],
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('Cancel rotation')),
          FilledButton(onPressed: () => Navigator.pop(ctx, true), child: const Text('I saved it safely')),
        ],
      ),
    );
    if (saved != true || !mounted) return;

    final verifyController = TextEditingController();
    final entered = await showDialog<String>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => AlertDialog(
        title: const Text('Verify recovery key'),
        content: TextField(
          controller: verifyController,
          autofocus: true,
          minLines: 2, maxLines: 3,
          decoration: const InputDecoration(labelText: 'Re-enter the new recovery key'),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('Cancel')),
          FilledButton(onPressed: () => Navigator.pop(ctx, verifyController.text), child: const Text('Verify')),
        ],
      ),
    );
    verifyController.dispose();
    if (entered == null || !mounted) return;
    final verified = await _crypto.verifyRecoveryKey(
      recoveryKey: entered, envelope: rotation.candidateEnvelope,
    );
    if (!verified) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('Recovery key verification failed. Existing recovery key remains active.')),
        );
      }
      return;
    }

    try {
      await _store.writeEnvelope(rotation.candidateEnvelope);
      session.envelope = rotation.candidateEnvelope;
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('Recovery key successfully rotated and verified.')),
        );
        setState(() {});
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Could not save recovery key. Existing key remains active: $e')),
        );
      }
    }
  }

  Future<void> _showRecoveryKeyStatus() async {
    final envelope = _session?.envelope;
    if (envelope == null) return;
    final verified = envelope['recoveryKeyStatus'] == 'verified';
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Recovery key management'),
        content: Text(verified
          ? 'Recovery key status: Verified\nKey epoch: ${envelope['recoveryKeyEpoch'] ?? 1}\n\nYou can rotate it if you want to replace the current recovery credential.'
          : 'Recovery key status: Not verified in this version. Rotate the recovery key to create and verify a new one. The existing recovery key remains usable until rotation is committed.'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('Close')),
          FilledButton(onPressed: () { Navigator.pop(ctx); _manageRecoveryKey(); }, child: const Text('Rotate recovery key')),
        ],
      ),
    );
  }

  Future<void> _changeMasterPassword() async {
    final session = _session;
    if (session == null) return;
    final controller = TextEditingController();
    final confirmed = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Change master password'),
        content: TextField(
          controller: controller,
          obscureText: true,
          autofocus: true,
          decoration: const InputDecoration(
            labelText: 'New passphrase (14+ characters)',
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, controller.text),
            child: const Text('Change'),
          ),
        ],
      ),
    );
    controller.dispose();
    if (confirmed == null) return;
    try {
      await _crypto.changeMasterPassword(
        session: session,
        newPassword: confirmed,
      );
      await _store.writeEnvelope(session.envelope);
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(
            content: Text(
              'Master password changed. Keep your recovery key safe.',
            ),
          ),
        );
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Could not change password: $e')),
        );
      }
    }
  }

  Future<void> _save() async {
    // Entry data is committed to SQLCipher by the repository before this call.
    // The JSON envelope now contains only unlock/recovery metadata.
    _activity();
  }

  Future<void> _addOrEdit({Map<String, dynamic>? existing}) async {
    final result = await showDialog<Map<String, String>>(
      context: context,
      builder: (_) => EntryDialog(existing: existing),
    );
    if (result == null || _session == null) return;
    final entries = List<Map<String, dynamic>>.from(
      _entries.map((e) => Map<String, dynamic>.from(e)),
    );
    final id = existing?['id']?.toString() ?? const Uuid().v4();
    final item = {
      'id': id,
      'title': result['title'],
      'category': result['category'],
      'username': result['username'],
      'secret': result['secret'],
      'notes': result['notes'] ?? '',
    };
    final index = entries.indexWhere((e) => e['id'] == id);
    if (index >= 0) {
      entries[index] = item;
    } else {
      entries.add(item);
    }
    try {
      final persistence =
          _persistence ??
          (throw StateError('Vault persistence is not active.'));
      await persistence.upsertEntry(item);
      _entries = entries;
      await _save();
      if (mounted) setState(() {});
    } catch (e) {
      if (mounted) setState(() => _error = 'Could not save entry: $e');
    }
  }

  Future<void> _deleteEntry(Map<String, dynamic> entry) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Delete this item?'),
        content: Text('Delete ${entry['title']} from your vault?'),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('Delete'),
          ),
        ],
      ),
    );
    if (confirmed != true) return;
    final entries = List<Map<String, dynamic>>.from(
      _entries.map((e) => Map<String, dynamic>.from(e)),
    );
    entries.removeWhere((e) => e['id'] == entry['id']);
    try {
      final persistence =
          _persistence ??
          (throw StateError('Vault persistence is not active.'));
      await persistence.deleteEntry(entry['id'].toString());
      _entries = entries;
      await _save();
      if (mounted) setState(() {});
    } catch (error) {
      if (mounted) setState(() => _error = 'Could not delete entry: $error');
    }
  }

  Future<void> _copySecret(String secret) async {
    await Clipboard.setData(ClipboardData(text: secret));
    _clipboardTimer?.cancel();
    _clipboardTimer = Timer(
      const Duration(seconds: 30),
      () => Clipboard.setData(const ClipboardData(text: '')),
    );
    _activity();
    if (mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('Copied. Clipboard clears in 30 seconds.'),
        ),
      );
    }
  }

  void _lock() {
    unawaited(_lockAsync());
  }

  Future<void> _lockAsync() async {
    _clipboardTimer?.cancel();
    _idleTimer?.cancel();
    try {
      await Clipboard.setData(const ClipboardData(text: ''));
    } catch (_) {}
    try {
      await _persistence?.closeAndPurge();
    } catch (_) {
      _error =
          'Vault lock cleanup reported an error; restart the app before unlocking again.';
    } finally {
      _persistence = null;
      _entries = <Map<String, dynamic>>[];
      _session?.clear();
      _session = null;
      if (mounted) setState(() {});
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _password.dispose();
    _confirmPassword.dispose();
    _recovery.dispose();
    _clipboardTimer?.cancel();
    _idleTimer?.cancel();
    unawaited(_persistence?.closeAndPurge() ?? Future<void>.value());
    _persistence = null;
    _entries = <Map<String, dynamic>>[];
    _session?.clear();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    if (_busy) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }
    if (_storageRecoveryBlocked) {
      return Scaffold(body: Center(child: Padding(padding: const EdgeInsets.all(24), child: Text(_error ?? 'Vault recovery is blocked.'))));
    }
    if (_session == null) {
      return Scaffold(
        resizeToAvoidBottomInset: true,
        body: SafeArea(
          child: LayoutBuilder(
            builder: (context, constraints) => SingleChildScrollView(
              keyboardDismissBehavior: ScrollViewKeyboardDismissBehavior.onDrag,
              padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 24),
              child: ConstrainedBox(
                constraints: BoxConstraints(minHeight: constraints.maxHeight - 48),
                child: Center(
                  child: ConstrainedBox(
                    constraints: const BoxConstraints(maxWidth: 440),
                    child: Padding(
                      padding: const EdgeInsets.all(8),
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                children: [
                  const Icon(Icons.lock_outline, size: 64),
                  const SizedBox(height: 18),
                  Text(
                    _hasVault ? 'Unlock your vault' : 'Create your vault',
                    style: Theme.of(context).textTheme.headlineMedium,
                  ),
                  const SizedBox(height: 8),
                  const Text(
                    'Your secrets are encrypted locally. Your master password is never stored.',
                  ),
                  const SizedBox(height: 24),
                  if (_hasVault && _useRecovery)
                    TextField(
                      controller: _recovery,
                      decoration: const InputDecoration(
                        labelText: 'Recovery key',
                        border: OutlineInputBorder(),
                      ),
                      minLines: 2,
                      maxLines: 3,
                    ),
                  if (!_hasVault || !_useRecovery)
                    TextField(
                      controller: _password,
                      obscureText: true,
                      onSubmitted: (_) => _hasVault ? _unlock() : _setup(),
                      decoration: InputDecoration(
                        labelText: 'Master password',
                        border: const OutlineInputBorder(),
                        helperText: _hasVault
                            ? null
                            : 'Use at least 14 characters.',
                      ),
                    ),
                  if (!_hasVault)
                    Padding(
                      padding: const EdgeInsets.only(top: 12),
                      child: TextField(
                        controller: _confirmPassword,
                        obscureText: true,
                        onSubmitted: (_) => _setup(),
                        decoration: const InputDecoration(
                          labelText: 'Confirm master password',
                          border: OutlineInputBorder(),
                        ),
                      ),
                    ),
                  if (_hasVault)
                    Align(
                      alignment: Alignment.centerRight,
                      child: TextButton(
                        onPressed: () => setState(() {
                          _useRecovery = !_useRecovery;
                          _error = null;
                        }),
                        child: Text(
                          _useRecovery
                              ? 'Use master password'
                              : 'Use recovery key',
                        ),
                      ),
                    ),
                  if (_hasVault && _deviceUnlockEnabled && !_useRecovery)
                    Padding(
                      padding: const EdgeInsets.only(top: 8),
                      child: SizedBox(
                        width: double.infinity,
                        child: OutlinedButton.icon(
                          onPressed: _unlockWithDevice,
                          icon: const Icon(Icons.fingerprint),
                          label: const Text(
                            'Unlock with device authentication',
                          ),
                        ),
                      ),
                    ),
                  Padding(
                      padding: const EdgeInsets.only(top: 8),
                      child: SizedBox(
                        width: double.infinity,
                        child: OutlinedButton.icon(
                          onPressed: _importEncryptedBackup,
                          icon: const Icon(Icons.settings_backup_restore),
                          label: Text(
                            'Import portable encrypted backup',
                          ),
                        ),
                      ),
                    ),
                  if (_error != null)
                    Padding(
                      padding: const EdgeInsets.only(top: 12),
                      child: Text(
                        _error!,
                        style: const TextStyle(color: Colors.redAccent),
                      ),
                    ),
                  const SizedBox(height: 18),
                  SizedBox(
                    width: double.infinity,
                    child: FilledButton(
                      onPressed: _hasVault ? _unlock : _setup,
                      child: Text(
                        _hasVault
                            ? 'Unlock with master password'
                            : 'Create encrypted vault',
                      ),
                    ),
                  ),
                ],
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ),
        ),
      );
                  }

    final entries = List<Map<String, dynamic>>.from(
      _entries.map((e) => Map<String, dynamic>.from(e)),
    );
    final visible = entries
        .where(
          (e) => '${e['title']} ${e['category']} ${e['username']}'
              .toLowerCase()
              .contains(_filter.toLowerCase()),
        )
        .toList();
    return Listener(
      onPointerDown: (_) => _activity(),
      child: Scaffold(
        appBar: AppBar(
          title: const Text('Personal Vault'),
          actions: [
            PopupMenuButton<String>(
              onSelected: (v) {
                if (v == 'password') _changeMasterPassword();
                if (v == 'recovery') _showRecoveryKeyStatus();
                if (v == 'lock') _lock();
                if (v == 'deviceOn') _enableDeviceUnlock();
                if (v == 'deviceOff') _disableDeviceUnlock();
                if (v == 'export') _exportEncryptedBackup();
                if (v == 'import') _importEncryptedBackup();
              },
              itemBuilder: (_) => [
                const PopupMenuItem(
                  value: 'password',
                  child: Text('Change master password'),
                ),
                const PopupMenuItem(
                  value: 'recovery',
                  child: Text('Recovery key management'),
                ),
                PopupMenuItem(
                  value: _deviceUnlockEnabled ? 'deviceOff' : 'deviceOn',
                  child: Text(
                    _deviceUnlockEnabled
                        ? 'Disable device unlock'
                        : 'Enable fingerprint / device unlock',
                  ),
                ),
                const PopupMenuDivider(),
                const PopupMenuItem(
                  value: 'export',
                  child: Text('Export encrypted backup file'),
                ),
                const PopupMenuItem(
                  value: 'import',
                  child: Text('Import encrypted backup file'),
                ),
                const PopupMenuDivider(),
                const PopupMenuItem(value: 'lock', child: Text('Lock vault')),
              ],
            ),
          ],
        ),
        floatingActionButton: FloatingActionButton.extended(
          onPressed: () => _addOrEdit(),
          icon: const Icon(Icons.add),
          label: const Text('Add secret'),
        ),
        body: Column(
          children: [
            Container(
              width: double.infinity,
              margin: const EdgeInsets.fromLTRB(16, 12, 16, 8),
              padding: const EdgeInsets.all(14),
              decoration: BoxDecoration(
                color: const Color(0xFF1D303D),
                borderRadius: BorderRadius.circular(16),
              ),
              child: const Row(
                children: [
                  Icon(Icons.verified_user_outlined, size: 30),
                  SizedBox(width: 12),
                  Expanded(
                    child: Text(
                      'Encrypted local vault • Auto-lock after 5 minutes',
                      style: TextStyle(fontWeight: FontWeight.w600),
                    ),
                  ),
                ],
              ),
            ),
            Padding(
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 6),
              child: TextField(
                decoration: const InputDecoration(
                  prefixIcon: Icon(Icons.search),
                  hintText: 'Search vault',
                  border: OutlineInputBorder(),
                ),
                onChanged: (v) => setState(() => _filter = v),
              ),
            ),
            if (_error != null)
              Padding(
                padding: const EdgeInsets.all(8),
                child: Text(
                  _error!,
                  style: const TextStyle(color: Colors.redAccent),
                ),
              ),
            Expanded(
              child: visible.isEmpty
                  ? const Center(
                      child: Text(
                        'No matching items. Add your first secure item.',
                      ),
                    )
                  : ListView.builder(
                      itemCount: visible.length,
                      itemBuilder: (context, i) {
                        final entry = visible[i];
                        return Card(
                          margin: const EdgeInsets.symmetric(
                            horizontal: 16,
                            vertical: 5,
                          ),
                          child: ListTile(
                            leading: const CircleAvatar(child: Icon(Icons.key)),
                            title: Text(
                              entry['title']?.toString() ?? 'Untitled',
                            ),
                            subtitle: Text(
                              '${entry['category']} • ${entry['username'] ?? ''}',
                            ),
                            trailing: PopupMenuButton<String>(
                              onSelected: (v) {
                                if (v == 'copy') {
                                  _copySecret(
                                    entry['secret']?.toString() ?? '',
                                  );
                                }
                                if (v == 'edit') _addOrEdit(existing: entry);
                                if (v == 'delete') _deleteEntry(entry);
                              },
                              itemBuilder: (_) => const [
                                PopupMenuItem(
                                  value: 'copy',
                                  child: Text('Copy secret'),
                                ),
                                PopupMenuItem(
                                  value: 'edit',
                                  child: Text('Edit'),
                                ),
                                PopupMenuItem(
                                  value: 'delete',
                                  child: Text('Delete'),
                                ),
                              ],
                            ),
                            onTap: () => _showEntry(entry),
                          ),
                        );
                      },
                    ),
            ),
          ],
        ),
      ),
    );
  }

  Future<void> _showEntry(Map<String, dynamic> entry) async {
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(entry['title']?.toString() ?? 'Secret'),
        content: SelectableText(
          'Category: ${entry['category'] ?? ''}\nUsername: ${entry['username'] ?? ''}\nSecret: ${entry['secret'] ?? ''}\nNotes: ${entry['notes'] ?? ''}',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('Close'),
          ),
        ],
      ),
    );
    _activity();
  }
}

class EntryDialog extends StatefulWidget {
  const EntryDialog({super.key, this.existing});
  final Map<String, dynamic>? existing;
  @override
  State<EntryDialog> createState() => _EntryDialogState();
}

class _EntryDialogState extends State<EntryDialog> {
  final _form = GlobalKey<FormState>();
  late final TextEditingController _title;
  late final TextEditingController _username;
  late final TextEditingController _secret;
  late final TextEditingController _notes;
  late String _category;
  bool _obscure = true;
  @override
  void initState() {
    super.initState();
    final e = widget.existing;
    _title = TextEditingController(text: e?['title']?.toString() ?? '');
    _username = TextEditingController(text: e?['username']?.toString() ?? '');
    _secret = TextEditingController(text: e?['secret']?.toString() ?? '');
    _notes = TextEditingController(text: e?['notes']?.toString() ?? '');
    _category = e?['category']?.toString() ?? 'Website';
  }

  @override
  void dispose() {
    _title.dispose();
    _username.dispose();
    _secret.dispose();
    _notes.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
    title: Text(widget.existing == null ? 'Add vault item' : 'Edit vault item'),
    content: SizedBox(
      width: 420,
      child: SingleChildScrollView(
        child: Form(
          key: _form,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              TextFormField(
                controller: _title,
                decoration: const InputDecoration(labelText: 'Title'),
                validator: (v) =>
                    v == null || v.trim().isEmpty ? 'Required' : null,
              ),
              DropdownButtonFormField<String>(
                initialValue: _category,
                decoration: const InputDecoration(labelText: 'Category'),
                items:
                    [
                          'Website',
                          'Bank',
                          'Card / PIN',
                          'API key',
                          'Secure note',
                          'Other',
                        ]
                        .map((v) => DropdownMenuItem(value: v, child: Text(v)))
                        .toList(),
                onChanged: (v) => setState(() => _category = v ?? 'Other'),
              ),
              TextFormField(
                controller: _username,
                decoration: const InputDecoration(
                  labelText: 'Username / account (optional)',
                ),
              ),
              TextFormField(
                controller: _secret,
                obscureText: _obscure,
                decoration: InputDecoration(
                  labelText: 'Password / PIN / secret',
                  suffixIcon: IconButton(
                    icon: Icon(
                      _obscure ? Icons.visibility : Icons.visibility_off,
                    ),
                    onPressed: () => setState(() => _obscure = !_obscure),
                  ),
                ),
                validator: (v) => v == null || v.isEmpty ? 'Required' : null,
              ),
              Align(
                alignment: Alignment.centerLeft,
                child: TextButton.icon(
                  onPressed: () {
                    const chars =
                        'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%^&*()-_=+';
                    final r = Random.secure();
                    _secret.text = List.generate(
                      24,
                      (_) => chars[r.nextInt(chars.length)],
                    ).join();
                  },
                  icon: const Icon(Icons.auto_awesome),
                  label: const Text('Generate strong password'),
                ),
              ),
              TextFormField(
                controller: _notes,
                decoration: const InputDecoration(
                  labelText: 'Notes (optional)',
                ),
                maxLines: 2,
              ),
            ],
          ),
        ),
      ),
    ),
    actions: [
      TextButton(
        onPressed: () => Navigator.pop(context),
        child: const Text('Cancel'),
      ),
      FilledButton(
        onPressed: () {
          if (_form.currentState!.validate()) {
            Navigator.pop(context, {
              'title': _title.text.trim(),
              'category': _category,
              'username': _username.text,
              'secret': _secret.text,
              'notes': _notes.text,
            });
          }
        },
        child: const Text('Save'),
      ),
    ],
  );
}
