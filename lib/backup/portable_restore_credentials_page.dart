import 'dart:typed_data';

import 'package:material_ui/material_ui.dart';

import '../core/rust_crypto_provider.dart';
import '../vault_crypto.dart';
import 'portable_vault_backup_service.dart';
import 'vault_backup_bundle.dart';

/// Result of the single-route portable restore credential flow.
class PortableRestoreCredentials {
  const PortableRestoreCredentials({
    required this.bundle,
    required this.session,
  });

  final VaultBackupBundle bundle;
  final VaultSession session;
}

/// Keeps backup-passphrase and vault-password entry in one route. This avoids
/// stacking/dismissing consecutive dialogs while Android's activity and
/// inherited-widget tree are changing after the system document picker.
class PortableRestoreCredentialsPage extends StatefulWidget {
  const PortableRestoreCredentialsPage({
    super.key,
    required this.backupBytes,
    required this.crypto,
  });

  final Uint8List backupBytes;
  final VaultCrypto crypto;

  @override
  State<PortableRestoreCredentialsPage> createState() =>
      _PortableRestoreCredentialsPageState();
}

class _PortableRestoreCredentialsPageState
    extends State<PortableRestoreCredentialsPage> {
  final _backupPassphrase = TextEditingController();
  final _masterPassword = TextEditingController();
  final _focusNode = FocusNode();
  bool _masterStage = false;
  bool _busy = false;
  bool _obscure = true;
  String? _error;
  VaultBackupBundle? _bundle;

  @override
  void dispose() {
    _backupPassphrase.dispose();
    _masterPassword.dispose();
    _focusNode.dispose();
    super.dispose();
  }

  Future<void> _continue() async {
    if (_busy) return;
    FocusManager.instance.primaryFocus?.unfocus();
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      if (!_masterStage) {
        final passphrase = _backupPassphrase.text;
        if (passphrase.trim().isEmpty) {
          throw const FormatException('Enter the backup passphrase.');
        }
        final bundle = await PortableVaultBackupService(
          RustCryptoProvider(),
        ).importBackup(
          backupFile: widget.backupBytes,
          backupPassphrase: passphrase,
        );
        if (!mounted) return;
        setState(() {
          _bundle = bundle;
          _masterStage = true;
          _backupPassphrase.clear();
          _obscure = true;
        });
        return;
      }

      final bundle = _bundle;
      if (bundle == null || bundle.vaultEnvelope == null) {
        throw const FormatException('The decrypted backup envelope is missing.');
      }
      final password = _masterPassword.text;
      if (password.isEmpty) {
        throw const FormatException('Enter the vault master password.');
      }
      final session = await widget.crypto.unlockWithPassword(
        password: password,
        envelope: bundle.vaultEnvelope!,
      );
      if (session.envelope['vaultId'] != bundle.vaultEnvelope!['vaultId']) {
        session.clear();
        throw const FormatException('Unlocked vault identity does not match backup.');
      }
      if (!mounted) {
        session.clear();
        return;
      }
      Navigator.of(context).pop(
        PortableRestoreCredentials(bundle: bundle, session: session),
      );
    } catch (error) {
      if (mounted) setState(() => _error = _friendlyError(error));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  String _friendlyError(Object error) {
    final message = error.toString();
    if (message.contains('Master password did not authenticate')) {
      return 'The master password was not accepted. Check it and try again.';
    }
    if (message.contains('SecretBoxAuthenticationError') ||
        message.contains('DEK unwrapping')) {
      return 'The backup passphrase could not authenticate this backup. Check the passphrase and original backup file.';
    }
    return message.replaceFirst('Bad state: ', '');
  }

  @override
  Widget build(BuildContext context) {
    final title = _masterStage
        ? 'Unlock imported vault'
        : 'Decrypt portable backup';
    final subtitle = _masterStage
        ? 'Enter the master password used when this vault was created.'
        : 'Enter the separate passphrase used to protect this backup file.';
    return Scaffold(
      appBar: AppBar(
        title: const Text('Restore portable vault'),
        leading: IconButton(
          tooltip: 'Cancel restore',
          icon: const Icon(Icons.close),
          onPressed: _busy ? null : () => Navigator.of(context).pop(),
        ),
      ),
      body: SafeArea(
        child: LayoutBuilder(
          builder: (context, constraints) => SingleChildScrollView(
            keyboardDismissBehavior: ScrollViewKeyboardDismissBehavior.onDrag,
            padding: const EdgeInsets.fromLTRB(24, 24, 24, 32),
            child: ConstrainedBox(
              constraints: BoxConstraints(minHeight: constraints.maxHeight - 56),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                mainAxisAlignment: MainAxisAlignment.center,
                children: [
                  const Icon(Icons.lock_reset, size: 56),
                  const SizedBox(height: 24),
                  Text(title, style: Theme.of(context).textTheme.headlineSmall,
                    textAlign: TextAlign.center),
                  const SizedBox(height: 12),
                  Text(subtitle, textAlign: TextAlign.center),
                  const SizedBox(height: 28),
                  TextField(
                    controller: _masterStage ? _masterPassword : _backupPassphrase,
                    focusNode: _focusNode,
                    autofocus: true,
                    obscureText: _obscure,
                    autocorrect: false,
                    enableSuggestions: false,
                    textInputAction: TextInputAction.done,
                    onSubmitted: (_) => _continue(),
                    decoration: InputDecoration(
                      labelText: _masterStage ? 'Vault master password' : 'Backup passphrase',
                      border: const OutlineInputBorder(),
                      suffixIcon: IconButton(
                        tooltip: _obscure ? 'Show password' : 'Hide password',
                        onPressed: () => setState(() => _obscure = !_obscure),
                        icon: Icon(_obscure ? Icons.visibility : Icons.visibility_off),
                      ),
                    ),
                  ),
                  if (_error != null) ...[
                    const SizedBox(height: 16),
                    Semantics(
                      liveRegion: true,
                      child: Text(_error!, style: TextStyle(
                        color: Theme.of(context).colorScheme.error,
                      )),
                    ),
                  ],
                  const SizedBox(height: 24),
                  FilledButton(
                    onPressed: _busy ? null : _continue,
                    child: _busy
                        ? const SizedBox(width: 20, height: 20,
                            child: CircularProgressIndicator(strokeWidth: 2))
                        : Text(_masterStage ? 'Unlock vault' : 'Decrypt backup'),
                  ),
                  const SizedBox(height: 12),
                  TextButton(
                    onPressed: _busy
                        ? null
                        : () => Navigator.of(context).pop(),
                    child: const Text('Cancel restore'),
                  ),
                  if (_masterStage) ...[
                    const SizedBox(height: 8),
                    const Text(
                      'The backup is decrypted. Your existing vault has not been changed.',
                      textAlign: TextAlign.center,
                    ),
                  ],
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
