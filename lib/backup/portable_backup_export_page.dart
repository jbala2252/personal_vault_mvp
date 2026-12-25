import 'dart:convert';
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:material_ui/material_ui.dart';

/// One persistent route for portable-backup passphrase entry, backup creation,
/// and the platform save-file picker. This avoids stacking credential dialogs
/// and keeps export progress/errors in the same widget lifecycle.
class PortableBackupExportPage extends StatefulWidget {
  const PortableBackupExportPage({
    super.key,
    required this.createBackup,
  });

  final Future<Uint8List> Function(String passphrase) createBackup;

  @override
  State<PortableBackupExportPage> createState() =>
      _PortableBackupExportPageState();
}

class _PortableBackupExportPageState extends State<PortableBackupExportPage> {
  final _passphrase = TextEditingController();
  final _confirmPassphrase = TextEditingController();
  bool _busy = false;
  bool _obscure = true;
  String? _error;
  bool _saved = false;

  @override
  void dispose() {
    _passphrase.dispose();
    _confirmPassphrase.dispose();
    super.dispose();
  }

  Future<void> _createAndSave() async {
    if (_busy || _saved) return;
    FocusManager.instance.primaryFocus?.unfocus();
    final passphrase = _passphrase.text;
    if (utf8.encode(passphrase).length < 16 ||
        utf8.encode(passphrase).length > 4096) {
      setState(() => _error = 'Use a backup passphrase between 16 and 4096 UTF-8 bytes.');
      return;
    }
    if (passphrase != _confirmPassphrase.text) {
      setState(() => _error = 'The passphrases do not match.');
      return;
    }

    setState(() {
      _busy = true;
      _error = null;
    });
    Uint8List? backup;
    try {
      backup = await widget.createBackup(passphrase);
      if (!mounted) return;
      // The route remains mounted while the platform save picker is shown.
      final savedPath = await FilePicker.saveFile(
        dialogTitle: 'Save encrypted Personal Vault backup',
        fileName: 'personal-vault-backup.pvbackup',
        bytes: backup,
        mimeType: 'application/octet-stream',
        darwinOptions: const DarwinOptions(saveExtensions: ['pvbackup']),
        windowsOptions: const WindowsOptions(saveExtensions: ['pvbackup']),
        linuxOptions: const LinuxOptions(saveExtensions: ['pvbackup']),
      );
      if (!mounted) return;
      if (savedPath == null) {
        setState(() => _error = 'Backup was created but no file location was selected. You can try saving again.');
      } else {
        setState(() {
          _saved = true;
          _passphrase.clear();
          _confirmPassphrase.clear();
        });
      }
    } catch (error) {
      if (mounted) setState(() => _error = 'Backup export failed: $error');
    } finally {
      backup?.fillRange(0, backup.length, 0);
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    return Scaffold(
      appBar: AppBar(
        title: const Text('Export portable backup'),
        leading: IconButton(
          tooltip: 'Close export',
          onPressed: _busy ? null : () => Navigator.of(context).pop(_saved),
          icon: const Icon(Icons.close),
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
                mainAxisAlignment: MainAxisAlignment.center,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Icon(_saved ? Icons.verified_outlined : Icons.enhanced_encryption,
                      size: 56, color: colors.primary),
                  const SizedBox(height: 20),
                  Text(
                    _saved ? 'Backup saved' : 'Protect your backup',
                    style: Theme.of(context).textTheme.headlineSmall,
                    textAlign: TextAlign.center,
                  ),
                  const SizedBox(height: 12),
                  Text(
                    _saved
                        ? 'Your encrypted backup was saved. Keep its passphrase separately; it cannot be recovered if lost.'
                        : 'Choose a separate passphrase for this backup. You will need it when importing the file on another device.',
                    textAlign: TextAlign.center,
                  ),
                  if (!_saved) ...[
                    const SizedBox(height: 28),
                    TextField(
                      controller: _passphrase,
                      obscureText: _obscure,
                      autocorrect: false,
                      enableSuggestions: false,
                      decoration: InputDecoration(
                        labelText: 'Backup passphrase (16+ UTF-8 bytes)',
                        border: const OutlineInputBorder(),
                        suffixIcon: IconButton(
                          onPressed: () => setState(() => _obscure = !_obscure),
                          icon: Icon(_obscure ? Icons.visibility : Icons.visibility_off),
                        ),
                      ),
                    ),
                    const SizedBox(height: 16),
                    TextField(
                      controller: _confirmPassphrase,
                      obscureText: _obscure,
                      autocorrect: false,
                      enableSuggestions: false,
                      textInputAction: TextInputAction.done,
                      onSubmitted: (_) => _createAndSave(),
                      decoration: const InputDecoration(
                        labelText: 'Confirm backup passphrase',
                        border: OutlineInputBorder(),
                      ),
                    ),
                  ],
                  if (_error != null) ...[
                    const SizedBox(height: 16),
                    Semantics(
                      liveRegion: true,
                      child: Text(_error!, style: TextStyle(color: colors.error)),
                    ),
                  ],
                  const SizedBox(height: 24),
                  if (_saved)
                    FilledButton(
                      onPressed: () => Navigator.of(context).pop(true),
                      child: const Text('Done'),
                    )
                  else
                    FilledButton.icon(
                      onPressed: _busy ? null : _createAndSave,
                      icon: _busy
                          ? const SizedBox(width: 18, height: 18,
                              child: CircularProgressIndicator(strokeWidth: 2))
                          : const Icon(Icons.save_alt),
                      label: Text(_busy ? 'Creating and saving backup…' : 'Create and save backup'),
                    ),
                  if (!_saved) ...[
                    const SizedBox(height: 12),
                    TextButton(
                      onPressed: _busy ? null : () => Navigator.of(context).pop(false),
                      child: const Text('Cancel'),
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
