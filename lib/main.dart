import 'dart:async';
import 'dart:math';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:file_picker/file_picker.dart';
import 'dart:convert';
import 'dart:typed_data';
import 'package:uuid/uuid.dart';

import 'vault_crypto.dart';
import 'device_unlock.dart';
import 'vault_store.dart';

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
          colorScheme: ColorScheme.fromSeed(seedColor: const Color(0xFF315C78), brightness: Brightness.dark),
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
  bool _hasVault = false;
  bool _busy = true;
  bool _useRecovery = false;
  bool _showSecrets = false;
  bool _deviceUnlockEnabled = false;
  String _filter = '';
  String? _error;
  Timer? _clipboardTimer;
  Timer? _idleTimer;
  static const _idleDuration = Duration(minutes: 5);

  Map<String, dynamic> get _payload => _session?.payload ?? {'entries': <dynamic>[]};

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _init();
  }

  Future<void> _init() async {
    try {
      _hasVault = await _store.exists();
      _deviceUnlockEnabled = _hasVault && await _deviceUnlock.isEnabled;
    } catch (_) { _error = 'Could not access local vault storage.'; }
    if (mounted) setState(() => _busy = false);
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.paused || state == AppLifecycleState.detached) _lock();
  }

  void _activity() {
    _idleTimer?.cancel();
    if (_session != null) _idleTimer = Timer(_idleDuration, _lock);
  }

  Future<void> _setup() async {
    final pass = _password.text;
    if (pass != _confirmPassword.text) { setState(() => _error = 'Master password confirmation does not match.'); return; }
    if (pass.length < 14) { setState(() => _error = 'Use a master password with at least 14 characters.'); return; }
    setState(() { _busy = true; _error = null; });
    try {
      final creation = await _crypto.createVault(password: pass, payload: {'entries': <dynamic>[]});
      await _store.writeEnvelope(creation.envelope);
      _password.clear();
      _confirmPassword.clear();
      _session = creation.session;
      if (!mounted) return;
      setState(() {});
      await _showRecoveryKey(creation.recoveryKey);
      _activity();
    } catch (e) { if (mounted) setState(() => _error = 'Vault setup failed: $e'); }
    finally { if (mounted) setState(() => _busy = false); }
  }

  Future<void> _showRecoveryKey(String key) async {
    await showDialog<void>(context: context, barrierDismissible: false, builder: (ctx) => AlertDialog(
      title: const Text('Save your recovery key'),
      content: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.start, children: [
        const Text('This key can recover your vault if you forget the master password. It is shown only once. Write it down and store it offline. Anyone with this key can unlock your vault.'),
        const SizedBox(height: 16), SelectableText(key, style: const TextStyle(fontFamily: 'monospace', fontWeight: FontWeight.bold)),
        const SizedBox(height: 12), OutlinedButton.icon(onPressed: () => Clipboard.setData(ClipboardData(text: key)), icon: const Icon(Icons.copy), label: const Text('Copy recovery key')),
      ]),
      actions: [FilledButton(onPressed: () => Navigator.pop(ctx), child: const Text('I saved it safely'))],
    ));
  }

  Future<void> _unlock() async {
    setState(() { _busy = true; _error = null; });
    try {
      final envelope = await _store.readEnvelope();
      _session = _useRecovery
          ? await _crypto.unlockWithRecoveryKey(recoveryKey: _recovery.text, envelope: envelope)
          : await _crypto.unlockWithPassword(password: _password.text, envelope: envelope);
      _password.clear();
      _recovery.clear();
      if (mounted) setState(() {});
      _activity();
    } catch (_) { if (mounted) setState(() => _error = 'Unable to unlock. Check your credentials or vault file.'); }
    finally { if (mounted) setState(() => _busy = false); }
  }

  Future<void> _unlockWithDevice() async {
    setState(() { _busy = true; _error = null; });
    try {
      final envelope = await _store.readEnvelope();
      final key = await _deviceUnlock.unlock();
      _session = await _crypto.unlockWithDeviceKey(vaultKeyBytes: key, envelope: envelope);
      for (var i = 0; i < key.length; i++) { key[i] = 0; }
      if (mounted) setState(() {});
      _activity();
    } catch (_) {
      if (mounted) setState(() => _error = 'Device authentication failed or device unlock is unavailable. Use your master password.');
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
        ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Device unlock enabled on this device. Keep your master password and recovery key.')));
      }
    } catch (e) {
      if (mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Could not enable device unlock: $e')));
    }
  }

  Future<void> _disableDeviceUnlock() async {
    try {
      await _deviceUnlock.disable();
      _deviceUnlockEnabled = false;
      if (mounted) setState(() {});
    } catch (e) {
      if (mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Could not disable device unlock: $e')));
    }
  }

  Future<void> _exportEncryptedBackup() async {
    try {
      final envelope = await _store.readEnvelope();
      final bytes = Uint8List.fromList(utf8.encode(jsonEncode(envelope)));
      final saved = await FilePicker.saveFile(
        fileName: 'personal-vault-backup.pvault',
        bytes: bytes,
        mimeType: 'application/octet-stream',
        dialogTitle: 'Save encrypted Personal Vault backup',
      );
      if (saved != null && mounted) {
        ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Encrypted backup exported. Store it somewhere private.')));
      }
    } catch (e) {
      if (mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Backup export failed: $e')));
    }
  }

  Future<void> _importEncryptedBackup() async {
    try {
      final file = await FilePicker.pickFile(type: FileType.custom, allowedExtensions: ['pvault']);
      if (file == null) return;
      final raw = await file.readAsBytes();
      if (raw.length > 20 * 1024 * 1024) throw const FormatException('Backup file is too large.');
      final decoded = jsonDecode(utf8.decode(raw));
      if (decoded is! Map) throw const FormatException('Invalid backup file.');
      final envelope = Map<String, dynamic>.from(decoded);
      final passwordController = TextEditingController();
      final password = await showDialog<String>(context: context, builder: (ctx) => AlertDialog(
        title: const Text('Verify backup'),
        content: TextField(controller: passwordController, obscureText: true, autofocus: true, decoration: const InputDecoration(labelText: 'Backup master password')),
        actions: [TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('Cancel')), FilledButton(onPressed: () => Navigator.pop(ctx, passwordController.text), child: const Text('Verify and restore'))],
      ));
      passwordController.dispose();
      if (password == null || password.isEmpty) return;
      final restored = await _crypto.unlockWithPassword(password: password, envelope: envelope);
      final replace = await showDialog<bool>(context: context, builder: (ctx) => AlertDialog(
        title: const Text('Replace local vault?'),
        content: const Text('This replaces the vault currently stored on this device with the verified backup.'),
        actions: [TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('Cancel')), FilledButton(onPressed: () => Navigator.pop(ctx, true), child: const Text('Replace vault'))],
      ));
      if (replace != true) { restored.clear(); return; }
      _session?.clear();
      await _deviceUnlock.disable();
      await _store.writeEnvelope(envelope);
      _session = restored;
      _hasVault = true;
      _deviceUnlockEnabled = false;
      if (mounted) {
        setState(() {});
        _activity();
        ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Encrypted backup restored successfully. Re-enable device unlock on this device if desired.')));
      }
    } catch (_) {
      if (mounted) ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Backup restore failed. Check the file and master password.')));
    }
  }

  Future<void> _changeMasterPassword() async {
    final session = _session;
    if (session == null) return;
    final controller = TextEditingController();
    final confirmed = await showDialog<String>(context: context, builder: (ctx) => AlertDialog(
      title: const Text('Change master password'),
      content: TextField(controller: controller, obscureText: true, autofocus: true, decoration: const InputDecoration(labelText: 'New passphrase (14+ characters)')),
      actions: [TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('Cancel')), FilledButton(onPressed: () => Navigator.pop(ctx, controller.text), child: const Text('Change'))],
    ));
    controller.dispose();
    if (confirmed == null) return;
    try {
      await _crypto.changeMasterPassword(session: session, newPassword: confirmed);
      await _store.writeEnvelope(session.envelope);
      if (mounted) ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Master password changed. Keep your recovery key safe.')));
    } catch (e) {
      if (mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Could not change password: $e')));
    }
  }

  Future<void> _save() async {
    final session = _session;
    if (session == null) return;
    final envelope = await _crypto.savePayload(session, _payload);
    await _store.writeEnvelope(envelope);
    _activity();
  }

  Future<void> _addOrEdit({Map<String, dynamic>? existing}) async {
    final result = await showDialog<Map<String, String>>(
      context: context,
      builder: (_) => EntryDialog(existing: existing),
    );
    if (result == null || _session == null) return;
    final entries = List<Map<String, dynamic>>.from((_payload['entries'] as List).map((e) => Map<String, dynamic>.from(e as Map)));
    final id = existing?['id']?.toString() ?? const Uuid().v4();
    final item = {'id': id, 'title': result['title'], 'category': result['category'], 'username': result['username'], 'secret': result['secret'], 'notes': result['notes'] ?? ''};
    final index = entries.indexWhere((e) => e['id'] == id);
    if (index >= 0) { entries[index] = item; } else { entries.add(item); }
    _payload['entries'] = entries;
    try { await _save(); if (mounted) setState(() {}); }
    catch (e) { if (mounted) setState(() => _error = 'Could not save entry: $e'); }
  }

  Future<void> _deleteEntry(Map<String, dynamic> entry) async {
    final confirmed = await showDialog<bool>(context: context, builder: (ctx) => AlertDialog(
      title: const Text('Delete this item?'), content: Text('Delete ${entry['title']} from your vault?'),
      actions: [TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('Cancel')), FilledButton(onPressed: () => Navigator.pop(ctx, true), child: const Text('Delete'))],
    ));
    if (confirmed != true) return;
    final entries = List<Map<String, dynamic>>.from((_payload['entries'] as List).map((e) => Map<String, dynamic>.from(e as Map)));
    entries.removeWhere((e) => e['id'] == entry['id']);
    _payload['entries'] = entries;
    await _save();
    if (mounted) setState(() {});
  }

  String _generatePassword() {
    const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%^&*()-_=+';
    final random = Random.secure();
    return List.generate(24, (_) => chars[random.nextInt(chars.length)]).join();
  }

  Future<void> _copySecret(String secret) async {
    await Clipboard.setData(ClipboardData(text: secret));
    _clipboardTimer?.cancel();
    _clipboardTimer = Timer(const Duration(seconds: 30), () => Clipboard.setData(const ClipboardData(text: '')));
    _activity();
    if (mounted) ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Copied. Clipboard clears in 30 seconds.')));
  }

  void _lock() {
    _clipboardTimer?.cancel();
    _idleTimer?.cancel();
    Clipboard.setData(const ClipboardData(text: ''));
    _session?.clear();
    _session = null;
    if (mounted) setState(() {});
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _password.dispose();
    _confirmPassword.dispose();
    _recovery.dispose();
    _clipboardTimer?.cancel();
    _idleTimer?.cancel();
    _session?.clear();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    if (_busy) return const Scaffold(body: Center(child: CircularProgressIndicator()));
    if (_session == null) return Scaffold(body: Center(child: ConstrainedBox(
      constraints: const BoxConstraints(maxWidth: 440),
      child: Padding(padding: const EdgeInsets.all(28), child: Column(mainAxisSize: MainAxisSize.min, children: [
        const Icon(Icons.shield_lock_outlined, size: 64), const SizedBox(height: 18),
        Text(_hasVault ? 'Unlock your vault' : 'Create your vault', style: Theme.of(context).textTheme.headlineMedium),
        const SizedBox(height: 8), const Text('Your secrets are encrypted locally. Your master password is never stored.'),
        const SizedBox(height: 24),
        if (_hasVault && _useRecovery) TextField(controller: _recovery, decoration: const InputDecoration(labelText: 'Recovery key', border: OutlineInputBorder()), minLines: 2, maxLines: 3),
        if (!_hasVault || !_useRecovery) TextField(controller: _password, obscureText: true, onSubmitted: (_) => _hasVault ? _unlock() : _setup(), decoration: InputDecoration(labelText: 'Master password', border: const OutlineInputBorder(), helperText: _hasVault ? null : 'Use at least 14 characters.')),
        if (!_hasVault) Padding(padding: const EdgeInsets.only(top: 12), child: TextField(controller: _confirmPassword, obscureText: true, onSubmitted: (_) => _setup(), decoration: const InputDecoration(labelText: 'Confirm master password', border: OutlineInputBorder()))),
        if (_hasVault) Align(alignment: Alignment.centerRight, child: TextButton(onPressed: () => setState(() { _useRecovery = !_useRecovery; _error = null; }), child: Text(_useRecovery ? 'Use master password' : 'Use recovery key'))),
        if (_hasVault && _deviceUnlockEnabled && !_useRecovery) Padding(padding: const EdgeInsets.only(top: 8), child: SizedBox(width: double.infinity, child: OutlinedButton.icon(onPressed: _unlockWithDevice, icon: const Icon(Icons.fingerprint), label: const Text('Unlock with device authentication')))),
        if (_error != null) Padding(padding: const EdgeInsets.only(top: 12), child: Text(_error!, style: const TextStyle(color: Colors.redAccent))),
        const SizedBox(height: 18), SizedBox(width: double.infinity, child: FilledButton(onPressed: _hasVault ? _unlock : _setup, child: Text(_hasVault ? 'Unlock with master password' : 'Create encrypted vault'))),
      ])),
    )));

    final entries = List<Map<String, dynamic>>.from((_payload['entries'] as List).map((e) => Map<String, dynamic>.from(e as Map)));
    final visible = entries.where((e) => '${e['title']} ${e['category']} ${e['username']}'.toLowerCase().contains(_filter.toLowerCase())).toList();
    return Listener(onPointerDown: (_) => _activity(), child: Scaffold(
      appBar: AppBar(title: const Text('Personal Vault'), actions: [PopupMenuButton<String>(onSelected: (v) { if (v == 'password') _changeMasterPassword(); if (v == 'lock') _lock(); if (v == 'deviceOn') _enableDeviceUnlock(); if (v == 'deviceOff') _disableDeviceUnlock(); if (v == 'export') _exportEncryptedBackup(); if (v == 'import') _importEncryptedBackup(); }, itemBuilder: (_) => [const PopupMenuItem(value: 'password', child: Text('Change master password')), PopupMenuItem(value: _deviceUnlockEnabled ? 'deviceOff' : 'deviceOn', child: Text(_deviceUnlockEnabled ? 'Disable device unlock' : 'Enable fingerprint / device unlock')), const PopupMenuDivider(), const PopupMenuItem(value: 'export', child: Text('Export encrypted backup')), const PopupMenuItem(value: 'import', child: Text('Restore encrypted backup')), const PopupMenuDivider(), const PopupMenuItem(value: 'lock', child: Text('Lock vault'))])]),
      floatingActionButton: FloatingActionButton.extended(onPressed: () => _addOrEdit(), icon: const Icon(Icons.add), label: const Text('Add secret')),
      body: Column(children: [
        Container(width: double.infinity, margin: const EdgeInsets.fromLTRB(16, 12, 16, 8), padding: const EdgeInsets.all(14), decoration: BoxDecoration(color: const Color(0xFF1D303D), borderRadius: BorderRadius.circular(16)), child: const Row(children: [Icon(Icons.verified_user_outlined, size: 30), SizedBox(width: 12), Expanded(child: Text('Encrypted local vault • Auto-lock after 5 minutes', style: TextStyle(fontWeight: FontWeight.w600)))])),
        Padding(padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 6), child: TextField(decoration: const InputDecoration(prefixIcon: Icon(Icons.search), hintText: 'Search vault', border: OutlineInputBorder()), onChanged: (v) => setState(() => _filter = v))),
        if (_error != null) Padding(padding: const EdgeInsets.all(8), child: Text(_error!, style: const TextStyle(color: Colors.redAccent))),
        Expanded(child: visible.isEmpty ? const Center(child: Text('No matching items. Add your first secure item.')) : ListView.builder(itemCount: visible.length, itemBuilder: (context, i) {
          final entry = visible[i];
          return Card(margin: const EdgeInsets.symmetric(horizontal: 16, vertical: 5), child: ListTile(
            leading: const CircleAvatar(child: Icon(Icons.key)), title: Text(entry['title']?.toString() ?? 'Untitled'), subtitle: Text('${entry['category']} • ${entry['username'] ?? ''}'),
            trailing: PopupMenuButton<String>(onSelected: (v) { if (v == 'copy') _copySecret(entry['secret']?.toString() ?? ''); if (v == 'edit') _addOrEdit(existing: entry); if (v == 'delete') _deleteEntry(entry); }, itemBuilder: (_) => const [PopupMenuItem(value: 'copy', child: Text('Copy secret')), PopupMenuItem(value: 'edit', child: Text('Edit')), PopupMenuItem(value: 'delete', child: Text('Delete'))]),
            onTap: () => _showEntry(entry),
          ));
        })),
      ]),
    ));
  }

  Future<void> _showEntry(Map<String, dynamic> entry) async {
    await showDialog<void>(context: context, builder: (ctx) => AlertDialog(
      title: Text(entry['title']?.toString() ?? 'Secret'),
      content: SelectableText('Category: ${entry['category'] ?? ''}\nUsername: ${entry['username'] ?? ''}\nSecret: ${entry['secret'] ?? ''}\nNotes: ${entry['notes'] ?? ''}'),
      actions: [TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('Close'))],
    ));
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
  void dispose() { _title.dispose(); _username.dispose(); _secret.dispose(); _notes.dispose(); super.dispose(); }
  @override
  Widget build(BuildContext context) => AlertDialog(
    title: Text(widget.existing == null ? 'Add vault item' : 'Edit vault item'),
    content: SizedBox(width: 420, child: SingleChildScrollView(child: Form(key: _form, child: Column(mainAxisSize: MainAxisSize.min, children: [
      TextFormField(controller: _title, decoration: const InputDecoration(labelText: 'Title'), validator: (v) => v == null || v.trim().isEmpty ? 'Required' : null),
      DropdownButtonFormField<String>(value: _category, decoration: const InputDecoration(labelText: 'Category'), items: ['Website', 'Bank', 'Card / PIN', 'API key', 'Secure note', 'Other'].map((v) => DropdownMenuItem(value: v, child: Text(v))).toList(), onChanged: (v) => setState(() => _category = v ?? 'Other')),
      TextFormField(controller: _username, decoration: const InputDecoration(labelText: 'Username / account (optional)')),
      TextFormField(controller: _secret, obscureText: _obscure, decoration: InputDecoration(labelText: 'Password / PIN / secret', suffixIcon: IconButton(icon: Icon(_obscure ? Icons.visibility : Icons.visibility_off), onPressed: () => setState(() => _obscure = !_obscure))), validator: (v) => v == null || v.isEmpty ? 'Required' : null),
      Align(alignment: Alignment.centerLeft, child: TextButton.icon(onPressed: () { const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%^&*()-_=+'; final r = Random.secure(); _secret.text = List.generate(24, (_) => chars[r.nextInt(chars.length)]).join(); }, icon: const Icon(Icons.auto_awesome), label: const Text('Generate strong password'))),
      TextFormField(controller: _notes, decoration: const InputDecoration(labelText: 'Notes (optional)'), maxLines: 2),
    ])))),
    actions: [TextButton(onPressed: () => Navigator.pop(context), child: const Text('Cancel')), FilledButton(onPressed: () { if (_form.currentState!.validate()) Navigator.pop(context, {'title': _title.text.trim(), 'category': _category, 'username': _username.text, 'secret': _secret.text, 'notes': _notes.text}); }, child: const Text('Save'))],
  );
}
