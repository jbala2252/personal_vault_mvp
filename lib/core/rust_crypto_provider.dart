import 'dart:ffi' as ffi;
import 'dart:io' show File, Platform;
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'crypto_provider.dart';

/// Dart FFI adapter for the RustCrypto-based native library.
///
/// Key bytes cross the FFI boundary for the duration of a call. This adapter
/// minimizes copies and clears its native allocations, but Dart/VM copies and
/// garbage-collected memory cannot be guaranteed to be zeroized.
class RustCryptoProvider implements CryptoProvider {
  RustCryptoProvider({ffi.DynamicLibrary? library})
    : _library = library ?? _openLibrary() {
    _abiVersion = _library.lookupFunction<_VersionNative, _VersionDart>(
      'pvault_abi_version',
    );
    _random = _library.lookupFunction<_RandomNative, _RandomDart>(
      'pvault_random_bytes',
    );
    _deriveKek = _library.lookupFunction<_DeriveKekNative, _DeriveKekDart>(
      'pvault_derive_kek',
    );
    _generateDek = _library
        .lookupFunction<_GenerateDekNative, _GenerateDekDart>(
          'pvault_generate_dek',
        );
    _deriveCategoryKey = _library
        .lookupFunction<_DeriveCategoryKeyNative, _DeriveCategoryKeyDart>(
          'pvault_derive_category_key',
        );
    _encryptAead = _library.lookupFunction<_AeadNative, _AeadDart>(
      'pvault_aes256gcm_encrypt',
    );
    _decryptAead = _library.lookupFunction<_AeadNative, _AeadDart>(
      'pvault_aes256gcm_decrypt',
    );
    _wrapKey = _library.lookupFunction<_WrapKeyNative, _WrapKeyDart>(
      'pvault_wrap_key',
    );
    _unwrapKey = _library.lookupFunction<_UnwrapKeyNative, _UnwrapKeyDart>(
      'pvault_unwrap_key',
    );
    _zeroize = _library.lookupFunction<_ZeroizeNative, _ZeroizeDart>(
      'pvault_zeroize',
    );
  }

  final ffi.DynamicLibrary _library;
  late final _VersionDart _abiVersion;
  late final _RandomDart _random;
  late final _DeriveKekDart _deriveKek;
  late final _GenerateDekDart _generateDek;
  late final _DeriveCategoryKeyDart _deriveCategoryKey;
  late final _AeadDart _encryptAead;
  late final _AeadDart _decryptAead;
  late final _WrapKeyDart _wrapKey;
  late final _UnwrapKeyDart _unwrapKey;
  late final _ZeroizeDart _zeroize;

  static ffi.DynamicLibrary _openLibrary() {
    if (Platform.isAndroid || Platform.isLinux) {
      // Android resolves this from the APK's native library directory.
      return ffi.DynamicLibrary.open('libvault_crypto_core.so');
    }
    final executableDirectory = File(Platform.resolvedExecutable).parent.path;
    if (Platform.isWindows) {
      return ffi.DynamicLibrary.open(
        '$executableDirectory\\vault_crypto_core.dll',
      );
    }
    if (Platform.isMacOS) {
      // Flutter macOS embeds native dynamic libraries in Contents/Frameworks.
      final contentsDirectory = File(
        Platform.resolvedExecutable,
      ).parent.parent.path;
      return ffi.DynamicLibrary.open(
        '$contentsDirectory/Frameworks/libvault_crypto_core.dylib',
      );
    }
    if (Platform.isIOS) {
      return ffi.DynamicLibrary.process();
    }
    throw UnsupportedError('No Rust crypto library mapping for this platform.');
  }

  @override
  Future<int> get abiVersion async => _abiVersion();

  @override
  Future<bool> get isNativeCoreAvailable async {
    try {
      return _abiVersion() == 2;
    } catch (_) {
      return false;
    }
  }

  @override
  Future<Uint8List> randomBytes(int length) async {
    if (length < 1 || length > 65536) {
      throw ArgumentError.value(length, 'length');
    }
    final out = calloc<ffi.Uint8>(length);
    try {
      _check(_random(out, length), 'random bytes');
      return Uint8List.fromList(out.asTypedList(length));
    } finally {
      _zeroize(out, length);
      calloc.free(out);
    }
  }

  @override
  Future<Uint8List> deriveKek({
    required Uint8List passwordUtf8,
    required Uint8List salt,
  }) async {
    if (passwordUtf8.isEmpty ||
        passwordUtf8.length > 4096 ||
        salt.length != 16) {
      throw ArgumentError(
        'Password must be 1..4096 bytes and salt exactly 16 bytes.',
      );
    }
    final password = _copyIn(passwordUtf8);
    final saltPtr = _copyIn(salt);
    final output = calloc<ffi.Uint8>(32);
    try {
      _check(
        _deriveKek(
          password,
          passwordUtf8.length,
          saltPtr,
          salt.length,
          output,
          32,
        ),
        'Argon2id',
      );
      return Uint8List.fromList(output.asTypedList(32));
    } finally {
      _clearFree(password, passwordUtf8.length);
      _clearFree(saltPtr, salt.length);
      _clearFree(output, 32);
    }
  }

  @override
  Future<Uint8List> generateDek() async {
    final output = calloc<ffi.Uint8>(32);
    try {
      _check(_generateDek(output, 32), 'DEK generation');
      return Uint8List.fromList(output.asTypedList(32));
    } finally {
      _clearFree(output, 32);
    }
  }

  @override
  Future<Uint8List> deriveCategoryKey({
    required Uint8List vaultKey,
    required Uint8List context,
  }) async {
    if (vaultKey.length != 32 || context.isEmpty || context.length > 256) {
      throw ArgumentError(
        'Vault key must be 32 bytes and category context 1..256 bytes.',
      );
    }
    final key = _copyIn(vaultKey);
    final info = _copyIn(context);
    final output = calloc<ffi.Uint8>(32);
    try {
      _check(
        _deriveCategoryKey(key, 32, info, context.length, output, 32),
        'category key derivation',
      );
      return Uint8List.fromList(output.asTypedList(32));
    } finally {
      _clearFree(key, 32);
      _clearFree(info, context.length);
      _clearFree(output, 32);
    }
  }

  @override
  Future<Uint8List> encryptAead({
    required Uint8List key,
    required Uint8List nonce,
    required Uint8List aad,
    required Uint8List plaintext,
  }) => _runAead(_encryptAead, key, nonce, aad, plaintext, decrypt: false);

  @override
  Future<Uint8List> decryptAead({
    required Uint8List key,
    required Uint8List nonce,
    required Uint8List aad,
    required Uint8List ciphertextAndTag,
  }) =>
      _runAead(_decryptAead, key, nonce, aad, ciphertextAndTag, decrypt: true);

  Future<Uint8List> _runAead(
    _AeadDart operation,
    Uint8List key,
    Uint8List nonce,
    Uint8List aad,
    Uint8List input, {
    required bool decrypt,
  }) async {
    if (key.length != 32 ||
        nonce.length != 12 ||
        aad.length > 64 * 1024 ||
        input.length > 64 * 1024 * 1024 ||
        (decrypt && input.length < 16)) {
      throw ArgumentError('Invalid AES-256-GCM input dimensions.');
    }
    final k = _copyIn(key),
        n = _copyIn(nonce),
        a = _copyIn(aad),
        i = _copyIn(input);
    final capacity = decrypt ? input.length - 16 : input.length + 16;
    final output = calloc<ffi.Uint8>(capacity == 0 ? 1 : capacity);
    final outputLength = calloc<ffi.IntPtr>();
    try {
      _check(
        operation(
          k,
          32,
          n,
          12,
          a,
          aad.length,
          i,
          input.length,
          output,
          capacity,
          outputLength,
        ),
        decrypt ? 'AES-GCM decrypt' : 'AES-GCM encrypt',
      );
      if (outputLength.value < 0 || outputLength.value > capacity) {
        throw StateError('Native core returned invalid output length.');
      }
      return Uint8List.fromList(output.asTypedList(outputLength.value));
    } finally {
      _clearFree(k, 32);
      _clearFree(n, 12);
      _clearFree(a, aad.length);
      _clearFree(i, input.length);
      _clearFree(output, capacity);
      calloc.free(outputLength);
    }
  }

  @override
  Future<Uint8List> wrapKey({
    required Uint8List kek,
    required Uint8List nonce,
    required Uint8List aad,
    required Uint8List dek,
  }) async {
    _validateEnvelopeInputs(kek, nonce, aad, dek);
    final k = _copyIn(kek),
        n = _copyIn(nonce),
        a = _copyIn(aad),
        d = _copyIn(dek);
    final output = calloc<ffi.Uint8>(48);
    final outputLength = calloc<ffi.IntPtr>();
    try {
      _check(
        _wrapKey(k, 32, n, 12, a, aad.length, d, 32, output, 48, outputLength),
        'DEK wrapping',
      );
      if (outputLength.value != 48) {
        throw StateError('Native core returned invalid wrapped-key length.');
      }
      return Uint8List.fromList(output.asTypedList(48));
    } finally {
      _clearFree(k, 32);
      _clearFree(n, 12);
      _clearFree(a, aad.length);
      _clearFree(d, 32);
      _clearFree(output, 48);
      calloc.free(outputLength);
    }
  }

  @override
  Future<Uint8List> unwrapKey({
    required Uint8List kek,
    required Uint8List nonce,
    required Uint8List aad,
    required Uint8List wrappedDek,
  }) async {
    if (kek.length != 32 ||
        nonce.length != 12 ||
        wrappedDek.length != 48 ||
        aad.length > 1024) {
      throw ArgumentError('Invalid key-envelope dimensions.');
    }
    final k = _copyIn(kek),
        n = _copyIn(nonce),
        a = _copyIn(aad),
        w = _copyIn(wrappedDek);
    final output = calloc<ffi.Uint8>(32);
    try {
      _check(
        _unwrapKey(k, 32, n, 12, a, aad.length, w, 48, output, 32),
        'DEK unwrapping',
      );
      return Uint8List.fromList(output.asTypedList(32));
    } finally {
      _clearFree(k, 32);
      _clearFree(n, 12);
      _clearFree(a, aad.length);
      _clearFree(w, 48);
      _clearFree(output, 32);
    }
  }

  static void _validateEnvelopeInputs(
    Uint8List kek,
    Uint8List nonce,
    Uint8List aad,
    Uint8List dek,
  ) {
    if (kek.length != 32 ||
        nonce.length != 12 ||
        dek.length != 32 ||
        aad.length > 1024) {
      throw ArgumentError('Invalid key-envelope dimensions.');
    }
  }

  ffi.Pointer<ffi.Uint8> _copyIn(Uint8List bytes) {
    final ptr = calloc<ffi.Uint8>(bytes.isEmpty ? 1 : bytes.length);
    if (bytes.isNotEmpty) ptr.asTypedList(bytes.length).setAll(0, bytes);
    return ptr;
  }

  void _clearFree(ffi.Pointer<ffi.Uint8> ptr, int length) {
    if (length > 0) _zeroize(ptr, length);
    calloc.free(ptr);
  }

  static void _check(int code, String operation) {
    if (code != 0) throw StateError('Native $operation failed (code $code).');
  }
}

typedef _DeriveCategoryKeyNative =
    ffi.Int32 Function(
      ffi.Pointer<ffi.Uint8>,
      ffi.IntPtr,
      ffi.Pointer<ffi.Uint8>,
      ffi.IntPtr,
      ffi.Pointer<ffi.Uint8>,
      ffi.IntPtr,
    );
typedef _DeriveCategoryKeyDart =
    int Function(
      ffi.Pointer<ffi.Uint8>,
      int,
      ffi.Pointer<ffi.Uint8>,
      int,
      ffi.Pointer<ffi.Uint8>,
      int,
    );
typedef _VersionNative = ffi.Uint32 Function();
typedef _VersionDart = int Function();
typedef _RandomNative = ffi.Int32 Function(ffi.Pointer<ffi.Uint8>, ffi.IntPtr);
typedef _RandomDart = int Function(ffi.Pointer<ffi.Uint8>, int);
typedef _DeriveKekNative =
    ffi.Int32 Function(
      ffi.Pointer<ffi.Uint8>,
      ffi.IntPtr,
      ffi.Pointer<ffi.Uint8>,
      ffi.IntPtr,
      ffi.Pointer<ffi.Uint8>,
      ffi.IntPtr,
    );
typedef _DeriveKekDart =
    int Function(
      ffi.Pointer<ffi.Uint8>,
      int,
      ffi.Pointer<ffi.Uint8>,
      int,
      ffi.Pointer<ffi.Uint8>,
      int,
    );
typedef _GenerateDekNative =
    ffi.Int32 Function(ffi.Pointer<ffi.Uint8>, ffi.IntPtr);
typedef _GenerateDekDart = int Function(ffi.Pointer<ffi.Uint8>, int);
typedef _WrapKeyNative =
    ffi.Int32 Function(
      ffi.Pointer<ffi.Uint8>,
      ffi.IntPtr,
      ffi.Pointer<ffi.Uint8>,
      ffi.IntPtr,
      ffi.Pointer<ffi.Uint8>,
      ffi.IntPtr,
      ffi.Pointer<ffi.Uint8>,
      ffi.IntPtr,
      ffi.Pointer<ffi.Uint8>,
      ffi.IntPtr,
      ffi.Pointer<ffi.IntPtr>,
    );
typedef _WrapKeyDart =
    int Function(
      ffi.Pointer<ffi.Uint8>,
      int,
      ffi.Pointer<ffi.Uint8>,
      int,
      ffi.Pointer<ffi.Uint8>,
      int,
      ffi.Pointer<ffi.Uint8>,
      int,
      ffi.Pointer<ffi.Uint8>,
      int,
      ffi.Pointer<ffi.IntPtr>,
    );
typedef _AeadNative =
    ffi.Int32 Function(
      ffi.Pointer<ffi.Uint8>,
      ffi.IntPtr,
      ffi.Pointer<ffi.Uint8>,
      ffi.IntPtr,
      ffi.Pointer<ffi.Uint8>,
      ffi.IntPtr,
      ffi.Pointer<ffi.Uint8>,
      ffi.IntPtr,
      ffi.Pointer<ffi.Uint8>,
      ffi.IntPtr,
      ffi.Pointer<ffi.IntPtr>,
    );
typedef _AeadDart =
    int Function(
      ffi.Pointer<ffi.Uint8>,
      int,
      ffi.Pointer<ffi.Uint8>,
      int,
      ffi.Pointer<ffi.Uint8>,
      int,
      ffi.Pointer<ffi.Uint8>,
      int,
      ffi.Pointer<ffi.Uint8>,
      int,
      ffi.Pointer<ffi.IntPtr>,
    );
typedef _UnwrapKeyNative =
    ffi.Int32 Function(
      ffi.Pointer<ffi.Uint8>,
      ffi.IntPtr,
      ffi.Pointer<ffi.Uint8>,
      ffi.IntPtr,
      ffi.Pointer<ffi.Uint8>,
      ffi.IntPtr,
      ffi.Pointer<ffi.Uint8>,
      ffi.IntPtr,
      ffi.Pointer<ffi.Uint8>,
      ffi.IntPtr,
    );
typedef _UnwrapKeyDart =
    int Function(
      ffi.Pointer<ffi.Uint8>,
      int,
      ffi.Pointer<ffi.Uint8>,
      int,
      ffi.Pointer<ffi.Uint8>,
      int,
      ffi.Pointer<ffi.Uint8>,
      int,
      ffi.Pointer<ffi.Uint8>,
      int,
    );
typedef _ZeroizeNative = ffi.Void Function(ffi.Pointer<ffi.Uint8>, ffi.IntPtr);
typedef _ZeroizeDart = void Function(ffi.Pointer<ffi.Uint8>, int);
