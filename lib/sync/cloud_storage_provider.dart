import 'dart:typed_data';
import 'sync_models.dart';

class ProviderAccountInfo {
  const ProviderAccountInfo({
    required this.providerId,
    required this.accountLabel,
    required this.appScopedStorage,
    required this.maxObjectBytes,
  });
  final String providerId;
  final String accountLabel;
  final bool appScopedStorage;
  final int maxObjectBytes;
}

class ProviderCapabilities {
  const ProviderCapabilities({
    required this.resumableUpload,
    required this.conditionalWrite,
    required this.changeFeed,
    required this.appScopedStorage,
    required this.maxObjectBytes,
  });
  final bool resumableUpload;
  final bool conditionalWrite;
  final bool changeFeed;
  final bool appScopedStorage;
  final int maxObjectBytes;
}

/// Provider adapter contract. Implementations must use official APIs, least
/// privilege scopes, OS-protected OAuth tokens and opaque object names.
/// Stream contents and metadata are ciphertext/opaque transport metadata only.
abstract interface class CloudStorageProvider {
  String get providerId;
  ProviderCapabilities get capabilities;
  Future<ProviderAccountInfo> connect();
  Future<void> disconnect();
  Future<ProviderObject> upload({
    required String objectName,
    required Stream<Uint8List> ciphertext,
    required Map<String, String> metadata,
    String? ifMatchEtag,
  });
  Future<Stream<Uint8List>> download(String remoteObjectId);
  Future<ProviderChangePage> list({String? continuationToken});
  Future<ProviderObject?> getMetadata(String remoteObjectId);
  Future<void> delete(String remoteObjectId, {String? ifMatchEtag});
  Future<ProviderChangePage> getChanges({String? cursor});
}

/// Retry classification is adapter-specific; never retry auth failures forever.
enum ProviderFailureKind {
  transient,
  rateLimited,
  authentication,
  permission,
  conflict,
  permanent,
}

class ProviderFailure implements Exception {
  const ProviderFailure(this.kind, this.message, {this.retryAfter});
  final ProviderFailureKind kind;
  final String message;
  final Duration? retryAfter;
  @override
  String toString() => 'ProviderFailure($kind): $message';
}
