/// Search results must be resolved from the local encrypted vault only.
/// Implementations should use FTS5 inside the SQLCipher database; no query,
/// OCR text, title, tag or result may be sent to a remote service.
class LocalSearchResult {
  const LocalSearchResult({required this.documentId, required this.versionId});
  final String documentId;
  final String versionId;
}

abstract interface class LocalSearchIndex {
  Future<void> indexDocument({
    required String documentId,
    required String versionId,
    required String title,
    required String fileName,
    required List<String> tags,
    String? localOcrText,
  });

  Future<void> removeDocument(String documentId);
  Future<List<LocalSearchResult>> search(String query, {int limit = 50});
  Future<void> clear();
}

class LocalSearchService {
  LocalSearchService(this.index);
  final LocalSearchIndex index;

  Future<List<LocalSearchResult>> search(String query, {int limit = 50}) async {
    final normalized = query.trim();
    if (normalized.isEmpty) return const [];
    if (normalized.length > 256) {
      throw ArgumentError('Search query is too long.');
    }
    if (limit < 1 || limit > 100) throw ArgumentError.value(limit, 'limit');
    return index.search(normalized, limit: limit);
  }
}
