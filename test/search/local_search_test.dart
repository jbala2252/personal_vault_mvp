import 'package:flutter_test/flutter_test.dart';
import 'package:personal_vault/search/local_search.dart';

class _Index implements LocalSearchIndex {
  String? lastQuery;
  @override
  Future<void> indexDocument({
    required String documentId,
    required String versionId,
    required String title,
    required String fileName,
    required List<String> tags,
    String? localOcrText,
  }) async {}
  @override
  Future<void> removeDocument(String documentId) async {}
  @override
  Future<List<LocalSearchResult>> search(String query, {int limit = 50}) async {
    lastQuery = query;
    return const [];
  }

  @override
  Future<void> clear() async {}
}

void main() {
  test('normalizes blank query and enforces local query limits', () async {
    final index = _Index();
    final service = LocalSearchService(index);
    expect(await service.search('   '), isEmpty);
    expect(index.lastQuery, isNull);
    await service.search(' passport ');
    expect(index.lastQuery, 'passport');
    expect(() => service.search('x' * 257), throwsArgumentError);
    expect(() => service.search('x', limit: 101), throwsArgumentError);
  });
}
