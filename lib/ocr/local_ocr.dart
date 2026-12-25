import 'dart:typed_data';

/// Platform adapter must perform OCR on-device. Do not implement this port by
/// uploading document bytes to a cloud OCR or AI service.
abstract interface class OnDeviceOcrEngine {
  Future<String> extractText(
    Uint8List documentBytes, {
    required String mimeType,
  });
}

class LocalOcrService {
  LocalOcrService(this.engine);
  final OnDeviceOcrEngine engine;

  Future<String> extract(Uint8List bytes, {required String mimeType}) async {
    if (bytes.isEmpty) throw ArgumentError('Document content is empty.');
    if (bytes.length > 100 * 1024 * 1024) {
      throw ArgumentError('Document exceeds OCR size limit.');
    }
    final text = await engine.extractText(bytes, mimeType: mimeType);
    // OCR text is sensitive plaintext. Caller must encrypt it before indexing
    // or retaining it; this service intentionally does not cache the result.
    return text;
  }
}
