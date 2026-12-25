/// Explicit capability gates. An interface existing in source is not evidence
/// that a production adapter has been built, tested or security-reviewed.
enum CapabilityStatus {
  unavailable,
  prototype,
  implementedUnverified,
  validated,
}

class VaultCapability {
  const VaultCapability({
    required this.name,
    required this.status,
    required this.evidence,
  });
  final String name;
  final CapabilityStatus status;
  final String evidence;
}

class VaultReadinessReport {
  VaultReadinessReport(Iterable<VaultCapability> capabilities)
    : capabilities = List.unmodifiable(capabilities);
  final List<VaultCapability> capabilities;

  bool get productionReady =>
      capabilities.isNotEmpty &&
      capabilities.every((c) => c.status == CapabilityStatus.validated);

  List<VaultCapability> get blockers => capabilities
      .where((c) => c.status != CapabilityStatus.validated)
      .toList(growable: false);

  static VaultReadinessReport
  currentSourceBaseline() => VaultReadinessReport(const [
    VaultCapability(
      name: 'Rust crypto core + Dart FFI',
      status: CapabilityStatus.implementedUnverified,
      evidence:
          'Rust and Dart source present; native build/runtime integration not validated.',
    ),
    VaultCapability(
      name: 'SQLCipher + FTS5',
      status: CapabilityStatus.implementedUnverified,
      evidence:
          'SQLCipher source adapter, FTS5 schema and dedicated database isolate exist; native packaging and runtime probes are not validated.',
    ),
    VaultCapability(
      name: 'OS-protected device keys',
      status: CapabilityStatus.prototype,
      evidence:
          'DeviceUnlock stores the random vault root key in flutter_secure_storage behind local authentication; per-platform protection and recovery behavior remain unverified.',
    ),
    VaultCapability(
      name: 'Encrypted document object filesystem',
      status: CapabilityStatus.implementedUnverified,
      evidence:
          'Ciphertext-only local object adapter added; platform integration and security tests pending.',
    ),
    VaultCapability(
      name: 'Recovery and trusted-device protocol',
      status: CapabilityStatus.prototype,
      evidence:
          'Lifecycle contracts exist; cryptographic protocol and clean-device drill pending.',
    ),
    VaultCapability(
      name: 'Cloud sync provider adapters',
      status: CapabilityStatus.prototype,
      evidence:
          'Manual encrypted file export/import is the supported backup direction; cloud providers are out of scope.',
    ),
  ]);
}
