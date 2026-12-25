/// Explicit lifecycle prevents UI routes from treating a partially initialized
/// or locked vault as an unlocked session.
enum VaultLifecycle { absent, locked, unlocking, unlocked, locking, error }

/// Narrow session boundary. Implementations must keep key material in native
/// memory where possible and must not expose raw master keys to widgets.
abstract interface class VaultSessionController {
  VaultLifecycle get state;
  Future<void> create(String masterPassword);
  Future<void> unlock(String masterPassword);
  Future<void> lock();
}
