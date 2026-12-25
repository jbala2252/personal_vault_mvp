import 'package:flutter_test/flutter_test.dart';
import 'package:personal_vault/core/vault_lifecycle.dart';
import 'package:personal_vault/security/vault_lock_coordinator.dart';
import 'package:personal_vault/security/vault_readiness.dart';

class _Participant implements LockParticipant {
  _Participant(this.name, this.events, {this.fail = false});
  @override
  final String name;
  final List<String> events;
  final bool fail;
  @override
  Future<void> prepareForLock() async {
    events.add(name);
    if (fail) throw StateError('cleanup failed');
  }
}

void main() {
  test(
    'lock runs participants in order and only then reports locked',
    () async {
      final events = <String>[];
      var state = VaultLifecycle.unlocked;
      final coordinator = VaultLockCoordinator(
        participants: [
          _Participant('search-index', events),
          _Participant('database', events),
        ],
        setLifecycle: (value) => state = value,
      );
      await coordinator.lock();
      expect(events, ['search-index', 'database']);
      expect(state, VaultLifecycle.locked);
    },
  );

  test('cleanup failure does not report a successful lock', () async {
    var state = VaultLifecycle.unlocked;
    final coordinator = VaultLockCoordinator(
      participants: [_Participant('native-secrets', [], fail: true)],
      setLifecycle: (value) => state = value,
    );
    await expectLater(coordinator.lock(), throwsA(isA<VaultLockException>()));
    expect(state, VaultLifecycle.error);
  });

  test('current baseline correctly reports production blockers', () {
    final report = VaultReadinessReport.currentSourceBaseline();
    expect(report.productionReady, isFalse);
    expect(report.blockers, isNotEmpty);
  });
}
