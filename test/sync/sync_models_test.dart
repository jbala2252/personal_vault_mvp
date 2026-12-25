import 'package:flutter_test/flutter_test.dart';
import 'package:personal_vault/sync/sync_models.dart';

void main() {
  test('HLC orders physical time, logical counter, then device id', () {
    const a = HybridLogicalClock(100, 2, 'device-a');
    const b = HybridLogicalClock(100, 3, 'device-a');
    const c = HybridLogicalClock(100, 3, 'device-b');
    expect(a.compareTo(b), lessThan(0));
    expect(b.compareTo(c), lessThan(0));
  });

  test(
    'HLC advances beyond observed remote clock despite local clock skew',
    () {
      final source = HybridLogicalClockSource('local', nowMillis: () => 10);
      final first = source.tick(const HybridLogicalClock(50, 4, 'remote'));
      expect(first.physicalMillis, 50);
      expect(first.logical, 5);
      final second = source.tick();
      expect(second.logical, 6);
    },
  );
}
