import 'package:flutter_test/flutter_test.dart';
import 'package:personal_vault/main.dart';

void main() {
  testWidgets('Personal Vault app widget can be constructed', (tester) async {
    await tester.pumpWidget(const PersonalVaultApp());
    expect(find.byType(PersonalVaultApp), findsOneWidget);
  });
}
