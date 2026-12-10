import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:aegisai_mobile/main.dart';

void main() {
  testWidgets('AegisAI mobile app boots directly to Admin & Analyst sign-in screen', (tester) async {
    SharedPreferences.setMockInitialValues({});
    await tester.pumpWidget(const AegisAiApp());
    await tester.pumpAndSettle();

    expect(find.text('AegisAI Mobile SOC'), findsOneWidget);
    expect(find.text('Security Sign In'), findsOneWidget);
    expect(find.textContaining('Administrator'), findsOneWidget);
    expect(find.textContaining('Security Analyst'), findsOneWidget);
  });
}
