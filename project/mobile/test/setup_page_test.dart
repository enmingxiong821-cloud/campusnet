/// 首次配置页的配对码输入（review8 extension-mobile-2）：
/// 后端配对码是 Crockford base32（大写字母 + 数字），输入框必须能输字母，
/// 不能是 TextInputType.number（Android 纯数字键盘打不出字母）。
library;

import 'package:campusnet_mobile/setup_page.dart';
import 'package:campusnet_mobile/store.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

Future<Widget> _setupPage() async {
  SharedPreferences.setMockInitialValues({});
  final store = await AppStore.load();
  await store.saveBaseUrl('http://10.0.0.5:2268');
  return MaterialApp(
    home: SetupPage(store: store, onDone: (_, _) {}),
  );
}

void main() {
  Finder pairField() => find.widgetWithText(TextField, '配对码（可选）');

  testWidgets('配对码输入框用文本键盘而非数字键盘，提示为 6 位字母/数字', (tester) async {
    await tester.pumpWidget(await _setupPage());
    await tester.pumpAndSettle();

    final field = tester.widget<TextField>(pairField());
    expect(field.keyboardType, TextInputType.text);
    expect(field.keyboardType == TextInputType.number, isFalse,
        reason: '配对码含字母，数字键盘打不出字母');
    expect(field.autocorrect, isFalse);
    expect(field.enableSuggestions, isFalse);
    expect(field.textCapitalization, TextCapitalization.characters);
    expect(field.inputFormatters, isNotNull);
    expect(find.text('6 位字母/数字（大小写不敏感）'), findsOneWidget);
    expect(find.text('6 位数字'), findsNothing);
  });

  testWidgets('配对码输入框能输入含字母的 Crockford 码，且过滤非字母数字字符', (tester) async {
    await tester.pumpWidget(await _setupPage());
    await tester.pumpAndSettle();

    final finder = pairField();
    await tester.enterText(finder, 'C2H4TM');
    await tester.pump();
    expect(tester.widget<TextField>(finder).controller?.text, 'C2H4TM',
        reason: '含字母的配对码必须能完整敲进去');

    // 输入法/粘贴带上分隔符时，格式化器只保留字母数字（与 index.html 的 [A-Z0-9] 同字符集）。
    await tester.enterText(finder, 'ab-12_cd!');
    await tester.pump();
    expect(tester.widget<TextField>(finder).controller?.text, 'ab12cd');
  });
}
