/// review8 extension-mobile-5 回归：
///   1) 探活挂起时离线页「唤醒这台电脑」按钮必须禁用（与「重新检测」同口径）；
///   2) 探活成功切回 WebView 后 ConsolePage._waking 复位、AppBar 刷新恢复可点。
///
/// 第 2 条会真的走到建 WebViewController/WebViewWidget 的路径，测试里给
/// webview_flutter 注册一个最小假平台（只实现 ConsolePage 用到的几个方法）。
library;

import 'dart:async';
import 'dart:io' show InternetAddress;
import 'dart:typed_data';

// ignore: depend_on_referenced_packages
import 'package:webview_flutter_platform_interface/webview_flutter_platform_interface.dart';

import 'package:campusnet_mobile/api.dart';
import 'package:campusnet_mobile/console_page.dart';
import 'package:campusnet_mobile/store.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

class _FakeWebViewPlatform extends WebViewPlatform {
  final List<String> loadedUrls = [];

  @override
  PlatformWebViewController createPlatformWebViewController(
    PlatformWebViewControllerCreationParams params,
  ) =>
      _FakeWebViewController(params, loadedUrls);

  @override
  PlatformNavigationDelegate createPlatformNavigationDelegate(
    PlatformNavigationDelegateCreationParams params,
  ) =>
      _FakeNavigationDelegate(params);

  @override
  PlatformWebViewWidget createPlatformWebViewWidget(
    PlatformWebViewWidgetCreationParams params,
  ) =>
      _FakeWebViewWidget(params);
}

class _FakeWebViewController extends PlatformWebViewController {
  _FakeWebViewController(super.params, this.loadedUrls) : super.implementation();

  final List<String> loadedUrls;

  @override
  Future<void> setJavaScriptMode(JavaScriptMode javaScriptMode) async {}

  @override
  Future<void> addJavaScriptChannel(
    JavaScriptChannelParams javaScriptChannelParams,
  ) async {}

  @override
  Future<void> setPlatformNavigationDelegate(
    PlatformNavigationDelegate handler,
  ) async {}

  @override
  Future<void> loadRequest(LoadRequestParams params) async {
    loadedUrls.add(params.uri.toString());
  }

  @override
  Future<void> reload() async {}

  @override
  Future<void> runJavaScript(String javaScript) async {}

  @override
  Future<bool> canGoBack() async => false;

  @override
  Future<void> goBack() async {}
}

class _FakeNavigationDelegate extends PlatformNavigationDelegate {
  _FakeNavigationDelegate(super.params) : super.implementation();

  @override
  Future<void> setOnNavigationRequest(
    NavigationRequestCallback onNavigationRequest,
  ) async {}

  @override
  Future<void> setOnPageFinished(PageEventCallback onPageFinished) async {}

  @override
  Future<void> setOnWebResourceError(
    WebResourceErrorCallback onWebResourceError,
  ) async {}
}

class _FakeWebViewWidget extends PlatformWebViewWidget {
  _FakeWebViewWidget(super.params) : super.implementation();

  @override
  Widget build(BuildContext context) =>
      const SizedBox(key: ValueKey('fake-webview'));
}

Future<AppStore> _storeWithTarget() async {
  SharedPreferences.setMockInitialValues({});
  final store = await AppStore.load();
  await store.saveBaseUrl('http://10.0.0.5:2268');
  await store.saveTargets([
    const WakeTarget(
      name: '10.0.0.5',
      mac: 'AC:45:EF:49:B7:F4',
      host: '10.0.0.5',
    ),
  ]);
  return store;
}

Widget _consolePage(AppStore store, Future<PingResult> Function(String) ping) {
  return MaterialApp(
    home: ConsolePage(
      baseUrl: 'http://10.0.0.5:2268',
      store: store,
      onEditSettings: () {},
      pingDetailedFn: ping,
      wakeSender: (Uint8List packet, InternetAddress address, int port) async =>
          packet.length,
    ),
  );
}

Finder _wakeButton() => find.ancestor(
      of: find.text('唤醒这台电脑'),
      matching: find.byWidgetPredicate((w) => w is FilledButton),
    );

Finder _refreshButton() => find.widgetWithIcon(IconButton, Icons.refresh);

void main() {
  final fakePlatform = _FakeWebViewPlatform();

  setUpAll(() {
    WebViewPlatform.instance = fakePlatform;
  });

  testWidgets('探活挂起时「唤醒这台电脑」禁用，点击不进入等待态', (tester) async {
    final store = await _storeWithTarget();
    var pings = 0;
    Completer<PingResult>? pending;
    Future<PingResult> fakePing(String baseUrl) {
      pings += 1;
      if (pings == 1) return Future<PingResult>.value(const PingResult(ok: false));
      pending = Completer<PingResult>();
      return pending!.future;
    }

    await tester.pumpWidget(_consolePage(store, fakePing));
    await tester.pumpAndSettle();
    expect(pings, 1);
    expect(find.text('唤醒这台电脑'), findsOneWidget);
    expect(tester.widget<FilledButton>(_wakeButton()).onPressed, isNotNull,
        reason: '空闲时唤醒按钮可点');

    // 点「重新检测」：第二轮探活挂起（最长 4–12 秒），_probing=true。
    await tester.ensureVisible(find.text('重新检测'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('重新检测'));
    await tester.pump();
    expect(pings, 2, reason: '重新检测已发起');

    // 旧实现：探活进行中唤醒按钮仍可点，点了会把 _waking 置 true。
    expect(tester.widget<FilledButton>(_wakeButton()).onPressed, isNull,
        reason: '探活进行中应禁用「唤醒这台电脑」');
    await tester.ensureVisible(find.text('唤醒这台电脑'));
    await tester.pump();
    await tester.tap(find.text('唤醒这台电脑'), warnIfMissed: false);
    await tester.pump();
    expect(find.text('停止等待'), findsNothing, reason: '禁用点击不应进入等待态');

    // 收尾：挂起的探活按离线返回，避免留下未完成的 Future。
    pending!.complete(const PingResult(ok: false));
    await tester.pumpAndSettle();
    expect(tester.widget<FilledButton>(_wakeButton()).onPressed, isNotNull,
        reason: '探活结束后唤醒按钮恢复可点');
    expect(tester.takeException(), isNull);
  });

  testWidgets('探活成功切回 WebView 后 AppBar 刷新恢复可点（_waking 已复位）', (tester) async {
    final store = await _storeWithTarget();
    fakePlatform.loadedUrls.clear();
    var pings = 0;
    Future<PingResult> fakePing(String baseUrl) async {
      pings += 1;
      // 第 1 次：首轮探活离线 → 离线页；第 2 次：等待循环探到开机；
      // 第 3 次：onAwoke 的 _probe 复核成功 → 建 WebView 切回控制台。
      if (pings >= 2) return const PingResult(ok: true);
      return const PingResult(ok: false);
    }

    await tester.pumpWidget(_consolePage(store, fakePing));
    await tester.pumpAndSettle();
    expect(find.text('唤醒这台电脑'), findsOneWidget);
    expect(tester.widget<IconButton>(_refreshButton()).onPressed, isNotNull,
        reason: '离线空闲时刷新可点');

    await tester.ensureVisible(find.text('唤醒这台电脑'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('唤醒这台电脑'));
    await tester.pump();
    expect(find.text('停止等待'), findsOneWidget);
    expect(tester.widget<IconButton>(_refreshButton()).onPressed, isNull,
        reason: '等待开机轮询期间刷新禁用');

    // 等一轮轮询间隔：等待循环 ping 成功 → onAwoke 复核成功 → _probe 切到 WebView。
    await tester.pump(const Duration(seconds: 3));
    await tester.pump();
    await tester.pumpAndSettle();

    expect(pings, 3, reason: '等待循环 1 次 + onAwoke 复核 1 次');
    expect(find.byKey(const ValueKey('fake-webview')), findsOneWidget,
        reason: '已切到 WebView');
    expect(find.text('唤醒这台电脑'), findsNothing, reason: 'WakeView 已被换下树');
    // 旧实现：WakeView 被 dispose 时不会回调 onWaitingChanged(false)，_waking 永为 true。
    expect(tester.widget<IconButton>(_refreshButton()).onPressed, isNotNull,
        reason: '切回 WebView 后 AppBar 刷新必须恢复可点');
    expect(fakePlatform.loadedUrls, contains('http://10.0.0.5:2268'));
    expect(tester.takeException(), isNull);
  });
}
