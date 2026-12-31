/// 控制台 WebView 的安全边界：导航白名单与 JS 桥广播地址校验。
/// （审查 v2.17.0 extension-mobile-9）
library;

import 'dart:async';
import 'dart:io' show InternetAddress;
import 'dart:typed_data';

import 'package:campusnet_mobile/api.dart';
import 'package:campusnet_mobile/console_page.dart';
import 'package:campusnet_mobile/store.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

void main() {
  group('WebView 导航白名单', () {
    test('只放行与 baseUrl 同源的地址', () {
      expect(
        consoleNavigationAllowed('http://10.0.0.5:2268', 'http://10.0.0.5:2268/'),
        isTrue,
      );
      expect(
        consoleNavigationAllowed(
            'http://10.0.0.5:2268', 'http://10.0.0.5:2268/#pair=ABC'),
        isTrue,
      );
    });

    test('异源、异端口、异 scheme、javascript: 一律不放行', () {
      expect(
        consoleNavigationAllowed('http://10.0.0.5:2268', 'http://evil.example/'),
        isFalse,
      );
      expect(
        consoleNavigationAllowed('http://10.0.0.5:2268', 'http://10.0.0.5:9999/'),
        isFalse,
      );
      expect(
        consoleNavigationAllowed('https://10.0.0.5:2268', 'http://10.0.0.5:2268/'),
        isFalse,
      );
      expect(
        consoleNavigationAllowed('http://10.0.0.5:2268', 'javascript:alert(1)'),
        isFalse,
      );
      expect(
        consoleNavigationAllowed('http://10.0.0.5:2268', 'not a url'),
        isFalse,
      );
    });
  });

  group('唤醒信息 broadcast 校验', () {
    test('接受与 host 同 /24 的广播地址', () {
      expect(validWakeBroadcast('10.0.0.5', '10.0.0.255'), isTrue);
    });

    test('接受真实掩码非 /24 的定向广播（/16、/10、/23 低半）', () {
      // 审查 extension-mobile-1：后端按路由表真实掩码算定向广播，校园网常见 /16、
      // Tailscale 是 /10，原先只认 /24 会把它们全判非法整条丢弃。
      expect(validWakeBroadcast('10.1.2.3', '10.1.255.255'), isTrue, reason: '/16');
      expect(validWakeBroadcast('10.110.211.5', '10.110.255.255'), isTrue, reason: '/16');
      expect(validWakeBroadcast('100.64.1.2', '100.127.255.255'), isTrue, reason: '/10');
      expect(validWakeBroadcast('10.0.0.5', '10.0.1.255'), isTrue, reason: '/23 低半');
    });

    test('接受全局广播 255.255.255.255（后端算不出子网时的兜底）', () {
      expect(validWakeBroadcast('10.0.0.5', '255.255.255.255'), isTrue);
      expect(validWakeBroadcast('10.110.211.5', '255.255.255.255'), isTrue);
      expect(validWakeBroadcast('pc.tailnet.ts.net', '255.255.255.255'), isTrue);
    });

    test('拒绝非法/不同子网/非 IPv4 的广播地址', () {
      expect(validWakeBroadcast('10.0.0.5', 'not-an-ip'), isFalse);
      expect(validWakeBroadcast('10.0.0.5', '192.168.1.255'), isFalse);
      expect(validWakeBroadcast('10.0.0.5', '10.0.0.5'), isFalse);
      expect(validWakeBroadcast('10.0.0.5', '0.0.0.0'), isFalse);
      expect(validWakeBroadcast('10.0.0.5', '::1'), isFalse);
      expect(validWakeBroadcast('10.0.0.5', ''), isFalse);
      expect(validWakeBroadcast('10.0.0.5', '10.0.1.1'), isFalse);
    });

    test('host 是域名时只接受点分 IPv4 的 .255 广播', () {
      expect(validWakeBroadcast('pc.tailnet.ts.net', '100.64.0.255'), isTrue);
      expect(validWakeBroadcast('pc.tailnet.ts.net', '100.64.0.1'), isFalse);
    });
  });

  group('consoleInitialUrl 配对链接', () {
    test('无配对码时原样返回控制台地址', () {
      expect(consoleInitialUrl('http://10.0.0.5:2268', ''), 'http://10.0.0.5:2268');
    });

    test('根路径带配对码', () {
      expect(
        consoleInitialUrl('http://10.0.0.5:2268', '123456'),
        'http://10.0.0.5:2268/#pair=123456',
      );
    });

    test('子路径带尾斜杠时不会拼出双斜杠路径', () {
      // 审查 extension-mobile-6：原先字符串拼 '$baseUrl/#pair=' 会得到 /campusnet//#pair=。
      expect(
        consoleInitialUrl('https://host.example/campusnet/', '123456'),
        'https://host.example/campusnet/#pair=123456',
      );
      expect(
        consoleInitialUrl('https://host.example/campusnet', '123456'),
        'https://host.example/campusnet/#pair=123456',
      );
    });
  });

  group('MAC 同步脚本（审查 extension-mobile-8）', () {
    test('脚本在登录前持续轮询、成功后停止，不再只试 0/4/12 秒三次', () {
      final script = buildWakeInfoScript('CampusNetBridge', 'tok123');
      expect(script.contains('/api/power/info'), isTrue);
      expect(script.contains("credentials: 'same-origin'"), isTrue);
      expect(script.contains('CampusNetBridge.postMessage'), isTrue);
      expect(script.contains("nonce: 'tok123'"), isTrue);
      // 成功即停：拿到 macs 置 stopped=true，后续 then 不再排定时器。
      expect(script.contains('stopped = true'), isTrue);
      expect(script.contains('if (stopped) return;'), isTrue);
      // 带上限的持续轮询：tries 递增并在 maxTries 处收口。
      expect(script.contains('tries < maxTries') || script.contains('tries >= maxTries'), isTrue);
      expect(script.contains('tries += 1'), isTrue);
      // 同页重复注入（onPageFinished 之后切回前台）不会叠出第二条轮询环。
      expect(script.contains('window.__campusnetWakeSyncActive'), isTrue);
      // 旧实现的两次固定补试（4s/12s）已移除。
      expect(script.contains('4000'), isFalse);
      expect(script.contains('12000'), isFalse);
    });

    test('轮询上限足够覆盖抄令牌的耗时，间隔带退避且不超 10 秒', () {
      final script = buildWakeInfoScript('B', 't');
      final match = RegExp(r'var maxTries = (\d+);').firstMatch(script);
      expect(match, isNotNull, reason: '脚本必须声明 maxTries 上限');
      final maxTries = int.parse(match!.group(1)!);
      expect(maxTries, greaterThanOrEqualTo(30));
      expect(script.contains('setTimeout(ask, tries < 6 ? 2000 : 5000)'), isTrue);
    });
  });

  group('等待开机与 AppBar 刷新（审查 extension-mobile-9）', () {
    Future<AppStore> storeWithTarget() async {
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

    testWidgets('等待开机轮询期间点 AppBar 刷新不会取消等待循环，ping 成功后仍回调 onAwoke',
        (tester) async {
      final store = await storeWithTarget();
      var pings = 0;
      Future<PingResult> fakePing(String baseUrl) async {
        pings += 1;
        // 第 1 次：首轮探活离线 → 进 WakeView；第 2 次：等待循环探到开机；
        // 第 3 次：onAwoke 的复核仍按离线返回，避免单测里真去建 WebView。
        if (pings == 2) return const PingResult(ok: true);
        return const PingResult(ok: false);
      }

      await tester.pumpWidget(MaterialApp(
        home: ConsolePage(
          baseUrl: 'http://10.0.0.5:2268',
          store: store,
          onEditSettings: () {},
          pingDetailedFn: fakePing,
          wakeSender: (Uint8List packet, InternetAddress address, int port) async =>
              packet.length,
        ),
      ));
      await tester.pumpAndSettle();
      expect(find.text('唤醒这台电脑'), findsOneWidget);
      expect(pings, 1);

      await tester.tap(find.text('唤醒这台电脑'));
      await tester.pump();
      expect(find.text('停止等待'), findsOneWidget);

      // 等待期间刷新按钮禁用；点它也不会把 WakeView 换下树、取消等待循环（旧实现
      // _reload 置 _probing=true → spinner 顶掉 WakeView → dispose 令 _generation++）。
      final refresh = find.widgetWithIcon(IconButton, Icons.refresh);
      expect(tester.widget<IconButton>(refresh).onPressed, isNull);
      await tester.tap(refresh, warnIfMissed: false);
      await tester.pump();

      await tester.pump(const Duration(seconds: 3));
      await tester.pump();
      expect(pings, 3, reason: '刷新后等待循环仍要探到 ping 成功并回调 onAwoke');
      expect(tester.takeException(), isNull);
    });

    testWidgets('等待循环 ping 成功后 onAwoke 复核失败，不卡在等待态（审查 extension-mobile-7）',
        (tester) async {
      final store = await storeWithTarget();
      var pings = 0;
      Future<PingResult> fakePing(String baseUrl) async {
        pings += 1;
        // 第 1 次：首轮探活离线 → 进 WakeView；第 2 次：等待循环探到开机；
        // 第 3 次：onAwoke 的复核又按离线返回（模拟复核失败，不建 WebView）。
        if (pings == 2) return const PingResult(ok: true);
        return const PingResult(ok: false);
      }

      await tester.pumpWidget(MaterialApp(
        home: ConsolePage(
          baseUrl: 'http://10.0.0.5:2268',
          store: store,
          onEditSettings: () {},
          pingDetailedFn: fakePing,
          wakeSender: (Uint8List packet, InternetAddress address, int port) async =>
              packet.length,
        ),
      ));
      await tester.pumpAndSettle();
      expect(find.text('唤醒这台电脑'), findsOneWidget);

      await tester.tap(find.text('唤醒这台电脑'));
      await tester.pump();
      expect(find.text('停止等待'), findsOneWidget);

      await tester.pump(const Duration(seconds: 3));
      await tester.pump();
      await tester.pump();

      expect(pings, 3);
      // 旧实现：等待循环直接 return、不复位 _waiting，界面永久停在「等它开机」
      // 转圈且「重新检测」被 _waiting 禁用；修复后应回到可操作的离线态。
      expect(find.text('停止等待'), findsNothing);
      expect(find.textContaining('等它开机'), findsNothing);
      expect(find.text('唤醒这台电脑'), findsOneWidget);
      final retry = find.ancestor(
        of: find.text('重新检测'),
        matching: find.byWidgetPredicate((w) => w is OutlinedButton),
      );
      expect(tester.widget<OutlinedButton>(retry).onPressed, isNotNull,
          reason: '等待态已复位，重新检测应恢复可点');
      expect(tester.takeException(), isNull);
    });

    testWidgets('「重新检测」在父级探活进行中禁用，连点不会并发 _probe（审查 extension-mobile-9）',
        (tester) async {
      final store = await storeWithTarget();
      var pings = 0;
      Completer<PingResult>? pending;
      Future<PingResult> fakePing(String baseUrl) {
        pings += 1;
        if (pings == 1) return Future<PingResult>.value(const PingResult(ok: false));
        pending = Completer<PingResult>();
        return pending!.future;
      }

      await tester.pumpWidget(MaterialApp(
        home: ConsolePage(
          baseUrl: 'http://10.0.0.5:2268',
          store: store,
          onEditSettings: () {},
          pingDetailedFn: fakePing,
          wakeSender: (Uint8List packet, InternetAddress address, int port) async =>
              packet.length,
        ),
      ));
      await tester.pumpAndSettle();
      expect(pings, 1);
      final retry = find.ancestor(
        of: find.text('重新检测'),
        matching: find.byWidgetPredicate((w) => w is OutlinedButton),
      );
      expect(tester.widget<OutlinedButton>(retry).onPressed, isNotNull);

      // 离线页内容较长，「重新检测」在 800×600 测试视口下可能落在折叠线以下。
      await tester.ensureVisible(find.text('重新检测'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('重新检测'));
      await tester.pump();
      expect(pings, 2, reason: '第一次点击发起一轮探活');
      expect(tester.widget<OutlinedButton>(retry).onPressed, isNull,
          reason: '父级探活进行中应禁用重新检测');

      await tester.tap(find.text('重新检测'), warnIfMissed: false);
      await tester.pump();
      expect(pings, 2, reason: '连点不产生并发 _probe');

      pending!.complete(const PingResult(ok: false));
      await tester.pumpAndSettle();
      expect(tester.widget<OutlinedButton>(retry).onPressed, isNotNull,
          reason: '探活结束后重新检测恢复可点');
      expect(tester.takeException(), isNull);
    });
  });
}
