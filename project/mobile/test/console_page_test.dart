/// 控制台 WebView 的安全边界：导航白名单与 JS 桥广播地址校验。
/// （审查 v2.17.0 extension-mobile-9）
library;

import 'package:campusnet_mobile/console_page.dart';
import 'package:flutter_test/flutter_test.dart';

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
}
