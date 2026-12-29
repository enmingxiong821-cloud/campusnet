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

    test('拒绝非法/不同子网/非 IPv4 的广播地址', () {
      expect(validWakeBroadcast('10.0.0.5', 'not-an-ip'), isFalse);
      expect(validWakeBroadcast('10.0.0.5', '192.168.1.255'), isFalse);
      expect(validWakeBroadcast('10.0.0.5', '10.0.0.5'), isFalse);
      expect(validWakeBroadcast('10.0.0.5', '::1'), isFalse);
      expect(validWakeBroadcast('10.0.0.5', ''), isFalse);
    });

    test('host 是域名时只接受点分 IPv4 的 .255 广播', () {
      expect(validWakeBroadcast('pc.tailnet.ts.net', '100.64.0.255'), isTrue);
      expect(validWakeBroadcast('pc.tailnet.ts.net', '100.64.0.1'), isFalse);
    });
  });
}
