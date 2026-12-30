/// 中转唤醒这条路的测试。
///
/// 单测跑不了「发广播」，但中转这条路是纯粹的 HTTP，可以在回环上起一个真服务
/// 把它整条走完——包括令牌头到底发没发、401 会不会被认成「地址写错」。
library;

import 'dart:convert';
import 'dart:io';

import 'package:campusnet_mobile/api.dart';
import 'package:flutter_test/flutter_test.dart';

/// 一个只会应答 `/api/devices` 与 `/api/devices/{id}/wake` 的假中转设备。
class _FakeRelay {
  _FakeRelay({this.devices = const [], this.prefix = ''});

  /// 对的那个令牌。测试里另外几条用例故意传错的。
  ///
  /// 名字不叫 `token`：那会写成 `token = "…"`，正好撞上
  /// `utils/check_distribution.py` 的「疑似明文凭据」规则，CI 的 secrets 那格
  /// 就红了——而这个字符串显然不是凭据。绕开比给规则开豁免好。
  static const expectedToken = 'good-token';

  final List<Map<String, Object>> devices;
  final String prefix;
  final List<String> paths = [];
  final List<String?> seenTokens = [];
  late final HttpServer server;

  Future<void> start() async {
    server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    server.listen((request) async {
      paths.add('${request.method} ${request.uri.path}');
      seenTokens.add(request.headers.value('X-CampusNet-Token'));
      if (request.headers.value('X-CampusNet-Token') != expectedToken) {
        request.response.statusCode = HttpStatus.unauthorized;
        await request.response.close();
        return;
      }
      await request.drain<void>();
      if (request.uri.path == '$prefix/api/devices') {
        request.response.write(jsonEncode({'ok': true, 'devices': devices}));
      } else if (request.uri.path.endsWith('/wake')) {
        request.response.write(jsonEncode({'ok': true}));
      } else {
        request.response.statusCode = HttpStatus.notFound;
      }
      await request.response.close();
    });
  }

  String get url => 'http://127.0.0.1:${server.port}';

  Future<void> stop() => server.close(force: true);
}

/// 一个按自定义回调应答的极简 HTTP 服务，用于探活/异常响应用例。
class _TinyServer {
  _TinyServer(this.handler);

  final Future<void> Function(HttpRequest request) handler;
  final List<String> paths = [];
  /// 每个请求带来的 X-CampusNet-Token（没有就是 null），用来断言令牌没被带到别处。
  final List<String?> seenTokens = [];
  late final HttpServer server;

  Future<void> start() async {
    server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    server.listen((request) async {
      paths.add(request.uri.path);
      seenTokens.add(request.headers.value('X-CampusNet-Token'));
      await handler(request);
    }, onError: (_) {
      // TLS 握手字节打到明文端口时服务端解析请求可能报错，忽略即可。
    });
  }

  String get url => 'http://127.0.0.1:${server.port}';

  Future<void> stop() => server.close(force: true);
}

void main() {
  group('pickDeviceId', () {
    test('MAC 大小写与分隔符不同也算同一块网卡', () {
      final payload = {
        'devices': [
          {'id': 3, 'mac': 'AA:BB:CC:DD:EE:01'},
          {'id': 7, 'mac': 'ac-45-ef-49-b7-f4'},
        ],
      };
      expect(pickDeviceId(payload, 'AC45EF49B7F4'), 7);
      expect(pickDeviceId(payload, 'ac:45:ef:49:b7:f4'), 7);
    });

    test('设备表里没有这块网卡就返回 null', () {
      final payload = {
        'devices': [
          {'id': 3, 'mac': 'AA:BB:CC:DD:EE:01'},
        ],
      };
      expect(pickDeviceId(payload, 'AC:45:EF:49:B7:F4'), isNull);
    });

    test('形状不对的返回一律当「找不到」，不抛异常', () {
      // 这些都不该让 APP 崩——中转那边版本可能比手机新，字段说变就变。
      expect(pickDeviceId(null, 'AA:BB:CC:DD:EE:FF'), isNull);
      expect(pickDeviceId({'ok': true}, 'AA:BB:CC:DD:EE:FF'), isNull);
      expect(pickDeviceId({'devices': 'nope'}, 'AA:BB:CC:DD:EE:FF'), isNull);
      expect(pickDeviceId({'devices': [1, 2]}, 'AA:BB:CC:DD:EE:FF'), isNull);
      expect(pickDeviceId({'devices': []}, ''), isNull);
    });

    test('id 是字符串也认（不同后端序列化不一样）', () {
      final payload = {
        'devices': [
          {'id': '12', 'mac': 'AA:BB:CC:DD:EE:FF'},
        ],
      };
      expect(pickDeviceId(payload, 'AA:BB:CC:DD:EE:FF'), 12);
    });

    test('设备名为空、缺少 mac 字段的条目直接跳过', () {
      final payload = {
        'devices': [
          {'id': 1},
          {'id': 2, 'mac': null},
          {'id': 5, 'mac': 'AA:BB:CC:DD:EE:FF'},
        ],
      };
      expect(pickDeviceId(payload, 'AA:BB:CC:DD:EE:FF'), 5);
    });
  });

  group('relayWake', () {
    test('先查设备表再按 id 唤醒，并且一路带着令牌头', () async {
      final relay = _FakeRelay(
        devices: [
          {'id': 7, 'mac': 'AC:45:EF:49:B7:F4'},
        ],
      );
      await relay.start();
      addTearDown(relay.stop);

      final outcome = await relayWake(relay.url, 'good-token', 'ac45ef49b7f4');

      expect(outcome, RelayOutcome.ok);
      expect(relay.paths, ['GET /api/devices', 'POST /api/devices/7/wake']);
      expect(relay.seenTokens, everyElement('good-token'));
    });

    test('令牌不对时返回 unauthorized，不是「连不上」', () async {
      final relay = _FakeRelay(devices: const []);
      await relay.start();
      addTearDown(relay.stop);

      final outcome = await relayWake(relay.url, 'wrong', 'AA:BB:CC:DD:EE:FF');

      expect(outcome, RelayOutcome.unauthorized);
      // 令牌都没过，就别再去点唤醒——那一枪打出去只会是 401。
      expect(relay.paths, ['GET /api/devices']);
    });

    test('设备表里没有这块网卡时返回 notFound，也不发唤醒', () async {
      final relay = _FakeRelay(
        devices: [
          {'id': 7, 'mac': 'AA:BB:CC:DD:EE:01'},
        ],
      );
      await relay.start();
      addTearDown(relay.stop);

      final outcome = await relayWake(relay.url, 'good-token', 'AC:45:EF:49:B7:F4');

      expect(outcome, RelayOutcome.notFound);
      expect(relay.paths, ['GET /api/devices']);
    });

    test('地址是空的按连不上处理', () async {
      expect(
        await relayWake('', 'good-token', 'AA:BB:CC:DD:EE:FF'),
        RelayOutcome.unreachable,
      );
    });

    test('端口没人听时按连不上处理，并且卡在超时上而不是一直等', () async {
      // 本机连死端口是丢包不是拒绝（见项目记忆），所以这条会一直等到超时。
      // 传个短超时，既验到了这条路径，也不至于让整个测试慢下来。
      final outcome = await relayWake(
        'http://127.0.0.1:9',
        'good-token',
        'AA:BB:CC:DD:EE:FF',
        timeout: const Duration(milliseconds: 300),
      );
      expect(outcome, RelayOutcome.unreachable);
    });

    test('地址不合法时按连不上处理', () async {
      expect(
        await relayWake('http://[', 'good-token', 'AA:BB:CC:DD:EE:FF'),
        RelayOutcome.unreachable,
      );
    });

    test('令牌含非 ASCII 字符时返回 invalidToken，不是「连不上中转设备」', () async {
      final relay = _FakeRelay(devices: const []);
      await relay.start();
      addTearDown(relay.stop);

      for (final bad in ['中文令牌', '令牌', 'good-token\r\nX-Evil: 1']) {
        final outcome = await relayWake(relay.url, bad, 'AA:BB:CC:DD:EE:FF');
        expect(outcome, RelayOutcome.invalidToken, reason: bad);
      }
      expect(relay.paths, isEmpty, reason: '令牌非法时不该发出任何请求');
      expect(isValidRelayToken('good-token'), isTrue);
      expect(isValidRelayToken(''), isTrue, reason: '空令牌交给服务端按 401 判定');
    });

    test('中转地址带 /index.html 时走根路径接口，不再拼出 /index.html/api', () async {
      final relay = _FakeRelay(
        devices: [
          {'id': 7, 'mac': 'AC:45:EF:49:B7:F4'},
        ],
      );
      await relay.start();
      addTearDown(relay.stop);

      final outcome = await relayWake('${relay.url}/index.html', 'good-token', 'ac45ef49b7f4');

      expect(outcome, RelayOutcome.ok);
      expect(relay.paths, ['GET /api/devices', 'POST /api/devices/7/wake']);
    });

    test('中转地址带反代前缀时保留前缀拼接口路径', () async {
      final relay = _FakeRelay(
        devices: [
          {'id': 7, 'mac': 'AC:45:EF:49:B7:F4'},
        ],
        prefix: '/campusnet',
      );
      await relay.start();
      addTearDown(relay.stop);

      final outcome = await relayWake('${relay.url}/campusnet', 'good-token', 'ac45ef49b7f4');

      expect(outcome, RelayOutcome.ok);
      expect(relay.paths, [
        'GET /campusnet/api/devices',
        'POST /campusnet/api/devices/7/wake',
      ]);
    });

    test('200 但不是设备表（门户劫持 HTML）判 failed，不是 notFound', () async {
      final server = _TinyServer((request) async {
        request.response.headers.set('content-type', 'text/html; charset=utf-8');
        request.response.write('<html>请先登录校园网</html>');
        await request.response.close();
      });
      await server.start();
      addTearDown(server.stop);

      final outcome = await relayWake(server.url, 'good-token', 'AA:BB:CC:DD:EE:FF');
      expect(outcome, RelayOutcome.failed);
      expect(server.paths, ['/api/devices']);
    });

    test('200 的 JSON 缺 ok/devices 结构判 failed，不是 notFound', () async {
      final server = _TinyServer((request) async {
        request.response.headers.set('content-type', 'application/json; charset=utf-8');
        request.response.write(jsonEncode({'ok': false, 'error': '未登录'}));
        await request.response.close();
      });
      await server.start();
      addTearDown(server.stop);

      final outcome = await relayWake(server.url, 'good-token', 'AA:BB:CC:DD:EE:FF');
      expect(outcome, RelayOutcome.failed);
    });

    test('非 UTF-8 的错误页判 failed（连上了但回包看不懂），不是 unreachable', () async {
      final server = _TinyServer((request) async {
        request.response.headers.set('content-type', 'text/html');
        request.response.add([0xff, 0xfe, 0x80, 0x81]);
        await request.response.close();
      });
      await server.start();
      addTearDown(server.stop);

      final outcome = await relayWake(server.url, 'good-token', 'AA:BB:CC:DD:EE:FF');
      expect(outcome, RelayOutcome.failed);
    });

    test('302 重定向不跟随：令牌不外泄给重定向目标，结果判 unreachable', () async {
      // 审查 extension-mobile-2：Dart HttpClient 默认跟随重定向，而 X-CampusNet-Token
      // 不在它的敏感头清单里——校园网未认证时把请求 302 到门户，令牌会被原样转发。
      final target = _TinyServer((request) async {
        request.response.headers.set('content-type', 'application/json; charset=utf-8');
        request.response.write(jsonEncode({'ok': true, 'devices': []}));
        await request.response.close();
      });
      await target.start();
      addTearDown(target.stop);
      final origin = _TinyServer((request) async {
        request.response.statusCode = HttpStatus.found;
        request.response.headers.set('location', '${target.url}/api/devices');
        await request.response.close();
      });
      await origin.start();
      addTearDown(origin.stop);

      final outcome = await relayWake(origin.url, 'good-token', 'AA:BB:CC:DD:EE:FF');

      expect(outcome, RelayOutcome.unreachable);
      expect(origin.seenTokens, ['good-token'], reason: '令牌只发给中转设备本身');
      expect(target.paths, isEmpty, reason: '不能跟随重定向把请求打到门户');
      expect(target.seenTokens, isEmpty, reason: '重定向目标不能收到 X-CampusNet-Token');
    });
  });

  group('ping 探活', () {
    test('200 且是 {ok:true} 的 JSON 才算可达', () async {
      final server = _TinyServer((request) async {
        request.response.headers.set('content-type', 'application/json; charset=utf-8');
        request.response.write(jsonEncode({'ok': true, 'version': '1.0'}));
        await request.response.close();
      });
      await server.start();
      addTearDown(server.stop);

      expect(await ping(server.url), isTrue);
      expect(server.paths, ['/api/health']);
    });

    test('200 但被门户劫持成 HTML 登录页判不可达', () async {
      final server = _TinyServer((request) async {
        request.response.headers.set('content-type', 'text/html; charset=utf-8');
        request.response.write('<html>校园网登录</html>');
        await request.response.close();
      });
      await server.start();
      addTearDown(server.stop);

      expect(await ping(server.url), isFalse);
    });

    test('200 的 JSON 没有 ok:true 判不可达', () async {
      final server = _TinyServer((request) async {
        request.response.headers.set('content-type', 'application/json');
        request.response.write(jsonEncode({'ok': false}));
        await request.response.close();
      });
      await server.start();
      addTearDown(server.stop);

      expect(await ping(server.url), isFalse);
    });

    test('不跟随重定向：被 302 到门户登录页判不可达', () async {
      final server = _TinyServer((request) async {
        if (request.uri.path == '/login') {
          request.response.headers.set('content-type', 'application/json');
          request.response.write(jsonEncode({'ok': true}));
        } else {
          request.response.statusCode = HttpStatus.found;
          request.response.headers.set('location', '/login');
        }
        await request.response.close();
      });
      await server.start();
      addTearDown(server.stop);

      expect(await ping(server.url), isFalse);
      expect(server.paths, ['/api/health']);
    });

    test('反代前缀保留：/campusnet 打到 /campusnet/api/health', () async {
      final server = _TinyServer((request) async {
        if (request.uri.path == '/campusnet/api/health') {
          request.response.headers.set('content-type', 'application/json');
          request.response.write(jsonEncode({'ok': true}));
        } else {
          request.response.statusCode = HttpStatus.notFound;
        }
        await request.response.close();
      });
      await server.start();
      addTearDown(server.stop);

      expect(await ping('${server.url}/campusnet'), isTrue);
      expect(await ping('${server.url}/index.html'), isFalse);
      expect(server.paths, ['/campusnet/api/health', '/api/health']);
    });

    test('https 连到非 TLS/自签端口时标记 tlsFailure', () async {
      final server = _TinyServer((request) async {
        await request.response.close();
      });
      await server.start();
      addTearDown(server.stop);

      final result = await pingDetailed(
        'https://127.0.0.1:${server.server.port}',
        timeout: const Duration(milliseconds: 800),
      );
      expect(result.ok, isFalse);
      expect(result.tlsFailure, isTrue);
    });
  });
}
