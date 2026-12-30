/// 与后端打交道的那一小部分。
///
/// 除下面明说的那一处例外，这里只用免鉴权接口：带鉴权的（读网卡 MAC、改设置、
/// 关机）都交给 WebView 里的控制台去做——它自己带着会话 Cookie，APP 不必去碰
/// 鉴权这套东西。
///
/// 例外是 [relayWake]。它要打的是**另一台**电脑（宿舍里那台常开的小设备），
/// 手机上没有它的会话，也借不到——那台机器上并没有页面在跑。所以这条路显式
/// 带着用户自己粘进来的令牌，且令牌只存本机。除它之外不要在这里加带鉴权的调用。
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'wol.dart' show macKey;

/// 探活失败的原因归类（审查 extension-mobile-12）。
///
/// 只把「TLS 证书不被信任」单拎出来：README 建议绑局域网时用
/// `serve --host 0.0.0.0 --tls`，没证书会自动生成自签证书，而 APP 默认不信任
/// 自签证书；这时界面必须明确说是证书问题，而不是笼统说「连不上那台电脑」。
enum PingFailure { none, tls, other }

/// 带失败原因的探活结果。
class PingResult {
  const PingResult({required this.ok, this.failure = PingFailure.none});

  final bool ok;
  final PingFailure failure;

  bool get tlsFailure => failure == PingFailure.tls;
}

/// 后端探活。
///
/// `/api/health` 在免鉴权白名单里（`server.py:1230`），所以电脑刚开机、还没配对、
/// 会话过期都无所谓，它照样答。APP 靠它判断该显示控制台还是「电脑关机了」。
///
/// 探活失败不是异常——「连不上」正是这个函数要回答的问题之一。
Future<bool> ping(
  String baseUrl, {
  Duration timeout = const Duration(seconds: 4),
}) async {
  return (await pingDetailed(baseUrl, timeout: timeout)).ok;
}

/// 带失败原因细分的探活：配置页/控制台页用它在自签证书场景给出明确提示，
/// 只关心「通不通」的调用方继续用 [ping]。
Future<PingResult> pingDetailed(
  String baseUrl, {
  Duration timeout = const Duration(seconds: 4),
}) async {
  final client = HttpClient()..connectionTimeout = timeout;
  try {
    final request = await client
        .getUrl(_healthUri(baseUrl))
        .timeout(timeout);
    // 审查 extension-mobile-11：不跟随重定向。未认证的校园网会把任意 http 请求
    // 302 到门户登录页，跟随之后拿到 200 HTML 会被误判成「控制台可达」，
    // 跳过离线唤醒页（扩展探活用 redirect:'manual' 是同一个道理）。
    request.followRedirects = false;
    final response = await request.close().timeout(timeout);
    if (response.statusCode != 200) {
      // 3xx（被门户拦截的重定向）/4xx/5xx 一律按不可达。正文也要排空，
      // 审查 P3-52：response.drain<void>().timeout(timeout) 仍在同一个超时窗口内。
      await response.drain<void>().timeout(timeout);
      return const PingResult(ok: false, failure: PingFailure.other);
    }
    // 审查 extension-mobile-11：200 也要确认是控制台的 JSON 健康应答，而不是
    // 门户劫持回来的 HTML 登录页。非 JSON 排空正文即可（同样受超时约束）。
    final contentType = (response.headers.value('content-type') ?? '').toLowerCase();
    if (!contentType.contains('json')) {
      await response.drain<void>().timeout(timeout);
      return const PingResult(ok: false, failure: PingFailure.other);
    }
    // 审查 P3-52：读正文同样套在同一个超时窗口内，半开连接不会永久挂起；
    // 超时后由 finally 的 client.close(force:true) 断开。
    final text = await response.transform(utf8.decoder).join().timeout(timeout);
    Object? body;
    try {
      body = jsonDecode(text);
    } on FormatException {
      return const PingResult(ok: false, failure: PingFailure.other);
    }
    final healthy = body is Map && body['ok'] == true;
    return PingResult(
      ok: healthy,
      failure: healthy ? PingFailure.none : PingFailure.other,
    );
  } on TlsException {
    // 审查 extension-mobile-12：自签证书 / 证书链不受信任，与普通断连分开报。
    return const PingResult(ok: false, failure: PingFailure.tls);
  } on IOException {
    // 审查 P2-41：TlsException / HandshakeException / CertificateException 都是
    // IOException（不是 SocketException/HttpException）。https 证书不被信任时
    // 原来会漏出去，调用方 UI 永久卡在加载态；这里一律按「连不上」处理。
    // 同时覆盖关机、不在同一网段、地址写错等连接失败。
    return const PingResult(ok: false, failure: PingFailure.other);
  } on TimeoutException {
    return const PingResult(ok: false, failure: PingFailure.other); // 丢包挂起——校园网常见，按「不通」处理
  } on FormatException {
    return const PingResult(ok: false, failure: PingFailure.other); // 地址本身不合法
  } catch (_) {
    return const PingResult(ok: false, failure: PingFailure.other); // 其它意外（如不支持的 scheme）也不能把异常抛给 UI
  } finally {
    client.close(force: true);
  }
}

/// baseUrl 里的「接口前缀」：保留反代前缀（如 `/campusnet`），去掉末尾斜杠
/// 与页面文件名（用户从地址栏复制的 `/index.html`）。没有前缀时返回空串。
String _basePathPrefix(Uri base) {
  var prefix = base.path;
  final lower = prefix.toLowerCase();
  for (final page in const ['/index.html', '/index.htm']) {
    if (lower.endsWith(page)) {
      prefix = prefix.substring(0, prefix.length - page.length);
      break;
    }
  }
  while (prefix.endsWith('/')) {
    prefix = prefix.substring(0, prefix.length - 1);
  }
  return prefix;
}

/// 在 baseUrl 的接口前缀后拼接口路径，统一 ping 与 relayWake 的路径策略
/// （审查 extension-mobile-8）。
Uri _apiUri(String baseUrl, String apiPath) {
  final base = Uri.parse(baseUrl);
  final prefix = _basePathPrefix(base);
  return Uri(
    scheme: base.scheme,
    host: base.host,
    port: base.hasPort ? base.port : null,
    path: '$prefix$apiPath',
  );
}

/// 探活目标：在 baseUrl 的「接口前缀」后接 `/api/health`。（审查 P2-42 / extension-mobile-8）
///
/// P2-42 曾把路径整个丢掉只留 origin；但 normalizeBaseUrl 明确保留路径：
/// 反代前缀部署（如 `https://host/campusnet`）的接口都在前缀下，而地址栏
/// 复制来的 `/index.html` 又不是接口前缀，必须去掉。两种情形统一由
/// [_basePathPrefix] 归一，且与 relayWake 共用同一套策略。
Uri _healthUri(String baseUrl) {
  final base = Uri.parse(baseUrl);
  final prefix = _basePathPrefix(base);
  if (prefix.isEmpty) {
    // 无路径 / 只有 /index.html：仍是 P2-42 锁定的根路径写法。
    return Uri(
      scheme: base.scheme,
      host: base.host,
      port: base.hasPort ? base.port : null,
      path: '/api/health',
    );
  }
  return _apiUri(baseUrl, '/api/health');
}

/// 请中转设备代发唤醒包的结果。
///
/// 不用 bool：这几种失败该说的话完全不同——令牌错要重抄一遍令牌，设备表里没有
/// 要先去那台机器上登记，连不上要查地址。混成一句「唤醒失败」等于没说。
enum RelayOutcome {
  /// 中转设备已经把魔术包发出去了。
  ok,

  /// 那台设备的控制台上没登记这块网卡（它按设备 id 发，不认裸 MAC）。
  notFound,

  /// 令牌不对或没填。
  unauthorized,

  /// 令牌含非可见 ASCII 字符（中文/全角/控制字符等），HTTP 头根本发不出去。
  /// 审查 extension-mobile-10：与「连不上中转设备」分开报，别把排查方向带偏。
  invalidToken,

  /// 连不上中转设备本身。
  unreachable,

  /// 连上了但没发成功。
  failed,
}

/// 审查 extension-mobile-10：HTTP 头值只接受可见 ASCII；中文/全角字符或 CR/LF 会让
/// HttpHeaders.set 抛 FormatException，旧代码把它归成「发不出去」，用户看到的是
/// 「连不上中转设备，地址或网络不对」而不是令牌问题。这里单独校验。
bool isValidRelayToken(String token) =>
    RegExp(r'^[\x21-\x7E]*$').hasMatch(token);

/// 请中转设备替我们发一次唤醒包。
///
/// 手机不在电脑所在的那个二层网络里时（人在外面用流量），广播出不去；宿舍里那台
/// 常开的小设备在网内，让它发就行。走的是后端现成的 `/api/devices` 与
/// `/api/devices/{id}/wake`，所以**那块网卡得先在那台设备的控制台上登记过**——
/// 没有就返回 [RelayOutcome.notFound]。
Future<RelayOutcome> relayWake(
  String relayUrl,
  String token,
  String mac, {
  Duration timeout = const Duration(seconds: 6),
}) async {
  final target = relayUrl.trim();
  if (target.isEmpty) return RelayOutcome.unreachable;
  if (!isValidRelayToken(token)) return RelayOutcome.invalidToken;
  // 审查 extension-mobile-8：与 ping 同一套路径策略——在接口前缀后追加 api
  // 路径，不再整串拼接（带 `/index.html` 的中转地址会拼出
  // `/index.html/api/devices` 吃 404；带反代前缀的地址则要保留前缀）。
  final Uri devicesUri;
  try {
    devicesUri = _apiUri(target, '/api/devices');
  } on FormatException {
    return RelayOutcome.unreachable;
  }
  final client = HttpClient()..connectionTimeout = timeout;
  try {
    final listed = await _call(client, 'GET', devicesUri.toString(), token, timeout);
    if (listed == null) return RelayOutcome.unreachable;
    // 审查 extension-mobile-2：3xx 是未跟随的重定向——未认证的校园网会把任意 http
    // 请求 302 到门户登录页，请求根本没到中转设备。按「连不上中转设备」报，别让人
    // 去查设备表或令牌，更不要跟着 Location 把令牌带过去。
    if (listed.status >= 300 && listed.status < 400) return RelayOutcome.unreachable;
    if (listed.status == HttpStatus.unauthorized ||
        listed.status == HttpStatus.forbidden) {
      return RelayOutcome.unauthorized;
    }
    if (listed.status != HttpStatus.ok) return RelayOutcome.failed;

    // 审查 extension-mobile-10：200 不等于「这是设备表」。门户劫持 / 反代错误页
    // 也会回 200 HTML 或别的 JSON；只有 {ok:true, devices:[...]} 才是合法设备表，
    // 形状不对归成 failed，别误导用户去那台机器改设备表。
    final payload = listed.json;
    if (payload is! Map || payload['ok'] != true || payload['devices'] is! List) {
      return RelayOutcome.failed;
    }
    final id = pickDeviceId(payload, mac);
    if (id == null) return RelayOutcome.notFound;

    final Uri wakeUri;
    try {
      wakeUri = _apiUri(target, '/api/devices/$id/wake');
    } on FormatException {
      return RelayOutcome.unreachable;
    }
    final woken = await _call(client, 'POST', wakeUri.toString(), token, timeout);
    if (woken == null) return RelayOutcome.unreachable;
    if (woken.status >= 300 && woken.status < 400) return RelayOutcome.unreachable;
    if (woken.status == HttpStatus.unauthorized ||
        woken.status == HttpStatus.forbidden) {
      return RelayOutcome.unauthorized;
    }
    return woken.status == HttpStatus.ok ? RelayOutcome.ok : RelayOutcome.failed;
  } finally {
    client.close(force: true);
  }
}

/// 从 `/api/devices` 的返回里挑出这块网卡对应的设备 id；没有就返回 null。
///
/// 单拎出来是因为真正联网的那段没法在单测里跑，而这个「按 MAC 找 id」的判断能，
/// 而且它正是最容易出错的地方（大小写、冒号、设备表里混着别的网卡）。
int? pickDeviceId(Object? payload, String mac) {
  if (payload is! Map) return null;
  final devices = payload['devices'];
  if (devices is! List) return null;
  final wanted = macKey(mac);
  if (wanted.isEmpty) return null;
  for (final device in devices) {
    if (device is! Map) continue;
    if (macKey('${device['mac'] ?? ''}') != wanted) continue;
    final id = device['id'];
    if (id is int) return id;
    final parsed = int.tryParse('$id');
    if (parsed != null) return parsed;
  }
  return null;
}

/// 发一次带令牌的请求，返回状态码与解析好的 JSON；发不出去返回 null。
///
/// 「发不出去」（连不上、超时、地址不合法）与「发出去了但被拒」在这里就分开：
/// 前者 null，后者照样带状态码回来，调用方才能区分「地址写错」和「令牌过期」。
Future<({int status, Object? json})?> _call(
  HttpClient client,
  String method,
  String url,
  String token,
  Duration timeout,
) async {
  try {
    final request = await client
        .openUrl(method, Uri.parse(url))
        .timeout(timeout);
    // auth.py 的 _token_from_headers 两个头都认；这个不用管 Bearer 前缀。
    request.headers.set('X-CampusNet-Token', token);
    // 唤醒接口不吃请求体，所以显式声明长度 0。**别改成写一个 '{}' 进来**：
    // HttpClient 在不设 contentLength 又写了内容时会改用 chunked 传输，
    // 而后端明确拒绝 Transfer-Encoding（server.py 的 _read_raw_body 回 400
    // 并断开连接），客户端这边只会看到一句「Connection closed while receiving
    // data」，长得像「中转设备连不上」，排查时方向全错。
    request.contentLength = 0;
    // 审查 extension-mobile-2：不跟随重定向。未认证的校园网会把任意 http 请求 302
    // 到门户登录页，而 Dart HttpClient 默认跟随、X-CampusNet-Token 又不在它的敏感头
    // 清单里——令牌会被原样转发到重定向目标（门户主机）。设成 false 后 3xx 原样
    // 返回状态码，relayWake 按 status != 200 判 failed，令牌绝不离开中转设备。
    request.followRedirects = false;
    final response = await request.close().timeout(timeout);
    // 审查 extension-mobile-10：非 UTF-8 的错误页（如门户/反代给的 GBK HTML）
    // 不能抛 FormatException——那会被下面的 catch 当成「连不上中转设备」。
    // allowMalformed 让解码不抛错；解析不成 JSON 时交给调用方按
    // 「连上了但回包看不懂」处理。
    final text = await response
        .transform(const Utf8Decoder(allowMalformed: true))
        .join()
        .timeout(timeout);
    Object? json;
    try {
      json = jsonDecode(text);
    } on FormatException {
      json = null; // 不是 JSON 也照样把状态码交回去
    }
    return (status: response.statusCode, json: json);
  } on IOException {
    return null; // SocketException / HttpException / TLS 握手失败
  } on TimeoutException {
    return null;
  } on ArgumentError {
    return null; // 审查 extension-mobile-3：端口越界（如 :99999）时 openUrl 同步抛 ArgumentError，按发不出去处理
  } on FormatException {
    return null; // 地址本身不合法
  }
}
