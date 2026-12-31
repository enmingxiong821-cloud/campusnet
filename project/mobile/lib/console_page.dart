/// 控制台外壳：能连上就嵌控制台，连不上就说清「电脑大概是关着的」。
///
/// 直接丢一个 WebView 出去的话，电脑关机时用户看到的是浏览器的
/// 「无法访问此网站」——那句话既不像他自己写的程序，也没告诉他该怎么办。
/// 所以先探活，再决定显示哪个。
library;

import 'dart:convert';
import 'dart:io' show InternetAddress, InternetAddressType;
import 'dart:math';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:webview_flutter/webview_flutter.dart';

import 'api.dart';
import 'store.dart';
import 'wake_view.dart';
import 'wol.dart';

/// 往网页里注入的 JS 用它把结果送回来。名字随便取，只要两边一致。
const String _bridgeChannel = 'CampusNetBridge';

/// 审查 extension-mobile-9：WebView 只允许导航到控制台同源（与 baseUrl 同
/// scheme/host/port）。没有这道限制时，WebView 里跳到的任意页面都能调用
/// CampusNetBridge 改写本地唤醒目标。
bool consoleNavigationAllowed(String baseUrl, String candidate) {
  final base = Uri.tryParse(baseUrl);
  final uri = Uri.tryParse(candidate);
  if (base == null || uri == null) return false;
  if (uri.scheme != 'http' && uri.scheme != 'https') return false;
  return uri.scheme == base.scheme && uri.host == base.host && uri.port == base.port;
}

/// 审查 extension-mobile-6：拼「控制台地址 + #pair=配对码」的初始 URL。
///
/// 原先直接字符串拼 `'$baseUrl/#pair=$code'`：baseUrl 带子路径尾斜杠
/// （如 `https://host/campusnet/`）时会得到 `/campusnet//#pair=…` 双斜杠路径，
/// 不折叠斜杠的反代会 404、配对页打不开。这里用 Uri 规范地拼：去掉 baseUrl 末尾
/// 的斜杠，统一补一个 `/` 再把配对码放进 fragment。
String consoleInitialUrl(String baseUrl, String pairCode) {
  final code = pairCode.trim();
  if (code.isEmpty) return baseUrl;
  final trimmed = baseUrl.replaceAll(RegExp(r'/+$'), '');
  final base = Uri.tryParse('$trimmed/');
  if (base == null) return '$trimmed/#pair=$code';
  return base.replace(fragment: 'pair=$code').toString();
}

/// 审查 extension-mobile-8：页面加载后持续轮询 /api/power/info，直到成功读到 MAC。
///
/// 手机上经 LAN 访问时控制台会要求输入令牌登录（index.html 的令牌登录只发 fetch、
/// 不 reload 页面，onPageFinished 不会再触发），而旧脚本只在页面加载后的 0/4/12 秒
/// 试三次——用户抄令牌通常晚于 12 秒，三次 401 都被静默丢弃，MAC 永远记不下来。
/// 新脚本：成功即停；没成功就带退避继续试直到上限（约 5 分钟）。登录成功后下一次
/// 轮询自动带上新会话 Cookie，拿到 macs 就 postMessage 回 Dart 侧保存。
String buildWakeInfoScript(String bridgeChannel, String token) =>
    _WakeInfoScriptBuilder(bridgeChannel, token).build();

/// 注入脚本的模板持有者：字段名沿用 `_bridgeToken`，与 `_ConsolePageState` 里的
/// 一次性 token 字段同名——JS 侧回传的键仍是 `nonce: '$_bridgeToken'`，Dart 侧
/// `_onWakeInfo` 按 `_bridgeToken` 校验。
class _WakeInfoScriptBuilder {
  _WakeInfoScriptBuilder(this.bridgeChannel, this._bridgeToken);

  final String bridgeChannel;
  final String _bridgeToken;

  String build() {
    return '''
      (function () {
        // 页面加载完成与回到前台可能各注入一次；同一页面里只保留一个轮询环。
        if (window.__campusnetWakeSyncActive) return;
        window.__campusnetWakeSyncActive = true;
        var tries = 0;
        var maxTries = 60;
        var stopped = false;
        var ask = function () {
          if (stopped) return;
          tries += 1;
          fetch('/api/power/info', { credentials: 'same-origin' })
            .then(function (r) { return r.ok ? r.json() : null; })
            .then(function (d) {
              if (d && d.macs && d.macs.length) {
                stopped = true;
                $bridgeChannel.postMessage(JSON.stringify({
                  macs: d.macs,
                  broadcast: d.broadcast || '',
                  nonce: '$_bridgeToken'
                }));
              }
            })
            .catch(function () {})
            .then(function () {
              if (stopped || tries >= maxTries) {
                window.__campusnetWakeSyncActive = false;
                return;
              }
              // 前 6 次每 2 秒（覆盖页面加载后立刻兑换配对码的窗口），之后每 5 秒；
              // 60 次约 4 分 42 秒，足够用户切出去抄令牌再回来完成登录。
              setTimeout(ask, tries < 6 ? 2000 : 5000);
            });
        };
        ask();
      })();
    ''';
  }
}

/// 审查 extension-mobile-9 / extension-mobile-1：JS 桥传来的 broadcast 必须是合法
/// IPv4 广播地址。后端 /api/power/info 按路由表的真实掩码（/1../30）算定向广播，
/// 算不出时回全局广播 255.255.255.255——校园网常见 /16、/20，Tailscale 是 /10，
/// 原先只认 /24（前 3 段与 host 相同、末段 255）会把它们全判非法整条丢弃。
/// 现在按 host 能落进哪个前缀的子网来认：
///   * 全局广播 255.255.255.255 始终接受（后端算不出子网时的兜底）；
///   * 0.0.0.0、host 自身、非 IPv4 一律拒绝；
///   * host 是 IPv4 时，broadcast 必须是 host 所在某个 /1../30 子网的广播地址
///     （网络位与 host 相同、主机位全 1）——接受 /16、/10、/23 等真实掩码，
///     仍拒绝与 host 无关的乱填地址；
///   * host 不是 IPv4（域名）时没有子网信息，只接受点分 IPv4 的 .255 广播。
bool validWakeBroadcast(String host, String broadcast) {
  final parsed = InternetAddress.tryParse(broadcast);
  if (parsed == null || parsed.type != InternetAddressType.IPv4) return false;
  final bb = parsed.rawAddress;
  if (bb.length != 4) return false;
  final b = (bb[0] << 24) | (bb[1] << 16) | (bb[2] << 8) | bb[3];
  if (b == 0) return false; // 0.0.0.0 不是广播地址
  if (b == 0xFFFFFFFF) return true; // 全局广播
  final hostAddr = InternetAddress.tryParse(host);
  if (hostAddr == null || hostAddr.type != InternetAddressType.IPv4) {
    return broadcast.endsWith('.255');
  }
  final hb = hostAddr.rawAddress;
  if (hb.length != 4) return false;
  final h = (hb[0] << 24) | (hb[1] << 16) | (hb[2] << 8) | hb[3];
  if (h == b) return false; // host 自身不是广播地址
  for (var prefix = 1; prefix <= 30; prefix++) {
    final mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF;
    if ((h & mask) != (b & mask)) continue;
    // 广播地址 = 网络地址 | ~mask：主机位必须全 1。
    if ((b | mask) == 0xFFFFFFFF) return true;
  }
  return false;
}

class ConsolePage extends StatefulWidget {
  const ConsolePage({
    super.key,
    required this.baseUrl,
    required this.store,
    this.pairCode = '',
    required this.onEditSettings,
    this.pingDetailedFn,
    this.wakeSender,
  });

  final String baseUrl;

  final AppStore store;

  /// 首次配对时从配置页带过来的 6 位码，控制台会自己认 `#pair=` 段。
  final String pairCode;

  final VoidCallback onEditSettings;

  /// 测试注入：探活实现，省略时用顶层 [pingDetailed]。
  final Future<PingResult> Function(String baseUrl)? pingDetailedFn;

  /// 测试注入：唤醒包发送实现，透传给 WakeView。
  final WolPacketSender? wakeSender;

  @override
  State<ConsolePage> createState() => _ConsolePageState();
}

class _ConsolePageState extends State<ConsolePage> with WidgetsBindingObserver {
  WebViewController? _controller;
  // 审查 extension-mobile-9：初值 false，由 initState 里的 _probe() 同步置 true；
  // 这样 _probe 开头才能用 `if (_probing) return;` 做重入保护（初值 true 会把首轮挡掉）。
  bool _probing = false;
  bool _reachable = false;
  bool _tlsFailure = false;

  /// 首次探活是否已经跑完：首轮加载仍显示 spinner，之后离线态刷新不再用
  /// spinner 顶掉 WakeView（审查 extension-mobile-9）。
  bool _probedOnce = false;

  /// WakeView 是否正处于「等待开机」轮询：等待期间禁用 AppBar 刷新。
  bool _waking = false;

  Future<PingResult> _pingDetailed(String url) =>
      widget.pingDetailedFn != null ? widget.pingDetailedFn!(url) : pingDetailed(url);

  /// 审查 extension-mobile-9：注入脚本随消息带上的一次性随机 token，Dart 侧校验
  /// 后才接受唤醒信息——WebView 里其它页面/帧的 postMessage 没有这个 token。
  late final String _bridgeToken = _makeBridgeToken();

  static String _makeBridgeToken() {
    final rand = Random.secure();
    final bytes = List<int>.generate(16, (_) => rand.nextInt(256));
    return bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
  }

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _probe();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    // 审查 extension-mobile-8：用户切出去抄令牌再切回来时，页面加载完成
    // （onPageFinished）早已触发过；再注入一次同步脚本，让 /api/power/info 在
    // 登录后尽快拿到 MAC（脚本自己会持续轮询到成功为止）。
    if (state == AppLifecycleState.resumed && _reachable && _controller != null) {
      _syncWakeInfo();
    }
  }

  String get _host => hostOfBaseUrl(widget.baseUrl);

  /// 审查 extension-mobile-9：当前控制台有一条用户手动填/改过的 MAC 时，
  /// 自动同步不得覆盖它；自动抓取的目标可以按当前控制台重新同步。
  bool get _hasManualTarget =>
      widget.store.targets.any((t) => t.manual && (t.host.isEmpty || t.host == _host));

  String get _initialUrl => consoleInitialUrl(widget.baseUrl, widget.pairCode);

  Future<void> _probe() async {
    // 审查 extension-mobile-9：重入保护——连点「重新检测」时第二次调用直接忽略，
    // 避免并发 _probe 把 /api/health 探测翻倍；两个并发 continuation 都可达时，
    // 后到者的 reload 还可能打断先到者刚发起的 loadRequest（页面停在空白）。
    if (_probing) return;
    setState(() => _probing = true);
    final result = await _pingDetailed(widget.baseUrl);
    final reachable = result.ok;
    if (!mounted) return;
    setState(() {
      _probing = false;
      _probedOnce = true;
      _reachable = reachable;
      _tlsFailure = !reachable && result.tlsFailure;
      // 审查 review8 extension-mobile-5：探活成功切到 WebView 会把 WakeView 换下树（dispose
      // 只做 _generation++，不回调 onWaitingChanged(false)）。这里主动复位 _waking，任何
      // WakeView 被替换的路径都不会把「等待开机」真值留给 AppBar 刷新的禁用条件。
      if (reachable) _waking = false;
    });
    if (reachable && _controller == null) {
      _controller = WebViewController()
        ..setJavaScriptMode(JavaScriptMode.unrestricted)
        ..addJavaScriptChannel(_bridgeChannel, onMessageReceived: _onWakeInfo)
        ..setNavigationDelegate(
          NavigationDelegate(
            // 审查 extension-mobile-9：只放行控制台同源导航，防止 WebView 跳到任意
            // 页面后仍能调用 CampusNetBridge 改写本地唤醒目标。
            onNavigationRequest: (request) =>
                consoleNavigationAllowed(widget.baseUrl, request.url)
                    ? NavigationDecision.navigate
                    : NavigationDecision.prevent,
            // 每次页面加载完都试一次同步网卡 MAC。控制台也是在这时候才把
            // 配对码换成会话的，所以注入的脚本自己会重试几次。
            onPageFinished: (_) => _syncWakeInfo(),
            // 页面自己加载失败（服务中途停了、手机切了网）时退回离线态，
            // 而不是把错误页留在屏幕上。
            onWebResourceError: (error) {
              if (error.isForMainFrame ?? true) {
                _backToOffline();
              }
            },
          ),
        )
        ..loadRequest(Uri.parse(_initialUrl));
    } else if (reachable) {
      // 重试唤醒时 controller 已经建过了，它也还停在刚才那张错误页上。
      // 不 reload 的话状态切回「在线」，屏幕却仍是「网页无法打开」。
      await _controller!.reload();
    }
  }

  /// 在页面自己的上下文里读网卡 MAC，存到本地供关机后唤醒用。
  ///
  /// 走这条路而不是 APP 直接请求，是因为 `/api/power/info` 要鉴权，而
  /// WebView 里带着控制台自己的会话 Cookie——同源 fetch 自动就带上了，
  /// APP 不必去碰令牌那一套。没登录时它返回非 2xx，脚本什么都不做。
  void _syncWakeInfo() {
    // 审查 extension-mobile-9：以前 targets 非空就 return，换了控制台地址后
    // 永远不再同步。现在只有「用户手动填/改过的 MAC」才挡住自动同步。
    if (_hasManualTarget) return;
    _controller?.runJavaScript(buildWakeInfoScript(_bridgeChannel, _bridgeToken));
  }

  Future<void> _onWakeInfo(JavaScriptMessage message) async {
    if (_hasManualTarget) return;
    final Object? decoded;
    try {
      decoded = jsonDecode(message.message);
    } on FormatException {
      return;
    }
    if (decoded is! Map) return;
    // 审查 extension-mobile-9：只接受带本轮随机 token 的消息（来源校验）。
    if ('${decoded['nonce'] ?? ''}' != _bridgeToken) return;
    final macs = decoded['macs'];
    if (macs is! List || macs.isEmpty) return;

    final host = _host;
    final broadcast = '${decoded['broadcast'] ?? ''}'.trim();
    // 审查 extension-mobile-9：broadcast 必须是合法 IPv4 且与 host 同子网；非法时
    // 忽略并保留旧目标（不能把任意串存进唤醒目标，还会触发 ArgumentError）。
    if (broadcast.isNotEmpty && !validWakeBroadcast(host, broadcast)) return;
    // 只记第一个。后端取的是 getmac 的输出、把「已连接」的排在前面，但虚拟网卡
    // （Hyper-V / VMware）也自称已连接，所以这里可能记错——离线页上把 MAC 原样
    // 显示出来，就是为了让用户能一眼看出不对并改掉。
    final first = '${macs.first}'.trim();
    if (first.isEmpty) return;
    try {
      await widget.store.saveTargets([
        WakeTarget(
          name: host,
          mac: normalizeMac(first),
          broadcast: broadcast,
          host: host,
        ),
      ]);
    } on WolError {
      return;
    }
  }

  void _backToOffline() {
    if (!mounted || !_reachable) return;
    setState(() => _reachable = false);
  }

  Future<void> _reload() async {
    // 不能信上一次探活的结果：电脑刚关机时 _reachable 还是 true，而静态页会被
    // WebView 从 HTTP 缓存里直接拿出来渲染，onWebResourceError 根本不触发——
    // 用户看到的是控制台自己的「会话已失效」，而不是「电脑关着」。
    // 探一次才作数，代价是一个免鉴权的 /api/health。
    setState(() => _probing = true);
    final result = await _pingDetailed(widget.baseUrl);
    final reachable = result.ok;
    if (!mounted) return;
    if (!reachable) {
      setState(() {
        _probing = false;
        _probedOnce = true;
        _reachable = false;
        _tlsFailure = result.tlsFailure;
      });
      return;
    }
    _tlsFailure = false;
    if (_controller == null) {
      // 审查 extension-mobile-9：_probe 现在有重入保护，先把本轮刷新占用的 _probing
      // 放掉（_probe 会同步重新置 true），否则会被当成重入直接返回、永远不建 WebView。
      _probing = false;
      await _probe();
      return;
    }
    setState(() {
      _probing = false;
      _reachable = true;
    });
    await _controller!.reload();
  }

  @override
  Widget build(BuildContext context) {
    return PopScope(
      canPop: false,
      onPopInvokedWithResult: (didPop, _) async {
        if (didPop) return;
        final controller = _controller;
        if (_reachable && controller != null) {
          final canGoBack = await controller.canGoBack();
          if (canGoBack) {
            await controller.goBack();
            return;
          }
        }
        if (context.mounted) {
          // 这一页是 MaterialApp 的 home，即根路由：Navigator.pop() 在根路由上
          // 什么也不做，用户按返回键会以为程序坏了。根路由要交给系统处理。
          final navigator = Navigator.of(context);
          if (navigator.canPop()) {
            navigator.pop();
          } else {
            await SystemNavigator.pop();
          }
        }
      },
      child: Scaffold(
        appBar: AppBar(
          title: const Text('校园网自连'),
          actions: [
            IconButton(
              // 审查 extension-mobile-9：等待开机轮询期间禁用刷新，避免 _reload 置
              // _probing=true 把 WakeView 换下树、等待循环被 dispose 取消；
              // 首次/刷新探活进行中也保持禁用。
              onPressed: (_probing || _waking) ? null : _reload,
              icon: const Icon(Icons.refresh),
              tooltip: '刷新',
            ),
            IconButton(
              onPressed: widget.onEditSettings,
              icon: const Icon(Icons.settings),
              tooltip: '设置',
            ),
          ],
        ),
        body: _buildBody(),
      ),
    );
  }

  Widget _buildBody() {
    // 审查 extension-mobile-9：等待开机轮询期间点 AppBar 刷新会走 _reload，它把
    // _probing 置 true；旧代码据此整屏换成 spinner，把正在等开机的 WakeView 移出树，
    // dispose 里 _generation++ 让等待循环静默退出——电脑稍后真起来 APP 也不再自动
    // 切回控制台。首轮加载仍显示 spinner；之后离线态的刷新保留 WakeView 挂载
    // （循环照常跑，刷新自己的探活有结论时同样能切到控制台）。
    if (_probing && (!_probedOnce || _reachable || _controller != null)) {
      return const Center(child: CircularProgressIndicator());
    }
    if (_reachable && _controller != null) {
      return WebViewWidget(controller: _controller!);
    }
    return WakeView(
      baseUrl: widget.baseUrl,
      store: widget.store,
      onRetry: _probe,
      // 叫醒之后先探活再建 WebView：控制器可能还没建过（APP 一开就是离线态）。
      onAwoke: _probe,
      // 离线态下 WebView 本来就没在用，绕回配置页不损失什么，还省掉第二套校验。
      onEditRelay: widget.onEditSettings,
      tlsFailure: _tlsFailure,
      // 审查 extension-mobile-9：父级探活进行中禁用「重新检测」。
      probing: _probing,
      pingFn: widget.pingDetailedFn == null
          ? null
          : (url) async => (await widget.pingDetailedFn!(url)).ok,
      wakeSender: widget.wakeSender,
      onWaitingChanged: (waiting) {
        if (!mounted || _waking == waiting) return;
        setState(() => _waking = waiting);
      },
    );
  }
}
