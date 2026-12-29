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

/// 审查 extension-mobile-9：JS 桥传来的 broadcast 必须是合法 IPv4 且与 host 同子网
/// （按 /24 口径：前 3 段与 host 相同、末段 255，与 wol.dart guessBroadcast 一致）。
/// host 不是 IPv4（域名）时退一步只接受点分 IPv4 的 .255 广播；非法值一律忽略。
bool validWakeBroadcast(String host, String broadcast) {
  final parsed = InternetAddress.tryParse(broadcast);
  if (parsed == null || parsed.type != InternetAddressType.IPv4) return false;
  final hostAddr = InternetAddress.tryParse(host);
  if (hostAddr == null || hostAddr.type != InternetAddressType.IPv4) {
    return broadcast.endsWith('.255');
  }
  final hb = hostAddr.rawAddress;
  final bb = parsed.rawAddress;
  if (hb.length != 4 || bb.length != 4) return false;
  return hb[0] == bb[0] && hb[1] == bb[1] && hb[2] == bb[2] && bb[3] == 255;
}

class ConsolePage extends StatefulWidget {
  const ConsolePage({
    super.key,
    required this.baseUrl,
    required this.store,
    this.pairCode = '',
    required this.onEditSettings,
  });

  final String baseUrl;

  final AppStore store;

  /// 首次配对时从配置页带过来的 6 位码，控制台会自己认 `#pair=` 段。
  final String pairCode;

  final VoidCallback onEditSettings;

  @override
  State<ConsolePage> createState() => _ConsolePageState();
}

class _ConsolePageState extends State<ConsolePage> {
  WebViewController? _controller;
  bool _probing = true;
  bool _reachable = false;
  bool _tlsFailure = false;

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
    _probe();
  }

  String get _host => hostOfBaseUrl(widget.baseUrl);

  /// 审查 extension-mobile-9：当前控制台有一条用户手动填/改过的 MAC 时，
  /// 自动同步不得覆盖它；自动抓取的目标可以按当前控制台重新同步。
  bool get _hasManualTarget =>
      widget.store.targets.any((t) => t.manual && (t.host.isEmpty || t.host == _host));

  String get _initialUrl {
    final code = widget.pairCode;
    return code.isEmpty ? widget.baseUrl : '${widget.baseUrl}/#pair=$code';
  }

  Future<void> _probe() async {
    setState(() => _probing = true);
    final result = await pingDetailed(widget.baseUrl);
    final reachable = result.ok;
    if (!mounted) return;
    setState(() {
      _probing = false;
      _reachable = reachable;
      _tlsFailure = !reachable && result.tlsFailure;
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
    _controller?.runJavaScript('''
      (function () {
        var ask = function () {
          fetch('/api/power/info', { credentials: 'same-origin' })
            .then(function (r) { return r.ok ? r.json() : null; })
            .then(function (d) {
              if (d && d.macs && d.macs.length) {
                $_bridgeChannel.postMessage(JSON.stringify({
                  macs: d.macs,
                  broadcast: d.broadcast || '',
                  nonce: '$_bridgeToken'
                }));
              }
            })
            .catch(function () {});
        };
        ask();
        // 配对码是页面加载之后才去兑换的，那时会话还没建好，第一次多半 401。
        setTimeout(ask, 4000);
        setTimeout(ask, 12000);
      })();
    ''');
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
    final result = await pingDetailed(widget.baseUrl);
    final reachable = result.ok;
    if (!mounted) return;
    if (!reachable) {
      setState(() {
        _probing = false;
        _reachable = false;
        _tlsFailure = result.tlsFailure;
      });
      return;
    }
    _tlsFailure = false;
    if (_controller == null) {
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
              onPressed: _probing ? null : _reload,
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
    if (_probing) {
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
    );
  }
}
