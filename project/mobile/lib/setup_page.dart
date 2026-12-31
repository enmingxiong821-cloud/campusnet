/// 首次配置页：填控制台地址、可选配对码，然后进控制台。
library;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'api.dart';
import 'store.dart';

class SetupPage extends StatefulWidget {
  const SetupPage({super.key, required this.store, required this.onDone});

  final AppStore store;

  /// 保存成功后由外部切到控制台页。带配对码时把码一起交出去，
  /// 由控制台页拼进 URL 的 `#pair=` 段。
  final void Function(String baseUrl, String pairCode) onDone;

  @override
  State<SetupPage> createState() => _SetupPageState();
}

class _SetupPageState extends State<SetupPage> {
  late final TextEditingController _urlController =
      TextEditingController(text: widget.store.baseUrl);
  final TextEditingController _pairController = TextEditingController();
  late final TextEditingController _relayUrlController =
      TextEditingController(text: widget.store.relayUrl);
  late final TextEditingController _relayTokenController =
      TextEditingController(text: widget.store.relayToken);
  bool _checking = false;
  String _error = '';

  @override
  void dispose() {
    _urlController.dispose();
    _pairController.dispose();
    _relayUrlController.dispose();
    _relayTokenController.dispose();
    super.dispose();
  }

  /// 收拾中转那两个框。返回值里 url 空串表示「不用中转」。
  ///
  /// 校验只做「填了地址就必须有令牌」——中转那台电脑一旦监听非回环地址，后端
  /// 就会强制要令牌（`server.py` 的 `auth_required`），只填一半必然连不上，
  /// 与其等用户跑到离线页看一句「拒绝了令牌」，不如在这儿就拦下。
  ({String url, String token}) _readRelay() {
    final rawUrl = _relayUrlController.text.trim();
    if (rawUrl.isEmpty) return (url: '', token: '');
    final token = _relayTokenController.text.trim();
    if (token.isEmpty) {
      throw const FormatException('填了中转地址，就得把它的令牌一起填上');
    }
    // 审查 extension-mobile-10：令牌含中文/全角/控制字符时，HTTP 头里放不下，等到
    // 唤醒时才报「连不上中转设备」；这里提前校验并说清原因。
    if (!isValidRelayToken(token)) {
      throw const FormatException('中转令牌只能是可见 ASCII 字符，不能含空格、中文或换行');
    }
    return (url: normalizeBaseUrl(rawUrl), token: token);
  }

  Future<void> _connect() async {
    // 审查 extension-mobile-5：两个输入框的 onSubmitted 与按钮共用 _connect；并发进入
    // 会各自探测、叠两个确认框、_save 两次（重复写存储/重复 onDone）。同步拦下重入。
    if (_checking) return;
    final String baseUrl;
    final ({String url, String token}) relay;
    try {
      baseUrl = normalizeBaseUrl(_urlController.text);
      relay = _readRelay();
    } on FormatException catch (error) {
      setState(() => _error = error.message);
      return;
    }
    setState(() {
      _checking = true;
      _error = '';
    });
    try {
      await _connectAfterValidate(baseUrl, relay);
    } finally {
      // _checking 覆盖整个流程（含确认对话框），结束/离开页面后才复位
      if (mounted) setState(() => _checking = false);
    }
  }

  Future<void> _connectAfterValidate(
    String baseUrl,
    ({String url, String token}) relay,
  ) async {
    final probe = await pingDetailed(baseUrl);
    if (!mounted) return;

    if (probe.ok) {
      await _save(baseUrl, relay);
      return;
    }
    if (probe.tlsFailure) {
      // 审查 extension-mobile-12：https + 自签证书时不能只说「连不上」——
      // README 建议的 `serve --host 0.0.0.0 --tls` 默认就是自签证书，APP
      // 默认不信任它，用户会以为地址/网络错了。
      final saveAnyway = await showDialog<bool>(
        context: context,
        builder: (context) => AlertDialog(
          title: const Text('证书不被信任'),
          content: Text(
            '$baseUrl 用的是 https，但它的证书不被系统信任。\n\n'
            '控制台用 --tls 启动且没指定证书时会自动生成自签证书，APP 默认不接受，'
            '所以现在连不上。\n\n'
            '解决办法：\n'
            '· 在「控制台地址」里改用 http://（同一局域网内同样可用）\n'
            '· 或给控制台配一张受信任的证书\n\n'
            '地址仍可先保存，但证书问题解决前 APP 会一直显示离线。',
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(context).pop(false),
              child: const Text('返回检查'),
            ),
            FilledButton(
              onPressed: () => Navigator.of(context).pop(true),
              child: const Text('仍然保存'),
            ),
          ],
        ),
      );
      if (saveAnyway == true) {
        await _save(baseUrl, relay);
      }
      return;
    }
    // 连不上也允许保存：配置本来就该能在电脑关机时做完——不然第一台设备
    // 要等到人在电脑跟前才能配。只提醒一句，不拦。
    if (!mounted) return;
    final saveAnyway = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('现在连不上'),
        content: Text(
          '$baseUrl 没有响应。\n\n'
          '如果那台电脑正关着机，这是正常的，地址仍然可以保存；'
          '等它开机后 APP 会自动接上。\n\n'
          '如果电脑开着，请检查：\n'
          '· 服务是否用 --host 0.0.0.0 启动（只监听本机时手机连不上）\n'
          '· Windows 防火墙是否放行了该端口\n'
          '· 手机是否和电脑在同一个 Wi-Fi 下（不在的话，配个中转设备）',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(context).pop(false),
            child: const Text('返回检查'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(context).pop(true),
            child: const Text('仍然保存'),
          ),
        ],
      ),
    );
    if (saveAnyway == true) {
      await _save(baseUrl, relay);
    }
  }

  Future<void> _save(String baseUrl, ({String url, String token}) relay) async {
    // 审查 extension-mobile-5：保存前再确认一次页面仍在树上，避免关闭页面后写存储/调 onDone
    if (!mounted) return;
    await widget.store.saveBaseUrl(baseUrl);
    await widget.store.saveRelay(url: relay.url, token: relay.token);
    if (!mounted) return;
    widget.onDone(baseUrl, _pairController.text.trim());
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('连接控制台')),
      body: ListView(
        padding: const EdgeInsets.all(20),
        children: [
          const Text(
            '这个 APP 是控制台的手机外壳。填上电脑上控制台的地址，'
            '之后就能像应用一样一键打开它。',
            style: TextStyle(height: 1.5),
          ),
          const SizedBox(height: 24),
          TextField(
            controller: _urlController,
            keyboardType: TextInputType.url,
            autocorrect: false,
            decoration: const InputDecoration(
              labelText: '控制台地址',
              hintText: '192.168.1.5:2268',
              helperText: '电脑上跑 `campusnet access` 会打印这个地址',
              border: OutlineInputBorder(),
            ),
            onSubmitted: (_) => _connect(),
          ),
          const SizedBox(height: 16),
          TextField(
            controller: _pairController,
            // 审查 review8 extension-mobile-2：后端配对码是 Crockford base32（10 个数字 + 22 个
            // 大写字母，6 位码约 99.9% 含字母）。原先 TextInputType.number 在 Android 上只弹
            // 纯数字软键盘，字母打不出来，配对入口基本不可用。改用普通文本键盘并关闭纠错/联想，
            // 输入时自动大写、只保留字母数字（与 index.html 的 /^[A-Z0-9]{1,32}$/ 同字符集）。
            keyboardType: TextInputType.text,
            autocorrect: false,
            enableSuggestions: false,
            textCapitalization: TextCapitalization.characters,
            inputFormatters: [
              FilteringTextInputFormatter.allow(RegExp(r'[A-Za-z0-9]')),
            ],
            decoration: const InputDecoration(
              labelText: '配对码（可选）',
              hintText: '6 位字母/数字（大小写不敏感）',
              helperText: '电脑控制台点「生成配对码」拿到。留空则进控制台后再登录',
              border: OutlineInputBorder(),
            ),
            onSubmitted: (_) => _connect(),
          ),
          const SizedBox(height: 24),
          const Divider(),
          const SizedBox(height: 16),
          const Text(
            '中转设备（可选）',
            style: TextStyle(fontWeight: FontWeight.w600),
          ),
          const SizedBox(height: 6),
          const Text(
            '手机和电脑不在同一个 Wi-Fi 时，广播出不了你所在的网络，得请一台'
            '常开的小设备（宿舍里那台小主机、树莓派之类）代发唤醒包。'
            '那台设备要跑着同样的服务。',
            style: TextStyle(height: 1.5, fontSize: 13),
          ),
          const SizedBox(height: 12),
          TextField(
            controller: _relayUrlController,
            keyboardType: TextInputType.url,
            autocorrect: false,
            decoration: const InputDecoration(
              labelText: '中转设备地址（留空即不用中转）',
              hintText: '10.110.211.9:2268',
              helperText: '那台设备上跑 `campusnet access` 会打印它的地址',
              border: OutlineInputBorder(),
            ),
          ),
          const SizedBox(height: 16),
          TextField(
            controller: _relayTokenController,
            autocorrect: false,
            decoration: const InputDecoration(
              labelText: '中转设备令牌',
              helperText: '在那台设备上执行 python utils/run.py token 得到',
              border: OutlineInputBorder(),
            ),
          ),
          if (_error.isNotEmpty) ...[
            const SizedBox(height: 12),
            Text(
              _error,
              style: TextStyle(color: Theme.of(context).colorScheme.error),
            ),
          ],
          const SizedBox(height: 24),
          FilledButton(
            onPressed: _checking ? null : _connect,
            child: _checking
                ? const SizedBox(
                    width: 18,
                    height: 18,
                    child: CircularProgressIndicator(strokeWidth: 2),
                  )
                : const Text('测试并保存'),
          ),
        ],
      ),
    );
  }
}
