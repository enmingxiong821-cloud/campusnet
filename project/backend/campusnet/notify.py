"""失败通知出口：把「恢复在线」与「连续失败」推给一个 webhook。

为什么是通用 webhook：钉钉、企业微信、Slack、自建服务都能用 webhook 转发，
不必为每家写适配器。配置读 settings（`notify_url` / `notify_after_failures`），
环境变量 `CAMPUSNET_NOTIFY_URL` 可临时覆盖，便于自启动脚本里单独启用。

两条硬约束：

1. 通知失败绝不影响监控：发送异常一律吞掉并返回 False；
2. 只在「状态变化」时发：恢复在线发一条，连续失败达阈值发一条，
   之后不再重复轰炸（同一轮失败持续多久都只提醒一次）。
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from . import crypto, stealth
from .urlsafe import safe_urlsplit

DEFAULT_AFTER_FAILURES = 3
TIMEOUT = 5.0


def build_payload(
    text: str, kind: str, account: str = "", state: str = ""
) -> dict[str, Any]:
    """一份能同时喂给钉钉、企业微信与自建服务的负载。

    钉钉与企业微信都要求 `{"msgtype": "text", "text": {"content": ...}}`；
    自建服务通常直接读顶层字段。两边都带上，多余的键会被对方忽略。
    """
    return {
        "msgtype": "text",
        "text": {"content": text},
        "content": text,
        "kind": kind,
        "account": account,
        "state": state,
        "ts": int(time.time()),
    }


def is_http_url(url: str) -> bool:
    """webhook / 渠道地址必须是带主机名的 http(s) 完整 URL（审查 cli-api-1）。

    裸的 ``notaurl``（用户粘 webhook 时最常见的漏写 https://）、空串、以及
    file:// / ftp:// 之类非 http(s) 方案一律判否。CLI、菜单与配置校验共用这一处
    口径，避免「带不带 scheme」三处各判各的。
    """
    text = (url or "").strip()
    if not text:
        return False
    try:
        parts = urllib.parse.urlsplit(text)
        # 端口非法（如 :abc）时 .port 会抛 ValueError；显式取一次提前判掉。
        _ = parts.port
        host = parts.hostname
    except ValueError:
        return False
    return parts.scheme.lower() in ("http", "https") and bool(host)


class _HttpOnlyRedirect(urllib.request.HTTPRedirectHandler):
    """只跟随 http/https 重定向（审查 review8 security-surface-4）。

    CPython 默认 HTTPRedirectHandler 的 scheme 白名单含 ftp://：webhook 应答
    302 Location: ftp://host/ 时，默认 urlopen 挂着的 FTPHandler 会真的去连那个
    主机端口。通知地址的应答是外部可控输入，非 http(s) 目标直接拒掉。
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102, ANN001
        # 相对 Location 按 RFC 3986 相对当前 URL 解析后再判 scheme（/new → 同源 http(s)）。
        target = urllib.parse.urljoin(str(req.full_url or ""), str(newurl or ""))
        try:
            scheme = safe_urlsplit(target).scheme.lower()
        except ValueError:
            scheme = ""
        if scheme not in ("http", "https"):
            raise urllib.error.HTTPError(
                req.full_url,
                code,
                f"拒绝重定向到非 http/https 地址：{newurl}",
                headers,
                fp,
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _http_opener() -> urllib.request.OpenerDirector:
    """发通知用的 opener：沿用环境代理设置，但重定向只认 http(s)。

    build_opener 按类去重：传了 HTTPRedirectHandler 子类实例就不再挂默认的
    （放行 ftp:// 的）重定向处理器。审查 review8 security-surface-4（原为默认
    urllib.request.urlopen）。
    """
    return urllib.request.build_opener(_HttpOnlyRedirect())


def _post(url: str, payload: dict[str, Any]) -> bool:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    # 审查 cli-api-1：Request() 在 url 无 scheme / 空串时立刻抛 ValueError，
    # 以前构造在 try 之外，异常一路冒到菜单 / API（500）；现在连「URL 不合法」
    # 也算发送失败返回 False（API 契约是 502「测试通知发送失败」）。
    if not is_http_url(url):
        return False
    try:
        request = urllib.request.Request(
            url, data=body, headers={"Content-Type": "application/json"}
        )
        with _http_opener().open(request, timeout=TIMEOUT) as response:
            return 200 <= int(response.status) < 300
    except Exception:  # noqa: BLE001 - 通知失败不能影响监控
        return False


def _send(url: str, method: str = "POST", body: bytes | None = None) -> bool:
    """按方法发请求；body 为 None 时走 GET（如 Server酱）。"""
    headers = {"Content-Type": "application/json"} if body is not None else {}
    # 审查 cli-api-1：渠道 key 拼不出地址（如 gotify 缺 host 或 token）时
    # channel_url 返回空串，旧代码 Request("") 在 try 之外抛 ValueError。
    if not is_http_url(url):
        return False
    try:
        request = urllib.request.Request(url, data=body, method=method, headers=headers)
        with _http_opener().open(request, timeout=TIMEOUT) as response:
            return 200 <= int(response.status) < 300
    except Exception:  # noqa: BLE001
        return False


# Windows 原生 Toast：用系统自带的 Windows PowerShell 5.1 调 WinRT，
# 不装任何模块；文本经环境变量传入（不进命令行，避免引号/注入问题）。
TOAST_SCRIPT = """$ErrorActionPreference = 'Stop'
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$template = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$texts = $template.GetElementsByTagName('text')
$texts.Item(0).AppendChild($template.CreateTextNode($env:CAMPUSNET_TOAST_TITLE)) | Out-Null
$texts.Item(1).AppendChild($template.CreateTextNode($env:CAMPUSNET_TOAST_BODY)) | Out-Null
$toast = [Windows.UI.Notifications.ToastNotification]::new($template)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('campusnet').Show($toast)
"""
TOAST_TIMEOUT = 12.0


def toast_command(script: str = TOAST_SCRIPT) -> list[str]:
    """powershell 的 -EncodedCommand 参数（UTF-16LE + base64），避免引号转义。"""
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
        encoded,
    ]


def send_toast(title: str, text: str, timeout: float = TOAST_TIMEOUT) -> bool:
    """发一条 Windows 原生 Toast；非 Windows、被系统拦截或超时都返回 False。"""
    if os.name != "nt":
        return False
    env = os.environ.copy()
    env["CAMPUSNET_TOAST_TITLE"] = str(title or "校园网自连")
    env["CAMPUSNET_TOAST_BODY"] = str(text or "")
    try:
        proc = subprocess.run(
            toast_command(),
            capture_output=True,
            timeout=timeout,
            env=env,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


# 渠道预设：选渠道 + 填 key，就不必手拼每个平台的 webhook URL。
CHANNELS: dict[str, str] = {
    "generic": "通用 Webhook",
    "toast": "Windows 通知（Toast）",
    "bark": "Bark",
    "serverchan": "Server酱",
    "pushplus": "PushPlus（推送加）",
    "wecom": "企业微信机器人",
    "dingtalk": "钉钉机器人",
    "feishu": "飞书自定义机器人",
    "telegram": "Telegram Bot",
    "ntfy": "ntfy",
    "gotify": "Gotify（自建）",
}


def channel_url(channel: str, key: str) -> str:
    """按渠道把 key 拼成最终 URL；generic 返回空串（走 notify_url）。"""
    key = (key or "").strip()
    if channel == "bark":
        return f"https://api.day.app/{key}"
    if channel == "serverchan":
        return f"https://sctapi.ftqq.com/{key}.send"
    if channel == "pushplus":
        # token 放在请求体里，URL 固定
        return "https://www.pushplus.plus/send"
    if channel == "wecom":
        return f"https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key={key}"
    if channel == "dingtalk":
        return f"https://oapi.dingtalk.com/robot/send?access_token={key}"
    if channel == "feishu":
        return f"https://open.feishu.cn/open-apis/bot/v2/hook/{key}"
    if channel == "ntfy":
        return f"https://ntfy.sh/{key}"
    if channel == "telegram":
        token = key.partition("/")[0]  # key 形如 "<bot_token>/<chat_id>"
        return f"https://api.telegram.org/bot{token}/sendMessage"
    if channel == "gotify":
        # key 形如 "<host>/<app_token>"；host 可带 scheme（自建常用 http 内网地址）。
        # 不能直接 partition("/")：带 scheme 时第一刀会切在 "http:" 后面。
        scheme = ""
        rest = key
        if rest.startswith(("http://", "https://")):
            scheme, _, rest = rest.partition("://")
            scheme += "://"
        else:
            scheme = "https://"
        host, _, token = rest.partition("/")
        if not host or not token:
            return ""
        return f"{scheme}{host.rstrip('/')}/message?token={token}"
    return ""


def build_channel_request(
    channel: str, key: str, text: str, title: str = ""
) -> tuple[str, str, bytes | None]:
    """构造一次通知请求，返回 (URL, HTTP方法, 请求体或 None)，不真正发送。

    每个渠道的负载形状在这里定义，测试据此断言 payload 形状，不必真发网络请求。
    """
    url = channel_url(channel, key)
    if channel == "serverchan":
        from urllib.parse import urlencode

        query = urlencode({"title": title or "校园网自连", "desp": text})
        return f"{url}?{query}", "GET", None
    if channel == "bark":
        body = json.dumps(
            {"title": title or "校园网自连", "body": text}, ensure_ascii=False
        ).encode("utf-8")
        return url, "POST", body
    if channel == "pushplus":
        body = json.dumps(
            {
                "token": key,
                "title": title or "校园网自连",
                "content": text,
                "template": "txt",
            },
            ensure_ascii=False,
        ).encode("utf-8")
        return url, "POST", body
    if channel in ("wecom", "dingtalk"):
        body = json.dumps(
            {"msgtype": "text", "text": {"content": text}}, ensure_ascii=False
        ).encode("utf-8")
        return url, "POST", body
    if channel == "feishu":
        body = json.dumps(
            {"msg_type": "text", "content": {"text": text}}, ensure_ascii=False
        ).encode("utf-8")
        return url, "POST", body
    if channel == "gotify":
        body = json.dumps(
            {"title": title or "校园网自连", "message": text, "priority": 5},
            ensure_ascii=False,
        ).encode("utf-8")
        return url, "POST", body
    if channel == "telegram":
        chat_id = key.partition("/")[2]
        body = json.dumps(
            {"chat_id": chat_id, "text": text}, ensure_ascii=False
        ).encode("utf-8")
        return url, "POST", body
    if channel == "ntfy":
        return url, "POST", text.encode("utf-8")
    return "", "POST", None  # generic 走 notify_url


class Notifier:
    """按账号跟踪连续失败次数，只在恢复与达阈值时各发一条；支持多渠道与事件开关。"""

    def __init__(
        self,
        url: str = "",
        after_failures: int = DEFAULT_AFTER_FAILURES,
        channel: str = "generic",
        key: str = "",
        events: list[str] | None = None,
    ) -> None:
        self.url = (url or "").strip()
        self.after_failures = max(1, int(after_failures))
        self.channel = channel if channel in CHANNELS else "generic"
        self.key = (key or "").strip()
        # 默认只发「掉线 / 恢复在线」，与旧行为一致；其余分类要显式打开。
        # 空列表是「一个都不发」的显式选择，不能落回默认——原来 events=[]
        # 会被当成没配置，用户在设置里关掉全部通知也照样收到两条。
        self.events = (
            {"recovered", "failing"} if events is None else set(events)
        )
        self._failures: dict[int, int] = {}
        self._notified: set[int] = set()
        self._lock = threading.Lock()

    @property
    def enabled(self) -> bool:
        if self.channel == "generic":
            return bool(self.url)
        if self.channel == "toast":
            return True  # 本机通知不需要 key / URL
        return bool(self.key)

    @classmethod
    def from_store(cls, store: Any) -> "Notifier":
        channel = str(store.get_setting("notify_channel", "generic") or "").strip().lower()
        if channel not in CHANNELS:
            channel = "generic"
        url = os.environ.get("CAMPUSNET_NOTIFY_URL", "").strip()
        if not url:
            url = str(store.get_setting("notify_url", "") or "").strip()
            # 审查 review9 security-core-1：notify_url 与 notify_key 同口径封装落库，
            # 读出后先 deobfuscate 再 strip；旧版存量明文（无封装前缀）原样兼容。
            # 审查 review10 security-surface-2：带封装前缀却解不开（换机/丢密钥/损坏）
            # 时按空 URL 处理——密文原文不是 http(s) 地址，不能当生效地址继续用。
            if url.startswith(("v2.", "v3.dpapi.")):
                url = crypto.deobfuscate(url).strip()
        key = str(store.get_setting("notify_key", "") or "").strip()
        # 审查 review8 security-core-2：notify_key 落库前经 crypto.obfuscate 封装
        # （v2. 本机密钥 / v3.dpapi. Windows DPAPI），读出后还原；旧版存量明文
        # （无封装前缀）原样兼容。审查 review9 security-surface-2：deobfuscate 解不出
        # 非空明文时按旧版明文处理（曾以 v2. 开头的 key 仍可用），不再静默清空。
        if key.startswith(("v2.", "v3.dpapi.")):
            key = crypto.deobfuscate(key).strip() or key
        raw = store.get_setting("notify_after_failures", DEFAULT_AFTER_FAILURES)
        if isinstance(raw, bool):
            # 审查 storage-config-9：bool 是 int 子类，float(True)=1.0 不会抛错，
            # 旧版白名单前 PUT /api/settings 原样落库的 `true` 会把阈值从默认 3
            # 变成 1（第一条掉线就通知）。与 monitor/usage 同口径：bool 脏值退回默认。
            after = DEFAULT_AFTER_FAILURES
        else:
            try:
                # 审查 storage-config-3：存量 Infinity/NaN 这类脏值 int() 会抛
                # OverflowError/ValueError，与类型错误一样退回默认值。
                after = int(float(raw))
            except (TypeError, ValueError, OverflowError):
                after = DEFAULT_AFTER_FAILURES
        raw_events = store.get_setting("notify_events", None)
        events = [str(e) for e in raw_events] if isinstance(raw_events, list) else None
        return cls(url, after, channel, key, events)

    def event_enabled(self, category: str) -> bool:
        return category in self.events

    @staticmethod
    def _title(kind: str) -> str:
        return {
            "failing": "掉线",
            "recovered": "恢复在线",
            "power": "电源动作",
            "pair": "配对",
            "auth": "认证",
            "test": "测试",
            "quality": "网络质量",
            "ddns": "动态域名",
        }.get(kind, kind)

    def observe(
        self,
        account_id: int,
        account_name: str,
        online: bool,
        state: str,
        message: str = "",
    ) -> str:
        """每轮检测后调用；返回实际发出的通知类型，没发则返回空串。"""
        if not self.enabled:
            return ""
        with self._lock:
            if online:
                # 只有真发过「掉线」才配发「恢复在线」。原来把 `_failures > 0`
                # 也算作曾失败，于是 after_failures=3 时「第 1 轮失败、第 2 轮
                # 恢复」会发出一条用户从没收到过前情的「已恢复在线」；链路每
                # 两轮抖动一次就无限重复发，正是本模块要避免的那种轰炸。
                was_failing = account_id in self._notified
                if not was_failing:
                    self._failures[account_id] = 0
                    return ""
                if not self.event_enabled("recovered"):
                    self._failures[account_id] = 0
                    self._notified.discard(account_id)
                    return ""
                kind = "recovered"
                text = f"✅ {account_name} 已恢复在线（{message or state}）"
            else:
                count = self._failures.get(account_id, 0) + 1
                self._failures[account_id] = count
                if count < self.after_failures or account_id in self._notified:
                    return ""
                if not self.event_enabled("failing"):
                    return ""
                kind = "failing"
                text = f"⚠️ {account_name} 连续 {count} 次未连上（{message or state}）"
        if not self.send(kind, text, account=account_name, state=state):
            # 没发出去就当没发过：返回空串，让调用方别把它记成「已发送」，
            # 也不要在 `_notified` 上落账——落了账下一轮就在这里短路，
            # webhook 恢复后这条「掉线」永远补不上（原来就是先记账再发送）。
            return ""
        with self._lock:
            if kind == "failing":
                self._notified.add(account_id)
            else:
                # 恢复通知也是「发出去了才清账」。原来在发送前就把失败计数清零、
                # 把已提醒标记摘掉，发送一失败就再也没机会补：下一轮 online=True
                # 时 was_failing 已经是 False，这条「已恢复在线」就此消失，
                # 人不在机器旁边只收到「掉线」、收不到「好了」。
                self._failures[account_id] = 0
                self._notified.discard(account_id)
        return kind

    def send(
        self, kind: str, text: str, account: str = "", state: str = ""
    ) -> bool:
        if not self.enabled:
            return False
        # 审查 security-surface-3：通知正文可能来自门户响应原文（last.message），
        # 外发前与 events 落盘同口径脱敏（stealth.redact + 公共敏感键词表），
        # 不把门户/中间人可控的令牌、口令发给 webhook 或系统 Toast。
        # 审查 security-surface-7：外发路径不受 stealth_redact 开关影响——那个开关
        # 说的是「日志落盘脱敏」，用户关掉它不能等于把令牌发给第三方 webhook。
        text = stealth.redact(str(text or ""))
        account = stealth.redact(str(account or ""))
        state = stealth.redact(str(state or ""))
        if self.channel == "generic":
            return _post(self.url, build_payload(text, kind, account, state))
        if self.channel == "toast":
            return send_toast(self._title(kind), text)
        url, method, body = build_channel_request(
            self.channel, self.key, text, title=self._title(kind)
        )
        return _send(url, method, body)

    def send_event(self, category: str, text: str, state: str = "") -> bool:
        """按事件分类发一条通知，受 notify_events 开关控制。

        用于「电源动作」「配对」这类独立事件——不像 observe 那样要跟踪
        连续失败状态，只需判断该分类是否开启。
        """
        if not self.event_enabled(category):
            return False
        return self.send(category, text, state=state)


def send_test(notifier: Notifier) -> bool:
    """发一条明确标注为测试的消息，用于确认链路能通。"""
    return notifier.send("test", "校园网自连：测试通知 ✅", account="测试")


def refresh(notifier: "Notifier | None", store: Any) -> "Notifier":
    """按当前配置返回可用的 Notifier。

    配置没变就复用原对象，否则用户在控制台改完 webhook 得重启服务才生效，
    而「连续失败计数」也会被无谓清零。
    """
    try:
        current = Notifier.from_store(store)
    except Exception:  # noqa: BLE001 - 读配置失败不该影响检测
        return notifier or Notifier()
    if notifier is None:
        return current

    def _cfg(instance: Any) -> tuple:
        return (
            getattr(instance, "url", ""),
            getattr(instance, "after_failures", DEFAULT_AFTER_FAILURES),
            getattr(instance, "channel", "generic"),
            getattr(instance, "key", ""),
            getattr(instance, "events", {"recovered", "failing"}),
        )

    return notifier if _cfg(current) == _cfg(notifier) else current
