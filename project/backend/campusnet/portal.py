"""校园网门户登录：HTML 表单解析 + HTTP 会话登录 + Playwright 浏览器登录。

三条登录路径：
1. http    —— 纯 HTTP 会话（带 CookieJar），覆盖绝大多数 Dr.COM / H3C / 新网门户
2. browser —— Playwright 真浏览器执行 JS，适配验证码、CAS 单点登录
3. manual  —— 只探活不登录，交给用户手动点
"""

from __future__ import annotations

import html
import http.client
import inspect
import ipaddress
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from dataclasses import replace as dataclasses_replace
from http.cookiejar import CookieJar
from typing import TYPE_CHECKING, Any, Callable

from . import bind as bind_mod
from . import capture as capture_mod
from . import charset as charset_mod
from . import probe as probe_mod
from . import session as session_mod
from . import stealth
from . import tls as tls_mod
from .storage import Account
from .urlsafe import safe_urlsplit, strip_url_userinfo

if TYPE_CHECKING:  # srun 只在函数内延迟导入，避免模块级循环依赖
    from .srun import SrunConfig

LOGIN_STATES = ("success", "already_online", "failed", "error", "unknown")

CREDENTIAL_HINTS = ("user", "name", "account", "login", "dddd", "domain", "operator")
# 账号框猜测时跳过的控件类型：user_ip / user_mac 等空值隐藏域常含 user 字样，
# 按钮/勾选控件也不可能是账号输入框（审查 login-protocols-6）。
_USERNAME_SKIPPED_TYPES = (
    "hidden", "submit", "button", "checkbox", "radio", "file", "image", "reset",
)
# 优先匹配的文本类控件；其余未被跳过的类型只作兜底。
_USERNAME_PREFERRED_TYPES = ("text", "email", "tel", "search", "url", "number")
# 审查 review10 login-protocols-3：0mkkey 是 Dr.COM 的固定隐藏令牌（不是密码框），
# 放进密码框候选会让隐藏域 0MKKey 抢走密码；从启发式表里拿掉。
PASSWORD_HINTS = ("pass", "pwd", "password", "upass", "upwd")

# 已认证会话的标志：命中即说明这台机器本来就在线，不需要再登录。
# srun_portal_success 是 H3C 新版门户的登录成功页（某高校科大在用）。
# 门户按 IP 判定会话，用全新无 cookie 的浏览器打开也会直接落这里。
ALREADY_AUTH_URL_MARKERS = (
    "srun_portal_success",
    "portal_success",
    "success.html",
    "/success",
)

# 登录表单「渲染完成」的判据：必须出现密码框。
#
# 不能拿 #username 当判据 —— 西农大门户的已认证成功页上有个 id="username"
# 的非 input 元素（显示当前账号），只等它出现会把成功页误判成登录页，
# 然后拿着不存在的表单去填字段，报出一堆无意义的超时。
# 密码框是所有门户登录页的共同特征，成功页上不会有。
LOGIN_FORM_READY_SELECTOR = '#password, input[type="password"]'


def looks_already_authenticated(url: str) -> bool:
    """URL 是否指向门户的登录成功页。"""
    low = (url or "").lower()
    return any(marker in low for marker in ALREADY_AUTH_URL_MARKERS)


def _stop_requested(stop: Any) -> bool:
    """stop（threading.Event 或 None）是否已请求停止（审查 monitor-concurrency-1）。"""
    return stop is not None and bool(stop.is_set())


def _interrupted_login() -> LoginResult:
    """收到停止指令时的登录提前返回：不再发起后续请求。"""
    return LoginResult("error", "登录已中断：收到停止指令", "")


# ---------------------------------------------------------------- 表单解析


@dataclass
class FormField:
    name: str
    value: str = ""
    kind: str = "text"

    def as_dict(self) -> dict[str, str]:
        return {self.name: self.value}


@dataclass
class LoginForm:
    action: str
    method: str = "POST"
    fields: dict[str, str] = field(default_factory=dict)
    types: dict[str, str] = field(default_factory=dict)
    username_field: str = ""
    password_field: str = ""
    submit_field: str = ""
    submit_value: str = ""

    def classify(self) -> "LoginForm":
        """没显式配置账号/密码字段名时，按字段名启发式猜测。"""
        if not self.username_field:
            def pick(preferred_only: bool) -> str:
                prefilled = ""
                for key, value in self.fields.items():
                    low = key.lower()
                    if not any(h in low for h in CREDENTIAL_HINTS) or "pass" in low:
                        continue
                    kind = (self.types.get(key) or "text").lower()
                    # 隐藏域/按钮类控件由类型排除（user_ip 这类带默认值的隐藏字段
                    # 不再靠 value 是否为空判断）
                    if kind in _USERNAME_SKIPPED_TYPES:
                        continue
                    if preferred_only and kind not in _USERNAME_PREFERRED_TYPES:
                        continue
                    # 审查 login-protocols-9：可见文本框带预填 value（门户把上次
                    # 学号回填进 value）时仍是账号候选，只降为第二优先级（空值框优先）。
                    if value:
                        if not prefilled:
                            prefilled = key
                        continue
                    return key
                return prefilled

            # 先找文本类输入框，找不到再放宽到其余可见控件
            self.username_field = pick(True) or pick(False)
        if not self.password_field:
            for key, kind in self.types.items():
                if kind == "password":
                    self.password_field = key
                    break
        if not self.password_field:
            # 审查 review10 login-protocols-3：密码框回退分支照账号框口径排除不可填类型
            # （hidden 等）——隐藏的 oldpwd / 0MKKey 曾抢走密码、真密码框留空。
            # 优先级：type=password（上面已查）→ 可见文本/密码类含提示词 →
            # 最后才把 hidden 当兜底。
            def pick_pass(allow_hidden: bool) -> str:
                hidden_fallback = ""
                for key in self.fields:
                    low = key.lower()
                    if not any(h in low for h in PASSWORD_HINTS):
                        continue
                    kind = (self.types.get(key) or "text").lower()
                    if kind == "password":
                        # 上面的 type 扫描已经命中过；走到这里说明此前无密码类型框
                        continue
                    if kind == "hidden":
                        if allow_hidden and not hidden_fallback:
                            hidden_fallback = key
                        continue
                    if kind in _USERNAME_SKIPPED_TYPES:
                        continue
                    return key
                return hidden_fallback

            self.password_field = pick_pass(False) or pick_pass(True)
        return self


_FORM_TAG_RE = re.compile(r"<form\b[^>]*>", re.I | re.S)
_FORM_END_RE = re.compile(r"</form\s*>", re.I)
_ATTR_RE = re.compile(r"""([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")
_INPUT_RE = re.compile(
    r"""<input\b[^>]*>|<button\b[^>]*>.*?</button>|<textarea\b[^>]*>.*?</textarea>"""
    r"""|<select\b[^>]*>.*?</select>""",
    re.I | re.S,
)
# <option> 可能没有闭合标签；body 到下一个 option / </select> 为止
_OPTION_RE = re.compile(
    r"<option\b([^>]*)>(.*?)(?=</option\s*>|<option\b|</select\s*>|$)", re.I | re.S
)
_SELECTED_RE = re.compile(r"(?:^|\s)selected\b", re.I)


def _select_value(token: str) -> str:
    """取 <select> 里已选 option 的 value；没有 selected 就取第一个 option。

    option 没写 value 属性时按 HTML 规范用它的文本内容。审查 P3-15
    """
    first = ""
    for match in _OPTION_RE.finditer(token or ""):
        head, body = match.group(1), match.group(2)
        attrs = _attrs(head)
        text = html.unescape(re.sub(r"<[^>]+>", "", body)).strip()
        # _attrs 已经解过一次实体，这里再 unescape 会把 &amp;lt; 解成 <（审查 login-protocols-12）
        value = attrs.get("value", text)
        if _SELECTED_RE.search(head):
            return value
        if not first:
            first = value
    return first

# result 字段必须带边界匹配：result:10 / result:12 不是成功。
# 参考 guet-drcom 的处理（要求 1 后面不是数字），Dr.COM 的 result 还会是 -1。
# 等号形式（有的门户回 `result=1` 而不是 `"result":1`）单列一条并捕获数值，
# 成功与失败两侧都从这一条派生——两侧各写一份判定正是本 bug 的来源：
# 只卡成功侧的话，`result=10` 会绕过失败判定掉进末尾兜底分支，照样判成功。
#
# 前导必须落在 `^` / `?` / `&` / `{` 上：无边界的话，门户成功页里随便一段
# 内联 JS（`var result=0;`）都会被当成失败标记，把一次成功登录判成失败。
# 只当 `result=` 出现在查询串或 JSON 形态里时才算「门户在报结果」。
_RESULT_ONE_RE = re.compile(r'"result"\s*:\s*1(?![\d])')
_RESULT_EQ_RE = re.compile(r"(?:^|[?&{])result\s*=\s*(-?\d+)")
_RESULT_FAIL_RE = re.compile(r'"result"\s*:\s*(?!1\b)[\d-]+')



def _attrs(tag: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for match in _ATTR_RE.finditer(tag):
        name = match.group(1).lower()
        value = match.group(2) or match.group(3) or match.group(4) or ""
        out[name] = html.unescape(value)
    return out


def parse_forms(page_html: str) -> list[LoginForm]:
    """抽取页面里所有表单的 action/method/字段。

    只用标准库，不引三方解析器：按 <form> 出现位置切片，
    遇到对应 </form> 或下一个 <form> 收尾，容忍嵌套与畸形结构。
    <script>/<style>/注释里的模板片段不是真表单，解析前先剥掉（审查 login-protocols-12）。
    """
    page_html = _HTML_COMMENT_RE.sub("", page_html or "")
    page_html = _SCRIPT_STYLE_BLOCK_RE.sub("", page_html)
    forms: list[LoginForm] = []
    for open_match in _FORM_TAG_RE.finditer(page_html):
        next_open = _FORM_TAG_RE.search(page_html, open_match.end())
        end_match = _FORM_END_RE.search(page_html, open_match.end())
        ends = [m.start() for m in (end_match, next_open) if m is not None]
        end = min(ends) if ends else len(page_html)
        chunk = page_html[open_match.start() : end]

        form = LoginForm(action="", method="GET")
        attrs = _attrs(open_match.group(0))
        form.action = attrs.get("action", "")
        form.method = (attrs.get("method", "GET") or "GET").upper()

        for raw in _INPUT_RE.finditer(chunk):
            token = raw.group(0)
            tag_attrs = _attrs(token.split(">", 1)[0] + ">")
            name = tag_attrs.get("name", "").strip()
            if not name:
                continue
            if token.lower().startswith("<select"):
                # 审查 P3-15：<select> 取已选 option 的 value（默认第一个 option）
                form.fields[name] = _select_value(token)
                form.types[name] = "select"
                continue
            kind = (tag_attrs.get("type") or "").lower()
            if not kind and token.lower().startswith("<button"):
                # 审查 P3-15：<button> 不写 type 时 HTML 规范默认是 submit
                kind = "submit"
            if kind in ("submit", "image", "reset", "button", "file"):
                if kind == "submit" and not form.submit_field:
                    form.submit_field = name
                    form.submit_value = tag_attrs.get("value", "")
                continue
            value = tag_attrs.get("value", "")
            if not value and token.lower().startswith("<textarea"):
                # _attrs 只解开始标签的属性；正文实体在这里解一次（审查 login-protocols-12）
                value = html.unescape(re.sub(r"<[^>]+>", "", token))
            # tag_attrs 已经由 _attrs 解过一次实体，不能再 unescape（审查 login-protocols-12）
            form.fields[name] = value
            form.types[name] = kind or "text"
        forms.append(form)
    return forms


def _form_has_password(
    form: LoginForm, profile: object | None = None, account: object | None = None
) -> bool:
    """表单是否带密码框：type=password、字段名像密码，或规则/账号写明了密码字段（审查 login-protocols-3）。

    审查 login-protocols-2：账号手动配的 password_field 同样算数——
    门户表单字段名不在启发式表里（如 pw、mm）时，用户把字段名配好就得被认作登录表单。
    审查 login-protocols-3（review6 回归）：account.username_field 单独出现不能算
    「带密码框」证据——找回密码/搜索表单也常有同名字段，它只参与 pick_login_form
    的 wanted 评分，否则会在真正的登录表单之前把错表单挑走。
    """
    if form.password_field:
        return True
    if any((kind or "").lower() == "password" for kind in form.types.values()):
        return True
    if any(h in key.lower() for key in form.fields for h in PASSWORD_HINTS):
        return True
    if profile is not None:
        wanted_pw = {
            str(name).lower() for name in getattr(profile, "password_fields", ())
        }
        if wanted_pw & {key.lower() for key in form.fields}:
            return True
    if account is not None:
        wanted_pass = str(getattr(account, "password_field", "") or "").strip().lower()
        if wanted_pass and wanted_pass in {key.lower() for key in form.fields}:
            return True
    return False


def pick_login_form(
    forms: list[LoginForm], profile: object | None = None, account: object | None = None
) -> LoginForm | None:
    """优先挑带密码框、字段最多的表单。

    传了 profile（门户规则）时，先看哪个表单含规则里写明的字段候选——
    有些门户页里同时有搜索框和登录框，字段名又都叫 user 之类，光靠
    「哪个像密码框」会挑错；规则给的名字比启发式可靠。
    审查 login-protocols-3：带密码框（type=password 或字段名含 pass 提示）的表单
    优先，页面上的搜索/订阅/投票表单不能抢走登录表单；一个带密码框的表单都
    没有时才按旧规则兜底（调用方自行判断结果是否可用）。
    """
    candidates = [f for f in forms if f.fields]
    if not candidates:
        return None
    pw_candidates = [f for f in candidates if _form_has_password(f, profile, account)]
    pool = pw_candidates or candidates
    wanted = {
        str(name).lower()
        for name in (
            *getattr(profile, "username_fields", ()),
            *getattr(profile, "password_fields", ()),
        )
    }
    if account is not None:
        # 审查 login-protocols-2：账号显式配的字段名与规则字段同权，优先认含它们的表单
        wanted |= {
            str(name).strip().lower()
            for name in (
                getattr(account, "username_field", ""),
                getattr(account, "password_field", ""),
            )
            if str(name or "").strip()
        }
    if wanted:
        for form in pool:
            names = {key.lower() for key in form.fields}
            if names & wanted and _form_has_password(form, profile, account):
                return form.classify()
    scored = sorted(
        pool,
        key=lambda f: (
            _form_has_password(f, profile, account),
            len(f.fields),
        ),
        reverse=True,
    )
    return scored[0].classify()


# ---------------------------------------------------------------- 嵌套门户

# 很多门户首页只是一个壳：登录表单在 <iframe>/<frame> 里，或者由
# <meta http-equiv="refresh"> / location.href 跳到带参数的登录页。
# 只解析首页的 <form> 会在这些门户上直接报「没找到登录表单」。
# 这里只负责从壳页里找「下一跳候选地址」，抓取由调用方带着同一 CookieJar 做。

_FRAME_SRC_RE = re.compile(
    r"""<(?:iframe|frame)\b[^>]*\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))""", re.I
)
_META_TAG_RE = re.compile(r"<meta\b[^>]*>", re.I)
_META_REFRESH_URL_RE = re.compile(r"url\s*=\s*([^;]+)", re.I)
_JS_REDIRECT_RE = re.compile(
    r"""(?:window\.|document\.|top\.)?location(?:\.href)?\s*=\s*["']([^"']+)["']"""
    r"""|location\.(?:replace|assign)\(\s*["']([^"']+)["']\s*\)"""
    r"""|window\.open\(\s*["']([^"']+)["']""",
    re.I,
)

NESTED_PAGE_LIMIT = 6
NESTED_DEPTH = 2
# 壳页里的 iframe/meta/JS 目标自己再 302 时最多跟几跳（审查 P2-21）
NESTED_REDIRECT_HOPS = 3
# 嵌套抓取的总时间预算 = 单次请求 timeout 的这个倍数（审查 login-protocols-9）：
# 6 个目标 × (1 + 3 跳) × 10s 曾能拖到 240s，远超 stop() 的 15 秒等待。
NESTED_BUDGET_FACTOR = 2.0


def _usable_portal_url(raw: str, base_url: str) -> str:
    """把壳页里写的相对/绝对地址规整成 http(s) 绝对地址；不可用返回空串。"""
    raw = html.unescape((raw or "").strip())
    if not raw or raw.startswith(("#", "javascript:", "about:", "data:", "mailto:")):
        return ""
    try:
        target = urllib.parse.urljoin(base_url, raw)
        # 审查 P2-10（Windows Python 3.10 回归）/ dev-process-7：3.10 的 urlsplit
        # 不校验方括号里的主机名（http://[bad]/x 原样返回，3.11+ 才抛 ValueError）；
        # safe_urlsplit 统一补上方括号 IPv6 与端口校验，各站点口径一致。
        parts = safe_urlsplit(target)
    except ValueError:
        # 畸形 URL（如未闭合/非法的 IPv6 方括号、端口越界）不能让登录流程抛异常
        return ""
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return ""
    return urllib.parse.urlunsplit(parts._replace(fragment=""))


def portal_frame_urls(
    page_html: str,
    base_url: str,
    limit: int = NESTED_PAGE_LIMIT,
    allowed_hosts: tuple[str, ...] | None = None,
) -> list[str]:
    """从包装页里找登录页的候选地址（iframe/frame src、meta refresh、JS 跳转）。

    返回去重后的绝对 URL，最多 limit 条；与 base_url 相同的地址不算候选。
    审查 review8 login-protocols-1：候选默认只认与 base_url 同主机的目标——
    壳页/iframe/meta/JS 指向异主机（攻击者页）时绝不跟，否则 http_login 会把
    后续解析出的表单当作登录页把账号密码提交过去。需要放行额外主机时由调用方
    显式传 allowed_hosts。
    """
    found: list[str] = []
    seen: set[str] = {base_url.split("#", 1)[0]}
    base_host = _landing_host(base_url)
    hosts = {base_host}
    if allowed_hosts:
        hosts |= {str(h or "").strip().lower() for h in allowed_hosts if str(h or "").strip()}

    def add(raw: str | None) -> None:
        target = _usable_portal_url(raw or "", base_url)
        if not target or target in seen:
            return
        host = _landing_host(target)
        if not base_host or not host or host not in hosts:
            return
        seen.add(target)
        found.append(target)

    for match in _FRAME_SRC_RE.finditer(page_html or ""):
        add(match.group(1) or match.group(2) or match.group(3))

    for tag in _META_TAG_RE.findall(page_html or ""):
        attrs = _attrs(tag)
        if attrs.get("http-equiv", "").lower() != "refresh":
            continue
        hit = _META_REFRESH_URL_RE.search(attrs.get("content", ""))
        if hit:
            add(hit.group(1).strip().strip("'\""))

    for match in _JS_REDIRECT_RE.finditer(page_html or ""):
        add(match.group(1) or match.group(2) or match.group(3))
    return found[:limit]


def _nested_login_page(
    opener: urllib.request.OpenerDirector,
    page_html: str,
    base_url: str,
    timeout: float = 10.0,
    stop: Any = None,
    deadline: float | None = None,
    account: object | None = None,
    *,
    cookies: CookieJar | None = None,
    opener_insecure: bool = False,
) -> tuple[str, str, list[LoginForm], LoginForm, object | None] | None:
    """首页没有表单时，顺着 iframe / frame / meta refresh / JS 跳转找登录页。

    返回 (页面 URL, HTML, 全部表单, 选中的登录表单, 命中的规则)；找不到返回 None。
    深度上限 NESTED_DEPTH，抓取页数上限 NESTED_PAGE_LIMIT；Cookie 由同一个
    opener 的 CookieJar 继续携带，跨页会话不会丢。
    stop 置位即刻返回 None；deadline（monotonic 时刻）到了也不再发请求，
    每跳 timeout 取 min(timeout, 剩余预算)（审查 login-protocols-9）。
    account 可选：账号显式配置的字段名也算登录表单（审查 login-protocols-2）。
    审查 review8 login-protocols-1：候选与嵌套页自己的 302 只跟与 base_url 同
    主机的目标（异主机目标默认不跟）。
    审查 review8 login-protocols-5：传入 cookies + opener_insecure 后，对 https
    目标遇证书校验错误会换 insecure=True 的 opener 重试一次（http 壳页经 meta
    refresh / JS / iframe 跳到 https 自签登录页时不再报「没找到登录表单」）。
    """
    from . import profiles as profiles_mod

    def remaining() -> float | None:
        if deadline is None:
            return None
        return deadline - time.monotonic()

    def budget() -> float:
        left = remaining()
        if left is None:
            return timeout
        return max(0.05, min(timeout, left))

    active_opener = opener
    active_insecure = opener_insecure

    def fetch(target: str, referer: str) -> tuple[int, str, str, dict[str, str]]:
        nonlocal active_opener, active_insecure
        status, sub_body, sub_final, hdrs = _fetch(
            active_opener, target, referer=referer, timeout=budget()
        )
        if (
            status == 0
            and not active_insecure
            and cookies is not None
            and _is_tls_verify_error(hdrs)
        ):
            try:
                target_scheme = safe_urlsplit(target).scheme.lower()
            except ValueError:
                target_scheme = ""
            if target_scheme == "https":
                # 审查 review8 login-protocols-5：http 壳页用 meta refresh/JS/iframe
                # 把浏览器带到同主机 https 自签登录页（不是 3xx，走不到 1383-1398
                # 的 TLS 重试）；按入口 http 建的 insecure=False opener 只会拿到
                # 证书错误。换跳过校验的 opener 重试一次，并在本次嵌套抓取里沿用。
                active_opener = _opener(cookies, insecure=True)
                active_insecure = True
                status, sub_body, sub_final, hdrs = _fetch(
                    active_opener, target, referer=referer, timeout=budget()
                )
        return status, sub_body, sub_final, hdrs

    base_host = _landing_host(base_url)
    seen = {base_url.split("#", 1)[0]}
    frontier: list[tuple[str, str, int]] = [(base_url, page_html, NESTED_DEPTH)]
    fetched = 0
    while frontier and fetched < NESTED_PAGE_LIMIT:
        if _stop_requested(stop):
            return None
        left = remaining()
        if left is not None and left <= 0:
            break
        url, html_text, depth = frontier.pop(0)
        if depth <= 0:
            continue
        for target in portal_frame_urls(html_text, url):
            if _stop_requested(stop):
                return None
            # 审查 login-protocols-9：页数上限要在这里复查——while 条件每轮只判一次，
            # 一个壳页挂多个 iframe 时 for 循环会越过 NESTED_PAGE_LIMIT 继续抓。
            if fetched >= NESTED_PAGE_LIMIT:
                break
            left = remaining()
            if left is not None and left <= 0:
                return None
            if target in seen:
                continue
            seen.add(target)
            fetched += 1
            status, sub, sub_final, hdrs = fetch(target, url)
            # 子页自己也会 302（如 /login → /login?xxx）：_fetch 不跟随重定向
            # （刻意保留 Location 给登录提交判定用），这里顺着 Location 再跟
            # 最多 NESTED_REDIRECT_HOPS 跳，同一 CookieJar 继续携带（审查 P2-21）。
            current = target
            hops = 0
            while (
                status in (301, 302, 303, 307, 308)
                and hdrs.get("location")
                and hops < NESTED_REDIRECT_HOPS
            ):
                if _stop_requested(stop):
                    return None
                left = remaining()
                if left is not None and left <= 0:
                    return None
                try:
                    nxt = urllib.parse.urljoin(current, hdrs["location"])
                except ValueError:
                    break
                if not _url_scheme_ok(nxt) or nxt in seen:
                    break
                # 审查 review8 login-protocols-1：嵌套页自己的 302 同样只跟门户
                # 同一主机（异主机 Location 直接停，不把表单解析引到陌生主机）。
                if _landing_host(nxt) != base_host:
                    break
                seen.add(nxt)
                hops += 1
                current = nxt
                status, sub, sub_final, hdrs = fetch(current, url)
            if status == 0 or not sub:
                continue
            page_url = sub_final or current
            forms = parse_forms(sub)
            profile, _ = profiles_mod.identify(sub, page_url)
            form = pick_login_form(forms, profile, account)
            # 审查 login-protocols-3：只有带密码框的表单才算登录表单，
            # 壳页/子页里的搜索框之类不能被当成登录页收工。
            if form is not None and _form_has_password(form, profile, account):
                return page_url, sub, forms, form, profile
            if depth > 1 and fetched < NESTED_PAGE_LIMIT:
                frontier.append((page_url, sub, depth - 1))
    return None


# ---------------------------------------------------------------- HTTP 登录

# 进度回调：(阶段名, 人类可读信息)。阶段名用于前端配色与图标。
ProgressCallback = Callable[[str, str], None]


def _noop(_stage: str, _message: str) -> None:
    """默认进度回调：什么都不做，保证 on_progress 可选。"""
    return


@dataclass
class LoginResult:
    state: str
    message: str
    detail: str = ""
    # terminal=True 表示「再试也白试」——典型是密码错、账号被停用这类凭据被门户拒绝。
    # 网络不通、门户暂时抽风这类可能自己好的失败仍留 False，交给退避重试。
    terminal: bool = False

    @property
    def ok(self) -> bool:
        return self.state in ("success", "already_online")


_CREDENTIAL_FAILURE_HINTS = (
    "密码错误",
    "密码不正确",
    "passworderror",
    "wrongpassword",
    "invalidpassword",
    "userdeny",
    # 账号维度被拒同样重试无益（审查 login-protocols-7）：
    # Dr.COM / profile failure_markers 里的「用户名不存在」「账号不存在」
    # 及 drcom._ERR_HINTS 译出的「账号不存在或运营商后缀不对」「账号或密码错误」。
    "用户名不存在",
    "账号不存在",
    "账号或密码错误",
    "ac认证失败",
)


def _is_credential_failure(message: str) -> bool:
    """凭据被门户拒绝（重试不会改结果），需要冷却而不是退避。"""
    low = (message or "").lower()
    return any(hint.lower() in low for hint in _CREDENTIAL_FAILURE_HINTS)


def _extra_alias(extra: dict[str, Any], *names: str) -> str:
    """从附加字段里按别名顺序取第一个非空值（审查 P3-16）。"""
    for name in names:
        value = (extra or {}).get(name)
        if value is not None and str(value).strip():
            return str(value).strip()
    return ""


def _login_ip_mac(extra: dict[str, Any]) -> tuple[str, str]:
    """统一解析附加字段里的 IP / MAC（审查 P3-16）。

    discovery 会把表单隐藏域原名写回 extra_fields，Dr.COM/锐捷门户常见
    user_ip / user_mac；只认 ip / mac 会让登录用 uuid.getnode() 猜的 MAC。
    """
    return (
        _extra_alias(extra, "ip", "user_ip", "wlanuserip"),
        _extra_alias(extra, "mac", "user_mac"),
    )


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102, ANN001
        return None


class _NoProxy(urllib.request.ProxyHandler):
    """强制直连，不读 http_proxy 环境变量。

    门户地址是内网 IP（实测某高校门户在 172.26.0.0/16 段），系统代理根本到不了。
    同类项目的通行做法：guet-drcom 加 `--noproxy '*'`，
    zju-web-login 用 `session.trust_env = False`。
    """

    def __init__(self) -> None:
        super().__init__({})


def _opener(cookies: CookieJar, insecure: bool = False) -> urllib.request.OpenerDirector:
    ctx = tls_mod.portal_context(insecure)
    # bind.handlers 按当前上下文设置 source_address（多网卡多拨）；
    # 没有绑定时就与标准 HTTPSHandler 等价。
    opener = urllib.request.build_opener(
        _NoProxy(),
        _NoRedirect(),
        urllib.request.HTTPCookieProcessor(cookies),
        *bind_mod.handlers(ctx),
    )
    opener.addheaders = stealth.opener_headers()
    return opener


_HOP_HEADERS = ("content-length", "host", "connection", "cookie", "accept-encoding")


def _merge_headers(base: dict[str, str], extra: dict[str, str] | None) -> dict[str, str]:
    """把调用方给的额外请求头并进默认头；大小写不敏感覆盖，跳过滤镜/长度头。

    Accept-Encoding 也不让覆盖：解码器只认 gzip/deflate，浏览器抓包里的
    `br, zstd` 会让服务器回一个我们解不开的响应。"""
    if not extra:
        return base
    out = dict(base)
    index = {key.lower(): key for key in out}
    for key, value in extra.items():
        low = str(key).lower()
        if low in _HOP_HEADERS:
            continue
        if low in index:
            out[index[low]] = value
        else:
            out[str(key)] = value
    return out


def _url_scheme_ok(url: str) -> bool:
    """地址是否是带主机的 http(s) 绝对地址（审查 login-protocols-2）。

    urllib 的 opener 默认挂着 FileHandler，喂 file:// 进去会把本地文件读成正文
    （ftp:// 等同理）。门户地址、302 Location、表单 action 都是外部可控输入，
    发请求前统一过这道 scheme 白名单。
    """
    try:
        parts = safe_urlsplit(str(url or "").strip())
    except ValueError:
        return False
    return parts.scheme.lower() in ("http", "https") and bool(parts.netloc)


def _fetch(
    opener: urllib.request.OpenerDirector,
    url: str,
    data: bytes | None = None,
    referer: str = "",
    timeout: float = 10.0,
    extra_headers: dict[str, str] | None = None,
    method: str | None = None,
) -> tuple[int, str, str, dict[str, str]]:
    if not _url_scheme_ok(url):
        # 审查 login-protocols-2：只允许 http/https，file:// 等直接折成连接失败，
        # 不发请求、也不把本地文件内容当正文返回。
        return 0, "", url, {"error": "unsupported scheme"}
    try:
        # 审查 login-protocols-16：显式方法必须透传给 Request；只靠 data 是否为空
        # 会让 PUT/PATCH/DELETE 变成 POST、无正文 POST 变成 GET。
        verb = (method or ("POST" if data is not None else "GET")).upper()
        headers = stealth.headers(
            referer=referer, accept="text/html,application/xhtml+xml,*/*;q=0.8",
            method=verb,
            origin=(safe_urlsplit(referer).scheme + "://" + safe_urlsplit(referer).netloc) if referer else "",
        )
        headers = _merge_headers(headers, extra_headers)
        request = urllib.request.Request(url, data=data, headers=headers, method=verb)
        with opener.open(request, timeout=timeout) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            raw = charset_mod.decompress(resp.read(200_000), hdrs.get("content-encoding"))
            return resp.status, charset_mod.decode(raw, content_type=hdrs.get("content-type")), resp.geturl(), hdrs
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        try:
            raw = exc.read(200_000)
        except Exception:  # noqa: BLE001
            raw = b""
        raw = charset_mod.decompress(raw, hdrs.get("content-encoding"))
        # 3xx 不会被跟随（opener 挂了 _NoRedirect），Location 才是「门户把我们送去
        # 哪儿」。返回入参 url（提交地址）会让 classify_response 拿错 URL 去判
        # 「是否仍停留在登录页」——而表单 action 多半含 login/portal，于是一次
        # 正常的成功跳转被判成失败，白跑一轮重连。
        final = url
        location = hdrs.get("location", "")
        if exc.code in (301, 302, 303, 307, 308) and location:
            try:
                resolved = urllib.parse.urljoin(url, location)
            except ValueError:
                resolved = ""
            if _url_scheme_ok(resolved):
                final = resolved
            else:
                # 审查 login-protocols-2：Location 指向 file:// 这类非 http(s) 地址
                # （或畸形地址）时不当作跳转目标，去掉 location 让上层停在原地。
                hdrs.pop("location", None)
        return exc.code, charset_mod.decode(raw, content_type=hdrs.get("content-type")), final, hdrs
    except urllib.error.URLError as exc:
        # 门户不可达（超时/拒绝连接/DNS 失败）必须转成状态，不能往上抛，
        # 否则一轮 check_all 抛异常会打断整个监控线程。
        return 0, "", url, {"error": str(getattr(exc, "reason", exc))}
    except (TimeoutError, OSError) as exc:
        return 0, "", url, {"error": f"{type(exc).__name__}: {exc}"}
    except (http.client.HTTPException, ValueError) as exc:
        # 非 HTTP 响应（SSH banner / 截断状态行 → BadStatusLine）或畸形 URL
        # （含控制字符 → InvalidURL）同样折成状态，不能往上抛（审查 login-protocols-4）。
        return 0, "", url, {"error": f"{type(exc).__name__}: {exc}"}


def _fetch_follow(
    opener: urllib.request.OpenerDirector,
    url: str,
    *,
    referer: str = "",
    timeout: float = 10.0,
    max_redirects: int = 5,
    extra_headers: dict[str, str] | None = None,
    stop: Any = None,
    deadline: float | None = None,
) -> tuple[int, str, str, dict[str, str]]:
    """GET 并跟随 3xx 重定向链（Cookie 随 opener 复用）。

    _fetch 刻意只走一跳：登录提交要保留 302 的 Location 判「跳到成功页还是
    弹回登录页」。但「打开门户首页」相反——门户常先 302 到带随机 query 的
    登录页，不跟就跟丢。这里逐跳循环，seen 集合防打转；超限停在最后一跳。
    stop 置位后不再发下一跳（审查 login-protocols-9）。
    deadline（monotonic 时刻）是整个跳转链的总预算：到了就不再发下一跳，
    每跳 timeout 取 min(timeout, 剩余预算)（审查 login-protocols-6）。
    """

    def _hop_timeout() -> float:
        if deadline is None:
            return timeout
        return max(0.05, min(timeout, deadline - time.monotonic()))

    seen = {url}
    current = url
    from_ref = referer
    if _stop_requested(stop):
        return 0, "", url, {"error": "stopped"}
    status, body, final_url, hdrs = _fetch(
        opener, current, referer=from_ref, timeout=_hop_timeout(), extra_headers=extra_headers
    )
    for _ in range(max_redirects):
        location = hdrs.get("location", "")
        if status not in (301, 302, 303, 307, 308) or not location:
            break
        if _stop_requested(stop):
            break
        if deadline is not None and time.monotonic() >= deadline:
            break
        # 审查 login-protocols-1：_fetch 已把 Location 解析成绝对地址作为 final_url
        # 返回，这里再对 final_url 做一次 urljoin 会把多段相对 Location
        # （login/index.jsp）叠成 /login/login/index.jsp。直接用已解析的地址。
        nxt = final_url
        # 审查 login-protocols-2：只跟到 http(s) 地址，file:// 等一律不碰
        if not _url_scheme_ok(nxt) or nxt in seen:
            break
        seen.add(nxt)
        # 审查 review7 login-protocols-6：Referer 应是「来源页」——本跳之前所在的 current，
        # 不是已经解析出来的目标 final_url（那会让每跳都 Referer 自己）。
        from_ref, current = current, nxt
        status, body, final_url, hdrs = _fetch(
            opener, current, referer=from_ref, timeout=_hop_timeout(), extra_headers=extra_headers
        )
        if status == 0:
            break
    return status, body, final_url, hdrs


def _is_tls_verify_error(hdrs: dict[str, str]) -> bool:
    """连接失败是否出在 TLS 握手/证书校验上（审查 login-protocols-10）。"""
    err = str((hdrs or {}).get("error", "")).upper()
    return "CERTIFICATE_VERIFY_FAILED" in err or "SSL" in err or "TLS" in err


def _redirected_to_https(final_url: str, insecure: bool) -> bool:
    """跟随跳转后落到了 https 地址、而当前 opener 还在校验证书。"""
    if insecure:
        return False
    try:
        return safe_urlsplit(final_url or "").scheme.lower() == "https"
    except ValueError:
        return False


def _detail_url(url: str) -> str:
    """detail 里回显的 URL 去掉查询串、片段与 userinfo（审查 login-protocols-5 / security-surface-2）。

    GET 登录表单会把账号密码拼在 query 里，门户地址也可能带 http://user:pass@host/
    的 userinfo；而 detail 会回给 API 调用方并写进检测结果——只保留
    scheme://host/path（照 bundle._strip_url_secrets 的写法）。
    """
    raw = str(url or "")
    try:
        parts = safe_urlsplit(raw)
    except ValueError:
        # 审查 review7 fix-regressions-7：畸形地址（端口越界 / 非法方括号）走回退分支
        # 时同样先剥 userinfo 再截查询串与片段，口径与 capture.display_url 对齐——
        # 不能让 user:pass@ 明文凭据随 detail 回给 API / 写进事件。
        return strip_url_userinfo(raw).split("?", 1)[0].split("#", 1)[0]
    netloc = parts.netloc
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[1]
    return urllib.parse.urlunsplit(parts._replace(netloc=netloc, query="", fragment=""))


_URL_IN_TEXT_RE = re.compile(r"https?://[^\s'\"<>]+", re.I)


def _sanitize_exception(exc: object) -> str:
    """异常原文里的 URL 统一过 _detail_url（审查 review7 security-surface-1）。

    Playwright 的 page.goto 异常会把完整目标地址（含查询串）写进文本：
    'Page.goto: net::ERR_UNSAFE_PORT at http://host/login?token=abc\\nCall log: ...'。
    message 会写进 events 表/通知，stealth.scrub 只认名单里的参数名，挡不住
    user=学号、foo=token 这类任意参数；这里把文本里的 URL 换成 _detail_url 的结果。
    """
    return _URL_IN_TEXT_RE.sub(lambda m: _detail_url(m.group(0)), str(exc))


def _landing_host(url: str) -> str:
    """URL 的主机名（小写，忽略 scheme / 端口 / userinfo）；无效或畸形返回空串。

    审查 review7 login-protocols-1：browser_login 的落点校验只比 hostname——
    入口写 http 而登录页 302 到同主机 https（自签，校园网关常见）时，按 host:port
    全等会把同主机 http→https 误判「主机不一致」中止登录；异主机仍拒绝
    （security-core-1：不把已存密码填给陌生站点）。含反斜杠/空白/控制字符的
    地址沿用 _endpoint_of 的口径视作无效（Chromium 遇反斜杠会截断 authority）。
    """
    raw = str(url or "").strip()
    if not raw:
        return ""
    if any(ch == "\\" or ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        return ""
    try:
        return (safe_urlsplit(strip_url_userinfo(raw)).hostname or "").lower()
    except ValueError:
        return ""


def _landing_endpoint(url: str) -> tuple[str, int, bool] | None:
    """URL 的落点端点：(host, port, 是否 scheme 默认端口)；无效或畸形返回 None。

    审查 review8 security-surface-3：review7 把落点校验放宽成只比 hostname 后，
    同主机换端口（10.0.0.1:80 → 10.0.0.1:9999）重新放行，已存密码被填给同主机
    其它端口的服务。这里保留端口——只有 scheme 的默认端口（http:80 / https:443）
    视为可互换，显式非默认端口（:8080 / :8443 / :9999）原样比较。含反斜杠 /
    空白 / 控制字符的地址沿用 _landing_host / _endpoint_of 的口径视作无效
    （Chromium 遇反斜杠会截断 authority）。
    """
    raw = str(url or "").strip()
    if not raw:
        return None
    if any(ch == "\\" or ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        return None
    try:
        parts = safe_urlsplit(strip_url_userinfo(raw))
        host = (parts.hostname or "").lower()
        if not host:
            return None
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            return None
        port = parts.port
    except ValueError:
        return None
    default_port = 443 if scheme == "https" else 80
    if port is None:
        return host, default_port, True
    return host, port, port == default_port


def _landing_same_endpoint(portal_url: str, landed_url: str) -> bool:
    """落点是否仍属于门户同一端点（审查 review8 security-surface-3 / login-protocols-1）。

    hostname 必须相同；端口相同放行；两端都是各自 scheme 的默认端口时也放行
    （忽略 http:80 ↔ https:443 的默认端口升降——校园网关常见的 http→https
    自签跳转）。任一端是显式非默认端口时端口必须完全一致：同主机换端口也是
    另一个服务，绝不把已存密码填过去。
    """
    left = _landing_endpoint(portal_url)
    right = _landing_endpoint(landed_url)
    if left is None or right is None:
        return False
    if left[0] != right[0]:
        return False
    return left[1] == right[1] or (left[2] and right[2])


def _landing_http_allowed(portal_url: str, landed_url: str) -> bool:
    """http_login 路径的落点 / 提交地址是否仍在门户端点上（审查 review8 login-protocols-1，
    review9 login-protocols-1 收紧）。

    与 _landing_same_endpoint 同口径：hostname 必须相同；端口相同放行；两端都是各自
    scheme 的默认端口（http:80 ↔ https:443 的升降）也放行。任一端是显式非默认端口
    时端口必须完全一致——review8 曾在 http→https 时跳过端口比较（门户
    http://host:801 被 302 / 表单 action 指到同主机 https://host:9999 时，已存学号
    与密码被提交给同主机另一个服务，而 browser_login 对同一端点对明确拒绝）。
    跨主机 302 / iframe / 表单 action 的本地复现是用 127.0.0.1:P → 127.0.0.1:Q
    （同 hostname 不同端口）模拟的，必须靠端口比较才挡得住。
    """
    return _landing_same_endpoint(portal_url, landed_url)


def _landing_endpoint_text(url: str) -> str:
    """错误文案里展示的端点（host:port）；无法解析返回「无法解析」。"""
    endpoint = _landing_endpoint(url)
    if endpoint is None:
        return "无法解析"
    return f"{endpoint[0]}:{endpoint[1]}"


def _probe_insecure(account: Account) -> bool:
    """probe_url 里配了 https 地址时跳过证书校验（审查 login-protocols-5）。

    与门户同口径：校园网的 probe_url 常是自签 https 的成功页/门户页，
    validate_account 允许 https 却不校验证书；默认校验会让登录后复检永远
    tls_error —— 报「门户返回成功但探活未放行」，monitor 每轮判离线重登。
    """
    raw = account.probe_url or ""
    for item in raw.replace(",", " ").split():
        try:
            if safe_urlsplit(item).scheme.lower() == "https":
                return True
        except ValueError:
            continue
    return False


def _probe_login(
    account: Account, timeout: float, insecure: bool | None = None, stop: Any = None
) -> Any:
    """调用 probe_configured；仅在有值时传可选参数，兼容旧打桩签名。

    insecure 只在为真（显式要求，或 probe_url 自身是 https）时传；没传时
    probe_configured 也会按 probe_url 的 scheme 自行判断（审查 login-protocols-5）。
    """
    kwargs: dict[str, Any] = {"timeout": timeout}
    if insecure or _probe_insecure(account):
        kwargs["insecure"] = True
    if stop is not None:
        kwargs["stop"] = stop
    return probe_mod.probe_configured(account.probe_url, **kwargs)


# 「已在线」的短语级措辞（审查 login-protocols-6）：裸的「已在线」会命中
# 「已在线时长」「当前已在线设备数」这类普通页面文案，把未登录误判成已在线。
_ALREADY_ONLINE_MARKERS = (
    "already online",
    "already_online",
    "已经在线",
    "您已在线",
    "账号已在线",
    "重复登录",
)


# SPA 空壳页的可见文案（加载占位）——这类页面的失败提示只写在 <script> i18n 里，
# 只有它们才允许回退到原文匹配失败标记（审查 fix-regressions-1）。
_SPA_SHELL_TEXTS = ("loading", "loading...", "加载中", "加载中...", "请稍候", "请稍候...")

# 「页面看起来已经登录成功」的可见文案：终态凭据失败标记（密码错误 / userdeny …）
# 在非空壳页面上回退原文匹配前要确认没有这些（审查 review7 login-protocols-2）。
_VISIBLE_SUCCESS_WORDS = (
    "登录成功",
    "登陆成功",
    "认证成功",
    # 审查 review8 login-protocols-2：成功页可见文案只写「成功」时，内联脚本的
    # msgMap（「成功」+「密码错误」）同样不能把页面判成凭据失败终态。
    "成功",
    "login success",
    "login_ok",
    "already_authenticated",
    *_ALREADY_ONLINE_MARKERS,
)

# 「这看起来仍是登录页 / 门户页」的可见线索：内容不是空壳又没命中成功文案时，
# 允许按原文里的终态凭据提示（<script>alert('密码错误')</script>）判失败
# （审查 review7 login-protocols-2）。
_VISIBLE_LOGIN_HINTS = (
    "登录",
    "登陆",
    "密码",
    "用户名",
    "账号",
    "login",
    "log in",
    "sign in",
    "username",
    "account",
)


# 审查 review8 login-protocols-2：可见文本里的「非凭据失败」提示语。门户在
# 验证码错误 / 系统繁忙 / 会话过期重渲染登录页 / 正在跳转等待时回显的页面，
# 内联脚本常带成对的错误文案表（msgMap / errMap 里同时写着「成功」「密码错误」）；
# 这类页面绝不能把脚本原文里的终态凭据 token 当成本次登录的结论——review7 的
# credential_raw_ok 让整页原文一律可命中，会把它们误判成密码错误终态，monitor
# 随即进入 600 秒凭据冷却，期间网络恢复也不再自动登录。
#
# 审查 review9 login-protocols-2：只认完整的结论短语。review8 曾用「验证码」「稍后」
# 「跳转」「刷新」「重试」「错误」「失败」这些常见单词做整页级否决，而登录表单本身
# 就带可见标签「验证码：」、页脚「若未跳转/刷新请稍后重试」等静态文案——旧式 ASP/JSP
# 门户错密码时只在 <script>alert('密码错误')</script> 里给提示、可见 DOM 仍是登录
# 表单，那个否决会让它不再判 terminal，monitor 不进 600 秒凭据冷却、逐轮重发错密码。
_VISIBLE_NON_CREDENTIAL_FAILURE_PHRASES = (
    "验证码错误",
    "验证码不正确",
    "验证码已过期",
    "验证码过期",
    "校验码错误",
    "校验码不正确",
    "系统繁忙",
    "服务器繁忙",
    "系统异常",
    "服务异常",
    "系统维护",
    "系统升级中",
    "请稍后再试",
    "请稍候再试",
    "请稍后重试",
    "请稍候重试",
    "操作频繁",
    "操作过于频繁",
    "操作太频繁",
    "请求过于频繁",
    "访问过于频繁",
    "会话已过期",
    "会话过期",
    "登录已过期",
    "登录超时",
    "网络异常",
    "网络超时",
    "连接超时",
    "服务不可用",
    "正在跳转",
)

# 成对键值文案表里「key: "值"」的值位置：`{1:"成功",2:"密码错误"}`、`err:"密码错误"`
# 这类取值只是文案表条目，不是门户对本次登录的表态。只有明确的提示字段名
# （msg / error_msg 等）才按提示语上下文放行（审查 review8 login-protocols-2）。
_RAW_MAP_VALUE_RE = re.compile(
    r"(?:[\{\,;]|^)\s*"
    r"(?:[\"'](?P<qkey>[^\"']{1,40})[\"']|(?P<key>[A-Za-z_$][\w$.-]{0,40}|\d{1,5}))"
    r"\s*[:：]\s*[\"']?\s*$"
)
_RAW_PROMPT_KEYS = (
    "msg",
    "msga",
    "message",
    "error_msg",
    "errmsg",
    "errormsg",
    "tip",
    "showmsg",
    "alertmsg",
)


def _raw_credential_prompt_hit(marker: str, raw_low: str) -> bool:
    """原文里的终态凭据标记是否出现在「提示语」上下文（审查 review8 login-protocols-2）。

    review7 的 credential_raw_ok 让整页原文都能命中终态 token，于是一张成对的
    错误文案表（msgMap={1:"成功",2:"密码错误"}）就能把非凭据失败判成密码错误。
    这里只认提示语形式的出现：alert('密码错误')、layer.msg(...)、Msg=...、
    var r="userDeny" 等；紧随成对键值的「key: "值"」取值位置（文案表 / error map）
    的出现不算——只有 msg / error_msg 这类明确的提示字段名例外。
    """
    m = (marker or "").lower()
    if not m or m not in raw_low:
        return False
    start = 0
    while True:
        idx = raw_low.find(m, start)
        if idx < 0:
            return False
        start = idx + len(m)
        window = raw_low[max(0, idx - 80):idx]
        hit = _RAW_MAP_VALUE_RE.search(window)
        if hit is None:
            return True
        key = (hit.group("qkey") or hit.group("key") or "").strip().lower()
        if key in _RAW_PROMPT_KEYS:
            return True


def _success_evident(
    low: str, raw_low: str, final_url: str, profile: object | None, eq_hit: Any
) -> bool:
    """正文/可见文本/URL 是否已出现「登录成功」证据（审查 review7 login-protocols-2）。

    只在看起来像成功页时禁用终态凭据标记的原文回退：成功页的内联脚本 msgMap 常同时
    写着「成功」与「密码错误」，而老式 ASP/JSP 门户把错误提示写在
    <script>alert('密码错误')</script> 里、可见 DOM 仍是登录表单。
    """
    if looks_already_authenticated(final_url):
        return True
    if _RESULT_ONE_RE.search(raw_low):
        return True
    if eq_hit and eq_hit.group(1) == "1":
        return True
    if '"success":true' in raw_low.replace(" ", ""):
        return True
    if profile is not None and any(
        str(marker).lower() in raw_low for marker in getattr(profile, "success_markers", ())
    ):
        return True
    return any(word in low for word in _VISIBLE_SUCCESS_WORDS)


def classify_response(body: str, status: int, final_url: str) -> LoginResult:
    """判断门户返回的是成功、已在线还是失败。"""
    # 审查 login-protocols-6 + fix-regressions-1：文案标记优先只在「可见文本」上
    # 匹配——<script>/<style>/注释里的提示串（成功页内联脚本的 msgMap 常同时写着
    # 「密码错误」「登录成功」）不算门户表态。只有可见文本为空或只是 SPA 加载占位
    # 空壳、且 URL 不是成功页时，才允许回退到原文：SPA 失败页的提示常只写在
    # <script> i18n 文案里（可见 DOM 还是空的）。规则识别与 result 仍看原文。
    raw_text = html.unescape(body or "")
    text = _page_visible_text(body or "")
    low = text.lower()
    raw_low = raw_text.lower()
    visible_stripped = low.strip()
    allow_raw_markers = (
        (not visible_stripped or visible_stripped in _SPA_SHELL_TEXTS)
        and not looks_already_authenticated(final_url)
    )

    # 先看规则层：命中的规则可以带 success_markers / failure_markers，
    # 这样「新增一所学校」只要加一条数据，不必再改这里的判定顺序。
    from . import profiles as profiles_mod

    profile, _ = profiles_mod.identify(raw_text, final_url)
    # 审查 review7 login-protocols-2：可见文本不是空壳时（老式 ASP/JSP 门户回显
    # 登录表单，错误提示只在 <script>alert('密码错误')</script> 里），终态凭据失败
    # 标记仍允许看原文——只在「看起来已是成功页」时禁用，避免成功页内联脚本的
    # msgMap（同时含「登录成功」「密码错误」）把正确登录判成凭据失败。
    eq_hit = _RESULT_EQ_RE.search(raw_low)
    credential_raw_ok = (
        not allow_raw_markers
        and not _success_evident(low, raw_low, final_url, profile, eq_hit)
        # 审查 review8 login-protocols-2：可见文本已给出「非凭据失败」的完整结论
        # （验证码错误、系统繁忙、请稍后再试、正在跳转…）时不启用原文终态回退。
        # 审查 review9 login-protocols-2：只认完整短语，表单静态标签「验证码」
        # 与页脚「若未跳转/刷新」不再整页否决 alert('密码错误') 这类明确提示。
        and not any(phrase in low for phrase in _VISIBLE_NON_CREDENTIAL_FAILURE_PHRASES)
        and (
            probe_mod.is_portal_url(final_url)
            or any(hint in low for hint in _VISIBLE_LOGIN_HINTS)
            or bool(re.search(r"<input\b[^>]*type\s*=\s*[\"']password", body or "", re.I))
        )
    )

    # 失败标记优先于成功标记；口径是「可见文本为主，SPA 空壳才看原文」。
    def _marker_hit(marker: str) -> bool:
        m = marker.lower()
        if m in low:
            return True
        return allow_raw_markers and m in raw_low

    # 终态凭据标记：非成功页时可回退原文（审查 review7 login-protocols-2）；
    # 审查 review8 login-protocols-2：原文回退只认提示语上下文，排除错误文案表。
    def _credential_hit(marker: str) -> bool:
        m = marker.lower()
        if m in low:
            return True
        if allow_raw_markers:
            return m in raw_low
        return credential_raw_ok and _raw_credential_prompt_hit(m, raw_low)

    # 规则层「失败标记优先于成功标记」：门户失败时常把原登录页连同模板/JS 里的
    # 「登录成功」指导文案一起回显，先看成功标记会把错密码判成成功——又不带
    # terminal，600 秒冷却起不来，程序拿着错密码一轮轮重登（审查 P2-19）。
    if profile is not None:
        for marker in profile.failure_markers:
            hit = _credential_hit(marker) if _is_credential_failure(marker) else _marker_hit(marker)
            if hit:
                return LoginResult(
                    "failed", "门户返回登录失败", marker, terminal=_is_credential_failure(marker)
                )

    # 通用终态失败同样排在规则成功标记之前（审查 P2-19）。
    for token in ("passworderror", "密码错误", "密码不正确", "wrongpassword", "invalidpassword"):
        if _credential_hit(token):
            return LoginResult("failed", "门户提示密码错误", token, terminal=True)

    if _credential_hit("userdeny"):
        return LoginResult("failed", "门户拒绝（账号被禁用或凭据无效）", "userdeny", terminal=True)

    if profile is not None:
        for marker in profile.success_markers:
            # 成功标记仍对原文匹配：ePortal ACSetting 的成功应答整段就是
            # <script>Msg=00;time=0;…</script>，剥掉 script 就永远认不出来。
            if marker.lower() in raw_low:
                return LoginResult("success", "门户返回成功", marker)

    # result 必须带边界匹配。
    # 简单 `"result":1` in body 会把 result:10 / result:12 当成功——
    # guet-drcom 的注释明确提到这点，它的做法是要求 1 后面不是数字。
    # 冒号与等号两种写法各一条正则，都不能退回裸子串判定。
    if _RESULT_ONE_RE.search(raw_low):
        return LoginResult("success", "门户返回成功", "result=1")
    if eq_hit and eq_hit.group(1) == "1":
        return LoginResult("success", "门户返回成功", "result=1")
    for token in ('"success":true', 'success":true'):
        if token in raw_low.replace(" ", ""):
            return LoginResult("success", "门户返回成功", token)

    # 「已在线」必须排在两条凭据失败之后：它是「没登上但看着没事」的兜底判定，
    # 排在前面就会盖住明确的密码错误——被盖住的那次不落 terminal，600 秒冷却
    # 不启动，程序拿着错密码一轮轮重登，有锁号风险。原来这一条还收了裸的
    # 「在线」子串，凡是正文里带「在线客服」「当前在线人数」「在线时长」的页面
    # 都会被判成已在线——裸子串要换成「已经在线」这类完整措辞。
    # 判断放在通用失败标记（result:0 等）之前：Dr.COM 的已在线应答可能就长成
    # {"result":0,"msg":"您已在线"}，那些标记比这条更弱。
    if any(k in low for k in _ALREADY_ONLINE_MARKERS):
        return LoginResult("already_online", "账号已在线，无需重复登录", "")

    for token in ('"result":0', '"success":false'):
        if token.replace(" ", "") in raw_low.replace(" ", ""):
            return LoginResult("failed", "门户返回登录失败", token)
    for token in ("登录失败", "认证失败"):
        if _marker_hit(token):
            return LoginResult("failed", "门户返回登录失败", token)

    # body 里带了 result 字段但不是 1，就是失败。
    # 不加这条会掉进下面的兜底分支被判成功——那才是真正的坑：
    # 我先只改正则，result:10 照样判成功，原因是兜底。
    # 等号形式同理：`result=10` 既不命中上面的成功正则，也没有失败标记，
    # 只能靠这一条拦下来，否则同样掉进兜底（走到这里 eq_hit 必不为 "1"）。
    fail_hit = _RESULT_FAIL_RE.search(raw_low)
    if fail_hit:
        return LoginResult("failed", "门户返回登录失败", fail_hit.group(0))
    if eq_hit:
        return LoginResult("failed", "门户返回登录失败", eq_hit.group(0))

    # 成功页的 URL 往往仍带门户字样（srun_portal_success / login/success.html /
    # portal_success 都含 portal 或 login），probe.is_portal_url 会判真；必须先认
    # 「跳到了成功页」再判「仍停留在登录页」，否则正确登录会被判失败（P1-5）。
    if looks_already_authenticated(final_url):
        return LoginResult("success", "门户跳转到登录成功页", _detail_url(final_url))

    # 审查 P3-14：_fetch 对 301/302/303/307/308 都会解析 Location 作为 final_url，
    # 判定表也要认这几个跳转码，否则 301/307/308 的成功跳转会被判成 error。
    if probe_mod.is_portal_url(final_url) and status in (200, 301, 302, 303, 307, 308, 401, 403):
        return LoginResult(
            "failed", "提交后仍停留在登录页", f"status={status} url={_detail_url(final_url)}"
        )

    if status in (200, 301, 302, 303, 307, 308):
        return LoginResult("success", "未匹配到明确失败标记，按成功处理", f"status={status}")

    return LoginResult(
        "error", f"门户返回异常状态 {status}", f"status={status} url={_detail_url(final_url)}"
    )


def _field_from_profile(
    profile: object | None, fields: dict[str, str], candidates: tuple[str, ...]
) -> str:
    """把规则里的字段候选映射到页面上真实存在的字段名。"""
    if not profile:
        return ""
    lowered = {name.lower(): name for name in fields}
    for candidate in candidates:
        hit = lowered.get(str(candidate).lower())
        if hit:
            return hit
    return ""


# 审查 login-protocols-16：抓包模板允许的请求方法（白名单，防止畸形方法被原样发出）
_CAPTURE_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD")


def _capture_headers(
    capture: dict[str, Any], account: Account, referer: str
) -> dict[str, str]:
    """抓包模板里的请求头：替换占位符、跳过 hop/长度头，缺少 Referer 时补上。"""
    out: dict[str, str] = {}
    raw = capture.get("headers") if isinstance(capture.get("headers"), dict) else {}
    for key, value in raw.items():
        if not isinstance(key, str) or not isinstance(value, str):
            continue
        out[key] = capture_mod.render_value(
            value,
            username=account.username,
            password_encoded=account.password_encoded,
            password_raw=account.password,
        )
    if referer and not any(key.lower() == "referer" for key in out):
        out["Referer"] = referer
    return out


def url_host(url: str) -> str:
    """URL 的主机名（小写）；解析失败或空地址返回空串。"""
    try:
        return (safe_urlsplit(str(url or "")).hostname or "").lower()
    except ValueError:
        return ""


def _endpoint_of(url: str) -> str:
    """URL 的比较键：host:port（默认端口按 scheme 补齐）；解析失败返回空串。

    与 server._endpoint_of / monitor._endpoint_key 同一口径（审查 security-surface-3）：
    抓到模板的提交地址与账号门户必须同 host:port，同主机换端口也算另一端点。

    审查 review6 security-core-1：同 server._endpoint_of——Python urlsplit 以最后一个
    @ 之后为 host，而 Chromium 的 WHATWG URL 在特殊 scheme 下遇反斜杠会截断 authority
    （http://evil\\@10.20.30.40:8080/x 浏览器落到 evil）。含反斜杠/空白/控制字符的
    地址一律视作无效端点（返回空串）；普通 userinfo（含抓包模板的 [[USER]]:[[PW]]@
    占位符）先在文本层摘掉再解析 host。
    """
    raw = str(url or "").strip()
    if not raw:
        return ""
    if any(ch == "\\" or ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        return ""
    try:
        parts = safe_urlsplit(strip_url_userinfo(raw))
        host = (parts.hostname or "").lower()
        if not host:
            return ""
        port = parts.port
    except ValueError:
        return ""
    if port is None:
        port = 443 if parts.scheme.lower() == "https" else 80
    return f"{host}:{port}"


def capture_login(
    account: Account,
    capture: dict[str, Any],
    timeout: float = 10.0,
    on_progress: ProgressCallback | None = None,
    store: Any = None,
    stop: Any = None,
) -> LoginResult:
    """按抓包模板（cURL 导入）回放登录，不依赖页面表单。

    先 GET 一次账号门户页（account.portal_url）建立会话 Cookie，再按模板
    URL / 方法 / 头 / 字段提交；[[USER]]、[[PW]] 等占位符换成当前账号的值。
    """
    emit = on_progress or _noop
    if _stop_requested(stop):
        return _interrupted_login()

    def render(value: Any) -> str:
        return capture_mod.render_value(
            str(value),
            username=account.username,
            password_encoded=account.password_encoded,
            password_raw=account.password,
        )

    url = render(capture.get("url") or "").strip()
    if not url.lower().startswith(("http://", "https://")):
        return LoginResult("error", "抓包模板缺少有效的提交地址", "")
    if not url_host(url):
        # 畸形地址（如非法的 IPv6 方括号、端口越界）在 3.11+ 的 urlsplit 才抛
        # ValueError；这里先按「缺少有效地址」拒绝，3.10 也不再进到下游崩掉。
        return LoginResult("error", "抓包模板缺少有效的提交地址", "")
    landing = (account.portal_url or "").strip()
    if landing and _endpoint_of(url) != _endpoint_of(landing):
        # 账号写权限不该等于能把已存密码提交到任意主机（P1-2）：抓包模板的
        # 提交地址必须与账号门户地址同一主机和端口（审查 security-surface-3），
        # 同主机换端口也不行，否则拒绝回放。
        return LoginResult(
            "error",
            "抓包模板的提交地址与账号门户地址不在同一主机，已拒绝回放",
            f"template={_endpoint_of(url)} portal={_endpoint_of(landing)}",
        )
    method = str(capture.get("method") or "POST").strip().upper()
    if method not in _CAPTURE_METHODS:
        return LoginResult("error", f"抓包模板的请求方法不受支持：{method}", "")
    insecure_scheme = url.lower().startswith("https")
    cookies = session_mod.load(store, landing or url, account.username)
    opener = _opener(cookies, insecure=insecure_scheme)
    if _stop_requested(stop):
        return _interrupted_login()
    emit("parse", "使用抓包回放模板登录")
    if landing:
        st0, _page, _final, hdrs0 = _fetch_follow(opener, landing, timeout=timeout, stop=stop)
        if (
            st0 == 0
            and _redirected_to_https(_final, insecure_scheme)
            and _is_tls_verify_error(hdrs0)
        ):
            # 审查 login-protocols-10：门户 302 到 https 自签时按 https 自动跳过校验；
            # opener 换掉后后续提交也沿用跳过校验的上下文。
            insecure_scheme = True
            opener = _opener(cookies, insecure=True)
            if _stop_requested(stop):
                return _interrupted_login()
            st0, _page, _final, hdrs0 = _fetch_follow(
                opener, landing, timeout=timeout, stop=stop
            )
        if _stop_requested(stop):
            return _interrupted_login()
        if st0 == 0:
            return LoginResult(
                "error",
                f"连不上门户（{hdrs0.get('error', '未知原因')}）",
                f"url={_detail_url(landing)}",
            )

    headers = _capture_headers(capture, account, landing or url)
    content_type = str(capture.get("content_type") or "")
    has_content_type = any(key.lower() == "content-type" for key in headers)
    request_url = url
    body_data: bytes | None = None
    if isinstance(capture.get("json"), dict):
        # 审查 review7 login-protocols-4：JSON 模板要保留非字符串类型——整型/布尔/None
        # 字段原样回放，只把字符串里的 [[USER]] / [[PW]] 占位符渲染掉；以前一律 str()
        # 会把 1 变 "1"、true 变 "True"，要求整型/布尔字段的 JSON 接口门户直接拒收。
        def render_json(value: Any) -> Any:
            if isinstance(value, str):
                return render(value)
            if isinstance(value, dict):
                return {str(key): render_json(item) for key, item in value.items()}
            if isinstance(value, (list, tuple)):
                return [render_json(item) for item in value]
            return value

        payload = {str(key): render_json(value) for key, value in capture["json"].items()}
        body_data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        if content_type and not has_content_type:
            headers["Content-Type"] = content_type
    elif isinstance(capture.get("fields"), dict):
        payload = {str(key): render(value) for key, value in capture["fields"].items()}
        if method == "GET":
            parts = safe_urlsplit(request_url)
            query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
            query.extend(payload.items())
            request_url = urllib.parse.urlunsplit(
                parts._replace(query=urllib.parse.urlencode(query))
            )
        else:
            body_data = urllib.parse.urlencode(payload).encode("utf-8")
            if content_type and not has_content_type:
                headers["Content-Type"] = content_type
    elif isinstance(capture.get("body"), str) and capture["body"]:
        body_data = render(capture["body"]).encode("utf-8")
        if content_type and not has_content_type:
            headers["Content-Type"] = content_type
    # 审查 login-protocols-16：无正文的 POST/PUT/PATCH/DELETE 用空 bytes 保住方法
    # （urllib 对 data=None 一律发 GET），GET/HEAD 不带正文。
    submit_data = body_data
    if method in ("GET", "HEAD"):
        submit_data = None
    elif submit_data is None:
        submit_data = b""
    if _stop_requested(stop):
        return _interrupted_login()
    # 审查 security-surface-2：回显地址去 userinfo 与查询串（userinfo 里会是渲染后的
    # 明文密码；查询串带票据），与 _detail_url 同口径。
    emit("submit", f"回放抓包请求 {method} {capture_mod.display_url(request_url)}")
    st, body, res_url, _hdrs = _fetch(
        opener,
        request_url,
        data=submit_data,
        referer=headers.get("Referer", landing),
        timeout=timeout,
        extra_headers=headers,
        method=method,
    )
    if st == 0:
        return LoginResult("error", "抓包回放请求没发出去", _detail_url(res_url))
    result = classify_response(body, st, res_url)
    credential_rejected = (
        result.terminal
        or _is_credential_failure(result.message)
        or _is_credential_failure(result.detail)
    )
    if not result.ok and credential_rejected:
        emit("done", f"门户拒绝抓包回放：{result.message}")
        return result
    if not result.ok:
        # 审查 P1（login-protocols-1）：与 browser_login / http_login 同口径——门户页面
        # 判 failed 时先探活确认；网络放行即成功。
        emit("verify", "门户判定未成功，正在探活确认是否已放行")
        if _stop_requested(stop):
            return _interrupted_login()
        check = _probe_login(account, timeout, insecure_scheme, stop=stop)
        if _stop_requested(stop):
            return _interrupted_login()
        if check.online:
            emit("done", "探活通过，登录成功")
            session_mod.save(store, landing or url, account.username, cookies)
            return LoginResult("success", f"探活通过（页面判定：{result.message}）", check.detail)
        emit("done", f"门户拒绝抓包回放：{result.message}")
        return result
    emit("verify", "门户已受理，正在复检网络是否放行")
    # 与 monitor 保持同一判定函数：支持多地址 probe_url 与 probe 插件（审查 P2-22）
    if _stop_requested(stop):
        return _interrupted_login()
    check = _probe_login(account, timeout, insecure_scheme, stop=stop)
    if _stop_requested(stop):
        return _interrupted_login()
    if check.online:
        emit("done", "登录成功，网络已放行")
        session_mod.save(store, landing or url, account.username, cookies)
        return LoginResult("success", "抓包回放登录成功，网络已放行", check.detail)
    emit("warn", "门户已受理，但复检仍未放行")
    return LoginResult("success", "抓包回放已被受理，但复检未放行", check.detail)


def http_login(
    account: Account,
    timeout: float = 10.0,
    insecure: bool = False,
    on_progress: ProgressCallback | None = None,
    store: Any = None,
    stop: Any = None,
) -> LoginResult:
    """按账号配置执行一次 HTTP 门户登录。

    on_progress(stage, message) 会在每个关键阶段回调一次，
    让调用方能实时把进度吐给界面，而不是干等十几秒。
    stop（threading.Event 或 None）置位后不再发起新的请求（审查 monitor-concurrency-1）。
    """
    emit = on_progress or _noop
    if _stop_requested(stop):
        return _interrupted_login()
    capture = capture_mod.load(account.extra_fields)
    if capture is not None:
        if stop is not None:
            return capture_login(
                account, capture, timeout=timeout, on_progress=emit, store=store, stop=stop
            )
        return capture_login(account, capture, timeout=timeout, on_progress=emit, store=store)
    portal = account.portal_url.strip()
    if not portal:
        return LoginResult("error", "未配置门户地址", "")

    cookies = session_mod.load(store, portal, account.username)
    # 显式传 insecure=True 或门户本身是 https（多为自签证书）都跳过证书校验
    insecure_scheme = insecure or portal.lower().startswith("https")

    if _stop_requested(stop):
        return _interrupted_login()
    emit("connect", f"正在连接认证门户 {_detail_url(portal)}")
    opener = _opener(cookies, insecure=insecure_scheme)
    status, page, final_url, hdrs = _fetch_follow(
        opener, portal, referer="", timeout=timeout, stop=stop
    )
    if (
        status == 0
        and _redirected_to_https(final_url, insecure_scheme)
        and _is_tls_verify_error(hdrs)
    ):
        # 审查 login-protocols-10：http 门户 302 到 https 自签（校园网关常见），
        # insecure 只看配置的 portal_url scheme 时会卡在证书校验上；按 https 自动
        # 跳过校验（与探活同口径）重抓一次。
        emit("connect", "门户跳转到 https，跳过证书校验重试")
        insecure_scheme = True
        opener = _opener(cookies, insecure=True)
        if _stop_requested(stop):
            return _interrupted_login()
        status, page, final_url, hdrs = _fetch_follow(
            opener, portal, referer="", timeout=timeout, stop=stop
        )
    if _stop_requested(stop):
        return _interrupted_login()
    if status == 0:
        # 连接层失败：门户地址不对、网段没通、或服务没起
        reason = hdrs.get("error", "未知原因")
        return LoginResult("error", f"连不上门户（{reason}）", f"url={_detail_url(final_url)}")
    if (status or 0) >= 400:
        return LoginResult("error", f"打开门户失败 HTTP {status}", f"url={_detail_url(final_url)}")
    # 审查 review8 login-protocols-1（P1）：门户页落点必须仍在配置的门户同一端点
    # （端口规则同 browser_login：只忽略 http:80↔https:443 默认端口升降，显式
    # 非默认端口/异主机一律拒绝）。门户 302 到异主机时，后续解析出的表单会把已存
    # 学号与密码提交过去——在这里就拒绝，也绝不在陌生页面上判「看起来已认证」。
    if not _landing_http_allowed(portal, final_url or portal):
        return LoginResult(
            "error",
            "门户落点与配置的门户主机不一致"
            f"（{_landing_endpoint_text(final_url)} ≠ {_landing_endpoint_text(portal)}），已拒绝提交账号密码",
            f"url={_detail_url(final_url)}",
        )
    # 审查 login-protocols-2：按 IP 判定会话的门户已在线时会直接 302 到成功页，
    # 和 browser_login / auto_login 同口径先认「已认证」，不报没找到登录表单。
    if looks_already_authenticated(final_url):
        return LoginResult("already_online", "门户显示已认证，无需登录", _detail_url(final_url))

    emit("parse", f"门户已响应（HTTP {status}），正在识别登录表单")
    from . import profiles as profiles_mod

    profile, _ = profiles_mod.identify(page, final_url or portal)
    forms = parse_forms(page)
    form = pick_login_form(forms, profile, account)
    if form is not None and not _form_has_password(form, profile, account):
        # 审查 login-protocols-3：没有密码框的表单（搜索/订阅/投票）不是登录表单，
        # 按没找到处理，继续找 iframe/meta/JS 嵌套页。
        # 审查 login-protocols-2：账号手动配置的字段名（username_field / password_field）
        # 也算密码框证据，不能因为字段名不在启发式表里就把表单丢掉。
        form = None
    if form is None:
        # 首页可能只是壳页（iframe / frame / meta refresh / JS 跳转）：带同一
        # CookieJar 顺着嵌套页找一次登录表单；全部找不到才按失败报。
        if _stop_requested(stop):
            return _interrupted_login()
        nested = _nested_login_page(
            opener,
            page,
            final_url or portal,
            timeout=timeout,
            stop=stop,
            # 审查 login-protocols-9：整个嵌套抓取按总预算限时，不再 6 目标 × 4 跳 × timeout
            deadline=time.monotonic() + max(timeout, 1.0) * NESTED_BUDGET_FACTOR,
            account=account,
            # 审查 review8 login-protocols-5：https 自签嵌套目标要能用跳证书校验的 opener 重试
            cookies=cookies,
            opener_insecure=insecure_scheme,
        )
        if _stop_requested(stop):
            return _interrupted_login()
        if nested is not None:
            final_url, page, forms, form, profile = nested
            # 审查 review8 login-protocols-1：嵌套页（iframe/meta/JS）也只认门户同一
            # 端点（portal_frame_urls 已按主机筛过；这里兜住同主机异端口）。
            if form is not None and not _landing_http_allowed(portal, final_url):
                return LoginResult(
                    "error",
                    "嵌套页的登录表单与门户主机不一致"
                    f"（{_landing_endpoint_text(final_url)} ≠ {_landing_endpoint_text(portal)}），已拒绝提交账号密码",
                    f"url={_detail_url(final_url)}",
                )
            emit("parse", f"在嵌套页里找到登录表单（{_detail_url(final_url)}）")
    if form is None:
        if looks_already_authenticated(final_url):
            return LoginResult(
                "already_online", "门户显示已认证，无需登录", _detail_url(final_url)
            )
        return LoginResult(
            "error",
            "门户页面里没找到登录表单，可能需要浏览器模式或人工验证码",
            f"forms={len(forms)}",
        )

    user_field = (
        account.username_field
        or _field_from_profile(
            profile, form.fields, profile.username_fields if profile else ()
        )
        or form.username_field
    )
    pass_field = (
        account.password_field
        # 审查 login-protocols-8：顺序与 user_field 一致——规则写明的密码候选优先于
        # 表单启发式猜测；否则表单里靠前一个带 pwd/pass 提示的干扰域（如 Dr.COM
        # 的 oldpwd 隐藏域）会抢走密码框，真正的 upass 收不到密码。
        or _field_from_profile(
            profile, form.fields, profile.password_fields if profile else ()
        )
        or form.password_field
    )
    if not user_field or not pass_field:
        return LoginResult(
            "error",
            f"未能识别账号/密码字段（账号={user_field or '?'} 密码={pass_field or '?'}），请在配置里手动指定",
            ",".join(form.fields),
        )

    payload = dict(form.fields)
    for key, value in account.extra_fields.items():
        payload[key] = value
    if form.submit_field:
        # 审查 login-protocols-13：依赖提交按钮 name/value 的门户（ASP.NET 等）
        # 需要把按钮字段一并提交；账号的 submit_button 可覆盖按钮值。
        payload.setdefault(form.submit_field, form.submit_value)
        if account.submit_button:
            payload[form.submit_field] = account.submit_button
    payload[user_field] = account.username
    payload[pass_field] = account.password_encoded

    action = form.action or final_url
    try:
        target = urllib.parse.urljoin(final_url, action)
        parts = safe_urlsplit(target)
    except ValueError:
        # 表单 action 是门户页给的不可信输入；畸形地址（3.11+ urljoin/urlsplit
        # 都抛 ValueError）按失败返回，不发请求也不抛到调用方。
        return LoginResult("error", "登录表单提交地址格式不合法", action)
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        # 审查 login-protocols-2：form action 同样是页面给的外部输入，
        # file:// 会被 FileHandler 读出本地文件内容，只允许 http/https。
        return LoginResult("error", "登录表单提交地址只支持 http/https", action)
    # 审查 review8 login-protocols-1（P1）：表单 action 是门户页给的外部输入——
    # 指向异主机（或同主机异端口）时提交等于把已存学号与密码 POST 给陌生主机。
    # 必须仍在门户同一端点（含 http→https 默认端口升级），否则拒绝提交。
    if not _landing_http_allowed(portal, target):
        return LoginResult(
            "error",
            "登录表单提交地址与门户不在同一主机"
            f"（{_landing_endpoint_text(target)} ≠ {_landing_endpoint_text(portal)}），已拒绝提交账号密码",
            f"target={_detail_url(target)}",
        )

    data = None
    method = form.method
    if method == "POST":
        data = urllib.parse.urlencode(payload).encode("utf-8")
        url = target
    else:
        # 表单 action 自带查询串时不能再拼一个 "?"：那会把原有参数并进第一个
        # 参数的值里（`a=1?user=x`），门户收不到它要的参数。按组件合并，
        # 顺带保住 fragment。
        query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        query.extend(payload.items())
        url = urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(query)))
        method = "GET"

    if _stop_requested(stop):
        return _interrupted_login()
    hidden = [k for k in payload if k not in (user_field, pass_field)]
    emit(
        "submit",
        f"以 {method} 提交账号 {account.username}，"
        f"账号框={user_field} 密码框={pass_field}"
        + (f"，附加字段 {','.join(hidden)}" if hidden else ""),
    )
    if _stop_requested(stop):
        return _interrupted_login()
    # 审查 login-protocols-10：表单 action 是 https（自签）时提交也要跳过证书校验，
    # 不能沿用按 portal_url 的 http 判出来的 insecure=False opener。
    submit_insecure = insecure_scheme or url.lower().startswith("https")
    st, body, res_url, _ = _fetch(
        _opener(cookies, insecure=submit_insecure), url, data=data, referer=final_url, timeout=timeout
    )
    result = classify_response(body, st, res_url)
    credential_rejected = (
        result.terminal
        or _is_credential_failure(result.message)
        or _is_credential_failure(result.detail)
    )
    if not result.ok and credential_rejected:
        emit("done", f"门户拒绝登录：{result.message}")
        return result
    if not result.ok:
        # 审查 P1（login-protocols-1）：与 browser_login 对齐。门户页面判 failed（没认出
        # 成功标记 / 仍停在登录页）不等于没登上——通用「登录成功」200 页会落到这里。
        # 先探活，网络确实放行就算成功；明确的凭据错误仍以门户答复为准（上面已返回）。
        emit("verify", "门户判定未成功，正在探活确认是否已放行")
        if _stop_requested(stop):
            return _interrupted_login()
        check = _probe_login(account, timeout, insecure_scheme, stop=stop)
        if _stop_requested(stop):
            return _interrupted_login()
        if check.online:
            emit("done", "探活通过，登录成功")
            session_mod.save(store, portal, account.username, cookies)
            return LoginResult("success", f"探活通过（页面判定：{result.message}）", check.detail)
        emit("done", f"门户拒绝登录：{result.message}")
        return result

    emit("verify", "门户已受理，正在复检网络是否放行")
    if _stop_requested(stop):
        return _interrupted_login()
    # 用 probe_configured 与 monitor 同一判定（多地址 probe_url / probe 插件）；
    # insecure 要传算好的 insecure_scheme（https 门户自签探针也要跳过校验，审查 P2-22）。
    check = _probe_login(account, timeout, insecure_scheme, stop=stop)
    if _stop_requested(stop):
        return _interrupted_login()
    if check.online:
        emit("done", "登录成功，网络已放行")
        session_mod.save(store, portal, account.username, cookies)
        return LoginResult("success", "登录成功且网络已放行", check.detail)
    if result.state == "success":
        emit("done", "门户返回成功，但复检仍未放行")
        session_mod.save(store, portal, account.username, cookies)
        return LoginResult("success", "门户返回成功，但探活未放行（可能需手动确认）", check.detail)
    emit("done", f"登录未成功：{result.message}")
    return result


# ---------------------------------------------------------------- 浏览器登录


_SCRUB_INPUTS_JS = """
() => {
  const visit = (root) => {
    if (!root) return;
    let nodes = [];
    try {
      nodes = root.querySelectorAll('input, textarea, [contenteditable]');
    } catch (e) {
      nodes = [];
    }
    for (const el of nodes) {
      try {
        if (el.hasAttribute('contenteditable') || el.isContentEditable) {
          el.textContent = '';
        }
        if ('value' in el) {
          el.value = '';
          el.setAttribute('value', '');
        }
      } catch (e) {}
    }
    let all = [];
    try {
      all = root.querySelectorAll('*');
    } catch (e) {
      all = [];
    }
    for (const el of all) {
      if (el.shadowRoot) visit(el.shadowRoot);
    }
  };
  visit(document);
}
"""

_READBACK_INPUTS_JS = """
(els) => els.reduce((n, el) => {
  try {
    if ('value' in el && typeof el.value === 'string' && el.value) return n + 1;
    const ce = el.getAttribute && el.getAttribute('contenteditable');
    if (ce !== null && ce !== 'false' && el.textContent) return n + 1;
  } catch (e) {}
  return n;
}, 0)
"""


def _browser_failure_shot(page: Any, tag: str = "browser", *, scrub: bool = False) -> str:
    """浏览器登录失败时把当前页面截图存进日志目录，供事后排查；失败返回空串。

    审查 security-surface-11：已经填过表的分支（scrub=True）页面里可能留着
    账号/密码/附加字段，截图前先把所有输入框清空；清不掉（测试替身没有
    evaluate，或脚本抛错）就不截——宁可少一张排查图，也不把明文凭据落成
    长期留存的 PNG。截图文件收紧到 0600，过期清理见 logging_setup._DailySink.prune。
    """
    try:
        from . import logging_setup

        if scrub:
            scrubber = getattr(page, "evaluate", None)
            if not callable(scrubber):
                return ""
            scrubber(_SCRUB_INPUTS_JS)
            # 审查 security-surface-6：清表脚本要覆盖 open shadow root 与
            # contenteditable（page.fill 两者都能填）；清完用 Playwright 的
            # 穿透式 CSS 定位器回读，仍有非空值就 fail-closed 不截图。
            locator = getattr(page, "locator", None)
            if callable(locator):
                try:
                    remaining = locator(
                        "input, textarea, [contenteditable]"
                    ).evaluate_all(_READBACK_INPUTS_JS)
                except Exception:  # noqa: BLE001 - 回读失败按清不干净处理
                    return ""
                if remaining:
                    return ""
        directory = logging_setup.log_dir()
        directory.mkdir(parents=True, exist_ok=True)
        target = directory / f"{tag}-fail-{time.strftime('%Y%m%d-%H%M%S')}.png"
        page.screenshot(path=str(target), full_page=True)
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
        return str(target)
    except Exception:  # noqa: BLE001 - 截图只是补充证据，不能盖住原始错误
        return ""


# 审查 review9 security-surface-1 / review10 security-surface-1：读取浏览器里
# 「将提交的登录表单」实际解析后的绝对 action 与提交控件 formaction。优先取密码框
# 所在表单（将要填的账号密码就在这个表单里），没有密码框时退回页面首个表单。
# 返回的是浏览器按 document.baseURI（<base href>）解析后的绝对地址，提交控件按
# HTML 规范用 form= 属性外置也算该表单的提交者（document 级枚举后过滤 c.form）。
_BROWSER_FORM_ACTION_JS = (
    "() => {\n"
    "  const passSelector = %s;\n"
    "  let form = null;\n"
    "  try {\n"
    "    if (passSelector) {\n"
    "      const pwd = document.querySelector(passSelector);\n"
    "      if (pwd && pwd.form) form = pwd.form;\n"
    "    }\n"
    "  } catch (e) { form = null; }\n"
    "  const forms = Array.from(document.forms || []);\n"
    "  if (!form && forms.length) {\n"
    "    form = forms.find((f) => {\n"
    "      try { return !!f.querySelector('input[type=\"password\"]'); }\n"
    "      catch (e) { return false; }\n"
    "    }) || forms[0];\n"
    "  }\n"
    "  if (!form) return [];\n"
    "  const out = [];\n"
    "  try {\n"
    "    let action = '';\n"
    "    try { action = form.getAttribute('action') || ''; } catch (e) { action = ''; }\n"
    "    if (!action) { try { action = form.action || ''; } catch (e) { action = ''; } }\n"
    "    if (action) {\n"
    "      try { out.push(String(new URL(action, document.baseURI).href)); }\n"
    "      catch (e) { out.push(String(action)); }\n"
    "    }\n"
    "  } catch (e) {}\n"
    "  try {\n"
    "    const controls = document.querySelectorAll(\n"
    "      'button, input[type=\"submit\"], input[type=\"image\"]'\n"
    "    );\n"
    "    for (const c of controls) {\n"
    "      if (c.form !== form) continue;\n"
    "      let fa = '';\n"
    "      try { fa = c.getAttribute ? (c.getAttribute('formaction') || '') : ''; }\n"
    "      catch (e) { fa = ''; }\n"
    "      if (!fa) continue;\n"
    "      let abs = '';\n"
    "      try { abs = c.formAction || new URL(fa, document.baseURI).href; }\n"
    "      catch (e) { abs = fa; }\n"
    "      if (abs) out.push(String(abs));\n"
    "    }\n"
    "  } catch (e) {}\n"
    "  return out;\n"
    "}\n"
)


def _browser_form_action_targets(page: Any, pass_selector: str = "") -> list[str]:
    """读取浏览器里将提交表单的 action / formaction 绝对地址（审查 review9/10 security-surface-1）。

    真实 Playwright 的 page.evaluate 执行 DOM 读取；测试替身没有 evaluate 时返回空表
    （落点仍由 page.url 复核兜底）。evaluate 抛错（页面跳转中）同样按空表处理，
    后续点击前的落点复核会兜住。
    """
    evaluate = getattr(page, "evaluate", None)
    if not callable(evaluate):
        return []
    try:
        raw = evaluate(_BROWSER_FORM_ACTION_JS % json.dumps(pass_selector or ""))
    except Exception:  # noqa: BLE001 - 页面正在跳转时 evaluate 可能抛错
        return []
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return []
        try:
            parsed = json.loads(text)
        except ValueError:
            return [text]
        raw = parsed
    if isinstance(raw, (list, tuple)):
        return [str(item).strip() for item in raw if item is not None and str(item).strip()]
    if raw is None:
        return []
    text = str(raw).strip()
    return [text] if text else []


def _browser_form_action_abort(
    page: Any, portal: str, pass_selector: str, ctx: Any
) -> LoginResult | None:
    """将提交表单的 action 落点是否仍在门户端点（审查 review9/10 security-surface-1）。

    http_login 对同一页面已按 form.action 校验（异主机 / 同主机异端口一律拒绝），
    browser_login 此前只复核 page.url——点击前 page.url 仍是门户页，但表单 action
    指向异主机时浏览器会把已存学号与密码直接 POST 给那个端点。这里在填写前与点击
    提交前读取将提交表单的 action / formaction（JS 已按 document.baseURI 解析成绝对
    地址，不再对 page.url 做 urljoin），用 _landing_same_endpoint（与 browser_login
    落点同口径：只忽略 http:80↔https:443 默认端口升降，显式非默认端口必须一致）判定，
    不在门户端点就关上下文拒绝提交。
    审查 review10 fix-regressions-5：javascript: / about: 不是导航落点（表单靠页面
    onsubmit 脚本提交），直接放行；ftp / data 等其它 scheme 仍拒绝。
    """
    for action in _browser_form_action_targets(page, pass_selector):
        try:
            parts = safe_urlsplit(action)
        except ValueError:
            ctx.close()
            return LoginResult(
                "error",
                "登录表单提交地址格式不合法",
                f"action={_detail_url(action)}",
            )
        scheme = parts.scheme.lower()
        if scheme in ("javascript", "about"):
            continue
        if scheme not in ("http", "https") or not parts.netloc:
            ctx.close()
            return LoginResult(
                "error",
                "登录表单提交地址只支持 http/https",
                f"action={_detail_url(action)}",
            )
        if not _landing_same_endpoint(portal, action):
            ctx.close()
            return LoginResult(
                "error",
                "登录表单提交地址与门户不在同一主机",
                f"target={_detail_url(action)}",
            )
    return None


def browser_login(
    account: Account,
    headless: bool = True,
    timeout: float = 30.0,
    on_progress: ProgressCallback | None = None,
    stop: Any = None,
) -> LoginResult:
    """用 Playwright 驱动真实浏览器完成登录，覆盖 JS / 验证码场景。"""
    emit = on_progress or _noop
    if _stop_requested(stop):
        return _interrupted_login()

    # 先校验自己的配置，再查依赖：没配门户地址时让用户去装 playwright
    # 是白折腾，改配置比重装依赖常见得多。
    portal = account.portal_url.strip()
    if not portal:
        return LoginResult("error", "未配置门户地址", "")

    try:
        from playwright.sync_api import sync_playwright  # type: ignore
    except ImportError:
        return LoginResult(
            "error",
            "未安装 playwright，无法使用浏览器登录；请 pip install playwright && playwright install chromium",
            "",
        )

    user_field = account.username_field
    pass_field = account.password_field

    emit("browser", f"正在启动浏览器（{'无头' if headless else '有头'}模式）")
    try:
        with sync_playwright() as pw:
            # 优先用系统已装的 Chrome / Edge：Playwright 自带的 Chromium 在校园网下常被
            # CDN 重置下载失败，而 channel 参数直接复用本机浏览器，不需要额外下载。
            browser = None
            launch_error: Exception | None = None
            for channel in ("chrome", "msedge", ""):
                try:
                    if channel:
                        browser = pw.chromium.launch(channel=channel, headless=headless)
                    else:
                        browser = pw.chromium.launch(headless=headless)
                    break
                except Exception as exc:  # noqa: BLE001 - 逐个浏览器渠道兜底
                    launch_error = exc
                    if channel:
                        emit("browser", f"未找到系统 {channel}，尝试下一个浏览器")
            if browser is None:
                launch_reason = _sanitize_exception(launch_error)
                emit("fail", f"启动浏览器失败：{launch_reason}")
                return LoginResult(
                    "error", f"启动浏览器失败: {launch_reason}", f"url={_detail_url(portal)}"
                )
            try:
                context_options = dict(stealth.playwright_context_options())
                # 审查 login-protocols-2：https 门户多为自签证书（与 http_login /
                # probe 同口径跳过校验）。stealth.py 不在本组改动范围，这里显式传，
                # 否则 page.goto 直接 ERR_CERT_AUTHORITY_INVALID。
                context_options["ignore_https_errors"] = True
                ctx = browser.new_context(**context_options)
                try:
                    ctx.add_init_script(stealth.PLAYWRIGHT_INIT_SCRIPT)
                except Exception:  # noqa: BLE001 - 旧版 Playwright 或测试替身没有该方法
                    pass
                page = ctx.new_page()
                if _stop_requested(stop):
                    return _interrupted_login()
                emit("connect", f"正在打开门户 {_detail_url(portal)}")
                page.goto(
                    portal,
                    wait_until="domcontentloaded",
                    timeout=timeout * 1000,
                )
                if _stop_requested(stop):
                    return _interrupted_login()
                # 审查 review6 security-core-1：goto 之后核对浏览器实际落地的端点与门户
                # 是否一致——门户 302 到异主机（或解析差异导致 Chromium 落到别的 host）
                # 时绝不把已存密码填给那个页面；不一致立即关闭上下文返回 error。
                # 审查 review8 security-surface-3：落点比较不再只比 hostname——同主机
                # 换端口（10.0.0.1:80 → 10.0.0.1:9999）同样是另一个服务，必须拒绝；
                # 只忽略 http:80↔https:443 的默认端口升降（review7 login-protocols-1
                # 的 http→https 自签常见形态）。

                def _landing_abort() -> LoginResult | None:
                    """浏览器当前落点是否已不在门户端点；不一致时关上下文并返回 error。

                    审查 review8 security-surface-2：goto 返回瞬间只校验一次不够——
                    _wait_for_login_form 最长等 20 秒，页面在这段时间里经 JS/meta
                    跳到异主机后，后续选择器/填写/点击都会落在那个页面上。等待表单
                    返回后、填写前、点击提交前都重新取 page.url 复核。
                    """
                    landed_url = getattr(page, "url", "") or ""
                    if _landing_same_endpoint(portal, landed_url):
                        return None
                    ctx.close()
                    return LoginResult(
                        "error",
                        "浏览器落点与门户主机不一致"
                        f"（{_landing_endpoint_text(landed_url)} ≠ {_landing_endpoint_text(portal)}），已中止登录",
                        f"url={_detail_url(landed_url)}",
                    )

                blocked = _landing_abort()
                if blocked is not None:
                    return blocked

                # 登录区由 JS 渲染，domcontentloaded 时还没出现。
                # 先确认是不是已经认证过了——按 IP 判定的门户会直接跳成功页。
                form_ready = _wait_for_login_form(page, timeout=timeout, stop=stop)
                if _stop_requested(stop):
                    return _interrupted_login()
                # 审查 review8 security-surface-2：等待表单的窗口里页面可能已被
                # JS/meta 跳去异主机——这里必须重新校验，再决定填不填。
                blocked = _landing_abort()
                if blocked is not None:
                    return blocked
                if not form_ready:
                    if looks_already_authenticated(page.url):
                        final_url = page.url
                        ctx.close()
                        emit("done", "门户显示本机已认证，无需重复登录")
                        return LoginResult(
                            "already_online",
                            "门户按 IP 判定会话，这台机器已认证，无需重复登录",
                            f"url={_detail_url(final_url)}",
                        )
                    shot = _browser_failure_shot(page)
                    return LoginResult(
                        "error",
                        "登录表单没有渲染出来，门户可能改了页面结构",
                        f"url={_detail_url(page.url)}" + (f" screenshot={shot}" if shot else ""),
                    )

                selectors = _browser_selectors(page, user_field, pass_field)
                # 审查 review8 security-surface-2：填写前最后确认落点仍在门户端点。
                blocked = _landing_abort()
                if blocked is not None:
                    return blocked
                # 审查 review9 security-surface-1：填写前校验将提交表单的 action 落点——
                # page.url 仍是门户页，但表单 action 可指向异主机 / 同主机异端口。
                blocked = _browser_form_action_abort(page, portal, selectors.get("pass", ""), ctx)
                if blocked is not None:
                    return blocked
                # 密码必须走 password_encoded：门户提交前要的是编码后的值。
                # 填明文会让 base64/md5 模式的门户一律报密码错误，
                # 而 Dr.COM 这类门户正是 base64，也是本项目的主目标场景。
                # 审查 review10 login-protocols-2：密码框不能靠逗号选择器列表（CSS 列表
                # 按文档顺序取第一个匹配，靠前的其它 password 框会抢走密码），
                # 按 (pass, pass_fallback) 逐个单选择器尝试，填不进去再换下一个。
                for value, candidates in (
                    (account.username, [selectors.get("user") or ""]),
                    (
                        account.password_encoded,
                        [selectors.get("pass") or "", selectors.get("pass_fallback") or ""],
                    ),
                ):
                    tried: list[str] = []
                    for candidate in candidates:
                        if candidate and candidate not in tried:
                            tried.append(candidate)
                    if not tried:
                        continue
                    filled = False
                    last_selector = tried[-1]
                    last_error: Exception | None = None
                    for selector in tried:
                        if _stop_requested(stop):
                            return _interrupted_login()
                        # 审查 review8 security-surface-2：每填一个字段前重新取 page.url
                        # 核对落点——账号填完后页面被 JS/meta 跳到异主机时，密码绝不能再填。
                        blocked = _landing_abort()
                        if blocked is not None:
                            return blocked
                        try:
                            page.fill(selector, value, timeout=8000)
                            filled = True
                            break
                        except Exception:  # noqa: BLE001 - 换用键盘输入兜底
                            if _stop_requested(stop):
                                return _interrupted_login()
                            try:
                                page.click(selector, timeout=4000)
                                page.keyboard.type(value)
                                filled = True
                                break
                            except Exception as inner:  # noqa: BLE001
                                last_error = inner
                                last_selector = selector
                    if not filled:
                        shot = _browser_failure_shot(page, scrub=True)
                        return LoginResult(
                            "error",
                            f"填写字段失败: {_sanitize_exception(last_error)}",
                            last_selector + (f" screenshot={shot}" if shot else ""),
                        )
                    if _stop_requested(stop):
                        return _interrupted_login()

                # 审查 review8 security-surface-2：凭据填完后、填附加字段前再复核一次落点。
                blocked = _landing_abort()
                if blocked is not None:
                    return blocked
                # 只填真实存在且可编辑的控件，并给附加字段总预算：对每个键盲试
                # 5 个选择器 × 1.5s 超时，隐藏域（user_ip/user_mac）与不存在的键
                # （capture 等配置项）会白等十几秒到一分钟（审查 P2-14）。
                extra_deadline = time.monotonic() + 3.0
                for key, value in account.extra_fields.items():
                    if key == "capture" or value is None:
                        continue
                    if _stop_requested(stop):
                        return _interrupted_login()
                    if time.monotonic() >= extra_deadline:
                        break
                    for selector in _candidate_selectors(key):
                        if time.monotonic() >= extra_deadline:
                            break
                        if _stop_requested(stop):
                            return _interrupted_login()
                        if not _is_fillable(page, selector):
                            continue
                        try:
                            page.fill(selector, str(value), timeout=1500)
                            break
                        except Exception:  # noqa: BLE001
                            continue

                if _stop_requested(stop):
                    return _interrupted_login()
                # 审查 review8 security-surface-2：点击提交前再复核一次落点——
                # 填附加字段期间页面若被跳走，绝不把已填好账密的那一页提交/或
                # 在异主机页上点登录按钮。
                blocked = _landing_abort()
                if blocked is not None:
                    return blocked
                # 审查 review9 security-surface-1：点击提交前再读一次表单 action /
                # formaction——填字段期间脚本把落点改到异主机/异端口也不能提交账密。
                blocked = _browser_form_action_abort(page, portal, selectors.get("pass", ""), ctx)
                if blocked is not None:
                    return blocked
                # 审查 login-protocols-8：提交按钮不能靠逗号选择器——CSS 选择器列表
                # 按文档顺序取第一个匹配，前面有任意 <button> 就会点错；按优先级逐个试。
                submit_selectors = selectors.get("submit") or SUBMIT_SELECTORS
                click_target, click_error = _click_submit(page, submit_selectors, stop=stop)
                if _stop_requested(stop):
                    return _interrupted_login()
                if not click_target:
                    shot = _browser_failure_shot(page, scrub=True)
                    return LoginResult(
                        "error",
                        f"点击登录按钮失败: {click_error}",
                        f"selectors={'|'.join(submit_selectors)}"
                        + (f" screenshot={shot}" if shot else ""),
                    )

                if _stop_requested(stop):
                    return _interrupted_login()
                try:
                    page.wait_for_timeout(3000)
                except Exception:  # noqa: BLE001
                    pass
                if _stop_requested(stop):
                    return _interrupted_login()

                content = page.content()
                final_url = page.url
                ctx.close()
            except Exception as exc:  # noqa: BLE001 - goto/content/建上下文的 Playwright 异常折成结果（审查 P2-15）
                # 审查 review7 security-surface-1：Playwright 异常原文常含 page.goto 的
                # 完整 URL（带查询串），进 events / 通知前先经 _sanitize_exception 脱敏。
                reason = _sanitize_exception(exc)
                emit("fail", f"浏览器打开门户失败：{reason}")
                return LoginResult("error", f"打开门户失败: {reason}", f"url={_detail_url(portal)}")
            finally:
                browser.close()
    except Exception as exc:  # noqa: BLE001 - sync_playwright / launch 异常折成结果（审查 login-protocols-3）
        reason = _sanitize_exception(exc)
        emit("fail", f"启动浏览器失败：{reason}")
        return LoginResult("error", f"启动浏览器失败: {reason}", f"url={_detail_url(portal)}")

    if _stop_requested(stop):
        return _interrupted_login()
    result = classify_response(content, 200, final_url)
    # 与 monitor 同用 probe_configured：多地址 probe_url 不再被当成单条 URL 判 offline（审查 P2-22）
    check = _probe_login(account, timeout / 6 or 5.0, stop=stop)
    credential_rejected = (
        result.terminal
        or _is_credential_failure(result.message)
        or _is_credential_failure(result.detail)
    )
    if check.online and not credential_rejected:
        # 探活已放行就是登上了：门户成功页的文案/URL 千差万别，classify 判 failed
        # （非终态：仍停在登录页 / 没认出成功标记）也不能盖过「网络确实已放行」
        # 这个事实（P1-3）。明确的凭据错误（密码错 / userdeny）仍以门户答复为准。
        if result.ok:
            return LoginResult("success", f"{result.message}；探活通过", check.detail)
        return LoginResult("success", f"探活通过（页面判定：{result.message}）", check.detail)
    if result.ok:
        return LoginResult(result.state, f"{result.message}；但探活显示未放行", check.detail)
    return result


# 提交按钮候选，按优先级逐个尝试（审查 login-protocols-8）。
# CSS 逗号选择器是集合并按文档顺序取第一个匹配——页面靠前有任意 <button>
# （忘记密码/语言切换/自助服务）就会点错，必须按优先级逐个 count>0 再点击。
# H3C 新版门户（srun_portal_pc，西农大在用）用的是
# `<button type="button" id="login-account">`，既不是 submit 类型也没有
# login-btn 类，所以 #login-account 必须在第一位。
SUBMIT_SELECTORS = (
    "#login-account",
    "input[type=submit]",
    "button[type=submit]",
    "#loginSubmitBtn",
    ".login-btn",
    "button",
)


def _click_submit(
    page, selectors: tuple[str, ...] | list[str], stop: Any = None
) -> tuple[str, str]:  # noqa: ANN001
    """按优先级逐个尝试提交按钮选择器并点击首个存在的。

    返回 (点中的选择器, 错误信息)；一个都没点中时选择器为空串。
    stop 置位后不再尝试下一个选择器（审查 login-protocols-4）。
    """
    errors: list[str] = []
    for selector in selectors:
        if _stop_requested(stop):
            return "", "收到停止指令"
        try:
            count = page.locator(selector).count()
        except Exception as exc:  # noqa: BLE001 - 页面跳转中定位器可能抛
            errors.append(f"{selector}: {exc}")
            continue
        if count <= 0:
            continue
        if _stop_requested(stop):
            return "", "收到停止指令"
        try:
            page.click(selector, timeout=8000)
            return selector, ""
        except Exception as exc:  # noqa: BLE001 - 命中了但点击失败（遮挡等），换下一个
            errors.append(f"{selector}: {exc}")
    return "", "; ".join(errors) or "页面里没有可点击的登录按钮"


def _browser_selectors(page, user_field: str, pass_field: str) -> dict[str, Any]:  # noqa: ANN001
    """把字段名映射成 CSS 选择器，并准备常见兜底。

    密码框（审查 review10 login-protocols-2）：`PASSWORD_HINTS` 永远能猜出
    一个名字，`pwd or 兜底` 里的兜底曾是死代码；但也不能用逗号把两者串成一个选择器
    列表——CSS 选择器列表按文档顺序取第一个匹配，页面上靠前有别的 type=password
    输入框（旧密码 / 隐藏的 oldpwd）时密码会填错框。这里 out["pass"] 只放单个首选
    选择器，兜底另存 out["pass_fallback"]，由 browser_login 逐个单选择器尝试。

    提交按钮同理不能这样做（审查 login-protocols-8）：这里返回按优先级排好的候选
    列表，由 _click_submit 逐个 count 后再点。
    """
    out: dict[str, Any] = {}
    user = _selector_for(page, user_field, CREDENTIAL_HINTS)
    pwd = _selector_for(page, pass_field, PASSWORD_HINTS)
    # 账号框启发式全落空时兜底到页面上第一个可见文本框，
    # 否则 Dr.COM 这类字段名毫无规律的门户在浏览器模式下必然失败
    if not user:
        user = _fallback_text_selector(page)
    out["user"] = user
    type_fallback = 'input[type="password"]'
    out["pass"] = pwd or type_fallback
    out["pass_fallback"] = type_fallback if pwd and pwd != type_fallback else ""
    out["submit"] = SUBMIT_SELECTORS
    return out


def _wait_for_login_form(page, timeout: float = 30.0, stop: Any = None) -> bool:  # noqa: ANN001
    """等登录表单渲染出来。

    门户登录区由 JS 动态插入，domcontentloaded 时 DOM 里一个 input 都没有
    （实测西农大 srun_portal_pc 就是这样）。直接往下填字段会全部落空。

    分两阶段轮询：先等密码框出现（表单渲染完成的标志），
    再回查一次已认证 URL —— 有些门户按 IP 判定会话，
    会直接跳成功页，那边永远等不到密码框。
    """
    deadline = time.monotonic() + min(timeout, 20.0)
    interval = 0.4
    while time.monotonic() < deadline:
        if _stop_requested(stop):
            return False
        try:
            if page.locator(LOGIN_FORM_READY_SELECTOR).count() > 0:
                return True
        except Exception:  # noqa: BLE001 - 页面正在跳转时定位器会抛
            pass
        if looks_already_authenticated(page.url):
            return False
        try:
            page.wait_for_timeout(int(interval * 1000))
        except Exception:  # noqa: BLE001
            pass
        interval = min(interval * 1.4, 1.5)
    return False


def _selector_for(page, field_name: str, hints: tuple[str, ...]) -> str:  # noqa: ANN001
    """在真实 DOM 上逐个试探候选选择器，返回第一个真能命中的。

    不能按顺序盲取第一个：`_candidate_selectors` 把 name 放最前，
    但西农大门户的输入框只有 id、没有 name，
    `input[name="username"]` 在页面上永远匹配不到。
    """
    if field_name:
        hit = _first_existing(page, _candidate_selectors(field_name))
        if hit:
            return hit
    for hint in hints:
        hit = _first_existing(page, _candidate_selectors(hint))
        if hit:
            return hit
    return ""


def _first_existing(page, selectors: list[str]) -> str:  # noqa: ANN001
    """返回页面上真实存在的第一个**可填写**选择器。

    判据不能只是 count()>0：`[name*=user]` 这类模糊匹配会命中
    user_ip / user_mac 这类 hidden 域——它们存在但填不进字。
    Dr.COM 门户的账号框叫 DDDDD，启发式猜不到 user，
    只能靠模糊匹配撞，结果撞进隐藏域，报出无意义的点击超时。
    """
    for selector in selectors:
        if _is_fillable(page, selector):
            return selector
    return ""


# 可填写的可见文本输入框：排除 hidden / readonly / disabled
FILLABLE_TEXT_FALLBACK = (
    'input[type="text"]:not([type="hidden"]):not([readonly]):not([disabled])'
)


def _is_fillable(page, selector: str) -> bool:  # noqa: ANN001
    """选择器是否指向至少一个能看见也能改的输入框。"""
    try:
        locator = page.locator(selector)
        count = locator.count()
    except Exception:  # noqa: BLE001 - 选择器非法
        return False
    for index in range(min(count, 4)):
        try:
            el = locator.nth(index)
            if el.is_visible() and el.is_editable():
                return True
        except Exception:  # noqa: BLE001
            continue
    return False


def _fallback_text_selector(page) -> str:  # noqa: ANN001
    """启发式全落空时的兜底：页面上第一个可见可编辑文本框。

    没有这一步，Dr.COM 这类字段名毫无规律的门户在浏览器模式下
    必然失败——账号框叫 DDDDD，既不叫 user 也不叫 name。
    """
    for selector in (FILLABLE_TEXT_FALLBACK, "input:not([type=hidden]):not([type=password])"):
        try:
            locator = page.locator(selector)
            total = locator.count()
        except Exception:  # noqa: BLE001
            continue
        for index in range(total):
            try:
                el = locator.nth(index)
                if el.is_visible() and el.is_editable():
                    return f"{selector} >> nth={index}"
            except Exception:  # noqa: BLE001
                continue
    return ""


def _candidate_selectors(field_name: str) -> list[str]:
    safe = re.sub(r"([^\w-])", lambda m: f"\\{m.group(1)}", field_name)
    return [
        f'input[name="{field_name}"]',
        f'input[id="{field_name}"]',
        f'input#{safe}',
        f"[name*={safe}]",
        f"#{safe}",
    ]


def _run_plugins_kind(
    plugins_mod: Any, kind: str, payload: dict[str, Any], stop: Any = None
) -> list[Any]:
    """调 plugins.run_kind；run_kind 支持 stop 时把停止事件传进去（审查 login-protocols-4）。

    用签名探测保持兼容：plugins.py 的 stop 形参由 G4 那组补；未补之前这里按旧签名
    调用，调用方（_plugin_login）仍会在调用前后自行检查 stop。
    """
    if stop is None:
        return plugins_mod.run_kind(kind, payload)
    try:
        accepts_stop = "stop" in inspect.signature(plugins_mod.run_kind).parameters
    except (TypeError, ValueError):
        accepts_stop = False
    if accepts_stop:
        return plugins_mod.run_kind(kind, payload, stop=stop)
    return plugins_mod.run_kind(kind, payload)


def _plugin_login(
    account: Account, on_progress: ProgressCallback | None = None, stop: Any = None
) -> "LoginResult | None":
    """启用中的 login 插件可接管登录；返回 None 则走内置模式。

    stop 置位后不再启动插件子进程（审查 login-protocols-4）：插件会拿当前账号/密码
    起子进程，停止指令已下达时还去跑，stop() 的等待会被插件执行时间顶穿。
    """
    from . import plugins as plugins_mod

    if _stop_requested(stop):
        return None
    payload = {
        "portal_url": account.portal_url,
        "probe_url": account.probe_url,
        "username": account.username,
        "password": account.password,
        "login_mode": account.login_mode,
        "extra_fields": account.extra_fields,
    }
    for result in _run_plugins_kind(plugins_mod, "login", payload, stop):
        if _stop_requested(stop):
            return None
        data = result.data if isinstance(result.data, dict) else {}
        state = str(data.get("state") or "")
        if not (result.ok and state):
            continue
        if on_progress is not None:
            on_progress("login", f"插件 {result.name} 接管登录：{state}")
        return LoginResult(
            state,
            str(data.get("message") or "plugin"),
            str(data.get("detail") or ""),
            bool(data.get("terminal", False)),
        )
    return None


# 自动模式允许的候选方式；元组顺序与 _auto_mode_candidates 的实际追加顺序一致
# （审查 docs-consistency-5）：profile 建议优先，其后按 srun → ruijie → eportal →
# drcom → http 追加，README 的候选顺序也按这份写。
_AUTO_LOGIN_MODES = ("srun", "ruijie", "eportal", "drcom", "http")
_AUTO_MAX_ATTEMPTS = 3


def _auto_mode_candidates(account: Account, page: str, final_url: str) -> list[str]:
    """根据门户页面与最终 URL 推断候选登录方式。

    顺序：厂商规则建议 → 正文特征兜底 → 通用表单 http。浏览器、PPPoE、802.1X
    不参与自动模式（要么需要图形环境，要么根本不是 HTTP 门户）。最多 3 个：
    每个候选都会真实提交一次登录，候选太多等于对着门户灌请求。
    """
    from . import profiles as profiles_mod

    if capture_mod.load(account.extra_fields) is not None:
        # 账号带抓包模板：直接走 http_login 的 capture_login 回放，不再猜协议。
        return ["http"]

    candidates: list[str] = []

    def add(mode: str) -> None:
        mode = (mode or "").lower()
        if mode in _AUTO_LOGIN_MODES and mode not in candidates:
            candidates.append(mode)

    profile, _ = profiles_mod.identify(page, final_url or account.portal_url)
    if profile is not None:
        add(profile.login_mode)
    low = (page or "").lower()
    target = (final_url or "").lower()
    if "srun_portal" in target or "srun_portal" in low or "get_challenge" in low:
        add("srun")
    ruijie_hit = (
        "interface.do" in low
        or "querystring" in low
        or "ruijie" in target
        or "wlanlogin" in target
    )
    if ruijie_hit:
        add("ruijie")
    eportal_hit = (
        "acsetting" in low
        or "acsetting" in target
        or ("ddddd" in low and "upass" in low)
        or "wlanuserip" in target
    )
    if eportal_hit:
        add("eportal")
    if (
        "eportal/portal" in target
        or "loadconfig" in low
        or "dr1003" in low
        or "drcom" in low
        or ("eportal" in target and not ruijie_hit and not eportal_hit)
    ):
        add("drcom")
    add("http")
    return candidates[:_AUTO_MAX_ATTEMPTS]


def _login_by_mode(
    mode: str,
    account: Account,
    headless: bool = True,
    on_progress: ProgressCallback | None = None,
    store: Any = None,
    stop: Any = None,
) -> LoginResult:
    """按显式模式分发登录；auto 的候选执行也走这里（不会递归回 auto）。"""
    mode = (mode or "http").lower()
    if _stop_requested(stop):
        return _interrupted_login()
    if mode == "browser":
        if stop is not None:
            return browser_login(
                account, headless=headless, on_progress=on_progress, stop=stop
            )
        return browser_login(account, headless=headless, on_progress=on_progress)
    if mode == "srun":
        if stop is not None:
            return srun_login(account, on_progress=on_progress, stop=stop)
        return srun_login(account, on_progress=on_progress)
    if mode == "drcom":
        if stop is not None:
            return drcom_login(account, on_progress=on_progress, store=store, stop=stop)
        return drcom_login(account, on_progress=on_progress, store=store)
    if mode == "eportal":
        if stop is not None:
            return eportal_login(account, on_progress=on_progress, store=store, stop=stop)
        return eportal_login(account, on_progress=on_progress, store=store)
    if mode == "ruijie":
        if stop is not None:
            return ruijie_login(account, on_progress=on_progress, store=store, stop=stop)
        return ruijie_login(account, on_progress=on_progress, store=store)
    if mode == "pppoe":
        if stop is not None:
            return pppoe_login(account, on_progress=on_progress, stop=stop)
        return pppoe_login(account, on_progress=on_progress)
    if mode == "dot1x":
        if stop is not None:
            return dot1x_login(account, on_progress=on_progress, stop=stop)
        return dot1x_login(account, on_progress=on_progress)
    if mode == "manual":
        # probe_configured：多地址 probe_url 按「任一放行即在线」判定（审查 P2-22）；
        # 经 _probe_login 传 insecure（https probe_url 自签证书跳过校验，审查 login-protocols-5）
        check = _probe_login(account, 5.0, stop=stop)
        if check.online:
            return LoginResult("already_online", "网络已放行，无需登录", check.detail)
        return LoginResult("error", "当前为人工模式：请在浏览器里手动完成认证", check.detail)
    if stop is not None:
        return http_login(account, on_progress=on_progress, store=store, stop=stop)
    return http_login(account, on_progress=on_progress, store=store)


def auto_login(
    account: Account,
    headless: bool = True,
    on_progress: ProgressCallback | None = None,
    store: Any = None,
    stop: Any = None,
) -> LoginResult:
    """自动模式：打开门户识别厂商，再按候选顺序逐个尝试，命中即停。

    识别只读一次门户页（带持久化 Cookie），候选来自门户适配规则与页面特征。
    凭据被拒（terminal）立刻停手，不拿同一个错密码去撞后面的协议；其他失败
    才继续下一个候选，最多 3 个。识别不出厂商时退回通用表单登录。
    """
    emit = on_progress or _noop
    if _stop_requested(stop):
        return _interrupted_login()
    portal = account.portal_url.strip()
    if not portal:
        return LoginResult("error", "未配置门户地址", "")
    cookies = session_mod.load(store, portal, account.username)
    insecure = portal.lower().startswith("https")
    emit("parse", "自动识别门户类型")
    status, page, final_url, hdrs = _fetch_follow(
        _opener(cookies, insecure=insecure), portal, referer="", timeout=10.0, stop=stop
    )
    if (
        status == 0
        and _redirected_to_https(final_url, insecure)
        and _is_tls_verify_error(hdrs)
    ):
        # 审查 login-protocols-10：http 门户 302 到 https 自签时按 https 自动跳过校验
        insecure = True
        if _stop_requested(stop):
            return _interrupted_login()
        status, page, final_url, hdrs = _fetch_follow(
            _opener(cookies, insecure=True), portal, referer="", timeout=10.0, stop=stop
        )
    if _stop_requested(stop):
        return _interrupted_login()
    if status == 0:
        return LoginResult(
            "error",
            f"连不上门户（{hdrs.get('error', '未知原因')}）",
            f"url={_detail_url(final_url)}",
        )
    # 跳转后的地址带 wlanuserip/wlanacip 等参数时记下来，eportal 候选直接用。
    remember_redirect_hints(final_url)
    if (status or 0) >= 400:
        return LoginResult(
            "error", f"打开门户失败 HTTP {status}", f"url={_detail_url(final_url)}"
        )
    if looks_already_authenticated(final_url):
        return LoginResult(
            "already_online", "门户显示已认证，无需登录", _detail_url(final_url)
        )

    from . import profiles as profiles_mod

    profile, _ = profiles_mod.identify(page, final_url or portal)
    if (
        capture_mod.load(account.extra_fields) is None
        and profile is not None
        and (account.password_mode or "plain") == "plain"
        and profile.password_mode
        and profile.password_mode != "plain"
    ):
        # 规则说这类门户要 base64/md5 提交密码，而账号没显式指定时跟随规则。
        # 带抓包模板时不能按规则改写：回放要按抓包原请求的编码渲染 [[PW]]，
        # 改成 base64/md5 会让回放必被拒（审查 P2 复核补充）。
        account = dataclasses_replace(account, password_mode=profile.password_mode)

    candidates = _auto_mode_candidates(account, page, final_url)
    emit("parse", f"候选登录方式：{' → '.join(candidates)}")
    attempts: list[tuple[str, LoginResult]] = []
    for mode in candidates:
        if _stop_requested(stop):
            return _interrupted_login()
        emit("retry", f"自动模式尝试 {mode}")
        if stop is not None:
            result = _login_by_mode(
                mode, account, headless=headless, on_progress=emit, store=store, stop=stop
            )
        else:
            result = _login_by_mode(
                mode, account, headless=headless, on_progress=emit, store=store
            )
        if result.ok:
            message = result.message if mode == "http" else f"{mode}：{result.message}"
            emit("done", f"自动识别为 {mode}，登录成功")
            return LoginResult(
                result.state,
                message,
                f"auto={mode} {result.detail}".strip(),
                result.terminal,
            )
        attempts.append((mode, result))
        if result.terminal:
            break
        emit("warn", f"{mode} 未成功（{result.message}），尝试下一种方式")
    if not attempts:
        return LoginResult("error", "自动模式未成功：没有可用的登录方式", "")
    # 审查 P3-13：不能拿最后一个候选的错误盖掉更具体的原因——终态优先，
    # 其次 failed（门户明确说失败）优先于 error（协议/页面形态不匹配），
    # 同级取靠前的候选（越靠前越贴近识别出的厂商）。detail 里带全部候选原因。
    best_mode, best = min(
        attempts,
        key=lambda item: (
            0 if item[1].terminal else 1,
            0 if item[1].state == "failed" else 1,
        ),
    )
    summary = "；".join(f"{mode}: {res.message}" for mode, res in attempts)
    detail = f"auto={best_mode} {best.detail}".strip()
    return LoginResult(
        best.state,
        f"自动模式未成功：{best.message}",
        f"{detail} | 各候选：{summary}",
        best.terminal,
    )


def login(
    account: Account,
    headless: bool = True,
    on_progress: ProgressCallback | None = None,
    store: Any = None,
    stop: Any = None,
) -> LoginResult:
    """按账号配置选择登录路径，并全程回调进度。

    store 可选：传了就把门户 Cookie 加密存起来，下次登录先装回 CookieJar，
    门户会话还在时可直接走成功页，少一次重复认证。
    stop 可选（threading.Event）：后台监控停止事件，置位后不再发起新请求
    （审查 monitor-concurrency-1）。
    """
    # 审查 login-protocols-4：stop 已置位时不能在第一步就把 login 插件/子进程跑起来。
    if _stop_requested(stop):
        return _interrupted_login()
    plugin_result = _plugin_login(account, on_progress, stop=stop)
    if plugin_result is not None:
        return plugin_result
    if _stop_requested(stop):
        return _interrupted_login()
    mode = (account.login_mode or "http").lower()
    if mode == "auto":
        if stop is not None:
            return auto_login(
                account, headless=headless, on_progress=on_progress, store=store, stop=stop
            )
        return auto_login(account, headless=headless, on_progress=on_progress, store=store)
    return _login_by_mode(
        mode, account, headless=headless, on_progress=on_progress, store=store, stop=stop
    )


_SCRIPT_STYLE_BLOCK_RE = re.compile(r"<(script|style)\b[^>]*>.*?</\1\s*>", re.I | re.S)
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.S)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_PASSWORD_INPUT_RE = re.compile(
    r"""<input\b[^>]*\btype\s*=\s*["']?password""", re.I
)


def _page_visible_text(page_html: str) -> str:
    """页面可见文案：剥掉 script/style/注释与标签（审查 P2-20）。

    判断「登录成功」这类文案标记前先去掉不可见内容，脚本/模板里的提示串
    不能当成门户真的认了这台机器。
    """
    text = _HTML_COMMENT_RE.sub(" ", page_html or "")
    text = _SCRIPT_STYLE_BLOCK_RE.sub(" ", text)
    text = _HTML_TAG_RE.sub(" ", text)
    return html.unescape(text)


def session_state(
    account: Account, store: Any = None, timeout: float = 1.5, stop: Any = None
) -> tuple[bool | None, str]:
    """通用门户会话复核：带持久化 Cookie 打开门户页，判断是否仍需登录。

    返回 (True, 说明) 门户认为已认证；(False, 说明) 仍返回登录表单；
    (None, 说明) 问不出来，调用方按探活结果处理。
    stop（threading.Event 或 None）置位后不再发后续请求；整次复核（跳转链 +
    嵌套页）共用一个总预算，不再 5 跳 × timeout + 嵌套 3 秒拖着不响应停止指令
    （审查 login-protocols-6）。
    """
    base = (account.portal_url or "").strip()
    if not base:
        return None, "未配置门户地址"
    if _stop_requested(stop):
        return None, "收到停止指令，已中断门户复核"
    insecure = base.lower().startswith("https")
    cookies = session_mod.load(store, base, account.username)
    opener = _opener(cookies, insecure=insecure)
    deadline = time.monotonic() + max(timeout, 1.0) * NESTED_BUDGET_FACTOR
    try:
        status, page, final_url, hdrs = _fetch_follow(
            opener, base, referer="", timeout=timeout, stop=stop, deadline=deadline
        )
        if (
            status == 0
            and _redirected_to_https(final_url, insecure)
            and _is_tls_verify_error(hdrs)
        ):
            # 审查 login-protocols-10：http 门户 302 到 https 自签时按 https 自动跳过校验
            insecure = True
            opener = _opener(cookies, insecure=True)
            if _stop_requested(stop):
                return None, "收到停止指令，已中断门户复核"
            status, page, final_url, hdrs = _fetch_follow(
                opener, base, referer="", timeout=timeout, stop=stop, deadline=deadline
            )
    except Exception as exc:  # noqa: BLE001 - 复核失败不能打断检测
        return None, f"{type(exc).__name__}: {exc}"
    if _stop_requested(stop):
        return None, "收到停止指令，已中断门户复核"
    if status == 0:
        return None, f"连不上门户（{hdrs.get('error', '未知原因')}）"
    if (status or 0) >= 400:
        return None, f"门户 HTTP {status}"
    if looks_already_authenticated(final_url):
        return True, f"门户跳转到成功页（{_detail_url(final_url)}）"
    from . import profiles as profiles_mod

    profile, _ = profiles_mod.identify(page, final_url or base)
    # 审查 login-protocols-4：account 传进去，自定义字段名的门户才能认出登录表单
    # （与 http_login 同口径）；否则可见文案含「登录成功」的登录页会被误判已认证。
    form = pick_login_form(parse_forms(page), profile, account)
    # 审查 login-protocols-3：只有带密码框的表单才算「门户仍返回登录表单」，
    # 已登录成功页上的搜索/反馈/投票表单不能把会话判成未登录。
    if form is not None and _form_has_password(form, profile, account):
        return False, "门户仍返回登录表单"
    if _stop_requested(stop):
        return None, "收到停止指令，已中断门户复核"
    if (
        _nested_login_page(
            opener,
            page,
            final_url or base,
            timeout=timeout,
            stop=stop,
            deadline=deadline,
            account=account,
            # 审查 review8 login-protocols-5：https 自签嵌套页同样的 TLS 重试口径
            cookies=cookies,
            opener_insecure=insecure,
        )
        is not None
    ):
        if _stop_requested(stop):
            return None, "收到停止指令，已中断门户复核"
        return False, "门户嵌套页仍返回登录表单"
    # 只采信页面「可见文案」里的成功标记：JS 登录页的 <script>/<style> 里常带
    # 「登录成功」「认证成功」提示串，对整页源码做子串匹配会把登录页判成已认证
    # （探活失败时被当成门户会话还在，STATE_UNKNOWN 跳过重连，审查 P2-20）。
    visible = _page_visible_text(page).lower()
    if not _PASSWORD_INPUT_RE.search(page or ""):
        for marker in ("登录成功", "认证成功", *_ALREADY_ONLINE_MARKERS, "already_authenticated"):
            if marker in visible:
                return True, "门户页面显示已认证"
    return None, "门户页面无法判读（既无登录表单也无成功标记）"


def _srun_username(account: Account) -> str:
    """SRUN 账号可带运营商后缀：附加字段 `user_type` 或 `domain`，如 cmcc。

    门户登录页会把 `学号@cmcc` 填进账号框；抓包时 @ 后面的部分就是它。
    账号里已经显式写了 @ 的不再追加，避免变成 `a@b@cmcc`。
    """
    username = (account.username or "").strip()
    extra = account.extra_fields or {}
    suffix = str(extra.get("user_type") or extra.get("domain") or "").strip().lstrip("@")
    if suffix and "@" not in username:
        return f"{username}@{suffix}"
    return username


def _extra_text(extra: dict[str, Any], key: str, default: str) -> str:
    """附加字段归一成字符串：缺省 / null / 空串回落默认值（审查 login-protocols-11）。

    extra_fields 来自 JSON，n / type / os 等可能是数字或 null；srun.chkstr 用
    字符串拼接，不归一就会抛 TypeError 穿出登录入口。
    """
    value = (extra or {}).get(key)
    text = "" if value is None else str(value).strip()
    return text or str(default)


def srun_config_for(
    account: Account,
    timeout: float = 10.0,
    guess_ip: bool = False,
    stop: Any = None,
) -> "SrunConfig":
    """从账号构造 SRUN 配置。登录与门户会话复核共用这一份构造逻辑。

    单独抽出来是因为两处要用的字段完全相同（base_url / 账号 / ip / ac_id），
    各写一遍迟早会漂移：曾经 monitor 侧多传了 insecure、登录侧没传。

    ip 只认附加字段里显式配的值（ip 或 user_ip），两个调用方的取舍不同：

    - 登录（guess_ip=True）：SRUN 的 get_challenge 与 srun_portal 必须带同一个
      ip，缺了直接 sign_error，所以没配时用 _local_ip_for_portal 猜一个。
    - 会话复核（guess_ip=False）：rad_user_info 的参数表里根本没有 ip
      （Portal.js 也只传 callback），为此再抓一次门户页面解析 CONFIG.ip
      是纯多余的一次网络往返，留空即可。

    insecure 跟随门户地址的协议：https 门户大多自签证书，
    校验失败会连挑战都取不到。与 http_login / probe 的 https 处理保持一致。
    """
    from . import srun as srun_mod

    base = (account.portal_url or "").strip()
    ip = _extra_alias(account.extra_fields, "ip", "user_ip", "wlanuserip")
    if not ip and guess_ip:
        ip = _local_ip_for_portal(base, stop=stop) if stop is not None else _local_ip_for_portal(base)

    extra = account.extra_fields
    # 上一次抓门户页（guess_ip 时由 _local_ip_for_portal 触发）顺带记下的
    # ac_id / enc；没抓过或已过期就是空字典，退回地址/默认值。
    hints = _page_hints(base)
    # ac_id 优先级：附加字段显式值 > 门户地址查询串里的 ac_id（srun_portal_pc?ac_id=8）
    # > 门户页注入的 ac_id > 默认 1
    ac_id = (
        str(extra.get("ac_id") or "").strip()
        or srun_mod.ac_id_from_url(base)
        or hints.get("ac_id", "")
        or srun_mod.DEFAULT_AC_ID
    )
    return srun_mod.SrunConfig(
        base_url=base,
        username=_srun_username(account),
        password=account.password,
        ip=ip,
        ac_id=ac_id,
        # 审查 login-protocols-11：n / type / os / name / enc_ver 一律归一成字符串
        # （与 double_stack 一致），数字或 null 的 JSON 值不再让 chkstr 抛 TypeError。
        n=_extra_text(extra, "n", srun_mod.DEFAULT_N),
        type=_extra_text(extra, "type", srun_mod.DEFAULT_TYPE),
        enc_ver=str(
            extra.get("enc_ver")
            or extra.get("enc")
            or hints.get("enc")
            or srun_mod.ENC_VER
        ),
        info_prefix=str(extra.get("info_prefix") or srun_mod.INFO_PREFIX),
        os=_extra_text(extra, "os", srun_mod.DEFAULT_OS),
        name=_extra_text(extra, "name", srun_mod.DEFAULT_NAME),
        double_stack=_extra_text(extra, "double_stack", "0"),
        timeout=timeout,
        insecure=base.lower().startswith("https"),
    )


def srun_login(
    account: Account,
    on_progress: ProgressCallback | None = None,
    stop: Any = None,
) -> LoginResult:
    """深澜 SRUN 认证：challenge + HMAC-MD5 + xxtea。

    与 http_login 的区别是没有任何 HTML 表单——登录全靠三段密文，
    页面里的 `<form>` 数量为 0，靠解析表单必然失败。
    stop 置位后不再发起后续请求（审查 login-protocols-9）。
    """
    emit = on_progress or _noop
    from . import srun as srun_mod

    if _stop_requested(stop):
        return _interrupted_login()
    base = account.portal_url.strip()
    if not base:
        return LoginResult("error", "未配置门户地址", "")

    config = (
        srun_config_for(account, timeout=10.0, guess_ip=True, stop=stop)
        if stop is not None
        else srun_config_for(account, timeout=10.0, guess_ip=True)
    )
    ip = config.ip
    if not ip:
        return LoginResult(
            "error",
            "无法确定本机 IPv4，SRUN 认证必须带上 ip 参数",
            "可在附加字段里手动填 {\"ip\": \"10.x.x.x\"}",
        )

    if _stop_requested(stop):
        return _interrupted_login()
    try:
        if stop is not None:
            ok, reason = srun_mod.srun_login(config, on_progress=on_progress, stop=stop)
        else:
            ok, reason = srun_mod.srun_login(config, on_progress=on_progress)
    except srun_mod.SrunError as exc:
        emit("fail", str(exc))
        return LoginResult("error", str(exc), "")
    except (TypeError, ValueError) as exc:
        # 审查 login-protocols-11：附加字段形态异常（如 enc_ver 是对象）不该穿出
        # login() 把账号记成「检测异常」，折成可读的登录错误。
        emit("fail", f"{type(exc).__name__}: {exc}")
        return LoginResult("error", f"{type(exc).__name__}: {exc}", "")
    if _stop_requested(stop):
        return _interrupted_login()

    if not ok:
        return LoginResult("failed", reason, f"ip={ip}", terminal=_is_credential_failure(reason))

    # probe_configured：支持多地址 probe_url 与 probe 插件（审查 P2-22）；
    # 经 _probe_login 传 insecure（审查 login-protocols-5）
    check = _probe_login(account, 5.0, stop=stop)
    if check.online:
        emit("done", "登录成功，网络已放行")
        return LoginResult("success", "登录成功且网络已放行", check.detail)
    emit("warn", "门户已受理，但复检仍未放行")
    return LoginResult("success", f"门户返回成功（{reason}），但复检未放行", check.detail)


_HTML_SNIPPET_RE = re.compile(
    r"<\s*(?:!doctype|html|head|body|form|script|div|p|title|meta)\b", re.I
)


def _drcom_led_to_form_portal(message: str) -> bool:
    """Dr.COM 旧版直登的失败原因是否说明门户根本不是 JSON 接口（审查 P2-12）。

    只在「loadConfig 没取到 rcn（drcom.login 已改走旧版 JSONP）+ portal/login
    回的不是 JSON（HTML 片段或 HTTP 4xx/5xx）」时回退通用表单登录；合法 JSON
    的拒绝（密码错等）不能触发回退，否则会吞掉终态判定并拿错密码再撞一次。
    """
    text = (message or "").strip()
    if text.startswith("HTTP 4") or text.startswith("HTTP 5"):
        return True
    return bool(_HTML_SNIPPET_RE.search(text))


def drcom_login(
    account: Account, on_progress: ProgressCallback | None = None, store: Any = None,
    stop: Any = None,
) -> LoginResult:
    """Dr.COM 新版 ePortal：loadConfig 取 rcn → portal/login。"""
    emit = on_progress or _noop
    from . import drcom as drcom_mod

    if _stop_requested(stop):
        return _interrupted_login()
    base = account.portal_url.strip()
    if not base:
        return LoginResult("error", "未配置门户地址", "")
    cookies = session_mod.load(store, base, account.username)
    # 审查 P3-16：统一解析 user_ip / user_mac 等别名
    ip, mac = _login_ip_mac(account.extra_fields)
    login_kwargs: dict[str, Any] = {
        "ip": ip,
        "mac": mac,
        "timeout": 10.0,
        "on_progress": emit,
        "cookies": cookies,
    }
    if stop is not None:
        # 审查 login-protocols-3：stop 要传进协议内部，两次请求之间才停得下来
        login_kwargs["stop"] = stop
    try:
        state, message, detail = drcom_mod.login(
            base, account.username, account.password, **login_kwargs
        )
    except drcom_mod.DrcomError as exc:
        emit("fail", str(exc))
        return LoginResult("error", str(exc), "")
    except (http.client.HTTPException, ValueError) as exc:
        # 非 HTTP 响应 / 畸形地址不能让登录入口抛异常（审查 login-protocols-4）
        emit("fail", f"{type(exc).__name__}: {exc}")
        return LoginResult("error", f"{type(exc).__name__}: {exc}", "")
    if _stop_requested(stop):
        return _interrupted_login()
    if state == "error":
        return LoginResult("error", message, detail)
    if state == "failed":
        # 旧式表单型 Dr.COM 没有 loadConfig/portal/login 的 JSON 接口：drcom.login
        # 会在没取到 rcn 时改走旧版 JSONP 直登，拿回的是 HTML/404 而不是 JSON
        # （detail 里 rcn=no）。这种情况退回通用表单登录，而不是把截断的 HTML
        # 当失败原因报给用户；合法 JSON 的拒绝（密码错等）仍按 failed/terminal
        # 处理，绝不吞掉终态判定（审查 P2-12）。
        if (
            "rcn=no" in detail
            and not _is_credential_failure(message)
            and _drcom_led_to_form_portal(message)
        ):
            emit("parse", "旧式 Dr.COM 门户（无 JSON 接口），退回通用表单登录")
            if stop is not None:
                return http_login(account, on_progress=emit, store=store, stop=stop)
            return http_login(account, on_progress=emit, store=store)
        return LoginResult("failed", message, detail, terminal=_is_credential_failure(message))

    session_mod.save(store, base, account.username, cookies)
    # probe_configured：支持多地址 probe_url 与 probe 插件（审查 P2-22）；
    # 经 _probe_login 传 insecure（审查 login-protocols-5）
    check = _probe_login(account, 5.0, stop=stop)
    if check.online:
        emit("done", "登录成功，网络已放行")
        return LoginResult("success", "登录成功且网络已放行", check.detail)
    if state == "already_online":
        emit("done", f"{message}（复检未放行）")
        return LoginResult("success", f"{message}；复检仍未放行", check.detail)
    emit("warn", "门户已受理，但复检仍未放行")
    return LoginResult("success", f"门户返回成功（{message}），但复检未放行", check.detail)


def eportal_login(
    account: Account, on_progress: ProgressCallback | None = None, store: Any = None,
    stop: Any = None,
) -> LoginResult:
    """通用 ePortal / 华为 AC 的经典 ACSetting 登录（旧一代 801 端口接口）。"""
    emit = on_progress or _noop
    from . import eportal as eportal_mod

    if _stop_requested(stop):
        return _interrupted_login()
    base = account.portal_url.strip()
    if not base:
        return LoginResult("error", "未配置门户地址", "")
    cookies = session_mod.load(store, base, account.username)
    # 302 跳转里抓到的 wlanuserip/wlanacip/wlanacname/mac 打底，账号附加字段覆盖它。
    # 注意显式写了 ip / user_ip 而没写 wlanuserip 时，也要盖掉抓到的 wlanuserip，
    # 否则「附加字段 / --option 覆盖」的承诺就落空了。
    extra = dict(account.extra_fields)
    hints = _page_hints(base)
    # user_ip 是 ip 的别名，先归一成 ip：只删 hints 却从不读 user_ip 会让 ip
    # 变空回落 local_ip（VPN/多网卡下猜错出口），门户报源 IP 不一致（审查 P2-18）。
    if not extra.get("ip") and extra.get("user_ip"):
        extra["ip"] = str(extra.get("user_ip") or "").strip()
    # 审查 P3-16：user_mac 是 mac 的别名（discovery 把隐藏域原名写回 extra_fields）
    if not extra.get("mac") and extra.get("user_mac"):
        extra["mac"] = str(extra.get("user_mac") or "").strip()
    if "wlanuserip" not in extra and (extra.get("ip") or extra.get("user_ip")):
        hints.pop("wlanuserip", None)
        hints.pop("ip", None)
    options = {**hints, **extra}
    login_kwargs: dict[str, Any] = {
        "ip": str(
            options.get("wlanuserip")
            or options.get("ip")
            or options.get("user_ip")
            or ""
        ),
        "mac": str(options.get("mac") or ""),
        "options": options,
        "timeout": 10.0,
        "on_progress": emit,
        "cookies": cookies,
    }
    if stop is not None:
        # 审查 login-protocols-3：stop 要传进协议内部，80/801/803 三个 origin 之间才停得下来
        login_kwargs["stop"] = stop
    try:
        state, message, detail = eportal_mod.login(
            base, account.username, account.password, **login_kwargs
        )
    except Exception as exc:  # noqa: BLE001 - 登录异常折成结果，不炸监控线程
        emit("fail", f"{type(exc).__name__}: {exc}")
        return LoginResult("error", f"{type(exc).__name__}: {exc}", "")
    if _stop_requested(stop):
        return _interrupted_login()
    if state == "error":
        return LoginResult("error", message, detail)
    if state == "failed":
        return LoginResult("failed", message, detail, terminal=_is_credential_failure(message))

    session_mod.save(store, base, account.username, cookies)
    # probe_configured：支持多地址 probe_url 与 probe 插件（审查 P2-22）；
    # 经 _probe_login 传 insecure（审查 login-protocols-5）
    check = _probe_login(account, 5.0, stop=stop)
    if check.online:
        emit("done", "登录成功，网络已放行")
        return LoginResult("success", "登录成功且网络已放行", check.detail)
    if state == "already_online":
        emit("done", f"{message}（复检未放行）")
        return LoginResult("success", f"{message}；复检仍未放行", check.detail)
    emit("warn", "门户已受理，但复检仍未放行")
    return LoginResult("success", f"门户返回成功（{message}），但复检未放行", check.detail)


def ruijie_login(
    account: Account, on_progress: ProgressCallback | None = None, store: Any = None,
    stop: Any = None,
) -> LoginResult:
    """锐捷 ePortal：queryString + pageInfo(RSA) → InterFace.do?method=login。"""
    emit = on_progress or _noop
    from . import ruijie as ruijie_mod

    if _stop_requested(stop):
        return _interrupted_login()
    base = account.portal_url.strip()
    if not base:
        return LoginResult("error", "未配置门户地址", "")
    cookies = session_mod.load(store, base, account.username)
    # 审查 P3-16：统一解析 user_ip / user_mac 等别名
    ip, mac = _login_ip_mac(account.extra_fields)
    login_kwargs: dict[str, Any] = {
        "ip": ip,
        "mac": mac,
        # 审查 review7 login-protocols-9：extra_fields 来自 JSON，queryString 可能被写成
        # 数字/对象/列表；入口统一归一成字符串，parse_qs 不再因非字符串抛 TypeError。
        "query_string": str(account.extra_fields.get("queryString") or ""),
        "insecure": base.lower().startswith("https"),
        "timeout": 10.0,
        "on_progress": emit,
        "cookies": cookies,
    }
    if stop is not None:
        # 审查 login-protocols-3：stop 要传进协议内部，探针/pageInfo/login 之间才停得下来
        login_kwargs["stop"] = stop
    try:
        state, message, detail = ruijie_mod.login(
            base, account.username, account.password, **login_kwargs
        )
    except ruijie_mod.RuijieError as exc:
        emit("fail", str(exc))
        return LoginResult("error", str(exc), "")
    except (http.client.HTTPException, ValueError, TypeError) as exc:
        # 非 HTTP 响应 / 畸形地址 / 类型不对的附加字段不能让登录入口抛异常
        # （审查 login-protocols-4 / review7 login-protocols-9）
        emit("fail", f"{type(exc).__name__}: {exc}")
        return LoginResult("error", f"{type(exc).__name__}: {exc}", "")
    if _stop_requested(stop):
        return _interrupted_login()
    if state == "error":
        if "queryString" in message:
            emit("parse", "未取到锐捷 queryString，退回通用表单登录")
            if stop is not None:
                return http_login(account, on_progress=emit, store=store, stop=stop)
            return http_login(account, on_progress=emit, store=store)
        return LoginResult("error", message, detail)
    if state == "failed":
        return LoginResult("failed", message, detail, terminal=_is_credential_failure(message))

    session_mod.save(store, base, account.username, cookies)
    # probe_configured：支持多地址 probe_url 与 probe 插件（审查 P2-22）；
    # 经 _probe_login 传 insecure（审查 login-protocols-5）
    check = _probe_login(account, 5.0, stop=stop)
    if check.online:
        emit("done", "登录成功，网络已放行")
        return LoginResult("success", "登录成功且网络已放行", check.detail)
    if state == "already_online":
        return LoginResult("success", f"{message}；复检仍未放行", check.detail)
    emit("warn", "门户已受理，但复检仍未放行")
    return LoginResult("success", f"门户返回成功（{message}），但复检未放行", check.detail)


_PAGE_HINT_TTL = 15.0
# portal_url → (抓取时刻, 提示)。只存在本进程内存，过期即失效。
# 提示有两个来源：门户页正文（ip/ac_id/enc）与 302 跳转地址查询串
# （wlanuserip/wlanacip/wlanacname/mac）。同一地址的提示合并存放。
_PAGE_HINTS: dict[str, tuple[float, dict[str, str]]] = {}

# 302 门户跳转地址里对登录有用的查询参数。ePortal / ACSetting 要求
# wlanuserip / wlanacip / wlanacname 与网关重定向时给的一致，否则报
# 「您当前使用的源IP与设备重定向地址中用户IP不一致」。
_REDIRECT_HINT_KEYS = {
    "wlanuserip": "wlanuserip",
    "userip": "wlanuserip",
    "user_ip": "wlanuserip",
    "ip": "ip",
    "wlanacip": "wlanacip",
    "wlanacname": "wlanacname",
    "mac": "mac",
}

_AC_ID_PATTERNS = (
    re.compile(r"""\bac_id\b\s*[:=]\s*["']?(\d{1,6})["']?""", re.I),
    re.compile(r"""name\s*=\s*["']ac_id["'][^>]*value\s*=\s*["'](\d{1,6})["']""", re.I),
    re.compile(r"""value\s*=\s*["'](\d{1,6})["'][^>]*name\s*=\s*["']ac_id["']""", re.I),
)
# 深澜的加密算法版本（如 srun_bx1）；不是所有门户都把 enc 写进页面。
# 审查 login-protocols-7：只认 enc / enc_ver 字段上下文里的 srun_* 串——裸匹配
# 任意带引号的 srun_* 会被页面里更早出现的 JS 路由名/成功页名（如
# "srun_portal_pc"）抢走，把 enc_ver 写错直接导致 sign_error / auth_info_error。
_SRUN_ENC_RE = re.compile(
    r"""["']?\benc(?:_ver)?\b["']?\s*[:=]\s*["'](srun_[A-Za-z0-9_]+)["']""", re.I
)


def _parse_portal_page_hints(body: str) -> dict[str, str]:
    """从门户页里抠出 ip / ac_id / enc 提示；抠不到就不返回该键。"""
    hints: dict[str, str] = {}
    match = re.search(
        r"CONFIG\s*=\s*\{.*?\bip\s*:\s*[\"']([\d.]+)[\"']", body or "", re.S
    )
    if not match:
        match = re.search(r"\bip\s*:\s*[\"']([\d.]+)[\"']", body or "")
    if match:
        hints["ip"] = match.group(1)
    for pattern in _AC_ID_PATTERNS:
        hit = pattern.search(body or "")
        if hit:
            hints["ac_id"] = hit.group(1)
            break
    enc = _SRUN_ENC_RE.search(body or "")
    if enc:
        hints["enc"] = enc.group(1)
    return hints


def _hints_base(url: str) -> str:
    """去掉查询串的 scheme://host[:port]/path，用作提示的次级索引键。"""
    try:
        parts = safe_urlsplit((url or "").strip())
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return ""
    return f"{parts.scheme}://{parts.netloc}{parts.path}"


def _hints_origin(url: str) -> str:
    try:
        parts = safe_urlsplit((url or "").strip())
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return ""
    return f"{parts.scheme}://{parts.netloc}"


def _hint_scope() -> str:
    """提示缓存的隔离键：绑定网卡的源地址（未绑定为空串）。

    多个账号绑在不同网卡上共用同一个门户 origin 时，wlanuserip / mac 是
    按源地址抓到的——不隔离会把 A 账号的 IP/MAC 带进 B 账号的 ePortal 登录。
    """
    return bind_mod.current() or ""


def _scoped(key: str, scope: str) -> str:
    if not key:
        return ""
    return f"{scope}|{key}" if scope else key


def _live_hints(key: str) -> dict[str, str]:
    if not key:
        return {}
    entry = _PAGE_HINTS.get(key)
    if not entry:
        return {}
    stamp, hints = entry
    if time.monotonic() - stamp > _PAGE_HINT_TTL:
        _PAGE_HINTS.pop(key, None)
        return {}
    return dict(hints)


def _store_hints(url: str, hints: dict[str, str]) -> None:
    """把提示写到精确地址、去查询串地址与 origin 三个键上（TTL 内有效）。

    origin 级索引解决路径不一致：账号门户写死 ``/eportal/``，而 302 跳转落到
    ``/eportal/index.jsp?wlanuserip=...``，只按精确地址查会取不到。
    键带绑定源地址作用域，不同网卡上的账号互不串提示。
    """
    if not url or not hints:
        return
    stamp = time.monotonic()
    scope = _hint_scope()
    for key in (url, _hints_base(url), _hints_origin(url)):
        scoped = _scoped(key, scope)
        if not scoped:
            continue
        merged = _live_hints(scoped)
        merged.update(hints)
        _PAGE_HINTS[scoped] = (stamp, merged)


def _remember_page_hints(portal_url: str, hints: dict[str, str]) -> None:
    if hints:
        _store_hints(portal_url, hints)
    else:
        scope = _hint_scope()
        for key in (portal_url, _hints_base(portal_url), _hints_origin(portal_url)):
            scoped = _scoped(key, scope)
            if scoped:
                _PAGE_HINTS.pop(scoped, None)


def _page_hints(portal_url: str) -> dict[str, str]:
    """取最近一次抓门户页 / 302 跳转记下的提示（origin → 去查询串 → 精确合并）。"""
    scope = _hint_scope()
    merged: dict[str, str] = {}
    for key in (_hints_origin(portal_url), _hints_base(portal_url), portal_url):
        scoped = _scoped(key, scope)
        if scoped:
            merged.update(_live_hints(scoped))
    return merged


def parse_redirect_hints(url: str) -> dict[str, str]:
    """从 302 门户跳转地址的查询串里抠出 ePortal 需要的连接参数。"""
    try:
        parts = safe_urlsplit((url or "").strip())
    except ValueError:
        return {}
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return {}
    hints: dict[str, str] = {}
    for key, values in urllib.parse.parse_qs(parts.query, keep_blank_values=False).items():
        target = _REDIRECT_HINT_KEYS.get(key.lower())
        if not target or not values:
            continue
        value = values[0].strip()
        if value and len(value) <= 128 and not any(ord(ch) < 32 for ch in value):
            hints[target] = value
    return hints


def remember_redirect_hints(url: str) -> dict[str, str]:
    """记下 302 门户跳转里的 wlanuserip/wlanacip/wlanacname/mac（TTL 15 秒）。"""
    hints = parse_redirect_hints(url)
    if hints:
        _store_hints(url, hints)
    return hints


def _fetch_portal_page(portal_url: str, timeout: float = 6.0, stop: Any = None) -> str:
    """抓门户页正文（最多跟随 3 跳 302），抓不到返回空串（审查 P2-13）。

    probe._build_opener 挂着 _NoRedirect，而账户门户地址常见是 302 入口
    （http://10.0.0.1/ → /srun_portal_pc?ac_id=8），不跟跳就永远拿不到页面
    CONFIG 里的 ip/ac_id/enc。这里用 portal 自己的 opener（同一套 bind/stealth
    头、带 CookieJar）逐跳跟随重定向。
    """
    insecure = portal_url.lower().startswith("https")
    opener = _opener(CookieJar(), insecure=insecure)

    def _grab() -> tuple[int, str, str, dict[str, str]]:
        if stop is not None:
            return _fetch_follow(
                opener, portal_url, referer="", timeout=timeout, max_redirects=3, stop=stop
            )
        return _fetch_follow(opener, portal_url, referer="", timeout=timeout, max_redirects=3)

    try:
        status, body, final_url, hdrs = _grab()
        if (
            status == 0
            and _redirected_to_https(final_url, insecure)
            and _is_tls_verify_error(hdrs)
            and not _stop_requested(stop)
        ):
            # 审查 review7 login-protocols-7：入口 http 而门户 302 到 https 自签（校园
            # 网关常见）时，只按 portal_url 前缀定的 insecure=False 会卡在证书校验上，
            # 拿不到页面 CONFIG 的 ip/ac_id/enc 提示。与 http_login / auto_login /
            # session_state 同口径换跳过校验的 opener 重抓一次。
            insecure = True
            opener = _opener(CookieJar(), insecure=True)
            status, body, _final2, _hdrs2 = _grab()
    except Exception:  # noqa: BLE001 - 读不到就退回猜测，不能因此中断登录
        return ""
    if not status or status >= 400:
        return ""
    return body


def _ip_from_portal_page(
    portal_url: str, timeout: float = 6.0, stop: Any = None
) -> str:
    """从门户页面注入的 CONFIG 里读本机 IP。

    门户服务端会把自己的判定结果写进页面：
        var CONFIG = { page:'account', ip:"10.110.3.4", ... };
    这个值是权威的——SRUN 要求 get_challenge 与 srun_portal 两次请求
    带同一个 ip，猜错就直接 auth_info_error。同一次抓取顺带记下 ac_id 与
    enc（srun_*），srun_config_for 不用为了它们再打一次门户。
    """
    try:
        parts = safe_urlsplit(portal_url)
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https"):
        return ""

    body = (
        _fetch_portal_page(portal_url, timeout=timeout, stop=stop)
        if stop is not None
        else _fetch_portal_page(portal_url, timeout=timeout)
    )
    if not body:
        return ""
    hints = _parse_portal_page_hints(body)
    _remember_page_hints(portal_url, hints)
    return hints.get("ip", "")


def _local_ip_for_portal(portal_url: str, stop: Any = None) -> str:
    """确定 SRUN 认证要用的本机 IPv4。

    当前账号绑定了网卡时用绑定地址：本次请求本来就从那块网卡发出，
    门户看到的源 IP 就是它；但页面仍要抓一次——ac_id / enc 提示与网卡无关，
    短路后绑卡账号永远只能用默认值（审查 P2-13）。
    没绑定才读门户页面注入的 CONFIG.ip，再读不到退回 UDP connect 猜测——
    后者取默认路由接口地址，走 VPN 或虚拟网卡时会拿到非校园网地址。
    """
    bound = bind_mod.current()
    ip = _ip_from_portal_page(portal_url, stop=stop) if stop is not None else _ip_from_portal_page(portal_url)
    if bound:
        return bound
    if ip and not _is_fake_or_unusable_ipv4(ip):
        return ip
    return _guess_ip_by_route(portal_url)


def _is_fake_or_unusable_ipv4(ip: str) -> bool:
    """SRUN 的 ip 参数不能是 TUN fake-IP（198.18.0.0/15）或环回/链路本地/0.0.0.0。"""
    text = str(ip or "").strip()
    if not text:
        return True
    try:
        addr = ipaddress.IPv4Address(text)
    except ValueError:
        return True
    return (
        addr.is_loopback
        or addr.is_link_local
        or addr.is_unspecified
        or addr in ipaddress.IPv4Network("198.18.0.0/15")
    )


def _guess_ip_by_route(portal_url: str) -> str:
    """用一次 UDP connect 猜本机出口 IP。

    不建立真实连接，不发包，只是让内核按路由表选源地址。
    目的地址用门户 IP，保证路由选择与实际访问门户一致。
    只在前面的页面解析失败时兜底；Clash/Mihomo 等 TUN 接管默认路由时
    getsockname 会给出 fake-IP 段（198.18.x）或环回地址，这种值不能当
    SRUN 的 ip 参数提交，返回空串让上层按「无法确定本机 IPv4」处理。
    """
    import socket
    try:
        parts = safe_urlsplit(portal_url)
    except ValueError:
        return ""
    host = parts.hostname
    if not host:
        return ""
    if parts.scheme not in ("http", "https"):
        return ""

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(0.5)
        sock.connect((host, 1))
        ip = sock.getsockname()[0]
        return "" if _is_fake_or_unusable_ipv4(ip) else ip
    except OSError:
        return ""
    finally:
        sock.close()


_WIRELESS_NAME_HINTS = ("wlan", "wi-fi", "wifi", "wireless", "无线")
# netsh lan show interfaces 各语言输出里「接口名」行的键名（小写比较）
_DOT1X_INTERFACE_NAME_KEYS = {
    "name",
    "interface",
    "interface name",
    "名称",
    "接口",
    "接口名",
    "接口名称",
    "名稱",
}


def _is_wireless_interface(name: str) -> bool:
    low = (name or "").lower()
    return any(hint in low for hint in _WIRELESS_NAME_HINTS)


def _wired_lan_interface_names() -> list[str]:
    """从 `netsh lan show interfaces` 抠接口名（不依赖 IPv4，审查 P2-23）。

    802.1X 未认证时有线口通常没有可路由 IPv4（或只有 169.254），
    physical_ipv4_addresses() 会把它漏掉。netsh lan 的标签随系统语言变化，
    这里只认常见键名；取不到返回空列表，由调用方退回 IPv4 枚举。
    """
    from . import dot1x as dot1x_mod

    ok, text = dot1x_mod.lan_interfaces()
    if not ok or not text:
        return []
    names: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if ":" not in stripped:
            continue
        key, _, value = stripped.partition(":")
        value = value.strip()
        if value and key.strip().lower() in _DOT1X_INTERFACE_NAME_KEYS:
            names.append(value)
    return names


def _default_dot1x_interface() -> str:
    """挑一块有线物理网卡当 802.1X 接口：优先名字不像无线的第一块。

    先看 IPv4 枚举（快、无子进程）；为空说明可能处于未认证状态（有线口
    没有可路由 IPv4），再退回 netsh lan 枚举，不依赖 IPv4（审查 P2-23）。
    """
    from . import access as access_mod

    items = access_mod.physical_ipv4_addresses()
    for name, _ip in items:
        if not _is_wireless_interface(name):
            return name
    for name in _wired_lan_interface_names():
        if not _is_wireless_interface(name):
            return name
    return items[0][0] if items else ""


def pppoe_login(
    account: Account, on_progress: ProgressCallback | None = None, stop: Any = None
) -> LoginResult:
    """PPPoE 拨号登录：账号密码交给系统 rasdial 拨宽带连接条目，条目不存在先自动创建。"""
    emit = on_progress or _noop
    from . import pppoe as pppoe_mod

    if _stop_requested(stop):
        return _interrupted_login()
    extra = account.extra_fields or {}
    name = str(extra.get("pppoe_name") or account.name or "campusnet").strip()
    emit("login", f"PPPoE 拨号：{name}")
    if stop is not None:
        # 审查 login-protocols-3：stop 传进拨号子进程，置位即结束 rasdial，不再空等 25 秒
        ok, out = pppoe_mod.dial_or_create(
            name, account.username, account.password, stop=stop
        )
    else:
        ok, out = pppoe_mod.dial_or_create(name, account.username, account.password)
    if _stop_requested(stop):
        return _interrupted_login()
    if not ok:
        emit("fail", f"PPPoE 拨号失败：{out[:200]}")
        return LoginResult(
            "failed",
            "PPPoE 拨号失败",
            out[:500],
            terminal=pppoe_mod.ERROR_BAD_CREDENTIALS in out,
        )
    # probe_configured：支持多地址 probe_url 与 probe 插件（审查 P2-22）；
    # 经 _probe_login 传 insecure（审查 login-protocols-5）
    check = _probe_login(account, 5.0, stop=stop)
    if check.online:
        emit("done", "PPPoE 已拨通，网络已放行")
        return LoginResult("success", "PPPoE 已拨通且网络已放行", check.detail)
    emit("warn", "PPPoE 已拨通，但复检仍未放行")
    return LoginResult("success", "PPPoE 已拨通，但复检未放行", check.detail)


# 802.1X 触发后等 MSCHAPv2 握手结果的最长等待与轮询间隔（审查 P2-17）
DOT1X_RECHECK_WAIT = 6.0
DOT1X_RECHECK_INTERVAL = 1.5
# 触发输出里出现这些词说明是凭据/账号问题，重试不会变结果
_DOT1X_CREDENTIAL_HINTS = (
    "密码错误",
    "密码不正确",
    "凭据无效",
    "凭据错误",
    "用户名或密码",
    "authentication failed",
    "bad credentials",
)


def _dot1x_output_is_terminal(out: str) -> bool:
    low = (out or "").lower()
    return _is_credential_failure(out) or any(
        hint.lower() in low for hint in _DOT1X_CREDENTIAL_HINTS
    )


def _probe_until_released(
    account: Account, wait: float | None = None, stop: Any = None
) -> "probe_mod.ProbeResult":
    """802.1X 触发后轮询探活，直到放行或超时（审查 P2-17）。

    netsh 只负责发起认证，MSCHAPv2 结果异步产生；立刻探活多半还没放行，
    但错误密码同样会走到「命令已触发」，所以既不能立刻报成功，也不能把
    等待超时当成功。
    """
    budget = DOT1X_RECHECK_WAIT if wait is None else wait
    check = _probe_login(account, 5.0, stop=stop)
    deadline = time.monotonic() + max(0.0, budget)
    while not check.online and time.monotonic() < deadline:
        if _stop_requested(stop):
            break
        time.sleep(min(DOT1X_RECHECK_INTERVAL, max(0.0, deadline - time.monotonic())))
        if _stop_requested(stop):
            break
        check = _probe_login(account, 5.0, stop=stop)
    return check


def dot1x_login(
    account: Account, on_progress: ProgressCallback | None = None, stop: Any = None
) -> LoginResult:
    """802.1X 登录：让 Windows 自带客户端重走有线 / 无线 802.1X 认证。"""
    emit = on_progress or _noop
    from . import dot1x as dot1x_mod

    if _stop_requested(stop):
        return _interrupted_login()
    extra = account.extra_fields or {}
    kind = str(extra.get("dot1x_kind") or ("wlan" if extra.get("dot1x_ssid") else "lan")).lower()
    if kind == "wlan":
        ssid = str(extra.get("dot1x_ssid") or "").strip()
        emit("login", f"802.1X 无线：{ssid}")
        wlan_kwargs: dict[str, Any] = {
            "profile_name": str(extra.get("dot1x_profile") or ""),
            "username": account.username,
            "password": account.password,
            "domain": str(extra.get("dot1x_domain") or ""),
            "all_users": extra.get("dot1x_allusers") in ("1", "true", "yes", "on"),
        }
        if stop is not None:
            # 审查 login-protocols-3：stop 传进 netsh 子进程，置位即结束等待
            wlan_kwargs["stop"] = stop
        ok, out = dot1x_mod.connect_wlan(ssid, **wlan_kwargs)
    else:
        interface = str(extra.get("dot1x_interface") or "").strip() or _default_dot1x_interface()
        emit("login", f"802.1X 有线：{interface}")
        lan_kwargs: dict[str, Any] = {
            "profile_name": str(extra.get("dot1x_profile") or "campusnet"),
            "username": account.username,
            "password": account.password,
            "domain": str(extra.get("dot1x_domain") or ""),
            "all_users": extra.get("dot1x_allusers") in ("1", "true", "yes", "on"),
        }
        if stop is not None:
            lan_kwargs["stop"] = stop
        ok, out = dot1x_mod.connect_lan(interface, **lan_kwargs)
    if _stop_requested(stop):
        return _interrupted_login()
    if not ok:
        emit("fail", f"802.1X 失败：{out[:200]}")
        return LoginResult(
            "failed", "802.1X 认证失败", out[:500], terminal=_dot1x_output_is_terminal(out)
        )
    # 命令返回成功只代表「已触发认证」，要等探活确认放行才算登录成功（审查 P2-17）。
    check = _probe_until_released(account, wait=DOT1X_RECHECK_WAIT, stop=stop)
    if check.online:
        # 审查 review7 security-surface-4：connect_lan / connect_wlan 成功时若临时
        # EAP XML 没清掉，dot1x 已写 warning 日志；这里把告警段（含残留路径）拼进
        # detail 并 emit warn，控制台/事件里也能看到。
        warn_parts = dot1x_mod._temp_xml_warning_parts(out)
        detail = check.detail
        if warn_parts:
            detail = " | ".join([*warn_parts, *([check.detail] if check.detail else [])])
            emit("warn", "；".join(warn_parts))
        emit("done", "802.1X 已认证，网络已放行")
        return LoginResult("success", "802.1X 已认证且网络已放行", detail)
    emit("warn", "802.1X 已触发，但复检仍未放行")
    detail = out[:300] + (f" | {check.detail}" if check.detail else "")
    return LoginResult(
        "error",
        "802.1X 已触发，但复检未放行（未确认认证通过）",
        detail[:500],
        terminal=_dot1x_output_is_terminal(out),
    )
