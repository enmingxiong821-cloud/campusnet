"""局域网控制台的令牌认证与短期会话。"""

from __future__ import annotations

import hmac
import os
import secrets
import threading
import time
from http import cookies
from pathlib import Path

from .paths import api_token_path

SESSION_COOKIE = "campusnet_session"
SESSION_TTL = 12 * 60 * 60
TOKEN_SIZE = 32
# _write_new_token 的哨兵：目标文件在「已存在」与「又消失」之间闪烁，需要重试。
_RETRY_CREATE = object()


class ApiAuth:
    """管理一个本机令牌和内存会话。

    令牌落在被 .gitignore 排除的用户数据库目录中；浏览器登录后只保存
    HttpOnly 会话 Cookie，前端不会把令牌写进 localStorage 或 URL。
    """

    def __init__(
        self, token_file: Path | str | None = None, token: str | None = None
    ) -> None:
        self.token_file = Path(token_file) if token_file else api_token_path()
        self._token = token.strip() if token else self._load_or_create()
        if not self._token:
            raise RuntimeError("API 令牌不能为空")
        self._sessions: dict[str, float] = {}
        self._lock = threading.Lock()

    @property
    def token(self) -> str:
        return self._token

    def _read_existing_token(self) -> str:
        """读取已有令牌文件；不存在返回空串。

        审查 P3-4：只有 FileNotFoundError 才算「还没生成」；其他读错误或内容
        过短都拒绝覆盖（与 crypto._read_key_file 同一口径）——旧实现把一次
        瞬时读取失败当成「不存在」，静默生成新令牌覆盖旧文件，已登录客户端
        和用户抄下的令牌全部当场失效。
        """
        try:
            value = self.token_file.read_text(encoding="utf-8").strip()
        except FileNotFoundError:
            return ""
        except (OSError, UnicodeError) as exc:
            raise RuntimeError(
                f"API 令牌文件 {self.token_file} 读取失败（{type(exc).__name__}: {exc}）。"
                "已保留原文件不覆盖；请确认文件可读后重新启动。"
            ) from exc
        if len(value) < 32:
            raise RuntimeError(
                f"API 令牌文件 {self.token_file} 内容过短（{len(value)} 字符，至少 32）。"
                "已保留原文件不覆盖；请修正该文件后重新启动，"
                "或在确认旧令牌不再需要后手动删除它。"
            )
        self._restrict_permissions()
        return value

    def _load_or_create(self) -> str:
        existing = self._read_existing_token()
        if existing:
            return existing

        value = secrets.token_urlsafe(TOKEN_SIZE)
        self.token_file.parent.mkdir(parents=True, exist_ok=True)
        # 极窄竞态（别人刚建又删）下允许重试一次写文件。
        for _attempt in range(2):
            result = self._write_new_token(value)
            if result is not _RETRY_CREATE:
                return result
        raise RuntimeError(
            f"无法创建 API 令牌文件 {self.token_file}：文件被并发创建/删除，请重试。"
        )

    def _write_new_token(self, value: str) -> str:
        """落位一个新令牌；文件已存在时返回读到的旧令牌。

        审查 P3-4：先写完整到随机名临时文件，再以 os.link 原子落位（目标已存在
        则失败），绝不 replace 覆盖并发进程刚写好的令牌。
        """
        temp = self.token_file.with_name(
            f".{self.token_file.name}.{secrets.token_hex(6)}.tmp"
        )
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            with os.fdopen(
                os.open(temp, flags, 0o600), "w", encoding="utf-8"
            ) as stream:
                stream.write(value + "\n")
                stream.flush()
                try:
                    os.fsync(stream.fileno())
                except OSError:
                    pass
            try:
                os.link(temp, self.token_file)
            except FileExistsError:
                return self._read_existing_token() or _RETRY_CREATE
            except OSError:
                # 少数文件系统不支持硬链接：退回 O_EXCL 直写（只用 O_EXCL，不用
                # replace，避免盖掉另一个进程刚写好的令牌）。
                try:
                    fd = os.open(
                        self.token_file,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                        0o600,
                    )
                except FileExistsError:
                    return self._read_existing_token() or _RETRY_CREATE
                with os.fdopen(fd, "w", encoding="utf-8") as stream:
                    stream.write(value + "\n")
            self._restrict_permissions()
            return value
        finally:
            try:
                temp.unlink()
            except OSError:
                pass

    def _restrict_permissions(self) -> None:
        """POSIX 上必须收紧已有令牌；Windows 文件权限由 ACL 管理。

        审查 storage-config-9：只收紧、不放大——有写位的文件收紧到 0600；用户
        特意设成只读（无写位，如 0400/0444）的令牌只摘掉组/其他权限位
        （0444 → 0400），不把写位补回去（与 storage._restrict_permissions 同口径）。
        """
        if os.name != "posix":
            return
        try:
            mode = os.stat(self.token_file).st_mode & 0o777
            self.token_file.chmod(0o600 if mode & 0o222 else mode & ~0o077)
        except OSError as exc:
            raise RuntimeError(
                f"API 令牌文件权限无法收紧：{self.token_file}。"
                "请确认文件归当前运行用户所有，并将权限设置为 0600 后重新启动；"
                "不要通过关闭认证绕过此错误。"
            ) from exc

    def check_token(self, candidate: str) -> bool:
        if not candidate:
            return False
        # hmac.compare_digest 对含非 ASCII 的 str 直接抛 TypeError（HTTP 头按
        # latin-1 解码，一个高位字节就能触发）。而鉴权门禁在 _dispatch 的 try
        # 之外，异常逃出去就是连接被重置 + stderr 一整段 traceback，客户端连
        # 401 都拿不到——发个畸形令牌头就能反复刷日志、耗线程。
        # 统一编码成 UTF-8 字节再比：长度不等时 compare_digest 自己会短路。
        return hmac.compare_digest(
            candidate.encode("utf-8"), self._token.encode("utf-8")
        )

    @staticmethod
    def _token_from_headers(headers: object) -> str:
        """从请求头取出「显式令牌」；取不到返回空串。"""
        get = getattr(headers, "get", None)
        if get is None:
            return ""
        authorization = str(get("Authorization", "") or "")
        if authorization.lower().startswith("bearer "):
            return authorization[7:].strip()
        return str(get("X-CampusNet-Token", "") or "").strip()

    def explicit_token_ok(self, headers: object) -> bool:
        """只认显式令牌，不认会话 Cookie。

        同源校验的豁免必须用它，不能用 authenticated()：Cookie 由浏览器自动附带，
        正是 CSRF 的成因；而 Authorization / X-CampusNet-Token 这类自定义头，跨站页
        既读不到、真要发也会先触发 CORS 预检（本服务的预检不放行跨站来源），
        所以「令牌有效」才配当豁免依据。注意是校验**有效性**，不是「带了头就放行」。
        """
        return self.check_token(self._token_from_headers(headers))

    def _session_from_headers(self, headers: object) -> str:
        get = getattr(headers, "get", None)
        if get is None:
            return ""
        raw = str(get("Cookie", "") or "")
        jar = cookies.SimpleCookie()
        try:
            jar.load(raw)
        except cookies.CookieError:
            return ""
        morsel = jar.get(SESSION_COOKIE)
        return morsel.value if morsel else ""

    def authenticated(self, headers: object) -> bool:
        if getattr(headers, "get", None) is None:
            return False
        if self.check_token(self._token_from_headers(headers)):
            return True

        session = self._session_from_headers(headers)
        if not session:
            return False
        now = time.time()
        with self._lock:
            expires = self._sessions.get(session)
            if expires is None:
                return False
            if expires <= now:
                self._sessions.pop(session, None)
                return False
            return True

    def _issue(self) -> str:
        """发放一个新会话；顺手清掉已过期的旧会话，字典不会随运行时长只增不减。"""
        now = time.time()
        session = secrets.token_urlsafe(32)
        with self._lock:
            expired = [key for key, expires in self._sessions.items() if expires <= now]
            for key in expired:
                del self._sessions[key]
            self._sessions[session] = now + SESSION_TTL
        return session

    def login(self, candidate: str) -> str | None:
        if not self.check_token(candidate.strip()):
            return None
        return self._issue()

    def issue_session(self) -> str:
        """直接发放一个会话，不必再验令牌——扫码配对成功后走这里。"""
        return self._issue()

    def logout(self, headers: object) -> None:
        session = self._session_from_headers(headers)
        if session:
            with self._lock:
                self._sessions.pop(session, None)

    @staticmethod
    def set_cookie(session: str, max_age: int = SESSION_TTL, *, secure: bool = False) -> str:
        flag = "; Secure" if secure else ""
        return (
            f"{SESSION_COOKIE}={session}; Max-Age={max_age}; Path=/; "
            f"HttpOnly; SameSite=Strict{flag}"
        )

    @staticmethod
    def clear_cookie(*, secure: bool = False) -> str:
        flag = "; Secure" if secure else ""
        return f"{SESSION_COOKIE}=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict{flag}"
