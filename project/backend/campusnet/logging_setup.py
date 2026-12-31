"""无人值守运行日志：按天分文件、保留若干天，并把 print 输出一并落盘。

为什么单独一个模块：无人值守时 stdout 要么被自启动脚本重定向到文件
（Python 非终端时是块缓冲，可能长时间不落盘），要么根本没有终端
（pythonw / systemd journal）。出问题时用户唯一能依靠的证据就是文件日志，
所以「写到哪、留多久、什么时候 flush」必须在一处定死。

三条约束：

1. 只写仓库内的 database/logs/（可用 CAMPUSNET_LOG_DIR 覆盖），不碰系统目录；
2. 幂等：同一路径重复调用不叠加 handler，否则同一条日志会被写两遍；
3. 失败不致命：目录不可写时退回终端输出，不能因此让服务起不来。
"""

from __future__ import annotations

import logging
import os
import re
import sys
import threading
from datetime import date, datetime
from pathlib import Path
from typing import Any, TextIO

from . import stealth
from .paths import DATABASE_DIR

DEFAULT_KEEP_DAYS = 7
_PREFIX = "campusnet-"
_SUFFIX = ".log"
# 浏览器登录失败截图（portal._browser_failure_shot）：与日志同目录、同样按 keep_days 清理。
_SCREENSHOT_GLOB = "*-fail-*.png"


def _filename_for(moment: datetime) -> str:
    return f"{_PREFIX}{moment.strftime('%Y-%m-%d')}{_SUFFIX}"


def _date_from_name(name: str) -> date | None:
    if not name.startswith(_PREFIX) or not name.endswith(_SUFFIX):
        return None
    stamp = name[len(_PREFIX) : -len(_SUFFIX)]
    # 审查 storage-config-5：strptime 宽松接受非零填充的日期（campusnet-2026-1-5.log），
    # 这类手写/旧命名文件不是我们轮转出来的，必须跳过，不能被 prune 当过期历史删掉。
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", stamp) is None:
        return None
    try:
        return datetime.strptime(stamp, "%Y-%m-%d").date()
    except ValueError:
        return None


def log_dir() -> Path:
    override = os.environ.get("CAMPUSNET_LOG_DIR", "").strip()
    return Path(override).expanduser() if override else DATABASE_DIR / "logs"


def log_path(moment: datetime | None = None) -> Path:
    """日志文件路径；默认给今天的那一份，便于提示用户去哪看。"""
    return log_dir() / _filename_for(moment or datetime.now())


class _DailySink:
    """按天分文件的写入器，logging 与 print 共用同一个句柄。

    刻意不用 TimedRotatingFileHandler：它在 Windows 上轮转时要改名，
    而此时只要有第二个句柄打开同一文件，rename 就会失败。这里改成
    「按日期命名 + 跨天时重新打开」，全程只有一个句柄，两个平台都不冲突。
    """

    def __init__(self, directory: Path, keep_days: int) -> None:
        self.directory = directory
        self.keep_days = max(1, int(keep_days))
        self._day = ""
        self._stream: TextIO | None = None
        # 审查 storage-config-10：monitor 线程与 ThreadingHTTPServer 请求线程会同时
        # print/log；跨天切换与写入共用一把可重入锁（write 持锁期间会调
        # _stream_for_today，close 也会被它调用）。
        self._lock = threading.RLock()

    def current_path(self) -> Path:
        return self.directory / _filename_for(datetime.now())

    def write(self, text: str) -> None:
        with self._lock:
            stream = self._stream_for_today()
            if stream is None:
                return
            stream.write(text)
            # 无人值守下「写进缓冲区但没落盘」等于没写：每次落盘。
            stream.flush()

    def close(self) -> None:
        with self._lock:
            stream, self._stream = self._stream, None
            self._day = ""
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass

    def prune(self) -> list[Path]:
        """删掉超过保留天数的历史日志，返回被删文件。

        审查 storage-config-3：名字不是严格 YYYY-MM-DD 的 campusnet-*.log 是别人的
        文件（手存/导出/旧命名的日志），解析不出日期就跳过，不能当过期历史日志删掉。
        审查 security-surface-11：浏览器登录失败截图（browser-fail-*.png，页面里已填
        账号/密码/附加字段）同样落在本目录，原来从不清理；按修改时间与 keep_days
        一起清掉，删前用 stealth.wipe_file 覆写，不留可恢复的明文图像。
        """
        removed: list[Path] = []
        today = datetime.now().date()
        for item in self.directory.glob(f"{_PREFIX}*{_SUFFIX}"):
            stamp = _date_from_name(item.name)
            if stamp is not None and (today - stamp).days > self.keep_days:
                try:
                    item.unlink()
                    removed.append(item)
                except OSError:
                    pass
        removed.extend(self._prune_screenshots(today))
        return removed

    def _prune_screenshots(self, today: date) -> list[Path]:
        """清掉过期的登录失败截图（审查 security-surface-11）。

        只认 portal._browser_failure_shot 的命名 `{tag}-fail-*.png`，别的图片不碰；
        时间按文件修改时间算（名字里的时间戳格式不保证一致）。
        """
        removed: list[Path] = []
        try:
            candidates = sorted(self.directory.glob(_SCREENSHOT_GLOB))
        except OSError:
            return removed
        for item in candidates:
            try:
                if not item.is_file():
                    continue
                age = (today - datetime.fromtimestamp(item.stat().st_mtime).date()).days
            except OSError:
                continue
            if age <= self.keep_days:
                continue
            if stealth.wipe_file(item):
                removed.append(item)
                continue
            # 审查 security-surface-7：被备份/同步工具或用户设成只读的截图会让
            # wipe_file 的 open('r+b') 抛 PermissionError 直接返回 False；与 dot1x
            # 的临时 EAP XML 清同一口径——清掉只读位再重试一次，仍失败就写告警，
            # 不能静默把含页面账号信息的 PNG 永久留在 logs/。
            stealth.make_writable(item)
            if stealth.wipe_file(item):
                removed.append(item)
                continue
            logging.getLogger(__name__).warning(
                "过期登录失败截图清理失败（页面可能含账号信息，请手工删除）：%s", item
            )
        return removed

    def _stream_for_today(self) -> TextIO | None:
        with self._lock:
            day = datetime.now().strftime("%Y-%m-%d")
            if self._stream is not None and self._day == day:
                return self._stream
            self.close()
            self.directory.mkdir(parents=True, exist_ok=True)
            path = self.current_path()
            stream: TextIO
            if os.name == "posix":
                # 日志里可能出现门户地址、内网 IP、账号名（stealth.scrub 会脱敏口令
                # 与令牌，但不是所有字段都能脱）。与数据库/令牌文件同一口径收紧到
                # 0600，同机其他用户读不到。
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                stream = os.fdopen(fd, "a", encoding="utf-8", buffering=1)
                try:
                    os.chmod(path, 0o600)
                except OSError:
                    pass
            else:
                stream = open(path, "a", encoding="utf-8", buffering=1)
            # 审查 storage-config-10：新流先放局部变量，再在锁内一起写回 _stream/_day，
            # 不会出现别的线程拿到「已被关掉的句柄」或 _stream 为 None 静默丢行。
            self._stream = stream
            self._day = day
            self.prune()
            return stream


class _SinkHandler(logging.Handler):
    def __init__(self, sink: _DailySink) -> None:
        super().__init__()
        self.sink = sink

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self.sink.write(stealth.scrub(self.format(record)) + "\n")
        except Exception:  # noqa: BLE001 - 日志失败绝不能影响主流程
            self.handleError(record)


class _NullStream:
    """pythonw 下 sys.stdout 是 None：给 print 一个可写的空目标。"""

    encoding = "utf-8"

    def write(self, text: str) -> int:
        return len(text)

    def flush(self) -> None:
        return None

    def isatty(self) -> bool:
        return False


class _TeeStream:
    """把 print 输出同时送到原始终端与日志文件。"""

    def __init__(self, stream: Any, sink: _DailySink) -> None:
        self._stream = stream if stream is not None else _NullStream()
        self._sink = sink
        # 审查 security-surface-8：print('token=', v) 会拆成多次 write，逐次 scrub 时
        # 「token=」和「 v」各在一段里，正则永远配不成键值对。落盘那份改成按行缓冲：
        # 攒到换行（或 flush）再整行脱敏写入；终端那份仍然即时原样输出。
        self._pending = ""
        self._lock = threading.Lock()

    def _write_sink(self, text: str) -> None:
        # security-surface-2：终端照原样显示，落盘那份与 logging 通道同口径脱敏，
        # 否则 print 出来的门户 URL 查询串/令牌/口令会原样进日志再被 bundle 收走。
        try:
            logged = stealth.scrub(text)
        except Exception:  # noqa: BLE001 - 脱敏失败退回原样，不能中断 print
            logged = text
        try:
            self._sink.write(logged)
        except Exception:  # noqa: BLE001 - 日志写失败不该中断程序
            pass

    def write(self, text: str) -> int:
        payload = str(text)
        try:
            self._stream.write(payload)
        except Exception:  # noqa: BLE001 - 终端写失败不该中断程序
            pass
        with self._lock:
            self._pending += payload
            lines = self._pending.split("\n")
            self._pending = lines.pop()
            complete = [line + "\n" for line in lines]
        for line in complete:
            self._write_sink(line)
        return len(text)

    def flush(self) -> None:
        with self._lock:
            pending, self._pending = self._pending, ""
        if pending:
            self._write_sink(pending)
        for target in (self._stream, self._sink):
            flush = getattr(target, "flush", None)
            if flush is None:
                continue
            try:
                flush()
            except Exception:  # noqa: BLE001
                pass

    def isatty(self) -> bool:
        return False

    def fileno(self) -> int:
        return self._stream.fileno()

    @property
    def encoding(self) -> str:
        return getattr(self._stream, "encoding", None) or "utf-8"

    def reconfigure(self, **kwargs: Any) -> None:
        reconfigure = getattr(self._stream, "reconfigure", None)
        if reconfigure is None:
            return
        try:
            reconfigure(**kwargs)
        except (OSError, ValueError):
            pass


_configured_path: Path | None = None
_sink: _DailySink | None = None
_handler: _SinkHandler | None = None


def setup_logging(
    level: int = logging.INFO, keep_days: int = DEFAULT_KEEP_DAYS
) -> Path | None:
    """安装文件日志并接管 stdout/stderr，返回今天的日志路径。

    重复调用是幂等的；路径变化（测试里常用 CAMPUSNET_LOG_DIR 改道）会重新安装。
    """
    global _configured_path, _sink, _handler
    target = log_path()
    if _configured_path == target and _sink is not None:
        return target
    if _configured_path is not None:
        teardown_logging()

    sink = _DailySink(target.parent, keep_days)
    try:
        sink.write("")
    except OSError as exc:
        print(
            f"[提示] 日志目录不可写（{target.parent}）：{exc}；本次仅输出到终端。",
            file=sys.stderr,
        )
        return None

    handler = _SinkHandler(sink)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    root = logging.getLogger()
    root.setLevel(level)
    root.addHandler(handler)
    _sink, _handler, _configured_path = sink, handler, target
    _install_tee(sink)
    return target


def teardown_logging() -> None:
    """卸载 handler 与双写流；主要给测试用。"""
    global _configured_path, _sink, _handler
    if _handler is not None:
        logging.getLogger().removeHandler(_handler)
    # 卸载前先把按行缓冲里没换行的尾巴落下去，否则最后一行（例如没有换行的提示）
    # 会跟着双写流一起消失。
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name, None)
        if isinstance(stream, _TeeStream):
            try:
                stream.flush()
            except Exception:  # noqa: BLE001 - 卸载失败不该影响退出
                pass
    if _sink is not None:
        _sink.close()
    _handler = _sink = None
    _configured_path = None
    if isinstance(sys.stdout, _TeeStream):
        sys.stdout = sys.stdout._stream  # type: ignore[assignment]
    if isinstance(sys.stderr, _TeeStream):
        sys.stderr = sys.stderr._stream  # type: ignore[assignment]


def _install_tee(sink: _DailySink) -> None:
    if isinstance(sys.stdout, _TeeStream) and isinstance(sys.stderr, _TeeStream):
        return
    try:
        if not isinstance(sys.stdout, _TeeStream):
            sys.stdout = _TeeStream(sys.stdout, sink)  # type: ignore[assignment]
        if not isinstance(sys.stderr, _TeeStream):
            sys.stderr = _TeeStream(sys.stderr, sink)  # type: ignore[assignment]
    except Exception:  # noqa: BLE001 - 拿不到标准流时不要影响启动
        pass
