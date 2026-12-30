"""运行日志：按天分文件、保留策略、print 双写与幂等。"""

from __future__ import annotations

import logging
from datetime import date, datetime, timedelta
from pathlib import Path

import pytest

from campusnet import logging_setup


@pytest.fixture(autouse=True)
def clean_logging():
    yield
    logging_setup.teardown_logging()


def test_print_output_lands_in_log_file(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setenv("CAMPUSNET_LOG_DIR", str(tmp_path))
    target = logging_setup.setup_logging()

    assert target is not None
    assert target.parent == tmp_path
    print("无人值守可观测性")

    assert "无人值守可观测性" in target.read_text(encoding="utf-8")


def test_logger_messages_land_in_log_file(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setenv("CAMPUSNET_LOG_DIR", str(tmp_path))
    logging_setup.setup_logging()

    logging.getLogger("campusnet.test").warning("探活未放行")

    text = logging_setup.log_path().read_text(encoding="utf-8")
    assert "探活未放行" in text


def test_setup_is_idempotent(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    """重复调用不能叠加 handler，否则同一条日志会被写两遍。"""
    monkeypatch.setenv("CAMPUSNET_LOG_DIR", str(tmp_path))
    first = logging_setup.setup_logging()
    second = logging_setup.setup_logging()

    assert first == second
    handlers = [
        item
        for item in logging.getLogger().handlers
        if isinstance(item, logging_setup._SinkHandler)
    ]
    assert len(handlers) == 1


def test_prune_removes_expired_logs(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setenv("CAMPUSNET_LOG_DIR", str(tmp_path))
    stamp = lambda days: (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d")
    expired = tmp_path / f"campusnet-{stamp(30)}.log"
    kept = tmp_path / f"campusnet-{stamp(1)}.log"
    expired.write_text("old", encoding="utf-8")
    kept.write_text("keep", encoding="utf-8")

    logging_setup.setup_logging(keep_days=7)

    assert not expired.exists()
    assert kept.exists()


def test_unwritable_log_dir_falls_back(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    """目录不可写时返回 None 并继续运行，而不是让服务起不来。"""
    blocker = tmp_path / "blocked"
    blocker.write_text("not a dir", encoding="utf-8")
    monkeypatch.setenv("CAMPUSNET_LOG_DIR", str(blocker))

    assert logging_setup.setup_logging() is None


def test_teardown_restores_streams(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setenv("CAMPUSNET_LOG_DIR", str(tmp_path))
    original = logging_setup.sys.stdout
    logging_setup.setup_logging()
    assert isinstance(logging_setup.sys.stdout, logging_setup._TeeStream)

    logging_setup.teardown_logging()

    assert logging_setup.sys.stdout is original


# ---------------------------------------------- 降级与容错分支（F2）
# 日志模块的每一处 try/except 都是「出问题时别把服务带崩」的兜底，
# 平时跑不到，正是最需要钉住的那些行。


def _boom(*_args, **_kwargs):  # noqa: ANN202
    raise OSError("模拟系统调用失败")


def test_date_from_name_rejects_foreign_names() -> None:
    """别人的日志文件不能被当成我们的历史日志删掉。"""
    assert logging_setup._date_from_name("campusnet-2026-10-13.txt") is None
    assert logging_setup._date_from_name("other-2026-10-13.log") is None
    assert logging_setup._date_from_name("campusnet-不是日期.log") is None
    assert logging_setup._date_from_name("campusnet-2026-10-13.log") == date(
        2026, 10, 13
    )


def test_daily_sink_write_without_stream_is_noop(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    """拿不到句柄时静默丢弃：日志写不进去不该让主流程抛异常。"""
    sink = logging_setup._DailySink(tmp_path, 7)
    monkeypatch.setattr(sink, "_stream_for_today", lambda: None)

    sink.write("丢弃")

    assert not list(tmp_path.glob("*.log"))


def test_daily_sink_close_swallows_error(tmp_path) -> None:  # noqa: ANN001
    sink = logging_setup._DailySink(tmp_path, 7)

    class BoomStream:
        def close(self) -> None:
            raise OSError("句柄已经没了")

    sink._stream = BoomStream()
    sink.close()  # 不该抛

    assert sink._stream is None


def test_prune_skips_unremovable_file(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    """删不掉的历史日志跳过就好，不能因此让日志系统起不来。"""
    expired = tmp_path / (
        "campusnet-"
        + (datetime.now() - timedelta(days=30)).strftime("%Y-%m-%d")
        + ".log"
    )
    expired.write_text("old", encoding="utf-8")
    monkeypatch.setattr(Path, "unlink", _boom)

    assert logging_setup._DailySink(tmp_path, 7).prune() == []
    assert expired.exists()


def test_sink_handler_routes_write_failure_to_handle_error(capsys) -> None:  # noqa: ANN001
    class BadSink:
        def write(self, text: str) -> None:
            raise RuntimeError("磁盘满了")

    handler = logging_setup._SinkHandler(BadSink())  # type: ignore[arg-type]

    handler.emit(logging.makeLogRecord({"msg": "x"}))  # 不该抛

    assert "磁盘满了" in capsys.readouterr().err


def test_null_stream_absorbs_writes() -> None:
    """pythonw 下 sys.stdout 是 None，print 需要一个可写的空靶子。"""
    stream = logging_setup._NullStream()

    assert stream.write("abc") == 3
    assert stream.flush() is None
    assert stream.isatty() is False
    assert stream.encoding == "utf-8"


def test_tee_stream_falls_back_to_null_stream(tmp_path) -> None:  # noqa: ANN001
    tee = logging_setup._TeeStream(None, logging_setup._DailySink(tmp_path, 7))

    assert isinstance(tee._stream, logging_setup._NullStream)


def test_tee_stream_swallows_target_failures(tmp_path) -> None:  # noqa: ANN001
    """终端写失败（管道被关）不能连累日志文件那份。"""
    sink = logging_setup._DailySink(tmp_path, 7)

    class Boom:
        encoding = "utf-8"

        def write(self, text: str) -> None:
            raise OSError("管道已关闭")

        def flush(self) -> None:
            raise OSError("管道已关闭")

    tee = logging_setup._TeeStream(Boom(), sink)

    assert tee.write("还活着") == 3
    tee.flush()  # 两边都失败也不该抛

    assert "还活着" in sink.current_path().read_text(encoding="utf-8")


def test_tee_stream_delegates_terminal_metadata(tmp_path) -> None:  # noqa: ANN001
    class Inner:
        encoding = "cp936"

        def __init__(self) -> None:
            self.seen: dict = {}

        def write(self, text: str) -> int:
            return len(text)

        def flush(self) -> None:
            return None

        def fileno(self) -> int:
            return 7

        def reconfigure(self, **kwargs) -> None:  # noqa: ANN003
            self.seen = kwargs

    inner = Inner()
    tee = logging_setup._TeeStream(inner, logging_setup._DailySink(tmp_path, 7))

    assert tee.isatty() is False  # 双写流对外一律不是终端
    assert tee.fileno() == 7
    assert tee.encoding == "cp936"

    tee.reconfigure(encoding="utf-8", errors="replace")
    assert inner.seen == {"encoding": "utf-8", "errors": "replace"}


def test_tee_stream_reconfigure_without_support(tmp_path) -> None:  # noqa: ANN001
    """底层流没有 reconfigure（如 _NullStream）时安静跳过。"""
    tee = logging_setup._TeeStream(
        logging_setup._NullStream(), logging_setup._DailySink(tmp_path, 7)
    )

    assert tee.reconfigure(encoding="utf-8") is None
    assert tee.encoding == "utf-8"


def test_tee_stream_reconfigure_swallows_errors(tmp_path) -> None:  # noqa: ANN001
    class Grumpy:
        def reconfigure(self, **kwargs) -> None:  # noqa: ANN003
            raise ValueError("不支持的参数")

    tee = logging_setup._TeeStream(Grumpy(), logging_setup._DailySink(tmp_path, 7))

    tee.reconfigure(encoding="utf-8")  # 不该抛


def test_install_tee_is_idempotent(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    """已经装过就别再包一层，否则每装一次日志被写多一遍。"""
    monkeypatch.setenv("CAMPUSNET_LOG_DIR", str(tmp_path))
    logging_setup.setup_logging()
    first = logging_setup.sys.stdout

    logging_setup._install_tee(logging_setup._sink)  # type: ignore[arg-type]

    assert logging_setup.sys.stdout is first


def test_install_tee_survives_failure(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    """拿不到标准流时放弃双写，不能让启动流程挂掉。"""

    class BoomTee(logging_setup._TeeStream):
        def __init__(self, *args, **kwargs) -> None:
            raise RuntimeError("拿不到标准流")

    monkeypatch.setattr(logging_setup, "_TeeStream", BoomTee)

    logging_setup._install_tee(logging_setup._DailySink(tmp_path, 7))  # 不该抛


def test_setup_reinstalls_when_path_changes(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    """日志目录改了要换一份，旧的 handler 必须先卸掉，否则两份都在写。"""
    monkeypatch.setenv("CAMPUSNET_LOG_DIR", str(tmp_path / "a"))
    logging_setup.setup_logging()
    stale = logging_setup.sys.stdout

    monkeypatch.setenv("CAMPUSNET_LOG_DIR", str(tmp_path / "b"))
    target = logging_setup.setup_logging()

    assert target is not None
    assert target.parent == tmp_path / "b"
    assert logging_setup.sys.stdout is not stale
    handlers = [
        item
        for item in logging.getLogger().handlers
        if isinstance(item, logging_setup._SinkHandler)
    ]
    assert len(handlers) == 1


def test_print_output_scrubbed_before_landing_in_log_file(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    """security-surface-2：print 落盘前同样脱敏，令牌/口令不原样进日志文件。"""
    monkeypatch.setenv("CAMPUSNET_LOG_DIR", str(tmp_path))
    target = logging_setup.setup_logging()

    assert target is not None
    print(
        "portal http://1.2.3.4/eportal/index.jsp?wlanuserip=1&token=tok-123 "
        "passwd=hunter2"
    )
    text = target.read_text(encoding="utf-8")
    assert "hunter2" not in text
    assert "tok-123" not in text
    assert "passwd=[REDACTED]" in text


def test_tee_stream_scrubs_only_sink(tmp_path) -> None:  # noqa: ANN001
    """security-surface-2：终端照原样显示，落盘那份过脱敏。"""

    class Inner:
        encoding = "utf-8"

        def __init__(self) -> None:
            self.chunks: list[str] = []

        def write(self, text: str) -> int:
            self.chunks.append(text)
            return len(text)

        def flush(self) -> None:
            return None

    sink = logging_setup._DailySink(tmp_path, 7)
    inner = Inner()
    tee = logging_setup._TeeStream(inner, sink)

    assert tee.write("token=abc123\n") == len("token=abc123\n")
    assert inner.chunks == ["token=abc123\n"]
    logged = sink.current_path().read_text(encoding="utf-8")
    assert "abc123" not in logged
    assert "token=[REDACTED]" in logged


# ------ review4 storage-config-3 / storage-config-10 ------


def test_prune_keeps_foreign_log_names(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    """storage-config-3：名字不是严格 YYYY-MM-DD 的 campusnet-*.log 是别人的文件，不能删。"""
    monkeypatch.setenv("CAMPUSNET_LOG_DIR", str(tmp_path))
    old = (datetime.now() - timedelta(days=30)).strftime("%Y-%m-%d")
    expired = tmp_path / f"campusnet-{old}.log"
    notes = tmp_path / "campusnet-notes.log"
    bogus = tmp_path / "campusnet-2026-13-45.log"
    mine = tmp_path / "other-2000-01-01.log"
    for path in (expired, notes, bogus, mine):
        path.write_text("x", encoding="utf-8")

    logging_setup.setup_logging(keep_days=7)

    assert not expired.exists()
    assert notes.exists() and bogus.exists() and mine.exists()


def test_daily_sink_day_rollover_is_thread_safe(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    """storage-config-10：跨天切换与写入在同一把锁里，多线程并发不拿关掉的句柄、不丢行。"""
    import threading
    import time

    state = {"day": 1}

    class _FakeDatetime(datetime):
        @classmethod
        def now(cls, tz=None):  # noqa: ANN001, ANN003
            return cls(2026, 1, state["day"], 12, 0, 0)

    monkeypatch.setattr(logging_setup, "datetime", _FakeDatetime)
    sink = logging_setup._DailySink(tmp_path, 7)
    real_current = sink.current_path

    def slow_current():  # noqa: ANN202
        # 拉大「关旧流 → 开新流」之间的窗口，让无锁实现的竞态必然暴露。
        time.sleep(0.002)
        return real_current()

    monkeypatch.setattr(sink, "current_path", slow_current)

    errors: list[BaseException] = []

    def worker(index: int) -> None:
        for step in range(15):
            try:
                state["day"] = 1 + ((index + step) % 2)
                sink.write(f"line-{index}-{step}\n")
            except BaseException as exc:  # noqa: BLE001 - 记下来给主线程断言
                errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    lines: list[str] = []
    for path in sorted(tmp_path.glob("campusnet-*.log")):
        lines.extend(path.read_text(encoding="utf-8").splitlines())
    assert len(lines) == 4 * 15
    sink.close()


# ------ review5 security-surface-8 / security-surface-11 / storage-config-5 ------


def test_tee_stream_scrubs_across_split_print_writes(tmp_path) -> None:  # noqa: ANN001
    """security-surface-8：print 分多次 write 时，落盘那份按整行脱敏，不跨块漏。"""
    class Inner:
        encoding = "utf-8"

        def __init__(self) -> None:
            self.chunks: list[str] = []

        def write(self, text: str) -> int:
            self.chunks.append(text)
            return len(text)

        def flush(self) -> None:
            return None

    sink = logging_setup._DailySink(tmp_path, 7)
    inner = Inner()
    tee = logging_setup._TeeStream(inner, sink)

    print("token=", "SPLITVAL", file=tee)
    tee.write("--passwd")
    tee.write(" FLAGVAL\n")
    # 终端照原样收到全部分块
    assert "SPLITVAL" in "".join(inner.chunks)
    logged = sink.current_path().read_text(encoding="utf-8")
    assert "SPLITVAL" not in logged and "FLAGVAL" not in logged
    assert "token=" in logged and "[REDACTED]" in logged

    # 没有换行的尾巴在 flush 时补写，脱敏后再落盘
    tee.write("passwd=TAILVAL")
    assert "TAILVAL" not in sink.current_path().read_text(encoding="utf-8")
    tee.flush()
    logged = sink.current_path().read_text(encoding="utf-8")
    assert "TAILVAL" not in logged
    assert "passwd=[REDACTED]" in logged


def test_prune_wipes_expired_login_screenshots(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    """security-surface-11：过期的登录失败截图随日志一起清掉，删前覆写，别的图不碰。"""
    import os
    import time

    old = tmp_path / "browser-fail-20200101-000000.png"
    fresh = tmp_path / "browser-fail-20990101-000000.png"
    other = tmp_path / "notes-old.png"
    for path in (old, fresh, other):
        path.write_bytes(b"\x89PNG" + b"secret-page" * 20)
    old_ts = time.time() - 30 * 86400
    os.utime(old, (old_ts, old_ts))
    os.utime(other, (old_ts, old_ts))

    wiped: list[str] = []
    real_wipe = logging_setup.stealth.wipe_file

    def spy(path):  # noqa: ANN001, ANN202
        wiped.append(str(path))
        return real_wipe(path)

    monkeypatch.setattr(logging_setup.stealth, "wipe_file", spy)
    removed = logging_setup._DailySink(tmp_path, 7).prune()

    assert str(old) in wiped and old in removed
    assert not old.exists()
    assert fresh.exists() and other.exists()
    assert str(fresh) not in wiped and str(other) not in wiped


def test_date_from_name_requires_zero_padded_stamp(tmp_path) -> None:  # noqa: ANN001
    """storage-config-5：非严格 YYYY-MM-DD 的日期名解析不出日期，prune 不能删。"""
    import os
    import time

    assert logging_setup._date_from_name("campusnet-2026-1-5.log") is None
    assert logging_setup._date_from_name("campusnet-2026-01-5.log") is None
    assert logging_setup._date_from_name("campusnet-2026-1-05.log") is None
    assert logging_setup._date_from_name("campusnet-2026-01-05.log") == date(2026, 1, 5)

    # 旧日期但月份/日没补零的名字：确实超过保留天数，但不是我们的命名，不能删
    loose = tmp_path / "campusnet-2020-1-5.log"
    strict = tmp_path / f"campusnet-{(datetime.now() - timedelta(days=30)).strftime('%Y-%m-%d')}.log"
    loose.write_text("mine", encoding="utf-8")
    strict.write_text("old", encoding="utf-8")
    old_ts = time.time() - 40 * 86400
    os.utime(loose, (old_ts, old_ts))
    os.utime(strict, (old_ts, old_ts))

    removed = logging_setup._DailySink(tmp_path, 7).prune()

    assert loose.exists() and loose not in removed
    assert not strict.exists() and strict in removed
