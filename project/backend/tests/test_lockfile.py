"""dev-process-8：lockfile 的清理用 close 一律走 _close_quietly（close 失败不往外抛）。

ad8ab4b 只把 holder_pid 的 finally 包了 try/except OSError；同类的诊断方法与
acquire / release 的失败路径仍是裸 os.close(fd)。本文件把「所有清理用的 close
都收敛到 _close_quietly」用行为用例与一条源码扫描钉住。
"""

from __future__ import annotations

import os
from pathlib import Path

from campusnet import lockfile

LOCKFILE_SRC = Path(lockfile.__file__).read_text(encoding="utf-8")


def _close_then_fail(fired: list[int]):
    """返回一个「真关掉 fd 再抛 OSError」的替身，避免测试自己泄漏句柄。"""
    real_close = os.close

    def fake_close(fd: int) -> None:
        real_close(fd)
        fired.append(fd)
        raise OSError("关闭 fd 失败")

    return fake_close


def test_is_held_by_other_process_swallows_close_error(tmp_path, monkeypatch) -> None:
    """is_held_by_other_process 是纯诊断：close 抛 OSError 也不能穿出 traceback。"""
    lock = lockfile.SingleInstance(tmp_path / "held.lock")
    assert lock.acquire() is True
    try:
        other = lockfile.SingleInstance(lock.path)
        fired: list[int] = []
        with monkeypatch.context() as patch:
            patch.setattr(lockfile.os, "close", _close_then_fail(fired))
            # 被另一个 fd 持着：返回 True；finally 里 close 的 OSError 被吞掉
            assert other.is_held_by_other_process() is True
        assert fired, "替身应真的被调到——否则这条用例没覆盖到 finally"
    finally:
        lock.release()

    # 无人持锁：试锁成功返回 False，同样要吞掉 close 异常
    path = tmp_path / "free.lock"
    path.write_bytes(b"\0" * (lockfile._LOCK_BYTE_OFFSET + 1))  # noqa: SLF001
    free = lockfile.SingleInstance(path)
    fired2: list[int] = []
    with monkeypatch.context() as patch:
        patch.setattr(lockfile.os, "close", _close_then_fail(fired2))
        assert free.is_held_by_other_process() is False
    assert fired2


def test_acquire_failure_paths_swallow_close_error(tmp_path, monkeypatch) -> None:
    """acquire 的失败路径（抢锁失败 / inode 复核失败）close 抛错也不外抛。"""
    fired: list[int] = []
    with monkeypatch.context() as patch:
        patch.setattr(lockfile, "_lock_fd", lambda _fd: False)
        patch.setattr(lockfile.os, "close", _close_then_fail(fired))
        lock = lockfile.SingleInstance(tmp_path / "lock_failed.lock")
        assert lock.acquire() is False
        assert lock.acquired is False
        assert lock._fd is None  # noqa: SLF001
    assert fired

    fired2: list[int] = []
    with monkeypatch.context() as patch:
        patch.setattr(lockfile, "_lock_fd", lambda _fd: True)
        patch.setattr(lockfile, "_unlock_fd", lambda _fd: None)
        patch.setattr(
            lockfile.SingleInstance, "_lock_still_maps_to_path", lambda _self, _fd: False
        )
        patch.setattr(lockfile.os, "close", _close_then_fail(fired2))
        lock2 = lockfile.SingleInstance(tmp_path / "lock_inode.lock")
        assert lock2.acquire() is False
        assert lock2.acquired is False
    assert fired2


def test_release_swallows_close_error(tmp_path, monkeypatch) -> None:
    """release 的关闭失败同样只吞掉，释放状态照常落下。"""
    lock = lockfile.SingleInstance(tmp_path / "release.lock")
    assert lock.acquire() is True
    fired: list[int] = []
    with monkeypatch.context() as patch:
        patch.setattr(lockfile.os, "close", _close_then_fail(fired))
        lock.release()
    assert fired
    assert lock.acquired is False
    assert lock._fd is None  # noqa: SLF001


def test_every_cleanup_close_goes_through_close_quietly() -> None:
    """源码扫描：lockfile.py 里 os.close( 只允许出现在 _close_quietly 内部。"""
    assert LOCKFILE_SRC.count("os.close(") == 1, (
        "lockfile.py 里还有裸 os.close( ——清理用 close 一律走 _close_quietly(fd)"
    )
    assert "def _close_quietly(fd: int) -> None:" in LOCKFILE_SRC
    helper = LOCKFILE_SRC.split("def _close_quietly", 1)[1].split(
        "class SingleInstance", 1
    )[0]
    assert "os.close(fd)" in helper
    # finally 里不得直接调 os.close（清一色走 _close_quietly）
    lines = LOCKFILE_SRC.splitlines()
    for index, line in enumerate(lines):
        if line.strip() != "finally:":
            continue
        body = next(
            (
                following.strip()
                for following in lines[index + 1 :]
                if following.strip() and not following.strip().startswith("#")
            ),
            "",
        )
        assert "os.close(" not in body, f"finally 里出现未收敛的 close: {body}"
